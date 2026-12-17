// NOTE: tests that stage reads via `add_block`/`add_data_column` must drain
// the write queue with `file_io` before scope exit. `AcquiredRead`s parked
// in `write_queue` hold raw `*const` pointers into their consumer; if the
// consumer drops first, releasing them on drop is use-after-free.
use std::{
    io::{ErrorKind, Read, Write},
    thread,
    time::{Duration, Instant},
};

use silver_common::{
    BeaconApiResponse, BlockLookup, CustodyChange, PayloadResolution, PeerConnectionId, Prefill,
    ServedBlock, SyncNeed, SyncUpdate, TCacheId, TReadMode, routes, test_util::TestReader, typed,
};
use tempfile::TempDir;

use super::{column_path, envelope_path, slot_dir};

const COLUMN_SLOTS_RETAINED: u64 = 4096 * 32;

fn index_records(dir: &std::path::Path) -> Vec<super::block_index::Record> {
    let mut records = Vec::new();
    super::block_index::load_dir(dir, &mut |r| records.push(r)).unwrap();
    records
}

fn load_fulu(store_dir: String) -> super::Store {
    load_fulu_custodying(store_dir, 0)
}

fn load_fulu_custodying(store_dir: String, custody: u128) -> super::Store {
    super::Store::load(store_dir, super::test_spec(u64::MAX), CustodyChange::from_genesis(custody))
        .unwrap()
}

fn load_gloas(store_dir: String) -> super::Store {
    super::Store::load(store_dir, super::test_spec(0), CustodyChange::from_genesis(0)).unwrap()
}

use silver_common::{block_root, block_root_fulu, body_offsets::BodyFork, test_util::SynthBlock};

use crate::tile::IoEvent;

#[test]
fn concurrent_read_write() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("storage.txt").to_str().unwrap().to_owned();
    let mut file = super::io::open_file_write(&path).unwrap();

    let mut handles = vec![];
    for i in 0..10 {
        let path = path.clone();
        let h = thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(1));
            let start = Instant::now();
            let mut file = super::io::open_file_read(&path).unwrap();
            let mut data = vec![0u8; 128 * 1024];
            let mut read = 0;
            for _ in 0..400 {
                match file.read(&mut data) {
                    Ok(wrote) if wrote == data.len() => {
                        read += wrote;
                    }
                    Ok(n) => {
                        read += n;
                        //println!("read {n }/{}", data.len());
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        println!("would block!");
                    }
                    Err(e) => panic!("{e:?}"),
                }
            }
            println!("{i} read {read} in {:?}", start.elapsed());
        });
        handles.push(h);
    }
    let data = vec![0u8; 128 * 1024];
    for _ in 0..400 {
        match file.write(&data) {
            Ok(wrote) if wrote == data.len() => {}
            Ok(n) => {
                println!("wrote {n }/{}", data.len());
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                println!("would block!");
            }
            Err(e) => panic!("{e:?}"),
        }
    }
    for h in handles {
        h.join().unwrap();
    }
}

#[test]
fn fork_tree_persist_serve_promote() {
    use silver_common::{
        BeaconApiResponse, BlockLookup, P2pSend, P2pStreamId, RpcOutbound, RpcRequest,
        RpcRequestInbound, RpcResponse, RpcResponseOutbound, StreamProtocol, TCache,
        TCacheProducer,
    };

    let dir = TempDir::new().unwrap();
    let store_path = dir.path().to_str().unwrap().to_owned();
    let mut store = load_fulu(store_path.clone());

    // Two competing blocks at slot 42 sharing parent CC: A canonical, B fork.
    let parent_root = [0xCC; 32];
    let root_a = [0xAA; 32];
    let root_b = [0xBB; 32];
    let slot = 42u64;
    let bytes_a = [0xA7u8; 100];
    let bytes_b = [0xB7u8; 80];

    // Stage both payloads in a tcache and acquire reads to hand to the store.
    let mut blocks = TCache::producer(TCacheId::NetworkIngress, 1024 * 1024);
    let mut res_a = blocks.reserve(bytes_a.len(), true).unwrap();
    res_a.write_all(&bytes_a).unwrap();
    res_a.flush().unwrap();
    let ssz_a = res_a.read();
    let mut res_b = blocks.reserve(bytes_b.len(), true).unwrap();
    res_b.write_all(&bytes_b).unwrap();
    res_b.flush().unwrap();
    let ssz_b = res_b.read();
    let mut blocks_consumer =
        TestReader::single(blocks.cache_ref(), "fork_blocks_cons", TReadMode::Sliding).unwrap();
    let read_a = blocks_consumer.acquire(ssz_a);
    let read_b = blocks_consumer.acquire(ssz_b);

    store.add_block(root_a, read_a, slot, parent_root);
    store.add_block(root_b, read_b, slot, parent_root);
    assert!(store.unfinalized.contains(&root_a));
    assert!(store.unfinalized.contains(&root_b));

    // Head selects A; not yet finalized.
    store.update_head(slot, root_a, PayloadResolution::Full, 0, [0u8; 32]);

    let fork_digest = [1, 2, 3, 4];
    let mut producer = TCache::producer(TCacheId::StorageDelivery, 1024 * 1024);
    serve(&mut store, |_| fork_digest, &mut producer, &mut |_| {});

    let path_a = store.unfinalized_dir(super::Payload::Block).join(super::io::unfinalized_name(
        slot,
        &parent_root,
        &root_a,
    ));
    let path_b = store.unfinalized_dir(super::Payload::Block).join(super::io::unfinalized_name(
        slot,
        &parent_root,
        &root_b,
    ));
    assert!(path_a.exists());
    assert!(path_b.exists());

    // Asserts a response is a BeaconBlock carrying `expected` bytes.
    let mut read_consumer = silver_common::test_util::reader::<routes::Network>(
        producer.cache_ref(),
        "test",
        TReadMode::Sliding,
    )
    .unwrap();
    let mut assert_block = |resp: &P2pSend, expected: &[u8]| {
        let P2pSend::Rpc(RpcOutbound::Response(RpcResponseOutbound {
            response: RpcResponse::BeaconBlock { ssz, .. },
            ..
        })) = resp
        else {
            panic!("expected BeaconBlock response, got {resp:?}");
        };
        let acquired = read_consumer.acquire(*ssz);
        let (buf, _) = acquired.buffer().unwrap();
        assert_eq!(buf, expected);
    };

    // BeaconBlocksByRange [42,43) serves the canonical block A only.
    let mut range = [0u8; 24];
    range[0..8].copy_from_slice(&slot.to_le_bytes()); // start_slot
    range[8..16].copy_from_slice(&1u64.to_le_bytes()); // count
    range[16..24].copy_from_slice(&1u64.to_le_bytes()); // step
    let sid = P2pStreamId::new(
        PeerConnectionId::new(1234, 0),
        1,
        StreamProtocol::BeaconBlocksByRange,
        false,
    );

    // BlockByRoot request buffer (one root) staged in a tcache.
    let mut req_producer = TCache::producer(TCacheId::NetworkProcessing, 1024 * 1024);
    let mut byroot_res = req_producer.reserve(32, true).unwrap();
    byroot_res.write_all(&root_b).unwrap();
    byroot_res.flush().unwrap();
    let byroot_ssz = byroot_res.read();
    let mut req_consumer = silver_common::test_util::reader::<routes::Backfill>(
        req_producer.cache_ref(),
        "fork_req_cons",
        TReadMode::Sliding,
    )
    .unwrap();

    store.rpc_request(&mut req_consumer, RpcRequestInbound {
        stream_id: sid,
        request: RpcRequest::BlocksByRange(range),
    });
    let responses = serve_peers(&mut store, |_| fork_digest, &mut producer);
    assert_eq!(responses.len(), 2); // canonical block A + Complete
    assert_block(&responses[0], &bytes_a);
    assert!(matches!(
        &responses[1],
        P2pSend::Rpc(RpcOutbound::Response(RpcResponseOutbound {
            response: RpcResponse::Complete,
            ..
        }))
    ));

    // BlockByRoot serves the non-canonical fork B regardless of canonicity.
    store.rpc_request(&mut req_consumer, RpcRequestInbound {
        stream_id: sid,
        request: RpcRequest::BlockByRoot(typed::Read::produced(byroot_ssz)),
    });
    let byroot = serve_peers(&mut store, |_| fork_digest, &mut producer);
    assert_eq!(byroot.len(), 2);
    assert_block(&byroot[0], &bytes_b);

    // The API is answered by root the same way, without a stream to complete.
    store.queue_block_request(7, BlockLookup::Root(root_b));
    store.queue_block_request(8, BlockLookup::Root([0xEE; 32]));
    store.queue_block_request(9, BlockLookup::Root(root_a));
    store.queue_block_request(10, BlockLookup::Slot(slot));
    store.queue_block_request(11, BlockLookup::Slot(slot + 1));
    let mut api = vec![];
    serve(&mut store, |_| fork_digest, &mut producer, &mut |s| match s {
        IoEvent::ApiResponse(response) => api.push(response),
        other => panic!("api requests answer the api alone, got {other:?}"),
    });
    api.sort_by_key(|response| match response {
        BeaconApiResponse::Block { request_id, .. } => *request_id,
        other => panic!("only block responses, got {other:?}"),
    });
    let [
        BeaconApiResponse::Block { request_id: 7, block: Some(served) },
        BeaconApiResponse::Block { request_id: 8, block: None },
        BeaconApiResponse::Block { request_id: 9, block: Some(head) },
        BeaconApiResponse::Block { request_id: 10, block: Some(at_slot) },
        BeaconApiResponse::Block { request_id: 11, block: None },
    ] = api[..]
    else {
        panic!("expected three served blocks and two misses, got {api:?}");
    };
    assert_eq!((served.slot, served.root), (slot, root_b));
    assert!(!served.finalized && !served.canonical, "B is the fork off the head");
    assert!(!head.finalized && head.canonical, "A is the unfinalized head");
    let mut api_consumer =
        TestReader::single(producer.cache_ref(), "fork_api_read", TReadMode::Sliding).unwrap();
    assert_eq!(api_consumer.acquire(served.ssz.unwrap()).buffer().unwrap().0, &bytes_b);
    assert!(at_slot.canonical && at_slot.root == root_a, "a slot resolves along the head chain");
    assert_eq!(
        api_consumer.acquire(at_slot.ssz.unwrap()).buffer().unwrap().0,
        &bytes_a,
        "the slot serves A"
    );

    // Facts alone read no file.
    let facts = store.block_facts(BlockLookup::Slot(slot)).expect("the head slot holds A");
    assert_eq!((facts.root, facts.finalized, facts.ssz.is_none()), (root_a, false, true));
    assert!(store.block_facts(BlockLookup::Slot(slot + 1)).is_none(), "an empty slot");
    assert!(store.block_facts(BlockLookup::Root([0xEE; 32])).is_none(), "an unknown root");

    // Finalize at slot 42 on A: promote A, prune the orphan B.
    store.update_head(slot, root_a, PayloadResolution::Full, slot, root_a);
    assert_eq!(store.finalized.slot_of(&root_a), Some(slot));
    assert!(!store.unfinalized.contains(&root_a));
    assert!(!store.unfinalized.contains(&root_b));

    serve(&mut store, |_| fork_digest, &mut producer, &mut |_| {});
    assert_eq!(
        index_records(&store.finalized_slot_dir(super::Payload::Block, slot)),
        vec![super::block_index::Record { block_root: root_a, slot }],
        "only the promoted block is indexed"
    );
    let facts = store.block_facts(BlockLookup::Slot(slot)).expect("the finalized slot is held");
    assert_eq!((facts.root, facts.finalized), (root_a, true), "the finalized index knows the root");
    let flat_a =
        store.finalized_slot_dir(super::Payload::Block, slot).join(format!("{slot}_block.ssz"));
    assert!(flat_a.exists());
    assert!(!path_a.exists()); // moved to flat store
    assert!(!path_b.exists()); // orphan pruned

    // Range still serves A, now from the flat finalized store.
    store.rpc_request(&mut req_consumer, RpcRequestInbound {
        stream_id: sid,
        request: RpcRequest::BlocksByRange(range),
    });
    let after = serve_peers(&mut store, |_| fork_digest, &mut producer);
    assert_eq!(after.len(), 2);
    assert_block(&after[0], &bytes_a);

    // Reload: finalized index persisted, unfinalized tree empty.
    let reloaded = load_fulu(store_path.clone());
    assert_eq!(reloaded.finalized.slot_of(&root_a), Some(slot));
    assert!(reloaded.unfinalized.is_empty());
}

/// Answers `lookups` as API envelope requests, in order, with each envelope's
/// bytes.
fn api_envelopes<const N: usize>(
    store: &mut super::Store,
    producer: &mut silver_common::TProducer,
    lookups: &[BlockLookup; N],
) -> [Option<(ServedBlock, Vec<u8>)>; N] {
    use silver_common::TCacheProducer;

    for (request_id, &lookup) in lookups.iter().enumerate() {
        store.queue_envelope_request(request_id as u64, lookup);
    }
    let mut api = vec![];
    serve(store, |_| [1, 2, 3, 4], producer, &mut |s| match s {
        IoEvent::ApiResponse(BeaconApiResponse::Block { request_id, block }) => {
            api.push((request_id, block))
        }
        other => panic!("api requests answer the api alone, got {other:?}"),
    });
    let mut reader =
        TestReader::single(producer.cache_ref(), "api_envelopes", TReadMode::Sliding).unwrap();
    std::array::from_fn(|i| {
        let (_, block) =
            api.iter().find(|(id, _)| *id == i as u64).expect("every request answered");
        block.map(|block| {
            let bytes = reader.acquire(block.ssz.unwrap()).buffer().unwrap().0.to_vec();
            (block, bytes)
        })
    })
}

// Envelopes: persist unfinalized, promote the canonical one to the flat
// store on finalization, prune the orphan, and rebuild the index on reload.
#[test]
fn envelope_persist_promote_prune() {
    use silver_common::{TCache, TCacheProducer};

    let dir = TempDir::new().unwrap();
    let store_path = dir.path().to_str().unwrap().to_owned();
    let mut store = load_gloas(store_path.clone());

    // Canonical block A + fork block B at slot 42, shared parent CC; each
    // gets an envelope.
    let parent_root = [0xCC; 32];
    let root_a = [0xAA; 32];
    let root_b = [0xBB; 32];
    let slot = 42u64;
    let block_a = [0xA7u8; 100];
    let block_b = [0xB7u8; 80];
    let env_a = [0x1Au8; 120];
    let env_b = [0x1Bu8; 60];

    let mut cache = TCache::producer(TCacheId::NetworkIngress, 1024 * 1024);
    let stage = |cache: &mut _, bytes: &[u8]| {
        let mut res = TCacheProducer::reserve(cache, bytes.len(), true).unwrap();
        res.write_all(bytes).unwrap();
        res.flush().unwrap();
        res.read()
    };
    let ssz_ba = stage(&mut cache, &block_a);
    let ssz_bb = stage(&mut cache, &block_b);
    let ssz_ea = stage(&mut cache, &env_a);
    let ssz_eb = stage(&mut cache, &env_b);
    let mut cons = TestReader::single(cache.cache_ref(), "env_cons", TReadMode::Sliding).unwrap();

    // Block before envelope: `add_envelope` derives the slot from the block.
    store.add_block(root_a, cons.acquire(ssz_ba), slot, parent_root);
    store.add_block(root_b, cons.acquire(ssz_bb), slot, parent_root);
    store.add_envelope(root_a, cons.acquire(ssz_ea));
    store.add_envelope(root_b, cons.acquire(ssz_eb));
    assert_eq!(store.unfinalized_envelopes.slot_of(&root_a), Some(slot));
    assert_eq!(store.unfinalized_envelopes.slot_of(&root_b), Some(slot));

    // Head selects A; nothing finalized yet.
    store.update_head(slot, root_a, PayloadResolution::Full, 0, [0u8; 32]);

    let fork_digest = [1, 2, 3, 4];
    let mut producer = TCache::producer(TCacheId::StorageDelivery, 1024 * 1024);
    serve(&mut store, |_| fork_digest, &mut producer, &mut |_| {});

    let unf_a = store
        .unfinalized_dir(super::Payload::Envelope)
        .join(super::io::unfinalized_envelope_name(slot, &root_a));
    let unf_b = store
        .unfinalized_dir(super::Payload::Envelope)
        .join(super::io::unfinalized_envelope_name(slot, &root_b));
    assert!(unf_a.exists());
    assert!(unf_b.exists());

    // The API resolves the block, then reads its envelope.
    let served = api_envelopes(&mut store, &mut producer, &[
        BlockLookup::Root(root_b),
        BlockLookup::Slot(slot),
        BlockLookup::Root([0xEE; 32]),
    ]);
    let [Some(fork), Some(head), None] = served else {
        panic!("expected two envelopes and a miss, got {served:?}");
    };
    assert_eq!((fork.0.root, fork.0.finalized, fork.0.canonical), (root_b, false, false));
    assert_eq!(fork.1, env_b);
    assert_eq!((head.0.root, head.0.canonical), (root_a, true));
    assert_eq!(head.1, env_a);

    // Replay pairs each block with its envelope: a gloas child's precheck
    // only passes once the parent's payload is verified.
    let entries = store.replay_entries();
    assert_eq!(entries.len(), 2, "both forks replayable");
    assert_eq!(
        entries.iter().filter(|e| e.envelope.as_ref() == Some(&unf_a)).count(),
        1,
        "A paired with its unfinalized envelope"
    );
    assert_eq!(
        entries.iter().filter(|e| e.envelope.as_ref() == Some(&unf_b)).count(),
        1,
        "B paired with its own, not A's"
    );

    // Finalize at slot 42 on A: promote A's envelope, prune orphan B's.
    store.update_head(slot, root_a, PayloadResolution::Full, slot, root_a);
    assert!(store.unfinalized_envelopes.is_empty());
    serve(&mut store, |_| fork_digest, &mut producer, &mut |_| {});

    let flat_a = store
        .finalized_slot_dir(super::Payload::Envelope, slot)
        .join(format!("{slot}_envelope.ssz"));
    assert!(flat_a.exists(), "canonical envelope promoted to flat store");
    assert_eq!(std::fs::read(&flat_a).unwrap(), env_a);
    let [Some(finalized)] = api_envelopes(&mut store, &mut producer, &[BlockLookup::Slot(slot)])
    else {
        panic!("the finalized envelope is served");
    };
    assert_eq!((finalized.0.root, finalized.0.finalized), (root_a, true));
    assert_eq!(finalized.1, env_a);
    assert!(!unf_a.exists(), "promoted out of unfinalized");
    assert!(!unf_b.exists(), "orphan envelope pruned");

    let entries = store.replay_entries();
    assert_eq!(entries.len(), 1, "only the promoted block replays");
    assert_eq!(
        entries[0].envelope.as_ref(),
        Some(&flat_a),
        "paired with the promoted envelope, found by slot"
    );

    // Reload rebuilds the (now empty) unfinalized envelope index.
    let reloaded = load_gloas(store_path.clone());
    assert!(reloaded.unfinalized_envelopes.is_empty());
}

// A self-parenting block (cycle) must not hang the canonical walk.
#[test]
fn range_query_terminates_on_cycle() {
    use silver_common::{
        P2pStreamId, RpcRequest, RpcRequestInbound, StreamProtocol, TCache, TCacheProducer,
    };

    let dir = TempDir::new().unwrap();
    let store_path = dir.path().to_str().unwrap().to_owned();
    let mut store = load_fulu(store_path.clone());

    // parent_root == block_root: a self-loop in the fork tree.
    let root_x = [0xEE; 32];
    let slot = 10u64;
    let mut blocks = TCache::producer(TCacheId::NetworkIngress, 1024 * 1024);
    let mut res = blocks.reserve(8, true).unwrap();
    res.write_all(&[0u8; 8]).unwrap();
    res.flush().unwrap();
    let ssz = res.read();
    let mut consumer =
        TestReader::single(blocks.cache_ref(), "cycle_cons", TReadMode::Sliding).unwrap();
    let read = consumer.acquire(ssz);
    store.add_block(root_x, read, slot, root_x);
    store.update_head(slot, root_x, PayloadResolution::Full, 0, [0u8; 32]);

    // Drain the staged write so the acquired read is released while its
    // consumer is still alive (`read` is parked in the write queue).
    drain(&mut store).unwrap();

    // A range spanning the self-loop slot must return rather than spin.
    let mut range = [0u8; 24];
    range[0..8].copy_from_slice(&5u64.to_le_bytes()); // start_slot
    range[8..16].copy_from_slice(&10u64.to_le_bytes()); // count
    range[16..24].copy_from_slice(&1u64.to_le_bytes()); // step
    let sid = P2pStreamId::new(
        PeerConnectionId::new(1, 0),
        1,
        StreamProtocol::BeaconBlocksByRange,
        false,
    );
    let req_producer = TCache::producer(TCacheId::NetworkProcessing, 1024 * 1024);
    let mut req_consumer = silver_common::test_util::reader::<routes::Backfill>(
        req_producer.cache_ref(),
        "cycle_req_cons",
        TReadMode::Sliding,
    )
    .unwrap();
    store.rpc_request(&mut req_consumer, RpcRequestInbound {
        stream_id: sid,
        request: RpcRequest::BlocksByRange(range),
    });
    // Reaching here proves the walk terminated.
    assert!(!store.query_queue.is_empty());
}

#[test]
fn envelope_range_request_served_empty() {
    use silver_common::{
        P2pSend, P2pStreamId, RpcOutbound, RpcRequest, RpcRequestInbound, RpcResponse,
        RpcResponseOutbound, StreamProtocol, TCache, TCacheProducer,
        ssz_view::EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE_REQ_SIZE,
    };

    let dir = TempDir::new().unwrap();
    let store_path = dir.path().to_str().unwrap().to_owned();
    let mut store = load_fulu(store_path.clone());

    // We don't persist envelopes, but an inbound range request must still get
    // a clean empty response (`Complete` only), never a hung stream.
    let req_producer = TCache::producer(TCacheId::NetworkProcessing, 1024 * 1024);
    let mut req_consumer = silver_common::test_util::reader::<routes::Backfill>(
        req_producer.cache_ref(),
        "env_req_cons",
        TReadMode::Sliding,
    )
    .unwrap();
    let sid = P2pStreamId::new(
        PeerConnectionId::new(9, 0),
        1,
        StreamProtocol::ExecutionPayloadEnvelopesByRange,
        false,
    );
    let mut req = [0u8; EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE_REQ_SIZE];
    req[0..8].copy_from_slice(&10u64.to_le_bytes());
    req[8..16].copy_from_slice(&5u64.to_le_bytes());
    store.rpc_request(&mut req_consumer, RpcRequestInbound {
        stream_id: sid,
        request: RpcRequest::ExecutionPayloadEnvelopesByRange(req),
    });

    let fork_digest = [1, 2, 3, 4];
    let mut producer = TCache::producer(TCacheId::StorageDelivery, 1024 * 1024);
    let responses = serve_peers(&mut store, |_| fork_digest, &mut producer);

    assert_eq!(responses.len(), 1, "empty envelope response is just Complete");
    assert!(matches!(
        &responses[0],
        P2pSend::Rpc(RpcOutbound::Response(RpcResponseOutbound {
            response: RpcResponse::Complete,
            ..
        }))
    ));
}

/// A finalized range with no envelope at its middle slot (a skipped slot or an
/// EMPTY payload) still serves the envelopes on both sides of the hole.
#[test]
fn envelope_range_request_serves_past_a_hole() {
    use silver_common::{
        P2pSend, P2pStreamId, RpcOutbound, RpcRequest, RpcRequestInbound, RpcResponse,
        RpcResponseOutbound, StreamProtocol, TCache, TCacheProducer,
        ssz_view::EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE_REQ_SIZE,
    };

    let dir = TempDir::new().unwrap();
    let store_path = dir.path().to_str().unwrap().to_owned();
    let mut store = load_gloas(store_path.clone());
    store.head.finalized_slot = 20;
    for slot in [10, 12] {
        let path = envelope_path(&store_path, slot);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, [slot as u8; 64]).unwrap();
    }

    let req_producer = TCache::producer(TCacheId::NetworkProcessing, 1024 * 1024);
    let mut req_consumer = silver_common::test_util::reader::<routes::Backfill>(
        req_producer.cache_ref(),
        "env_req_cons",
        TReadMode::Sliding,
    )
    .unwrap();
    let sid = P2pStreamId::new(
        PeerConnectionId::new(9, 0),
        1,
        StreamProtocol::ExecutionPayloadEnvelopesByRange,
        false,
    );
    let mut req = [0u8; EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE_REQ_SIZE];
    req[0..8].copy_from_slice(&10u64.to_le_bytes());
    req[8..16].copy_from_slice(&3u64.to_le_bytes());
    store.rpc_request(&mut req_consumer, RpcRequestInbound {
        stream_id: sid,
        request: RpcRequest::ExecutionPayloadEnvelopesByRange(req),
    });

    let mut producer = TCache::producer(TCacheId::StorageDelivery, 1024 * 1024);
    let mut responses = vec![];
    serve(&mut store, |_| [1, 2, 3, 4], &mut producer, &mut |s| {
        if let IoEvent::P2pSend(P2pSend::Rpc(RpcOutbound::Response(RpcResponseOutbound {
            response,
            ..
        }))) = s
        {
            responses.push(response);
        }
    });

    assert_eq!(responses.len(), 3, "two envelopes then Complete: {responses:?}");
    assert!(matches!(responses[0], RpcResponse::ExecutionPayloadEnvelope { .. }));
    assert!(matches!(responses[1], RpcResponse::ExecutionPayloadEnvelope { .. }));
    assert!(matches!(responses[2], RpcResponse::Complete));
}

#[test]
fn column_fork_persist_serve_promote() {
    use silver_common::{
        P2pSend, P2pStreamId, RpcOutbound, RpcRequest, RpcRequestInbound, RpcResponse,
        RpcResponseOutbound, StreamProtocol, TCache, TCacheProducer, ssz_view::DC_BY_RANGE_REQ_MAX,
    };

    let dir = TempDir::new().unwrap();
    let store_path = dir.path().to_str().unwrap().to_owned();
    let mut store = load_fulu(store_path.clone());
    let ucol_dir = store.unfinalized_dir(super::Payload::Column);
    let flat_dir = store.finalized_slot_dir(super::Payload::Column, 42);

    let parent_root = [0xCC; 32];
    let root_a = [0xAA; 32];
    let root_b = [0xBB; 32];
    let slot = 42u64;
    let a3 = [0xA3u8; 64];
    let a7 = [0xA7u8; 64];
    let b3 = [0xB3u8; 64];

    // Stage block + column payloads in a tcache.
    let mut tc = TCache::producer(TCacheId::NetworkIngress, 1 << 20);
    let mut stage = |bytes: &[u8]| {
        let mut r = tc.reserve(bytes.len(), true).unwrap();
        r.write_all(bytes).unwrap();
        r.flush().unwrap();
        r.read()
    };
    let ssz_ba = stage(&[0xA0u8; 100]);
    let ssz_bb = stage(&[0xB0u8; 100]);
    let ssz_a3 = stage(&a3);
    let ssz_a7 = stage(&a7);
    let ssz_b3 = stage(&b3);

    let mut consumer =
        TestReader::single(tc.cache_ref(), "colfork_cons", TReadMode::Sliding).unwrap();
    store.add_block(root_a, consumer.acquire(ssz_ba), slot, parent_root);
    store.add_block(root_b, consumer.acquire(ssz_bb), slot, parent_root);
    store.add_data_column(root_a, 3, consumer.acquire(ssz_a3), slot, false);
    store.add_data_column(root_a, 7, consumer.acquire(ssz_a7), slot, false);
    store.add_data_column(root_b, 3, consumer.acquire(ssz_b3), slot, false);
    assert!(store.unfinalized_columns.contains(&root_a));
    assert!(store.unfinalized_columns.contains(&root_b));

    store.update_head(slot, root_a, PayloadResolution::Full, 0, [0u8; 32]);

    let fork_digest = [9, 9, 9, 9];
    let mut producer = TCache::producer(TCacheId::StorageDelivery, 1 << 20);
    serve(&mut store, |_| fork_digest, &mut producer, &mut |_| {});
    assert!(ucol_dir.join(super::io::unfinalized_column_name(slot, &root_a, 3)).exists());
    assert!(ucol_dir.join(super::io::unfinalized_column_name(slot, &root_a, 7)).exists());
    assert!(ucol_dir.join(super::io::unfinalized_column_name(slot, &root_b, 3)).exists());

    let mut read_consumer = silver_common::test_util::reader::<routes::Network>(
        producer.cache_ref(),
        "test",
        TReadMode::Sliding,
    )
    .unwrap();
    let mut assert_col = |resp: &P2pSend, expected: &[u8]| {
        let P2pSend::Rpc(RpcOutbound::Response(RpcResponseOutbound {
            response: RpcResponse::DataColumnSidecar { ssz, .. },
            ..
        })) = resp
        else {
            panic!("expected DataColumnSidecar response, got {resp:?}");
        };
        let acquired = read_consumer.acquire(*ssz);
        let (buf, _) = acquired.buffer().unwrap();
        assert_eq!(buf, expected);
    };

    // DataColumnsByRange [42,43) for columns {3,7}: SSZ container is
    // start_slot | count | offset(=20) | column list (u64 LE each).
    let mut range = [0u8; DC_BY_RANGE_REQ_MAX];
    range[0..8].copy_from_slice(&slot.to_le_bytes());
    range[8..16].copy_from_slice(&1u64.to_le_bytes());
    range[16..20].copy_from_slice(&20u32.to_le_bytes());
    range[20..28].copy_from_slice(&3u64.to_le_bytes());
    range[28..36].copy_from_slice(&7u64.to_le_bytes());
    let sid = P2pStreamId::new(
        PeerConnectionId::new(1, 0),
        1,
        StreamProtocol::DataColumnSidecarsByRange,
        false,
    );

    let mut req_producer = TCache::producer(TCacheId::NetworkProcessing, 1 << 20);
    let mut req_consumer = silver_common::test_util::reader::<routes::Backfill>(
        req_producer.cache_ref(),
        "colfork_req_cons",
        TReadMode::Sliding,
    )
    .unwrap();
    store.rpc_request(&mut req_consumer, RpcRequestInbound {
        stream_id: sid,
        request: RpcRequest::DataColumnsByRange { ssz: range, len: 36 },
    });
    let responses = serve_peers(&mut store, |_| fork_digest, &mut producer);
    assert_eq!(responses.len(), 3); // canonical A columns 3 + 7, then Complete
    assert_col(&responses[0], &a3);
    assert_col(&responses[1], &a7);

    // DataColumnsByRoot spanning both roots in one request: A's column 7
    // and non-canonical B's column 3. Wire format is
    // List[DataColumnsByRootIdentifier]: outer offset table (u32 LE per
    // element), then per element root | inner offset(=36) | column list.
    let mut byroot = Vec::new();
    byroot.extend_from_slice(&8u32.to_le_bytes()); // element 0 at 8
    byroot.extend_from_slice(&52u32.to_le_bytes()); // element 1 at 8 + 44
    for (root, column) in [(&root_a, 7u64), (&root_b, 3u64)] {
        byroot.extend_from_slice(root);
        byroot.extend_from_slice(&36u32.to_le_bytes());
        byroot.extend_from_slice(&column.to_le_bytes());
    }
    let mut br_res = req_producer.reserve(byroot.len(), true).unwrap();
    br_res.write_all(&byroot).unwrap();
    br_res.flush().unwrap();
    let byroot_ssz = br_res.read();
    store.rpc_request(&mut req_consumer, RpcRequestInbound {
        stream_id: sid,
        request: RpcRequest::DataColumnsByRoot(typed::Read::produced(byroot_ssz)),
    });
    let br = serve_peers(&mut store, |_| fork_digest, &mut producer);
    assert_eq!(br.len(), 3); // A column 7, B column 3, Complete
    assert_col(&br[0], &a7);
    assert_col(&br[1], &b3);

    // A bare identifier (no outer offset table — the pre-fix encoding) is
    // rejected: no units resolve, the peer still gets an immediate bare
    // Complete rather than a hung stream.
    let mut bare = [0u8; 44];
    bare[0..32].copy_from_slice(&root_b);
    bare[32..36].copy_from_slice(&36u32.to_le_bytes());
    bare[36..44].copy_from_slice(&3u64.to_le_bytes());
    let mut bare_res = req_producer.reserve(44, true).unwrap();
    bare_res.write_all(&bare).unwrap();
    bare_res.flush().unwrap();
    let bare_ssz = bare_res.read();
    store.rpc_request(&mut req_consumer, RpcRequestInbound {
        stream_id: sid,
        request: RpcRequest::DataColumnsByRoot(typed::Read::produced(bare_ssz)),
    });
    let rejected = serve_peers(&mut store, |_| fork_digest, &mut producer);
    assert_eq!(rejected.len(), 1, "malformed by-root request answers a bare Complete");
    assert!(matches!(
        &rejected[0],
        P2pSend::Rpc(RpcOutbound::Response(RpcResponseOutbound {
            response: RpcResponse::Complete,
            ..
        }))
    ));

    // Finalize on A at slot 42: promote A's columns, prune B's.
    store.update_head(slot, root_a, PayloadResolution::Full, slot, root_a);
    assert!(store.unfinalized_columns.is_empty());

    serve(&mut store, |_| fork_digest, &mut producer, &mut |_| {});
    assert!(flat_dir.join(format!("{slot}_3.ssz")).exists());
    assert!(flat_dir.join(format!("{slot}_7.ssz")).exists());
    assert!(!ucol_dir.join(super::io::unfinalized_column_name(slot, &root_a, 3)).exists());
    assert!(!ucol_dir.join(super::io::unfinalized_column_name(slot, &root_b, 3)).exists());

    // Range still serves A's columns, now from the flat finalized store.
    store.rpc_request(&mut req_consumer, RpcRequestInbound {
        stream_id: sid,
        request: RpcRequest::DataColumnsByRange { ssz: range, len: 36 },
    });
    let after = serve_peers(&mut store, |_| fork_digest, &mut producer);
    assert_eq!(after.len(), 3);
    assert_col(&after[0], &a3);
    assert_col(&after[1], &a7);

    // Reload: finalized index persisted, unfinalized column index empty.
    let reloaded = load_fulu(store_path.clone());
    assert!(reloaded.unfinalized_columns.is_empty());
    assert_eq!(reloaded.finalized.slot_of(&root_a), Some(slot));
}

#[test]
fn backfill_block_persists_its_index_record() {
    let temp = TempDir::new().unwrap();
    let store_path = temp.path().to_str().unwrap().to_owned();
    let mut store = load_fulu(store_path.clone());

    let slot = 64u64;
    let block = bare_block(slot, [0x42; 32]);
    let block_root = block_root_fulu(&block);
    let mut staged = stage("backfill_index", &block, 1);

    // Nothing held yet, so the finalized root is what the block must be.
    store.head.finalized_slot = slot;
    store.head.finalized_root = block_root;
    store.backfill_block(staged.consumer.acquire(staged.reads[0]));
    drain(&mut store).unwrap();

    assert_eq!(store.finalized.slot_of(&block_root), Some(slot));
    assert!(
        store
            .finalized_slot_dir(super::Payload::Block, slot)
            .join(format!("{slot}_block.ssz"))
            .exists()
    );

    let reloaded = load_fulu(store_path.clone());
    assert_eq!(reloaded.finalized.slot_of(&block_root), Some(slot));

    let dir = store.finalized_slot_dir(super::Payload::Block, slot);
    assert_eq!(index_records(&dir), vec![super::block_index::Record { block_root, slot }]);
}

#[test]
fn column_already_on_disk_is_not_written_again() {
    let dir = TempDir::new().unwrap();
    let store_path = dir.path().to_str().unwrap().to_owned();
    let mut store = load_fulu(store_path.clone());

    let (slot, block_root) = (9u64, [3u8; 32]);
    let mut staged = stage("dedupe_data", &[0xC1u8; 64], 2);

    store.add_data_column(block_root, 3, staged.consumer.acquire(staged.reads[0]), slot, false);
    assert_eq!(store.write_queue.len(), 1, "the first copy is written");

    store.add_data_column(block_root, 3, staged.consumer.acquire(staged.reads[1]), slot, false);
    assert_eq!(store.write_queue.len(), 1, "the second is already on disk");

    drain(&mut store).unwrap();
}

/// A failing write is dropped, not retried. The coverage and the report
/// must therefore trail the disk: a block that never landed is neither
/// held nor announced, or the engine would stop asking for a hole.
#[test]
fn failed_write_is_neither_held_nor_reported() {
    use silver_common::TCache;

    let store_path = format!("/tmp/test_store_failed_write_{}", rand::random::<u32>());
    let _ = std::fs::remove_dir_all(&store_path);
    let mut store = load_fulu(store_path.clone());

    let slot = 40u64;
    let block = bare_block(slot, [0x42; 32]);
    let block_root = block_root_fulu(&block);
    let mut staged = stage("failed_write", &block, 1);

    // A file where the slot directory must go makes `create_dir_all` fail.
    let dir = store.finalized_slot_dir(super::Payload::Block, slot);
    std::fs::create_dir_all(dir.parent().unwrap()).unwrap();
    std::fs::write(&dir, b"in the way").unwrap();
    let facts = super::BlockFacts::of(&block, &store.spec).unwrap();
    let needs = super::backfill::Needs { columns: false, envelope: false };
    store.write_queue.push_back(super::PendingWrite::BackfillBlock {
        block: super::Block::new(facts, needs, slot, block_root),
        ssz: staged.consumer.acquire(staged.reads[0]),
    });

    let mut reported = Vec::new();
    let result = store.file_io(
        |_| [0u8; 4],
        &mut TCache::producer(TCacheId::StorageDelivery, 1 << 16),
        &mut |io| {
            if let IoEvent::Need(need) = io {
                reported.push(need)
            }
        },
    );

    assert!(result.is_err(), "the write fails");
    let retried = store
        .write_queue
        .queue
        .iter()
        .any(|write| matches!(write, super::PendingWrite::BackfillBlock { .. }));
    assert!(!retried, "and is dropped rather than retried");
    assert!(!store.finalized.coverage().is_complete(slot), "so the coverage does not hold it");
    assert!(
        !reported.iter().any(|n| matches!(n, SyncNeed::Persisted { .. })),
        "and nothing announces it"
    );
    let _ = std::fs::remove_dir_all(&store_path);
}

/// Beacon state announces an envelope again every time it is handed one it
/// already verified — that is how window coverage comes back after it was
/// dropped. Only this store knows whether the bytes got down, so only this
/// store can drop the second copy.
#[test]
fn envelope_already_on_disk_is_not_written_again() {
    let dir = TempDir::new().unwrap();
    let store_path = dir.path().to_str().unwrap().to_owned();
    let mut store = load_gloas(store_path.clone());

    let (slot, block_root, parent_root) = (9u64, [3u8; 32], [0u8; 32]);
    let mut block = stage("env_dedupe_block", &[0xB0u8; 100], 1);
    let mut envelope = stage("env_dedupe_env", &[0xE1u8; 200], 2);

    store.add_block(block_root, block.consumer.acquire(block.reads[0]), slot, parent_root);
    assert_eq!(store.write_queue.len(), 1, "the block it belongs to");

    assert!(store.is_envelope_owed(&block_root, slot), "nothing on disk for it yet");
    store.add_envelope(block_root, envelope.consumer.acquire(envelope.reads[0]));
    assert_eq!(store.write_queue.len(), 2, "the first copy is written");

    assert!(!store.is_envelope_owed(&block_root, slot), "and now it is not missing");
    store.add_envelope(block_root, envelope.consumer.acquire(envelope.reads[1]));
    assert_eq!(store.write_queue.len(), 2, "the second is already on disk");

    drain(&mut store).unwrap();
}

fn blob_block(slot: u64, parent_root: [u8; 32]) -> Vec<u8> {
    SynthBlock::fulu(slot, &[0u8; 48]).parent_root(parent_root).into_bytes()
}

fn following(store: &mut super::Store, finalized_slot: u64, finalized_root: [u8; 32]) {
    store.head.root = [1u8; 32];
    store.head.finalized_slot = finalized_slot;
    store.head.finalized_root = finalized_root;
    store.sync_update(SyncUpdate::Following);
}

fn prefills(store: &mut super::Store) -> Vec<Prefill> {
    drain_publishing(store).1
}

fn bit(prefill: &Prefill, field: u32, slot: u64) -> bool {
    field & (1u32 << (slot - prefill.start)) != 0
}

/// No operations, no blobs, no bid, so no envelope.
fn bare_block(slot: u64, parent_root: [u8; 32]) -> Vec<u8> {
    SynthBlock::fulu(slot, &[]).parent_root(parent_root).into_bytes()
}

/// The bug this rework set out to close: a block finalizes without its
/// envelope.
#[test]
fn promoted_block_missing_its_envelope_becomes_backfill_work() {
    let store_path = format!("/tmp/test_store_promote_hole_{}", rand::random::<u32>());
    let _ = std::fs::remove_dir_all(&store_path);
    let mut store = load_gloas(store_path.clone());

    let slot = 42u64;
    let block = bare_block(slot, [0x31; 32]);
    let root = block_root(&block, BodyFork::Gloas);
    let mut staged = stage("promote_hole", &block, 1);

    store.sync_update(SyncUpdate::Following);
    store.add_block(root, staged.consumer.acquire(staged.reads[0]), slot, [0x31; 32]);
    // Finality reaches the block; its envelope never arrived.
    store.update_head(slot, root, PayloadResolution::Full, slot, root);

    let prefill = prefills(&mut store).pop().expect("the promoted slot is missing");
    assert_eq!(prefill.start + 31, slot, "the window ends at it");
    assert!(bit(&prefill, prefill.have_block, slot), "the block is held");
    assert!(!bit(&prefill, prefill.envelopes, slot), "its envelope is the hole");

    let _ = std::fs::remove_dir_all(&store_path);
}

#[test]
fn failed_finalized_promote_leaves_its_slot_unknown() {
    let store_path = format!("/tmp/test_store_failed_top_{}", rand::random::<u32>());
    let _ = std::fs::remove_dir_all(&store_path);
    let mut store = load_fulu(store_path.clone());

    // One block per group directory, so one directory can be blocked.
    let bottom = bare_block(200, [0x31; 32]);
    let root_bottom = block_root_fulu(&bottom);
    let middle = bare_block(300, root_bottom);
    let root_middle = block_root_fulu(&middle);
    let top = bare_block(400, root_middle);
    let root_top = block_root_fulu(&top);
    let mut staged_bottom = stage("failed_top_bottom", &bottom, 1);
    let mut staged_middle = stage("failed_top_middle", &middle, 1);
    let mut staged_top = stage("failed_top_top", &top, 2);

    let dir = store.finalized_slot_dir(super::Payload::Block, 400);
    std::fs::create_dir_all(dir.parent().unwrap()).unwrap();
    std::fs::write(&dir, b"in the way").unwrap();
    store.sync_update(SyncUpdate::Following);
    store.add_block(
        root_bottom,
        staged_bottom.consumer.acquire(staged_bottom.reads[0]),
        200,
        [0x31; 32],
    );
    store.add_block(
        root_middle,
        staged_middle.consumer.acquire(staged_middle.reads[0]),
        300,
        root_bottom,
    );
    store.add_block(root_top, staged_top.consumer.acquire(staged_top.reads[0]), 400, root_middle);
    store.update_head(400, root_top, PayloadResolution::Full, 400, root_top);
    let (outcome, mut published) = drain_publishing(&mut store);
    assert!(outcome.is_err(), "the finalized block's promote fails");
    assert_eq!(store.finalized.slot_of(&root_top), Some(400), "yet the root stays indexed");
    std::fs::remove_file(&dir).unwrap();
    published.extend(prefills(&mut store));

    assert!(!store.finalized.holds(400));
    assert_eq!(store.finalized.coverage().wanted_parent(400), None, "the chain stops short");
    let prefill = published.pop().expect("the top is asked for");
    assert_eq!(prefill.start + 31, 400, "the window ends at finality");
    assert!(!bit(&prefill, prefill.known_empty, 400), "400 is not proven empty");
    assert!(!bit(&prefill, prefill.have_block, 400));
    for held in [200, 300] {
        assert!(store.finalized.holds(held), "slot {held} landed");
    }

    store.backfill_block(staged_top.consumer.acquire(staged_top.reads[1]));
    let prefill = prefills(&mut store).pop().expect("the history below");
    assert!(store.finalized.holds(400), "served again and written");
    assert_eq!(prefill.start + 31, 199, "one chain, 200 to 400, wanting below it");
    assert_eq!(store.finalized.coverage().wanted_parent(400), Some([0x31; 32]));
    let _ = std::fs::remove_dir_all(&store_path);
}

#[test]
fn wanted_parent_below_the_window_is_written() {
    let parent = bare_block(300, [0x31; 32]);
    let root_parent = block_root_fulu(&parent);
    let top = bare_block(400, root_parent);
    let root_top = block_root_fulu(&top);
    // Before the store: its in-flight writes point into the staged reads.
    let mut staged_parent = stage("wanted_parent", &parent, 1);
    let mut staged_top = stage("wanted_top", &top, 1);
    let dir = TempDir::new().unwrap();
    let mut store = load_fulu(dir.path().to_str().unwrap().to_owned());

    store.sync_update(SyncUpdate::Following);
    store.add_block(root_top, staged_top.consumer.acquire(staged_top.reads[0]), 400, root_parent);
    store.update_head(400, root_top, PayloadResolution::Full, 400, root_top);
    let prefill = first_prefill(&mut store);
    assert_eq!(prefill.start + 31, 399, "the range right below the chain");
    assert_eq!(prefill.wanted_parent, root_parent, "and the root it wants, far below");

    store.backfill_block(staged_parent.consumer.acquire(staged_parent.reads[0]));
    let prefill = first_prefill(&mut store);
    assert!(store.finalized.holds(300), "taken by root though outside the range");
    assert_eq!(prefill.start + 31, 299, "the chain now reaches 300");
    assert_eq!(prefill.wanted_parent, [0x31; 32]);
}

/// Bytes staged twice, for a block that is handed to the store twice.
struct Staged {
    reads: Vec<silver_common::TCacheRead>,
    consumer: silver_common::test_util::TestReader,
}

fn stage(name: &'static str, block: &[u8], copies: usize) -> Staged {
    use silver_common::{TCache, TCacheId, TCacheProducer};
    let mut tc = TCache::producer(TCacheId::ControlProcessing, 1 << 20);
    let reads = (0..copies)
        .map(|_| {
            let mut res = tc.reserve(block.len(), true).unwrap();
            res.write_all(block).unwrap();
            res.flush().unwrap();
            res.read()
        })
        .collect();
    let consumer = TestReader::single(tc.cache_ref(), name, TReadMode::Sliding).unwrap();
    Staged { reads, consumer }
}

fn drain(store: &mut super::Store) -> Result<(), std::io::Error> {
    drain_publishing(store).0
}

/// `file_io` until every queued write is down: the first failure, and the
/// prefills published meanwhile.
fn drain_publishing(store: &mut super::Store) -> (Result<(), std::io::Error>, Vec<Prefill>) {
    use silver_common::TCache;
    let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 16);
    let (mut outcome, mut published) = (Ok(()), Vec::new());
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        outcome = outcome.and(
            store
                .file_io(|_| [0u8; 4], &mut producer, &mut |io| {
                    if let IoEvent::Need(SyncNeed::BackfillPrefill(prefill)) = io {
                        published.push(prefill)
                    }
                })
                .map(drop),
        );
        if settled(store) {
            return (outcome, published);
        }
        assert!(Instant::now() < deadline, "writes did not settle");
    }
}

fn settled(store: &super::Store) -> bool {
    store.write_queue.is_empty() &&
        store.writer.in_flight() == 0 &&
        store.query_queue.is_empty() &&
        store.reader.in_flight() == 0
}

/// `serve`, collecting what goes out to peers.
fn serve_peers(
    store: &mut super::Store,
    fork_digest_at: impl Fn(u64) -> [u8; 4],
    producer: &mut silver_common::TProducer,
) -> Vec<silver_common::P2pSend> {
    let mut sent = Vec::new();
    serve(store, fork_digest_at, producer, &mut |io| {
        if let IoEvent::P2pSend(send) = io {
            sent.push(send);
        }
    });
    sent
}

/// `file_io` until every queued query is answered and write is down: both
/// complete over several turns.
fn serve(
    store: &mut super::Store,
    fork_digest_at: impl Fn(u64) -> [u8; 4],
    producer: &mut silver_common::TProducer,
    emit: &mut impl FnMut(IoEvent),
) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        store.file_io(&fork_digest_at, producer, emit).unwrap();
        if settled(store) {
            return;
        }
        assert!(Instant::now() < deadline, "queries were not answered");
    }
}

/// Two finalities queue before the first promotion drains. The span
/// the first opens must reach only the finality it was queued under, or
/// the second promotion lands inside it and its needs are never recorded.
#[test]
fn promotion_draining_under_a_later_finality_keeps_its_needs() {
    let store_path = format!("/tmp/test_store_promote_race_{}", rand::random::<u32>());
    let _ = std::fs::remove_dir_all(&store_path);
    let mut store = load_gloas(store_path.clone());

    let first = bare_block(40, [0x31; 32]);
    let root_first = block_root(&first, BodyFork::Gloas);
    let second = bare_block(44, root_first);
    let root_second = block_root(&second, BodyFork::Gloas);
    let mut staged_first = stage("promote_race_first", &first, 1);
    let mut staged_second = stage("promote_race_second", &second, 1);

    let ssz_first = staged_first.consumer.acquire(staged_first.reads[0]);
    let ssz_second = staged_second.consumer.acquire(staged_second.reads[0]);
    store.add_block(root_first, ssz_first, 40, [0x31; 32]);
    store.add_block(root_second, ssz_second, 44, root_first);
    store.update_head(40, root_first, PayloadResolution::Full, 40, root_first);
    store.update_head(44, root_second, PayloadResolution::Full, 44, root_second);
    while !store.write_queue.is_empty() {
        drain(&mut store).unwrap();
    }

    assert_eq!(
        store.finalized.coverage().wanted_parent(44),
        Some([0x31; 32]),
        "one chain, 40 through 44, wanting what 40 wants"
    );
    for slot in [40, 44] {
        assert!(
            store.finalized.coverage().envelope_missing(slot),
            "slot {slot} still needs its envelope"
        );
    }
    let _ = std::fs::remove_dir_all(&store_path);
}

/// A column landing for a finalized slot says nothing about a block file, so
/// it must not index its root.
#[test]
fn finalized_column_does_not_index_its_block() {
    let store_path = format!("/tmp/test_store_column_no_index_{}", rand::random::<u32>());
    let _ = std::fs::remove_dir_all(&store_path);
    let mut store = load_fulu(store_path.clone());
    let staged = stage("column_no_index", b"col", 1);
    let mut consumer = staged.consumer;

    store.head.finalized_slot = 64;
    store.add_data_column([0x51; 32], 3, consumer.acquire(staged.reads[0]), 40, true);
    drain(&mut store).unwrap();

    assert!(!store.finalized.contains(&[0x51; 32]));
    assert!(!store.finalized.holds(40));
    assert!(
        store.finalized_slot_dir(super::Payload::Column, 40).join("40_3.ssz").exists(),
        "the column itself is written"
    );
    let _ = std::fs::remove_dir_all(&store_path);
}

#[test]
fn retention_keeps_the_group_holding_the_floor_and_nothing_below() {
    let group = super::SLOTS_PER_DIR;
    assert_eq!(super::first_retained_slot(0), 0);
    assert_eq!(super::first_retained_slot(group - 1), 0);
    assert_eq!(
        super::first_retained_slot(group),
        group,
        "a floor on the boundary starts its group"
    );
    assert_eq!(super::first_retained_slot(7 * group + 104), 7 * group);
}

/// Groups below the floor go with every file in them; the group holding the
/// floor stays.
#[test]
fn truncation_removes_whole_groups_below_the_floor() {
    let dir = TempDir::new().unwrap();
    let store_path = dir.path().to_str().unwrap().to_owned();
    let mut store = load_fulu(store_path.clone());
    let group = super::SLOTS_PER_DIR;
    for slot in [0, 1, group - 1, group, 2 * group] {
        for column in 0..3 {
            place_column(&store_path, slot, column);
        }
    }

    store.write_queue.push_back(super::PendingWrite::TruncateHistory {
        payload: super::Payload::Column,
        finalized_slot: COLUMN_SLOTS_RETAINED + group + 5,
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    drain(&mut store).unwrap();
    while !store.remover.is_idle() {
        assert!(Instant::now() < deadline, "truncation did not finish");
        drain(&mut store).unwrap();
    }

    let group_dir = |slot| super::slot_dir(&store_path, super::Payload::Column, slot);
    assert!(!group_dir(0).exists());
    for slot in [group, 2 * group] {
        assert!(column_path(&store_path, slot, 2).exists(), "slot {slot} is retained");
    }
}

/// Written once the queue has drained, not once per turn while it drains.
#[test]
fn coverage_is_persisted_once_the_writes_settle() {
    let store_path = format!("/tmp/test_store_persist_settled_{}", rand::random::<u32>());
    let _ = std::fs::remove_dir_all(&store_path);
    let mut store = load_fulu(store_path.clone());
    let file = std::path::Path::new(&store_path).join("coverage.bin");

    let block = bare_block(40, [0x31; 32]);
    let root = block_root_fulu(&block);
    let mut staged = stage("persist_settled", &block, 1);
    following(&mut store, 40, root);
    store.backfill_block(staged.consumer.acquire(staged.reads[0]));
    // Enough behind it that one turn cannot drain the queue.
    for _ in 0..super::io::MAX_WRITES_PER_LOOP {
        store.write_queue.push_back(super::PendingWrite::TruncateHistory {
            payload: super::Payload::Block,
            finalized_slot: 0,
        });
    }

    let mut producer = silver_common::TCache::producer(TCacheId::NetworkIngress, 1 << 16);
    let deadline = Instant::now() + Duration::from_secs(5);
    while !settled(&store) {
        assert!(store.write_queue.is_empty() || !file.exists(), "not while the queue drains");
        store.file_io(|_| [0u8; 4], &mut producer, &mut |_| {}).unwrap();
        assert!(Instant::now() < deadline, "writes did not settle");
    }
    assert!(store.finalized.holds(40), "the block landed");
    assert!(file.exists(), "drained, and written");

    let _ = std::fs::remove_dir_all(&store_path);
}

/// The staged file replaces the live one only once it is fully written.
#[test]
fn failed_coverage_write_keeps_the_live_file() {
    let block = bare_block(40, [0x31; 32]);
    let root = block_root_fulu(&block);
    // Before the store: its in-flight writes point into the staged reads.
    let mut staged = stage("coverage_failed", &block, 1);
    let dir = TempDir::new().unwrap();
    let store_path = dir.path().to_str().unwrap().to_owned();
    let mut store = load_fulu(store_path.clone());
    let (live, staged_path) = super::coverage::codec::files(&store_path);
    std::fs::write(&live, b"good").unwrap();
    // Opens, then fails every write with `ENOSPC`.
    std::os::unix::fs::symlink("/dev/full", &staged_path).unwrap();
    following(&mut store, 40, root);
    store.backfill_block(staged.consumer.acquire(staged.reads[0]));

    let mut producer = silver_common::TCache::producer(TCacheId::NetworkIngress, 1 << 16);
    let deadline = Instant::now() + Duration::from_secs(5);
    while store.file_io(|_| [0u8; 4], &mut producer, &mut |_| {}).is_ok() {
        assert!(Instant::now() < deadline, "the staged write did not fail");
    }
    assert!(!live.is_symlink(), "the failed staged file was not renamed in");
    assert_eq!(std::fs::read(&live).unwrap(), b"good", "the live file is untouched");
    for _ in 0..100 {
        store.file_io(|_| [0u8; 4], &mut producer, &mut |_| {}).unwrap();
    }
    assert!(store.write_queue.is_empty(), "a failed write is not retried at once");

    std::fs::remove_file(&staged_path).unwrap();
    store.coverage_retry_at = Some(Instant::now());
    drain(&mut store).unwrap();
    assert_ne!(std::fs::read(&live).unwrap(), b"good", "a later write replaces it");
}

/// A create truncates its file, so it waits for a read open on that file.
#[test]
fn write_waits_for_a_read_of_its_file() {
    let (slot, column) = (40, 3);
    // Before the store: its in-flight writes point into the staged reads.
    let mut staged = stage("read_race", &bare_block(slot, [0; 32]), 1);
    let dir = TempDir::new().unwrap();
    let store_path = dir.path().to_str().unwrap().to_owned();
    let mut store = load_fulu(store_path.clone());
    let path = column_path(&store_path, slot, column);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, b"old").unwrap();

    let source = super::RequestSource::Api { request_id: 0, root: [0; 32], canonical: true };
    let query = super::PendingQuery::new(source, std::collections::VecDeque::new());
    store.reader.start(
        path.clone(),
        (query, super::QueryUnit::Column { slot, column, check_block_on_miss: false }),
    );
    store.write_queue.push_back(super::PendingWrite::Column {
        slot,
        column,
        custody_set_complete: false,
        ssz: staged.consumer.acquire(staged.reads[0]),
    });

    // Writes start before reads finish within a turn.
    let mut producer = silver_common::TCache::producer(TCacheId::NetworkIngress, 1 << 16);
    store.file_io(|_| [0u8; 4], &mut producer, &mut |_| {}).unwrap();
    assert_eq!(store.write_queue.len(), 1, "the write waits for the read");
    assert_eq!(store.writer.in_flight(), 0);

    drain(&mut store).unwrap();
    assert_ne!(std::fs::read(&path).unwrap(), b"old", "and lands once it is done");
}

/// The index gives the blocks, one header read per gap says whether it is
/// empty, and the first read of a group settles what an absent column set
/// means.
#[test]
fn store_without_coverage_is_rebuilt_from_its_files() {
    let store_path = format!("/tmp/test_store_rebuild_{}", rand::random::<u32>());
    let _ = std::fs::remove_dir_all(&store_path);
    let custody = 0b11u128;

    // 960 ← 961 ← 963 is one chain; 966 hangs off a block we never got.
    let bare_960 = bare_block(960, [0x31; 32]);
    let root_960 = block_root_fulu(&bare_960);
    let blob_961 = blob_block(961, root_960);
    let root_961 = block_root_fulu(&blob_961);
    let bare_963 = bare_block(963, root_961);
    let root_963 = block_root_fulu(&bare_963);
    let bare_966 = bare_block(966, [0x77; 32]);
    let root_966 = block_root_fulu(&bare_966);
    {
        let store = load_fulu(store_path.clone());
        for (slot, block, root) in [
            (960, &bare_960, root_960),
            (961, &blob_961, root_961),
            (963, &bare_963, root_963),
            (966, &bare_966, root_966),
        ] {
            let dir = store.finalized_slot_dir(super::Payload::Block, slot);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(format!("{slot}_block.ssz")), block).unwrap();
            super::block_index::append(&dir, super::block_index::Record { block_root: root, slot })
                .unwrap();
        }
        // 960's custody set is on disk, 961 has one column of its two, 963 none.
        let columns = store.finalized_slot_dir(super::Payload::Column, 960);
        std::fs::create_dir_all(&columns).unwrap();
        for name in ["960_0", "960_1", "961_0"] {
            std::fs::write(columns.join(format!("{name}.ssz")), b"col").unwrap();
        }
    }

    let mut store = super::Store::load(
        store_path.clone(),
        super::test_spec(u64::MAX),
        CustodyChange::from_genesis(custody),
    )
    .unwrap();
    assert_eq!(
        store.finalized.coverage().wanted_parent(966),
        Some([0x77; 32]),
        "the top chain wants 965"
    );
    following(&mut store, 966, root_966);

    let mut published = Vec::new();
    store
        .file_io(
            |_| [0u8; 4],
            &mut silver_common::TCache::producer(TCacheId::StorageDelivery, 1 << 16),
            &mut |io| {
                if let IoEvent::Need(SyncNeed::BackfillPrefill(prefill)) = io {
                    published.push(prefill)
                }
            },
        )
        .unwrap();
    assert!(published.is_empty(), "the first step reads a group, not the wire");
    assert_eq!(store.finalized.coverage().examined_below(), 896, "and marks it read");
    for _ in 0..16 {
        if !published.is_empty() {
            break;
        }
        published = prefills(&mut store);
    }
    assert_eq!(store.finalized.coverage().examined_below(), 0, "every group is read first");
    let prefill = published.pop().expect("the hole and 961 are missing");
    assert_eq!(prefill.start + 31, 965, "the window ends under the top chain");
    for held in [960, 961, 963] {
        assert!(bit(&prefill, prefill.have_block, held), "slot {held} is held");
    }
    assert!(bit(&prefill, prefill.known_empty, 962), "963 links over 962");
    for unknown in [964, 965] {
        assert!(
            !bit(&prefill, prefill.have_block, unknown) &&
                !bit(&prefill, prefill.known_empty, unknown),
            "nothing links over {unknown}, so it is asked for"
        );
    }
    assert!(bit(&prefill, prefill.columns_covered, 960), "listed on disk");
    assert!(bit(&prefill, prefill.columns_covered, 963), "no blobs, so nothing to hold");
    assert!(!bit(&prefill, prefill.columns_covered, 961), "a blob block missing a column");
    assert_eq!(store.finalized.coverage().columns_missing(961), 0b10, "only the absent one");
    assert_eq!(prefill.columns_missing, 0b10);
    assert!(
        std::path::Path::new(&store_path).join("coverage.bin").exists(),
        "and the rebuilt coverage is persisted"
    );

    let _ = std::fs::remove_dir_all(&store_path);
}

#[test]
fn cancellation_frees_admission_before_disk_completion() {
    use silver_common::{
        P2pStreamId, RpcRequest, RpcRequestInbound, StreamProtocol, TCache, TCacheProducer,
    };

    use super::{MAX_INFLIGHT_QUERIES, PendingQuery, QueryUnit, RequestSource};

    let dir = TempDir::new().unwrap();
    let mut store = load_fulu(dir.path().to_str().unwrap().to_owned());
    let old = PeerConnectionId::new(1, 0);
    let next = PeerConnectionId::new(1, 1);
    let stream = |peer| P2pStreamId::new(peer, 1, StreamProtocol::BeaconBlocksByRange, true);
    let source = RequestSource::Peer(stream(old));
    store.query_queue.push_back(PendingQuery::new(source, [QueryUnit::Block { slot: 1 }].into()));
    let mut delivery = TCache::producer(TCacheId::StorageDelivery, 1 << 16);
    store.file_io(|_| [0; 4], &mut delivery, &mut |_| {}).unwrap();
    assert_eq!(store.reader.in_flight(), 1);

    for id in 1..MAX_INFLIGHT_QUERIES {
        store.queue_block_request(id as u64, BlockLookup::Slot(42));
    }
    let input = TCache::producer(TCacheId::NetworkProcessing, 1 << 16);
    let mut reader = silver_common::test_util::reader::<routes::Backfill>(
        input.cache_ref(),
        "cancel",
        TReadMode::Sliding,
    )
    .unwrap();
    let request = |peer| RpcRequestInbound {
        stream_id: stream(peer),
        request: RpcRequest::blocks_by_range(1, 1),
    };
    store.rpc_request(&mut reader, request(old));
    assert!(store.query_queue.back().unwrap().rate_limited);
    store.cancel_peer_queries(old);
    assert_eq!(store.query_queue.len(), MAX_INFLIGHT_QUERIES - 1);
    assert_eq!(store.reader.in_flight(), 1);
    assert_eq!(store.reader.tags().count(), 0);
    store.rpc_request(&mut reader, request(next));
    assert!(!store.query_queue.back().unwrap().rate_limited);
    store.rpc_request(&mut reader, request(PeerConnectionId::new(2, 0)));
    assert!(store.query_queue.back().unwrap().rate_limited);
}

#[test]
fn cancelled_holes_never_retry_or_report_while_other_queries_finish() {
    use silver_common::{P2pSend, P2pStreamId, PeerEvent, RpcOutbound, StreamProtocol, TCache};

    use super::{PendingQuery, QueryUnit, RequestSource};

    let dir = TempDir::new().unwrap();
    let mut store = load_gloas(dir.path().to_str().unwrap().to_owned());
    let mut producer = TCache::producer(TCacheId::StorageDelivery, 1 << 16);
    let old = PeerConnectionId::new(1, 1);
    let live = PeerConnectionId::new(2, 1);
    let peer = |conn, protocol| RequestSource::Peer(P2pStreamId::new(conn, 0, protocol, true));
    let api = RequestSource::Api { request_id: 7, root: [1; 32], canonical: true };
    let column = QueryUnit::Column { slot: 1, column: 0, check_block_on_miss: true };
    let envelope = QueryUnit::Envelope { slot: 1 };
    for (source, unit) in [
        (peer(old, StreamProtocol::DataColumnSidecarsByRange), column),
        (peer(old, StreamProtocol::ExecutionPayloadEnvelopesByRange), envelope),
        (peer(live, StreamProtocol::BeaconBlocksByRange), QueryUnit::Block { slot: 1 }),
        (api, QueryUnit::Block { slot: 2 }),
    ] {
        store.query_queue.push_back(PendingQuery::new(source, [unit].into()));
    }
    store.file_io(|_| [0; 4], &mut producer, &mut |_| {}).unwrap();
    assert_eq!(store.reader.in_flight(), 4);
    store.cancel_peer_queries(old);
    assert_eq!(store.reader.tags().count(), 2);
    let mut replies = Vec::new();
    let mut outcomes = Vec::new();
    let mut api_replies = Vec::new();
    serve(&mut store, |_| [0; 4], &mut producer, &mut |event| match event {
        IoEvent::P2pSend(P2pSend::Rpc(RpcOutbound::Response(reply))) => {
            replies.push(reply.stream_id.peer())
        }
        IoEvent::PeerEvent(PeerEvent::RpcServeOutcome { p2p_peer, .. }) => outcomes.push(p2p_peer),
        IoEvent::ApiResponse(BeaconApiResponse::Block { request_id, .. }) => {
            api_replies.push(request_id)
        }
        _ => {}
    });
    assert_eq!(replies, [live]);
    assert_eq!(outcomes, [live]);
    assert_eq!(api_replies, [7]);
}

// Two concurrent range requests must interleave chunk-by-chunk, not
// serialize (head-of-line fairness).
#[test]
fn range_queries_interleave_fairly() {
    use silver_common::{
        P2pSend, P2pStreamId, RpcOutbound, RpcRequest, RpcRequestInbound, RpcResponse,
        RpcResponseOutbound, StreamProtocol, TCache, TCacheProducer,
    };

    let dir = TempDir::new().unwrap();
    let store_path = dir.path().to_str().unwrap().to_owned();
    let mut store = load_fulu(store_path.clone());

    // Chain of two unfinalized blocks: slot 10 (parent CC) ← slot 11.
    let parent = [0xCC; 32];
    let root_10 = [0x10; 32];
    let root_11 = [0x11; 32];
    let mut blocks = TCache::producer(TCacheId::NetworkIngress, 1 << 20);
    let mut stage = |bytes: &[u8]| {
        let mut r = blocks.reserve(bytes.len(), true).unwrap();
        r.write_all(bytes).unwrap();
        r.flush().unwrap();
        r.read()
    };
    let ssz_10 = stage(&[0x10u8; 50]);
    let ssz_11 = stage(&[0x11u8; 50]);
    let mut consumer =
        TestReader::single(blocks.cache_ref(), "fair_cons", TReadMode::Sliding).unwrap();
    store.add_block(root_10, consumer.acquire(ssz_10), 10, parent);
    store.add_block(root_11, consumer.acquire(ssz_11), 11, root_10);
    store.update_head(11, root_11, PayloadResolution::Full, 0, [0u8; 32]);

    let fork_digest = [0u8; 4];
    let mut producer = TCache::producer(TCacheId::StorageDelivery, 1 << 20);
    serve(&mut store, |_| fork_digest, &mut producer, &mut |_| {}); // flush block writes

    // Two BlocksByRange [10,12) on distinct streams, queued before draining.
    let mut range = [0u8; 24];
    range[0..8].copy_from_slice(&10u64.to_le_bytes());
    range[8..16].copy_from_slice(&2u64.to_le_bytes());
    range[16..24].copy_from_slice(&1u64.to_le_bytes());
    let stream_a = P2pStreamId::new(
        PeerConnectionId::new(1, 0),
        1,
        StreamProtocol::BeaconBlocksByRange,
        false,
    );
    let stream_b = P2pStreamId::new(
        PeerConnectionId::new(2, 0),
        2,
        StreamProtocol::BeaconBlocksByRange,
        false,
    );
    let req_producer = TCache::producer(TCacheId::NetworkProcessing, 1 << 20);
    let mut req_consumer = silver_common::test_util::reader::<routes::Backfill>(
        req_producer.cache_ref(),
        "fair_req_cons",
        TReadMode::Sliding,
    )
    .unwrap();
    store.rpc_request(&mut req_consumer, RpcRequestInbound {
        stream_id: stream_a,
        request: RpcRequest::BlocksByRange(range),
    });
    store.rpc_request(&mut req_consumer, RpcRequestInbound {
        stream_id: stream_b,
        request: RpcRequest::BlocksByRange(range),
    });

    let responses = serve_peers(&mut store, |_| fork_digest, &mut producer);

    let ids: Vec<_> = responses
        .iter()
        .map(|s| {
            let P2pSend::Rpc(RpcOutbound::Response(RpcResponseOutbound { stream_id, .. })) = s
            else {
                panic!("expected RPC response, got {s:?}");
            };
            stream_id.stream_id()
        })
        .collect();
    let (a, b) = (stream_a.stream_id(), stream_b.stream_id());
    assert_ne!(a, b);
    assert_eq!(responses.len(), 6);
    assert!(ids[..2].contains(&a) && ids[..2].contains(&b), "both streams start first: {ids:?}");
    for stream in [a, b] {
        let of_stream: Vec<_> = responses
            .iter()
            .filter_map(|s| match s {
                P2pSend::Rpc(RpcOutbound::Response(RpcResponseOutbound {
                    stream_id,
                    response,
                })) if stream_id.stream_id() == stream => Some(response),
                _ => None,
            })
            .collect();
        assert_eq!(of_stream.len(), 3);
        assert!(matches!(of_stream[2], RpcResponse::Complete), "each stream ends with Complete");
    }
}

/// An unfinalized file that vanished before finality is not promoted. The
/// block is a hole and the column is missing, so the walk asks for both
/// instead of recording what is not there.
#[test]
fn vanished_unfinalized_files_stay_missing_at_promotion() {
    use super::backfill::fixtures::{envelope_for, gloas_chain_block};

    let store_path = format!("/tmp/test_store_vanished_{}", rand::random::<u32>());
    let _ = std::fs::remove_dir_all(&store_path);
    let mut store = super::Store::load(
        store_path.clone(),
        super::test_spec(0),
        CustodyChange::from_genesis(0b11),
    )
    .unwrap();

    let blob = gloas_chain_block(40, [0x31; 32], &[0u8; 48]);
    let root_blob = block_root(&blob, BodyFork::Gloas);
    let middle = gloas_chain_block(44, root_blob, &[]);
    let root_middle = block_root(&middle, BodyFork::Gloas);
    let top = gloas_chain_block(48, root_middle, &[]);
    let root_top = block_root(&top, BodyFork::Gloas);
    let mut staged_blob = stage("vanished_blob", &blob, 1);
    let mut staged_middle = stage("vanished_middle", &middle, 1);
    let mut staged_top = stage("vanished_top", &top, 1);
    let mut staged_columns = stage("vanished_columns", b"col", 2);
    let mut env_blob = stage("vanished_env_40", &envelope_for(root_blob), 1);
    let mut env_top = stage("vanished_env_48", &envelope_for(root_top), 1);

    store.add_block(root_blob, staged_blob.consumer.acquire(staged_blob.reads[0]), 40, [0x31; 32]);
    store.add_block(
        root_middle,
        staged_middle.consumer.acquire(staged_middle.reads[0]),
        44,
        root_blob,
    );
    store.add_block(root_top, staged_top.consumer.acquire(staged_top.reads[0]), 48, root_middle);
    for column in [0u64, 1] {
        let ssz = staged_columns.consumer.acquire(staged_columns.reads[column as usize]);
        store.add_data_column(root_blob, column, ssz, 40, column == 1);
    }
    store.add_envelope(root_blob, env_blob.consumer.acquire(env_blob.reads[0]));
    store.add_envelope(root_top, env_top.consumer.acquire(env_top.reads[0]));
    drain(&mut store).unwrap();
    let blocks = store.unfinalized_dir(super::Payload::Block);
    std::fs::remove_file(blocks.join(super::io::unfinalized_name(44, &root_blob, &root_middle)))
        .unwrap();
    let columns = store.unfinalized_dir(super::Payload::Column);
    std::fs::remove_file(columns.join(super::io::unfinalized_column_name(40, &root_blob, 1)))
        .unwrap();
    let envelopes = store.unfinalized_dir(super::Payload::Envelope);
    std::fs::remove_file(envelopes.join(super::io::unfinalized_envelope_name(40, &root_blob)))
        .unwrap();

    store.sync_update(SyncUpdate::Following);
    store.update_head(48, root_top, PayloadResolution::Full, 48, root_top);
    let mut published = Vec::new();
    while !store.write_queue.is_empty() {
        published.extend(prefills(&mut store));
    }
    published.extend(prefills(&mut store));

    let coverage = store.finalized.coverage();
    assert!(store.finalized.holds(40) && store.finalized.holds(48));
    assert!(!store.finalized.holds(44), "the vanished block is not held");
    assert_eq!(coverage.columns_missing(40), 0b10, "the vanished column is missing");
    assert!(coverage.envelope_missing(40), "the vanished envelope is missing");
    assert!(!coverage.envelope_missing(48));
    let prefill = published.pop().expect("the hole is asked for");
    assert!(!bit(&prefill, prefill.have_block, 44) && !bit(&prefill, prefill.known_empty, 44));
    assert!(bit(&prefill, prefill.have_block, 40));
    assert!(!bit(&prefill, prefill.columns_covered, 40));
    assert!(!bit(&prefill, prefill.envelopes, 40));
    assert_eq!(prefill.columns_missing, 0b10);
    let _ = std::fs::remove_dir_all(&store_path);
}

fn place_block(store_path: &str, slot: u64, block: &[u8], root: [u8; 32]) {
    let dir = slot_dir(store_path, super::Payload::Block, slot);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(format!("{slot}_block.ssz")), block).unwrap();
    super::block_index::append(&dir, super::block_index::Record { block_root: root, slot })
        .unwrap();
}

fn place_column(store_path: &str, slot: u64, column: u64) {
    let path = column_path(store_path, slot, column);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, b"col").unwrap();
}

fn first_prefill(store: &mut super::Store) -> Prefill {
    for _ in 0..32 {
        if let Some(prefill) = prefills(store).pop() {
            return prefill;
        }
    }
    panic!("no window published");
}

#[test]
fn advertised_slot_moves_to_oldest_block_when_sidecars_are_complete() {
    use std::sync::Arc;

    use silver_common::{PeerEvent, TCache};

    let temp = TempDir::new().unwrap();
    let path = temp.path().to_str().unwrap();
    let spec = Arc::new(super::SpecConfig {
        fulu_fork_epoch: 0,
        gloas_fork_epoch: u64::MAX,
        min_epochs_for_data_column_sidecars_requests: 1,
        ..super::SpecConfig::mainnet()
    });
    let (oldest, missing, finalized) = (32, 112, 128);
    let bottom = blob_block(oldest, [0x31; 32]);
    let bottom_root = block_root_fulu(&bottom);
    let middle = blob_block(missing, bottom_root);
    let middle_root = block_root_fulu(&middle);
    let top = bare_block(finalized, middle_root);
    let top_root = block_root_fulu(&top);
    place_block(path, oldest, &bottom, bottom_root);
    place_block(path, missing, &middle, middle_root);
    place_block(path, finalized, &top, top_root);

    let mut store =
        super::Store::load(path.to_owned(), spec, CustodyChange::from_genesis(1)).unwrap();
    store.set_wall_slot(finalized);
    following(&mut store, finalized, top_root);
    let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 16);
    let mut advertised = |store: &mut super::Store| {
        let mut claim = None;
        store
            .file_io(|_| [0; 4], &mut producer, &mut |event| {
                if let IoEvent::PeerEvent(PeerEvent::EarliestSlot(slot)) = event {
                    claim = Some(slot);
                }
            })
            .unwrap();
        claim
    };
    assert_eq!((0..4).filter_map(|_| advertised(&mut store)).last(), Some(missing + 1));

    place_column(path, missing, 0);
    store.finalized.column_landed(missing, 0);
    assert_eq!(advertised(&mut store), Some(oldest));
}

#[test]
fn custody_change_rebuilds_and_misses_only_the_new_columns() {
    let store_path = format!("/tmp/test_store_custody_change_{}", rand::random::<u32>());
    let _ = std::fs::remove_dir_all(&store_path);
    let block = blob_block(32, [0x31; 32]);
    let root = block_root_fulu(&block);
    place_block(&store_path, 32, &block, root);
    place_column(&store_path, 32, 0);

    {
        let mut store = load_fulu_custodying(store_path.clone(), 0b01);
        following(&mut store, 32, root);
        for _ in 0..8 {
            prefills(&mut store);
        }
        assert_eq!(store.finalized.coverage().columns_missing(32), 0, "complete under one column");
        assert!(std::path::Path::new(&store_path).join("coverage.bin").exists());
    }

    let mut store = load_fulu_custodying(store_path.clone(), 0b11);
    following(&mut store, 32, root);
    let prefill = first_prefill(&mut store);
    assert_eq!(store.finalized.coverage().columns_missing(32), 0b10, "only the new column");
    assert_eq!(prefill.columns_missing, 0b10);
    let _ = std::fs::remove_dir_all(&store_path);
}

#[test]
fn filled_last_window_is_published_covered() {
    let store_path = format!("/tmp/test_store_filled_window_{}", rand::random::<u32>());
    let _ = std::fs::remove_dir_all(&store_path);
    let block = blob_block(1, [0x31; 32]);
    let root = block_root_fulu(&block);
    place_block(&store_path, 1, &block, root);

    let mut store = load_fulu_custodying(store_path.clone(), 0b1);
    following(&mut store, 1, root);
    let owed = first_prefill(&mut store);
    assert!(!bit(&owed, owed.columns_covered, 1));

    store.finalized.column_landed(1, 0);
    let filled = prefills(&mut store);
    assert_eq!(filled.len(), 1, "the filled window is published");
    assert_eq!(filled[0].start, owed.start);
    assert!(bit(&filled[0], filled[0].columns_covered, 1));
    assert!(prefills(&mut store).is_empty(), "once");
    let _ = std::fs::remove_dir_all(&store_path);
}

#[test]
fn rebuild_across_the_fork_misses_envelopes_only_above_it() {
    use super::backfill::fixtures::{envelope_for, gloas_chain_block};

    let store_path = format!("/tmp/test_store_rebuild_fork_{}", rand::random::<u32>());
    let _ = std::fs::remove_dir_all(&store_path);
    let spec = super::test_spec(1);
    assert_eq!(spec.gloas_fork_slot(), 32);

    let fulu_a = bare_block(30, [0x31; 32]);
    let root_a = block_root_fulu(&fulu_a);
    let fulu_b = bare_block(31, root_a);
    let root_b = block_root_fulu(&fulu_b);
    let gloas_a = gloas_chain_block(32, root_b, &[]);
    let root_c = block_root(&gloas_a, BodyFork::Gloas);
    let gloas_b = gloas_chain_block(33, root_c, &[]);
    let root_d = block_root(&gloas_b, BodyFork::Gloas);
    for (slot, block, root) in [
        (30, &fulu_a, root_a),
        (31, &fulu_b, root_b),
        (32, &gloas_a, root_c),
        (33, &gloas_b, root_d),
    ] {
        place_block(&store_path, slot, block, root);
    }
    let envelope = envelope_path(&store_path, 33);
    std::fs::create_dir_all(envelope.parent().unwrap()).unwrap();
    std::fs::write(envelope, envelope_for(root_d)).unwrap();

    let mut store =
        super::Store::load(store_path.clone(), spec, CustodyChange::from_genesis(0)).unwrap();
    following(&mut store, 33, root_d);
    assert_eq!(store.finalized.coverage().wanted_parent(33), Some([0x31; 32]), "one chain");
    let prefill = first_prefill(&mut store);

    let coverage = store.finalized.coverage();
    assert!(coverage.envelope_missing(32), "a gloas block without its envelope");
    assert!(!coverage.envelope_missing(33) && !coverage.envelope_missing(31));
    assert_eq!(prefill.start + 31, 32, "the window ends at the missing block");
    for below in [30, 31] {
        assert!(bit(&prefill, prefill.envelopes, below), "no envelope existed at {below}");
    }
    assert!(!bit(&prefill, prefill.envelopes, 32));
    let _ = std::fs::remove_dir_all(&store_path);
}

/// A blob block backfilled under the column floor owes no columns. If it did,
/// the walk would wait on the window it sits in until finality moved.
#[test]
fn backfilled_blob_block_under_the_column_floor_owes_no_columns() {
    let temp = TempDir::new().unwrap();
    let mut store = load_fulu_custodying(temp.path().to_str().unwrap().to_owned(), 0b1);

    let slot = 64u64;
    let block = blob_block(slot, [0x42; 32]);
    let root = block_root_fulu(&block);
    let mut staged = stage("below_column_floor", &block, 1);

    // Finality far enough above that the block is past column retention.
    store.head.finalized_slot = slot + COLUMN_SLOTS_RETAINED + 32;
    store.head.finalized_root = root;
    store.backfill_block(staged.consumer.acquire(staged.reads[0]));
    drain(&mut store).unwrap();

    assert_eq!(store.finalized.slot_of(&root), Some(slot), "the block landed");
    assert_eq!(store.finalized.coverage().columns_missing(slot), 0);
}

/// A write on a file with one in flight waits in place, behind it on that
/// file and ahead of nothing else.
#[test]
fn write_on_a_busy_file_waits_and_the_rest_pass_it() {
    use silver_common::TCache;

    // Declared first so it outlives the reads `store` holds, panics included.
    let mut staged = stage("busy_file", &[0xA7; 100], 2);
    let dir = TempDir::new().unwrap();
    let mut store = load_fulu(dir.path().to_str().unwrap().to_owned());
    let (slot, parent_root, pruned, kept) = (42, [0xCC; 32], [0xAA; 32], [0xBB; 32]);
    store.add_block(pruned, staged.consumer.acquire(staged.reads[0]), slot, parent_root);
    store.write_queue.push_back(super::PendingWrite::Prune {
        slot,
        key: super::PayloadKey::Block { parent_root, block_root: pruned },
    });
    store.add_block(kept, staged.consumer.acquire(staged.reads[1]), slot, parent_root);

    let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 16);
    store.file_io(|_| [0u8; 4], &mut producer, &mut |_| {}).unwrap();
    assert_eq!(store.writer.in_flight(), 2, "both blocks' writes started");
    assert!(
        matches!(store.write_queue.queue.front(), Some(super::PendingWrite::Prune { .. })),
        "the prune waits for its file"
    );

    drain(&mut store).unwrap();
    let path = |root| {
        store.unfinalized_dir(super::Payload::Block).join(super::io::unfinalized_name(
            slot,
            &parent_root,
            &root,
        ))
    };
    assert!(!path(pruned).exists(), "pruned after its write");
    assert!(path(kept).exists());
}

/// A file still being written is not read: the query waits for the write.
#[test]
fn file_being_written_is_served_once_down() {
    use silver_common::{BeaconApiResponse, BlockLookup, TCache, TCacheProducer};

    let (root, bytes) = ([0xAA; 32], [0xA7u8; 100]);
    // Declared first so it outlives the reads `store` holds, panics included.
    let mut staged = stage("served_once_down", &bytes, 1);
    let dir = TempDir::new().unwrap();
    let mut store = load_fulu(dir.path().to_str().unwrap().to_owned());
    store.add_block(root, staged.consumer.acquire(staged.reads[0]), 42, [0xCC; 32]);
    store.queue_block_request(7, BlockLookup::Root(root));

    let mut producer = TCache::producer(TCacheId::StorageDelivery, 1 << 20);
    let mut api = vec![];
    let mut collect = |io| {
        if let IoEvent::ApiResponse(response) = io {
            api.push(response);
        }
    };
    store.file_io(|_| [0u8; 4], &mut producer, &mut collect).unwrap();
    assert_eq!(store.writer.in_flight(), 1, "the write is in flight");
    assert_eq!(store.reader.in_flight(), 0, "the read waits for it");

    serve(&mut store, |_| [0u8; 4], &mut producer, &mut collect);
    let [BeaconApiResponse::Block { request_id: 7, block: Some(served) }] = api[..] else {
        panic!("expected the block, got {api:?}");
    };
    let mut consumer =
        TestReader::single(producer.cache_ref(), "served_once_down_read", TReadMode::Sliding)
            .unwrap();
    assert_eq!(consumer.acquire(served.ssz.unwrap()).buffer().unwrap().0, &bytes);
}

/// A truncation waits for the writes queued before it, and nothing queued
/// after it passes.
#[test]
fn truncation_waits_for_earlier_writes() {
    use silver_common::TCache;

    // Declared first so it outlives the reads `store` holds, panics included.
    let mut staged = stage("truncation_waits", &[0x5a; 64], 2);
    let dir = TempDir::new().unwrap();
    let store_path = dir.path().to_str().unwrap().to_owned();
    let mut store = load_fulu(store_path.clone());
    following(&mut store, 1 << 20, [1; 32]);
    let group = super::SLOTS_PER_DIR;
    place_column(&store_path, 0, 0);

    store.add_data_column([2; 32], 1, staged.consumer.acquire(staged.reads[0]), 1, false);
    store.write_queue.push_back(super::PendingWrite::TruncateHistory {
        payload: super::Payload::Column,
        finalized_slot: COLUMN_SLOTS_RETAINED + group,
    });
    store.add_data_column([2; 32], 2, staged.consumer.acquire(staged.reads[1]), group, false);

    let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 16);
    store.file_io(|_| [0u8; 4], &mut producer, &mut |_| {}).unwrap();
    assert_eq!(store.writer.in_flight(), 1, "only the earlier write started");
    assert!(
        matches!(
            store.write_queue.queue.front(),
            Some(super::PendingWrite::TruncateHistory { .. })
        ),
        "the truncation waits"
    );

    let deadline = Instant::now() + Duration::from_secs(5);
    drain(&mut store).unwrap();
    while !store.remover.is_idle() {
        assert!(Instant::now() < deadline, "truncation did not finish");
        drain(&mut store).unwrap();
    }
    assert!(!slot_dir(&store_path, super::Payload::Column, 0).exists(), "the group went whole");
    assert!(column_path(&store_path, group, 2).exists());
}

fn blocks_by_range(start: u64, count: u64) -> silver_common::RpcRequest<routes::NetworkProcessing> {
    let mut range = [0u8; 24];
    range[0..8].copy_from_slice(&start.to_le_bytes());
    range[8..16].copy_from_slice(&count.to_le_bytes());
    range[16..24].copy_from_slice(&1u64.to_le_bytes());
    silver_common::RpcRequest::BlocksByRange(range)
}

fn columns_by_range(
    start: u64,
    count: u64,
    columns: &[u64],
) -> silver_common::RpcRequest<routes::NetworkProcessing> {
    let mut ssz = [0u8; silver_common::ssz_view::DC_BY_RANGE_REQ_MAX];
    ssz[0..8].copy_from_slice(&start.to_le_bytes());
    ssz[8..16].copy_from_slice(&count.to_le_bytes());
    ssz[16..20].copy_from_slice(&20u32.to_le_bytes());
    for (i, column) in columns.iter().enumerate() {
        ssz[20 + i * 8..28 + i * 8].copy_from_slice(&column.to_le_bytes());
    }
    silver_common::RpcRequest::DataColumnsByRange { ssz, len: 20 + columns.len() * 8 }
}

fn request(
    store: &mut super::Store,
    consumer: &mut typed::Reader<routes::Backfill>,
    peer: PeerConnectionId,
    protocol: silver_common::StreamProtocol,
    request: silver_common::RpcRequest<routes::NetworkProcessing>,
) {
    let stream_id = silver_common::P2pStreamId::new(peer, 1, protocol, false);
    store.rpc_request(consumer, silver_common::RpcRequestInbound { stream_id, request });
}

/// Per kind, the responses sent: blocks, columns, completes, errors.
fn tally(sent: &[silver_common::P2pSend]) -> [usize; 4] {
    use silver_common::{P2pSend, RpcOutbound, RpcResponse, RpcResponseOutbound};
    let mut kinds = [0; 4];
    for send in sent {
        let P2pSend::Rpc(RpcOutbound::Response(RpcResponseOutbound { response, .. })) = send else {
            continue;
        };
        match response {
            RpcResponse::BeaconBlock { .. } => kinds[0] += 1,
            RpcResponse::DataColumnSidecar { .. } => kinds[1] += 1,
            RpcResponse::Complete => kinds[2] += 1,
            RpcResponse::Error { .. } => kinds[3] += 1,
            _ => {}
        }
    }
    kinds
}

/// Requests for a block that just finalized wait for its promotion instead
/// of reading a finalized path the rename has not reached, queued or not.
#[test]
fn just_finalized_data_is_served_once_promoted() {
    use silver_common::{StreamProtocol, TCache, TCacheProducer};

    let (slot, parent) = (42, [0x31; 32]);
    let block = blob_block(slot, parent);
    let root = block_root_fulu(&block);
    // Declared first so they outlive the reads `store` holds, panics included.
    let mut staged = stage("just_finalized", &block, 1);
    let mut columns = stage("just_finalized_columns", &[0x5a; 64], 128);
    let mut requests = TCache::producer(TCacheId::NetworkProcessing, 1 << 16);
    let mut consumer = silver_common::test_util::reader::<routes::Backfill>(
        requests.cache_ref(),
        "just_finalized_req",
        TReadMode::Sliding,
    )
    .unwrap();
    let dir = TempDir::new().unwrap();
    let mut store = load_fulu_custodying(dir.path().to_str().unwrap().to_owned(), u128::MAX);

    store.sync_update(SyncUpdate::Following);
    store.add_block(root, staged.consumer.acquire(staged.reads[0]), slot, parent);
    for column in 0..128 {
        let read = columns.consumer.acquire(columns.reads[column]);
        store.add_data_column(root, column as u64, read, slot, false);
    }
    drain(&mut store).unwrap();
    store.update_head(slot, root, PayloadResolution::Full, slot, root);

    let mut by_root = requests.reserve(32, true).unwrap();
    by_root.write_all(&root).unwrap();
    by_root.flush().unwrap();
    let by_root = silver_common::RpcRequest::BlockByRoot(typed::Read::produced(by_root.read()));
    let range = blocks_by_range(slot, 1);
    request(
        &mut store,
        &mut consumer,
        PeerConnectionId::new(1, 0),
        StreamProtocol::BeaconBlocksByRange,
        range,
    );
    request(
        &mut store,
        &mut consumer,
        PeerConnectionId::new(2, 0),
        StreamProtocol::BeaconBlocksByRoot,
        by_root,
    );
    // Column 127 is promoted last, so it is still queued after the first turn.
    let range = columns_by_range(slot, 1, &[0, 127]);
    request(
        &mut store,
        &mut consumer,
        PeerConnectionId::new(3, 0),
        StreamProtocol::DataColumnSidecarsByRange,
        range,
    );

    let mut producer = TCache::producer(TCacheId::StorageDelivery, 1 << 20);
    store.file_io(|_| [0u8; 4], &mut producer, &mut |_| {}).unwrap();
    assert!(!store.write_queue.is_empty(), "promotions still queued");
    assert_eq!(store.reader.in_flight(), 0, "reads wait for the promotion");

    let sent = serve_peers(&mut store, |_| [0u8; 4], &mut producer);
    assert_eq!(tally(&sent), [2, 2, 3, 0], "both blocks, both columns, no error: {sent:?}");
}

/// A range request lists columns out of order and repeats one: each slot
/// serves its columns once, in ascending index order.
#[test]
fn columns_by_range_are_served_once_in_column_order() {
    use silver_common::{
        P2pSend, RpcOutbound, RpcResponse, RpcResponseOutbound, StreamProtocol, TCache,
        TCacheProducer,
    };

    let (slot, parent) = (42, [0x31; 32]);
    let block = blob_block(slot, parent);
    let root = block_root_fulu(&block);
    // Declared first so they outlive the reads `store` holds, panics included.
    let mut staged = stage("column_order", &block, 1);
    let mut column_3 = stage("column_order_3", &[0x03; 64], 1);
    let mut column_5 = stage("column_order_5", &[0x05; 64], 1);
    let requests = TCache::producer(TCacheId::NetworkProcessing, 1 << 16);
    let mut consumer = silver_common::test_util::reader::<routes::Backfill>(
        requests.cache_ref(),
        "column_order_req",
        TReadMode::Sliding,
    )
    .unwrap();
    let dir = TempDir::new().unwrap();
    let mut store = load_fulu_custodying(dir.path().to_str().unwrap().to_owned(), u128::MAX);

    store.sync_update(SyncUpdate::Following);
    store.add_block(root, staged.consumer.acquire(staged.reads[0]), slot, parent);
    store.add_data_column(root, 3, column_3.consumer.acquire(column_3.reads[0]), slot, false);
    store.add_data_column(root, 5, column_5.consumer.acquire(column_5.reads[0]), slot, false);
    drain(&mut store).unwrap();
    store.update_head(slot, root, PayloadResolution::Full, 0, [0u8; 32]);

    let range = columns_by_range(slot, 1, &[5, 3, 5]);
    request(
        &mut store,
        &mut consumer,
        PeerConnectionId::new(1, 0),
        StreamProtocol::DataColumnSidecarsByRange,
        range,
    );
    let mut producer = TCache::producer(TCacheId::StorageDelivery, 1 << 20);
    let sent = serve_peers(&mut store, |_| [0u8; 4], &mut producer);

    let mut read_consumer = silver_common::test_util::reader::<routes::Network>(
        producer.cache_ref(),
        "test",
        TReadMode::Sliding,
    )
    .unwrap();
    let served: Vec<u8> = sent
        .iter()
        .filter_map(|send| match send {
            P2pSend::Rpc(RpcOutbound::Response(RpcResponseOutbound {
                response: RpcResponse::DataColumnSidecar { ssz, .. },
                ..
            })) => {
                let acquired = read_consumer.acquire(*ssz);
                Some(acquired.buffer().unwrap().0[0])
            }
            _ => None,
        })
        .collect();
    assert_eq!(served, [3, 5], "columns 3 then 5, once each: {sent:?}");
    assert_eq!(tally(&sent), [0, 2, 1, 0]);
}

#[test]
fn columns_by_range_skips_only_proven_blobless_blocks() {
    use silver_common::{StreamProtocol, TCache, TCacheProducer};

    let empty = bare_block(41, [0x31; 32]);
    let empty_root = block_root_fulu(&empty);
    let blob = blob_block(42, empty_root);
    let blob_root = block_root_fulu(&blob);
    let mut first = stage("range_empty", &empty, 1);
    let mut second = stage("range_blob", &blob, 1);
    let mut column = stage("range_sidecar", &[0x03; 64], 1);
    let mut requests = TCache::producer(TCacheId::NetworkProcessing, 1 << 16);
    let mut consumer = silver_common::test_util::reader::<routes::Backfill>(
        requests.cache_ref(),
        "range_req",
        TReadMode::Sliding,
    )
    .unwrap();
    let mut producer = TCache::producer(TCacheId::StorageDelivery, 1 << 20);
    let dir = TempDir::new().unwrap();
    let mut store = load_fulu(dir.path().to_str().unwrap().to_owned());
    store.sync_update(SyncUpdate::Following);
    store.add_block(empty_root, first.consumer.acquire(first.reads[0]), 41, [0x31; 32]);
    store.add_block(blob_root, second.consumer.acquire(second.reads[0]), 42, empty_root);
    store.add_data_column(blob_root, 3, column.consumer.acquire(column.reads[0]), 42, false);

    let mut range = |store: &mut super::Store, start, count, columns: &[u64]| {
        request(
            store,
            &mut consumer,
            PeerConnectionId::new(1, 0),
            StreamProtocol::DataColumnSidecarsByRange,
            columns_by_range(start, count, columns),
        );
        let sent = serve_peers(store, |_| [0; 4], &mut producer);
        for message in &sent {
            if let silver_common::P2pSend::Rpc(silver_common::RpcOutbound::Response(response)) =
                message &&
                let silver_common::RpcResponse::Error { error, .. } = response.response
            {
                assert_eq!(error, 3, "ResourceUnavailable");
            }
        }
        tally(&sent)
    };
    for (finalized_slot, finalized_root) in [(0, [0; 32]), (42, blob_root)] {
        store.update_head(42, blob_root, PayloadResolution::Full, finalized_slot, finalized_root);
        drain(&mut store).unwrap();
        assert_eq!(range(&mut store, 41, 2, &[3]), [0, 1, 1, 0]);
        assert_eq!(range(&mut store, 41, 1, &[3, 4]), [0, 0, 1, 0]);
        assert_eq!(range(&mut store, 42, 1, &[3, 4]), [0, 1, 0, 1]);
    }

    let path = super::block_path(dir.path().to_str().unwrap(), 41);
    std::fs::write(&path, bare_block(40, [0; 32])).unwrap();
    assert_eq!(range(&mut store, 41, 1, &[3]), [0, 0, 0, 1]);
    std::fs::write(&path, [0u8; 64]).unwrap();
    assert_eq!(range(&mut store, 41, 1, &[3]), [0, 0, 0, 1]);
    std::fs::remove_file(&path).unwrap();
    assert_eq!(range(&mut store, 41, 1, &[3]), [0, 0, 0, 1]);

    std::fs::write(path, empty).unwrap();
    let by_root =
        silver_common::RpcRequest::data_columns_by_root(&mut requests, &empty_root, 1 << 3)
            .unwrap();
    request(
        &mut store,
        &mut consumer,
        PeerConnectionId::new(1, 0),
        StreamProtocol::DataColumnSidecarsByRoot,
        silver_common::RpcRequest::DataColumnsByRoot(by_root),
    );
    let sent = serve_peers(&mut store, |_| [0; 4], &mut producer);
    assert_eq!(tally(&sent), [0, 0, 0, 1], "by-root requests require the named sidecar");
}

/// Promotions land in any order: columns down before their block still
/// count once the block lands.
#[test]
fn promoted_columns_count_whatever_lands_first() {
    let (slot, parent) = (42, [0x31; 32]);
    let block = blob_block(slot, parent);
    let root = block_root_fulu(&block);
    // Declared first so they outlive the reads `store` holds, panics included.
    let mut staged = stage("columns_any_order", &block, 1);
    let mut columns = stage("columns_any_order_columns", &[0x5a; 64], 128);
    let dir = TempDir::new().unwrap();
    let mut store = load_fulu_custodying(dir.path().to_str().unwrap().to_owned(), u128::MAX);

    store.sync_update(SyncUpdate::Following);
    store.add_block(root, staged.consumer.acquire(staged.reads[0]), slot, parent);
    for column in 0..128 {
        let read = columns.consumer.acquire(columns.reads[column]);
        store.add_data_column(root, column as u64, read, slot, false);
    }
    drain(&mut store).unwrap();
    store.update_head(slot, root, PayloadResolution::Full, slot, root);
    drain(&mut store).unwrap();

    assert!(store.finalized.holds(slot));
    assert_eq!(store.finalized.coverage().columns_missing(slot), 0, "every column landed");
}

/// Skipped slots, finalized or not, leave a range short instead of failing it.
#[test]
fn range_over_skipped_slots_completes() {
    use silver_common::{StreamProtocol, TCache, TCacheProducer};

    let block_40 = bare_block(40, [0x31; 32]);
    let root_40 = block_root_fulu(&block_40);
    let block_42 = bare_block(42, root_40);
    let root_42 = block_root_fulu(&block_42);
    let block_44 = bare_block(44, root_42);
    let root_44 = block_root_fulu(&block_44);
    // Declared first so they outlive the reads `store` holds, panics included.
    let mut staged = [
        stage("skipped_40", &block_40, 1),
        stage("skipped_42", &block_42, 1),
        stage("skipped_44", &block_44, 1),
    ];
    let requests = TCache::producer(TCacheId::NetworkProcessing, 1 << 16);
    let mut consumer = silver_common::test_util::reader::<routes::Backfill>(
        requests.cache_ref(),
        "skipped_req",
        TReadMode::Sliding,
    )
    .unwrap();
    let dir = TempDir::new().unwrap();
    let mut store = load_fulu(dir.path().to_str().unwrap().to_owned());

    store.sync_update(SyncUpdate::Following);
    let blocks = [(40, root_40, [0x31; 32]), (42, root_42, root_40), (44, root_44, root_42)];
    for ((slot, root, parent), staged) in blocks.into_iter().zip(&mut staged) {
        store.add_block(root, staged.consumer.acquire(staged.reads[0]), slot, parent);
    }
    store.update_head(44, root_44, PayloadResolution::Full, 42, root_42);
    drain(&mut store).unwrap();
    assert!(store.finalized.skipped(41), "41 lies inside the linked history");

    request(
        &mut store,
        &mut consumer,
        PeerConnectionId::new(1, 0),
        StreamProtocol::BeaconBlocksByRange,
        blocks_by_range(40, 6),
    );
    let mut producer = TCache::producer(TCacheId::StorageDelivery, 1 << 20);
    let sent = serve_peers(&mut store, |_| [0u8; 4], &mut producer);
    assert_eq!(tally(&sent), [3, 0, 1, 0], "40, 42 and 44, then Complete: {sent:?}");
}

/// History from peers that arrives after its group fell below retention is
/// dropped, not written into a group being removed.
#[test]
fn backfill_below_retention_is_dropped() {
    // Declared first so it outlives the reads `store` holds, panics included.
    let mut staged = stage("below_retention", &[0x5a; 64], 1);
    let dir = TempDir::new().unwrap();
    let store_path = dir.path().to_str().unwrap().to_owned();
    let mut store = load_fulu(store_path.clone());
    following(&mut store, 1 << 20, [1; 32]);
    let group = super::SLOTS_PER_DIR;
    place_column(&store_path, 0, 0);
    place_column(&store_path, group, 0);

    store.write_queue.push_back(super::PendingWrite::TruncateHistory {
        payload: super::Payload::Column,
        finalized_slot: COLUMN_SLOTS_RETAINED + group,
    });
    store.add_data_column([2; 32], 1, staged.consumer.acquire(staged.reads[0]), 1, false);

    let deadline = Instant::now() + Duration::from_secs(5);
    drain(&mut store).unwrap();
    while !store.remover.is_idle() {
        assert!(Instant::now() < deadline, "truncation did not finish");
        drain(&mut store).unwrap();
    }
    assert!(!slot_dir(&store_path, super::Payload::Column, 0).exists(), "the group stays gone");
    assert!(column_path(&store_path, group, 0).exists());
}

/// The wait hands queued ops to the kernel and wakes on their completion,
/// well before its timeout.
#[test]
fn disk_wait_wakes_on_completion() {
    use silver_common::TCache;

    // Declared first so it outlives the reads `store` holds, panics included.
    let mut staged = stage("disk_wait", &[0xA7; 100], 1);
    let dir = TempDir::new().unwrap();
    let mut store = load_fulu(dir.path().to_str().unwrap().to_owned());
    store.add_block([0xAA; 32], staged.consumer.acquire(staged.reads[0]), 42, [0xCC; 32]);

    let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 16);
    store.file_io(|_| [0u8; 4], &mut producer, &mut |_| {}).unwrap();
    assert_eq!(store.writer.in_flight(), 1, "queued, not yet submitted");
    let mut fds = [store.writer.ring_fd(), store.reader.ring_fd(), store.remover.ring_fd()]
        .map(|fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 });
    let started = Instant::now();
    // SAFETY: `fds` outlives the call.
    unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, 900) };
    assert!(started.elapsed() < Duration::from_millis(500), "woke on the completion");
    drain(&mut store).unwrap();
}

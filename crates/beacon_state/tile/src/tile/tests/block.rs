use super::*;
use crate::error::PrecheckError;

#[test]
fn block_unknown_parent_rejected() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 10);

    // Minimal SignedBeaconBlock: message at fixed offset 100 (4-byte
    // offset + 96-byte signature), parent_root @ 116 set to an unknown
    // root so precheck bails with ParentMissing before any state change.
    let mut buf = empty_block();
    buf[100..108].copy_from_slice(&11u64.to_le_bytes()); // slot
    buf[108..116].copy_from_slice(&0u64.to_le_bytes()); // proposer_index
    buf[116] = 0xFF; // parent_root[0]

    let head_before = tile.states.last_applied();
    let nodes_before = tile.fork_choice.blocks().count();

    let _ = tile.try_apply_block(&buf, |_| {});

    assert_eq!(tile.states.last_applied(), head_before, "head must be unchanged");
    assert_eq!(tile.fork_choice.blocks().count(), nodes_before, "no node added");
}

/// A gossip block shorter than the fixed prefix must not reach any
/// `SignedBeaconBlockView` accessor: they slice compile-time offsets and
/// `unwrap`, and `release-prod` aborts on panic.
#[test]
fn short_gossip_block_rejected_before_any_field_read() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile_with_keys(&mut tile, 4, 10);
    tile.sync_target = SyncUpdate::Following;

    for len in [0, 1, 100, 107, SIGNED_BEACON_BLOCK_MIN - 1] {
        let (data, read) = publish_block_bytes(&mut gp, &vec![0u8; len]);
        let pinned = tile.reader.acquire_in::<routes::PersistCaches>(read);
        let feedback = tile.apply_block(
            &data,
            &pinned,
            BlockSource::Gossip,
            false,
            &mut adapter.producers,
            |_, _| panic!("a malformed block must never be relayed"),
        );
        assert!(
            matches!(feedback, Feedback::Reject { block_root: None, .. }),
            "len {len}: {feedback:?}"
        );
    }

    // Control: a well-formed block gets through the gate, so the assertions
    // above are about the bound and not about a blanket reject.
    let mut bytes = empty_block();
    bytes[100..108].copy_from_slice(&11u64.to_le_bytes());
    bytes[116] = 0xFF; // unknown parent_root
    sign_block(&mut bytes);
    let (data, read) = publish_block_bytes(&mut gp, &bytes);
    let pinned = tile.reader.acquire_in::<routes::PersistCaches>(read);
    let feedback = tile.apply_block(
        &data,
        &pinned,
        BlockSource::Gossip,
        false,
        &mut adapter.producers,
        |_, _| panic!("an unimportable block must never be relayed"),
    );
    assert!(matches!(feedback, Feedback::RequestParent { .. }), "{feedback:?}");
}

/// EIP-8560's test cases. The clock is past the epoch throughout: the block's
/// own epoch decides, whenever it arrives.
#[test]
fn block_with_attester_slashings_is_rejected_from_the_disabled_epoch() {
    let mut tile = make_tile_at_wall_slot(200);
    seed_tile_with_keys(&mut tile, 4, 10);
    Arc::make_mut(&mut tile.spec).attester_slashings_disabled_epoch = 3;
    let slashing = wrap_attester_slashing(
        &build_ia_with_indices(0, 0xAA, &[1]),
        &build_ia_with_indices(0, 0xBB, &[1]),
    );

    for (epoch, slashed, rejected) in
        [(2, false, false), (2, true, false), (3, false, false), (3, true, true), (4, true, true)]
    {
        let mut block = empty_block();
        block[100..108].copy_from_slice(&(epoch * SLOTS_PER_EPOCH).to_le_bytes());
        block[116] = 0xFF; // unknown parent_root
        if slashed {
            insert_attester_slashing(&mut block, &slashing);
        }
        sign_block(&mut block);

        let feedback = tile.try_apply_block(&block, |_| {});

        let case = format!("epoch {epoch}, slashed {slashed}: {feedback:?}");
        if rejected {
            let reason = "block carries attester slashings";
            assert!(
                matches!(feedback, Feedback::Reject { reason: r, .. } if r == reason),
                "{case}"
            );
        } else {
            assert!(matches!(feedback, Feedback::RequestParent { .. }), "{case}");
        }
    }
}

#[cfg(feature = "ef_tests")]
#[test]
fn api_block_reaches_storage_through_control_and_beacon_state() {
    use silver_common::{BlockSource, TReadMode, TileId};
    use silver_storage::tile::StorageTile;

    let (pre_ssz, block_ssz, _) = sanity_fixture_of("gloas", "empty_block_transition");
    let spec = SpecConfig { fulu_fork_epoch: 0, gloas_fork_epoch: 0, ..SpecConfig::mainnet() };
    let state = BeaconState::from_checkpoint(&pre_ssz, &spec, &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, _gp, _rp, _delivery) = make_tile_with_producers(slot, state, spec.clone());
    let mut boundary = TCache::producer(TCacheId::BoundaryProcessing, TEST_RING_BYTES);
    let proposed = TCache::producer(TCacheId::ProposedColumns, TEST_RING_BYTES);
    let rpc_columns = TCache::producer(TCacheId::RpcColumns, TEST_RING_BYTES);
    let columns = TCache::producer(TCacheId::ControlSlot, TEST_RING_BYTES);
    let mut table = *tile.reader.table();
    table.set(columns.cache_ref());
    table.set(boundary.cache_ref());
    table.set(proposed.cache_ref());
    table.set(rpc_columns.cache_ref());
    tile.reader = typed::Reader::new(table);
    tile.open_tcaches().unwrap();

    let mut control = typed::Reader::<routes::Control>::new(table);
    control
        .dynamic()
        .open_forwarder(TileId::Control, TCacheId::BoundaryProcessing, TReadMode::Sliding)
        .unwrap();
    let directory = ShmemDir::new().unwrap();
    let mut storage = StorageTile::new(
        table,
        TCache::producer(TCacheId::StorageDelivery, TEST_RING_BYTES),
        tile.states.reader(),
        0,
        Arc::new(spec),
        directory.path().to_str().unwrap().to_owned(),
        false,
        &[],
    )
    .unwrap();
    storage.open_tcaches().unwrap();
    let (mut spine, mut adapter) = spine_adapter(&tile);
    let mut storage_adapter = SpineAdapter::connect_tile(&storage, &mut *spine.spine);
    storage.on_attach(&mut storage_adapter);
    storage.loop_body(&mut storage_adapter);

    let (_, read) = publish_block_bytes(&mut boundary, &block_ssz);
    let control_read = control.acquire(typed::Read::<routes::BoundaryProcessing>::produced(read));
    let state_read = tile.reader.acquire(control_read.to_read());
    assert_eq!(state_read.buffer().unwrap().0, block_ssz);
    let forwarded = state_read.to_read();
    assert_eq!(
        (forwarded.id(), forwarded.seq()),
        (read.id(), read.seq()),
        "forwarding keeps the original cache and sequence"
    );
    adapter.produce(BeaconStateEvent::PersistBlock {
        ssz: forwarded.into(),
        source: BlockSource::Gossip,
        slot,
        block_root: [0; 32],
    });
    // The write lands over a few storage turns.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let files = loop {
        storage.loop_body(&mut storage_adapter);
        let files: Vec<_> = fs::read_dir(directory.path().join("unfinalized"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        if files.len() == 1 && fs::read(&files[0]).unwrap() == block_ssz {
            break files;
        }
        assert!(std::time::Instant::now() < deadline, "the block was not written: {files:?}");
    };
    assert_eq!(files.len(), 1);
}

fn block_stages(sink: &mut SpineAdapter<SilverSpine>) -> Vec<(B256, BlockStage)> {
    let mut stages = Vec::new();
    sink.consume(|event: BeaconStateEvent, _| {
        if let BeaconStateEvent::BlockReceived { block_root, stage, .. } = event {
            stages.push((block_root, stage));
        }
    });
    stages
}

#[test]
fn heze_block_reports_empty_or_full_parent_from_its_bid() {
    use silver_common::test_util::{SynthBid, SynthBlock};

    let (mut tile, _gp, _rp, mut spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);
    Arc::make_mut(&mut tile.spec).heze_fork_epoch = 0;
    let parent_hash = tile.fork_choice.block(&ANCHOR_ROOT).unwrap().payload.bid_block_hash;
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: BeaconStateEvent, _| {});
    for (hash, expected) in [(parent_hash, false), ([0xff; 32], true)] {
        let heze = SynthBlock::heze(11, SynthBid::new(&[]).parent_block_hash(hash))
            .parent_root(ANCHOR_ROOT);
        tile.emit_block_received(
            heze.bytes(),
            [3; 32],
            BlockStage::Applied,
            BlockSource::Rpc,
            &mut adapter.producers,
        );
        let mut result = None;
        sink.consume(|event: BeaconStateEvent, _| {
            if let BeaconStateEvent::BlockReceived { parent_root, parent_empty, .. } = event {
                assert_eq!(parent_root, ANCHOR_ROOT);
                result = Some(parent_empty);
            }
        });
        assert_eq!(result, Some(expected));
    }
}

#[test]
fn a_block_already_in_fork_choice_is_reported_already_known() {
    let (mut tile, mut gp, _rp, mut spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: BeaconStateEvent, _| {});

    let mut bytes = empty_block();
    bytes[100..108].copy_from_slice(&11u64.to_le_bytes());
    bytes[116..148].copy_from_slice(&ANCHOR_ROOT);
    let header = BeaconBlockHeader {
        slot: 11,
        proposer_index: 0,
        parent_root: ANCHOR_ROOT,
        state_root: [0u8; 32],
        body_root: ssz_hash::hash_tree_root_body(
            SignedBeaconBlockView::body(&bytes),
            BodyFork::Fulu,
        ),
    };
    let block_root = hash_tree_root_block_header(&header);
    tile.fork_choice.on_block(anchor_child(block_root, tile.states.last_applied()));

    let (data, read) = publish_block_bytes(&mut gp, &bytes);
    let pinned = tile.reader.acquire_in::<routes::PersistCaches>(read);
    let feedback = tile.apply_block(
        &data,
        &pinned,
        BlockSource::Rpc,
        false,
        &mut adapter.producers,
        |_, _| panic!("a repeat is never relayed"),
    );
    assert_eq!(feedback, Feedback::BlockKnown(block_root));
    assert_eq!(block_stages(&mut sink), [(block_root, BlockStage::AlreadyKnown)]);
}

#[cfg(feature = "ef_tests")]
#[test]
fn a_block_is_applied_once_and_already_known_on_repeat() {
    let (pre_ssz, block_ssz, _) = sanity_fixture("attestation");
    let state = BeaconState::from_checkpoint(&pre_ssz, &SpecConfig::mainnet(), &[])
        .unwrap_or_else(|e| panic!("decompose checkpoint: {e}"));
    let block_slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, mut gp, _rp, mut spine, mut adapter) =
        tile_with_producers_on(block_slot + 1, state, SpecConfig::mainnet());
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: BeaconStateEvent, _| {});

    // The checkpoint was loaded without decompressed pubkeys, so this import
    // bypasses proposer-signature verification.
    let (data, read) = publish_block_bytes(&mut gp, &block_ssz);
    let pinned = tile.reader.acquire_in::<routes::PersistCaches>(read);
    let feedback = tile.apply_block(
        &data,
        &pinned,
        BlockSource::Gossip,
        true,
        &mut adapter.producers,
        |_, _| {},
    );
    let Feedback::BlockImported(block_root) = feedback else { panic!("{feedback:?}") };
    assert_eq!(block_stages(&mut sink), [(block_root, BlockStage::Applied)]);

    let (data, read) = publish_block_bytes(&mut gp, &block_ssz);
    let pinned = tile.reader.acquire_in::<routes::PersistCaches>(read);
    let feedback = tile.apply_block(
        &data,
        &pinned,
        BlockSource::Rpc,
        false,
        &mut adapter.producers,
        |_, _| panic!("a repeat is never relayed"),
    );
    assert_eq!(feedback, Feedback::BlockKnown(block_root));
    assert_eq!(block_stages(&mut sink), [(block_root, BlockStage::AlreadyKnown)]);
}

/// A timely block imported before its slot's tick still takes the proposer
/// boost: the store time advances before the block joins, as in the spec.
#[cfg(feature = "ef_tests")]
#[test]
fn block_before_slot_tick_takes_proposer_boost() {
    let (pre_ssz, block_ssz, _) = sanity_fixture("attestation");
    let state = BeaconState::from_checkpoint(&pre_ssz, &SpecConfig::mainnet(), &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, mut gp, _rp, _spine, mut adapter) =
        tile_with_producers_on(slot - 1, state, SpecConfig::mainnet());
    tile.fork_choice.set_proposer_boost(tile.head_block_root());

    tile.ticker.set_current_slot(slot);
    let (data, read) = publish_block_bytes(&mut gp, &block_ssz);
    let pinned = tile.reader.acquire_in::<routes::PersistCaches>(read);
    let feedback = tile.apply_block(
        &data,
        &pinned,
        BlockSource::Gossip,
        true,
        &mut adapter.producers,
        |_, _| {},
    );

    assert_eq!(feedback, Feedback::BlockImported(tile.fork_choice.proposer_boost_root()));
}

/// Fulu requires the execution timestamp and the active blob limit before a
/// block is propagated. The STF checks both, but that runs after the relay.
#[test]
fn payload_timestamp_and_blob_count_are_checked_before_relay() {
    const PARENT_SLOT: u64 = 10;
    let slot = PARENT_SLOT + 1;

    let spec = SpecConfig::mainnet();
    let max_blobs = spec.blob_params_at(0).max_blobs_per_block as usize;
    // The test state's genesis_time is 0, so the stamp is purely slot-derived.
    let good_stamp = slot * spec.seconds_per_slot();

    for (stamp, commitments, want_accepted) in [
        (good_stamp, max_blobs, true),
        (good_stamp + 1, 0, false),
        (good_stamp - 1, 0, false),
        (good_stamp, max_blobs + 1, false),
    ] {
        let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(PARENT_SLOT + 2);
        seed_tile(&mut tile, 4, PARENT_SLOT);
        tile.sync_target = SyncUpdate::Following;

        let bytes = fulu_block_with_payload(slot, stamp, commitments);
        let (data, read) = publish_block_bytes(&mut gp, &bytes);

        let mut relayed = false;
        let pinned = tile.reader.acquire_in::<routes::PersistCaches>(read);
        let feedback = tile.apply_block(
            &data,
            &pinned,
            BlockSource::Gossip,
            true, // the signature is not what these cases are about
            &mut adapter.producers,
            |_, _| relayed = true,
        );

        // The well-formed case still fails the STF (synthetic parent root), so
        // only the precheck rejections are observable through the feedback.
        if !want_accepted {
            assert!(
                matches!(feedback, Feedback::Reject { .. }),
                "stamp={stamp} commitments={commitments}: {feedback:?}"
            );
        }
        assert_eq!(
            relayed, want_accepted,
            "stamp={stamp} commitments={commitments}: relay must follow the precheck"
        );
    }
}

/// `empty_block` on the anchor at `slot`, its payload stamped `timestamp` and
/// followed by `n_commitments` (zeroed) blob commitments.
fn fulu_block_with_payload(slot: u64, timestamp: u64, n_commitments: usize) -> Vec<u8> {
    let mut b = empty_block();
    b[100..108].copy_from_slice(&slot.to_le_bytes());
    b[116..148].copy_from_slice(&ANCHOR_ROOT);

    let payload = BODY + BEACON_BLOCK_BODY_FIXED;
    b[payload + 428..payload + 436].copy_from_slice(&timestamp.to_le_bytes());

    let commitments_at = payload + EXECUTION_PAYLOAD_FIXED;
    let commitments_len = n_commitments * BYTES_PER_KZG_COMMITMENT;
    b.splice(commitments_at..commitments_at, std::iter::repeat_n(0u8, commitments_len));
    put_u32(&mut b, BODY + 392, commitments_at - BODY + commitments_len); // execution_requests
    b
}

/// Non-canonical re-encoding of a Fulu block with the same field contents:
/// a 4-byte gap between the body's fixed part and its first list, every body
/// offset shifted past it.
fn body_with_gap(block: &[u8]) -> Vec<u8> {
    let mut b = block.to_vec();
    let gap = BODY + BEACON_BLOCK_BODY_FIXED;
    b.splice(gap..gap, [0u8; 4]);
    for off in [200, 204, 208, 212, 216, 380, 384, 388, 392] {
        let at = BODY + off;
        let v = u32::from_le_bytes(b[at..at + 4].try_into().unwrap()) as usize;
        put_u32(&mut b, at, v + 4);
    }
    b
}

/// The gap re-encoding hashes to the honest body root, so the proposer's
/// signature still verifies over it; only the canonical check stands between
/// it and a relay that every strict peer would penalise.
#[test]
fn non_canonical_body_is_rejected_before_relay() {
    const PARENT_SLOT: u64 = 10;
    let slot = PARENT_SLOT + 1;
    let stamp = slot * SpecConfig::mainnet().seconds_per_slot();

    let honest = fulu_block_with_payload(slot, stamp, 0);
    let gapped = body_with_gap(&honest);
    assert_eq!(
        ssz_hash::hash_tree_root_body_fulu(&honest[BODY..]),
        ssz_hash::hash_tree_root_body_fulu(&gapped[BODY..]),
        "the attack premise: the gap is invisible to the hash"
    );

    for (bytes, want_reject) in [(honest, false), (gapped, true)] {
        let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(PARENT_SLOT + 2);
        seed_tile(&mut tile, 4, PARENT_SLOT);
        tile.sync_target = SyncUpdate::Following;
        let (data, read) = publish_block_bytes(&mut gp, &bytes);

        let mut relayed = false;
        let pinned = tile.reader.acquire_in::<routes::PersistCaches>(read);
        let feedback = tile.apply_block(
            &data,
            &pinned,
            BlockSource::Gossip,
            true,
            &mut adapter.producers,
            |_, _| relayed = true,
        );

        assert_eq!(
            matches!(feedback, Feedback::Reject { block_root: None, .. }),
            want_reject,
            "{feedback:?}"
        );
        assert_eq!(relayed, !want_reject, "relay must follow the canonical check");
    }
}

/// Spec: a block must sit strictly after the finalized checkpoint's start
/// slot, not merely in or after its epoch.
#[test]
fn block_at_the_finalized_start_slot_is_ignored() {
    const PARENT_SLOT: u64 = 31;
    let finalized_slot = SLOTS_PER_EPOCH;

    for (slot, want_ignore) in [(finalized_slot, true), (finalized_slot + 1, false)] {
        let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(slot + 1);
        seed_tile(&mut tile, 4, PARENT_SLOT);
        tile.sync_target = SyncUpdate::Following;
        let finalized = Checkpoint { epoch: 1, ..tile.fork_choice.finalized_checkpoint() };
        tile.fork_choice.set_finalized_checkpoint(finalized);

        let stamp = slot * SpecConfig::mainnet().seconds_per_slot();
        let bytes = fulu_block_with_payload(slot, stamp, 0);
        let (data, read) = publish_block_bytes(&mut gp, &bytes);
        let pinned = tile.reader.acquire_in::<routes::PersistCaches>(read);
        let feedback = tile.apply_block(
            &data,
            &pinned,
            BlockSource::Gossip,
            true,
            &mut adapter.producers,
            |_, _| {},
        );

        assert_eq!(matches!(feedback, Feedback::Ignore), want_ignore, "slot {slot}: {feedback:?}");
    }
}

/// Fixture bypass: signature checking is skipped to isolate proposer lookup.
/// Past the parent's lookahead the proposer comes from the block's epoch-start
/// state, and a wrong one is rejected before the transition.
#[test]
fn block_relay_requires_the_expected_proposer() {
    const PARENT_SLOT: u64 = 10;
    const VALIDATORS: u64 = 4;
    let last_in_window = PROPOSER_LOOKAHEAD_SIZE as u64 - 1;
    for target in
        [SyncUpdate::Following, SyncUpdate::SyncingHead { head_slot: 400, head_root: [9; 32] }]
    {
        for slot in
            [PARENT_SLOT + 1, last_in_window, last_in_window + 1, last_in_window + SLOTS_PER_EPOCH]
        {
            for want_relay in [true, false] {
                let (mut tile, mut gp, _rp, mut spine, mut adapter) = tile_with_producers(slot);
                seed_tile(&mut tile, VALIDATORS as usize, PARENT_SLOT);
                tile.sync_target = target;
                adapter.consume(|_: PeerEvent, _| {});

                let epoch_start = tile.epoch_start_state(tile.states.last_applied(), slot);
                let expected = tile.states.expected_proposer(epoch_start, slot).unwrap();
                let proposer = if want_relay { expected } else { (expected + 1) % VALIDATORS };

                let stamp = slot * SpecConfig::mainnet().seconds_per_slot();
                let mut bytes = fulu_block_with_payload(slot, stamp, 0);
                bytes[108..116].copy_from_slice(&proposer.to_le_bytes());
                let msg = gossip_msg(&mut gp, &bytes, GossipTopic::BeaconBlock);
                let msg_seq = msg.ssz.seq();
                let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
                engine_requests(&mut sink);
                assert!(tile.handle_gossip(msg.ssz, msg, true, &mut adapter.producers));

                let mut relays = Vec::new();
                adapter.consume(|event: PeerEvent, _| {
                    if let PeerEvent::SendGossip { topic, ssz, .. } = event {
                        assert_eq!(topic, GossipTopic::BeaconBlock);
                        relays.push(ssz.seq());
                    }
                });
                assert_eq!(
                    relays,
                    if want_relay { vec![msg_seq] } else { vec![] },
                    "{target:?}, slot {slot}, proposer {proposer}"
                );
                let sent_payload = engine_requests(&mut sink)
                    .iter()
                    .any(|request| matches!(request, EngineReq::NewPayload(_)));
                let applies = want_relay && target == SyncUpdate::Following;
                assert_eq!(sent_payload, applies, "{target:?}, slot {slot}, proposer {proposer}");
            }
        }
    }
}

#[test]
fn block_known_parent_bad_sig_rejected() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 128, 10);

    // Known latest_block_header → derive a realistic parent_root and
    // anchor fork choice on it.
    let genesis_header = BeaconBlockHeader {
        slot: 10,
        proposer_index: 0,
        parent_root: [0u8; 32],
        state_root: [0x01; 32],
        body_root: [0u8; 32],
    };
    {
        // Roll a fresh slot fork off the anchor with the known header set
        // on the writer, commit, and repoint the head bundle's slot index
        // — append-only, no re-open of the published anchor fork.
        let new_slot_idx = {
            let head = tile.states.last_applied();
            let mut g = tile.states.owner().write();
            let mut sw = g.slot_states.roll_from(head.slot_idx);
            sw.state_mut().latest_block_header = genesis_header;
            sw.commit()
        };
        tile.states.last_applied_mut().slot_idx = new_slot_idx;
    }
    let parent_root = hash_tree_root_block_header(&genesis_header);

    let cp = Checkpoint { epoch: 0, root: parent_root };
    tile.fork_choice = ForkChoice::init(
        cp,
        cp,
        10,
        parent_root,
        state_root_of(parent_root),
        AnchorPayload::PreGloas([0u8; 32]),
        tile.states.last_applied(),
        0,
        tile.spec.gloas_fork_epoch,
    );

    // Valid structure, zeroed BLS signature → precheck reaches and fails
    // signature verification, so no fork-choice node is added.
    let mut buf = empty_block();
    buf[100..108].copy_from_slice(&11u64.to_le_bytes()); // slot
    buf[108..116].copy_from_slice(&0u64.to_le_bytes()); // proposer_index
    buf[116..148].copy_from_slice(&parent_root); // parent_root

    let _ = tile.try_apply_block(&buf, |_| {});

    assert_eq!(tile.fork_choice.blocks().count(), 1);
}

/// The EL's verdict on a staged block arrives while the block waits for its
/// columns, before it is in fork choice. An INVALID must still drop it, or it
/// imports optimistic once its columns land and can become head.
#[test]
fn el_invalid_drops_staged_block() {
    const S_ROOT: B256 = [0x05; 32];
    let mut forks = ThreeForks::new();
    let (mut spine, mut adapter) = spine_adapter(&forks.tile);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: BeaconStateEvent, _| {});
    let mut producer = TCache::producer(TCacheId::ControlProcessing, 1 << 12);
    forks.stage(&mut producer, S_ROOT, D_ROOT, forks.d_id, 3);

    let verdict = EngineResp::NewPayload(EngineNewPayloadResp {
        block_root: S_ROOT,
        status: PayloadValidationStatus::Invalid,
        latest_valid_hash: None,
    });
    forks.tile.handle_engine_response(verdict, &mut adapter.producers);

    assert!(!forks.tile.pending_blocks.is_staged(&S_ROOT), "no longer waiting");
    let mut rejected = Vec::new();
    sink.consume(|event: BeaconStateEvent, _| {
        if let BeaconStateEvent::BlockRejected { block_root, .. } = event {
            rejected.push(block_root);
        }
    });
    assert_eq!(rejected, [S_ROOT], "the peer that served it is told");
}

/// The latest valid hash also judges the imported payloads the staged block
/// builds on. A hash that names none of them judges only the staged block.
#[test]
fn el_invalid_staged_block_judges_its_imported_ancestors() {
    use ExecutionStatus::{Invalid, Optimistic, Valid};

    const S_ROOT: B256 = [0x05; 32];
    for (latest_valid_hash, f_status, d_status, head) in [
        (Some(payload_hash_of(F_ROOT)), Valid, Invalid, F_ROOT),
        (Some(payload_hash_of(D_ROOT)), Valid, Valid, D_ROOT),
        (Some(payload_hash_of(F2_ROOT)), Optimistic, Optimistic, D_ROOT),
        (None, Optimistic, Optimistic, D_ROOT),
    ] {
        let mut forks = ThreeForks::new();
        forks.tile.fork_choice.set_justified_checkpoint(Checkpoint { epoch: 0, root: F_ROOT });
        let (_spine, mut adapter) = spine_adapter(&forks.tile);
        let mut producer = TCache::producer(TCacheId::ControlProcessing, 1 << 12);
        forks.stage(&mut producer, S_ROOT, D_ROOT, forks.d_id, 3);
        assert_eq!(forks.tile.fork_choice.find_head(), D_ROOT);

        let verdict = EngineResp::NewPayload(EngineNewPayloadResp {
            block_root: S_ROOT,
            status: PayloadValidationStatus::Invalid,
            latest_valid_hash,
        });
        forks.tile.handle_engine_response(verdict, &mut adapter.producers);

        let fork_choice = &forks.tile.fork_choice;
        let status = |root| fork_choice.block(&root).expect("imported").execution_status;
        assert_eq!(status(F_ROOT), f_status, "F, {latest_valid_hash:?}");
        assert_eq!(status(D_ROOT), d_status, "D, {latest_valid_hash:?}");
        assert_eq!(status(F2_ROOT), Optimistic, "F2, {latest_valid_hash:?}");
        assert_eq!(fork_choice.find_head(), head, "{latest_valid_hash:?}");
        assert_eq!(forks.tile.head_block_root(), head, "{latest_valid_hash:?}");
    }
}

/// `newPayload` leaves before the transition runs, so an INVALID can follow a
/// failed transition. Its latest valid hash judges the imported ancestors only
/// when the payload builds on the parent's: a proposer could otherwise fork the
/// payload chain below a good payload to condemn it.
#[test]
fn el_invalid_after_a_failed_transition_judges_the_payload_chain_it_extends() {
    use ExecutionStatus::{Invalid, Optimistic, Valid};

    const TIMESTAMP: usize = 32 + 20 + 32 + 32 + 256 + 32 + 8 + 8 + 8;
    for (payload_parent, f_status, d_status, head) in
        [(D_ROOT, Valid, Invalid, F_ROOT), (F_ROOT, Optimistic, Optimistic, D_ROOT)]
    {
        let mut forks = ThreeForks::new();
        forks.tile.fork_choice.set_justified_checkpoint(Checkpoint { epoch: 0, root: F_ROOT });
        forks.tile.ticker.set_since_genesis_ms(3 * 12_000);
        let (_spine, mut adapter) = spine_adapter(&forks.tile);

        let mut block = empty_block_at(3, 0, D_ROOT);
        let payload = BODY + BEACON_BLOCK_BODY_FIXED;
        block[payload..payload + 32].copy_from_slice(&payload_hash_of(payload_parent));
        block[payload + TIMESTAMP..payload + TIMESTAMP + 8]
            .copy_from_slice(&(3 * 12u64).to_le_bytes());
        let mut producer = TCache::producer(TCacheId::ControlProcessing, 1 << 12);
        let (data, read) = publish_block_bytes(&mut producer, &block);
        let pinned = forks.tile.reader.acquire_in::<routes::PersistCaches>(read);
        let feedback = forks.tile.apply_block(
            &data,
            &pinned,
            BlockSource::Gossip,
            true,
            &mut adapter.producers,
            |_, _| {},
        );
        let Feedback::Reject { block_root: Some(block_root), .. } = feedback else {
            panic!("the transition fails: {feedback:?}");
        };
        assert!(forks.tile.pending_blocks.failed_transition(&block_root));

        let verdict = EngineResp::NewPayload(EngineNewPayloadResp {
            block_root,
            status: PayloadValidationStatus::Invalid,
            latest_valid_hash: Some(payload_hash_of(F_ROOT)),
        });
        forks.tile.handle_engine_response(verdict, &mut adapter.producers);

        let fork_choice = &forks.tile.fork_choice;
        let status = |root| fork_choice.block(&root).expect("imported").execution_status;
        assert_eq!(status(F_ROOT), f_status);
        assert_eq!(status(D_ROOT), d_status);
        assert_eq!(fork_choice.find_head(), head);
    }
}

/// Spec optimistic sync: a block whose parent's payload is INVALIDATED must not
/// be imported. The parent can turn invalid while the block waits.
#[test]
fn staged_block_is_rejected_on_release_when_its_parent_turned_invalid() {
    const S_ROOT: B256 = [0x05; 32];
    let mut forks = ThreeForks::new();
    let (mut spine, mut adapter) = spine_adapter(&forks.tile);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: BeaconStateEvent, _| {});
    let mut producer = TCache::producer(TCacheId::ControlProcessing, 1 << 12);
    forks.stage(&mut producer, S_ROOT, D_ROOT, forks.d_id, 3);

    forks.tile.fork_choice.on_payload_invalid(&D_ROOT, None);
    forks.tile.handle_data_columns_available(S_ROOT, 3, &mut adapter.producers);

    assert!(!forks.tile.fork_choice.contains(&S_ROOT), "not imported");
    assert_eq!(
        forks.tile.pending_blocks.rejected_reason(&S_ROOT),
        Some(RejectReason::InvalidPayload)
    );
    let (mut rejected, mut persisted) = (Vec::new(), 0);
    sink.consume(|event: BeaconStateEvent, _| match event {
        BeaconStateEvent::BlockRejected { block_root, .. } => rejected.push(block_root),
        BeaconStateEvent::PersistBlock { .. } => persisted += 1,
        _ => {}
    });
    assert_eq!((rejected, persisted), (vec![S_ROOT], 0));
}

#[test]
fn el_valid_is_kept_on_a_staged_block() {
    const S_ROOT: B256 = [0x05; 32];
    let mut forks = ThreeForks::new();
    let (_spine, mut adapter) = spine_adapter(&forks.tile);
    let mut producer = TCache::producer(TCacheId::ControlProcessing, 1 << 12);
    forks.stage(&mut producer, S_ROOT, D_ROOT, forks.d_id, 3);

    let verdict = EngineResp::NewPayload(EngineNewPayloadResp {
        block_root: S_ROOT,
        status: PayloadValidationStatus::Valid,
        latest_valid_hash: None,
    });
    forks.tile.handle_engine_response(verdict, &mut adapter.producers);
    assert!(forks.tile.pending_blocks.is_staged(&S_ROOT), "Valid does not drop the hold");
    let staged = forks.tile.pending_blocks.mark_available(S_ROOT, 3).expect("released");
    assert!(staged.el_valid);
}

/// Once dropped, an EL-invalid staged block is nowhere: not in fork choice,
/// not staged. Without a memory of the rejection its next child would chase
/// it by root, the re-fetched copy would stage and fail the EL again, and
/// every round would restart range sync.
#[test]
fn el_invalid_staged_block_is_remembered_as_rejected() {
    const S_ROOT: B256 = [0x05; 32];
    let mut forks = ThreeForks::new();
    let (_spine, mut adapter) = spine_adapter(&forks.tile);
    let mut producer = TCache::producer(TCacheId::ControlProcessing, 1 << 12);
    forks.stage(&mut producer, S_ROOT, D_ROOT, forks.d_id, 3);

    let verdict = EngineResp::NewPayload(EngineNewPayloadResp {
        block_root: S_ROOT,
        status: PayloadValidationStatus::Invalid,
        latest_valid_hash: None,
    });
    forks.tile.handle_engine_response(verdict, &mut adapter.producers);

    forks.tile.ticker.set_since_genesis_ms(4 * 12_000);
    let child = empty_block_at(4, 0, S_ROOT);
    let Err(err) = forks.tile.parse_and_verify_block(&child, false) else {
        panic!("a child of the rejected block is not parked");
    };
    assert!(matches!(err, PrecheckError::ParentRejected {
        parent_root: S_ROOT,
        reason: RejectReason::InvalidPayload,
        ..
    }));
    assert_eq!(err.feedback(), Feedback::Ignore, "spec: parent valid, its payload invalid");
}

/// Spec `beacon_block` gossip: a parent that failed its state transition never
/// reached the EL, so its child is a REJECT; only an EL-invalid payload on a
/// consensus-valid parent is an IGNORE.
#[test]
fn child_of_transition_failed_block_is_rejected() {
    const X_ROOT: B256 = [0x06; 32];
    let mut forks = ThreeForks::new();
    forks.tile.pending_blocks.reject(X_ROOT, 3, RejectReason::FailedTransition, None);

    forks.tile.ticker.set_since_genesis_ms(4 * 12_000);
    let child = empty_block_at(4, 0, X_ROOT);
    let Err(err) = forks.tile.parse_and_verify_block(&child, false) else {
        panic!("a child of the rejected block is not parked");
    };
    assert!(matches!(err, PrecheckError::ParentRejected {
        parent_root: X_ROOT,
        reason: RejectReason::FailedTransition,
        ..
    }));
    assert!(matches!(
        err.feedback(),
        Feedback::Reject { block_root: Some(r), .. } if r == block_root_fulu(&child)
    ));
}

/// At or below a finalized target nothing waits for its columns, and range
/// sync re-delivers the staged slots; a copy left staged would answer that
/// delivery with `AwaitingData` and the slot would never be covered. Above
/// the target the columns are still fetched, so the DA gate stays.
#[test]
fn a_finalized_target_drops_staged_blocks_at_or_below_it() {
    const S_ROOT: B256 = [0x05; 32];
    const T_ROOT: B256 = [0x06; 32];
    let mut forks = ThreeForks::new();
    let (_spine, mut adapter) = spine_adapter(&forks.tile);
    let mut producer = TCache::producer(TCacheId::ControlProcessing, 1 << 12);
    forks.stage(&mut producer, S_ROOT, D_ROOT, forks.d_id, 3);
    forks.stage(&mut producer, T_ROOT, D_ROOT, forks.d_id, 2 * SLOTS_PER_EPOCH + 1);

    let head = SyncUpdate::SyncingHead { head_root: [9; 32], head_slot: 40 };
    forks.tile.on_sync_update(head, &mut adapter.producers);
    assert!(forks.tile.pending_blocks.is_staged(&S_ROOT), "a head target keeps the DA gate");

    let finalized = SyncUpdate::SyncingFinalized { target_epoch: 2, target_root: [8; 32] };
    forks.tile.on_sync_update(finalized, &mut adapter.producers);
    assert!(!forks.tile.pending_blocks.is_staged(&S_ROOT), "a finalized target lifts it");
    assert!(forks.tile.pending_blocks.is_staged(&T_ROOT), "but not above the target");
}

/// The columns tile and range sync still fetch columns above a finalized
/// target, so a blob block there must wait for them.
#[test]
fn a_finalized_target_keeps_the_da_gate_above_it() {
    let mut forks = ThreeForks::new();
    let (_spine, mut adapter) = spine_adapter(&forks.tile);
    let finalized = SyncUpdate::SyncingFinalized { target_epoch: 2, target_root: [8; 32] };
    forks.tile.on_sync_update(finalized, &mut adapter.producers);

    let floor = 2 * SLOTS_PER_EPOCH;
    assert!(!forks.tile.columns_pending(&[0x05; 32], floor), "the target slot is settled");
    assert!(forks.tile.columns_pending(&[0x05; 32], floor + 1));
}

/// Availability is announced once, so it must outlive a release the caller
/// could not import: the re-fetched copy still finds its columns available.
#[test]
fn availability_outlives_a_failed_release() {
    const S_ROOT: B256 = [0x05; 32];
    let mut forks = ThreeForks::new();
    let mut producer = TCache::producer(TCacheId::ControlProcessing, 1 << 12);
    forks.stage(&mut producer, S_ROOT, D_ROOT, forks.d_id, 3);

    let held = &mut forks.tile.pending_blocks;
    assert!(held.mark_available(S_ROOT, 3).is_some(), "the held block is released");
    assert!(held.is_available(&S_ROOT), "availability is kept until finalization");
}

fn block_with_columns(tile: &BeaconStateTile, fork: BlockFork) -> ParsedBlock {
    ParsedBlock {
        header: BeaconBlockHeader {
            slot: 11,
            proposer_index: 0,
            parent_root: ANCHOR_ROOT,
            state_root: [0u8; 32],
            body_root: [0u8; 32],
        },
        block_root: [0x0C; 32],
        has_data_columns: true,
        parent_state_id: tile.states.last_applied(),
        fork,
        parent_payload_status: PayloadStatus::Full,
    }
}

#[test]
fn fulu_block_with_blobs_waits_for_its_columns() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 10);
    let fulu = BlockFork::Fulu { payload_roots: Default::default() };
    assert!(tile.waits_for_columns(&block_with_columns(&tile, fulu)));
}

#[test]
fn gloas_block_with_bid_commitments_imports_without_its_columns() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 10);
    assert!(!tile.waits_for_columns(&block_with_columns(&tile, BlockFork::Gloas)));
}

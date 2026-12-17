//! Bootstraps `BeaconStateTile` from a real mainnet finalized state and
//! applies the following blocks. Fixtures are gitignored; fetch with
//! `make -C crates/e2e checkpoint-fixtures`.

use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use silver_beacon_state::tile::{BeaconStateTile, Feedback, ValidatorCustody};
use silver_beacon_state_data::{
    BeaconState, BeaconStateOwner, CheckpointChunk, CheckpointState, SpecConfig,
    decode_checkpoint_pubkeys, hash_tree_root_block_header,
};
use silver_common::{NodeId, TCache, TCacheId, TCacheProducer, TCacheTable, ticker::SlotTicker};
use silver_e2e::{mainnet_api::fetch_canonical_state_root, perf::BlockFixtures};

/// Pull the full checkpoint (state SSZ + pubkeys sidecar) out of `bs` through
/// the production cursor path: publish an anchor so the reader has a
/// snapshot, then step `checkpoint_chunk` to completion.
fn checkpoint_via_cursor(bs: BeaconState) -> (Vec<u8>, Vec<u8>) {
    let mut owner = BeaconStateOwner::new(bs);
    let anchor = owner.roll_fresh();
    owner.publish_state_id(anchor);
    let reader = owner.reader();

    let mut cursor = reader.begin_checkpoint().expect("snapshot published");
    let (mut state_out, mut pubkeys_out, mut buf) = (Vec::new(), Vec::new(), Vec::new());
    loop {
        match reader.checkpoint_chunk(&mut cursor, &mut buf).expect("chunk") {
            CheckpointChunk::Ssz => state_out.extend_from_slice(&buf),
            CheckpointChunk::Pubkeys => pubkeys_out.extend_from_slice(&buf),
            CheckpointChunk::Restarted => {
                state_out.clear();
                pubkeys_out.clear();
            }
            CheckpointChunk::Done => return (state_out, pubkeys_out),
        }
    }
}

#[test]
fn checkpoint_with_pubkeys_loads() {
    let Ok(home) = std::env::var("HOME") else {
        eprintln!("skipping: HOME unset");
        return;
    };
    let root = PathBuf::from(home).join(".local/silver/finalized_checkpoints");
    let Ok(entries) = std::fs::read_dir(&root) else {
        eprintln!("skipping: {} absent", root.display());
        return;
    };

    let mut seen = 0;
    for entry in entries.flatten() {
        let dir = entry.path();
        let Some(slot) = dir.file_name().and_then(|s| s.to_str()).map(str::to_owned) else {
            continue;
        };
        let Ok(ssz) = std::fs::read(dir.join(format!("{slot}.ssz"))) else {
            continue;
        };
        seen += 1;

        match std::fs::read(dir.join(format!("{slot}.pubkeys"))) {
            Ok(raw) => {
                let pubkeys = decode_checkpoint_pubkeys(&raw).expect("decode pubkeys");
                BeaconState::decompose(&ssz, &SpecConfig::mainnet(), Some(&pubkeys))
                    .expect("decompose with pubkeys");
                eprintln!("slot {slot}: ok (with pubkeys)");
            }
            Err(_) => {
                BeaconState::decompose(&ssz, &SpecConfig::mainnet(), None).expect("decompose");
                eprintln!("slot {slot}: ok (no pubkeys)");
            }
        }
    }

    if seen == 0 {
        eprintln!("skipping: no checkpoints under {}", root.display());
    }
}

/// Cold `decompose` (sqrt-decompress every 48-byte pubkey) vs
/// `decompose_with_pubkeys` (deserialize the 96-byte sidecar, no sqrt) on the
/// mainnet checkpoint at the workspace root. Ignored manual bench; the sidecar
/// is built in-memory up front (decompose once → re-encode → decode) so no
/// sidecar fixture is needed. `CHECKPOINT_SSZ` overrides the state path,
/// `DECOMPOSE_BENCH_ITERS` the iteration count.
#[test]
#[ignore]
fn decompose_pubkeys_bench() {
    let ssz_path = std::env::var("CHECKPOINT_SSZ").map(PathBuf::from).unwrap_or_else(|_| {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../finalized_state.ssz")
    });
    let Ok(ssz) = std::fs::read(&ssz_path) else {
        eprintln!("skipping: {} absent", ssz_path.display());
        return;
    };
    let spec = SpecConfig::mainnet();
    let iters: u32 =
        std::env::var("DECOMPOSE_BENCH_ITERS").ok().and_then(|s| s.parse().ok()).unwrap_or(3);

    // Prepare the decompressed-pubkey sidecar once (untimed): decompose, then
    // pull the sidecar bytes back out through the checkpoint cursor and decode
    // them — exactly the bytes the persist path would write/read.
    let pubkeys = {
        let bs = BeaconState::decompose(&ssz, &spec, None).expect("prep decompose");
        let (_, sidecar) = checkpoint_via_cursor(bs);
        decode_checkpoint_pubkeys(&sidecar).expect("decode pubkeys")
    };
    eprintln!("bench: {} validators, ssz {} MiB, {iters} iters", pubkeys.len(), ssz.len() >> 20,);

    let bench = |with_pubkeys: bool| {
        let mut total = Duration::ZERO;
        for _ in 0..iters {
            let sidecar = with_pubkeys.then_some(pubkeys.as_slice());
            let t = Instant::now();
            BeaconState::decompose(&ssz, &spec, sidecar).expect("decompose");
            total += t.elapsed();
        }
        total / iters
    };

    let cold = bench(false);
    let warm = bench(true);
    eprintln!("decompose                {cold:>12.2?}");
    eprintln!("decompose_with_pubkeys   {warm:>12.2?}");
    eprintln!("speedup                  {:>11.2}x", cold.as_secs_f64() / warm.as_secs_f64());
}

#[test]
fn finalized_state_loads() {
    let dir = BlockFixtures::checkpoints();
    let state_path = dir.root().finalized_state();
    let Ok(ssz) = std::fs::read(&state_path) else {
        eprintln!(
            "skipping: {} not present (run `make -C crates/e2e checkpoint-fixtures`)",
            state_path.display()
        );
        return;
    };

    let mut blocks = dir.read_sorted_next_blocks();
    let checkpoint = CheckpointState::trusted(&ssz, &SpecConfig::mainnet(), &[]);
    let checkpoint_slot = checkpoint.state().slot_states.finalized_view().slot_number();
    let last_slot = blocks.last().map_or(checkpoint_slot, |(slot, _)| *slot);

    // Keep the checkpoint recent and every fixture block in the past,
    // independent of the date on which the test runs.
    let genesis_time = u64::from_le_bytes(ssz[0..8].try_into().unwrap());
    let mut ticker = SlotTicker::new(genesis_time, &SpecConfig::mainnet(), Duration::from_secs(4));
    ticker.set_current_slot(last_slot + 1);
    let gossip_p = TCache::producer(TCacheId::ControlProcessing, 1 << 20);
    let rpc_p = TCache::producer(TCacheId::NetworkProcessing, 1 << 20);
    let engine_resp_p = TCache::producer(TCacheId::BoundaryProcessing, 1 << 24);
    let delivery_p = TCache::producer(TCacheId::StorageDelivery, 1 << 20);
    let columns_p = TCache::producer(TCacheId::ControlSlot, 1 << 16);
    let frames = TCache::producer(TCacheId::ControlGossip, 1 << 16);
    let tcaches = TCacheTable::from_iter(
        [&gossip_p, &rpc_p, &engine_resp_p, &delivery_p, &columns_p, &frames]
            .map(|p| p.cache_ref()),
    );

    let mut tile = BeaconStateTile::new(
        ticker,
        Arc::new(silver_beacon_state_data::SpecConfig::mainnet()),
        &silver_config::SyncingConfig::default(),
        tcaches,
        TCache::producer(TCacheId::BeaconStateHandoff, 1 << 25),
        true,
        checkpoint,
        None,
        silver_config::EngineConfig::default().get_payload_timeout(),
        ValidatorCustody::new(NodeId::new(&[0; 32]), 8),
        0,
    );
    tile.open_tcaches().unwrap();

    let head = tile.head_block_root();
    assert_ne!(head, [0u8; 32], "head_block_root is zero after bootstrap");
    assert_eq!(tile.fork_choice_head(), head, "find_head should return head_block_root");

    // Regression: bootstrap must patch `latest_block_header.state_root` before
    // hashing, otherwise the head root is the raw-header hash.
    let bs = BeaconState::decompose(&ssz, &SpecConfig::mainnet(), None).expect("decompose");

    // Round-trip gate: re-encoding the decomposed state must reproduce the
    // exact canonical SSZ bytes it came from.
    let mut reencoded = Vec::with_capacity(bs.ssz_len());
    bs.encode_ssz(&mut reencoded).expect("encode_ssz");
    if reencoded != ssz {
        let at = reencoded.iter().zip(&ssz).position(|(a, b)| a != b);
        panic!(
            "re-encoded SSZ differs from original: first mismatch at {:?} (lens {} vs {})",
            at,
            reencoded.len(),
            ssz.len(),
        );
    }

    let raw_header = bs.slot_states.finalized_view().state().latest_block_header;

    // Same gate via the chunked checkpoint-cursor path (the live persist's
    // path — ~18 validators chunks at mainnet scale, plus the pubkeys
    // sidecar stage). Must also reproduce the original bytes.
    let (streamed, _) = checkpoint_via_cursor(bs);
    if streamed != ssz {
        let at = streamed.iter().zip(&ssz).position(|(a, b)| a != b);
        panic!(
            "chunk-streamed SSZ differs from original: first mismatch at {:?} (lens {} vs {})",
            at,
            streamed.len(),
            ssz.len(),
        );
    }

    if raw_header.state_root == [0u8; 32] {
        let raw_root = hash_tree_root_block_header(&raw_header);
        assert_ne!(
            head, raw_root,
            "bootstrap returned the raw-header hash; it should patch state_root first",
        );
    }

    if blocks.is_empty() {
        eprintln!(
            "skipping next-block apply: no next_block_*.ssz fixtures in {}",
            dir.root().path().display()
        );
        return;
    }

    let mut prev_block_root = head;
    for (block_slot, block_ssz) in blocks.drain(..) {
        // parent_root sits at offset 116 in SignedBeaconBlock SSZ.
        let parent_root: [u8; 32] = block_ssz[116..148].try_into().unwrap();
        assert_eq!(
            parent_root,
            prev_block_root,
            "block at slot {block_slot}: parent_root 0x{} != prev block 0x{}",
            hex(&parent_root),
            hex(&prev_block_root),
        );

        let feedback = tile.try_apply_block(&block_ssz, |_| {});
        let Feedback::BlockImported(block_root) = feedback else {
            panic!("block at slot {block_slot} not accepted (got {feedback:?})");
        };
        assert!(
            tile.head_state_slot() >= block_slot,
            "head did not advance to applied block slot {block_slot}",
        );

        prev_block_root = block_root;
    }

    // Cross-check the final post-state root against a canonical beacon API.
    // Silent skip when offline — STF correctness is still covered above.
    let final_slot = tile.head_state_slot();
    match fetch_canonical_state_root(final_slot) {
        Some(expected) => {
            let got = tile.head_state_root();
            assert_eq!(
                got,
                expected,
                "head_state_root mismatch at slot {final_slot}: tile 0x{} vs canonical 0x{}",
                hex(&got),
                hex(&expected),
            );
        }
        None => eprintln!(
            "skipping canonical head_state_root cross-check at slot {final_slot} \
             (network unavailable)"
        ),
    }
}

fn hex(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Bootstrap from an EF pre-state and apply its first block via the tile.
/// If this rejects, the bug is in the tile's bootstrap/apply (not in STF).
#[test]
fn tile_apply_block_ef_fixture() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../beacon_state/tile/consensus-spec-tests/tests/mainnet/fulu/sanity/blocks/pyspec_tests/attestation");
    let pre_path = dir.join("pre.ssz_snappy");
    let block_path = dir.join("blocks_0.ssz_snappy");
    if !pre_path.exists() || !block_path.exists() {
        eprintln!("skipping: EF fixture not present at {}", dir.display());
        return;
    }
    let spec = SpecConfig { fulu_fork_epoch: 0, ..SpecConfig::mainnet() };
    let pre_ssz = snap::raw::Decoder::new()
        .decompress_vec(&std::fs::read(&pre_path).unwrap())
        .expect("snappy pre");
    let block_ssz = snap::raw::Decoder::new()
        .decompress_vec(&std::fs::read(&block_path).unwrap())
        .expect("snappy block");

    // Wall just past the block: far enough that it isn't future-rejected, but
    // close enough that the pre-state stays within its weak-subjectivity period.
    let block_slot = silver_common::ssz_view::SignedBeaconBlockView::slot(&block_ssz);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let ticker =
        SlotTicker::new(now.saturating_sub((block_slot + 1) * 12), &spec, Duration::from_secs(4));
    let gossip_p = TCache::producer(TCacheId::ControlProcessing, 1 << 20);
    let rpc_p = TCache::producer(TCacheId::NetworkProcessing, 1 << 20);
    let engine_resp_p = TCache::producer(TCacheId::BoundaryProcessing, 1 << 24);
    let delivery_p = TCache::producer(TCacheId::StorageDelivery, 1 << 20);
    let columns_p = TCache::producer(TCacheId::ControlSlot, 1 << 16);
    let frames = TCache::producer(TCacheId::ControlGossip, 1 << 16);
    let tcaches = TCacheTable::from_iter(
        [&gossip_p, &rpc_p, &engine_resp_p, &delivery_p, &columns_p, &frames]
            .map(|p| p.cache_ref()),
    );

    let mut tile = BeaconStateTile::new(
        ticker,
        Arc::new(spec.clone()),
        &silver_config::SyncingConfig::default(),
        tcaches,
        TCache::producer(TCacheId::BeaconStateHandoff, 1 << 25),
        true,
        CheckpointState::trusted(&pre_ssz, &spec, &[]),
        None,
        silver_config::EngineConfig::default().get_payload_timeout(),
        ValidatorCustody::new(NodeId::new(&[0; 32]), 8),
        0,
    );
    tile.open_tcaches().unwrap();

    let fb = tile.try_apply_block(&block_ssz, |_| {});
    assert!(
        matches!(fb, Feedback::BlockImported(_)),
        "EF block rejected through tile (bootstrap or apply path is buggy, independent of mainnet scale): {fb:?}",
    );
}

//! End-to-end: peer-manager + beacon-state on one spine. The synthetic peer
//! truncates each `BlocksByRange` request to 2 blocks and completes cleanly,
//! so PM needs two rounds to apply the 4 mainnet blocks pulled by
//! `make checkpoint-fixtures` — the path where a clean terminator must not be
//! read as proof that the unserved remainder is empty. Final head state_root
//! is cross-checked against the canonical mainnet value.

use silver_common::{
    SyncUpdate,
    ssz_view::{SignedBeaconBlockView, StatusView},
};
use silver_control::sync_engine::BATCH;
use silver_e2e::{
    mainnet_api::fetch_canonical_state_root,
    perf::{BlockFixtures, Fixtures},
    utils::{PmBsHarness, block_slot, scan_checkpoint_fixtures},
};

const EXPECTED_BLOCKS: usize = 4;

#[test]
#[ignore = "requires the mainnet perf fixtures from Git LFS"]
fn a_lone_peer_can_recover_after_an_empty_batch() {
    let fixtures = Fixtures::load(BlockFixtures::perf()).unwrap();
    let blocks = &fixtures.blocks[..BATCH as usize];
    let mut h = fixtures.harness();
    let head = blocks.last().unwrap();
    h.connect_peer(head);
    let start = block_slot(&blocks[0]);
    let target = h.sync_target();
    h.drive_batch((start, BATCH), &[]);
    h.pump_ctl();
    assert_eq!(h.selected_head_slot(), fixtures.finalized_slot);
    assert_eq!(h.sync_target(), target);

    h.drive_batch((start, BATCH), blocks);
    h.pump_ctl();
    assert_eq!(h.sync_target(), SyncUpdate::Following);
    assert_eq!(h.selected_head_slot(), block_slot(head));
    assert_eq!(&h.head_state_root(), SignedBeaconBlockView::state_root(head));
}

#[test]
#[ignore]
fn truncated_responses_drive_two_batches_against_real_checkpoint() {
    // Skip cleanly when fixtures are missing or the API is unreachable —
    // either makes the test meaningless rather than failing.
    let Some((checkpoint, blocks)) = scan_checkpoint_fixtures(EXPECTED_BLOCKS) else {
        eprintln!("skipping: run `make -C crates/e2e checkpoint-fixtures` first");
        return;
    };
    let final_slot = block_slot(&blocks[3]);
    let Some(expected_root) = fetch_canonical_state_root(final_slot) else {
        eprintln!("skipping: canonical state_root for slot {final_slot} unavailable");
        return;
    };

    // threshold=1 so a 4-slot-ahead peer qualifies for SyncingHead (the
    // default head_lag_threshold is 32).
    let mut h = PmBsHarness::new(&checkpoint, &blocks[..EXPECTED_BLOCKS]);
    let first_batch_start = StatusView::head_slot(h.local_status()) + 1;
    assert_eq!(first_batch_start, block_slot(&blocks[0]));

    h.connect_peer(&blocks[3]);

    h.drive_batch((first_batch_start, final_slot - first_batch_start + 1), &blocks[0..2]);
    h.pump_ctl();
    assert!(h.head_state_slot() >= block_slot(&blocks[1]));

    // no pump_ctl() after the final batch — Controller would emit
    // SyncUpdate::Following and let the ticker advance head_state_root past the
    // gold value.
    h.drive_batch((block_slot(&blocks[1]) + 1, final_slot - block_slot(&blocks[1])), &blocks[2..4]);

    assert!(h.head_state_slot() >= final_slot);
    assert_eq!(h.head_state_root(), expected_root);
}

/// The first answer carries a real block just beyond the requested end.
/// Deliver EOF to Control before Beacon State reports the rejection.
#[test]
#[ignore = "requires the mainnet perf fixtures from Git LFS"]
fn rejected_range_retries_and_reaches_the_advertised_head() {
    let fixtures = Fixtures::load(BlockFixtures::perf()).unwrap();
    let blocks = &fixtures.blocks;
    let mut h = fixtures.harness();
    h.connect_peer(&blocks[3]);
    let (range, _, id) = h.next_range_request();
    assert_eq!(range.start, block_slot(&blocks[0]));
    assert_eq!(range.count, 4);
    let target = h.sync_target();
    assert!(matches!(target, SyncUpdate::SyncingHead { .. }));

    h.pump_bs();
    h.inject_block(id, range, &blocks[4]);
    h.inject_response_complete(id, range);
    h.pump_ctl();
    h.pump_bs();
    h.pump_ctl();
    assert_eq!(h.sync_target(), target);
    assert_eq!(h.head_state_slot(), fixtures.finalized_slot);

    // These first four blocks advance the state slot, but on this historical
    // checkpoint fork choice still selects the anchor until justification
    // catches up. The target must remain outstanding.
    h.drive_batch((range.start, range.count), &blocks[..4]);
    h.pump_ctl();
    assert_eq!(h.head_state_slot(), block_slot(&blocks[3]));
    assert_eq!(h.selected_head_slot(), fixtures.finalized_slot);
    assert_eq!(h.sync_target(), target);

    let batch = &blocks[..BATCH as usize];
    let head = batch.last().unwrap();
    h.advertise_head(head);
    h.drive_batch((range.start, BATCH), batch);
    h.pump_ctl();
    assert_eq!(h.sync_target(), SyncUpdate::Following);
    assert_eq!(h.selected_head_slot(), block_slot(head));
    assert_eq!(&h.head_state_root(), SignedBeaconBlockView::state_root(head));
}

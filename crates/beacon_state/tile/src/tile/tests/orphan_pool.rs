use silver_config::PendingBounds;

use super::*;
use crate::components::pending_blocks::ORPHAN_TIMEOUT_SLOTS;

#[test]
fn pending_admission_window_bounds() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(50);
    seed_tile(&mut tile, 4, 10);
    let fin = tile.head_finalized_checkpoint().epoch * SLOTS_PER_EPOCH;
    let tol = PendingBounds::default().future_tolerance;
    let mut within = |slot| {
        let msg = gossip_pending(&mut tile, &mut gp, slot);
        let (parent, root) = (root_with(slot, 0x00), root_with(slot, 0xFF));
        tile.buffer_orphan(parent, root, msg, unscheduled(slot, 0), &mut adapter.producers)
    };
    // At/below the finalized boundary: rejected.
    assert!(!within(fin));
    // Above finalized and within the future tolerance: admitted.
    assert!(within(fin + 1));
    assert!(within(50 + tol));
    // Beyond the future tolerance: rejected.
    assert!(!within(50 + tol + 1));
}

/// Buffer an orphan under a distinct missing parent `idx`, just ahead of
/// the head so the slot-distance fallback stays clear. Its own root is in a
/// separate tag namespace so it never collides with another entry.
fn buffer_orphan_idx(
    tile: &mut BeaconStateTile,
    gp: &mut TProducer,
    producers: &mut Producers,
    idx: u64,
) {
    let slot = tile.head_state_slot() + 1;
    park_orphan_idx(tile, gp, producers, idx, unscheduled(slot, idx));
}

fn park_orphan_idx(
    tile: &mut BeaconStateTile,
    gp: &mut TProducer,
    producers: &mut Producers,
    idx: u64,
    proposer_slot: ProposerSlot,
) -> bool {
    let msg = gossip_pending(tile, gp, proposer_slot.slot);
    tile.buffer_orphan(root_with(idx, 0x00), root_with(idx, 0xFF), msg, proposer_slot, producers)
}

/// A block that would park is checked against the head state first: an
/// unsigned one is rejected. Without its parent the head's lookahead does not
/// bind it, as it may sit on a branch with another seed, so one from another
/// proposer still asks for its parent.
#[test]
fn orphan_parks_only_with_its_proposers_signature() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile_with_keys(&mut tile, 4, 10);
    tile.sync_target = SyncUpdate::Following;
    let mut apply = |tile: &mut BeaconStateTile, bytes: &[u8]| {
        let (data, read) = publish_block_bytes(&mut gp, bytes);
        let pinned = tile.reader.acquire_in::<routes::PersistCaches>(read);
        tile.apply_block(
            &data,
            &pinned,
            BlockSource::Gossip,
            false,
            &mut adapter.producers,
            |_, _| panic!("an unimportable block must never be relayed"),
        )
    };

    let signed = empty_block_at(11, 0, [0xFF; 32]);
    let mut unsigned = signed.clone();
    unsigned[4..100].fill(0);
    let feedback = apply(&mut tile, &unsigned);
    assert!(matches!(feedback, Feedback::Reject { .. }), "{feedback:?}");

    let mut other_proposer = signed.clone();
    other_proposer[108..116].copy_from_slice(&1u64.to_le_bytes());
    sign_block(&mut other_proposer);
    let feedback = apply(&mut tile, &other_proposer);
    assert!(matches!(feedback, Feedback::RequestParent { .. }), "{feedback:?}");

    let feedback = apply(&mut tile, &signed);
    assert!(matches!(feedback, Feedback::RequestParent { .. }), "{feedback:?}");
}

/// A parked child's bytes live only in the RPC ring. They are pinned while it
/// is parked, so the ring blocks at the child instead of turning over it, and
/// the replay always finds them.
#[test]
fn parked_orphan_pins_its_bytes_until_replay() {
    const JUNK_BYTES: usize = 1 << 16;
    let (mut tile, _gp, mut rp, mut spine, mut adapter) = tile_with_producers(200);
    seed_tile_with_keys(&mut tile, 4, 10);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: SyncNeed, _| {});
    sink.consume(|_: BeaconStateEvent, _| {});

    let child = empty_block_at(11, 0, A_ROOT);
    let (_, ssz) = publish_block_bytes(&mut rp, &child);
    tile.on_rpc_inbound(live_block_response(ssz), &mut adapter.producers);
    assert_eq!(missing_blocks(&mut sink), [(A_ROOT, 11)], "the child chases its parent");
    assert!(matches!(Published::drain(&mut sink).0.as_slice(), [
        BeaconStateEvent::BlockReceived {
            stage: BlockStage::AwaitParent,
            parent_root: A_ROOT,
            parent_slot: None,
            ..
        }
    ]));

    // Junk responses fail the size check and are released like real traffic;
    // the tail follows them up to the pinned child and the producer blocks.
    let junk = vec![0u8; JUNK_BYTES];
    let mut produced = 0;
    while let Some(mut r) = rp.reserve(JUNK_BYTES, true) {
        r.buffer().unwrap().copy_from_slice(&junk);
        r.increment_offset(JUNK_BYTES);
        tile.on_rpc_inbound(live_block_response(r.read()), &mut adapter.producers);
        tile.reader.free();
        produced += 1;
        assert!(produced <= TEST_RING_BYTES / JUNK_BYTES, "the ring turned over the parked child");
    }
    assert!(missing_blocks(&mut sink).is_empty(), "junk asks for nothing");

    // The parent is still unknown here, so the intact child parks again and
    // chases it; a lapped child would have had to ask for itself.
    tile.replay_blocked(BlockBlocker::ParentImported(A_ROOT), &mut adapter.producers);
    assert_eq!(missing_blocks(&mut sink), [(A_ROOT, 11)], "the replayed child is intact");
    assert_eq!(tile.pending_blocks.orphan_parents(), 1);
}

/// Once its reader runs most of a ring ahead, a parked child's pin is dropped
/// and its bytes go. Its parent's import then asks for it by root.
#[test]
fn lapped_orphan_is_requested_at_its_parents_import() {
    const JUNK_BYTES: usize = 1 << 12;
    let (mut tile, _gp, mut rp, mut spine, mut adapter) = tile_with_producers(200);
    seed_tile_with_keys(&mut tile, 4, 10);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    let parent_root = [0xAAu8; 32];
    let child = empty_block_at(11, 0, parent_root);
    let (_, ssz) = publish_block_bytes(&mut rp, &child);
    tile.on_rpc_inbound(live_block_response(ssz), &mut adapter.producers);

    for _ in 0..2 * TEST_RING_BYTES / JUNK_BYTES {
        let (_, ssz) = publish_block_bytes(&mut rp, &[0; JUNK_BYTES]);
        tile.on_rpc_inbound(live_block_response(ssz), &mut adapter.producers);
        tile.reader.free();
    }
    missing_blocks(&mut sink);
    tile.replay_blocked(BlockBlocker::ParentImported(parent_root), &mut adapter.producers);
    let child_root = silver_common::block_root_fulu(&child);
    assert_eq!(missing_blocks(&mut sink), [(child_root, 11)], "the lost child is fetched again");
    assert_eq!(tile.pending_blocks.orphan_parents(), 0);
}

/// A lapped child is not held, and its fetched copy parks in its place, so
/// the parent's import replays the copy.
#[test]
fn fetched_copy_replaces_a_lapped_orphan() {
    const JUNK_BYTES: usize = 1 << 12;
    let (mut tile, _gp, mut rp, mut spine, mut adapter) = tile_with_producers(200);
    seed_tile_with_keys(&mut tile, 4, 10);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    let parent_root = [0xAAu8; 32];
    let child = empty_block_at(11, 0, parent_root);
    let child_root = silver_common::block_root_fulu(&child);
    let (_, ssz) = publish_block_bytes(&mut rp, &child);
    tile.on_rpc_inbound(live_block_response(ssz), &mut adapter.producers);
    for _ in 0..2 * TEST_RING_BYTES / JUNK_BYTES {
        let (_, ssz) = publish_block_bytes(&mut rp, &[0; JUNK_BYTES]);
        tile.on_rpc_inbound(live_block_response(ssz), &mut adapter.producers);
        tile.reader.free();
    }
    assert!(!tile.pending_blocks.holds(&child_root));

    let (_, ssz) = publish_block_bytes(&mut rp, &child);
    tile.on_rpc_inbound(live_block_response(ssz), &mut adapter.producers);
    let blocker = BlockBlocker::ParentImported(parent_root);
    assert_eq!(tile.pending_blocks.len_of(blocker), 1, "the copy takes the lapped one's place");
    missing_blocks(&mut sink);

    tile.replay_blocked(blocker, &mut adapter.producers);
    assert_eq!(missing_blocks(&mut sink), [(parent_root, 11)], "the replayed copy is intact");
}

/// An orphan whose parent never arrives is dropped `ORPHAN_TIMEOUT_SLOTS`
/// wall slots after the park, releasing its pin, and the parent is asked for
/// again.
#[test]
fn orphans_expire_while_following() {
    let (mut tile, mut gp, _rp, mut spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: SyncNeed, _| {});
    let (parent, block_root) = (root_with(0, 0x00), root_with(0, 0xFF));
    let slot = tile.head_state_slot() + 1;
    let msg = gossip_pending(&mut tile, &mut gp, slot);
    tile.buffer_orphan(parent, block_root, msg, unscheduled(slot, 0), &mut adapter.producers);
    assert_eq!(missing_blocks(&mut sink), [(parent, slot)]);
    let parked_at = tile.ticker.current_slot();

    tile.expire_orphans(parked_at + ORPHAN_TIMEOUT_SLOTS, &mut adapter.producers);
    assert_eq!(tile.pending_blocks.orphan_parents(), 1, "kept within the timeout");
    assert!(missing_blocks(&mut sink).is_empty());

    tile.expire_orphans(parked_at + ORPHAN_TIMEOUT_SLOTS + 1, &mut adapter.producers);
    assert_eq!(tile.pending_blocks.orphan_parents(), 0, "dropped after the timeout");
    assert_eq!(missing_blocks(&mut sink), [(parent, slot)], "the parent is requested again");
}

/// Any registered key can sign orphans the head cannot check. Once old ones
/// fill the pool, a fresh child of a missed parent still parks and asks for
/// its parent, scheduled or not: after a partition heals, the canonical
/// branch's schedule differs from the head's.
#[test]
fn old_orphans_make_room_for_fresh_ones() {
    let (mut tile, mut gp, _rp, mut spine, mut adapter) = tile_with_producers(81);
    seed_tile_with_keys(&mut tile, 3, 80);
    tile.sync_target = SyncUpdate::Following;
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: SyncNeed, _| {});
    let mut gossip = |tile: &mut BeaconStateTile, bytes: &[u8]| {
        let msg = gossip_msg(&mut gp, bytes, GossipTopic::BeaconBlock);
        assert!(tile.handle_gossip(msg.ssz, msg, false, &mut adapter.producers));
    };

    let cap = PendingBounds::default().max_parents as u64;
    for idx in 0..cap {
        let (slot, proposer_index) = (1 + idx / 3, idx % 3);
        gossip(&mut tile, &empty_block_at(slot, proposer_index, root_with(idx, 0xAB)));
    }
    assert_eq!(tile.pending_blocks.orphan_parents() as u64, cap);
    assert_eq!(missing_blocks(&mut sink).len() as u64, cap);

    let child_slot = 81;
    let expected = tile
        .states
        .expected_proposer(tile.states.last_applied(), child_slot)
        .expect("the head's lookahead covers the next slot");
    for (proposer_index, parent) in [(expected, [0x5A; 32]), ((expected + 1) % 3, [0x5B; 32])] {
        let child = empty_block_at(child_slot, proposer_index, parent);
        gossip(&mut tile, &child);
        assert!(tile.pending_blocks.holds(&block_root_fulu(&child)), "proposer {proposer_index}");
        assert_eq!(missing_blocks(&mut sink), [(parent, child_slot)]);
    }
    assert_eq!(tile.pending_blocks.orphan_parents() as u64, cap);
    let oldest_held = (0..3).filter(|&idx| {
        tile.pending_blocks.len_of(BlockBlocker::ParentImported(root_with(idx, 0xAB))) > 0
    });
    assert_eq!(oldest_held.count(), 1, "two parents of the oldest slot are evicted");
}

/// A newcomer evicts only an entry it outranks: a fresher slot, or a
/// scheduled orphan over an unscheduled one. Scheduled orphans are never
/// evicted for unscheduled ones.
#[test]
fn full_pool_evicts_only_lower_ranked_orphans() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);
    let (gp, producers) = (&mut gp, &mut adapter.producers);
    let slot = tile.head_state_slot() + 1;
    let cap = PendingBounds::default().max_parents as u64;
    assert!(park_orphan_idx(&mut tile, gp, producers, 0, scheduled(slot, 0)));
    for idx in 1..cap {
        assert!(park_orphan_idx(&mut tile, gp, producers, idx, unscheduled(slot, idx)));
    }

    assert!(!park_orphan_idx(&mut tile, gp, producers, cap, unscheduled(slot, cap)), "same rank");
    let fresher = unscheduled(slot + 1, cap + 1);
    assert!(park_orphan_idx(&mut tile, gp, producers, cap + 1, fresher), "fresher slot");
    let older_scheduled = scheduled(slot - 1, cap + 2);
    assert!(park_orphan_idx(&mut tile, gp, producers, cap + 2, older_scheduled), "scheduled");
    assert_eq!(tile.pending_blocks.orphan_parents() as u64, cap);

    let fresh = cap + 3;
    for idx in fresh..fresh + cap - 2 {
        assert!(park_orphan_idx(&mut tile, gp, producers, idx, unscheduled(slot + 2, idx)));
    }
    let late = unscheduled(slot + 2, fresh + cap);
    assert!(!park_orphan_idx(&mut tile, gp, producers, fresh + cap, late), "scheduled stay");
    assert!(tile.pending_blocks.holds(&root_with(0, 0xFF)));
    assert!(tile.pending_blocks.holds(&root_with(cap + 2, 0xFF)));
}

/// An ancestor fetched by root ranks as fresh as the orphan waiting on it, so
/// a full pool of fresher fakes does not break the walk.
#[test]
fn ancestor_ranks_as_its_waiting_orphan() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);
    let (gp, producers) = (&mut gp, &mut adapter.producers);
    let slot = tile.head_state_slot() + 2;
    let cap = PendingBounds::default().max_parents as u64;
    assert!(park_orphan_idx(&mut tile, gp, producers, 0, unscheduled(slot + 1, 0)));
    for idx in 1..cap {
        assert!(park_orphan_idx(&mut tile, gp, producers, idx, unscheduled(slot, idx)));
    }

    let ancestor = unscheduled(slot - 1, cap);
    let msg = gossip_pending(&mut tile, gp, ancestor.slot);
    let (grandparent, parent) = (root_with(cap, 0x00), root_with(0, 0x00));
    assert!(tile.buffer_orphan(grandparent, parent, msg, ancestor, producers));
    assert_eq!(tile.pending_blocks.orphan_parents() as u64, cap);
}

/// Spec `beacon_block` gossip IGNOREs all but the first block of a proposer
/// at a slot, parked or not. A block fetched by root is wanted, so RPC parks
/// it anyway.
#[test]
fn proposer_parks_one_gossip_orphan_per_slot() {
    let (mut tile, mut gp, mut rp, mut spine, mut adapter) = tile_with_producers(81);
    seed_tile_with_keys(&mut tile, 3, 80);
    tile.sync_target = SyncUpdate::Following;
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: SyncNeed, _| {});
    let mut gossip = |tile: &mut BeaconStateTile, bytes: &[u8]| {
        let msg = gossip_msg(&mut gp, bytes, GossipTopic::BeaconBlock);
        assert!(tile.handle_gossip(msg.ssz, msg, false, &mut adapter.producers));
        tile.pending_blocks.holds(&block_root_fulu(bytes))
    };

    assert!(gossip(&mut tile, &empty_block_at(81, 1, [0x5A; 32])));
    let second = empty_block_at(81, 1, [0x5B; 32]);
    assert!(!gossip(&mut tile, &second), "second orphan of the proposer and slot");
    assert!(gossip(&mut tile, &empty_block_at(79, 1, [0x5C; 32])), "another slot");
    assert!(gossip(&mut tile, &empty_block_at(81, 2, [0x5D; 32])), "another proposer");

    let (_, ssz) = publish_block_bytes(&mut rp, &second);
    tile.on_rpc_inbound(live_block_response(ssz), &mut adapter.producers);
    assert!(tile.pending_blocks.holds(&block_root_fulu(&second)), "fetched by root");
}

/// The per-parent cap yields the same way: anyone may sign siblings under a
/// parent the node is missing.
#[test]
fn scheduled_orphan_evicts_an_unscheduled_sibling() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);
    let slot = tile.head_state_slot() + 1;
    let parent = root_with(0, 0x00);
    let mut park = |tile: &mut BeaconStateTile, idx: u64, proposer_slot: ProposerSlot| {
        let msg = gossip_pending(tile, &mut gp, slot);
        tile.buffer_orphan(parent, root_with(idx, 0xFF), msg, proposer_slot, &mut adapter.producers)
    };
    let mut idx = 0;
    while park(&mut tile, idx, unscheduled(slot, idx)) {
        idx += 1;
    }

    assert!(park(&mut tile, idx + 1, scheduled(slot, idx + 1)));
    assert!(tile.pending_blocks.holds(&root_with(idx + 1, 0xFF)));
    assert_eq!(tile.pending_blocks.len_of(BlockBlocker::ParentImported(parent)) as u64, idx);
}

#[test]
fn orphan_below_cap_is_buffered() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10); // Following, finalized epoch 0
    let cap = PendingBounds::default().max_parents;
    for i in 0..cap as u64 - 1 {
        buffer_orphan_idx(&mut tile, &mut gp, &mut adapter.producers, i);
    }
    assert_eq!(tile.pending_blocks.orphan_parents(), cap - 1);
    // A new distinct missing parent while below the cap is buffered.
    buffer_orphan_idx(&mut tile, &mut gp, &mut adapter.producers, u64::MAX);
    assert_eq!(tile.pending_blocks.orphan_parents(), cap, "orphan buffered below cap");
}

#[test]
fn orphan_at_cap_is_refused() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);
    let cap = PendingBounds::default().max_parents;
    for i in 0..cap as u64 {
        buffer_orphan_idx(&mut tile, &mut gp, &mut adapter.producers, i);
    }
    assert_eq!(tile.pending_blocks.orphan_parents(), cap);
    // At the cap, a new distinct missing parent is refused — chain capped.
    buffer_orphan_idx(&mut tile, &mut gp, &mut adapter.producers, u64::MAX);
    assert_eq!(tile.pending_blocks.orphan_parents(), cap, "orphan refused at cap");
}

#[test]
fn orphan_too_far_ahead_falls_back_to_syncing() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10); // Following, head slot 10
    let head = tile.head_state_slot();
    let limit = PendingBounds::default().max_chain_len as u64;

    // At the edge of the gap: still buffered (by-root backtrack).
    let edge = head + limit;
    let msg = gossip_pending(&mut tile, &mut gp, edge);
    tile.buffer_orphan(
        root_with(0, 0x00),
        root_with(0, 0xFF),
        msg,
        unscheduled(edge, 0),
        &mut adapter.producers,
    );
    assert_eq!(tile.pending_blocks.orphan_parents(), 1, "edge orphan buffered");

    // One slot past the gap: refused before insert, syncing takes over.
    let beyond = head + limit + 1;
    let msg = gossip_pending(&mut tile, &mut gp, beyond);
    tile.buffer_orphan(
        root_with(1, 0x00),
        root_with(1, 0xFF),
        msg,
        unscheduled(beyond, 0),
        &mut adapter.producers,
    );
    assert_eq!(tile.pending_blocks.orphan_parents(), 1, "too-far orphan not buffered");
}

/// The gap bound is not a Following-only courtesy: syncing is when the tip is
/// furthest from the head, so it is when tip gossip would otherwise fill the
/// pool with orphans whose parents the range walk is already fetching.
#[test]
fn orphan_too_far_ahead_is_refused_while_syncing_too() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);
    tile.sync_target = SyncUpdate::SyncingHead { head_slot: 400, head_root: [9; 32] };
    let beyond = tile.head_state_slot() + PendingBounds::default().max_chain_len as u64 + 1;

    let msg = gossip_pending(&mut tile, &mut gp, beyond);
    tile.buffer_orphan(
        root_with(1, 0x00),
        root_with(1, 0xFF),
        msg,
        unscheduled(beyond, 0),
        &mut adapter.producers,
    );

    assert!(
        tile.pending_blocks.orphan_parents() == 0,
        "a far-ahead orphan is left to the range walk"
    );
}

#[test]
fn duplicate_orphan_not_rebuffered() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);
    let (parent, block_root) = (root_with(0, 0x00), root_with(0, 0xFF));
    let slot = tile.head_state_slot() + 1;
    let buffer = |tile: &mut BeaconStateTile, gp: &mut TProducer, prods: &mut Producers| {
        let msg = gossip_pending(tile, gp, slot);
        tile.buffer_orphan(parent, block_root, msg, unscheduled(slot, 0), prods);
    };
    buffer(&mut tile, &mut gp, &mut adapter.producers);
    buffer(&mut tile, &mut gp, &mut adapter.producers);
    assert_eq!(tile.pending_blocks.orphan_parents(), 1, "same parent");
    assert_eq!(
        tile.pending_blocks.len_of(BlockBlocker::ParentImported(parent)),
        1,
        "duplicate block_root dropped"
    );
}

/// The payload-orphan pool is the same pool under another dependency: a
/// block re-delivered while its parent's envelope is pending is held once,
/// not replayed once per copy.
#[test]
fn duplicate_payload_orphan_not_rebuffered() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);
    let (parent, block_root) = (root_with(0, 0x00), root_with(0, 0xFF));
    let slot = tile.head_state_slot() + 1;
    for _ in 0..2 {
        let pending = gossip_pending(&mut tile, &mut gp, slot);
        tile.buffer_awaiting_payload(
            parent,
            block_root,
            pending,
            unscheduled(slot, 0),
            &mut adapter.producers,
        );
    }
    assert_eq!(
        tile.pending_blocks.len_of(BlockBlocker::ParentPayloadVerified(parent)),
        1,
        "duplicate block_root dropped"
    );
}

/// A full orphan pool leaves room for a block waiting on its parent's payload.
#[test]
fn payload_waiters_are_not_crowded_out_by_orphans() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);
    let cap = PendingBounds::default().max_parents;
    for i in 0..cap as u64 {
        buffer_orphan_idx(&mut tile, &mut gp, &mut adapter.producers, i);
    }
    assert_eq!(tile.pending_blocks.orphan_parents(), cap);

    let (parent, block_root) = (root_with(u64::MAX, 0x00), root_with(u64::MAX, 0xFF));
    let slot = tile.head_state_slot() + 1;
    let pending = gossip_pending(&mut tile, &mut gp, slot);
    let producers = &mut adapter.producers;
    assert!(tile.buffer_awaiting_payload(
        parent,
        block_root,
        pending,
        unscheduled(slot, 0),
        producers
    ));
}

#[test]
fn a_rejected_block_drops_its_orphans() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);
    buffer_orphan_idx(&mut tile, &mut gp, &mut adapter.producers, 1);
    let (parent, child) = (root_with(1, 0x00), root_with(1, 0xFF));
    assert!(tile.pending_blocks.holds(&child));

    tile.pending_blocks.reject(
        parent,
        tile.head_state_slot(),
        RejectReason::FailedTransition,
        None,
    );
    assert!(!tile.pending_blocks.holds(&child));
}

use super::*;

#[test]
fn slot_advance_skip_multiple() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 10);
    tile.on_slot_start(15, |_| {});
    assert_eq!(tile.head_state_slot(), 15);
}

#[test]
fn slot_advance_noop_past_slot() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 10);
    tile.on_slot_start(5, |_| {});
    assert_eq!(tile.head_state_slot(), 10);
}

#[test]
fn slot_advance_crosses_epoch_boundary() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 30);
    tile.on_slot_start(34, |_| {});
    assert_eq!(tile.head_state_slot(), 34);
    // Crossing into epoch 1 allocated the head fork its own epoch delta.
    assert!(tile.states.last_applied().epoch_idx.is_some());
}

fn inline_tile_at(slot: Slot) -> BeaconStateTile {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 31);
    tile.on_slot_start(slot, |_| {});
    tile
}

#[test]
fn precomputed_epoch_matches_an_inline_advance() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 31);

    tile.epoch_start_state(tile.states.last_applied(), 32);
    tile.on_slot_start(32, |_| {});

    assert_eq!(tile.head_state_root(), inline_tile_at(32).head_state_root());
}

#[test]
fn tick_past_the_precomputed_boundary_matches_an_inline_advance() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 31);

    tile.epoch_start_state(tile.states.last_applied(), 32);
    tile.on_slot_start(33, |_| {});

    assert_eq!(tile.head_state_root(), inline_tile_at(33).head_state_root());
}

/// An empty last slot leaves the boundary to the state-advance tick: it warms
/// the next epoch's start state and, on it, the epoch after's shuffling, so
/// the slot start publishes next-epoch duties without computing either.
/// Transition, shuffle and aggregates run as separate pieces.
#[test]
fn state_advance_on_an_epoch_s_last_slot_precomputes_the_boundary() {
    let mut tile = keyed_tile_at(31);
    tile.on_state_advance(31);
    assert_eq!(tile.states.precomputed_epoch_count(), 0);

    let mut transition_pieces = 0;
    while tile.states.precomputed_epoch_count() == 0 {
        assert!(tile.boundary_precompute_step(), "epoch 1 start state not warmed");
        transition_pieces += 1;
    }
    assert!(transition_pieces > 1, "transitioned in one step");
    let start = tile.epoch_start_state(tile.states.last_applied(), 32);
    let next = ShufflingId::from_state(&tile.states.read_view(start), 2).unwrap();
    assert!(tile.states.cached_shuffling(next).is_none(), "shuffled with the transition");

    let mut shuffle_steps = 0;
    while tile.states.cached_shuffling(next).is_none() {
        assert!(tile.boundary_precompute_step(), "epoch 2 shuffling not warmed");
        shuffle_steps += 1;
    }
    assert!(shuffle_steps > 1, "shuffled in one step");
    let shuffling = tile.states.cached_shuffling(next).unwrap();
    assert!(shuffling.committee_aggs.is_none(), "aggregated with the shuffle");

    assert!(tile.boundary_precompute_step());
    let shuffling = tile.states.cached_shuffling(next).unwrap();
    assert!(shuffling.committee_aggs.is_none(), "exposed before every slot's aggregates");

    tile.run_boundary_precompute();
    let shuffling = tile.states.cached_shuffling(next).unwrap();
    assert!(shuffling.committee_aggs.is_some(), "epoch 2 aggregates not warmed");

    tile.on_slot_start(32, |_| {});
    let mut inline = keyed_tile_at(31);
    inline.on_slot_start(32, |_| {});
    assert_eq!(tile.head_state_root(), inline.head_state_root());
}

/// Following, an epoch's last block before the state-advance tick leaves the
/// boundary to that tick. A block after it still precomputes inline.
#[test]
fn last_block_of_an_epoch_leaves_the_boundary_to_the_state_advance_tick() {
    let slot_ms = SpecConfig::mainnet().slot_duration_ms();
    for (into_slot_ms, precomputed) in [(slot_ms / 4, 0), (slot_ms - 1, 1)] {
        let mut tile = keyed_tile_at(31);
        tile.sync_target = SyncUpdate::Following;
        tile.ticker.set_since_genesis_ms(31 * slot_ms + into_slot_ms);
        let mut fork = tile.states.draft(tile.states.last_applied());
        fork.view.slot.state_mut().latest_block_header.slot = 31;
        *tile.states.last_applied_mut() = fork.commit();

        tile.precompute_for_next_block();
        tile.run_boundary_precompute();
        assert_eq!(tile.states.precomputed_epoch_count(), precomputed, "{into_slot_ms}");

        tile.on_state_advance(31);
        tile.run_boundary_precompute();
        assert_eq!(tile.states.precomputed_epoch_count(), 1);
    }
}

/// A sync batch imports in one turn, so the boundary cannot wait for later
/// ones.
#[test]
fn syncing_precomputes_the_boundary_at_once() {
    let mut tile = keyed_tile_at(31);
    tile.sync_target = SyncUpdate::SyncingHead { head_slot: 400, head_root: [9; 32] };
    tile.on_state_advance(31);

    let start = tile.epoch_start_state(tile.states.last_applied(), 32);
    let next = ShufflingId::from_state(&tile.states.read_view(start), 2).unwrap();
    assert!(tile.states.cached_shuffling(next).is_some_and(|s| s.committee_aggs.is_some()));
    assert!(!tile.boundary_precompute_step());
}

#[cfg(feature = "ef_tests")]
#[test]
fn deposit_signature_verdicts_outlive_an_unfinalized_gloas_head() {
    let (pre, block, _) = sanity_fixture("empty_epoch_transition");
    let fork_slot = SignedBeaconBlockView::slot(&block);
    let gloas_fork_epoch = fork_slot / SLOTS_PER_EPOCH;
    let spec = SpecConfig { fulu_fork_epoch: 0, gloas_fork_epoch, ..SpecConfig::mainnet() };
    let state = BeaconState::from_checkpoint(&pre, &spec, &[]).unwrap();
    let (mut tile, _gossip, _rpc, _spine, _adapter) =
        tile_with_producers_on(fork_slot - 1, state, spec);
    let unsigned = PendingDeposit {
        pubkey: [0; 48],
        withdrawal_credentials: Withdrawals([0; 32]),
        amount: 0,
        signature: [0; 96],
        slot: 0,
    };
    let leaf = [7; 32];
    assert!(!tile.states.deposit_signatures().is_valid([0; 4], &unsigned, leaf));

    let gloas_head = tile.epoch_start_state(tile.states.last_applied(), fork_slot);
    assert!(tile.states.read_view(gloas_head).since_gloas());
    assert!(!tile.states.verify_deposits_before_gloas(&tile.spec, gloas_head));

    let signatures = tile.states.deposit_signatures();
    assert_eq!(signatures.misses(), 1);
    signatures.is_valid([0; 4], &unsigned, leaf);
    assert_eq!(signatures.misses(), 1);
}

#[test]
fn state_advance_within_an_epoch_precomputes_nothing() {
    let mut tile = keyed_tile_at(10);
    tile.on_state_advance(10);
    tile.run_boundary_precompute();
    assert_eq!(tile.states.precomputed_epoch_count(), 0);
}

#[test]
fn precomputed_epoch_survives_finalization() {
    let mut forks = ThreeForks::new();
    let before = forks.tile.epoch_start_state(forks.d_id, SLOTS_PER_EPOCH);
    let before_root = ssz_hash::hash_tree_root_state(&forks.tile.states.read_view(before));

    forks.tile.maybe_finalize();

    let after = forks.tile.epoch_start_state(forks.tile.states.last_applied(), SLOTS_PER_EPOCH);
    assert_ne!(after, before, "stale bundle replaced");
    assert_eq!(ssz_hash::hash_tree_root_state(&forks.tile.states.read_view(after)), before_root);
}

/// Epoch 2's start state off a head at slot 63, in one turn.
fn one_shot_epoch_2_root() -> B256 {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 63);
    let start = tile.states.advance(&tile.spec, tile.states.last_applied(), 64);
    ssz_hash::hash_tree_root_state(&tile.states.read_view(start))
}

fn epoch_start_piece(tile: &mut BeaconStateTile, epoch: Epoch) -> bool {
    let at_once = tile.sync_target.is_syncing();
    tile.states.epoch_start_piece(&tile.spec, tile.states.last_applied(), epoch, at_once)
}

fn following_tile_at_slot_63() -> BeaconStateTile {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 63);
    tile.sync_target = SyncUpdate::Following;
    tile
}

#[test]
fn piecewise_epoch_transition_matches_one_shot() {
    let mut tile = following_tile_at_slot_63();

    let mut pieces = 0;
    while epoch_start_piece(&mut tile, 2) {
        pieces += 1;
        assert_eq!(tile.states.precomputed_epoch_count(), 0, "cached mid-transition");
    }
    assert!(pieces >= 3, "{pieces} pieces");
    assert!(!tile.states.is_mid_transition());

    let start = tile.epoch_start_state(tile.states.last_applied(), 64);
    assert_eq!(tile.states.slot_state(start).slot, 64);
    let root = ssz_hash::hash_tree_root_state(&tile.states.read_view(start));
    assert_eq!(root, one_shot_epoch_2_root());
}

/// A block import between two pieces reloads the tree writers from its own
/// parent and reuses the STF scratch.
#[test]
fn piecewise_epoch_transition_survives_other_forks_between_pieces() {
    let mut tile = following_tile_at_slot_63();

    while epoch_start_piece(&mut tile, 2) {
        tile.states.advance(&tile.spec, tile.states.last_applied(), 130);
    }

    let start = tile.epoch_start_state(tile.states.last_applied(), 64);
    let root = ssz_hash::hash_tree_root_state(&tile.states.read_view(start));
    assert_eq!(root, one_shot_epoch_2_root());
}

#[test]
fn epoch_start_state_finishes_a_transition_under_way() {
    let mut tile = following_tile_at_slot_63();
    assert!(epoch_start_piece(&mut tile, 2));
    assert!(epoch_start_piece(&mut tile, 2));

    let start = tile.epoch_start_state(tile.states.last_applied(), 64);

    assert!(!tile.states.is_mid_transition());
    assert!(!epoch_start_piece(&mut tile, 2));
    let root = ssz_hash::hash_tree_root_state(&tile.states.read_view(start));
    assert_eq!(root, one_shot_epoch_2_root());
}

#[test]
fn syncing_transitions_in_one_step() {
    let mut tile = following_tile_at_slot_63();
    tile.sync_target = SyncUpdate::SyncingHead { head_slot: 400, head_root: [9; 32] };

    assert!(!epoch_start_piece(&mut tile, 2));
    assert_eq!(tile.states.precomputed_epoch_count(), 1);
}

#[test]
fn epoch_transition_under_way_survives_finalization() {
    let mut one_shot = ThreeForks::new();
    let start = one_shot.tile.epoch_start_state(one_shot.d_id, SLOTS_PER_EPOCH);
    let one_shot_root = ssz_hash::hash_tree_root_state(&one_shot.tile.states.read_view(start));

    let mut forks = ThreeForks::new();
    forks.tile.sync_target = SyncUpdate::Following;
    assert!(epoch_start_piece(&mut forks.tile, 1));
    assert!(epoch_start_piece(&mut forks.tile, 1));

    forks.tile.maybe_finalize();

    assert!(forks.tile.states.is_mid_transition());
    while epoch_start_piece(&mut forks.tile, 1) {}
    let start = forks.tile.epoch_start_state(forks.tile.states.last_applied(), SLOTS_PER_EPOCH);
    let root = ssz_hash::hash_tree_root_state(&forks.tile.states.read_view(start));
    assert_eq!(root, one_shot_root);
}

#[test]
fn finalization_drops_a_transition_off_a_pruned_block() {
    let mut forks = ThreeForks::new();
    forks.tile.sync_target = SyncUpdate::Following;
    *forks.tile.states.last_applied_mut() = forks.f2_id;
    assert!(epoch_start_piece(&mut forks.tile, 1));
    *forks.tile.states.last_applied_mut() = forks.d_id;

    forks.tile.maybe_finalize();

    assert!(!forks.tile.states.is_mid_transition());
}

/// A multi-epoch advance in one fork matches stepping one epoch at a time.
#[test]
fn long_gap_advance_matches_stepping_epoch_by_epoch() {
    let mut stepped = make_tile();
    seed_tile(&mut stepped, 4, 31);
    let mut id = stepped.states.last_applied();
    for epoch in 1..=5 {
        id = stepped.epoch_start_state(id, epoch * SLOTS_PER_EPOCH);
    }
    let stepped_root = ssz_hash::hash_tree_root_state(&stepped.states.read_view(id));

    let mut jumped = make_tile();
    seed_tile(&mut jumped, 4, 31);
    let id = jumped.epoch_start_state(jumped.states.last_applied(), 5 * SLOTS_PER_EPOCH);

    assert_eq!(ssz_hash::hash_tree_root_state(&jumped.states.read_view(id)), stepped_root);
}

/// Sustained non-finality: slot advances far past the rings' initial
/// capacity (slot tiers past `SLOTS_RING_N` twice over, the epoch tier
/// past `EPOCHS_RING_N`) must grow the rings instead of panicking on
/// wrap, with the head still resolving after every advance.
#[test]
fn slot_advance_grows_rings_under_non_finality() {
    use silver_beacon_state_data::{SLOTS_PER_EPOCH, SLOTS_RING_N};

    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 0);
    let target = SLOTS_RING_N as u64 * 2 + 3 * SLOTS_PER_EPOCH;
    for s in 1..=target {
        tile.on_slot_start(s, |_| {});
        assert_eq!(tile.head_state_slot(), s);
    }
}

/// Regression: advancing the head over an empty epoch-boundary slot must
/// COW the epoch tier, not shift the parent's shared `proposer_lookahead`
/// in place. The parent stays a live fork-choice node the proposer
/// precheck reads; an in-place shift left its next-epoch slice one epoch
/// too far, rejecting valid boundary blocks.
#[test]
fn empty_slot_advance_preserves_parent_lookahead() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 31); // anchor at epoch-0's last slot

    // Give the anchor its own epoch entry with a recognizable lookahead —
    // rolled, mutated through the held writer, committed (append-only).
    // The anchor bundle is rebuilt with the new epoch id and re-installed
    // as the head (the fork-choice anchor node keeps the lazy bundle —
    // this test never reads it).
    let anchor_epoch_idx = {
        let head = tile.states.last_applied();
        let mut g = tile.states.owner().write();
        let mut w = g.epoch.roll_inheriting(head.epoch_idx);
        let es = w.state_mut();
        for i in 0..PROPOSER_LOOKAHEAD_SIZE {
            es.proposer_lookahead[i] = i as u64;
        }
        w.commit()
    };
    tile.states.last_applied_mut().epoch_idx = Some(anchor_epoch_idx);
    let before =
        tile.states.owner().state().epoch.view(anchor_epoch_idx).state().proposer_lookahead;

    // Advance across the epoch 0 -> 1 boundary on empty slots.
    tile.on_slot_start(32, |_| {});
    assert_eq!(tile.head_state_slot(), 32);

    // Head forked onto a private epoch delta; the anchor's is untouched.
    let head_epoch_idx = tile.states.last_applied().epoch_idx.unwrap();
    assert_ne!(head_epoch_idx, anchor_epoch_idx, "head must COW its epoch delta");
    let after = tile.states.owner().state().epoch.view(anchor_epoch_idx).state().proposer_lookahead;
    assert_eq!(before, after, "parent proposer_lookahead shifted in place");
}

#[test]
fn slot_advance_crosses_two_epoch_boundaries() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 30);
    tile.on_slot_start(66, |_| {});
    assert_eq!(tile.head_state_slot(), 66);
}

/// The slot tick prunes the memo through the same floor as the pool.
#[test]
fn att_root_memo_pruned_on_slot_tick() {
    let (mut tile, _gossip, _rpc, _spine, mut adapter) = tile_with_producers(30);
    seed_tile(&mut tile, 4, 30);
    let domain = [0xD0u8; 32];
    let mut expired = [0u8; ATTESTATION_DATA_SIZE];
    expired[..8].copy_from_slice(&30u64.to_le_bytes());
    let mut kept = [0u8; ATTESTATION_DATA_SIZE];
    kept[..8].copy_from_slice(&33u64.to_le_bytes());
    kept[16] = 1;
    tile.vote_pools.attestations.root_memo().roots(&expired, &domain);
    tile.vote_pools.attestations.root_memo().roots(&kept, &domain);
    assert_eq!(tile.vote_pools.attestations.root_memo().len(), 2);

    tile.slot_tick(34, &mut adapter.producers);
    assert_eq!(tile.vote_pools.attestations.root_memo().len(), 1);
}

#[test]
fn next_epoch_shuffling_is_posted_before_the_rolled_state_is_published() {
    let (mut tile, _gossip, _rpc, _spine, _adapter) = tile_with_producers(30);
    seed_tile(&mut tile, 4, 30);
    tile.sync_target = SyncUpdate::Following;
    let reader = tile.states.reader();
    let published_epoch = || reader.read(|view| view.slot.current_epoch()).unwrap();

    let mut posted = Vec::new();
    tile.on_slot_start(SLOTS_PER_EPOCH + 2, |event| {
        if let BeaconStateEvent::AttestersShuffling { id, .. } = event {
            posted.push((id.epoch, published_epoch()));
        }
    });

    assert!(posted.contains(&(2, 0)), "{posted:?}");
    assert_eq!(published_epoch(), 1);
}

#[test]
fn syncing_publishes_the_rolled_state_without_posting_shufflings() {
    let (mut tile, _gossip, _rpc, _spine, _adapter) = tile_with_producers(30);
    seed_tile(&mut tile, 4, 30);
    tile.sync_target = SyncUpdate::default();

    let mut posted = 0;
    tile.on_slot_start(SLOTS_PER_EPOCH + 2, |_| posted += 1);

    assert_eq!(posted, 0);
    assert_eq!(tile.states.reader().read(|view| view.slot.current_epoch()).unwrap(), 1);
}

/// Publication follows the selected head, even when a reorg restores a
/// previously posted branch. Computing a losing branch must not publish it.
#[test]
fn shufflings_follow_head_selection_across_reorgs() {
    let mut rig = HeadRig::new();
    let posted = |published: Published| {
        let mut ids = published
            .0
            .into_iter()
            .filter_map(|event| match event {
                BeaconStateEvent::AttestersShuffling { id, .. } => Some(id),
                _ => None,
            })
            .collect::<Vec<_>>();
        ids.sort_by_key(|id| id.epoch);
        ids
    };
    let selected_ids = |tile: &BeaconStateTile| {
        let view = tile.states.read_view(tile.states.last_applied());
        let epoch = view.slot.current_epoch();
        [epoch, epoch + 1].map(|epoch| ShufflingId::from_state(&view, epoch).unwrap())
    };
    let original = selected_ids(&rig.tile);
    rig.tile.post_shufflings(|event| rig.adapter.producers.produce(event));
    assert!(posted(rig.drain()).is_empty(), "unchanged selection is already posted");

    for branch in 10..20 {
        let fork = rig.post_state(rig.anchor, [branch; 32], 70, [branch; 32], [branch; 32]);
        let (view, shufflings) = rig.tile.states.shufflings(fork);
        shufflings.for_block(&view, 2).unwrap();
    }
    rig.tile.post_shufflings(|event| rig.adapter.producers.produce(event));
    assert!(posted(rig.drain()).is_empty(), "eviction does not change the published selection");

    let fork = rig.post_state(rig.anchor, [0xB0; 32], 70, [0xBB; 32], [0xCC; 32]);
    let fork = {
        let mut fork = rig.tile.states.draft(fork);
        fork.view.randao_mixes.mix_in_reveal(0, &[0xBB; 32]);
        fork.view.randao_mixes.mix_in_reveal(1, &[0xCC; 32]);
        fork.commit()
    };
    let (view, shufflings) = rig.tile.states.shufflings(fork);
    shufflings.precompute(&view, view.slot.current_epoch() + 1);
    rig.tile.post_shufflings(|event| rig.adapter.producers.produce(event));
    assert!(posted(rig.drain()).is_empty(), "computing a losing branch cannot replace API duties");

    *rig.tile.states.last_applied_mut() = fork;
    let fork_ids = selected_ids(&rig.tile);
    assert_ne!(original, fork_ids, "fixture has different decision roots");
    rig.tile.post_shufflings(|event| rig.adapter.producers.produce(event));
    assert_eq!(posted(rig.drain()), fork_ids);
    rig.tile.post_shufflings(|event| rig.adapter.producers.produce(event));
    assert!(posted(rig.drain()).is_empty());

    *rig.tile.states.last_applied_mut() = rig.anchor;
    rig.tile.post_shufflings(|event| rig.adapter.producers.produce(event));
    assert_eq!(posted(rig.drain()), original, "restored branch must be reposted");
}

#[test]
fn selected_head_shufflings_survive_side_branch_cache_pressure() {
    let mut rig = HeadRig::new();
    for branch in 2..5 {
        let root = [branch; 32];
        rig.import(root, 71, root, root);
        assert_eq!(rig.tile.head_block_root(), root);
        let head = rig.tile.states.last_applied();
        {
            let (view, shufflings) = rig.tile.states.shufflings(head);
            shufflings.precompute(&view, 2);
            shufflings.precompute(&view, 3);
        }
        for other in 10..20 {
            let root = [other; 32];
            let fork = rig.post_state(rig.anchor, root, 71, root, root);
            let (view, shufflings) = rig.tile.states.shufflings(fork);
            shufflings.precompute(&view, 2);
            shufflings.for_block(&view, 2).unwrap();
        }
        for epoch in 1..=3 {
            assert!(
                rig.tile.states.shuffling(head, epoch).1.committee_aggs.is_some(),
                "selected head's shuffling must remain cached after competing branch requests",
            );
        }
    }
}

/// A matching RANDAO mix alone does not identify the active validator set.
#[test]
fn published_shuffling_uses_the_selected_branches_active_set() {
    let mut rig = HeadRig::new();
    let fork = rig.post_state(rig.anchor, [0xB0; 32], 70, [0xBB; 32], [0xCC; 32]);
    let fork = {
        let mut fork = rig.tile.states.draft(fork);
        fork.view.validators.set_exit_epoch(7, 2);
        fork.commit()
    };
    let original = rig.tile.states.read_view(rig.anchor);
    let selected = rig.tile.states.read_view(fork);
    for epoch in [2, 3] {
        assert_eq!(original.randao_mixes.seed_mix(epoch), selected.randao_mixes.seed_mix(epoch));
    }
    *rig.tile.states.last_applied_mut() = fork;
    rig.tile.post_shufflings(|event| rig.adapter.producers.produce(event));
    let published = rig.drain();
    let mut epochs = Vec::new();
    for event in published.0 {
        if let BeaconStateEvent::AttestersShuffling { id, indices } = event {
            epochs.push(id.epoch);
            let bytes = rig.tile.events_producer.read_buffer(indices).unwrap();
            let mut validators = bytes
                .chunks_exact(4)
                .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap()))
                .collect::<Vec<_>>();
            validators.sort_unstable();
            assert_eq!(
                validators,
                (0..7).collect::<Vec<_>>(),
                "exited validator must not have duties"
            );
        }
    }
    epochs.sort_unstable();
    assert_eq!(epochs, [2, 3]);
}

#[test]
fn attached_validators_raise_custody_at_the_epoch_boundary() {
    let (mut tile, _gossip, _rpc, mut spine, mut adapter) = tile_with_producers(30);
    seed_tile(&mut tile, 16, 30);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: BeaconStateEvent, _| {});
    for index in 0..16 {
        register_proposer(&mut tile, index, [0; 20]);
    }

    let custody_changes = |sink: &mut SpineAdapter<SilverSpine>| -> Vec<(u64, u32, Slot)> {
        Published::drain(sink)
            .0
            .into_iter()
            .filter_map(|event| match event {
                BeaconStateEvent::CustodyChange { custody_group_count, columns, from_slot } => {
                    Some((custody_group_count, columns.count_ones(), from_slot))
                }
                _ => None,
            })
            .collect()
    };
    tile.slot_tick(31, &mut adapter.producers);
    assert!(custody_changes(&mut sink).is_empty(), "checked only at an epoch start");
    tile.slot_tick(32, &mut adapter.producers);
    assert_eq!(custody_changes(&mut sink), [(16, 16, 64)]);
    tile.slot_tick(64, &mut adapter.producers);
    assert!(custody_changes(&mut sink).is_empty(), "announced once");
}

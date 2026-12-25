use silver_common::{PtcObservation, SYNC_FETCH_CEILING};

use super::*;

/// Every status event carries the execution status of the head its `ssz`
/// names: an imported block is optimistic until an EL verdict lifts it, while
/// the checkpoint anchor is valid before any EL exchange.
#[test]
fn status_event_carries_the_head_s_execution_status() {
    const CHILD_ROOT: B256 = [0x0C; 32];

    let head_optimistic =
        |tile: &mut BeaconStateTile| match tile.status_event(tile.fork_choice.selected_head()) {
            BeaconStateEvent::Status { ssz, head_optimistic, .. } => {
                assert_eq!(*StatusView::head_root(&ssz), tile.fork_choice.find_head());
                head_optimistic
            }
            ev => panic!("status_event produced {ev:?}"),
        };

    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 10);
    assert!(!head_optimistic(&mut tile), "the trusted anchor is valid");

    // The child's post-state sits at its own slot, as an import leaves it.
    let child_state = {
        let anchor = tile.states.last_applied();
        let mut g = tile.states.owner().write();
        let mut sw = g.slot_states.roll_from(anchor.slot_idx);
        sw.state_mut().slot = 11;
        StateId { slot_idx: sw.commit(), ..anchor }
    };
    let anchor_cp = Checkpoint { epoch: 0, root: ANCHOR_ROOT };
    tile.fork_choice.on_block(BlockImport {
        slot: 11,
        block_root: CHILD_ROOT,
        state_root: state_root_of(CHILD_ROOT),
        parent_root: ANCHOR_ROOT,
        execution_block_hash: [0u8; 32],
        justified: anchor_cp,
        unrealized_justified: anchor_cp,
        unrealized_finalized: anchor_cp,
        state_id: child_state,
        bid_block_hash: [0u8; 32],
        parent_payload_status: PayloadStatus::Full,
        payload_verified: true,
        is_gloas: false,
        timely: true,
        ptc_timely: true,
        proposer_index: 0,
    });
    assert_eq!(tile.fork_choice.find_head(), CHILD_ROOT);
    assert!(head_optimistic(&mut tile));

    tile.fork_choice.on_payload_valid(&CHILD_ROOT);
    assert!(!head_optimistic(&mut tile));
}

fn head_a(optimistic: bool) -> StatusHead {
    StatusHead {
        root: A_ROOT,
        slot: 71,
        optimistic,
        roots: Some(HeadRoots {
            state_root: state_root_of(A_ROOT),
            previous_duty_dependent_root: A_PREVIOUS,
            current_duty_dependent_root: A_CURRENT,
        }),
        payload: PayloadResolution::Full,
    }
}

fn head_b(optimistic: bool) -> StatusHead {
    StatusHead {
        root: B_ROOT,
        slot: 71,
        optimistic,
        roots: Some(HeadRoots {
            state_root: state_root_of(B_ROOT),
            previous_duty_dependent_root: B_PREVIOUS,
            current_duty_dependent_root: B_CURRENT,
        }),
        payload: PayloadResolution::Full,
    }
}

fn head_anchor() -> StatusHead {
    StatusHead {
        root: ANCHOR_ROOT,
        slot: 70,
        optimistic: false,
        roots: Some(HeadRoots {
            state_root: ANCHOR_STATE_ROOT,
            previous_duty_dependent_root: ANCHOR_PREVIOUS,
            current_duty_dependent_root: ANCHOR_CURRENT,
        }),
        payload: PayloadResolution::Full,
    }
}

#[test]
fn startup_status_uses_the_seeded_anchor_on_both_forks() {
    for is_gloas in [false, true] {
        for state_slot in [0, 70] {
            let mut epoch = EpochState::default();
            if is_gloas {
                epoch.fork.current_version = Immutable::default().gloas_fork_version;
            }
            let state =
                BeaconState::for_test(EpochStateFinalized::from_state(epoch), &[], state_slot);
            let (mut tile, _gp, _rp, mut spine, mut adapter) =
                tile_with_producers_on(state_slot, state, SpecConfig::mainnet());
            let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
            sink.consume(|_: BeaconStateEvent, _| {});
            let root = tile.head_block_root();
            let state_root =
                ssz_hash::hash_tree_root_state(&tile.states.read_view(tile.states.last_applied()));
            assert_ne!(root, [0; 32], "the constructor seeded a real anchor");

            tile.loop_body(&mut adapter);

            // `for_test` jumps to `state_slot` without the `process_slot`
            // calls that fill the ring, so only a state still at slot zero
            // has its decision slot answered by the head.
            let dependent = if state_slot == 0 { root } else { [0; 32] };
            assert_eq!(
                Published::drain(&mut sink).last_head(),
                StatusHead {
                    root,
                    slot: 0,
                    optimistic: false,
                    roots: Some(HeadRoots {
                        state_root,
                        previous_duty_dependent_root: dependent,
                        current_duty_dependent_root: dependent,
                    }),
                    payload: if is_gloas {
                        PayloadResolution::Empty
                    } else {
                        PayloadResolution::Full
                    },
                },
                "startup at state slot {state_slot}, Gloas: {is_gloas}"
            );
        }
    }
}

#[test]
fn a_batch_reports_every_selected_gap_including_a_skip_longer_than_the_window() {
    let mut rig = HeadRig::new();
    let a = rig.import(A_ROOT, 200, A_PREVIOUS, A_CURRENT);
    rig.import(B_ROOT, 201, B_PREVIOUS, B_CURRENT);
    let c = rig.import_child([3; 32], 201, A_ROOT, a, A_PREVIOUS, A_CURRENT);
    rig.import_child([4; 32], 205, [3; 32], c, A_PREVIOUS, A_CURRENT);

    let gaps = [(70, 200, A_ROOT), (201, 205, [4; 32])];
    assert_eq!(rig.crank().gaps(), gaps);
    rig.tile.publish_status(&mut rig.adapter.producers);
    assert!(rig.crank().gaps().is_empty());

    let target = SyncUpdate::SyncingHead { head_slot: 400, head_root: [9; 32] };
    rig.sink.produce(target);
    assert_eq!(rig.crank().gaps(), gaps);
    rig.sink.produce(target);
    assert!(rig.crank().gaps().is_empty());
}

#[test]
fn a_deep_branch_reports_older_gaps_on_the_next_pass() {
    let mut rig = HeadRig::new();
    let mut parent_root = ANCHOR_ROOT;
    for slot in 72..=72 + SYNC_FETCH_CEILING {
        let root = [slot as u8; 32];
        rig.tile.fork_choice.on_block(BlockImport {
            slot,
            parent_root,
            ..anchor_child(root, rig.anchor)
        });
        parent_root = root;
    }
    assert!(rig.crank().gaps().is_empty());
    assert_eq!(rig.crank().gaps(), [(70, 72, [72; 32])]);
    rig.sink.produce(SyncUpdate::SyncingHead { head_slot: 400, head_root: [9; 32] });
    assert!(rig.crank().gaps().is_empty());
    assert_eq!(rig.crank().gaps(), [(70, 72, [72; 32])], "a retarget also replays deeper gaps");
    assert!(rig.crank().gaps().is_empty());
}

#[test]
fn a_late_sync_target_gets_the_selected_ancestor_even_across_a_skip() {
    let mut rig = HeadRig::new();
    let a = rig.import(A_ROOT, 95, A_PREVIOUS, A_CURRENT);
    rig.import(B_ROOT, 95, B_PREVIOUS, B_CURRENT);
    let child = [0xCC; 32];
    rig.import_child(child, 97, A_ROOT, a, B_PREVIOUS, B_CURRENT);
    rig.crank();

    for target in [
        SyncUpdate::SyncingHead { head_slot: 95, head_root: B_ROOT },
        SyncUpdate::SyncingFinalized { target_epoch: 3, target_root: A_ROOT },
    ] {
        rig.sink.produce(target);
        let published = rig.crank();
        assert_eq!(published.gaps(), [(70, 95, A_ROOT), (95, 97, child)]);
        let (ssz, ancestor) = published
            .0
            .iter()
            .find_map(|event| match event {
                BeaconStateEvent::Status { ssz, sync_ancestor: Some(ancestor), .. } => {
                    Some((ssz, ancestor))
                }
                _ => None,
            })
            .expect("a fresh status with the target ancestor");
        assert_eq!(StatusView::head_root(ssz), &child);
        assert_eq!(ancestor.target_slot, target.target_slot().unwrap());
        assert_eq!((ancestor.block_slot, ancestor.block_root), (95, A_ROOT));
    }
}

#[test]
fn fulu_head_change_is_classified_against_the_last_complete_status() {
    let mut rig = HeadRig::new();
    rig.import(A_ROOT, 71, A_PREVIOUS, A_CURRENT);
    assert_eq!(rig.crank().changes(), [HeadChange::Head]);

    rig.verdict(A_ROOT, PayloadValidationStatus::Valid);
    assert_eq!(rig.crank().changes(), [HeadChange::Head], "the head stopped being optimistic");

    rig.tile.publish_status(&mut rig.adapter.producers);
    assert_eq!(rig.drain().changes(), [HeadChange::None]);
}

#[test]
fn gloas_head_change_is_classified_against_the_last_complete_status() {
    let mut rig = HeadRig::new();
    rig.import_gloas(A_ROOT, 71, A_PREVIOUS, A_CURRENT, false);
    assert_eq!(rig.crank().changes(), [HeadChange::Head]);

    // Judged first, so verifying it moves only the resolution, not optimism.
    rig.tile.fork_choice.on_payload_valid(&A_ROOT);
    rig.tile.fork_choice.mark_payload_verified(&A_ROOT);
    assert_eq!(rig.crank().changes(), [HeadChange::Payload]);

    rig.tile.publish_status(&mut rig.adapter.producers);
    assert_eq!(rig.drain().changes(), [HeadChange::None]);
}

/// Both reorg heads are in epoch 3, with a parent in epoch 2.
/// The flag stays true even though the observed head epoch does not advance.
#[test]
fn epoch_transition_follows_the_parent_through_a_reorg() {
    let mut same_epoch = HeadRig::new();
    same_epoch.import(A_ROOT, 71, A_PREVIOUS, A_CURRENT);
    assert_eq!(same_epoch.crank().transitions(), [false]);

    let mut rig = HeadRig::new();
    rig.import(A_ROOT, 96, A_PREVIOUS, A_CURRENT);
    rig.import(B_ROOT, 97, B_PREVIOUS, B_CURRENT);
    let events = rig.crank();
    assert_eq!(events.last_head().root, A_ROOT);
    assert_eq!(events.gaps(), [(70, 96, A_ROOT)]);
    assert!(events.transitions().iter().all(|&t| t), "epoch 3 heads over the epoch 2 anchor");

    rig.verdict(A_ROOT, PayloadValidationStatus::Invalid);
    let events = rig.crank();
    assert_eq!(events.reorgs(), [70], "the head left A's branch for its sibling");
    assert!(events.0.windows(2).any(|pair| matches!(pair, [
        BeaconStateEvent::Reorg { lca_slot: 70 },
        BeaconStateEvent::SyncGap { parent_slot: 70, child_slot: 97, child_root: B_ROOT }
    ])));
    assert_eq!(events.last_head().root, B_ROOT);
    assert_eq!(
        events.transitions().last(),
        Some(&true),
        "B's parent is in epoch 2 although the previous head was in epoch 3"
    );
}

#[test]
fn an_import_is_not_republished_by_idle_iterations() {
    let mut rig = HeadRig::new();
    rig.import(A_ROOT, 71, A_PREVIOUS, A_CURRENT);

    assert_eq!(rig.crank().heads(), [head_a(true)]);
    for _ in 0..2 {
        assert!(rig.crank().heads().is_empty(), "an idle iteration has nothing new to report");
    }
}

#[test]
fn a_non_head_import_publishes_a_status_naming_the_head_it_did_not_take() {
    let mut rig = HeadRig::new();
    rig.import(A_ROOT, 71, A_PREVIOUS, A_CURRENT);
    let _ = rig.crank();

    rig.import(B_ROOT, 71, B_PREVIOUS, B_CURRENT);
    assert_eq!(rig.crank().last_head(), head_a(true));
}

/// The published state is the head's: a sibling that loses fork choice does
/// not take it, and a verdict that moves the head moves the state with it.
#[test]
fn published_state_follows_the_fork_choice_head() {
    let mut rig = HeadRig::new();
    let published_root =
        |rig: &HeadRig| rig.tile.reader().read(|view| view.slot.state().latest_block_root).unwrap();
    rig.import(A_ROOT, 71, A_PREVIOUS, A_CURRENT);
    rig.import(B_ROOT, 71, B_PREVIOUS, B_CURRENT);
    assert_eq!(rig.tile.fork_choice_head(), A_ROOT);
    assert_eq!(rig.tile.head_block_root(), A_ROOT);
    assert_eq!(published_root(&rig), A_ROOT);

    rig.verdict(A_ROOT, PayloadValidationStatus::Invalid);
    let _ = rig.crank();
    assert_eq!(rig.tile.head_block_root(), B_ROOT);
    assert_eq!(published_root(&rig), B_ROOT);
}

#[test]
fn a_verdict_after_an_import_observation_is_not_lost() {
    let mut rig = HeadRig::new();
    rig.import(A_ROOT, 71, A_PREVIOUS, A_CURRENT);

    rig.verdict(A_ROOT, PayloadValidationStatus::Valid);
    assert_eq!(rig.crank().last_head(), head_a(false));
}

#[test]
fn an_invalid_verdict_publishes_the_snapshot_of_the_head_it_moved_to() {
    let mut rig = HeadRig::new();
    rig.import(A_ROOT, 71, A_PREVIOUS, A_CURRENT);
    rig.import(B_ROOT, 71, B_PREVIOUS, B_CURRENT);
    let _ = rig.crank();

    rig.verdict(A_ROOT, PayloadValidationStatus::Invalid);
    let events = rig.crank();
    assert_eq!(events.last_head(), head_b(true));
    assert_eq!(events.reorgs(), [70], "the head left A's branch for its sibling");
}

#[test]
fn invalidating_the_only_branch_publishes_the_resident_anchor() {
    let mut rig = HeadRig::new();
    let a = rig.import(A_ROOT, 71, A_PREVIOUS, A_CURRENT);
    rig.import_child(B_ROOT, 72, A_ROOT, a, B_PREVIOUS, B_CURRENT);
    assert_eq!(rig.crank().last_head().root, B_ROOT);

    rig.verdict(A_ROOT, PayloadValidationStatus::Invalid);

    let events = rig.crank();
    assert_eq!(events.last_head(), head_anchor());
    assert_eq!(events.reorgs(), [70]);
}

fn head_a_empty(optimistic: bool) -> StatusHead {
    StatusHead { payload: PayloadResolution::Empty, ..head_a(optimistic) }
}

/// Mark verification directly to isolate publication from envelope validation.
/// A head that resolves FULL runs its own payload, so it is optimistic until
/// the EL judges that payload; resolved EMPTY, it runs the anchor's.
#[test]
fn a_full_gloas_head_is_optimistic_until_its_own_payload_is_judged() {
    let mut rig = HeadRig::new();
    rig.import_gloas(A_ROOT, 71, A_PREVIOUS, A_CURRENT, false);
    assert_eq!(rig.crank().last_head(), head_a_empty(false));

    rig.tile.fork_choice.mark_payload_verified(&A_ROOT);
    let events = rig.crank();
    assert_eq!(events.last_head(), head_a(true));
    assert!(events.reorgs().is_empty(), "the head block did not move");

    rig.verdict(A_ROOT, PayloadValidationStatus::Valid);
    let events = rig.crank();
    assert_eq!(events.last_head(), head_a(false));
    assert_eq!(events.changes(), [HeadChange::Head], "re-announced once its payload is valid");
}

/// An invalid Gloas payload can leave its block selected with an empty
/// resolution.
#[test]
fn an_invalid_verdict_on_a_gloas_head_publishes_the_empty_resolution_without_a_reorg() {
    let mut rig = HeadRig::new();
    rig.import_gloas(A_ROOT, 71, A_PREVIOUS, A_CURRENT, true);
    // Its payload passed consensus checks but has no EL verdict yet.
    assert_eq!(rig.crank().last_head(), head_a(true));

    rig.execution_failure(A_ROOT);
    let events = rig.crank();
    assert_eq!(events.last_head(), head_a_empty(false));
    assert!(events.reorgs().is_empty());
}

/// The FCU for an EMPTY head carries an ancestor's hash, so its verdict says
/// nothing about the head's own payload.
#[test]
fn an_fcu_verdict_for_an_ancestor_payload_leaves_an_unjudged_gloas_payload_optimistic() {
    let mut rig = HeadRig::new();
    rig.import_gloas(A_ROOT, 71, A_PREVIOUS, A_CURRENT, false);
    let _ = rig.crank();

    rig.fcu_verdict(PayloadValidationStatus::Valid);
    let _ = rig.crank();
    assert_eq!(rig.execution_status(A_ROOT), ExecutionStatus::Optimistic);
}

#[test]
fn an_fcu_verdict_for_an_ancestor_payload_does_not_revive_a_rejected_gloas_payload() {
    let mut rig = HeadRig::new();
    rig.import_gloas(A_ROOT, 71, A_PREVIOUS, A_CURRENT, true);
    rig.execution_failure(A_ROOT);
    assert_eq!(rig.crank().last_head(), head_a_empty(false));

    rig.fcu_verdict(PayloadValidationStatus::Valid);
    let _ = rig.crank();
    assert_eq!(rig.execution_status(A_ROOT), ExecutionStatus::Invalid);
    assert_eq!(
        rig.tile.fork_choice.fcu_request().head_block_hash,
        [0u8; 32],
        "FCU stays on the anchor"
    );
}

/// An envelope body the EL rejects before execution says nothing about the
/// committed payload, so nothing built on that payload may be invalidated: the
/// real envelope can still arrive and prove it valid.
#[test]
fn a_rejected_envelope_body_leaves_blocks_built_on_its_payload_alone() {
    let mut rig = HeadRig::new();
    let a = rig.import_gloas(A_ROOT, 71, A_PREVIOUS, A_CURRENT, false);
    let built_on_full = PayloadAxis {
        bid_block_hash: B_ROOT,
        parent_status: PayloadStatus::Full,
        verified: true,
        is_gloas: true,
    };
    rig.import_node(B_ROOT, 72, A_ROOT, a, B_PREVIOUS, B_CURRENT, built_on_full);
    let _ = rig.crank();

    rig.envelope_awaiting_verdict(A_ROOT, 71);
    rig.verdict(A_ROOT, PayloadValidationStatus::Invalid);
    let _ = rig.crank();
    assert!(!rig.tile.fork_choice.is_payload_verified(&A_ROOT), "awaits a real envelope");
    assert_eq!(rig.execution_status(A_ROOT), ExecutionStatus::Optimistic);
    assert_eq!(rig.execution_status(B_ROOT), ExecutionStatus::Optimistic);

    rig.envelope_awaiting_verdict(A_ROOT, 71);
    rig.verdict(A_ROOT, PayloadValidationStatus::Valid);
    let _ = rig.crank();
    assert_eq!(rig.execution_status(A_ROOT), ExecutionStatus::Valid);
    assert_eq!(rig.execution_status(B_ROOT), ExecutionStatus::Optimistic);
}

/// Inject slot-72 votes early so their weight is already folded while the
/// previous-slot rule still applies. This isolates the rule's expiry and
/// Status publication; normal gossip would defer these votes until slot 73.
#[test]
fn the_tick_closing_the_previous_slot_window_publishes_the_vote_weighted_resolution() {
    let mut rig = HeadRig::new();
    rig.import_gloas(A_ROOT, 71, A_PREVIOUS, A_CURRENT, true);
    let _ = rig.crank();

    rig.vote_on_payload(A_ROOT, 0..8, false);
    rig.advance_to_slot(72);
    // Its payload passed consensus checks but has no EL verdict yet.
    assert_eq!(rig.crank().last_head(), head_a(true));

    rig.advance_to_slot(73);
    let events = rig.crank();
    assert_eq!(events.last_head(), head_a_empty(false));
    assert!(events.reorgs().is_empty());
}

/// The boosted empty-edge child makes the parent's resolution depend on PTC
/// votes. Here the child is viable, so the majority also changes the head root.
#[test]
fn a_ptc_majority_returns_the_head_to_the_parent_with_its_full_payload() {
    let mut rig = HeadRig::new();
    let a = rig.import_gloas(A_ROOT, 71, A_PREVIOUS, A_CURRENT, true);
    rig.advance_to_slot(72);
    let _ = rig.crank();

    rig.tile.fork_choice.set_proposer_boost(B_ROOT);
    rig.import_empty_child(B_ROOT, 72, A_ROOT, a, B_PREVIOUS, B_CURRENT);
    let b = StatusHead { slot: 72, ..head_b(true) };
    assert_eq!(rig.crank().last_head(), b, "boost on the empty child resolves A empty");

    rig.ptc_majority(A_ROOT);
    let events = rig.crank();
    assert_eq!(events.last_head(), head_a(true));
    assert_eq!(events.reorgs(), [71], "the head left B for its parent");
}

/// Votes take effect when the next slot tick recomputes the head.
#[test]
fn a_vote_driven_reorg_publishes_the_new_head_and_reports_the_reorg() {
    let mut rig = HeadRig::new();
    rig.import(A_ROOT, 71, A_PREVIOUS, A_CURRENT);
    rig.import(B_ROOT, 71, B_PREVIOUS, B_CURRENT);
    let _ = rig.crank();

    rig.vote_for(B_ROOT, 0..8);

    rig.advance_to_slot(72);
    let events = rig.crank();
    assert_eq!(events.last_head(), head_b(true));
    assert_eq!(events.reorgs(), [70]);
}

#[test]
fn a_status_that_already_named_the_new_head_does_not_hide_the_reorg() {
    let mut rig = HeadRig::new();
    rig.import(A_ROOT, 71, A_PREVIOUS, A_CURRENT);
    rig.import(B_ROOT, 71, B_PREVIOUS, B_CURRENT);
    let _ = rig.crank();

    rig.vote_for(B_ROOT, 0..8);
    rig.tile.recompute_head(|_| {});
    rig.tile.publish_status(&mut rig.adapter.producers);
    let events = rig.crank();
    assert_eq!(events.reorgs(), [70], "the reorg is reported anyway");
    assert_eq!(events.last_head(), head_b(true));
}

#[test]
fn validating_a_sibling_does_not_validate_the_head() {
    let mut rig = HeadRig::new();
    rig.import(A_ROOT, 71, A_PREVIOUS, A_CURRENT);
    rig.import(B_ROOT, 71, B_PREVIOUS, B_CURRENT);
    let _ = rig.crank();

    rig.verdict(B_ROOT, PayloadValidationStatus::Valid);
    assert!(rig.crank().heads().iter().all(|head| *head == head_a(true)));

    rig.vote_for(B_ROOT, 0..8);
    rig.advance_to_slot(72);
    assert_eq!(rig.crank().last_head(), head_b(false));
}

/// Read expected roots from the block header and EF post-state, independently
/// of the duty-dependent lookup under test.
#[cfg(feature = "ef_tests")]
fn fixture_head_roots(block_ssz: &[u8], post_ssz: &[u8]) -> HeadRoots {
    let epoch = SignedBeaconBlockView::slot(block_ssz) / SLOTS_PER_EPOCH;
    let mut post = BeaconState::from_checkpoint(post_ssz, &fulu_from_genesis(), &[])
        .unwrap_or_else(|e| panic!("decompose post: {e}"));
    let id = post.roll_fresh();
    let ring = post.block_roots.view(id.block_roots_idx);
    HeadRoots {
        state_root: *SignedBeaconBlockView::state_root(block_ssz),
        previous_duty_dependent_root: ring
            .at_slot((epoch.saturating_sub(1) * SLOTS_PER_EPOCH).saturating_sub(1)),
        current_duty_dependent_root: ring.at_slot((epoch * SLOTS_PER_EPOCH).saturating_sub(1)),
    }
}

#[cfg(feature = "ef_tests")]
#[test]
fn an_imported_block_publishes_its_own_head_metadata() {
    let (pre_ssz, block_ssz, post_ssz) = sanity_fixture("attestation");
    let state = BeaconState::from_checkpoint(&pre_ssz, &fulu_from_genesis(), &[])
        .unwrap_or_else(|e| panic!("decompose checkpoint: {e}"));
    let expected = fixture_head_roots(&block_ssz, &post_ssz);
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let block_root = block_root_fulu(&block_ssz);
    let (mut tile, _gp, mut rp, mut spine, mut adapter) =
        tile_with_producers_on(slot + 1, state, fulu_from_genesis());
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: BeaconStateEvent, _| {});
    tile.loop_body(&mut adapter);
    let _ = Published::drain(&mut sink);

    let (_, read) = publish_block_bytes(&mut rp, &block_ssz);
    sink.produce(live_block_response(read));
    tile.loop_body(&mut adapter);

    assert_eq!(Published::drain(&mut sink).last_head(), StatusHead {
        root: block_root,
        slot,
        optimistic: true,
        roots: Some(expected),
        payload: PayloadResolution::Full,
    });
}

#[cfg(feature = "ef_tests")]
#[test]
fn a_replayed_block_publishes_its_own_head_metadata() {
    let (pre_ssz, block_ssz, post_ssz) = sanity_fixture("skipped_slots");
    let state = BeaconState::from_checkpoint(&pre_ssz, &fulu_from_genesis(), &[])
        .unwrap_or_else(|e| panic!("decompose checkpoint: {e}"));
    let parent_slot = state.slot_states.finalized_view().state().latest_block_header.slot;
    let expected = fixture_head_roots(&block_ssz, &post_ssz);
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, _gp, _rp, mut replay) =
        make_tile_with_producers(slot + 1, state, fulu_from_genesis());
    let (mut spine, mut adapter) = spine_adapter(&tile);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: BeaconStateEvent, _| {});
    tile.loop_body(&mut adapter);
    let _ = Published::drain(&mut sink);

    let (_, read) = publish_block_bytes(&mut replay, &block_ssz);
    sink.produce(ReplayBlock::Block { ssz: read });
    tile.loop_body(&mut adapter);

    let events = Published::drain(&mut sink);
    assert_eq!(events.gaps(), [(parent_slot, slot, block_root_fulu(&block_ssz))]);
    assert_eq!(events.last_head(), StatusHead {
        root: block_root_fulu(&block_ssz),
        slot,
        optimistic: true,
        roots: Some(expected),
        payload: PayloadResolution::Full,
    });
}

#[cfg(feature = "ef_tests")]
#[test]
fn the_anchor_reports_its_block_slot_not_the_checkpoint_state_slot() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("consensus-spec-tests/tests")
        .join(silver_preset::PRESET_BASE)
        .join("fulu/sanity/slots/pyspec_tests/slots_2/post.ssz_snappy");
    let raw = fs::read(&path)
        .unwrap_or_else(|e| panic!("{}: {e} (run `just ef-tests-download`)", path.display()));
    let ssz = snap::Decoder::new().decompress_vec(&raw).expect("snappy post");
    let state = BeaconState::from_checkpoint(&ssz, &SpecConfig::mainnet(), &[])
        .unwrap_or_else(|e| panic!("decompose checkpoint: {e}"));

    let header = state.slot_states.finalized_view().state().latest_block_header;
    let state_slot = state.slot_states.finalized_view().slot_number();
    assert!(state_slot > header.slot, "fixture premise: state {state_slot}, block {}", header.slot);
    assert_ne!(header.state_root, [0u8; 32], "fixture premise: the header names its state");

    let (mut tile, _gp, _rp, _replay) =
        make_tile_with_producers(state_slot, state, SpecConfig::mainnet());
    let BeaconStateEvent::Status { ssz, head_roots, .. } =
        tile.status_event(tile.fork_choice.selected_head())
    else {
        panic!("status_event produces Status")
    };
    assert_eq!(StatusView::head_slot(&ssz), header.slot, "p2p Status names the anchor block");
    assert_eq!(*StatusView::head_root(&ssz), tile.head_block_root());
    assert_eq!(
        head_roots.map(|roots| roots.state_root),
        Some(header.state_root),
        "the anchor block's declared state"
    );
}

#[test]
fn an_anchor_whose_state_outran_the_ring_reports_no_head_metadata() {
    let anchor_at = |state_slot: Slot| {
        let mut tile = make_tile();
        seed_tile(&mut tile, 4, state_slot);
        let cp = Checkpoint { epoch: 0, root: ANCHOR_ROOT };
        tile.fork_choice = ForkChoice::init(
            cp,
            cp,
            70,
            ANCHOR_ROOT,
            ANCHOR_STATE_ROOT,
            AnchorPayload::PreGloas([0u8; 32]),
            tile.states.last_applied(),
            4,
            tile.spec.gloas_fork_epoch,
        );
        tile
    };
    // The previous decision slot for a head in epoch 2 is slot 31.
    let edge = SLOTS_PER_HISTORICAL_ROOT as u64 + 31;

    let tile = anchor_at(edge);
    assert!(
        tile.head_roots(tile.fork_choice.selected_head()).is_some(),
        "a state at {edge} still holds slot 31, the oldest slot in its ring"
    );

    let tile = anchor_at(edge + 1);
    assert_eq!(
        tile.head_roots(tile.fork_choice.selected_head()),
        None,
        "one slot later that root is gone, and so is the whole snapshot"
    );
}

#[test]
fn status_carries_the_head_block_ptc_observation() {
    let mut rig = HeadRig::new();
    rig.import_gloas(A_ROOT, 71, A_PREVIOUS, A_CURRENT, false);
    let _ = rig.crank();
    let observed =
        |tile: &mut BeaconStateTile| match tile.status_event(tile.fork_choice.selected_head()) {
            BeaconStateEvent::Status { ssz, head_ptc, .. } => {
                assert_eq!(*StatusView::head_root(&ssz), A_ROOT);
                head_ptc
            }
            ev => panic!("status_event produced {ev:?}"),
        };
    let blobless = PtcObservation { slot: 71, payload_present: false, blob_data_available: true };
    assert_eq!(observed(&mut rig.tile), blobless);

    rig.tile.pending_envelopes.record_seen(A_ROOT, 71, 71 * 12_000);
    assert_eq!(observed(&mut rig.tile), PtcObservation { payload_present: true, ..blobless });
}

#[test]
fn gloas_head_on_a_pending_full_parent_payload_is_optimistic_until_that_verdict() {
    let mut rig = HeadRig::new();
    let a = rig.import_gloas(A_ROOT, 71, A_PREVIOUS, A_CURRENT, true);
    rig.advance_to_slot(72);
    let _ = rig.crank();

    rig.verdict(A_ROOT, PayloadValidationStatus::Syncing);
    let full_child = PayloadAxis {
        bid_block_hash: B_ROOT,
        parent_status: PayloadStatus::Full,
        verified: false,
        is_gloas: true,
    };
    rig.import_node(B_ROOT, 72, A_ROOT, a, B_PREVIOUS, B_CURRENT, full_child);
    let b = |optimistic| StatusHead {
        slot: 72,
        payload: PayloadResolution::Empty,
        ..head_b(optimistic)
    };
    let a_full_payload_pending = b(true);
    assert_eq!(rig.crank().last_head(), a_full_payload_pending);

    rig.verdict(A_ROOT, PayloadValidationStatus::Valid);
    assert_eq!(rig.crank().last_head(), b(false));
}

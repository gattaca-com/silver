use super::*;
use crate::components::fork_choice::PROPOSER_SCORE_BOOST_PERCENT;

/// Following, a block import only marks the justified balances: the next step
/// builds them, in a turn of its own. Syncing builds them inline.
#[test]
fn justified_balances_wait_for_their_own_step_when_following() {
    let mut tile = keyed_tile_at(10);
    tile.precompute_for_next_block();
    assert!(tile.justified_balances_pending);
    assert!(tile.justified_balances_step());
    assert!(!tile.justified_balances_pending);
    assert!(!tile.justified_balances_step());

    tile.sync_target = SyncUpdate::SyncingHead { head_slot: 400, head_root: [9; 32] };
    tile.precompute_for_next_block();
    assert!(!tile.justified_balances_pending);
}

/// Justified at epoch 1 with slot 32 skipped, the checkpoint root is the
/// slot-31 block. Its weights come from the state after the epoch-1 transition,
/// which lowers validator 0's effective balance.
#[test]
fn justified_balances_cross_a_skipped_boundary_slot() {
    let mut tile = make_tile();
    let (epoch_base, seeds) = build_seed_finalized(4, false);
    let mut bs = BeaconState::for_test(epoch_base, &seeds, 31);
    let mut balances = bs.balances.roll_fresh();
    balances.set(0, MAX_EFFECTIVE_BALANCE / 2);
    let halved = balances.commit();
    bs.balances.finalize(halved, &[halved], |&id| id);
    arm_tile_state(&mut tile, bs, &seeds, 31);

    tile.fork_choice.set_justified_checkpoint(Checkpoint { epoch: 1, root: ANCHOR_ROOT });
    tile.refresh_justified_balances();

    let (_, balances, _) = tile.fork_choice.justified_balances().pending_weight_update();
    assert_eq!(balances, [
        MAX_EFFECTIVE_BALANCE / 2,
        MAX_EFFECTIVE_BALANCE,
        MAX_EFFECTIVE_BALANCE,
        MAX_EFFECTIVE_BALANCE
    ]);
}

/// Slashings arriving after the boost still make its parent strong.
#[test]
fn equivocators_marked_after_the_boost_release_it() {
    const SIBLING_ROOT: B256 = [0x0C; 32];
    let mut rig = HeadRig::new();
    let a = rig.import_gloas(A_ROOT, 71, A_PREVIOUS, A_CURRENT, true);
    rig.import_gloas(SIBLING_ROOT, 71, A_PREVIOUS, A_CURRENT, true);
    rig.advance_to_slot(72);
    let _ = rig.crank();
    rig.import_empty_child(B_ROOT, 72, A_ROOT, a, B_PREVIOUS, B_CURRENT);
    rig.tile.fork_choice.set_proposer_boost(B_ROOT);
    assert_eq!(voted_weight(&mut rig.tile, B_ROOT), 0, "withheld on a weak parent");

    for validator in 0..8 {
        rig.tile.fork_choice.mark_equivocating(validator);
    }
    let boost = rig.tile.fork_choice.proposer_boost_score();
    assert_ne!(boost, 0);
    assert_eq!(voted_weight(&mut rig.tile, B_ROOT), boost);
}

/// Marking a validator equivocating zeroes its live vote and blocks future
/// votes (spec `equivocating_indices` exclusion).
#[test]
fn equivocator_excluded_from_votes() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 8, 0);
    let anchor = tile.head_block_root();
    let n = tile.head_validator_count();
    tile.fork_choice.record_votes(
        &VoteTarget {
            block_root: anchor,
            target_epoch: 0,
            attestation_slot: 0,
            payload_present: false,
        },
        &[3],
        n,
    );
    assert_eq!(voted_weight(&mut tile, anchor), MAX_EFFECTIVE_BALANCE);

    tile.fork_choice.mark_equivocating(3);
    assert_eq!(voted_weight(&mut tile, anchor), 0);

    // A later attestation from an equivocator is ignored.
    tile.fork_choice.record_votes(
        &VoteTarget {
            block_root: anchor,
            target_epoch: 5,
            attestation_slot: 5,
            payload_present: false,
        },
        &[3],
        n,
    );
    assert_eq!(voted_weight(&mut tile, anchor), 0);
}

/// The justified-balance snapshot is rebuilt only when the justified
/// checkpoint moves; the first build is a full pass, the next is a no-op.
fn vote_all_for(tile: &mut BeaconStateTile, block_root: B256) {
    let n = tile.head_validator_count();
    let validators = (0..n as u32).collect::<Vec<_>>();
    tile.fork_choice.record_votes(
        &VoteTarget { block_root, target_epoch: 0, attestation_slot: 0, payload_present: false },
        &validators,
        n,
    );
}

/// Votes weigh the justified state's effective balances; the proposer boost
/// follows its total active balance.
#[test]
fn votes_weigh_justified_effective_balances() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 8, 0);
    let anchor = tile.head_block_root();
    vote_all_for(&mut tile, anchor);
    tile.recompute_head(|_| {});
    assert_eq!(node_weight(&tile, anchor), 8 * MAX_EFFECTIVE_BALANCE);

    tile.fork_choice.set_proposer_boost(anchor);
    let committee_weight = 8 * MAX_EFFECTIVE_BALANCE / SLOTS_PER_EPOCH;
    assert_eq!(
        tile.fork_choice.proposer_boost_score(),
        committee_weight * PROPOSER_SCORE_BOOST_PERCENT / 100
    );
}

/// Two justified moves between head recomputes weigh votes by the latest
/// snapshot, whether or not the first was precomputed.
#[test]
fn justified_moves_between_recomputes_weigh_latest_snapshot() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 8, 0);
    let anchor = tile.head_block_root();
    vote_all_for(&mut tile, anchor);
    tile.recompute_head(|_| {});

    let mut fork = tile.states.draft(tile.states.last_applied());
    fork.view.validators.set_effective_balance(2, MAX_EFFECTIVE_BALANCE / 2);
    let lowered = fork.commit();
    let mut fork = tile.states.draft(tile.states.last_applied());
    fork.view.validators.set_slashed(5, true);
    let slashed = fork.commit();

    let cp1 = Checkpoint { epoch: 1, root: [1; 32] };
    let cp2 = Checkpoint { epoch: 2, root: [2; 32] };
    tile.fork_choice
        .justified_balances()
        .precompute(cp1, tile.states.read_view(lowered).validators);
    tile.fork_choice.justified_balances().install(cp1, tile.states.read_view(lowered).validators);
    tile.fork_choice.justified_balances().install(cp2, tile.states.read_view(slashed).validators);
    tile.fork_choice.recompute_head();
    assert_eq!(node_weight(&tile, anchor), 7 * MAX_EFFECTIVE_BALANCE);
    assert_eq!(tile.fork_choice.justified_balances().total_weight(), 7 * MAX_EFFECTIVE_BALANCE);
}

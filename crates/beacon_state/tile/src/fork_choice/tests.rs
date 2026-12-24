use blst::min_pk::PublicKey;
use silver_beacon_state_data::{
    FinalizedValidators, HashFormat, MIN_SEED_LOOKAHEAD, PTC_SIZE, ShufflingId, ValidatorsGroup,
    ValidatorsId, Withdrawals,
};
use silver_common::PayloadResolution;

use super::{vote::branch_voted_for, *};
use crate::stf::{BlockVote, VoteInsert, VoteTarget};

/// Shortcuts for the tile's tests.
impl ForkChoice {
    pub fn set_justified_checkpoint(&mut self, cp: Checkpoint) {
        self.justified_checkpoint = cp;
    }

    pub fn justified_balances(&mut self) -> &mut JustifiedBalances {
        &mut self.justified
    }

    pub fn justified_balances_deferred(&self) -> bool {
        self.justified_balances_pending
    }

    pub fn weight(&self, root: &B256) -> u64 {
        self.block(root).unwrap().weight
    }

    /// The block again under `sibling_root`, for scans over all blocks.
    pub fn push_sibling(&mut self, root: &B256, sibling_root: B256) {
        let sibling =
            ForkChoiceNode { block_root: sibling_root, ..self.block(root).unwrap().clone() };
        self.nodes.push(sibling);
    }
}

/// Opaque per-tier bundle for topology/weight tests that never resolve
/// state. Built field-by-field — `StateId` deliberately has no `Default`.
fn test_state_id() -> StateId {
    StateId {
        epoch_idx: None,
        longtail_idx: None,
        balances_idx: Default::default(),
        eth1_idx: Default::default(),
        validators_idx: Default::default(),
        pending_idx: Default::default(),
        previous_participation_idx: Default::default(),
        current_participation_idx: Default::default(),
        inactivity_idx: Default::default(),
        slashings_idx: Default::default(),
        block_roots_idx: Default::default(),
        state_roots_idx: Default::default(),
        randao_mixes_idx: Default::default(),
        slot_idx: Default::default(),
        builders_idx: Default::default(),
        validator_pq_registrations_idx: Default::default(),
        builder_pq_registrations_idx: Default::default(),
    }
}

fn root(b: u8) -> B256 {
    let mut r = [0u8; 32];
    r[0] = b;
    r
}

/// Use a non-zero state root distinct from the block root.
fn state_root_of(block_root: B256) -> B256 {
    let mut r = block_root;
    r[31] = 0xFF;
    r
}

fn cp(epoch: Epoch, b: u8) -> Checkpoint {
    Checkpoint { epoch, root: root(b) }
}

// Fork choice nodes carry their post-state index bundle; the topology /
// weight tests don't read state, so a constant seq is fine.
fn block(
    slot: Slot,
    block_root: B256,
    parent_root: B256,
    jus: Checkpoint,
    fin: Checkpoint,
) -> BlockImport {
    BlockImport {
        slot,
        block_root,
        state_root: state_root_of(block_root),
        parent_root,
        execution_block_hash: [0u8; 32],
        justified: jus,
        unrealized_justified: jus,
        unrealized_finalized: fin,
        state_id: test_state_id(),
        bid_block_hash: [0u8; 32],
        parent_payload_status: PayloadStatus::Full,
        payload_verified: true,
        is_gloas: false,
        timely: true,
        ptc_timely: true,
        proposer_index: 0,
    }
}

/// Gloas-block import variant: marks the node payload-bearing and lets the
/// caller set the parent-payload edge + whether the envelope is verified.
fn gloas_block(
    slot: Slot,
    block_root: B256,
    parent_root: B256,
    jus: Checkpoint,
    fin: Checkpoint,
    parent_payload_status: PayloadStatus,
    payload_verified: bool,
) -> BlockImport {
    BlockImport {
        parent_payload_status,
        payload_verified,
        is_gloas: true,
        ..block(slot, block_root, parent_root, jus, fin)
    }
}

/// Registry of validators active from epoch 0 with these effective balances.
fn registry(effective_balances: &[u64]) -> (ValidatorsGroup, ValidatorsId) {
    let empty = FinalizedValidators::try_new(&[], None).unwrap();
    let mut group = ValidatorsGroup::new(empty, HashFormat::Fixed);
    let mut w = group.roll_fresh();
    for (i, &balance) in effective_balances.iter().enumerate() {
        let ix = w.append([i as u8 + 1; 48], PublicKey::default(), Withdrawals::default());
        w.set_effective_balance(ix, balance);
        w.set_activation_epoch(ix, 0);
    }
    let id = w.commit();
    (group, id)
}

fn with_balance(
    group: &mut ValidatorsGroup,
    from: ValidatorsId,
    ix: u32,
    balance: u64,
) -> ValidatorsId {
    let mut w = group.roll_from(from);
    w.set_effective_balance(ix, balance);
    w.commit()
}

fn install(fc: &mut ForkChoice, group: &ValidatorsGroup, id: ValidatorsId) {
    fc.justified.install(fc.justified_checkpoint, group.view(id));
}

fn vote(fc: &mut ForkChoice, validator: u32, block_root: B256, target_epoch: Epoch) {
    let n = fc.vote_tracker.votes.len();
    fc.record_votes(
        &VoteTarget { block_root, target_epoch, attestation_slot: 0, payload_present: false },
        &[validator],
        n,
    );
}

fn weight(fc: &ForkChoice, block_root: B256) -> u64 {
    fc.weight(&block_root)
}

/// Anchor `root(1)` at epoch 0 with room for `validators` votes.
fn anchored(validators: usize) -> ForkChoice {
    anchored_with_gloas(validators, Epoch::MAX)
}

fn anchored_with_gloas(validators: usize, gloas_fork_epoch: Epoch) -> ForkChoice {
    let fin = cp(0, 1);
    ForkChoice::init(
        fin,
        fin,
        0,
        root(1),
        state_root_of(root(1)),
        AnchorPayload::PreGloas([0u8; 32]),
        test_state_id(),
        validators,
        gloas_fork_epoch,
    )
}

#[test]
fn vote_consistency_follows_validate_on_attestation() {
    let fin = cp(0, 1);
    let mut fc = anchored(0);
    fc.on_block(block(10, root(2), root(1), fin, fin));
    fc.on_block(block(40, root(3), root(2), fin, fin));
    fc.on_block(block(20, root(4), root(1), fin, fin));
    let vote = |block_root, target_root, attestation_slot| BlockVote {
        target: VoteTarget {
            block_root,
            target_epoch: 1,
            attestation_slot,
            payload_present: false,
        },
        target_root,
    };

    let shuffling = ShufflingId { epoch: 1, dependent_root: root(1) };
    let check = |v| fc.check_vote(&v, shuffling, VoteSource::Block);
    assert_eq!(check(vote(root(3), root(2), 40)), VoteStatus::Eligible);
    assert_eq!(check(vote(root(3), root(4), 40)), VoteStatus::WrongTarget);
    assert_eq!(check(vote(root(3), root(3), 40)), VoteStatus::WrongTarget);
    assert_eq!(check(vote(root(3), root(2), 39)), VoteStatus::NewerThanVote);
    assert_eq!(check(vote(root(9), root(2), 40)), VoteStatus::UnknownBlock);
    assert_eq!(check(vote(root(3), root(2), 64)), VoteStatus::BadEpoch);
}

#[test]
fn current_slot_block_vote_waits_for_the_next_slot() {
    let fin = cp(0, 1);
    let (group, id) = registry(&[42]);
    let mut fc = anchored(1);
    install(&mut fc, &group, id);
    fc.on_block(block(1, root(2), root(1), fin, fin));
    fc.on_tick(2);

    let vote = BlockVote {
        target: VoteTarget {
            block_root: root(2),
            target_epoch: 0,
            attestation_slot: fc.current_slot,
            payload_present: false,
        },
        target_root: root(1),
    };
    let shuffling = ShufflingId { epoch: 0, dependent_root: root(1) };
    fc.record_block_vote(vote, shuffling, &[0], 1);
    fc.drain_pending_votes(1, fc.current_slot);
    fc.recompute_head();
    assert_eq!(weight(&fc, root(2)), 0);

    fc.on_tick(3);
    fc.drain_pending_votes(1, fc.current_slot);
    fc.recompute_head();
    assert_eq!(weight(&fc, root(2)), 42);
    assert!(fc.pending_votes.iter().next().is_none());
}

#[test]
fn only_park_block_votes_at_or_after_the_finalized_epoch() {
    let mut fc = anchored(1);
    fc.on_tick(SLOTS_PER_EPOCH + 2);
    fc.lift_finalized(cp(1, 1));

    for epoch in [0, 1] {
        let vote = BlockVote {
            target: VoteTarget {
                block_root: root(2),
                target_epoch: epoch,
                attestation_slot: epoch * SLOTS_PER_EPOCH + 1,
                payload_present: false,
            },
            target_root: root(1),
        };
        let shuffling = ShufflingId { epoch, dependent_root: root(1) };
        fc.record_block_vote(vote, shuffling, &[0], 1);
    }
    let epochs = fc.pending_block_votes.iter().map(|(p, _)| p.vote.target.target_epoch);
    assert!(epochs.eq([1]), "the finalized epoch itself is still eligible for parking");
}

#[test]
fn unresolved_vote_is_not_marked_applied() {
    let fin = cp(0, 1);
    let (group, id) = registry(&[42]);
    let mut fc = anchored(1);
    install(&mut fc, &group, id);
    fc.on_block(block(10, root(2), root(1), fin, fin));
    fc.on_block(block(11, root(4), root(1), fin, fin));

    // Bypass the block queue to exercise the tracker with an unresolved target.
    vote(&mut fc, 0, root(9), 1);
    fc.recompute_head();
    fc.on_block(block(20, root(9), root(2), fin, fin));
    vote(&mut fc, 0, root(4), 2);
    fc.recompute_head();
    assert_eq!(weight(&fc, root(2)), 0);
    assert_eq!(weight(&fc, root(4)), 42);
    assert_eq!(weight(&fc, root(1)), 42, "the first vote never credited weight to subtract");
}

#[test]
fn late_block_votes_move_only_credited_weight() {
    let fin = cp(0, 1);
    let (group, id) = registry(&[42, 23]);
    let mut fc = anchored(2);
    install(&mut fc, &group, id);
    fc.on_tick(44);
    fc.on_block(block(10, root(2), root(1), fin, fin));
    fc.on_block(block(20, root(4), root(1), fin, fin));
    vote(&mut fc, 0, root(4), 0);
    vote(&mut fc, 1, root(4), 0);
    fc.recompute_head();

    let shuffling = ShufflingId { epoch: 1, dependent_root: root(1) };
    let late = BlockVote {
        target: VoteTarget {
            block_root: root(3),
            target_epoch: 1,
            attestation_slot: 41,
            payload_present: false,
        },
        target_root: root(2),
    };
    for _ in 0..2 {
        fc.record_block_vote(late, shuffling, &[0], 2);
        fc.record_block_vote(BlockVote { target_root: root(4), ..late }, shuffling, &[1], 2);
    }
    assert_eq!(fc.pending_block_votes.iter().count(), 2);
    fc.recompute_head();
    assert_eq!(weight(&fc, root(4)), 65);

    fc.on_block(block(40, root(3), root(2), fin, fin));
    fc.recompute_head();
    assert_eq!(fc.pending_block_votes.iter().count(), 0);
    assert_eq!(weight(&fc, root(3)), 42);
    assert_eq!(weight(&fc, root(4)), 23, "wrong target discarded on arrival");

    vote(&mut fc, 0, root(4), 2);
    fc.recompute_head();
    assert_eq!(weight(&fc, root(3)), 0);
    assert_eq!(weight(&fc, root(4)), 65);
    assert_eq!(weight(&fc, root(1)), 65);
}

#[test]
fn bounded_vote_groups_limit_both_keys_and_signers() {
    let mut votes = VoteBatch::default();
    votes.push_unique(1, &[1], 2, 3, |_| true);
    votes.push_unique(2, &[2, 3, 4], 2, 3, |_| true);
    votes.push_unique(3, &[3], 2, 3, |_| true);
    votes.push_unique(4, &[4], 2, 3, |_| true);
    assert_eq!(votes.iter().map(|(k, v)| (*k, v[0])).collect::<Vec<_>>(), [(1, 1), (3, 3)]);
}

#[test]
fn bounded_vote_insert_counts_reclaimed_signers_even_if_the_new_group_cannot_fit() {
    let mut votes = VoteBatch::default();
    votes.push_unique(1, &[0, 1], 2, 3, |_| true);
    votes.push_unique(2, &[2], 2, 3, |_| true);

    assert_eq!(votes.push_unique(1, &[0, 1], 2, 3, |_| false), VoteInsert::Duplicate);
    assert_eq!(votes.push_unique(3, &[3, 4, 5], 2, 3, |key| *key == 2), VoteInsert::Full {
        reclaimed: 2
    });
    assert!(votes.iter().eq([(&2, &[2][..])]));
    assert_eq!(votes.push_unique(3, &[3, 4, 5], 2, 3, |_| false), VoteInsert::Inserted {
        reclaimed: 1
    });
}

#[test]
fn a_full_buffer_makes_room_for_recent_block_votes_without_finality() {
    use silver_ssz::ssz_view::MAX_ATTESTATIONS_ELECTRA;

    let mut fc = anchored(2);
    fc.on_tick(20 * SLOTS_PER_EPOCH);
    let buffer = |fc: &mut ForkChoice, epoch: Epoch, id: u64| {
        let mut block_root = [0; 32];
        block_root[..8].copy_from_slice(&id.to_le_bytes());
        let vote = BlockVote {
            target: VoteTarget {
                block_root,
                target_epoch: epoch,
                attestation_slot: epoch * SLOTS_PER_EPOCH + 1,
                payload_present: false,
            },
            target_root: root(1),
        };
        let shuffling = ShufflingId { epoch, dependent_root: root(1) };
        fc.record_block_vote(vote, shuffling, &[0, 1], 2);
    };
    let capacity = 2 * SLOTS_PER_EPOCH as usize * MAX_ATTESTATIONS_ELECTRA;
    for id in 0..capacity - 1 {
        buffer(&mut fc, 1, 10 + id as u64);
    }
    buffer(&mut fc, 2, 2);
    assert_eq!(fc.pending_block_votes.iter().count(), capacity);

    // Both epochs are still protected. The new group costs two votes.
    let dropped = BeaconStateCounters::BlockVotesDroppedAtCapacity;
    let before = dropped.get();
    buffer(&mut fc, 2, 4);
    assert!(dropped.get() >= before + 2);

    let reclaimed = BeaconStateCounters::BlockVotesReclaimed;
    let before = reclaimed.get();
    buffer(&mut fc, 3, 3);
    assert!(reclaimed.get() >= before + 2 * (capacity - 1) as u64);
    let epochs = fc.pending_block_votes.iter().map(|(p, _)| p.vote.target.target_epoch);
    assert!(epochs.eq([2, 3]), "use the imported epochs even when the clock is far ahead");
}

#[test]
fn pending_votes_recheck_committee_assignment_and_expire_at_finality() {
    let fin = cp(0, 1);
    let (group, id) = registry(&[42]);
    let mut fc = anchored(1);
    install(&mut fc, &group, id);
    fc.on_tick(75);
    fc.on_block(block(20, root(2), root(1), fin, fin));
    fc.on_block(block(21, root(3), root(1), fin, fin));
    let shuffling = ShufflingId { epoch: 2, dependent_root: root(2) };
    let mut vote = BlockVote {
        target: VoteTarget {
            block_root: root(4),
            target_epoch: 2,
            attestation_slot: 70,
            payload_present: false,
        },
        target_root: root(3),
    };
    fc.record_block_vote(vote, shuffling, &[0], 1);
    fc.on_block(block(69, root(4), root(3), fin, fin));
    fc.recompute_head();
    assert_eq!(weight(&fc, root(4)), 0, "signers came from another shuffling");
    assert_eq!(fc.pending_block_votes.iter().count(), 0);

    vote.target.block_root = root(5);
    fc.record_block_vote(vote, shuffling, &[0], 1);
    assert_eq!(fc.pending_block_votes.iter().count(), 1);
    fc.set_finalized_checkpoint(cp(3, 4));
    assert_eq!(fc.pending_block_votes.iter().count(), 0);
}

#[test]
fn full_block_votes_need_a_prior_slot_and_a_judged_non_invalid_payload() {
    let fin = cp(0, 1);
    let (group, id) = registry(&[42, 23]);
    let mut fc = anchored(2);
    install(&mut fc, &group, id);
    fc.on_tick(12);
    let shuffling = ShufflingId { epoch: 0, dependent_root: root(1) };
    let full = BlockVote {
        target: VoteTarget {
            block_root: root(2),
            target_epoch: 0,
            attestation_slot: 11,
            payload_present: true,
        },
        target_root: root(1),
    };
    fc.record_block_vote(full, shuffling, &[0], 2);
    fc.on_block(gloas_block(10, root(2), root(1), fin, fin, PayloadStatus::Full, false));
    let mut same_slot = full;
    same_slot.target.attestation_slot = 10;
    fc.record_block_vote(same_slot, shuffling, &[1], 2);
    fc.recompute_head();
    assert_eq!(fc.pending_block_votes.iter().count(), 1);
    assert_eq!(weight(&fc, root(2)), 0);

    fc.mark_payload_verified(&root(2));
    fc.recompute_head();
    assert_eq!(weight(&fc, root(2)), 42);
    assert_eq!(fc.check_vote(&full, shuffling, VoteSource::Gossip), VoteStatus::AwaitingPayload);
    fc.on_payload_valid(&root(2));
    assert_eq!(fc.check_vote(&full, shuffling, VoteSource::Gossip), VoteStatus::Eligible);

    let mut invalid = full;
    invalid.target.block_root = root(3);
    fc.on_block(gloas_block(10, root(3), root(1), fin, fin, PayloadStatus::Full, false));
    fc.record_block_vote(invalid, shuffling, &[1], 2);
    fc.on_payload_invalid(&root(3), None);
    assert_eq!(fc.check_vote(&invalid, shuffling, VoteSource::Block), VoteStatus::InvalidPayload);
    assert_eq!(fc.check_vote(&invalid, shuffling, VoteSource::Gossip), VoteStatus::AwaitingPayload);
    fc.mark_payload_verified(&root(3));
    assert_eq!(fc.check_vote(&invalid, shuffling, VoteSource::Gossip), VoteStatus::InvalidPayload);
    fc.recompute_head();
    assert_eq!(fc.pending_block_votes.iter().count(), 0);
    assert_eq!(weight(&fc, root(3)), 0);
    invalid.target.payload_present = false;
    fc.record_block_vote(invalid, shuffling, &[1], 2);
    fc.recompute_head();
    assert_eq!(weight(&fc, root(3)), 23, "the EMPTY branch survives");
}

#[test]
fn shufflings_are_shared_through_the_decision_block() {
    let fin = cp(0, 1);
    let mut fc = anchored(0);
    fc.on_block(block(10, root(2), root(1), fin, fin));
    fc.on_block(block(40, root(3), root(2), fin, fin));
    fc.on_block(block(20, root(4), root(1), fin, fin));
    let decided_by_root_2 = ShufflingId { epoch: 2, dependent_root: root(2) };
    assert_eq!(decided_by_root_2.decision_slot(), 31);

    assert!(fc.shares_shuffling(fc.find_node_idx(&root(2)).unwrap(), decided_by_root_2));
    assert!(fc.shares_shuffling(fc.find_node_idx(&root(3)).unwrap(), decided_by_root_2));
    assert!(!fc.shares_shuffling(fc.find_node_idx(&root(4)).unwrap(), decided_by_root_2));
}

#[test]
fn decisions_before_the_anchor_are_shared_by_every_branch() {
    let fin = cp(3, 1);
    let mut fc = ForkChoice::init(
        fin,
        fin,
        100,
        root(1),
        state_root_of(root(1)),
        AnchorPayload::PreGloas([0u8; 32]),
        test_state_id(),
        0,
        Epoch::MAX,
    );
    fc.on_block(block(101, root(2), root(1), fin, fin));
    fc.on_block(block(102, root(3), root(1), fin, fin));
    let before_anchor = ShufflingId { epoch: 3, dependent_root: root(7) };
    assert!(before_anchor.decision_slot() < 100);

    assert!(fc.shares_shuffling(fc.find_node_idx(&root(2)).unwrap(), before_anchor));
    assert!(fc.shares_shuffling(fc.find_node_idx(&root(3)).unwrap(), before_anchor));
}

#[test]
fn single_chain_head() {
    let fin = cp(0, 1);
    let jus = cp(0, 1);
    let mut fc = ForkChoice::init(
        fin,
        jus,
        0,
        root(1),
        state_root_of(root(1)),
        AnchorPayload::PreGloas([0u8; 32]),
        test_state_id(),
        0,
        Epoch::MAX,
    );

    fc.on_block(block(1, root(2), root(1), jus, fin));
    fc.on_block(block(2, root(3), root(2), jus, fin));

    assert_eq!(fc.find_head(), root(3));
}

#[test]
fn fork_heavier_wins() {
    let fin = cp(0, 1);
    let jus = cp(0, 1);
    let mut fc = ForkChoice::init(
        fin,
        jus,
        0,
        root(1),
        state_root_of(root(1)),
        AnchorPayload::PreGloas([0u8; 32]),
        test_state_id(),
        0,
        Epoch::MAX,
    );

    fc.on_block(block(1, root(2), root(1), jus, fin));
    fc.on_block(block(1, root(3), root(1), jus, fin));

    let mut deltas = vec![WeightDelta::default(); fc.nodes.len()];
    deltas[2].pending = 100; // root(3) is node index 2
    fc.weight_deltas = deltas;
    fc.apply_score_changes();

    assert_eq!(fc.find_head(), root(3));
}

/// A heavier branch that forked before the finalized block stops being a
/// head candidate once finality lands, and so do blocks built on it later.
#[test]
fn finality_excludes_branches_that_do_not_descend_from_it() {
    let genesis = cp(0, 1);
    let mut fc = ForkChoice::init(
        genesis,
        genesis,
        0,
        root(1),
        state_root_of(root(1)),
        AnchorPayload::PreGloas([0u8; 32]),
        test_state_id(),
        0,
        Epoch::MAX,
    );
    fc.on_block(block(32, root(2), root(1), genesis, genesis)); // epoch 1 checkpoint block
    fc.on_block(block(33, root(3), root(1), genesis, genesis)); // skips root(2)
    fc.on_block(block(40, root(4), root(2), genesis, genesis));

    let mut deltas = vec![WeightDelta::default(); fc.nodes.len()];
    deltas[2].pending = 100; // root(3)
    fc.weight_deltas = deltas;
    fc.apply_score_changes();
    assert_eq!(fc.find_head(), root(3));

    fc.lift_finalized(cp(1, 2));
    fc.on_block(block(41, root(5), root(3), genesis, genesis));
    fc.on_block(block(42, root(6), root(4), genesis, genesis));
    fc.weight_deltas = vec![WeightDelta::default(); fc.nodes.len()];
    fc.apply_score_changes();
    assert_eq!(fc.find_head(), root(6));
}

#[test]
fn two_pass_weight_correctness() {
    // Regression: single-pass apply_score_changes could pick the wrong
    // child when a higher-index child gains weight and a lower-index
    // sibling loses weight.
    let fin = cp(0, 1);
    let jus = cp(0, 1);
    let mut fc = ForkChoice::init(
        fin,
        jus,
        0,
        root(1),
        state_root_of(root(1)),
        AnchorPayload::PreGloas([0u8; 32]),
        test_state_id(),
        0,
        Epoch::MAX,
    );

    // root(1) → root(2) [idx 1] and root(3) [idx 2]
    fc.on_block(block(1, root(2), root(1), jus, fin));
    fc.on_block(block(1, root(3), root(1), jus, fin));

    // Give root(2) initial weight.
    let mut deltas = vec![WeightDelta::default(); fc.nodes.len()];
    deltas[1].pending = 200;
    fc.weight_deltas = deltas;
    fc.apply_score_changes();
    assert_eq!(fc.find_head(), root(2));

    // Now root(2) loses weight, root(3) gains → root(3) should win.
    let mut deltas = vec![WeightDelta::default(); fc.nodes.len()];
    deltas[1].pending = -150; // root(2): 200 - 150 = 50
    deltas[2].pending = 100; // root(3): 0 + 100 = 100
    fc.weight_deltas = deltas;
    fc.apply_score_changes();
    assert_eq!(fc.find_head(), root(3));
}

#[test]
fn prune_below_finalized() {
    let fin = cp(0, 1);
    let jus = cp(0, 1);
    let mut fc = ForkChoice::init(
        fin,
        jus,
        0,
        root(1),
        state_root_of(root(1)),
        AnchorPayload::PreGloas([0u8; 32]),
        test_state_id(),
        0,
        Epoch::MAX,
    );

    fc.on_block(block(1, root(2), root(1), jus, fin));
    fc.on_block(block(2, root(3), root(2), jus, fin));
    assert_eq!(fc.nodes.len(), 3);

    fc.set_finalized_checkpoint(cp(1, 2));
    fc.prune();

    assert_eq!(fc.nodes.len(), 2);
    assert_eq!(fc.nodes[0].block_root, root(2));
    assert_eq!(fc.nodes[0].parent_ix, NULL);
    assert_eq!(fc.find_node_idx(&root(3)), Some(1));
}

#[test]
fn prune_drops_later_imported_siblings() {
    // Regression: index-order pruning kept branches imported after the
    // finalized block, handing finalization survivors that don't descend from
    // the promoted delta.
    let fin = cp(0, 1);
    let jus = cp(0, 1);
    let mut fc = ForkChoice::init(
        fin,
        jus,
        0,
        root(1),
        state_root_of(root(1)),
        AnchorPayload::PreGloas([0u8; 32]),
        test_state_id(),
        0,
        Epoch::MAX,
    );

    fc.on_block(block(1, root(2), root(1), jus, fin)); // finalized-to-be
    fc.on_block(block(1, root(3), root(1), jus, fin)); // sibling, imported after
    fc.on_block(block(2, root(4), root(3), jus, fin)); // sibling's child
    fc.on_block(block(2, root(5), root(2), jus, fin)); // descendant

    fc.set_finalized_checkpoint(cp(1, 2));
    fc.prune();

    assert_eq!(fc.nodes.len(), 2);
    assert_eq!(fc.nodes[0].block_root, root(2));
    assert_eq!(fc.nodes[0].parent_ix, NULL);
    assert_eq!(fc.find_node_idx(&root(5)), Some(1));
    assert_eq!(fc.nodes[1].parent_ix, 0);
    assert_eq!(fc.find_node_idx(&root(3)), None);
    assert_eq!(fc.find_node_idx(&root(4)), None);
}

/// Two conflicting justified checkpoints: `root(2)` is justified, and finality
/// lands on its sibling.
#[test]
fn finality_takes_over_from_a_pruned_justified_block() {
    let mut fc = anchored(0);
    let (jus, fin) = (fc.justified_checkpoint, fc.finalized_checkpoint());
    fc.on_block(block(SLOTS_PER_EPOCH, root(2), root(1), jus, fin));
    fc.on_block(block(SLOTS_PER_EPOCH, root(3), root(1), jus, fin));
    fc.on_block(block(SLOTS_PER_EPOCH + 1, root(4), root(3), jus, fin));
    fc.justified_checkpoint = cp(2, 2);

    fc.set_finalized_checkpoint(cp(1, 3));
    fc.prune();

    assert_eq!(fc.justified_checkpoint, cp(1, 3));
    assert_eq!(fc.find_head(), root(4));
}

#[test]
fn moved_votes_move_weight() {
    let (group, id) = registry(&[42; 16]);
    let mut fc = anchored(16);
    fc.on_block(block(1, root(2), root(1), fc.justified_checkpoint, fc.finalized_checkpoint()));
    install(&mut fc, &group, id);

    for v in 0..16 {
        vote(&mut fc, v, root(1), 0);
    }
    fc.recompute_head();
    assert_eq!(weight(&fc, root(1)), 42 * 16);
    assert_eq!(weight(&fc, root(2)), 0);

    for v in 0..16 {
        vote(&mut fc, v, root(2), 1);
    }
    fc.recompute_head();
    assert_eq!(weight(&fc, root(1)), 42 * 16);
    assert_eq!(weight(&fc, root(2)), 42 * 16);
}

#[test]
fn latest_vote_order_switches_at_the_attestation_fork() {
    let g = cp(0, 1);
    let mut fc = anchored_with_gloas(1, 1);
    let (group, id) = registry(&[42]);
    install(&mut fc, &group, id);
    fc.on_block(block(1, root(2), root(1), g, g));
    fc.on_block(block(1, root(3), root(1), g, g));
    let target = |slot, head| VoteTarget {
        block_root: root(head),
        target_epoch: slot / SLOTS_PER_EPOCH,
        attestation_slot: slot,
        payload_present: false,
    };
    let fork = SLOTS_PER_EPOCH;
    fc.on_tick(fork + 1);
    fc.record_or_defer_votes(target(fork - 2, 2), &[0], 1, fc.current_slot);
    fc.record_or_defer_votes(target(fork - 1, 3), &[0], 1, fc.current_slot);
    fc.recompute_head();
    assert_eq!(fc.find_head(), root(2), "the first pre-fork vote in an epoch wins");

    // Missed slots can leave both voted blocks on the pre-Gloas side.
    fc.record_or_defer_votes(target(fork, 3), &[0], 1, fc.current_slot);
    fc.record_or_defer_votes(target(fork + 1, 2), &[0], 1, fc.current_slot);
    fc.recompute_head();
    assert_eq!(fc.find_head(), root(3), "the current-slot vote must wait");
    fc.on_tick(fork + 2);
    fc.drain_pending_votes(1, fc.current_slot);
    fc.recompute_head();
    assert_eq!(fc.find_head(), root(2), "the later Gloas slot wins");

    for slot in [fork + 1, fork, fork - 1] {
        fc.record_or_defer_votes(target(slot, 3), &[0], 1, fc.current_slot);
    }
    fc.recompute_head();
    assert_eq!(weight(&fc, root(2)), 42, "equal and older slots cannot replace the vote");
    assert_eq!(weight(&fc, root(3)), 0);
}

#[test]
fn a_late_gloas_payload_moves_weight_between_branches_of_the_same_block() {
    let g = cp(0, 1);
    let mut fc = anchored_with_gloas(1, 0);
    let (group, id) = registry(&[42]);
    install(&mut fc, &group, id);
    fc.on_tick(5);
    fc.on_block(gloas_block(1, root(2), root(1), g, g, PayloadStatus::Full, false));
    let idx = fc.find_node_idx(&root(2)).unwrap();
    let shuffling = ShufflingId { epoch: 0, dependent_root: root(1) };
    let vote = |attestation_slot, payload_present| BlockVote {
        target: VoteTarget {
            block_root: root(2),
            target_epoch: 0,
            attestation_slot,
            payload_present,
        },
        target_root: root(1),
    };
    fc.record_block_vote(vote(2, false), shuffling, &[0], 1);
    fc.record_block_vote(vote(3, true), shuffling, &[0], 1);
    fc.recompute_head();
    assert_eq!((fc.nodes[idx].empty.weight, fc.nodes[idx].full.weight), (42, 0));

    fc.mark_payload_verified(&root(2));
    fc.recompute_head();
    assert_eq!((fc.nodes[idx].empty.weight, fc.nodes[idx].full.weight), (0, 42));
    assert_eq!(weight(&fc, root(1)), 42);

    fc.mark_equivocating(0);
    fc.record_block_vote(vote(4, false), shuffling, &[0], 1);
    fc.recompute_head();
    assert_eq!(weight(&fc, root(1)), 0);
}

#[test]
fn each_vote_weighs_its_own_block() {
    let (group, id) = registry(&[42; 16]);
    let mut fc = anchored(16);
    for i in 2..=17u8 {
        fc.on_block(block(1, root(i), root(1), fc.justified_checkpoint, fc.finalized_checkpoint()));
    }
    install(&mut fc, &group, id);

    for v in 0..16u8 {
        vote(&mut fc, v as u32, root(v + 2), 0);
    }
    fc.recompute_head();
    for i in 2..=17u8 {
        assert_eq!(weight(&fc, root(i)), 42);
    }
    assert_eq!(weight(&fc, root(1)), 42 * 16);
}

#[test]
fn votes_leaving_the_tree_take_their_weight() {
    let (group, id) = registry(&[42; 2]);
    let mut fc = anchored(2);
    install(&mut fc, &group, id);
    vote(&mut fc, 0, root(1), 0);
    vote(&mut fc, 1, root(1), 0);
    fc.recompute_head();
    assert_eq!(weight(&fc, root(1)), 42 * 2);

    // Validator 0 votes the zero root, validator 1 an unknown block.
    vote(&mut fc, 0, [0u8; 32], 1);
    vote(&mut fc, 1, root(99), 1);
    fc.recompute_head();
    assert_eq!(weight(&fc, root(1)), 0);
}

#[test]
fn moved_votes_carry_the_new_balance() {
    let (mut group, id) = registry(&[42; 16]);
    let mut fc = anchored(16);
    fc.on_block(block(1, root(2), root(1), fc.justified_checkpoint, fc.finalized_checkpoint()));
    install(&mut fc, &group, id);
    for v in 0..16 {
        vote(&mut fc, v, root(1), 0);
    }
    fc.recompute_head();

    let mut doubled = id;
    for v in 0..16 {
        doubled = with_balance(&mut group, doubled, v, 84);
    }
    install(&mut fc, &group, doubled);
    for v in 0..16 {
        vote(&mut fc, v, root(2), 1);
    }
    fc.recompute_head();
    assert_eq!(weight(&fc, root(2)), 84 * 16);
    assert_eq!(weight(&fc, root(1)), 84 * 16);
}

#[test]
fn balance_change_reweighs_an_unchanged_vote() {
    let (mut group, id) = registry(&[42, 0]);
    let mut fc = anchored(2);
    install(&mut fc, &group, id);
    vote(&mut fc, 0, root(1), 0);
    fc.recompute_head();
    assert_eq!(weight(&fc, root(1)), 42);

    let doubled = with_balance(&mut group, id, 0, 84);
    install(&mut fc, &group, doubled);
    fc.recompute_head();
    assert_eq!(weight(&fc, root(1)), 84);
}

/// Tiebreaker: equal-weight siblings → higher block root wins (spec: >=).
#[test]
fn split_tie_breaker_no_attestations() {
    let fin = cp(0, 1);
    let jus = cp(0, 1);
    let mut fc = ForkChoice::init(
        fin,
        jus,
        0,
        root(1),
        state_root_of(root(1)),
        AnchorPayload::PreGloas([0u8; 32]),
        test_state_id(),
        0,
        Epoch::MAX,
    );

    // Two blocks at slot 1 forking from genesis. root(2) < root(3).
    fc.on_block(block(1, root(2), root(1), jus, fin));
    fc.on_block(block(1, root(3), root(1), jus, fin));

    // No weight applied → both have weight 0. Higher root wins.
    assert_eq!(fc.find_head(), root(3));
}

/// Shorter chain with more attestation weight beats a longer chain.
#[test]
fn shorter_chain_but_heavier_weight() {
    let fin = cp(0, 1);
    let jus = cp(0, 1);
    let mut fc = ForkChoice::init(
        fin,
        jus,
        0,
        root(1),
        state_root_of(root(1)),
        AnchorPayload::PreGloas([0u8; 32]),
        test_state_id(),
        0,
        Epoch::MAX,
    );

    // Long chain: root(1) → root(2) → root(3) → root(4).
    fc.on_block(block(1, root(2), root(1), jus, fin));
    fc.on_block(block(2, root(3), root(2), jus, fin));
    fc.on_block(block(3, root(4), root(3), jus, fin));

    // Short chain: root(1) → root(5).
    fc.on_block(block(1, root(5), root(1), jus, fin));

    // Without weight, long chain wins (deeper best_descendant, higher root
    // tiebreak). Give root(5) more weight to flip.
    let mut deltas = vec![WeightDelta::default(); fc.nodes.len()];
    deltas[4].pending = 1000; // root(5) is node 4
    fc.weight_deltas = deltas;
    fc.apply_score_changes();

    assert_eq!(fc.find_head(), root(5));
}

/// Duplicate block insertion is a no-op.
#[test]
fn on_block_duplicate() {
    let fin = cp(0, 1);
    let jus = cp(0, 1);
    let mut fc = ForkChoice::init(
        fin,
        jus,
        0,
        root(1),
        state_root_of(root(1)),
        AnchorPayload::PreGloas([0u8; 32]),
        test_state_id(),
        0,
        Epoch::MAX,
    );

    fc.on_block(block(1, root(2), root(1), jus, fin));
    assert_eq!(fc.nodes.len(), 2);

    fc.on_block(block(1, root(2), root(1), jus, fin));
    assert_eq!(fc.nodes.len(), 2); // no change
}

/// Unknown parent → node still inserted (parent = NULL).
#[test]
fn on_block_unknown_parent() {
    let fin = cp(0, 1);
    let jus = cp(0, 1);
    let mut fc = ForkChoice::init(
        fin,
        jus,
        0,
        root(1),
        state_root_of(root(1)),
        AnchorPayload::PreGloas([0u8; 32]),
        test_state_id(),
        0,
        Epoch::MAX,
    );

    // root(99) is not known.
    fc.on_block(block(1, root(2), root(99), jus, fin));
    assert_eq!(fc.nodes.len(), 2);
    assert_eq!(fc.nodes[1].parent_ix, NULL);
}

/// `NodeLookup` resolves every node, misses unknown/zero roots, and stays
/// correct after a prune rebuild.
#[test]
fn node_lookup_equivalence_and_prune() {
    let fin = cp(0, 1);
    let jus = cp(0, 1);
    let mut fc = ForkChoice::init(
        fin,
        jus,
        0,
        root(1),
        state_root_of(root(1)),
        AnchorPayload::PreGloas([0u8; 32]),
        test_state_id(),
        0,
        Epoch::MAX,
    );
    for i in 2..=20u8 {
        fc.on_block(block(i as u64, root(i), root(i - 1), jus, fin));
    }
    for (i, n) in fc.nodes.iter().enumerate() {
        assert_eq!(fc.find_node_idx(&n.block_root), Some(i));
    }
    assert_eq!(fc.find_node_idx(&root(99)), None);
    assert_eq!(fc.find_node_idx(&[0u8; 32]), None);

    fc.set_finalized_checkpoint(cp(1, 10));
    fc.prune();
    assert_eq!(fc.nodes[0].block_root, root(10));
    for (i, n) in fc.nodes.iter().enumerate() {
        assert_eq!(fc.find_node_idx(&n.block_root), Some(i));
    }
}

/// Proposer boost flips the head onto a lighter sibling, then expires on
/// the next pass once `proposer_boost_root` is zeroed (boost netted
/// out).
#[test]
fn proposer_boost_flips_then_expires() {
    let fin = cp(0, 1);
    let jus = cp(0, 1);
    let mut fc = ForkChoice::init(
        fin,
        jus,
        0,
        root(1),
        state_root_of(root(1)),
        AnchorPayload::PreGloas([0u8; 32]),
        test_state_id(),
        0,
        Epoch::MAX,
    );
    fc.on_block(block(1, root(2), root(1), jus, fin)); // idx 1
    fc.on_block(block(1, root(3), root(1), jus, fin)); // idx 2

    // root(3) is the heavier (vote-weighted) sibling.
    let mut deltas = vec![WeightDelta::default(); fc.nodes.len()];
    deltas[2].pending = 100;
    fc.weight_deltas = deltas;
    fc.apply_score_changes();
    assert_eq!(fc.find_head(), root(3));

    // Boost root(2) above root(3): head flips.
    let (group, id) = registry(&[32_000_000_000]);
    install(&mut fc, &group, id);
    fc.proposer_boost_root = root(2);
    fc.weight_deltas = vec![WeightDelta::default(); fc.nodes.len()];
    fc.apply_score_changes();
    assert_eq!(fc.find_head(), root(2));

    // Next slot zeroes the boost root: the applied boost is subtracted and
    // the head reverts to the vote-heavier sibling.
    fc.proposer_boost_root = [0u8; 32];
    fc.weight_deltas = vec![WeightDelta::default(); fc.nodes.len()];
    fc.apply_score_changes();
    assert_eq!(fc.find_head(), root(3));
}

/// Recomputing after each batch of votes weighs the tree the same as one
/// recompute over all of them.
#[test]
fn incremental_recompute_matches_batch() {
    let (group, id) = registry(&[10; 32]);
    let weights = |fc: &ForkChoice| (2..=5u8).map(|i| weight(fc, root(i))).collect::<Vec<_>>();
    let build = || {
        let mut fc = anchored(32);
        for i in 2..=5u8 {
            fc.on_block(block(
                1,
                root(i),
                root(1),
                fc.justified_checkpoint,
                fc.finalized_checkpoint(),
            ));
        }
        install(&mut fc, &group, id);
        fc
    };

    let mut batch = build();
    for v in 0..32u8 {
        vote(&mut batch, v as u32, root(2 + v % 4), 0);
    }
    batch.recompute_head();

    let mut incremental = build();
    for v in (0..32u8).step_by(2) {
        vote(&mut incremental, v as u32, root(2 + v % 4), 0);
    }
    incremental.recompute_head();
    for v in (1..32u8).step_by(2) {
        vote(&mut incremental, v as u32, root(2 + v % 4), 0);
    }
    incremental.recompute_head();

    assert_eq!(weights(&incremental), weights(&batch));
    assert_eq!(weights(&batch), vec![80; 4]);
}

/// Genesis exception: while the store's justified checkpoint is at
/// GENESIS_EPOCH, any node is viable regardless of its (stale) voting
/// source — the `+2` rule would otherwise filter it.
#[test]
fn viability_genesis_exception() {
    let g = cp(0, 1);
    let mut fc = ForkChoice::init(
        g,
        g,
        0,
        root(1),
        state_root_of(root(1)),
        AnchorPayload::PreGloas([0u8; 32]),
        test_state_id(),
        0,
        Epoch::MAX,
    );
    // Prior-epoch node with a stale (epoch 1) voting source.
    fc.on_block(block(64, root(2), root(1), cp(1, 9), g));
    let a = fc.find_node_idx(&root(2)).unwrap();
    fc.nodes[a].checkpoints.unrealized_justified = cp(1, 9);
    fc.on_tick(10 * SLOTS_PER_EPOCH); // +2 would filter cp(1, ..), but store is at genesis
    fc.weight_deltas = vec![WeightDelta::default(); fc.nodes.len()];
    fc.apply_score_changes();
    assert_eq!(fc.find_head(), root(2));
}

/// A prior-epoch node votes from its *unrealized* justified checkpoint, and
/// the `voting_source.epoch + 2 >= current_epoch` relaxation governs the
/// boundary.
#[test]
fn viability_unrealized_justified_and_plus_two() {
    // Genesis finalized isolates the justified rule; store justified
    // promoted to epoch 2 (node root(2) at slot 64).
    let g = cp(0, 1);
    let mut fc = ForkChoice::init(
        g,
        g,
        0,
        root(1),
        state_root_of(root(1)),
        AnchorPayload::PreGloas([0u8; 32]),
        test_state_id(),
        0,
        Epoch::MAX,
    );
    fc.on_block(block(64, root(2), root(1), cp(2, 2), g)); // A @ epoch 2
    fc.justified_checkpoint = cp(2, 2);
    // C @ epoch 2, child of A, realized justified stale (epoch 1).
    fc.on_block(block(65, root(3), root(2), cp(1, 9), g));
    let c = fc.find_node_idx(&root(3)).unwrap();

    // Stale unrealized (epoch 1) at current_epoch 3: C is prior-epoch, so its
    // voting source is its unrealized justified. +2 boundary: 1 + 2 >= 3 ->
    // viable -> head = C.
    fc.on_tick(3 * SLOTS_PER_EPOCH);
    fc.nodes[c].checkpoints.unrealized_justified = cp(1, 9);
    fc.weight_deltas = vec![WeightDelta::default(); fc.nodes.len()];
    fc.apply_score_changes();
    assert_eq!(fc.find_head(), root(3));

    // current_epoch 4: 1 != 2 and 1 + 2 < 4 -> filtered -> head falls back
    // to A.
    fc.on_tick(4 * SLOTS_PER_EPOCH);
    fc.weight_deltas = vec![WeightDelta::default(); fc.nodes.len()];
    fc.apply_score_changes();
    assert_eq!(fc.find_head(), root(2));

    // Unrealized caught up to epoch 2 -> viable -> head = C.
    fc.nodes[c].checkpoints.unrealized_justified = cp(2, 2);
    fc.weight_deltas = vec![WeightDelta::default(); fc.nodes.len()];
    fc.apply_score_changes();
    assert_eq!(fc.find_head(), root(3));
}

/// Anchored at epoch 1 so the genesis exception to the justified rule never
/// applies, with block A (`root(2)`) opening epoch 2.
fn anchored_at_epoch_one() -> ForkChoice {
    let c = cp(1, 1);
    let mut fc = ForkChoice::init(
        c,
        c,
        SLOTS_PER_EPOCH,
        root(1),
        state_root_of(root(1)),
        AnchorPayload::PreGloas([0u8; 32]),
        test_state_id(),
        0,
        Epoch::MAX,
    );
    fc.on_block(block(2 * SLOTS_PER_EPOCH, root(2), root(1), c, c));
    fc
}

fn unrealized_justified(slot: Slot, block_root: B256, justified: Checkpoint) -> BlockImport {
    let c = cp(1, 1);
    BlockImport { unrealized_justified: justified, ..block(slot, block_root, root(2), c, c) }
}

/// A prior-epoch block's unrealized justification is realized at import, so
/// the block can be the head even when its voting source is far behind the
/// current epoch.
#[test]
fn pull_up_past_epoch_block() {
    let mut fc = anchored_at_epoch_one();
    fc.on_tick(5 * SLOTS_PER_EPOCH);

    fc.on_block(unrealized_justified(2 * SLOTS_PER_EPOCH + 1, root(3), cp(2, 2)));

    assert_eq!(fc.justified_checkpoint, cp(2, 2));
    assert_eq!(fc.find_head(), root(3));
}

/// A current-epoch block's unrealized justification waits for the next epoch
/// (also spec `not_pull_up_current_epoch_block`).
#[test]
fn pull_up_on_tick() {
    let mut fc = anchored_at_epoch_one();
    fc.on_tick(2 * SLOTS_PER_EPOCH + 1);

    fc.on_block(unrealized_justified(2 * SLOTS_PER_EPOCH + 1, root(3), cp(2, 2)));
    assert_eq!(fc.justified_checkpoint, cp(1, 1));

    fc.on_tick(3 * SLOTS_PER_EPOCH - 1);
    assert_eq!(fc.justified_checkpoint, cp(1, 1));

    fc.on_tick(3 * SLOTS_PER_EPOCH);
    assert_eq!(fc.justified_checkpoint, cp(2, 2));
}

/// The epoch pull-up realizes the best unrealized justification of any
/// imported block, whichever block is the head.
#[test]
fn pull_up_takes_best_unrealized() {
    let mut fc = anchored_at_epoch_one();
    fc.on_tick(2 * SLOTS_PER_EPOCH + 2);

    fc.on_block(unrealized_justified(2 * SLOTS_PER_EPOCH + 1, root(3), cp(2, 2)));
    fc.on_block(unrealized_justified(2 * SLOTS_PER_EPOCH + 2, root(4), cp(1, 1)));

    fc.on_tick(3 * SLOTS_PER_EPOCH);
    assert_eq!(fc.justified_checkpoint, cp(2, 2));
}

// ---- [Gloas] payload-axis tests ----

/// `vote_branch` classifies a vote into a payload bucket: a past-block vote
/// on a Gloas block picks Full/Empty by the presence bit; same-slot or
/// pre-Gloas votes are block-level (Pending).
#[test]
fn gloas_vote_branch_classification() {
    let g = cp(0, 1);
    let mut fc = ForkChoice::init(
        g,
        g,
        0,
        root(1),
        state_root_of(root(1)),
        AnchorPayload::PreGloas([0u8; 32]),
        test_state_id(),
        8,
        0,
    );
    fc.on_block(gloas_block(5, root(2), root(1), g, g, PayloadStatus::Full, true));
    let gl = fc.block(&root(2)).unwrap();
    assert_eq!(branch_voted_for(gl, 6, true), PayloadStatus::Full);
    assert_eq!(branch_voted_for(gl, 6, false), PayloadStatus::Empty);
    assert_eq!(branch_voted_for(gl, 5, true), PayloadStatus::Pending); // same slot
    assert_eq!(branch_voted_for(gl, 5, false), PayloadStatus::Pending);

    fc.on_block(block(7, root(3), root(2), g, g)); // pre-Gloas node
    let pre = fc.block(&root(3)).unwrap();
    assert_eq!(branch_voted_for(pre, 8, true), PayloadStatus::Pending); // never picks a branch
}

/// A Gloas block resolves to the payload branch carrying more subtree weight,
/// and the head follows that branch's children.
#[test]
fn gloas_resolves_heavier_payload_branch() {
    let g = cp(0, 1);
    let mut fc = ForkChoice::init(
        g,
        g,
        0,
        root(1),
        state_root_of(root(1)),
        AnchorPayload::PreGloas([0u8; 32]),
        test_state_id(),
        8,
        0,
    );
    // A (idx1), then a FULL-edge child C_f (idx2) and EMPTY-edge child C_e (idx3).
    fc.on_block(gloas_block(1, root(2), root(1), g, g, PayloadStatus::Full, true));
    fc.on_block(gloas_block(2, root(3), root(2), g, g, PayloadStatus::Full, true));
    fc.on_block(gloas_block(2, root(4), root(2), g, g, PayloadStatus::Empty, true));

    // C_f heavier → A resolves FULL → head is C_f.
    let mut d = vec![WeightDelta::default(); fc.nodes.len()];
    d[2].pending = 100;
    d[3].pending = 50;
    fc.weight_deltas = d;
    fc.apply_score_changes();
    assert_eq!(fc.find_head(), root(3));

    // Flip: C_e now heavier → A resolves EMPTY → head is C_e.
    let mut d = vec![WeightDelta::default(); fc.nodes.len()];
    d[3].pending = 100;
    fc.weight_deltas = d;
    fc.apply_score_changes();
    assert_eq!(fc.find_head(), root(4));
    let parent = fc.find_node_idx(&root(2)).unwrap();
    assert_eq!(fc.payload_resolution(parent), PayloadResolution::Empty);
    assert_eq!(
        fc.payload_resolution(head_idx(&fc)),
        PayloadResolution::Full,
        "the selected child's own payload is full despite its empty parent edge"
    );
}

/// A FULL variant whose only child is filtered out of the viable tree is not a
/// head candidate, however heavy: the head is the block's EMPTY variant.
#[test]
fn gloas_full_variant_with_no_viable_descendant_resolves_empty() {
    let g = cp(0, 1);
    let mut fc = ForkChoice::init(
        g,
        g,
        0,
        root(1),
        state_root_of(root(1)),
        AnchorPayload::PreGloas([0u8; 32]),
        test_state_id(),
        0,
        0,
    );
    fc.on_block(gloas_block(64, root(2), root(1), cp(2, 2), g, PayloadStatus::Full, true));
    fc.justified_checkpoint = cp(2, 2);
    fc.on_block(gloas_block(65, root(3), root(2), cp(1, 9), g, PayloadStatus::Full, true));
    fc.on_tick(4 * SLOTS_PER_EPOCH);

    let mut d = vec![WeightDelta::default(); fc.nodes.len()];
    d[2].pending = 100;
    fc.weight_deltas = d;
    fc.apply_score_changes();

    assert_eq!(fc.find_head(), root(2));
    assert_eq!(fc.payload_resolution(head_idx(&fc)), PayloadResolution::Empty);
}

/// On an exactly-tied payload split, `should_extend_payload` decides: with
/// no PTC votes and no conflicting proposer boost it extends (FULL); a
/// boost on the EMPTY-extending child flips the resolution to EMPTY.
#[test]
fn gloas_tie_broken_by_should_extend_payload() {
    let g = cp(0, 1);
    let mut fc = ForkChoice::init(
        g,
        g,
        0,
        root(1),
        state_root_of(root(1)),
        AnchorPayload::PreGloas([0u8; 32]),
        test_state_id(),
        8,
        0,
    );
    fc.on_block(gloas_block(1, root(2), root(1), g, g, PayloadStatus::Full, true));
    fc.on_block(gloas_block(2, root(3), root(2), g, g, PayloadStatus::Full, true)); // C_f
    fc.on_block(gloas_block(2, root(4), root(2), g, g, PayloadStatus::Empty, true)); // C_e
    // A (slot 1) is the previous-slot payload decision (current slot 2), where
    // `should_extend_payload` governs regardless of subtree weight.
    fc.on_tick(2);

    // Equal weight on both branchs → tie.
    let mut d = vec![WeightDelta::default(); fc.nodes.len()];
    d[2].pending = 100;
    d[3].pending = 100;
    fc.weight_deltas = d;
    fc.apply_score_changes();
    // No boost → extend FULL → C_f.
    assert_eq!(fc.find_head(), root(3));

    // Boost the EMPTY-extending child C_e (score 0: tiebreak only, no weight
    // shift) → should_extend false → A resolves EMPTY → C_e.
    fc.proposer_boost_root = root(4);
    fc.weight_deltas = vec![WeightDelta::default(); fc.nodes.len()];
    fc.apply_score_changes();
    assert_eq!(fc.find_head(), root(4));
}

/// Next slot: FULL unless a PTC majority voted the payload untimely or its
/// data unavailable. Later slots: the head's resolution alone.
#[test]
fn should_build_on_full_follows_ptc_for_the_next_slot() {
    let g = cp(0, 1);
    let mut fc = anchored(8);
    fc.on_block(gloas_block(1, root(2), root(1), g, g, PayloadStatus::Full, true));
    fc.on_block(gloas_block(1, root(3), root(1), g, g, PayloadStatus::Full, false));
    fc.on_tick(1);
    let builds_on_full =
        |fc: &ForkChoice, b, slot| fc.should_build_on_full(fc.block(&root(b)).unwrap(), slot);

    assert!(builds_on_full(&fc, 2, 2));
    assert!(!builds_on_full(&fc, 3, 2), "unverified payload resolves EMPTY");

    for i in 0..PTC_SIZE / 2 {
        fc.record_ptc_vote(&root(2), i, false, true);
    }
    assert!(builds_on_full(&fc, 2, 2), "half untimely is not a majority");
    fc.record_ptc_vote(&root(2), PTC_SIZE / 2, false, true);
    assert!(!builds_on_full(&fc, 2, 2));
    assert!(builds_on_full(&fc, 2, 3), "a later slot ignores the PTC");
}

/// Spec `get_shuffling_dependent_root`: the ancestor at the last slot of the
/// epoch before `epoch - MIN_SEED_LOOKAHEAD`, walking past skipped slots; the
/// first two epochs resolve to genesis.
#[test]
fn shuffling_dependent_root_is_ancestor_at_dependent_slot() {
    let fin = cp(0, 1);
    let jus = cp(0, 1);
    let mut fc = ForkChoice::init(
        fin,
        jus,
        0,
        root(1),
        state_root_of(root(1)),
        AnchorPayload::PreGloas([0u8; 32]),
        test_state_id(),
        0,
        Epoch::MAX,
    );
    let last_of_epoch0 = SLOTS_PER_EPOCH - 1;
    // Branch A: genesis → 2 (slot 31) → 3 (slot 33) and 6 (slot 34).
    fc.on_block(block(last_of_epoch0, root(2), root(1), jus, fin));
    fc.on_block(block(SLOTS_PER_EPOCH + 1, root(3), root(2), jus, fin));
    fc.on_block(block(SLOTS_PER_EPOCH + 2, root(6), root(2), jus, fin));
    // Branch B: genesis → 4 (slot 30, slot 31 skipped) → 5 (slot 33).
    fc.on_block(block(last_of_epoch0 - 1, root(4), root(1), jus, fin));
    fc.on_block(block(SLOTS_PER_EPOCH + 1, root(5), root(4), jus, fin));

    let epoch = 2;
    assert_eq!(fc.shuffling_dependent_root(&root(3), epoch), Some(root(2)));
    assert_eq!(fc.shuffling_dependent_root(&root(6), epoch), Some(root(2)));
    assert_eq!(fc.shuffling_dependent_root(&root(5), epoch), Some(root(4)));
    assert_ne!(
        fc.shuffling_dependent_root(&root(3), epoch),
        fc.shuffling_dependent_root(&root(5), epoch)
    );

    for early in [0, MIN_SEED_LOOKAHEAD] {
        assert_eq!(fc.shuffling_dependent_root(&root(3), early), Some(root(1)));
        assert_eq!(fc.shuffling_dependent_root(&root(5), early), Some(root(1)));
    }
    assert_eq!(fc.shuffling_dependent_root(&root(9), epoch), None);
}

/// An unverified payload (envelope not yet delivered) is never selectable
/// as FULL, even when its full branch would be heavier — the block
/// resolves EMPTY until `mark_payload_verified`.
#[test]
fn gloas_unverified_payload_forces_empty() {
    let g = cp(0, 1);
    let mut fc = ForkChoice::init(
        g,
        g,
        0,
        root(1),
        state_root_of(root(1)),
        AnchorPayload::PreGloas([0u8; 32]),
        test_state_id(),
        8,
        0,
    );
    fc.on_block(gloas_block(1, root(2), root(1), g, g, PayloadStatus::Full, false));
    fc.on_block(gloas_block(2, root(3), root(2), g, g, PayloadStatus::Full, true)); // C_f
    fc.on_block(gloas_block(2, root(4), root(2), g, g, PayloadStatus::Empty, true)); // C_e

    // C_f far heavier — but A's FULL branch is unverified, so head is C_e.
    let mut d = vec![WeightDelta::default(); fc.nodes.len()];
    d[2].pending = 100;
    d[3].pending = 1;
    fc.weight_deltas = d;
    fc.apply_score_changes();
    assert_eq!(fc.find_head(), root(4));

    // Once the envelope is verified, the heavier FULL branch wins.
    fc.mark_payload_verified(&root(2));
    fc.weight_deltas = vec![WeightDelta::default(); fc.nodes.len()];
    fc.apply_score_changes();
    assert_eq!(fc.find_head(), root(3));
}

/// EL full-branch asymmetry: an INVALID envelope kills only the block's FULL
/// resolution. The block survives as EMPTY (its empty-edge child is head),
/// and `head_payload_present` reports EMPTY.
#[test]
fn gloas_empty_survives_full_invalid() {
    let g = cp(0, 1);
    let mut fc = ForkChoice::init(
        g,
        g,
        0,
        root(1),
        state_root_of(root(1)),
        AnchorPayload::PreGloas([0u8; 32]),
        test_state_id(),
        8,
        0,
    );
    fc.on_block(gloas_block(1, root(2), root(1), g, g, PayloadStatus::Full, true));
    fc.on_block(gloas_block(2, root(3), root(2), g, g, PayloadStatus::Full, true)); // C_f
    fc.on_block(gloas_block(2, root(4), root(2), g, g, PayloadStatus::Empty, true)); // C_e

    // C_f heavier → A would resolve FULL → head C_f, present.
    let mut d = vec![WeightDelta::default(); fc.nodes.len()];
    d[2].pending = 100;
    d[3].pending = 50;
    fc.weight_deltas = d;
    fc.apply_score_changes();
    assert_eq!(fc.find_head(), root(3));
    assert!(fc.head_payload_present());

    // EL invalidates A's envelope → FULL branch dead → A resolves EMPTY → C_e,
    // and A itself stays viable (not sunk like a pre-Gloas invalid block).
    fc.on_payload_invalid(&root(2), None);
    fc.weight_deltas = vec![WeightDelta::default(); fc.nodes.len()];
    fc.apply_score_changes();
    assert_eq!(fc.find_head(), root(4));
}

/// Same-slot equivocating blocks can carry one payload. The EL's latest
/// valid hash names the copy on the invalidated block's own chain, not the
/// first copy imported.
#[test]
fn latest_valid_hash_resolves_along_the_ancestry() {
    let g = cp(0, 1);
    let mut fc = anchored(0);
    let with_payload = |slot, block_root, parent_root, hash| BlockImport {
        execution_block_hash: hash,
        bid_block_hash: hash,
        ..block(slot, block_root, parent_root, g, g)
    };
    fc.on_block(with_payload(1, root(2), root(1), [0xAA; 32]));
    fc.on_block(with_payload(1, root(3), root(1), [0xAA; 32]));
    fc.on_block(with_payload(2, root(4), root(3), [0xBB; 32]));

    fc.on_payload_invalid(&root(4), Some([0xAA; 32]));

    let status = |b| fc.nodes[fc.find_node_idx(&root(b)).unwrap()].execution_status;
    assert_eq!(status(4), ExecutionStatus::Invalid);
    assert_eq!(status(3), ExecutionStatus::Valid);
    assert_eq!(status(2), ExecutionStatus::Optimistic);
}

/// The EL's latest valid hash bounds the rejected Gloas payload chain. The
/// walk follows payload edges, so a payload skipped by an EMPTY edge is not
/// part of it.
///
/// ```text
///   1 ─ 2 ─ 3 ┬─(empty)─ 4 ─ 5 ┬─ 6
///             │                └─(empty)─ 7
///             └─ 8
/// ```
#[test]
fn latest_valid_hash_bounds_the_rejected_gloas_payload_chain() {
    let g = cp(0, 1);
    let mut fc = anchored(0);
    let payload = |b: u8| [0xA0 | b; 32];
    let mut import = |b: u8, parent: u8, edge| {
        fc.on_block(BlockImport {
            bid_block_hash: payload(b),
            ..gloas_block(b as Slot, root(b), root(parent), g, g, edge, true)
        })
    };
    import(2, 1, PayloadStatus::Full);
    import(3, 2, PayloadStatus::Full);
    import(4, 3, PayloadStatus::Empty);
    import(5, 4, PayloadStatus::Full);
    import(6, 5, PayloadStatus::Full);
    import(7, 5, PayloadStatus::Empty);
    import(8, 3, PayloadStatus::Full);

    fc.on_payload_invalid(&root(5), Some(payload(2)));

    let status = |b| fc.nodes[fc.find_node_idx(&root(b)).unwrap()].execution_status;
    assert_eq!(status(2), ExecutionStatus::Valid, "the latest valid payload");
    assert_eq!(status(3), ExecutionStatus::Optimistic, "skipped by 4's empty edge");
    assert_eq!(status(4), ExecutionStatus::Invalid);
    assert_eq!(status(5), ExecutionStatus::Invalid);
    assert_eq!(status(6), ExecutionStatus::Invalid, "extends 5's payload");
    assert_eq!(status(7), ExecutionStatus::Invalid, "extends 4's payload");
    assert_eq!(status(8), ExecutionStatus::Optimistic, "extends 3's payload");
}

/// A Gloas block on an EMPTY edge may import whatever its parent's payload is,
/// so its payload chain can still lead to an invalid one.
#[test]
fn block_imported_onto_an_invalid_payload_is_invalid() {
    let g = cp(0, 1);
    let mut fc = anchored(0);
    fc.on_block(block(1, root(2), root(1), g, g));
    fc.on_payload_invalid(&root(2), None);
    fc.on_block(block(2, root(3), root(2), g, g));
    assert_eq!(status(&fc, root(3)), ExecutionStatus::Invalid);
    fc.recompute_head();
    assert_eq!(fc.find_head(), root(1));

    let mut fc = anchored(0);
    fc.on_block(gloas_block(1, root(2), root(1), g, g, PayloadStatus::Full, true));
    fc.on_payload_invalid(&root(2), None);
    fc.on_block(gloas_block(2, root(3), root(2), g, g, PayloadStatus::Full, true));
    fc.on_block(gloas_block(2, root(4), root(2), g, g, PayloadStatus::Empty, true));
    fc.on_block(gloas_block(3, root(5), root(3), g, g, PayloadStatus::Empty, true));
    assert_eq!(status(&fc, root(3)), ExecutionStatus::Invalid);
    assert_eq!(status(&fc, root(5)), ExecutionStatus::Invalid, "builds on 2's payload");
    assert_eq!(status(&fc, root(4)), ExecutionStatus::Optimistic, "skips the invalid payload");
    fc.recompute_head();
    assert_eq!(fc.find_head(), root(4));
}

/// A valid payload vouches for every payload it builds on.
#[test]
fn the_latest_valid_payload_validates_its_payload_ancestors() {
    let g = cp(0, 1);
    let mut fc = anchored(0);
    let payload = |b: u8| [0xA0 | b; 32];
    for b in 2..=4 {
        fc.on_block(BlockImport {
            bid_block_hash: payload(b),
            ..gloas_block(b as Slot, root(b), root(b - 1), g, g, PayloadStatus::Full, true)
        });
    }

    fc.on_payload_invalid(&root(4), Some(payload(3)));

    let status = |b| fc.nodes[fc.find_node_idx(&root(b)).unwrap()].execution_status;
    assert_eq!(status(4), ExecutionStatus::Invalid);
    assert_eq!(status(3), ExecutionStatus::Valid);
    assert_eq!(status(2), ExecutionStatus::Valid);
}

/// Proposer boost on a (same-slot) Gloas block is a block-level PENDING
/// vote, not an EMPTY vote: it must not block the block from resolving FULL
/// once its envelope is verified. (Regression: routing boost to `empty`
/// pinned the head EMPTY after an envelope reveal.)
#[test]
fn gloas_boost_is_pending_not_empty() {
    let g = cp(0, 1);
    let mut fc = ForkChoice::init(
        g,
        g,
        0,
        root(1),
        state_root_of(root(1)),
        AnchorPayload::PreGloas([0u8; 32]),
        test_state_id(),
        8,
        0,
    );
    // Boosted current-slot block, envelope not yet revealed.
    fc.on_block(gloas_block(1, root(2), root(1), g, g, PayloadStatus::Full, false));
    let (group, id) = registry(&[32_000_000_000]);
    install(&mut fc, &group, id);
    fc.proposer_boost_root = root(2);
    fc.weight_deltas = vec![WeightDelta::default(); fc.nodes.len()];
    fc.apply_score_changes();
    // Unverified → EMPTY; the heavy boost (pending) does not force a branch.
    assert_eq!(fc.find_head(), root(2));
    assert!(!fc.head_payload_present());

    // Envelope verified → resolves FULL. With boost wrongly in `empty` this
    // would stay EMPTY.
    fc.mark_payload_verified(&root(2));
    fc.weight_deltas = vec![WeightDelta::default(); fc.nodes.len()];
    fc.apply_score_changes();
    assert!(fc.head_payload_present());
}

fn head_idx(fc: &ForkChoice) -> usize {
    fc.find_node_idx(&fc.find_head()).unwrap()
}

#[test]
fn payload_resolution_follows_the_selected_node() {
    let g = cp(0, 1);
    let mut fc = ForkChoice::init(
        g,
        g,
        0,
        root(1),
        state_root_of(root(1)),
        AnchorPayload::PreGloas([0u8; 32]),
        test_state_id(),
        8,
        0,
    );
    assert_eq!(fc.payload_resolution(head_idx(&fc)), PayloadResolution::Full, "pre-Gloas anchor");

    fc.on_block(block(1, root(2), root(1), g, g));
    assert_eq!(fc.find_head(), root(2));
    assert_eq!(fc.payload_resolution(head_idx(&fc)), PayloadResolution::Full, "pre-Gloas block");

    fc.on_block(gloas_block(2, root(3), root(2), g, g, PayloadStatus::Full, false));
    assert_eq!(fc.find_head(), root(3));
    assert_eq!(fc.payload_resolution(head_idx(&fc)), PayloadResolution::Empty, "no envelope yet");

    fc.mark_payload_verified(&root(3));
    assert_eq!(fc.find_head(), root(3));
    assert_eq!(fc.payload_resolution(head_idx(&fc)), PayloadResolution::Full);
}

#[test]
fn a_gloas_anchor_resolves_empty_until_its_envelope_is_verified() {
    let g = cp(0, 1);
    let mut fc = ForkChoice::init(
        g,
        g,
        0,
        root(1),
        state_root_of(root(1)),
        AnchorPayload::Gloas { latest_block_hash: [0u8; 32], bid_block_hash: [0u8; 32] },
        test_state_id(),
        8,
        0,
    );
    assert_eq!(fc.payload_resolution(head_idx(&fc)), PayloadResolution::Empty);

    fc.mark_payload_verified(&root(1));
    assert_eq!(fc.payload_resolution(head_idx(&fc)), PayloadResolution::Full);
}

/// A Gloas genesis state carries a zero bid hash; the EL head is the
/// genesis payload in `latest_block_hash`.
#[test]
fn gloas_genesis_anchor_heads_the_el_at_latest_block_hash() {
    let g = cp(0, 1);
    let genesis_hash = [0xde; 32];
    let fc = ForkChoice::init(
        g,
        g,
        0,
        root(1),
        state_root_of(root(1)),
        AnchorPayload::Gloas { latest_block_hash: genesis_hash, bid_block_hash: [0u8; 32] },
        test_state_id(),
        8,
        0,
    );
    let hashes = fc.fcu_request();
    assert_eq!(hashes.head_block_hash, genesis_hash);
    assert_eq!(hashes.safe_block_hash, genesis_hash);
    assert_eq!(hashes.finalized_block_hash, genesis_hash);
}

/// Two branches meeting at 2@slot 2, with heads level at slot 10 but at
/// *different depths* — the left one skips slots 3..9 outright:
///
/// ```text
///   1@0 ─ 2@2 ─┬───────── 4@10
///              └─ 5@9 ─── 6@10
/// ```
fn skipped_slot_forks() -> ForkChoice {
    let g = cp(0, 1);
    let mut fc = ForkChoice::init(
        g,
        g,
        0,
        root(1),
        state_root_of(root(1)),
        AnchorPayload::PreGloas([0u8; 32]),
        test_state_id(),
        0,
        Epoch::MAX,
    );
    fc.on_block(block(2, root(2), root(1), g, g));
    fc.on_block(block(10, root(4), root(2), g, g));
    fc.on_block(block(9, root(5), root(2), g, g));
    fc.on_block(block(10, root(6), root(5), g, g));
    fc
}

/// Walking both sides up in lockstep assumes slot == depth. Here the two
/// heads sit at the same slot but different depths, so lockstep steps them
/// past each other and never meets — reporting no common ancestor at all.
#[test]
fn lca_of_branches_with_skipped_slots() {
    let fc = skipped_slot_forks();
    assert_eq!(fc.lca_slot(root(4), root(6)), Some(2), "shared prefix ends at 2@slot 2");
    assert_eq!(fc.lca_slot(root(6), root(4)), Some(2), "symmetric");
}

/// A head that merely extends the previous one abandoned nothing.
#[test]
fn lca_of_a_descendant_is_none() {
    let fc = skipped_slot_forks();
    assert_eq!(fc.lca_slot(root(2), root(4)), None, "4 descends from 2");
    assert_eq!(fc.lca_slot(root(1), root(6)), None, "everything descends from the anchor");
    assert_eq!(fc.lca_slot(root(4), root(4)), None, "same head");
}

/// Finalization prunes a head that lost: it is gone from the node list, so no
/// ancestor can be computed. Answering "no reorg" would silently drop a real
/// one, so fall back to the deepest slot that cannot have been reorged.
#[test]
fn lca_of_a_pruned_head_falls_back_to_finalized() {
    let mut fc = skipped_slot_forks();
    fc.set_finalized_checkpoint(cp(1, 2));
    assert_eq!(fc.lca_slot(root(99), root(6)), Some(SLOTS_PER_EPOCH), "unknown old head");
    assert_eq!(fc.lca_slot(root(4), root(99)), None, "unknown new head says nothing");
}

#[test]
fn a_valid_payload_validates_its_ancestors_and_no_sibling() {
    let g = cp(0, 1);
    let mut fc = ForkChoice::init(
        g,
        g,
        0,
        root(1),
        state_root_of(root(1)),
        AnchorPayload::PreGloas([0u8; 32]),
        test_state_id(),
        8,
        Epoch::MAX,
    );
    fc.on_block(block(1, root(2), root(1), g, g)); // A
    fc.on_block(block(2, root(3), root(2), g, g)); // C, A's child
    fc.on_block(block(1, root(4), root(1), g, g)); // B, A's sibling
    let valid = |fc: &ForkChoice, b: u8| {
        fc.nodes[fc.find_node_idx(&root(b)).unwrap()].execution_status == ExecutionStatus::Valid
    };
    assert!(!valid(&fc, 2) && !valid(&fc, 3) && !valid(&fc, 4), "imports start optimistic");

    fc.on_payload_valid(&root(3));

    assert!(valid(&fc, 3));
    assert!(valid(&fc, 2), "A is validated through its child");
    assert!(!valid(&fc, 4), "a sibling is not on the walk");
    assert!(valid(&fc, 1), "the anchor was valid from init");
}

fn status(fc: &ForkChoice, block_root: B256) -> ExecutionStatus {
    fc.block(&block_root).unwrap().execution_status
}

fn chain_status(fc: &ForkChoice, block_root: B256) -> ExecutionStatus {
    fc.selected_execution_status(fc.find_node_idx(&block_root).unwrap())
}

#[test]
fn gloas_block_takes_its_execution_status_from_the_payload_it_builds_on() {
    let mut fc = anchored(0);
    let g = cp(0, 1);
    fc.on_block(gloas_block(1, root(2), root(1), g, g, PayloadStatus::Full, false));
    fc.on_block(gloas_block(2, root(3), root(2), g, g, PayloadStatus::Full, false));
    fc.on_block(gloas_block(2, root(4), root(2), g, g, PayloadStatus::Empty, false));
    fc.on_block(gloas_block(3, root(5), root(4), g, g, PayloadStatus::Empty, false));

    assert_eq!(chain_status(&fc, root(2)), ExecutionStatus::Valid, "FULL anchor payload");
    assert_eq!(chain_status(&fc, root(3)), ExecutionStatus::Optimistic, "FULL pending payload");
    assert_eq!(chain_status(&fc, root(4)), ExecutionStatus::Valid, "EMPTY edge skips root(2)");
    assert_eq!(chain_status(&fc, root(5)), ExecutionStatus::Valid, "EMPTY run");

    fc.on_payload_valid(&root(2));
    assert_eq!(chain_status(&fc, root(3)), ExecutionStatus::Valid);
}

#[test]
fn payload_verdict_does_not_validate_a_payload_skipped_by_an_empty_edge() {
    let mut fc = anchored(0);
    let g = cp(0, 1);
    fc.on_block(gloas_block(1, root(2), root(1), g, g, PayloadStatus::Full, false));
    fc.on_block(gloas_block(2, root(3), root(2), g, g, PayloadStatus::Empty, false));
    fc.on_block(gloas_block(3, root(4), root(3), g, g, PayloadStatus::Full, false));

    fc.on_payload_valid(&root(4));

    assert_eq!(status(&fc, root(4)), ExecutionStatus::Valid);
    assert_eq!(status(&fc, root(3)), ExecutionStatus::Valid, "FULL edge");
    assert_eq!(status(&fc, root(2)), ExecutionStatus::Optimistic, "EMPTY edge");
}

/// Votes for an EL-invalid block count for nothing, so they must not lift its
/// ancestors over a valid sibling, now or later.
#[test]
fn votes_for_an_invalid_block_do_not_weigh_its_ancestors() {
    let (group, id) = registry(&[42; 16]);
    let mut fc = anchored(16);
    let (j, f) = (fc.justified_checkpoint, fc.finalized_checkpoint());
    fc.on_block(block(1, root(2), root(1), j, f));
    fc.on_block(block(1, root(3), root(1), j, f));
    fc.on_block(block(2, root(4), root(2), j, f));
    install(&mut fc, &group, id);
    for v in 0..10 {
        vote(&mut fc, v, root(4), 0);
    }
    for v in 10..16 {
        vote(&mut fc, v, root(3), 0);
    }
    fc.recompute_head();
    assert_eq!(fc.find_head(), root(4));

    fc.on_payload_invalid(&root(4), None);
    fc.recompute_head();
    assert_eq!(weight(&fc, root(4)), 0);
    assert_eq!(weight(&fc, root(2)), 0);
    assert_eq!(weight(&fc, root(1)), 42 * 6);
    assert_eq!(fc.find_head(), root(3));

    vote(&mut fc, 10, root(4), 1);
    fc.recompute_head();
    assert_eq!(weight(&fc, root(1)), 42 * 5, "a later vote for it is absorbed");
}

#[test]
fn proposer_boost_on_an_invalid_block_does_not_weigh_its_ancestors() {
    let mut fc = anchored(0);
    let (j, f) = (fc.justified_checkpoint, fc.finalized_checkpoint());
    fc.on_block(block(1, root(2), root(1), j, f));
    fc.on_block(block(2, root(4), root(2), j, f));
    let (group, id) = registry(&[32_000_000_000]);
    install(&mut fc, &group, id);
    fc.proposer_boost_root = root(4);
    fc.recompute_head();
    assert_ne!(weight(&fc, root(2)), 0);

    fc.on_payload_invalid(&root(4), None);
    fc.recompute_head();
    assert_eq!(weight(&fc, root(2)), 0);
    assert_eq!(weight(&fc, root(1)), 0);

    fc.proposer_boost_root = [0; 32];
    fc.recompute_head();
    assert_eq!(weight(&fc, root(1)), 0, "withdrawing the boost removes nothing twice");
}

/// A Gloas block outlives its invalid payload, so only the payload's FULL side
/// stops counting: votes that saw it present and blocks built on it. Blocks
/// that skipped it still weigh the ancestors.
#[test]
fn invalid_gloas_payload_stops_weighing_only_its_full_side() {
    let (group, id) = registry(&[42; 16]);
    let mut fc = anchored(16);
    let (j, f) = (fc.justified_checkpoint, fc.finalized_checkpoint());
    let full = PayloadStatus::Full;
    fc.on_block(gloas_block(1, root(2), root(1), j, f, full, true));
    fc.on_block(gloas_block(1, root(3), root(1), j, f, full, true));
    fc.on_block(gloas_block(2, root(4), root(2), j, f, full, true));
    fc.on_block(gloas_block(2, root(5), root(2), j, f, PayloadStatus::Empty, true));
    install(&mut fc, &group, id);
    for v in 0..4 {
        vote(&mut fc, v, root(4), 0);
    }
    for v in 4..6 {
        vote(&mut fc, v, root(5), 0);
    }
    let n = fc.vote_tracker.votes.len();
    let present = VoteTarget {
        block_root: root(2),
        target_epoch: 0,
        attestation_slot: 3,
        payload_present: true,
    };
    fc.record_votes(&present, &[6, 7], n);
    for v in 8..10 {
        vote(&mut fc, v, root(3), 0);
    }
    fc.recompute_head();
    assert_eq!(weight(&fc, root(2)), 42 * 8);

    fc.on_payload_invalid(&root(2), None);
    fc.recompute_head();
    let idx = fc.find_node_idx(&root(2)).unwrap();
    assert_eq!(fc.nodes[idx].full.weight, 0);
    assert_eq!(weight(&fc, root(2)), 42 * 2, "the empty-side child still counts");
    assert_eq!(weight(&fc, root(1)), 42 * 4);
}

#[test]
fn repeated_ptc_observations_replace_only_the_selected_positions() {
    let mut votes = super::node::PtcVotes::default();
    votes.record(0, true, true);
    votes.record(1, true, false);
    let mut positions = [0; crate::payload_votes::PTC_MASK_WORDS];
    positions[0] = 1;
    votes.record_mask(&positions, false, false);
    assert_eq!((votes.present_count(), votes.da_count()), (1, 0));
    votes.record(1, false, true);
    assert_eq!((votes.present_count(), votes.da_count()), (0, 1));
}

/// The boost follows the justified balances of each recompute, not those at
/// the boosted block's import.
#[test]
fn proposer_boost_follows_a_justified_move() {
    let mut fc = anchored(0);
    let (j, f) = (fc.justified_checkpoint, fc.finalized_checkpoint());
    fc.on_block(block(1, root(2), root(1), j, f));
    fc.set_proposer_boost(root(2));
    for validators in [1, 3, 2] {
        let (group, id) = registry(&vec![32_000_000_000; validators]);
        install(&mut fc, &group, id);
        fc.recompute_head();
        assert_eq!(weight(&fc, root(1)), 400_000_000 * validators as u64);
    }
}

/// Gloas `root(4)` at `child_slot` is boosted on `root(2)` at slot 1. `root(3)`
/// is another block of `root(2)`'s proposer at slot 1. 32 validators of 32 ETH
/// leave a weak head below 6.4 ETH.
fn boosted_child_of_an_equivocation(child_slot: Slot, sibling_ptc_timely: bool) -> ForkChoice {
    let fin = cp(0, 1);
    let (group, id) = registry(&[32_000_000_000; 32]);
    let mut fc = anchored_with_gloas(32, 0);
    install(&mut fc, &group, id);
    const EQUIVOCATING_PROPOSER: u64 = 7;
    let gloas = |slot, block_root, ptc_timely| BlockImport {
        ptc_timely,
        proposer_index: EQUIVOCATING_PROPOSER,
        ..gloas_block(slot, block_root, root(1), fin, fin, PayloadStatus::Empty, false)
    };
    fc.on_block(gloas(1, root(2), true));
    fc.on_block(gloas(1, root(3), sibling_ptc_timely));
    fc.on_block(BlockImport {
        proposer_index: 0,
        ..gloas_block(child_slot, root(4), root(2), fin, fin, PayloadStatus::Empty, false)
    });
    fc.set_proposer_boost(root(4));
    fc
}

fn boost_applied(fc: &mut ForkChoice) -> bool {
    fc.recompute_head();
    let boosted = weight(fc, root(4));
    assert!(boosted == 0 || boosted == fc.proposer_boost_score());
    boosted != 0
}

#[test]
fn proposer_boost_is_withheld_from_the_child_of_a_weak_equivocating_parent() {
    let mut fc = boosted_child_of_an_equivocation(2, true);
    assert!(!boost_applied(&mut fc));
    assert_eq!(weight(&fc, root(2)), 0, "nothing reaches the ancestors either");
}

#[test]
fn proposer_boost_applies_when_the_equivocation_missed_the_ptc_deadline() {
    let mut fc = boosted_child_of_an_equivocation(2, false);
    assert!(boost_applied(&mut fc));
}

#[test]
fn proposer_boost_applies_on_a_parent_two_slots_back() {
    let mut fc = boosted_child_of_an_equivocation(3, true);
    assert!(boost_applied(&mut fc));
}

#[test]
fn proposer_boost_applies_on_a_strong_parent() {
    let mut fc = boosted_child_of_an_equivocation(2, true);
    vote(&mut fc, 0, root(2), 0);
    assert!(boost_applied(&mut fc));
}

/// Spec `is_head_weak` adds the parent slot's equivocators to its weight, also
/// those slashed in the justified state.
#[test]
fn parent_slot_equivocators_count_toward_the_parent() {
    let mut fc = boosted_child_of_an_equivocation(2, true);
    let (mut group, id) = registry(&[32_000_000_000; 32]);
    let mut slashed = group.roll_from(id);
    slashed.set_slashed(5, true);
    let id = slashed.commit();
    assert!(!boost_applied(&mut fc));

    fc.mark_equivocating(5);
    fc.weigh_boost_parent_equivocators([4, 6].into_iter(), group.view(id));
    assert!(!boost_applied(&mut fc), "equivocators of other slots do not count");
    fc.weigh_boost_parent_equivocators([4, 5, 6].into_iter(), group.view(id));
    assert!(boost_applied(&mut fc));

    fc.on_tick(3);
    assert!(fc.equivocated_boost_parent().is_none(), "the boost expired");
}

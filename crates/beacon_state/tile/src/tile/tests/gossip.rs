use silver_beacon_state_data::PendingPartialWithdrawal;
use silver_common::{PoolChange, ssz_view::SignedVoluntaryExitView};
use silver_slashing::Admission;

use super::*;

#[test]
fn ve_unknown_validator_rejected() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 0);
    let mut buf = [0u8; SIGNED_VOLUNTARY_EXIT_SIZE];
    buf[8..16].copy_from_slice(&999u64.to_le_bytes());
    assert!(matches!(tile.handle_voluntary_exit(&buf), Feedback::Reject { block_root: None, .. }));
}

#[test]
fn ve_accept() {
    let (mut tile, mut gossip, _rpc) = make_tile_with_gossip(1, BeaconState::empty_test(0));
    // Past shard-committee-period so the exit is permitted.
    seed_tile_with_keys(&mut tile, 4, 256 * SLOTS_PER_EPOCH);
    let imm = seed_immutable(&tile);
    let buf = test_signing::sign_voluntary_exit(0, 0, 0, &imm);
    assert_non_block_relay(&mut tile, &mut gossip, &buf, GossipTopic::VoluntaryExit);
}

#[test]
fn ve_with_pending_partial_withdrawal_ignored_until_drained() {
    let mut tile = make_tile();
    seed_tile_with_keys(&mut tile, 4, 256 * SLOTS_PER_EPOCH);

    // Roll a pending fork carrying a withdrawal for validator 0 and repoint
    // every live state id, the canonical head's included, at it.
    let old = tile.states.last_applied().pending_idx;
    let new = {
        let mut g = tile.states.owner().write();
        let mut pw = g.pending.roll_from(old);
        pw.partial_withdrawals.push(PendingPartialWithdrawal {
            index: 0,
            amount: 1,
            withdrawable_epoch: u64::MAX,
        });
        pw.commit()
    };
    tile.states.last_applied_mut().pending_idx = new;
    for id in tile.fork_choice.live_state_ids_mut() {
        if id.pending_idx == old {
            id.pending_idx = new;
        }
    }
    let canon = tile.canonical_state_id();
    let rv = tile.states.read_view(canon);
    assert_ne!(
        stf::get_pending_balance_to_withdraw(&rv.pending, 0),
        0,
        "fixture: withdrawal pending"
    );

    let imm = seed_immutable(&tile);
    let buf = test_signing::sign_voluntary_exit(0, 0, 0, &imm);
    assert_eq!(tile.handle_voluntary_exit(&buf), Feedback::Ignore);

    tile.states.last_applied_mut().pending_idx = old;
    for id in tile.fork_choice.live_state_ids_mut() {
        if id.pending_idx == new {
            id.pending_idx = old;
        }
    }
    assert!(selected_exits(&tile, tile.canonical_state_id()).is_empty());
    assert_eq!(
        tile.handle_voluntary_exit(&buf),
        Feedback::Accept,
        "an ignored exit is not marked seen"
    );
}

#[test]
fn ps_identical_headers_rejected() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 0);
    let buf = [0u8; PROPOSER_SLASHING_SIZE];
    assert!(matches!(tile.handle_proposer_slashing(&buf), Feedback::Reject {
        block_root: None,
        ..
    }));
}

#[test]
fn ps_unknown_proposer_rejected() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 0);
    let mut buf = [0u8; PROPOSER_SLASHING_SIZE];
    buf[8..16].copy_from_slice(&999u64.to_le_bytes());
    buf[216..224].copy_from_slice(&999u64.to_le_bytes());
    buf[208 + 80] = 0xFF; // distinct body_root in h2
    assert!(matches!(tile.handle_proposer_slashing(&buf), Feedback::Reject {
        block_root: None,
        ..
    }));
}

#[test]
fn ps_accept() {
    let (mut tile, mut gossip, _rpc) = make_tile_with_gossip(1, BeaconState::empty_test(0));
    seed_tile_with_keys(&mut tile, 4, 0);
    let imm = seed_immutable(&tile);
    let buf = test_signing::sign_proposer_slashing(0, 0, 0, &imm);
    assert_non_block_relay(&mut tile, &mut gossip, &buf, GossipTopic::ProposerSlashing);
}

#[test]
fn ps_mismatched_slot_rejected() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 0);
    let mut buf = [0u8; PROPOSER_SLASHING_SIZE];
    buf[208] = 1; // h2.slot differs
    assert!(matches!(tile.handle_proposer_slashing(&buf), Feedback::Reject {
        block_root: None,
        ..
    }));
}

#[test]
fn ps_mismatched_proposer_rejected() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 0);
    let mut buf = [0u8; PROPOSER_SLASHING_SIZE];
    buf[208 + 8] = 1; // h2.proposer_index differs
    assert!(matches!(tile.handle_proposer_slashing(&buf), Feedback::Reject {
        block_root: None,
        ..
    }));
}

/// Spec `proposer_slashing`: the seen-proposer IGNORE comes before every
/// REJECT, so a second slashing for that proposer is ignored even if invalid.
#[test]
fn ps_seen_proposer_ignored_before_validation() {
    let mut tile = make_tile();
    seed_tile_with_keys(&mut tile, 4, 0);
    let imm = seed_immutable(&tile);
    let buf = test_signing::sign_proposer_slashing(0, 0, 0, &imm);
    assert_eq!(tile.handle_proposer_slashing(&buf), Feedback::Accept);

    let mut identical = buf;
    identical[208..416].copy_from_slice(&buf[0..208]);
    assert_eq!(tile.handle_proposer_slashing(&identical), Feedback::AlreadySeen);
}

/// Spec order: "no index left to slash" is the IGNORE that precedes every
/// validity REJECT, so an empty intersection is ignored.
#[test]
fn as_zero_intersection_ignored() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 0);
    let ia1 = build_ia_with_indices(0, 0xAA, &[0]);
    let ia2 = build_ia_with_indices(0, 0xBB, &[1]);
    let buf = wrap_attester_slashing(&ia1, &ia2);
    assert_eq!(tile.handle_attester_slashing(&buf), Feedback::Ignore);
}

/// Spec: the IGNORE reads the attesting indices as sets, so an unsorted list
/// whose intersection names an unseen validator reaches its REJECT.
#[test]
fn as_unsorted_indices_rejected() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 0);
    let ia1 = build_ia_with_indices(0, 0xAA, &[3, 1]);
    let ia2 = build_ia_with_indices(0, 0xBB, &[1]);
    let buf = wrap_attester_slashing(&ia1, &ia2);
    assert!(matches!(tile.handle_attester_slashing(&buf), Feedback::Reject {
        block_root: None,
        ..
    }));
}

#[test]
fn as_unsorted_indices_seen_ignored() {
    let mut tile = make_tile();
    seed_tile_with_keys(&mut tile, 4, 0);
    let imm = seed_immutable(&tile);
    let accepted = test_signing::sign_attester_slashing_double_vote(1, 1, 0, 0, &imm);
    assert_eq!(tile.handle_attester_slashing(&accepted), Feedback::Accept);
    let ia1 = build_ia_with_indices(0, 0xAA, &[3, 1]);
    let ia2 = build_ia_with_indices(0, 0xBB, &[1, 0]);
    let buf = wrap_attester_slashing(&ia1, &ia2);
    assert_eq!(tile.handle_attester_slashing(&buf), Feedback::Ignore);
}

#[test]
fn as_accept() {
    let (mut tile, mut gossip, _rpc) = make_tile_with_gossip(1, BeaconState::empty_test(0));
    seed_tile_with_keys(&mut tile, 4, 0);
    let imm = seed_immutable(&tile);
    let buf = test_signing::sign_attester_slashing_double_vote(0, 0, 0, 0, &imm);
    assert_non_block_relay(&mut tile, &mut gossip, &buf, GossipTopic::AttesterSlashing);
}

#[test]
fn as_zero_intersection_with_valid_sigs_ignored() {
    let mut tile = make_tile();
    seed_tile_with_keys(&mut tile, 4, 0);
    let imm = seed_immutable(&tile);
    let ia1 = test_signing::build_indexed_attestation(0, 0, 0, 0, 0, 0xAA, &imm);
    let ia2 = test_signing::build_indexed_attestation(1, 1, 0, 0, 0, 0xBB, &imm);
    let buf = wrap_attester_slashing(&ia1, &ia2);
    assert_eq!(tile.handle_attester_slashing(&buf), Feedback::Ignore);
}

// Exercises slashing processing and signature verification, not full block
// validation.
fn block_accepts(
    tile: &mut BeaconStateTile,
    proposer_slashings: &[[u8; PROPOSER_SLASHING_SIZE]],
    attester_slashing: Option<&[u8]>,
) -> bool {
    let head = tile.canonical_state_id();
    let mut fork = tile.states.draft(head);
    let epoch = fork.epoch.view_opt(fork.epoch_idx);
    let proposers = proposer_slashings.concat();
    let attesters = attester_slashing.map(|a| [&4u32.to_le_bytes()[..], a].concat());
    let attesters = attesters.unwrap_or_default();

    let mut sigs = bls::SigBatch::new();
    let validators = fork.view.validators.reader();
    let imm = fork.view.imm;
    let collected =
        stf::collect_sigs_proposer_slashings(imm, &epoch, &validators, &proposers, &mut sigs)
            .is_ok() &&
            stf::collect_sigs_attester_slashings(
                imm,
                &epoch,
                &validators,
                &attesters,
                &mut Vec::new(),
                &mut sigs,
            )
            .is_ok();
    if !collected || !sigs.verify_all() {
        return false;
    }

    stf::process_proposer_slashings(&mut fork.view, epoch, &tile.spec, &proposers).is_ok() &&
        stf::process_attester_slashings(
            &mut fork.view,
            epoch,
            &tile.spec,
            &attesters,
            &mut Vec::new(),
        )
        .is_ok()
}

#[test]
fn an_attester_slashing_must_still_penalise_someone() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 0);
    let mut fork = tile.states.draft(tile.canonical_state_id());
    let epoch = fork.epoch.view_opt(fork.epoch_idx);
    fork.view.validators.set_slashed(1, true);
    let slashing = wrap_attester_slashing(
        &build_ia_with_indices(0, 0xAA, &[0, 1]),
        &build_ia_with_indices(0, 0xBB, &[1, 2]),
    );
    let list = [&4u32.to_le_bytes()[..], &slashing].concat();
    assert!(matches!(
        stf::process_attester_slashings(&mut fork.view, epoch, &tile.spec, &list, &mut Vec::new()),
        Err(crate::error::AttesterSlashingError::NoSlashedIntersection)
    ));
    assert_eq!(fork.view.slashings.get(0), 0);
}

#[test]
fn slashing_transition_checks_indices_outside_the_intersection() {
    let mut tile = make_tile();
    seed_tile_with_keys(&mut tile, 4, 0);
    let mut fork = tile.states.draft(tile.canonical_state_id());
    let epoch = fork.epoch.view_opt(fork.epoch_idx);
    let count = fork.view.validators.count();
    for invalid_first in [true, false] {
        let indices = [0, count as u64];
        let (first, second): (&[u64], &[u64]) =
            if invalid_first { (&indices, &[0]) } else { (&[0], &indices) };
        let slashing = wrap_attester_slashing(
            &build_ia_with_indices(0, 0xAA, first),
            &build_ia_with_indices(0, 0xBB, second),
        );
        let list = [&4u32.to_le_bytes()[..], &slashing].concat();
        assert!(matches!(
            stf::process_attester_slashings(&mut fork.view, epoch, &tile.spec, &list, &mut Vec::new()),
            Err(crate::error::AttesterSlashingError::ValidatorOutOfRange { vi, .. }) if vi == count
        ));
    }
}

#[test]
fn ps_accept_pools_the_proof() {
    let mut tile = make_tile();
    seed_tile_with_keys(&mut tile, 4, 0);
    let imm = seed_immutable(&tile);
    let buf = test_signing::sign_proposer_slashing(0, 0, 0, &imm);
    assert_eq!(tile.handle_proposer_slashing(&buf), Feedback::Accept);
    assert_eq!(pooled(&tile).0, [buf]);
}

#[test]
fn ps_rejected_is_not_pooled() {
    let mut tile = make_tile();
    seed_tile_with_keys(&mut tile, 4, 0);
    let imm = seed_immutable(&tile);
    let valid = test_signing::sign_proposer_slashing(0, 0, 0, &imm);
    let mut buf = test_signing::sign_proposer_slashing(1, 0, 0, &imm);
    buf[208..320].copy_from_slice(&valid[208..320]);
    assert!(matches!(tile.handle_proposer_slashing(&buf), Feedback::Reject {
        block_root: None,
        ..
    }));
    assert!(pooled(&tile).0.is_empty());
}

#[test]
fn as_accept_pools_the_proof() {
    let mut tile = make_tile();
    seed_tile_with_keys(&mut tile, 4, 0);
    let imm = seed_immutable(&tile);
    let buf = test_signing::sign_attester_slashing_double_vote(0, 0, 0, 0, &imm);
    assert_eq!(tile.handle_attester_slashing(&buf), Feedback::Accept);
    assert_eq!(pooled(&tile).1, Some(buf));
}

#[test]
fn as_ignored_before_any_check_from_the_disabled_epoch() {
    let mut tile = make_tile_at_wall_slot(2 * SLOTS_PER_EPOCH);
    seed_tile_with_keys(&mut tile, 4, 0);
    let imm = seed_immutable(&tile);
    let valid = test_signing::sign_attester_slashing_double_vote(0, 0, 0, 0, &imm);
    Arc::make_mut(&mut tile.spec).attester_slashings_disabled_epoch = 2;

    for slashing in [&valid[..], &[]] {
        assert_eq!(tile.handle_attester_slashing(slashing), Feedback::Ignore);
    }

    Arc::make_mut(&mut tile.spec).attester_slashings_disabled_epoch = 3;
    assert_eq!(
        tile.handle_attester_slashing(&valid),
        Feedback::Accept,
        "an ignored slashing does not mark its offenders seen"
    );
}

#[test]
fn as_ignored_is_not_pooled() {
    let mut tile = make_tile();
    seed_tile_with_keys(&mut tile, 4, 0);
    let imm = seed_immutable(&tile);
    let ia1 = test_signing::build_indexed_attestation(0, 0, 0, 0, 0, 0xAA, &imm);
    let ia2 = test_signing::build_indexed_attestation(1, 1, 0, 0, 0, 0xBB, &imm);
    let buf = wrap_attester_slashing(&ia1, &ia2);
    assert_eq!(tile.handle_attester_slashing(&buf), Feedback::Ignore);
    assert_eq!(pooled(&tile).1, None);
}

#[test]
fn pooled_selection_applies_as_block_operations() {
    let mut tile = make_tile();
    seed_tile_with_keys(&mut tile, 4, 0);
    let imm = seed_immutable(&tile);
    let proposer = test_signing::sign_proposer_slashing(0, 0, 0, &imm);
    let same_offender = test_signing::sign_attester_slashing_double_vote(0, 0, 0, 0, &imm);
    let other_offender = test_signing::sign_attester_slashing_double_vote(1, 1, 0, 0, &imm);
    assert_eq!(tile.handle_proposer_slashing(&proposer), Feedback::Accept);
    assert_eq!(tile.handle_attester_slashing(&same_offender), Feedback::Accept);
    assert_eq!(tile.handle_attester_slashing(&other_offender), Feedback::Accept);

    let (proposers, attester) = pooled(&tile);
    assert_eq!(proposers, [proposer]);
    assert_eq!(attester.as_deref(), Some(&other_offender[..]));
    assert!(block_accepts(&mut tile, &proposers, attester.as_deref()));

    assert!(!block_accepts(&mut tile, &proposers, Some(&same_offender)));
    let mut forged = other_offender.clone();
    let first_signature = 2 * 4 + 4 + ATTESTATION_DATA_SIZE;
    forged[first_signature] ^= 1;
    assert!(!block_accepts(&mut tile, &proposers, Some(&forged)));
}

#[test]
fn bls_change_unknown_validator_rejected() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 0);
    let mut buf = [0u8; SIGNED_BLS_CHANGE_SIZE];
    buf[0..8].copy_from_slice(&999u64.to_le_bytes());
    assert!(matches!(tile.handle_bls_to_execution_change(&buf), Feedback::Reject {
        block_root: None,
        ..
    }));
}

#[test]
fn bls_change_wrong_prefix_rejected() {
    let mut tile = make_tile();
    // Validator 0 has ETH1-prefixed credentials in the base; the
    // canonical head (anchor over the base) then rejects the change.
    let mut eth1 = Withdrawals([0u8; 32]);
    eth1.0[0] = 0x01;
    let seeds: Vec<Validator> = (0..4)
        .map(|i| Validator {
            pubkey: placeholder_pubkey(i),
            withdrawal_credentials: if i == 0 { eth1 } else { Withdrawals::default() },
            effective_balance: MAX_EFFECTIVE_BALANCE,
            activation_epoch: 0,
            ..Default::default()
        })
        .collect();
    let cp = Checkpoint { epoch: 0, root: ANCHOR_ROOT };
    let epoch_base = epoch_base_with(cp, cp);
    arm_tile(&mut tile, epoch_base, &seeds, 0);
    let buf = [0u8; SIGNED_BLS_CHANGE_SIZE]; // vi = 0
    assert!(matches!(tile.handle_bls_to_execution_change(&buf), Feedback::Reject {
        block_root: None,
        ..
    }));
}

#[test]
fn bls_change_accept() {
    let (mut tile, mut gossip, _rpc) = make_tile_with_gossip(1, BeaconState::empty_test(0));
    seed_tile_with_keys(&mut tile, 4, 0);
    let imm = seed_immutable(&tile);
    let to_addr = [0x42u8; 20];
    let buf = test_signing::sign_bls_to_execution_change(0, 0, &to_addr, &imm);
    assert_non_block_relay(&mut tile, &mut gossip, &buf, GossipTopic::BlsToExecutionChange);
}

/// The slashing pool publishes an admission with its bytes handed off, and a
/// prune by the admission's id.
#[test]
fn slashing_pool_publishes_admissions_and_prunes() {
    let (mut tile, _gp, _rp, _spine, mut adapter) = tile_with_producers(1);
    seed_tile_with_keys(&mut tile, 4, 0);
    tile.operation_pools.with_producer(adapter.producers.beacon_events);
    // The consumer attaches on first use; what was produced before is unseen.
    adapter.consume(|_: BeaconStateEvent, _| {});
    let mut proof = [0u8; PROPOSER_SLASHING_SIZE];
    for header in [0, PROPOSER_SLASHING_SIZE / 2] {
        proof[header + 8..header + 16].copy_from_slice(&1u64.to_le_bytes());
    }
    proof[PROPOSER_SLASHING_SIZE / 2 + 80] = 1;
    let head_id = tile.canonical_state_id();
    let admission = {
        let head = tile.states.read_view(head_id);
        tile.operation_pools.slashing_pool().insert_proposer_slashing(
            &proof,
            &head,
            &mut tile.events_producer,
        )
    };
    assert_eq!(admission, Admission::Stored);

    let mut changes = Vec::new();
    let mut drain = |adapter: &mut SpineAdapter<SilverSpine>| {
        adapter.consume(|event: BeaconStateEvent, _| {
            if let BeaconStateEvent::PoolChange(change) = event {
                changes.push(change);
            }
        });
        std::mem::take(&mut changes)
    };
    let added = drain(&mut adapter);
    let [PoolChange::ProposerSlashingAdded { id, ssz }] = added[..] else {
        panic!("one admission: {added:?}")
    };
    assert_eq!(tile.events_producer.read_buffer(ssz).unwrap(), proof);

    let validators_idx = {
        let mut g = tile.states.owner().write();
        let mut w = g.validators.roll_from(head_id.validators_idx);
        w.set_slashed(1, true);
        w.commit()
    };
    tile.operation_pools.prune(&tile.states.read_view(StateId { validators_idx, ..head_id }));
    assert_eq!(drain(&mut adapter), [PoolChange::ProposerSlashingRemoved { id }]);
}

/// A tile past the shard-committee period, with accepted exits for `vis`.
fn tile_with_pooled_exits(vis: &[u64]) -> BeaconStateTile {
    let mut tile = make_tile();
    seed_tile_with_keys(&mut tile, 4, 256 * SLOTS_PER_EPOCH);
    let imm = seed_immutable(&tile);
    for &vi in vis {
        let buf = test_signing::sign_voluntary_exit(vi as usize, 0, vi, &imm);
        assert_eq!(tile.handle_voluntary_exit(&buf), Feedback::Accept);
    }
    tile
}

fn selected_exits(tile: &BeaconStateTile, state: StateId) -> Vec<u64> {
    let (_, exits, _) = selected(tile, state);
    exits
        .chunks_exact(SIGNED_VOLUNTARY_EXIT_SIZE)
        .map(|c| SignedVoluntaryExitView::validator_index(c.try_into().unwrap()))
        .collect()
}

#[test]
fn exit_pool_packs_accepted_exits_in_validator_order() {
    let mut tile = tile_with_pooled_exits(&[1, 0]);
    let head = tile.canonical_state_id();
    assert_eq!(selected_exits(&tile, head), [0, 1]);
    let slashing = test_signing::sign_proposer_slashing(0, 0, 0, &seed_immutable(&tile));
    assert_eq!(tile.handle_proposer_slashing(&slashing), Feedback::Accept);
    assert_eq!(selected_exits(&tile, head), [1], "an exit after its slashing fails the block");
}

#[test]
fn exit_pool_holds_exits_until_withdrawals_drain() {
    let mut tile = tile_with_pooled_exits(&[0]);
    let head = tile.canonical_state_id();
    let pending_idx = {
        let mut g = tile.states.owner().write();
        let mut pw = g.pending.roll_from(head.pending_idx);
        pw.partial_withdrawals.push(PendingPartialWithdrawal {
            index: 0,
            amount: 1,
            withdrawable_epoch: u64::MAX,
        });
        pw.commit()
    };
    assert!(selected_exits(&tile, StateId { pending_idx, ..head }).is_empty());
    tile.operation_pools.prune(&tile.states.read_view(StateId { pending_idx, ..head }));
    assert_eq!(selected_exits(&tile, head), [0], "includable once the withdrawal is paid out");
}

#[test]
fn exit_pool_prunes_exits_whose_exit_is_initiated() {
    let mut tile = tile_with_pooled_exits(&[0, 1]);
    let head = tile.canonical_state_id();
    let validators_idx = {
        let mut g = tile.states.owner().write();
        let mut w = g.validators.roll_from(head.validators_idx);
        w.set_exit_epoch(0, 300);
        w.commit()
    };
    tile.operation_pools.prune(&tile.states.read_view(StateId { validators_idx, ..head }));
    assert_eq!(selected_exits(&tile, head), [1]);
}

#[test]
fn bls_change_pool_packs_until_credentials_change() {
    let mut tile = make_tile();
    seed_tile_with_keys(&mut tile, 4, 0);
    let imm = seed_immutable(&tile);
    let buf = test_signing::sign_bls_to_execution_change(0, 0, &[0x42; 20], &imm);
    assert_eq!(tile.handle_bls_to_execution_change(&buf), Feedback::Accept);
    let rebuf = test_signing::sign_bls_to_execution_change(0, 0, &[0x43; 20], &imm);
    assert_eq!(tile.handle_bls_to_execution_change(&rebuf), Feedback::AlreadySeen);

    let head = tile.canonical_state_id();
    assert_eq!(selected(&tile, head).2, buf, "the first valid change, alone");

    let validators_idx = {
        let mut g = tile.states.owner().write();
        let mut w = g.validators.roll_from(head.validators_idx);
        w.set_credentials(0, Withdrawals([0x01; 32]));
        w.commit()
    };
    let changed = StateId { validators_idx, ..head };
    assert!(selected(&tile, changed).2.is_empty(), "credentials already changed");
    tile.operation_pools.prune(&tile.states.read_view(changed));
    assert!(selected(&tile, head).2.is_empty());
}

#[test]
fn gossip_reject_carries_its_reason_and_penalizes_the_peer() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    adapter.consume(|_: PeerEvent, _| {});

    assert_eq!(
        tile.handle_aggregate_and_proof(&[0u8; 10], false),
        Feedback::reject("aggregate malformed")
    );

    let message = gossip_msg(&mut gp, &[0u8; 10], GossipTopic::BeaconAggregateAndProof);
    tile.handle_gossip(message.ssz, message, false, &mut adapter.producers);
    let mut invalid = 0;
    adapter.consume(|event: PeerEvent, _| {
        if let PeerEvent::P2pGossipInvalidMsg { .. } = event {
            invalid += 1;
        }
    });
    assert_eq!(invalid, 1);
}

/// A non-attestation gossip message flushes the pending batch first, so
/// queue order is preserved.
#[test]
fn attestation_batch_flushed_before_other_gossip() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let bbr = tile.head_block_root();

    let (buf, subnet) = batched_att(&tile, 0, 0);
    let m = gossip_att_msg(&mut gp, &buf, subnet);
    tile.defer_vote(m, &mut adapter.producers);
    assert_eq!(voted_weight(&mut tile, bbr), 0);

    let mut exit = gossip_att_msg(&mut gp, &[0u8; SINGLE_ATT_SIZE], 0);
    exit.topic = GossipTopic::VoluntaryExit;
    tile.on_gossip(exit, &mut adapter.producers);
    assert_eq!(voted_weight(&mut tile, bbr), MAX_EFFECTIVE_BALANCE);
}

#[test]
fn a_staged_block_counts_toward_equivocation() {
    const S_ROOT: B256 = [0x05; 32];
    let mut forks = ThreeForks::new();
    let mut producer = TCache::producer(TCacheId::ControlProcessing, 1 << 12);
    forks.stage(&mut producer, S_ROOT, D_ROOT, forks.d_id, 3);

    assert!(forks.tile.equivocates(3, 0, &[0x06; 32]));
    assert!(!forks.tile.equivocates(3, 0, &S_ROOT), "not against itself");
    assert!(!forks.tile.equivocates(3, 1, &[0x06; 32]), "another proposer");
}

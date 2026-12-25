use silver_beacon_state_data::SYNC_SUBCOMMITTEE_SIZE;
use silver_common::ssz_view::{
    SIGNED_AGG_PROOF_MIN, SYNC_AGGREGATE_SIZE, SignedSyncCommitteeProofView,
};

use super::*;
use crate::{components::vote_pools::attestations::is_aggregator, counters::BeaconStateCounters};

/// Zeroed `SignedAggregateAndProof` with the three offsets
/// `SignedAggregateAndProofView` pins and an empty, well-formed bitlist.
fn empty_aggregate() -> Vec<u8> {
    let mut buf = vec![0u8; SIGNED_AGG_PROOF_MIN + 1];
    buf[0..4].copy_from_slice(&100u32.to_le_bytes());
    buf[108..112].copy_from_slice(&108u32.to_le_bytes());
    buf[208..212].copy_from_slice(&236u32.to_le_bytes());
    buf[SIGNED_AGG_PROOF_MIN] = 0b1; // bitlist sentinel
    buf
}

/// A local aggregate is told apart the same way: a gossip IGNORE it cannot
/// verify is a failure, and one the network already covers is not.
#[test]
fn ignored_local_aggregate_emits_a_terminal_verdict() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    adapter.consume(|_: PeerEvent, _| {});
    adapter.consume(|_: BeaconStateEvent, _| {});
    let aggregate = build_agg_for_vi0(&tile);

    let unknown_root = build_agg_for_vi0_voting(&tile, [0xAA; 32]);
    let mut message = gossip_msg(&mut gp, &unknown_root, GossipTopic::BeaconAggregateAndProof);
    message.stream_id = LOCAL_GOSSIP_STREAM_ID;
    message.msg_hash = MessageId { id: [0x55; 20] };
    tile.handle_gossip(message.ssz, message, false, &mut adapter.producers);

    let message = gossip_msg(&mut gp, &aggregate, GossipTopic::BeaconAggregateAndProof);
    tile.handle_gossip(message.ssz, message, false, &mut adapter.producers);
    let mut message = gossip_msg(&mut gp, &aggregate, GossipTopic::BeaconAggregateAndProof);
    message.stream_id = LOCAL_GOSSIP_STREAM_ID;
    message.msg_hash = MessageId { id: [0x66; 20] };
    tile.handle_gossip(message.ssz, message, false, &mut adapter.producers);

    let mut verdicts = Vec::new();
    adapter.consume(|event: BeaconStateEvent, _| {
        if let BeaconStateEvent::LocalGossipVerdict { hash, result, .. } = event {
            verdicts.push((hash, result));
        }
    });
    assert_eq!(verdicts, [
        (MessageId { id: [0x55; 20] }, Err(LocalGossipFailure::Unverifiable)),
        (MessageId { id: [0x66; 20] }, Ok(())),
    ]);
}

fn sync_aggregator_slot(imm: &Immutable, qualify: bool) -> (u64, u64) {
    for slot in 31..4096 {
        for sub in 0..4u64 {
            let proof = test_signing::sync_selection_proof(0, slot, sub, imm);
            if crate::components::vote_pools::sync_contributions::is_sync_aggregator(&proof) ==
                qualify
            {
                return (slot, sub);
            }
        }
    }
    panic!("no qualifying (slot, subcommittee) found");
}

fn sync_aggregator_slot_for_two_subcommittees(imm: &Immutable) -> (u64, u64, u64) {
    for slot in 31..4096 {
        let mut first = None;
        for sub in 0..4u64 {
            let proof = test_signing::sync_selection_proof(0, slot, sub, imm);
            if crate::components::vote_pools::sync_contributions::is_sync_aggregator(&proof) {
                if let Some(other) = first {
                    return (slot, other, sub);
                }
                first = Some(sub);
            }
        }
    }
    panic!("no slot qualifying for two subcommittees found");
}

#[test]
fn sync_contribution_accepted_then_superset_ignored() {
    let imm = Immutable::default();
    let (slot, sub) = sync_aggregator_slot(&imm, true);
    let (mut tile, mut gossip, _rpc) = make_tile_with_gossip(slot, BeaconState::empty_test(0));
    seed_tile_with_keys(&mut tile, 128, slot);
    let bbr = tile.head_block_root();

    let buf = test_signing::sign_contribution_and_proof(0, 0, slot, sub, 3, 0, bbr, &imm);
    assert_non_block_relay(
        &mut tile,
        &mut gossip,
        &buf,
        GossipTopic::SyncCommitteeContributionAndProof,
    );
    assert!(matches!(tile.handle_sync_contribution(&buf), Feedback::AlreadySeen));

    // No messages were seen, so a block on `bbr` carries the contribution alone.
    let mut aggregate = [0; SYNC_AGGREGATE_SIZE];
    tile.vote_pools.sync_contributions.write_sync_aggregate(slot, bbr, &mut aggregate);
    let bits_at = sub as usize * SYNC_SUBCOMMITTEE_SIZE / 8;
    let signed = buf[..].try_into().unwrap();
    assert_eq!(
        &aggregate[bits_at..bits_at + SYNC_SUBCOMMITTEE_SIZE / 8],
        SignedSyncCommitteeProofView::aggregation_bits(signed)
    );
    assert_eq!(
        &aggregate[SYNC_COMMITTEE_SIZE / 8..],
        SignedSyncCommitteeProofView::contribution_signature(signed)
    );
}

#[test]
fn sync_contribution_dedup_is_per_subcommittee() {
    let imm = Immutable::default();
    let (slot, first_sub, second_sub) = sync_aggregator_slot_for_two_subcommittees(&imm);
    let mut tile = make_tile_at_wall_slot(slot);
    seed_tile_with_keys(&mut tile, 128, slot);
    let bbr = tile.head_block_root();

    let first = test_signing::sign_contribution_and_proof(0, 0, slot, first_sub, 3, 0, bbr, &imm);
    let second = test_signing::sign_contribution_and_proof(0, 0, slot, second_sub, 3, 0, bbr, &imm);
    assert!(matches!(tile.handle_sync_contribution(&first), Feedback::Accept));
    assert!(matches!(tile.handle_sync_contribution(&second), Feedback::Accept));
}

#[test]
fn sync_contribution_non_aggregator_rejected() {
    let imm = Immutable::default();
    let (slot, sub) = sync_aggregator_slot(&imm, false);
    let mut tile = make_tile_at_wall_slot(slot);
    seed_tile_with_keys(&mut tile, 128, slot);
    let bbr = tile.head_block_root();

    let buf = test_signing::sign_contribution_and_proof(0, 0, slot, sub, 3, 0, bbr, &imm);
    assert!(matches!(tile.handle_sync_contribution(&buf), Feedback::Reject {
        block_root: None,
        ..
    }));
}

#[test]
fn sync_contribution_forged_outer_signature_rejected() {
    let imm = Immutable::default();
    let (slot, sub) = sync_aggregator_slot(&imm, true);
    let mut tile = make_tile_at_wall_slot(slot);
    seed_tile_with_keys(&mut tile, 128, slot);
    let bbr = tile.head_block_root();

    let mut buf = test_signing::sign_contribution_and_proof(0, 0, slot, sub, 3, 0, bbr, &imm);
    buf[300] ^= 0x01;
    assert!(matches!(tile.handle_sync_contribution(&buf), Feedback::Reject {
        block_root: None,
        ..
    }));
}

#[test]
fn agg_multi_committee_bits_rejected() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 0);
    let mut buf = empty_aggregate();
    buf[436] = 0b0000_0011; // two committee bits
    assert!(matches!(tile.handle_aggregate_and_proof(&buf, false), Feedback::Reject {
        block_root: None,
        ..
    }));
}

#[test]
fn agg_accept() {
    let (mut tile, mut gossip, _rpc) = make_tile_with_gossip(31, BeaconState::empty_test(0));
    seed_tile_with_keys(&mut tile, 128, 0);
    let buf = build_agg_for_vi0(&tile);
    let beacon_block_root = tile.head_block_root();
    assert_non_block_relay(&mut tile, &mut gossip, &buf, GossipTopic::BeaconAggregateAndProof);
    assert_eq!(voted_weight(&mut tile, beacon_block_root), MAX_EFFECTIVE_BALANCE);
}

#[test]
fn agg_accept_pools_the_aggregate() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let buf = build_agg_for_vi0(&tile);
    assert_eq!(tile.handle_aggregate_and_proof(&buf, false), Feedback::Accept);

    let (slot, ci, _, _) = find_committee_for_vi0(&tile);
    let data_root =
        ssz_hash::hash_attestation_data(SignedAggregateAndProofView::agg_data(&buf).as_bytes());
    let pooled = tile.vote_pools.attestations.aggregate_ssz(slot, ci as u64, data_root).unwrap();
    assert_eq!(
        AttestationView::aggregation_bits(&pooled),
        SignedAggregateAndProofView::agg_aggregation_bits(&buf)
    );
    assert_eq!(
        AttestationView::signature(&pooled),
        SignedAggregateAndProofView::agg_signature(&buf)
    );
}

#[test]
fn agg_respects_epoch_monotonicity() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);

    // Validator 0 already voted at epoch 1 for a block outside the tree.
    let bbr = tile.head_block_root();
    let n = tile.head_validator_count();
    tile.fork_choice.record_votes(
        &VoteTarget {
            block_root: [0x99u8; 32],
            target_epoch: 1,
            attestation_slot: 0,
            payload_present: false,
        },
        &[0],
        n,
    );

    let buf = build_agg_for_vi0(&tile);
    assert_eq!(SignedAggregateAndProofView::agg_target_epoch(&buf), 0);
    assert_eq!(tile.handle_aggregate_and_proof(&buf, false), Feedback::Accept);

    // Older-epoch aggregate must not overwrite the newer vote.
    assert_eq!(voted_weight(&mut tile, bbr), 0);
}

#[test]
fn agg_slot_too_old_ignored() {
    let mut tile = make_tile_at_wall_slot(100);
    seed_tile_with_keys(&mut tile, 128, 0);
    let buf = build_agg_for_vi0(&tile);
    // Older than the previous epoch: outside Deneb's attestation window.
    assert!(
        SignedAggregateAndProofView::agg_slot(&buf) / SLOTS_PER_EPOCH + 1 < 100 / SLOTS_PER_EPOCH
    );
    assert_eq!(tile.handle_aggregate_and_proof(&buf, false), Feedback::TooOld);
}

#[test]
fn agg_slot_too_future_ignored() {
    let mut tile = make_tile_at_wall_slot(0);
    seed_tile(&mut tile, 128, 0);
    let mut buf = empty_aggregate();
    buf[436] = 0b0000_0001;
    buf[212] = 5; // slot = 5 > wall (0)
    assert_eq!(tile.handle_aggregate_and_proof(&buf, false), Feedback::Future);
}

#[test]
fn agg_committee_index_oor_rejected() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let mut buf = build_agg_for_vi0(&tile);
    for i in 0..8 {
        buf[436 + i] = 0;
    }
    buf[436] = 0b0000_0010; // committee_index 1, OOR for committees_per_slot=1
    assert!(matches!(tile.handle_aggregate_and_proof(&buf, false), Feedback::Reject {
        block_root: None,
        ..
    }));
}

#[test]
fn agg_is_aggregator_false_rejected() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 1024, 0);
    let mut buf = build_agg_for_vi0(&tile);
    let (_, _, _, csize) = find_committee_for_vi0(&tile);
    assert_eq!(csize, 32, "committee_len drives the aggregator modulo");

    let sp_off = 112usize;
    let mut sig_arr: [u8; 96] = buf[sp_off..sp_off + 96].try_into().unwrap();
    let mut b: u16 = 0;
    loop {
        sig_arr[0] = b as u8;
        if !is_aggregator(csize, &sig_arr) {
            break;
        }
        b += 1;
        assert!(b < 256, "no parity-flipping byte found (impossible)");
    }
    buf[sp_off..sp_off + 96].copy_from_slice(&sig_arr);
    assert!(matches!(tile.handle_aggregate_and_proof(&buf, false), Feedback::Reject {
        block_root: None,
        ..
    }));
}

/// Spec [IGNORE]: at most one aggregate per (aggregator, target epoch) —
/// a byte-identical resend dies on the seen probe.
#[test]
fn agg_repeat_aggregator_epoch_ignored() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let buf = build_agg_for_vi0(&tile);
    assert_eq!(tile.handle_aggregate_and_proof(&buf, false), Feedback::Accept);
    assert_eq!(tile.handle_aggregate_and_proof(&buf, false), Feedback::AlreadySeen);
}

/// A rejected aggregate must not mark the aggregator seen, or a forged
/// message would censor the aggregator's real aggregate for the epoch.
#[test]
fn agg_failed_validation_does_not_mark_aggregator() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let buf = build_agg_for_vi0(&tile);
    let mut forged = buf.clone();
    forged[50] ^= 0xFF; // outer signature = buf[4..100)
    assert!(matches!(tile.handle_aggregate_and_proof(&forged, false), Feedback::Reject {
        block_root: None,
        ..
    }));
    assert_eq!(tile.handle_aggregate_and_proof(&buf, false), Feedback::Accept);
}

#[test]
fn agg_bits_length_mismatch_rejected() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let imm = seed_immutable(&tile);
    let root = tile.head_block_root();
    let (slot, ci, pos, committee_len) = find_committee_for_vi0(&tile);
    let epoch = slot / SLOTS_PER_EPOCH;
    let sign = |vi: u32, pos, bitlist_len| {
        let key = vi as usize % 3;
        test_signing::sign_aggregate_and_proof(
            key,
            vi as u64,
            slot,
            epoch,
            root,
            root,
            ci,
            pos,
            bitlist_len,
            &imm,
        )
    };

    let short_len = committee_len - 2;
    let sentinel_member = committee_of(&tile, slot, ci)[short_len];
    let short = sign(sentinel_member, short_len, short_len);
    let long = sign(0, pos, committee_len + 1);
    for wrong in [short, long] {
        assert!(matches!(tile.handle_aggregate_and_proof(&wrong, false), Feedback::Reject {
            block_root: None,
            ..
        }));
    }
    let exact = sign(0, pos, committee_len);
    assert_eq!(tile.handle_aggregate_and_proof(&exact, false), Feedback::Accept);
}

/// First committee (skipping the wall slot) holding two members whose
/// registry keys differ (vi % 3), so the aggregate is genuinely multi-key.
fn find_committee_with_two_signers(tile: &BeaconStateTile) -> (Slot, usize, u32, u32) {
    let view = tile.states.read_view(tile.canonical_state_id());
    let mut indices = Vec::new();
    let shuffling = stf::EpochShuffling::from_state(&view, 0, &mut indices);
    for s in 0..SLOTS_PER_EPOCH - 1 {
        for ci in 0..shuffling.committees_per_slot {
            let c = shuffling.committee(s, ci);
            for (i, &a) in c.iter().enumerate() {
                if let Some(&b) = c[i + 1..].iter().find(|&&b| b % 3 != a % 3) {
                    return (s, ci, a, b);
                }
            }
        }
    }
    panic!("two distinct-key members in some committee")
}

fn committee_of(tile: &BeaconStateTile, slot: Slot, ci: usize) -> Vec<u32> {
    let view = tile.states.read_view(tile.canonical_state_id());
    let mut indices = Vec::new();
    let shuffling = stf::EpochShuffling::from_state(&view, slot / SLOTS_PER_EPOCH, &mut indices);
    shuffling.committee(slot, ci).to_vec()
}

/// Wrap an inner aggregate with `vi` as aggregator (registry keys cycle
/// `vi % 3`).
fn wrap_by(imm: &Immutable, vi: u32, aggregate: &[u8]) -> Vec<u8> {
    test_signing::wrap_aggregate_and_proof(vi as usize % 3, vi as u64, aggregate, imm)
}

/// Sign `vi`'s single attestation for the anchor at `(slot, ci)`, feed it
/// through `handle_attestation`, and return the grown pooled aggregate.
fn pool_single_then_aggregate(
    tile: &mut BeaconStateTile,
    vi: u32,
    slot: Slot,
    ci: usize,
) -> Vec<u8> {
    let imm = seed_immutable(tile);
    let bbr = tile.head_block_root();
    let buf = test_signing::sign_single_attestation(
        vi as usize % 3,
        vi as u64,
        ci as u64,
        slot,
        bbr,
        slot / SLOTS_PER_EPOCH,
        bbr,
        &imm,
    );
    let data_root = ssz_hash::hash_attestation_data(SingleAttestationView::data(&buf).as_bytes());
    let subnet = expected_subnet(tile, slot, ci);
    assert_eq!(tile.handle_attestation(&buf, subnet), Feedback::Accept);
    tile.vote_pools
        .attestations
        .aggregate_ssz(slot, ci as u64, data_root)
        .expect("pooled aggregate")
}

#[test]
fn pool_aggregate_accepted_by_aggregate_and_proof_path() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let imm = seed_immutable(&tile);
    let (slot, ci, vi_a, vi_b) = find_committee_with_two_signers(&tile);

    pool_single_then_aggregate(&mut tile, vi_a, slot, ci);
    let aggregate = pool_single_then_aggregate(&mut tile, vi_b, slot, ci);

    // Committee of 4 < 16 ⇒ any member trivially passes is_aggregator.
    let wrapped = wrap_by(&imm, vi_a, &aggregate);
    // Accept requires verify_aggregate_and_proof_sigs: selection proof,
    // outer signature, and the pooled aggregate signature against the two
    // participants' aggregated registry pubkeys.
    assert_eq!(tile.handle_aggregate_and_proof(&wrapped, false), Feedback::Accept);
}

/// First-seen keys on (aggregator, target epoch), not message bytes: a
/// second, different-but-valid aggregate from the same aggregator is
/// still ignored.
#[test]
fn agg_repeat_keys_on_aggregator_not_bytes() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let imm = seed_immutable(&tile);
    let (slot, ci, vi_a, vi_b) = find_committee_with_two_signers(&tile);

    let agg_one = pool_single_then_aggregate(&mut tile, vi_a, slot, ci);
    assert_eq!(
        tile.handle_aggregate_and_proof(&wrap_by(&imm, vi_a, &agg_one), false),
        Feedback::Accept
    );

    // A second participant grows the pooled aggregate: different bytes,
    // fully valid, same (aggregator, target epoch).
    let agg_two = pool_single_then_aggregate(&mut tile, vi_b, slot, ci);
    assert_ne!(agg_two, agg_one);
    assert_eq!(
        tile.handle_aggregate_and_proof(&wrap_by(&imm, vi_a, &agg_two), false),
        Feedback::AlreadySeen
    );
}

/// Neither admission rule keys on the attestation data alone: aggregates
/// over the same data from two distinct aggregators both accept, provided
/// the second grows bit coverage (equal bits die on the superset rule).
#[test]
fn agg_distinct_aggregators_same_data_both_accept() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let imm = seed_immutable(&tile);
    let (slot, ci, vi_a, vi_b) = find_committee_with_two_signers(&tile);

    let agg_one = pool_single_then_aggregate(&mut tile, vi_a, slot, ci);
    assert_eq!(
        tile.handle_aggregate_and_proof(&wrap_by(&imm, vi_a, &agg_one), false),
        Feedback::Accept
    );

    let agg_two = pool_single_then_aggregate(&mut tile, vi_b, slot, ci);
    assert_eq!(
        tile.handle_aggregate_and_proof(&wrap_by(&imm, vi_b, &agg_two), false),
        Feedback::Accept
    );
}

/// Spec [IGNORE]: bits ⊆ an already-seen valid aggregate's — equal or
/// strictly smaller — die on the coverage probe regardless of who
/// aggregated them.
#[test]
fn agg_subset_from_other_aggregator_ignored() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let imm = seed_immutable(&tile);
    let (slot, ci, vi_a, vi_b) = find_committee_with_two_signers(&tile);

    let agg_one = pool_single_then_aggregate(&mut tile, vi_a, slot, ci);
    let agg_two = pool_single_then_aggregate(&mut tile, vi_b, slot, ci);
    assert_eq!(
        tile.handle_aggregate_and_proof(&wrap_by(&imm, vi_a, &agg_two), false),
        Feedback::Accept
    );

    // Both from an aggregator the epoch has not seen, so only the
    // coverage rule can be what ignores them.
    assert_eq!(
        tile.handle_aggregate_and_proof(&wrap_by(&imm, vi_b, &agg_two), false),
        Feedback::AlreadySeen
    );
    assert_eq!(
        tile.handle_aggregate_and_proof(&wrap_by(&imm, vi_b, &agg_one), false),
        Feedback::AlreadySeen
    );
}

/// The superset gate fires before signature verification: a covered
/// message with a corrupted outer signature probes Ignore instead of
/// reaching the Reject the signature would earn. Skipping that ~1 ms
/// batch verify is the point of the coverage rule.
#[test]
fn agg_superset_gate_precedes_signature_verify() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let imm = seed_immutable(&tile);
    let (slot, ci, vi_a, vi_b) = find_committee_with_two_signers(&tile);

    let agg_one = pool_single_then_aggregate(&mut tile, vi_a, slot, ci);
    let agg_two = pool_single_then_aggregate(&mut tile, vi_b, slot, ci);
    assert_eq!(
        tile.handle_aggregate_and_proof(&wrap_by(&imm, vi_a, &agg_two), false),
        Feedback::Accept
    );

    let mut forged = wrap_by(&imm, vi_b, &agg_one);
    forged[50] ^= 0xFF; // outer signature = buf[4..100)
    assert_eq!(tile.handle_aggregate_and_proof(&forged, false), Feedback::AlreadySeen);
}

/// Union-covered bits (inside the OR of seen patterns, ⊆ none singly)
/// must still verify and relay: union coverage sheds only the local vote
/// fold, never forwarding.
#[test]
fn agg_union_covered_still_relays() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let imm = seed_immutable(&tile);
    let bbr = tile.head_block_root();
    let (slot, ci, vi_a, vi_b) = find_committee_with_two_signers(&tile);
    let committee = committee_of(&tile, slot, ci);
    let vi_c = *committee.iter().find(|&&v| v != vi_a && v != vi_b).expect("committee of 4");
    let pos_b = committee.iter().position(|&v| v == vi_b).unwrap();

    // {a} from aggregator a, then {b} alone from aggregator b: disjoint
    // patterns whose union is {a, b}.
    let agg_a = pool_single_then_aggregate(&mut tile, vi_a, slot, ci);
    assert_eq!(
        tile.handle_aggregate_and_proof(&wrap_by(&imm, vi_a, &agg_a), false),
        Feedback::Accept
    );
    let agg_b_only = test_signing::sign_aggregate_and_proof(
        vi_b as usize % 3,
        vi_b as u64,
        slot,
        slot / SLOTS_PER_EPOCH,
        bbr,
        bbr,
        ci,
        pos_b,
        committee.len(),
        &imm,
    );
    assert_eq!(tile.handle_aggregate_and_proof(&agg_b_only, false), Feedback::Accept);

    // {a, b} from a third aggregator: within the union, inside neither.
    let agg_ab = pool_single_then_aggregate(&mut tile, vi_b, slot, ci);
    assert_eq!(
        tile.handle_aggregate_and_proof(&wrap_by(&imm, vi_c, &agg_ab), false),
        Feedback::Accept
    );
}

/// Two aggregators, `vi_a` and `vi_b`, and `vi_a`'s aggregate alone and grown
/// by `vi_b`'s single.
struct AggBatchRig {
    tile: BeaconStateTile,
    gossip: GossipProducer,
    imm: Immutable,
    epoch: Epoch,
    vi_a: u32,
    vi_b: u32,
    agg_one: Vec<u8>,
    agg_two: Vec<u8>,
}

impl AggBatchRig {
    fn new() -> Self {
        let (mut tile, gossip, _rpc) = make_tile_with_gossip(31, BeaconState::empty_test(0));
        seed_tile_with_keys(&mut tile, 128, 0);
        let imm = seed_immutable(&tile);
        let (slot, ci, vi_a, vi_b) = find_committee_with_two_signers(&tile);
        let agg_one = pool_single_then_aggregate(&mut tile, vi_a, slot, ci);
        let agg_two = pool_single_then_aggregate(&mut tile, vi_b, slot, ci);
        let epoch = slot / SLOTS_PER_EPOCH;
        Self { tile, gossip, imm, epoch, vi_a, vi_b, agg_one, agg_two }
    }

    /// Defers `aggregates` into one batch, flushes it, and returns the
    /// sequence numbers of the relayed ones.
    fn flush(&mut self, aggregates: &[Vec<u8>]) -> Vec<u64> {
        let (_spine, mut adapter) = spine_adapter(&self.tile);
        relayed(&mut adapter);
        let mut seqs = Vec::new();
        for bytes in aggregates {
            let msg = gossip_msg(&mut self.gossip, bytes, GossipTopic::BeaconAggregateAndProof);
            seqs.push(msg.ssz.seq());
            self.tile.on_gossip(msg, &mut adapter.producers);
        }
        assert_eq!(
            self.tile.aggregate_batch.deferred.len(),
            aggregates.len(),
            "deferred until the flush"
        );
        assert!(relayed(&mut adapter).is_empty());
        self.tile.flush_aggregates(&mut adapter.producers);
        let relays = relayed(&mut adapter);
        assert!(relays.iter().all(|(topic, _)| *topic == GossipTopic::BeaconAggregateAndProof));
        relays.into_iter().map(|(_, seq)| seq).filter(|seq| seqs.contains(seq)).collect()
    }

    fn seen(&self, vi: u32) -> bool {
        self.tile.vote_pools.attestations.has_seen_aggregator(self.epoch, vi as usize)
    }
}

/// One batch verify serves every aggregate in it.
#[test]
fn agg_batch_accepts_and_relays_each_valid_aggregate() {
    let mut rig = AggBatchRig::new();
    let one = wrap_by(&rig.imm, rig.vi_a, &rig.agg_one);
    let two = wrap_by(&rig.imm, rig.vi_b, &rig.agg_two);
    assert_eq!(rig.flush(&[one, two]).len(), 2);
    assert!(rig.seen(rig.vi_a) && rig.seen(rig.vi_b));
}

/// Checked again at commit, a batch's second aggregate from one aggregator is
/// a duplicate, as it is without the batch.
#[test]
fn agg_batch_second_from_the_same_aggregator_is_seen() {
    let mut rig = AggBatchRig::new();
    let one = wrap_by(&rig.imm, rig.vi_a, &rig.agg_one);
    let two = wrap_by(&rig.imm, rig.vi_a, &rig.agg_two);
    let relays = rig.flush(&[one, two]);
    assert_eq!(relays.len(), 1, "only the first");
    assert!(rig.seen(rig.vi_a));
}

/// In the last 500 ms of an epoch the previous epoch is still open, and its
/// aggregators are still deduplicated.
#[test]
fn boundary_aggregate_for_previous_epoch_is_deduplicated() {
    let mut rig = AggBatchRig::new();
    let one = wrap_by(&rig.imm, rig.vi_a, &rig.agg_one);
    let two = wrap_by(&rig.imm, rig.vi_a, &rig.agg_two);
    let slot_ms = rig.tile.ticker.slot_duration().as_millis() as u64;
    let next_epoch_start = (rig.epoch + 2) * SLOTS_PER_EPOCH * slot_ms;
    rig.tile.ticker.set_since_genesis_ms(next_epoch_start - 200);

    assert_eq!(rig.flush(&[one, two]).len(), 1, "only the first");
    assert!(rig.seen(rig.vi_a));
}

/// A forged signature fails the batch; the fallback rejects only its owner,
/// whose aggregator stays unseen.
#[test]
fn agg_batch_with_a_forged_signature_rejects_only_it() {
    let mut rig = AggBatchRig::new();
    let valid = wrap_by(&rig.imm, rig.vi_a, &rig.agg_one);
    let mut forged = wrap_by(&rig.imm, rig.vi_b, &rig.agg_two);
    forged[50] ^= 0xFF; // outer signature = buf[4..100)
    let fallbacks = BeaconStateCounters::AggregateBatchFallback.get();
    assert_eq!(rig.flush(&[valid, forged]).len(), 1);
    assert!(rig.seen(rig.vi_a));
    assert!(!rig.seen(rig.vi_b));
    assert!(BeaconStateCounters::AggregateBatchFallback.get() > fallbacks);
}

/// Votes and sync contributions pass pending aggregates; any other topic
/// flushes both batches first.
#[test]
fn agg_batch_passes_votes_and_contributions_but_not_other_topics() {
    let mut rig = AggBatchRig::new();
    let (_spine, mut adapter) = spine_adapter(&rig.tile);
    let aggregate = wrap_by(&rig.imm, rig.vi_a, &rig.agg_one);
    let msg = gossip_msg(&mut rig.gossip, &aggregate, GossipTopic::BeaconAggregateAndProof);
    rig.tile.on_gossip(msg, &mut adapter.producers);

    let vote = gossip_att_msg(&mut rig.gossip, &[0; SINGLE_ATT_SIZE], 0);
    rig.tile.on_gossip(vote, &mut adapter.producers);
    let contribution =
        gossip_msg(&mut rig.gossip, &[0; 8], GossipTopic::SyncCommitteeContributionAndProof);
    rig.tile.on_gossip(contribution, &mut adapter.producers);
    assert_eq!(rig.tile.aggregate_batch.deferred.len(), 1);
    assert!(!rig.seen(rig.vi_a));

    let exit = gossip_msg(&mut rig.gossip, &[0; 8], GossipTopic::VoluntaryExit);
    rig.tile.on_gossip(exit, &mut adapter.producers);
    assert!(rig.tile.aggregate_batch.deferred.is_empty());
    assert!(rig.tile.vote_batch.deferred.is_empty());
    assert!(rig.seen(rig.vi_a));
}

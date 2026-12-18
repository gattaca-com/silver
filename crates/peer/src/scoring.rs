//! Score computation for a single peer.
//!
//! `compute_score` is a pure function over `&PeerState` + `&ScoreParams` +
//! `Instant`, with `ip_colocation_peers` passed explicitly so the function
//! stays independent of the outer manager's indexes. This keeps unit tests
//! trivial — hand-craft a `PeerState`, call, assert.

use std::time::Instant;

use silver_common::GossipTopic;
use silver_config::ScoreParams;

use crate::state::PeerState;

/// Per-class P2 caps and weights bound each topic's maximum contribution
/// (`p2_cap × p2_weight`) so high-rate topics can't mint unbounded goodwill
/// that shields penalties: with the global cap, one attestation subnet was
/// worth 1000 points against a −80 graylist. P3 thresholds are per-class
/// because expected delivery rates differ by orders of magnitude.
///
/// Budget shape (max P2 per topic): block/envelope 20, aggregates 20, sync
/// contributions 10, payload attestations and bids 5, columns 2.5/subnet,
/// attestation and sync subnets 1/subnet, misc 1. Caps sit below a good
/// peer's steady-state counter (rate × ~500 slots at the 0.998 decay), so
/// strong deliverers saturate their class rather than outgrow it.
pub(crate) struct TopicClassParams {
    pub p2_cap: f64,
    pub p2_weight: f64,
    pub p3_threshold: f64,
}

pub(crate) fn topic_params(topic: &GossipTopic) -> TopicClassParams {
    use GossipTopic::*;
    // `p3_threshold` is the single source of P3 policy: 0.0 = the topic is
    // not delivery-scored (columns stay off until the meshes are healthy);
    // non-zero keeps the previous global value (0.685, ~1 msg/slot).
    let (p2_cap, p2_weight, p3_threshold) = match topic {
        BeaconBlock | ExecutionPayload => (50.0, 0.4, 0.685),
        BeaconAggregateAndProof => (1000.0, 0.02, 0.685),
        BeaconAttestation(_) => (1000.0, 0.001, 0.685),
        SyncCommitteeContributionAndProof => (200.0, 0.05, 0.685),
        SyncCommittee(_) => (100.0, 0.01, 0.685),
        DataColumnSidecar(_) => (200.0, 0.0125, 0.0),
        PayloadAttestationMessage => (100.0, 0.05, 0.685),
        ExecutionPayloadBid => (500.0, 0.01, 0.0),
        _ => (5.0, 0.2, 0.0),
    };
    TopicClassParams { p2_cap, p2_weight, p3_threshold }
}

pub(crate) fn p3_scored(topic: &GossipTopic) -> bool {
    topic_params(topic).p3_threshold > 0.0
}

/// Per-component score contributions. P1–P4 are summed across topics; total
/// is the sum of all fields and matches `compute_score`. Used for eviction
/// diagnostics so the dominant negative component is visible.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct ScoreBreakdown {
    pub p1_time_in_mesh: f64,
    pub p2_first_deliveries: f64,
    pub p3_mesh_deficit: f64,
    pub p3b_mesh_failure: f64,
    pub p4_invalid: f64,
    pub p5_application: f64,
    pub p6_ip_colocation: f64,
    pub p7_behaviour: f64,
    pub total: f64,
}

/// Compute the current peer score.
///
/// `ip_colocation_peers` is the count of currently-connected peers sharing
/// this peer's /24 (v4) or /64 (v6) prefix (including this peer). The
/// manager supplies this value at call time; the scoring fn has no state.
#[cfg(test)]
pub(crate) fn compute_score(
    state: &mut PeerState,
    params: &ScoreParams,
    ip_colocation_peers: usize,
    now: Instant,
) -> f64 {
    score_breakdown(state, params, ip_colocation_peers, now).total
}

/// Score for per-topic mesh decisions (opportunistic grafting, capped-prune
/// retention): the global score with P1 and P2 re-attributed to this topic only
/// — tenure in other meshes is not evidence about this one, and a flat
/// +1/hour per meshed topic lets wide subnet membership impersonate merit.
/// P3..P7 stay global: deliveries elsewhere are real work and correlate,
/// and the misbehaviour components should follow the peer everywhere.
pub(crate) fn selection_score(
    state: &PeerState,
    topic: &GossipTopic,
    params: &ScoreParams,
    now: Instant,
) -> f64 {
    let tp = topic_params(topic);
    let (p1_topic, p2_topic) = state
        .topic_stats
        .get(topic)
        .map(|t| {
            let age = t
                .meshed_since
                .map(|since| now.saturating_duration_since(since).as_secs_f64())
                .unwrap_or(0.0);
            (
                age.min(params.time_in_mesh_cap_s) * params.time_in_mesh_weight,
                t.first_deliveries.min(tp.p2_cap) * tp.p2_weight,
            )
        })
        .unwrap_or((0.0, 0.0));
    state.cached_score -
        state.last_breakdown.p1_time_in_mesh -
        state.last_breakdown.p2_first_deliveries +
        p1_topic +
        p2_topic
}

/// Score for ranking graft candidates: the global score less P1 and P2 + P2 /
/// mesh topics.
pub(crate) fn candidate_score(state: &PeerState) -> f64 {
    // `max(1)`, not `min(1)`: a peer in no mesh at all is exactly the
    // common case here, and dividing by zero yields -inf (P2 > 0) or NaN
    // (P2 == 0) — the latter slips past `<= bar` rejections.
    let mesh_count = state.topic_stats.values().filter(|t| t.meshed_since.is_some()).count().max(1);
    state.cached_score -
        state.last_breakdown.p1_time_in_mesh -
        state.last_breakdown.p2_first_deliveries +
        (state.last_breakdown.p2_first_deliveries / mesh_count as f64)
}

/// Ceiling of `selection_score`'s topic-local terms: a saturated member's
/// P1 + P2 for this topic's class. Class P2 weights span 400x, so mesh
/// health is judged as a fraction of this rather than against an absolute.
pub(crate) fn topic_local_saturation(topic: &GossipTopic, params: &ScoreParams) -> f64 {
    let tp = topic_params(topic);
    params.time_in_mesh_cap_s * params.time_in_mesh_weight + tp.p2_cap * tp.p2_weight
}

/// Per-component score breakdown. `compute_score` delegates to this.
///
/// Takes `&mut` to flip `mesh_active` on topics whose grace window has
/// elapsed: activation gates P3, so it has to happen on the same per-topic
/// visit that reads it — a separate sweep walked every peer's `topic_stats`
/// a second time to set one flag.
pub(crate) fn score_breakdown(
    state: &mut PeerState,
    params: &ScoreParams,
    ip_colocation_peers: usize,
    now: Instant,
) -> ScoreBreakdown {
    let mut b = ScoreBreakdown::default();
    let activation = params.mesh_message_deliveries_activation_s;

    for (topic, t) in state.topic_stats.iter_mut() {
        let tp = topic_params(topic);
        // P1 — time in mesh (linear, capped).
        if let Some(since) = t.meshed_since {
            let age = now.saturating_duration_since(since).as_secs_f64();
            b.p1_time_in_mesh += age.min(params.time_in_mesh_cap_s) * params.time_in_mesh_weight;
            if !t.mesh_active && tp.p3_threshold > 0.0 && age >= activation {
                t.mesh_active = true;
            }
        }
        // P2 — first-message deliveries (linear, class-capped and -weighted).
        b.p2_first_deliveries += t.first_deliveries.min(tp.p2_cap) * tp.p2_weight;
        // P3 — mesh delivery deficit, squared. Only active after the grace
        // window, and only penalises below threshold (weight is negative).
        if t.mesh_active && t.mesh_deliveries < tp.p3_threshold {
            let deficit = tp.p3_threshold - t.mesh_deliveries;
            b.p3_mesh_deficit += deficit * deficit * params.mesh_message_deliveries_weight;
        }
        // P3b — carried forward from prior mesh pruning.
        b.p3b_mesh_failure += t.mesh_failure_penalty * params.mesh_failure_penalty_weight;
        // P4 — invalid-message deliveries, squared (weight negative).
        b.p4_invalid +=
            t.invalid_deliveries * t.invalid_deliveries * params.invalid_message_deliveries_weight;
    }

    // P5 — application-specific score.
    b.p5_application = state.application_score;

    // P6 — IP colocation, squared excess over threshold.
    if ip_colocation_peers > params.ip_colocation_threshold {
        let excess = (ip_colocation_peers - params.ip_colocation_threshold) as f64;
        b.p6_ip_colocation = excess * excess * params.ip_colocation_weight;
    }

    // P7 — behaviour penalty, squared excess over threshold.
    if state.behaviour_penalty > params.behaviour_penalty_threshold {
        let excess = state.behaviour_penalty - params.behaviour_penalty_threshold;
        b.p7_behaviour = excess * excess * params.behaviour_penalty_weight;
    }

    b.total = b.p1_time_in_mesh +
        b.p2_first_deliveries +
        b.p3_mesh_deficit +
        b.p3b_mesh_failure +
        b.p4_invalid +
        b.p5_application +
        b.p6_ip_colocation +
        b.p7_behaviour;
    b
}

/// Apply per-tick decay to all counters on a peer. Counters below
/// `decay_to_zero` after multiplication are clamped to 0 to avoid floats
/// hovering forever.
pub(crate) fn decay(state: &mut PeerState, params: &ScoreParams) {
    decay_to_floor(
        &mut state.behaviour_penalty,
        params.behaviour_penalty_decay,
        params.decay_to_zero,
    );

    // P5 application score carries (negative) RPC-misbehaviour penalties;
    // decay toward zero from either sign so transient faults recover.
    state.application_score *= params.application_score_decay;
    if state.application_score.abs() < params.decay_to_zero {
        state.application_score = 0.0;
    }

    state.column_ranges_unanswered = state.column_ranges_unanswered.saturating_sub(1);

    for t in state.topic_stats.values_mut() {
        decay_to_floor(
            &mut t.first_deliveries,
            params.first_message_deliveries_decay,
            params.decay_to_zero,
        );
        decay_to_floor(
            &mut t.mesh_deliveries,
            params.mesh_message_deliveries_decay,
            params.decay_to_zero,
        );
        decay_to_floor(
            &mut t.invalid_deliveries,
            params.invalid_message_deliveries_decay,
            params.decay_to_zero,
        );
        decay_to_floor(
            &mut t.mesh_failure_penalty,
            params.mesh_failure_penalty_decay,
            params.decay_to_zero,
        );
    }
}

#[inline]
fn decay_to_floor(x: &mut f64, decay: f64, floor: f64) {
    *x *= decay;
    if *x < floor {
        *x = 0.0;
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        time::Duration,
    };

    use silver_common::{GossipTopic, Keypair};

    use super::*;
    use crate::state::TopicScore;

    fn mk_state(now: Instant) -> PeerState {
        let kp = Keypair::from_secret(&[1u8; 32]).unwrap();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 4242);
        let mut state = PeerState::default();
        state.connect(kp.peer_id(), addr, now);
        state
    }

    #[test]
    fn empty_state_scores_zero() {
        let params = ScoreParams::default();
        let now = Instant::now();
        let mut state = mk_state(now);
        assert_eq!(compute_score(&mut state, &params, 1, now), 0.0);
    }

    #[test]
    fn invalid_deliveries_is_quadratic_and_negative() {
        let params = ScoreParams::default();
        let now = Instant::now();
        let mut state = mk_state(now);
        let mut t = TopicScore::default();
        t.invalid_deliveries = 3.0;
        state.topic_stats.insert(GossipTopic::BeaconBlock, t);
        // 3^2 * -100 = -900
        let s = compute_score(&mut state, &params, 1, now);
        assert!((s - -900.0).abs() < 1e-9, "got {s}");
    }

    #[test]
    fn behaviour_penalty_squared_over_threshold() {
        let mut params = ScoreParams::default();
        params.behaviour_penalty_threshold = 2.0;
        params.behaviour_penalty_weight = -5.0;
        let now = Instant::now();
        let mut state = mk_state(now);
        state.behaviour_penalty = 5.0; // excess = 3
        // 3^2 * -5 = -45
        let s = compute_score(&mut state, &params, 1, now);
        assert!((s - -45.0).abs() < 1e-9, "got {s}");
    }

    #[test]
    fn behaviour_penalty_below_threshold_contributes_zero() {
        let mut params = ScoreParams::default();
        params.behaviour_penalty_threshold = 5.0;
        let now = Instant::now();
        let mut state = mk_state(now);
        state.behaviour_penalty = 4.0; // below threshold
        assert_eq!(compute_score(&mut state, &params, 1, now), 0.0);
    }

    #[test]
    fn ip_colocation_excess_is_quadratic() {
        let mut params = ScoreParams::default();
        params.ip_colocation_threshold = 2;
        params.ip_colocation_weight = -1.0;
        let now = Instant::now();
        let mut state = mk_state(now);
        // 5 peers on same prefix, threshold 2 → excess 3 → 9 * -1 = -9
        let s = compute_score(&mut state, &params, 5, now);
        assert!((s - -9.0).abs() < 1e-9, "got {s}");
    }

    #[test]
    fn time_in_mesh_capped() {
        let mut params = ScoreParams::default();
        params.time_in_mesh_cap_s = 10.0;
        params.time_in_mesh_weight = 1.0;
        let now = Instant::now();
        let mut state = mk_state(now);
        let mut t = TopicScore::default();
        t.meshed_since = Some(now - Duration::from_secs(100)); // way past cap
        state.topic_stats.insert(GossipTopic::BeaconBlock, t);
        let s = compute_score(&mut state, &params, 1, now);
        assert!((s - 10.0).abs() < 1e-9, "got {s}");
    }

    #[test]
    fn mesh_delivery_deficit_quadratic_below_threshold() {
        let mut params = ScoreParams::default();
        params.mesh_message_deliveries_weight = -2.0;
        let now = Instant::now();
        let mut state = mk_state(now);
        let mut t = TopicScore::default();
        t.mesh_active = true;
        t.mesh_deliveries = 0.0;
        state.topic_stats.insert(GossipTopic::BeaconBlock, t);
        let threshold = topic_params(&GossipTopic::BeaconBlock).p3_threshold;
        let expected = threshold * threshold * -2.0;
        let s = compute_score(&mut state, &params, 1, now);
        assert!((s - expected).abs() < 1e-9, "got {s}, expected {expected}");
    }

    #[test]
    fn first_deliveries_capped_and_weighted_per_class() {
        let params = ScoreParams::default();
        let now = Instant::now();

        // Both counters far past their class caps: each topic contributes
        // exactly cap × weight, so the attestation subnet cannot outgrow
        // its class budget no matter the message rate.
        for (topic, saturated) in
            [(GossipTopic::BeaconBlock, 1e6), (GossipTopic::BeaconAttestation(7), 1e6)]
        {
            let mut state = mk_state(now);
            let mut t = TopicScore::default();
            t.first_deliveries = saturated;
            state.topic_stats.insert(topic, t);
            let tp = topic_params(&topic);
            let s = compute_score(&mut state, &params, 1, now);
            assert!(
                (s - tp.p2_cap * tp.p2_weight).abs() < 1e-9,
                "{topic:?}: got {s}, expected {}",
                tp.p2_cap * tp.p2_weight
            );
        }
    }

    #[test]
    fn mesh_deficit_zero_when_inactive() {
        let params = ScoreParams::default();
        let now = Instant::now();
        let mut state = mk_state(now);
        let mut t = TopicScore::default();
        t.mesh_active = false;
        t.mesh_deliveries = 0.0;
        state.topic_stats.insert(GossipTopic::BeaconBlock, t);
        assert_eq!(compute_score(&mut state, &params, 1, now), 0.0);
    }

    #[test]
    fn breakdown_total_matches_compute_score() {
        let mut params = ScoreParams::default();
        params.time_in_mesh_cap_s = 10.0;
        params.time_in_mesh_weight = 1.0;
        params.ip_colocation_threshold = 2;
        params.ip_colocation_weight = -1.0;
        let now = Instant::now();
        let mut state = mk_state(now);
        state.behaviour_penalty = 5.0;
        state.application_score = -7.0;
        let mut t = TopicScore::default();
        t.meshed_since = Some(now - Duration::from_secs(100));
        t.first_deliveries = 4.0;
        t.invalid_deliveries = 2.0;
        t.mesh_active = true;
        t.mesh_deliveries = 1.0;
        state.topic_stats.insert(GossipTopic::BeaconBlock, t);

        let b = score_breakdown(&mut state, &params, 5, now);
        let s = compute_score(&mut state, &params, 5, now);
        assert!((b.total - s).abs() < 1e-9, "breakdown {} vs compute {}", b.total, s);
    }

    #[test]
    fn decay_drives_counters_to_zero() {
        let params = ScoreParams::default();
        let now = Instant::now();
        let mut state = mk_state(now);
        state.behaviour_penalty = 10.0;
        for _ in 0..100_000 {
            decay(&mut state, &params);
        }
        assert_eq!(state.behaviour_penalty, 0.0);
    }

    #[test]
    fn decay_forgives_one_unanswered_column_range() {
        let mut state = mk_state(Instant::now());
        state.column_ranges_unanswered = 2;
        decay(&mut state, &ScoreParams::default());
        assert_eq!(state.column_ranges_unanswered, 1);
    }
}

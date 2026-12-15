//! Peer-scoring tuning parameters. Defaults match gossipsub v1.1 canonical
//! values (eth2 consensus layer inherits these unchanged).

use std::time::Duration;

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default)]
pub struct ScoreParams {
    // ── Action thresholds ────────────────────────────────────────────────
    /// Below this score, peer is fully graylisted — all inbound messages
    /// including control frames ignored, and Ban is emitted.
    pub graylist_threshold: f64,
    /// Below this score we don't publish to this peer.
    pub publish_threshold: f64,
    /// Below this score we ignore IHAVE/IWANT gossip.
    pub gossip_threshold: f64,
    /// Below this score we don't accept PX peer-exchange lists in PRUNE.
    pub accept_px_threshold: f64,
    /// A mesh is underperforming — and so eligible for opportunistic graft
    /// — when its median topic-local score falls below this fraction of the
    /// topic class's saturation (`scoring::topic_local_saturation`).
    pub opportunistic_graft_fraction: f64,

    // ── P1: time in mesh ────────────────────────────────────────────────
    pub time_in_mesh_cap_s: f64,
    pub time_in_mesh_weight: f64,

    // ── P2: first-message deliveries ────────────────────────────────────
    // Cap and weight are per-topic-class: `silver_peer::scoring::topic_params`.
    pub first_message_deliveries_decay: f64,

    // ── P3: mesh-message deliveries ─────────────────────────────────────
    // The rate threshold is per-topic-class: `scoring::topic_params`.
    pub mesh_message_deliveries_weight: f64,
    pub mesh_message_deliveries_decay: f64,
    /// Seconds after graft before P3 tracking becomes active.
    pub mesh_message_deliveries_activation_s: f64,

    // ── P3b: mesh failure penalty ───────────────────────────────────────
    pub mesh_failure_penalty_weight: f64,
    pub mesh_failure_penalty_decay: f64,

    // ── P4: invalid-message deliveries (per topic) ──────────────────────
    pub invalid_message_deliveries_weight: f64,
    pub invalid_message_deliveries_decay: f64,

    // ── P6: IP colocation ───────────────────────────────────────────────
    /// Peers sharing a /24 (v4) or /64 (v6) beyond this count → penalty.
    pub ip_colocation_threshold: usize,
    pub ip_colocation_weight: f64,

    // ── P5: application score (RPC-misbehaviour penalties) ──────────────
    /// Per-`score_decay_interval` decay applied to the P5 application score.
    /// RPC faults (timeouts, premature closes) add negative deltas here;
    /// decaying them toward zero lets a peer that hiccups transiently on a
    /// flaky network recover instead of accumulating to permanent eviction.
    pub application_score_decay: f64,

    // ── P7: behaviour penalty ───────────────────────────────────────────
    pub behaviour_penalty_threshold: f64,
    pub behaviour_penalty_weight: f64,
    pub behaviour_penalty_decay: f64,

    // ── Misc ────────────────────────────────────────────────────────────
    /// Counter values below this clamp to 0 after decay.
    pub decay_to_zero: f64,
    /// Interval at which per-counter score decay is applied. The `*_decay`
    /// constants are gossipsub-canonical values calibrated for one
    /// application per slot (the spec's `decay_interval`), so decay is
    /// gated to this cadence rather than the tick. Mainnet slot = 12s.
    pub score_decay_interval: Duration,
    /// How long to retain an archived peer's counters after disconnect.
    pub archived_ttl: Duration,
    /// Re-score cache TTL. Scores older than this get recomputed.
    pub score_cache_ttl: Duration,

    // ── Heartbeat / rate limits ─────────────────────────────────────────
    pub heartbeat_interval: Duration,
    pub max_ihave_messages: u16,
    pub max_ihave_length: u16,
    /// Deadline for an IWANT reply after we send it. Past this, the IHAVE
    /// sender gets a broken-promise penalty.
    pub iwant_followup: Duration,

    // ── Mesh sizing (gossipsub D parameters) ────────────────────────────
    pub d: u8,
    pub d_low: u8,
    pub d_high: u8,
    /// Minimum locally dialled or trusted members per mesh. Inbound peers
    /// are attacker-selected; dialled ones are chosen by us.
    pub d_out: u8,
    pub d_lazy: u8,
    pub gossip_factor: f64,

    /// Backoff applied after a PRUNE before re-grafting the same peer.
    pub prune_backoff: Duration,
    /// Backoff advertised in the PRUNE sent when we leave a topic.
    pub unsubscribe_backoff: Duration,

    // ── Peer pool sizing ─────────────────────────────────────────────────
    /// Desired live-peer count. Below this, discovery hits trigger a dial
    /// and `tick` periodically emits `DiscoverNodes` to refill.
    pub target_peers: usize,
    /// Hard ceiling on dials when a discovery hit advertises a subnet we
    /// need (`attnets`/`syncnets` ∩ our subscribed subnets ≠ 0). Lets us
    /// stay slightly above `target_peers` to fill mesh gaps on validator-
    /// critical subnets without unbounded growth.
    pub max_priority_peers: usize,
    /// Locally dialled or trusted peers to hold. Below it, dials may exceed
    /// `target_peers` and idle dialled peers are not trimmed.
    pub target_dialled_peers: usize,
    /// Minimum gap between `DiscoverNodes` emissions while under-target.
    pub discovery_query_interval: Duration,
    /// How long to keep an IP in the ban-set after we graylisted the peer
    /// behind it. Tuned independently of `archived_ttl` because IP-level
    /// bans have higher false-positive blast radius (NAT/CGN) than the
    /// PeerId-level reputation archive.
    pub banned_ip_ttl: Duration,
    /// Number of recent peer-level graylist evictions from a single IP
    /// before we escalate to an IP-level ban. Mirrors lighthouse's
    /// `BANNED_PEERS_PER_IP_THRESHOLD`. Higher → more tolerant of NAT/CGN
    /// where multiple honest peers share an IP. Lower → faster lockout of
    /// PeerId-rotation sybils.
    pub ip_ban_threshold: u32,
    /// How long a peer-level ban (the `PeerId`) is held before it auto-
    /// expires and the manager emits `Unban`. Independent of
    /// `banned_ip_ttl` — peer-level granularity is finer (one PeerId is
    /// one entity), so this can run on a different cadence to the
    /// IP-level lockout.
    pub banned_peer_ttl: Duration,
}

impl ScoreParams {
    /// Hard cap on transport connections — inbound accepts are refused at
    /// the QUIC layer beyond it. Sits above the peer manager's trim band
    /// (`max_priority_peers` + 10%) so score-based trimming has room to
    /// work inside it.
    pub fn max_connections(&self) -> usize {
        self.max_priority_peers * 12 / 10
    }
}

impl Default for ScoreParams {
    fn default() -> Self {
        Self {
            // Thresholds
            graylist_threshold: -80.0,
            publish_threshold: -50.0,
            gossip_threshold: -10.0,
            accept_px_threshold: 10.0,
            opportunistic_graft_fraction: 0.25,

            // P1 — small positive reward, capped
            time_in_mesh_cap_s: 3600.0,
            time_in_mesh_weight: 0.00027, // ~1.0 per hour in mesh

            // P2 — larger positive reward for low-latency relaying
            first_message_deliveries_decay: 0.998,

            // P3 — deficit below the class threshold, squared.
            mesh_message_deliveries_weight: -1.0,
            mesh_message_deliveries_decay: 0.971,
            // 1 epoch grace after graft before P3 activates (matches
            // lighthouse).
            mesh_message_deliveries_activation_s: 384.0,

            // P3b — carries deficit forward across re-graft
            mesh_failure_penalty_weight: -1.0,
            mesh_failure_penalty_decay: 0.971,

            // P4 — invalid-message deliveries, squared
            invalid_message_deliveries_weight: -100.0,
            invalid_message_deliveries_decay: 0.9994,

            // P6 — IP colocation
            ip_colocation_threshold: 10,
            ip_colocation_weight: -1.0,

            // P5 — application score. ~0.95/slot ⇒ a one-off RPC fault (−5)
            // fades to noise in ~1 min; a peer must fault faster than roughly
            // once per slot to accumulate toward the −80 graylist floor.
            application_score_decay: 0.95,

            // P7 — behaviour penalty. Squared excess over the threshold:
            // with the free budget below, isolated events (a stream race, a
            // one-off bad frame) cost nothing; only sustained misbehaviour
            // gates. Threshold 0 made a single benign event = -10 = the
            // gossip gate, which starved the peer's P3 view of us.
            behaviour_penalty_threshold: 5.0,
            behaviour_penalty_weight: -10.0,
            behaviour_penalty_decay: 0.999,

            decay_to_zero: 0.01,
            // One mainnet slot — the cadence the `*_decay` constants are
            // calibrated for. Gated separately from the 700ms tick.
            score_decay_interval: Duration::from_secs(12),
            archived_ttl: Duration::from_secs(384), // 1 eth2 epoch
            score_cache_ttl: Duration::from_millis(700),

            // Heartbeat / rate limits
            heartbeat_interval: Duration::from_millis(700),
            max_ihave_messages: 10,
            max_ihave_length: 5000,
            iwant_followup: Duration::from_secs(3),

            // Mesh
            d: 8,
            d_low: 6,
            d_high: 12,
            d_out: 2,
            d_lazy: 6,
            gossip_factor: 0.1,

            prune_backoff: Duration::from_secs(60),
            unsubscribe_backoff: Duration::from_secs(10),

            target_peers: 300,
            max_priority_peers: 500,
            target_dialled_peers: 60,
            discovery_query_interval: Duration::from_secs(5),
            banned_ip_ttl: Duration::from_secs(3600),
            ip_ban_threshold: 5,
            banned_peer_ttl: Duration::from_secs(3600),
        }
    }
}

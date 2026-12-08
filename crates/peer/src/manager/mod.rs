//! Peer manager: consumes `PeerEvent`, maintains per-peer state + scoring,
//! emits `PeerControl`. Counters-only on the hot path; all score math +
//! mesh decisions live in `tick` and the `sweep` it schedules.

use std::{
    net::IpAddr,
    time::{Duration, Instant},
};

use flux_profiler::timed;
use fxhash::FxHashMap;
use pending_announcements::PendingAnnouncements;
use silver_common::{
    AgentString, ForkName, GossipDomain, GossipTopic, P2pSend, PeerConnectionId, PeerControl,
    PeerEvent, PeerId, RpcOutbound, RpcSeverity, StreamProtocol, SyncUpdate,
    ssz_view::{METADATA_SIZE, MetadataView, STATUS_V2_SIZE},
};
use silver_config::{ScoreParams, SyncingConfig, TrustedPeer};

use crate::{
    counters::GossipFlowCounters,
    database::PeerDatabase,
    state::{ArchivedState, IpPrefix, MsgIdMap, PartialCapabilities},
};

pub(crate) mod admission;
pub(crate) mod attempts;
pub(crate) mod mesh;
mod partial;
pub(crate) mod peers;
pub(crate) mod promises;
pub use partial::PartialPeer;
mod peer_slots;
mod pending_announcements;
pub(crate) mod rpc;
mod subscribers;
mod sweep;
pub use sweep::SweepOutput;
pub(crate) mod sync;

#[cfg(test)]
mod fork_tests;

pub use sync::RejectedRoots;

/// Initial capacity hints — chosen so normal steady-state activity doesn't
/// rehash. Undersizing is fine correctness-wise; this is a perf nudge.
const PEERS_CAP: usize = 256;

const IP_COLOC_CAP: usize = 128;

const ARCHIVE_CAP: usize = 512;

const DIAL_FAILURE_BACKOFF: Duration = Duration::from_secs(3600);

/// Disconnect reason for a QUIC-level close with no Goodbye received.
const TRANSPORT_DISCONNECT: &str = "transport";

const SHORT_LIVED_CONNECTION: Duration = Duration::from_secs(30);

const SHORT_LIVED_DIAL_BACKOFF: Duration = Duration::from_secs(15 * 60);

/// Goodbye reason shared with lighthouse/prysm: routine excess-peer shed,
/// and the remote is expected back.
const GOODBYE_TOO_MANY_PEERS: u64 = 129;
/// Deadweight shed: at most this many idle peers per tick, collected during
/// the rescore pass so no extra walk of the population is needed.
const MAX_IDLE_GOODBYES: usize = 32;
/// A connection has to be around this long before "no mesh, no score" reads
/// as deadweight rather than a peer we simply haven't grafted yet.
const IDLE_PEER_MIN_AGE: Duration = Duration::from_secs(30 * 60);
/// Scores at or below this value are indistinguishable from idle noise.
const IDLE_PEER_MAX_SCORE: f64 = 0.1;

pub struct PeerManager {
    local_peer_id: PeerId,

    peers: peer_slots::PeerSlots,

    subscribers: subscribers::TopicSubscribers,

    /// Live-connection index: `PeerId` → connection handle. Mirrors `peers`
    /// exactly (unlike the database's `by_peer_id`, which maps to persistent
    /// records that outlive the connection).
    peers_by_id: FxHashMap<PeerId, PeerConnectionId>,

    /// In-progress dials, mapping PeerId to when the dial was initiated.
    dialing: FxHashMap<PeerId, Instant>,

    /// Counters persisted across reconnect by PeerId. GC'd on tick.
    archived: FxHashMap<PeerId, ArchivedState>,

    /// IP colocation index for P6. Prefix → list of live connection handles.
    ip_colocations: FxHashMap<IpPrefix, Vec<PeerConnectionId>>,

    /// Topics we subscribe to ourselves. Drives SUBSCRIBE emission on new
    /// peers and mesh-management decisions.
    our_topics: Vec<GossipTopic>,
    /// Bumped whenever `our_subscriptions` changes.
    subscriptions_generation: u64,

    /// Our mesh per topic: connections we've grafted onto. May exceed d_high
    /// between heartbeats; trimmed back to d by `ensure_mesh_capped`. Split
    /// by fork digest during a transition (see `mesh::TopicMeshes`).
    mesh: FxHashMap<GossipTopic, mesh::TopicMeshes>,

    /// Outstanding IHAVE→IWANT promises, keyed by `MessageId`. Each entry
    /// holds every (conn, deadline) that has promised that id. Any one
    /// peer's delivery via `PeerEvent::NewGossip` clears the entry for all
    /// of them — broken-promise penalty only applies if the message never
    /// arrives from anyone by `iwant_followup`.
    promises: MsgIdMap<Vec<(PeerConnectionId, Instant)>>,

    recent_deliveries: MsgIdMap<promises::RecentDelivery>,
    column_deliveries: partial::ColumnDeliveries,

    /// Our current fork digest, set by the consumer at startup and rotated
    /// across hard-fork boundaries. `None` disables the fork-digest filter
    /// on `DiscNodeFound` (useful for tests; production should always set
    /// it). Compared against the leading 4 bytes of an ENR's `eth2` field.
    our_fork_digest: Option<[u8; 4]>,

    /// Current and optional neighbouring gossip domain, independent of
    /// discovery history.
    active_gossip_digests: [Option<[u8; 4]>; 2],
    active_gossip_domains: [Option<GossipDomain>; 2],

    /// The digest we advertised before the last fork.
    previous_fork_digest: Option<[u8; 4]>,

    /// Session-level blacklist of rejected block + finalized roots. Inserted
    /// from beacon-state's `BlockRejected`; queried by Status validation
    /// and target selection.
    rejected: RejectedRoots,

    /// Tunables for target selection + blacklist caps.
    pub(crate) syncing: SyncingConfig,

    /// The `SyncEngine`-selected sync target, fed in via `set_sync_target`.
    /// Read by `pick_sync_peer` to match candidate peers; `Following` until the
    /// engine selects one.
    current_target: SyncUpdate,

    /// SSZ Bitvector[64] of attestation subnets we need peers on: the ones
    /// we subscribe to plus the duty subnets we only publish on. Matched
    /// bitwise against an ENR's `attnets` to find peers covering them.
    required_attnets: [u8; 8],
    /// SSZ Bitvector[N] of sync-committee subnets we subscribe to (same
    /// scheme as `required_attnets`). N is small — the eth2 spec uses 4 —
    /// and the wire encoding is one byte; we keep that one byte here too.
    required_syncnets: u8,
    /// Subnets still short of `d` peers after the last sweep: a mesh we ran
    /// out of connected subscribers to fill, or a duty subnet with too few
    /// subscribers to publish to. Same bit layout as `required_*`; peers
    /// covering one of these dial past the ordinary caps.
    deficit_attnets: [u8; 8],
    deficit_syncnets: u8,
    deficit_columns: u128,
    /// Attestation subnets where a local validator publishes: they need
    /// subscribed peers for fanout, not a mesh.
    duty_attnets: u64,

    /// IPs of peers we've graylisted out, keyed by ban time. Discovery hits
    /// matching one of these IPs are dropped before we issue a dial. Entries
    /// expire after `params.banned_ip_ttl` — IP-level bans have higher
    /// false-positive blast radius than PeerId-level archive entries
    /// (NAT/CGN) so this TTL is tuned independently of `archived_ttl`.
    banned_ips: FxHashMap<IpAddr, Instant>,

    /// Per-IP count of recent peer-level evictions, plus the time of the
    /// most recent bump. When the count crosses `params.ip_ban_threshold`
    /// the IP gets promoted into `banned_ips`. Counts age out with the
    /// same TTL as `banned_ips` (sliding-window).
    ip_eviction_counts: FxHashMap<IpAddr, (u32, Instant)>,

    /// PeerIds we've graylist-banned, keyed by ban time. Drives discovery
    /// filtering and the `Unban` emission once `banned_peer_ttl` elapses.
    banned_peers: FxHashMap<PeerId, Instant>,

    /// Dial backoff from a received Goodbye, keyed to the expiry instant;
    /// tier per code via `goodbye_dial_backoff`. Their inbound stays welcome.
    remote_banned_peers: FxHashMap<PeerId, Instant>,

    pending_announcements: PendingAnnouncements,

    params: ScoreParams,

    /// Last heartbeat rollover time. When `now - last_heartbeat >=
    /// heartbeat_interval`, per-heartbeat counters reset + mesh revised.
    last_heartbeat: Instant,

    last_opportunistic_graft: Instant,

    /// Last score-decay application. Gated to `score_decay_interval` (one
    /// slot) so the gossipsub-canonical `*_decay` constants apply at their
    /// calibrated cadence.
    last_decay: Instant,

    /// Last `DiscoverNodes` emission. Throttles repeat queries while we're
    /// under target.
    last_discovery: Instant,

    /// Database of peers
    pub(crate) database: PeerDatabase,

    /// Our local beacon status and metadata.
    status: Option<[u8; STATUS_V2_SIZE]>,
    metadata: [u8; METADATA_SIZE],
    /// Advertised from boot although their topics subscribe only once
    /// Following.
    long_lived_syncnets: u8,
    earliest_available_slot: u64,

    /// Our data-column custody set (bitmask of column indices), derived from
    /// node_id + CGC. Used to fetch columns by range alongside syncing
    /// `BlocksByRange`.
    pub(crate) custody_columns: u128,

    /// Slot of the highest block BS has imported (`last_applied`), from the
    /// `latest_block_slot` on the Status event. Used by the data-column peer
    /// picker (`collect_column_candidates`) for earliest-available gating.
    pub(crate) local_head_imported_slot: u64,

    pub(crate) outbound_attempts: Vec<attempts::OutboundAttempt>,
    /// `(request_id, peer, delivered)` per *logical* request that has ended —
    /// drained by the control tile into the sync engine.
    pub(crate) finished_requests: Vec<(u64, PeerConnectionId, bool)>,
    /// `(request_id, peer)` for each by-root attempt that completed cleanly
    /// with zero response chunks.
    pub(crate) empty_attempts: Vec<(u64, PeerConnectionId)>,
    /// Reused across column fan-outs.
    column_candidates: Vec<rpc::ColumnCandidate>,
    sweep_work: sweep::SweepWork,
}

impl PeerManager {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        local_peer_id: PeerId,
        mut trusted_peers: Vec<TrustedPeer>,
        our_topics: Vec<GossipTopic>,
        params: ScoreParams,
        syncing: SyncingConfig,
        fork_digest: [u8; 4],
        metadata: [u8; METADATA_SIZE],
        custody_columns: u128,
    ) -> Self {
        let now = Instant::now();
        let mesh = our_topics
            .iter()
            .map(|t| (*t, mesh::TopicMeshes::single(fork_digest, params.d_high as usize)))
            .collect();
        let (required_attnets, required_syncnets) = build_subnet_masks(&our_topics);
        let rejected = RejectedRoots::new(syncing.rejected_cap);

        let mut database = PeerDatabase::default();
        trusted_peers.drain(..).for_each(|peer| {
            silver_log::info!(
                quic = ?peer.enr.quic4_socket(),
                dial_addr = ?peer.dial_address.as_ref().map(|dial| dial.addr),
                "adding trusted peer"
            );
            database.add_trusted_peer(peer);
        });

        Self {
            // Connection ids are recycled quinn-proto slab indices, and the
            // transport refuses inbound past `max_connections`; the factor 2
            // covers trusted inbound, dials and draining connections.
            peers: peer_slots::PeerSlots::new(2 * params.max_connections()),
            subscribers: subscribers::TopicSubscribers::default(),
            peers_by_id: FxHashMap::with_capacity_and_hasher(PEERS_CAP, Default::default()),
            dialing: FxHashMap::with_capacity_and_hasher(64, Default::default()),
            archived: FxHashMap::with_capacity_and_hasher(ARCHIVE_CAP, Default::default()),
            ip_colocations: FxHashMap::with_capacity_and_hasher(IP_COLOC_CAP, Default::default()),
            local_peer_id,
            our_topics,
            subscriptions_generation: 0,
            mesh,
            promises: MsgIdMap::with_capacity_and_hasher(4096, Default::default()),
            recent_deliveries: MsgIdMap::with_capacity_and_hasher(4096, Default::default()),
            column_deliveries: partial::ColumnDeliveries::new(),
            banned_ips: FxHashMap::with_capacity_and_hasher(64, Default::default()),
            ip_eviction_counts: FxHashMap::with_capacity_and_hasher(64, Default::default()),
            banned_peers: FxHashMap::with_capacity_and_hasher(128, Default::default()),
            remote_banned_peers: FxHashMap::with_capacity_and_hasher(128, Default::default()),
            pending_announcements: PendingAnnouncements::default(),
            our_fork_digest: Some(fork_digest),
            active_gossip_digests: [Some(fork_digest), None],
            active_gossip_domains: [Some(GossipDomain::new(fork_digest, ForkName::Fulu)), None],
            previous_fork_digest: None,
            rejected,
            syncing,
            current_target: SyncUpdate::Following,
            required_attnets,
            required_syncnets,
            deficit_attnets: [0u8; 8],
            deficit_syncnets: 0,
            deficit_columns: 0,
            duty_attnets: 0,
            params,
            last_heartbeat: now,
            last_opportunistic_graft: now,
            last_decay: now,
            last_discovery: now,
            database,
            status: None,
            long_lived_syncnets: MetadataView::syncnets(&metadata),
            metadata,
            earliest_available_slot: u64::MAX,
            custody_columns,
            local_head_imported_slot: 0,
            outbound_attempts: Vec::with_capacity(PEERS_CAP),
            finished_requests: Vec::with_capacity(PEERS_CAP),
            empty_attempts: Vec::with_capacity(PEERS_CAP),
            column_candidates: Vec::with_capacity(PEERS_CAP),
            sweep_work: sweep::SweepWork::default(),
        }
    }

    pub fn peer_metadata_seq(&self, p2p_peer: PeerConnectionId) -> Option<u64> {
        self.database.p2p_metadata_seq(p2p_peer)
    }

    pub fn handle_event(
        &mut self,
        event: PeerEvent,
        now: Instant,
        emit: &mut impl FnMut(PeerControl),
    ) {
        self.handle_event_with_partial(event, now, false, emit);
    }

    #[timed]
    pub fn handle_event_with_partial(
        &mut self,
        event: PeerEvent,
        now: Instant,
        partial_serving: bool,
        emit: &mut impl FnMut(PeerControl),
    ) {
        if let Some(conn) = PendingAnnouncements::connection_of(&event) &&
            !self.peers.contains_key(&conn)
        {
            self.pending_announcements.hold(conn, event);
            return;
        }
        match event {
            PeerEvent::P2pNewConnection { p2p_peer_id, peer_id_full, ip, port, local_dial } => {
                self.on_connected(p2p_peer_id, peer_id_full, ip, port, now, emit, local_dial);
                for held in self.pending_announcements.take(p2p_peer_id) {
                    self.handle_event_with_partial(held, now, partial_serving, emit);
                }
            }
            PeerEvent::P2pDisconnect { p2p_peer, peer_id } => {
                self.pending_announcements.forget(p2p_peer);
                let was_dialing = self.dialing.remove(&peer_id).is_some();
                let was_connected =
                    self.on_disconnected(p2p_peer, now, TRANSPORT_DISCONNECT, emit).is_some();
                // Dial died pre-handshake (zombie): the sweep won't see the
                // removed `dialing` entry, so arm the failure backoff here.
                if was_dialing && !was_connected {
                    self.database.dial_failed(&peer_id, now + DIAL_FAILURE_BACKOFF);
                }
            }
            PeerEvent::P2pCannotCreateStream { p2p_peer, stream_gone, .. } => {
                if stream_gone {
                    // Their teardown raced our (possibly late) response —
                    // not peer misbehaviour. Counted, not penalised.
                    crate::PeerCounters::ResponseStreamGone.inc();
                } else {
                    crate::PeerCounters::StreamCreditExhausted.inc();
                    self.add_behaviour_penalty(p2p_peer, 1.0, "stream credit exhausted");
                }
            }
            // The path's word on how far behind it is, not the peer's doing.
            PeerEvent::P2pGossipBacklog { p2p_peer, high, bytes, wait_ms, drain_ms } => {
                silver_log::debug!(?p2p_peer, high, bytes, wait_ms, drain_ms, "gossip backlog");
            }
            PeerEvent::P2pOutboundMessageDropped { p2p_peer, protocol, msg } => {
                // Rejections and queue evictions release request capacity here.
                // Drops alone aren't peer misbehaviour: squared P7 penalties
                // would graylist the mesh during a local uplink stall.
                let rpc_request = if let P2pSend::Rpc(RpcOutbound::Request(ref req)) = msg {
                    let release = if attempts::is_tracked_sync_protocol(protocol) {
                        self.finish_attempt(req.application_id, p2p_peer, protocol, false)
                    } else {
                        true
                    };
                    if release {
                        self.release_outbound_in_flight(p2p_peer, protocol);
                    }
                    true
                } else {
                    false
                };
                silver_log::debug!(?p2p_peer, ?protocol, rpc_request, "outbound message dropped");
                self.disconnect_after_failed_goodbye(p2p_peer, protocol, emit);
            }
            PeerEvent::P2pStreamClosed { stream_id, application_id } => {
                // Premature close on an outgoing request-response stream —
                // the peer FIN'd or RST'd before the response terminator
                // (`Complete`/`Error`) was observed. `MidTolerance`
                // accumulates a signal without fast-banning over a
                // single flaky session. Gossip / identity streams don't
                // have the same completion model — no penalty. `Unset`
                // means multistream-select hadn't negotiated yet, also
                // skipped (the close there is a protocol-negotiation
                // failure, distinct from a premature RPC termination).
                // Incoming closes are exempt: that's the requester's
                // read-timeout giving up on our slow response — penalising
                // it blames the wrong side.
                let protocol = stream_id.protocol();
                if protocol.is_request_response() && protocol != StreamProtocol::Unset {
                    silver_log::warn!(
                        ?protocol,
                        incoming = stream_id.is_incoming(),
                        "stream close misbehaviour"
                    );
                    if !stream_id.is_incoming() {
                        // Tracked sync protocols release capacity only for a
                        // live attempt. A late close cannot fail or undercount
                        // a later request.
                        let release = if attempts::is_tracked_sync_protocol(protocol) {
                            application_id.is_some_and(|id| {
                                self.finish_attempt(id, stream_id.peer(), protocol, false)
                            })
                        } else {
                            true
                        };
                        if release {
                            self.on_rpc_misbehaviour(
                                stream_id.peer(),
                                RpcSeverity::MidTolerance,
                                "premature rpc stream close",
                            );
                            self.release_outbound_in_flight(stream_id.peer(), protocol);
                        }
                    }
                }
            }
            PeerEvent::P2pGossipTopicSubscribe { p2p_peer, topic, digest } => {
                self.on_subscribe(p2p_peer, topic, digest, now, emit);
            }
            PeerEvent::P2pGossipTopicUnsubscribe { p2p_peer, topic, digest } => {
                self.on_unsubscribe(p2p_peer, topic, digest, now, emit);
            }
            PeerEvent::P2pGossipExtensions { p2p_peer, partial_messages } => {
                if let Some(peer) = self.peers.get_mut(&p2p_peer) {
                    peer.partial_extensions = partial_messages;
                }
            }
            PeerEvent::P2pGossipPartialCaps {
                p2p_peer,
                digest,
                subnet,
                requests,
                supports_sending,
            } => {
                if let Some(peer) = self.peers.get_mut(&p2p_peer) &&
                    let Some(caps) = peer
                        .subscriptions
                        .get_mut(&(digest, GossipTopic::DataColumnSidecar(subnet)))
                {
                    *caps = PartialCapabilities {
                        requests,
                        supports_sending: requests || supports_sending,
                    };
                }
            }
            PeerEvent::P2pGossipTopicGraft { p2p_peer, topic, digest } => {
                self.on_remote_graft(p2p_peer, topic, digest, now, emit);
            }
            PeerEvent::P2pGossipTopicPrune { p2p_peer, topic, digest, backoff_seconds } => {
                self.on_remote_prune(p2p_peer, topic, digest, now, backoff_seconds, emit);
            }
            PeerEvent::GossipDuplicate { p2p_peer, topic, hash, recv_ts } => {
                self.on_gossip_duplicate(p2p_peer, topic, hash, recv_ts);
            }
            PeerEvent::P2pGossipWant { p2p_peer, hash, tcache, traffic } => {
                self.on_iwant_received(p2p_peer, hash, tcache, traffic, emit);
            }
            PeerEvent::P2pGossipDontWant { p2p_peer, hash } => {
                self.on_idontwant_received(p2p_peer, hash);
            }
            PeerEvent::P2pGossipInvalidMsg { p2p_peer, topic, hash: _ } => {
                crate::PeerCounters::GossipInvalidMsg.inc();
                GossipFlowCounters::rejected(topic);
                self.add_invalid_delivery(p2p_peer, topic);
            }
            PeerEvent::P2pGossipOutOfRange { p2p_peer, topic: _ } => {
                crate::PeerCounters::GossipOutOfRange.inc();
                self.add_out_of_range_delivery(p2p_peer);
            }
            PeerEvent::ColumnVerdict { p2p_peer, block_root, column, recv_ts, accepted } => {
                self.on_column_verdict(p2p_peer, block_root, column, recv_ts, accepted, now);
            }
            PeerEvent::P2pGossipInvalidControl { p2p_peer } => {
                crate::PeerCounters::GossipInvalidControl.inc();
                self.add_behaviour_penalty(p2p_peer, 1.0, "invalid gossip control message");
            }
            PeerEvent::P2pGossipInvalidFrame { p2p_peer } => {
                crate::PeerCounters::GossipInvalidFrame.inc();
                self.add_behaviour_penalty(p2p_peer, 1.0, "invalid gossip frame");
            }
            PeerEvent::DiscNodeFound { enr, reload: _ } => {
                self.on_disc_node_found(enr, now, emit);
            }
            PeerEvent::LocalEnr { .. } => {}
            PeerEvent::DiscExternalAddress { address: _, seq } => {
                // update metadata seq number so that it matches ENR
                let seq = seq.max(MetadataView::seq_number(&self.metadata));
                self.metadata[..8].copy_from_slice(&seq.to_le_bytes());
            }
            PeerEvent::NewGossip { p2p_peer, topic, msg_hash, recv_ts, idontwant } => {
                self.on_new_gossip(p2p_peer, topic, msg_hash, recv_ts, idontwant, emit);
            }
            PeerEvent::OutboundIHave { topic, digest, msg_count: _, protobuf } => {
                self.on_outbound_ihave(topic, digest, protobuf, partial_serving, emit);
            }
            PeerEvent::OutboundIWant { p2p_peer, iwant } => {
                self.on_outbound_iwant(p2p_peer, iwant, emit);
            }
            PeerEvent::SendGossip {
                originator_stream_id,
                topic,
                domain,
                ssz_cache: _,
                msg_hash,
                recv_ts: _,
                protobuf,
                ssz: _,
            } => {
                // TODO recv_ts elapsed metric
                self.on_send_gossip(
                    originator_stream_id.peer(),
                    msg_hash,
                    topic,
                    domain.digest(),
                    protobuf,
                    partial_serving,
                    emit,
                );
            }
            PeerEvent::RpcServeOutcome {
                p2p_peer,
                protocol,
                units_total,
                units_sent,
                missing,
                first_chunk_ms,
                elapsed_ms,
            } => {
                let user_agent =
                    self.peers.get(&p2p_peer).map(|p| p.user_agent).unwrap_or_default();
                silver_log::info!(
                    ?p2p_peer,
                    ?protocol,
                    units_total,
                    units_sent,
                    missing,
                    first_chunk_ms,
                    elapsed_ms,
                    user_agent = user_agent.as_str(),
                    "rpc serve outcome"
                );
            }
            PeerEvent::RpcMisbehaviour { p2p_peer, severity, offence } => {
                self.on_rpc_misbehaviour(p2p_peer, severity, offence.as_str());
            }
            PeerEvent::P2pPeerStatus { p2p_peer, status_ssz } => {
                silver_log::trace!(?p2p_peer, "Got peer status");
                self.on_p2p_peer_status(p2p_peer, status_ssz);
            }
            PeerEvent::P2pPeerMetadata { p2p_peer, metadata_ssz } => {
                silver_log::trace!(?p2p_peer, "Got peer metadata");
                self.database.p2p_metadata(p2p_peer, metadata_ssz)
            }
            PeerEvent::P2pPeerGoodbye { p2p_peer, status } => {
                self.on_p2p_peer_goodbye(p2p_peer, now, status, emit);
            }
            PeerEvent::P2pPeerIdentity { p2p_peer, identify } => {
                silver_log::trace!(?p2p_peer, ?identify, "Got peer identify");
                if let Some(peer) = self.peers.get_mut(&p2p_peer) {
                    peer.user_agent = AgentString::new(identify.user_agent());
                }
                self.database.add_p2p_identify(p2p_peer, identify)
            }
            PeerEvent::EarliestSlot(slot) => {
                self.earliest_available_slot = slot;
            }
        }
    }

    /// The periodic sweep: heartbeat rollover and score decay when due, then
    /// rescore and population management. Its per-peer work runs at the
    /// next `sweep`.
    pub fn tick(&mut self, now: Instant) {
        // Mesh entries persist (empty vecs stay), so refreshing the gauges
        // here rather than at each mutation is exact.
        for (topic, meshes) in &self.mesh {
            crate::counters::GossipTopicCounters::mesh(*topic, meshes.total());
        }
        if now.saturating_duration_since(self.last_heartbeat) >= self.params.heartbeat_interval {
            self.heartbeat(now);
            self.sweep_work.reset_heartbeat = true;
            self.last_heartbeat = now;
        }
        // `score_decay_interval` is one slot, the cadence the `*_decay`
        // constants are calibrated for.
        if now.saturating_duration_since(self.last_decay) >= self.params.score_decay_interval {
            self.sweep_work.decay = true;
            self.last_decay = now;
        }
        self.sweep_work.rescore = true;
    }

    pub fn schedule_ping(&mut self) {
        self.sweep_work.ping = true;
    }

    /// Runs while syncing too: peers use our advancing finalized and head to
    /// score us, and suppressing it would let their view rot.
    pub fn schedule_status(&mut self) {
        self.sweep_work.status = true;
    }

    pub fn schedule_persist(&mut self) {
        self.sweep_work.persist = true;
    }

    /// An entry expiring here is a dial that failed or timed out: a connect
    /// leaves `dialing` in `on_connected`.
    fn expire_dials(&mut self, now: Instant) {
        let database = &mut self.database;
        self.dialing.retain(|peer_id, &mut time| {
            if now.saturating_duration_since(time) < std::time::Duration::from_secs(15) {
                true
            } else {
                database.dial_failed(peer_id, now + DIAL_FAILURE_BACKOFF);
                false
            }
        });
    }

    // ── Lifecycle ───────────────────────────────────────────────────────
}

/// Build SSZ Bitvector[64] / Bitvector[N≤8] masks from `our_topics`. Each
/// `BeaconAttestation(N)` flips bit N in the 64-bit attnet mask; each
/// `SyncCommittee(N)` flips bit N in the syncnet byte. Computed at
/// construction and recomputed by `activate_topics`.
fn build_subnet_masks(our_topics: &[GossipTopic]) -> ([u8; 8], u8) {
    let mut attnets = [0u8; 8];
    let mut syncnets = 0u8;
    for t in our_topics {
        match t {
            GossipTopic::BeaconAttestation(n) => {
                let n = *n as usize;
                if n < 64 {
                    attnets[n / 8] |= 1 << (n % 8);
                }
            }
            GossipTopic::SyncCommittee(n) => {
                let n = *n;
                if n < 8 {
                    syncnets |= 1 << n;
                }
            }
            _ => {}
        }
    }
    (attnets, syncnets)
}

/// Shared test harness for the `manager` submodules: a manager wired to
/// defaults, the `PeerControl` sink every handler emits into, and the two
/// events (`connect`, local status) that most tests open with.
#[cfg(test)]
pub(crate) mod fixture {
    use silver_common::{IpBytes, Keypair, PeerStatus, ssz_view::StatusView};

    use super::*;

    /// Owns the captured `PeerControl` stream for a test. Tests push into
    /// `cap.0` via an ad-hoc `|c| cap.0.push(c)` closure passed to
    /// `handle_event`/`tick`.
    #[derive(Default)]
    pub(crate) struct Captured(pub(crate) Vec<PeerControl>);

    pub(crate) fn fixture(
        our_topics: Vec<GossipTopic>,
        params: ScoreParams,
    ) -> (PeerManager, Captured) {
        (
            PeerManager::new(
                peer_id(99),
                vec![],
                our_topics,
                params,
                SyncingConfig::default(),
                [0u8; 4],
                [0u8; METADATA_SIZE],
                0,
            ),
            Captured::default(),
        )
    }

    pub(crate) fn peer_id(seed: u8) -> PeerId {
        let mut bytes = [0u8; 32];
        bytes[0] = seed;
        bytes[31] = 1;
        Keypair::from_secret(&bytes).unwrap().peer_id()
    }

    pub(crate) fn connection_id(index: usize) -> PeerConnectionId {
        PeerConnectionId::new(index, 0)
    }

    pub(crate) fn connect(
        mgr: &mut PeerManager,
        cap: &mut Captured,
        conn: PeerConnectionId,
        seed: u8,
        now: Instant,
    ) {
        mgr.handle_event(
            PeerEvent::P2pNewConnection {
                p2p_peer_id: conn,
                peer_id_full: peer_id(seed),
                ip: IpBytes::V4([10, 0, 0, seed]),
                port: 4000 + seed as u16,
                local_dial: false,
            },
            now,
            &mut |c| cap.0.push(c),
        );
    }

    pub(crate) fn status_v2_ssz(
        fork_digest: [u8; 4],
        finalized_root: [u8; 32],
        finalized_epoch: u64,
        head_root: [u8; 32],
        head_slot: u64,
    ) -> [u8; silver_common::ssz_view::STATUS_V2_SIZE] {
        let mut b = [0u8; silver_common::ssz_view::STATUS_V2_SIZE];
        b[0..4].copy_from_slice(&fork_digest);
        b[4..36].copy_from_slice(&finalized_root);
        b[36..44].copy_from_slice(&finalized_epoch.to_le_bytes());
        b[44..76].copy_from_slice(&head_root);
        b[76..84].copy_from_slice(&head_slot.to_le_bytes());
        b
    }

    pub(crate) fn make_status_v2(
        fork_digest: [u8; 4],
        finalized_root: [u8; 32],
        finalized_epoch: u64,
        head_root: [u8; 32],
        head_slot: u64,
    ) -> PeerStatus {
        PeerStatus::V2(status_v2_ssz(
            fork_digest,
            finalized_root,
            finalized_epoch,
            head_root,
            head_slot,
        ))
    }

    pub(crate) fn send_status(
        mgr: &mut PeerManager,
        cap: &mut Captured,
        peer: PeerConnectionId,
        status: PeerStatus,
    ) {
        let now = Instant::now();
        mgr.handle_event(
            PeerEvent::P2pPeerStatus { p2p_peer: peer, status_ssz: status },
            now,
            &mut |c| cap.0.push(c),
        );
    }

    /// Set local status + imported tip together, as the controller does from a
    /// real Status event.
    pub(crate) fn set_local(mgr: &mut PeerManager, ssz: [u8; STATUS_V2_SIZE]) {
        mgr.set_local_head_imported(StatusView::head_slot(&ssz));
        mgr.set_status(ssz);
    }

    impl PeerManager {
        /// The control loop's order: record the periodic work, then run it.
        pub(crate) fn run_tick(&mut self, now: Instant, emit: &mut impl FnMut(PeerControl)) {
            self.tick(now);
            self.run_sweep(now, emit);
        }

        pub(crate) fn run_sweep(&mut self, now: Instant, emit: &mut impl FnMut(PeerControl)) {
            self.sweep(now, &mut |output| {
                if let SweepOutput::Control(control) = output {
                    emit(control);
                }
            });
        }
    }
}

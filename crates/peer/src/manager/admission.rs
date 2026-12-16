//! Who we let in and who we keep out: discovery hits filtered to dialable
//! candidates, redials of peers we already know, over-population trimming,
//! and the graylist — eviction, the bans it feeds, and their expiry.

use std::{
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

use flux_profiler::timed;
use fxhash::FxHashMap;
use silver_common::{
    Enr, P2pSend, PeerConnectionId, PeerControl, PeerId, RpcOutbound, RpcRequestOutbound,
    RpcSeverity, StreamProtocol,
};

use super::{GOODBYE_TOO_MANY_PEERS, IDLE_PEER_MAX_SCORE, IDLE_PEER_MIN_AGE, PeerManager};
use crate::{database::PeerRecord, state::IpPrefix};

const GOODBYE_CLIENT_SHUTDOWN: u64 = 1;

/// One host or subnet cannot supply the peers this node chooses for itself.
const MAX_DIALLED_PER_PREFIX: u32 = 2;

const REMOTE_BAN_TTL: Duration = Duration::from_secs(12 * 3600);

impl PeerManager {
    pub(super) fn ban_disc_peer(
        &mut self,
        peer_id: PeerId,
        now: Instant,
        emit: &mut impl FnMut(PeerControl),
    ) {
        // A trusted peer's ENR is the configured one, stale after every fork digest
        // change.
        if self.database.by_peer_id(&peer_id).is_some_and(|record| record.is_trusted) {
            return;
        }
        if self.banned_peers.insert(peer_id, now).is_none() {
            crate::PeerCounters::PeersBanned.inc();
            emit(PeerControl::Ban { p2p: peer_id });
        }
    }

    /// Discovery surfaced a candidate peer: filter (fork digest, bans,
    /// backoffs, QUIC support) and ingest into the database. Dialing is
    /// `redial_known_peers`'s — the next tick picks the record up.
    #[timed]
    pub(super) fn on_disc_node_found(
        &mut self,
        enr: Enr,
        dial_addr: Option<SocketAddr>,
        now: Instant,
        emit: &mut impl FnMut(PeerControl),
    ) {
        // 1. Fork-digest gate. Spec-conformant CL nodes always advertise `eth2`;
        //    missing-or-mismatched is a drop (matches lighthouse).
        if let Some(my_digest) = self.our_fork_digest {
            match enr.eth2() {
                Some(eth2) => {
                    if !self.is_our_fork_digest(&eth2[..4]) {
                        crate::PeerCounters::DiscDroppedForkDigest.inc();
                        silver_log::warn!(
                            theirs = hex::encode(&eth2[..4]),
                            ours = hex::encode(my_digest),
                            ?enr,
                            "fork digest mismatch"
                        );
                        self.ban_disc_peer(
                            PeerId::from_secp256k1_pubkey(&enr.public_key().serialize()),
                            now,
                            emit,
                        );
                        return;
                    }
                }
                None => {
                    crate::PeerCounters::DiscDroppedForkDigest.inc();
                    silver_log::trace!("Not a beacon node, no eth2");
                    self.ban_disc_peer(
                        PeerId::from_secp256k1_pubkey(&enr.public_key().serialize()),
                        now,
                        emit,
                    );
                    return;
                }
            }
        }

        // 2. IP-ban gate.
        let ip = dial_addr.map(|addr| addr.ip());
        if let Some(ip) = ip &&
            self.banned_ips.contains_key(&ip)
        {
            crate::PeerCounters::DiscDroppedBanned.inc();
            silver_log::warn!(?ip, "peer with banned ip");
            return;
        }

        // 3. Check if already have this node, or ban applies at PeerId level.
        let compressed = enr.public_key().serialize();
        let peer_id = PeerId::from_secp256k1_pubkey(&compressed);
        if self.banned_peers.contains_key(&peer_id) {
            crate::PeerCounters::DiscDroppedBanned.inc();
            silver_log::warn!(?peer_id, "banned peer id");
            return;
        }
        if self.remote_banned_peers.contains_key(&peer_id) {
            crate::PeerCounters::DiscDroppedRemoteBan.inc();
            silver_log::debug!(?peer_id, "remote-banned peer id; dial backoff");
            return;
        }
        if enr.quic4_socket().is_none_or(|addr| addr.port() == 0) &&
            enr.quic6_socket().is_none_or(|addr| addr.port() == 0)
        {
            silver_log::debug!(udp4=?enr.udp4(), udp6=enr.udp6(), tcp4=?enr.tcp4(), tcp6=enr.tcp6(), "Peer does not support quic");
            self.ban_disc_peer(peer_id, now, emit);
            return;
        }

        silver_log::debug!(id=?enr.node_id(), ?enr, "new node");

        self.database.add_verified_enr(enr, dial_addr, &self.dialing);
    }

    /// Live peer state follows too, so an already connected member is
    /// trusted at once.
    pub fn trust_cluster_member(&mut self, peer_id: PeerId, addr: SocketAddr) {
        self.database.trust_cluster_member(peer_id, addr);
        self.set_live_trust(&peer_id, true);
        // A key banned as an ordinary peer can come back as a member.
        self.banned_peers.remove(&peer_id);
        self.remote_banned_peers.remove(&peer_id);
    }

    pub fn poll_dial_addresses(&mut self, emit: &mut impl FnMut(PeerControl)) {
        self.database.poll_dial_addresses(|peer_id, addr| {
            silver_log::info!(?peer_id, ?addr, "trusted peer dial address resolved to a new ip");
            emit(PeerControl::TrustedPeerIp { peer_id, ip: addr.ip() });
        });
    }

    pub fn untrust_cluster_member(&mut self, peer_id: &PeerId) {
        self.database.untrust_cluster_member(peer_id);
        let trusted = self.database.by_peer_id(peer_id).is_some_and(|record| record.is_trusted);
        self.set_live_trust(peer_id, trusted);
    }

    fn set_live_trust(&mut self, peer_id: &PeerId, trusted: bool) {
        if let Some(state) = self.peers_by_id.get(peer_id).and_then(|conn| self.peers.get_mut(conn))
        {
            state.is_trusted = trusted;
        }
    }

    /// The sole dial issuer: connects disconnected-but-known peers from the
    /// database up to `target_peers`, or `max_priority_peers` for candidates
    /// covering a subnet/custody column we need. Below
    /// `target_dialled_peers`, any candidate dials up to `max_connections`:
    /// inbound peers cannot crowd out our own choices. Discovery only feeds
    /// the database; this loop dials on the next tick.
    #[timed]
    pub fn redial_known_peers(&mut self, now: Instant, emit: &mut impl FnMut(PeerControl)) {
        // Trusted peers are redialled however full the node is: a lost cluster
        // member would otherwise stay lost.
        for record in self.database.trusted_redial_candidates(now) {
            let Some((peer_id, addr)) = self.dial_target(record) else {
                continue;
            };
            silver_log::info!(?addr, "dialling trusted peer");
            self.dialing.insert(peer_id, now);
            emit(PeerControl::P2pDial { p2p: peer_id, addr });
        }

        let mut connected = self.peers.len() + self.dialing.len();
        let mut dialled = self.dialled_peer_count() + self.dialing.len();
        let priority_cap = self.params.max_priority_peers;
        let deficit_cap = priority_cap + priority_cap / 10;
        // A restart can restore thousands of records. Stop as soon as no
        // remaining peer could qualify under the current subscriptions.
        let mut scan_cap = self.params.target_peers.min(deficit_cap);
        if self.has_subnet_deficit() || self.deficit_columns != 0 {
            scan_cap = deficit_cap;
        } else if self.required_attnets != [0; 8] ||
            self.required_syncnets != 0 ||
            self.custody_columns != 0
        {
            scan_cap = scan_cap.max(priority_cap);
        }
        let dialled_deficit_cap = self.params.max_connections();
        let target_dialled = self.params.target_dialled_peers;
        if connected >= scan_cap && (dialled >= target_dialled || connected >= dialled_deficit_cap)
        {
            return;
        }
        let mut dialled_in_prefix = self.dialled_per_public_prefix();
        for record in self.database.redial_candidates(now) {
            let Some(enr) = &record.enr else { continue };
            if self.our_fork_digest.is_some() &&
                enr.eth2().is_none_or(|e| !self.is_our_fork_digest(&e[..4]))
            {
                continue;
            }

            // Three tiers: a peer covering a subnet the sweep could not fill
            // dials into the headroom above `max_priority_peers` — a fresh
            // peer scores 0, and `manage_peers` only trims negatives, so it
            // survives there. A peer merely covering something we subscribe
            // to gets the ordinary priority cap; everyone else stops at
            // `target_peers`.
            let cap = if enr_matches_subnets(
                enr,
                record.custody_groups(),
                self.deficit_attnets,
                self.deficit_syncnets,
                self.deficit_columns,
            ) {
                deficit_cap
            } else if enr_matches_subnets(
                enr,
                record.custody_groups(),
                self.required_attnets,
                self.required_syncnets,
                self.custody_columns,
            ) {
                priority_cap
            } else {
                self.params.target_peers
            };
            let cap = if dialled < target_dialled { cap.max(dialled_deficit_cap) } else { cap };
            if connected >= cap {
                continue;
            }
            let Some((peer_id, addr)) = self.dial_target(record) else { continue };
            let prefix = IpPrefix::of_public(addr.ip());
            if prefix
                .and_then(|prefix| dialled_in_prefix.get(&prefix))
                .is_some_and(|&dialled| dialled >= MAX_DIALLED_PER_PREFIX)
            {
                continue;
            }
            silver_log::debug!(?peer_id, "redialing known peer");
            self.dialing.insert(peer_id, now);
            emit(PeerControl::P2pDial { p2p: peer_id, addr });
            if let Some(prefix) = prefix {
                *dialled_in_prefix.entry(prefix).or_default() += 1;
            }
            connected += 1;
            dialled += 1;
            if connected >= scan_cap && dialled >= target_dialled {
                break;
            }
        }
    }

    /// Counts dials still in flight as well as connected peers.
    fn dialled_per_public_prefix(&self) -> FxHashMap<IpPrefix, u32> {
        let connected = self
            .peers
            .iter()
            .filter(|(_, peer)| peer.local_dialler && !peer.goodbye_sent)
            .map(|(_, peer)| peer.addr);
        let in_flight = self
            .dialing
            .keys()
            .filter_map(|peer_id| self.database.by_peer_id(peer_id)?.dial_addr());

        let mut dialled = FxHashMap::default();
        for addr in connected.chain(in_flight) {
            if let Some(prefix) = IpPrefix::of_public(addr.ip()) {
                *dialled.entry(prefix).or_default() += 1;
            }
        }
        dialled
    }

    fn dial_target(&self, record: &PeerRecord) -> Option<(PeerId, SocketAddr)> {
        let (peer_id, addr) = (record.peer_id?, record.dial_addr()?);
        let barred = self.dialing.contains_key(&peer_id) ||
            self.banned_peers.contains_key(&peer_id) ||
            self.remote_banned_peers.contains_key(&peer_id) ||
            self.banned_ips.contains_key(&addr.ip());
        (!barred).then_some((peer_id, addr))
    }

    /// Trim over-population.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn manage_peers(
        &mut self,
        now: Instant,
        mut negative: [(PeerConnectionId, f64); 256],
        negative_len: usize,
        idle: [PeerConnectionId; 32],
        idle_len: usize,
        pending_goodbyes: usize,
        emit: &mut impl FnMut(PeerControl),
    ) {
        const MAX_GOODBYES_PER_BEAT: usize = 16;
        // Count peers already draining as gone. Otherwise consecutive ticks
        // can schedule more departures than the actual excess while waiting
        // for the network disconnect events to arrive.
        let remaining = self.peers.len().saturating_sub(pending_goodbyes);
        if remaining <= self.params.max_priority_peers {
            return;
        }
        let excess = remaining - self.params.max_priority_peers;

        let candidates = &mut negative[..negative_len];
        candidates.sort_unstable_by(|(_, a), (_, b)| a.total_cmp(b));

        let budget = excess.min(MAX_GOODBYES_PER_BEAT);
        let mut sent = 0;
        let mut dialled = self.dialled_peer_count();
        for (id, _) in candidates.iter() {
            if sent == budget {
                break;
            }
            let Some(peer) = self.peers.get_mut(id) else { continue };
            if peer.goodbye_sent || peer.cached_score >= 0.0 {
                continue;
            }
            peer.goodbye_sent = true;
            dialled -= usize::from(peer.local_dialler);

            let goodbye = RpcOutbound::Request(RpcRequestOutbound {
                application_id: 0,
                peer: *id,
                request: silver_common::RpcRequest::Goodbye(GOODBYE_TOO_MANY_PEERS.to_le_bytes()),
            });

            emit(PeerControl::P2pSend(P2pSend::Rpc(goodbye)));
            sent += 1;
        }

        if sent < budget {
            for id in &idle[..idle_len] {
                if sent == budget {
                    break;
                }
                let Some(peer) = self.peers.get_mut(id) else { continue };
                // `manage_mesh` runs after candidate collection and may have
                // grafted this peer to repair a deficit. Revalidate the full
                // idle predicate at the point of action.
                if peer.goodbye_sent ||
                    peer.cached_score > IDLE_PEER_MAX_SCORE ||
                    now.saturating_duration_since(peer.connected_at) <= IDLE_PEER_MIN_AGE ||
                    peer.topic_stats.values().any(|stats| stats.meshed_since.is_some()) ||
                    (peer.local_dialler && dialled <= self.params.target_dialled_peers)
                {
                    continue;
                }
                peer.goodbye_sent = true;
                dialled -= usize::from(peer.local_dialler);
                let goodbye = RpcOutbound::Request(RpcRequestOutbound {
                    application_id: 0,
                    peer: *id,
                    request: silver_common::RpcRequest::Goodbye(
                        GOODBYE_TOO_MANY_PEERS.to_le_bytes(),
                    ),
                });

                emit(PeerControl::P2pSend(P2pSend::Rpc(goodbye)));
                crate::PeerCounters::IdlePeerGoodbye.inc();
                sent += 1;
            }
        }
    }

    pub(super) fn disconnect_after_failed_goodbye(
        &self,
        conn: PeerConnectionId,
        protocol: StreamProtocol,
        emit: &mut impl FnMut(PeerControl),
    ) {
        if protocol != StreamProtocol::Goodbye {
            return;
        }
        let Some(peer_id) = self.peers.get(&conn).map(|peer| peer.peer_id) else {
            return;
        };
        emit(PeerControl::P2pDisconnect { p2p: peer_id, p2p_connection: conn });
    }

    /// Excludes peers already sent a Goodbye.
    fn dialled_peer_count(&self) -> usize {
        self.peers.iter().filter(|(_, p)| p.counts_as_dialled() && !p.goodbye_sent).count()
    }

    fn has_subnet_deficit(&self) -> bool {
        self.deficit_attnets.iter().any(|&subnets| subnets != 0) || self.deficit_syncnets != 0
    }

    pub(super) fn maybe_request_discovery(
        &mut self,
        now: Instant,
        emit: &mut impl FnMut(PeerControl),
    ) {
        if self.peers.len() >= self.params.target_peers &&
            self.dialled_peer_count() >= self.params.target_dialled_peers &&
            !self.has_subnet_deficit()
        {
            return;
        }
        if now.saturating_duration_since(self.last_discovery) < self.params.discovery_query_interval
        {
            return;
        }
        self.last_discovery = now;
        emit(PeerControl::DiscoverNodes);
    }

    pub(crate) fn on_p2p_peer_goodbye(
        &mut self,
        p2p_peer: PeerConnectionId,
        now: Instant,
        code: u64,
        emit: &mut impl FnMut(PeerControl),
    ) {
        if let Some(peer_record) =
            self.on_disconnected(p2p_peer, now, Self::goodbye_reason(code), emit) &&
            let Some(peer_id) = peer_record.peer_id
        {
            let user_agent = peer_record.identify.as_ref().map(|i| i.user_agent());
            let backoff = Self::goodbye_dial_backoff(code);
            silver_log::info!(
                ?p2p_peer,
                code = Self::goodbye_reason(code),
                ?user_agent,
                ?backoff,
                "received goodbye"
            );
            emit(PeerControl::P2pDisconnect { p2p: peer_id, p2p_connection: p2p_peer });

            if let Some(backoff) = backoff {
                self.remote_banned_peers.insert(peer_id, now + backoff);
            }
        }
        self.remove_live_peer(p2p_peer);
    }

    /// Translate RPC misbehaviour severity into a P5 application-score
    /// delta. Calibrated so a single `Fatal` report drops the peer below the
    /// default `graylist_threshold = -80`, triggering eviction on the next
    /// `tick`. Lighter severities accumulate over time until decay catches
    /// up — same recovery dynamics as gossipsub-domain behaviour penalty.
    pub(crate) fn on_rpc_misbehaviour(
        &mut self,
        conn: PeerConnectionId,
        severity: RpcSeverity,
        offence: &'static str,
    ) {
        let delta = match severity {
            RpcSeverity::Fatal => -200.0,
            RpcSeverity::LowTolerance => -10.0,
            RpcSeverity::MidTolerance => -5.0,
            RpcSeverity::HighTolerance => -2.0,
        };
        crate::PeerCounters::RpcMisbehaviour.inc();
        if let Some(peer) = self.peers.get_mut(&conn) {
            peer.application_score += delta;
            silver_log::info!(
                peer_id = ?conn,
                offence,
                ?severity,
                delta,
                score = peer.application_score,
                "P5 rpc misbehaviour"
            );
        }
    }

    // ── Internal helpers ────────────────────────────────────────────────

    /// `graylisted` are the live peers scored below the graylist threshold.
    pub(super) fn evict_graylisted(
        &mut self,
        graylisted: &[PeerConnectionId],
        now: Instant,
        emit: &mut impl FnMut(PeerControl),
    ) {
        let threshold = self.params.graylist_threshold;
        // Two-phase: identify + remove (can't mutate self.peers while
        // iterating it); emit is inline in phase 2.
        let mut evict: Vec<(PeerConnectionId, PeerId, IpAddr)> = Vec::new();
        let mut spared: Vec<PeerConnectionId> = Vec::new();
        for &conn in graylisted {
            let Some(peer) = self.peers.get(&conn) else { continue };
            let (dc_subscribed, dc_advertised) = self.data_column_overlap(conn, peer);
            if (dc_subscribed > 0 || dc_advertised > 0) &&
                self.data_column_peer_count(conn) < self.params.d_low as usize
            {
                spared.push(conn);
                continue;
            }
            let b = peer.last_breakdown;
            silver_log::warn!(
                peer_id = ?peer.peer_id,
                addr = ?peer.addr,
                user_agent = peer.user_agent.as_str(),
                total = b.total,
                threshold,
                dc_subscribed,
                dc_advertised,
                p1_time_in_mesh = b.p1_time_in_mesh,
                p2_first_deliveries = b.p2_first_deliveries,
                p3_mesh_deficit = b.p3_mesh_deficit,
                p3b_mesh_failure = b.p3b_mesh_failure,
                p4_invalid = b.p4_invalid,
                p5_application = b.p5_application,
                p6_ip_colocation = b.p6_ip_colocation,
                p7_behaviour = b.p7_behaviour,
                "evicting greylisted peer: {conn:?}"
            );
            evict.push((conn, peer.peer_id, peer.addr.ip()));
        }
        for conn in spared {
            if let Some(peer) = self.peers.get_mut(&conn) &&
                !peer.evict_spared
            {
                peer.evict_spared = true;
                silver_log::warn!(
                    p2p_peer = ?conn,
                    peer_id = ?peer.peer_id,
                    score = peer.cached_score,
                    threshold,
                    "sparing graylisted data-column peer: few alternatives"
                );
            }
        }
        for (conn, peer_id, ip) in evict {
            emit(PeerControl::Ban { p2p: peer_id });
            crate::PeerCounters::PeersEvicted.inc();
            crate::PeerCounters::PeersBanned.inc();
            self.banned_peers.insert(peer_id, now);
            // Bump the per-IP eviction count; only escalate to `BanIp`
            // once we've seen `ip_ban_threshold` peer-level graylists from
            // this IP within the TTL window. Avoids first-strike IP bans
            // for honest NAT/CGN endpoints sharing an address.
            let count = {
                let entry = self.ip_eviction_counts.entry(ip).or_insert((0, now));
                entry.0 += 1;
                entry.1 = now;
                entry.0
            };
            if count >= self.params.ip_ban_threshold {
                silver_log::info!(?ip, evictions = count, "banning ip");
                emit(PeerControl::BanIp { ip });
                crate::PeerCounters::IpsBanned.inc();
                self.banned_ips.insert(ip, now);
            }
            self.on_disconnected(conn, now, "evicted", emit);
        }
    }

    /// Sweep expired entries from `banned_ips`, emitting `UnbanIp` for each
    /// expired IP so the network/discovery tile can drop their socket-level
    /// deny entries. Also ages out `ip_eviction_counts` (no emit — purely
    /// internal accounting).
    pub(super) fn gc_banned_ips(&mut self, now: Instant, emit: &mut impl FnMut(PeerControl)) {
        let ttl = self.params.banned_ip_ttl;
        self.banned_ips.retain(|ip, t| {
            if now.saturating_duration_since(*t) >= ttl {
                emit(PeerControl::UnbanIp { ip: *ip });
                false
            } else {
                true
            }
        });
        self.ip_eviction_counts.retain(|_, (_, t)| now.saturating_duration_since(*t) < ttl);
    }

    /// Sweep expired entries from `banned_peers`, emitting `Unban` per
    /// expired PeerId. Symmetric to `gc_banned_ips` but on a separate TTL.
    pub(super) fn gc_banned_peers(&mut self, now: Instant, emit: &mut impl FnMut(PeerControl)) {
        let ttl = self.params.banned_peer_ttl;
        self.banned_peers.retain(|p2p, t| {
            if now.saturating_duration_since(*t) >= ttl {
                emit(PeerControl::Unban { p2p: *p2p });
                false
            } else {
                true
            }
        });
        // No Unban: remote-banned peers were never network-side banned.
        self.remote_banned_peers.retain(|_, expiry| *expiry > now);
    }

    /// Human label for a Goodbye reason code (spec codes 1-3, plus the
    /// 128+ extensions lighthouse and prysm share).
    pub(super) fn goodbye_reason(code: u64) -> &'static str {
        match code {
            1 => "ClientShutdown",
            2 => "IrrelevantNetwork",
            3 => "Fault",
            128 => "UnableToVerifyNetwork",
            129 => "TooManyPeers",
            250 => "BadScore",
            251 => "Banned",
            252 => "BannedIP",
            _ => "Unknown",
        }
    }

    /// Dial backoff earned by a Goodbye, `None` = stay dialable. Banned
    /// matches lighthouse's 12h `BANNED_BEFORE_DECAY`; BadScore is only
    /// their *disconnect* threshold — the score keeps decaying and their
    /// slowest component (attestation P3b) fades in ~30 min; TooManyPeers
    /// is a routine excess-peer shed that expects us back; wrong-network
    /// codes are futile to redial until a fork change.
    fn goodbye_dial_backoff(code: u64) -> Option<Duration> {
        match code {
            GOODBYE_CLIENT_SHUTDOWN => None,
            129 => Some(Duration::from_secs(5 * 60)),
            250 => Some(Duration::from_secs(30 * 60)),
            3 => Some(Duration::from_secs(3600)),
            _ => Some(REMOTE_BAN_TTL),
        }
    }
}

/// True iff the ENR advertises subscription to at least one attnet/syncnet
/// we also subscribe to. Both bitfields are SSZ Bitvectors so a bytewise
/// AND is sufficient — any non-zero result means at least one shared bit.
/// `custody_groups` is the record's cached mask: deriving it from the node id
/// costs a sha256 per custody group.
fn enr_matches_subnets(
    enr: &Enr,
    custody_groups: u128,
    attnets_mask: [u8; 8],
    syncnets_mask: u8,
    custody_columns: u128,
) -> bool {
    if let Some(enr_attnets) = enr.attnets() {
        for i in 0..8 {
            if enr_attnets[i] & attnets_mask[i] != 0 {
                return true;
            }
        }
    }
    if let Some(enr_syncnets) = enr.syncnets() &&
        enr_syncnets & syncnets_mask != 0
    {
        return true;
    }
    custody_groups & custody_columns != 0
}

#[cfg(test)]
mod tests {
    use silver_common::{GossipTopic, IpBytes, Keypair, PeerEvent, RpcRequest};
    use silver_config::{DialAddress, ScoreParams, TrustedPeer};

    use super::*;
    use crate::manager::{
        DIAL_FAILURE_BACKOFF, SHORT_LIVED_CONNECTION, SHORT_LIVED_DIAL_BACKOFF, fixture::*,
    };

    fn dials(cap: &Captured) -> usize {
        cap.0.iter().filter(|c| matches!(c, PeerControl::P2pDial { .. })).count()
    }

    /// Same key derivation as `peer_id(seed)` so an ENR built with this
    /// helper has a `public_key()` whose derived `PeerId` matches what
    /// `connect(...)` registers. Critical for `banned_peers` /
    /// `archived` filter tests.
    fn test_enr(seed: u8, ip: std::net::Ipv4Addr) -> silver_common::Enr {
        let mut bytes = [0u8; 32];
        bytes[0] = seed;
        bytes[31] = 1;
        let kp = Keypair::from_secret(&bytes).unwrap();
        // QUIC port required — `on_disc_node_found` drops ENRs that don't
        // advertise a quic4/quic6 socket.
        silver_common::Enr::builder().ip4(ip).udp4(9000).quic4(9000).build(kp.secret_key()).unwrap()
    }

    /// Builder variant for fork-digest / subnet-bitfield tests. `eth2` is
    /// the full ENRForkID (16 bytes — fork_digest first 4, then next-fork-
    /// version 4, then next-fork-epoch 8); only the leading 4 are matched
    /// against `set_fork_digest`.
    fn test_enr_with(
        seed: u8,
        ip: std::net::Ipv4Addr,
        eth2: Option<[u8; 16]>,
        attnets: Option<[u8; 8]>,
        syncnets: Option<u8>,
    ) -> silver_common::Enr {
        // Match `peer_id(seed)`'s derivation for cross-test consistency.
        let mut bytes = [0u8; 32];
        bytes[0] = seed;
        bytes[31] = 1;
        let kp = Keypair::from_secret(&bytes).unwrap();
        let mut b = silver_common::Enr::builder();
        b.ip4(ip).udp4(9000).quic4(9000);
        if let Some(e) = eth2 {
            b.eth2(e);
        }
        if let Some(a) = attnets {
            b.attnets(a);
        }
        if let Some(s) = syncnets {
            b.syncnets(s);
        }
        b.build(kp.secret_key()).unwrap()
    }

    #[test]
    fn redial_known_peer_after_disconnect_with_failure_backoff() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        let enr =
            test_enr_with(5, std::net::Ipv4Addr::new(10, 0, 0, 5), Some([0u8; 16]), None, None);
        mgr.database.add_enr(enr);

        // Connected peers are not redial candidates.
        connect(&mut mgr, &mut cap, connection_id(1), 5, now);
        cap.0.clear();
        mgr.redial_known_peers(now, &mut |c| cap.0.push(c));
        assert_eq!(dials(&cap), 0, "live peer must not be redialed");

        // Disconnect past the short-lived window: an ordinary drop.
        let t_drop = now + SHORT_LIVED_CONNECTION + Duration::from_secs(1);
        mgr.handle_event(
            PeerEvent::P2pDisconnect { p2p_peer: connection_id(1), peer_id: peer_id(5) },
            t_drop,
            &mut |c| cap.0.push(c),
        );
        cap.0.clear();
        mgr.redial_known_peers(t_drop, &mut |c| cap.0.push(c));
        assert_eq!(dials(&cap), 1, "disconnected known peer should be dialed");

        // In-flight dial is not repeated.
        cap.0.clear();
        mgr.redial_known_peers(t_drop, &mut |c| cap.0.push(c));
        assert_eq!(dials(&cap), 0, "in-flight dial must not repeat");

        // Dial times out via the stale-dial sweep -> 1h backoff.
        let after_sweep = t_drop + Duration::from_secs(16);
        mgr.run_tick(after_sweep, &mut |c| cap.0.push(c));
        cap.0.clear();
        mgr.redial_known_peers(after_sweep, &mut |c| cap.0.push(c));
        assert_eq!(dials(&cap), 0, "failed dial must back off");

        // Backoff expires -> dialable again.
        let after_backoff = after_sweep + DIAL_FAILURE_BACKOFF + Duration::from_secs(1);
        cap.0.clear();
        mgr.redial_known_peers(after_backoff, &mut |c| cap.0.push(c));
        assert_eq!(dials(&cap), 1, "peer should be redialed after backoff expiry");
    }

    /// Two connections can name one record; it stays live until the last
    /// one closes, and re-registering a connection does not count it twice.
    #[test]
    fn record_is_not_redialed_while_any_connection_to_it_is_open() {
        let now = Instant::now();
        let (mut mgr, _) = fixture(vec![], ScoreParams::default());
        let enr =
            test_enr_with(5, std::net::Ipv4Addr::new(10, 0, 0, 5), Some([0u8; 16]), None, None);
        mgr.database.add_enr(enr);
        let candidates = |mgr: &PeerManager| mgr.database.redial_candidates(now).count();
        assert_eq!(candidates(&mgr), 1);

        mgr.database.add_peer_id(peer_id(5), connection_id(1), &mgr.dialing);
        mgr.database.add_peer_id(peer_id(5), connection_id(1), &mgr.dialing);
        mgr.database.add_peer_id(peer_id(5), connection_id(2), &mgr.dialing);
        mgr.database.peer_disconnected(connection_id(1));
        assert_eq!(candidates(&mgr), 0, "connection 2 is still open");
        mgr.database.peer_disconnected(connection_id(2));
        assert_eq!(candidates(&mgr), 1);
    }

    #[test]
    fn failed_dial_zombie_disconnect_backs_off() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        let enr =
            test_enr_with(5, std::net::Ipv4Addr::new(10, 0, 0, 5), Some([0u8; 16]), None, None);
        mgr.database.add_enr(enr);

        mgr.redial_known_peers(now, &mut |c| cap.0.push(c));
        assert_eq!(dials(&cap), 1);

        // Dial dies pre-handshake: P2pDisconnect with no prior
        // P2pNewConnection. Must arm the dial-failure backoff even though
        // the `dialing` entry is gone before the stale-dial sweep.
        mgr.handle_event(
            PeerEvent::P2pDisconnect { p2p_peer: connection_id(999), peer_id: peer_id(5) },
            now + Duration::from_secs(1),
            &mut |c| cap.0.push(c),
        );
        cap.0.clear();
        mgr.redial_known_peers(now + Duration::from_secs(2), &mut |c| cap.0.push(c));
        assert_eq!(dials(&cap), 0, "zombie dial must back off");

        let after = now + DIAL_FAILURE_BACKOFF + Duration::from_secs(3);
        cap.0.clear();
        mgr.redial_known_peers(after, &mut |c| cap.0.push(c));
        assert_eq!(dials(&cap), 1, "redial resumes after backoff");
    }

    #[test]
    fn short_lived_transport_disconnect_backs_off_redial() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        let enr =
            test_enr_with(5, std::net::Ipv4Addr::new(10, 0, 0, 5), Some([0u8; 16]), None, None);
        mgr.database.add_enr(enr);

        // Connect then die within the short-lived window (remote gater
        // denial pattern: handshake ok, closed moments later).
        connect(&mut mgr, &mut cap, connection_id(1), 5, now);
        let t_drop = now + Duration::from_secs(1);
        mgr.handle_event(
            PeerEvent::P2pDisconnect { p2p_peer: connection_id(1), peer_id: peer_id(5) },
            t_drop,
            &mut |c| cap.0.push(c),
        );

        cap.0.clear();
        mgr.redial_known_peers(t_drop, &mut |c| cap.0.push(c));
        assert_eq!(dials(&cap), 0, "short-lived drop must arm a dial backoff");

        let after = t_drop + SHORT_LIVED_DIAL_BACKOFF + Duration::from_secs(1);
        cap.0.clear();
        mgr.redial_known_peers(after, &mut |c| cap.0.push(c));
        assert_eq!(dials(&cap), 1, "redial resumes after the short backoff");
    }

    #[test]
    fn disc_node_found_below_target_emits_dial() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.target_peers = 4;
        let (mut mgr, mut cap) = fixture(vec![], params);
        // ENR must carry an `eth2` field matching the fixture's [0u8;4]
        // fork digest now that `our_fork_digest` is always set.
        let enr =
            test_enr_with(7, std::net::Ipv4Addr::new(10, 0, 0, 7), Some([0u8; 16]), None, None);

        mgr.handle_event(
            PeerEvent::DiscNodeFound { enr, dial_addr: enr.quic4_socket() },
            now,
            &mut |c| cap.0.push(c),
        );
        mgr.redial_known_peers(now, &mut |c| cap.0.push(c));

        assert!(
            cap.0.iter().any(|e| matches!(e, PeerControl::P2pDial { .. })),
            "expected P2pDial, got {:?}",
            cap.0
        );
    }

    #[test]
    fn saved_peer_uses_the_restored_address_on_the_next_redial() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        let kp = Keypair::from_secret(&[1u8; 32]).unwrap();
        let enr = Enr::builder()
            .ip4("127.0.0.1".parse().unwrap())
            .quic4(9000)
            .ip6("::1".parse().unwrap())
            .quic6(9001)
            .eth2([0; 16])
            .build(kp.secret_key())
            .unwrap();
        mgr.handle_event(PeerEvent::DiscNodeReload { enr }, now, &mut |c| cap.0.push(c));
        assert!(matches!(cap.0.as_slice(), [PeerControl::RestorePeer { enr: e }] if *e == enr));
        mgr.redial_known_peers(now, &mut |c| cap.0.push(c));
        assert_eq!(dials(&cap), 0);

        let dial_addr = enr.quic6_socket();
        mgr.handle_event(PeerEvent::DiscNodeFound { enr, dial_addr }, now, &mut |c| cap.0.push(c));
        mgr.redial_known_peers(now, &mut |c| cap.0.push(c));
        assert_eq!(dialled(&cap), vec![(kp.peer_id(), dial_addr.unwrap())]);
    }

    #[test]
    fn disc_node_found_rejects_zero_quic_port() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        let kp = Keypair::from_secret(&[1u8; 32]).unwrap();
        let enr = Enr::builder()
            .ip4(std::net::Ipv4Addr::LOCALHOST)
            .quic4(0)
            .eth2([0; 16])
            .build(kp.secret_key())
            .unwrap();
        mgr.handle_event(PeerEvent::DiscNodeFound { enr, dial_addr: None }, now, &mut |c| {
            cap.0.push(c)
        });
        assert!(matches!(cap.0.as_slice(), [PeerControl::Ban { p2p }] if *p2p == kp.peer_id()));
        assert!(mgr.database.by_peer_id(&kp.peer_id()).is_none());
    }

    #[test]
    fn stale_fork_digest_bans_only_untrusted_peers() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        let stale_digest = Some([1u8; 16]);
        let trusted =
            test_enr_with(7, std::net::Ipv4Addr::new(10, 0, 0, 7), stale_digest, None, None);
        let stranger =
            test_enr_with(8, std::net::Ipv4Addr::new(10, 0, 0, 8), stale_digest, None, None);
        mgr.database.add_trusted_peer(TrustedPeer { enr: trusted.clone(), dial_address: None });

        for enr in [trusted, stranger] {
            mgr.handle_event(
                PeerEvent::DiscNodeFound { enr, dial_addr: enr.quic4_socket() },
                now,
                &mut |c| cap.0.push(c),
            );
        }

        let banned: Vec<_> = cap
            .0
            .iter()
            .filter_map(|e| match e {
                PeerControl::Ban { p2p } => Some(*p2p),
                _ => None,
            })
            .collect();
        assert_eq!(banned, vec![peer_id(8)], "only the untrusted stale ENR is banned");
    }

    #[test]
    fn stale_fork_digest_redials_only_trusted_peers() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        let stale_digest = Some([1u8; 16]);
        let enr = test_enr_with(7, std::net::Ipv4Addr::new(10, 0, 0, 7), stale_digest, None, None);
        mgr.database.add_trusted_peer(TrustedPeer { enr, dial_address: None });
        mgr.database.add_enr(test_enr_with(
            8,
            std::net::Ipv4Addr::new(10, 0, 0, 8),
            stale_digest,
            None,
            None,
        ));

        mgr.redial_known_peers(now, &mut |c| cap.0.push(c));

        let dialled: Vec<_> = cap
            .0
            .iter()
            .filter_map(|e| match e {
                PeerControl::P2pDial { p2p, .. } => Some(*p2p),
                _ => None,
            })
            .collect();
        assert_eq!(dialled, vec![peer_id(7)], "only the trusted stale ENR is dialled");
    }

    fn dialled(cap: &Captured) -> Vec<(PeerId, SocketAddr)> {
        cap.0
            .iter()
            .filter_map(|control| match control {
                PeerControl::P2pDial { p2p, addr } => Some((*p2p, *addr)),
                _ => None,
            })
            .collect()
    }

    /// Node 7 has a configured ENR its replicated address overrides; node 8
    /// is known only by its replicated address.
    #[test]
    fn cluster_member_is_dialled_at_its_replicated_address() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        let enr = test_enr_with(7, std::net::Ipv4Addr::new(10, 0, 0, 7), Some([0; 16]), None, None);
        mgr.database.add_trusted_peer(TrustedPeer { enr, dial_address: None });
        let moved: SocketAddr = "10.0.0.70:9100".parse().unwrap();
        let unknown: SocketAddr = "10.0.0.8:9000".parse().unwrap();
        mgr.trust_cluster_member(peer_id(7), moved);
        mgr.trust_cluster_member(peer_id(8), unknown);

        mgr.redial_known_peers(now, &mut |c| cap.0.push(c));
        let mut dialled = dialled(&cap);
        dialled.sort_by_key(|(_, addr)| *addr);
        assert_eq!(dialled, [(peer_id(8), unknown), (peer_id(7), moved)]);
    }

    /// The ENR advertises 10.0.0.7; the configured address wins until a
    /// cluster address replaces it, and comes back once that is removed.
    #[test]
    fn trusted_peer_is_dialled_at_its_configured_address() {
        let (mut mgr, _) = fixture(vec![], ScoreParams::default());
        let enr = test_enr_with(7, std::net::Ipv4Addr::new(10, 0, 0, 7), Some([0; 16]), None, None);
        let private: SocketAddr = "172.16.0.7:9001".parse().unwrap();
        let dial_address = Some(DialAddress { host: "peer.local".into(), addr: private });
        mgr.database.add_trusted_peer(TrustedPeer { enr, dial_address });
        let dial_addr =
            |mgr: &PeerManager| mgr.database.by_peer_id(&peer_id(7)).unwrap().dial_addr();
        assert_eq!(dial_addr(&mgr), Some(private));

        let moved: SocketAddr = "10.0.0.70:9100".parse().unwrap();
        mgr.trust_cluster_member(peer_id(7), moved);
        assert_eq!(dial_addr(&mgr), Some(moved));

        mgr.untrust_cluster_member(&peer_id(7));
        assert_eq!(dial_addr(&mgr), Some(private));
    }

    #[test]
    fn failed_trusted_dial_resolves_its_address_again() {
        let (mut mgr, _) = fixture(vec![], ScoreParams::default());
        let enr = test_enr_with(7, std::net::Ipv4Addr::new(10, 0, 0, 7), Some([0; 16]), None, None);
        // An IP literal host resolves without a query, here to a new IP.
        let dial_address = Some(DialAddress {
            host: "172.16.0.8".into(),
            addr: "172.16.0.7:9001".parse().unwrap(),
        });
        mgr.database.add_trusted_peer(TrustedPeer { enr, dial_address });
        let poll = |mgr: &mut PeerManager| {
            let mut emitted = Vec::new();
            mgr.poll_dial_addresses(&mut |c| emitted.push(c));
            emitted
        };
        assert!(poll(&mut mgr).is_empty());

        mgr.database.dial_failed(&peer_id(7), Instant::now());
        let moved: SocketAddr = "172.16.0.8:9001".parse().unwrap();
        assert!(matches!(
            poll(&mut mgr)[..],
            [PeerControl::TrustedPeerIp { peer_id: sent_to, ip }]
                if sent_to == peer_id(7) && ip == moved.ip()
        ));
        assert_eq!(mgr.database.by_peer_id(&peer_id(7)).unwrap().dial_addr(), Some(moved));

        mgr.database.dial_failed(&peer_id(7), Instant::now());
        assert!(poll(&mut mgr).is_empty());
    }

    #[test]
    fn full_node_still_redials_trusted_peers() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.max_priority_peers = 2;
        params.target_dialled_peers = 1;
        let (mut mgr, mut cap) = fixture(vec![], params);
        for seed in 20..24 {
            mgr.dialing.insert(peer_id(seed), now);
        }
        let stranger =
            test_enr_with(9, std::net::Ipv4Addr::new(10, 0, 0, 9), Some([0; 16]), None, None);
        mgr.database.add_enr(stranger);
        let addr: SocketAddr = "10.0.0.7:9000".parse().unwrap();
        mgr.trust_cluster_member(peer_id(7), addr);

        mgr.redial_known_peers(now, &mut |c| cap.0.push(c));
        assert_eq!(dialled(&cap), [(peer_id(7), addr)]);
    }

    #[test]
    fn redial_spreads_across_public_prefixes() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        let enr = |seed, ip| test_enr_with(seed, ip, Some([0; 16]), None, None);
        for seed in 1..=4 {
            mgr.database.add_enr(enr(seed, std::net::Ipv4Addr::new(8, 8, 8, seed)));
        }
        mgr.database.add_enr(enr(5, std::net::Ipv4Addr::new(8, 8, 9, 1)));
        for seed in 6..=9 {
            mgr.database.add_enr(enr(seed, std::net::Ipv4Addr::new(10, 0, 0, seed)));
        }

        mgr.redial_known_peers(now, &mut |c| cap.0.push(c));
        let dialled_in = |cap: &Captured, prefix: [u8; 3]| {
            dialled(cap)
                .iter()
                .filter(
                    |(_, addr)| matches!(addr.ip(), IpAddr::V4(ip) if ip.octets()[..3] == prefix),
                )
                .count()
        };
        assert_eq!(dialled_in(&cap, [8, 8, 8]), MAX_DIALLED_PER_PREFIX as usize);
        assert_eq!(dialled_in(&cap, [8, 8, 9]), 1);
        assert_eq!(dialled_in(&cap, [10, 0, 0]), 4, "a private range is one local network");

        mgr.redial_known_peers(now, &mut |c| cap.0.push(c));
        assert_eq!(
            dialled_in(&cap, [8, 8, 8]),
            MAX_DIALLED_PER_PREFIX as usize,
            "dials in flight count"
        );
    }

    #[test]
    fn removed_cluster_member_is_not_dialled() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        mgr.trust_cluster_member(peer_id(8), "10.0.0.8:9000".parse().unwrap());
        mgr.untrust_cluster_member(&peer_id(8));

        mgr.redial_known_peers(now, &mut |c| cap.0.push(c));
        assert!(dialled(&cap).is_empty());
        assert!(!mgr.database.by_peer_id(&peer_id(8)).unwrap().is_trusted);
    }

    /// A key evicted while it was an ordinary peer can come back as a member.
    #[test]
    fn banned_peer_is_dialled_once_it_becomes_a_cluster_member() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        mgr.banned_peers.insert(peer_id(8), now);
        mgr.remote_banned_peers.insert(peer_id(8), now);
        let addr: SocketAddr = "10.0.0.8:9000".parse().unwrap();
        mgr.trust_cluster_member(peer_id(8), addr);

        mgr.redial_known_peers(now, &mut |c| cap.0.push(c));
        assert_eq!(dialled(&cap), [(peer_id(8), addr)]);
    }

    #[test]
    fn removed_cluster_member_keeps_its_configured_trust() {
        let (mut mgr, _) = fixture(vec![], ScoreParams::default());
        let enr = test_enr_with(7, std::net::Ipv4Addr::new(10, 0, 0, 7), Some([0; 16]), None, None);
        mgr.database.add_trusted_peer(TrustedPeer { enr, dial_address: None });
        mgr.trust_cluster_member(peer_id(7), "10.0.0.70:9100".parse().unwrap());
        mgr.untrust_cluster_member(&peer_id(7));

        assert!(mgr.database.by_peer_id(&peer_id(7)).unwrap().is_trusted);
        assert_eq!(mgr.database.trusted_redial_candidates(Instant::now()).count(), 1);
    }

    #[test]
    fn disc_node_found_redials_archived_peer() {
        // Archive persists reputation but must not veto redial: a benign
        // disconnect (not a ban) has to be re-dialable or we strand ourselves.
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.target_peers = 4;
        let (mut mgr, mut cap) = fixture(vec![], params);

        connect(&mut mgr, &mut cap, connection_id(1), 7, now);
        // Age the connection past the short-lived window first: an instant
        // drop would (correctly) arm the short-lived dial backoff instead.
        let t_drop = now + SHORT_LIVED_CONNECTION + Duration::from_secs(1);
        mgr.handle_event(
            PeerEvent::P2pDisconnect { p2p_peer: connection_id(1), peer_id: peer_id(7) },
            t_drop,
            &mut |c| cap.0.push(c),
        );
        assert_eq!(mgr.archived_count(), 1);
        cap.0.clear();

        let enr =
            test_enr_with(7, std::net::Ipv4Addr::new(10, 0, 0, 7), Some([0u8; 16]), None, None);
        mgr.handle_event(
            PeerEvent::DiscNodeFound { enr, dial_addr: enr.quic4_socket() },
            t_drop,
            &mut |c| cap.0.push(c),
        );
        mgr.redial_known_peers(t_drop, &mut |c| cap.0.push(c));

        assert!(
            cap.0.iter().any(|e| matches!(e, PeerControl::P2pDial { .. })),
            "archived (non-banned) peer must be redialed, got {:?}",
            cap.0
        );
    }

    #[test]
    fn disc_node_found_at_target_does_not_dial() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.target_peers = 2;
        let (mut mgr, mut cap) = fixture(vec![], params);

        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        connect(&mut mgr, &mut cap, connection_id(2), 2, now);
        cap.0.clear();

        let enr = test_enr(99, std::net::Ipv4Addr::new(10, 0, 0, 99));
        mgr.handle_event(
            PeerEvent::DiscNodeFound { enr, dial_addr: enr.quic4_socket() },
            now,
            &mut |c| cap.0.push(c),
        );
        mgr.redial_known_peers(now, &mut |c| cap.0.push(c));

        assert!(
            !cap.0.iter().any(|e| matches!(e, PeerControl::P2pDial { .. })),
            "at-target manager must not dial, got {:?}",
            cap.0
        );
    }

    #[test]
    fn disc_node_found_skips_banned_ip() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.behaviour_penalty_threshold = 0.0;
        params.behaviour_penalty_weight = -10.0;
        params.graylist_threshold = -80.0;
        params.target_peers = 8;
        params.ip_ban_threshold = 1; // single eviction → BanIp for this test
        let (mut mgr, mut cap) = fixture(vec![], params);

        // Connect a peer on 10.0.0.42, drive their score below graylist, tick
        // to evict — that should record 10.0.0.42 in `banned_ips`.
        connect(&mut mgr, &mut cap, connection_id(42), 42, now);
        for _ in 0..5 {
            mgr.handle_event(
                PeerEvent::P2pGossipInvalidFrame { p2p_peer: connection_id(42) },
                now,
                &mut |c| cap.0.push(c),
            );
        }
        mgr.run_tick(now + Duration::from_millis(100), &mut |c| cap.0.push(c));
        assert!(cap.0.iter().any(|e| matches!(e, PeerControl::BanIp { .. })));
        cap.0.clear();

        // Same /32 reappears via discovery — must be dropped.
        let enr = test_enr(42, std::net::Ipv4Addr::new(10, 0, 0, 42));
        mgr.handle_event(
            PeerEvent::DiscNodeFound { enr, dial_addr: enr.quic4_socket() },
            now,
            &mut |c| cap.0.push(c),
        );
        mgr.redial_known_peers(now, &mut |c| cap.0.push(c));

        assert!(
            !cap.0.iter().any(|e| matches!(e, PeerControl::P2pDial { .. })),
            "banned-IP discovery hit must not dial, got {:?}",
            cap.0
        );
    }

    #[test]
    fn banned_ip_clears_after_ttl() {
        let mut now = Instant::now();
        let mut params = ScoreParams::default();
        params.behaviour_penalty_threshold = 0.0;
        params.behaviour_penalty_weight = -10.0;
        params.graylist_threshold = -80.0;
        params.target_peers = 8;
        params.banned_ip_ttl = Duration::from_secs(10);
        // Match peer-TTL so both filters expire on the same tick — this
        // test exercises the IP-level filter; without aligning these
        // we'd still be blocked at the PeerId-level filter post-TTL.
        params.banned_peer_ttl = Duration::from_secs(10);
        params.ip_ban_threshold = 1; // single eviction → BanIp for this test
        // Decay must be slow enough that "5 invalid frames -> tick -> ban"
        // still trips the gate after the test's first tick.
        params.behaviour_penalty_decay = 0.999;
        let (mut mgr, mut cap) = fixture(vec![], params);

        connect(&mut mgr, &mut cap, connection_id(42), 42, now);
        for _ in 0..5 {
            mgr.handle_event(
                PeerEvent::P2pGossipInvalidFrame { p2p_peer: connection_id(42) },
                now,
                &mut |c| cap.0.push(c),
            );
        }
        mgr.run_tick(now + Duration::from_millis(100), &mut |c| cap.0.push(c));
        assert!(cap.0.iter().any(|e| matches!(e, PeerControl::BanIp { .. })));

        // Pre-TTL: discovery hit on banned IP is dropped.
        cap.0.clear();
        // ENR must carry an `eth2` field matching the fixture's [0u8;4]
        // fork digest (always-on filter since `our_fork_digest` is set).
        let enr =
            test_enr_with(42, std::net::Ipv4Addr::new(10, 0, 0, 42), Some([0u8; 16]), None, None);
        mgr.handle_event(
            PeerEvent::DiscNodeFound { enr, dial_addr: enr.quic4_socket() },
            now,
            &mut |c| cap.0.push(c),
        );
        assert!(!cap.0.iter().any(|e| matches!(e, PeerControl::P2pDial { .. })));

        // Advance past banned_ip_ttl + tick to GC the ban entry.
        now += Duration::from_secs(11);
        mgr.run_tick(now, &mut |c| cap.0.push(c));

        // Same IP via discovery now dials.
        cap.0.clear();
        mgr.handle_event(
            PeerEvent::DiscNodeFound { enr, dial_addr: enr.quic4_socket() },
            now,
            &mut |c| cap.0.push(c),
        );
        mgr.redial_known_peers(now, &mut |c| cap.0.push(c));
        assert!(
            cap.0.iter().any(|e| matches!(e, PeerControl::P2pDial { .. })),
            "post-TTL discovery hit must dial, got {:?}",
            cap.0
        );
    }

    #[test]
    fn ip_ban_threshold_gates_ban_ip_emission() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.behaviour_penalty_threshold = 0.0;
        params.behaviour_penalty_weight = -10.0;
        params.graylist_threshold = -80.0;
        params.target_peers = 16;
        params.ip_ban_threshold = 3;
        // Slow decay so we don't flap above threshold between iterations.
        params.behaviour_penalty_decay = 0.999;
        let (mut mgr, mut cap) = fixture(vec![], params);

        let ip = std::net::Ipv4Addr::new(10, 0, 0, 99);

        // Evict 3 distinct peers from the same IP. The first two should
        // emit `Ban` only; the third should also emit `BanIp` (threshold).
        for seed in 1..=3u8 {
            mgr.handle_event(
                PeerEvent::P2pNewConnection {
                    p2p_peer_id: connection_id(seed as usize),
                    peer_id_full: peer_id(seed),
                    ip: IpBytes::V4(ip.octets()),
                    port: 4000 + seed as u16,
                    local_dial: false,
                },
                now,
                &mut |c| cap.0.push(c),
            );
            for _ in 0..5 {
                mgr.handle_event(
                    PeerEvent::P2pGossipInvalidFrame { p2p_peer: connection_id(seed as usize) },
                    now,
                    &mut |c| cap.0.push(c),
                );
            }
            cap.0.clear();
            mgr.run_tick(now + Duration::from_millis(100), &mut |c| cap.0.push(c));

            let banned = cap.0.iter().any(|e| matches!(e, PeerControl::BanIp { .. }));
            let banned_peer = cap.0.iter().any(|e| matches!(e, PeerControl::Ban { .. }));
            assert!(banned_peer, "every eviction should emit Ban (seed {seed})");
            if seed < 3 {
                assert!(!banned, "below-threshold eviction must not emit BanIp (seed {seed})");
            } else {
                assert!(banned, "threshold-reaching eviction must emit BanIp (seed {seed})");
            }
        }
    }

    #[test]
    fn ip_ban_count_decays_with_ttl() {
        let mut now = Instant::now();
        let mut params = ScoreParams::default();
        params.behaviour_penalty_threshold = 0.0;
        params.behaviour_penalty_weight = -10.0;
        params.graylist_threshold = -80.0;
        params.target_peers = 16;
        params.ip_ban_threshold = 2;
        params.banned_ip_ttl = Duration::from_secs(10);
        params.behaviour_penalty_decay = 0.999;
        let (mut mgr, mut cap) = fixture(vec![], params);

        let ip = std::net::Ipv4Addr::new(10, 0, 0, 88);
        // First eviction: bumps count to 1. No BanIp yet (threshold=2).
        mgr.handle_event(
            PeerEvent::P2pNewConnection {
                p2p_peer_id: connection_id(1),
                peer_id_full: peer_id(1),
                ip: IpBytes::V4(ip.octets()),
                port: 4001,
                local_dial: false,
            },
            now,
            &mut |c| cap.0.push(c),
        );
        for _ in 0..5 {
            mgr.handle_event(
                PeerEvent::P2pGossipInvalidFrame { p2p_peer: connection_id(1) },
                now,
                &mut |c| cap.0.push(c),
            );
        }
        mgr.run_tick(now + Duration::from_millis(100), &mut |c| cap.0.push(c));
        assert!(!cap.0.iter().any(|e| matches!(e, PeerControl::BanIp { .. })));
        cap.0.clear();

        // Past the TTL — gc clears the eviction-count entry.
        now += Duration::from_secs(11);
        mgr.run_tick(now, &mut |c| cap.0.push(c));

        // Fresh eviction post-TTL: count starts at 0 again, single eviction
        // bumps to 1 (still under threshold=2) → no BanIp.
        mgr.handle_event(
            PeerEvent::P2pNewConnection {
                p2p_peer_id: connection_id(2),
                peer_id_full: peer_id(2),
                ip: IpBytes::V4(ip.octets()),
                port: 4002,
                local_dial: false,
            },
            now,
            &mut |c| cap.0.push(c),
        );
        for _ in 0..5 {
            mgr.handle_event(
                PeerEvent::P2pGossipInvalidFrame { p2p_peer: connection_id(2) },
                now,
                &mut |c| cap.0.push(c),
            );
        }
        cap.0.clear();
        mgr.run_tick(now + Duration::from_millis(100), &mut |c| cap.0.push(c));
        assert!(
            !cap.0.iter().any(|e| matches!(e, PeerControl::BanIp { .. })),
            "post-TTL fresh count must not BanIp on first eviction, got {:?}",
            cap.0
        );
    }

    #[test]
    fn banned_ip_emits_unban_after_ttl() {
        let mut now = Instant::now();
        let mut params = ScoreParams::default();
        params.behaviour_penalty_threshold = 0.0;
        params.behaviour_penalty_weight = -10.0;
        params.graylist_threshold = -80.0;
        params.target_peers = 8;
        params.ip_ban_threshold = 1;
        params.banned_ip_ttl = Duration::from_secs(10);
        params.behaviour_penalty_decay = 0.999;
        let (mut mgr, mut cap) = fixture(vec![], params);

        connect(&mut mgr, &mut cap, connection_id(42), 42, now);
        for _ in 0..5 {
            mgr.handle_event(
                PeerEvent::P2pGossipInvalidFrame { p2p_peer: connection_id(42) },
                now,
                &mut |c| cap.0.push(c),
            );
        }
        mgr.run_tick(now + Duration::from_millis(100), &mut |c| cap.0.push(c));
        assert!(cap.0.iter().any(|e| matches!(e, PeerControl::BanIp { .. })));
        cap.0.clear();

        // Pre-TTL: no UnbanIp.
        now += Duration::from_secs(5);
        mgr.run_tick(now, &mut |c| cap.0.push(c));
        assert!(!cap.0.iter().any(|e| matches!(e, PeerControl::UnbanIp { .. })));

        // Past TTL: gc fires → UnbanIp emitted exactly once.
        now += Duration::from_secs(6);
        mgr.run_tick(now, &mut |c| cap.0.push(c));
        let unban_count = cap.0.iter().filter(|e| matches!(e, PeerControl::UnbanIp { .. })).count();
        assert_eq!(unban_count, 1, "expected one UnbanIp after TTL, got {:?}", cap.0);

        // Subsequent tick: nothing more — entry already gc'd.
        cap.0.clear();
        now += Duration::from_secs(1);
        mgr.run_tick(now, &mut |c| cap.0.push(c));
        assert!(!cap.0.iter().any(|e| matches!(e, PeerControl::UnbanIp { .. })));
    }

    #[test]
    fn banned_peer_emits_unban_after_ttl() {
        let mut now = Instant::now();
        let mut params = ScoreParams::default();
        params.behaviour_penalty_threshold = 0.0;
        params.behaviour_penalty_weight = -10.0;
        params.graylist_threshold = -80.0;
        params.target_peers = 8;
        params.banned_peer_ttl = Duration::from_secs(10);
        // Decouple peer-TTL from IP-TTL so the IP ban doesn't gc + emit
        // UnbanIp at the same tick and confuse the assertion. Also keep
        // ip_ban_threshold=2 so this single eviction stays peer-only.
        params.banned_ip_ttl = Duration::from_secs(60);
        params.ip_ban_threshold = 2;
        params.behaviour_penalty_decay = 0.999;
        let (mut mgr, mut cap) = fixture(vec![], params);

        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        for _ in 0..5 {
            mgr.handle_event(
                PeerEvent::P2pGossipInvalidFrame { p2p_peer: connection_id(1) },
                now,
                &mut |c| cap.0.push(c),
            );
        }
        mgr.run_tick(now + Duration::from_millis(100), &mut |c| cap.0.push(c));
        assert!(cap.0.iter().any(|e| matches!(e, PeerControl::Ban { .. })));
        cap.0.clear();

        now += Duration::from_secs(5);
        mgr.run_tick(now, &mut |c| cap.0.push(c));
        assert!(!cap.0.iter().any(|e| matches!(e, PeerControl::Unban { .. })));

        now += Duration::from_secs(6);
        mgr.run_tick(now, &mut |c| cap.0.push(c));
        let unban_count = cap.0.iter().filter(|e| matches!(e, PeerControl::Unban { .. })).count();
        assert_eq!(unban_count, 1, "expected one Unban after TTL, got {:?}", cap.0);
    }

    #[test]
    fn disc_node_found_skips_banned_peer_id() {
        let mut now = Instant::now();
        let mut params = ScoreParams::default();
        params.behaviour_penalty_threshold = 0.0;
        params.behaviour_penalty_weight = -10.0;
        params.graylist_threshold = -80.0;
        params.target_peers = 8;
        // Long peer TTL, never expires during this test. Keep the IP ban
        // threshold high so we test PeerId-only filter (not IP).
        params.banned_peer_ttl = Duration::from_secs(3600);
        params.ip_ban_threshold = 100;
        params.behaviour_penalty_decay = 0.999;
        let (mut mgr, mut cap) = fixture(vec![], params);

        // Connect peer with seed=7 on 10.0.0.7 → drive below graylist → tick.
        connect(&mut mgr, &mut cap, connection_id(1), 7, now);
        for _ in 0..5 {
            mgr.handle_event(
                PeerEvent::P2pGossipInvalidFrame { p2p_peer: connection_id(1) },
                now,
                &mut |c| cap.0.push(c),
            );
        }
        mgr.run_tick(now + Duration::from_millis(100), &mut |c| cap.0.push(c));
        cap.0.clear();

        // ENR re-presents the same PeerId (same seed → same secp256k1 key).
        // Even from a different IP, it must drop on banned-peer-id filter.
        now += Duration::from_secs(1);
        let enr = test_enr(7, std::net::Ipv4Addr::new(10, 0, 0, 200));
        mgr.handle_event(
            PeerEvent::DiscNodeFound { enr, dial_addr: enr.quic4_socket() },
            now,
            &mut |c| cap.0.push(c),
        );
        mgr.redial_known_peers(now, &mut |c| cap.0.push(c));
        assert!(
            !cap.0.iter().any(|e| matches!(e, PeerControl::P2pDial { .. })),
            "banned PeerId discovery hit must not dial, got {:?}",
            cap.0
        );
    }

    #[test]
    fn tick_under_target_emits_discover_nodes_throttled() {
        let mut now = Instant::now();
        let mut params = ScoreParams::default();
        params.target_peers = 4;
        params.discovery_query_interval = Duration::from_secs(5);
        params.heartbeat_interval = Duration::from_millis(10);
        let (mut mgr, mut cap) = fixture(vec![], params);

        // First tick after construction: under target, throttle has elapsed
        // (last_discovery was set to construction time, query_interval=5s).
        now += Duration::from_secs(6);
        mgr.run_tick(now, &mut |c| cap.0.push(c));
        let first_count = cap.0.iter().filter(|e| matches!(e, PeerControl::DiscoverNodes)).count();
        assert_eq!(first_count, 1, "first tick should fire one DiscoverNodes, got {:?}", cap.0);

        // Immediate second tick should be throttled.
        cap.0.clear();
        now += Duration::from_millis(50);
        mgr.run_tick(now, &mut |c| cap.0.push(c));
        assert!(
            !cap.0.iter().any(|e| matches!(e, PeerControl::DiscoverNodes)),
            "throttle should suppress second emission, got {:?}",
            cap.0
        );
    }

    #[test]
    fn at_target_only_a_subnet_deficit_requests_discovery() {
        let mut now = Instant::now();
        let mut params = ScoreParams::default();
        params.target_peers = 1;
        params.target_dialled_peers = 0;
        let (mut mgr, mut cap) = fixture(vec![], params);
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        cap.0.clear();

        now += mgr.params.discovery_query_interval + Duration::from_secs(1);
        mgr.maybe_request_discovery(now, &mut |c| cap.0.push(c));
        assert!(cap.0.is_empty(), "{:?}", cap.0);

        mgr.deficit_columns = 1;
        mgr.maybe_request_discovery(now, &mut |c| cap.0.push(c));
        assert!(cap.0.is_empty(), "{:?}", cap.0);

        mgr.deficit_syncnets = 1 << 2;
        mgr.maybe_request_discovery(now, &mut |c| cap.0.push(c));
        assert!(matches!(cap.0.as_slice(), [PeerControl::DiscoverNodes]), "{:?}", cap.0);
    }

    #[test]
    fn disc_node_found_drops_mismatched_fork_digest() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.target_peers = 4;
        let (mut mgr, mut cap) = fixture(vec![], params);
        mgr.set_fork_digest([0xAA, 0xBB, 0xCC, 0xDD]);

        let mut wrong_eth2 = [0u8; 16];
        wrong_eth2[..4].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        let enr =
            test_enr_with(7, std::net::Ipv4Addr::new(10, 0, 0, 7), Some(wrong_eth2), None, None);

        mgr.handle_event(
            PeerEvent::DiscNodeFound { enr, dial_addr: enr.quic4_socket() },
            now,
            &mut |c| cap.0.push(c),
        );
        mgr.redial_known_peers(now, &mut |c| cap.0.push(c));
        assert!(
            !cap.0.iter().any(|e| matches!(e, PeerControl::P2pDial { .. })),
            "wrong-fork ENR must be dropped, got {:?}",
            cap.0
        );
    }

    /// A record is a snapshot of what the peer had when it last re-signed, so
    /// just after a fork our copy of a good peer still names the digest we
    /// left. Dropping those is how a restart into a new fork finds nobody
    /// to dial.
    #[test]
    fn disc_node_found_keeps_the_digest_we_left_behind() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.target_peers = 4;
        let (mut mgr, mut cap) = fixture(vec![], params);
        let (before, after) = ([0xAA, 0xBB, 0xCC, 0xDDu8], [0x0A, 0x0B, 0x0C, 0x0Du8]);
        mgr.set_fork_digest(before);
        mgr.set_fork_digest(after);

        let mut stale_eth2 = [0u8; 16];
        stale_eth2[..4].copy_from_slice(&before);
        let enr =
            test_enr_with(7, std::net::Ipv4Addr::new(10, 0, 0, 7), Some(stale_eth2), None, None);

        mgr.handle_event(
            PeerEvent::DiscNodeFound { enr, dial_addr: enr.quic4_socket() },
            now,
            &mut |c| cap.0.push(c),
        );
        mgr.redial_known_peers(now, &mut |c| cap.0.push(c));
        assert!(
            cap.0.iter().any(|e| matches!(e, PeerControl::P2pDial { .. })),
            "the digest we advertised before the fork is one of ours, got {:?}",
            cap.0
        );
    }

    #[test]
    fn disc_node_found_drops_missing_eth2_when_filter_set() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.target_peers = 4;
        let (mut mgr, mut cap) = fixture(vec![], params);
        mgr.set_fork_digest([0xAA, 0xBB, 0xCC, 0xDD]);

        // ENR with no eth2 field — same drop policy as lighthouse.
        let enr = test_enr(7, std::net::Ipv4Addr::new(10, 0, 0, 7));
        mgr.handle_event(
            PeerEvent::DiscNodeFound { enr, dial_addr: enr.quic4_socket() },
            now,
            &mut |c| cap.0.push(c),
        );
        mgr.redial_known_peers(now, &mut |c| cap.0.push(c));
        assert!(
            !cap.0.iter().any(|e| matches!(e, PeerControl::P2pDial { .. })),
            "ENR without eth2 must be dropped when filter set, got {:?}",
            cap.0
        );
    }

    #[test]
    fn disc_node_found_priority_subnet_dials_past_target() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.target_peers = 2;
        params.max_priority_peers = 4;
        // Subscribe to attnet 5 — our required mask flips bit 5.
        let (mut mgr, mut cap) = fixture(vec![GossipTopic::BeaconAttestation(5)], params);
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        connect(&mut mgr, &mut cap, connection_id(2), 2, now);
        cap.0.clear();

        // ENR advertises attnet 5 (byte 0, bit 5 = 0x20). Also include an
        // `eth2` matching the fixture's [0u8;4] fork digest — that filter
        // is always on now.
        let mut attnets = [0u8; 8];
        attnets[0] = 0x20;
        let enr = test_enr_with(
            99,
            std::net::Ipv4Addr::new(10, 0, 0, 99),
            Some([0u8; 16]),
            Some(attnets),
            None,
        );
        mgr.handle_event(
            PeerEvent::DiscNodeFound { enr, dial_addr: enr.quic4_socket() },
            now,
            &mut |c| cap.0.push(c),
        );
        mgr.redial_known_peers(now, &mut |c| cap.0.push(c));

        assert!(
            cap.0.iter().any(|e| matches!(e, PeerControl::P2pDial { .. })),
            "priority subnet match should dial past target, got {:?}",
            cap.0
        );
    }

    #[test]
    fn disc_node_found_priority_capped_at_max_priority() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.target_peers = 2;
        params.max_priority_peers = 2; // already at the priority cap
        let (mut mgr, mut cap) = fixture(vec![GossipTopic::BeaconAttestation(5)], params);
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        connect(&mut mgr, &mut cap, connection_id(2), 2, now);
        cap.0.clear();

        let mut attnets = [0u8; 8];
        attnets[0] = 0x20;
        let enr = test_enr_with(
            99,
            std::net::Ipv4Addr::new(10, 0, 0, 99),
            Some([0u8; 16]),
            Some(attnets),
            None,
        );
        mgr.handle_event(
            PeerEvent::DiscNodeFound { enr, dial_addr: enr.quic4_socket() },
            now,
            &mut |c| cap.0.push(c),
        );
        mgr.redial_known_peers(now, &mut |c| cap.0.push(c));

        assert!(
            !cap.0.iter().any(|e| matches!(e, PeerControl::P2pDial { .. })),
            "priority dial must respect max_priority_peers cap, got {:?}",
            cap.0
        );
    }

    /// Long-connected peers holding no mesh slot and no score are shed —
    /// but only while over `max_priority_peers`, and never one that is
    /// actually meshed.
    #[test]
    fn idle_peers_shed_only_when_over_priority_cap() {
        let now = Instant::now();
        let topic = GossipTopic::BeaconBlock;
        let mut params = ScoreParams::default();
        params.max_priority_peers = 2;
        let (mut mgr, mut cap) = fixture(vec![topic], params);
        for conn in 1..=3usize {
            connect(&mut mgr, &mut cap, connection_id(conn), conn as u8, now);
        }
        let aged = now + IDLE_PEER_MIN_AGE + Duration::from_secs(1);
        // Peer 3 is meshed as of the tick, so it scores 0 like the others
        // but must be spared.
        mgr.peers
            .get_mut(&connection_id(3))
            .unwrap()
            .topic_stats
            .entry(topic)
            .or_default()
            .meshed_since = Some(aged);
        cap.0.clear();

        mgr.run_tick(aged, &mut |c| cap.0.push(c));
        let goodbyes = |cap: &Captured| -> Vec<PeerConnectionId> {
            cap.0
                .iter()
                .filter_map(|e| match e {
                    PeerControl::P2pSend(P2pSend::Rpc(RpcOutbound::Request(
                        RpcRequestOutbound {
                            application_id: _,
                            peer,
                            request: RpcRequest::Goodbye(bye),
                        },
                    ))) if u64::from_le_bytes(*bye) == GOODBYE_TOO_MANY_PEERS => Some(*peer),
                    _ => None,
                })
                .collect()
        };
        let mut shed = goodbyes(&cap);
        shed.sort_unstable();
        assert_eq!(shed.len(), 1, "shed only the one peer above the cap");
        assert!(
            shed[0] == connection_id(1) || shed[0] == connection_id(2),
            "meshed peer must be spared"
        );

        // The pending departure counts against the excess, so another peer
        // is not selected while the first Goodbye drains.
        cap.0.clear();
        mgr.run_tick(aged + Duration::from_secs(1), &mut |c| cap.0.push(c));
        assert!(goodbyes(&cap).is_empty(), "goodbye must not repeat");

        // Under the cap the same peers are left alone.
        let (mut mgr, mut cap) = fixture(vec![topic], ScoreParams::default());
        for conn in 1..=3usize {
            connect(&mut mgr, &mut cap, connection_id(conn), conn as u8, now);
        }
        cap.0.clear();
        mgr.run_tick(aged, &mut |c| cap.0.push(c));
        assert!(goodbyes(&cap).is_empty(), "under cap, idle peers are kept");
    }

    #[test]
    fn idle_peer_is_shed_immediately_above_priority_cap() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.max_priority_peers = 10;
        let (mut mgr, mut cap) = fixture(vec![], params);
        for conn in 1..=11usize {
            connect(&mut mgr, &mut cap, connection_id(conn), conn as u8, now);
        }
        cap.0.clear();

        mgr.run_tick(now + IDLE_PEER_MIN_AGE + Duration::from_secs(1), &mut |event| {
            cap.0.push(event)
        });

        let goodbyes =
            cap.0
                .iter()
                .filter(|event| {
                    matches!(
                        event,
                        PeerControl::P2pSend(P2pSend::Rpc(RpcOutbound::Request(
                            RpcRequestOutbound { request: RpcRequest::Goodbye(_), .. }
                        )))
                    )
                })
                .count();
        assert_eq!(goodbyes, 1, "the 10% headroom must not delay idle shedding");
    }

    #[test]
    fn peer_grafted_during_tick_is_not_shed_as_idle() {
        let now = Instant::now();
        let topic = GossipTopic::BeaconBlock;
        let mut params = ScoreParams::default();
        params.d = 1;
        params.max_priority_peers = 2;
        let (mut mgr, mut cap) = fixture(vec![topic], params);
        for conn in 1..=3usize {
            connect(&mut mgr, &mut cap, connection_id(conn), conn as u8, now);
            mgr.peers
                .get_mut(&connection_id(conn))
                .unwrap()
                .subscriptions
                .insert(([0; 4], topic), Default::default());
            mgr.subscribers.add(([0; 4], topic), connection_id(conn));
        }
        cap.0.clear();

        mgr.run_tick(now + IDLE_PEER_MIN_AGE + Duration::from_secs(1), &mut |event| {
            cap.0.push(event)
        });

        let meshed = mgr.test_mesh(topic)[0];
        let goodbyes: Vec<_> =
            cap.0
                .iter()
                .filter_map(|event| match event {
                    PeerControl::P2pSend(P2pSend::Rpc(RpcOutbound::Request(
                        RpcRequestOutbound { peer, request: RpcRequest::Goodbye(_), .. },
                    ))) => Some(*peer),
                    _ => None,
                })
                .collect();
        assert_eq!(goodbyes.len(), 1);
        assert_ne!(goodbyes[0], meshed, "new mesh member must be revalidated before shedding");
    }

    #[test]
    fn failed_outbound_goodbye_disconnects_peer() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        mgr.peers.get_mut(&connection_id(1)).unwrap().goodbye_sent = true;

        for stream_creation_error in [false, true] {
            cap.0.clear();
            if stream_creation_error {
                mgr.handle_event(
                    PeerEvent::P2pCannotCreateStream {
                        p2p_peer: connection_id(1),
                        protocol: StreamProtocol::Goodbye,
                        stream_gone: false,
                    },
                    now,
                    &mut |control| cap.0.push(control),
                );
                assert!(cap.0.is_empty(), "stream diagnostics must not duplicate teardown");
            }
            mgr.handle_event(
                PeerEvent::P2pOutboundMessageDropped {
                    p2p_peer: connection_id(1),
                    protocol: StreamProtocol::Goodbye,
                    msg: P2pSend::Rpc(RpcOutbound::Request(RpcRequestOutbound {
                        application_id: 0,
                        peer: connection_id(1),
                        request: RpcRequest::Goodbye(GOODBYE_TOO_MANY_PEERS.to_le_bytes()),
                    })),
                },
                now,
                &mut |control| cap.0.push(control),
            );
            assert_eq!(
                cap.0
                    .iter()
                    .filter(|control| matches!(control, PeerControl::P2pDisconnect {
                        p2p_connection,
                        ..
                    } if *p2p_connection == connection_id(1)))
                    .count(),
                1
            );
        }
    }

    #[test]
    fn idle_peer_score_tolerance_includes_small_positive_residual() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.max_priority_peers = 2;
        let (mut mgr, mut cap) = fixture(vec![], params);
        for conn in 1..=3usize {
            connect(&mut mgr, &mut cap, connection_id(conn), conn as u8, now);
        }

        let aged = now + IDLE_PEER_MIN_AGE + Duration::from_secs(1);
        mgr.last_decay = aged;
        mgr.peers.get_mut(&connection_id(1)).unwrap().application_score = IDLE_PEER_MAX_SCORE;
        mgr.peers.get_mut(&connection_id(2)).unwrap().application_score =
            IDLE_PEER_MAX_SCORE + 0.001;
        mgr.peers.get_mut(&connection_id(3)).unwrap().application_score =
            IDLE_PEER_MAX_SCORE + 0.001;
        cap.0.clear();

        mgr.run_tick(aged, &mut |c| cap.0.push(c));

        let goodbyes: Vec<PeerConnectionId> = cap
            .0
            .iter()
            .filter_map(|event| match event {
                PeerControl::P2pSend(P2pSend::Rpc(RpcOutbound::Request(RpcRequestOutbound {
                    application_id: _,
                    peer,
                    request: RpcRequest::Goodbye(bye),
                }))) if u64::from_le_bytes(*bye) == GOODBYE_TOO_MANY_PEERS => Some(*peer),
                _ => None,
            })
            .collect();
        assert_eq!(goodbyes, [connection_id(1)]);
    }

    fn subnet_mask(subnet: usize) -> [u8; 8] {
        let mut attnets = [0u8; 8];
        attnets[subnet / 8] |= 1 << (subnet % 8);
        attnets
    }

    /// A subnet the sweep could not fill raises the dial cap above the
    /// ordinary priority tier: at `max_priority_peers` we still dial a peer
    /// serving the starved subnet, but not one serving only a subnet we
    /// subscribe to and already have covered.
    #[test]
    fn deficit_subnet_peers_dial_past_priority_cap() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.d = 2;
        params.target_peers = 1;
        params.max_priority_peers = 10;
        params.target_dialled_peers = 0;
        let starved = GossipTopic::BeaconAttestation(5);
        let covered = GossipTopic::BeaconAttestation(6);
        let (mut mgr, mut cap) = fixture(vec![starved, covered], params);
        // Sit exactly at the ordinary priority cap, so only the deficit tier
        // can admit another dial.
        for conn in 1..=10usize {
            connect(&mut mgr, &mut cap, connection_id(conn), conn as u8, now);
        }
        mgr.test_mesh_extend(covered, [1, 2].map(connection_id));

        mgr.manage_mesh(now, &mut |c| cap.0.push(c));
        assert_eq!(mgr.deficit_attnets[0], 1 << 5, "only the unfilled subnet is a deficit");
        cap.0.clear();

        let serves_starved = test_enr_with(
            77,
            std::net::Ipv4Addr::new(10, 0, 0, 77),
            Some([0u8; 16]),
            Some(subnet_mask(5)),
            None,
        );
        let serves_covered = test_enr_with(
            88,
            std::net::Ipv4Addr::new(10, 0, 0, 88),
            Some([0u8; 16]),
            Some(subnet_mask(6)),
            None,
        );
        for enr in [serves_starved, serves_covered] {
            mgr.handle_event(
                PeerEvent::DiscNodeFound { enr, dial_addr: enr.quic4_socket() },
                now,
                &mut |c| cap.0.push(c),
            );
        }
        mgr.redial_known_peers(now, &mut |c| cap.0.push(c));

        let dialled: Vec<PeerId> = cap
            .0
            .iter()
            .filter_map(|e| match e {
                PeerControl::P2pDial { p2p, .. } => Some(*p2p),
                _ => None,
            })
            .collect();
        assert_eq!(dialled, vec![peer_id(77)], "only the deficit-covering peer clears the cap");
    }

    #[test]
    fn custody_deficit_keeps_redial_open_above_the_priority_cap() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.target_peers = 9;
        params.max_priority_peers = 10;
        params.target_dialled_peers = 0;
        let (mut mgr, mut cap) = fixture(vec![], params);
        mgr.custody_columns = 1;
        for seed in 1..=9 {
            mgr.dialing.insert(peer_id(seed), now);
        }
        for seed in [10, 11] {
            let key = Keypair::from_secret(&[seed; 32]).unwrap();
            let enr = Enr::builder()
                .ip4([10, 0, 0, seed].into())
                .quic4(9000)
                .eth2([0; 16])
                .cgc(128)
                .build(key.secret_key())
                .unwrap();
            mgr.database.add_enr(enr);
        }
        mgr.redial_known_peers(now, &mut |c| cap.0.push(c));
        assert_eq!(dials(&cap), 1);
        mgr.deficit_columns = 1;
        mgr.redial_known_peers(now, &mut |c| cap.0.push(c));
        assert_eq!(dials(&cap), 2);
    }

    #[test]
    fn dialled_deficit_dials_past_target_peers() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.target_peers = 1;
        params.max_priority_peers = 10;
        params.target_dialled_peers = 0;
        let (mut mgr, mut cap) = fixture(vec![], params);
        for conn in 1..=3usize {
            connect(&mut mgr, &mut cap, connection_id(conn), conn as u8, now);
        }
        let enr =
            test_enr_with(77, std::net::Ipv4Addr::new(10, 0, 0, 77), Some([0u8; 16]), None, None);
        mgr.handle_event(
            PeerEvent::DiscNodeFound { enr, dial_addr: enr.quic4_socket() },
            now,
            &mut |c| cap.0.push(c),
        );
        cap.0.clear();

        mgr.redial_known_peers(now, &mut |c| cap.0.push(c));
        assert_eq!(dials(&cap), 0, "inbound peers already fill target_peers");

        mgr.params.target_dialled_peers = 1;
        mgr.redial_known_peers(now, &mut |c| cap.0.push(c));
        assert_eq!(dials(&cap), 1);
    }

    #[test]
    fn idle_trim_spares_dialled_peers_at_target() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.max_priority_peers = 3;
        params.target_dialled_peers = 2;
        let (mut mgr, mut cap) = fixture(vec![], params);
        for conn in 1..=5usize {
            connect(&mut mgr, &mut cap, connection_id(conn), conn as u8, now);
            mgr.peers.get_mut(&connection_id(conn)).unwrap().application_score =
                IDLE_PEER_MAX_SCORE;
        }
        mgr.peers.get_mut(&connection_id(1)).unwrap().local_dialler = true;
        mgr.peers.get_mut(&connection_id(2)).unwrap().local_dialler = true;
        let aged = now + IDLE_PEER_MIN_AGE + Duration::from_secs(1);
        mgr.last_decay = aged;
        cap.0.clear();

        mgr.run_tick(aged, &mut |c| cap.0.push(c));

        let goodbyes: Vec<PeerConnectionId> = cap
            .0
            .iter()
            .filter_map(|event| match event {
                PeerControl::P2pSend(P2pSend::Rpc(RpcOutbound::Request(RpcRequestOutbound {
                    application_id: _,
                    peer,
                    request: RpcRequest::Goodbye(_),
                }))) => Some(*peer),
                _ => None,
            })
            .collect();
        assert_eq!(goodbyes.len(), 2);
        assert!(
            goodbyes.iter().all(|conn| *conn > connection_id(2)),
            "dialled peers spared: {goodbyes:?}"
        );
    }

    #[test]
    fn rpc_fatal_misbehaviour_evicts_on_tick() {
        let now = Instant::now();
        // Defaults: graylist_threshold = -80, Fatal delta = -200.
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        cap.0.clear();

        mgr.handle_event(
            PeerEvent::RpcMisbehaviour {
                p2p_peer: connection_id(1),
                severity: silver_common::RpcSeverity::Fatal,
                offence: silver_common::RpcOffence::InvalidBlock,
            },
            now,
            &mut |c| cap.0.push(c),
        );
        // Score is recomputed in tick — only then does the eviction fire.
        mgr.run_tick(now + Duration::from_millis(100), &mut |c| cap.0.push(c));

        assert!(
            cap.0.iter().any(|e| matches!(e, PeerControl::Ban { .. })),
            "Fatal severity must trigger eviction, got {:?}",
            cap.0
        );
        assert!(mgr.score(connection_id(1)).is_none(), "evicted peer should be gone");
    }

    #[test]
    fn gossip_spam_bans_the_peer() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        cap.0.clear();

        mgr.handle_event(
            PeerEvent::RpcMisbehaviour {
                p2p_peer: connection_id(1),
                severity: silver_common::RpcSeverity::Fatal,
                offence: silver_common::RpcOffence::GossipPublishSpam,
            },
            now,
            &mut |c| cap.0.push(c),
        );
        mgr.run_tick(now + Duration::from_millis(100), &mut |c| cap.0.push(c));

        assert!(cap.0.iter().any(|e| matches!(e, PeerControl::Ban { .. })), "got {:?}", cap.0);
        assert!(mgr.score(connection_id(1)).is_none(), "banned peer should be gone");
    }

    #[test]
    fn rpc_low_tolerance_penalises_but_keeps_peer() {
        let now = Instant::now();
        // Defaults: graylist_threshold = -80, Low delta = -10.
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);

        mgr.handle_event(
            PeerEvent::RpcMisbehaviour {
                p2p_peer: connection_id(1),
                severity: silver_common::RpcSeverity::LowTolerance,
                offence: silver_common::RpcOffence::ChunkFraming,
            },
            now,
            &mut |c| cap.0.push(c),
        );
        mgr.run_tick(now + Duration::from_millis(100), &mut |c| cap.0.push(c));

        let s = mgr.score(connection_id(1)).expect("peer still alive after a single Low report");
        assert!(s < 0.0 && s > -80.0, "expected mild negative score in (-80, 0), got {s}");
        assert!(
            !cap.0.iter().any(|e| matches!(e, PeerControl::Ban { .. })),
            "single Low report must not evict, got {:?}",
            cap.0
        );
    }

    #[test]
    fn out_of_range_rpc_blocks_accumulate_to_eviction() {
        use silver_common::{
            P2pStreamId, RpcResponse, RpcResponseInbound, SlotRange, TCache, TCacheId,
            TCacheProducer, TCacheTable, routes, test_util::SynthBlock, typed,
        };

        let now = Instant::now();
        // Eight Low reports at -10 each = -80, exactly at graylist (strict <
        // check, so push to nine to trip).
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);

        let mut rpc = TCache::producer(TCacheId::NetworkProcessing, 1 << 16);
        let columns = TCache::producer(TCacheId::RpcColumns, 1 << 16);
        let mut reader = typed::Reader::<routes::Backfill>::new(TCacheTable::from_iter([
            rpc.cache_ref(),
            columns.cache_ref(),
        ]));
        reader.open().unwrap();
        let block = SynthBlock::fulu(42, &[]);
        for application_id in 0..9 {
            let ssz = typed::Read::produced(
                rpc.write_with(block.bytes().len(), |buf| buf.copy_from_slice(block.bytes()))
                    .unwrap(),
            );
            let rsp = RpcResponseInbound {
                application_id,
                stream_id: P2pStreamId::new(
                    connection_id(1),
                    0,
                    StreamProtocol::BeaconBlocksByRange,
                    false,
                ),
                requested_range: Some(SlotRange { start: 40, count: 2 }),
                response: RpcResponse::BeaconBlock { fork_digest: [0; 4], ssz },
            };
            assert!(
                rsp.acquire(ssz, &mut reader, |event| {
                    mgr.handle_event(event, now, &mut |c| cap.0.push(c))
                })
                .is_none()
            );
        }
        mgr.run_tick(now + Duration::from_millis(100), &mut |c| cap.0.push(c));

        assert!(mgr.score(connection_id(1)).is_none());
        assert!(
            cap.0.iter().any(|e| matches!(e, PeerControl::Ban { .. })),
            "9× Low reports should accumulate past graylist, got {:?}",
            cap.0
        );
    }
}

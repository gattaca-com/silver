//! The live peer set and the gossip mesh grafted onto it: connections in
//! and out, subscriptions, GRAFT/PRUNE both ways, and the scoring that
//! decides which peers the mesh keeps.

use std::{
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

use flux_profiler::timed;
use rand::seq::SliceRandom;
use silver_common::{
    ATTESTATION_SUBNETS, GossipDomain, GossipTopic, IpBytes, MAX_ROUTABLE_GOSSIP_DOMAINS, P2pSend,
    PeerConnectionId, PeerControl, PeerId, RpcRequestOutbound, StreamProtocol,
    column_util::columns_of, rpc_rate_limit::RpcRateLimit, ssz_view::MetadataView,
};

use super::{
    PeerManager, SHORT_LIVED_CONNECTION, SHORT_LIVED_DIAL_BACKOFF, TRANSPORT_DISCONNECT,
    build_subnet_masks, mesh, sweep::SubscriptionChange,
};
use crate::{
    database::PeerRecord,
    scoring,
    state::{ArchivedState, TopicKey},
};

/// Remote prune this soon after graft = their heartbeat trimming an
/// oversubscribed mesh; re-grafting on the base backoff is futile.
/// P7 units per gossip message ignored for its slot. At the default threshold
/// of 5 and 0.999 decay per slot, a peer stays unpenalised below about five
/// such messages per slot, sustained. The honest rate is not measured.
const OUT_OF_RANGE_PENALTY: f64 = 0.001;
const QUICK_PRUNE_WINDOW: Duration = Duration::from_secs(5);

/// Caps futility escalation at `prune_backoff << 4` (60s → 960s).
const QUICK_PRUNE_MAX_SHIFT: u8 = 4;

const OPPORTUNISTIC_GRAFT_INTERVAL: Duration = Duration::from_secs(60);

const OPPORTUNISTIC_GRAFT_PEERS: usize = 2;

impl PeerManager {
    fn digests(
        domains: [Option<GossipDomain>; MAX_ROUTABLE_GOSSIP_DOMAINS],
    ) -> [Option<[u8; 4]>; MAX_ROUTABLE_GOSSIP_DOMAINS] {
        domains.map(|domain| domain.map(|domain| domain.digest()))
    }

    fn topic_domains(
        domains: [Option<GossipDomain>; MAX_ROUTABLE_GOSSIP_DOMAINS],
        topic: GossipTopic,
    ) -> [Option<GossipDomain>; MAX_ROUTABLE_GOSSIP_DOMAINS] {
        let mut out = [None; MAX_ROUTABLE_GOSSIP_DOMAINS];
        let mut len = 0;
        for domain in domains.into_iter().flatten() {
            if topic.supports_format(domain.format()) {
                out[len] = Some(domain);
                len += 1;
            }
        }
        out
    }

    fn active_topic_domains(
        &self,
        topic: GossipTopic,
    ) -> [Option<GossipDomain>; MAX_ROUTABLE_GOSSIP_DOMAINS] {
        Self::topic_domains(self.active_gossip_domains, topic)
    }

    fn active_topic_digests(
        &self,
        topic: GossipTopic,
    ) -> [Option<[u8; 4]>; MAX_ROUTABLE_GOSSIP_DOMAINS] {
        Self::digests(self.active_topic_domains(topic))
    }

    fn topic_active_on_digest(&self, topic: GossipTopic, digest: [u8; 4]) -> bool {
        Self::topic_active_on_domains(self.active_gossip_domains, topic, digest)
    }

    pub(super) fn topic_active_on_domains(
        domains: [Option<GossipDomain>; MAX_ROUTABLE_GOSSIP_DOMAINS],
        topic: GossipTopic,
        digest: [u8; 4],
    ) -> bool {
        Self::topic_on_domains(domains.into_iter().flatten(), topic, digest)
    }

    pub(super) fn topic_on_domains(
        mut domains: impl Iterator<Item = GossipDomain>,
        topic: GossipTopic,
        digest: [u8; 4],
    ) -> bool {
        domains.any(|domain| domain.digest() == digest && topic.supports_format(domain.format()))
    }

    /// A peer may subscribe on these ahead of their fork. Its subscription is
    /// kept until the domain becomes routable.
    pub fn set_scheduled_gossip_domains(&mut self, domains: impl Iterator<Item = GossipDomain>) {
        self.scheduled_gossip_domains.clear();
        self.scheduled_gossip_domains.extend(domains);
    }

    /// Current cached score. Recomputed on `tick`.
    pub fn score(&self, conn: PeerConnectionId) -> Option<f64> {
        self.peers.get(&conn).map(|p| p.cached_score)
    }

    /// Application-specific score nudge (P5). Negative values penalise.
    pub fn set_application_score(&mut self, conn: PeerConnectionId, delta: f64) {
        if let Some(p) = self.peers.get_mut(&conn) {
            p.application_score += delta;
        }
    }

    /// Size of the archive set.
    #[allow(dead_code)]
    pub(crate) fn archived_count(&self) -> usize {
        self.archived.len()
    }

    #[allow(clippy::too_many_arguments)]
    #[timed]
    pub(super) fn on_connected(
        &mut self,
        conn: PeerConnectionId,
        peer_id: PeerId,
        ip: IpBytes,
        port: u16,
        now: Instant,
        emit: &mut impl FnMut(PeerControl),
        local_dialler: bool,
    ) {
        let addr = SocketAddr::new(ip_bytes_to_addr(ip), port);
        self.dialing.remove(&peer_id);

        let duplicate = self
            .peers_by_id
            .get(&peer_id)
            .and_then(|c| self.peers.get(c).map(|p| (*c, p.local_dialler)));
        if let Some((existing_conn, existing_dialler)) = duplicate {
            let keep_new = existing_dialler == local_dialler ||
                (self.local_peer_id.as_bytes() < peer_id.as_bytes()) == local_dialler;
            if keep_new {
                silver_log::info!(
                    ?peer_id,
                    old = ?existing_conn,
                    new = ?conn,
                    "duplicate connection: replacing existing"
                );
                self.on_disconnected(existing_conn, now, "duplicate connection", emit);
                emit(PeerControl::P2pDisconnect { p2p: peer_id, p2p_connection: existing_conn });
            } else {
                silver_log::info!(
                    ?peer_id,
                    existing = ?existing_conn,
                    refused = ?conn,
                    "duplicate connection: refusing new"
                );
                emit(PeerControl::P2pDisconnect { p2p: peer_id, p2p_connection: conn });
                return;
            }
        }

        let Some(state) = self.peers.occupy(conn) else {
            silver_log::error!(?conn, ?peer_id, "connection id beyond the peer table; refused");
            emit(PeerControl::P2pDisconnect { p2p: peer_id, p2p_connection: conn });
            return;
        };
        state.connect(peer_id, addr, now);
        state.local_dialler = local_dialler;

        // Inherit counters if we remember this PeerId.
        if let Some(archive) = self.archived.remove(&peer_id) {
            state.restore_from_archive(archive, self.last_heartbeat);
        }

        // Index by /24 or /64 prefix for P6.
        self.ip_colocations
            .entry(state.ip_prefix)
            .or_insert_with(|| Vec::with_capacity(4))
            .push(conn);

        let initial_status = if local_dialler &&
            let Some(status) = self.status &&
            matches!(
                state.outbound_rpc_limits.admit_outbound(StreamProtocol::StatusV2, 1, now),
                RpcRateLimit::Allowed
            ) {
            Some(status)
        } else {
            None
        };

        if let Some(record) = self.database.by_peer_id(&peer_id) {
            silver_log::info!(?conn, ?addr, "trusted peer connected");
            state.is_trusted = record.is_trusted;
        }

        // Custody comes from the ENR or MetaData. A peer that dialled us may
        // have no ENR, and pings wait for the next round.
        let request_metadata =
            self.database.by_peer_id(&peer_id).is_none_or(|record| record.metadata.is_none()) &&
                state.try_admit_outbound(conn, StreamProtocol::Metadata, 1, now, true);

        self.peers_by_id.insert(peer_id, conn);
        self.database.add_peer_id(peer_id, conn, &self.dialing);

        emit(PeerControl::P2pSend(P2pSend::Identify(conn)));
        if let Some(status) = initial_status {
            // Send rpc Status
            emit(PeerControl::P2pSend(P2pSend::Rpc(silver_common::RpcOutbound::Request(
                RpcRequestOutbound {
                    application_id: 0,
                    peer: conn,
                    request: silver_common::RpcRequest::StatusV2(status),
                },
            ))));
        }

        if request_metadata {
            emit(PeerControl::P2pSend(P2pSend::Rpc(silver_common::RpcOutbound::Request(
                RpcRequestOutbound {
                    application_id: 0,
                    peer: conn,
                    request: silver_common::RpcRequest::MetaData,
                },
            ))));
        }

        if !self.our_topics.is_empty() {
            emit(PeerControl::P2pGossipAnnounceSubscriptions { p2p_connection: conn });
        }
    }

    /// Every `(topic, digest)` we subscribe to on the active gossip domains.
    pub fn our_subscriptions(&self) -> impl Iterator<Item = (GossipTopic, [u8; 4])> + '_ {
        self.our_topics.iter().flat_map(|&topic| {
            self.active_topic_digests(topic)
                .into_iter()
                .flatten()
                .map(move |digest| (topic, digest))
        })
    }

    pub fn subscriptions_generation(&self) -> u64 {
        self.subscriptions_generation
    }

    #[timed]
    pub(super) fn on_disconnected(
        &mut self,
        conn: PeerConnectionId,
        now: Instant,
        reason: &'static str,
        emit: &mut impl FnMut(PeerControl),
    ) -> Option<&PeerRecord> {
        let peer_id = self.peers.get(&conn)?.peer_id;
        let mesh_topics: Vec<_> = self
            .mesh
            .iter()
            .filter_map(|(topic, meshes)| meshes.contains(conn).then_some(*topic))
            .collect();
        for topic in mesh_topics {
            self.leave_mesh(conn, topic);
            // Connection is going away; no backoff to honour or advertise.
            emit(PeerControl::P2pGossipPrune {
                p2p: peer_id,
                p2p_connection: conn,
                topic,
                digest: self.current_digest(),
                backoff_seconds: None,
            });
        }

        let (dc_subscribed, dc_advertised) = self.data_column_overlap(conn, &self.peers[&conn]);
        let state = self.peers.vacate(conn).expect("live peer");
        self.subscribers.remove_peer(state.subscriptions.keys(), conn);
        if self.peers_by_id.get(&state.peer_id) == Some(&conn) {
            self.peers_by_id.remove(&state.peer_id);
        }

        let age = now.saturating_duration_since(state.connected_at);
        let user_agent =
            self.database.by_p2p_id(conn).and_then(|r| r.identify.as_ref()).map(|i| i.user_agent());
        silver_log::info!(
            p2p_peer = ?conn,
            peer_id = ?state.peer_id,
            addr = ?state.addr,
            reason,
            ?user_agent,
            age_ms = age.as_millis(),
            score = state.cached_score,
            dc_subscribed,
            dc_advertised,
            "peer disconnected"
        );

        // A connection dying young without a Goodbye is a failed dial in
        // all but name (remote gater denial, instant crash). The completed
        // handshake cleared any dial backoff, so re-arm a short one or the
        // redial loop re-knocks every tick.
        if reason == TRANSPORT_DISCONNECT && age < SHORT_LIVED_CONNECTION {
            self.database.dial_failed(&state.peer_id, now + SHORT_LIVED_DIAL_BACKOFF);
        }

        // De-index IP colocation.
        if let Some(v) = self.ip_colocations.get_mut(&state.ip_prefix) {
            v.retain(|c| *c != conn);
            if v.is_empty() {
                self.ip_colocations.remove(&state.ip_prefix);
            }
        }

        state.cancel_iwants(&mut self.promises, conn);

        // Archive counters for reputation persistence.
        self.archived.insert(peer_id, ArchivedState {
            application_score: state.application_score,
            behaviour_penalty: state.behaviour_penalty,
            // Drained, not taken: the slot keeps its capacity for the next
            // connection.
            topic_stats: state.topic_stats.drain().collect(),
            heartbeat_counters: state.heartbeat_counters,
            heartbeat_start: self.last_heartbeat,
            archived_at: now,
        });

        self.fail_attempts_on_disconnect(conn);
        self.database.peer_disconnected(conn)
    }

    pub(super) fn add_behaviour_penalty(
        &mut self,
        conn: PeerConnectionId,
        delta: f64,
        offence: &'static str,
    ) {
        if let Some(peer) = self.peers.get_mut(&conn) {
            peer.behaviour_penalty += delta;
            silver_log::info!(
                p2p_peer = ?conn,
                offence,
                delta,
                total = peer.behaviour_penalty,
                user_agent = peer.user_agent.as_str(),
                "P7 behaviour penalty"
            );
        }
    }

    /// No log: a flood would write one line per message.
    ///
    /// The message was credited P2 and P3 on arrival, before validation.
    /// Ignored for its slot it was never delivered, so the credit goes back.
    pub(super) fn add_out_of_range_delivery(&mut self, conn: PeerConnectionId, topic: GossipTopic) {
        let meshed = self.mesh.get(&topic).is_some_and(|meshes| meshes.contains(conn));
        let Some(peer) = self.peers.get_mut(&conn) else {
            return;
        };
        peer.behaviour_penalty += OUT_OF_RANGE_PENALTY;
        if let Some(t) = peer.topic_stats.get_mut(&topic) {
            t.first_deliveries = (t.first_deliveries - 1.0).max(0.0);
            if meshed {
                t.mesh_deliveries = (t.mesh_deliveries - 1.0).max(0.0);
            }
        }
    }

    pub(super) fn gc_archived(&mut self, now: Instant) {
        let ttl = self.params.archived_ttl;
        self.archived.retain(|_, a| now.saturating_duration_since(a.archived_at) < ttl);
    }

    /// Declare the routable fork domains for gossip: `current` plus its
    /// neighbours (the next domain during advance subscription, the
    /// previous while it drains). Diffs against each topic's `TopicMeshes`,
    /// emitting SUBSCRIBE for a newly-active digest and UNSUBSCRIBE +
    /// backoff-free PRUNE for a removed one. Idempotent: unchanged domains
    /// emit nothing.
    pub fn set_active_domains(
        &mut self,
        current: [u8; 4],
        other: Option<[u8; 4]>,
        emit: &mut impl FnMut(PeerControl),
    ) {
        let current_format =
            self.active_gossip_domains[0].map_or(silver_common::ForkName::Fulu, |d| d.format());
        self.set_active_gossip_domains(
            GossipDomain::new(current, current_format),
            other.map(|digest| GossipDomain::new(digest, current_format)),
            emit,
        );
    }

    pub fn set_active_gossip_domains(
        &mut self,
        current: GossipDomain,
        neighbours: impl IntoIterator<Item = GossipDomain>,
        emit: &mut impl FnMut(PeerControl),
    ) {
        let mut wanted_domains = [None; MAX_ROUTABLE_GOSSIP_DOMAINS];
        for (slot, domain) in
            wanted_domains.iter_mut().zip(std::iter::once(current).chain(neighbours))
        {
            *slot = Some(domain);
        }
        let wanted = Self::digests(wanted_domains);
        if let Some(index) = self.scheduled_gossip_domains.iter().position(|d| *d == current) {
            self.scheduled_gossip_domains.drain(..=index);
        }
        self.adopt_fork_digest(current.digest());
        if let Some(status) = &mut self.status {
            status[..4].copy_from_slice(&current.digest());
        }
        if self.active_gossip_domains == wanted_domains {
            return;
        }
        let old_domains = std::mem::replace(&mut self.active_gossip_domains, wanted_domains);
        self.active_gossip_digests = wanted;
        self.subscriptions_generation += 1;
        let capacity = self.params.d_high as usize;
        for &topic in &self.our_topics {
            let topic_wanted = Self::topic_domains(wanted_domains, topic);
            let topic_old = Self::topic_domains(old_domains, topic);
            let wanted_digests = Self::digests(topic_wanted);
            let old_digests = Self::digests(topic_old);

            let retired = if let Some(primary) = wanted_digests[0] {
                let meshes = self
                    .mesh
                    .entry(topic)
                    .or_insert_with(|| mesh::TopicMeshes::single(primary, capacity));
                meshes.set_domains(wanted_digests, capacity)
            } else {
                self.mesh
                    .remove(&topic)
                    .map_or_else(Default::default, mesh::TopicMeshes::into_meshes)
            };

            for digest in wanted_digests
                .into_iter()
                .flatten()
                .filter(|digest| !old_digests.contains(&Some(*digest)))
            {
                self.sweep_work.subscriptions.push(SubscriptionChange {
                    topic,
                    digest,
                    subscribe: true,
                });
            }

            // Drop any live digest no longer wanted: unsubscribe + drain its
            // mesh with backoff-free prunes (administrative, not punitive).
            for retired in retired.into_iter().flatten() {
                let digest = retired.digest;
                for conn in retired.peers {
                    let Some(peer) = self.peers.get_mut(&conn) else { continue };
                    if !self.mesh.get(&topic).is_some_and(|meshes| meshes.contains(conn)) &&
                        let Some(score) = peer.topic_stats.get_mut(&topic)
                    {
                        score.meshed_since = None;
                        score.mesh_active = false;
                        score.opportunistic = false;
                    }
                    emit(PeerControl::P2pGossipPrune {
                        p2p: peer.peer_id,
                        p2p_connection: conn,
                        topic,
                        digest,
                        backoff_seconds: None,
                    });
                }
                self.sweep_work.subscriptions.push(SubscriptionChange {
                    topic,
                    digest,
                    subscribe: false,
                });
            }
        }
        self.sweep_work.drop_inactive_subscriptions = true;
        self.retire_unsubscribed();
    }

    pub fn activate_topics(
        &mut self,
        topics: impl IntoIterator<Item = GossipTopic>,
        emit: &mut impl FnMut(PeerControl),
    ) {
        self.subscribe_topics(topics);
        self.on_subscriptions_changed(emit);
    }

    pub fn deactivate_topics(
        &mut self,
        topics: impl IntoIterator<Item = GossipTopic>,
        now: Instant,
        emit: &mut impl FnMut(PeerControl),
    ) {
        self.unsubscribe_topics(topics, now, emit);
        self.on_subscriptions_changed(emit);
    }

    pub fn has_topic(&self, topic: GossipTopic) -> bool {
        self.our_topics.contains(&topic)
    }

    /// `attesting` are the attestation subnets local validators publish on
    /// soon, which need subscribed peers but no mesh.
    pub fn update_duty_subnets(
        &mut self,
        attesting: u64,
        joined: impl IntoIterator<Item = GossipTopic>,
        left: impl IntoIterator<Item = GossipTopic>,
        now: Instant,
        emit: &mut impl FnMut(PeerControl),
    ) {
        self.duty_attnets = attesting;
        self.subscribe_topics(joined);
        self.unsubscribe_topics(left, now, emit);
        self.on_subscriptions_changed(emit);
    }

    fn subscribe_topics(&mut self, topics: impl IntoIterator<Item = GossipTopic>) {
        for topic in topics {
            if self.our_topics.contains(&topic) {
                continue;
            }
            self.our_topics.push(topic);
            self.subscriptions_generation += 1;
            let capacity = self.params.d_high as usize;
            let digests = self.active_topic_digests(topic);
            if let Some(primary) = digests[0] {
                let mut meshes = mesh::TopicMeshes::single(primary, capacity);
                meshes.set_domains(digests, capacity);
                self.mesh.insert(topic, meshes);
            }
            for digest in digests.into_iter().flatten() {
                self.sweep_work.subscriptions.push(SubscriptionChange {
                    topic,
                    digest,
                    subscribe: true,
                });
            }
        }
    }

    fn unsubscribe_topics(
        &mut self,
        topics: impl IntoIterator<Item = GossipTopic>,
        now: Instant,
        emit: &mut impl FnMut(PeerControl),
    ) {
        let generation = self.subscriptions_generation;
        for topic in topics {
            let Some(index) = self.our_topics.iter().position(|&ours| ours == topic) else {
                continue;
            };
            self.our_topics.remove(index);
            self.subscriptions_generation += 1;
            while let Some((conn, digest)) = self.mesh.get(&topic).and_then(|meshes| {
                meshes.iter().find_map(|mesh| Some((*mesh.peers.last()?, mesh.digest)))
            }) {
                let Some(peer_id) = self.peers.get(&conn).map(|peer| peer.peer_id) else {
                    self.leave_mesh_digest(conn, topic, digest);
                    continue;
                };
                self.do_prune(
                    conn,
                    peer_id,
                    topic,
                    digest,
                    now,
                    self.params.unsubscribe_backoff,
                    "topic left",
                    emit,
                );
            }
            self.mesh.remove(&topic);
            for digest in self.active_topic_digests(topic).into_iter().flatten() {
                self.sweep_work.subscriptions.push(SubscriptionChange {
                    topic,
                    digest,
                    subscribe: false,
                });
            }
        }
        if generation != self.subscriptions_generation {
            self.retire_unsubscribed();
        }
    }

    fn on_subscriptions_changed(&mut self, emit: &mut impl FnMut(PeerControl)) {
        let (attnets, syncnets) = build_subnet_masks(&self.our_topics);
        let attnets = u64::from_le_bytes(attnets) | self.duty_attnets;
        self.required_attnets = attnets.to_le_bytes();
        self.required_syncnets = syncnets;
        for (deficit, required) in self.deficit_attnets.iter_mut().zip(self.required_attnets) {
            *deficit &= required;
        }
        self.deficit_syncnets &= self.required_syncnets;
        self.advertise_syncnets(emit);
    }

    pub fn advertise_attnets(&mut self, attnets: [u8; 8], emit: &mut impl FnMut(PeerControl)) {
        if MetadataView::attnets(&self.metadata) == &attnets {
            return;
        }
        let seq = MetadataView::seq_number(&self.metadata) + 1;
        self.metadata[..8].copy_from_slice(&seq.to_le_bytes());
        self.metadata[8..16].copy_from_slice(&attnets);
        emit(PeerControl::UpdateEnrAttnets { attnets });
    }

    fn advertise_syncnets(&mut self, emit: &mut impl FnMut(PeerControl)) {
        let syncnets = self.long_lived_syncnets | self.required_syncnets;
        if syncnets == MetadataView::syncnets(&self.metadata) {
            return;
        }
        let seq = MetadataView::seq_number(&self.metadata) + 1;
        self.metadata[..8].copy_from_slice(&seq.to_le_bytes());
        self.metadata[16] = syncnets;
        emit(PeerControl::UpdateEnrSyncnets { syncnets });
    }

    pub fn grow_custody(
        &mut self,
        custody_group_count: u64,
        columns: u128,
        emit: &mut impl FnMut(PeerControl),
    ) {
        assert!(self.custody_columns & !columns == 0, "custody only grows");
        let seq = MetadataView::seq_number(&self.metadata) + 1;
        self.metadata[..8].copy_from_slice(&seq.to_le_bytes());
        self.metadata[17..25].copy_from_slice(&custody_group_count.to_le_bytes());
        emit(PeerControl::UpdateEnrCgc { custody_group_count });

        let added = columns & !self.custody_columns;
        self.custody_columns = columns;
        self.activate_topics(columns_of(added).map(GossipTopic::DataColumnSidecar), emit);
        self.schedule_ping();
    }

    pub fn topic_rejoin_wait(&self) -> Duration {
        self.params.unsubscribe_backoff + self.params.heartbeat_interval
    }

    pub fn fan_out_subscriptions(&mut self) {
        for index in 0..self.our_topics.len() {
            let topic = self.our_topics[index];
            for digest in self.active_topic_digests(topic).into_iter().flatten() {
                self.sweep_work.subscriptions.push(SubscriptionChange {
                    topic,
                    digest,
                    subscribe: true,
                });
            }
        }
    }

    /// the first (current) sub-mesh's peers for a topic.
    #[cfg(test)]
    pub(crate) fn test_mesh(&self, topic: GossipTopic) -> &[PeerConnectionId] {
        self.mesh
            .get(&topic)
            .and_then(|m| m.iter().next())
            .map(|m| m.peers.as_slice())
            .unwrap_or(&[])
    }

    /// Test-only: push connections into a topic's current-digest sub-mesh,
    /// creating the mesh at the current digest if absent.
    #[cfg(test)]
    pub(crate) fn test_mesh_extend(
        &mut self,
        topic: GossipTopic,
        conns: impl IntoIterator<Item = PeerConnectionId>,
    ) {
        let digest = self.current_digest();
        let cap = self.params.d_high as usize;
        let meshes =
            self.mesh.entry(topic).or_insert_with(|| mesh::TopicMeshes::single(digest, cap));
        if let Some(mesh) = meshes.get_mut(digest) {
            mesh.peers.extend(conns);
        }
    }

    pub(super) fn remove_live_peer(&mut self, conn: PeerConnectionId) {
        if let Some(state) = self.peers.vacate(conn) {
            self.subscribers.remove_peer(state.subscriptions.keys(), conn);
        }
    }

    /// Mesh size for a topic (for tests/introspection).
    #[allow(dead_code)]
    pub(crate) fn mesh_size(&self, topic: GossipTopic) -> usize {
        self.mesh.get(&topic).map(|m| m.total()).unwrap_or(0)
    }

    #[timed]
    pub(super) fn on_subscribe(
        &mut self,
        conn: PeerConnectionId,
        topic: GossipTopic,
        digest: [u8; 4],
        now: Instant,
        emit: &mut impl FnMut(PeerControl),
    ) {
        let routable = self.topic_active_on_digest(topic, digest);
        if !routable &&
            !Self::topic_on_domains(self.scheduled_gossip_domains.iter().copied(), topic, digest)
        {
            return;
        }
        let (peer_id, score, is_trusted) = {
            let Some(peer) = self.peers.get_mut(&conn) else {
                return;
            };
            if peer.subscriptions.insert((digest, topic), Default::default()).is_none() {
                self.subscribers.add((digest, topic), conn);
            }
            (peer.peer_id, peer.cached_score, peer.is_trusted)
        };
        if !routable {
            return;
        }

        let we_want = self.our_topics.contains(&topic);
        let mesh_size =
            self.mesh.get(&topic).and_then(|m| m.get(digest)).map(|m| m.peers.len()).unwrap_or(0);
        silver_log::debug!(p2p_peer = ?conn, ?topic, we_want, mesh_size, "PM peer subscribed");

        // Opportunistic graft: if this is a topic we care about and our mesh
        // is below d_low, pull the peer in.
        if we_want &&
            (is_trusted ||
                (mesh_size < self.params.d_low as usize &&
                    score >= 0.0 &&
                    !self.is_backed_off(conn, (digest, topic), now)))
        {
            self.do_graft(conn, peer_id, topic, digest, now, false, emit);
        }
    }

    #[timed]
    pub(super) fn on_unsubscribe(
        &mut self,
        conn: PeerConnectionId,
        topic: GossipTopic,
        digest: [u8; 4],
        _now: Instant,
        emit: &mut impl FnMut(PeerControl),
    ) {
        let peer_id = match self.peers.get_mut(&conn) {
            Some(p) => {
                if p.subscriptions.remove(&(digest, topic)).is_some() {
                    self.subscribers.remove(&(digest, topic), conn);
                }
                p.peer_id
            }
            None => return,
        };
        silver_log::debug!(p2p_peer = ?conn, ?topic, "PM peer unsubscribed");
        // If peer was in this domain's mesh, remove them.
        if self.leave_mesh_digest(conn, topic, digest) {
            emit(PeerControl::P2pGossipPrune {
                p2p: peer_id,
                p2p_connection: conn,
                topic,
                digest,
                backoff_seconds: None,
            });
        }
    }

    #[timed]
    pub(super) fn on_remote_graft(
        &mut self,
        conn: PeerConnectionId,
        topic: GossipTopic,
        digest: [u8; 4],
        now: Instant,
        emit: &mut impl FnMut(PeerControl),
    ) {
        if !self.topic_active_on_digest(topic, digest) {
            return;
        }
        let Some(peer) = self.peers.get(&conn) else {
            if let Some(record) = self.database.by_p2p_id(conn) &&
                let Some(id) = record.peer_id
            {
                emit(PeerControl::P2pDisconnect { p2p: id, p2p_connection: conn })
            }
            return;
        };
        let peer_id = peer.peer_id;
        let score = peer.cached_score;
        let mesh_size =
            self.mesh.get(&topic).and_then(|m| m.get(digest)).map(|m| m.peers.len()).unwrap_or(0);
        // No mesh-size gate: refusing at the cap makes well-behaved remotes
        // retry on a 60s backoff loop forever and keeps us out of their
        // meshes (no first-delivery score → pruned as excess). Reference
        // gossipsub accepts and lets the heartbeat trim past d_high.
        let accept = self.our_topics.contains(&topic) &&
            (peer.is_trusted ||
                (score >= 0.0 && !self.is_backed_off(conn, (digest, topic), now)));
        if accept {
            crate::PeerCounters::MeshGraftAcceptedByUs.inc();
            self.do_graft(conn, peer_id, topic, digest, now, false, emit);
            silver_log::debug!(p2p_peer = ?conn, ?topic, mesh_size, "PM peer GRAFTed us: accepted");
        } else {
            crate::PeerCounters::MeshGraftRefusedByUs.inc();
            // Violation is judged against the deadline we advertised, not
            // `is_backed_off`'s slack or our own wait after the peer pruned us.
            if self.advertised_backoff(conn, (digest, topic)).is_some_and(|deadline| now < deadline)
            {
                crate::PeerCounters::MeshGraftBackoffViolation.inc();
                self.add_behaviour_penalty(conn, 1.0, "graft during prune backoff");
            }
            self.do_prune(
                conn,
                peer_id,
                topic,
                digest,
                now,
                self.params.prune_backoff,
                "graft refused",
                emit,
            );
            silver_log::debug!(p2p_peer = ?conn, ?topic, mesh_size, "PM peer GRAFTed us: refused");
        }
    }

    #[timed]
    pub(super) fn on_remote_prune(
        &mut self,
        conn: PeerConnectionId,
        topic: GossipTopic,
        digest: [u8; 4],
        now: Instant,
        backoff_seconds: Option<u64>,
        emit: &mut impl FnMut(PeerControl),
    ) {
        if !self.topic_active_on_digest(topic, digest) {
            return;
        }
        let meshed_since = self
            .peers
            .get(&conn)
            .and_then(|p| p.topic_stats.get(&topic))
            .and_then(|t| t.meshed_since);
        let was_in_mesh = self.leave_mesh_digest(conn, topic, digest);
        let mesh_size =
            self.mesh.get(&topic).and_then(|m| m.get(digest)).map(|m| m.peers.len()).unwrap_or(0);
        if !self.peers.contains_key(&conn) {
            if let Some(record) = self.database.by_p2p_id(conn) &&
                let Some(id) = record.peer_id
            {
                emit(PeerControl::P2pDisconnect { p2p: id, p2p_connection: conn })
            }
            return;
        }
        let quick = was_in_mesh &&
            meshed_since.is_some_and(|s| now.saturating_duration_since(s) < QUICK_PRUNE_WINDOW);
        let quick_prunes = self
            .peers
            .get_mut(&conn)
            .and_then(|p| p.topic_stats.get_mut(&topic))
            .map(|t| {
                if quick {
                    t.quick_prunes = (t.quick_prunes + 1).min(QUICK_PRUNE_MAX_SHIFT);
                } else if was_in_mesh {
                    t.quick_prunes = 0;
                }
                t.quick_prunes
            })
            .unwrap_or(0);
        let backoff = backoff_seconds.map(Duration::from_secs).unwrap_or(self.params.prune_backoff);
        // Futility escalation — longer-than-requested backoff is spec-legal
        // and stops the 61s graft/trim cycle against saturated meshes.
        let backoff = backoff.checked_mul(1 << quick_prunes).unwrap_or(backoff);
        self.set_backoff(conn, (digest, topic), now, backoff);
        if was_in_mesh {
            crate::PeerCounters::MeshPrunedByRemote.inc();
        }
        let user_agent = self.peers.get(&conn).map(|p| p.user_agent).unwrap_or_default();
        silver_log::debug!(
            p2p_peer = ?conn,
            ?topic,
            mesh_size,
            user_agent = user_agent.as_str(),
            was_in_mesh,
            meshed_for_ms =
                ?meshed_since.map(|s| now.saturating_duration_since(s).as_millis() as u64),
            backoff_s = backoff.as_secs(),
            quick_prunes,
            "PM peer PRUNEd us"
        );
    }

    pub(super) fn add_invalid_delivery(&mut self, conn: PeerConnectionId, topic: GossipTopic) {
        if let Some(peer) = self.peers.get_mut(&conn) {
            let t = peer.topic_stats.entry(topic).or_default();
            t.invalid_deliveries += 1.0;
        }
    }

    /// Unexpired opportunistic graft: still inside the activation window,
    /// so its score is structurally ~0 and proves nothing yet.
    fn in_opportunistic_grace(
        &self,
        conn: PeerConnectionId,
        topic: GossipTopic,
        now: Instant,
    ) -> bool {
        let activation = self.params.mesh_message_deliveries_activation_s;
        self.peers.get(&conn).and_then(|p| p.topic_stats.get(&topic)).is_some_and(|t| {
            t.opportunistic &&
                t.meshed_since
                    .is_some_and(|s| now.saturating_duration_since(s).as_secs_f64() < activation)
        })
    }

    /// Instant our backoff for this topic expires, if one is recorded. This
    /// is the value we advertise; `is_backed_off` enforces it with a
    /// heartbeat of slack on top.
    fn backoff_deadline(&self, conn: PeerConnectionId, key: TopicKey) -> Option<Instant> {
        self.peers.get(&conn).and_then(|p| p.backoffs.get(&key)).copied()
    }

    fn advertised_backoff(&self, conn: PeerConnectionId, key: TopicKey) -> Option<Instant> {
        self.peers.get(&conn).and_then(|p| p.advertised_backoffs.get(&key)).copied()
    }

    pub(crate) fn is_backed_off(
        &self,
        conn: PeerConnectionId,
        key: TopicKey,
        now: Instant,
    ) -> bool {
        let Some(deadline) = self.backoff_deadline(conn, key) else {
            return false;
        };
        deadline
            .checked_add(self.params.heartbeat_interval)
            .map_or(now < deadline, |deadline_with_slack| now < deadline_with_slack)
    }

    fn set_backoff(
        &mut self,
        conn: PeerConnectionId,
        key: TopicKey,
        now: Instant,
        backoff: Duration,
    ) {
        let Some(deadline) = now.checked_add(backoff) else {
            silver_log::warn!(
                p2p_peer = ?conn,
                ?key,
                ?backoff,
                "ignoring oversized prune backoff"
            );
            return;
        };
        let Some(peer) = self.peers.get_mut(&conn) else { return };
        peer.backoffs
            .entry(key)
            .and_modify(|current| *current = (*current).max(deadline))
            .or_insert(deadline);
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn do_graft(
        &mut self,
        conn: PeerConnectionId,
        peer_id: PeerId,
        topic: GossipTopic,
        digest: [u8; 4],
        now: Instant,
        opportunistic: bool,
        emit: &mut impl FnMut(PeerControl),
    ) {
        let d_high = self.params.d_high as usize;
        let meshes =
            self.mesh.entry(topic).or_insert_with(|| mesh::TopicMeshes::single(digest, d_high));
        let already_meshed = meshes.contains(conn);
        let Some(mesh) = meshes.get_mut(digest) else {
            // The digest is not a live domain for this topic; nothing to graft.
            return;
        };
        if mesh.peers.contains(&conn) {
            return;
        }
        mesh.peers.push(conn);
        // Seed per-topic state so P3 tracking kicks in after grace window.
        if !already_meshed && let Some(peer) = self.peers.get_mut(&conn) {
            let t = peer.topic_stats.entry(topic).or_default();
            t.meshed_since = Some(now);
            t.mesh_active = false;
            t.opportunistic = opportunistic;
        }
        silver_log::debug!(?topic, ?conn, "GRAFT peer");
        emit(PeerControl::P2pGossipGraft { p2p: peer_id, p2p_connection: conn, topic, digest });
    }

    #[allow(clippy::too_many_arguments)]
    fn do_prune(
        &mut self,
        conn: PeerConnectionId,
        peer_id: PeerId,
        topic: GossipTopic,
        digest: [u8; 4],
        now: Instant,
        backoff: Duration,
        reason: &'static str,
        emit: &mut impl FnMut(PeerControl),
    ) {
        let meshed_since = self
            .peers
            .get(&conn)
            .and_then(|p| p.topic_stats.get(&topic))
            .and_then(|t| t.meshed_since);
        let was_in_mesh = self.leave_mesh_digest(conn, topic, digest);
        self.set_backoff(conn, (digest, topic), now, backoff);
        // Advertise what we will actually enforce, not the nominal param:
        // `set_backoff` keeps any longer deadline already recorded, and a
        // shorter advertisement would invite a re-GRAFT we then penalise.
        // Round up so the advertised instant never precedes ours.
        let backoff_seconds = self.backoff_deadline(conn, (digest, topic)).map(|deadline| {
            let remaining = deadline.saturating_duration_since(now);
            remaining.as_secs() + u64::from(remaining.subsec_nanos() > 0)
        });
        // A peer-chosen backoff can leave the deadline within a second of
        // `Instant`'s limit.
        if let Some(secs) = backoff_seconds &&
            let Some(advertised) = now.checked_add(Duration::from_secs(secs)) &&
            let Some(peer) = self.peers.get_mut(&conn)
        {
            peer.advertised_backoffs
                .entry((digest, topic))
                .and_modify(|current| *current = (*current).max(advertised))
                .or_insert(advertised);
        }
        if was_in_mesh {
            crate::PeerCounters::MeshPrunedByUs.inc();
        }
        let user_agent = self.peers.get(&conn).map(|p| p.user_agent).unwrap_or_default();
        silver_log::debug!(
            p2p_peer = ?conn,
            ?topic,
            reason,
            user_agent = user_agent.as_str(),
            was_in_mesh,
            meshed_for_ms =
                ?meshed_since.map(|s| now.saturating_duration_since(s).as_millis() as u64),
            "PRUNE peer"
        );
        emit(PeerControl::P2pGossipPrune {
            p2p: peer_id,
            p2p_connection: conn,
            topic,
            digest,
            backoff_seconds,
        });
    }

    /// Remove `conn` from a specific digest's sub-mesh (per-digest events:
    /// our prune, a remote prune/unsubscribe on one wire topic).
    pub(super) fn leave_mesh_digest(
        &mut self,
        conn: PeerConnectionId,
        topic: GossipTopic,
        digest: [u8; 4],
    ) -> bool {
        let removed = if let Some(mesh) = self.mesh.get_mut(&topic).and_then(|m| m.get_mut(digest)) &&
            let Some(index) = mesh.peers.iter().position(|peer| *peer == conn)
        {
            mesh.peers.swap_remove(index);
            true
        } else {
            false
        };
        self.on_left_mesh(conn, topic, removed)
    }

    /// Remove `conn` from every sub-mesh of `topic` (peer gone entirely).
    pub(super) fn leave_mesh(&mut self, conn: PeerConnectionId, topic: GossipTopic) -> bool {
        let removed = self.mesh.get_mut(&topic).is_some_and(|m| m.remove(conn));
        self.on_left_mesh(conn, topic, removed)
    }

    /// Shared P3 mesh-failure bookkeeping after leaving a mesh. Only
    /// applies once the peer is out of every sub-mesh of the topic — being
    /// dropped from one digest while still meshed on the other is not a
    /// semantic mesh departure.
    fn on_left_mesh(&mut self, conn: PeerConnectionId, topic: GossipTopic, removed: bool) -> bool {
        let still_meshed = self.mesh.get(&topic).is_some_and(|m| m.contains(conn));
        if removed &&
            !still_meshed &&
            let Some(topic_score) =
                self.peers.get_mut(&conn).and_then(|peer| peer.topic_stats.get_mut(&topic))
        {
            let threshold = scoring::topic_params(&topic).p3_threshold;
            if topic_score.mesh_active && topic_score.mesh_deliveries < threshold {
                let deficit = threshold - topic_score.mesh_deliveries;
                topic_score.mesh_failure_penalty += deficit * deficit;
            }
            topic_score.meshed_since = None;
            topic_score.mesh_active = false;
        }

        removed
    }

    pub(super) fn manage_mesh(&mut self, now: Instant, emit: &mut impl FnMut(PeerControl)) {
        // Self-heal: a mesh entry with no live PeerState means a removal
        // path skipped the mesh sweep (see the graylist-evict leak). It
        // suppresses grafting via a phantom degree and, once quinn recycles
        // the handle, mesh-pushes to a peer that never grafted.
        let peers = &self.peers;
        for (topic, meshes) in self.mesh.iter_mut() {
            for mesh in meshes.iter_mut() {
                mesh.peers.retain(|conn| {
                    let live = peers.contains_key(conn);
                    if !live {
                        silver_log::warn!(?conn, ?topic, "dropping mesh entry with no peer state");
                    }
                    live
                });
            }
        }

        // Iterate over OUR topics (topics we care about). We briefly take
        // the topic list so `ensure_mesh_*` can take `&mut self`.
        let our_topics = std::mem::take(&mut self.our_topics);
        let opportunistic_graft_due = now.saturating_duration_since(self.last_opportunistic_graft) >=
            OPPORTUNISTIC_GRAFT_INTERVAL;
        let mut deficit_attnets = [0u8; 8];
        let mut deficit_syncnets = 0u8;
        let mut deficit_columns = 0u128;
        let mut deficits = 0u64;
        for topic in &our_topics {
            for digest in self.active_topic_digests(*topic).into_iter().flatten() {
                self.prune_negative_mesh_peers(*topic, digest, now, emit);
                self.ensure_mesh_filled(*topic, digest, now, emit);
                self.ensure_mesh_capped(*topic, digest, now, emit);
                if opportunistic_graft_due {
                    self.opportunistic_graft(*topic, digest, now, emit);
                }
            }
            // Measured after the fill: still short of `d` on every live
            // digest means we ran out of connected subscribers to graft, so
            // the shortfall can only be closed by acquiring peers.
            let d = self.params.d as usize;
            if self.mesh.get(topic).is_some_and(|m| m.iter().any(|sub| sub.peers.len() >= d)) {
                continue;
            }
            deficits += 1;
            match topic {
                GossipTopic::BeaconAttestation(n) if *n < 64 => {
                    deficit_attnets[(*n / 8) as usize] |= 1 << (*n % 8);
                }
                GossipTopic::SyncCommittee(n) if *n < 8 => deficit_syncnets |= 1 << *n,
                GossipTopic::DataColumnSidecar(n) if *n < 128 => deficit_columns |= 1u128 << *n,
                _ => {}
            }
        }
        let mesh_deficit_attnets = u64::from_le_bytes(deficit_attnets);
        let duty_deficit_attnets = self.duty_attnets_short_of_subscribers() & !mesh_deficit_attnets;
        deficits += u64::from(duty_deficit_attnets.count_ones());
        self.deficit_attnets = (mesh_deficit_attnets | duty_deficit_attnets).to_le_bytes();
        self.deficit_syncnets = deficit_syncnets;
        self.deficit_columns = deficit_columns;
        crate::PeerCounters::MeshSubnetDeficits.set(deficits);
        self.our_topics = our_topics;
        if opportunistic_graft_due {
            self.last_opportunistic_graft = now;
        }
    }

    fn duty_attnets_short_of_subscribers(&self) -> u64 {
        let digest = self.current_digest();
        let d = self.params.d as usize;
        (0..ATTESTATION_SUBNETS as u64)
            .filter(|&subnet| self.duty_attnets >> subnet & 1 == 1)
            .filter(|&subnet| {
                self.subscribers.of(digest, GossipTopic::BeaconAttestation(subnet)).len() < d
            })
            .fold(0, |mask, subnet| mask | 1 << subnet)
    }

    fn prune_negative_mesh_peers(
        &mut self,
        topic: GossipTopic,
        digest: [u8; 4],
        now: Instant,
        emit: &mut impl FnMut(PeerControl),
    ) {
        let peers: Vec<_> = self
            .mesh
            .get(&topic)
            .and_then(|m| m.get(digest))
            .into_iter()
            .flat_map(|m| &m.peers)
            .filter_map(|conn| {
                self.peers
                    .get(conn)
                    .filter(|peer| !peer.is_trusted && peer.cached_score < 0.0)
                    .map(|peer| (*conn, peer.peer_id))
            })
            .collect();
        for (conn, peer_id) in peers {
            self.do_prune(
                conn,
                peer_id,
                topic,
                digest,
                now,
                self.params.prune_backoff,
                "negative score",
                emit,
            );
        }
    }

    fn ensure_mesh_filled(
        &mut self,
        topic: GossipTopic,
        digest: [u8; 4],
        now: Instant,
        emit: &mut impl FnMut(PeerControl),
    ) {
        let current =
            self.mesh.get(&topic).and_then(|m| m.get(digest)).map(|m| m.peers.len()).unwrap_or(0);
        let mut needed = (self.params.d as usize).saturating_sub(current);
        let mut dialled_needed =
            (self.params.d_out as usize).saturating_sub(self.mesh_dialled_count(topic, digest));
        if needed == 0 && dialled_needed == 0 {
            return;
        }
        // Sort requires a buffer; the emit isn't what forces it.
        let mut candidates: Vec<PeerConnectionId> = self
            .subscribers
            .of(digest, topic)
            .iter()
            .copied()
            .filter(|conn| {
                let Some(peer) = self.peers.get(conn) else { return false };
                let meshed = self
                    .mesh
                    .get(&topic)
                    .and_then(|m| m.get(digest))
                    .is_some_and(|m| m.peers.contains(conn));
                !meshed &&
                    peer.cached_score >= 0.0 &&
                    !self.is_backed_off(*conn, (digest, topic), now)
            })
            .collect();
        candidates.shuffle(&mut rand::thread_rng());
        // A dialled deficit grafts past `d`; `ensure_mesh_capped` keeps them.
        for conn in candidates {
            if needed == 0 && dialled_needed == 0 {
                break;
            }
            let Some(peer) = self.peers.get(&conn) else { continue };
            if dialled_needed > 0 && peer.counts_as_dialled() {
                dialled_needed -= 1;
            } else if needed == 0 {
                continue;
            }
            needed = needed.saturating_sub(1);
            let peer_id = peer.peer_id;
            self.do_graft(conn, peer_id, topic, digest, now, false, emit);
        }
    }

    fn mesh_dialled_count(&self, topic: GossipTopic, digest: [u8; 4]) -> usize {
        self.mesh
            .get(&topic)
            .and_then(|m| m.get(digest))
            .map(|mesh| {
                mesh.peers
                    .iter()
                    .filter(|conn| self.peers.get(conn).is_some_and(|p| p.counts_as_dialled()))
                    .count()
            })
            .unwrap_or(0)
    }

    fn ensure_mesh_capped(
        &mut self,
        topic: GossipTopic,
        digest: [u8; 4],
        now: Instant,
        emit: &mut impl FnMut(PeerControl),
    ) {
        let d_high = self.params.d_high as usize;
        let d = self.params.d as usize;
        let current =
            self.mesh.get(&topic).and_then(|m| m.get(digest)).map(|m| m.peers.len()).unwrap_or(0);
        // Strictly above d_high (spec heartbeat rule): remote grafts can
        // push the mesh past the cap between heartbeats; a mesh sitting at
        // exactly d_high is steady state, not a prune trigger.
        if current <= d_high {
            return;
        }
        let excess = current.saturating_sub(d);
        if excess == 0 {
            return;
        }
        // Lowest selection score evicted first — no random component
        // (deliberate spec deviation: proven deliverers are never displaced
        // by unproven newcomers). Grace-window members rank ~0 (P3 not yet
        // active), below any positive-scoring incumbent a remote-graft
        // flood would otherwise displace. Unexpired opportunistic grafts
        // are exempt outright — a >median-at-selection score does not
        // guarantee surviving a deep trim — and are bounded (≤
        // OPPORTUNISTIC_GRAFT_PEERS per activation window), so the exempt
        // set can never dominate the mesh the way blanket grace exemption
        // did.
        // Sort requires a buffer; the emit isn't what forces it.
        let mut ranked: Vec<(PeerConnectionId, f64, PeerId, bool)> = self
            .mesh
            .get(&topic)
            .and_then(|m| m.get(digest))
            .map(|mesh| {
                mesh.peers
                    .iter()
                    .filter_map(|conn| {
                        if self.in_opportunistic_grace(*conn, topic, now) {
                            return None;
                        }
                        let p = self.peers.get(conn)?;
                        if p.is_trusted {
                            return None;
                        }
                        Some((
                            *conn,
                            scoring::selection_score(p, &topic, &self.params, now),
                            p.peer_id,
                            p.local_dialler,
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        ranked.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
        let d_out = self.params.d_out as usize;
        let mut dialled = self.mesh_dialled_count(topic, digest);
        let mut pruned = 0;
        for (conn, _, peer_id, local_dialler) in ranked {
            if pruned == excess {
                break;
            }
            if local_dialler {
                if dialled <= d_out {
                    continue;
                }
                dialled -= 1;
            }
            pruned += 1;
            self.do_prune(
                conn,
                peer_id,
                topic,
                digest,
                now,
                self.params.prune_backoff,
                "mesh capped",
                emit,
            );
        }
    }

    fn opportunistic_graft(
        &mut self,
        topic: GossipTopic,
        digest: [u8; 4],
        now: Instant,
        emit: &mut impl FnMut(PeerControl),
    ) {
        let Some(mesh) = self.mesh.get(&topic).and_then(|m| m.get(digest)) else { return };
        let mesh_peers: Vec<PeerConnectionId> = mesh.peers.clone();
        if mesh_peers.len() <= 1 {
            return;
        }
        // One round per activation window: stacking exempt grafts while the
        // last batch is still unproven would shrink the evictable pool.
        if mesh_peers.iter().any(|&conn| self.in_opportunistic_grace(conn, topic, now)) {
            return;
        }
        // Established members only: peers meshed for less than the P3
        // activation window score near zero structurally, so counting them
        // reads a freshly-built mesh as underperforming and re-grafts (then
        // prunes) before anyone has a chance to establish.
        let activation = self.params.mesh_message_deliveries_activation_s;
        let mut local_scores = Vec::with_capacity(mesh_peers.len());
        let mut global_scores = Vec::with_capacity(mesh_peers.len());
        for conn in &mesh_peers {
            let Some(peer) = self.peers.get(conn) else { continue };
            let Some(since) = peer.topic_stats.get(&topic).and_then(|t| t.meshed_since) else {
                continue;
            };
            if now.saturating_duration_since(since).as_secs_f64() < activation {
                continue;
            }
            local_scores.push(scoring::selection_score(peer, &topic, &self.params, now));
            global_scores.push(scoring::candidate_score(peer));
        }
        if local_scores.len() <= 1 {
            return;
        }

        // Trigger on topic-local merit: is *this* mesh underperforming?
        let saturation = scoring::topic_local_saturation(&topic, &self.params);
        if median(&mut local_scores) >= self.params.opportunistic_graft_fraction * saturation {
            return;
        }

        // Candidates have no topic-local record, so they are ranked — and
        // the members they must beat are measured — on global merit. The two
        // scales differ by the number of meshes a peer holds; comparing
        // across them would admit every candidate.
        let bar = median(&mut global_scores);
        let mut candidates: Vec<_> = self
            .subscribers
            .of(digest, topic)
            .iter()
            .copied()
            .filter(|conn| {
                let Some(peer) = self.peers.get(conn) else { return false };
                !mesh_peers.contains(conn) &&
                    scoring::candidate_score(peer) > bar &&
                    !self.is_backed_off(*conn, (digest, topic), now)
            })
            .collect();
        candidates.shuffle(&mut rand::thread_rng());
        for conn in candidates.into_iter().take(OPPORTUNISTIC_GRAFT_PEERS) {
            let Some(peer_id) = self.peers.get(&conn).map(|peer| peer.peer_id) else {
                continue;
            };
            self.do_graft(conn, peer_id, topic, digest, now, true, emit);
        }
    }
}

fn ip_bytes_to_addr(ip: IpBytes) -> IpAddr {
    match ip {
        IpBytes::V4(o) => IpAddr::V4(std::net::Ipv4Addr::from(o)),
        IpBytes::V6(o) => IpAddr::V6(std::net::Ipv6Addr::from(o)),
    }
}

/// Median of `values`, sorting it in place. Empty yields 0.0.
fn median(values: &mut [f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    values.sort_unstable_by(|a, b| a.total_cmp(b));
    let middle = values.len() / 2;
    if values.len().is_multiple_of(2) {
        (values[middle - 1] + values[middle]) * 0.5
    } else {
        values[middle]
    }
}

#[cfg(test)]
mod tests {
    use silver_common::{MessageId, Nanos, PeerEvent, ssz_view::METADATA_SIZE};
    use silver_config::{ScoreParams, SyncingConfig};

    use super::*;
    use crate::manager::fixture::*;

    /// `on_connected` emits `P2pSend::Identify` and a MetaData request; filter
    /// them out so subscribe-focused tests can assert on subscribe counts.
    fn subscribe_events(cap: &Captured) -> Vec<&PeerControl> {
        cap.0
            .iter()
            .filter(|c| {
                !matches!(
                    c,
                    PeerControl::P2pSend(
                        P2pSend::Identify(_) |
                            P2pSend::Rpc(silver_common::RpcOutbound::Request(
                                RpcRequestOutbound {
                                    request: silver_common::RpcRequest::MetaData,
                                    ..
                                }
                            ))
                    )
                )
            })
            .collect()
    }

    #[test]
    fn connect_with_no_topics_emits_nothing() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        assert!(subscribe_events(&cap).is_empty());
    }

    #[test]
    fn connect_announces_our_subscriptions_once() {
        let now = Instant::now();
        let topics = vec![GossipTopic::BeaconBlock, GossipTopic::VoluntaryExit];
        let (mut mgr, mut cap) = fixture(topics.clone(), ScoreParams::default());
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        assert!(matches!(subscribe_events(&cap).as_slice(), [
            PeerControl::P2pGossipAnnounceSubscriptions { p2p_connection }
        ] if *p2p_connection == connection_id(1)));
        let announced: Vec<_> = mgr.our_subscriptions().map(|(topic, _)| topic).collect();
        assert_eq!(announced, topics);
    }

    #[test]
    fn duty_subnet_without_enough_subscribers_is_a_deficit() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.d = 1;
        let (mut mgr, mut cap) = fixture(vec![], params);
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        let covered = GossipTopic::BeaconAttestation(5);
        mgr.on_subscribe(connection_id(1), covered, [0; 4], now, &mut |c| cap.0.push(c));

        mgr.update_duty_subnets(1 << 5 | 1 << 6, [], [], now, &mut |c| cap.0.push(c));
        assert_eq!(mgr.required_attnets, (1u64 << 5 | 1 << 6).to_le_bytes());
        mgr.manage_mesh(now, &mut |c| cap.0.push(c));
        assert_eq!(mgr.deficit_attnets, (1u64 << 6).to_le_bytes());
        assert!(mgr.mesh.get(&covered).is_none());
    }

    #[test]
    fn deactivate_prunes_mesh_then_unsubscribes() {
        let now = Instant::now();
        let topic = GossipTopic::BeaconAttestation(5);
        let (mut mgr, mut cap) = fixture(vec![topic], ScoreParams::default());
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        mgr.on_subscribe(connection_id(1), topic, [0; 4], now, &mut |c| cap.0.push(c));
        assert_eq!(mgr.test_mesh(topic), &[connection_id(1)]);

        cap.0.clear();
        mgr.update_duty_subnets(0, [], [topic], now, &mut |c| cap.0.push(c));
        mgr.run_sweep(now, &mut |c| cap.0.push(c));
        assert!(matches!(cap.0.as_slice(), [
            PeerControl::P2pGossipPrune { p2p_connection: pruned, backoff_seconds: Some(10), .. },
            PeerControl::P2pGossipUnsubscribe { p2p_connection: unsubscribed, .. },
        ] if *pruned == connection_id(1) && *unsubscribed == connection_id(1)));
        assert!(mgr.our_topics.is_empty());
        assert!(!mgr.mesh.contains_key(&topic));
        assert_eq!(mgr.required_attnets, [0; 8]);
    }

    #[test]
    fn syncnets_advertise_long_lived_and_subscribed_subnets() {
        let now = Instant::now();
        let mut metadata = [0u8; METADATA_SIZE];
        metadata[..8].copy_from_slice(&7u64.to_le_bytes());
        metadata[16] = 0b0001;
        let mut mgr = PeerManager::new(
            peer_id(99),
            vec![],
            vec![],
            ScoreParams::default(),
            SyncingConfig::default(),
            [0u8; 4],
            metadata,
            0,
        );
        let mut cap = Captured::default();
        let syncnet_updates = |cap: &Captured| -> Vec<u8> {
            cap.0
                .iter()
                .filter_map(|event| match event {
                    PeerControl::UpdateEnrSyncnets { syncnets } => Some(*syncnets),
                    _ => None,
                })
                .collect()
        };

        mgr.activate_topics([GossipTopic::SyncCommittee(0)], &mut |c| cap.0.push(c));
        assert!(syncnet_updates(&cap).is_empty(), "long-lived subnet is already advertised");

        mgr.activate_topics([GossipTopic::SyncCommittee(2)], &mut |c| cap.0.push(c));
        assert_eq!(syncnet_updates(&cap), [0b0101]);
        assert_eq!(MetadataView::syncnets(mgr.metadata()), 0b0101);
        assert_eq!(MetadataView::seq_number(mgr.metadata()), 8);

        cap.0.clear();
        let left = [GossipTopic::SyncCommittee(0), GossipTopic::SyncCommittee(2)];
        mgr.update_duty_subnets(0, [], left, now, &mut |c| cap.0.push(c));
        assert_eq!(syncnet_updates(&cap), [0b0001]);
        assert_eq!(MetadataView::seq_number(mgr.metadata()), 9);
    }

    #[test]
    fn grown_custody_is_advertised_and_subscribed() {
        let mut metadata = [0u8; METADATA_SIZE];
        metadata[..8].copy_from_slice(&7u64.to_le_bytes());
        metadata[17..25].copy_from_slice(&8u64.to_le_bytes());
        let mut mgr = PeerManager::new(
            peer_id(99),
            vec![],
            vec![GossipTopic::DataColumnSidecar(1)],
            ScoreParams::default(),
            SyncingConfig::default(),
            [0u8; 4],
            metadata,
            0b10,
        );
        let mut cap = Captured::default();

        mgr.grow_custody(16, 0b1010, &mut |c| cap.0.push(c));
        assert!(
            cap.0
                .iter()
                .any(|c| matches!(c, PeerControl::UpdateEnrCgc { custody_group_count: 16 }))
        );
        assert_eq!(MetadataView::custody_group_count(mgr.metadata()), 16);
        assert_eq!(MetadataView::seq_number(mgr.metadata()), 8);
        assert_eq!(mgr.custody_columns, 0b1010);
        assert!(mgr.has_topic(GossipTopic::DataColumnSidecar(3)));
        assert!(mgr.sweep_work.ping);
    }

    /// Capability updates and unsubscribe affect only their own digest.
    #[test]
    fn partial_caps_follow_subscription_lifecycle() {
        let now = Instant::now();
        let topic = GossipTopic::DataColumnSidecar(3);
        let (mut mgr, mut cap) = fixture(vec![topic], ScoreParams::default());
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        let mut emit = |c| cap.0.push(c);
        mgr.set_active_domains([0; 4], Some([1; 4]), &mut emit);
        for digest in [[0; 4], [1; 4]] {
            mgr.on_subscribe(connection_id(1), topic, digest, now, &mut emit);
        }

        mgr.handle_event(
            PeerEvent::P2pGossipExtensions { p2p_peer: connection_id(1), partial_messages: true },
            now,
            &mut emit,
        );
        mgr.handle_event(
            PeerEvent::P2pGossipPartialCaps {
                p2p_peer: connection_id(1),
                digest: [0; 4],
                subnet: 3,
                requests: true,
                supports_sending: false,
            },
            now,
            &mut emit,
        );
        let peer = mgr.peers.get(&connection_id(1)).unwrap();
        assert!(peer.partial_extensions);
        assert!(peer.subscriptions[&([0; 4], topic)].requests);
        assert!(peer.subscriptions[&([0; 4], topic)].supports_sending);
        assert!(!peer.subscriptions[&([1; 4], topic)].requests);

        // A later subscription update without flags replaces them.
        mgr.handle_event(
            PeerEvent::P2pGossipPartialCaps {
                p2p_peer: connection_id(1),
                digest: [0; 4],
                subnet: 3,
                requests: false,
                supports_sending: false,
            },
            now,
            &mut emit,
        );
        let peer = mgr.peers.get(&connection_id(1)).unwrap();
        assert!(!peer.subscriptions[&([0; 4], topic)].requests);
        assert!(!peer.subscriptions[&([0; 4], topic)].supports_sending);

        // Unsubscribe clears whatever the last update set.
        mgr.handle_event(
            PeerEvent::P2pGossipPartialCaps {
                p2p_peer: connection_id(1),
                digest: [1; 4],
                subnet: 3,
                requests: true,
                supports_sending: true,
            },
            now,
            &mut emit,
        );
        mgr.handle_event(
            PeerEvent::P2pGossipTopicUnsubscribe {
                p2p_peer: connection_id(1),
                topic,
                digest: [0; 4],
            },
            now,
            &mut emit,
        );
        let peer = mgr.peers.get(&connection_id(1)).unwrap();
        assert!(!peer.subscriptions.contains_key(&([0; 4], topic)));
        assert!(peer.subscriptions[&([1; 4], topic)].requests);
        assert!(peer.subscriptions[&([1; 4], topic)].supports_sending);
        assert!(mgr.mesh[&topic].get([1; 4]).unwrap().peers.contains(&connection_id(1)));
    }

    #[test]
    fn announcements_before_the_connection_apply_once_it_registers() {
        let now = Instant::now();
        let topic = GossipTopic::DataColumnSidecar(3);
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        let conn = PeerConnectionId::new(1, 1);
        let mut emit = |c| cap.0.push(c);
        for event in [
            PeerEvent::P2pGossipExtensions { p2p_peer: conn, partial_messages: true },
            PeerEvent::P2pGossipTopicSubscribe {
                p2p_peer: conn,
                topic: GossipTopic::BeaconBlock,
                digest: [0; 4],
            },
            PeerEvent::P2pGossipTopicUnsubscribe {
                p2p_peer: conn,
                topic: GossipTopic::BeaconBlock,
                digest: [0; 4],
            },
            PeerEvent::P2pGossipTopicSubscribe { p2p_peer: conn, topic, digest: [0; 4] },
            PeerEvent::P2pGossipPartialCaps {
                p2p_peer: conn,
                digest: [0; 4],
                subnet: 3,
                requests: true,
                supports_sending: false,
            },
        ] {
            mgr.handle_event(event, now, &mut emit);
        }

        // A late disconnect for the previous generation must preserve this queue.
        mgr.handle_event(
            PeerEvent::P2pDisconnect { p2p_peer: connection_id(1), peer_id: peer_id(2) },
            now,
            &mut emit,
        );
        connect(&mut mgr, &mut cap, conn, 1, now);

        let peer = mgr.peers.get(&conn).unwrap();
        assert!(peer.partial_extensions);
        assert_eq!(peer.subscriptions.len(), 1);
        assert!(peer.subscriptions[&([0; 4], topic)].requests);
        assert_eq!(mgr.subscribers.of([0; 4], topic), [conn]);
    }

    #[test]
    fn announcements_of_a_connection_that_never_registers_are_dropped() {
        let now = Instant::now();
        let topic = GossipTopic::DataColumnSidecar(3);
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        mgr.handle_event(
            PeerEvent::P2pGossipTopicSubscribe {
                p2p_peer: connection_id(1),
                topic,
                digest: [0; 4],
            },
            now,
            &mut |c| cap.0.push(c),
        );
        mgr.handle_event(
            PeerEvent::P2pDisconnect { p2p_peer: connection_id(1), peer_id: peer_id(1) },
            now,
            &mut |c| cap.0.push(c),
        );

        connect(&mut mgr, &mut cap, connection_id(1), 2, now);

        assert!(mgr.peers.get(&connection_id(1)).unwrap().subscriptions.is_empty());
    }

    #[test]
    fn peer_subscribes_and_we_graft_when_mesh_under_d_low() {
        let now = Instant::now();
        let topics = vec![GossipTopic::BeaconBlock];
        let (mut mgr, mut cap) = fixture(topics, ScoreParams::default());
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        cap.0.clear();

        mgr.handle_event(
            PeerEvent::P2pGossipTopicSubscribe {
                p2p_peer: connection_id(1),
                topic: GossipTopic::BeaconBlock,
                digest: [0; 4],
            },
            now,
            &mut |c| cap.0.push(c),
        );

        assert!(
            cap.0.iter().any(|e| matches!(
                e,
                PeerControl::P2pGossipGraft { topic, .. } if *topic == GossipTopic::BeaconBlock
            )),
            "expected a GRAFT, got {:?}",
            cap.0
        );
        assert_eq!(mgr.mesh_size(GossipTopic::BeaconBlock), 1);
    }

    #[test]
    fn negative_score_subscriber_is_not_grafted() {
        let now = Instant::now();
        let topic = GossipTopic::BeaconBlock;
        let (mut mgr, mut cap) = fixture(vec![topic], ScoreParams::default());
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        mgr.peers.get_mut(&connection_id(1)).unwrap().cached_score = -0.1;
        cap.0.clear();

        mgr.handle_event(
            PeerEvent::P2pGossipTopicSubscribe {
                p2p_peer: connection_id(1),
                topic,
                digest: [0; 4],
            },
            now,
            &mut |event| cap.0.push(event),
        );

        assert_eq!(mgr.mesh_size(topic), 0);
        assert!(!cap.0.iter().any(|event| matches!(event, PeerControl::P2pGossipGraft { .. })));

        mgr.handle_event(
            PeerEvent::P2pGossipTopicGraft { p2p_peer: connection_id(1), topic, digest: [0; 4] },
            now,
            &mut |event| cap.0.push(event),
        );

        assert_eq!(mgr.mesh_size(topic), 0);
        assert!(cap.0.iter().any(|event| matches!(
            event,
            PeerControl::P2pGossipPrune { p2p_connection, topic: pruned, .. }
                if *p2p_connection == connection_id(1) && *pruned == topic
        )));
    }

    #[test]
    fn remote_graft_accepted_past_d_high() {
        let now = Instant::now();
        let topic = GossipTopic::BeaconBlock;
        let mut params = ScoreParams::default();
        params.d_low = 0;
        params.d = 0;
        params.d_high = 2;
        let (mut mgr, mut cap) = fixture(vec![topic], params);
        for i in 1..=3u8 {
            connect(&mut mgr, &mut cap, connection_id(i as usize), i, now);
            mgr.handle_event(
                PeerEvent::P2pGossipTopicSubscribe {
                    p2p_peer: connection_id(i as usize),
                    topic,
                    digest: [0; 4],
                },
                now,
                &mut |event| cap.0.push(event),
            );
        }
        mgr.test_mesh_extend(topic, [1, 2].map(connection_id));
        cap.0.clear();

        mgr.handle_event(
            PeerEvent::P2pGossipTopicGraft { p2p_peer: connection_id(3), topic, digest: [0; 4] },
            now,
            &mut |event| cap.0.push(event),
        );

        assert_eq!(mgr.mesh_size(topic), 3);
        assert!(!cap.0.iter().any(|event| matches!(event, PeerControl::P2pGossipPrune {
                p2p_connection,
                ..
            } if *p2p_connection == connection_id(3))));
    }

    #[test]
    fn negative_mesh_peer_is_pruned_before_refill() {
        let now = Instant::now();
        let topic = GossipTopic::BeaconBlock;
        let (mut mgr, mut cap) = fixture(vec![topic], ScoreParams::default());
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        mgr.handle_event(
            PeerEvent::P2pGossipTopicSubscribe {
                p2p_peer: connection_id(1),
                topic,
                digest: [0; 4],
            },
            now,
            &mut |event| cap.0.push(event),
        );
        assert_eq!(mgr.mesh_size(topic), 1);
        mgr.peers.get_mut(&connection_id(1)).unwrap().application_score = -1.0;
        cap.0.clear();

        mgr.run_tick(now + Duration::from_secs(1), &mut |event| cap.0.push(event));

        assert_eq!(mgr.mesh_size(topic), 0);
        assert!(cap.0.iter().any(|event| matches!(
            event,
            PeerControl::P2pGossipPrune { p2p_connection, topic: pruned, .. }
                if *p2p_connection == connection_id(1) && *pruned == topic
        )));
    }

    #[test]
    fn randomized_refill_uses_only_eligible_peers() {
        let now = Instant::now();
        let topic = GossipTopic::BeaconBlock;
        let mut params = ScoreParams::default();
        params.d = 4;
        params.d_low = 0;
        let (mut mgr, mut cap) = fixture(vec![topic], params);
        for conn in 1..=6 {
            connect(&mut mgr, &mut cap, connection_id(conn), conn as u8, now);
            mgr.handle_event(
                PeerEvent::P2pGossipTopicSubscribe {
                    p2p_peer: connection_id(conn),
                    topic,
                    digest: [0; 4],
                },
                now,
                &mut |event| cap.0.push(event),
            );
            mgr.peers.get_mut(&connection_id(conn)).unwrap().cached_score = conn as f64;
        }
        mgr.peers.get_mut(&connection_id(1)).unwrap().cached_score = -0.1;
        mgr.set_backoff(connection_id(2), ([0; 4], topic), now, Duration::from_secs(60));

        mgr.ensure_mesh_filled(topic, [0; 4], now, &mut |event| cap.0.push(event));

        let mesh = mgr.test_mesh(topic);
        assert_eq!(mesh.len(), 4);
        assert!(!mesh.contains(&connection_id(1)));
        assert!(!mesh.contains(&connection_id(2)));
        assert!(mesh.iter().all(|conn| (connection_id(3)..=connection_id(6)).contains(conn)));
    }

    #[test]
    fn capping_spares_opportunistic_grafts_within_window() {
        let now = Instant::now();
        let topic = GossipTopic::BeaconBlock;
        let mut params = ScoreParams::default();
        params.d = 2;
        params.d_low = 0;
        params.d_high = 3;
        let (mut mgr, mut cap) = fixture(vec![topic], params);
        for conn in 1..=4 {
            connect(&mut mgr, &mut cap, connection_id(conn), conn as u8, now);
            mgr.peers.get_mut(&connection_id(conn)).unwrap().cached_score = conn as f64;
        }
        // 1..=3 are incumbents; 4 is an opportunistic graft with the lowest
        // effective score — exempt, so the trim falls on incumbent 1.
        for conn in 1..=3 {
            mgr.do_graft(
                connection_id(conn),
                peer_id(conn as u8),
                topic,
                [0; 4],
                now,
                false,
                &mut |event| cap.0.push(event),
            );
        }
        mgr.do_graft(connection_id(4), peer_id(4), topic, [0; 4], now, true, &mut |event| {
            cap.0.push(event)
        });
        mgr.peers.get_mut(&connection_id(4)).unwrap().cached_score = 0.0;
        cap.0.clear();

        mgr.ensure_mesh_capped(topic, [0; 4], now, &mut |event| cap.0.push(event));
        let mesh = mgr.test_mesh(topic);
        assert!(mesh.contains(&connection_id(4)));
        assert!(!mesh.contains(&connection_id(1)));

        // Past the activation window the exemption lapses: lowest score
        // (still peer 4) is evicted like anyone else.
        mgr.do_graft(connection_id(1), peer_id(1), topic, [0; 4], now, false, &mut |event| {
            cap.0.push(event)
        });
        mgr.do_graft(connection_id(2), peer_id(2), topic, [0; 4], now, false, &mut |event| {
            cap.0.push(event)
        });
        let settled =
            now + Duration::from_secs_f64(mgr.params.mesh_message_deliveries_activation_s);
        mgr.ensure_mesh_capped(topic, [0; 4], settled, &mut |event| cap.0.push(event));
        assert!(!mgr.test_mesh(topic).contains(&connection_id(4)));
    }

    #[test]
    fn capping_evicts_lowest_scores_first() {
        let now = Instant::now();
        let topic = GossipTopic::BeaconBlock;
        let mut params = ScoreParams::default();
        params.d = 8;
        params.d_low = 0;
        params.d_high = 12;
        let (mut mgr, mut cap) = fixture(vec![topic], params);
        for conn in 1..=12 {
            connect(&mut mgr, &mut cap, connection_id(conn), conn as u8, now);
            mgr.do_graft(
                connection_id(conn),
                peer_id(conn as u8),
                topic,
                [0; 4],
                now,
                false,
                &mut |event| cap.0.push(event),
            );
            mgr.peers.get_mut(&connection_id(conn)).unwrap().cached_score = conn as f64;
        }
        cap.0.clear();

        mgr.ensure_mesh_capped(topic, [0; 4], now, &mut |event| cap.0.push(event));
        assert_eq!(mgr.test_mesh(topic).len(), 12);
        assert!(cap.0.is_empty());

        connect(&mut mgr, &mut cap, connection_id(13), 13, now);
        mgr.do_graft(connection_id(13), peer_id(13), topic, [0; 4], now, false, &mut |event| {
            cap.0.push(event)
        });
        mgr.peers.get_mut(&connection_id(13)).unwrap().cached_score = 13.0;
        cap.0.clear();

        // Over cap: trims to d immediately — grace-window members are
        // eligible victims, top scorers retained.
        mgr.ensure_mesh_capped(topic, [0; 4], now, &mut |event| cap.0.push(event));

        let mesh = mgr.test_mesh(topic);
        assert_eq!(mesh.len(), 8);
        assert!((6..=13).all(|conn| mesh.contains(&connection_id(conn))));
        assert_eq!(
            cap.0
                .iter()
                .filter(|event| matches!(event, PeerControl::P2pGossipPrune { .. }))
                .count(),
            5
        );
    }

    #[test]
    fn capping_keeps_d_out_dialled_members_counting_trusted() {
        let now = Instant::now();
        let topic = GossipTopic::BeaconBlock;
        let params = ScoreParams { d: 8, d_low: 0, d_high: 12, d_out: 2, ..Default::default() };
        let (mut mgr, mut cap) = fixture(vec![topic], params);
        for conn in 1..=13 {
            connect(&mut mgr, &mut cap, connection_id(conn), conn as u8, now);
            mgr.do_graft(
                connection_id(conn),
                peer_id(conn as u8),
                topic,
                [0; 4],
                now,
                false,
                &mut |event| cap.0.push(event),
            );
            mgr.peers.get_mut(&connection_id(conn)).unwrap().cached_score = conn as f64;
        }
        mgr.peers.get_mut(&connection_id(1)).unwrap().is_trusted = true;
        mgr.peers.get_mut(&connection_id(2)).unwrap().local_dialler = true;
        mgr.peers.get_mut(&connection_id(3)).unwrap().local_dialler = true;
        cap.0.clear();

        mgr.ensure_mesh_capped(topic, [0; 4], now, &mut |event| cap.0.push(event));

        let mut mesh = mgr.test_mesh(topic).to_vec();
        mesh.sort_unstable();
        assert_eq!(
            mesh,
            [1, 3, 8, 9, 10, 11, 12, 13].map(connection_id),
            "trusted 1 + dialled 3 hold d_out"
        );
    }

    #[test]
    fn filling_grafts_dialled_subscribers_past_d() {
        let now = Instant::now();
        let topic = GossipTopic::BeaconBlock;
        let params = ScoreParams { d: 2, d_low: 0, d_high: 12, d_out: 2, ..Default::default() };
        let (mut mgr, mut cap) = fixture(vec![topic], params);
        for conn in 1..=6 {
            connect(&mut mgr, &mut cap, connection_id(conn), conn as u8, now);
            mgr.handle_event(
                PeerEvent::P2pGossipTopicSubscribe {
                    p2p_peer: connection_id(conn),
                    topic,
                    digest: [0; 4],
                },
                now,
                &mut |c| cap.0.push(c),
            );
        }
        mgr.test_mesh_extend(topic, [1, 2].map(connection_id));
        mgr.peers.get_mut(&connection_id(5)).unwrap().local_dialler = true;
        mgr.peers.get_mut(&connection_id(6)).unwrap().local_dialler = true;

        mgr.ensure_mesh_filled(topic, [0; 4], now, &mut |event| cap.0.push(event));

        let mut mesh = mgr.test_mesh(topic).to_vec();
        mesh.sort_unstable();
        assert_eq!(mesh, [1, 2, 5, 6].map(connection_id));
    }

    #[test]
    /// A remote that re-GRAFTs inside the backoff we advertised earns P7;
    /// one that waits the advertised window out lands in `is_backed_off`'s
    /// heartbeat slack — still refused, but not penalised for our own grace.
    fn regraft_inside_advertised_backoff_earns_p7() {
        let now = Instant::now();
        let topic = GossipTopic::BeaconBlock;
        let (mut mgr, mut cap) = fixture(vec![topic], ScoreParams::default());
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        connect(&mut mgr, &mut cap, connection_id(2), 2, now);
        let backoff = mgr.params.prune_backoff;
        for conn in [1, 2] {
            mgr.do_prune(
                connection_id(conn),
                peer_id(conn as u8),
                topic,
                [0; 4],
                now,
                backoff,
                "test",
                &mut |event| cap.0.push(event),
            );
        }

        mgr.handle_event(
            PeerEvent::P2pGossipTopicGraft { p2p_peer: connection_id(1), topic, digest: [0; 4] },
            now + Duration::from_secs(1),
            &mut |event| cap.0.push(event),
        );
        assert_eq!(
            mgr.peers[&connection_id(1)].behaviour_penalty,
            1.0,
            "early re-GRAFT must earn P7"
        );

        mgr.handle_event(
            PeerEvent::P2pGossipTopicGraft { p2p_peer: connection_id(2), topic, digest: [0; 4] },
            now + backoff,
            &mut |event| cap.0.push(event),
        );
        assert_eq!(
            mgr.peers[&connection_id(2)].behaviour_penalty,
            0.0,
            "honoured backoff must not earn P7"
        );
        assert!(
            !mgr.test_mesh(topic).contains(&connection_id(2)),
            "slack window still refuses the graft"
        );
    }

    #[test]
    fn prune_backs_off_only_its_own_digest() {
        let now = Instant::now();
        let topic = GossipTopic::BeaconBlock;
        let (old, new) = ([0; 4], [1; 4]);
        let (mut mgr, mut cap) = fixture(vec![topic], ScoreParams::default());
        mgr.set_active_domains(old, Some(new), &mut |_| {});
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        mgr.do_prune(
            connection_id(1),
            peer_id(1),
            topic,
            old,
            now,
            mgr.params.prune_backoff,
            "test",
            &mut |event| cap.0.push(event),
        );

        for digest in [new, old] {
            mgr.handle_event(
                PeerEvent::P2pGossipTopicGraft { p2p_peer: connection_id(1), topic, digest },
                now + Duration::from_secs(1),
                &mut |event| cap.0.push(event),
            );
        }
        let meshes = &mgr.mesh[&topic];
        assert_eq!(meshes.get(new).unwrap().peers, [connection_id(1)]);
        assert!(meshes.get(old).unwrap().peers.is_empty());
        assert_eq!(mgr.peers[&connection_id(1)].behaviour_penalty, 1.0);
    }

    #[test]
    fn retired_digest_drops_its_backoffs() {
        let now = Instant::now();
        let topic = GossipTopic::BeaconBlock;
        let (old, new) = ([0; 4], [1; 4]);
        let (mut mgr, mut cap) = fixture(vec![topic], ScoreParams::default());
        mgr.set_active_domains(old, Some(new), &mut |_| {});
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        for digest in [old, new] {
            mgr.do_prune(
                connection_id(1),
                peer_id(1),
                topic,
                digest,
                now,
                mgr.params.prune_backoff,
                "test",
                &mut |event| cap.0.push(event),
            );
        }

        mgr.set_active_domains(new, None, &mut |_| {});
        mgr.run_sweep(now, &mut |_| {});
        let peer = &mgr.peers[&connection_id(1)];
        assert_eq!(peer.backoffs.keys().collect::<Vec<_>>(), [&(new, topic)]);
        assert_eq!(peer.advertised_backoffs.keys().collect::<Vec<_>>(), [&(new, topic)]);
    }

    #[test]
    /// After the remote prunes us, our own wait may be escalated past theirs;
    /// its GRAFT once its own backoff ends is legal and must not earn P7.
    fn regraft_after_their_prune_is_not_a_violation() {
        let now = Instant::now();
        let topic = GossipTopic::BeaconBlock;
        let (mut mgr, mut cap) = fixture(vec![topic], ScoreParams::default());
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        mgr.do_graft(connection_id(1), peer_id(1), topic, [0; 4], now, false, &mut |event| {
            cap.0.push(event)
        });
        let pruned_at = now + Duration::from_secs(1);
        mgr.handle_event(
            PeerEvent::P2pGossipTopicPrune {
                p2p_peer: connection_id(1),
                topic,
                digest: [0; 4],
                backoff_seconds: Some(60),
            },
            pruned_at,
            &mut |event| cap.0.push(event),
        );
        assert_eq!(
            mgr.peers[&connection_id(1)].backoffs[&([0; 4], topic)],
            pruned_at + Duration::from_secs(120)
        );

        mgr.handle_event(
            PeerEvent::P2pGossipTopicGraft { p2p_peer: connection_id(1), topic, digest: [0; 4] },
            pruned_at + Duration::from_secs(61),
            &mut |event| cap.0.push(event),
        );
        assert_eq!(mgr.peers[&connection_id(1)].behaviour_penalty, 0.0);
    }

    #[test]
    /// The trigger is a fraction of the class's saturation, not an absolute:
    /// an attestation subnet saturates near 2.0, so a healthy attnet mesh
    /// must not read as underperforming the way a fixed threshold made it.
    fn opportunistic_graft_threshold_scales_with_topic_class() {
        let now = Instant::now();
        let topic = GossipTopic::BeaconAttestation(0);
        let mut params = ScoreParams::default();
        params.d = 2;
        params.d_low = 0;
        params.d_high = 8;
        let (mut mgr, mut cap) = fixture(vec![topic], params);
        for conn in 1..=4 {
            connect(&mut mgr, &mut cap, connection_id(conn), conn as u8, now);
            mgr.handle_event(
                PeerEvent::P2pGossipTopicSubscribe {
                    p2p_peer: connection_id(conn),
                    topic,
                    digest: [0; 4],
                },
                now,
                &mut |event| cap.0.push(event),
            );
        }
        for conn in [1, 2] {
            mgr.do_graft(
                connection_id(conn),
                peer_id(conn as u8),
                topic,
                [0; 4],
                now,
                false,
                &mut |event| cap.0.push(event),
            );
            // Saturate this topic's P2 (cap 1000 × weight 0.001 = 1.0).
            mgr.peers
                .get_mut(&connection_id(conn))
                .unwrap()
                .topic_stats
                .get_mut(&topic)
                .unwrap()
                .first_deliveries = 1000.0;
        }
        for conn in [3, 4] {
            mgr.peers.get_mut(&connection_id(conn)).unwrap().cached_score = 5.0;
        }

        let established = mgr.last_opportunistic_graft +
            OPPORTUNISTIC_GRAFT_INTERVAL +
            Duration::from_secs_f64(mgr.params.mesh_message_deliveries_activation_s);
        mgr.manage_mesh(established, &mut |event| cap.0.push(event));
        assert_eq!(mgr.mesh_size(topic), 2, "saturated attnet mesh must not graft");

        // Same mesh with no deliveries falls under the fractional bar.
        for conn in [1, 2] {
            mgr.peers
                .get_mut(&connection_id(conn))
                .unwrap()
                .topic_stats
                .get_mut(&topic)
                .unwrap()
                .first_deliveries = 0.0;
        }
        mgr.manage_mesh(established + OPPORTUNISTIC_GRAFT_INTERVAL, &mut |event| cap.0.push(event));
        assert_eq!(mgr.mesh_size(topic), 4, "starved attnet mesh must graft");
    }

    #[test]
    /// Candidates hold no topic-local record, so they are ranked on global
    /// merit against the members' global median — scoring them on the
    /// topic-local scale would zero out delivery credit earned elsewhere.
    fn opportunistic_graft_ranks_candidates_on_global_merit() {
        let now = Instant::now();
        let topic = GossipTopic::BeaconBlock;
        let mut params = ScoreParams::default();
        params.d = 2;
        params.d_low = 0;
        params.d_high = 8;
        let (mut mgr, mut cap) = fixture(vec![topic], params);
        for conn in 1..=4 {
            connect(&mut mgr, &mut cap, connection_id(conn), conn as u8, now);
            mgr.handle_event(
                PeerEvent::P2pGossipTopicSubscribe {
                    p2p_peer: connection_id(conn),
                    topic,
                    digest: [0; 4],
                },
                now,
                &mut |event| cap.0.push(event),
            );
        }
        for conn in [1, 2] {
            mgr.do_graft(
                connection_id(conn),
                peer_id(conn as u8),
                topic,
                [0; 4],
                now,
                false,
                &mut |event| cap.0.push(event),
            );
            mgr.peers.get_mut(&connection_id(conn)).unwrap().cached_score = 1.0;
        }
        // Candidate 3's merit is entirely P2 earned on other topics; 4 sits
        // below the members' global median.
        let three = mgr.peers.get_mut(&connection_id(3)).unwrap();
        three.cached_score = 10.0;
        three.last_breakdown.p2_first_deliveries = 10.0;
        mgr.peers.get_mut(&connection_id(4)).unwrap().cached_score = 0.5;

        let established = mgr.last_opportunistic_graft +
            OPPORTUNISTIC_GRAFT_INTERVAL +
            Duration::from_secs_f64(mgr.params.mesh_message_deliveries_activation_s);
        mgr.manage_mesh(established, &mut |event| cap.0.push(event));

        let mesh = mgr.test_mesh(topic);
        assert!(
            mesh.contains(&connection_id(3)),
            "candidate with global delivery merit must be grafted"
        );
        assert!(
            !mesh.contains(&connection_id(4)),
            "candidate below the members' global median must not be"
        );
    }

    #[test]
    fn opportunistic_graft_runs_on_duration_and_selects_above_median() {
        let now = Instant::now();
        let topic = GossipTopic::BeaconBlock;
        let mut params = ScoreParams::default();
        params.d = 2;
        params.d_low = 0;
        params.d_high = 8;
        let (mut mgr, mut cap) = fixture(vec![topic], params);
        for conn in 1..=5 {
            connect(&mut mgr, &mut cap, connection_id(conn), conn as u8, now);
            mgr.handle_event(
                PeerEvent::P2pGossipTopicSubscribe {
                    p2p_peer: connection_id(conn),
                    topic,
                    digest: [0; 4],
                },
                now,
                &mut |event| cap.0.push(event),
            );
        }
        mgr.do_graft(connection_id(1), peer_id(1), topic, [0; 4], now, false, &mut |event| {
            cap.0.push(event)
        });
        mgr.do_graft(connection_id(2), peer_id(2), topic, [0; 4], now, false, &mut |event| {
            cap.0.push(event)
        });
        for (conn, score) in [(1, 1.0), (2, 2.0), (3, 3.0), (4, 4.0), (5, 1.4)] {
            mgr.peers.get_mut(&connection_id(conn)).unwrap().cached_score = score;
        }
        let due = mgr.last_opportunistic_graft + OPPORTUNISTIC_GRAFT_INTERVAL;

        mgr.manage_mesh(due - Duration::from_nanos(1), &mut |event| cap.0.push(event));
        assert_eq!(mgr.mesh_size(topic), 2);

        // Due, but both members are inside the activation window: no median,
        // no graft.
        mgr.manage_mesh(due, &mut |event| cap.0.push(event));
        assert_eq!(mgr.mesh_size(topic), 2);
        assert_eq!(mgr.last_opportunistic_graft, due);

        // Past the activation window the members' scores count.
        let established =
            due + Duration::from_secs_f64(mgr.params.mesh_message_deliveries_activation_s);
        mgr.manage_mesh(established, &mut |event| cap.0.push(event));

        let mesh = mgr.test_mesh(topic);
        assert_eq!(mesh.len(), 4);
        assert!(mesh.contains(&connection_id(3)));
        assert!(mesh.contains(&connection_id(4)));
        assert!(!mesh.contains(&connection_id(5)));
    }

    #[test]
    fn quick_prune_escalates_backoff_and_long_residency_resets() {
        let now = Instant::now();
        let topic = GossipTopic::BeaconBlock;
        let (mut mgr, mut cap) = fixture(vec![topic], ScoreParams::default());
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);

        // Graft, then pruned 1s later (their heartbeat trim): base backoff
        // doubles.
        mgr.do_graft(connection_id(1), peer_id(1), topic, [0; 4], now, false, &mut |event| {
            cap.0.push(event)
        });
        let pruned_at = now + Duration::from_secs(1);
        mgr.handle_event(
            PeerEvent::P2pGossipTopicPrune {
                p2p_peer: connection_id(1),
                topic,
                digest: [0; 4],
                backoff_seconds: Some(60),
            },
            pruned_at,
            &mut |event| cap.0.push(event),
        );
        assert_eq!(mgr.peers[&connection_id(1)].topic_stats[&topic].quick_prunes, 1);
        assert_eq!(
            mgr.peers[&connection_id(1)].backoffs[&([0; 4], topic)],
            pruned_at + Duration::from_secs(120)
        );

        // Second quick trim: ×4.
        mgr.peers.get_mut(&connection_id(1)).unwrap().backoffs.clear();
        mgr.do_graft(connection_id(1), peer_id(1), topic, [0; 4], pruned_at, false, &mut |event| {
            cap.0.push(event)
        });
        let pruned_again = pruned_at + Duration::from_secs(1);
        mgr.handle_event(
            PeerEvent::P2pGossipTopicPrune {
                p2p_peer: connection_id(1),
                topic,
                digest: [0; 4],
                backoff_seconds: Some(60),
            },
            pruned_again,
            &mut |event| cap.0.push(event),
        );
        assert_eq!(mgr.peers[&connection_id(1)].topic_stats[&topic].quick_prunes, 2);
        assert_eq!(
            mgr.peers[&connection_id(1)].backoffs[&([0; 4], topic)],
            pruned_again + Duration::from_secs(240)
        );

        // A graft that outlives the window resets the escalation.
        mgr.peers.get_mut(&connection_id(1)).unwrap().backoffs.clear();
        mgr.do_graft(
            connection_id(1),
            peer_id(1),
            topic,
            [0; 4],
            pruned_again,
            false,
            &mut |event| cap.0.push(event),
        );
        let pruned_late = pruned_again + QUICK_PRUNE_WINDOW + Duration::from_secs(1);
        mgr.handle_event(
            PeerEvent::P2pGossipTopicPrune {
                p2p_peer: connection_id(1),
                topic,
                digest: [0; 4],
                backoff_seconds: Some(60),
            },
            pruned_late,
            &mut |event| cap.0.push(event),
        );
        assert_eq!(mgr.peers[&connection_id(1)].topic_stats[&topic].quick_prunes, 0);
        assert_eq!(
            mgr.peers[&connection_id(1)].backoffs[&([0; 4], topic)],
            pruned_late + Duration::from_secs(60)
        );
    }

    #[test]
    fn received_prune_honors_full_backoff_and_heartbeat_slack() {
        let now = Instant::now();
        let topic = GossipTopic::BeaconBlock;
        let params = ScoreParams::default();
        let heartbeat = params.heartbeat_interval;
        let (mut mgr, mut cap) = fixture(vec![topic], params);
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        mgr.handle_event(
            PeerEvent::P2pGossipTopicPrune {
                p2p_peer: connection_id(1),
                topic,
                digest: [0; 4],
                backoff_seconds: Some(7200),
            },
            now,
            &mut |event| cap.0.push(event),
        );
        let original_deadline = mgr.peers[&connection_id(1)].backoffs[&([0; 4], topic)];

        mgr.handle_event(
            PeerEvent::P2pGossipTopicPrune {
                p2p_peer: connection_id(1),
                topic,
                digest: [0; 4],
                backoff_seconds: Some(60),
            },
            now + Duration::from_secs(1),
            &mut |event| cap.0.push(event),
        );

        assert_eq!(mgr.peers[&connection_id(1)].backoffs[&([0; 4], topic)], original_deadline);
        let end_with_slack = now + Duration::from_secs(7200) + heartbeat;
        assert!(mgr.is_backed_off(
            connection_id(1),
            ([0; 4], topic),
            end_with_slack - Duration::from_nanos(1)
        ));
        assert!(!mgr.is_backed_off(connection_id(1), ([0; 4], topic), end_with_slack));

        connect(&mut mgr, &mut cap, connection_id(2), 2, now);
        mgr.handle_event(
            PeerEvent::P2pGossipTopicPrune {
                p2p_peer: connection_id(2),
                topic,
                digest: [0; 4],
                backoff_seconds: Some(u64::MAX),
            },
            now,
            &mut |event| cap.0.push(event),
        );
        assert!(!mgr.peers[&connection_id(2)].backoffs.contains_key(&([0; 4], topic)));
    }

    #[test]
    fn our_prune_after_near_max_remote_backoff_does_not_overflow() {
        let now = Instant::now();
        let topic = GossipTopic::BeaconBlock;
        let (mut mgr, mut cap) = fixture(vec![topic], ScoreParams::default());
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);

        let (mut fits, mut overflows) = (0u64, u64::MAX);
        while overflows - fits > 1 {
            let mid = fits + (overflows - fits) / 2;
            match now.checked_add(Duration::from_secs(mid)) {
                Some(_) => fits = mid,
                None => overflows = mid,
            }
        }
        mgr.handle_event(
            PeerEvent::P2pGossipTopicPrune {
                p2p_peer: connection_id(1),
                topic,
                digest: [0; 4],
                backoff_seconds: Some(fits),
            },
            now,
            &mut |event| cap.0.push(event),
        );
        assert!(mgr.peers[&connection_id(1)].backoffs.contains_key(&([0; 4], topic)));

        let later = now + Duration::from_nanos(1);
        let backoff = mgr.params.prune_backoff;
        mgr.do_prune(
            connection_id(1),
            peer_id(1),
            topic,
            [0; 4],
            later,
            backoff,
            "test",
            &mut |event| cap.0.push(event),
        );
    }

    #[test]
    fn unsubscribe_preserves_reputation_and_squares_mesh_failure() {
        let now = Instant::now();
        let topic = GossipTopic::BeaconBlock;
        let (mut mgr, mut cap) = fixture(vec![topic], ScoreParams::default());
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        mgr.handle_event(
            PeerEvent::P2pGossipTopicSubscribe {
                p2p_peer: connection_id(1),
                topic,
                digest: [0; 4],
            },
            now,
            &mut |event| cap.0.push(event),
        );
        let topic_score =
            mgr.peers.get_mut(&connection_id(1)).unwrap().topic_stats.get_mut(&topic).unwrap();
        topic_score.first_deliveries = 2.0;
        topic_score.mesh_deliveries = 0.2;
        topic_score.mesh_active = true;
        topic_score.invalid_deliveries = 3.0;

        mgr.handle_event(
            PeerEvent::P2pGossipTopicUnsubscribe {
                p2p_peer: connection_id(1),
                topic,
                digest: [0; 4],
            },
            now,
            &mut |event| cap.0.push(event),
        );

        let topic_score = &mgr.peers[&connection_id(1)].topic_stats[&topic];
        let deficit = scoring::topic_params(&topic).p3_threshold - 0.2;
        assert_eq!(mgr.mesh_size(topic), 0);
        assert_eq!(topic_score.first_deliveries, 2.0);
        assert_eq!(topic_score.invalid_deliveries, 3.0);
        assert_eq!(topic_score.mesh_failure_penalty, deficit * deficit);
        assert!(topic_score.meshed_since.is_none());
        assert!(!topic_score.mesh_active);
    }

    #[test]
    fn remote_prune_squares_mesh_failure() {
        let now = Instant::now();
        let topic = GossipTopic::BeaconBlock;
        let (mut mgr, mut cap) = fixture(vec![topic], ScoreParams::default());
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        mgr.handle_event(
            PeerEvent::P2pGossipTopicSubscribe {
                p2p_peer: connection_id(1),
                topic,
                digest: [0; 4],
            },
            now,
            &mut |event| cap.0.push(event),
        );
        let topic_score =
            mgr.peers.get_mut(&connection_id(1)).unwrap().topic_stats.get_mut(&topic).unwrap();
        topic_score.mesh_deliveries = 0.1;
        topic_score.mesh_active = true;

        mgr.handle_event(
            PeerEvent::P2pGossipTopicPrune {
                p2p_peer: connection_id(1),
                topic,
                digest: [0; 4],
                backoff_seconds: Some(60),
            },
            now,
            &mut |event| cap.0.push(event),
        );

        let topic_score = &mgr.peers[&connection_id(1)].topic_stats[&topic];
        let deficit = scoring::topic_params(&topic).p3_threshold - 0.1;
        assert_eq!(topic_score.mesh_failure_penalty, deficit * deficit);
        assert!(topic_score.meshed_since.is_none());
        assert!(!topic_score.mesh_active);
    }

    #[test]
    fn disconnect_squares_mesh_failure_before_archiving() {
        let now = Instant::now();
        let topic = GossipTopic::BeaconBlock;
        let id = peer_id(1);
        let (mut mgr, mut cap) = fixture(vec![topic], ScoreParams::default());
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        mgr.handle_event(
            PeerEvent::P2pGossipTopicSubscribe {
                p2p_peer: connection_id(1),
                topic,
                digest: [0; 4],
            },
            now,
            &mut |event| cap.0.push(event),
        );
        let topic_score =
            mgr.peers.get_mut(&connection_id(1)).unwrap().topic_stats.get_mut(&topic).unwrap();
        topic_score.mesh_deliveries = 0.3;
        topic_score.mesh_active = true;

        mgr.handle_event(
            PeerEvent::P2pDisconnect { p2p_peer: connection_id(1), peer_id: id },
            now,
            &mut |event| cap.0.push(event),
        );

        let topic_score = &mgr.archived[&id].topic_stats[&topic];
        let deficit = scoring::topic_params(&topic).p3_threshold - 0.3;
        assert_eq!(mgr.mesh_size(topic), 0);
        assert_eq!(topic_score.mesh_failure_penalty, deficit * deficit);
        assert!(topic_score.meshed_since.is_none());
        assert!(!topic_score.mesh_active);
    }

    #[test]
    fn out_of_range_deliveries_cost_a_fraction_of_an_invalid_frame() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        let topic = GossipTopic::BeaconAttestation(0);

        let mut deliver = |mgr: &mut PeerManager, count: usize, tick: Duration| {
            for _ in 0..count {
                let event = PeerEvent::P2pGossipOutOfRange { p2p_peer: connection_id(1), topic };
                mgr.handle_event(event, now, &mut |c| cap.0.push(c));
            }
            mgr.run_tick(now + tick, &mut |c| cap.0.push(c));
        };
        deliver(&mut mgr, 1000, Duration::from_millis(100));
        assert!(
            mgr.score(connection_id(1)).is_some_and(|score| score >= 0.0),
            "below the threshold"
        );
        deliver(&mut mgr, 9000, Duration::from_millis(200));
        assert!(mgr.score(connection_id(1)).is_none(), "graylisted and gone");
    }

    #[test]
    fn out_of_range_deliveries_revoke_arrival_credit() {
        let now = Instant::now();
        let topic = GossipTopic::BeaconBlock;
        let (mut mgr, mut cap) = fixture(vec![topic], ScoreParams::default());
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        mgr.do_graft(connection_id(1), peer_id(1), topic, [0; 4], now, false, &mut |c| {
            cap.0.push(c)
        });

        for id in 0..50u8 {
            let event = PeerEvent::NewGossip {
                p2p_peer: connection_id(1),
                topic,
                msg_hash: MessageId { id: [id; 20] },
                recv_ts: Nanos::from_secs(10),
                idontwant: None,
            };
            mgr.handle_event(event, now, &mut |c| cap.0.push(c));
            let event = PeerEvent::P2pGossipOutOfRange { p2p_peer: connection_id(1), topic };
            mgr.handle_event(event, now, &mut |c| cap.0.push(c));
        }

        let stats = &mgr.peers[&connection_id(1)].topic_stats[&topic];
        assert_eq!(stats.first_deliveries, 0.0);
        assert_eq!(stats.mesh_deliveries, 0.0);
    }

    #[test]
    fn invalid_frames_increment_behaviour_penalty_and_tick_bans() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.behaviour_penalty_threshold = 0.0;
        params.behaviour_penalty_weight = -10.0; // excess^2 * -10
        params.graylist_threshold = -80.0; // behaviour_penalty=3 → score=-90
        params.ip_ban_threshold = 1; // single eviction → BanIp for this test
        let (mut mgr, mut cap) = fixture(vec![], params);
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);

        for _ in 0..5 {
            mgr.handle_event(
                PeerEvent::P2pGossipInvalidFrame { p2p_peer: connection_id(1) },
                now,
                &mut |c| cap.0.push(c),
            );
        }
        assert!(mgr.score(connection_id(1)).is_some());
        mgr.run_tick(now + Duration::from_millis(100), &mut |c| cap.0.push(c));

        assert!(
            cap.0.iter().any(|e| matches!(e, PeerControl::Ban { .. })),
            "expected Ban, got {:?}",
            cap.0
        );
        assert!(
            cap.0.iter().any(|e| matches!(e, PeerControl::BanIp { .. })),
            "expected BanIp, got {:?}",
            cap.0
        );
        assert!(mgr.score(connection_id(1)).is_none(), "banned peer should be gone");
    }

    fn connect_dialler(
        mgr: &mut PeerManager,
        cap: &mut Captured,
        conn: usize,
        seed: u8,
        local_dial: bool,
        now: Instant,
    ) {
        mgr.handle_event(
            PeerEvent::P2pNewConnection {
                p2p_peer_id: connection_id(conn),
                peer_id_full: peer_id(seed),
                ip: IpBytes::V4([10, 0, 0, seed]),
                port: 4000 + seed as u16,
                local_dial,
            },
            now,
            &mut |c| cap.0.push(c),
        );
    }

    #[test]
    fn refused_duplicate_does_not_requeue_early_announcements() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        let keep_dialler = peer_id(99).as_bytes() < peer_id(1).as_bytes();
        connect_dialler(&mut mgr, &mut cap, 1, 1, keep_dialler, now);
        let refused = connection_id(2);
        let announcement =
            PeerEvent::P2pGossipExtensions { p2p_peer: refused, partial_messages: true };
        mgr.handle_event(announcement, now, &mut |_| {});
        connect_dialler(&mut mgr, &mut cap, 2, 1, !keep_dialler, now);
        assert!(!mgr.peers.contains_key(&refused));
        assert!(mgr.pending_announcements.take(refused).is_empty());

        // The transport can deliver another frame before it confirms the close.
        mgr.handle_event(announcement, now, &mut |_| {});
        mgr.handle_event(
            PeerEvent::P2pDisconnect { p2p_peer: refused, peer_id: peer_id(1) },
            now,
            &mut |_| {},
        );
        assert!(mgr.pending_announcements.take(refused).is_empty());
        assert!(mgr.peers.contains_key(&connection_id(1)));
    }

    #[test]
    fn duplicate_crossing_connections_keep_deterministic_survivor() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        connect_dialler(&mut mgr, &mut cap, 1, 1, true, now);
        connect_dialler(&mut mgr, &mut cap, 2, 1, false, now);

        let local_lower = peer_id(99).as_bytes() < peer_id(1).as_bytes();
        let survivor = if local_lower { 1 } else { 2 };
        let loser = if local_lower { 2 } else { 1 };

        assert_eq!(mgr.peers.len(), 1);
        assert!(mgr.peers.contains_key(&connection_id(survivor)));
        assert!(cap.0.iter().any(|c| matches!(
            c,
            PeerControl::P2pDisconnect { p2p_connection, .. } if *p2p_connection == connection_id(loser)
        )));
    }

    /// A peer that dialled us is unknown until its MetaData arrives, and no
    /// column request can go to it.
    #[test]
    fn new_peer_is_asked_for_metadata_once() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        let metadata_requests = |cap: &Captured| {
            cap.0
                .iter()
                .filter(|c| {
                    matches!(
                        c,
                        PeerControl::P2pSend(P2pSend::Rpc(silver_common::RpcOutbound::Request(
                            RpcRequestOutbound { request: silver_common::RpcRequest::MetaData, .. }
                        )))
                    )
                })
                .count()
        };
        connect_dialler(&mut mgr, &mut cap, 1, 1, false, now);
        assert_eq!(metadata_requests(&cap), 1);

        mgr.database.p2p_metadata(connection_id(1), [0u8; METADATA_SIZE]);
        connect_dialler(&mut mgr, &mut cap, 2, 1, false, now);
        assert_eq!(metadata_requests(&cap), 1, "its MetaData is known");
    }

    #[test]
    fn duplicate_same_direction_keeps_newest() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        connect_dialler(&mut mgr, &mut cap, 1, 1, false, now);
        connect_dialler(&mut mgr, &mut cap, 2, 1, false, now);

        assert_eq!(mgr.peers.len(), 1);
        assert!(mgr.peers.contains_key(&connection_id(2)));
        assert!(cap.0.iter().any(|c| matches!(
            c,
            PeerControl::P2pDisconnect { p2p_connection, .. } if *p2p_connection == connection_id(1)
        )));
    }

    #[test]
    fn ip_colocation_penalty_applies() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.ip_colocation_threshold = 2;
        params.ip_colocation_weight = -5.0;
        let (mut mgr, mut cap) = fixture(vec![], params);

        for i in 1..=5u8 {
            mgr.handle_event(
                PeerEvent::P2pNewConnection {
                    p2p_peer_id: connection_id(i as usize),
                    peer_id_full: peer_id(i),
                    ip: IpBytes::V4([10, 0, 0, i]),
                    port: 4000 + i as u16,
                    local_dial: false,
                },
                now,
                &mut |c| cap.0.push(c),
            );
        }
        mgr.run_tick(now + Duration::from_millis(100), &mut |c| cap.0.push(c));

        let s = mgr.score(connection_id(1)).unwrap();
        assert!((s - -45.0).abs() < 1e-9, "expected -45, got {s}");
    }

    #[test]
    fn disconnect_archives_and_reconnect_restores() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        // Zero free budget so the archived penalty shows in the score.
        params.behaviour_penalty_threshold = 0.0;
        let (mut mgr, mut cap) = fixture(vec![], params);
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);

        mgr.handle_event(
            PeerEvent::P2pGossipInvalidFrame { p2p_peer: connection_id(1) },
            now,
            &mut |c| cap.0.push(c),
        );
        mgr.handle_event(
            PeerEvent::P2pGossipInvalidFrame { p2p_peer: connection_id(1) },
            now,
            &mut |c| cap.0.push(c),
        );
        mgr.handle_event(
            PeerEvent::P2pDisconnect { p2p_peer: connection_id(1), peer_id: peer_id(1) },
            now,
            &mut |c| cap.0.push(c),
        );
        assert_eq!(mgr.archived_count(), 1);

        connect(&mut mgr, &mut cap, connection_id(99), 1, now);
        mgr.run_tick(now + Duration::from_millis(100), &mut |c| cap.0.push(c));
        let s = mgr.score(connection_id(99)).unwrap();
        assert!(s < 0.0, "expected restored penalty score, got {s}");
        assert_eq!(mgr.archived_count(), 0);
    }

    #[test]
    fn archived_state_dropped_past_ttl() {
        let mut now = Instant::now();
        let mut params = ScoreParams::default();
        params.archived_ttl = Duration::from_secs(10);
        let (mut mgr, mut cap) = fixture(vec![], params);
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        mgr.handle_event(
            PeerEvent::P2pDisconnect { p2p_peer: connection_id(1), peer_id: peer_id(1) },
            now,
            &mut |c| cap.0.push(c),
        );
        assert_eq!(mgr.archived_count(), 1);

        now += Duration::from_secs(11);
        mgr.run_tick(now, &mut |c| cap.0.push(c));
        assert_eq!(mgr.archived_count(), 0);
    }

    #[test]
    fn decay_drives_honest_peer_to_zero() {
        let mut now = Instant::now();
        let mut params = ScoreParams::default();
        params.behaviour_penalty_decay = 0.5;
        params.decay_to_zero = 0.01;
        let (mut mgr, mut cap) = fixture(vec![], params);
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);

        mgr.handle_event(
            PeerEvent::P2pGossipInvalidFrame { p2p_peer: connection_id(1) },
            now,
            &mut |c| cap.0.push(c),
        );

        for _ in 0..30 {
            now += Duration::from_secs(12);
            mgr.run_tick(now, &mut |c| cap.0.push(c));
        }
        let s = mgr.score(connection_id(1)).unwrap();
        assert!(s.abs() < 1e-6, "expected score ≈ 0 after decay, got {s}");
    }
}

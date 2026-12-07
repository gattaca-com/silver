//! Per-message gossip accounting: the IHAVE→IWANT promises we hold peers
//! to, who delivered a message first, and the IDONTWANT and forwarding
//! decisions that follow. The heartbeat sweep that turns an unkept
//! promise into a penalty lives here too.

use std::{collections::HashMap, time::Instant};

use flux_profiler::timed;
use silver_common::{
    GossipMsgOut, GossipTopic, GossipTraffic, LOCAL_GOSSIP_STREAM_ID, MessageId, Nanos, P2pSend,
    PeerConnectionId, PeerControl, PeerId, SelfBuiltGossip, TCacheRead,
};

use super::PeerManager;
use crate::{counters::GossipFlowCounters, scoring};

const MESH_MESSAGE_DELIVERIES_WINDOW_NS: u64 = 2_000_000_000;
// Several times an honest mesh peer's per-heartbeat rate of large messages,
// the only ones IDONTWANT is sent for.
const MAX_IDONTWANT_IDS_PER_HEARTBEAT: u16 = 1000;

pub(super) struct RecentDelivery {
    pub(super) topic: GossipTopic,
    pub(super) received_at: Nanos,
    pub(super) first_credited_peer: Option<PeerId>,
    pub(super) additional_credited_peers: Vec<PeerId>,
}

impl RecentDelivery {
    fn new(topic: GossipTopic, received_at: Nanos, credited_peer: Option<PeerId>) -> Self {
        Self {
            topic,
            received_at,
            first_credited_peer: credited_peer,
            additional_credited_peers: Vec::new(),
        }
    }

    fn credit(&mut self, peer_id: PeerId) -> bool {
        if self.first_credited_peer == Some(peer_id) ||
            self.additional_credited_peers.contains(&peer_id)
        {
            return false;
        }
        if self.first_credited_peer.is_none() {
            self.first_credited_peer = Some(peer_id);
        } else {
            self.additional_credited_peers.push(peer_id);
        }
        true
    }
}

impl PeerManager {
    /// One IHAVE frame: `received` counts its ids, seen or not; `wanted` holds
    /// the ones we have not seen. Trims `wanted` to what we IWANT and records
    /// a promise for each id kept.
    ///
    /// Over-cap ids are ignored without penalty, as in reference gossipsub: P7
    /// for gossip abuse comes from broken promises. Below the gossip threshold
    /// nothing is asked: `on_outbound_iwant` would drop the frame, and a
    /// promise without a sent IWANT can only expire.
    pub fn on_ihave(
        &mut self,
        conn: PeerConnectionId,
        received: usize,
        wanted: &mut Vec<MessageId>,
        now: Instant,
    ) {
        let Some(peer) = self.peers.get_mut(&conn) else {
            wanted.clear();
            return;
        };
        let max_ids = self.params.max_ihave_length;
        let ihaves_before = peer.ihaves_received;
        peer.ihave_frames_received = peer.ihave_frames_received.saturating_add(1);
        peer.ihaves_received =
            peer.ihaves_received.saturating_add(u16::try_from(received).unwrap_or(u16::MAX));

        let budget = match peer.ihave_frames_received > self.params.max_ihave_messages ||
            peer.gossip_gate_score() < self.params.gossip_threshold
        {
            true => 0,
            false => max_ids
                .saturating_sub(ihaves_before)
                .min(max_ids.saturating_sub(peer.iwant_ids_sent)),
        };
        wanted.truncate(usize::from(budget));
        peer.iwant_ids_sent = peer.iwant_ids_sent.saturating_add(wanted.len() as u16);

        // Same peer IHAVEing the same id twice is one outstanding promise.
        let deadline = now + self.params.iwant_followup;
        for &hash in wanted.iter() {
            let entry = self.promises.entry(hash).or_default();
            if !entry.iter().any(|(c, _)| *c == conn) {
                entry.push((conn, deadline));
            }
        }
    }

    /// Peer sent us an IWANT that hit our mcache. Check retransmission
    /// threshold and apply the score gate.
    #[timed]
    pub(super) fn on_iwant_received(
        &mut self,
        conn: PeerConnectionId,
        hash: MessageId,
        tcache: TCacheRead,
        traffic: GossipTraffic,
        emit: &mut impl FnMut(PeerControl),
    ) {
        let Some(peer) = self.peers.get_mut(&conn) else {
            return;
        };
        // A compliant peer asks for at most `max_ihave_length` ids per heartbeat.
        if peer.iwant_ids_served >= self.params.max_ihave_length {
            return;
        }
        if peer.msg_cache_insert(hash) > 2 {
            // exceeds retransmission threshold
            return;
        }
        if peer.gossip_gate_score() < self.params.gossip_threshold {
            return;
        }
        peer.iwant_ids_served += 1;
        if let Some(slot) = traffic.topic_slot() {
            GossipFlowCounters::iwant_served(slot);
        }
        emit(PeerControl::P2pSend(P2pSend::Gossip(GossipMsgOut {
            peer_id: conn,
            tcache,
            traffic,
        })));
    }

    /// Peer sent us an IDONTWANT - store the message id in the peer message
    /// cache.
    pub(super) fn on_idontwant_received(&mut self, conn: PeerConnectionId, hash: MessageId) {
        let Some(peer) = self.peers.get_mut(&conn) else {
            return;
        };
        if peer.idontwant_ids_received >= MAX_IDONTWANT_IDS_PER_HEARTBEAT {
            return;
        }
        peer.idontwant_ids_received += 1;
        peer.msg_cache_insert(hash);
    }

    pub(super) fn credit_mesh_delivery(
        &mut self,
        conn: PeerConnectionId,
        topic: GossipTopic,
    ) -> Option<PeerId> {
        if !self.mesh.get(&topic).is_some_and(|meshes| meshes.contains(conn)) {
            return None;
        }
        let peer = self.peers.get_mut(&conn)?;
        peer.topic_stats.entry(topic).or_default().mesh_deliveries += 1.0;
        Some(peer.peer_id)
    }

    pub(super) fn on_gossip_duplicate(
        &mut self,
        conn: PeerConnectionId,
        topic: GossipTopic,
        hash: MessageId,
        recv_ts: Nanos,
    ) {
        GossipFlowCounters::duplicate(topic);
        self.promises.remove(&hash);
        if !self.mesh.get(&topic).is_some_and(|meshes| meshes.contains(conn)) {
            return;
        }
        let Some(peer_id) = self.peers.get(&conn).map(|peer| peer.peer_id) else {
            return;
        };
        let Some(delivery) = self.recent_deliveries.get_mut(&hash) else {
            return;
        };
        if delivery.topic != topic ||
            recv_ts.0.saturating_sub(delivery.received_at.0) > MESH_MESSAGE_DELIVERIES_WINDOW_NS ||
            !delivery.credit(peer_id)
        {
            return;
        }
        if let Some(peer) = self.peers.get_mut(&conn) {
            peer.topic_stats.entry(topic).or_default().mesh_deliveries += 1.0;
        }
    }

    /// A fully-validated inbound gossip message arrived — this is the first
    /// (dedup-clean) delivery from any peer. Clear all promises for this id
    /// (every peer who IHAVE'd it kept their word, regardless of who
    /// actually reached us first), credit P2/P3 on the delivering peer, and
    /// fan out the pre-encoded IDONTWANT frame to every mesh peer except
    /// the sender so they stop racing this id toward us.
    #[timed]
    pub(super) fn on_new_gossip(
        &mut self,
        sender_conn: PeerConnectionId,
        topic: GossipTopic,
        msg_hash: MessageId,
        recv_ts: Nanos,
        idontwant: Option<TCacheRead>,
        emit: &mut impl FnMut(PeerControl),
    ) {
        crate::counters::GossipTopicCounters::recv(topic);

        // Any peer who promised this id is released — they did their job;
        // we just got another copy from someone else first.
        self.promises.remove(&msg_hash);

        if !matches!(topic, GossipTopic::DataColumnSidecar(_)) &&
            let Some(peer) = self.peers.get_mut(&sender_conn)
        {
            let t = peer.topic_stats.entry(topic).or_default();
            // P2 — first-delivery credit (capped + weighted in `compute_score`).
            t.first_deliveries += 1.0;
        }

        if !matches!(topic, GossipTopic::DataColumnSidecar(_)) {
            let credited_peer = self.credit_mesh_delivery(sender_conn, topic);
            if scoring::p3_scored(&topic) {
                self.recent_deliveries
                    .insert(msg_hash, RecentDelivery::new(topic, recv_ts, credited_peer));
            }
        }

        if let Some(idontwant) = idontwant {
            self.fan_out_idontwant(topic, sender_conn, idontwant, emit);
        }
    }

    /// A message this node built itself, from RPC or EL bytes: it goes to
    /// the topic mesh like a forwarded one. A syncing node publishes nothing;
    /// its peers are ahead of it.
    pub fn publish_local(
        &mut self,
        topic: GossipTopic,
        built: SelfBuiltGossip,
        emit: &mut impl FnMut(PeerControl),
    ) {
        if self.current_sync_target().is_syncing() {
            return;
        }
        let local = LOCAL_GOSSIP_STREAM_ID.peer();
        let SelfBuiltGossip { msg_id, domain, protobuf } = built;
        self.on_send_gossip(local, msg_id, topic, domain.digest(), protobuf, false, emit);
    }

    /// Mesh members on every digest of `topic`, except `sender`, whose score
    /// clears `gossip_threshold`.
    fn fan_out_idontwant(
        &self,
        topic: GossipTopic,
        sender: PeerConnectionId,
        idontwant: TCacheRead,
        emit: &mut impl FnMut(PeerControl),
    ) {
        let Some(meshes) = self.mesh.get(&topic) else {
            return;
        };
        for conn in meshes.iter().flat_map(|m| &m.peers) {
            if *conn == sender {
                continue;
            }
            let Some(peer) = self.peers.get(conn) else {
                continue;
            };
            if peer.gossip_gate_score() < self.params.gossip_threshold {
                continue;
            }
            emit(PeerControl::P2pSend(P2pSend::Gossip(GossipMsgOut {
                peer_id: *conn,
                tcache: idontwant,
                traffic: GossipTraffic::IDONTWANT,
            })));
        }
    }

    /// Compression tile has prepared a batched IHAVE frame for `topic`.
    /// Fan it out: one `P2pGossipSend` per non-mesh subscriber whose score
    /// clears `gossip_threshold`, capped at `max(d_lazy, gossip_factor *
    /// eligible)`.
    #[timed]
    pub(super) fn on_outbound_ihave(
        &mut self,
        topic: GossipTopic,
        digest: [u8; 4],
        protobuf: TCacheRead,
        partial_serving: bool,
        emit: &mut impl FnMut(PeerControl),
    ) {
        let mesh_for_topic = self.mesh.get(&topic).and_then(|meshes| meshes.get(digest));
        let eligible = |conn: &PeerConnectionId| {
            let Some(peer) = self.peers.get(conn) else { return false };
            // Mesh peers get full-body forwards, not IHAVE.
            !mesh_for_topic.is_some_and(|m| m.peers.contains(conn)) &&
                peer.gossip_gate_score() >= self.params.gossip_threshold &&
                !(partial_serving &&
                    peer.partial_extensions &&
                    peer.subscriptions
                        .get(&(digest, topic))
                        .is_some_and(|caps| caps.requests))
        };
        let subscribers = self.subscribers.of(digest, topic);
        let d_lazy = self.params.d_lazy as usize;
        let factor_cap = (self.params.gossip_factor * subscribers.len() as f64) as usize;
        let cap = if factor_cap <= d_lazy { d_lazy } else { d_lazy.max(factor_cap) };

        let mut emitted = 0usize;
        let mut visited = 0;
        for conn in subscribers {
            if emitted >= cap {
                break;
            }
            visited += 1;
            if !eligible(conn) {
                continue;
            }
            emit(PeerControl::P2pSend(P2pSend::Gossip(GossipMsgOut {
                peer_id: *conn,
                tcache: protobuf,
                traffic: GossipTraffic::IHAVE,
            })));
            emitted += 1;
        }
        self.subscribers.rotate_left(digest, topic, visited);
    }

    /// Compression tile has prepared an IWANT frame for a peer that just
    /// sent us IHAVE. Forward it to the network tile provided the peer is
    /// still live and scoring above `gossip_threshold` (mirrors rust-libp2p,
    /// which ignores IHAVE — and therefore doesn't send the IWANT reply —
    /// for peers below that threshold).
    #[timed]
    pub(super) fn on_outbound_iwant(
        &mut self,
        conn: PeerConnectionId,
        tcache: TCacheRead,
        emit: &mut impl FnMut(PeerControl),
    ) {
        let Some(peer) = self.peers.get(&conn) else {
            return;
        };
        if peer.gossip_gate_score() < self.params.gossip_threshold {
            return;
        }
        emit(PeerControl::P2pSend(P2pSend::Gossip(GossipMsgOut {
            peer_id: conn,
            tcache,
            traffic: GossipTraffic::IWANT,
        })));
    }

    #[timed]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn on_send_gossip(
        &mut self,
        sender: PeerConnectionId,
        msg_hash: MessageId,
        topic: GossipTopic,
        digest: [u8; 4],
        tcache: TCacheRead,
        partial_serving: bool,
        emit: &mut impl FnMut(PeerControl),
    ) {
        if sender == LOCAL_GOSSIP_STREAM_ID.peer() {
            GossipFlowCounters::published(topic);
        } else {
            GossipFlowCounters::accepted(topic);
        }
        let meshed = self.mesh.get(&topic).and_then(|m| m.get(digest));
        let mesh_len = meshed.map_or(0, |mesh| mesh.peers.len());
        for peer in meshed.into_iter().flat_map(|mesh| &mesh.peers) {
            let Some(peer_state) = self.peers.get_mut(peer) else {
                continue;
            };
            peer_state.topic_stats.entry(topic).or_default().fanout_total += 1;
            if *peer == sender {
                continue;
            }
            if peer_state.gossip_gate_score() < self.params.gossip_threshold {
                continue;
            }
            if peer_state.msg_cache_contains(&msg_hash) {
                // dontwant
                continue;
            }
            if partial_serving &&
                peer_state.partial_extensions &&
                peer_state.subscriptions.get(&(digest, topic)).is_some_and(|caps| caps.requests)
            {
                continue;
            }
            peer_state.topic_stats.entry(topic).or_default().fanout_sent += 1;
            crate::counters::GossipTopicCounters::sent(topic);
            emit(PeerControl::P2pSend(P2pSend::Gossip(GossipMsgOut {
                peer_id: *peer,
                tcache,
                traffic: GossipTraffic::of(topic),
            })));
        }

        let d = self.params.d as usize;
        if sender == LOCAL_GOSSIP_STREAM_ID.peer() && mesh_len < d {
            self.fan_out_to_subscribers(msg_hash, topic, digest, tcache, d - mesh_len, emit);
        }
    }

    /// Tops a short or absent mesh up to `d` for our own messages.
    fn fan_out_to_subscribers(
        &mut self,
        msg_hash: MessageId,
        topic: GossipTopic,
        digest: [u8; 4],
        tcache: TCacheRead,
        count: usize,
        emit: &mut impl FnMut(PeerControl),
    ) {
        let meshed =
            self.mesh.get(&topic).and_then(|m| m.get(digest)).map_or(&[][..], |m| &m.peers);
        let publish_threshold = self.params.publish_threshold;
        let subscribers = self.subscribers.of(digest, topic).iter().filter(|&conn| {
            !meshed.contains(conn) &&
                self.peers.get(conn).is_some_and(|peer| {
                    peer.cached_score >= publish_threshold && !peer.msg_cache_contains(&msg_hash)
                })
        });
        for &peer_id in subscribers.take(count) {
            crate::counters::GossipTopicCounters::sent(topic);
            emit(PeerControl::P2pSend(P2pSend::Gossip(GossipMsgOut {
                peer_id,
                tcache,
                traffic: GossipTraffic::of(topic),
            })));
        }
    }

    pub(super) fn heartbeat(&mut self, now: Instant) {
        self.column_deliveries.expire(now);

        let recv_now = Nanos::now();
        self.recent_deliveries.retain(|_, delivery| {
            recv_now.0.saturating_sub(delivery.received_at.0) <= MESH_MESSAGE_DELIVERIES_WINDOW_NS
        });

        // Sweep expired promises from the global map. Expired entries
        // credit `behaviour_penalty` to the peer who promised but didn't
        // come through (nor did anyone else for that id).
        let mut penalties: HashMap<PeerConnectionId, u32> = HashMap::new();
        self.promises.retain(|_hash, waiters| {
            waiters.retain(|(conn, deadline)| {
                if now >= *deadline {
                    *penalties.entry(*conn).or_insert(0) += 1;
                    false
                } else {
                    true
                }
            });
            !waiters.is_empty()
        });
        for (conn, _count) in penalties {
            // TODO seem to be over eagerly banning people here
            self.add_behaviour_penalty(conn, 1.0, "broken gossip promises");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{io::Write as _, time::Duration};

    use silver_common::{PeerEvent, SszCache, SyncUpdate, TCache, TCacheId, TCacheProducer};
    use silver_config::ScoreParams;

    use super::*;
    use crate::manager::fixture::*;

    fn test_domain() -> silver_common::GossipDomain {
        silver_common::GossipDomain::new([0; 4], silver_common::ForkName::Fulu)
    }

    fn mk_tcache_read() -> silver_common::TCacheRead {
        let mut producer = silver_common::TCache::producer(TCacheId::NetworkIngress, 1 << 14);
        let mut reservation = producer.reserve(64, true).unwrap();
        use std::io::Write as _;
        reservation.write_all(&[0u8; 64]).unwrap();
        reservation.read()
    }

    #[test]
    fn stalled_after_syncing_resumes_local_gossip_publication() {
        let now = Instant::now();
        let topic = GossipTopic::DataColumnSidecar(0);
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

        let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 14);
        let payload = b"column".as_slice();
        let mut reservation = producer.reserve(payload.len(), true).unwrap();
        reservation.write_all(payload).unwrap();
        let built = SelfBuiltGossip {
            msg_id: MessageId { id: [7; 20] },
            domain: test_domain(),
            protobuf: reservation.read(),
        };

        for (target, should_publish) in [
            (SyncUpdate::SyncingHead { head_slot: 200, head_root: [9; 32] }, false),
            (SyncUpdate::Stalled, true),
        ] {
            mgr.set_sync_target(target);
            cap.0.clear();
            mgr.publish_local(topic, built, &mut |event| cap.0.push(event));
            let sent: Vec<_> = cap
                .0
                .iter()
                .filter_map(|event| match event {
                    PeerControl::P2pSend(P2pSend::Gossip(GossipMsgOut {
                        peer_id, tcache, ..
                    })) if *peer_id == connection_id(1) => {
                        Some(producer.read_buffer(*tcache).unwrap())
                    }
                    _ => None,
                })
                .collect();
            if should_publish {
                assert_eq!(sent, [payload], "while {target:?}");
            } else {
                assert!(sent.is_empty());
            }
        }
    }

    #[test]
    fn ihave_below_gossip_threshold_records_no_promise() {
        let now = Instant::now();
        let params = ScoreParams::default();
        let (mut mgr, mut cap) = fixture(vec![], params);
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        mgr.peers.get_mut(&connection_id(1)).unwrap().cached_score =
            mgr.params.gossip_threshold - 1.0;

        let hash = silver_common::MessageId { id: [7u8; 20] };
        mgr.on_ihave(connection_id(1), 1, &mut vec![hash], now);
        assert!(mgr.promises.is_empty());
    }

    #[test]
    fn ihave_frame_is_trimmed_to_the_iwant_budget() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.max_ihave_length = 3;
        let (mut mgr, mut cap) = fixture(vec![], params);
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);

        let ids =
            |from: u8| (from..from + 5).map(|i| MessageId { id: [i; 20] }).collect::<Vec<_>>();
        let mut wanted = ids(0);
        mgr.on_ihave(connection_id(1), 5, &mut wanted, now);
        assert_eq!(wanted[..], ids(0)[..3], "asked up to the budget");
        assert_eq!(mgr.promises.len(), 3);

        let mut wanted = ids(10);
        mgr.on_ihave(connection_id(1), 5, &mut wanted, now);
        assert!(wanted.is_empty(), "the heartbeat's budget is spent");
        assert_eq!(mgr.promises.len(), 3);
    }

    #[test]
    fn ihave_frames_over_the_heartbeat_cap_are_not_asked() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.max_ihave_messages = 2;
        let (mut mgr, mut cap) = fixture(vec![], params);
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);

        for frame in 0..3u8 {
            let mut wanted = vec![MessageId { id: [frame; 20] }];
            mgr.on_ihave(connection_id(1), 1, &mut wanted, now);
            assert_eq!(wanted.len(), usize::from(frame < 2), "frame {frame}");
        }
    }

    #[test]
    fn duplicate_delivery_clears_promise() {
        let now = Instant::now();
        let params = ScoreParams::default();
        let (mut mgr, mut cap) = fixture(vec![], params);
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);

        let hash = silver_common::MessageId { id: [7u8; 20] };
        mgr.on_ihave(connection_id(1), 1, &mut vec![hash], now);
        assert_eq!(mgr.promises.len(), 1);

        mgr.handle_event(
            PeerEvent::GossipDuplicate {
                p2p_peer: connection_id(1),
                topic: GossipTopic::BeaconBlock,
                hash,
                recv_ts: Nanos::now(),
            },
            now,
            &mut |c| cap.0.push(c),
        );
        assert!(mgr.promises.is_empty());
    }

    #[test]
    fn broken_promise_sweep_adds_penalty() {
        let mut now = Instant::now();
        let mut params = ScoreParams::default();
        params.iwant_followup = Duration::from_secs(3);
        params.heartbeat_interval = Duration::from_millis(100);
        let (mut mgr, mut cap) = fixture(vec![], params);
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);

        let hash = silver_common::MessageId { id: [7u8; 20] };
        mgr.on_ihave(connection_id(1), 1, &mut vec![hash], now);

        now += Duration::from_secs(4);
        mgr.run_tick(now, &mut |c| cap.0.push(c));

        let s = mgr.score(connection_id(1)).unwrap();
        assert!(s <= 0.0, "expected non-positive score after broken promise, got {s}");
    }

    /// Over-cap IHAVEs are ignored without penalty — no P7, and no promise
    /// (an unfulfillable promise would surface later as a broken-promise
    /// penalty instead).
    #[test]
    fn ihave_flood_over_heartbeat_cap_ignored() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.max_ihave_length = 3;
        params.graylist_threshold = -100_000.0;
        let (mut mgr, mut cap) = fixture(vec![], params);
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);

        for _ in 0..8 {
            mgr.on_ihave(connection_id(1), 1, &mut vec![], now);
        }
        mgr.run_tick(now + Duration::from_millis(100), &mut |c| cap.0.push(c));
        let s = mgr.score(connection_id(1)).unwrap();
        assert!(s >= 0.0, "expected no penalty for over-cap IHAVEs, got {s}");
    }

    #[test]
    fn already_seen_ihave_tracks_no_promise() {
        let mut now = Instant::now();
        let mut params = ScoreParams::default();
        params.iwant_followup = Duration::from_secs(3);
        params.heartbeat_interval = Duration::from_millis(100);
        let (mut mgr, mut cap) = fixture(vec![], params);
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);

        mgr.on_ihave(connection_id(1), 1, &mut vec![], now);

        now += Duration::from_secs(5);
        mgr.run_tick(now, &mut |c| cap.0.push(c));
        let s = mgr.score(connection_id(1)).unwrap();
        assert_eq!(s, 0.0, "no IWANT was issued → no promise → no broken-promise penalty, got {s}");
    }

    #[test]
    fn near_first_mesh_deliveries_credit_each_peer_once() {
        let now = Instant::now();
        let topic = GossipTopic::BeaconBlock;
        let mut params = ScoreParams::default();
        params.d_low = 0;
        params.d = 0;
        let (mut mgr, mut cap) = fixture(vec![topic], params);
        for conn in 1..=3 {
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
        }
        let hash = MessageId { id: [11u8; 20] };
        let first_seen = Nanos::from_secs(10);

        mgr.handle_event(
            PeerEvent::NewGossip {
                p2p_peer: connection_id(1),
                topic,
                msg_hash: hash,
                recv_ts: first_seen,
                idontwant: Some(mk_tcache_read()),
            },
            now,
            &mut |event| cap.0.push(event),
        );
        mgr.handle_event(
            PeerEvent::GossipDuplicate {
                p2p_peer: connection_id(2),
                topic,
                hash,
                recv_ts: Nanos(first_seen.0 + 1_000_000_000),
            },
            now,
            &mut |event| cap.0.push(event),
        );
        mgr.handle_event(
            PeerEvent::GossipDuplicate {
                p2p_peer: connection_id(2),
                topic,
                hash,
                recv_ts: Nanos(first_seen.0 + 1_500_000_000),
            },
            now,
            &mut |event| cap.0.push(event),
        );
        mgr.handle_event(
            PeerEvent::GossipDuplicate {
                p2p_peer: connection_id(3),
                topic,
                hash,
                recv_ts: Nanos(first_seen.0 + 2_000_000_001),
            },
            now,
            &mut |event| cap.0.push(event),
        );

        assert_eq!(mgr.peers[&connection_id(1)].topic_stats[&topic].mesh_deliveries, 1.0);
        assert_eq!(mgr.peers[&connection_id(2)].topic_stats[&topic].mesh_deliveries, 1.0);
        assert_eq!(mgr.peers[&connection_id(3)].topic_stats[&topic].mesh_deliveries, 0.0);
    }

    #[test]
    fn new_inbound_fulfils_promise_and_credits_p2() {
        let mut now = Instant::now();
        let mut params = ScoreParams::default();
        params.iwant_followup = Duration::from_secs(3);
        params.heartbeat_interval = Duration::from_millis(100);
        let (mut mgr, mut cap) = fixture(vec![], params);
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);

        let hash = silver_common::MessageId { id: [7u8; 20] };
        mgr.on_ihave(connection_id(1), 1, &mut vec![hash], now);

        now += Duration::from_secs(1);
        mgr.handle_event(
            PeerEvent::NewGossip {
                p2p_peer: connection_id(1),
                topic: GossipTopic::BeaconBlock,
                msg_hash: hash,
                recv_ts: Nanos::now(),
                idontwant: Some(mk_tcache_read()),
            },
            now,
            &mut |c| cap.0.push(c),
        );

        now += Duration::from_secs(5);
        mgr.run_tick(now, &mut |c| cap.0.push(c));
        let score_delivered = mgr.score(connection_id(1)).unwrap();

        connect(&mut mgr, &mut cap, connection_id(2), 2, now);
        let other = silver_common::MessageId { id: [8u8; 20] };
        mgr.on_ihave(connection_id(2), 1, &mut vec![other], now);
        now += Duration::from_secs(5);
        mgr.run_tick(now, &mut |c| cap.0.push(c));
        let score_broken = mgr.score(connection_id(2)).unwrap();

        assert!(
            score_delivered > score_broken,
            "delivered peer must score above broken-promise peer: \
             delivered={score_delivered}, broken={score_broken}"
        );
    }

    #[test]
    fn delivery_from_one_peer_fulfils_all_peers_promises_for_that_id() {
        let mut now = Instant::now();
        let mut params = ScoreParams::default();
        params.iwant_followup = Duration::from_secs(3);
        params.heartbeat_interval = Duration::from_millis(100);
        // Zero free budget so a single broken promise shows in the score.
        params.behaviour_penalty_threshold = 0.0;
        let (mut mgr, mut cap) = fixture(vec![], params);
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        connect(&mut mgr, &mut cap, connection_id(2), 2, now);

        let hash = silver_common::MessageId { id: [42u8; 20] };
        mgr.on_ihave(connection_id(1), 1, &mut vec![hash], now);
        mgr.on_ihave(connection_id(2), 1, &mut vec![hash], now);

        now += Duration::from_secs(1);
        mgr.handle_event(
            PeerEvent::NewGossip {
                p2p_peer: connection_id(1),
                topic: GossipTopic::BeaconBlock,
                msg_hash: hash,
                recv_ts: Nanos::now(),
                idontwant: Some(mk_tcache_read()),
            },
            now,
            &mut |c| cap.0.push(c),
        );

        now += Duration::from_secs(5);
        mgr.run_tick(now, &mut |c| cap.0.push(c));

        connect(&mut mgr, &mut cap, connection_id(3), 3, now);
        let other = silver_common::MessageId { id: [99u8; 20] };
        mgr.on_ihave(connection_id(3), 1, &mut vec![other], now);
        now += Duration::from_secs(5);
        mgr.run_tick(now, &mut |c| cap.0.push(c));

        let s1 = mgr.score(connection_id(1)).unwrap();
        let s2 = mgr.score(connection_id(2)).unwrap();
        let s3 = mgr.score(connection_id(3)).unwrap();
        assert!(s1 > s3, "delivering peer must out-score broken-promise peer: {s1} vs {s3}");
        assert!(
            s2 > s3,
            "promise-fulfilled-by-other-peer must out-score broken-promise peer: {s2} vs {s3}"
        );
    }

    #[test]
    fn new_outbound_ihave_fans_out_to_non_mesh_subscribers() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.d_lazy = 3;
        params.d_low = 1; // so the first subscriber grafts into mesh, rest stay non-mesh
        let (mut mgr, mut cap) = fixture(vec![GossipTopic::BeaconBlock], params);

        for i in 1..=4u8 {
            connect(&mut mgr, &mut cap, connection_id(i as usize), i, now);
            mgr.handle_event(
                PeerEvent::P2pGossipTopicSubscribe {
                    p2p_peer: connection_id(i as usize),
                    topic: GossipTopic::BeaconBlock,
                    digest: [0; 4],
                },
                now,
                &mut |c| cap.0.push(c),
            );
        }
        assert_eq!(mgr.mesh_size(GossipTopic::BeaconBlock), 1);
        cap.0.clear();

        mgr.handle_event(
            PeerEvent::OutboundIHave {
                digest: [0; 4],
                topic: GossipTopic::BeaconBlock,
                msg_count: 2,
                protobuf: mk_tcache_read(),
            },
            now,
            &mut |c| cap.0.push(c),
        );

        let send_ihaves: Vec<_> = cap
            .0
            .iter()
            .filter_map(|e| {
                if let PeerControl::P2pSend(P2pSend::Gossip(GossipMsgOut {
                    peer_id,
                    traffic,
                    ..
                })) = e
                {
                    assert_eq!(*traffic, GossipTraffic::IHAVE);
                    Some(*peer_id)
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(
            send_ihaves.len(),
            3,
            "expected 3 IHAVE emissions (d_lazy=3, 3 non-mesh subscribers), got {:?}",
            cap.0
        );
        assert!(
            !send_ihaves.contains(&connection_id(1)),
            "mesh peer (conn=1) must not receive IHAVE, got {send_ihaves:?}"
        );
    }

    #[test]
    fn new_outbound_ihave_skips_below_threshold_peers() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.gossip_threshold = -1.0;
        params.graylist_threshold = -1_000_000.0;
        let (mut mgr, mut cap) = fixture(vec![GossipTopic::BeaconBlock], params);
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        mgr.handle_event(
            PeerEvent::P2pGossipTopicSubscribe {
                p2p_peer: connection_id(1),
                topic: GossipTopic::BeaconBlock,
                digest: [0; 4],
            },
            now,
            &mut |c| cap.0.push(c),
        );
        for _ in 0..7 {
            mgr.handle_event(
                PeerEvent::P2pGossipInvalidFrame { p2p_peer: connection_id(1) },
                now,
                &mut |c| cap.0.push(c),
            );
        }
        mgr.run_tick(now + Duration::from_millis(10), &mut |c| cap.0.push(c));
        assert!(mgr.score(connection_id(1)).unwrap() < -1.0);

        cap.0.clear();
        mgr.handle_event(
            PeerEvent::OutboundIHave {
                digest: [0; 4],
                topic: GossipTopic::BeaconBlock,
                msg_count: 1,
                protobuf: mk_tcache_read(),
            },
            now + Duration::from_millis(20),
            &mut |c| cap.0.push(c),
        );
        assert!(
            !cap.0
                .iter()
                .any(|e| matches!(e, PeerControl::P2pSend(P2pSend::Gossip(GossipMsgOut { .. })))),
            "below-threshold peer should not receive IHAVE, got {:?}",
            cap.0
        );
    }

    /// The IWANT we send in reply to an IHAVE is counted as IWANT traffic.
    #[test]
    fn outbound_iwant_is_tagged_iwant() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![GossipTopic::BeaconBlock], ScoreParams::default());
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        cap.0.clear();
        mgr.handle_event(
            PeerEvent::OutboundIWant { p2p_peer: connection_id(1), iwant: mk_tcache_read() },
            now,
            &mut |c| cap.0.push(c),
        );
        assert!(matches!(cap.0.as_slice(), [PeerControl::P2pSend(P2pSend::Gossip(
            GossipMsgOut { peer_id, traffic: GossipTraffic::IWANT, .. }
        ))] if *peer_id == connection_id(1)));
    }

    /// The IDONTWANT fanned out for a received message is counted as
    /// IDONTWANT traffic, to every mesh peer but the sender.
    #[test]
    fn idontwant_fan_out_is_tagged_idontwant() {
        let now = Instant::now();
        let topic = GossipTopic::BeaconBlock;
        let (mut mgr, mut cap) = fixture(vec![topic], ScoreParams::default());
        for conn in 1..=3 {
            connect(&mut mgr, &mut cap, connection_id(conn), conn as u8, now);
        }
        mgr.test_mesh_extend(topic, [1, 2, 3].map(connection_id));
        cap.0.clear();
        mgr.handle_event(
            PeerEvent::NewGossip {
                p2p_peer: connection_id(1),
                topic,
                msg_hash: MessageId { id: [11u8; 20] },
                recv_ts: Nanos::from_secs(10),
                idontwant: Some(mk_tcache_read()),
            },
            now,
            &mut |c| cap.0.push(c),
        );
        let mut tagged: Vec<_> = cap
            .0
            .iter()
            .filter_map(|c| match c {
                PeerControl::P2pSend(P2pSend::Gossip(GossipMsgOut {
                    peer_id, traffic, ..
                })) => Some((*peer_id, *traffic)),
                _ => None,
            })
            .collect();
        tagged.sort_by_key(|(peer_id, _)| *peer_id);
        assert_eq!(tagged, [
            (connection_id(2), GossipTraffic::IDONTWANT),
            (connection_id(3), GossipTraffic::IDONTWANT)
        ]);
    }

    #[test]
    fn iwant_request_above_threshold_emits_forward() {
        use silver_common::{TCache, TCacheRead};
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);

        let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 14);
        let mut reservation = producer.reserve(64, true).unwrap();
        use std::io::Write as _;
        reservation.write_all(&[0u8; 64]).unwrap();
        let tcache: TCacheRead = reservation.read();

        cap.0.clear();
        let hash = silver_common::MessageId { id: [3u8; 20] };
        mgr.handle_event(
            PeerEvent::P2pGossipWant {
                p2p_peer: connection_id(1),
                hash,
                tcache,
                traffic: GossipTraffic::CONTROL,
            },
            now,
            &mut |c| cap.0.push(c),
        );

        assert!(
            cap.0.iter().any(|e| matches!(
                e,
                PeerControl::P2pSend(P2pSend::Gossip(GossipMsgOut { peer_id, .. })) if *peer_id == connection_id(1)
            )),
            "expected ForwardMsg emission, got {:?}",
            cap.0
        );
    }

    #[test]
    fn iwant_request_below_threshold_drops() {
        use silver_common::{TCache, TCacheRead};
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.gossip_threshold = -1.0;
        params.graylist_threshold = -1_000_000.0;
        let (mut mgr, mut cap) = fixture(vec![], params);
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);

        for _ in 0..7 {
            mgr.handle_event(
                PeerEvent::P2pGossipInvalidFrame { p2p_peer: connection_id(1) },
                now,
                &mut |c| cap.0.push(c),
            );
        }
        mgr.run_tick(now + Duration::from_millis(10), &mut |c| cap.0.push(c));
        assert!(mgr.score(connection_id(1)).unwrap() < -1.0);

        let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 14);
        let mut reservation = producer.reserve(64, true).unwrap();
        use std::io::Write as _;
        reservation.write_all(&[0u8; 64]).unwrap();
        let tcache: TCacheRead = reservation.read();

        cap.0.clear();
        let hash = silver_common::MessageId { id: [4u8; 20] };
        mgr.handle_event(
            PeerEvent::P2pGossipWant {
                p2p_peer: connection_id(1),
                hash,
                tcache,
                traffic: GossipTraffic::CONTROL,
            },
            now + Duration::from_millis(20),
            &mut |c| cap.0.push(c),
        );

        assert!(
            !cap.0
                .iter()
                .any(|e| matches!(e, PeerControl::P2pSend(P2pSend::Gossip(GossipMsgOut { .. })))),
            "expected no ForwardMsg for below-threshold peer, got {:?}",
            cap.0
        );
    }

    fn dont_want(mgr: &mut PeerManager, cap: &mut Captured, hash: MessageId, now: Instant) {
        mgr.handle_event(
            PeerEvent::P2pGossipDontWant { p2p_peer: connection_id(1), hash },
            now,
            &mut |c| cap.0.push(c),
        );
    }

    fn sprayed_id(round: u32, index: u32) -> MessageId {
        let mut id = [0xEE; 20];
        id[..4].copy_from_slice(&round.to_le_bytes());
        id[4..8].copy_from_slice(&index.to_le_bytes());
        MessageId { id }
    }

    #[test]
    fn idontwant_evictions_cannot_lift_iwant_serving_past_the_budget() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.max_ihave_length = 10;
        let (mut mgr, mut cap) = fixture(vec![], params);
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        cap.0.clear();

        let wanted = MessageId { id: [3; 20] };
        for round in 0..20 {
            for index in 0..8192 {
                dont_want(&mut mgr, &mut cap, sprayed_id(round, index), now);
            }
            for _ in 0..3 {
                mgr.handle_event(
                    PeerEvent::P2pGossipWant {
                        p2p_peer: connection_id(1),
                        hash: wanted,
                        tcache: mk_tcache_read(),
                        traffic: GossipTraffic::CONTROL,
                    },
                    now,
                    &mut |c| cap.0.push(c),
                );
            }
        }

        let served = cap
            .0
            .iter()
            .filter(|e| matches!(e, PeerControl::P2pSend(P2pSend::Gossip(GossipMsgOut { .. }))))
            .count();
        assert!(served <= 10, "served {served} IWANTs in one heartbeat");
    }

    #[test]
    fn idontwant_over_the_heartbeat_cap_is_not_recorded() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);

        for index in 0..u32::from(MAX_IDONTWANT_IDS_PER_HEARTBEAT) {
            dont_want(&mut mgr, &mut cap, sprayed_id(0, index), now);
        }
        let over_cap = MessageId { id: [3; 20] };
        dont_want(&mut mgr, &mut cap, over_cap, now);
        assert!(!mgr.peers[&connection_id(1)].msg_cache_contains(&over_cap));

        let next_heartbeat = now + Duration::from_secs(1);
        mgr.run_tick(next_heartbeat, &mut |c| cap.0.push(c));
        dont_want(&mut mgr, &mut cap, over_cap, next_heartbeat);
        assert!(mgr.peers[&connection_id(1)].msg_cache_contains(&over_cap));
    }

    #[test]
    fn new_inbound_fans_out_dontwant_to_mesh_excluding_sender() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.d_low = 0;
        params.d = 0;
        params.d_high = 8;
        let (mut mgr, mut cap) = fixture(vec![GossipTopic::BeaconBlock], params);

        for i in 1..=4u8 {
            connect(&mut mgr, &mut cap, connection_id(i as usize), i, now);
            mgr.handle_event(
                PeerEvent::P2pGossipTopicSubscribe {
                    p2p_peer: connection_id(i as usize),
                    topic: GossipTopic::BeaconBlock,
                    digest: [0; 4],
                },
                now,
                &mut |c| cap.0.push(c),
            );
        }
        for i in 1..=4usize {
            mgr.test_mesh_extend(GossipTopic::BeaconBlock, [i].map(connection_id));
        }
        cap.0.clear();

        let hash = silver_common::MessageId { id: [55u8; 20] };
        mgr.handle_event(
            PeerEvent::NewGossip {
                p2p_peer: connection_id(2),
                topic: GossipTopic::BeaconBlock,
                msg_hash: hash,
                recv_ts: Nanos::now(),
                idontwant: Some(mk_tcache_read()),
            },
            now,
            &mut |c| cap.0.push(c),
        );

        let dontwants: Vec<PeerConnectionId> = cap
            .0
            .iter()
            .filter_map(|e| match e {
                PeerControl::P2pSend(P2pSend::Gossip(GossipMsgOut { peer_id, .. })) => {
                    Some(*peer_id)
                }
                _ => None,
            })
            .collect();

        assert_eq!(
            dontwants.len(),
            3,
            "expected IDONTWANT to 3 non-sender mesh peers, got {:?}",
            cap.0
        );
        assert!(
            !dontwants.contains(&connection_id(2)),
            "sender (conn=2) must not receive IDONTWANT for its own delivery: {dontwants:?}"
        );
        for conn in [1usize, 3, 4] {
            assert!(
                dontwants.contains(&connection_id(conn)),
                "expected IDONTWANT to mesh peer {conn}, got {dontwants:?}"
            );
        }
    }

    #[test]
    fn new_inbound_skips_dontwant_for_below_threshold_peer() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.gossip_threshold = -1.0;
        params.graylist_threshold = -1_000_000.0;
        params.d_high = 8;
        let (mut mgr, mut cap) = fixture(vec![GossipTopic::BeaconBlock], params);

        for i in 1..=2u8 {
            connect(&mut mgr, &mut cap, connection_id(i as usize), i, now);
            mgr.handle_event(
                PeerEvent::P2pGossipTopicSubscribe {
                    p2p_peer: connection_id(i as usize),
                    topic: GossipTopic::BeaconBlock,
                    digest: [0; 4],
                },
                now,
                &mut |c| cap.0.push(c),
            );
        }
        for i in 1..=2usize {
            mgr.test_mesh_extend(GossipTopic::BeaconBlock, [i].map(connection_id));
        }
        for _ in 0..7 {
            mgr.handle_event(
                PeerEvent::P2pGossipInvalidFrame { p2p_peer: connection_id(2) },
                now,
                &mut |c| cap.0.push(c),
            );
        }
        mgr.run_tick(now + Duration::from_millis(10), &mut |c| cap.0.push(c));
        assert!(mgr.score(connection_id(2)).unwrap() < -1.0);
        cap.0.clear();

        let hash = silver_common::MessageId { id: [66u8; 20] };
        mgr.handle_event(
            PeerEvent::NewGossip {
                p2p_peer: connection_id(1),
                topic: GossipTopic::BeaconBlock,
                msg_hash: hash,
                recv_ts: Nanos::now(),
                idontwant: Some(mk_tcache_read()),
            },
            now + Duration::from_millis(20),
            &mut |c| cap.0.push(c),
        );

        assert!(
            !cap.0
                .iter()
                .any(|e| matches!(e, PeerControl::P2pSend(P2pSend::Gossip(GossipMsgOut { .. })))),
            "below-threshold mesh peer should not receive IDONTWANT, got {:?}",
            cap.0
        );
    }

    #[test]
    fn send_gossip_skips_mesh_peer_with_idontwant() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        // d_low=0 disables the auto-graft on subscribe so manual mesh seeding
        // is the only thing populating the mesh map.
        params.d_low = 0;
        params.d = 0;
        params.d_high = 8;
        let (mut mgr, mut cap) = fixture(vec![GossipTopic::BeaconBlock], params);

        for i in 1..=3u8 {
            connect(&mut mgr, &mut cap, connection_id(i as usize), i, now);
            mgr.handle_event(
                PeerEvent::P2pGossipTopicSubscribe {
                    p2p_peer: connection_id(i as usize),
                    topic: GossipTopic::BeaconBlock,
                    digest: [0; 4],
                },
                now,
                &mut |c| cap.0.push(c),
            );
        }
        for i in 1..=3usize {
            mgr.test_mesh_extend(GossipTopic::BeaconBlock, [i].map(connection_id));
        }

        let hash = silver_common::MessageId { id: [0xAB; 20] };

        // Peer 2 says "don't send me this id".
        mgr.handle_event(
            PeerEvent::P2pGossipDontWant { p2p_peer: connection_id(2), hash },
            now,
            &mut |c| cap.0.push(c),
        );

        cap.0.clear();

        // Internal SendGossip with originator stream from peer 1.
        let stream_id = silver_common::P2pStreamId::new(
            connection_id(1),
            0,
            silver_common::StreamProtocol::GossipSub,
            false,
        );
        mgr.handle_event(
            PeerEvent::SendGossip {
                originator_stream_id: stream_id,
                topic: GossipTopic::BeaconBlock,
                domain: test_domain(),
                ssz_cache: silver_common::SszCache::Gossip,
                msg_hash: hash,
                recv_ts: silver_common::Nanos::now(),
                protobuf: mk_tcache_read(),
                ssz: mk_tcache_read(),
            },
            now,
            &mut |c| cap.0.push(c),
        );

        let recipients: Vec<PeerConnectionId> = cap
            .0
            .iter()
            .filter_map(|e| match e {
                PeerControl::P2pSend(P2pSend::Gossip(GossipMsgOut { peer_id, .. })) => {
                    Some(*peer_id)
                }
                _ => None,
            })
            .collect();
        // Peer 1 = sender (skipped), peer 2 = IDONTWANT (skipped), peer 3 = served.
        assert_eq!(
            recipients,
            [connection_id(3)],
            "expected only peer 3 to receive the broadcast, got {recipients:?}"
        );
    }

    #[test]
    fn locally_originated_gossip_excludes_no_mesh_peer() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.d_low = 0;
        params.d = 0;
        params.d_high = 8;
        let (mut mgr, mut cap) = fixture(vec![GossipTopic::BeaconBlock], params);

        for i in 1..=3u8 {
            connect(&mut mgr, &mut cap, connection_id(i as usize), i, now);
            mgr.handle_event(
                PeerEvent::P2pGossipTopicSubscribe {
                    p2p_peer: connection_id(i as usize),
                    topic: GossipTopic::BeaconBlock,
                    digest: [0; 4],
                },
                now,
                &mut |event| cap.0.push(event),
            );
            mgr.test_mesh_extend(GossipTopic::BeaconBlock, [i as usize].map(connection_id));
        }
        cap.0.clear();

        mgr.handle_event(
            PeerEvent::SendGossip {
                originator_stream_id: silver_common::LOCAL_GOSSIP_STREAM_ID,
                topic: GossipTopic::BeaconBlock,
                domain: test_domain(),
                ssz_cache: silver_common::SszCache::Gossip,
                msg_hash: silver_common::MessageId { id: [0xCD; 20] },
                recv_ts: silver_common::Nanos::now(),
                protobuf: mk_tcache_read(),
                ssz: mk_tcache_read(),
            },
            now,
            &mut |event| cap.0.push(event),
        );

        let recipients: Vec<PeerConnectionId> = cap
            .0
            .iter()
            .filter_map(|event| match event {
                PeerControl::P2pSend(P2pSend::Gossip(GossipMsgOut { peer_id, .. })) => {
                    Some(*peer_id)
                }
                _ => None,
            })
            .collect();
        assert_eq!(recipients, [1, 2, 3].map(connection_id));
    }

    #[test]
    fn partial_requests_do_not_suppress_full_columns_while_serving_is_disabled() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.d_low = 0;
        params.d = 0;
        params.d_high = 8;
        let topic = GossipTopic::DataColumnSidecar(4);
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
            mgr.test_mesh_extend(topic, [i as usize].map(connection_id));
        }
        for (peer, subnet) in [(1, 4), (2, 7)] {
            mgr.handle_event(
                PeerEvent::P2pGossipPartialCaps {
                    digest: [0; 4],
                    p2p_peer: connection_id(peer),
                    subnet,
                    requests: true,
                    supports_sending: false,
                },
                now,
                &mut |event| cap.0.push(event),
            );
        }
        cap.0.clear();

        mgr.handle_event(
            PeerEvent::SendGossip {
                originator_stream_id: silver_common::LOCAL_GOSSIP_STREAM_ID,
                topic,
                domain: test_domain(),
                ssz_cache: silver_common::SszCache::DataColumns,
                msg_hash: silver_common::MessageId { id: [0xCD; 20] },
                recv_ts: silver_common::Nanos::now(),
                protobuf: mk_tcache_read(),
                ssz: mk_tcache_read(),
            },
            now,
            &mut |event| cap.0.push(event),
        );

        let recipients: Vec<PeerConnectionId> = cap
            .0
            .iter()
            .filter_map(|event| match event {
                PeerControl::P2pSend(P2pSend::Gossip(GossipMsgOut { peer_id, .. })) => {
                    Some(*peer_id)
                }
                _ => None,
            })
            .collect();
        assert_eq!(recipients, [1, 2, 3].map(connection_id));
    }

    #[test]
    fn partial_routing_requires_a_servable_source_and_exact_topic_capabilities() {
        let now = Instant::now();
        let params = ScoreParams { d: 0, d_low: 0, d_high: 8, ..Default::default() };
        let topic = GossipTopic::DataColumnSidecar(4);
        let (mut manager, mut captured) = fixture(vec![topic], params);
        for id in 1..=3u8 {
            connect(&mut manager, &mut captured, connection_id(id as usize), id, now);
            manager.handle_event(
                PeerEvent::P2pGossipTopicSubscribe {
                    p2p_peer: connection_id(id as usize),
                    topic,
                    digest: [0; 4],
                },
                now,
                &mut |_| {},
            );
            manager.handle_event(
                PeerEvent::P2pGossipExtensions {
                    p2p_peer: connection_id(id as usize),
                    partial_messages: true,
                },
                now,
                &mut |_| {},
            );
            manager.handle_event(
                PeerEvent::P2pGossipPartialCaps {
                    p2p_peer: connection_id(id as usize),
                    subnet: 4,
                    digest: [0; 4],
                    requests: id == 1,
                    supports_sending: id != 3,
                },
                now,
                &mut |_| {},
            );
            manager.test_mesh_extend(topic, [id as usize].map(connection_id));
        }
        let event = PeerEvent::SendGossip {
            originator_stream_id: LOCAL_GOSSIP_STREAM_ID,
            topic,
            domain: test_domain(),
            ssz_cache: SszCache::DataColumns,
            msg_hash: MessageId { id: [0xcd; 20] },
            recv_ts: Nanos::now(),
            protobuf: mk_tcache_read(),
            ssz: mk_tcache_read(),
        };
        for (servable, expected) in [(true, vec![2, 3]), (false, vec![1, 2, 3])] {
            let mut recipients = Vec::new();
            manager.handle_event_with_partial(event, now, servable, &mut |event| {
                if let PeerControl::P2pSend(P2pSend::Gossip(message)) = event {
                    recipients.push(message.peer_id);
                }
            });
            assert!(recipients.into_iter().eq(expected.into_iter().map(connection_id)));
        }
        assert!(manager.partial_peer(connection_id(1), topic, [1; 4]).is_none());
        assert!(
            manager
                .partial_peer(connection_id(1), GossipTopic::DataColumnSidecar(5), [0; 4])
                .is_none()
        );
    }

    #[test]
    fn local_message_tops_a_short_mesh_up_with_subscribers() {
        let now = Instant::now();
        let mut params = ScoreParams::default();
        params.d = 2;
        let topic = GossipTopic::BeaconAttestation(5);
        let (mut mgr, mut cap) = fixture(vec![], params);
        for conn in 1..=4usize {
            connect(&mut mgr, &mut cap, connection_id(conn), conn as u8, now);
        }
        for conn in 1..=3usize {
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

        fn recipients(cap: &Captured) -> impl Iterator<Item = PeerConnectionId> + '_ {
            cap.0.iter().filter_map(|event| match event {
                PeerControl::P2pSend(P2pSend::Gossip(GossipMsgOut { peer_id, .. })) => {
                    Some(*peer_id)
                }
                _ => None,
            })
        }
        let send = |mgr: &mut PeerManager, cap: &mut Captured, originator_stream_id| {
            cap.0.clear();
            mgr.handle_event(
                PeerEvent::SendGossip {
                    originator_stream_id,
                    topic,
                    domain: test_domain(),
                    ssz_cache: SszCache::Gossip,
                    msg_hash: MessageId { id: [0xEF; 20] },
                    recv_ts: Nanos::now(),
                    protobuf: mk_tcache_read(),
                    ssz: mk_tcache_read(),
                },
                now,
                &mut |c| cap.0.push(c),
            );
        };

        send(&mut mgr, &mut cap, LOCAL_GOSSIP_STREAM_ID);
        assert_eq!(recipients(&cap).count(), 2, "{:?}", cap.0);
        assert!(
            recipients(&cap).all(|peer| (connection_id(1)..=connection_id(3)).contains(&peer)),
            "{:?}",
            cap.0
        );

        let forwarded = silver_common::P2pStreamId::new(
            connection_id(1),
            0,
            silver_common::StreamProtocol::GossipSub,
            false,
        );
        send(&mut mgr, &mut cap, forwarded);
        assert_eq!(recipients(&cap).count(), 0, "{:?}", cap.0);

        mgr.test_mesh_extend(topic, [1].map(connection_id));
        send(&mut mgr, &mut cap, LOCAL_GOSSIP_STREAM_ID);
        let mut sent: Vec<_> = recipients(&cap).collect();
        sent.sort();
        assert_eq!(sent.len(), 2, "{:?}", cap.0);
        assert_eq!(sent[0], connection_id(1), "the mesh peer gets it: {:?}", cap.0);
        assert!((connection_id(2)..=connection_id(3)).contains(&sent[1]), "{:?}", cap.0);
    }
}

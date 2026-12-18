use std::ops::Index;

use silver_common::PeerConnectionId;

use crate::state::PeerState;

/// Live peers keyed by generation-stamped p2p connection id. Each quinn-proto
/// slab index owns a slot allocated once at startup and reused on reconnect.
pub(crate) struct PeerSlots {
    slots: Box<[PeerState]>,
    live: Box<[bool]>,
    len: usize,
}

impl PeerSlots {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            slots: (0..capacity).map(|_| PeerState::default()).collect(),
            live: vec![false; capacity].into_boxed_slice(),
            len: 0,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(super) fn capacity(&self) -> usize {
        self.slots.len()
    }

    pub(crate) fn contains_key(&self, conn: &PeerConnectionId) -> bool {
        self.get(conn).is_some()
    }

    pub(crate) fn get(&self, conn: &PeerConnectionId) -> Option<&PeerState> {
        let index = conn.index();
        if !*self.live.get(index)? {
            return None;
        }
        let peer = &self.slots[index];
        (peer.peer_generation == conn.generation()).then_some(peer)
    }

    pub(crate) fn get_mut(&mut self, conn: &PeerConnectionId) -> Option<&mut PeerState> {
        let index = conn.index();
        if !*self.live.get(index)? {
            return None;
        }
        let peer = &mut self.slots[index];
        (peer.peer_generation == conn.generation()).then_some(peer)
    }

    /// The slot of `conn`, marked live, or `None` for an id beyond the
    /// table. The caller readies it with `PeerState::connect`.
    pub(crate) fn occupy(&mut self, conn: PeerConnectionId) -> Option<&mut PeerState> {
        let index = conn.index();
        let live = self.live.get_mut(index)?;
        debug_assert!(!*live, "connection id {conn:?} occupied twice");
        if !*live {
            *live = true;
            self.len += 1;
        }
        let peer = &mut self.slots[index];
        peer.peer_generation = conn.generation();
        Some(peer)
    }

    /// Marks `conn` free. Its state stays readable until the id is taken
    /// again.
    pub(crate) fn vacate(&mut self, conn: PeerConnectionId) -> Option<&mut PeerState> {
        if !self.contains_key(&conn) {
            return None;
        }
        let index = conn.index();
        self.live[index] = false;
        self.len -= 1;
        Some(&mut self.slots[index])
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (PeerConnectionId, &PeerState)> {
        self.slots
            .iter()
            .zip(&self.live)
            .enumerate()
            .filter(|(_, (_, live))| **live)
            .map(|(index, (peer, _))| (PeerConnectionId::new(index, peer.peer_generation), peer))
    }

    pub(crate) fn iter_mut(&mut self) -> impl Iterator<Item = (PeerConnectionId, &mut PeerState)> {
        self.slots
            .iter_mut()
            .zip(&self.live)
            .enumerate()
            .filter(|(_, (_, live))| **live)
            .map(|(index, (peer, _))| (PeerConnectionId::new(index, peer.peer_generation), peer))
    }
}

impl Index<&PeerConnectionId> for PeerSlots {
    type Output = PeerState;

    fn index(&self, conn: &PeerConnectionId) -> &PeerState {
        self.get(conn).expect("live connection")
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use silver_common::{GossipTopic, MessageId, PeerConnectionId, PeerControl};
    use silver_config::ScoreParams;

    use crate::manager::fixture::*;

    /// A recycled slot starts the next connection from defaults, apart from
    /// the msg cache and the archived counters of a returning peer.
    #[test]
    fn recycled_slot_holds_only_the_new_connection() {
        let now = Instant::now();
        let topic = GossipTopic::BeaconBlock;
        let (mut mgr, mut cap) = fixture(vec![topic], ScoreParams::default());

        let first = PeerConnectionId::new(5, 0);
        assert!(!mgr.peers.contains_key(&first));
        connect(&mut mgr, &mut cap, first, 1, now);
        mgr.on_subscribe(first, topic, [0; 4], now, &mut |_| {});
        let seen = MessageId { id: [7; 20] };
        let peer = mgr.peers.get_mut(&first).unwrap();
        peer.application_score = -3.0;
        peer.goodbye_sent = true;
        peer.topic_stats.entry(topic).or_default().first_deliveries = 4.0;
        peer.msg_cache_insert(seen);
        mgr.on_disconnected(first, now, "test", &mut |_| {});
        assert!(mgr.peers.get(&first).is_none());

        let conn_id = PeerConnectionId::new(5, 1);
        connect(&mut mgr, &mut cap, conn_id, 2, now);
        assert!(mgr.peers.get_mut(&first).is_none());
        assert!(mgr.database.peer_disconnected(first).is_none());
        assert_eq!(mgr.database.by_p2p_id(conn_id).unwrap().peer_id, Some(peer_id(2)));
        assert!(mgr.on_disconnected(first, now, "stale event", &mut |_| {}).is_none());
        assert_eq!(mgr.peers.iter().map(|(id, _)| id).next(), Some(conn_id));
        assert_eq!(mgr.peers.iter_mut().map(|(id, _)| id).next(), Some(conn_id));
        let peer = &mgr.peers[&conn_id];
        assert_eq!(peer.peer_id, peer_id(2));
        assert!(peer.subscriptions.is_empty() && peer.topic_stats.is_empty());
        assert_eq!(peer.application_score, 0.0);
        assert!(!peer.goodbye_sent);
        assert!(peer.msg_cache_contains(&seen), "the msg cache is recycled as is");
        mgr.on_disconnected(conn_id, now, "test", &mut |_| {});

        let conn_id = PeerConnectionId::new(5, 2);
        connect(&mut mgr, &mut cap, conn_id, 1, now);
        let peer = &mgr.peers[&conn_id];
        assert_eq!(peer.application_score, -3.0, "a returning peer gets its archive");
        assert_eq!(peer.topic_stats[&topic].first_deliveries, 4.0);
        assert_eq!(mgr.peers.len(), 1);
    }

    #[test]
    fn connection_id_beyond_the_table_is_refused() {
        let now = Instant::now();
        let params = ScoreParams::default();
        let beyond = PeerConnectionId::new(2 * params.max_connections(), 0);
        let (mut mgr, mut cap) = fixture(vec![], params);
        connect(&mut mgr, &mut cap, beyond, 1, now);
        assert!(matches!(cap.0.as_slice(), [
            PeerControl::P2pDisconnect { p2p_connection, .. }
        ] if *p2p_connection == beyond));
        assert_eq!(mgr.peers.len(), 0);
    }
}

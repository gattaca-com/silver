use silver_config::ScoreParams;

use super::*;

impl Rig {
    /// Fills the map with entries of peers outside the mesh, one root each.
    fn crowd(&mut self, count: usize, trusted: bool) {
        let per_peer = self.exchange.capacity.per_peer;
        for index in 0..count {
            let peer = PeerConnectionId::new(100 + index / per_peer, 1);
            if index % per_peer == 0 {
                self.connect(peer, true, false);
            }
            let mut message = self.message(peer, 0, 1);
            message.group.block_root[..8].copy_from_slice(&(index as u64).to_le_bytes());
            if trusted {
                self.exchange.trust(message.group.block_root);
            }
            self.exchange.metadata(message, &self.ingress, &self.peers, self.now);
        }
        assert_eq!(self.exchange.exchanges.len(), count);
    }

    fn graft(&mut self, peer: PeerConnectionId) {
        self.peers.handle_event(
            PeerEvent::P2pGossipTopicGraft {
                p2p_peer: peer,
                topic: GossipTopic::DataColumnSidecar(0),
                digest: self.domain.digest(),
            },
            self.now,
            &mut |_| {},
        );
        assert!(self.meshed(peer));
    }

    fn meshed(&self, peer: PeerConnectionId) -> bool {
        self.peers
            .partial_peer(peer, GossipTopic::DataColumnSidecar(0), self.domain.digest())
            .is_some_and(|peer| peer.meshed)
    }

    fn has_seat(&self, peer: PeerConnectionId) -> bool {
        let key = ExchangeKey { peer, group: self.message(peer, 0, 1).group };
        self.exchange.exchanges.contains_key(&key)
    }
}

#[test]
fn full_map_still_admits_a_mesh_peer() {
    let mut rig = Rig::new(ForkName::Gloas);
    rig.exchange.context(rig.request, rig.ingress.slot_window().1, rig.now);
    rig.crowd(rig.exchange.capacity.open, true);
    rig.connect(PEER_1, true, true);
    rig.connect(PEER_2, true, false);

    rig.request(PEER_1, 0, 1);
    rig.request(PEER_2, 0, 1);
    assert!(rig.has_seat(PEER_1));
    assert!(!rig.has_seat(PEER_2), "the reserve is for the mesh");
}

#[test]
fn full_early_half_still_admits_a_mesh_peers_early_metadata() {
    let mut rig = Rig::new(ForkName::Gloas);
    rig.crowd(rig.exchange.capacity.open / 2, false);
    rig.connect(PEER_1, true, true);
    rig.connect(PEER_2, true, false);

    rig.request(PEER_1, 0, 1);
    rig.request(PEER_2, 0, 1);
    assert!(rig.has_seat(PEER_1));
    assert!(!rig.has_seat(PEER_2), "the reserve is for the mesh");
}

#[test]
fn grafts_above_d_high_get_no_reserved_seat() {
    let params = ScoreParams::default();
    let mut rig = Rig::new(ForkName::Gloas);
    rig.exchange.context(rig.request, rig.ingress.slot_window().1, rig.now);
    rig.crowd(rig.exchange.capacity.open, true);
    rig.connect(PEER_1, true, true);
    rig.now += params.heartbeat_interval;
    let burst = (2..).map(|index| PeerConnectionId::new(index, 1)).take(params.d_high as usize);
    for peer in burst.clone() {
        rig.connect(peer, true, true);
        rig.graft(peer);
    }

    for peer in burst.clone() {
        rig.request(peer, 0, 1);
        assert!(!rig.has_seat(peer));
    }
    rig.request(PEER_1, 0, 1);
    assert!(rig.has_seat(PEER_1), "a burst does not unsettle the mesh");

    rig.now += params.heartbeat_interval;
    for peer in burst {
        rig.request(peer, 0, 1);
        assert!(rig.has_seat(peer), "settled after surviving a heartbeat");
    }
}

#[test]
fn trimmed_peers_get_a_withdrawal_and_lose_their_reserved_seats_at_the_next_heartbeat() {
    let params = ScoreParams::default();
    let mut rig = Rig::new(ForkName::Gloas);
    rig.exchange.context(rig.request, rig.ingress.slot_window().1, rig.now);
    let open = rig.exchange.capacity.open;
    rig.crowd(open, true);
    let members: Vec<_> =
        (1..=params.d_high as usize + 1).map(|index| PeerConnectionId::new(index, 1)).collect();
    for &peer in &members {
        rig.connect(peer, true, true);
        rig.graft(peer);
    }
    rig.now += params.heartbeat_interval;
    for &peer in &members {
        rig.request(peer, 0, 1);
        assert!(rig.has_seat(peer));
    }
    rig.publish(0);
    while !rig.exchange.ready.is_empty() {
        rig.spin();
    }

    rig.peers.tick(rig.now, rig.now);
    rig.peers.sweep(rig.now, &mut |_| {});
    let trimmed: Vec<_> = members.iter().copied().filter(|&peer| !rig.meshed(peer)).collect();
    let kept = members.len() - trimmed.len();
    assert_eq!(kept, params.d as usize);
    rig.now += HEARTBEAT;
    let mut withdrawals = rig.requests();
    withdrawals.sort_unstable_by_key(|&(peer, ..)| peer.index());
    assert_eq!(withdrawals, trimmed.iter().map(|&peer| (peer, 0, 0, 0)).collect::<Vec<_>>());
    for &peer in &members {
        assert_eq!(rig.has_seat(peer), rig.meshed(peer));
    }
    assert_eq!(rig.exchange.exchanges.len(), open + kept);
}

#[test]
fn a_cell_request_holds_a_reserved_seat_outside_the_mesh() {
    let mut rig = Rig::new(ForkName::Gloas);
    rig.enable_requests();
    rig.crowd(rig.exchange.capacity.open, true);
    rig.connect(PEER_1, true, false);
    rig.availability(0, 0);
    rig.demand(1);
    rig.spin();
    assert!(rig.has_seat(PEER_1));

    rig.complete(0);
    rig.now += HEARTBEAT;
    rig.spin();
    assert!(rig.has_seat(PEER_1), "still asked when the heartbeat ran");
    rig.now += HEARTBEAT;
    rig.spin();
    assert!(!rig.has_seat(PEER_1));
}

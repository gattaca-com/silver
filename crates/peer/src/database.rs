use std::{
    net::{IpAddr, SocketAddr},
    time::Instant,
};

use flux_dns::Resolver;
use fxhash::{FxHashMap, FxHashSet};
use silver_common::{
    ALL_PROTOCOLS, Enr, Identify, NUMBER_OF_CUSTODY_GROUPS, NodeId, PeerConnectionId, PeerId,
    PeerStatus, StreamProtocol,
    ssz_view::{METADATA_SIZE, MetadataView},
};
use silver_config::{DialAddress, TrustedPeer};
use slab::Slab;

use crate::state::IpPrefix;

/// Every connection, plus a deep pool of redial candidates.
const MAX_RECORDS: usize = 4096;

/// One host or subnet cannot fill the pool of redial candidates.
const MAX_RECORDS_PER_PREFIX: usize = 16;

pub(crate) type PendingDials = FxHashMap<PeerId, Instant>;

pub struct PeerDatabase {
    peers: Slab<PeerRecord>,
    by_peer_id: FxHashMap<PeerId, usize>,
    by_node_id: FxHashMap<NodeId, usize>,
    by_p2p_id: FxHashMap<PeerConnectionId, usize>,
    by_protocol: FxHashMap<StreamProtocol, FxHashSet<usize>>,
    trusted: Vec<usize>,
    /// Opened by the first configured dial address.
    resolver: Option<Resolver>,
    /// Stamps `PeerRecord::last_touched`.
    touches: u64,
}

impl Default for PeerDatabase {
    fn default() -> Self {
        Self {
            peers: Slab::with_capacity(1024),
            by_peer_id: Default::default(),
            by_node_id: Default::default(),
            by_p2p_id: Default::default(),
            by_protocol: Default::default(),
            trusted: Vec::new(),
            resolver: None,
            touches: 0,
        }
    }
}

impl PeerDatabase {
    #[cfg(test)]
    pub fn add_enr(&mut self, enr: Enr) -> bool {
        self.add_verified_enr(
            enr,
            enr.quic4_socket().or_else(|| enr.quic6_socket()),
            &PendingDials::default(),
        )
    }

    pub fn add_verified_enr(
        &mut self,
        enr: Enr,
        dial_addr: Option<SocketAddr>,
        dialing: &PendingDials,
    ) -> bool {
        let known = self.by_node_id.get(&enr.node_id()).map(|&index| &self.peers[index]);
        let is_new = known.is_none();
        let prefix = dial_addr.and_then(|addr| IpPrefix::of_public(addr.ip()));
        let enters_prefix =
            prefix.is_some() && known.is_none_or(|record| record.enr_public_prefix() != prefix);

        // Linear scans, at most once per record that is new or has moved.
        let prefix_is_full = enters_prefix &&
            self.peers.iter().filter(|(_, record)| record.enr_public_prefix() == prefix).count() >=
                MAX_RECORDS_PER_PREFIX;
        if prefix_is_full ||
            (is_new && self.peers.len() >= MAX_RECORDS && !self.evict_stalest_idle(dialing))
        {
            return false;
        }
        self.upsert_enr(enr, dial_addr, false).1
    }

    /// A record that cannot be dialled goes before one that can.
    fn evict_stalest_idle(&mut self, dialing: &PendingDials) -> bool {
        let mut stalest = None;
        for (index, record) in &self.peers {
            if record.is_trusted || record.live_connections != 0 {
                continue;
            }
            // Only probe the dial map when the record would otherwise be evicted.
            let key = (record.dial_addr().is_some(), record.last_touched);
            if stalest.is_none_or(|(_, best)| key < best) &&
                record.peer_id.as_ref().is_none_or(|id| !dialing.contains_key(id))
            {
                stalest = Some((index, key));
            }
        }
        let Some((index, _)) = stalest else {
            return false;
        };

        let record = self.peers.remove(index);
        if let Some(peer_id) = record.peer_id {
            self.by_peer_id.remove(&peer_id);
        }
        if let Some(node_id) = record.node_id {
            self.by_node_id.remove(&node_id);
        }
        for supporting in self.by_protocol.values_mut() {
            supporting.remove(&index);
        }
        true
    }

    fn touch(&mut self, index: usize) {
        self.touches += 1;
        self.peers[index].last_touched = self.touches;
    }

    pub fn add_trusted_peer(&mut self, peer: TrustedPeer) {
        let dial_addr = peer.enr.quic4_socket().or_else(|| peer.enr.quic6_socket());
        let (index, _) = self.upsert_enr(peer.enr, dial_addr, true);
        if peer.dial_address.is_some() && self.resolver.is_none() {
            match Resolver::system() {
                Ok(resolver) => self.resolver = Some(resolver),
                Err(error) => silver_log::warn!(?error, "dial addresses will not be re-resolved"),
            }
        }
        self.peers[index].config_dial = peer.dial_address;
    }

    /// Calls `f` with each trusted peer whose dial address moved to a new IP.
    pub fn poll_dial_addresses(&mut self, mut f: impl FnMut(PeerId, SocketAddr)) {
        let Some(resolver) = &mut self.resolver else {
            return;
        };
        resolver.poll(|index, ips| {
            let record = &mut self.peers[index];
            let (Some(peer_id), Some(dial)) = (record.peer_id, &mut record.config_dial) else {
                return;
            };
            if ips.is_empty() || ips.iter().any(|&ip| dial.addr.ip() == ip) {
                return;
            }
            dial.addr.set_ip(IpAddr::V4(ips[0]));
            f(peer_id, dial.addr);
        });
    }

    /// Returns the record's index, and `true` if it is new.
    fn upsert_enr(
        &mut self,
        enr: Enr,
        dial_addr: Option<SocketAddr>,
        trusted: bool,
    ) -> (usize, bool) {
        let compressed = enr.public_key().serialize();
        let peer_id = PeerId::from_secp256k1_pubkey(&compressed);

        match self.by_node_id.get(&enr.node_id()).copied() {
            Some(index) => {
                let record = &mut self.peers[index];
                if !trusted && record.enr.is_some_and(|old| enr.seq() <= old.seq() && enr != old) {
                    return (index, false);
                }
                // The other address family can verify the same ENR without supplying a dial
                // port.
                if trusted ||
                    (!record.trusted_by_config &&
                        (dial_addr.is_some() || record.enr != Some(enr)))
                {
                    record.enr_dial_addr = dial_addr;
                }
                record.node_id.replace(enr.node_id());
                record.peer_id.replace(peer_id);
                record.enr.replace(enr);
                record.refresh_custody();
                self.touch(index);
                (index, false)
            }
            None => {
                let mut record = PeerRecord::default();
                let node_id = enr.node_id();
                record.enr.replace(enr);
                record.enr_dial_addr = dial_addr;
                record.node_id.replace(node_id);
                record.peer_id.replace(peer_id);
                record.is_trusted = trusted;
                record.trusted_by_config = trusted;
                record.refresh_custody();

                let index = self.peers.insert(record);
                self.by_node_id.insert(node_id, index);
                self.by_peer_id.insert(peer_id, index);
                if trusted {
                    self.trusted.push(index);
                }
                self.touch(index);

                (index, true)
            }
        }
    }

    /// A cluster member is trusted and dialled at its replicated address,
    /// which overrides its ENR's.
    pub fn trust_cluster_member(&mut self, peer_id: PeerId, addr: SocketAddr) {
        let Ok(node_id) = NodeId::try_from(&peer_id) else {
            return;
        };
        let index = match self.by_peer_id.get(&peer_id).or(self.by_node_id.get(&node_id)) {
            Some(&index) => index,
            None => {
                let record = PeerRecord {
                    peer_id: Some(peer_id),
                    node_id: Some(node_id),
                    ..PeerRecord::default()
                };
                let index = self.peers.insert(record);
                self.by_node_id.insert(node_id, index);
                self.by_peer_id.insert(peer_id, index);
                index
            }
        };
        let record = &mut self.peers[index];
        record.cluster_addr = Some(addr);
        record.dial_backoff_until = None;
        record.refresh_custody();
        if !record.is_trusted {
            record.is_trusted = true;
            self.trusted.push(index);
        }
    }

    pub fn untrust_cluster_member(&mut self, peer_id: &PeerId) {
        let Some(&index) = self.by_peer_id.get(peer_id) else {
            return;
        };
        let record = &mut self.peers[index];
        record.cluster_addr = None;
        record.is_trusted = record.trusted_by_config;
        if !record.is_trusted {
            self.trusted.retain(|&trusted| trusted != index);
        }
    }

    pub fn add_peer_id(
        &mut self,
        peer_id: PeerId,
        p2p_id: PeerConnectionId,
        dialing: &PendingDials,
    ) -> bool {
        let node_id = (&peer_id).try_into().unwrap();
        let (index, new_record) =
            match self.by_peer_id.get(&peer_id).or(self.by_node_id.get(&node_id)) {
                Some(index) => (*index, false),
                None => {
                    if self.peers.len() >= MAX_RECORDS {
                        self.evict_stalest_idle(dialing);
                    }
                    let index = self.peers.insert(PeerRecord::default());
                    (index, true)
                }
            };

        if let Some(record) = self.peers.get_mut(index) {
            record.peer_id.replace(peer_id);
            record.node_id.replace(node_id);
            record.dial_backoff_until = None;
            record.refresh_custody();
        };
        self.by_node_id.insert(node_id, index);
        self.by_peer_id.insert(peer_id, index);
        if let Some(replaced) = self.by_p2p_id.insert(p2p_id, index) {
            self.release_connection(replaced);
        }
        if let Some(record) = self.peers.get_mut(index) {
            record.live_connections += 1;
        }

        new_record
    }

    pub fn add_p2p_identify(&mut self, p2p_id: PeerConnectionId, identify: Identify) {
        if let Some(idx) = self.by_p2p_id.get(&p2p_id) {
            // index by supported protocol
            for i in 0..32 {
                if identify.protocols & (1 << i) != 0 {
                    let protocol = ALL_PROTOCOLS[i as usize];
                    self.by_protocol
                        .entry(protocol)
                        .and_modify(|s| {
                            s.insert(*idx);
                        })
                        .or_insert_with(|| FxHashSet::from_iter([*idx]));
                }
            }
            if let Some(record) = self.peers.get_mut(*idx) {
                silver_log::debug!(?p2p_id, ?identify, "setting peer identify");
                record.identify.replace(identify);
            }
        }
    }

    pub fn peer_disconnected(&mut self, p2p_id: PeerConnectionId) -> Option<&PeerRecord> {
        let index = self.by_p2p_id.remove(&p2p_id)?;
        self.release_connection(index);
        self.touch(index);
        self.peers.get(index)
    }

    fn release_connection(&mut self, index: usize) {
        if let Some(record) = self.peers.get_mut(index) {
            debug_assert!(record.live_connections > 0, "record {index} was not live");
            record.live_connections = record.live_connections.saturating_sub(1);
        }
    }

    pub fn dial_failed(&mut self, peer_id: &PeerId, until: Instant) {
        let Some(&index) = self.by_peer_id.get(peer_id) else {
            return;
        };
        let record = &mut self.peers[index];
        if !record.is_trusted {
            record.dial_backoff_until = Some(until);
        } else if let (Some(dial), Some(resolver)) = (&record.config_dial, &mut self.resolver) &&
            let Err(error) = resolver.query(index, &dial.host)
        {
            silver_log::warn!(?error, host = dial.host, "dial address lookup failed");
        }
    }

    pub fn redial_candidates(&self, now: Instant) -> impl Iterator<Item = &PeerRecord> + '_ {
        self.peers
            .iter()
            .map(|(_, record)| record)
            .filter(move |record| !record.is_trusted && record.is_redialable(now))
    }

    pub fn trusted_redial_candidates(
        &self,
        now: Instant,
    ) -> impl Iterator<Item = &PeerRecord> + '_ {
        self.trusted
            .iter()
            .map(|&index| &self.peers[index])
            .filter(move |record| record.is_redialable(now))
    }

    pub fn p2p_status(
        &mut self,
        p2p_id: PeerConnectionId,
        status: PeerStatus,
        earliest_slot: Option<u64>,
    ) {
        if let Some(record) = self.by_p2p_id.get(&p2p_id).and_then(|idx| self.peers.get_mut(*idx)) {
            record.status.replace(status);
            record.earliest_slot = earliest_slot;
        }
    }

    #[allow(dead_code)]
    pub fn peer_status_bytes(&self, p2p_id: PeerConnectionId) -> Option<&[u8]> {
        self.by_p2p_id
            .get(&p2p_id)
            .and_then(|idx| self.peers.get(*idx))
            .and_then(|record| record.status.as_ref())
            .map(status_bytes)
    }

    pub fn iter_live_status_bytes(&self) -> impl Iterator<Item = (PeerConnectionId, &[u8])> + '_ {
        self.by_p2p_id.iter().filter_map(|(p2p_id, idx)| {
            let record = self.peers.get(*idx)?;
            Some((*p2p_id, status_bytes(record.status.as_ref()?)))
        })
    }

    pub fn p2p_metadata(&mut self, p2p_id: PeerConnectionId, metadata: [u8; METADATA_SIZE]) {
        if let Some(record) = self.by_p2p_id.get(&p2p_id).and_then(|idx| self.peers.get_mut(*idx)) {
            record.metadata.replace(metadata);
            record.refresh_custody();
        }
    }

    pub fn p2p_metadata_seq(&self, p2p_id: PeerConnectionId) -> Option<u64> {
        self.by_p2p_id
            .get(&p2p_id)
            .and_then(|idx| self.peers.get(*idx))
            .and_then(|record| record.metadata.as_ref())
            .map(MetadataView::seq_number)
    }

    pub fn earliest_available_slot(&self, p2p_id: PeerConnectionId) -> Option<u64> {
        self.by_p2p_id
            .get(&p2p_id)
            .and_then(|idx| self.peers.get(*idx))
            .and_then(|r| r.earliest_slot)
    }

    pub fn data_column_custody_groups_intersection(
        &self,
        peer: PeerConnectionId,
        columns: u128,
    ) -> u128 {
        self.by_p2p_id
            .get(&peer)
            .and_then(|idx| self.peers.get(*idx))
            .map_or(0, |record| record.custody_groups & columns)
    }

    /// Live connection ids whose identify advertises `protocol`. A peer is
    /// "live" iff it has an active p2p_id mapping (i.e., currently
    /// connected); the protocol set is populated when an `Identify` record
    /// arrives.
    pub fn live_peers_supporting(
        &self,
        protocol: StreamProtocol,
    ) -> impl Iterator<Item = PeerConnectionId> + '_ {
        let proto = self.by_protocol.get(&protocol);
        self.by_p2p_id
            .iter()
            .filter_map(move |(p2p_id, idx)| proto?.contains(idx).then_some(*p2p_id))
    }

    pub fn by_p2p_id(&self, p2p: PeerConnectionId) -> Option<&PeerRecord> {
        self.by_p2p_id.get(&p2p).and_then(|idx| self.peers.get(*idx))
    }

    pub fn by_peer_id(&self, peer_id: &PeerId) -> Option<&PeerRecord> {
        self.by_peer_id.get(peer_id).and_then(|idx| self.peers.get(*idx))
    }
}

fn status_bytes(s: &PeerStatus) -> &[u8] {
    match s {
        PeerStatus::V1(b) => b.as_slice(),
        PeerStatus::V2(b) => b.as_slice(),
    }
}

#[derive(Debug, Default)]
pub struct PeerRecord {
    /// p2p id
    pub peer_id: Option<PeerId>,
    /// discovery id
    pub node_id: Option<NodeId>,
    /// Enr
    pub enr: Option<Enr>,
    /// Latest peer status
    pub status: Option<PeerStatus>,
    pub earliest_slot: Option<u64>,
    /// Latest peer metadata
    pub metadata: Option<[u8; METADATA_SIZE]>,
    /// Identify record
    pub identify: Option<Identify>,
    /// Not a redial candidate until this instant (dial failed / timed out).
    pub dial_backoff_until: Option<Instant>,
    /// Trusted peer
    pub is_trusted: bool,
    trusted_by_config: bool,
    enr_dial_addr: Option<SocketAddr>,
    config_dial: Option<DialAddress>,
    cluster_addr: Option<SocketAddr>,
    /// Connections in `by_p2p_id` naming this record; more than one while a
    /// duplicate connection is open.
    pub(crate) live_connections: u32,
    /// Larger is more recent: set when the record's ENR is stored and when
    /// it disconnects.
    last_touched: u64,
    /// Hashed out of the node id, so derived once per `custody_inputs`.
    custody_groups: u128,
    custody_inputs: Option<(NodeId, u8)>,
}

impl PeerRecord {
    fn is_redialable(&self, now: Instant) -> bool {
        self.peer_id.is_some() &&
            self.dial_addr().is_some() &&
            self.live_connections == 0 &&
            self.dial_backoff_until.is_none_or(|until| until <= now)
    }

    fn enr_public_prefix(&self) -> Option<IpPrefix> {
        self.enr_dial_addr.and_then(|addr| IpPrefix::of_public(addr.ip()))
    }

    pub(crate) fn dial_addr(&self) -> Option<SocketAddr> {
        self.cluster_addr.or(self.config_dial.as_ref().map(|dial| dial.addr)).or(self.enr_dial_addr)
    }

    pub(crate) fn custody_groups(&self) -> u128 {
        self.custody_groups
    }

    /// The count is the larger of the ENR `cgc` and the MetaData v3
    /// `custody_group_count`: a node promoted to supernode (e.g. by validator
    /// count) bumps its MetaData cgc immediately but can carry a stale lower
    /// `cgc` in its ENR.
    fn refresh_custody(&mut self) {
        let Some(node_id) = self.node_id else { return };
        let enr_cgc = self.enr.as_ref().and_then(|enr| enr.cgc()).unwrap_or(0);
        let meta_cgc = self.metadata.as_ref().map(MetadataView::custody_group_count).unwrap_or(0);
        let count = enr_cgc.max(meta_cgc).min(NUMBER_OF_CUSTODY_GROUPS as u64) as u8;
        if self.custody_inputs == Some((node_id, count)) {
            return;
        }
        self.custody_inputs = Some((node_id, count));
        self.custody_groups = node_id.custody_groups(count);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use silver_common::{Enr, Keypair, PeerControl, PeerEvent};

    use super::*;
    use crate::manager::fixture::{connect, connection_id, fixture};

    #[test]
    fn newer_verified_discovery_record_keeps_its_dial_address() {
        let mut database = PeerDatabase::default();
        let kp = Keypair::from_secret(&[1u8; 32]).unwrap();
        let old = Enr::builder()
            .ip4(std::net::Ipv4Addr::LOCALHOST)
            .quic4(9000)
            .build(kp.secret_key())
            .unwrap();
        let mut current = old;
        current.set_eth2([0; 16], kp.secret_key()).unwrap();
        let addr = current.quic4_socket();
        let dialing = PendingDials::default();
        database.add_verified_enr(current, addr, &dialing);
        database.add_verified_enr(old, old.quic4_socket(), &dialing);
        database.add_verified_enr(current, None, &dialing);
        let record = database.by_peer_id(&kp.peer_id()).unwrap();
        assert_eq!(record.enr, Some(current));
        assert_eq!(record.dial_addr(), addr);
    }

    fn keypair(seed: u16) -> Keypair {
        let mut secret = [1u8; 32];
        secret[..2].copy_from_slice(&seed.to_be_bytes());
        Keypair::from_secret(&secret).unwrap()
    }

    fn enr_at(seed: u16, ip: std::net::Ipv4Addr) -> Enr {
        Enr::builder().ip4(ip).quic4(9000).build(keypair(seed).secret_key()).unwrap()
    }

    fn local_enr(seed: u16) -> Enr {
        enr_at(seed, [10, (seed >> 8) as u8, seed as u8, 1].into())
    }

    #[test]
    fn one_public_prefix_holds_a_bounded_share_of_records() {
        let mut database = PeerDatabase::default();
        for seed in 0..MAX_RECORDS_PER_PREFIX as u16 {
            assert!(database.add_enr(enr_at(seed, [8, 8, 8, seed as u8].into())));
        }
        assert!(!database.add_enr(enr_at(100, [8, 8, 8, 100].into())), "the /24 is full");
        assert!(database.add_enr(enr_at(101, [8, 8, 9, 1].into())));

        // A record an inbound connection made is held to the limit too.
        database.add_peer_id(
            keypair(200).peer_id(),
            PeerConnectionId::new(1, 1),
            &PendingDials::default(),
        );
        assert!(!database.add_enr(enr_at(200, [8, 8, 8, 200].into())));
        assert_eq!(database.by_peer_id(&keypair(200).peer_id()).unwrap().dial_addr(), None);

        // A known record still takes updates.
        let mut updated = enr_at(0, [8, 8, 8, 0].into());
        updated.set_eth2([0; 16], keypair(0).secret_key()).unwrap();
        database.add_enr(updated);
        assert_eq!(database.by_peer_id(&keypair(0).peer_id()).unwrap().enr, Some(updated));
    }

    #[test]
    fn full_database_evicts_the_stalest_idle_record() {
        let mut database = PeerDatabase::default();
        let (connected, reconnected, stalest) = (keypair(0), keypair(1), keypair(2));
        for seed in 0..MAX_RECORDS as u16 {
            database.add_enr(local_enr(seed));
        }
        let dialing = PendingDials::default();
        database.add_peer_id(connected.peer_id(), PeerConnectionId::new(1, 1), &dialing);
        database.add_peer_id(reconnected.peer_id(), PeerConnectionId::new(2, 1), &dialing);
        database.peer_disconnected(PeerConnectionId::new(2, 1));

        assert!(database.add_enr(local_enr(MAX_RECORDS as u16)));
        assert_eq!(database.peers.len(), MAX_RECORDS);
        assert!(database.by_peer_id(&stalest.peer_id()).is_none());
        assert!(database.by_peer_id(&connected.peer_id()).is_some(), "a live record stays");
        assert!(database.by_peer_id(&reconnected.peer_id()).is_some(), "a disconnect is fresh");
    }

    #[test]
    fn discovery_and_inbound_connections_cannot_evict_a_pending_dial() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], Default::default());
        let discovered = |seed| {
            let mut enr = local_enr(seed);
            enr.set_eth2([0; 16], keypair(seed).secret_key()).unwrap();
            PeerEvent::DiscNodeFound { enr, dial_addr: enr.quic4_socket() }
        };
        let pending = keypair(0).peer_id();
        mgr.handle_event(discovered(0), now, &mut |_| {});
        mgr.redial_known_peers(now, &mut |event| cap.0.push(event));
        assert!(matches!(&cap.0[..], [PeerControl::P2pDial { p2p, .. }] if *p2p == pending));
        for seed in 1..MAX_RECORDS as u16 {
            assert!(mgr.database.add_enr(local_enr(seed)));
        }

        mgr.handle_event(discovered(MAX_RECORDS as u16), now, &mut |_| {});
        assert!(mgr.database.by_peer_id(&pending).is_some());
        assert!(mgr.database.by_peer_id(&keypair(1).peer_id()).is_none());
        connect(&mut mgr, &mut cap, connection_id(1), 3, now);
        assert!(mgr.database.by_peer_id(&pending).is_some());
        assert!(mgr.database.by_peer_id(&keypair(2).peer_id()).is_none());
        assert_eq!(mgr.database.peers.len(), MAX_RECORDS);

        let later = now + Duration::from_secs(16);
        mgr.run_tick(later, &mut |_| {});
        mgr.handle_event(discovered(MAX_RECORDS as u16 + 1), later, &mut |_| {});
        assert!(mgr.database.by_peer_id(&pending).is_none(), "the dial timed out");
    }

    #[test]
    fn evicted_record_does_not_pass_its_protocols_to_the_reused_slot() {
        let mut database = PeerDatabase::default();
        let (evicted, newcomer) = (PeerConnectionId::new(1, 1), PeerConnectionId::new(2, 1));
        let dialing = PendingDials::default();
        database.add_peer_id(keypair(0).peer_id(), evicted, &dialing);
        database.add_p2p_identify(evicted, Identify { protocols: 1, ..Default::default() });
        database.peer_disconnected(evicted);

        assert!(database.evict_stalest_idle(&dialing));
        database.add_peer_id(keypair(1).peer_id(), newcomer, &dialing);
        assert_eq!(database.live_peers_supporting(ALL_PROTOCOLS[0]).count(), 0);
        assert!(!database.evict_stalest_idle(&dialing), "the only record is live");
    }

    /// The cached mask tracks the larger of the ENR and MetaData counts.
    #[test]
    fn custody_follows_enr_and_metadata_counts() {
        let mut database = PeerDatabase::default();
        let keypair = Keypair::from_secret(&[1u8; 32]).unwrap();
        let enr = Enr::builder().cgc(4).build(keypair.secret_key()).unwrap();
        let node_id = enr.node_id();
        database.add_enr(enr);
        let conn = PeerConnectionId::new(1, 1);
        database.add_peer_id(keypair.peer_id(), conn, &PendingDials::default());
        let custody = |database: &PeerDatabase| {
            database.data_column_custody_groups_intersection(conn, u128::MAX)
        };
        assert_eq!(custody(&database), node_id.custody_groups(4));

        let mut metadata = [0u8; METADATA_SIZE];
        metadata[17..25].copy_from_slice(&64u64.to_le_bytes());
        database.p2p_metadata(conn, metadata);
        assert_eq!(custody(&database), node_id.custody_groups(64));

        metadata[17..25].copy_from_slice(&2u64.to_le_bytes());
        database.p2p_metadata(conn, metadata);
        assert_eq!(custody(&database), node_id.custody_groups(4), "the ENR count is larger");
        assert_eq!(
            database.data_column_custody_groups_intersection(conn, 0b1111),
            custody(&database) & 0b1111
        );
    }
}

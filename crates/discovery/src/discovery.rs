use std::{net::SocketAddr, time::Instant};

use flux::utils::ArrayVec;
use silver_common::{Enr, NodeId};

use crate::crypto::MAX_PACKET_SIZE;

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum DiscoveryEvent {
    SendMessage { to: SocketAddr, data: ArrayVec<u8, MAX_PACKET_SIZE> },
    NodeFound { enr: Enr, dial_addr: Option<SocketAddr> },
    ExternalAddrChanged(SocketAddr, u64),
    LocalEnrChanged(Enr),
}

// todo @nina - export these
#[derive(Debug, Default)]
pub struct DiscoveryMetrics {
    pub active_sessions: usize,
    pub pending_challenges: usize,
    pub routing_table_nodes: usize,
    pub nodes_discovered: usize,
    pub whoareyou_limit_hits: usize,
    pub sessions_evicted: usize,
    pub request_limit_hits: usize,
    pub failed_nodes: usize,
}

pub trait Discovery {
    fn local_id(&self) -> NodeId;

    fn add_enr(&mut self, enr: &Enr, now: Instant);

    /// Recheck a saved routing entry before we relay it to other nodes.
    fn add_saved_enr(&mut self, _enr: &Enr, _now: Instant) {}

    fn find_nodes(&mut self);

    fn ban_node(&mut self, id: NodeId);

    fn unban_node(&mut self, id: NodeId);

    fn handle(&mut self, src_addr: SocketAddr, data: &[u8], now: Instant);

    fn poll<F: FnMut(DiscoveryEvent)>(&mut self, f: F);

    fn update_enr_fork_id(&mut self, _eth2: [u8; 16]) {}

    fn update_enr_attnets(&mut self, _attnets: [u8; 8]) {}

    fn update_enr_syncnets(&mut self, _syncnets: u8) {}

    fn update_enr_cgc(&mut self, _custody_group_count: u64) {}

    fn teardown(&self);
}

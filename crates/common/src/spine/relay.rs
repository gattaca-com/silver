//! Only the deciding validator takes a guard. Observers of the SSZ do not vote.
use std::cell::Cell;

use flux::{
    spine::{SpineProducer, SpineProducers},
    timing::{IngestionTime, InternalMessage, TrackingTimestamp},
    type_hash_derive::TypeHash,
};

use super::{GossipMsgOut, P2pSend, SilverSpineProducers};
use crate::{GossipTraffic, PeerConnectionId};

/// The control partition must fit at least one aligned frame.
pub const MIN_GOSSIP_POOL_SIZE: usize = 8 * 128;

/// Non-owning queue identity. Control and Network check the full identity
/// before accessing a frame. No field is a pointer or a byte offset.
#[derive(Clone, Copy, Debug, Eq, PartialEq, TypeHash)]
#[repr(C)]
pub struct RelayTicket {
    /// Identifies a pool instance within this process.
    pub instance: u64,
    /// Monotonic reservation id within that instance.
    pub serial: u64,
    /// Descriptor table index, possibly already recycled.
    pub index: usize,
}

/// The deciding validator finished without forwarding a relay. Control also
/// expires pending tickets in case this best-effort notification is lost.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(transparent)]
pub struct RelayRejected(pub RelayTicket);

/// A frame identity is independent of its position in the send queue.
#[derive(Clone, Copy, Debug, Eq, PartialEq, TypeHash)]
#[repr(C)]
pub struct RelayFrame {
    pub ticket: RelayTicket,
    /// Monotonic Control send ID for controls and partial frames. Zero for
    /// topic payloads.
    pub seq: u64,
}

impl From<RelayTicket> for RelayFrame {
    fn from(ticket: RelayTicket) -> Self {
        Self { ticket, seq: 0 }
    }
}

impl RelayFrame {
    pub fn seq(self) -> u64 {
        self.seq
    }

    pub fn send(self, peer_id: PeerConnectionId, traffic: GossipTraffic) -> P2pSend {
        P2pSend::Gossip(GossipMsgOut { peer_id, frame: self, traffic })
    }

    pub fn discard(self, producers: &SilverSpineProducers) {
        producers.produce_with_ingestion(RelayRejected(self.ticket), IngestionTime::now());
    }
}

/// Reject on every early return. Only Control can decide whether a ticket is
/// still pending. Deferred validation holds no reference into a pool.
pub struct RelayPin {
    frame: RelayFrame,
    returns: SpineProducer<RelayRejected>,
    tile_id: u16,
    pending: Cell<bool>,
}

impl RelayPin {
    pub fn acquire(frame: RelayFrame, producers: &SilverSpineProducers) -> Self {
        Self {
            frame,
            returns: producers.relay_rejected,
            tile_id: producers.timestamp().tile_id(),
            pending: Cell::new(true),
        }
    }

    pub fn defer(&self) {
        self.pending.set(false);
    }

    pub fn forward(&self) -> Option<RelayFrame> {
        self.pending.replace(false).then_some(self.frame)
    }
}

impl Drop for RelayPin {
    fn drop(&mut self) {
        if self.pending.get() {
            let timestamp = TrackingTimestamp::new(self.tile_id);
            self.returns.produce_without_first(&InternalMessage::new(
                timestamp,
                RelayRejected(self.frame.ticket),
            ));
        }
    }
}

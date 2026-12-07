use std::{hash::Hash, ptr::addr_of, slice};

use flux::type_hash_derive::TypeHash;
use quinn_proto::{ConnectionHandle, StreamId, VarInt};

use crate::{PeerConnectionId, StreamProtocol};

/// Synthetic stream used as the origin of gossip submitted locally rather
/// than received from a connected peer. Its impossible connection handle
/// means normal gossip fanout excludes no live peer.
pub const LOCAL_GOSSIP_STREAM_ID: P2pStreamId = P2pStreamId::new(
    PeerConnectionId::new(usize::MAX, u32::MAX),
    0,
    StreamProtocol::GossipSub,
    false,
);

/// P2p stream id.
/// N.B. for PartialEq and Hash only connection and stream fields are used.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct P2pStreamId {
    connection: PeerConnectionId,
    stream: u64,
    protocol: StreamProtocol,
    incoming: bool,
    _padding: [u8; 6],
}

impl P2pStreamId {
    pub const fn new(
        connection: PeerConnectionId,
        stream: u64,
        protocol: StreamProtocol,
        incoming: bool,
    ) -> Self {
        Self { connection, stream, protocol, incoming, _padding: [0u8; 6] }
    }

    pub fn protocol(&self) -> StreamProtocol {
        self.protocol
    }

    pub fn peer(&self) -> PeerConnectionId {
        self.connection
    }

    pub fn stream(&self) -> u64 {
        self.stream
    }

    pub fn is_incoming(&self) -> bool {
        self.incoming
    }

    pub fn stream_id(&self) -> StreamId {
        StreamId::from(self)
    }

    pub fn set_protocol(&mut self, protocol: StreamProtocol) {
        self.protocol = protocol;
    }
}

impl From<&P2pStreamId> for ConnectionHandle {
    fn from(value: &P2pStreamId) -> Self {
        ConnectionHandle(value.connection.index())
    }
}

impl From<&P2pStreamId> for StreamId {
    fn from(value: &P2pStreamId) -> Self {
        StreamId::from(unsafe { VarInt::from_u64_unchecked(value.stream) })
    }
}

impl PartialEq for P2pStreamId {
    fn eq(&self, other: &Self) -> bool {
        self.connection == other.connection && self.stream == other.stream
    }
}

impl Eq for P2pStreamId {}

impl Hash for P2pStreamId {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.connection.hash(state);
        self.stream.hash(state);
    }
}

impl AsRef<[u8]> for P2pStreamId {
    fn as_ref(&self) -> &[u8] {
        let ptr = addr_of!(*self) as *const u8;
        unsafe { slice::from_raw_parts(ptr, size_of::<P2pStreamId>()) }
    }
}

impl From<&[u8]> for &P2pStreamId {
    fn from(value: &[u8]) -> Self {
        let slot = value.as_ptr() as *const P2pStreamId;
        unsafe { &*slot }
    }
}

use std::io::{Error, Write};

use bytes::Bytes;
use quinn_proto::{Connection, StreamId, WriteError};

use crate::{
    NetworkCounters,
    p2p::{
        quic::{OutboundGossip, leased::Leased, peer::OutboundBuffer},
        streams::{AcquiredRpcOutbound, StreamError, StreamIo, StreamState},
    },
};

#[derive(Clone, Copy)]
pub struct StreamByteCounters {
    recv: NetworkCounters,
    sent: NetworkCounters,
}

impl StreamByteCounters {
    pub fn for_state(state: &StreamState) -> Option<Self> {
        match state {
            StreamState::Gossip { .. } => Some(Self {
                recv: NetworkCounters::P2pGossipBytesRecv,
                sent: NetworkCounters::P2pGossipBytesSent,
            }),
            StreamState::IncomingRpc { .. } | StreamState::OutgoingRpc { .. } => Some(Self {
                recv: NetworkCounters::P2pRpcBytesRecv,
                sent: NetworkCounters::P2pRpcBytesSent,
            }),
            _ => None,
        }
    }
}

pub struct StreamIoImpl<'a> {
    pub connection: &'a mut Connection,
    pub outbound: &'a mut OutboundBuffer,
    pub byte_counters: Option<StreamByteCounters>,
}

impl StreamIoImpl<'_> {
    #[inline]
    fn count_sent(&self, n: usize) {
        if let Some(c) = self.byte_counters {
            c.sent.add(n as u64);
        }
    }
}

impl<'a> StreamIo for StreamIoImpl<'a> {
    fn write_to_stream(&mut self, id: StreamId, data: &[u8]) -> Result<usize, StreamError> {
        // As `write_chunks`: a write taken in part is tried again.
        let mut written = 0;
        loop {
            match self.connection.send_stream(id).write(&data[written..]) {
                Ok(wrote) => {
                    self.count_sent(wrote);
                    written += wrote;
                    if wrote == 0 || written == data.len() {
                        return Ok(written);
                    }
                }
                Err(WriteError::Blocked) => return Ok(written),
                Err(e) => return Err(e.into()),
            }
        }
    }

    fn read_from_stream(&mut self, id: StreamId, data: &mut [u8]) -> Result<usize, StreamError> {
        let mut stream = self.connection.recv_stream(id);
        let mut chunks = stream.read(true)?;
        let mut offset = 0;
        while offset < data.len() {
            match chunks.next(data.len() - offset) {
                Ok(Some(chunk)) => {
                    let len = (data.len() - offset).min(chunk.bytes.len());
                    data[offset..offset + len].copy_from_slice(&chunk.bytes[..len]);
                    offset += len;
                }
                Ok(None) => {
                    // Stream finished. Bytes already copied were consumed
                    // from quinn's reassembly buffer — erroring here would
                    // drop them. Deliver them; EOF surfaces on the next
                    // call (offset == 0).
                    if offset == 0 {
                        let _ = chunks.finalize();
                        return Err(StreamError::StreamEOF);
                    }
                    break;
                }
                Err(quinn_proto::ReadError::Blocked) => break,
                Err(e) => {
                    let _ = chunks.finalize();
                    return Err(e.into());
                }
            }
        }
        let _ = chunks.finalize();
        if let Some(c) = self.byte_counters {
            c.recv.add(offset as u64);
        }
        Ok(offset)
    }

    fn write_chunks(&mut self, id: StreamId, chunks: &mut [Bytes]) -> Result<usize, StreamError> {
        // A write the transport takes part of is tried again: only a write it
        // refuses puts the stream among those it wakes when it has room.
        let mut written = 0;
        loop {
            match self.connection.send_stream(id).write_chunks(chunks) {
                Ok(wrote) => {
                    self.count_sent(wrote.bytes);
                    written += wrote.bytes;
                    if wrote.bytes == 0 || chunks.iter().all(|chunk| chunk.is_empty()) {
                        return Ok(written);
                    }
                }
                Err(WriteError::Blocked) => return Ok(written),
                Err(e) => return Err(e.into()),
            }
        }
    }

    fn close_write(&mut self, id: StreamId) -> Result<(), StreamError> {
        // Finish errors Stopped and Closed are no-ops.
        let _ = self.connection.send_stream(id).finish();
        Ok(())
    }

    fn rpc_next(&mut self) -> Option<AcquiredRpcOutbound> {
        match self.outbound {
            OutboundBuffer::Rpc(out_buffer) => out_buffer.pop(),
            _ => None,
        }
    }

    fn gossip_next(&mut self) -> Option<OutboundGossip> {
        match self.outbound {
            OutboundBuffer::Gossip(out_buffer) => out_buffer.pop(),
            _ => None,
        }
    }

    fn cluster_next(&mut self) -> Option<Leased<silver_common::TRead>> {
        match self.outbound {
            OutboundBuffer::Cluster(out_buffer) => out_buffer.pop(),
            _ => None,
        }
    }

    fn remote_addr(&self) -> std::net::SocketAddr {
        self.connection.remote_address()
    }
}

pub struct StreamWriter<'a, S: StreamIo>(pub StreamId, pub &'a mut S);

impl<'a, S: StreamIo> Write for StreamWriter<'a, S> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.1.write_to_stream(self.0, buf).map_err(Error::other)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

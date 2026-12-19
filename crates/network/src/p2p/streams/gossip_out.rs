use std::slice;

use bytes::Bytes;
use silver_common::{
    GOSSIP_EXTENSIONS_ANNOUNCEMENT_FRAME, GOSSIP_PARTIAL_EXTENSIONS_ANNOUNCEMENT_FRAME,
    GossipTraffic, GossipTrafficBytes, MAX_GOSSIP_FRAME_SIZE, P2pStreamId,
};

use crate::{
    NetEvent,
    p2p::{
        quic::{OutboundGossip, SegmentedWriter},
        streams::{StreamError, StreamIo},
    },
};

/// Write-side state for gossipsub: idle → length-prefixed body.
#[derive(Debug)]
// Boxing `SegmentedWriter` would allocate per frame on the send path.
#[allow(clippy::large_enum_variant)]
pub(crate) enum GossipWriteState {
    /// Initial state on a meshsub 1.3 stream: the extensions
    /// announcement must be the first RPC and is never repeated;
    /// stream recreation restarts from here.
    Announcing {
        written: usize,
        partial_columns: bool,
    },
    Idle,
    /// Writing length-prefixed frame.
    Writing {
        chunk: Bytes,
        traffic: GossipTraffic,
        seq: u64,
    },
    WritingSegments(SegmentedWriter, GossipTraffic),
}

enum Spin {
    Ok(GossipWriteState),
    Next(GossipWriteState),
}

impl GossipWriteState {
    pub fn spin<S: StreamIo>(
        mut self,
        io: &mut S,
        p2p_id: &P2pStreamId,
        emit: &mut impl FnMut(NetEvent),
    ) -> Result<Self, StreamError> {
        loop {
            match self.spin_inner(io, p2p_id, emit)? {
                Spin::Ok(gossip_write_state) => return Ok(gossip_write_state),
                Spin::Next(gossip_write_state) => {
                    self = gossip_write_state;
                }
            }
        }
    }
    fn spin_inner<S: StreamIo>(
        self,
        io: &mut S,
        p2p_id: &P2pStreamId,
        emit: &mut impl FnMut(NetEvent),
    ) -> Result<Spin, StreamError> {
        match self {
            Self::Announcing { mut written, partial_columns } => {
                let announcement: &[u8] = if partial_columns {
                    GOSSIP_PARTIAL_EXTENSIONS_ANNOUNCEMENT_FRAME
                } else {
                    GOSSIP_EXTENSIONS_ANNOUNCEMENT_FRAME
                };
                let n = io.write_to_stream(p2p_id.stream_id(), &announcement[written..])?;
                GossipTrafficBytes::Sent.add(GossipTraffic::CONTROL, n);
                written += n;
                if written == announcement.len() {
                    Ok(Spin::Next(Self::Idle))
                } else {
                    Ok(Spin::Ok(Self::Announcing { written, partial_columns }))
                }
            }
            Self::Idle => match io.gossip_next() {
                Some(message) => {
                    let len = message.wire_len();
                    if len > MAX_GOSSIP_FRAME_SIZE {
                        return Err(StreamError::GossipFrameTooLarge);
                    }
                    Ok(Spin::Next(match message {
                        OutboundGossip::Contiguous(claim, seq, traffic) => {
                            Self::Writing { seq, traffic, chunk: Bytes::from_owner(claim) }
                        }
                        OutboundGossip::Segmented(frame, traffic) => {
                            Self::WritingSegments(frame.into_writer(), traffic)
                        }
                    }))
                }
                None => Ok(Spin::Ok(Self::Idle)),
            },
            Self::Writing { mut chunk, traffic, seq } => {
                let n = io.write_chunks(p2p_id.stream_id(), slice::from_mut(&mut chunk))?;
                GossipTrafficBytes::Sent.add(traffic, n);
                if chunk.is_empty() {
                    if traffic == GossipTraffic::IWANT {
                        emit(NetEvent::IWantWritten { p2p_peer: p2p_id.peer(), seq });
                    }
                    return Ok(Spin::Next(Self::Idle));
                }
                Ok(Spin::Ok(Self::Writing { chunk, traffic, seq }))
            }
            Self::WritingSegments(mut frame, traffic) => {
                let chunk = frame.chunk().ok_or(StreamError::InvalidGossipFrame)?;
                let n = io.write_chunks(p2p_id.stream_id(), slice::from_mut(chunk))?;
                GossipTrafficBytes::Sent.add(traffic, n);
                let chunk_complete = chunk.is_empty();
                if frame.written(n) {
                    frame.complete();
                    Ok(Spin::Next(Self::Idle))
                } else if chunk_complete {
                    Ok(Spin::Next(Self::WritingSegments(frame, traffic)))
                } else {
                    Ok(Spin::Ok(Self::WritingSegments(frame, traffic)))
                }
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::{array, net::SocketAddr, time::Instant};

    use quinn_proto::StreamId;
    use silver_common::{PeerConnectionId, StreamProtocol, TRead};
    use silver_relay_pool::{Claim, RelayPool};

    use super::*;
    use crate::p2p::{
        quic::{Leased, OutboundLeaseWheel},
        streams::AcquiredRpcOutbound,
    };

    /// Write-only io: hands out one queued gossip message, then accepts at
    /// most `budget` bytes per write call (0 = peer granting no credit).
    pub(crate) struct MockIo {
        pub(crate) pending: Option<OutboundGossip>,
        pub(crate) budget: usize,
        pub(crate) retained: Vec<Bytes>,
        pub(crate) written: Vec<u8>,
        pub(crate) fail: bool,
    }

    impl MockIo {
        pub(crate) fn new(message: OutboundGossip, budget: usize) -> Self {
            Self {
                pending: Some(message),
                budget,
                retained: Vec::with_capacity(256),
                written: Vec::with_capacity(4096),
                fail: false,
            }
        }
    }

    impl StreamIo for MockIo {
        fn cluster_next(&mut self) -> Option<Leased<TRead>> {
            None
        }

        fn write_to_stream(&mut self, _: StreamId, data: &[u8]) -> Result<usize, StreamError> {
            let n = self.budget.min(data.len());
            self.written.extend_from_slice(&data[..n]);
            Ok(n)
        }
        fn write_chunks(
            &mut self,
            _: StreamId,
            chunks: &mut [Bytes],
        ) -> Result<usize, StreamError> {
            if self.fail {
                return Err(StreamError::StreamClosed);
            }
            let mut remaining = self.budget;
            for chunk in chunks {
                let n = remaining.min(chunk.len());
                if n != 0 {
                    let accepted = chunk.split_to(n);
                    self.written.extend_from_slice(&accepted);
                    self.retained.push(accepted);
                    remaining -= n;
                }
            }
            Ok(self.budget - remaining)
        }
        fn read_from_stream(&mut self, _: StreamId, _: &mut [u8]) -> Result<usize, StreamError> {
            unreachable!()
        }
        fn close_write(&mut self, _: StreamId) -> Result<(), StreamError> {
            Ok(())
        }
        fn rpc_next(&mut self) -> Option<AcquiredRpcOutbound> {
            None
        }
        fn gossip_next(&mut self) -> Option<OutboundGossip> {
            self.pending.take()
        }
        fn remote_addr(&self) -> SocketAddr {
            "127.0.0.1:0".parse().unwrap()
        }
    }

    /// Only the delivery owner survives. Neither retirement nor pool teardown
    /// may invalidate an in-flight send.
    pub(crate) fn claim(payload: &[u8]) -> Claim {
        let mut pool = RelayPool::new(1024, 1);
        let ticket = pool.write_with(payload.len(), |buf| buf.copy_from_slice(payload)).unwrap();
        let _retained = pool.approve(ticket).unwrap();
        pool.deliveries().claim_owner(ticket).unwrap()
    }

    #[test]
    fn blocked_write_keeps_enqueue_lease() {
        let p2p_id =
            P2pStreamId::new(PeerConnectionId::new(0, 0), 4, StreamProtocol::GossipSub, false);
        let msg = claim(&[0xaa; 100]);
        let now = Instant::now();
        let wheel = Box::new(OutboundLeaseWheel::new(now));
        let mut io = MockIo::new(
            OutboundGossip::Contiguous(wheel.leased(msg, now), 0, GossipTraffic::CONTROL),
            0,
        );

        let state = GossipWriteState::Idle
            .spin(&mut io, &p2p_id, &mut |_| unreachable!())
            .expect("blocked write parks");
        assert!(matches!(state, GossipWriteState::Writing { ref chunk, .. } if chunk.len() == 100));
        assert_eq!(wheel.active_count(), 1);
        drop(state);
        assert_eq!(wheel.active_count(), 0);
    }

    #[test]
    fn iwant_reports_its_sequence_only_after_the_last_byte() {
        let id = P2pStreamId::new(PeerConnectionId::new(1, 3), 4, StreamProtocol::GossipSub, false);
        let msg = claim(&[0xaa; 100]);
        // Send IDs are independent of per-pool ticket serials.
        let seq = 12345;
        let now = Instant::now();
        let wheel = Box::new(OutboundLeaseWheel::new(now));
        let mut io = MockIo::new(
            OutboundGossip::Contiguous(wheel.leased(msg, now), seq, GossipTraffic::IWANT),
            99,
        );
        let state =
            GossipWriteState::Idle.spin(&mut io, &id, &mut |_| panic!("partial write")).unwrap();
        let mut sent = Vec::new();
        let state = state.spin(&mut io, &id, &mut |event| sent.push(event)).unwrap();
        assert!(matches!(state, GossipWriteState::Idle));
        assert!(matches!(sent.as_slice(), [NetEvent::IWantWritten { p2p_peer, seq: written }]
            if *p2p_peer == id.peer() && *written == seq));
    }

    #[test]
    fn completed_write_keeps_lease_until_quinn_owner_drops() {
        let p2p_id =
            P2pStreamId::new(PeerConnectionId::new(0, 0), 4, StreamProtocol::GossipSub, false);
        let msg = claim(&[0xaa; 100]);
        let now = Instant::now();
        let wheel = Box::new(OutboundLeaseWheel::new(now));
        let mut io = MockIo::new(
            OutboundGossip::Contiguous(wheel.leased(msg, now), 0, GossipTraffic::CONTROL),
            usize::MAX,
        );

        let state = GossipWriteState::Idle
            .spin(&mut io, &p2p_id, &mut |_| unreachable!())
            .expect("write completes");
        assert!(matches!(state, GossipWriteState::Idle));
        assert_eq!(wheel.active_count(), 1, "Quinn child must outlive the queue/write root");

        io.retained.clear();
        assert_eq!(wheel.active_count(), 0);
    }

    /// The extensions announcement precedes any queued message and
    /// survives blocked partial writes.
    #[test]
    fn announcing_writes_extensions_frame_before_gossip() {
        let msg = claim(&[0xaa; 100]);
        let now = Instant::now();
        let wheel = Box::new(OutboundLeaseWheel::new(now));
        let mut io = MockIo::new(
            OutboundGossip::Contiguous(wheel.leased(msg, now), 0, GossipTraffic::CONTROL),
            2,
        );
        let p2p_id =
            P2pStreamId::new(PeerConnectionId::new(0, 0), 4, StreamProtocol::GossipSub, false);

        let mut state = GossipWriteState::Announcing { written: 0, partial_columns: false };
        for _ in 0..64 {
            state = state.spin(&mut io, &p2p_id, &mut |_| unreachable!()).unwrap();
        }
        assert!(matches!(state, GossipWriteState::Idle));
        let frame = GOSSIP_EXTENSIONS_ANNOUNCEMENT_FRAME;
        assert_eq!(&io.written[..frame.len()], frame);
        assert!(io.written.len() > frame.len(), "queued gossip follows the announcement");
    }

    #[test]
    fn pooled_partial_write_resumes_at_offset_and_pins_bytes_until_last_ack_owner_drops() {
        const CAPACITY: usize = 1 << 18;
        const CHURN_BYTES: usize = 8 * 1024;

        let mut pool = RelayPool::new(CAPACITY, 64);
        let payload: [u8; 513] = array::from_fn(|i| i as u8);
        let ticket = pool.write_with(payload.len(), |buf| buf.copy_from_slice(&payload)).unwrap();
        let retained = pool.approve(ticket).unwrap();
        let message = pool.deliveries().claim_owner(ticket).unwrap();
        let payload_ptr = message.as_ref().as_ptr();
        drop(retained);
        assert!(pool.deliveries().claim(ticket).is_none());
        let now = Instant::now();
        let wheel = Box::new(OutboundLeaseWheel::new(now));
        let mut io = MockIo::new(
            OutboundGossip::Contiguous(wheel.leased(message, now), 0, GossipTraffic::CONTROL),
            17,
        );
        let p2p_id =
            P2pStreamId::new(PeerConnectionId::new(0, 0), 4, StreamProtocol::GossipSub, false);
        let mut state =
            GossipWriteState::Idle.spin(&mut io, &p2p_id, &mut |_| unreachable!()).unwrap();
        assert!(
            matches!(state, GossipWriteState::Writing { ref chunk, .. } if chunk.len() == payload.len() - 17)
        );
        assert_eq!(&io.written[..], &payload[..17]);
        assert_eq!(io.retained[0].as_ptr(), payload_ptr);
        assert_eq!(wheel.active_count(), 1);

        io.budget = 0;
        state = state.spin(&mut io, &p2p_id, &mut |_| unreachable!()).unwrap();
        assert!(
            matches!(state, GossipWriteState::Writing { ref chunk, .. } if chunk.len() == payload.len() - 17)
        );
        assert_eq!(io.written.len(), 17);
        assert_eq!(io.retained.len(), 1);
        assert_eq!(wheel.active_count(), 1);

        // Reuse unrelated space for several laps while the send is blocked.
        for _ in 0..4 * CAPACITY / CHURN_BYTES {
            let other = pool.write_with(CHURN_BYTES, |buf| buf.fill(0xee)).unwrap();
            drop(pool.approve(other).unwrap());
        }
        // Fill all remaining bytes so a premature release becomes observable.
        while pool.largest_free() > 0 {
            let len = CHURN_BYTES.min(pool.largest_free());
            pool.write_with(len, |buf| buf.fill(0xee)).unwrap();
        }
        assert_eq!(pool.used(), CAPACITY);

        io.budget = 31;
        for _ in 0..payload.len().div_ceil(io.budget) {
            state = state.spin(&mut io, &p2p_id, &mut |_| unreachable!()).unwrap();
            if matches!(state, GossipWriteState::Idle) {
                break;
            }
        }
        assert!(matches!(state, GossipWriteState::Idle));
        assert_eq!(&io.written[..], &payload);
        let mut offset = 0;
        for chunk in &io.retained {
            assert_eq!(chunk.as_ref(), &payload[offset..offset + chunk.len()]);
            assert_eq!(chunk.as_ptr(), payload_ptr.wrapping_add(offset));
            offset += chunk.len();
        }
        assert_eq!(offset, payload.len());
        assert_eq!(wheel.active_count(), 1);

        let ack_held = io.retained[0].slice(3..);
        let clone = ack_held.clone();
        io.retained.clear();
        assert_eq!(wheel.active_count(), 1);
        assert!(pool.reserve(payload.len()).is_err());
        drop(ack_held);
        assert_eq!(clone.as_ref(), &payload[3..17]);
        assert_eq!(wheel.active_count(), 1);
        assert!(pool.reserve(payload.len()).is_err());
        drop(clone);
        assert_eq!(wheel.active_count(), 0);
        let replacement = pool.reserve(payload.len()).unwrap();
        assert_eq!(replacement.as_ref().as_ptr(), payload_ptr);
    }
}

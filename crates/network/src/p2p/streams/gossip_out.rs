use std::slice;

use bytes::Bytes;
use silver_common::{
    GOSSIP_EXTENSIONS_ANNOUNCEMENT_FRAME, GOSSIP_PARTIAL_EXTENSIONS_ANNOUNCEMENT_FRAME,
    GossipTraffic, GossipTrafficBytes, MAX_GOSSIP_FRAME_SIZE, P2pStreamId,
};

use crate::{
    NetEvent, NetworkCounters,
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
                    let len = match &message {
                        OutboundGossip::Contiguous(message, _) => message.len()?,
                        OutboundGossip::Segmented(frame, _) => frame.wire_len(),
                    };
                    if len > MAX_GOSSIP_FRAME_SIZE {
                        return Err(StreamError::GossipFrameTooLarge);
                    }
                    Ok(Spin::Next(match message {
                        OutboundGossip::Contiguous(message, traffic) => {
                            let seq = message.seq();
                            let Some(r_offset) = message.into_offset(0) else {
                                silver_log::error!(?p2p_id, "stale tcache read @ {seq}, skipping");
                                NetworkCounters::GossipMsgSkipped.inc();
                                return Ok(Spin::Next(Self::Idle));
                            };
                            Self::Writing { chunk: Bytes::from_owner(r_offset), traffic, seq }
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
mod tests {
    use std::{array, io::Write as _, net::SocketAddr, time::Instant};

    use quinn_proto::StreamId;
    use silver_common::{
        PeerConnectionId, StreamProtocol, TCache, TCacheId, TCacheProducer, TProducer, TRead,
        TReadMode, test_util::TestReader,
    };

    use super::*;
    use crate::p2p::{
        quic::{Leased, OutboundLeaseWheel},
        streams::AcquiredRpcOutbound,
    };

    /// Write-only io: hands out one queued gossip message, then accepts at
    /// most `budget` bytes per write call (0 = peer granting no credit).
    struct MockIo {
        pending: Option<OutboundGossip>,
        retained: Vec<Bytes>,
        written: Vec<u8>,
        budget: usize,
    }

    impl StreamIo for MockIo {
        fn write_to_stream(&mut self, _id: StreamId, data: &[u8]) -> Result<usize, StreamError> {
            let n = data.len().min(self.budget);
            self.written.extend_from_slice(&data[..n]);
            Ok(n)
        }

        fn write_chunks(
            &mut self,
            _id: StreamId,
            chunks: &mut [Bytes],
        ) -> Result<usize, StreamError> {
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

        fn read_from_stream(&mut self, _id: StreamId, _b: &mut [u8]) -> Result<usize, StreamError> {
            unreachable!("write-only test io")
        }

        fn close_write(&mut self, _id: StreamId) -> Result<(), StreamError> {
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

        fn cluster_next(&mut self) -> Option<Leased<TRead>> {
            None
        }
    }

    /// The read holds a raw pointer to its consumer, and the consumer one to
    /// the producer's cache: box the consumer so its address survives the
    /// return, and order the tuple so the consumer drops before the producer.
    fn queued_msg(name: &'static str) -> (Box<TestReader>, TProducer, TRead) {
        let mut producer = TCache::producer(TCacheId::ControlGossip, 1 << 16);
        let mut consumer = Box::new(
            TestReader::single(producer.cache_ref(), name, TReadMode::SlidingManualFree).unwrap(),
        );
        let mut reservation = producer.reserve(100, true).unwrap();
        reservation.write_all(&[0xaa; 100]).unwrap();
        reservation.flush().unwrap();
        let read = consumer.acquire(reservation.read());
        (consumer, producer, read)
    }

    #[test]
    fn blocked_write_keeps_enqueue_lease() {
        let p2p_id =
            P2pStreamId::new(PeerConnectionId::new(0, 0), 4, StreamProtocol::GossipSub, false);
        let (_consumer, _producer, msg) = queued_msg("test_gossip_wstall");
        let now = Instant::now();
        let wheel = Box::new(OutboundLeaseWheel::new(now));
        let mut io = MockIo {
            pending: Some(OutboundGossip::Contiguous(
                wheel.leased(msg, now),
                GossipTraffic::CONTROL,
            )),
            retained: vec![],
            written: vec![],
            budget: 0,
        };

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
        let (_consumer, _producer, msg) = queued_msg("test_iwant_written");
        let seq = msg.seq();
        let now = Instant::now();
        let wheel = Box::new(OutboundLeaseWheel::new(now));
        let mut io = MockIo {
            pending: Some(OutboundGossip::Contiguous(wheel.leased(msg, now), GossipTraffic::IWANT)),
            retained: vec![],
            written: vec![],
            budget: 99,
        };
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
        let (_consumer, _producer, msg) = queued_msg("test_gossip_wprogress");
        let now = Instant::now();
        let wheel = Box::new(OutboundLeaseWheel::new(now));
        let mut io = MockIo {
            pending: Some(OutboundGossip::Contiguous(
                wheel.leased(msg, now),
                GossipTraffic::CONTROL,
            )),
            retained: vec![],
            written: vec![],
            budget: usize::MAX,
        };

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
        let (_consumer, _producer, msg) = queued_msg("test_gossip_announce");
        let now = Instant::now();
        let wheel = Box::new(OutboundLeaseWheel::new(now));
        let mut io = MockIo {
            pending: Some(OutboundGossip::Contiguous(
                wheel.leased(msg, now),
                GossipTraffic::CONTROL,
            )),
            retained: vec![],
            written: vec![],
            budget: 2,
        };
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
    fn strict_partial_write_resumes_at_offset_and_pins_bytes_until_last_ack_owner_drops() {
        const CAPACITY: usize = 1 << 18;
        const CHURN_BYTES: usize = 8 * 1024;

        let mut producer = TCache::producer(TCacheId::NetworkIngress, CAPACITY);
        let mut consumer =
            Box::new(TestReader::single(producer.cache_ref(), "", TReadMode::Strict).unwrap());
        let payload: [u8; 513] = array::from_fn(|i| i as u8);
        let mut reservation = producer.reserve(payload.len(), true).unwrap();
        reservation.write_all(&payload).unwrap();
        let read = reservation.read();
        let message = consumer.acquire_strict(read).unwrap();
        let payload_ptr = message.buffer().unwrap().0.as_ptr();
        let now = Instant::now();
        let wheel = Box::new(OutboundLeaseWheel::new(now));
        let mut io = MockIo {
            pending: Some(OutboundGossip::Contiguous(
                wheel.leased(message, now),
                GossipTraffic::CONTROL,
            )),
            retained: vec![],
            written: vec![],
            budget: 17,
        };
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

        let mut produced = 0;
        loop {
            producer.loop_start();
            let Some(mut reservation) = producer.reserve(CHURN_BYTES, true) else { break };
            reservation.buffer().unwrap().fill(0xee);
            reservation.increment_offset(CHURN_BYTES);
            drop(consumer.acquire_strict(reservation.read()).unwrap());
            produced += 1;
            assert!(produced <= CAPACITY / CHURN_BYTES, "overwrote a pinned send");
        }
        assert!(produced > 0);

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
        assert!(producer.reserve(CHURN_BYTES, true).is_none());
        drop(ack_held);
        assert_eq!(clone.as_ref(), &payload[3..17]);
        assert_eq!(wheel.active_count(), 1);
        assert!(producer.reserve(CHURN_BYTES, true).is_none());
        drop(clone);
        assert_eq!(wheel.active_count(), 0);
        consumer.free();
        assert!(producer.reserve(CHURN_BYTES, true).is_some());
    }
}

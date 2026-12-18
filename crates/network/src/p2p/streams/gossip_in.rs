use std::{
    io::Write,
    time::{Duration, Instant},
};

use silver_common::{
    MAX_GOSSIP_FRAME_SIZE, P2pStreamId, TCacheProducer, TProducer, TReservation, decode_varint,
};

use crate::{
    NetEvent, NetworkCounters,
    p2p::{
        inbound_rate_limits::InboundRateLimits,
        streams::{StreamError, StreamIo},
    },
};

/// A body holds its ingress reservation until complete, and the ring cannot
/// reuse space past it. After the grace, its bytes must keep up with the
/// minimum rate: 128 KiB/s. The 3 s grace lets a multi-RTT slow-start flight
/// on a high-latency link land its first bursts before the rate floor binds.
pub(crate) const GOSSIP_BODY_GRACE: Duration = Duration::from_secs(3);
pub(crate) const GOSSIP_BODY_MIN_BYTES_PER_SECOND: u64 = 128 * 1024;
/// A body asked to give up its reservation keeps it this long if it is
/// expected to complete by then.
pub(crate) const GOSSIP_EVICTION_STAY: Duration = Duration::from_millis(100);
const DISCARD_SCRATCH_LEN: usize = 8 * 1024;
/// Frames are emitted back to back while bytes are buffered; yield so one
/// peer cannot hold the tile.
const MAX_FRAMES_PER_SPIN: usize = 64;

/// Frames are stored behind their `P2pStreamId`.
pub(crate) const MAX_GOSSIP_RESERVATION_LEN: usize =
    MAX_GOSSIP_FRAME_SIZE + size_of::<P2pStreamId>();

/// Read-side state for gossipsub: varint length prefix then body.
#[derive(Debug)]
pub(crate) enum GossipReadState {
    /// Reading varint length prefix. The read is chunked, so `buf` may hold
    /// bytes past the varint — body bytes, and for frames shorter than the
    /// buffer even the next frame's start.
    ReadingLength {
        buf: [u8; 10],
        read: usize,
    },
    /// Have read length but buffer needs to be allocated.
    AllocBody {
        length: usize,
        buf: [u8; 10],
        buf_start: usize,
        buf_end: usize,
        fail_count: usize,
    },
    ReadingBody {
        reservation: TReservation,
        progress: BodyProgress,
    },
    /// Reading past the rest of a body whose reservation was evicted.
    Discard {
        progress: BodyProgress,
    },
    /// Frame budget for this spin spent with input possibly still buffered
    /// in quinn, where no event re-drives it.
    Yielded {
        buf: [u8; 10],
        read: usize,
    },
    /// It is possible for the incoming half of the stream to be closed and
    /// stream still valid for an outbound gossip stream.
    Closed,
}

impl Default for GossipReadState {
    fn default() -> Self {
        Self::ReadingLength { buf: [0u8; 10], read: 0 }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct BodyProgress {
    started: Instant,
    length: usize,
    remaining: usize,
    evict_at: Option<Instant>,
}

impl BodyProgress {
    pub(crate) fn new(started: Instant, length: usize, remaining: usize) -> Self {
        debug_assert!(remaining <= length);
        Self { started, length, remaining, evict_at: None }
    }

    /// Decided at the first request: the average rate so far is a peer's to
    /// shape, so it buys one stay and no more.
    fn evict_due(&mut self, now: Instant) -> bool {
        let evict_at = match self.evict_at {
            Some(evict_at) => evict_at,
            None if self.completes_within_stay(now) => now + GOSSIP_EVICTION_STAY,
            None => now,
        };
        self.evict_at = Some(evict_at);
        now >= evict_at
    }

    fn completes_within_stay(&self, now: Instant) -> bool {
        let received = (self.length - self.remaining) as u128;
        let elapsed = now.saturating_duration_since(self.started).as_nanos();
        received > 0 &&
            elapsed * self.remaining as u128 <= GOSSIP_EVICTION_STAY.as_nanos() * received
    }

    /// When the bytes received fall behind the minimum rate. At most
    /// `GOSSIP_BODY_GRACE + length / rate` after the start.
    pub(crate) fn deadline(&self) -> Instant {
        let received = (self.length - self.remaining) as u64;
        let nanos = received.saturating_mul(1_000_000_000) / GOSSIP_BODY_MIN_BYTES_PER_SECOND;
        self.started + GOSSIP_BODY_GRACE + Duration::from_nanos(nanos)
    }
}

enum Spin {
    Ok(GossipReadState),
    Next(GossipReadState),
    /// A frame was consumed; `buf[..read]` holds bytes past it.
    Frame {
        buf: [u8; 10],
        read: usize,
    },
}

impl GossipReadState {
    /// `evict`: the seq of an ingress reservation to give up, set by a stream
    /// that found the ring full and taken by the stream that holds it.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn spin<S: StreamIo, F>(
        mut self,
        io: &mut S,
        tcache: &mut TProducer,
        evict: &mut Option<u64>,
        p2p_id: &P2pStreamId,
        now: Instant,
        limits: &mut InboundRateLimits,
        emit: &mut F,
    ) -> Result<Self, StreamError>
    where
        F: FnMut(NetEvent),
    {
        let mut frames = 0;
        loop {
            match self.spin_inner(io, tcache, evict, p2p_id, now, limits, emit)? {
                Spin::Ok(gossip_read_state) => {
                    if let Some(deadline) = gossip_read_state.deadline() &&
                        now >= deadline
                    {
                        silver_log::warn!(?p2p_id, "gossip body behind its minimum rate");
                        return Err(StreamError::GossipBodySlow);
                    }
                    return Ok(gossip_read_state);
                }
                Spin::Next(gossip_read_state) => {
                    self = gossip_read_state;
                }
                Spin::Frame { buf, read } => {
                    frames += 1;
                    if frames == MAX_FRAMES_PER_SPIN {
                        return Ok(Self::Yielded { buf, read });
                    }
                    self = Self::ReadingLength { buf, read };
                }
            }
        }
    }

    /// When the body being read falls behind the minimum rate.
    pub(crate) fn deadline(&self) -> Option<Instant> {
        match self {
            Self::ReadingBody { progress, .. } | Self::Discard { progress } => {
                Some(progress.deadline())
            }
            _ => None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn spin_inner<S: StreamIo, F>(
        self,
        io: &mut S,
        tcache: &mut TProducer,
        evict: &mut Option<u64>,
        p2p_id: &P2pStreamId,
        now: Instant,
        limits: &mut InboundRateLimits,
        emit: &mut F,
    ) -> Result<Spin, StreamError>
    where
        F: FnMut(NetEvent),
    {
        match self {
            GossipReadState::ReadingLength { mut buf, mut read } => {
                // Parse buffered excess from the previous frame before asking
                // QUIC for more: a complete buffered frame must survive FIN.
                if !varint_complete(&buf[..read]) {
                    match io.read_from_stream(p2p_id.stream_id(), &mut buf[read..]) {
                        Ok(len) => read += len,
                        Err(StreamError::StreamEOF) if read == 0 => {
                            return Ok(Spin::Ok(Self::Closed));
                        }
                        Err(e) => return Err(e),
                    }
                }

                if varint_complete(&buf[..read]) {
                    let (length, offset) = decode_varint(&buf[..read], 0)?;
                    let length = checked_frame_length(length)?;
                    let frame_bytes = offset + length;
                    if !limits.admit_gossip(frame_bytes, now) {
                        return Err(StreamError::GossipRateLimited {
                            frame_bytes,
                            bytes_per_second: limits.gossip_bytes_per_second(),
                        });
                    }
                    if length == 0 {
                        NetworkCounters::GossipEmptyFrameDropped.inc();
                        let mut next = [0u8; 10];
                        next[..read - offset].copy_from_slice(&buf[offset..read]);
                        return Ok(Spin::Frame { buf: next, read: read - offset });
                    }
                    return Ok(Spin::Next(Self::AllocBody {
                        length,
                        buf,
                        buf_start: offset,
                        buf_end: read,
                        fail_count: 0,
                    }));
                }

                if read == buf.len() {
                    return Err(StreamError::InvalidGossipFrame);
                }

                Ok(Spin::Ok(Self::ReadingLength { buf, read }))
            }
            GossipReadState::AllocBody { length, buf, buf_start, buf_end, fail_count } => {
                let reservation_len = length
                    .checked_add(size_of::<P2pStreamId>())
                    .ok_or(StreamError::GossipFrameTooLarge)?;
                if let Some(mut reservation) = tcache.reserve(reservation_len, true) {
                    // write stream_id as header
                    let _ = reservation.write(p2p_id.as_ref())?;

                    // The length read may have pulled bytes past this frame's
                    // body; the excess belongs to the next frame.
                    let take = (buf_end - buf_start).min(length);
                    let mut remaining = length;
                    if take > 0 {
                        remaining -= reservation.write(&buf[buf_start..buf_start + take])?;
                    }
                    if remaining == 0 {
                        assert!(reservation.is_committed());
                        silver_log::trace!(?p2p_id, length, "tiny gossip frame");
                        emit(NetEvent::Gossip { stream: *p2p_id, msg: reservation.read() });
                        let excess = buf_end - buf_start - take;
                        let mut next = [0u8; 10];
                        next[..excess].copy_from_slice(&buf[buf_start + take..buf_end]);
                        return Ok(Spin::Frame { buf: next, read: excess });
                    }
                    let progress = BodyProgress::new(now, length, remaining);
                    return Ok(Spin::Next(Self::ReadingBody { reservation, progress }));
                }
                if fail_count == 0 {
                    emit(NetEvent::GossipUnobserved { p2p_peer: p2p_id.peer() });
                    silver_log::warn!(reservation_len, "failed to allocate incoming gossip");
                }
                // An incomplete body may be what keeps the ring full.
                if evict.is_none() {
                    *evict = tcache.blocking_reservation();
                }
                Ok(Spin::Ok(Self::AllocBody {
                    length,
                    buf,
                    buf_start,
                    buf_end,
                    fail_count: fail_count + 1,
                }))
            }
            GossipReadState::ReadingBody { mut reservation, mut progress } => {
                let evict_asked = *evict == Some(reservation.seq());
                if evict_asked {
                    *evict = None;
                }
                let remaining = progress.remaining;
                let n = io
                    .read_from_stream(p2p_id.stream_id(), reservation.remaining_buffer()?)
                    .inspect_err(|e| {
                        silver_log::error!(?e, ?p2p_id, remaining, "reservation write failed");
                    })?;
                reservation.increment_offset(n);
                progress.remaining -= n;
                if progress.remaining == 0 {
                    assert!(reservation.is_committed());
                    emit(NetEvent::Gossip { stream: *p2p_id, msg: reservation.read() });
                    return Ok(Spin::Frame { buf: [0u8; 10], read: 0 });
                }
                if evict_asked && progress.evict_due(now) {
                    emit(NetEvent::GossipUnobserved { p2p_peer: p2p_id.peer() });
                    NetworkCounters::GossipBodyEvicted.inc();
                    silver_log::debug!(
                        ?p2p_id,
                        remaining = progress.remaining,
                        "gossip body evicted"
                    );
                    drop(reservation);
                    return Ok(Spin::Next(Self::Discard { progress }));
                }
                Ok(Spin::Ok(Self::ReadingBody { reservation, progress }))
            }
            GossipReadState::Discard { mut progress } => {
                let mut scratch = [0u8; DISCARD_SCRATCH_LEN];
                let take = progress.remaining.min(DISCARD_SCRATCH_LEN);
                let n = io.read_from_stream(p2p_id.stream_id(), &mut scratch[..take])?;
                progress.remaining -= n;
                if progress.remaining == 0 {
                    return Ok(Spin::Frame { buf: [0u8; 10], read: 0 });
                }
                if n == 0 {
                    return Ok(Spin::Ok(Self::Discard { progress }));
                }
                Ok(Spin::Next(Self::Discard { progress }))
            }
            GossipReadState::Yielded { buf, read } => {
                Ok(Spin::Next(Self::ReadingLength { buf, read }))
            }
            GossipReadState::Closed => Ok(Spin::Ok(Self::Closed)),
        }
    }
}

fn varint_complete(buf: &[u8]) -> bool {
    buf.iter().any(|byte| byte & 0x80 == 0)
}

fn checked_frame_length(length: u64) -> Result<usize, StreamError> {
    if length > MAX_GOSSIP_FRAME_SIZE as u64 {
        return Err(StreamError::GossipFrameTooLarge);
    }
    usize::try_from(length).map_err(|_| StreamError::GossipFrameTooLarge)
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use quinn_proto::StreamId;
    use silver_common::{
        PeerConnectionId, StreamProtocol, TCache, TCacheId, TRead, TReadMode, test_util::TestReader,
    };

    use super::*;
    use crate::p2p::{
        inbound_rate_limits::{InboundLimits, MIN_GOSSIP_FRAME_CHARGE},
        streams::AcquiredRpcOutbound,
    };

    struct MockIo {
        data: Vec<u8>,
        pos: usize,
        /// Signal FIN (StreamEOF) once `data` is exhausted.
        eof: bool,
    }

    impl StreamIo for MockIo {
        fn write_to_stream(&mut self, _id: StreamId, _data: &[u8]) -> Result<usize, StreamError> {
            unreachable!("read-only test io")
        }

        fn read_from_stream(
            &mut self,
            _id: StreamId,
            buf: &mut [u8],
        ) -> Result<usize, StreamError> {
            let n = (self.data.len() - self.pos).min(buf.len());
            if n == 0 && self.eof {
                return Err(StreamError::StreamEOF);
            }
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }

        fn close_write(&mut self, _id: StreamId) -> Result<(), StreamError> {
            Ok(())
        }

        fn rpc_next(&mut self) -> Option<AcquiredRpcOutbound> {
            None
        }

        fn gossip_next(&mut self) -> Option<crate::p2p::quic::OutboundGossip> {
            None
        }

        fn remote_addr(&self) -> SocketAddr {
            "127.0.0.1:0".parse().unwrap()
        }

        fn cluster_next(&mut self) -> Option<crate::p2p::quic::Leased<TRead>> {
            None
        }
    }

    /// A frame shorter than the 10-byte length read, pipelined hard against
    /// the next frame: the length read grabs the whole frame plus the next
    /// frame's start. Regression: the remainder write overflowed the
    /// reservation (live: `FileTooLarge` teardown right after a meshsub
    /// 1.3.0→1.2.0 renegotiation, whose peers pipeline a 6-byte first frame).
    #[test]
    fn pipelined_small_frame_crosses_length_read() {
        let mut wire = vec![6u8];
        wire.extend_from_slice(b"aaaaaa");
        wire.push(12);
        wire.extend_from_slice(b"bbbbbbbbbbbb");

        let mut limits = InboundRateLimits::new(InboundLimits::default(), Instant::now());
        let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 16);
        let mut consumer = producer.cache_ref().consumer("t").expect("consumer");
        let p2p_id =
            P2pStreamId::new(PeerConnectionId::new(0, 0), 4, StreamProtocol::GossipSub, true);
        let mut io = MockIo { data: wire, pos: 0, eof: false };

        let state = GossipReadState::default()
            .spin(
                &mut io,
                &mut producer,
                &mut None,
                &p2p_id,
                Instant::now(),
                &mut limits,
                &mut |_| {},
            )
            .expect("pipelined small frame must not error");
        assert!(matches!(state, GossipReadState::ReadingLength { read: 0, .. }));

        let header = size_of::<P2pStreamId>();
        let (frame, _) = consumer.read().expect("first frame");
        assert_eq!(&frame[header..], b"aaaaaa");
        consumer.free();
        let (frame, _) = consumer.read().expect("second frame");
        assert_eq!(&frame[header..], b"bbbbbbbbbbbb");
    }

    #[test]
    fn empty_frames_are_dropped_and_a_spin_yields_after_its_frame_budget() {
        let mut wire = vec![0u8; 3];
        for _ in 0..MAX_FRAMES_PER_SPIN {
            wire.extend_from_slice(&[1, 0xaa]);
        }
        let mut limits = InboundRateLimits::new(InboundLimits::default(), Instant::now());
        let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 16);
        let p2p_id =
            P2pStreamId::new(PeerConnectionId::new(0, 0), 4, StreamProtocol::GossipSub, true);
        let mut io = MockIo { data: wire, pos: 0, eof: false };
        let dropped = NetworkCounters::GossipEmptyFrameDropped.get();

        let mut emitted = 0;
        let state = GossipReadState::default()
            .spin(
                &mut io,
                &mut producer,
                &mut None,
                &p2p_id,
                Instant::now(),
                &mut limits,
                &mut |_| emitted += 1,
            )
            .unwrap();
        assert!(matches!(state, GossipReadState::Yielded { .. }));
        assert_eq!(emitted, MAX_FRAMES_PER_SPIN - 3, "empty frames count against the budget");
        assert!(NetworkCounters::GossipEmptyFrameDropped.get() >= dropped + 3);

        let state = state
            .spin(
                &mut io,
                &mut producer,
                &mut None,
                &p2p_id,
                Instant::now(),
                &mut limits,
                &mut |_| emitted += 1,
            )
            .unwrap();
        assert!(matches!(state, GossipReadState::ReadingLength { read: 0, .. }));
        assert_eq!(emitted, MAX_FRAMES_PER_SPIN);
    }

    /// One byte every 0.9 s keeps a body alive no longer than its grace.
    #[test]
    fn trickled_body_falls_behind_its_minimum_rate() {
        let mut limits = InboundRateLimits::new(InboundLimits::default(), Instant::now());
        let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 16);
        let p2p_id =
            P2pStreamId::new(PeerConnectionId::new(0, 0), 4, StreamProtocol::GossipSub, true);
        let mut io = MockIo { data: vec![0xe8, 0x07, 0xaa], pos: 0, eof: false };
        let t0 = Instant::now();
        let mut state = GossipReadState::default()
            .spin(&mut io, &mut producer, &mut None, &p2p_id, t0, &mut limits, &mut |_| {
                panic!("incomplete body emitted")
            })
            .unwrap();

        let step = GOSSIP_BODY_GRACE - Duration::from_millis(100);
        io.data.push(0xaa);
        state = state
            .spin(&mut io, &mut producer, &mut None, &p2p_id, t0 + step, &mut limits, &mut |_| {})
            .expect("inside the grace");
        io.data.push(0xaa);
        let late = t0 + 2 * step;
        let err = state
            .spin(&mut io, &mut producer, &mut None, &p2p_id, late, &mut limits, &mut |_| {})
            .expect_err("behind the rate");
        assert!(matches!(err, StreamError::GossipBodySlow));
    }

    #[test]
    fn silent_body_fails_at_its_deadline() {
        let mut wire = vec![100u8];
        wire.extend_from_slice(&[0xaa; 10]);

        let mut limits = InboundRateLimits::new(InboundLimits::default(), Instant::now());
        let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 16);
        let p2p_id =
            P2pStreamId::new(PeerConnectionId::new(0, 0), 4, StreamProtocol::GossipSub, true);
        let mut io = MockIo { data: wire, pos: 0, eof: false };

        let t0 = Instant::now();
        let state = GossipReadState::default()
            .spin(&mut io, &mut producer, &mut None, &p2p_id, t0, &mut limits, &mut |_| {})
            .expect("partial body parks");
        let deadline = state.deadline().expect("a body has a deadline");
        assert!(deadline > t0 + GOSSIP_BODY_GRACE);
        assert!(deadline < t0 + GOSSIP_BODY_GRACE + Duration::from_millis(1));

        let before = deadline - Duration::from_nanos(1);
        let state = state
            .spin(&mut io, &mut producer, &mut None, &p2p_id, before, &mut limits, &mut |_| {})
            .expect("before the deadline");
        let err = state
            .spin(&mut io, &mut producer, &mut None, &p2p_id, deadline, &mut limits, &mut |_| {})
            .expect_err("at the deadline");
        assert!(matches!(err, StreamError::GossipBodySlow));
    }

    /// A body late by most of its grace, then at the minimum rate, completes.
    #[test]
    fn body_at_the_minimum_rate_completes() {
        const LENGTH: usize = 2_000_000;
        let chunk = (GOSSIP_BODY_MIN_BYTES_PER_SECOND / 10) as usize;
        let mut prefix = [0u8; 10];
        let prefix_len = silver_common::encode_varint(LENGTH as u64, &mut prefix).unwrap();

        let mut limits = InboundRateLimits::new(InboundLimits::default(), Instant::now());
        let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 22);
        let p2p_id =
            P2pStreamId::new(PeerConnectionId::new(0, 0), 4, StreamProtocol::GossipSub, true);
        let mut io = MockIo { data: prefix[..prefix_len].to_vec(), pos: 0, eof: false };
        let t0 = Instant::now();
        let mut state = GossipReadState::default()
            .spin(&mut io, &mut producer, &mut None, &p2p_id, t0, &mut limits, &mut |_| {})
            .unwrap();

        let mut now = t0 + GOSSIP_BODY_GRACE - Duration::from_millis(100);
        let mut emitted = 0;
        let mut sent = 0;
        while sent < LENGTH {
            let take = chunk.min(LENGTH - sent);
            io.data.extend(std::iter::repeat_n(0x5a, take));
            sent += take;
            state = state
                .spin(&mut io, &mut producer, &mut None, &p2p_id, now, &mut limits, &mut |_| {
                    emitted += 1
                })
                .expect("at the minimum rate");
            now += Duration::from_millis(100);
        }
        assert_eq!(emitted, 1);
        assert!(matches!(state, GossipReadState::ReadingLength { read: 0, .. }));
    }

    /// An unfinished body that keeps the ring full is given up when another
    /// stream cannot reserve: its stream reads past the rest of the frame and
    /// goes on with the next.
    #[test]
    fn body_that_blocks_the_ring_is_evicted() {
        let mut limits = InboundRateLimits::new(InboundLimits::default(), Instant::now());
        let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 17);
        let mut consumer =
            TestReader::single(producer.cache_ref(), "", TReadMode::Sliding).unwrap();
        let slow_id =
            P2pStreamId::new(PeerConnectionId::new(0, 0), 4, StreamProtocol::GossipSub, true);
        let fast_id =
            P2pStreamId::new(PeerConnectionId::new(1, 0), 4, StreamProtocol::GossipSub, true);
        let now = Instant::now();
        let mut evict = None;

        let mut partial = vec![100u8];
        partial.extend_from_slice(&[0xaa; 10]);
        let mut slow_io = MockIo { data: partial, pos: 0, eof: false };
        let slow = GossipReadState::default()
            .spin(&mut slow_io, &mut producer, &mut evict, &slow_id, now, &mut limits, &mut |_| {})
            .unwrap();
        let GossipReadState::ReadingBody { reservation, .. } = &slow else {
            panic!("expected unfinished body");
        };
        let held = reservation.seq();

        let mut wire = vec![100u8];
        wire.extend_from_slice(&[0xbb; 100]);
        let mut fast_io = MockIo { data: wire, pos: 0, eof: false };
        let mut fast = GossipReadState::default();
        while !matches!(fast, GossipReadState::AllocBody { .. }) {
            fast_io.pos = 0;
            fast = fast
                .spin(
                    &mut fast_io,
                    &mut producer,
                    &mut evict,
                    &fast_id,
                    now,
                    &mut limits,
                    &mut |_| {},
                )
                .unwrap();
        }
        assert_eq!(evict, Some(held));

        // 10 of 100 bytes in 500 ms: far from complete, so no stay.
        let evicted = NetworkCounters::GossipBodyEvicted.get();
        let later = now + Duration::from_millis(500);
        let mut loss = None;
        let slow = slow
            .spin(
                &mut slow_io,
                &mut producer,
                &mut evict,
                &slow_id,
                later,
                &mut limits,
                &mut |event| {
                    let NetEvent::GossipUnobserved { p2p_peer } = event else { panic!() };
                    loss = Some(p2p_peer);
                },
            )
            .unwrap();
        assert_eq!(loss, Some(slow_id.peer()));
        assert_eq!(evict, None);
        assert!(NetworkCounters::GossipBodyEvicted.get() > evicted);
        assert!(matches!(slow, GossipReadState::Discard { .. }));

        slow_io.data.extend_from_slice(&[0xaa; 90]);
        slow_io.data.extend_from_slice(&[3, b'z', b'z', b'z']);
        let slow = slow
            .spin(
                &mut slow_io,
                &mut producer,
                &mut evict,
                &slow_id,
                later,
                &mut limits,
                &mut |_| {},
            )
            .unwrap();
        assert!(matches!(slow, GossipReadState::AllocBody { length: 3, .. }));

        producer.loop_start();
        consumer.free();
        consumer.free();
        consumer.free();
        let mut received = Vec::new();
        for (state, io, id) in [(slow, &mut slow_io, &slow_id), (fast, &mut fast_io, &fast_id)] {
            state
                .spin(io, &mut producer, &mut evict, id, now, &mut limits, &mut |event| {
                    let NetEvent::Gossip { msg, .. } = event else { panic!("expected gossip") };
                    received.push(msg);
                })
                .unwrap();
        }
        let header = size_of::<P2pStreamId>();
        let bodies: Vec<_> = received
            .iter()
            .map(|msg| producer.read_buffer(*msg).unwrap()[header..].to_vec())
            .collect();
        assert_eq!(bodies, [b"zzz".to_vec(), vec![0xbb; 100]]);
    }

    /// 90 of 100 bytes in 10 ms, then asked to give up its reservation.
    fn nearly_complete_body_asked_to_evict(
        producer: &mut TProducer,
        limits: &mut InboundRateLimits,
        p2p_id: &P2pStreamId,
        t0: Instant,
    ) -> (GossipReadState, MockIo, Option<u64>) {
        let mut wire = vec![100u8];
        wire.extend_from_slice(&[0xaa; 90]);
        let mut io = MockIo { data: wire, pos: 0, eof: false };
        let state = GossipReadState::default()
            .spin(&mut io, producer, &mut None, p2p_id, t0, limits, &mut |_| {})
            .unwrap();
        let held = reservation_seq(&state);
        assert!(held.is_some(), "expected unfinished body");
        let mut evict = held;
        let asked = t0 + Duration::from_millis(10);
        let state =
            state.spin(&mut io, producer, &mut evict, p2p_id, asked, limits, &mut |_| {}).unwrap();
        assert_eq!(evict, None, "the request is taken");
        assert!(matches!(state, GossipReadState::ReadingBody { .. }), "the stay is granted");
        (state, io, held)
    }

    fn reservation_seq(state: &GossipReadState) -> Option<u64> {
        match state {
            GossipReadState::ReadingBody { reservation, .. } => Some(reservation.seq()),
            _ => None,
        }
    }

    #[test]
    fn body_about_to_complete_outlasts_an_eviction_request() {
        let mut limits = InboundRateLimits::new(InboundLimits::default(), Instant::now());
        let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 16);
        let p2p_id =
            P2pStreamId::new(PeerConnectionId::new(0, 0), 4, StreamProtocol::GossipSub, true);
        let t0 = Instant::now();
        let (state, mut io, mut evict) =
            nearly_complete_body_asked_to_evict(&mut producer, &mut limits, &p2p_id, t0);

        // The bytes buffered when the stay ends are read before it is judged.
        io.data.extend_from_slice(&[0xaa; 10]);
        let at_end = t0 + Duration::from_millis(10) + GOSSIP_EVICTION_STAY;
        let mut emitted = 0;
        let state = state
            .spin(&mut io, &mut producer, &mut evict, &p2p_id, at_end, &mut limits, &mut |_| {
                emitted += 1
            })
            .unwrap();
        assert_eq!(emitted, 1);
        assert_eq!(evict, None);
        assert!(matches!(state, GossipReadState::ReadingLength { read: 0, .. }));
    }

    /// A body shaped to look nearly complete holds the ring for one stay.
    #[test]
    fn stalled_body_is_evicted_when_its_stay_ends() {
        let mut limits = InboundRateLimits::new(InboundLimits::default(), Instant::now());
        let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 16);
        let p2p_id =
            P2pStreamId::new(PeerConnectionId::new(0, 0), 4, StreamProtocol::GossipSub, true);
        let t0 = Instant::now();
        let (state, mut io, held) =
            nearly_complete_body_asked_to_evict(&mut producer, &mut limits, &p2p_id, t0);
        let asked = t0 + Duration::from_millis(10);

        let mut evict = held;
        let before_end = asked + GOSSIP_EVICTION_STAY - Duration::from_millis(1);
        let state = state
            .spin(&mut io, &mut producer, &mut evict, &p2p_id, before_end, &mut limits, &mut |_| {})
            .unwrap();
        assert!(matches!(state, GossipReadState::ReadingBody { .. }));

        let mut evict = held;
        let state = state
            .spin(
                &mut io,
                &mut producer,
                &mut evict,
                &p2p_id,
                asked + GOSSIP_EVICTION_STAY,
                &mut limits,
                &mut |_| {},
            )
            .unwrap();
        assert_eq!(evict, None);
        assert!(matches!(state, GossipReadState::Discard { .. }));
    }

    /// Frames that complete inside the length read-ahead (an
    /// extensions-only RPC is 6 bytes) must still reach the handler.
    /// Regression: the tiny-frame path committed the reservation but
    /// never emitted `NetEvent::Gossip`.
    #[test]
    fn tiny_frames_emit_gossip_events() {
        let mut wire = vec![3u8];
        wire.extend_from_slice(b"aaa");
        wire.push(4);
        wire.extend_from_slice(b"bbbb");

        let mut limits = InboundRateLimits::new(InboundLimits::default(), Instant::now());
        let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 16);
        let p2p_id =
            P2pStreamId::new(PeerConnectionId::new(0, 0), 4, StreamProtocol::GossipSub, true);
        let mut io = MockIo { data: wire, pos: 0, eof: false };
        let header = size_of::<P2pStreamId>();

        let mut events = Vec::new();
        let mut state = GossipReadState::default();
        for _ in 0..4 {
            state = state
                .spin(
                    &mut io,
                    &mut producer,
                    &mut None,
                    &p2p_id,
                    Instant::now(),
                    &mut limits,
                    &mut |event| {
                        let NetEvent::Gossip { msg, .. } = event else { panic!("expected gossip") };
                        events.push(msg);
                    },
                )
                .unwrap();
        }
        assert!(matches!(state, GossipReadState::ReadingLength { read: 0, .. }));
        assert_eq!(events.len(), 2);
        assert_eq!(&producer.read_buffer(events[0]).unwrap()[header..], b"aaa");
        assert_eq!(&producer.read_buffer(events[1]).unwrap()[header..], b"bbbb");
    }

    /// Two complete tiny frames arrive coalesced, immediately followed by
    /// FIN: both must emit before the EOF is honoured. Regression: the
    /// length state read from QUIC before parsing buffered bytes, so the
    /// second frame died with StreamEOF.
    #[test]
    fn coalesced_tiny_frames_survive_fin() {
        let mut wire = vec![3u8];
        wire.extend_from_slice(b"aaa");
        wire.push(4);
        wire.extend_from_slice(b"bbbb");

        let mut limits = InboundRateLimits::new(InboundLimits::default(), Instant::now());
        let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 16);
        let p2p_id =
            P2pStreamId::new(PeerConnectionId::new(0, 0), 4, StreamProtocol::GossipSub, true);
        let mut io = MockIo { data: wire, pos: 0, eof: true };
        let header = size_of::<P2pStreamId>();

        let mut events = Vec::new();
        let mut state = GossipReadState::default();
        for _ in 0..4 {
            state = state
                .spin(
                    &mut io,
                    &mut producer,
                    &mut None,
                    &p2p_id,
                    Instant::now(),
                    &mut limits,
                    &mut |event| {
                        let NetEvent::Gossip { msg, .. } = event else { panic!("expected gossip") };
                        events.push(msg);
                    },
                )
                .unwrap();
            if matches!(state, GossipReadState::Closed) {
                break;
            }
        }
        assert!(matches!(state, GossipReadState::Closed));
        assert_eq!(events.len(), 2);
        assert_eq!(&producer.read_buffer(events[0]).unwrap()[header..], b"aaa");
        assert_eq!(&producer.read_buffer(events[1]).unwrap()[header..], b"bbbb");
    }

    /// Byte-by-byte delivery of a tiny frame: fragmented varint and body
    /// reads still produce exactly one event.
    #[test]
    fn fragmented_tiny_frame_emits_one_event() {
        let mut wire = vec![6u8];
        wire.extend_from_slice(b"cccccc");

        let mut limits = InboundRateLimits::new(InboundLimits::default(), Instant::now());
        let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 16);
        let p2p_id =
            P2pStreamId::new(PeerConnectionId::new(0, 0), 4, StreamProtocol::GossipSub, true);
        let mut io = MockIo { data: Vec::new(), pos: 0, eof: false };
        let header = size_of::<P2pStreamId>();

        let mut events = Vec::new();
        let mut state = GossipReadState::default();
        for byte in wire {
            io.data.push(byte);
            for _ in 0..2 {
                state = state
                    .spin(
                        &mut io,
                        &mut producer,
                        &mut None,
                        &p2p_id,
                        Instant::now(),
                        &mut limits,
                        &mut |event| {
                            let NetEvent::Gossip { msg, .. } = event else {
                                panic!("expected gossip")
                            };
                            events.push(msg);
                        },
                    )
                    .unwrap();
            }
        }
        assert_eq!(events.len(), 1);
        assert_eq!(&producer.read_buffer(events[0]).unwrap()[header..], b"cccccc");
    }

    #[test]
    fn aborted_body_reservation_is_skipped_by_consumer() {
        let mut wire = vec![100u8];
        wire.extend_from_slice(&[0xaa; 10]);

        let mut limits = InboundRateLimits::new(InboundLimits::default(), Instant::now());
        let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 16);
        let mut consumer = producer.cache_ref().consumer("t").expect("consumer");
        let p2p_id =
            P2pStreamId::new(PeerConnectionId::new(0, 0), 4, StreamProtocol::GossipSub, true);
        let mut io = MockIo { data: wire, pos: 0, eof: false };

        let state = GossipReadState::default()
            .spin(
                &mut io,
                &mut producer,
                &mut None,
                &p2p_id,
                Instant::now(),
                &mut limits,
                &mut |_| {},
            )
            .expect("partial body parks");
        drop(state);

        let mut whole = vec![6u8];
        whole.extend_from_slice(b"cccccc");
        let mut io = MockIo { data: whole, pos: 0, eof: false };
        let state = GossipReadState::default()
            .spin(
                &mut io,
                &mut producer,
                &mut None,
                &p2p_id,
                Instant::now(),
                &mut limits,
                &mut |_| {},
            )
            .expect("complete frame");
        assert!(matches!(state, GossipReadState::ReadingLength { read: 0, .. }));

        let header = size_of::<P2pStreamId>();
        let (frame, _) = consumer.read().expect("skips aborted slot to next frame");
        assert_eq!(&frame[header..], b"cccccc");
    }

    #[test]
    fn unfinished_body_survives_cache_pressure_and_releases_space() {
        for complete in [false, true] {
            const CAPACITY: usize = 1 << 17;
            let mut limits = InboundRateLimits::new(InboundLimits::default(), Instant::now());
            let mut producer = TCache::producer(TCacheId::NetworkIngress, CAPACITY);
            let mut consumer =
                TestReader::single(producer.cache_ref(), "", TReadMode::Sliding).unwrap();
            let slow_id =
                P2pStreamId::new(PeerConnectionId::new(0, 0), 4, StreamProtocol::GossipSub, true);
            let fast_id =
                P2pStreamId::new(PeerConnectionId::new(1, 0), 4, StreamProtocol::GossipSub, true);
            let header = size_of::<P2pStreamId>();
            let now = Instant::now();
            let mut partial = vec![100u8];
            partial.extend_from_slice(&[0xaa; 10]);
            let mut slow_io = MockIo { data: partial, pos: 0, eof: false };
            let slow = GossipReadState::default()
                .spin(
                    &mut slow_io,
                    &mut producer,
                    &mut None,
                    &slow_id,
                    now,
                    &mut limits,
                    &mut |_| {},
                )
                .unwrap();
            assert!(matches!(slow, GossipReadState::ReadingBody {
                progress: BodyProgress { remaining: 90, .. },
                ..
            }));

            let mut wire = vec![100u8];
            wire.extend_from_slice(&[0xbb; 100]);
            let mut fast_io = MockIo { data: wire, pos: 0, eof: false };
            let mut fast = GossipReadState::default();
            let mut blocked = None;
            loop {
                fast_io.pos = 0;
                fast = fast
                    .spin(
                        &mut fast_io,
                        &mut producer,
                        &mut None,
                        &fast_id,
                        now,
                        &mut limits,
                        &mut |event| {
                            if let NetEvent::GossipUnobserved { p2p_peer } = event {
                                assert!(blocked.replace(p2p_peer).is_none());
                                return;
                            }
                            let NetEvent::Gossip { msg, .. } = event else {
                                panic!("expected gossip");
                            };
                            let acquired = consumer.acquire(msg);
                            assert_eq!(&acquired.buffer().unwrap().0[header..], &[0xbb; 100]);
                        },
                    )
                    .unwrap();
                assert!(producer.next_seq() <= CAPACITY as u64);
                if matches!(fast, GossipReadState::AllocBody { .. }) {
                    break;
                }
            }
            assert_eq!(blocked, Some(fast_id.peer()));
            let blocked_head = producer.next_seq();
            let GossipReadState::ReadingBody { reservation, .. } = &slow else {
                panic!("expected unfinished body");
            };
            assert_eq!(&reservation.buffer().unwrap()[header..header + 10], &[0xaa; 10]);

            let later = now + GOSSIP_BODY_GRACE + Duration::from_millis(1);
            if complete {
                slow_io.data.extend_from_slice(&[0xcc; 90]);
                let mut received = None;
                slow.spin(
                    &mut slow_io,
                    &mut producer,
                    &mut None,
                    &slow_id,
                    later,
                    &mut limits,
                    &mut |event| {
                        let NetEvent::Gossip { msg, .. } = event else {
                            panic!("expected gossip");
                        };
                        received = Some(msg);
                    },
                )
                .unwrap();
                let bytes = producer.read_buffer(received.unwrap()).unwrap();
                assert_eq!(&bytes[..header], slow_id.as_ref());
                assert_eq!(&bytes[header..header + 10], &[0xaa; 10]);
                assert_eq!(&bytes[header + 10..], &[0xcc; 90]);
            } else {
                assert!(matches!(
                    slow.spin(
                        &mut slow_io,
                        &mut producer,
                        &mut None,
                        &slow_id,
                        later,
                        &mut limits,
                        &mut |_| {}
                    ),
                    Err(StreamError::GossipBodySlow)
                ));
            }

            // The producer floor moved when the slow body settled and its tile
            // published it. A consumer learns it over drained passes: the first
            // clears the mark left by the messages it consumed, the next takes
            // the snapshot, the third applies it and publishes the tail.
            fast = fast
                .spin(
                    &mut fast_io,
                    &mut producer,
                    &mut None,
                    &fast_id,
                    later,
                    &mut limits,
                    &mut |_| {},
                )
                .unwrap();
            producer.loop_start();
            consumer.free();
            consumer.free();
            consumer.free();

            let mut received = None;
            let fast = fast
                .spin(
                    &mut fast_io,
                    &mut producer,
                    &mut None,
                    &fast_id,
                    later,
                    &mut limits,
                    &mut |event| {
                        let NetEvent::Gossip { msg, .. } = event else {
                            panic!("expected gossip");
                        };
                        received = Some(msg);
                    },
                )
                .unwrap();
            assert!(matches!(fast, GossipReadState::ReadingLength { read: 0, .. }));
            assert!(producer.next_seq() > blocked_head);
            assert_eq!(&producer.read_buffer(received.unwrap()).unwrap()[header..], &[0xbb; 100]);
        }
    }

    #[test]
    fn frame_length_boundaries() {
        assert_eq!(
            checked_frame_length(MAX_GOSSIP_FRAME_SIZE as u64).unwrap(),
            MAX_GOSSIP_FRAME_SIZE
        );
        assert!(matches!(
            checked_frame_length(MAX_GOSSIP_FRAME_SIZE as u64 + 1),
            Err(StreamError::GossipFrameTooLarge)
        ));
        assert!(matches!(checked_frame_length(u64::MAX), Err(StreamError::GossipFrameTooLarge)));
    }

    /// Rate below one frame: the burst is exactly one maximum-size frame.
    fn frame_burst_limits(now: Instant) -> InboundRateLimits {
        InboundRateLimits::new(
            InboundLimits { gossip_bytes_per_second: 1_000_000, ..InboundLimits::default() },
            now,
        )
    }

    #[test]
    fn rate_limit_counts_prefix_and_rejects_before_allocating_body() {
        let now = Instant::now();
        let mut limits = frame_burst_limits(now);
        let body = vec![0x44; 2000];
        let mut wire = vec![0xd0, 0x0f];
        wire.extend_from_slice(&body);
        assert!(limits.admit_gossip(MAX_GOSSIP_FRAME_SIZE + 10 - wire.len() + 1, now));
        let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 16);
        let before = producer.next_seq();
        let id = P2pStreamId::new(PeerConnectionId::new(0, 0), 4, StreamProtocol::GossipSub, true);
        let mut io = MockIo { data: wire, pos: 0, eof: false };
        let error = GossipReadState::default()
            .spin(&mut io, &mut producer, &mut None, &id, now, &mut limits, &mut |_| {
                panic!("rejected frame emitted")
            })
            .unwrap_err();
        assert!(matches!(error, StreamError::GossipRateLimited { frame_bytes: 2002, .. }));
        assert_eq!(producer.next_seq(), before);
        assert_eq!(io.pos, 10, "only the prefix read may prefetch body bytes");
    }

    #[test]
    fn fragmented_frame_is_charged_once_and_new_stream_keeps_the_budget() {
        let now = Instant::now();
        let mut limits = frame_burst_limits(now);
        let mut wire = vec![0x80, 0x02];
        wire.extend_from_slice(&[0x44; 256]);
        assert!(limits.admit_gossip(MAX_GOSSIP_FRAME_SIZE + 10 - MIN_GOSSIP_FRAME_CHARGE, now));
        let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 16);
        let id = P2pStreamId::new(PeerConnectionId::new(0, 0), 4, StreamProtocol::GossipSub, true);
        let mut io = MockIo { data: Vec::new(), pos: 0, eof: false };
        let mut state = GossipReadState::default();
        let mut emitted = 0;
        for byte in wire {
            io.data.push(byte);
            state = state
                .spin(&mut io, &mut producer, &mut None, &id, now, &mut limits, &mut |_| {
                    emitted += 1
                })
                .unwrap();
        }
        assert_eq!(emitted, 1);
        let id =
            P2pStreamId::new(PeerConnectionId::new(0, 0), 8, StreamProtocol::GossipSubV13, true);
        let mut io = MockIo { data: vec![0], pos: 0, eof: false };
        assert!(matches!(
            GossipReadState::default().spin(
                &mut io,
                &mut producer,
                &mut None,
                &id,
                now,
                &mut limits,
                &mut |_| panic!("empty frame bypassed limit"),
            ),
            Err(StreamError::GossipRateLimited { frame_bytes: 1, .. })
        ));
    }

    #[test]
    fn allocation_retries_do_not_charge_the_frame_again() {
        let now = Instant::now();
        let mut limits = frame_burst_limits(now);
        assert!(limits.admit_gossip(MAX_GOSSIP_FRAME_SIZE + 10 - MIN_GOSSIP_FRAME_CHARGE, now));
        let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 12);
        let mut consumer = producer.cache_ref().consumer("t").unwrap();
        let held = producer.reserve(100, true).unwrap();
        while producer.write_with(100, |out| out.fill(0)).is_some() {
            assert!(producer.next_seq() < 1 << 13);
        }
        let mut wire = vec![100];
        wire.extend_from_slice(&[0x44; 100]);
        let mut io = MockIo { data: wire, pos: 0, eof: false };
        let id = P2pStreamId::new(PeerConnectionId::new(0, 0), 4, StreamProtocol::GossipSub, true);
        let mut state = GossipReadState::default();
        let mut losses = 0;
        for _ in 0..3 {
            state = state
                .spin(&mut io, &mut producer, &mut None, &id, now, &mut limits, &mut |event| {
                    assert!(matches!(event, NetEvent::GossipUnobserved { p2p_peer } if p2p_peer == id.peer()));
                    losses += 1;
                })
                .unwrap();
            assert!(matches!(state, GossipReadState::AllocBody { .. }));
        }
        assert_eq!(losses, 1);
        assert!(!limits.admit_gossip(1, now));

        drop(held);
        producer.loop_start();
        while consumer.read().is_ok() {
            consumer.free();
        }
        let mut emitted = 0;
        let state = state
            .spin(&mut io, &mut producer, &mut None, &id, now, &mut limits, &mut |_| emitted += 1)
            .unwrap();
        assert!(matches!(state, GossipReadState::ReadingLength { read: 0, .. }));
        assert_eq!(emitted, 1);
    }
}

use std::{
    cell::Cell,
    hash::BuildHasherDefault,
    time::{Duration, Instant},
};

use bytes::Bytes;
use flux::utils::ArrayVec;
use flux_profiler::timed;
use fxhash::{FxHashMap, FxHashSet};
use quinn_proto::{
    Connection, ConnectionEvent, ConnectionHandle, Dir, EndpointEvent, Side, StreamId, Transmit,
    VarInt,
};
use silver_common::{
    CacheFrameRef, ClusterLinkStats, DEFAULT_GOSSIP_BACKLOG_HIGH_MS, DEFAULT_GOSSIP_BACKLOG_LOW_MS,
    GossipTraffic, P2pConnectionStats, P2pStreamId, PeerConnectionId, PeerId, RpcOffence,
    RpcSeverity, StreamProtocol, TRead,
};

use crate::{
    NetworkCounters, RemotePeer,
    p2p::{
        NetEvent,
        context::Context,
        inbound_rate_limits::{InboundLimits, InboundRateLimits},
        quic::{
            Leased, OutboundGossip, SegmentedGossipLimits, SendResult,
            leased::OutboundLeaseWheel,
            stream::{StreamByteCounters, StreamIoImpl},
        },
        streams::{
            AcquiredRpcOutbound, RpcCodec, RpcCodecDirection, RpcCodecPool, StreamError,
            StreamState,
        },
        tls::peer_id_from_certificate,
    },
};

const STREAM_SETUP_TIMEOUT: Duration = Duration::from_secs(10);

/// Upper bound on waiting for a sent Goodbye to be acked before closing the
/// connection anyway (peer dead or not acking).
const GOODBYE_LINGER: Duration = Duration::from_secs(1);

/// Application error codes on abnormal stream teardown, so the remote can
/// tell a protocol violation from our read-timeout giving up on its slow
/// response (the latter is a they-are-slow signal at the receiver, counted
/// as `RemoteResponseTimeout`).
const STREAM_ERR_CODE_PROTOCOL: u32 = 1;
const STREAM_ERR_CODE_RESPONSE_TIMEOUT: u32 = 2;
const STREAM_ERR_CODE_RATE_LIMIT: u32 = 3;
const INBOUND_RPC_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
/// Absolute: a trickled request would otherwise reset the idle timer forever
/// while holding its codec and reservation.
const INBOUND_RPC_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// TCache space frees when another tile consumes, with no event; retry on a
/// timer rather than re-polling at zero timeout.
const ALLOC_RETRY_INTERVAL: Duration = Duration::from_millis(1);

/// The transport holds no more stream data than the path's congestion window
/// and a cushion over it: what it may send now, and some to write into. The
/// rest of what is to go to a peer waits in its queues here, where it is
/// counted and may still be dropped. The cushion is at most half the window,
/// so a small window does not hide a queue larger than itself.
const SEND_WINDOW_CUSHION: u64 = 64 << 10;

fn send_window(cwnd: u64) -> u64 {
    cwnd + SEND_WINDOW_CUSHION.min(cwnd / 2)
}

/// High and low wait marks for a peer's outbound gossip queue.
///
/// A peer's gossip is behind once its oldest message has waited `high` to be
/// taken by the transport. It catches up once none has waited `low`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BacklogMarks {
    pub high: Duration,
    pub low: Duration,
}

impl Default for BacklogMarks {
    fn default() -> Self {
        Self {
            high: Duration::from_millis(DEFAULT_GOSSIP_BACKLOG_HIGH_MS),
            low: Duration::from_millis(DEFAULT_GOSSIP_BACKLOG_LOW_MS),
        }
    }
}

struct BacklogActive {
    since: Instant,
    peak_bytes: usize,
}

#[derive(Debug, PartialEq, Eq)]
struct BacklogCrossing {
    high: bool,
    bytes: usize,
    drain: Duration,
}

/// A peer's gossip queue against its marks.
struct Backlog {
    /// Set from the high mark's crossing to the low mark's.
    above: Option<BacklogActive>,
    marks: BacklogMarks,
}

impl Backlog {
    fn new(marks: BacklogMarks) -> Self {
        Self { above: None, marks }
    }

    /// The queue's oldest message has waited `wait`, `None` with nothing
    /// waiting, and `bytes` are queued. At a crossing: whether it is the high
    /// mark's, the bytes queued then or the most since, and the time since
    /// the high mark's.
    fn step(
        &mut self,
        now: Instant,
        wait: Option<Duration>,
        bytes: usize,
    ) -> Option<BacklogCrossing> {
        match &mut self.above {
            None if wait.is_some_and(|wait| wait >= self.marks.high) => {
                self.above = Some(BacklogActive { since: now, peak_bytes: bytes });
                Some(BacklogCrossing { high: true, bytes, drain: Duration::ZERO })
            }
            Some(active) if wait.is_none_or(|wait| wait < self.marks.low) => {
                let crossing = BacklogCrossing {
                    high: false,
                    bytes: active.peak_bytes,
                    drain: now.saturating_duration_since(active.since),
                };
                self.above = None;
                Some(crossing)
            }
            Some(active) => {
                active.peak_bytes = active.peak_bytes.max(bytes);
                None
            }
            None => None,
        }
    }
}

pub(crate) struct Peer {
    id: RemotePeer,
    handle: ConnectionHandle,
    connection: Connection,
    gossip_backlog: Backlog,
    streams: FxHashMap<StreamId, Stream>,
    inbound_gossip: Option<StreamId>,
    outbound_gossip: Option<StreamId>,
    cluster_stream: Option<StreamId>,
    cluster_overwrites: u64,
    /// When the connection object was created (dial initiated / inbound
    /// accepted). Used to report connection age on disconnect.
    created_at: Instant,
    /// Set true once the QUIC+TLS handshake completes (`Event::Connected`).
    /// A connection that dies with this still false is a "zombie" — the
    /// peer never responded to our handshake.
    handshake_completed: bool,
    awaiting_inbound_handshake: bool,
    inbound_limits: InboundRateLimits,
    /// Earliest rpc read-response deadline across streams. A silent peer
    /// emits no event to trip the timeout, so lapse triggers a full sweep.
    next_deadline: Option<Instant>,
    /// Connection has un-polled inputs (fed events, local sends). Cleared
    /// by `settle` once a full transmit+spin cycle quiesces.
    dirty: bool,
    /// Earliest instant the connection needs a poll absent any other
    /// wakeup: min(quinn timer, `next_deadline`). Re-armed by `settle`.
    wake_at: Option<Instant>,
    /// A sent Goodbye awaiting delivery before the connection closes:
    /// (stream, linger deadline). Closing inline would race quinn's
    /// transmit and drop the goodbye bytes. The ack (`StreamEvent::
    /// Finished`) closes promptly; the deadline bounds a non-acking peer.
    /// A repeated goodbye re-arms the stream id but keeps the earliest
    /// deadline, so retries can't defer the close.
    pending_shutdown: Option<(StreamId, Instant)>,
    /// Must remain the final field: Quinn-owned `Bytes` in `connection` and
    /// queued stream state must drop before leases can no longer reach this
    /// stable allocation.
    outbound_lease_wheel: Box<OutboundLeaseWheel>,
}

impl Peer {
    /// `peer_id`: the dialed identity for outbound connections (known
    /// up-front and TLS-pinned); `PeerId::default()` for inbound until the
    /// handshake reveals it.
    pub(crate) fn new(
        handle: ConnectionHandle,
        connection: Connection,
        generation: u32,
        peer_id: PeerId,
        inbound_limits: InboundLimits,
        backlog_marks: BacklogMarks,
    ) -> Self {
        let now = Instant::now();
        let inbound = connection.side() == Side::Server;
        Self {
            id: RemotePeer {
                peer_id,
                connection: PeerConnectionId::new(handle.0, generation),
                addr: connection.remote_address(),
            },
            handle,
            connection,
            streams: FxHashMap::with_capacity_and_hasher(16, BuildHasherDefault::default()),
            inbound_gossip: None,
            outbound_gossip: None,
            cluster_stream: None,
            cluster_overwrites: 0,
            gossip_backlog: Backlog::new(backlog_marks),
            created_at: now,
            handshake_completed: false,
            awaiting_inbound_handshake: inbound,
            inbound_limits: InboundRateLimits::new(inbound_limits, now),
            next_deadline: None,
            // Born dirty: a dial must emit its handshake, an accept its
            // response — neither has a quinn event to trigger the first poll.
            dirty: true,
            wake_at: None,
            pending_shutdown: None,
            outbound_lease_wheel: Box::new(OutboundLeaseWheel::new(now)),
        }
    }

    pub(crate) fn id(&self) -> &RemotePeer {
        &self.id
    }

    pub(crate) fn event(&mut self, event: ConnectionEvent) {
        self.dirty = true;
        self.connection.handle_event(event);
    }

    pub(crate) fn is_drained(&self) -> bool {
        self.connection.is_drained()
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.connection.is_closed()
    }

    pub(crate) fn is_inbound(&self) -> bool {
        self.connection.side() == Side::Server
    }

    /// True once per inbound connection, when its handshake completes or the
    /// connection dies first.
    pub(crate) fn take_inbound_handshake_end(&mut self) -> bool {
        let ended = self.awaiting_inbound_handshake && !self.connection.is_handshaking();
        self.awaiting_inbound_handshake &= !ended;
        ended
    }

    /// Needs a transmit+spin cycle now: un-polled inputs, a lapsed wake
    /// deadline (quinn timer / rpc read-response timeout), or a drained
    /// connection to reap. A missing deadline is quiescent, not due — treating
    /// it as due pinned `P2p::poll` at `Duration::ZERO`.
    pub(crate) fn due(&self, now: Instant) -> bool {
        self.dirty || self.wake_at.is_some_and(|t| t <= now) || self.is_drained()
    }

    pub(crate) fn wake_at(&self) -> Option<Instant> {
        self.wake_at
    }

    /// Spins every stream reading a gossip body: one of them may hold the
    /// ingress reservation the readers are asked to give up.
    pub(crate) fn spin_gossip_bodies(&mut self) {
        for stream in self.streams.values_mut() {
            if stream.state.get_mut().reading_gossip_body() {
                stream.needs_spin = true;
                self.dirty = true;
            }
        }
    }

    fn gossip_queue(&self) -> Option<&OutBuffer<OutboundGossip>> {
        let stream = self.outbound_gossip.and_then(|id| self.streams.get(&id))?;
        match &stream.out_buffer {
            OutboundBuffer::Gossip(queue) => Some(queue),
            _ => None,
        }
    }

    /// Earliest instant the oldest queued gossip message reaches the backlog
    /// high mark while not already above it.
    fn gossip_backlog_deadline(&self) -> Option<Instant> {
        if self.gossip_backlog.above.is_some() {
            return None;
        }
        self.gossip_queue()?.oldest().map(|at| at + self.gossip_backlog.marks.high)
    }

    /// Quiesce after a full transmit+spin+transmit cycle: stay dirty while
    /// any stream has non-event work or the socket cut off transmits, and
    /// re-arm the wake deadline. `poll_timeout` must be read here, after the
    /// final transmit drain — transmits re-arm pacing/loss timers.
    pub(crate) fn settle(&mut self, socket_blocked: bool) {
        self.dirty = socket_blocked || self.streams.values().any(|s| s.needs_spin);
        self.wake_at = [
            self.connection.poll_timeout(),
            self.next_deadline,
            self.pending_shutdown.map(|(_, at)| at),
            self.outbound_lease_wheel.deadline(),
            self.gossip_backlog_deadline(),
        ]
        .into_iter()
        .flatten()
        .min();
    }

    pub(crate) fn send_gossip(
        &mut self,
        msg: TRead,
        traffic: GossipTraffic,
        rpc_codec_pool: &mut RpcCodecPool,
        now: Instant,
    ) -> SendResult<OutboundGossip> {
        if self.connection.is_closed() {
            return SendResult::ConnectionClosing;
        }
        if self.check_outbound_delivery_timeout(now, rpc_codec_pool) {
            return SendResult::ConnectionClosing;
        }
        let msg = OutboundGossip::Contiguous(self.outbound_lease_wheel.leased(msg, now), traffic);
        self.queue_gossip(msg, now)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn send_segmented_gossip(
        &mut self,
        frame: CacheFrameRef,
        traffic: GossipTraffic,
        partial_cells: Option<u8>,
        context: &mut Context,
        limits: &mut SegmentedGossipLimits,
        rpc_codec_pool: &mut RpcCodecPool,
        now: Instant,
    ) -> SendResult<OutboundGossip> {
        if self.connection.is_closed() {
            return SendResult::ConnectionClosing;
        }
        if self.check_outbound_delivery_timeout(now, rpc_codec_pool) {
            return SendResult::ConnectionClosing;
        }
        let acquired = frame.acquire(&mut context.reader, now).ok().and_then(|view| {
            limits.acquire(view, context, &self.outbound_lease_wheel, self.id.connection, now)
        });
        let Some(mut acquired) = acquired else {
            crate::NetworkCounters::CacheSegmentedRejected.inc();
            return SendResult::Dropped(None);
        };
        acquired.partial_cells = partial_cells;
        self.queue_gossip(OutboundGossip::Segmented(acquired, traffic), now)
    }

    /// Reports the gossip queue's crossings of its marks.
    fn watch_gossip_backlog<E: FnMut(crate::NetEvent)>(&mut self, now: Instant, on_event: &mut E) {
        let (bytes, wait) = match self.gossip_queue() {
            Some(queue) => {
                (queue.bytes, queue.oldest().map(|at| now.saturating_duration_since(at)))
            }
            None => (0, None),
        };
        let Some(crossing) = self.gossip_backlog.step(now, wait, bytes) else {
            return;
        };
        silver_log::debug!(
            target: "path_stats",
            addr = %self.id.addr,
            high = crossing.high,
            bytes = crossing.bytes,
            "backlog"
        );
        on_event(crate::NetEvent::GossipBacklog {
            p2p_peer: self.id.connection,
            high: crossing.high,
            bytes: crossing.bytes as u32,
            wait_ms: wait.map_or(0, |wait| wait.as_millis() as u32),
            drain_ms: crossing.drain.as_millis() as u32,
        });
    }

    fn queue_gossip(&mut self, msg: OutboundGossip, now: Instant) -> SendResult<OutboundGossip> {
        self.dirty = true;
        let stream_id = match self.outbound_gossip {
            Some(id) => id,
            None => match self.open_stream(StreamProtocol::GossipSubV13) {
                Some(id) => {
                    self.outbound_gossip.replace(id);
                    id
                }
                None => return SendResult::StreamCreationError,
            },
        };
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            if let OutboundBuffer::Gossip(buffer) = &mut stream.out_buffer {
                let len = msg.wire_len();
                let dropped = buffer.add_sized(msg, len, now);
                stream.needs_spin = true;
                return dropped.map_or(SendResult::Ok, |msg| SendResult::Dropped(Some(msg)));
            }
        }
        SendResult::StreamCreationError
    }

    pub(crate) fn send_cluster(
        &mut self,
        msg: TRead,
        rpc_codec_pool: &mut RpcCodecPool,
    ) -> SendResult {
        if self.connection.is_closed() {
            return SendResult::ConnectionClosing;
        }
        let now = Instant::now();
        if self.check_outbound_delivery_timeout(now, rpc_codec_pool) {
            return SendResult::ConnectionClosing;
        }
        self.dirty = true;
        let stream_id = match self.cluster_stream {
            Some(id) => id,
            None => match self.open_stream(StreamProtocol::Cluster) {
                Some(id) => {
                    self.cluster_stream.replace(id);
                    id
                }
                None => return SendResult::StreamCreationError,
            },
        };
        let msg = self.outbound_lease_wheel.leased(msg, now);
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            if let OutboundBuffer::Cluster(buffer) = &mut stream.out_buffer {
                let dropped = buffer.add_msg(msg);
                stream.needs_spin = true;
                if dropped.is_none() {
                    return SendResult::Ok;
                }
                self.cluster_overwrites += 1;
                return SendResult::Dropped(None);
            }
        }
        SendResult::StreamCreationError
    }

    fn check_outbound_delivery_timeout(
        &mut self,
        now: Instant,
        rpc_codec_pool: &mut RpcCodecPool,
    ) -> bool {
        if self.connection.is_closed() {
            self.outbound_lease_wheel.terminate();
            return false;
        }
        if let Some(retained) = self.outbound_lease_wheel.expire(now) {
            silver_log::warn!(id = ?self.id, retained, "outbound gossip delivery timeout");
            NetworkCounters::GossipStallDisconnect.inc();
            self.disconnect_on_gossip_failure(now, rpc_codec_pool);
            return true;
        }
        false
    }

    pub(crate) fn send_rpc(&mut self, msg: AcquiredRpcOutbound) -> SendResult<AcquiredRpcOutbound> {
        if self.connection.is_closed() {
            return SendResult::ConnectionClosing;
        }
        silver_log::debug!(id=?self.id, protocol=?msg.protocol(), "outbound rpc");
        self.dirty = true;

        let stream = match &msg {
            AcquiredRpcOutbound::Request(req) => {
                match self
                    .open_stream(req.request.protocol())
                    .and_then(|id| self.streams.get_mut(&id))
                {
                    Some(stream) => {
                        stream.outbound_app_id = Some(req.application_id);
                        stream
                    }
                    None => return SendResult::StreamCreationError,
                }
            }
            AcquiredRpcOutbound::Response(rsp) => {
                match self.streams.get_mut(&rsp.stream_id.stream_id()) {
                    Some(stream) => {
                        stream.last_activity = Instant::now();
                        stream
                    }
                    None => {
                        silver_log::debug!(stream_id = ?rsp.stream_id, "rpc response: stream gone");
                        return SendResult::StreamGone;
                    }
                }
            }
        };
        if let OutboundBuffer::Rpc(buffer) = &mut stream.out_buffer {
            let dropped = buffer.add_msg(msg);
            stream.needs_spin = true;
            return dropped.map_or(SendResult::Ok, |msg| SendResult::Dropped(Some(msg)));
        }
        SendResult::StreamCreationError
    }

    /// Resets a live outbound RPC stream initiated for `(application_id,
    /// protocol)`. Emits no `NetEvent::StreamClosed`: the caller already
    /// abandoned the request.
    pub(crate) fn cancel_rpc(
        &mut self,
        application_id: u64,
        protocol: StreamProtocol,
        rpc_codec_pool: &mut RpcCodecPool,
    ) -> bool {
        let Some((&id, _)) = self.streams.iter().find(|(_, s)| {
            !s.p2p_id.is_incoming() &&
                s.p2p_id.protocol() == protocol &&
                s.outbound_app_id == Some(application_id)
        }) else {
            return false;
        };
        silver_log::debug!(
            id = ?self.id,
            ?protocol,
            application_id,
            stream = ?id,
            "resetting stalled outbound rpc stream"
        );
        self.dirty = true;
        let _ = self
            .connection
            .send_stream(id)
            .reset(VarInt::from_u32(STREAM_ERR_CODE_RESPONSE_TIMEOUT));
        let _ = self
            .connection
            .recv_stream(id)
            .stop(VarInt::from_u32(STREAM_ERR_CODE_RESPONSE_TIMEOUT));
        self.remove_stream(id, rpc_codec_pool);
        true
    }

    pub(crate) fn send_identify(&mut self) -> SendResult {
        if self.connection.is_closed() {
            return SendResult::ConnectionClosing;
        }
        self.dirty = true;
        match self.open_stream(StreamProtocol::Identity) {
            Some(_) => SendResult::Ok,
            None => SendResult::StreamCreationError,
        }
    }

    pub(crate) fn has_pending_outbound(&self) -> bool {
        self.streams.values().any(|s| !s.out_buffer.is_empty())
    }

    pub(crate) fn pending(&self) -> usize {
        self.streams.values().map(|s| s.out_buffer.len()).sum()
    }

    pub(crate) fn shutdown(&mut self, now: Instant, rpc_codec_pool: &mut RpcCodecPool) {
        self.dirty = true;
        self.pending_shutdown = None;
        self.outbound_lease_wheel.terminate();
        self.connection.close(now, VarInt::from_u32(0), Bytes::new());
        self.clear_streams(rpc_codec_pool);
    }

    /// A failed gossip stream costs the connection, not just the stream:
    /// reopening on the same connection spends one of rust-libp2p's five
    /// per-connection substream attempts, after which the remote disables
    /// gossipsub on it silently. A redial gives both sides a fresh budget.
    fn disconnect_on_gossip_failure(&mut self, now: Instant, rpc_codec_pool: &mut RpcCodecPool) {
        silver_log::warn!(id = ?self.id, "gossip stream failed: closing connection");
        self.shutdown(now, rpc_codec_pool);
    }

    /// Drop every stream state — and the queued messages (and tcache
    /// acquires) in their outbound buffers — as soon as the connection can
    /// no longer deliver, rather than at the drained reap up to 3×PTO later.
    /// No per-stream `StreamClosed` events: the PM tears the peer down on
    /// disconnect, and a close event for an outgoing RPC would read as the
    /// peer abandoning a response.
    fn clear_streams(&mut self, rpc_codec_pool: &mut RpcCodecPool) {
        for (_, mut stream) in self.streams.drain() {
            if let Some(codec) = stream.rpc_codec.take() {
                rpc_codec_pool.release(codec);
            }
        }
        self.inbound_gossip = None;
        self.outbound_gossip = None;
        self.cluster_stream = None;
    }

    /// Stream-leak diagnostics: one line per over-populated connection
    /// listing each stream's protocol, state, direction, age and queue, so
    /// a stuck state names itself. Steady state is 2 gossip + transient
    /// RPC.
    #[allow(dead_code)]
    pub(crate) fn log_stream_census(&mut self, now: Instant) {
        const CENSUS_MIN_STREAMS: usize = 5;
        if self.streams.len() < CENSUS_MIN_STREAMS {
            return;
        }
        let census: Vec<String> = self
            .streams
            .values_mut()
            .map(|s| {
                format!(
                    "{:?}:{}:{}:{}s:q{}",
                    s.p2p_id.protocol(),
                    s.state.get_mut().name(),
                    if s.p2p_id.is_incoming() { "in" } else { "out" },
                    now.saturating_duration_since(s.created_at).as_secs(),
                    s.out_buffer.len(),
                )
            })
            .collect();
        silver_log::info!(
            id = ?self.id,
            count = census.len(),
            streams = census.join(" | "),
            "stream census"
        );
    }

    /// Returns connection stats for peers connected > 30 seconds.
    pub(crate) fn stats(&self, now: Instant) -> Option<P2pConnectionStats> {
        (now - self.created_at > Duration::from_secs(10)).then(|| {
            let stats = self.connection.stats();
            let cwnd = self.connection.congestion_state().window();
            P2pConnectionStats {
                id: self.id.peer_id,
                connection: self.id.connection.index(),
                addr: self.id.addr,
                connected: self.created_at.elapsed(),
                rtt: stats.path.rtt,
                lost_packets: stats.path.lost_packets,
                rx_blocking: stats.frame_rx.data_blocked,
                tx_blocking: stats.frame_tx.data_blocked,
                rx_datagrams: stats.udp_rx.datagrams,
                tx_datagrams: stats.udp_tx.datagrams,
                cwnd,
                streams: self.streams.len() as u64,
                inbound: self.connection.side() == Side::Server,
            }
        })
    }

    pub(crate) fn cluster_link_stats(&self, node_id: u64) -> ClusterLinkStats {
        ClusterLinkStats {
            node_id,
            connected: !self.connection.is_closed(),
            rtt: self.connection.stats().path.rtt,
            out_queue_len: self
                .cluster_stream
                .and_then(|id| self.streams.get(&id))
                .map_or(0, |stream| stream.out_buffer.len() as u64),
            overwrites: self.cluster_overwrites,
        }
    }

    /// Open an outbound stream with the given protocol. Returns `None` if
    /// the connection isn't ready (e.g. stream limit not yet negotiated).
    /// Multistream-select negotiation runs internally; `NetEvent::StreamReady`
    /// is emitted once it completes.
    fn open_stream(&mut self, protocol: StreamProtocol) -> Option<StreamId> {
        // All streams are Bi — multistream-select requires bidirectional I/O
        // even for request-response protocols.
        if protocol.is_gossip() && self.outbound_gossip.is_some() {
            silver_log::warn!(id=?self.id, "open stream: already have outbound gossip stream");
            return None;
        } else if protocol == StreamProtocol::Cluster && self.cluster_stream.is_some() {
            silver_log::warn!(id=?self.id, "open stream: already have cluster stream");
            return None;
        }

        let id = self.connection.streams().open(Dir::Bi)?;
        let p2p_id = P2pStreamId::new(self.id.connection, id.into(), protocol, false);

        silver_log::debug!(?p2p_id, "open outbound stream");

        // allocate out buffer.
        let out_buffer = out_buffer(&p2p_id, false);
        let stream = StreamState::new_outbound(protocol);
        self.streams.insert(id, Stream {
            p2p_id,
            state: Cell::new(stream),
            rpc_codec: None,
            outbound_app_id: None,
            out_buffer,
            needs_spin: true,
            setup_deadline: None,
            created_at: Instant::now(),
            last_activity: Instant::now(),
        });
        Some(id)
    }

    pub(crate) fn transmit(
        &mut self,
        now: Instant,
        max_datagrams: usize,
        buf: &mut Vec<u8>,
    ) -> Option<Transmit> {
        self.connection.poll_transmit(now, max_datagrams, buf)
    }

    pub(crate) fn spin<F, E>(
        &mut self,
        now: Instant,
        ep_callback: &mut F,
        context: &mut Context,
        on_event: &mut E,
        banned_peers: &FxHashSet<PeerId>,
        rpc_codec_pool: &mut RpcCodecPool,
    ) where
        F: FnMut(ConnectionHandle, EndpointEvent) -> Option<ConnectionEvent>,
        E: FnMut(crate::NetEvent),
    {
        while self.connection.poll_timeout().is_some_and(|t| t <= now) {
            self.connection.handle_timeout(now);
        }
        let window = self.connection.congestion_state().window();
        self.connection.set_send_window(send_window(window));
        self.watch_gossip_backlog(now, on_event);

        if self.pending_shutdown.is_some_and(|(_, at)| now >= at) {
            self.shutdown(now, rpc_codec_pool);
        }

        while let Some(ep_event) = self.connection.poll_endpoint_events() {
            if let Some(conn_event) = (ep_callback)(self.handle, ep_event) {
                self.connection.handle_event(conn_event);
            }
        }

        // Feeding datagrams to `Connection::handle_event` releases newly
        // ACKed send-buffer owners synchronously. Inspect and advance the
        // wheel now, before a queued Writable event can create another lease.
        if self.check_outbound_delivery_timeout(now, rpc_codec_pool) {
            return;
        }

        let mut writable: ArrayVec<StreamId, 64> = ArrayVec::new();
        let mut gossip_writable = false;
        while let Some(event) = self.connection.poll() {
            match event {
                quinn_proto::Event::Connected => {
                    let peer_id = match id_from_connection(&self.connection) {
                        Some(id) if !banned_peers.contains(&id) => id,
                        Some(id) => {
                            silver_log::info!(
                                handle = ?self.handle,
                                peer_id = ?id,
                                addr = ?self.connection.remote_address(),
                                "closing connection: peer banned"
                            );
                            self.connection.close(
                                now,
                                VarInt::from_u32(400),
                                Bytes::from_static(b"banned"),
                            );
                            continue;
                        }
                        None => {
                            self.connection.close(
                                now,
                                VarInt::from_u32(400),
                                Bytes::from_static(b"bad peer id"),
                            );
                            continue;
                        }
                    };
                    self.id.peer_id = peer_id;
                    self.handshake_completed = true;
                    let local_dialler = self.connection.side() == Side::Client;
                    if local_dialler {
                        crate::NetworkCounters::DialHandshakeOk.inc();
                    } else {
                        crate::NetworkCounters::InboundHandshakeOk.inc();
                    }
                    silver_log::info!(
                        handle = ?self.handle,
                        peer_id = ?peer_id,
                        addr = ?self.connection.remote_address(),
                        local_dialler,
                        "connected"
                    );

                    if let Some(nodes) = context.cluster_nodes.as_mut() {
                        nodes.connected(self.id());
                    }

                    on_event(NetEvent::PeerConnected {
                        peer: self.id.clone(),
                        addr: self.connection.remote_address(),
                        local_dialler,
                    });
                }
                quinn_proto::Event::ConnectionLost { reason } => {
                    let zombie = !self.handshake_completed;
                    bump_disconnect_counter(&reason, zombie);
                    silver_log::info!(
                        handle = ?self.handle,
                        peer_id = ?self.id.peer_id,
                        addr = ?self.connection.remote_address(),
                        ?reason,
                        age_ms = self.created_at.elapsed().as_millis(),
                        handshake_completed = self.handshake_completed,
                        zombie,
                        "connection lost"
                    );
                    self.clear_streams(rpc_codec_pool);
                }
                quinn_proto::Event::Stream(quinn_proto::StreamEvent::Writable { id }) => {
                    // Collect every blocked stream before writing: quinn pops
                    // `connection_blocked` LIFO, so spinning inline lets gossip
                    // consume the freed window and starve waiting RPC streams.
                    if let Some(stream) = self.streams.get_mut(&id) {
                        stream.last_activity = now;
                        if self.outbound_gossip == Some(id) {
                            gossip_writable = true;
                        } else if writable.is_full() {
                            stream.needs_spin = true;
                        } else {
                            writable.push(id);
                        }
                    }
                }
                quinn_proto::Event::Stream(stream_event) => {
                    self.handle_stream_event(stream_event, now, context, rpc_codec_pool, on_event);
                }
                _ => {}
            }
        }

        // Spin waiting non-gossip streams before letting a newly-writable
        // outbound gossip stream refill the shared send window.
        for id in writable {
            self.spin_stream(id, now, context, rpc_codec_pool, on_event);
        }
        if gossip_writable &&
            let Some(id) = self.outbound_gossip &&
            let Some(stream) = self.streams.get_mut(&id)
        {
            stream.needs_spin = false;
        }

        while let Some(ep_event) = self.connection.poll_endpoint_events() {
            if let Some(conn_event) = (ep_callback)(self.handle, ep_event) {
                self.connection.handle_event(conn_event);
            }
        }

        // Drive only streams flagged for non-event work; quinn-I/O parks are
        // re-driven by Readable/Writable.
        let (to_remove, disconnect) = spin_streams(
            now,
            &mut self.connection,
            context,
            &mut self.streams,
            &mut self.inbound_limits,
            &mut self.next_deadline,
            &mut self.inbound_gossip,
            rpc_codec_pool,
            false,
            on_event,
        );
        for id in to_remove {
            self.end_stream(id, now, rpc_codec_pool);
        }
        if disconnect {
            self.disconnect_on_gossip_failure(now, rpc_codec_pool);
        }

        if gossip_writable && let Some(id) = self.outbound_gossip {
            self.spin_stream(id, now, context, rpc_codec_pool, on_event);
        }

        // Read-response timeouts only fire inside a spin; sweep everything
        // when the earliest deadline lapses.
        if self.next_deadline.is_some_and(|d| now >= d) {
            self.next_deadline = None;
            let (to_remove, disconnect) = spin_streams(
                now,
                &mut self.connection,
                context,
                &mut self.streams,
                &mut self.inbound_limits,
                &mut self.next_deadline,
                &mut self.inbound_gossip,
                rpc_codec_pool,
                true,
                on_event,
            );
            for id in to_remove {
                self.end_stream(id, now, rpc_codec_pool);
            }
            if disconnect {
                self.disconnect_on_gossip_failure(now, rpc_codec_pool);
            }
        }

        // Re-check after stream writes so a queue drained in this pass reports
        // its low crossing promptly instead of waiting for the next peer wake.
        self.watch_gossip_backlog(now, on_event);
    }

    /// Spin one stream and re-arm its bookkeeping: the `needs_spin` flag
    /// for non-event work and the min read-response deadline.
    fn spin_stream<E>(
        &mut self,
        id: StreamId,
        now: Instant,
        context: &mut Context,
        rpc_codec_pool: &mut RpcCodecPool,
        on_event: &mut E,
    ) where
        E: FnMut(crate::NetEvent),
    {
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        let result = stream.spin(
            &mut self.connection,
            context,
            rpc_codec_pool,
            now,
            &mut self.inbound_limits,
            on_event,
        );
        if let SpinResult::Disconnect = result {
            self.disconnect_on_gossip_failure(now, rpc_codec_pool);
            return;
        }
        if let SpinResult::End = result {
            self.end_stream(id, now, rpc_codec_pool);
            return;
        }

        let state = stream.state.get_mut();
        stream.needs_spin =
            state.read_yielded() || (state.write_idle() && !stream.out_buffer.is_empty());
        if let Some(d) = stream.wake_deadline(now) {
            self.next_deadline = Some(self.next_deadline.map_or(d, |cur| cur.min(d)));
        }

        if let SpinResult::Protocol(protocol) = result {
            silver_log::debug!(?id, ?protocol, "incoming stream negotiated");
            if protocol.is_gossip() &&
                let Some(superseded) = self.inbound_gossip.replace(id) &&
                superseded != id
            {
                self.remove_stream(superseded, rpc_codec_pool);
            }
        }
    }

    #[timed]
    fn handle_stream_event<E>(
        &mut self,
        event: quinn_proto::StreamEvent,
        now: Instant,
        context: &mut Context,
        rpc_codec_pool: &mut RpcCodecPool,
        on_event: &mut E,
    ) where
        E: FnMut(crate::NetEvent),
    {
        match event {
            quinn_proto::StreamEvent::Opened { dir } => {
                silver_log::debug!("stream open event");
                while let Some(id) = self.connection.streams().accept(dir) {
                    if !self.inbound_limits.admit_stream(now) {
                        let code = VarInt::from_u32(STREAM_ERR_CODE_RATE_LIMIT);
                        let _ = self.connection.recv_stream(id).stop(code);
                        let _ = self.connection.send_stream(id).reset(code);
                        NetworkCounters::InboundStreamRateLimited.inc();
                        silver_log::debug!(id = ?self.id, ?id, "inbound stream rate limited");
                        on_event(NetEvent::InboundRateLimited {
                            p2p_peer: self.id.connection,
                            severity: RpcSeverity::LowTolerance,
                            offence: RpcOffence::InboundStreamRateLimit,
                        });
                        continue;
                    }
                    let p2p_id = P2pStreamId::new(
                        self.id.connection,
                        id.into(),
                        StreamProtocol::Unset,
                        true,
                    );

                    self.streams.insert(id, Stream {
                        p2p_id,
                        state: Cell::new(StreamState::new_inbound()),
                        rpc_codec: None,
                        outbound_app_id: None,
                        out_buffer: OutboundBuffer::Unset,
                        needs_spin: true,
                        setup_deadline: None,
                        created_at: Instant::now(),
                        last_activity: Instant::now(),
                    });
                    on_event(NetEvent::StreamReady { stream: p2p_id });
                    silver_log::debug!(?p2p_id, "stream open");
                }
            }
            quinn_proto::StreamEvent::Readable { id } |
            quinn_proto::StreamEvent::Writable { id } => {
                if let Some(stream) = self.streams.get_mut(&id) {
                    stream.last_activity = now;
                }
                self.spin_stream(id, now, context, rpc_codec_pool, on_event);
            }
            quinn_proto::StreamEvent::Finished { id } => {
                // This event is emitted after we call 'finish()' on the send side of
                // the stream. Indicates that data was sent and acked.
                silver_log::debug!(?id, "send half finished");
                // Goodbye acked: safe to hang up without dropping it.
                if self.pending_shutdown.is_some_and(|(gid, _)| gid == id) {
                    self.shutdown(now, rpc_codec_pool);
                    return;
                }
                // Fully-served inbound stream: response acked, nothing left
                // to write. Reclaim here — quinn requesters reclaim it for
                // us via a spurious STOP_SENDING (`stop_send`), but netty
                // (teku) just FINs and the state would leak.
                if let Some(stream) = self.streams.get_mut(&id) &&
                    stream.p2p_id.is_incoming() &&
                    stream.is_complete() &&
                    stream.out_buffer.is_empty()
                {
                    self.remove_stream(id, rpc_codec_pool);
                }
            }
            quinn_proto::StreamEvent::Stopped { id, error_code } => {
                if let Some(stream) = self.streams.get_mut(&id) {
                    let p2p_id = stream.p2p_id;
                    let ended = matches!(
                        stream.stop_send(error_code, &mut self.connection, on_event),
                        SpinResult::End
                    );

                    if ended &&
                        p2p_id.protocol() == StreamProtocol::Goodbye &&
                        !p2p_id.is_incoming()
                    {
                        // There are no Goodbye bytes left to flush once the
                        // remote has stopped the send side. Tear down now
                        // instead of arming the delivery linger.
                        self.remove_stream(id, rpc_codec_pool);
                        self.shutdown(now, rpc_codec_pool);
                        return;
                    }

                    if let Some(out_id) = self.outbound_gossip &&
                        out_id == id
                    {
                        // peer has asked to stop receiving gossip
                        self.remove_stream(id, rpc_codec_pool);
                        self.outbound_gossip.take();
                        on_event(NetEvent::StreamClosed { stream: p2p_id, application_id: None })
                    } else if ended {
                        self.end_stream(id, now, rpc_codec_pool);
                    }
                }
            }
            quinn_proto::StreamEvent::Available { dir: _ } => {}
        }
    }

    /// Stream state machine reached its end. A flushed outbound Goodbye
    /// additionally closes the whole connection — the goodbye contract:
    /// send, then hang up. Inbound goodbye streams don't shut down here;
    /// the PM owns that disconnect (and a rate-limit-dropped goodbye flood
    /// must not hand the flooder a connection close).
    fn end_stream(&mut self, id: StreamId, now: Instant, rpc_codec_pool: &mut RpcCodecPool) {
        if let Some(stream) = self.streams.get(&id) &&
            stream.p2p_id.protocol() == StreamProtocol::Goodbye &&
            !stream.p2p_id.is_incoming()
        {
            let deadline = self
                .pending_shutdown
                .map_or(now + GOODBYE_LINGER, |(_, at)| at.min(now + GOODBYE_LINGER));
            self.pending_shutdown = Some((id, deadline));
        }
        self.remove_stream(id, rpc_codec_pool);
    }

    fn remove_stream(&mut self, id: StreamId, rpc_codec_pool: &mut RpcCodecPool) {
        let _ = self.connection.send_stream(id).finish();
        let _ = self.connection.recv_stream(id).stop(VarInt::from_u32(0));

        if let Some(in_id) = self.inbound_gossip &&
            in_id == id
        {
            self.inbound_gossip.take();
        }
        if let Some(in_id) = self.outbound_gossip &&
            in_id == id
        {
            self.outbound_gossip.take();
        }
        if self.cluster_stream == Some(id) {
            self.cluster_stream = None;
        }
        if let Some(mut stream) = self.streams.remove(&id) &&
            let Some(codec) = stream.rpc_codec.take()
        {
            rpc_codec_pool.release(codec);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spin_streams<E>(
    now: Instant,
    connection: &mut Connection,
    context: &mut Context,
    streams: &mut FxHashMap<StreamId, Stream>,
    inbound_limits: &mut InboundRateLimits,
    next_deadline: &mut Option<Instant>,
    inbound_gossip: &mut Option<StreamId>,
    rpc_codec_pool: &mut RpcCodecPool,
    all: bool,
    on_event: &mut E,
) -> (ArrayVec<StreamId, 64>, bool)
where
    E: FnMut(crate::NetEvent),
{
    let mut to_remove = ArrayVec::new();
    let mut disconnect = false;
    for (id, stream) in streams {
        if !all && !stream.needs_spin {
            continue;
        }

        if to_remove.is_full() {
            break;
        }

        let result =
            stream.spin(connection, context, rpc_codec_pool, now, inbound_limits, on_event);
        if let SpinResult::Disconnect = result {
            disconnect = true;
            to_remove.push(*id);
            continue;
        }
        if let SpinResult::End = result {
            to_remove.push(*id);
            continue;
        }

        let state = stream.state.get_mut();
        stream.needs_spin =
            state.read_yielded() || (state.write_idle() && !stream.out_buffer.is_empty());
        if let Some(d) = stream.wake_deadline(now) {
            *next_deadline = Some(next_deadline.map_or(d, |cur| cur.min(d)));
        }

        if let SpinResult::Protocol(protocol) = result {
            silver_log::debug!(?id, ?protocol, "incoming stream negotiated");
            // A slot is free: `to_remove` was checked before this spin and
            // nothing else was pushed for this stream.
            if protocol.is_gossip() &&
                let Some(superseded) = inbound_gossip.replace(*id) &&
                superseded != *id
            {
                to_remove.push(superseded);
            }
        }
    }
    (to_remove, disconnect)
}

/// Bucket a `ConnectionLost` reason into the `NetworkCounters` disconnect
/// histogram, and separately count pre-handshake deaths ("zombies").
fn bump_disconnect_counter(reason: &quinn_proto::ConnectionError, zombie: bool) {
    use quinn_proto::ConnectionError::*;
    match reason {
        TimedOut => crate::NetworkCounters::DisconnectTimedOut.inc(),
        Reset => crate::NetworkCounters::DisconnectReset.inc(),
        ApplicationClosed(_) | ConnectionClosed(_) => {
            crate::NetworkCounters::DisconnectAppClosed.inc()
        }
        LocallyClosed => crate::NetworkCounters::DisconnectLocal.inc(),
        _ => crate::NetworkCounters::DisconnectOther.inc(),
    }
    if zombie {
        crate::NetworkCounters::DialTimeoutZombie.inc();
    }
}

fn id_from_connection(conn: &Connection) -> Option<PeerId> {
    let identity = conn.crypto_session().peer_identity();
    let Some(certs): Option<Box<Vec<rustls::pki_types::CertificateDer>>> =
        identity.map(|i| i.downcast()).and_then(|r| r.ok())
    else {
        silver_log::error!("identity cannot be downcast to certificates");
        return None;
    };
    let Some(cert) = certs.first() else {
        silver_log::error!("peer presented an empty certificate chain");
        return None;
    };
    peer_id_from_certificate(cert.as_ref())
        .inspect_err(|e| {
            silver_log::error!(?e, "failed to extract peer id from certificate");
        })
        .ok()
}

fn out_buffer(id: &P2pStreamId, incoming: bool) -> OutboundBuffer {
    match id.protocol() {
        StreamProtocol::GossipSub | StreamProtocol::GossipSubV13 if incoming => {
            OutboundBuffer::Gossip(OutBuffer::new(8))
        }
        StreamProtocol::GossipSub | StreamProtocol::GossipSubV13 => {
            OutboundBuffer::Gossip(OutBuffer::new(8 * 1024))
        }
        StreamProtocol::Cluster => OutboundBuffer::Cluster(OutBuffer::new(128)),
        StreamProtocol::BeaconBlocksByRange |
        StreamProtocol::BeaconBlocksByRoot |
        StreamProtocol::DataColumnSidecarsByRange |
        StreamProtocol::DataColumnSidecarsByRoot |
        StreamProtocol::ExecutionPayloadEnvelopesByRange |
        StreamProtocol::ExecutionPayloadEnvelopesByRoot
            if incoming =>
        {
            OutboundBuffer::Rpc(OutBuffer::new(128))
        }
        _ => OutboundBuffer::Rpc(OutBuffer::new(1)),
    }
}

struct Stream {
    p2p_id: P2pStreamId,
    state: Cell<StreamState>,
    rpc_codec: Option<Box<RpcCodec>>,
    outbound_app_id: Option<u64>,
    out_buffer: OutboundBuffer,
    /// Has work no quinn event re-drives: yielded input, or queued
    /// outbound msgs with the write side idle (mid-write parks are
    /// Writable-driven — flagging those busy-loops until the peer grants
    /// credit). Fresh streams are born flagged — the initial negotiate
    /// write, and bytes delivered with `Opened`, emit no event.
    needs_spin: bool,
    setup_deadline: Option<Instant>,
    created_at: Instant,
    /// Last observed progress (event-driven only — the periodic sweep must
    /// not touch it, or the idle timeout never fires).
    last_activity: Instant,
}

enum SpinResult {
    Ok,
    End,
    /// Gossip stream stalled or over its rate limit: the owner closes the
    /// whole connection.
    Disconnect,
    Protocol(StreamProtocol),
}

impl Stream {
    fn spin<E>(
        &mut self,
        connection: &mut Connection,
        context: &mut Context,
        rpc_codec_pool: &mut RpcCodecPool,
        now: Instant,
        inbound_limits: &mut InboundRateLimits,
        on_event: &mut E,
    ) -> SpinResult
    where
        E: FnMut(crate::NetEvent),
    {
        if self.state.get_mut().in_setup() {
            let deadline = *self.setup_deadline.get_or_insert(now + STREAM_SETUP_TIMEOUT);
            if now >= deadline {
                return self.timed_out("stream setup timeout", connection, on_event);
            }
        }

        // Inbound RPC streams have no state-machine deadline of their own:
        // a starved request read, a response lost before enqueue, or an
        // unacked FIN would otherwise park the stream forever (observed as
        // aged `IncomingRpc` census entries from teku). Idle-based, so a
        // long multi-chunk serve to a slow-but-progressing peer survives.
        if matches!(self.state.get_mut(), StreamState::IncomingRpc { .. }) &&
            now >= self.last_activity + INBOUND_RPC_IDLE_TIMEOUT
        {
            return self.timed_out("inbound rpc timeout", connection, on_event);
        }
        if self.state.get_mut().reading_request() &&
            now >= self.created_at + INBOUND_RPC_REQUEST_TIMEOUT
        {
            return self.timed_out("inbound rpc request timeout", connection, on_event);
        }

        let state = self.state.take();
        // Capture the phase before `spin` consumes `state`, so a stream
        // error/teardown log can report which protocol phase it failed in.
        let state_name = state.name();
        let was_negotiate = matches!(state, StreamState::Negotiate(_));
        let mut io = StreamIoImpl {
            connection,
            outbound: &mut self.out_buffer,
            byte_counters: StreamByteCounters::for_state(&state),
        };

        let result = state.spin(
            &mut io,
            &mut self.p2p_id,
            context,
            self.rpc_codec.as_deref_mut(),
            now,
            inbound_limits,
            on_event,
        );
        let result = match result {
            // Negotiation completion transitions into a state that may
            // already have work — request/response bytes to write, or
            // surplus bytes quinn buffered past the capped negotiate
            // read — with no event armed. Step the successor once.
            Ok(state)
                if was_negotiate &&
                    !matches!(state, StreamState::Negotiate(_) | StreamState::Finished) =>
            {
                if matches!(
                    state,
                    StreamState::IncomingRpc { .. } | StreamState::OutgoingRpc { .. }
                ) {
                    debug_assert!(self.rpc_codec.is_none());
                    let direction = if self.p2p_id.is_incoming() {
                        RpcCodecDirection::Incoming
                    } else {
                        RpcCodecDirection::Outgoing
                    };
                    self.rpc_codec = Some(rpc_codec_pool.acquire(direction));
                }
                io.byte_counters = StreamByteCounters::for_state(&state);
                state.spin(
                    &mut io,
                    &mut self.p2p_id,
                    context,
                    self.rpc_codec.as_deref_mut(),
                    now,
                    inbound_limits,
                    on_event,
                )
            }
            result => result,
        };

        match result {
            Ok(StreamState::Finished) => {
                self.state.replace(StreamState::Finished);
                SpinResult::End
            }
            Ok(state) => {
                silver_log::trace!(id=?self.p2p_id, ?state, "stream state");
                let mut result = SpinResult::Ok;
                // After the negotiate state machine has transitioned past
                // Done (`set_protocol` fires inside `state.spin`), the
                // inbound stream still has an `OutboundBuffer::Unset`.
                // Initialise it the first time we observe a non-Unset
                // protocol so RPC responses have somewhere to land.
                if self.p2p_id.is_incoming() &&
                    matches!(self.out_buffer, OutboundBuffer::Unset) &&
                    self.p2p_id.protocol() != StreamProtocol::Unset
                {
                    self.out_buffer = out_buffer(&self.p2p_id, true);
                    result = SpinResult::Protocol(self.p2p_id.protocol());
                }

                self.state.replace(state);
                result
            }
            Err(e) => {
                if let StreamError::GossipRateLimited { frame_bytes, bytes_per_second } = e {
                    silver_log::warn!(
                        id = ?self.p2p_id,
                        remote = %connection.remote_address(),
                        frame_bytes,
                        bytes_per_second,
                        "inbound gossip rate limit exceeded"
                    );
                    NetworkCounters::GossipRateLimitDisconnect.inc();
                    on_event(NetEvent::InboundRateLimited {
                        p2p_peer: self.p2p_id.peer(),
                        // Only an abusive peer exceeds the gossip backstop:
                        // ban outright rather than on a redial.
                        severity: RpcSeverity::Fatal,
                        offence: RpcOffence::InboundGossipRateLimit,
                    });
                } else if let StreamError::GossipBodySlow = e {
                    NetworkCounters::GossipBodySlowDisconnect.inc();
                    on_event(NetEvent::InboundRateLimited {
                        p2p_peer: self.p2p_id.peer(),
                        // A slow link does this too: a ban takes repeats.
                        severity: RpcSeverity::LowTolerance,
                        offence: RpcOffence::GossipBodySlow,
                    });
                } else {
                    silver_log::error!(
                        id = ?self.p2p_id,
                        protocol = ?self.p2p_id.protocol(),
                        state = state_name,
                        ?e,
                        "stream error"
                    );
                }
                let id = self.p2p_id.stream_id();
                let code = match e {
                    StreamError::ReadResponseTimeout => STREAM_ERR_CODE_RESPONSE_TIMEOUT,
                    StreamError::GossipRateLimited { .. } => STREAM_ERR_CODE_RATE_LIMIT,
                    _ => STREAM_ERR_CODE_PROTOCOL,
                };
                // reset, not finish: see the setup-timeout teardown above.
                let _ = connection.send_stream(id).reset(VarInt::from_u32(code));
                let _ = connection.recv_stream(id).stop(VarInt::from_u32(code));

                // TODO error info.
                on_event(NetEvent::StreamClosed {
                    stream: self.p2p_id,
                    application_id: self.outbound_app_id,
                });
                match e {
                    StreamError::ReadStall => {
                        NetworkCounters::GossipStallDisconnect.inc();
                        SpinResult::Disconnect
                    }
                    StreamError::GossipRateLimited { .. } | StreamError::GossipBodySlow => {
                        SpinResult::Disconnect
                    }
                    _ => SpinResult::End,
                }
            }
        }
    }

    fn timed_out<E>(
        &mut self,
        reason: &'static str,
        connection: &mut Connection,
        on_event: &mut E,
    ) -> SpinResult
    where
        E: FnMut(crate::NetEvent),
    {
        silver_log::warn!(
            id = ?self.p2p_id,
            protocol = ?self.p2p_id.protocol(),
            state = self.state.get_mut().name(),
            reason,
            "stream timeout"
        );
        let id = self.p2p_id.stream_id();
        // reset, not finish: FIN queues behind buffered data the stalled
        // peer isn't draining, so the stream — and its MAX_STREAMS credit —
        // would leak at the QUIC layer.
        let _ =
            connection.send_stream(id).reset(VarInt::from_u32(STREAM_ERR_CODE_RESPONSE_TIMEOUT));
        let _ = connection.recv_stream(id).stop(VarInt::from_u32(STREAM_ERR_CODE_RESPONSE_TIMEOUT));
        on_event(NetEvent::StreamClosed {
            stream: self.p2p_id,
            application_id: self.outbound_app_id,
        });

        SpinResult::End
    }

    /// Earliest instant this stream needs an unprompted poll: setup and
    /// inbound-RPC lifetime budgets, an alloc retry, or the state machine's
    /// own deadline.
    fn wake_deadline(&mut self, now: Instant) -> Option<Instant> {
        let state = self.state.get_mut();
        let deadline = if state.in_setup() {
            self.setup_deadline
        } else if state.reading_request() {
            Some(
                (self.last_activity + INBOUND_RPC_IDLE_TIMEOUT)
                    .min(self.created_at + INBOUND_RPC_REQUEST_TIMEOUT),
            )
        } else if matches!(state, StreamState::IncomingRpc { .. }) {
            Some(self.last_activity + INBOUND_RPC_IDLE_TIMEOUT)
        } else {
            state.deadline()
        };
        if state.awaiting_alloc() {
            let retry = now + ALLOC_RETRY_INTERVAL;
            return Some(deadline.map_or(retry, |d| d.min(retry)));
        }
        deadline
    }

    fn stop_send<E>(
        &mut self,
        error_code: VarInt,
        connection: &mut Connection,
        on_event: &mut E,
    ) -> SpinResult
    where
        E: FnMut(crate::NetEvent),
    {
        let _ = connection.send_stream(self.p2p_id.stream_id()).reset(VarInt::from_u32(0));
        if error_code.into_inner() == STREAM_ERR_CODE_RESPONSE_TIMEOUT as u64 {
            crate::NetworkCounters::RemoteResponseTimeout.inc();
        }
        if self.state.get_mut().is_receive_only(self.p2p_id.protocol()) {
            return SpinResult::Ok;
        }
        // Fully-responded incoming stream: the requester tears down with a
        // (possibly spurious — quinn sends one when the app never read the
        // FIN) STOP_SENDING once it has the response. Normal completion,
        // not misbehaviour; also reclaims the otherwise-leaked Idle stream.
        if self.p2p_id.is_incoming() && self.is_complete() && self.out_buffer.is_empty() {
            return SpinResult::End;
        }
        silver_log::warn!(
            error_code = error_code.into_inner(),
            protocol = ?self.p2p_id.protocol(),
            state = ?self.state.get_mut(),
            "Stop send called in non-receive only state."
        );
        on_event(NetEvent::StreamClosed {
            stream: self.p2p_id,
            application_id: self.outbound_app_id,
        });
        SpinResult::End
    }

    // Unused — see `StreamState::on_close` / `is_complete` for the
    // pending recv-EOF hook these wrappers will be called from.
    #[allow(dead_code)]
    fn on_close<F>(&mut self, emit: &mut F)
    where
        F: FnMut(NetEvent),
    {
        self.state.get_mut().on_close(&self.p2p_id, emit);
    }

    fn is_complete(&mut self) -> bool {
        self.state.get_mut().is_complete()
    }
}

pub(super) enum OutboundBuffer {
    Unset,
    Gossip(OutBuffer<OutboundGossip>),
    Rpc(OutBuffer<AcquiredRpcOutbound>),
    Cluster(OutBuffer<Leased<TRead>>),
}

impl OutboundBuffer {
    fn len(&self) -> usize {
        match self {
            OutboundBuffer::Unset => 0,
            OutboundBuffer::Gossip(out_buffer) => out_buffer.len(),
            OutboundBuffer::Rpc(out_buffer) => out_buffer.len(),
            OutboundBuffer::Cluster(out_buffer) => out_buffer.len(),
        }
    }

    fn is_empty(&self) -> bool {
        match self {
            OutboundBuffer::Unset => true,
            OutboundBuffer::Gossip(out_buffer) => out_buffer.is_empty(),
            OutboundBuffer::Rpc(out_buffer) => out_buffer.is_empty(),
            OutboundBuffer::Cluster(out_buffer) => out_buffer.is_empty(),
        }
    }
}

pub(super) struct OutBuffer<T> {
    msgs: Box<[Option<T>]>,
    /// The size each message was queued with, and their sum.
    sizes: Box<[u32]>,
    pub(super) bytes: usize,
    /// When each message was queued, and when the one taken last was: that
    /// one is being written until the next is asked for.
    queued_at: Box<[Option<Instant>]>,
    in_hand: Option<Instant>,
    len: usize,
    head: usize,
    tail: usize,
}

impl<T> OutBuffer<T> {
    fn new(len: usize) -> Self {
        assert!(len.is_power_of_two());
        let msgs = std::iter::repeat_with(|| None).take(len).collect();
        Self {
            msgs,
            sizes: vec![0; len].into(),
            bytes: 0,
            queued_at: vec![None; len].into(),
            in_hand: None,
            len,
            head: 0,
            tail: 0,
        }
    }

    fn pos(&self, seq: usize) -> usize {
        seq & (self.len - 1)
    }

    fn add_msg(&mut self, msg: T) -> Option<T> {
        self.add_at(msg, 0, None)
    }

    /// `add_msg` for a message of `size` bytes queued at `now`: counted in
    /// `bytes`, and its wait followed, while it is queued.
    fn add_sized(&mut self, msg: T, size: usize, now: Instant) -> Option<T> {
        self.add_at(msg, size, Some(now))
    }

    /// When the oldest message not yet written whole was queued: the one
    /// being written, else the next to be.
    pub(super) fn oldest(&self) -> Option<Instant> {
        self.in_hand.or(self.queued_at[self.pos(self.tail)].filter(|_| !self.is_empty()))
    }

    fn add_at(&mut self, msg: T, size: usize, queued: Option<Instant>) -> Option<T> {
        if self.head - self.tail == self.msgs.len() {
            // Full: pos(head) == pos(tail), so the overwrite below replaces
            // the oldest message. Advance tail with it — otherwise head/tail
            // desync and is_empty() reports non-empty while pop() yields
            // None, leaving the stream flagged needs_spin forever.
            self.tail += 1;
        }
        let at = self.pos(self.head);
        let dropped = self.msgs[at].replace(msg);
        self.bytes = self.bytes - self.sizes[at] as usize + size;
        self.sizes[at] = size as u32;
        self.queued_at[at] = queued;
        self.head += 1;
        dropped
    }

    /// Called when the current read is complete.
    pub(super) fn pop(&mut self) -> Option<T> {
        let at = self.pos(self.tail);
        // The message taken before is written: this one is in hand now.
        self.in_hand = None;
        match self.msgs[at].take() {
            Some(msg) => {
                self.bytes -= std::mem::take(&mut self.sizes[at]) as usize;
                self.in_hand = self.queued_at[at].take();
                self.tail += 1;
                Some(msg)
            }
            None => {
                debug_assert!(self.head == self.tail, "OutBuffer head/tail desync");
                None
            }
        }
    }

    pub(super) fn len(&self) -> usize {
        self.head - self.tail
    }

    pub(super) fn is_empty(&self) -> bool {
        self.head == self.tail
    }
}

#[cfg(test)]
mod backlog_tests {
    use super::*;

    #[test]
    fn the_queue_counts_its_bytes_and_knows_its_oldest() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut queue = OutBuffer::new(2);
        assert_eq!(queue.oldest(), None);
        assert_eq!(queue.add_sized('a', 100, at(1)), None);
        assert_eq!(queue.add_sized('b', 20, at(2)), None);
        assert_eq!((queue.bytes, queue.oldest()), (120, Some(at(1))));
        // Full: the oldest goes, and its bytes with it.
        assert_eq!(queue.add_sized('c', 7, at(3)), Some('a'));
        assert_eq!((queue.bytes, queue.oldest()), (27, Some(at(2))));
        // Taken to be written, a message still waits until the next is asked for.
        assert_eq!(queue.pop(), Some('b'));
        assert_eq!((queue.bytes, queue.oldest()), (7, Some(at(2))));
        assert_eq!(queue.pop(), Some('c'));
        assert_eq!((queue.bytes, queue.oldest()), (0, Some(at(3))));
        assert_eq!((queue.pop(), queue.bytes, queue.oldest()), (None, 0, None));
    }

    #[test]
    fn a_backlog_is_a_wait_not_a_size() {
        let start = Instant::now();
        let ms = Duration::from_millis;
        let marks = BacklogMarks { high: ms(100), low: ms(25) };
        let mut backlog = Backlog::new(marks);
        // Much queued and taken at once: none.
        assert_eq!(backlog.step(start, Some(ms(5)), 10 << 20), None);
        assert_eq!(backlog.step(start, None, 0), None);
        // Little queued and not taken: one, reported once.
        assert_eq!(
            backlog.step(start, Some(marks.high), 900),
            Some(BacklogCrossing { high: true, bytes: 900, drain: ms(0) })
        );
        assert_eq!(backlog.step(start + ms(50), Some(ms(150)), 5000), None);
        assert_eq!(backlog.step(start + ms(60), Some(marks.low), 300), None);
        // Over when nothing has waited long: with the most queued meanwhile.
        let low_crossing = backlog.step(start + ms(70), Some(ms(1)), 100);
        assert_eq!(low_crossing, Some(BacklogCrossing { high: false, bytes: 5000, drain: ms(70) }));
        assert_eq!(backlog.step(start + ms(80), None, 0), None);
        // An empty queue ends one too.
        assert!(backlog.step(start + ms(500), Some(ms(400)), 1).is_some());
        assert_eq!(
            backlog.step(start + ms(900), None, 0),
            Some(BacklogCrossing { high: false, bytes: 1, drain: ms(400) })
        );

        // The marks are the queue's own: a wait under a higher mark is none.
        let mut backlog = Backlog::new(BacklogMarks { high: ms(300), low: ms(10) });
        assert_eq!(backlog.step(start, Some(ms(299)), 900), None);
        assert_eq!(
            backlog.step(start, Some(ms(300)), 900),
            Some(BacklogCrossing { high: true, bytes: 900, drain: ms(0) })
        );
        assert_eq!(backlog.step(start + ms(5), Some(ms(10)), 900), None);
        assert_eq!(
            backlog.step(start + ms(9), Some(ms(9)), 0),
            Some(BacklogCrossing { high: false, bytes: 900, drain: ms(9) })
        );
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, io::Write, net::SocketAddr, sync::Arc, time::Instant};

    use mio::{Poll, Token};
    use quinn_proto::{DatagramEvent, Endpoint, EndpointConfig};
    use silver_common::{
        CacheFrameError, CacheSegment, GOSSIP_EXTENSIONS_ANNOUNCEMENT_FRAME, GossipMsgOut, Keypair,
        MAX_GOSSIP_FRAME_SIZE, P2pSend, RpcOutbound, RpcResponse, RpcResponseOutbound, TCache,
        TCacheId, TCacheProducer, TCacheReader, TCacheTable, TConsumer, TProducer, TReadMode,
        test_util::follow_producer_floor,
    };

    use super::*;
    use crate::{
        p2p::{
            ClusterNodes, P2p,
            inbound_rate_limits::MIN_GOSSIP_FRAME_CHARGE,
            quic::{
                CONNECTION_RECEIVE_WINDOW,
                leased::{GOSSIP_DELIVERY_TIMEOUT, OUTBOUND_LEASE_TICK},
            },
        },
        socket::Socket,
    };

    const TCACHE_BYTES: usize = 64 * 1024;

    #[test]
    fn out_buffer_overflow_keeps_ring_consistent() {
        struct Item(usize);

        let mut buf = OutBuffer::new(4);
        for i in 0..4usize {
            assert!(buf.add_msg(Item(i)).is_none());
        }

        // Two overwrites drop the two oldest messages.
        assert_eq!(buf.add_msg(Item(4)).map(|item| item.0), Some(0));
        assert_eq!(buf.add_msg(Item(5)).map(|item| item.0), Some(1));
        assert_eq!(buf.len(), 4);

        let drained: Vec<_> = std::iter::from_fn(|| buf.pop()).map(|u| u.0).collect();
        assert_eq!(drained, vec![2, 3, 4, 5]);
        assert!(buf.is_empty());
        assert!(buf.pop().is_none());

        // Buffer must remain usable after an overflow episode.
        assert!(buf.add_msg(Item(6)).is_none());
        assert_eq!(buf.pop().map(|u| u.0), Some(6));
        assert!(buf.is_empty());
    }

    #[test]
    fn outbound_lease_wheel_drop_cancels_lease_after_box_moves() {
        let t0 = Instant::now();
        let wheel = Box::new(OutboundLeaseWheel::new(t0));
        let lease = wheel.lease(t0);
        assert_eq!(wheel.active_count(), 1);
        assert_eq!(wheel.deadline(), Some(t0 + GOSSIP_DELIVERY_TIMEOUT));

        // Moving the Box (as the peer map may move `Peer`) does not move the
        // allocation addressed by the lease.
        let moved = wheel;
        assert_eq!(moved.expire(t0 + GOSSIP_DELIVERY_TIMEOUT - Duration::from_nanos(1)), None);
        drop(lease);

        assert_eq!(moved.active_count(), 0);
        assert_eq!(moved.deadline(), None);
        assert_eq!(moved.expire(t0 + GOSSIP_DELIVERY_TIMEOUT), None);
    }

    #[test]
    fn outbound_lease_wheel_expires_retained_lease_and_accepts_late_drop() {
        let t0 = Instant::now();
        let wheel = Box::new(OutboundLeaseWheel::new(t0));
        let released = wheel.lease(t0);
        let retained = wheel.lease(t0);
        drop(released);

        assert_eq!(wheel.active_count(), 1);
        assert_eq!(wheel.expire(t0 + GOSSIP_DELIVERY_TIMEOUT - Duration::from_nanos(1)), None);
        assert_eq!(wheel.expire(t0 + GOSSIP_DELIVERY_TIMEOUT), Some(1));
        assert_eq!(wheel.deadline(), None, "a terminal wheel must not re-arm");

        // Connection teardown can release Quinn's owner after we detect the
        // timeout. Its original bucket remains live until that drop.
        drop(retained);
        assert_eq!(wheel.active_count(), 0);
    }

    #[test]
    fn outbound_lease_wheel_rounds_expiry_up_to_tick() {
        let t0 = Instant::now();
        let wheel = Box::new(OutboundLeaseWheel::new(t0));
        let acquired = t0 + Duration::from_millis(1);
        let lease = wheel.lease(acquired);
        let rounded_deadline = t0 + GOSSIP_DELIVERY_TIMEOUT + OUTBOUND_LEASE_TICK;

        assert_eq!(wheel.deadline(), Some(rounded_deadline));
        assert_eq!(wheel.expire(rounded_deadline - Duration::from_nanos(1)), None);
        assert_eq!(wheel.expire(rounded_deadline), Some(1));
        drop(lease);
    }

    #[test]
    fn outbound_lease_wheel_rebases_before_first_lease_after_idle() {
        let t0 = Instant::now();
        let wheel = Box::new(OutboundLeaseWheel::new(t0));
        let after_idle = t0 + Duration::from_secs(60);

        assert_eq!(wheel.expire(after_idle), None);
        let lease = wheel.lease(after_idle);
        assert_eq!(wheel.deadline(), Some(after_idle + GOSSIP_DELIVERY_TIMEOUT));
        drop(lease);
    }

    #[test]
    fn leased_child_keeps_the_enqueue_deadline_after_root_drops() {
        let t0 = Instant::now();
        let wheel = Box::new(OutboundLeaseWheel::new(t0));
        let root = wheel.leased(1u8, t0);
        assert_eq!(wheel.expire(t0 + GOSSIP_DELIVERY_TIMEOUT / 2), None);
        let child = root.child(2u8);

        assert_eq!(wheel.active_count(), 2);
        assert_eq!(wheel.deadline(), Some(t0 + GOSSIP_DELIVERY_TIMEOUT));
        drop(root);
        assert_eq!(wheel.active_count(), 1);
        assert_eq!(wheel.deadline(), Some(t0 + GOSSIP_DELIVERY_TIMEOUT));

        drop(child);
        assert_eq!(wheel.active_count(), 0);
        assert_eq!(wheel.deadline(), None);
    }

    #[test]
    fn out_buffer_overflow_releases_evicted_delivery_lease() {
        let t0 = Instant::now();
        let wheel = Box::new(OutboundLeaseWheel::new(t0));
        let mut buffer = OutBuffer::new(2);

        assert!(buffer.add_msg(wheel.leased(1u8, t0)).is_none());
        assert!(buffer.add_msg(wheel.leased(2u8, t0)).is_none());
        assert_eq!(wheel.active_count(), 2);

        let evicted = buffer.add_msg(wheel.leased(3u8, t0)).unwrap();
        assert_eq!(*evicted, 1);
        assert_eq!(wheel.active_count(), 3);
        drop(evicted);
        assert_eq!(wheel.active_count(), 2, "dropping the evicted message releases its lease");

        drop(buffer);
        assert_eq!(wheel.active_count(), 0);
    }

    /// Per-peer test plumbing. Owns the four tcaches plus the `Context`
    /// passed into `Peer::spin`.
    struct PeerHarness {
        context: Context,
        rpc_codec_pool: RpcCodecPool,
        /// Tail-reads inbound gossip frames (the network's `gossip_producer`
        /// writes here).
        gossip_in_consumer: TConsumer,
        /// Test enqueues outbound gossip payloads here. The network's
        /// reader reads via random access.
        gossip_out_producer: TProducer,
        rpc_out_producer: TProducer,
        cluster_out_producer: TProducer,
        columns: TProducer,
        /// Bytes received per stream — extracted from inbound frames in
        /// `drain_inbound`.
        received: HashMap<P2pStreamId, Vec<u8>>,
    }

    impl PeerHarness {
        fn new() -> Self {
            Self::with_cluster_size(TCACHE_BYTES)
        }

        fn with_cluster_size(cluster_bytes: usize) -> Self {
            let gossip_in_p = TCache::producer(TCacheId::NetworkIngress, TCACHE_BYTES);
            let gossip_in_c = gossip_in_p.cache_ref().consumer("peer_gossip_in").unwrap();
            let gossip_out_p = TCache::producer(TCacheId::ControlGossip, TCACHE_BYTES);
            let rpc_in_p = TCache::producer(TCacheId::NetworkProcessing, TCACHE_BYTES);
            let rpc_out_producer = TCache::producer(TCacheId::StorageDelivery, TCACHE_BYTES);
            let cluster_in = TCache::producer(TCacheId::ClusterInbound, cluster_bytes);
            let cluster_out_producer = TCache::producer(TCacheId::ClusterOutbound, cluster_bytes);
            let columns = TCache::producer(TCacheId::ControlSlot, 1 << 16);
            let tcaches = TCacheTable::from_iter(
                [&gossip_out_p, &rpc_out_producer, &cluster_out_producer, &columns]
                    .map(|p| p.cache_ref()),
            );
            let mut reader = TCacheReader::new(tcaches);
            reader
                .open(TCacheId::ControlGossip, "peer_gossip_out", TReadMode::SlidingManualFree)
                .unwrap();
            reader
                .open(TCacheId::StorageDelivery, "peer_rpc_out", TReadMode::SlidingManualFree)
                .unwrap();
            reader.open(TCacheId::ClusterOutbound, "peer_cluster_out", TReadMode::Strict).unwrap();

            Self {
                context: Context {
                    gossip_producer: gossip_in_p,
                    rpc_producer: rpc_in_p,
                    identify: None,
                    cluster_nodes: None,
                    cluster_inbound_producer: cluster_in,
                    evict_ingress: None,
                    partial_columns: false,
                    reader,
                },
                rpc_codec_pool: RpcCodecPool::default(),
                gossip_in_consumer: gossip_in_c,
                gossip_out_producer: gossip_out_p,
                rpc_out_producer,
                cluster_out_producer,
                columns,
                received: HashMap::new(),
            }
        }

        fn reopen(&mut self, id: TCacheId, mode: TReadMode) {
            self.context.reader.close(id);
            self.context.reader.open(id, "", mode).unwrap();
        }

        /// Stage `payload` for outbound delivery on `stream_id`. Reserves
        /// space in the gossip-out tcache, copies the payload, then queues
        /// the `TCacheRead` so the gossip-out state machine can pick it up.
        fn send_gossip(&mut self, _stream_id: P2pStreamId, payload: &[u8], peer: &mut Peer) {
            let mut prefix = [0u8; 10];
            let prefix_len = silver_common::encode_varint(payload.len() as u64, &mut prefix)
                .expect("varint encode");
            let mut res = self
                .gossip_out_producer
                .reserve(prefix_len + payload.len(), true)
                .expect("tcache full");
            res.write_all(&prefix[..prefix_len]).unwrap();
            res.write_all(payload).unwrap();
            assert!(res.is_committed());
            let read = self.context.reader.acquire(res.read());
            peer.send_gossip(
                read,
                GossipTraffic::CONTROL,
                &mut self.rpc_codec_pool,
                Instant::now(),
            );
        }

        fn send_cluster(&mut self, payload: &[u8], peer: &mut Peer) -> SendResult {
            let mut reservation = self.cluster_out_producer.reserve(payload.len(), true).unwrap();
            reservation.write_all(payload).unwrap();
            let read = self.context.reader.acquire_strict(reservation.read()).unwrap();
            peer.send_cluster(read, &mut self.rpc_codec_pool)
        }

        /// Pull all newly-arrived inbound frames out of the consumer and
        /// merge into `received`. Each frame is `[P2pStreamId | body]`.
        fn drain_inbound(&mut self) {
            while let Ok((data, _)) = self.gossip_in_consumer.read() {
                let id_bytes = &data[..size_of::<P2pStreamId>()];
                let id: &P2pStreamId = id_bytes.into();
                let body = &data[size_of::<P2pStreamId>()..];
                self.received.entry(*id).or_default().extend_from_slice(body);
                self.gossip_in_consumer.free();
            }
        }
    }

    /// Two endpoints + peers connected via in-memory datagram shuttle.
    struct PeerPair {
        client_ep: Endpoint,
        server_ep: Endpoint,
        client_peer: Peer,
        server_peer: Peer,
        client_addr: SocketAddr,
        server_addr: SocketAddr,
    }

    impl PeerPair {
        fn into_client(self) -> P2p {
            let keypair = Keypair::from_secret(&[2u8; 32]).unwrap();
            let mut endpoint = P2p::new(
                keypair,
                self.client_ep,
                16,
                FxHashMap::default(),
                InboundLimits::default(),
                super::super::TolerantCubicConfig::default(),
                BacklogMarks::default(),
            );
            endpoint.peers.insert(self.client_peer.handle, self.client_peer);
            endpoint
        }

        fn new() -> Self {
            let server_addr: SocketAddr = "127.0.0.1:5000".parse().unwrap();
            let client_addr: SocketAddr = "127.0.0.1:5001".parse().unwrap();
            let now = Instant::now();

            let server_kp = Keypair::from_secret(&[1u8; 32]).unwrap();
            let client_kp = Keypair::from_secret(&[2u8; 32]).unwrap();
            let congestion = super::super::TolerantCubicConfig::default();

            let server_config =
                super::super::create_server_config(&server_kp, &congestion).unwrap();
            let mut server_ep = Endpoint::new(
                Arc::new(EndpointConfig::default()),
                Some(Arc::new(server_config)),
                false,
                None,
            );

            let mut client_ep =
                Endpoint::new(Arc::new(EndpointConfig::default()), None, false, None);

            let client_config = super::super::create_client_config(
                &client_kp,
                Some(server_kp.peer_id()),
                &congestion,
            )
            .unwrap();
            let (client_handle, client_conn) =
                client_ep.connect(now, client_config, server_addr, "x").unwrap();
            let mut client_peer = Peer::new(
                client_handle,
                client_conn,
                0,
                PeerId::default(),
                InboundLimits::default(),
                BacklogMarks::default(),
            );

            let mut buf = Vec::new();
            let mut scratch = vec![0u8; 2048];
            let mut server_peer: Option<Peer> = None;

            while let Some(tx) = client_peer.transmit(now, 1, &mut buf) {
                let data = bytes::BytesMut::from(&buf[..tx.size]);
                buf.clear();
                if let Some(event) =
                    server_ep.handle(now, client_addr, None, None, data, &mut scratch)
                {
                    match event {
                        DatagramEvent::NewConnection(incoming) => {
                            let (handle, conn) =
                                server_ep.accept(incoming, now, &mut scratch, None).unwrap();
                            server_peer = Some(Peer::new(
                                handle,
                                conn,
                                0,
                                PeerId::default(),
                                InboundLimits::default(),
                                BacklogMarks::default(),
                            ));
                        }
                        DatagramEvent::ConnectionEvent(_, ce) => {
                            if let Some(ref mut p) = server_peer {
                                p.event(ce);
                            }
                        }
                        _ => {}
                    }
                }
            }

            let mut pair = Self {
                client_ep,
                server_ep,
                client_peer,
                server_peer: server_peer.expect("server never received initial packet"),
                client_addr,
                server_addr,
            };

            // Pump until both sides are connected.
            let mut client_h = PeerHarness::new();
            let mut server_h = PeerHarness::new();
            let mut client_connected = false;
            let mut server_connected = false;
            for _ in 0..100 {
                {
                    let mut ccb = |e: NetEvent| {
                        if matches!(e, NetEvent::PeerConnected { .. }) {
                            client_connected = true;
                        }
                    };
                    let mut scb = |e: NetEvent| {
                        if matches!(e, NetEvent::PeerConnected { .. }) {
                            server_connected = true;
                        }
                    };
                    pair.step(now, &mut client_h, &mut server_h, &mut ccb, &mut scb);
                }
                if client_connected && server_connected {
                    break;
                }
            }

            pair
        }

        fn step<CE, SE>(
            &mut self,
            now: Instant,
            client_h: &mut PeerHarness,
            server_h: &mut PeerHarness,
            client_on_event: &mut CE,
            server_on_event: &mut SE,
        ) where
            CE: FnMut(NetEvent),
            SE: FnMut(NetEvent),
        {
            self.step_inner(now, client_h, server_h, client_on_event, server_on_event, true)
        }

        /// `drain: false` leaves inbound frames unread so tests can hold the
        /// gossip-in tcache full.
        fn step_inner<CE, SE>(
            &mut self,
            now: Instant,
            client_h: &mut PeerHarness,
            server_h: &mut PeerHarness,
            client_on_event: &mut CE,
            server_on_event: &mut SE,
            drain: bool,
        ) where
            CE: FnMut(NetEvent),
            SE: FnMut(NetEvent),
        {
            let mut buf = Vec::new();
            let mut scratch = vec![0u8; 2048];

            for _ in 0..20 {
                let mut progress = false;

                while let Some(tx) = self.client_peer.transmit(now, 1, &mut buf) {
                    progress = true;
                    let data = bytes::BytesMut::from(&buf[..tx.size]);
                    buf.clear();
                    if let Some(event) =
                        self.server_ep.handle(now, self.client_addr, None, None, data, &mut scratch)
                    {
                        if let DatagramEvent::ConnectionEvent(_, ce) = event {
                            self.server_peer.event(ce);
                        }
                    }
                }

                while let Some(tx) = self.server_peer.transmit(now, 1, &mut buf) {
                    progress = true;
                    let data = bytes::BytesMut::from(&buf[..tx.size]);
                    buf.clear();
                    if let Some(event) =
                        self.client_ep.handle(now, self.server_addr, None, None, data, &mut scratch)
                    {
                        if let DatagramEvent::ConnectionEvent(_, ce) = event {
                            self.client_peer.event(ce);
                        }
                    }
                }

                {
                    let mut cb = |h, e| self.client_ep.handle_event(h, e);
                    self.client_peer.spin(
                        now,
                        &mut cb,
                        &mut client_h.context,
                        client_on_event,
                        &FxHashSet::default(),
                        &mut client_h.rpc_codec_pool,
                    );
                }
                {
                    let mut cb = |h, e| self.server_ep.handle_event(h, e);
                    self.server_peer.spin(
                        now,
                        &mut cb,
                        &mut server_h.context,
                        server_on_event,
                        &FxHashSet::default(),
                        &mut server_h.rpc_codec_pool,
                    );
                }

                if drain {
                    client_h.drain_inbound();
                    server_h.drain_inbound();
                }

                if !progress {
                    break;
                }
            }
        }
    }

    /// Gossip streams always negotiate meshsub 1.3, so the extensions
    /// announcement precedes the first payload on every stream.
    fn announced(payload: &[u8]) -> Vec<u8> {
        [&GOSSIP_EXTENSIONS_ANNOUNCEMENT_FRAME[1..], payload].concat()
    }

    fn wait_for<F: FnMut(&PeerHarness, &PeerHarness) -> bool>(
        pair: &mut PeerPair,
        client_h: &mut PeerHarness,
        server_h: &mut PeerHarness,
        max: usize,
        mut cond: F,
    ) {
        // Time advances 1ms per step so quinn's delayed-ACK timer fires;
        // frozen time made ACK-driven effects (lease release, acked FIN)
        // depend on the immediate-ack packet parity. Bounded well under
        // every live timeout (smallest: GOODBYE_LINGER, 1s).
        let t0 = Instant::now();
        for i in 0..max {
            let mut noop_c = |_: NetEvent| {};
            let mut noop_s = |_: NetEvent| {};
            pair.step(
                t0 + Duration::from_millis(i as u64),
                client_h,
                server_h,
                &mut noop_c,
                &mut noop_s,
            );
            if cond(client_h, server_h) {
                break;
            }
        }
    }

    #[test]
    fn stream_setup_timeout_reaps_unnegotiated_stream() {
        let mut client_h = PeerHarness::new();
        let mut pair = PeerPair::new();

        let t0 = Instant::now();
        pair.client_peer.open_stream(StreamProtocol::Ping).unwrap();

        let PeerPair { client_ep, client_peer, .. } = &mut pair;
        let mut cb = |h, e| client_ep.handle_event(h, e);
        let closed = Cell::new(0usize);
        let mut on_event = |e: NetEvent| {
            if matches!(e, NetEvent::StreamClosed { .. }) {
                closed.set(closed.get() + 1);
            }
        };

        client_peer.spin(
            t0,
            &mut cb,
            &mut client_h.context,
            &mut on_event,
            &FxHashSet::default(),
            &mut client_h.rpc_codec_pool,
        );
        assert_eq!(client_peer.streams.len(), 1);

        client_peer.spin(
            t0 + STREAM_SETUP_TIMEOUT / 2,
            &mut cb,
            &mut client_h.context,
            &mut on_event,
            &FxHashSet::default(),
            &mut client_h.rpc_codec_pool,
        );
        assert_eq!(client_peer.streams.len(), 1);
        assert_eq!(closed.get(), 0);

        client_peer.spin(
            t0 + STREAM_SETUP_TIMEOUT + Duration::from_secs(1),
            &mut cb,
            &mut client_h.context,
            &mut on_event,
            &FxHashSet::default(),
            &mut client_h.rpc_codec_pool,
        );
        assert!(client_peer.streams.is_empty());
        assert_eq!(closed.get(), 1);
    }

    #[test]
    fn stopped_outbound_goodbye_closes_connection() {
        let mut client_h = PeerHarness::new();
        let mut pair = PeerPair::new();
        let now = Instant::now();
        let stream = pair.client_peer.open_stream(StreamProtocol::Goodbye).unwrap();

        let mut on_event = |_: NetEvent| {};
        pair.client_peer.handle_stream_event(
            quinn_proto::StreamEvent::Stopped { id: stream, error_code: VarInt::from_u32(0) },
            now,
            &mut client_h.context,
            &mut client_h.rpc_codec_pool,
            &mut on_event,
        );

        assert!(pair.client_peer.connection.is_closed());
        assert!(!pair.client_peer.streams.contains_key(&stream));
    }

    #[test]
    fn stopped_outbound_gossip_keeps_connection_open() {
        let mut client_h = PeerHarness::new();
        let mut pair = PeerPair::new();
        let now = Instant::now();
        let stream = pair.client_peer.open_stream(StreamProtocol::GossipSub).unwrap();

        let mut on_event = |_: NetEvent| {};
        pair.client_peer.handle_stream_event(
            quinn_proto::StreamEvent::Stopped { id: stream, error_code: VarInt::from_u32(0) },
            now,
            &mut client_h.context,
            &mut client_h.rpc_codec_pool,
            &mut on_event,
        );

        assert!(!pair.client_peer.connection.is_closed());
        assert!(!pair.client_peer.streams.contains_key(&stream));
    }

    #[test]
    fn transport_refuses_uni_streams_and_datagrams() {
        let mut pair = PeerPair::new();
        let connection = &mut pair.client_peer.connection;

        assert!(connection.streams().open(Dir::Uni).is_none());
        assert!(connection.datagrams().max_size().is_none());
    }

    #[test]
    fn transport_caps_connection_receive_window() {
        let mut pair = PeerPair::new();
        let connection = &mut pair.client_peer.connection;
        connection.set_send_window(u64::MAX);

        let chunk = vec![0u8; 1 << 20];
        let mut accepted = 0;
        for _ in 0..32 {
            let id = connection.streams().open(Dir::Bi).unwrap();
            accepted += connection.send_stream(id).write(&chunk).unwrap_or(0);
        }
        assert_eq!(accepted as u64, CONNECTION_RECEIVE_WINDOW.into_inner());
    }

    #[test]
    fn cluster_frames_above_u16_size_round_trip_and_preserve_the_next_frame() {
        let mut client_h = PeerHarness::with_cluster_size(1 << 20);
        let mut server_h = PeerHarness::with_cluster_size(1 << 20);
        let mut pair = PeerPair::new();
        let client_key = Keypair::from_secret(&[2; 32]).unwrap();
        let server_key = Keypair::from_secret(&[1; 32]).unwrap();
        let mut client_nodes = ClusterNodes::default();
        client_nodes.set_member(2, server_key.peer_id());
        client_nodes.connected(pair.client_peer.id());
        client_h.context.cluster_nodes = Some(client_nodes);
        let mut server_nodes = ClusterNodes::default();
        server_nodes.set_member(1, client_key.peer_id());
        server_nodes.connected(pair.server_peer.id());
        server_h.context.cluster_nodes = Some(server_nodes);

        let body = vec![0x79; 128 * 1024];
        assert!(matches!(client_h.send_cluster(&body, &mut pair.client_peer), SendResult::Ok));
        assert!(matches!(client_h.send_cluster(b"next", &mut pair.client_peer), SendResult::Ok));
        let now = Instant::now();
        let mut received = Vec::new();
        for tick in 0..500 {
            pair.step(
                now + Duration::from_millis(tick * 2),
                &mut client_h,
                &mut server_h,
                &mut |_| {},
                &mut |event| {
                    if let NetEvent::Cluster { raft_id, msg, .. } = event {
                        assert_eq!(raft_id, 1);
                        received.push(msg);
                    }
                },
            );
            if received.len() == 2 {
                break;
            }
        }
        assert_eq!(received.len(), 2);
        let producer = &server_h.context.cluster_inbound_producer;
        assert_eq!(producer.read_buffer(received[0]).unwrap(), body);
        assert_eq!(producer.read_buffer(received[1]).unwrap(), b"next");
        assert!(!pair.client_peer.is_closed());
        assert!(!pair.server_peer.is_closed());
    }

    #[test]
    fn removed_member_cluster_stream_delivers_nothing_more() {
        let mut client_h = PeerHarness::new();
        let mut server_h = PeerHarness::new();
        let mut pair = PeerPair::new();
        let client_key = Keypair::from_secret(&[2; 32]).unwrap();
        let server_key = Keypair::from_secret(&[1; 32]).unwrap();
        let mut client_nodes = ClusterNodes::default();
        client_nodes.set_member(2, server_key.peer_id());
        client_nodes.connected(pair.client_peer.id());
        client_h.context.cluster_nodes = Some(client_nodes);
        let mut server_nodes = ClusterNodes::default();
        server_nodes.set_member(1, client_key.peer_id());
        server_nodes.connected(pair.server_peer.id());
        server_h.context.cluster_nodes = Some(server_nodes);

        let now = Instant::now();
        let mut received = 0;
        let mut closed = false;
        let step = |pair: &mut PeerPair,
                    client_h: &mut PeerHarness,
                    server_h: &mut PeerHarness,
                    received: &mut usize,
                    closed: &mut bool| {
            for tick in 0..100 {
                pair.step(
                    now + Duration::from_millis(tick * 2),
                    client_h,
                    server_h,
                    &mut |_| {},
                    &mut |event| match event {
                        NetEvent::Cluster { .. } => *received += 1,
                        NetEvent::StreamClosed { stream, .. }
                            if stream.protocol() == StreamProtocol::Cluster =>
                        {
                            *closed = true
                        }
                        _ => {}
                    },
                );
            }
        };
        assert!(matches!(client_h.send_cluster(b"before", &mut pair.client_peer), SendResult::Ok));
        step(&mut pair, &mut client_h, &mut server_h, &mut received, &mut closed);
        assert_eq!((received, closed), (1, false));

        server_h.context.cluster_nodes.as_mut().unwrap().remove(1);
        let _ = client_h.send_cluster(b"after", &mut pair.client_peer);
        step(&mut pair, &mut client_h, &mut server_h, &mut received, &mut closed);
        assert_eq!((received, closed), (1, true));
    }

    #[test]
    fn stopped_cluster_stream_reopens_and_shutdown_clears_it() {
        let mut client_h = PeerHarness::new();
        let mut pair = PeerPair::new();
        let now = Instant::now();

        assert!(matches!(client_h.send_cluster(b"first", &mut pair.client_peer), SendResult::Ok));
        let stream = pair.client_peer.cluster_stream.unwrap();
        assert_eq!(pair.client_peer.outbound_lease_wheel.active_count(), 1);

        let other_stream = pair.client_peer.open_stream(StreamProtocol::Ping).unwrap();
        pair.client_peer.remove_stream(other_stream, &mut client_h.rpc_codec_pool);
        assert_eq!(pair.client_peer.cluster_stream, Some(stream));

        pair.client_peer.handle_stream_event(
            quinn_proto::StreamEvent::Stopped { id: stream, error_code: VarInt::from_u32(0) },
            now,
            &mut client_h.context,
            &mut client_h.rpc_codec_pool,
            &mut |_| {},
        );

        assert!(!pair.client_peer.is_closed());
        assert!(!pair.client_peer.streams.contains_key(&stream));
        assert_eq!(pair.client_peer.cluster_stream, None);
        assert_eq!(pair.client_peer.outbound_lease_wheel.active_count(), 0);

        assert!(matches!(client_h.send_cluster(b"second", &mut pair.client_peer), SendResult::Ok));
        let replacement = pair.client_peer.cluster_stream.unwrap();
        assert_ne!(replacement, stream);
        assert!(pair.client_peer.streams.contains_key(&replacement));

        pair.client_peer.shutdown(now, &mut client_h.rpc_codec_pool);
        assert!(pair.client_peer.is_closed());
        assert!(pair.client_peer.streams.is_empty());
        assert_eq!(pair.client_peer.cluster_stream, None);
        assert_eq!(pair.client_peer.outbound_lease_wheel.active_count(), 0);
    }

    #[test]
    fn poll_cleans_cluster_routes_for_local_and_remote_closes() {
        for local_close in [true, false] {
            let mut client_h = PeerHarness::new();
            let mut server_h = PeerHarness::new();
            let mut pair = PeerPair::new();
            let now = Instant::now();
            let server_keypair = Keypair::from_secret(&[1; 32]).unwrap();
            let client_keypair = Keypair::from_secret(&[2; 32]).unwrap();
            let mut nodes = ClusterNodes::default();
            nodes.set_member(7, server_keypair.peer_id());
            nodes.connected(pair.client_peer.id());
            let handle = pair.client_peer.handle;
            client_h.context.cluster_nodes = Some(nodes);
            assert_eq!(client_h.context.cluster_peer(7), Some(PeerConnectionId::new(handle.0, 0)));
            assert_eq!(client_h.context.raft_id(PeerConnectionId::new(handle.0, 0)), Some(7));

            if !local_close {
                pair.server_peer.shutdown(now, &mut server_h.rpc_codec_pool);
                pair.step(now, &mut client_h, &mut server_h, &mut |_| {}, &mut |_| {});
                assert!(pair.client_peer.is_closed());
            }

            let PeerPair { client_ep, client_peer, .. } = pair;
            let mut p2p = P2p::new(
                client_keypair,
                client_ep,
                16,
                FxHashMap::default(),
                InboundLimits::default(),
                super::super::TolerantCubicConfig::default(),
                BacklogMarks::default(),
            );
            p2p.peers.insert(handle, client_peer);
            if local_close {
                p2p.disconnect(PeerConnectionId::new(handle.0, 0), now);
            }

            let poll = Poll::new().unwrap();
            let mut socket = Socket::new("127.0.0.1:0".parse().unwrap(), &poll, Token(0)).unwrap();
            p2p.poll(now, &poll, &mut socket, &mut client_h.context, &mut |_| {});
            assert_eq!(client_h.context.cluster_peer(7), None);
            assert_eq!(client_h.context.raft_id(PeerConnectionId::new(handle.0, 0)), None);
            assert!(p2p.peers.contains_key(&handle), "cleanup must precede the drained reap");

            let after_drain = now + Duration::from_secs(60);
            p2p.poll(after_drain, &poll, &mut socket, &mut client_h.context, &mut |_| {});
            assert!(!p2p.peers.contains_key(&handle));

            let non_member = Keypair::from_secret(&[3; 32]).unwrap().peer_id();
            p2p.connect(non_member, "127.0.0.1:5000".parse().unwrap(), after_drain).unwrap();
            assert_eq!(p2p.peers[&handle].id().peer_id, non_member);
            assert_eq!(client_h.context.raft_id(PeerConnectionId::new(handle.0, 0)), None);
        }
    }

    /// A member added while its connection is open is a cluster link at once,
    /// not only after it reconnects.
    #[test]
    fn member_set_on_an_open_connection_maps_it() {
        let client_h = PeerHarness::new();
        let pair = PeerPair::new();
        let handle = pair.client_peer.handle;
        let server = Keypair::from_secret(&[1; 32]).unwrap().peer_id();
        let mut context = client_h.context;
        context.cluster_nodes = Some(ClusterNodes::default());

        let PeerPair { client_ep, client_peer, .. } = pair;
        let client_keypair = Keypair::from_secret(&[2; 32]).unwrap();
        let mut p2p = P2p::new(
            client_keypair,
            client_ep,
            16,
            FxHashMap::default(),
            InboundLimits::default(),
            super::super::TolerantCubicConfig::default(),
            BacklogMarks::default(),
        );
        p2p.peers.insert(handle, client_peer);
        assert_eq!(context.raft_id(PeerConnectionId::new(handle.0, 0)), None);

        p2p.ban_peer(server, Instant::now());
        p2p.set_cluster_member(&mut context, 7, server, "127.0.0.1:9000".parse().unwrap());
        assert_eq!(context.raft_id(PeerConnectionId::new(handle.0, 0)), Some(7));
        assert!(!p2p.banned.contains(&server), "a member's key is never refused");
        p2p.remove_cluster_member(&mut context, 7);
        assert_eq!(context.raft_id(PeerConnectionId::new(handle.0, 0)), None);
    }

    /// Both sides enable meshsub 1.3: the stream negotiates 1.3 and the
    /// extensions announcement is the first RPC, ahead of queued gossip.
    #[test]
    fn meshsub_13_announces_before_first_gossip() {
        let mut client_h = PeerHarness::new();
        let mut server_h = PeerHarness::new();
        let mut pair = PeerPair::new();

        let stream_id =
            P2pStreamId::new(PeerConnectionId::new(0, 0), 0, StreamProtocol::GossipSub, false);
        client_h.send_gossip(stream_id, b"ping", &mut pair.client_peer);
        let want = [&GOSSIP_EXTENSIONS_ANNOUNCEMENT_FRAME[1..], b"ping"].concat();
        wait_for(&mut pair, &mut client_h, &mut server_h, 200, |_, s| {
            s.received.values().any(|bytes| bytes.len() >= want.len())
        });
        let received = server_h.received.values().next().expect("gossip stream bytes");
        assert_eq!(received, &want);
    }

    /// Closing drops stream state (and the queued acquires in its buffers)
    /// immediately on both ends — locally at `shutdown`, remotely on
    /// `ConnectionLost` — instead of holding it until the drained reap, and
    /// a send into a closing connection is refused rather than misreported
    /// as stream-credit exhaustion.
    #[test]
    fn closing_connection_refuses_sends_and_drops_streams() {
        let mut client_h = PeerHarness::new();
        let mut server_h = PeerHarness::new();
        let now = Instant::now();
        let mut pair = PeerPair::new();

        let sid = pair.client_peer.open_stream(StreamProtocol::GossipSub).unwrap();
        let stream_id = P2pStreamId::new(
            pair.client_peer.id.connection,
            sid.into(),
            StreamProtocol::GossipSub,
            false,
        );
        client_h.send_gossip(stream_id, b"ping", &mut pair.client_peer);
        wait_for(&mut pair, &mut client_h, &mut server_h, 200, |_, s| !s.received.is_empty());
        assert!(!pair.server_peer.streams.is_empty(), "server holds the inbound gossip stream");

        pair.client_peer.shutdown(now, &mut client_h.rpc_codec_pool);
        assert!(pair.client_peer.streams.is_empty(), "local close drops streams at once");
        assert!(pair.client_peer.outbound_gossip.is_none());
        let mut res = client_h.gossip_out_producer.reserve(4, true).unwrap();
        res.write_all(b"late").unwrap();
        let late = client_h.context.reader.acquire(res.read());
        assert!(matches!(
            pair.client_peer.send_gossip(
                late,
                GossipTraffic::CONTROL,
                &mut client_h.rpc_codec_pool,
                Instant::now()
            ),
            SendResult::ConnectionClosing
        ));
        assert!(pair.client_peer.streams.is_empty(), "refused send opens nothing");

        let mut noop_c = |_: NetEvent| {};
        let mut noop_s = |_: NetEvent| {};
        for _ in 0..200 {
            pair.step(now, &mut client_h, &mut server_h, &mut noop_c, &mut noop_s);
            if pair.server_peer.connection.is_closed() {
                break;
            }
        }
        assert!(pair.server_peer.connection.is_closed(), "CONNECTION_CLOSE must reach the server");
        assert!(pair.server_peer.streams.is_empty(), "connection loss drops the server's streams");
    }

    #[test]
    fn gossip_rate_limit_closes_connection_and_reports_misbehaviour() {
        let before = NetworkCounters::GossipRateLimitDisconnect.get();
        for protocol in [StreamProtocol::GossipSub, StreamProtocol::GossipSubV13] {
            let mut client_h = PeerHarness::new();
            let mut server_h = PeerHarness::new();
            let mut pair = PeerPair::new();
            let now = Instant::now();
            let announcement_charge = if protocol == StreamProtocol::GossipSubV13 {
                GOSSIP_EXTENSIONS_ANNOUNCEMENT_FRAME.len().max(MIN_GOSSIP_FRAME_CHARGE)
            } else {
                0
            };
            pair.server_peer.inbound_limits = InboundRateLimits::new(
                InboundLimits { gossip_bytes_per_second: 100, ..InboundLimits::default() },
                now,
            );
            assert!(pair.server_peer.inbound_limits.admit_gossip(
                MAX_GOSSIP_FRAME_SIZE + 10 - announcement_charge - MIN_GOSSIP_FRAME_CHARGE,
                now,
            ));
            let first = pair.client_peer.open_stream(protocol).unwrap();
            pair.client_peer.outbound_gossip = Some(first);
            let stream_id =
                P2pStreamId::new(PeerConnectionId::new(0, 0), first.into(), protocol, false);
            client_h.send_gossip(stream_id, b"first", &mut pair.client_peer);
            for _ in 0..200 {
                pair.step(now, &mut client_h, &mut server_h, &mut |_| {}, &mut |_| {});
                if server_h.received.values().any(|bytes| bytes.ends_with(b"first")) {
                    break;
                }
            }
            assert!(server_h.received.values().any(|bytes| bytes.ends_with(b"first")));
            let admitted = server_h.context.gossip_producer.next_seq();

            let mut limited = Vec::new();
            client_h.send_gossip(stream_id, b"excess", &mut pair.client_peer);
            for _ in 0..200 {
                pair.step(now, &mut client_h, &mut server_h, &mut |_| {}, &mut |event| {
                    if let NetEvent::InboundRateLimited {
                        p2p_peer,
                        severity: RpcSeverity::Fatal,
                        offence: RpcOffence::InboundGossipRateLimit,
                    } = event
                    {
                        limited.push(p2p_peer);
                    }
                });
                if !limited.is_empty() {
                    break;
                }
            }
            assert_eq!(limited, [pair.server_peer.id.connection], "{protocol:?}");
            assert!(pair.server_peer.connection.is_closed(), "breach closes the connection");
            assert!(pair.server_peer.streams.is_empty());
            assert_eq!(server_h.context.gossip_producer.next_seq(), admitted);
        }
        assert!(NetworkCounters::GossipRateLimitDisconnect.get() >= before + 2);
    }

    /// A gossip body behind its minimum rate (here: the server's inbound
    /// frame parked mid-body past its deadline) closes the connection rather
    /// than just the stream, and is reported as misbehaviour.
    #[test]
    fn gossip_stall_closes_connection() {
        use crate::p2p::streams::{
            gossip_in::{BodyProgress, GOSSIP_BODY_GRACE, GossipReadState},
            gossip_out::GossipWriteState,
        };

        let mut client_h = PeerHarness::new();
        let mut server_h = PeerHarness::new();
        let mut pair = PeerPair::new();

        let sid = pair.client_peer.open_stream(StreamProtocol::GossipSub).unwrap();
        pair.client_peer.outbound_gossip = Some(sid);
        let stream_id = P2pStreamId::new(
            pair.client_peer.id.connection,
            sid.into(),
            StreamProtocol::GossipSub,
            false,
        );
        client_h.send_gossip(stream_id, b"ping", &mut pair.client_peer);
        wait_for(&mut pair, &mut client_h, &mut server_h, 200, |_, s| !s.received.is_empty());

        let t0 = Instant::now();
        let stalled_since = t0 - GOSSIP_BODY_GRACE - Duration::from_secs(1);
        let reservation = server_h.context.gossip_producer.reserve(100, false).expect("reserve");
        let stream = pair
            .server_peer
            .streams
            .values_mut()
            .find(|s| s.p2p_id.protocol() == StreamProtocol::GossipSub)
            .expect("inbound gossip stream");
        stream.state.replace(StreamState::Gossip {
            read: GossipReadState::ReadingBody {
                reservation,
                progress: BodyProgress::new(stalled_since, 100, 90),
            },
            write: GossipWriteState::Idle,
        });
        stream.needs_spin = true;

        let PeerPair { server_ep, server_peer, .. } = &mut pair;
        let mut cb = |h, e| server_ep.handle_event(h, e);
        let mut reported = false;
        let mut on_event = |event: NetEvent| {
            reported |= matches!(event, NetEvent::InboundRateLimited {
                offence: RpcOffence::GossipBodySlow,
                ..
            });
        };
        server_peer.spin(
            t0,
            &mut cb,
            &mut server_h.context,
            &mut on_event,
            &FxHashSet::default(),
            &mut server_h.rpc_codec_pool,
        );

        assert!(server_peer.connection.is_closed(), "stall must close the connection");
        assert!(server_peer.streams.is_empty(), "closing drops every stream");
        assert!(reported, "a slow body is reported");
    }

    /// Without a local identify record an inbound identify stream is
    /// refused, not a panic.
    #[test]
    fn inbound_identify_without_a_record_is_refused() {
        let mut client_h = PeerHarness::new();
        let mut server_h = PeerHarness::new();
        let mut pair = PeerPair::new();
        assert!(server_h.context.identify.is_none());

        pair.client_peer.open_stream(StreamProtocol::Identity).unwrap();
        wait_for(&mut pair, &mut client_h, &mut server_h, 100, |_, _| false);

        assert!(!pair.server_peer.connection.is_closed());
        assert!(
            pair.server_peer
                .streams
                .values()
                .all(|s| s.p2p_id.protocol() != StreamProtocol::Identity)
        );
    }

    #[test]
    fn inbound_streams_over_quota_are_reset_at_accept() {
        let mut client_h = PeerHarness::new();
        let mut server_h = PeerHarness::new();
        let mut pair = PeerPair::new();
        let t0 = Instant::now();
        pair.server_peer.inbound_limits = InboundRateLimits::new(
            InboundLimits { streams_per_second: 2, ..InboundLimits::default() },
            t0,
        );
        let before = NetworkCounters::InboundStreamRateLimited.get();

        for _ in 0..3 {
            pair.client_peer.open_stream(StreamProtocol::Ping).unwrap();
        }
        let mut limited = Vec::new();
        let mut ready = 0;
        for i in 0..50 {
            pair.step(
                t0 + Duration::from_millis(i),
                &mut client_h,
                &mut server_h,
                &mut |_| {},
                &mut |event| match event {
                    NetEvent::InboundRateLimited {
                        p2p_peer,
                        severity: RpcSeverity::LowTolerance,
                        offence: RpcOffence::InboundStreamRateLimit,
                    } => limited.push(p2p_peer),
                    NetEvent::StreamReady { .. } => ready += 1,
                    _ => {}
                },
            );
        }

        assert_eq!(limited, [pair.server_peer.id.connection]);
        assert_eq!(ready, 2);
        assert!(NetworkCounters::InboundStreamRateLimited.get() > before);
        assert!(!pair.server_peer.connection.is_closed());
        assert!(!pair.client_peer.connection.is_closed());
    }

    #[test]
    fn superseded_inbound_gossip_stream_releases_its_reservation() {
        use crate::p2p::streams::{
            gossip_in::{BodyProgress, GossipReadState},
            gossip_out::GossipWriteState,
        };

        let mut client_h = PeerHarness::new();
        let mut server_h = PeerHarness::new();
        let mut pair = PeerPair::new();

        let first = pair.client_peer.open_stream(StreamProtocol::GossipSub).unwrap();
        wait_for(&mut pair, &mut client_h, &mut server_h, 50, |_, _| false);
        assert_eq!(pair.server_peer.inbound_gossip, Some(first));

        let reservation = server_h.context.gossip_producer.reserve(1024, false).expect("reserve");
        let stream = pair.server_peer.streams.get_mut(&first).unwrap();
        stream.state.replace(StreamState::Gossip {
            read: GossipReadState::ReadingBody {
                reservation,
                progress: BodyProgress::new(Instant::now() + Duration::from_secs(60), 1024, 1024),
            },
            write: GossipWriteState::Idle,
        });

        let stream_id =
            P2pStreamId::new(PeerConnectionId::new(0, 0), 0, StreamProtocol::GossipSub, false);
        client_h.send_gossip(stream_id, b"ping", &mut pair.client_peer);
        let second = pair.client_peer.outbound_gossip.unwrap();
        wait_for(&mut pair, &mut client_h, &mut server_h, 200, |_, s| {
            s.received.values().any(|bytes| bytes.ends_with(b"ping"))
        });

        assert!(
            server_h.received.values().any(|bytes| bytes.ends_with(b"ping")),
            "a pinned reservation blocks delivery behind it"
        );
        assert_eq!(pair.server_peer.inbound_gossip, Some(second));
        assert!(!pair.server_peer.streams.contains_key(&first));
    }

    #[test]
    fn retained_outbound_gossip_lease_closes_connection() {
        let mut client_h = PeerHarness::new();
        let mut pair = PeerPair::new();
        let now = Instant::now();

        // Place one synthetic delivery lease exactly at its deadline. The
        // connection itself sees current time, so this specifically exercises
        // the outbound watchdog rather than QUIC's idle timeout.
        let acquired = now - GOSSIP_DELIVERY_TIMEOUT;
        pair.client_peer.outbound_lease_wheel = Box::new(OutboundLeaseWheel::new(acquired));
        let retained = pair.client_peer.outbound_lease_wheel.lease(acquired);
        assert_eq!(pair.client_peer.outbound_lease_wheel.deadline(), Some(now));

        let PeerPair { client_ep, client_peer, .. } = &mut pair;
        let mut cb = |h, e| client_ep.handle_event(h, e);
        let mut on_event = |_: NetEvent| {};
        client_peer.spin(
            now,
            &mut cb,
            &mut client_h.context,
            &mut on_event,
            &FxHashSet::default(),
            &mut client_h.rpc_codec_pool,
        );

        assert!(client_peer.connection.is_closed(), "delivery timeout must close the connection");
        assert!(client_peer.streams.is_empty(), "closing drops every stream");
        assert!(client_peer.outbound_lease_wheel.is_terminal());

        // Model Quinn releasing its send buffer during the later connection
        // drop: terminal buckets remain valid for late lease destruction.
        drop(retained);
        assert_eq!(client_peer.outbound_lease_wheel.active_count(), 0);
    }

    /// A negotiated inbound RPC stream whose request never arrives must be
    /// reaped by `INBOUND_RPC_IDLE_TIMEOUT` — only the server is spun past the
    /// deadline, so the reap can't be masked by the client's own teardown.
    /// Activity keeps resetting the idle timer; the request deadline is
    /// absolute from stream creation.
    #[test]
    fn trickled_inbound_request_is_reaped_at_its_absolute_deadline() {
        use silver_common::{RpcInbound, RpcOutbound, RpcRequest, RpcRequestOutbound};

        let mut client_h = PeerHarness::new();
        let mut server_h = PeerHarness::new();
        let mut pair = PeerPair::new();

        let t0 = Instant::now();
        let request = RpcOutbound::Request(RpcRequestOutbound {
            application_id: 7,
            peer: pair.client_peer.id.connection,
            request: RpcRequest::Ping([0u8; 8]),
        });
        let msg = AcquiredRpcOutbound::from((request, &mut client_h.context.reader));
        assert!(matches!(pair.client_peer.send_rpc(msg), SendResult::Ok));
        let mut server_got_request = false;
        for _ in 0..300 {
            let mut scb = |e: NetEvent| {
                if matches!(e, NetEvent::RpcInbound(RpcInbound::Request(_))) {
                    server_got_request = true;
                }
            };
            pair.step(t0, &mut client_h, &mut server_h, &mut |_| {}, &mut scb);
            if server_got_request {
                break;
            }
        }
        assert!(server_got_request, "server never read the ping request");

        let reap_at = t0 + INBOUND_RPC_REQUEST_TIMEOUT + Duration::from_secs(1);
        let stream = pair
            .server_peer
            .streams
            .values_mut()
            .find(|s| s.p2p_id.protocol() == StreamProtocol::Ping)
            .expect("inbound ping stream");
        stream.state.replace(StreamState::reading_request_state());
        stream.created_at = t0;
        stream.last_activity = reap_at;

        let PeerPair { server_ep, server_peer, .. } = &mut pair;
        let mut cb = |h, e| server_ep.handle_event(h, e);
        server_peer.spin(
            reap_at,
            &mut cb,
            &mut server_h.context,
            &mut |_| {},
            &FxHashSet::default(),
            &mut server_h.rpc_codec_pool,
        );
        assert!(
            !server_peer.streams.values().any(|s| s.p2p_id.protocol() == StreamProtocol::Ping),
            "trickled request survived its absolute deadline"
        );
    }

    #[test]
    fn inbound_rpc_timeout_reaps_unanswered_stream() {
        use silver_common::{RpcInbound, RpcOutbound, RpcRequest, RpcRequestOutbound};

        let mut client_h = PeerHarness::new();
        let mut server_h = PeerHarness::new();
        let mut pair = PeerPair::new();

        let t0 = Instant::now();
        let request = RpcOutbound::Request(RpcRequestOutbound {
            application_id: 7,
            peer: pair.client_peer.id.connection,
            request: RpcRequest::Ping([0u8; 8]),
        });
        let msg = AcquiredRpcOutbound::from((request, &mut client_h.context.reader));
        assert!(matches!(pair.client_peer.send_rpc(msg), SendResult::Ok));

        // Step until the server has read the request; nothing ever responds,
        // so its stream parks in `WriteResponse(Idle)` — the leak shape.
        let mut server_got_request = false;
        for _ in 0..300 {
            let mut noop_c = |_: NetEvent| {};
            let mut scb = |e: NetEvent| {
                if matches!(e, NetEvent::RpcInbound(RpcInbound::Request(_))) {
                    server_got_request = true;
                }
            };
            pair.step(t0, &mut client_h, &mut server_h, &mut noop_c, &mut scb);
            if server_got_request {
                break;
            }
        }
        assert!(server_got_request, "server never read the ping request");
        assert!(
            pair.server_peer.streams.values().any(|s| s.p2p_id.protocol() == StreamProtocol::Ping),
            "server should hold the unanswered inbound ping stream"
        );

        let PeerPair { server_ep, server_peer, .. } = &mut pair;
        let mut cb = |h, e| server_ep.handle_event(h, e);
        let mut on_event = |_: NetEvent| {};
        server_peer.spin(
            t0 + INBOUND_RPC_IDLE_TIMEOUT + Duration::from_secs(1),
            &mut cb,
            &mut server_h.context,
            &mut on_event,
            &FxHashSet::default(),
            &mut server_h.rpc_codec_pool,
        );
        assert!(
            !server_peer.streams.values().any(|s| s.p2p_id.protocol() == StreamProtocol::Ping),
            "unanswered inbound rpc stream survived its timeout"
        );
        assert_eq!(
            server_h.rpc_codec_pool.idle_len(),
            1,
            "timed-out rpc stream must return its codec"
        );
    }

    #[test]
    fn inbound_handshake_end_is_reported_once() {
        let mut pair = PeerPair::new();
        assert!(!pair.client_peer.take_inbound_handshake_end());
        assert!(pair.server_peer.take_inbound_handshake_end());
        assert!(!pair.server_peer.take_inbound_handshake_end());
    }

    /// Negotiation completion is observed indirectly by sending a tiny
    /// payload and waiting for it to arrive — only possible after the
    /// gossip-write state machine has crossed out of `NegotiateState`.
    #[test]
    fn outbound_stream_negotiation() {
        let mut client_h = PeerHarness::new();
        let mut server_h = PeerHarness::new();
        let mut pair = PeerPair::new();

        let sid = pair.client_peer.open_stream(StreamProtocol::GossipSub).unwrap();
        let stream_id = P2pStreamId::new(
            pair.client_peer.id.connection,
            sid.into(),
            StreamProtocol::GossipSub,
            false,
        );
        client_h.send_gossip(stream_id, b"ping", &mut pair.client_peer);

        wait_for(&mut pair, &mut client_h, &mut server_h, 200, |_, s| !s.received.is_empty());

        assert!(!server_h.received.is_empty(), "server never received data");
    }

    #[test]
    fn outbound_stream_data_transfer() {
        let mut client_h = PeerHarness::new();
        let mut server_h = PeerHarness::new();
        let mut pair = PeerPair::new();

        let sid = pair.client_peer.open_stream(StreamProtocol::GossipSub).unwrap();
        let stream_id = P2pStreamId::new(
            pair.client_peer.id.connection,
            sid.into(),
            StreamProtocol::GossipSub,
            false,
        );

        let payload = b"hello from the client side".to_vec();
        client_h.send_gossip(stream_id, &payload, &mut pair.client_peer);
        assert_eq!(
            pair.client_peer.outbound_lease_wheel.active_count(),
            1,
            "enqueue must create the root delivery lease"
        );

        wait_for(&mut pair, &mut client_h, &mut server_h, 200, |_, s| !s.received.is_empty());

        let data: Vec<u8> = server_h.received.values().flat_map(|v| v.clone()).collect();
        assert_eq!(data, announced(&payload));
        // The release rides the server's ACK, which can land any number of
        // steps after the data itself: keep pumping until quinn frees its
        // clone of the payload.
        let t0 = Instant::now();
        for i in 0..200 {
            if pair.client_peer.outbound_lease_wheel.active_count() == 0 {
                break;
            }
            let mut noop_c = |_: NetEvent| {};
            let mut noop_s = |_: NetEvent| {};
            pair.step(
                t0 + Duration::from_millis(i as u64),
                &mut client_h,
                &mut server_h,
                &mut noop_c,
                &mut noop_s,
            );
        }
        assert_eq!(
            pair.client_peer.outbound_lease_wheel.active_count(),
            0,
            "the sender's ACK must release its tracked tcache owner"
        );
    }

    #[test]
    fn segmented_rpc_crosses_quinn_and_releases_owners_after_ack() {
        let mut client_h = PeerHarness::new();
        let mut server_h = PeerHarness::new();
        client_h.reopen(TCacheId::ControlGossip, TReadMode::Strict);
        client_h.context.reader.open(TCacheId::ControlSlot, "", TReadMode::Strict).unwrap();
        let mut limits = Box::new(SegmentedGossipLimits::new(2));
        let mut pair = PeerPair::new();
        // RPC.subscriptions = [{ subscribe: true, topicID: "t" }].
        let payload = b"\x0a\x05\x08\x01\x12\x01t";
        let read = {
            let mut write = client_h.columns.reserve(5, false).unwrap();
            write.write_all(&payload[2..]).unwrap();
            write.flush().unwrap();
            write.read()
        };
        let frame = CacheFrameRef::write(
            &mut client_h.gossip_out_producer,
            Instant::now() + Duration::from_secs(1),
            b"\x07\x0a\x05",
            [
                CacheSegment::Framing { offset: 0, length: 3 },
                CacheSegment::DataColumns { read, offset: 0, length: 2 },
                CacheSegment::DataColumns { read, offset: 2, length: 3 },
            ]
            .into_iter(),
        )
        .unwrap();
        assert!(matches!(
            pair.client_peer.send_segmented_gossip(
                frame,
                GossipTraffic::CONTROL,
                None,
                &mut client_h.context,
                &mut limits,
                &mut client_h.rpc_codec_pool,
                Instant::now()
            ),
            SendResult::Ok
        ));
        client_h.columns.retain_from(client_h.columns.next_seq());
        client_h.columns.loop_start();
        follow_producer_floor(&mut client_h.context.reader);
        wait_for(&mut pair, &mut client_h, &mut server_h, 200, |_, s| !s.received.is_empty());
        let wire: Vec<_> = server_h.received.values().flatten().copied().collect();
        let mut expected = vec![0x1a, 4, 0x32, 2, 0x50, 1];
        expected.extend_from_slice(payload);
        assert_eq!(wire, expected);
        let now = Instant::now();
        for i in 0..200 {
            if pair.client_peer.outbound_lease_wheel.active_count() == 0 {
                break;
            }
            pair.step(
                now + Duration::from_millis(i),
                &mut client_h,
                &mut server_h,
                &mut |_| {},
                &mut |_| {},
            );
        }
        assert_eq!(pair.client_peer.outbound_lease_wheel.active_count(), 0);
    }

    #[test]
    fn segmented_queue_overflow_drops_only_whole_unstarted_frames() {
        let mut h = PeerHarness::new();
        h.reopen(TCacheId::ControlGossip, TReadMode::Strict);
        // Two frames per peer: the queued one and its evicting successor.
        let mut limits = Box::new(SegmentedGossipLimits::new(16));
        let mut pair = PeerPair::new();
        let frame = CacheFrameRef::write(
            &mut h.gossip_out_producer,
            Instant::now() + Duration::from_secs(1),
            b"payload",
            [CacheSegment::Framing { offset: 0, length: 7 }].into_iter(),
        )
        .unwrap();
        let peer = &mut pair.client_peer;
        assert!(matches!(
            peer.send_segmented_gossip(
                frame,
                GossipTraffic::CONTROL,
                None,
                &mut h.context,
                &mut limits,
                &mut h.rpc_codec_pool,
                Instant::now()
            ),
            SendResult::Ok
        ));
        let id = peer.outbound_gossip.unwrap();
        peer.streams.get_mut(&id).unwrap().out_buffer = OutboundBuffer::Gossip(OutBuffer::new(1));
        assert_eq!(peer.outbound_lease_wheel.active_count(), 0);
        let mut previous = frame;
        for i in 0..3 {
            let frame = CacheFrameRef::write(
                &mut h.gossip_out_producer,
                Instant::now() + Duration::from_secs(1),
                b"payload",
                [CacheSegment::Framing { offset: 0, length: 7 }].into_iter(),
            )
            .unwrap();
            let result = peer.send_segmented_gossip(
                frame,
                GossipTraffic::CONTROL,
                None,
                &mut h.context,
                &mut limits,
                &mut h.rpc_codec_pool,
                Instant::now(),
            );
            if i == 0 {
                assert!(matches!(result, SendResult::Ok));
            } else {
                let SendResult::Dropped(Some(dropped)) = result else {
                    panic!("expected the evicted segmented frame");
                };
                let P2pSend::SegmentedGossip { frame: dropped, .. } =
                    dropped.into_message(PeerConnectionId::new(peer.handle.0, 0))
                else {
                    panic!("expected a segmented message");
                };
                assert_eq!(dropped.read().seq(), previous.read().seq());
            }
            assert_eq!(peer.outbound_lease_wheel.active_count(), 1);
            previous = frame;
        }
        peer.clear_streams(&mut h.rpc_codec_pool);
        assert_eq!(peer.outbound_lease_wheel.active_count(), 0);
    }

    #[test]
    fn outbound_sends_reject_a_stale_generation_in_an_occupied_slot() {
        use silver_common::{ClusterMsgOut, RpcRequest, RpcRequestOutbound};

        let mut h = PeerHarness::new();
        h.reopen(TCacheId::ControlGossip, TReadMode::Strict);
        let pair = PeerPair::new();
        let remote = pair.client_peer.id().clone();
        let live = remote.connection;
        let stale = PeerConnectionId::new(live.index(), live.generation().wrapping_sub(1));
        let mut endpoint = pair.into_client();
        let now = Instant::now();
        let frame = CacheFrameRef::write(
            &mut h.gossip_out_producer,
            now + Duration::from_secs(1),
            b"x",
            [CacheSegment::Framing { offset: 0, length: 1 }].into_iter(),
        )
        .unwrap();

        let msg =
            GossipMsgOut { peer_id: stale, tcache: frame.read(), traffic: GossipTraffic::CONTROL };
        assert!(matches!(
            endpoint.enqueue_gossip(msg, &mut h.context, now),
            SendResult::UnknownPeer
        ));
        assert!(matches!(
            endpoint.enqueue_segmented_gossip(stale, frame, msg.traffic, None, &mut h.context, now),
            SendResult::UnknownPeer
        ));
        assert!(matches!(endpoint.enqueue_identify(stale), SendResult::UnknownPeer));
        for rpc in [
            RpcOutbound::Request(RpcRequestOutbound {
                peer: stale,
                application_id: 1,
                request: RpcRequest::Ping([0; 8]),
            }),
            RpcOutbound::Response(RpcResponseOutbound {
                stream_id: P2pStreamId::new(stale, 0, StreamProtocol::Ping, true),
                response: RpcResponse::Ping([0; 8]),
            }),
        ] {
            assert!(matches!(
                endpoint.enqueue_rpc_out(rpc, &mut h.context),
                SendResult::UnknownPeer
            ));
        }

        let mut routes = ClusterNodes::default();
        routes.set_member(7, remote.peer_id);
        routes.connected(&RemotePeer { connection: stale, ..remote });
        h.context.cluster_nodes = Some(routes);
        let mut reservation = h.cluster_out_producer.reserve(1, true).unwrap();
        reservation.write_all(b"x").unwrap();
        let cluster = ClusterMsgOut { to: 7, data: reservation.read() };
        assert!(matches!(
            endpoint.enqueue_cluster_out(cluster, &mut h.context),
            SendResult::UnknownPeer
        ));

        assert!(matches!(endpoint.enqueue_identify(live), SendResult::Ok));
    }

    #[test]
    fn endpoint_gossip_overflow_returns_the_evicted_variant_and_descriptor() {
        let mut h = PeerHarness::new();
        h.reopen(TCacheId::ControlGossip, TReadMode::Strict);
        let pair = PeerPair::new();
        let handle = pair.client_peer.handle;
        let mut endpoint = pair.into_client();
        let peer = endpoint.peers.get_mut(&handle).unwrap();
        let stream = peer.open_stream(StreamProtocol::GossipSubV13).unwrap();
        peer.outbound_gossip = Some(stream);
        peer.streams.get_mut(&stream).unwrap().out_buffer =
            OutboundBuffer::Gossip(OutBuffer::new(1));

        let mut reservation = h.gossip_out_producer.reserve(5, true).unwrap();
        reservation.write_all(b"first").unwrap();
        let first = GossipMsgOut {
            peer_id: PeerConnectionId::new(handle.0, 0),
            tcache: reservation.read(),
            traffic: GossipTraffic::CONTROL,
        };
        assert!(matches!(
            endpoint.enqueue_gossip(first, &mut h.context, Instant::now()),
            SendResult::Ok
        ));

        let expires = Instant::now() + Duration::from_secs(1);
        let frame = CacheFrameRef::write(
            &mut h.gossip_out_producer,
            expires,
            b"second",
            [CacheSegment::Framing { offset: 0, length: 6 }].into_iter(),
        )
        .unwrap();
        let SendResult::Dropped(Some(P2pSend::Gossip(dropped))) = endpoint
            .enqueue_segmented_gossip(
                PeerConnectionId::new(handle.0, 0),
                frame,
                GossipTraffic::CONTROL,
                Some(7),
                &mut h.context,
                Instant::now(),
            )
        else {
            panic!("expected the evicted contiguous message");
        };
        assert_eq!(dropped.peer_id, PeerConnectionId::new(handle.0, 0));
        assert_eq!(dropped.tcache.seq(), first.tcache.seq());

        let mut reservation = h.gossip_out_producer.reserve(5, true).unwrap();
        reservation.write_all(b"third").unwrap();
        let third = GossipMsgOut {
            peer_id: PeerConnectionId::new(handle.0, 0),
            tcache: reservation.read(),
            traffic: GossipTraffic::CONTROL,
        };
        let SendResult::Dropped(Some(P2pSend::SegmentedGossip {
            peer_id,
            frame: dropped,
            partial_cells,
            ..
        })) = endpoint.enqueue_gossip(third, &mut h.context, Instant::now())
        else {
            panic!("expected the evicted segmented message");
        };
        assert_eq!(peer_id, PeerConnectionId::new(handle.0, 0));
        assert_eq!(partial_cells, Some(7));
        assert_eq!(dropped.read().seq(), frame.read().seq());
        assert!(matches!(
            dropped.acquire(&mut h.context.reader, expires),
            Err(CacheFrameError::Expired)
        ));

        let peer = endpoint.peers.get_mut(&handle).unwrap();
        assert_eq!(peer.outbound_lease_wheel.active_count(), 1);
        let OutboundBuffer::Gossip(buffer) = &mut peer.streams.get_mut(&stream).unwrap().out_buffer
        else {
            panic!("expected gossip buffer");
        };
        let P2pSend::Gossip(queued) =
            buffer.pop().unwrap().into_message(PeerConnectionId::new(handle.0, 0))
        else {
            panic!("expected the replacement message to remain queued");
        };
        assert_eq!(queued.tcache.seq(), third.tcache.seq());
        assert!(buffer.is_empty());
        assert_eq!(peer.outbound_lease_wheel.active_count(), 0);
    }

    #[test]
    fn endpoint_rejected_gossip_returns_the_attempted_message() {
        let mut h = PeerHarness::new();
        h.reopen(TCacheId::ControlGossip, TReadMode::Strict);
        let pair = PeerPair::new();
        let handle = pair.client_peer.handle;
        let mut endpoint = pair.into_client();

        let mut reservation = h.gossip_out_producer.reserve(5, false).unwrap();
        reservation.write_all(b"first").unwrap();
        let msg = GossipMsgOut {
            peer_id: PeerConnectionId::new(handle.0, 0),
            tcache: reservation.descriptor(),
            traffic: GossipTraffic::CONTROL,
        };
        let SendResult::Dropped(Some(P2pSend::Gossip(dropped))) =
            endpoint.enqueue_gossip(msg, &mut h.context, Instant::now())
        else {
            panic!("expected rejection of the incomplete message");
        };
        assert_eq!(dropped.peer_id, PeerConnectionId::new(handle.0, 0));
        assert_eq!(dropped.tcache.seq(), msg.tcache.seq());

        let frame = CacheFrameRef::write(
            &mut h.gossip_out_producer,
            Instant::now(),
            b"expired",
            [CacheSegment::Framing { offset: 0, length: 7 }].into_iter(),
        )
        .unwrap();
        let SendResult::Dropped(Some(P2pSend::SegmentedGossip {
            peer_id,
            frame: dropped,
            partial_cells,
            ..
        })) = endpoint.enqueue_segmented_gossip(
            PeerConnectionId::new(handle.0, 0),
            frame,
            GossipTraffic::CONTROL,
            Some(3),
            &mut h.context,
            Instant::now(),
        )
        else {
            panic!("expected rejection of the expired frame");
        };
        assert_eq!(peer_id, PeerConnectionId::new(handle.0, 0));
        assert_eq!(partial_cells, Some(3));
        assert_eq!(dropped.read().seq(), frame.read().seq());
        assert!(endpoint.peers[&handle].outbound_gossip.is_none());
        assert_eq!(endpoint.peers[&handle].outbound_lease_wheel.active_count(), 0);
    }

    #[test]
    fn endpoint_rpc_overflow_returns_the_evicted_response() {
        let mut h = PeerHarness::new();
        h.reopen(TCacheId::StorageDelivery, TReadMode::Strict);
        let pair = PeerPair::new();
        let handle = pair.client_peer.handle;
        let mut endpoint = pair.into_client();
        let peer = endpoint.peers.get_mut(&handle).unwrap();
        let stream = peer.open_stream(StreamProtocol::BeaconBlocksByRoot).unwrap();
        peer.streams.get_mut(&stream).unwrap().out_buffer = OutboundBuffer::Rpc(OutBuffer::new(1));
        let stream_id = P2pStreamId::new(
            PeerConnectionId::new(handle.0, 0),
            stream.into(),
            StreamProtocol::BeaconBlocksByRoot,
            false,
        );

        let mut reservation = h.rpc_out_producer.reserve(5, true).unwrap();
        reservation.write_all(b"block").unwrap();
        let read = reservation.read();
        let first = RpcOutbound::Response(RpcResponseOutbound {
            stream_id,
            response: RpcResponse::BeaconBlock { fork_digest: [1; 4], ssz: read },
        });
        assert!(matches!(endpoint.enqueue_rpc_out(first, &mut h.context), SendResult::Ok));

        let complete = RpcOutbound::Response(RpcResponseOutbound {
            stream_id,
            response: RpcResponse::Complete,
        });
        let SendResult::Dropped(Some(P2pSend::Rpc(RpcOutbound::Response(dropped)))) =
            endpoint.enqueue_rpc_out(complete, &mut h.context)
        else {
            panic!("expected the evicted RPC response");
        };
        assert_eq!(dropped.stream_id, stream_id);
        let RpcResponse::BeaconBlock { fork_digest, ssz } = dropped.response else {
            panic!("expected the old block response, not its terminator");
        };
        assert_eq!(fork_digest, [1; 4]);
        assert_eq!(ssz.seq(), read.seq());

        let peer = endpoint.peers.get_mut(&handle).unwrap();
        let OutboundBuffer::Rpc(buffer) = &mut peer.streams.get_mut(&stream).unwrap().out_buffer
        else {
            panic!("expected RPC buffer");
        };
        assert!(matches!(
            buffer.pop().unwrap().into_message(PeerConnectionId::new(handle.0, 0)),
            RpcOutbound::Response(RpcResponseOutbound { response: RpcResponse::Complete, .. })
        ));
        assert!(buffer.is_empty());
    }

    #[test]
    fn served_data_streams_hold_a_chunk_and_its_terminator() {
        for protocol in [
            StreamProtocol::BeaconBlocksByRange,
            StreamProtocol::BeaconBlocksByRoot,
            StreamProtocol::DataColumnSidecarsByRange,
            StreamProtocol::DataColumnSidecarsByRoot,
            StreamProtocol::ExecutionPayloadEnvelopesByRange,
            StreamProtocol::ExecutionPayloadEnvelopesByRoot,
        ] {
            let id = P2pStreamId::new(PeerConnectionId::new(0, 0), 1, protocol, true);
            let OutboundBuffer::Rpc(buffer) = out_buffer(&id, true) else {
                panic!("{protocol:?}: expected RPC buffer");
            };
            assert!(buffer.msgs.len() >= 2, "{protocol:?}: Complete would evict the chunk");
        }
    }

    #[test]
    fn bidirectional_data_transfer() {
        let mut client_h = PeerHarness::new();
        let mut server_h = PeerHarness::new();
        let mut pair = PeerPair::new();

        let sid = pair.client_peer.open_stream(StreamProtocol::GossipSub).unwrap();
        let client_stream_id = P2pStreamId::new(
            pair.client_peer.id.connection,
            sid.into(),
            StreamProtocol::GossipSub,
            false,
        );

        let c2s = b"client to server".to_vec();
        client_h.send_gossip(client_stream_id, &c2s, &mut pair.client_peer);

        // Wait for server to see the inbound frame so it knows the stream id
        // (server-side P2pStreamId differs — its connection field is the
        // server's handle, not the client's).
        wait_for(&mut pair, &mut client_h, &mut server_h, 200, |_, s| !s.received.is_empty());

        let server_stream_id =
            *server_h.received.keys().next().expect("server should have one stream");
        let s2c = b"server to client".to_vec();
        server_h.send_gossip(server_stream_id, &s2c, &mut pair.server_peer);

        wait_for(&mut pair, &mut client_h, &mut server_h, 200, |c, _| !c.received.is_empty());

        let server_got: Vec<u8> = server_h.received.values().flat_map(|v| v.clone()).collect();
        let client_got: Vec<u8> = client_h.received.values().flat_map(|v| v.clone()).collect();
        assert_eq!(server_got, announced(&c2s));
        assert_eq!(client_got, announced(&s2c));
    }

    #[test]
    fn inbound_stream_negotiation() {
        let mut client_h = PeerHarness::new();
        let mut server_h = PeerHarness::new();
        let mut pair = PeerPair::new();

        let sid = pair.server_peer.open_stream(StreamProtocol::GossipSub).unwrap();
        let server_stream_id = P2pStreamId::new(
            pair.server_peer.id.connection,
            sid.into(),
            StreamProtocol::GossipSub,
            false,
        );
        server_h.send_gossip(server_stream_id, b"pong", &mut pair.server_peer);

        wait_for(&mut pair, &mut client_h, &mut server_h, 200, |c, _| !c.received.is_empty());
        assert!(!client_h.received.is_empty(), "client never received server-initiated data");
    }

    /// Multiple buffered messages on a single gossip stream — the new
    /// `GossipQueues` design is one queue per peer, so this exercises the
    /// per-peer buffer's pop / send-complete cycle under back-to-back
    /// enqueues.
    #[test]
    fn multiple_streams() {
        let mut client_h = PeerHarness::new();
        let mut server_h = PeerHarness::new();
        let mut pair = PeerPair::new();

        let sid = pair.client_peer.open_stream(StreamProtocol::GossipSub).unwrap();
        let stream_id = P2pStreamId::new(
            pair.client_peer.id.connection,
            sid.into(),
            StreamProtocol::GossipSub,
            false,
        );

        client_h.send_gossip(stream_id, b"stream one", &mut pair.client_peer);
        client_h.send_gossip(stream_id, b"stream two", &mut pair.client_peer);

        wait_for(&mut pair, &mut client_h, &mut server_h, 300, |_, s| {
            s.received.values().any(|v| v.windows(10).any(|w| w == b"stream two"))
        });

        let all: Vec<u8> = server_h.received.values().flat_map(|v| v.clone()).collect();
        assert!(all.windows(10).any(|w| w == b"stream one"));
        assert!(all.windows(10).any(|w| w == b"stream two"));
    }

    /// TCache-full park + poll-retry. No quinn event re-drives a reader
    /// parked in `AllocBody` (space frees when another tile consumes) — only
    /// the `pending_spin` retry does. Fill the server's gossip-in tcache so
    /// the second frame parks, then free and verify delivery resumes.
    #[test]
    fn tcache_full_park_and_retry() {
        let mut client_h = PeerHarness::new();
        let mut server_h = PeerHarness::new();
        let mut pair = PeerPair::new();

        // Shrink the server's inbound gossip tcache: one 6 KB frame fits,
        // two don't.
        server_h.context.gossip_producer = TCache::producer(TCacheId::NetworkIngress, 8 * 1024);
        server_h.gossip_in_consumer =
            server_h.context.gossip_producer.cache_ref().consumer("peer_gossip_in_small").unwrap();

        let sid = pair.client_peer.open_stream(StreamProtocol::GossipSub).unwrap();
        let stream_id = P2pStreamId::new(
            pair.client_peer.id.connection,
            sid.into(),
            StreamProtocol::GossipSub,
            false,
        );

        let msg1 = vec![0xA5u8; 6 * 1024];
        let msg2 = vec![0x5Au8; 6 * 1024];
        client_h.send_gossip(stream_id, &msg1, &mut pair.client_peer);
        client_h.send_gossip(stream_id, &msg2, &mut pair.client_peer);

        // Pump without draining: frame 1 lands in the tcache, frame 2 must
        // park in AllocBody and stay in the retry set.
        let now = Instant::now();
        let mut noop_c = |_: NetEvent| {};
        let mut noop_s = |_: NetEvent| {};
        for _ in 0..50 {
            pair.step_inner(now, &mut client_h, &mut server_h, &mut noop_c, &mut noop_s, false);
        }
        let parked = pair
            .server_peer
            .streams
            .values_mut()
            .find_map(|s| s.state.get_mut().awaiting_alloc().then_some(s.needs_spin))
            .expect("reader should be parked awaiting tcache space");
        assert!(!parked, "an alloc retry must not force a zero-timeout re-poll");
        assert!(
            pair.server_peer.next_deadline.is_some_and(|d| d <= now + ALLOC_RETRY_INTERVAL),
            "parked stream must arm a timed retry"
        );

        // Free the tcache (drain reads + frees) and pump — the retry must
        // deliver frame 2 with no further client writes.
        server_h.drain_inbound();
        let announce = GOSSIP_EXTENSIONS_ANNOUNCEMENT_FRAME.len() - 1;
        wait_for(&mut pair, &mut client_h, &mut server_h, 200, |_, s| {
            s.received.values().map(|v| v.len()).sum::<usize>() ==
                announce + msg1.len() + msg2.len()
        });

        let all: Vec<u8> = server_h.received.values().flat_map(|v| v.clone()).collect();
        let all = &all[announce..];
        assert_eq!(all.len(), msg1.len() + msg2.len());
        assert_eq!(&all[..msg1.len()], &msg1[..]);
        assert_eq!(&all[msg1.len()..], &msg2[..]);
    }

    /// A completed single-chunk exchange: the requester tears down after
    /// reading the response without consuming the FIN, so quinn sends a
    /// spurious STOP_SENDING. The responder must treat it as clean
    /// completion — no `StreamClosed` (which costs the requester a PM
    /// misbehaviour penalty) — and reclaim the stream.
    /// Regression: the goodbye-then-shutdown path closed the connection in
    /// the same spin that buffered the goodbye bytes, so quinn dropped them
    /// and the peer saw a bare CONNECTION_CLOSE. The close must wait for the
    /// goodbye's ack (linger-bounded).
    #[test]
    fn goodbye_delivered_before_shutdown() {
        use silver_common::{RpcInbound, RpcOutbound, RpcRequest, RpcRequestOutbound};

        let mut client_h = PeerHarness::new();
        let mut server_h = PeerHarness::new();
        let mut pair = PeerPair::new();
        let now = Instant::now();

        let goodbye = RpcOutbound::Request(RpcRequestOutbound {
            application_id: 0,
            peer: pair.client_peer.id.connection,
            request: RpcRequest::Goodbye(129u64.to_le_bytes()),
        });
        let msg = AcquiredRpcOutbound::from((goodbye, &mut client_h.context.reader));
        assert!(matches!(pair.client_peer.send_rpc(msg), SendResult::Ok));

        // Time advances 1ms per step so the server's delayed ACK fires, but
        // the 300ms total stays under GOODBYE_LINGER: the linger deadline
        // never lapses, so the close can only come from the goodbye's ack —
        // the property under test.
        let mut server_got_goodbye = false;
        for i in 0..300u64 {
            let mut ccb = |_: NetEvent| {};
            let mut scb = |e: NetEvent| {
                if let NetEvent::RpcInbound(RpcInbound::Request(req)) = e &&
                    matches!(req.request, RpcRequest::Goodbye(code) if u64::from_le_bytes(code) == 129)
                {
                    server_got_goodbye = true;
                }
            };
            pair.step(
                now + Duration::from_millis(i),
                &mut client_h,
                &mut server_h,
                &mut ccb,
                &mut scb,
            );
            if server_got_goodbye && pair.client_peer.connection.is_closed() {
                break;
            }
        }
        assert!(server_got_goodbye, "goodbye must reach the peer, not be dropped by the close");
        assert!(pair.client_peer.connection.is_closed(), "acked goodbye must close the connection");
    }

    #[test]
    fn requester_teardown_after_response_is_clean() {
        use silver_common::{
            RpcInbound, RpcOutbound, RpcRequest, RpcRequestOutbound, RpcResponse,
            RpcResponseOutbound, ssz_view::STATUS_V2_SIZE,
        };

        let mut client_h = PeerHarness::new();
        let mut server_h = PeerHarness::new();
        let now = Instant::now();
        let mut pair = PeerPair::new();

        let request = RpcOutbound::Request(RpcRequestOutbound {
            application_id: 7,
            peer: pair.client_peer.id.connection,
            request: RpcRequest::StatusV2([1u8; STATUS_V2_SIZE]),
        });
        let msg = AcquiredRpcOutbound::from((request, &mut client_h.context.reader));
        assert!(matches!(pair.client_peer.send_rpc(msg), SendResult::Ok));

        let mut request_stream = None;
        let mut server_closed = false;
        let mut client_got_response = false;
        let mut responded = false;
        for _ in 0..300 {
            {
                let mut ccb = |e: NetEvent| {
                    if matches!(e, NetEvent::RpcInbound(RpcInbound::Response(_))) {
                        client_got_response = true;
                    }
                };
                let mut scb = |e: NetEvent| match e {
                    NetEvent::RpcInbound(RpcInbound::Request(req)) => {
                        request_stream = Some(req.stream_id);
                    }
                    NetEvent::StreamClosed { .. } => server_closed = true,
                    _ => {}
                };
                pair.step(now, &mut client_h, &mut server_h, &mut ccb, &mut scb);
            }

            if let Some(stream_id) = request_stream &&
                !responded
            {
                responded = true;
                let response = RpcOutbound::Response(RpcResponseOutbound {
                    stream_id,
                    response: RpcResponse::StatusV2([2u8; STATUS_V2_SIZE]),
                });
                let msg = AcquiredRpcOutbound::from((response, &mut server_h.context.reader));
                assert!(matches!(pair.server_peer.send_rpc(msg), SendResult::Ok));
            }

            if client_got_response && pair.client_peer.streams.is_empty() {
                break;
            }
        }

        let mut noop_c = |_: NetEvent| {};
        let mut scb = |e: NetEvent| {
            if matches!(e, NetEvent::StreamClosed { .. }) {
                server_closed = true;
            }
        };
        for _ in 0..50 {
            pair.step(now, &mut client_h, &mut server_h, &mut noop_c, &mut scb);
        }

        assert!(client_got_response, "client never received the status response");
        assert!(!server_closed, "clean requester teardown must not report StreamClosed");
        assert!(pair.client_peer.streams.is_empty(), "requester stream should be torn down");
        assert!(
            pair.server_peer.streams.is_empty(),
            "responder must close its stream after the final response chunk"
        );
        assert_eq!(client_h.rpc_codec_pool.idle_len(), 1);
        assert_eq!(server_h.rpc_codec_pool.idle_len(), 1);
    }

    /// Cancelling a stalled outbound RPC resets the wire stream so the
    /// responder tears it down, releases the codec, and emits no local
    /// `StreamClosed`.
    #[test]
    fn cancel_rpc_resets_live_outbound_stream_without_stream_closed_event() {
        use silver_common::{
            RpcInbound, RpcOutbound, RpcRequest, RpcRequestOutbound, ssz_view::STATUS_V2_SIZE,
        };

        let mut client_h = PeerHarness::new();
        let mut server_h = PeerHarness::new();
        let now = Instant::now();
        let mut pair = PeerPair::new();

        let request = RpcOutbound::Request(RpcRequestOutbound {
            application_id: 42,
            peer: pair.client_peer.id.connection,
            request: RpcRequest::StatusV2([1u8; STATUS_V2_SIZE]),
        });
        let msg = AcquiredRpcOutbound::from((request, &mut client_h.context.reader));
        assert!(matches!(pair.client_peer.send_rpc(msg), SendResult::Ok));

        let mut server_got_request = false;
        for _ in 0..300 {
            let mut ccb = |_: NetEvent| {};
            let mut scb = |e: NetEvent| {
                if matches!(e, NetEvent::RpcInbound(RpcInbound::Request(_))) {
                    server_got_request = true;
                }
            };
            pair.step(now, &mut client_h, &mut server_h, &mut ccb, &mut scb);
            if server_got_request {
                break;
            }
        }
        assert!(server_got_request, "server never received the request");
        assert_eq!(pair.client_peer.streams.len(), 1);
        assert_eq!(pair.server_peer.streams.len(), 1);

        assert!(pair.client_peer.cancel_rpc(
            42,
            StreamProtocol::StatusV2,
            &mut client_h.rpc_codec_pool
        ));
        assert!(
            !pair.client_peer.cancel_rpc(
                42,
                StreamProtocol::StatusV2,
                &mut client_h.rpc_codec_pool
            ),
            "second cancel is a no-op"
        );
        assert!(pair.client_peer.streams.is_empty());
        assert_eq!(client_h.rpc_codec_pool.idle_len(), 1);

        let mut client_closed = false;
        for _ in 0..100 {
            let mut ccb = |e: NetEvent| {
                if matches!(e, NetEvent::StreamClosed { .. }) {
                    client_closed = true;
                }
            };
            let mut scb = |_: NetEvent| {};
            pair.step(now, &mut client_h, &mut server_h, &mut ccb, &mut scb);
            if pair.server_peer.streams.is_empty() {
                break;
            }
        }
        assert!(!client_closed, "local cancel must not emit StreamClosed");
        assert!(
            pair.server_peer.streams.is_empty(),
            "remote responder must tear down the reset stream"
        );
        assert_eq!(server_h.rpc_codec_pool.idle_len(), 1);
    }

    /// A parked gossip queue arms `wake_at` for its high mark and reports the
    /// low crossing on the same pass that drains it.
    #[test]
    fn gossip_backlog_arms_high_mark_wake_and_reports_drain_in_same_pass() {
        let mut client_h = PeerHarness::new();
        let mut server_h = PeerHarness::new();
        let t0 = Instant::now();
        let mut pair = PeerPair::new();
        pair.client_peer.gossip_backlog = Backlog::new(BacklogMarks {
            high: Duration::from_millis(50),
            low: Duration::from_millis(10),
        });

        // Open and negotiate the gossip stream first so the next send writes directly.
        let sid = P2pStreamId::new(
            pair.client_peer.id.connection,
            0,
            StreamProtocol::GossipSubV13,
            false,
        );
        client_h.send_gossip(sid, b"warm", &mut pair.client_peer);
        wait_for(&mut pair, &mut client_h, &mut server_h, 200, |_, s| !s.received.is_empty());

        // Fill past the transport send window without shuttling datagrams to
        // the server so messages remain parked in the outbound gossip queue.
        let payload = vec![0xAB; 4096];
        let mut prefix = [0u8; 10];
        let prefix_len = silver_common::encode_varint(payload.len() as u64, &mut prefix).unwrap();
        let mut res =
            client_h.gossip_out_producer.reserve(prefix_len + payload.len(), true).unwrap();
        res.write_all(&prefix[..prefix_len]).unwrap();
        res.write_all(&payload).unwrap();
        let frame_ref = res.read();

        let mut ep_cb = |h, e| pair.client_ep.handle_event(h, e);
        let mut events = Vec::new();
        for _ in 0..80 {
            let read = client_h.context.reader.acquire(frame_ref);
            pair.client_peer.send_gossip(
                read,
                GossipTraffic::CONTROL,
                &mut client_h.rpc_codec_pool,
                t0,
            );
            pair.client_peer.spin(
                t0,
                &mut ep_cb,
                &mut client_h.context,
                &mut |e| events.push(e),
                &FxHashSet::default(),
                &mut client_h.rpc_codec_pool,
            );
            if pair.client_peer.gossip_backlog_deadline().is_some() {
                break;
            }
        }
        pair.client_peer.settle(false);
        assert!(
            pair.client_peer.gossip_backlog_deadline().is_some(),
            "parked gossip queue must schedule a high-mark wake"
        );
        let expected_high = pair.client_peer.gossip_backlog_deadline().unwrap();
        assert!(
            pair.client_peer.wake_at().is_some_and(|w| w <= expected_high),
            "settle must include the high-mark deadline in wake_at"
        );

        // Waking at the high mark emits high=true without needing an ACK.
        events.clear();
        pair.client_peer.spin(
            expected_high,
            &mut ep_cb,
            &mut client_h.context,
            &mut |e| events.push(e),
            &FxHashSet::default(),
            &mut client_h.rpc_codec_pool,
        );
        assert!(
            events.iter().any(|e| matches!(e, NetEvent::GossipBacklog { high: true, .. })),
            "high crossing must fire on the scheduled wake"
        );
        assert!(
            pair.client_peer.gossip_backlog_deadline().is_none(),
            "no high-mark wake while already above the mark"
        );

        // Shuttling datagrams so ACKs open the send window drains the queue
        // and emits high=false on the exact pass that finishes writing it.
        let drain_at = expected_high + Duration::from_millis(20);
        let mut saw_low = false;
        let queue_empty = |peer: &Peer| peer.gossip_queue().is_none_or(|q| q.oldest().is_none());
        for _ in 0..200 {
            let mut ccb = |e: NetEvent| {
                if matches!(e, NetEvent::GossipBacklog { high: false, .. }) {
                    saw_low = true;
                }
            };
            let mut scb = |_: NetEvent| {};
            pair.step(drain_at, &mut client_h, &mut server_h, &mut ccb, &mut scb);
            server_h.drain_inbound();
            if queue_empty(&pair.client_peer) {
                assert!(saw_low, "low crossing must fire on the same pass that drains the queue");
                break;
            }
        }
        assert!(saw_low, "low crossing must fire once the queue drains");
    }

    /// Stopping the outbound gossip stream while the backlog is above its high
    /// mark clears the backlog in the same pass instead of leaving it stuck.
    #[test]
    fn stopping_gossip_stream_clears_active_backlog() {
        let mut client_h = PeerHarness::new();
        let mut server_h = PeerHarness::new();
        let t0 = Instant::now();
        let mut pair = PeerPair::new();
        pair.client_peer.gossip_backlog = Backlog::new(BacklogMarks {
            high: Duration::from_millis(50),
            low: Duration::from_millis(10),
        });

        let sid = P2pStreamId::new(
            pair.client_peer.id.connection,
            0,
            StreamProtocol::GossipSubV13,
            false,
        );
        client_h.send_gossip(sid, b"warm", &mut pair.client_peer);
        wait_for(&mut pair, &mut client_h, &mut server_h, 200, |_, s| !s.received.is_empty());

        let payload = vec![0xCD; 4096];
        let mut prefix = [0u8; 10];
        let prefix_len = silver_common::encode_varint(payload.len() as u64, &mut prefix).unwrap();
        let mut res =
            client_h.gossip_out_producer.reserve(prefix_len + payload.len(), true).unwrap();
        res.write_all(&prefix[..prefix_len]).unwrap();
        res.write_all(&payload).unwrap();
        let frame_ref = res.read();

        let mut ep_cb = |h, e| pair.client_ep.handle_event(h, e);
        for _ in 0..80 {
            let read = client_h.context.reader.acquire(frame_ref);
            pair.client_peer.send_gossip(
                read,
                GossipTraffic::CONTROL,
                &mut client_h.rpc_codec_pool,
                t0,
            );
            pair.client_peer.spin(
                t0,
                &mut ep_cb,
                &mut client_h.context,
                &mut |_| {},
                &FxHashSet::default(),
                &mut client_h.rpc_codec_pool,
            );
            if pair.client_peer.gossip_backlog_deadline().is_some() {
                break;
            }
        }
        let high_at = pair.client_peer.gossip_backlog_deadline().expect("queued gossip");
        let mut saw_high = false;
        pair.client_peer.spin(
            high_at,
            &mut ep_cb,
            &mut client_h.context,
            &mut |e| {
                if matches!(e, NetEvent::GossipBacklog { high: true, .. }) {
                    saw_high = true;
                }
            },
            &FxHashSet::default(),
            &mut client_h.rpc_codec_pool,
        );
        assert!(saw_high, "backlog reached high mark");

        // Server stops receiving on the gossip stream.
        let out_id = pair.client_peer.outbound_gossip.expect("outbound gossip stream");
        let _ = pair.server_peer.connection.recv_stream(out_id).stop(VarInt::from_u32(0));
        let mut saw_low = false;
        let stop_at = high_at + Duration::from_millis(15);
        for _ in 0..100 {
            let mut ccb = |e: NetEvent| {
                if matches!(e, NetEvent::GossipBacklog { high: false, .. }) {
                    saw_low = true;
                }
            };
            let mut scb = |_: NetEvent| {};
            pair.step(stop_at, &mut client_h, &mut server_h, &mut ccb, &mut scb);
            if pair.client_peer.outbound_gossip.is_none() {
                assert!(saw_low, "low crossing must fire in the same pass as stream stop");
                break;
            }
        }
        assert!(saw_low, "stopping the gossip stream must clear the active backlog");
    }

    /// Sustained outbound gossip must not starve a waiting outbound RPC stream
    /// when both block on the shared send window.
    #[test]
    fn sustained_gossip_does_not_starve_outbound_rpc() {
        use silver_common::{
            RpcInbound, RpcOutbound, RpcRequest, RpcRequestOutbound, ssz_view::STATUS_V2_SIZE,
        };

        let mut client_h = PeerHarness::new();
        let mut server_h = PeerHarness::new();
        let t0 = Instant::now();
        let mut pair = PeerPair::new();

        // Warm up the outbound gossip stream first.
        let sid = P2pStreamId::new(
            pair.client_peer.id.connection,
            0,
            StreamProtocol::GossipSubV13,
            false,
        );
        client_h.send_gossip(sid, b"warm", &mut pair.client_peer);
        wait_for(&mut pair, &mut client_h, &mut server_h, 200, |_, s| !s.received.is_empty());

        let payload = vec![0xEF; 4096];
        let mut prefix = [0u8; 10];
        let prefix_len = silver_common::encode_varint(payload.len() as u64, &mut prefix).unwrap();
        let mut res =
            client_h.gossip_out_producer.reserve(prefix_len + payload.len(), true).unwrap();
        res.write_all(&prefix[..prefix_len]).unwrap();
        res.write_all(&payload).unwrap();
        let frame_ref = res.read();

        // Fill the send window with gossip so the gossip stream parks on
        // connection-level write credit.
        let mut ep_cb = |h, e| pair.client_ep.handle_event(h, e);
        for _ in 0..80 {
            let read = client_h.context.reader.acquire(frame_ref);
            pair.client_peer.send_gossip(
                read,
                GossipTraffic::CONTROL,
                &mut client_h.rpc_codec_pool,
                t0,
            );
            pair.client_peer.spin(
                t0,
                &mut ep_cb,
                &mut client_h.context,
                &mut |_| {},
                &FxHashSet::default(),
                &mut client_h.rpc_codec_pool,
            );
            if pair.client_peer.gossip_backlog_deadline().is_some() {
                break;
            }
        }
        assert!(pair.client_peer.gossip_backlog_deadline().is_some(), "gossip must be backlogged");

        // Queue an outbound RPC while the send window is full, then push one
        // more gossip write so gossip sits on top of quinn's LIFO blocked list.
        let request = RpcOutbound::Request(RpcRequestOutbound {
            application_id: 77,
            peer: pair.client_peer.id.connection,
            request: RpcRequest::StatusV2([3u8; STATUS_V2_SIZE]),
        });
        let msg = AcquiredRpcOutbound::from((request, &mut client_h.context.reader));
        assert!(matches!(pair.client_peer.send_rpc(msg), SendResult::Ok));
        pair.client_peer.spin(
            t0,
            &mut ep_cb,
            &mut client_h.context,
            &mut |_| {},
            &FxHashSet::default(),
            &mut client_h.rpc_codec_pool,
        );

        // Pump while continuously feeding more gossip each step.
        let mut server_got_rpc = false;
        let mut now = t0;
        for _ in 0..200 {
            let read = client_h.context.reader.acquire(frame_ref);
            pair.client_peer.send_gossip(
                read,
                GossipTraffic::CONTROL,
                &mut client_h.rpc_codec_pool,
                now,
            );
            let mut ccb = |_: NetEvent| {};
            let mut scb = |e: NetEvent| {
                if matches!(e, NetEvent::RpcInbound(RpcInbound::Request(_))) {
                    server_got_rpc = true;
                }
            };
            pair.step(now, &mut client_h, &mut server_h, &mut ccb, &mut scb);
            server_h.drain_inbound();
            now += Duration::from_millis(1);
            if server_got_rpc {
                break;
            }
        }
        assert!(server_got_rpc, "waiting RPC must make progress under sustained gossip");
    }
}

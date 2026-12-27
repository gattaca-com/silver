mod admission;
mod context;
mod inbound_rate_limits;
mod quic;
mod streams;
pub(crate) mod tls;

use std::{
    io::{Error, ErrorKind},
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

use admission::{Admission, InboundAdmission};
use buffa::{Message, MessageView};
pub use context::{ClusterNodes, Context};
use fxhash::{FxHashMap, FxHashSet};
pub use inbound_rate_limits::InboundLimits;
use mio::{Poll, net::UdpSocket};
use quic::SegmentedGossipLimits;
pub use quic::{
    BacklogMarks, SendResult, TolerantCubicConfig, create_endpoint, create_server_config,
};
pub(crate) use quic::{Peer, create_client_config};
use quinn_proto::{ConnectionHandle, DatagramEvent, Endpoint, Incoming};
use silver_common::{
    CacheFrameRef, ClusterLinkStats, ClusterMsgOut, GossipMsgOut, GossipTraffic, Identify, Keypair,
    P2pConnectionStats, P2pSend, P2pStreamId, PeerConnectionId, PeerId, ProtoIdentify,
    ProtoIdentifyView, RpcOutbound, RpcRequestOutbound, StreamProtocol, TCacheRead, routes, typed,
};

use crate::{
    NetworkCounters, RemotePeer,
    p2p::streams::{AcquiredRpcOutbound, RpcCodecPool},
    socket::{MAX_GSO_SEGMENTS, Socket},
};

/// Function to spin the P2p stack - invoked from tile main loop.
pub fn p2p_spin<F: FnMut(NetEvent)>(
    poll: &Poll,
    p2p_endpoint: &mut P2p,
    p2p_socket: &mut Socket,
    context: &mut Context,
    now: Instant,
    on_event: &mut F,
) -> bool {
    p2p_socket.flush(poll);
    let mut did_work = false;
    did_work |= p2p_endpoint.poll(now, poll, p2p_socket, context, &mut |evt| {
        did_work = true;
        on_event(evt);
    });
    p2p_socket.flush(poll);
    did_work
}

/// Lifecycle events surfaced by the network layer during `poll()`. The
/// application handles these inline via the callback passed to `poll`.
///
/// `RpcInbound(_)` carries up to 4 KB of inline payload (BlocksByRoot
/// request) which dwarfs the other variants — same trade-off as
/// `PeerControl::P2pDial`. Boxing would defeat the inline-payload win;
/// the spine slot already pays the largest-variant cost per event so
/// allow it here too.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum NetEvent {
    /// A peer connection has been established and its PeerId verified.
    PeerConnected {
        peer: RemotePeer,
        addr: SocketAddr,
        local_dialler: bool,
    },
    /// Peer Identify response
    PeerIdentify {
        peer: PeerConnectionId,
        identify: Identify,
    },
    /// A peer connection has been lost or the underlying QUIC connection
    /// drained.
    PeerDisconnected {
        peer: RemotePeer,
    },
    /// A peer's gossip fell behind (`high`): its oldest message has waited
    /// `wait_ms` to be taken by the transport, with `bytes` queued. Or it
    /// caught up, `drain_ms` later, `bytes` the most queued meanwhile.
    GossipBacklog {
        p2p_peer: PeerConnectionId,
        high: bool,
        bytes: u32,
        wait_ms: u32,
        drain_ms: u32,
    },
    /// A stream has completed multistream-select negotiation and is ready
    /// for application traffic.
    StreamReady {
        stream: P2pStreamId,
    },
    /// A stream was closed or rejected.
    StreamClosed {
        stream: P2pStreamId,
        application_id: Option<u64>,
    },
    /// A complete inbound RPC chunk has been decoded into a typed
    /// `RpcInbound`. Network tile produces this onto the `rpc_inbound`
    /// spine queue. Inline-payload variants (every `RpcRequest` variant
    /// plus small `RpcResponse` variants like Status/Ping/MetaData/Error)
    /// carry their bytes directly; large-payload variants such as
    /// `RpcResponse::BeaconBlock` and `DataColumnSidecar` carry a
    /// `TCacheRead` ref into the `rpc_in` TCache.
    RpcInbound(silver_common::RpcInbound),
    /// SSZ-shape / chunk-framing violation observed on an RPC stream.
    /// Network tile translates this into `PeerEvent::RpcMisbehaviour`
    /// onto `peer_events`. The peer manager applies the P5 score delta.
    RpcMisbehaviour {
        p2p_peer: PeerConnectionId,
        severity: silver_common::RpcSeverity,
    },
    /// A per-connection inbound quota was exceeded; the offending stream
    /// was reset.
    InboundRateLimited {
        p2p_peer: PeerConnectionId,
        severity: silver_common::RpcSeverity,
        offence: silver_common::RpcOffence,
    },
    IWantWritten {
        p2p_peer: PeerConnectionId,
        seq: u64,
    },
    GossipUnobserved {
        p2p_peer: PeerConnectionId,
    },
    Gossip {
        stream: P2pStreamId,
        msg: TCacheRead,
    },
    Cluster {
        stream: P2pStreamId,
        raft_id: u64,
        msg: TCacheRead,
    },
}

pub struct P2p {
    keypair: Keypair,
    endpoint: Endpoint,
    peers: FxHashMap<ConnectionHandle, Peer>,
    // Peer queues and Quinn owners must drop before their shared budgets.
    segmented_limits: Option<Box<SegmentedGossipLimits>>,
    rpc_codec_pool: RpcCodecPool,
    banned: FxHashSet<PeerId>,
    timeout: Option<Duration>,
    recv_count: usize,
    stats_cursor: usize,
    peer_count: u32,
    admission: InboundAdmission,
    inbound_limits: InboundLimits,
    congestion: TolerantCubicConfig,
    backlog_marks: BacklogMarks,
    /// The ingress eviction the peers were told of, for one pass.
    announced_eviction: Option<u64>,
    peer_pass: PeerPass,
}

/// A peer's due state changes only through a mutation of it or its wake
/// deadline, so `poll` skips its pass over the peers until one happens.
struct PeerPass {
    /// A peer was mutated since the last pass.
    touched: bool,
    /// A peer was still due after the last pass.
    dirty: bool,
    next_wake: Option<Instant>,
}

impl PeerPass {
    fn take_due(&mut self, now: Instant) -> bool {
        let due = self.touched || self.dirty || self.next_wake.is_some_and(|t| t <= now);
        self.touched = false;
        due
    }

    fn timeout(&self, now: Instant) -> Option<Duration> {
        if self.dirty {
            Some(Duration::ZERO)
        } else {
            self.next_wake.map(|t| t.saturating_duration_since(now))
        }
    }
}

fn peer_by_connection_mut(
    peers: &mut FxHashMap<ConnectionHandle, Peer>,
    connection: PeerConnectionId,
) -> Option<&mut Peer> {
    peers.get_mut(&ConnectionHandle(connection.index())).filter(|p| p.id().connection == connection)
}

impl P2p {
    pub fn new(
        keypair: Keypair,
        endpoint: Endpoint,
        max_connections: usize,
        trusted_peer_ips: FxHashMap<PeerId, IpAddr>,
        inbound_limits: InboundLimits,
        congestion: TolerantCubicConfig,
        backlog_marks: BacklogMarks,
    ) -> Self {
        assert!(inbound_limits.gossip_bytes_per_second > 0, "gossip byte rate must be positive");
        assert!(inbound_limits.streams_per_second > 0, "inbound stream rate must be positive");
        assert!(
            backlog_marks.high > Duration::ZERO && backlog_marks.low <= backlog_marks.high,
            "backlog high mark must be positive and at least the low mark"
        );
        Self {
            keypair,
            endpoint,
            peers: FxHashMap::default(),
            segmented_limits: None,
            rpc_codec_pool: RpcCodecPool::default(),
            banned: FxHashSet::default(),
            timeout: Some(Duration::ZERO),
            recv_count: 0,
            stats_cursor: 0,
            peer_count: 0,
            admission: InboundAdmission::new(max_connections, trusted_peer_ips),
            inbound_limits,
            congestion,
            backlog_marks,
            announced_eviction: None,
            peer_pass: PeerPass { touched: true, dirty: false, next_wake: None },
        }
    }

    /// Keeps `slots` of the connection cap for peers this node dials.
    pub fn with_dial_reserve(mut self, slots: usize) -> Self {
        self.admission.reserve_for_dials(slots);
        self
    }

    /// Round-robin by connection handle from the last sampled position, so
    /// periodic small batches cover every peer without a full sweep.
    pub fn sample_stats(
        &mut self,
        now: Instant,
        batch: usize,
        emit: &mut impl FnMut(P2pConnectionStats),
    ) {
        self.peer_pass.touched = true;
        for _ in 0..batch.min(self.peers.len()) {
            let next = self
                .peers
                .keys()
                .filter(|h| h.0 > self.stats_cursor)
                .min_by_key(|h| h.0)
                .or_else(|| self.peers.keys().min_by_key(|h| h.0))
                .copied();
            let Some(handle) = next else {
                return;
            };
            self.stats_cursor = handle.0;
            let Some(peer) = self.peers.get_mut(&handle) else { return };
            if let Some(stats) = peer.stats(now) {
                emit(stats);
            }
        }
    }

    pub fn sample_cluster_links(&self, context: &Context, emit: &mut impl FnMut(ClusterLinkStats)) {
        let Some(nodes) = &context.cluster_nodes else {
            return;
        };
        for node_id in nodes.raft_ids() {
            let peer = nodes
                .connection_id(node_id)
                .and_then(|connection| self.peers.get(&ConnectionHandle(connection.index())));
            emit(peer.map_or(
                ClusterLinkStats {
                    node_id,
                    connected: false,
                    rtt: Duration::ZERO,
                    out_queue_len: 0,
                    overwrites: 0,
                },
                |peer| peer.cluster_link_stats(node_id),
            ));
        }
    }

    /// Request an outbound connection to a peer.
    pub fn connect(
        &mut self,
        peer_id: PeerId,
        addr: SocketAddr,
        now: Instant,
    ) -> Result<(), Error> {
        let ip = addr.ip().to_canonical();
        let is_broadcast = matches!(ip, IpAddr::V4(v4) if v4.is_broadcast());
        if ip.is_unspecified() || ip.is_multicast() || is_broadcast {
            return Err(Error::new(ErrorKind::InvalidInput, "peer address is not unicast"));
        }

        let client_config = create_client_config(&self.keypair, Some(peer_id), &self.congestion)?;
        let (handle, connection) =
            self.endpoint.connect(now, client_config, addr, "x").map_err(Error::other)?;

        let peer = Peer::new(
            handle,
            connection,
            self.peer_count,
            peer_id,
            self.inbound_limits,
            self.backlog_marks,
        );
        self.peer_count = self.peer_count.wrapping_add(1);
        self.peers.insert(handle, peer);
        self.peer_pass.touched = true;
        Ok(())
    }

    // TODO supply disconnect reason
    pub fn disconnect(&mut self, peer: PeerConnectionId, now: Instant) {
        // Close but keep the peer: the poll loop must keep driving the
        // connection through its drain (CONNECTION_CLOSE retransmits,
        // endpoint events) until the drained reap removes it.
        if let Some(p) = peer_by_connection_mut(&mut self.peers, peer) {
            p.shutdown(now, &mut self.rpc_codec_pool);
            self.peer_pass.touched = true;
        }
    }

    // /// Open a new bidirectional stream on the given peer connection with the
    // /// specified protocol. Multistream-select negotiation runs internally;
    // /// `NetEvent::StreamReady` is delivered via the event callback once it
    // /// completes. Returns `None` if the connection isn't ready yet.
    // pub fn open_stream(&mut self, peer: usize, protocol: StreamProtocol) ->
    // Option<StreamId> {     let peer_obj =
    // self.peers.get_mut(&ConnectionHandle(peer))?;     peer_obj.
    // open_stream(protocol) }

    /// Ban means no session: the deny set covers future handshakes (checked
    /// at `Event::Connected` only), so any live connection must be shut down
    /// here or it survives the ban untouched.
    pub fn ban_peer(&mut self, peer_id: PeerId, now: Instant) {
        self.banned.insert(peer_id);
        if let Some(peer) = self.peers.values_mut().find(|p| p.id().peer_id == peer_id) {
            silver_log::info!(?peer_id, "closing connection: peer banned");
            peer.shutdown(now, &mut self.rpc_codec_pool);
            self.peer_pass.touched = true;
        }
    }

    pub fn unban_peer(&mut self, peer_id: PeerId) {
        self.banned.remove(&peer_id);
    }

    pub fn set_trusted_peer_ip(&mut self, peer_id: PeerId, ip: IpAddr) {
        self.admission.set_trusted_peer_ip(peer_id, ip);
    }

    /// Already open connections to the member become cluster links now,
    /// since a link is otherwise mapped only when a connection opens.
    pub fn set_cluster_member(
        &mut self,
        context: &mut Context,
        node_id: u64,
        peer_id: PeerId,
        addr: SocketAddr,
    ) {
        self.admission.set_cluster_member_ip(node_id, addr.ip());
        self.banned.remove(&peer_id);
        let Some(nodes) = context.cluster_nodes.as_mut() else {
            return;
        };
        nodes.set_member(node_id, peer_id);
        for peer in self.peers.values().filter(|peer| peer.id().peer_id == peer_id) {
            nodes.connected(peer.id());
        }
    }

    pub fn remove_cluster_member(&mut self, context: &mut Context, node_id: u64) {
        self.admission.remove_cluster_member(node_id);
        if let Some(nodes) = context.cluster_nodes.as_mut() {
            nodes.remove(node_id);
        }
    }

    pub(crate) fn recv(
        &mut self,
        now: Instant,
        data: bytes::BytesMut,
        remote: SocketAddr,
        scratch: &mut Vec<u8>,
        socket: &UdpSocket,
    ) -> bool {
        self.recv_count += data.len();

        let Some(event) = self.endpoint.handle(now, remote, None, None, data, scratch) else {
            return false;
        };
        match event {
            DatagramEvent::ConnectionEvent(handle, conn_event) => {
                if let Some(peer) = self.peers.get_mut(&handle) {
                    peer.event(conn_event);
                    self.peer_pass.touched = true;
                }
            }
            DatagramEvent::NewConnection(incoming) => self.admit(incoming, now, scratch, socket),
            DatagramEvent::Response(rsp) => {
                let _ = socket.send_to(&scratch[..rsp.size], rsp.destination);
            }
        }
        true
    }

    /// Hard population cap: refuse at the QUIC layer (pre-TLS, cheap) — the
    /// peer manager's score-based trim only polices quality inside the band
    /// below this.
    fn admit(
        &mut self,
        incoming: Incoming,
        now: Instant,
        scratch: &mut Vec<u8>,
        socket: &UdpSocket,
    ) {
        let validated = incoming.remote_address_validated();
        match self.admission.decide(incoming.remote_address(), validated, self.peers.len()) {
            Admission::Refuse => {
                NetworkCounters::InboundRefused.inc();
                let rsp = self.endpoint.refuse(incoming, scratch);
                let _ = socket.send_to(&scratch[..rsp.size], rsp.destination);
            }
            Admission::Retry => {
                NetworkCounters::InboundRetried.inc();
                match self.endpoint.retry(incoming, scratch) {
                    Ok(rsp) => {
                        let _ = socket.send_to(&scratch[..rsp.size], rsp.destination);
                    }
                    Err(e) => self.endpoint.ignore(e.into_incoming()),
                }
            }
            Admission::Accept => match self.endpoint.accept(incoming, now, scratch, None) {
                Ok((handle, conn)) => {
                    NetworkCounters::InboundAccepted.inc();
                    self.admission.accepted(conn.remote_address().ip());
                    let peer = Peer::new(
                        handle,
                        conn,
                        self.peer_count,
                        PeerId::default(),
                        self.inbound_limits,
                        self.backlog_marks,
                    );
                    self.peer_count = self.peer_count.wrapping_add(1);
                    self.peers.insert(handle, peer);
                    self.peer_pass.touched = true;
                }
                Err(e) => {
                    silver_log::debug!(cause=?e.cause, "accept");
                    if let Some(rsp) = e.response {
                        let _ = socket.send_to(&scratch[..rsp.size], rsp.destination);
                    }
                }
            },
        }
    }

    /// Drive the network. `data` handles byte movement for streams;
    /// `on_event` is called inline for lifecycle events.
    pub fn poll<E>(
        &mut self,
        now: Instant,
        poll: &Poll,
        socket: &mut Socket,
        context: &mut Context,
        on_event: &mut E,
    ) -> bool
    where
        E: FnMut(NetEvent),
    {
        let did_work =
            self.peer_pass.take_due(now) && self.spin_peers(now, poll, socket, context, on_event);

        // Its holder takes an eviction in the pass after it is announced; one
        // it did not take names no gossip body and is dropped.
        match context.evict_ingress {
            Some(seq) if self.announced_eviction != Some(seq) => {
                self.announced_eviction = Some(seq);
                self.peers.values_mut().for_each(Peer::spin_gossip_bodies);
                self.peer_pass.dirty = true;
            }
            Some(_) => {
                context.evict_ingress = None;
                self.announced_eviction = None;
            }
            None => self.announced_eviction = None,
        }

        // The tile clamps this to its tick.
        self.timeout = self.peer_pass.timeout(now);

        NetworkCounters::P2pConnections.set(self.peers.len() as u64);
        if let Some(limits) = &self.segmented_limits {
            limits.publish_gauges();
        }
        did_work
    }

    fn spin_peers<E>(
        &mut self,
        now: Instant,
        poll: &Poll,
        socket: &mut Socket,
        context: &mut Context,
        on_event: &mut E,
    ) -> bool
    where
        E: FnMut(NetEvent),
    {
        let mut did_work = false;
        let mut ep_callback = |handle, ep_event| self.endpoint.handle_event(handle, ep_event);

        let mut any_dirty = false;
        let mut min_wake: Option<Instant> = None;
        let fold_wake = |min_wake: &mut Option<Instant>, t: Option<Instant>| {
            if let Some(t) = t {
                *min_wake = Some(min_wake.map_or(t, |cur| cur.min(t)));
            }
        };

        let mut dead_peers = vec![];
        for peer in self.peers.values_mut() {
            if !peer.due(now) {
                fold_wake(&mut min_wake, peer.wake_at());
                continue;
            }

            // N.B. peer transmit MUST be called before peer.spin();
            did_work |= drain_transmits(peer, socket, poll, now);
            peer.spin(
                now,
                &mut ep_callback,
                context,
                on_event,
                &self.banned,
                &mut self.rpc_codec_pool,
            );
            // Send what spin produced this pass — a settled peer gets no
            // further visit to flush it.
            did_work |= drain_transmits(peer, socket, poll, now);
            peer.settle(socket.is_blocked());

            if peer.take_inbound_handshake_end() {
                self.admission.handshake_ended();
            }

            // Local closes emit no ConnectionLost event; clear identities before handle
            // reuse.
            if peer.is_closed() &&
                let Some(nodes) = context.cluster_nodes.as_mut()
            {
                nodes.disconnected(peer.id().connection);
            }

            if peer.due(now) {
                any_dirty = true;
            } else {
                fold_wake(&mut min_wake, peer.wake_at());
            }

            if peer.is_drained() {
                silver_log::debug!(peer_id=?peer.id().peer_id, addr=?peer.id().addr, "peer is drained");
                if peer.is_inbound() {
                    self.admission.closed(peer.id().addr.ip());
                }
                dead_peers.push(peer.id().clone());
                on_event(NetEvent::PeerDisconnected { peer: peer.id().clone() });
            }
        }

        for dead_peer in dead_peers {
            self.peers.remove(&ConnectionHandle(dead_peer.connection.index()));
        }
        self.peer_pass.dirty = any_dirty;
        self.peer_pass.next_wake = min_wake;
        did_work
    }

    pub fn enqueue_gossip(
        &mut self,
        msg: GossipMsgOut,
        context: &mut Context,
        now: Instant,
    ) -> SendResult {
        self.peer_pass.touched = true;
        let Some(peer) = peer_by_connection_mut(&mut self.peers, msg.peer_id) else {
            return SendResult::UnknownPeer;
        };
        let result = match context
            .reader
            .acquire_strict_in::<routes::ControlGossip>(msg.into())
            .map(typed::Pin::into_inner)
        {
            Some(acquired) => {
                peer.send_gossip(acquired, msg.traffic, &mut self.rpc_codec_pool, now)
            }
            None => SendResult::Dropped(None),
        };
        result.map_dropped(|dropped| {
            dropped.map_or(P2pSend::Gossip(msg), |old| old.into_message(msg.peer_id))
        })
    }

    pub fn enqueue_segmented_gossip(
        &mut self,
        peer_id: PeerConnectionId,
        frame: CacheFrameRef,
        traffic: GossipTraffic,
        partial_cells: Option<u8>,
        context: &mut Context,
        now: Instant,
    ) -> SendResult {
        self.peer_pass.touched = true;
        let result = match peer_by_connection_mut(&mut self.peers, peer_id) {
            Some(peer) => peer.send_segmented_gossip(
                frame,
                traffic,
                partial_cells,
                context,
                self.segmented_limits.get_or_insert_with(Box::default),
                &mut self.rpc_codec_pool,
                now,
            ),
            None => SendResult::UnknownPeer,
        };
        result.map_dropped(|dropped| {
            dropped.map_or(
                P2pSend::SegmentedGossip { peer_id, frame, traffic, partial_cells },
                |old| old.into_message(peer_id),
            )
        })
    }

    pub fn enqueue_rpc_out(&mut self, msg: RpcOutbound, context: &mut Context) -> SendResult {
        self.peer_pass.touched = true;
        let result = match peer_by_connection_mut(&mut self.peers, msg.peer_id()) {
            Some(peer) => {
                silver_log::debug!(protocol=?msg.protocol(), peer=?msg.peer_id(), "enqueue outbound rpc request");
                let acquired_msg = AcquiredRpcOutbound::from((msg, &mut context.reader));
                peer.send_rpc(acquired_msg)
            }
            None => SendResult::UnknownPeer,
        };
        result.map_dropped(|dropped| {
            P2pSend::Rpc(dropped.map_or(msg, |old| old.into_message(msg.peer_id())))
        })
    }

    pub(crate) fn cancel_rpc(
        &mut self,
        peer: PeerConnectionId,
        protocol: StreamProtocol,
        application_id: u64,
    ) {
        if let Some(peer) = peer_by_connection_mut(&mut self.peers, peer) {
            self.peer_pass.touched = true;
            peer.cancel_rpc(protocol, application_id, &mut self.rpc_codec_pool);
        }
    }

    pub fn enqueue_cluster_out(&mut self, msg: ClusterMsgOut, context: &mut Context) -> SendResult {
        self.peer_pass.touched = true;
        match context
            .cluster_peer(msg.to)
            .and_then(|conn| peer_by_connection_mut(&mut self.peers, conn))
        {
            Some(peer) => match context
                .reader
                .acquire_strict_in::<routes::ClusterOutbound>(msg.data)
                .map(typed::Pin::into_inner)
            {
                Some(acquired) => peer.send_cluster(acquired, &mut self.rpc_codec_pool),
                None => SendResult::Dropped(None),
            },
            None => SendResult::UnknownPeer,
        }
    }

    pub fn enqueue_identify(&mut self, peer: PeerConnectionId) -> SendResult {
        self.peer_pass.touched = true;
        match peer_by_connection_mut(&mut self.peers, peer) {
            Some(peer) => peer.send_identify(),
            None => SendResult::UnknownPeer,
        }
    }

    pub fn has_pending_outbound(&self, peer: usize) -> bool {
        self.peers
            .get(&ConnectionHandle(peer))
            .map(|p| p.has_pending_outbound())
            .unwrap_or_default()
    }

    pub fn pending(&self, peer: usize) -> usize {
        self.peers.get(&ConnectionHandle(peer)).map(|p| p.pending()).unwrap_or_default()
    }

    pub fn timeout(&self) -> Option<Duration> {
        self.timeout
    }

    pub fn update_identify_record(
        &self,
        identify: &ProtoIdentify,
        new_addr: IpAddr,
    ) -> Result<ProtoIdentify, Error> {
        let proto_bytes = identify.encode_to_vec();
        let view = ProtoIdentifyView::decode_view(proto_bytes.as_slice()).map_err(Error::other)?;
        let mut identify = Identify::try_from(view).map_err(Error::other)?;

        if new_addr.is_ipv4() {
            if let Some(tcp_v4) = &mut identify.tcp_ipv4 {
                tcp_v4.set_ip(new_addr);
            }
            if let Some(udp_v4) = &mut identify.udp_ipv4 {
                udp_v4.set_ip(new_addr);
            }
        } else {
            if let Some(tcp_v6) = &mut identify.tcp_ipv6 {
                tcp_v6.set_ip(new_addr);
            }
            if let Some(udp_v6) = &mut identify.udp_ipv6 {
                udp_v6.set_ip(new_addr);
            }
        }

        // Rebuild and resign identify proto.
        Ok(ProtoIdentify::from((&identify, &self.keypair)))
    }

    pub fn goodbye_all(&mut self, context: &mut Context) {
        let peer_ids = self.peers.values().map(|p| p.id().connection).collect::<Vec<_>>();
        for id in peer_ids {
            let goodbye = RpcOutbound::Request(RpcRequestOutbound {
                application_id: 0,
                peer: id,
                request: silver_common::RpcRequest::Goodbye(1u64.to_le_bytes()),
            });
            self.enqueue_rpc_out(goodbye, context);
        }
    }

    pub fn shutdown(&mut self) {
        let now = Instant::now();
        self.peer_pass.touched = true;
        for peer in self.peers.values_mut() {
            peer.shutdown(now, &mut self.rpc_codec_pool);
        }
    }
}

/// Drain the peer's pending quinn transmits onto the socket until it has
/// nothing to send, the pacer defers, or the socket blocks.
fn drain_transmits(peer: &mut Peer, socket: &mut Socket, poll: &Poll, now: Instant) -> bool {
    let mut did_work = false;
    while !socket.is_blocked() &&
        socket.send(poll, |buf| {
            let transmit = peer.transmit(now, MAX_GSO_SEGMENTS, buf);
            if let Some(t) = &transmit {
                did_work = true;
                NetworkCounters::P2pBytesSent.add(t.size as u64);
            }
            transmit
        })
    {}
    did_work
}

#[cfg(test)]
mod tests {
    use std::{net::UdpSocket as ClientSocket, sync::Arc};

    use bytes::BytesMut;
    use quinn_proto::{ClientConfig, Connection, EndpointConfig};

    use super::{admission::HANDSHAKES_BEFORE_RETRY, *};

    struct Handshake {
        server: P2p,
        server_socket: UdpSocket,
        client_endpoint: Endpoint,
        client_config: ClientConfig,
        client_socket: ClientSocket,
        now: Instant,
    }

    impl Handshake {
        fn new(max_connections: usize, trusted_peer_ips: FxHashMap<PeerId, IpAddr>) -> Self {
            let server_keypair = Keypair::from_secret(&[1; 32]).unwrap();
            let client_keypair = Keypair::from_secret(&[2; 32]).unwrap();
            let congestion = TolerantCubicConfig::default();
            let server_config = create_server_config(&server_keypair, &congestion).unwrap();
            let client_config =
                create_client_config(&client_keypair, Some(server_keypair.peer_id()), &congestion)
                    .unwrap();
            let endpoint = create_endpoint(Some(Arc::new(server_config))).unwrap();
            let client_socket = ClientSocket::bind("127.0.0.1:0").unwrap();
            client_socket.set_read_timeout(Some(Duration::from_secs(1))).unwrap();

            Self {
                server: P2p::new(
                    server_keypair,
                    endpoint,
                    max_connections,
                    trusted_peer_ips,
                    InboundLimits::default(),
                    congestion,
                    BacklogMarks::default(),
                ),
                server_socket: UdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap(),
                client_endpoint: Endpoint::new(
                    Arc::new(EndpointConfig::default()),
                    None,
                    false,
                    None,
                ),
                client_config,
                client_socket,
                now: Instant::now(),
            }
        }

        fn client_addr(&self) -> SocketAddr {
            self.client_socket.local_addr().unwrap()
        }

        fn connect(&mut self) -> Connection {
            let server_addr = self.server_socket.local_addr().unwrap();
            let config = self.client_config.clone();
            self.client_endpoint.connect(self.now, config, server_addr, "x").unwrap().1
        }

        fn send_initial(&mut self, client: &mut Connection, from: SocketAddr) {
            let mut buf = Vec::new();
            let tx = client.poll_transmit(self.now, 1, &mut buf).unwrap();
            let data = BytesMut::from(&buf[..tx.size]);
            self.server.recv(self.now, data, from, &mut Vec::new(), &self.server_socket);
        }

        fn receive_response(&mut self, client: &mut Connection) {
            let mut buf = [0; 2048];
            let (len, from) = self.client_socket.recv_from(&mut buf).unwrap();
            let data = BytesMut::from(&buf[..len]);
            let event =
                self.client_endpoint.handle(self.now, from, None, None, data, &mut Vec::new());
            let Some(DatagramEvent::ConnectionEvent(_, event)) = event else {
                panic!("server response not routed to the client connection");
            };
            client.handle_event(event);
        }
    }

    #[test]
    fn trusted_bypass_over_cap_validates_address_with_retry() {
        let trusted = FxHashMap::from_iter([(PeerId::default(), IpAddr::from([127, 0, 0, 1]))]);
        let mut handshake = Handshake::new(1, trusted);
        let dialled = Keypair::from_secret(&[3; 32]).unwrap().peer_id();
        handshake.server.connect(dialled, "127.0.0.1:1".parse().unwrap(), handshake.now).unwrap();
        let mut client = handshake.connect();
        let client_addr = handshake.client_addr();

        handshake.send_initial(&mut client, client_addr);
        assert_eq!(handshake.server.peers.len(), 1, "unvalidated Initial must not allocate state");

        handshake.receive_response(&mut client);
        handshake.send_initial(&mut client, client_addr);
        assert_eq!(handshake.server.peers.len(), 2);
    }

    #[test]
    fn connect_refuses_non_unicast_addresses() {
        let mut handshake = Handshake::new(100, FxHashMap::default());
        let dialled = Keypair::from_secret(&[3; 32]).unwrap().peer_id();

        for addr in [
            "0.0.0.0:9000",
            "[::]:9000",
            "224.0.0.1:9000",
            "[ff02::1]:9000",
            "255.255.255.255:9000",
            "[::ffff:255.255.255.255]:9000",
        ] {
            let result = handshake.server.connect(dialled, addr.parse().unwrap(), handshake.now);
            assert_eq!(result.map_err(|e| e.kind()), Err(ErrorKind::InvalidInput), "{addr}");
        }
        assert!(handshake.server.peers.is_empty());
    }

    #[test]
    fn connect_accepts_loopback_private_and_link_local_addresses() {
        let mut handshake = Handshake::new(100, FxHashMap::default());
        let dialled = Keypair::from_secret(&[3; 32]).unwrap().peer_id();

        for addr in ["127.0.0.1:9000", "[::1]:9000", "10.0.0.1:9000", "[fe80::1%1]:9000"] {
            handshake.server.connect(dialled, addr.parse().unwrap(), handshake.now).unwrap();
        }
        assert_eq!(handshake.server.peers.len(), 4);
    }

    #[test]
    fn unvalidated_initials_hold_a_bounded_number_of_handshakes() {
        let mut handshake = Handshake::new(1000, FxHashMap::default());
        for i in 0..100u8 {
            let mut client = handshake.connect();
            handshake.send_initial(&mut client, SocketAddr::from(([192, 0, 2, i], 9000)));
        }
        let held = handshake.server.peers.len();
        assert_eq!(held, HANDSHAKES_BEFORE_RETRY);

        let mut client = handshake.connect();
        let client_addr = handshake.client_addr();
        handshake.send_initial(&mut client, client_addr);
        handshake.receive_response(&mut client);
        handshake.send_initial(&mut client, client_addr);
        assert_eq!(handshake.server.peers.len(), held + 1);
    }
}

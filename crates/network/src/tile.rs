use std::{
    io::Error,
    net::SocketAddr,
    os::fd::{AsRawFd, RawFd},
    time::{Duration, Instant},
};

use flux::{
    spine::{FluxSpine, SpineAdapter, SpineProducers},
    tile::Tile,
};
use flux_profiler::timed;
use fxhash::{FxHashMap, FxHashSet};
use mio::{Events, Poll, Token};
use quinn_proto::Transmit;
use secp256k1::PublicKey;
use silver_common::{
    BeaconStateEvent, CLUSTER_STATS_INTERVAL, ClusterIn, ClusterMsgIn, ClusterMsgOut, GossipMsgIn,
    GossipMsgOut, IngestionTime, P2pSend, PeerConnectionId, PeerControl, PeerEvent, PeerStats,
    RpcInbound, RpcOffence, RpcOutbound, SLOTS_PER_EPOCH, SilverSpine, SilverSpineProducers,
    TCacheError, TILE_IDLE_WAIT,
};
use silver_discovery::{DiscV5, Discovery, DiscoveryEvent};

use crate::{
    NetEvent, NetworkCounters, SendResult,
    p2p::{self, Context, P2p},
    socket::Socket,
};

const MAX_PENDING_OUTBOUND_GOSSIP_MSGS: usize = 1024;
const MAX_PENDING_OUTBOUND_RPC_MSGS: usize = 128;
const P2P_SOCKET_TOKEN: Token = Token(0);
const DISC_RX_MAX_BATCHES: usize = 4;
const P2P_RX_MAX_BATCHES: usize = 8;
const DISC_SOCKET_TOKEN: Token = Token(1);

const PEER_STATS_INTERVAL: Duration = Duration::from_millis(100);
const PEER_STATS_BATCH: usize = 8;

/// A dead cluster node fails every Raft message to it: one warning per outage,
/// not per message.
#[derive(Default)]
struct ClusterSendFailures(FxHashMap<u64, u64>);

impl ClusterSendFailures {
    fn record(&mut self, to: u64, result: &SendResult) {
        if matches!(result, SendResult::Ok) {
            if let Some(failed) = self.0.remove(&to) {
                silver_log::info!(to, failed, "cluster node reachable again");
            }
            return;
        }
        let failed = self.0.entry(to).or_default();
        *failed += 1;
        if *failed == 1 {
            silver_log::warn!(to, ?result, "cluster node unreachable");
        }
    }
}

/// Network is the only writer. Spend sampled space across passes and
/// identify a lost frame here, while we still know which peer sent it.
/// Overwriting unread entries would lose that information in Control.
#[derive(Default)]
struct GossipIngress {
    remaining: usize,
    reported: FxHashSet<PeerConnectionId>,
}

impl GossipIngress {
    fn begin_pass(&mut self) {
        if !self.reported.is_empty() {
            self.reported.clear();
        }
    }

    fn publish(&mut self, adapter: &mut SpineAdapter<SilverSpine>, frame: GossipMsgIn) {
        if self.remaining == 0 && self.reported.is_empty() {
            self.remaining = adapter.producers.gossip_in.max_writable_msgs_without_speeding_past();
        }
        if self.remaining != 0 {
            self.remaining -= 1;
            adapter.produce(frame);
        } else if self.reported.insert(frame.p2p_id.peer()) {
            adapter.produce(PeerEvent::P2pGossipUnobserved { p2p_peer: frame.p2p_id.peer() });
        }
    }
}

// Flux's timed SpineConsumer::consume hides both slot epochs and laps.
// Preserve its per-producer timer names and the unknown-producer slot while
// using the epoch-aware read until Flux exposes both in one operation.
struct SendTimers {
    base_dir: std::path::PathBuf,
    tile_info: flux::communication::ShmemData<flux::tile::TileInfo>,
    timers: Box<[Option<flux::Timer>]>,
}

impl SendTimers {
    fn new(spine: &SilverSpine) -> Self {
        Self {
            base_dir: spine.base_dir().to_owned(),
            tile_info: spine.tile_info.clone(),
            timers: vec![None; 256].into_boxed_slice(),
        }
    }

    fn start(&mut self, tile_id: u16) -> &mut flux::Timer {
        let slot = usize::from(tile_id).min(255);
        let timer = self.timers[slot].get_or_insert_with(|| {
            let producer = if slot == 255 {
                "unknown-producer".to_owned()
            } else {
                self.tile_info
                    .tiles
                    .get(slot)
                    .filter(|name| !name.is_empty())
                    .map_or_else(|| format!("producer-{slot}"), ToString::to_string)
            };
            let consumer = flux::utils::short_typename::<NetworkTile>();
            let message = flux::utils::short_typename::<P2pSend>();
            flux::Timer::new_with_base_dir(
                &self.base_dir,
                SilverSpine::app_name(),
                format!("{consumer}-{producer}-{message}"),
            )
        });
        timer.start();
        timer
    }
}

pub struct NetworkTile {
    inner: NetworkTileInner<DiscV5>,
    last_peer_stats: Instant,
    last_cluster_stats: Instant,
    last_fork_epoch: Option<u64>,
    cluster_send_failures: ClusterSendFailures,
    gossip_ingress: GossipIngress,
    send_timers: SendTimers,
}

impl NetworkTile {
    pub fn new(
        discv5_addr: SocketAddr,
        discv5: DiscV5,
        p2p_addr: SocketAddr,
        p2p_endpoint: P2p,
        p2p_context: Context,
        spine: &SilverSpine,
    ) -> Result<Self, Error> {
        let inner =
            NetworkTileInner::new(p2p_addr, p2p_endpoint, p2p_context, discv5_addr, discv5)?;
        Ok(Self {
            inner,
            last_peer_stats: Instant::now(),
            last_cluster_stats: Instant::now(),
            last_fork_epoch: None,
            cluster_send_failures: ClusterSendFailures::default(),
            gossip_ingress: GossipIngress::default(),
            send_timers: SendTimers::new(spine),
        })
    }

    pub fn p2p_mut(&mut self) -> &mut P2p {
        self.inner.p2p_mut()
    }

    #[timed]
    fn handle_peer_control(
        &mut self,
        peer_control: PeerControl,
        now: Instant,
        producers: &mut SilverSpineProducers,
    ) {
        match peer_control {
            PeerControl::Ban { p2p } => {
                if let Ok(pubkey) = PublicKey::from_slice(p2p.pubkey()) {
                    self.inner.discovery.ban_node(pubkey.into());
                }
                self.inner.p2p_endpoint.ban_peer(p2p, now);
            }
            PeerControl::Unban { p2p } => {
                if let Ok(pubkey) = PublicKey::from_slice(p2p.pubkey()) {
                    self.inner.discovery.unban_node(pubkey.into());
                }
                self.inner.p2p_endpoint.unban_peer(p2p);
            }
            PeerControl::BanIp { ip } => {
                self.inner.p2p_socket.ban(ip);
                self.inner.disc_socket.ban(ip);
            }
            PeerControl::UnbanIp { ip } => {
                self.inner.p2p_socket.unban(ip);
                self.inner.disc_socket.unban(ip);
            }
            PeerControl::DiscoverNodes => self.inner.discovery.find_nodes(),
            PeerControl::RestorePeer { enr } => {
                if let Some(addr) = self.inner.discovery.saved_peer_addr(&enr) {
                    producers.produce(PeerEvent::DiscNodeFound { enr, dial_addr: Some(addr) });
                }
            }
            PeerControl::UpdateEnrForkId { epoch, enr_fork_id } => {
                self.update_enr_fork_id(epoch, enr_fork_id)
            }
            PeerControl::UpdateEnrAttnets { attnets } => {
                self.inner.discovery.update_enr_attnets(attnets)
            }
            PeerControl::UpdateEnrSyncnets { syncnets } => {
                self.inner.discovery.update_enr_syncnets(syncnets)
            }
            PeerControl::UpdateEnrCgc { custody_group_count } => {
                self.inner.discovery.update_enr_cgc(custody_group_count)
            }
            PeerControl::P2pDial { p2p, addr } => {
                crate::NetworkCounters::DialAttempts.inc();
                silver_log::info!(peer_id=?p2p, ?addr, "dialling p2p peer");
                if let Err(e) = self.inner.p2p_endpoint.connect(p2p, addr, now) {
                    silver_log::error!(?e, ?p2p, ?addr, "failed to initiate p2p to peer");
                }
            }
            PeerControl::ClusterMember { node_id, peer_id, addr } => {
                silver_log::info!(node_id, ?peer_id, ?addr, "cluster member address");
                self.inner.p2p_endpoint.set_cluster_member(
                    &mut self.inner.context,
                    node_id,
                    peer_id,
                    addr,
                );
            }
            PeerControl::TrustedPeerIp { peer_id, ip } => {
                self.inner.p2p_endpoint.set_trusted_peer_ip(peer_id, ip);
            }
            PeerControl::ClusterMemberRemoved { node_id } => {
                silver_log::info!(node_id, "cluster member removed");
                self.inner.p2p_endpoint.remove_cluster_member(&mut self.inner.context, node_id);
            }
            PeerControl::P2pDisconnect { p2p: _, p2p_connection } => {
                self.inner.p2p_endpoint.disconnect(p2p_connection, now);
            }
            _ => {} // no-ops for this tile
        }
    }

    fn update_enr_fork_id(&mut self, epoch: u64, enr_fork_id: [u8; 16]) {
        if self.last_fork_epoch.is_none_or(|previous| epoch >= previous) {
            self.last_fork_epoch = Some(epoch);
            self.inner.update_enr_fork_id(enr_fork_id);
        }
    }

    fn body(&mut self, adapter: &mut SpineAdapter<SilverSpine>) {
        self.inner.context.loop_start();
        // Consume peer control messages
        let now = Instant::now();
        adapter.consume(|peer_control: PeerControl, producers| {
            self.handle_peer_control(peer_control, now, producers);
        });

        adapter.consume(|beacon_event: BeaconStateEvent, _producers| {
            if let BeaconStateEvent::Status { enr_fork_id, wall_slot, .. } = beacon_event {
                self.update_enr_fork_id(wall_slot / SLOTS_PER_EPOCH, enr_fork_id);
            }
        });

        adapter.consume(|cluster_event: ClusterMsgOut, producers| {
            let result = self.inner.enqueue_cluster_out(cluster_event);
            self.cluster_send_failures.record(cluster_event.to, &result);
            match result {
                SendResult::Ok => {}
                SendResult::Dropped(_) => NetworkCounters::ClusterOutboundOverwritten.inc(),
                _ => NetworkCounters::ClusterOutboundSendFailed.inc(),
            }
            if !matches!(result, SendResult::Ok) {
                producers
                    .cluster_inbound
                    .produce(&ClusterIn::NodeUnreachable(cluster_event.to).into());
            }
        });

        if now.duration_since(self.last_peer_stats) >= PEER_STATS_INTERVAL {
            self.last_peer_stats = now;
            self.inner.p2p_endpoint.sample_stats(now, PEER_STATS_BATCH, &mut |stats| {
                adapter.produce(PeerStats::P2p(stats));
            });
        }

        if now.duration_since(self.last_cluster_stats) >= CLUSTER_STATS_INTERVAL {
            self.last_cluster_stats = now;
            self.inner.p2p_endpoint.sample_cluster_links(&self.inner.context, &mut |stats| {
                adapter.produce(PeerStats::ClusterLink(stats));
            });
        }

        self.gossip_ingress.begin_pass();
        let mut on_event = |event| {
            adapter.set_ingestion_time(IngestionTime::now());
            match event {
                Event::P2pNet(net_event) => match net_event {
                    NetEvent::PeerConnected { peer, addr, local_dialler } => {
                        let port = addr.port();
                        adapter.produce(PeerEvent::P2pNewConnection {
                            p2p_peer_id: peer.connection,
                            peer_id_full: peer.peer_id,
                            ip: addr.ip().into(),
                            port,
                            local_dial: local_dialler,
                        });
                    }
                    NetEvent::PeerIdentify { peer, identify } => {
                        adapter.produce(PeerEvent::P2pPeerIdentity { p2p_peer: peer, identify });
                    }
                    NetEvent::PeerDisconnected { peer } => {
                        adapter.produce(RpcInbound::ConnectionClosed(peer.connection));
                        adapter.produce(PeerEvent::P2pDisconnect {
                            p2p_peer: peer.connection,
                            peer_id: peer.peer_id,
                        });
                    }
                    NetEvent::StreamReady { stream: _ } => {
                        // TODO notifiy new stream?
                    }
                    NetEvent::StreamClosed { stream, application_id } => {
                        adapter.produce(PeerEvent::P2pStreamClosed {
                            stream_id: stream,
                            application_id,
                        });
                    }
                    NetEvent::RpcInbound(rpc_inbound) => {
                        adapter.produce(rpc_inbound);
                    }
                    NetEvent::RpcMisbehaviour { p2p_peer, severity } => {
                        adapter.produce(PeerEvent::RpcMisbehaviour {
                            p2p_peer,
                            severity,
                            offence: RpcOffence::ChunkFraming,
                        });
                    }
                    NetEvent::GossipBacklog { p2p_peer, high, bytes, wait_ms, drain_ms } => {
                        match high {
                            true => NetworkCounters::GossipBacklogHigh.inc(),
                            false => {
                                NetworkCounters::GossipBacklogLow.inc();
                                NetworkCounters::GossipBacklogMs.add(drain_ms as u64);
                                NetworkCounters::GossipBacklogPeakBytes.add(bytes as u64);
                            }
                        }
                        adapter.produce(PeerEvent::P2pGossipBacklog {
                            p2p_peer,
                            high,
                            bytes,
                            wait_ms,
                            drain_ms,
                        });
                    }
                    NetEvent::InboundRateLimited { p2p_peer, severity, offence } => {
                        adapter.produce(PeerEvent::RpcMisbehaviour { p2p_peer, severity, offence });
                    }
                    NetEvent::IWantWritten { p2p_peer, seq } => {
                        adapter.produce(PeerEvent::P2pIWantWritten { p2p_peer, seq });
                    }
                    NetEvent::GossipUnobserved { p2p_peer } => {
                        adapter.produce(PeerEvent::P2pGossipUnobserved { p2p_peer });
                    }
                    NetEvent::Gossip { stream, msg } => {
                        self.gossip_ingress
                            .publish(adapter, GossipMsgIn { p2p_id: stream, tcache: msg });
                    }
                    NetEvent::Cluster { stream: _, raft_id, msg } => {
                        adapter.produce(ClusterIn::Msg(ClusterMsgIn { from: raft_id, data: msg }));
                    }
                },
                Event::Discovery(disc_event) => match disc_event {
                    DiscoveryEvent::NodeFound { enr, dial_addr } => {
                        adapter.produce(PeerEvent::DiscNodeFound { enr, dial_addr });
                    }
                    DiscoveryEvent::ExternalAddrChanged(socket_addr, seq) => {
                        adapter
                            .produce(PeerEvent::DiscExternalAddress { address: socket_addr, seq });
                    }
                    DiscoveryEvent::LocalEnrChanged(enr) => {
                        adapter.produce(PeerEvent::LocalEnr { enr });
                    }
                    _ => {} // no-ops
                },
            }
        };

        if self.inner.spin(&mut on_event) {
            adapter.mark_work();
        }

        let mut rpcs = 0;
        let mut gossips = 0;
        self.inner.send_drained = false;
        let mut processed = None;

        let now = Instant::now();

        loop {
            if rpcs > MAX_PENDING_OUTBOUND_RPC_MSGS || gossips > MAX_PENDING_OUTBOUND_GOSSIP_MSGS {
                break;
            }

            // A producer count includes in-progress writes. Only a consumed
            // slot epoch or an explicit lap gives an authoritative position.
            let (msg, producer_id, end) =
                match adapter.consumers.p2p_send.inner.try_consume_with_epoch() {
                    Ok((message, pos, version)) => {
                        *adapter.producers.timestamp_mut().ingestion_t_mut() =
                            message.ingestion_time();
                        (
                            message.into_data(),
                            message.tile_id(),
                            adapter.producers.p2p_send.queue.count_at(pos, version) + 1,
                        )
                    }
                    Err(flux::communication::ReadError::Empty) => {
                        self.inner.send_drained = true;
                        break;
                    }
                    Err(flux::communication::ReadError::SpedPast) => {
                        // Resume at the overwritten slot, including when the last
                        // lost send has no successor from Control. Never signal a
                        // successful write for any skipped message.
                        if let Some(end) = adapter.consumers.p2p_send.inner.resync() {
                            if let Some(deliveries) = self.inner.p2p_endpoint.gossip_deliveries() {
                                deliveries.report_gap();
                            }
                            silver_log::warn!(end, "Network overrun on p2p_send");
                            processed = Some(end);
                        }
                        adapter.mark_work();
                        break;
                    }
                };
            adapter.mark_work();
            let producers = &mut adapter.producers;

            let timer = self.send_timers.start(producer_id);
            let result = match msg {
                P2pSend::Gossip(gossip_msg_out) => {
                    gossips += 1;
                    silver_log::debug!(peer=?gossip_msg_out.peer_id, "send gossip");
                    self.inner.enqueue_gossip(gossip_msg_out, now)
                }
                P2pSend::SegmentedGossip { peer_id, frame, traffic, partial_cells } => {
                    gossips += 1;
                    self.inner.p2p_endpoint.enqueue_segmented_gossip(
                        peer_id,
                        frame,
                        traffic,
                        partial_cells,
                        &mut self.inner.context,
                        now,
                    )
                }
                P2pSend::Identify(peer) => self.inner.p2p_endpoint.enqueue_identify(peer),
                P2pSend::Rpc(rpc_outbound) => {
                    rpcs += 1;
                    self.inner.enqueue_rpc_out(rpc_outbound)
                }
                P2pSend::CancelRpc { peer, protocol, application_id } => {
                    self.inner.p2p_endpoint.cancel_rpc(peer, protocol, application_id);
                    producers.produce(PeerEvent::P2pRpcCancelled {
                        peer,
                        protocol,
                        application_id,
                    });
                    SendResult::Ok
                }
            };
            let dropped = match result {
                SendResult::Ok => None,
                SendResult::Dropped(Some(msg)) => Some(msg),
                SendResult::Dropped(None) => {
                    silver_log::error!(
                        peer = ?msg.peer_id(),
                        protocol = ?msg.protocol(),
                        "endpoint dropped a message without identifying it"
                    );
                    None
                }
                SendResult::StreamCreationError | SendResult::StreamGone => {
                    producers.produce(PeerEvent::P2pCannotCreateStream {
                        p2p_peer: msg.peer_id(),
                        protocol: msg.protocol(),
                        stream_gone: matches!(result, SendResult::StreamGone),
                    });
                    Some(msg)
                }
                SendResult::ConnectionClosing => {
                    silver_log::debug!(
                        peer = ?msg.peer_id(),
                        protocol = ?msg.protocol(),
                        "send refused: connection closing"
                    );
                    Some(msg)
                }
                SendResult::UnknownPeer => {
                    // Can happen if peer has disconnected.
                    silver_log::debug!(peer=?msg.peer_id(), protocol=?msg.protocol(), "Tried to send to unknown peer");
                    Some(msg)
                }
            };
            if let Some(msg) = dropped {
                producers.produce(PeerEvent::P2pOutboundMessageDropped {
                    p2p_peer: msg.peer_id(),
                    protocol: msg.protocol(),
                    msg,
                });
            }
            timer.record_processing_and_latency_from(producers.timestamp().ingestion_t.into());
            processed = Some(end);
        }
        // Claims or explicit refusals precede the release store that lets Control
        // retire owners.
        if let Some(end) = processed &&
            let Some(deliveries) = self.inner.p2p_endpoint.gossip_deliveries()
        {
            deliveries.complete_through(end);
        }
    }
}

#[allow(clippy::large_enum_variant)]
pub enum Event {
    P2pNet(NetEvent),
    Discovery(DiscoveryEvent),
}

impl NetworkTile {
    pub fn open_tcaches(&mut self) -> Result<(), TCacheError> {
        self.inner.context.open_tcaches()
    }
}

impl Tile<SilverSpine> for NetworkTile {
    fn on_attach(&mut self, adapter: &mut SpineAdapter<SilverSpine>) {
        adapter.subscribe_broadcast::<P2pSend>();
        adapter.subscribe_broadcast::<BeaconStateEvent>();
        adapter.subscribe_broadcast::<PeerControl>();
        adapter.subscribe_broadcast::<ClusterMsgOut>();
        adapter.subscribe_broadcast::<P2pSend>();
    }

    fn loop_body(&mut self, adapter: &mut SpineAdapter<SilverSpine>) {
        self.body(adapter);
    }

    fn try_init(&mut self, _adapter: &mut SpineAdapter<SilverSpine>) -> bool {
        self.open_tcaches().expect("tcache wiring");
        true
    }

    fn wait_sources(&mut self, fds: &mut Vec<RawFd>) -> Option<Instant> {
        fds.push(self.inner.poll.as_raw_fd());
        Some(Instant::now() + self.inner.idle_wait())
    }

    fn teardown(mut self, _adapter: &mut SpineAdapter<SilverSpine>) {
        // Enqueue goodbyes
        self.inner.goodbye_all();
        p2p::p2p_spin(
            &self.inner.poll,
            &mut self.inner.p2p_endpoint,
            &mut self.inner.p2p_socket,
            &mut self.inner.context,
            Instant::now(),
            &mut |_| {},
        );
        self.inner.p2p_socket.flush(&self.inner.poll);

        // Close all p2p connections
        self.p2p_mut().shutdown();
        p2p::p2p_spin(
            &self.inner.poll,
            &mut self.inner.p2p_endpoint,
            &mut self.inner.p2p_socket,
            &mut self.inner.context,
            Instant::now(),
            &mut |_| {},
        );
        self.inner.p2p_socket.flush(&self.inner.poll);
    }
}

pub struct NetworkTileInner<D>
where
    D: Discovery,
{
    p2p_socket: Socket,
    p2p_endpoint: P2p,
    poll: Poll,
    events: Events,
    context: Context,
    disc_socket: Socket,
    discovery: D,
    // The last send pass ran the `P2pSend` queue empty; licenses snapshots.
    send_drained: bool,
}

impl<D> NetworkTileInner<D>
where
    D: Discovery,
{
    pub fn new(
        p2p_addr: SocketAddr,
        p2p_endpoint: P2p,
        context: Context,
        discovery_addr: SocketAddr,
        discovery: D,
    ) -> Result<Self, Error> {
        let poll = Poll::new()?;
        let p2p_socket = Socket::new(p2p_addr, &poll, P2P_SOCKET_TOKEN)?;
        let disc_socket = Socket::new(discovery_addr, &poll, DISC_SOCKET_TOKEN)?;
        Ok(Self {
            p2p_socket,
            p2p_endpoint,
            poll,
            events: Events::with_capacity(8),
            context,
            disc_socket,
            discovery,
            send_drained: true,
        })
    }

    pub fn p2p_mut(&mut self) -> &mut P2p {
        &mut self.p2p_endpoint
    }

    pub fn update_enr_fork_id(&mut self, eth2: [u8; 16]) {
        self.discovery.update_enr_fork_id(eth2);
    }

    pub fn context_mut(&mut self) -> &mut Context {
        &mut self.context
    }

    pub fn enqueue_gossip(&mut self, msg: GossipMsgOut, now: Instant) -> SendResult {
        self.p2p_endpoint.enqueue_gossip(msg, now)
    }

    pub fn enqueue_rpc_out(&mut self, msg: RpcOutbound) -> SendResult {
        self.p2p_endpoint.enqueue_rpc_out(msg, &mut self.context)
    }

    pub fn enqueue_cluster_out(&mut self, msg: ClusterMsgOut) -> SendResult {
        self.p2p_endpoint.enqueue_cluster_out(msg, &mut self.context)
    }

    pub fn goodbye_all(&mut self) {
        self.p2p_endpoint.goodbye_all(&mut self.context);
    }

    fn idle_wait(&self) -> Duration {
        if self.disc_socket.rx_pending() || self.p2p_socket.rx_pending() {
            Duration::ZERO
        } else {
            self.p2p_endpoint.timeout().map_or(TILE_IDLE_WAIT, |d| d.min(TILE_IDLE_WAIT))
        }
    }

    fn poll(&mut self) -> Result<(), Error> {
        self.poll.poll(&mut self.events, Some(Duration::ZERO))
    }

    pub fn spin<E>(&mut self, on_event: &mut E) -> bool
    where
        E: FnMut(Event) + Send,
    {
        let mut did_work = false;

        if let Err(e) = self.poll() {
            silver_log::error!(error=?e, "poll");
            return false;
        }

        let now = Instant::now();

        let mut disc_readable = self.disc_socket.rx_pending();
        let mut p2p_readable = self.p2p_socket.rx_pending();
        for evt in &self.events {
            if evt.token() == DISC_SOCKET_TOKEN && evt.is_readable() {
                disc_readable = true;
            } else if evt.token() == P2P_SOCKET_TOKEN && evt.is_readable() {
                p2p_readable = true;
            }
        }
        if disc_readable {
            self.disc_socket.recv(DISC_RX_MAX_BATCHES, |data, remote, _scratch, _socket| {
                did_work = true;
                NetworkCounters::DiscBytesRecv.add(data.len() as u64);
                self.discovery.handle(remote, &data[..], now);
                true
            });
        }
        if p2p_readable {
            self.p2p_socket.recv(P2P_RX_MAX_BATCHES, |data, remote, scratch, socket| {
                did_work = true;
                NetworkCounters::P2pBytesRecv.add(data.len() as u64);
                self.p2p_endpoint.recv(now, data, remote, scratch, socket)
            });
        }

        did_work |= p2p::p2p_spin(
            &self.poll,
            &mut self.p2p_endpoint,
            &mut self.p2p_socket,
            &mut self.context,
            now,
            &mut |evt| on_event(Event::P2pNet(evt)),
        );

        self.disc_socket.flush(&self.poll);
        self.discovery.poll(|disc_event| match disc_event {
            DiscoveryEvent::SendMessage { to, data } => {
                did_work = true;
                NetworkCounters::DiscBytesSent.add(data.len() as u64);
                self.disc_socket.send(&self.poll, |buffer| {
                    buffer.extend_from_slice(&data);
                    Some(Transmit {
                        destination: to,
                        ecn: None,
                        size: data.len(),
                        segment_size: None,
                        src_ip: None,
                    })
                });
            }
            DiscoveryEvent::ExternalAddrChanged(addr, seq) => {
                did_work = true;

                if let Some(identify) = self.context.identify.as_mut() {
                    match self.p2p_endpoint.update_identify_record(identify, addr.ip()) {
                        Ok(new_identify) => *identify = new_identify,
                        Err(e) => {
                            silver_log::error!(?addr, ?e, "failed to update identify record ip");
                        }
                    }
                }
                on_event(Event::Discovery(DiscoveryEvent::ExternalAddrChanged(addr, seq)));
            }
            other => on_event(Event::Discovery(other)),
        });

        if self.send_drained {
            self.context.reader.free();
        } else {
            self.context.reader.free_undrained();
        }
        did_work
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_ingress_preserves_queued_frames_and_reports_each_affected_peer_once() {
        use silver_common::{
            P2pStreamId, SilverSpineConfig, StreamProtocol, TCache, TCacheId, TCacheProducer,
            test_util::ShmemDir,
        };

        struct Receiver;
        impl Tile<SilverSpine> for Receiver {
            fn loop_body(&mut self, _: &mut SpineAdapter<SilverSpine>) {}
        }

        let dir = ShmemDir::new().unwrap();
        let mut config = SilverSpineConfig::default();
        config.gossip_in.size = 4;
        let mut spine =
            Box::new(SilverSpine::new_with_base_dir_and_config(dir.path(), None, config));
        let mut adapter = SpineAdapter::connect_tile(&Receiver, &mut spine);
        adapter.subscribe_broadcast::<GossipMsgIn>();
        adapter.subscribe_broadcast::<PeerEvent>();
        let mut cache = TCache::producer(TCacheId::NetworkIngress, 1 << 16);
        let tcache = cache.write_with(1, |buf| buf[0] = 0).unwrap();
        let frame = |peer| GossipMsgIn {
            p2p_id: P2pStreamId::new(peer, 0, StreamProtocol::GossipSub, true),
            tcache,
        };
        let a = PeerConnectionId::new(1, 1);
        let b = PeerConnectionId::new(2, 1);
        let mut ingress = GossipIngress::default();
        let room = adapter.producers.gossip_in.max_writable_msgs_without_speeding_past();
        assert!(room > 0);
        for _ in 0..room {
            ingress.publish(&mut adapter, frame(a));
        }
        for peer in [b, b, a] {
            ingress.publish(&mut adapter, frame(peer));
        }

        let mut losses = Vec::new();
        adapter.consume(|event: PeerEvent, _| {
            let PeerEvent::P2pGossipUnobserved { p2p_peer } = event else { panic!() };
            losses.push(p2p_peer);
        });
        assert_eq!(losses, [b, a]);
        let mut queued = Vec::new();
        adapter.consume(|msg: GossipMsgIn, _| queued.push(msg.p2p_id.peer()));
        assert_eq!(queued, vec![a; room]);

        ingress.begin_pass();
        ingress.publish(&mut adapter, frame(b));
        assert!(adapter.consume_one(|msg: GossipMsgIn, _| assert_eq!(msg.p2p_id.peer(), b)));
    }

    #[test]
    fn cluster_send_failures_span_one_outage() {
        let mut failures = ClusterSendFailures::default();
        failures.record(2, &SendResult::UnknownPeer);
        failures.record(2, &SendResult::Dropped(None));
        failures.record(3, &SendResult::Ok);
        assert_eq!(failures.0[&2], 2);
        assert!(!failures.0.contains_key(&3));

        failures.record(2, &SendResult::Ok);
        assert!(failures.0.is_empty());
    }
}

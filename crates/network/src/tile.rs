use std::{
    io::Error,
    net::SocketAddr,
    os::fd::{AsRawFd, RawFd},
    time::{Duration, Instant},
};

use flux::{
    spine::{SpineAdapter, SpineProducers},
    tile::Tile,
};
use flux_profiler::timed;
use fxhash::FxHashMap;
use mio::{Events, Poll, Token};
use quinn_proto::Transmit;
use secp256k1::PublicKey;
use silver_common::{
    BeaconStateEvent, CLUSTER_STATS_INTERVAL, ClusterIn, ClusterMsgIn, ClusterMsgOut, GossipMsgIn,
    GossipMsgOut, IngestionTime, P2pSend, PeerControl, PeerEvent, PeerStats, RpcOffence,
    RpcOutbound, SLOTS_PER_EPOCH, SilverSpine, TCacheError, TILE_IDLE_WAIT,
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
/// One sampled batch in this interval is also logged, target `path_stats`, and
/// the others at trace.
const PATH_LOG_INTERVAL: Duration = Duration::from_secs(1);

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

pub struct NetworkTile {
    inner: NetworkTileInner<DiscV5>,
    last_peer_stats: Instant,
    last_path_log: Instant,
    last_cluster_stats: Instant,
    last_fork_epoch: Option<u64>,
    cluster_send_failures: ClusterSendFailures,
}

impl NetworkTile {
    pub fn new(
        discv5_addr: SocketAddr,
        discv5: DiscV5,
        p2p_addr: SocketAddr,
        p2p_endpoint: P2p,
        p2p_context: Context,
    ) -> Result<Self, Error> {
        let inner =
            NetworkTileInner::new(p2p_addr, p2p_endpoint, p2p_context, discv5_addr, discv5)?;
        Ok(Self {
            inner,
            last_peer_stats: Instant::now(),
            last_path_log: Instant::now(),
            last_cluster_stats: Instant::now(),
            last_fork_epoch: None,
            cluster_send_failures: ClusterSendFailures::default(),
        })
    }

    pub fn p2p_mut(&mut self) -> &mut P2p {
        self.inner.p2p_mut()
    }

    #[timed]
    fn handle_peer_control(&mut self, peer_control: PeerControl, now: Instant) {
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
            PeerControl::UpdateEnrForkId { epoch, enr_fork_id } => {
                self.update_enr_fork_id(epoch, enr_fork_id)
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
        adapter.consume(|peer_control: PeerControl, _producers| {
            self.handle_peer_control(peer_control, now);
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
            let log = now.duration_since(self.last_path_log) >= PATH_LOG_INTERVAL;
            if log {
                self.last_path_log = now;
            }
            self.inner.p2p_endpoint.sample_stats(now, PEER_STATS_BATCH, &mut |stats| {
                if log {
                    silver_log::debug!(
                        target: "path_stats",
                        peer = ?stats.id,
                        addr = %stats.addr,
                        cwnd = stats.cwnd,
                        rtt_us = stats.rtt.as_micros() as u64,
                        lost_packets = stats.lost_packets,
                        tx_datagrams = stats.tx_datagrams,
                        "path"
                    );
                } else {
                    // Every other sample, at trace: the links' delays against each
                    // other within a burst.
                    silver_log::trace!(
                        target: "path_stats",
                        peer = ?stats.id,
                        addr = %stats.addr,
                        cwnd = stats.cwnd,
                        rtt_us = stats.rtt.as_micros() as u64,
                        lost_packets = stats.lost_packets,
                        tx_datagrams = stats.tx_datagrams,
                        "path"
                    );
                }
                adapter.produce(PeerStats::P2p(stats));
            });
        }

        if now.duration_since(self.last_cluster_stats) >= CLUSTER_STATS_INTERVAL {
            self.last_cluster_stats = now;
            self.inner.p2p_endpoint.sample_cluster_links(&self.inner.context, &mut |stats| {
                adapter.produce(PeerStats::ClusterLink(stats));
            });
        }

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
                    NetEvent::Gossip { stream, msg } => {
                        //let ts = adapter.producers.timestamp().
                        // with_ingestion_t(IngestionTime::now()); let msg =
                        // InternalMessage::new(ts, GossipMsgIn { p2p_id: stream, tcache: msg });
                        adapter.produce(GossipMsgIn { p2p_id: stream, tcache: msg });
                    }
                    NetEvent::Cluster { stream: _, raft_id, msg } => {
                        adapter.produce(ClusterIn::Msg(ClusterMsgIn { from: raft_id, data: msg }));
                    }
                },
                Event::Discovery(disc_event) => match disc_event {
                    DiscoveryEvent::NodeFound(enr) => {
                        adapter.produce(PeerEvent::DiscNodeFound { enr, reload: false });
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

        let now = Instant::now();

        loop {
            if rpcs > MAX_PENDING_OUTBOUND_RPC_MSGS || gossips > MAX_PENDING_OUTBOUND_GOSSIP_MSGS {
                break;
            }

            if !adapter.consume_one(|msg: P2pSend, producers| {
                let result = match msg {
                    P2pSend::Gossip(gossip_msg_out) => {
                        gossips += 1;
                        silver_log::debug!(peer=?gossip_msg_out.peer_id, "send gossip");
                        self.inner.enqueue_gossip(gossip_msg_out, now)
                    },
                    P2pSend::SegmentedGossip { peer_id, frame, traffic, partial_cells } => {
                        gossips += 1;
                        self.inner.p2p_endpoint.enqueue_segmented_gossip(
                            peer_id, frame, traffic, partial_cells, &mut self.inner.context, now,
                        )
                    }
                    P2pSend::Identify(peer) => {
                        self.inner.p2p_endpoint.enqueue_identify(peer)
                    }
                    P2pSend::Rpc(rpc_outbound) => {
                        rpcs += 1;
                        self.inner.enqueue_rpc_out(rpc_outbound)
                    }
                    P2pSend::CancelRpc { peer, application_id, protocol } => {
                        self.inner.p2p_endpoint.cancel_rpc(peer, application_id, protocol);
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
            }) {
                self.inner.send_drained = true;
                break;
            };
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
        adapter.subscribe_broadcast::<BeaconStateEvent>();
        // Control sends the cluster members once, possibly before this tile's
        // first read.
        adapter.subscribe_broadcast::<PeerControl>();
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
        self.p2p_endpoint.enqueue_gossip(msg, &mut self.context, now)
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

use std::{
    io,
    net::SocketAddr,
    path::Path,
    process,
    sync::Arc,
    time::{Duration, Instant},
};

use flux::{spine::SpineAdapter, tile::Tile};
use silver_common::{
    Enr, GossipMsgIn, GossipTopic, GossipTraffic, Identify, Keypair, PeerConnectionId, PeerEvent,
    PeerId, ProtoIdentify, RelayFrame, SilverSpine, TCache, TCacheId, TCacheProducer, TCacheTable,
    TProducer, TReadMode, test_util::TestReader, typed,
};
use silver_config::DiscoveryConfig;
use silver_discovery::DiscV5;
use silver_network::{
    BacklogMarks, Context, InboundLimits, NetworkTile, P2p, TolerantCubicConfig, create_endpoint,
    create_server_config,
};
use silver_relay_pool::GossipWriter;

use crate::probe::InboundFrame;

const GOSSIP_CACHE_SIZE: usize = 1 << 27;

/// Spine identity for the bench's own adapter.
struct Bench;

impl Tile<SilverSpine> for Bench {
    fn loop_body(&mut self, _adapter: &mut SpineAdapter<SilverSpine>) {}
}

/// A network tile driven directly: the bench writes outbound gossip frames
/// and reads inbound ones, standing in for every other tile.
pub struct Node {
    pub network: NetworkTile,
    network_adapter: SpineAdapter<SilverSpine>,
    bench_adapter: SpineAdapter<SilverSpine>,
    outbound: GossipWriter,
    ingress: TestReader,
    pub peer_id: PeerId,
    /// Live connections to `peer_id`, in connect order.
    pub connections: Vec<PeerConnectionId>,
    pub disconnects: u64,
    // The network tile reads these; nothing writes them.
    _unused_outbound: [TProducer; 3],
    _spine: SilverSpine,
}

impl Node {
    pub fn new(
        base_dir: &Path,
        listen: SocketAddr,
        keypair: Keypair,
        peer_id: PeerId,
    ) -> io::Result<Self> {
        let ingress_producer = TCache::producer(TCacheId::NetworkIngress, GOSSIP_CACHE_SIZE);
        let ingress = TestReader::single(ingress_producer.cache_ref(), "bench", TReadMode::Sliding)
            .map_err(io::Error::other)?;
        // Match the previous outbound payload budget. GossipWriter allocates
        // twice its argument and local publications can borrow the inbound half.
        let outbound = GossipWriter::new(GOSSIP_CACHE_SIZE / 2);
        let unused_outbound = [
            TCache::producer(TCacheId::StorageDelivery, 1 << 12),
            TCache::producer(TCacheId::ControlRpc, 1 << 12),
            TCache::producer(TCacheId::ClusterOutbound, 1 << 12),
        ];
        let reader = typed::Reader::new(TCacheTable::from_iter(
            unused_outbound.iter().map(|p| p.cache_ref()),
        ));
        let context = Context {
            gossip_producer: ingress_producer,
            rpc_producer: TCache::producer(TCacheId::NetworkProcessing, 1 << 12),
            rpc_columns_producer: TCache::producer(TCacheId::RpcColumns, 1 << 12),
            identify: Some(ProtoIdentify::from((&Identify::default(), &keypair))),
            cluster_nodes: None,
            cluster_inbound_producer: TCache::producer(TCacheId::ClusterInbound, 1 << 12),
            evict_ingress: None,
            partial_columns: false,
            reader,
        };

        let discovery_addr = SocketAddr::new(listen.ip(), listen.port() + 1);
        let discovery = DiscV5::new(
            DiscoveryConfig::default(),
            *keypair.secret_key(),
            Enr::empty(keypair.secret_key()).map_err(io::Error::other)?,
            [0, 0, 0, 0],
        );
        let congestion = TolerantCubicConfig::default();
        let server_config = create_server_config(&keypair, &congestion)?;
        let endpoint = create_endpoint(Some(Arc::new(server_config)))?;
        // Measure transport throughput without the node's inbound rate caps.
        let p2p = P2p::new(
            keypair,
            endpoint,
            1024,
            Default::default(),
            InboundLimits::UNLIMITED,
            congestion,
            BacklogMarks::default(),
        )
        .with_relay_pool(outbound.deliveries());
        let mut spine = SilverSpine::new_with_base_dir(base_dir, Some("_bench"));
        let mut network = NetworkTile::new(discovery_addr, discovery, listen, p2p, context, &spine)
            .map_err(io::Error::other)?;
        network.open_tcaches().map_err(io::Error::other)?;

        let mut network_adapter = SpineAdapter::connect_tile(&network, &mut spine);
        network.on_attach(&mut network_adapter);
        let mut bench_adapter = SpineAdapter::connect_tile(&Bench, &mut spine);
        bench_adapter.subscribe_broadcast::<PeerEvent>();
        bench_adapter.subscribe_broadcast::<GossipMsgIn>();
        Ok(Self {
            network,
            network_adapter,
            bench_adapter,
            outbound,
            ingress,
            peer_id,
            connections: Vec::new(),
            disconnects: 0,
            _unused_outbound: unused_outbound,
            _spine: spine,
        })
    }

    /// One network pass, then each inbound probe.
    pub fn spin(&mut self, mut on_probe: impl FnMut(&mut GossipWriter, &Inbound)) {
        self.network.loop_body(&mut self.network_adapter);
        self.outbound.reclaim();

        let (peer_id, connections, disconnects) =
            (self.peer_id, &mut self.connections, &mut self.disconnects);
        self.bench_adapter.consume::<PeerEvent, _>(|event, _| match event {
            PeerEvent::P2pNewConnection { p2p_peer_id, peer_id_full, .. }
                if peer_id_full == peer_id =>
            {
                connections.push(p2p_peer_id);
            }
            PeerEvent::P2pDisconnect { p2p_peer, .. } => {
                if let Some(index) = connections.iter().position(|c| *c == p2p_peer) {
                    connections.remove(index);
                    *disconnects += 1;
                }
            }
            _ => {}
        });

        let (ingress, outbound) = (&mut self.ingress, &mut self.outbound);
        self.bench_adapter.consume::<GossipMsgIn, _>(|msg, _| {
            let acquired = ingress.acquire(msg.tcache);
            let Ok((frame, committed)) = acquired.buffer() else { return };
            if let Some(frame) = InboundFrame::parse(frame) {
                let connection = msg.p2p_id.peer();
                on_probe(outbound, &Inbound { connection, committed_ns: committed.0, frame });
            }
        });
        self.ingress.free();
    }

    pub fn wait_for_connections(&mut self, count: usize, timeout: Option<Duration>) {
        let deadline = timeout.map(|timeout| Instant::now() + timeout);
        while self.connections.len() < count {
            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                eprintln!(
                    "{} of {count} connections to {:?} before the deadline",
                    self.connections.len(),
                    self.peer_id
                );
                process::exit(1);
            }
            self.spin(|_, _| {});
        }
    }

    pub fn disconnect_all(&mut self) {
        let now = Instant::now();
        for &connection in &self.connections {
            self.network.p2p_mut().disconnect(connection, now);
        }
    }

    pub fn outbound(&mut self) -> &mut GossipWriter {
        &mut self.outbound
    }

    pub fn send(&mut self, connection: PeerConnectionId, frame: RelayFrame) {
        self.bench_adapter
            .produce(frame.send(connection, GossipTraffic::of(GossipTopic::BeaconBlock)));
    }

    /// Keep the whole burst claimable until Network processes its final
    /// enqueue.
    pub fn finish_pass(&mut self) {
        self.outbound.finish_pass(self.bench_adapter.producers.p2p_send.queue.count());
    }
}

pub struct Inbound<'a> {
    pub connection: PeerConnectionId,
    /// When the network tile committed the frame to NetworkIngress.
    pub committed_ns: u64,
    pub frame: InboundFrame<'a>,
}

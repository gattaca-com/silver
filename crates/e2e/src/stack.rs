//! Per-stack wiring: spine, TCaches, tiles, and their per-tile adapters.
//!
//! Each stack is a self-contained silver node (network + optionally gossip
//! compression) bound to its own `path_suffix` on the shared flux base_dir so
//! two stacks coexist in one process.

use std::{
    io,
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    sync::{Arc, atomic::AtomicUsize},
    time::{Duration, Instant},
};

use flux::{spine::SpineAdapter, tile::Tile, timing::Nanos};
use quinn_proto::Endpoint;
use silver_beacon_state_data::SpecConfig;
use silver_common::{
    Enr, GossipBlock, GossipTopic, GossipTraffic, Identify, Keypair, PeerConnectionId, PeerEvent,
    PeerId, ProtoIdentify, RelayFrame, SilverSpine, TCache, TCacheId, TCacheProducer, TCacheTable,
    TConsumer, TProducer, TReadMode, routes, ssz_view::METADATA_SIZE, test_util::TestReader, typed,
};
use silver_config::{DiscoveryConfig, ScoreParams, SyncingConfig};
use silver_control::{Controller, sync_engine::SyncEngine};
use silver_discovery::DiscV5;
use silver_gossip::GossipHandler;
use silver_network::{
    BacklogMarks, Context, InboundLimits, NetworkTile, P2p, TolerantCubicConfig, create_endpoint,
    create_server_config,
};
use silver_peer::PeerManager;
use silver_relay_pool::{GossipWriter, Retained};

use crate::{
    Stats,
    inject::{InjectError, publish_payload},
};

/// How much space each dedicated TCache gets.
const TCACHE_SIZE: usize = 1 << 25;

/// Dummy tile marker types — only exist so flux can derive unique tile names
/// (via `short_typename`) when building auxiliary `SpineAdapter`s.
pub struct Injector;
pub struct StatsSink;

impl Tile<SilverSpine> for Injector {
    fn loop_body(&mut self, _adapter: &mut SpineAdapter<SilverSpine>) {}
}
impl Tile<SilverSpine> for StatsSink {
    fn loop_body(&mut self, _adapter: &mut SpineAdapter<SilverSpine>) {}
}

/// Minimal stack holding only the network tile — used for the publisher side
/// in the one-way test. The publisher crafts synthetic outbound traffic and
/// does not consume inbound gossip messages.
pub struct PublisherStack {
    pub addr: SocketAddr,
    pub peer_id: PeerId,
    pub spine: SilverSpine,
    pub network: NetworkTile,
    pub controller: Controller,
    pub network_adapter: SpineAdapter<SilverSpine>,
    pub controller_adapter: SpineAdapter<SilverSpine>,
    pub injector_adapter: SpineAdapter<SilverSpine>,
    /// The last synthetic publication stays claimable for duplicate sends.
    last_publish: Option<(RelayFrame, GossipTraffic, Retained)>,
    /// Producer for inbound RPC payload bytes (the network tile reserves
    /// here as it decompresses chunks; the resulting `TCacheRead` rides
    /// inside `RpcResponse::BeaconBlock`/`DataColumnSidecar`). Exposed for
    /// the multipart-RPC tests that need a `TestReader` peer of this
    /// cache; production-time the field is owned by `Context.rpc_producer`.
    pub rpc_in_ra: typed::Reader<routes::Backfill>,
    /// Producer for outbound RPC payload bytes — multipart-RPC tests
    /// reserve here, write SSZ, and reference the resulting `TCacheRead`
    /// in `RpcOutbound::Response(BeaconBlock { ssz })`. The network tile
    /// reads via the cache's `Context.rpc_consumer` random-access handle.
    pub rpc_out_producer: TProducer,
    // Hold on to producers/consumers that would otherwise be dropped; they
    // keep their TCaches alive for the lifetime of the stack.
    _keep_alive: StackKeepAlive,
}

/// Full stack: network + compression + stats sink. Used for the echo side.
pub struct EchoStack {
    pub addr: SocketAddr,
    pub peer_id: PeerId,
    pub spine: SilverSpine,
    pub network: NetworkTile,
    pub ssz_consumer: TestReader,
    pub controller: Controller,
    pub network_adapter: SpineAdapter<SilverSpine>,
    pub controller_adapter: SpineAdapter<SilverSpine>,
    /// Auxiliary adapter for the harness to inject `PeerControl` events
    /// (e.g. `P2pGossipSubscribe`) onto the spine. Required by lh_gossip
    /// variant B, where the libp2p peer only publishes to silver after
    /// observing silver's SUBSCRIBE for the topic.
    pub injector_adapter: SpineAdapter<SilverSpine>,
    /// Adapter whose consumers cover `gossip_blocks` (Gossip) and `peer_events`
    /// (PeerEvent); ticked by the harness after each compression cycle to
    /// drain into `stats`.
    pub stats_adapter: SpineAdapter<SilverSpine>,
    pub received: AtomicUsize,
    pub stats: Stats,
    _keep_alive: StackKeepAlive,
}

/// Network-side half of a split `EchoStack`: network tile + controller +
/// the injector adapter. Designed to run on its own thread; communicates
/// with `EchoCompressionHalf` exclusively via the spine (lock-free
/// queues) and TCaches (shmem-backed).
pub struct EchoNetworkHalf {
    pub addr: SocketAddr,
    pub peer_id: PeerId,
    pub network: NetworkTile,
    pub controller: Controller,
    pub network_adapter: SpineAdapter<SilverSpine>,
    pub controller_adapter: SpineAdapter<SilverSpine>,
    pub injector_adapter: SpineAdapter<SilverSpine>,
    /// Held to keep the spine and ancillary TCache handles alive for the
    /// lifetime of both threads.
    _spine: SilverSpine,
    _keep_alive: StackKeepAlive,
}

/// The controller on the network thread decompresses the message and
/// publishes a `GossipBlock`. This half reads its SSZ, returns the pending
/// relay ticket, and records receipt.
pub struct EchoCompressionHalf {
    pub stats_adapter: SpineAdapter<SilverSpine>,
    pub ssz_consumer: TestReader,
    pub stats: Stats,
}

/// This echo has no BeaconState validator. Return each received ticket on
/// the normal rejection queue so later traffic can reuse the same capacity.
fn drain_echo_stats(
    adapter: &mut SpineAdapter<SilverSpine>,
    consumer: &mut TestReader,
    stats: &mut Stats,
) {
    adapter.consume(|GossipBlock(msg), producers| {
        silver_log::debug!("new gossip!");
        if let Some(frame) = msg.protobuf {
            frame.discard(producers);
        } else {
            // The SSZ validation path remains available under relay pressure.
            stats.relay_misses += 1;
        }
        let _ = stats.receive_ns.record(msg.recv_ts.elapsed_saturating().0);
        let now = Instant::now();
        stats.gossip_received += 1;
        stats.first_seen_at.get_or_insert(now);
        stats.last_seen_at = Some(now);
        let acquired = consumer.acquire(msg.ssz);
        if let Ok((bytes, _)) = acquired.buffer() {
            stats.gossip_decompressed_bytes += bytes.len() as u64;
            if let Some(stamp) = bytes.first_chunk::<8>() {
                // Unstamped synthetic data may encode a time in the future.
                let sent = Nanos(u64::from_le_bytes(*stamp));
                let _ = stats.latency_ns.record(sent.elapsed_saturating().0);
            }
        }
    });
    consumer.free();
    adapter.consume::<PeerEvent, _>(|event, _| {
        if let PeerEvent::P2pGossipInvalidMsg { .. } = event {
            stats.invalid_msgs += 1;
        }
    });
}

impl EchoCompressionHalf {
    /// Record received blocks and return their pending relay tickets to
    /// Control.
    pub fn drain_stats(&mut self) {
        drain_echo_stats(&mut self.stats_adapter, &mut self.ssz_consumer, &mut self.stats);
    }
}

impl EchoStack {
    pub(crate) fn drain_stats(&mut self) {
        drain_echo_stats(&mut self.stats_adapter, &mut self.ssz_consumer, &mut self.stats);
    }

    /// Move the network/controller and the compression tile onto separate
    /// ownerships so callers can spawn each on its own thread. Spine
    /// queues are lock-free MPMC, so cross-thread is safe.
    pub fn split(self) -> (EchoNetworkHalf, EchoCompressionHalf) {
        (
            EchoNetworkHalf {
                addr: self.addr,
                peer_id: self.peer_id,
                network: self.network,
                controller: self.controller,
                network_adapter: self.network_adapter,
                controller_adapter: self.controller_adapter,
                injector_adapter: self.injector_adapter,
                _spine: self.spine,
                _keep_alive: self._keep_alive,
            },
            EchoCompressionHalf {
                stats_adapter: self.stats_adapter,
                ssz_consumer: self.ssz_consumer,
                stats: self.stats,
            },
        )
    }
}

/// Holds TCache producers/consumers that the tiles reference but would
/// otherwise have no owning slot. Dropping this closes the caches.
#[allow(dead_code)]
struct StackKeepAlive {
    // SSZ-decompressed output cache (compression writes, nobody reads in this
    // harness). Kept so the producer inside GossipCompressionTile stays live.
    ssz_consumer: Option<TConsumer>,
    // Inbound gossip-bytes cache consumer (kept alive; compression owns the
    // consumer in the echo stack).
    gossip_in_consumer: Option<TestReader>,
    // Publisher-side dummy RPC caches.
    rpc_in_consumer: Option<TConsumer>,
    rpc_out_producer: Option<TProducer>,
}

/// A port read back from a port-0 bind is free again before the stack binds
/// it, so a concurrent test can take it first. That collision is retried on
/// a fresh pair.
pub fn on_free_loopback_ports<T>(
    mut build: impl FnMut(SocketAddr, SocketAddr) -> io::Result<T>,
) -> io::Result<T> {
    const ATTEMPTS: usize = 8;
    let mut attempt = 1;
    loop {
        let (addr, disc_addr) = free_loopback_pair()?;
        match build(addr, disc_addr) {
            Err(e) if attempt < ATTEMPTS && is_addr_in_use(&e) => attempt += 1,
            built => return built,
        }
    }
}

/// Both sockets are held until both ports are read, so the two differ.
fn free_loopback_pair() -> io::Result<(SocketAddr, SocketAddr)> {
    let a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    Ok((a.local_addr()?, b.local_addr()?))
}

fn is_addr_in_use(e: &io::Error) -> bool {
    let inner = e.get_ref().and_then(|inner| inner.downcast_ref::<io::Error>());
    e.kind() == io::ErrorKind::AddrInUse ||
        inner.is_some_and(|inner| inner.kind() == io::ErrorKind::AddrInUse)
}

/// Build a keypair deterministically from a single-byte salt — makes test
/// peer ids predictable.
pub fn keypair_from_seed(seed: u8) -> Keypair {
    let mut bytes = [0u8; 32];
    bytes[0] = seed;
    // Ensure non-zero scalar by bumping low bits; secp256k1 rejects zero.
    bytes[31] = 1;
    Keypair::from_secret(&bytes).expect("valid secret")
}

/// Construct a silver endpoint (QUIC) with the given role.
fn quic_endpoint(keypair: &Keypair, is_server: bool) -> Endpoint {
    let server_config = is_server.then(|| {
        std::sync::Arc::new(create_server_config(keypair, &TolerantCubicConfig::default()).unwrap())
    });
    // `silver_network::create_endpoint` wraps quinn's Endpoint::new with the
    // right configuration for silver.
    create_endpoint(server_config).expect("create_endpoint")
}

fn gossip_domain(fork_digest_hex: &str) -> Option<silver_common::GossipDomain> {
    (!fork_digest_hex.is_empty()).then(|| {
        let mut digest = [0; 4];
        hex::decode_to_slice(fork_digest_hex, &mut digest).expect("valid fork digest hex");
        silver_common::GossipDomain::new(digest, silver_common::ForkName::Fulu)
    })
}

impl PublisherStack {
    /// Publish one synthetic message through the same pool as the controller.
    pub fn publish(
        &mut self,
        peer_id: PeerConnectionId,
        topic: GossipTopic,
        wire_topic: &str,
        snappy_data: &[u8],
    ) -> Result<(), InjectError> {
        let writer = self.controller.gossip_writer_mut();
        writer.reclaim();
        let (len, encode) = publish_payload(wire_topic, snappy_data);
        let frame = writer.stage_local(len, encode).map_err(InjectError::Refused)?;
        let owner = writer.approve(frame.ticket).expect("fresh local frame");
        let traffic = GossipTraffic::of(topic);
        if let Some((_, _, old)) = self.last_publish.replace((frame, traffic, owner)) {
            // A replacement may race a previous send still waiting on the spine.
            writer.retire(old);
        }
        self.injector_adapter.produce(frame.send(peer_id, traffic));
        writer.finish_pass(self.injector_adapter.producers.p2p_send.queue.count());
        Ok(())
    }

    /// Send the same bytes again without allocating or encoding another frame.
    pub fn republish_last(&mut self, peer_id: PeerConnectionId) -> bool {
        let Some((frame, traffic, _)) = &self.last_publish else { return false };
        self.injector_adapter.produce(frame.send(peer_id, *traffic));
        true
    }

    pub fn new(
        base_dir: &std::path::Path,
        path_suffix: &str,
        addr: SocketAddr,
        disc_addr: SocketAddr,
        keypair: Keypair,
    ) -> std::io::Result<Self> {
        Self::new_on_fork(base_dir, path_suffix, addr, disc_addr, keypair, "")
    }

    pub fn new_on_fork(
        base_dir: &std::path::Path,
        path_suffix: &str,
        addr: SocketAddr,
        disc_addr: SocketAddr,
        keypair: Keypair,
        fork_digest_hex: &str,
    ) -> std::io::Result<Self> {
        let peer_id = keypair.peer_id();
        let boot_domain = gossip_domain(fork_digest_hex);

        // TCaches needed by the network tile on the publisher side.
        // gossip_in: network writes raw inbound gossip here; nobody reads.
        let gossip_in_producer = TCache::producer(TCacheId::NetworkIngress, TCACHE_SIZE);
        let gossip_in_consumer =
            TestReader::single(gossip_in_producer.cache_ref(), "e2e", TReadMode::Sliding).ok();

        // rpc_in: network writes inbound RPC payload bytes here; tests
        // (multipart-RPC) read via `rpc_in_ra`. Regular consumer also
        // attached for keep-alive.
        let rpc_in_producer = TCache::producer(TCacheId::NetworkProcessing, TCACHE_SIZE);
        let rpc_in_consumer = rpc_in_producer.cache_ref().consumer("e2e").ok();
        let rpc_in_ra = silver_common::test_util::reader(
            rpc_in_producer.cache_ref(),
            "e2e",
            TReadMode::Sliding,
        )
        .expect("rpc_in random_access");
        // rpc_out: tests reserve here to inject outbound BeaconBlock
        // chunks; the network tile reads via its reader.
        let rpc_out_producer = TCache::producer(TCacheId::StorageDelivery, TCACHE_SIZE);
        let control_rpc_producer = TCache::producer(TCacheId::ControlRpc, 32);

        let cluster_in_producer = TCache::producer(TCacheId::ClusterInbound, 1 << 12);
        let cluster_out_producer = TCache::producer(TCacheId::ClusterOutbound, 1 << 12);

        // The publisher never validates inbound gossip.
        let ssz_producer = TCache::producer(TCacheId::ControlProcessing, 32);
        let writer = GossipWriter::new(TCACHE_SIZE);

        let network_tcaches = TCacheTable::from_iter(
            [&rpc_out_producer, &control_rpc_producer, &cluster_out_producer]
                .map(|p| p.cache_ref()),
        );
        let gossip_tcaches = TCacheTable::from_iter([gossip_in_producer.cache_ref()]);
        let rpc_columns_producer = TCache::producer(TCacheId::RpcColumns, TCACHE_SIZE);
        let controller_tcaches = TCacheTable::from_iter(
            [&rpc_in_producer, &rpc_columns_producer, &cluster_in_producer]
                .map(|p| p.cache_ref())
                .into_iter()
                .chain([
                    TCache::producer(TCacheId::BoundaryProcessing, 32).cache_ref(),
                    TCache::producer(TCacheId::ProposedColumns, 32).cache_ref(),
                    TCache::producer(TCacheId::BeaconStateHandoff, 32).cache_ref(),
                ]),
        );

        let context = Context {
            gossip_producer: gossip_in_producer,
            rpc_producer: rpc_in_producer,
            rpc_columns_producer,
            // Build a fully-populated `ProtoIdentify` via the `Identify`
            // -> protobuf conversion: a default-constructed protobuf has
            // every field as `None`, including `protocolVersion`, which
            // the receiver rejects with `IdentifyInvalidProtocol`.
            identify: Some(ProtoIdentify::from((&Identify::default(), &keypair))),
            cluster_nodes: None,
            cluster_inbound_producer: cluster_in_producer,
            evict_ingress: None,
            partial_columns: false,
            reader: typed::Reader::new(network_tcaches),
        };

        let discovery = DiscV5::new(
            DiscoveryConfig::default(),
            *keypair.secret_key(),
            Enr::empty(keypair.secret_key()).unwrap(),
            [0, 0, 0, 0],
        );

        let endpoint = quic_endpoint(&keypair, /* is_server= */ true);
        let p2p = P2p::new(
            keypair,
            endpoint,
            1024,
            Default::default(),
            InboundLimits::default(),
            TolerantCubicConfig::default(),
            BacklogMarks::default(),
            writer.deliveries(),
        );
        let mut spine = SilverSpine::new_with_base_dir(base_dir, Some(path_suffix));
        let mut network = NetworkTile::new(disc_addr, discovery, addr, p2p, context, &spine)
            .map_err(std::io::Error::other)?;
        network.open_tcaches().map_err(std::io::Error::other)?;

        // The publisher subscribes to nothing but still needs to decode
        // subscription announcements from the echo stack on the same fork.
        let mut controller = Controller::new(
            PeerManager::new(
                PeerId::default(),
                Vec::new(),
                Vec::new(),
                ScoreParams::default(),
                SyncingConfig::default(),
                boot_domain.map(|domain| domain.digest()).unwrap_or_default(),
                [0u8; METADATA_SIZE],
                0,
            ),
            GossipHandler::new(
                gossip_tcaches,
                ssz_producer,
                writer,
                boot_domain,
                Duration::from_secs(12),
                128,
            )
            .unwrap(),
            control_rpc_producer,
            controller_tcaches,
            cluster_out_producer,
            None,
            SyncEngine::new(SyncingConfig::default(), false, 0, Arc::new(SpecConfig::mainnet())),
            Arc::new(SpecConfig::mainnet()),
            0,
            0,
        )
        .map_err(std::io::Error::other)?;
        controller.open_tcaches().map_err(std::io::Error::other)?;

        // Spine + per-tile adapters.
        let mut network_adapter = SpineAdapter::connect_tile(&network, &mut spine);
        network.on_attach(&mut network_adapter);
        let mut controller_adapter = SpineAdapter::connect_tile(&controller, &mut spine);
        controller.on_attach(&mut controller_adapter);
        let injector_tile = Injector;
        let injector_adapter = SpineAdapter::connect_tile(&injector_tile, &mut spine);

        Ok(Self {
            addr,
            peer_id,
            spine,
            network,
            controller,
            network_adapter,
            controller_adapter,
            injector_adapter,
            last_publish: None,
            rpc_in_ra,
            rpc_out_producer,
            _keep_alive: StackKeepAlive {
                ssz_consumer: None,
                gossip_in_consumer,
                rpc_in_consumer,
                rpc_out_producer: None,
            },
        })
    }
}

impl EchoStack {
    pub fn new(
        base_dir: &std::path::Path,
        path_suffix: &str,
        addr: SocketAddr,
        disc_addr: SocketAddr,
        keypair: Keypair,
        fork_digest_hex: String,
    ) -> std::io::Result<Self> {
        let peer_id = keypair.peer_id();
        let boot_domain = gossip_domain(&fork_digest_hex);

        // Inbound gossip raw bytes: network writes, compression consumes.
        let gossip_in_producer = TCache::producer(TCacheId::NetworkIngress, TCACHE_SIZE);

        // SSZ output: compression writes, stats-sink reads.
        let ssz_producer = TCache::producer(TCacheId::ControlProcessing, TCACHE_SIZE);
        let ssz_consumer = TestReader::single(ssz_producer.cache_ref(), "e2e", TReadMode::Sliding)
            .expect("consumer");

        let writer = GossipWriter::new(TCACHE_SIZE);

        // RPC caches: dummy.
        let rpc_in_producer = TCache::producer(TCacheId::NetworkProcessing, TCACHE_SIZE);
        let rpc_in_consumer = rpc_in_producer.cache_ref().consumer("e2e").ok();
        let rpc_out_producer = TCache::producer(TCacheId::StorageDelivery, TCACHE_SIZE);
        let control_rpc_producer = TCache::producer(TCacheId::ControlRpc, 32);

        let cluster_in_producer = TCache::producer(TCacheId::ClusterInbound, 1 << 12);
        let cluster_out_producer = TCache::producer(TCacheId::ClusterOutbound, 1 << 12);

        // Dummies the controller reads from.
        let ctl_rpc_producer = TCache::producer(TCacheId::NetworkProcessing, 32);

        let network_tcaches = TCacheTable::from_iter(
            [&rpc_out_producer, &control_rpc_producer, &cluster_out_producer]
                .map(|p| p.cache_ref()),
        );
        let gossip_tcaches = TCacheTable::from_iter([gossip_in_producer.cache_ref()]);
        let controller_tcaches = TCacheTable::from_iter(
            [&ctl_rpc_producer, &cluster_in_producer].map(|p| p.cache_ref()).into_iter().chain([
                TCache::producer(TCacheId::BoundaryProcessing, 32).cache_ref(),
                TCache::producer(TCacheId::ProposedColumns, 32).cache_ref(),
                TCache::producer(TCacheId::BeaconStateHandoff, 32).cache_ref(),
                TCache::producer(TCacheId::RpcColumns, 32).cache_ref(),
            ]),
        );

        let context = Context {
            gossip_producer: gossip_in_producer,
            rpc_producer: rpc_in_producer,
            rpc_columns_producer: TCache::producer(TCacheId::RpcColumns, TCACHE_SIZE),
            // Build a fully-populated `ProtoIdentify` via the `Identify`
            // -> protobuf conversion: a default-constructed protobuf has
            // every field as `None`, including `protocolVersion`, which
            // the receiver rejects with `IdentifyInvalidProtocol`.
            identify: Some(ProtoIdentify::from((&Identify::default(), &keypair))),
            cluster_nodes: None,
            cluster_inbound_producer: cluster_in_producer,
            evict_ingress: None,
            partial_columns: false,
            reader: typed::Reader::new(network_tcaches),
        };

        let discovery = DiscV5::new(
            DiscoveryConfig::default(),
            *keypair.secret_key(),
            Enr::empty(keypair.secret_key()).unwrap(),
            [0, 0, 0, 0],
        );

        let endpoint = quic_endpoint(&keypair, /* is_server= */ true);
        let p2p = P2p::new(
            keypair,
            endpoint,
            1024,
            Default::default(),
            InboundLimits::default(),
            TolerantCubicConfig::default(),
            BacklogMarks::default(),
            writer.deliveries(),
        );
        let mut spine = SilverSpine::new_with_base_dir(base_dir, Some(path_suffix));
        let mut network = NetworkTile::new(disc_addr, discovery, addr, p2p, context, &spine)
            .map_err(std::io::Error::other)?;
        network.open_tcaches().map_err(std::io::Error::other)?;

        let compression = GossipHandler::new(
            gossip_tcaches,
            ssz_producer,
            writer,
            boot_domain,
            Duration::from_secs(12),
            128,
        )
        .map_err(std::io::Error::other)?;

        let mut controller = Controller::new(
            PeerManager::new(
                PeerId::default(),
                Vec::new(),
                vec![GossipTopic::BeaconBlock],
                ScoreParams::default(),
                SyncingConfig::default(),
                boot_domain.map(|domain| domain.digest()).unwrap_or_default(),
                [0u8; METADATA_SIZE],
                0,
            ),
            compression,
            control_rpc_producer,
            controller_tcaches,
            cluster_out_producer,
            None,
            SyncEngine::new(SyncingConfig::default(), false, 0, Arc::new(SpecConfig::mainnet())),
            Arc::new(SpecConfig::mainnet()),
            0,
            0,
        )
        .map_err(std::io::Error::other)?;
        controller.open_tcaches().map_err(std::io::Error::other)?;

        let mut network_adapter = SpineAdapter::connect_tile(&network, &mut spine);
        network.on_attach(&mut network_adapter);
        let mut controller_adapter = SpineAdapter::connect_tile(&controller, &mut spine);
        controller.on_attach(&mut controller_adapter);
        let injector_tile = Injector;
        let injector_adapter = SpineAdapter::connect_tile(&injector_tile, &mut spine);
        let stats_tile = StatsSink;
        let mut stats_adapter = SpineAdapter::connect_tile(&stats_tile, &mut spine);
        stats_adapter.subscribe_broadcast::<GossipBlock>();
        stats_adapter.subscribe_broadcast::<PeerEvent>();

        Ok(Self {
            addr,
            peer_id,
            spine,
            network,
            controller,
            ssz_consumer,
            network_adapter,
            controller_adapter,
            injector_adapter,
            stats_adapter,
            stats: Stats::default(),
            received: AtomicUsize::default(),
            _keep_alive: StackKeepAlive {
                ssz_consumer: None,
                gossip_in_consumer: None,
                rpc_in_consumer,
                rpc_out_producer: Some(rpc_out_producer),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use silver_common::test_util::ShmemDir;
    use silver_relay_pool::PENDING_TIMEOUT;

    use super::*;

    #[test]
    fn relay_exhaustion_preserves_echo_validation_and_recovers() {
        let mut harness = crate::TwoStackHarness::new("abcd1234").unwrap();
        harness.connect();
        let timeout = Duration::from_secs(5);
        assert!(harness.spin_until(|h| h.is_connected(), timeout));

        // Fill exactly the echo's inbound budget in legal frame sizes.
        let pending = std::array::from_fn::<_, 4, _>(|_| {
            harness
                .echo
                .controller
                .gossip_writer_mut()
                .stage_inbound(TCACHE_SIZE / 4, |_| {})
                .unwrap()
        });
        harness.publish_synthetic(GossipTopic::BeaconBlock, &[1; 512]).unwrap();
        assert!(harness.spin_until(|h| h.echo.stats.gossip_received == 1, timeout));
        assert_eq!(harness.echo.stats.relay_misses, 1);
        assert_eq!(harness.echo.stats.gossip_decompressed_bytes, 512);

        for frame in pending {
            assert!(harness.echo.controller.gossip_writer_mut().reject(frame.ticket));
        }
        harness.publish_synthetic(GossipTopic::BeaconBlock, &[2; 512]).unwrap();
        assert!(harness.spin_until(|h| h.echo.stats.gossip_received == 2, timeout));
        assert_eq!(harness.echo.stats.relay_misses, 1);
        assert_eq!(harness.echo.stats.gossip_decompressed_bytes, 1024);
        harness.spin_once();
        assert_eq!(
            harness
                .echo
                .controller
                .gossip_writer_mut()
                .expire_pending(Instant::now() + PENDING_TIMEOUT),
            0
        );
    }

    #[test]
    fn occupied_port_is_addr_in_use() {
        let taken = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = taken.local_addr().unwrap();
        let (_, disc_addr) = free_loopback_pair().unwrap();
        let dir = ShmemDir::new().unwrap();

        let err = PublisherStack::new(dir.path(), "_in_use", addr, disc_addr, keypair_from_seed(1))
            .err()
            .expect("bind on an occupied port");
        assert!(is_addr_in_use(&err), "{err:?}");
    }
}

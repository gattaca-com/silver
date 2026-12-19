use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, Instant as StdInstant},
};

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use flux::timing::Instant;
use pprof::criterion::{Output, PProfProfiler};
use quinn_proto::{Endpoint, EndpointConfig};
use rand::{Rng, SeedableRng};
use silver_common::{
    GOSSIP_EXTENSIONS_ANNOUNCEMENT_FRAME, Keypair, P2pStreamId, TCache, TCacheId, TCacheProducer,
    TCacheTable, typed,
};
use silver_discovery::Discovery;
use silver_network::{
    BacklogMarks, Context, InboundLimits, NetEvent, NetworkTileEvent, NetworkTileInner, P2p,
    TolerantCubicConfig,
};
use silver_relay_pool::GossipWriter;
use tracing_subscriber::filter::LevelFilter;

mod support;

const BATCH_SIZE: usize = 8192 * 10;

/// Always unbind the server before the next sample, including during unwinding.
struct EchoServer {
    running: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Drop for EchoServer {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() &&
            let Err(error) = handle.join() &&
            !std::thread::panicking()
        {
            std::panic::resume_unwind(error);
        }
    }
}

pub fn broadcast(c: &mut Criterion) {
    let _guard = tracing_subscriber::fmt().with_max_level(LevelFilter::DEBUG).init();

    let group_name = format!("quic_ping_pong_{}", BATCH_SIZE);
    let mut group = c.benchmark_group(group_name);

    let (data, total) = random_data();
    silver_log::info!("total: {total}");

    let mut rng = rand::rngs::OsRng::default();

    let criterion_batch_size = BatchSize::PerIteration;
    let throughput = Throughput::Elements((total) as u64);

    group.throughput(throughput.clone()).bench_function(
        format!("quic_ping_pong_{BATCH_SIZE}"),
        |x| {
            x.iter_batched(
                || {
                    let running = Arc::new(AtomicBool::new(true));
                    let gi_producer = TCache::producer(TCacheId::NetworkIngress, 2 << 24);
                    let mut gi_consumer = gi_producer.cache_ref().consumer("bench").unwrap();
                    // Two 16 MiB budgets match the original 32 MiB echo buffer.
                    let mut go_producer = GossipWriter::new(16 << 20);
                    let rpc_in = TCache::producer(TCacheId::NetworkProcessing, 32);
                    let rpc_out = TCache::producer(TCacheId::StorageDelivery, 32);
                    let control_rpc = TCache::producer(TCacheId::ControlRpc, 32);
                    // dummys
                    let cluster_in = TCache::producer(TCacheId::ClusterInbound, 32);
                    let cluster_out = TCache::producer(TCacheId::ClusterOutbound, 32);
                    let tcaches = TCacheTable::from_iter(
                        [&rpc_out, &control_rpc, &cluster_out].map(|p| p.cache_ref()),
                    );

                    let (mut server_tile, server_id) = {
                        let secret = secp256k1::SecretKey::new(&mut rng);
                        let key_bytes: [u8; 32] = secret.secret_bytes();
                        let keypair = Keypair::from_secret(&key_bytes).unwrap();
                        let server_id = keypair.peer_id();
                        let congestion = TolerantCubicConfig::default();
                        let server_config =
                            silver_network::create_server_config(&keypair, &congestion).unwrap();
                        let server_endpoint = Endpoint::new(
                            Arc::new(EndpointConfig::default()),
                            Some(Arc::new(server_config)),
                            false,
                            None,
                        );
                        let p2p = P2p::new(
                            keypair,
                            server_endpoint,
                            1024,
                            Default::default(),
                            InboundLimits::UNLIMITED,
                            congestion,
                            BacklogMarks::default(),
                        )
                        .with_relay_pool(go_producer.deliveries());

                        let context = Context {
                            gossip_producer: gi_producer,
                            rpc_producer: rpc_in,
                            rpc_columns_producer: TCache::producer(TCacheId::RpcColumns, 32),
                            identify: None,
                            cluster_nodes: None,
                            cluster_inbound_producer: cluster_in,
                            evict_ingress: None,
                            partial_columns: false,
                            reader: typed::Reader::new(tcaches),
                        };

                        {
                            let mut tile = NetworkTileInner::new(
                                "0.0.0.0:20001".parse().unwrap(),
                                p2p,
                                context,
                                "0.0.0.0:12345".parse().unwrap(),
                                DummyDisc,
                            )
                            .unwrap();
                            tile.context_mut().open_tcaches().unwrap();
                            (tile, server_id)
                        }
                    };

                    let r = running.clone();
                    let server_handle = std::thread::spawn(move || {
                        while r.load(Ordering::Relaxed) {
                            server_tile.context_mut().loop_start();
                            server_tile.spin(&mut |_: NetworkTileEvent| {});
                            while let Ok((read, _)) = gi_consumer.read() {
                                let payload = &read[size_of::<P2pStreamId>()..];
                                let id: &P2pStreamId = read.into();
                                if payload != &GOSSIP_EXTENSIONS_ANNOUNCEMENT_FRAME[1..] &&
                                    (server_tile.p2p_mut().pending(id.peer().index()) >= 1000 ||
                                        !support::enqueue(
                                            &mut server_tile,
                                            &mut go_producer,
                                            id.peer(),
                                            payload,
                                        ))
                                {
                                    // Leave the consumer at this frame until the next spin.
                                    break;
                                }
                                gi_consumer.free();
                            }
                        }
                    });

                    let server = EchoServer { running, handle: Some(server_handle) };
                    let data = data.clone();
                    let secret = secp256k1::SecretKey::new(&mut rng);
                    let key_bytes: [u8; 32] = secret.secret_bytes();
                    let keypair = Keypair::from_secret(&key_bytes).unwrap();
                    let client_endpoint =
                        Endpoint::new(Arc::new(EndpointConfig::default()), None, false, None);

                    let gi_producer = TCache::producer(TCacheId::NetworkIngress, 2 << 24);
                    let gi_consumer = gi_producer.cache_ref().consumer("bench").unwrap();
                    let go_producer = GossipWriter::new(support::CLIENT_BUDGET);
                    let rpc_in = TCache::producer(TCacheId::NetworkProcessing, 32);
                    let rpc_out = TCache::producer(TCacheId::StorageDelivery, 32);
                    let control_rpc = TCache::producer(TCacheId::ControlRpc, 32);
                    // dummys
                    let cluster_in = TCache::producer(TCacheId::ClusterInbound, 32);
                    let cluster_out = TCache::producer(TCacheId::ClusterOutbound, 32);
                    let tcaches = TCacheTable::from_iter(
                        [&rpc_out, &control_rpc, &cluster_out].map(|p| p.cache_ref()),
                    );

                    let context = Context {
                        gossip_producer: gi_producer,
                        rpc_producer: rpc_in,
                        rpc_columns_producer: TCache::producer(TCacheId::RpcColumns, 32),
                        identify: None,
                        cluster_nodes: None,
                        cluster_inbound_producer: cluster_in,
                        evict_ingress: None,
                        partial_columns: false,
                        reader: typed::Reader::new(tcaches),
                    };

                    let addr = "127.0.0.1:20002";
                    let mut p2p = P2p::new(
                        keypair,
                        client_endpoint,
                        1024,
                        Default::default(),
                        InboundLimits::UNLIMITED,
                        TolerantCubicConfig::default(),
                        BacklogMarks::default(),
                    )
                    .with_relay_pool(go_producer.deliveries());
                    p2p.connect(
                        server_id.clone(),
                        "127.0.0.1:20001".parse().unwrap(),
                        StdInstant::now(),
                    )
                    .unwrap();

                    let mut client = NetworkTileInner::new(
                        addr.parse().unwrap(),
                        p2p,
                        context,
                        "0.0.0.0:12346".parse().unwrap(),
                        DummyDisc,
                    )
                    .unwrap();
                    client.context_mut().open_tcaches().unwrap();

                    let h = hdrhistogram::Histogram::<u64>::new_with_max(1000000, 3).unwrap();
                    std::thread::sleep(Duration::from_millis(200));
                    (server, client, h, go_producer, gi_consumer, data)
                },
                |(server, mut client, mut h, mut producer, mut consumer, mut data)| {
                    let mut count = 0;
                    let mut r_peer = None;

                    let deadline = StdInstant::now() + Duration::from_secs(60);
                    while count < total {
                        if server.handle.as_ref().unwrap().is_finished() ||
                            StdInstant::now() >= deadline
                        {
                            drop(server);
                            panic!("stalled after {count} bytes");
                        }
                        client.context_mut().loop_start();
                        client.spin(&mut |evt| match evt {
                            NetworkTileEvent::P2pNet(net_event) => match net_event {
                                NetEvent::PeerConnected { peer, .. } => {
                                    r_peer.replace(peer.connection);
                                }
                                _ => {}
                            },
                            NetworkTileEvent::Discovery(_) => {}
                        });

                        while let Ok((read, _)) = consumer.read() {
                            let buf = &read[size_of::<P2pStreamId>()..];
                            if buf == &GOSSIP_EXTENSIONS_ANNOUNCEMENT_FRAME[1..] {
                                consumer.free();
                                continue;
                            }
                            count += buf.len();
                            let instant = u64::from_le_bytes(buf[..8].try_into().unwrap());
                            let elapsed = Instant(instant).elapsed().as_micros_u64();
                            let _ = h.record(elapsed);
                            consumer.free();
                        }

                        if let Some(peer) = r_peer &&
                            !client.p2p_mut().has_pending_outbound(peer.index()) &&
                            let Some(datum) = data.last_mut()
                        {
                            datum[..8].copy_from_slice(&Instant::now().0.to_le_bytes());
                            if support::enqueue(&mut client, &mut producer, peer, datum) {
                                data.pop();
                            }
                        }
                    }
                    drop(server);
                    assert_eq!(count, total);
                    let p10 = h.value_at_quantile(0.1);
                    let p50 = h.value_at_quantile(0.5);
                    let p99 = h.value_at_quantile(0.99);

                    println!("{count}: p10: {p10}, p50: {p50}, p99: {p99}");
                },
                criterion_batch_size,
            );
        },
    );
}

fn random_data() -> (Vec<Vec<u8>>, usize) {
    let mut rng = rand::rngs::StdRng::seed_from_u64(23);
    let mut data = Vec::with_capacity(BATCH_SIZE);
    let mut total = 0;
    for _ in 0..BATCH_SIZE {
        let len = rng.gen_range(256..2048);
        total += len;
        let vec = vec![0u8; len];
        data.push(vec);
    }
    (data, total)
}

struct DummyDisc;
impl Discovery for DummyDisc {
    fn local_id(&self) -> silver_common::NodeId {
        silver_common::NodeId::random()
    }

    fn add_enr(&mut self, _enr: &silver_common::Enr, _now: std::time::Instant) {}

    fn find_nodes(&mut self) {}

    fn ban_node(&mut self, _id: silver_common::NodeId) {}

    fn teardown(&self) {}
    fn handle(&mut self, _src_addr: std::net::SocketAddr, _data: &[u8], _now: std::time::Instant) {}

    fn poll<F: FnMut(silver_discovery::DiscoveryEvent)>(&mut self, _f: F) {}

    fn unban_node(&mut self, _id: silver_common::NodeId) {}
}

criterion_group! {
    name = benchmark;
    config = Criterion::default().sample_size(10).with_profiler(PProfProfiler::new(100, Output::Flamegraph(None)));
    targets = broadcast
}
criterion_main!(benchmark);

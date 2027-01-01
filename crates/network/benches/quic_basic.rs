use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use pprof::criterion::{Output, PProfProfiler};
use quinn_proto::{Endpoint, EndpointConfig};
use rand::{Rng, RngCore, SeedableRng};
use silver_common::{
    GOSSIP_EXTENSIONS_ANNOUNCEMENT_FRAME, Keypair, MIN_GOSSIP_POOL_SIZE, P2pStreamId, TCache,
    TCacheId, TCacheProducer, TCacheTable, typed,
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

pub fn broadcast(c: &mut Criterion) {
    let _guard = tracing_subscriber::fmt().with_max_level(LevelFilter::WARN).init();

    let group_name = format!("quic_basic_{}", BATCH_SIZE);
    let mut group = c.benchmark_group(group_name);

    let (data, total) = random_data();
    silver_log::info!("total: {total}");

    let mut rng = rand::rngs::OsRng::default();

    for i in 1..=3 {
        let criterion_batch_size = BatchSize::PerIteration;
        let throughput = Throughput::Elements((total * i) as u64);

        group.throughput(throughput.clone()).bench_function(
            format!("quic_basic_{BATCH_SIZE}_{i}"),
            |x| {
                x.iter_batched(
                    || {
                        let gi_producer = TCache::producer(TCacheId::NetworkIngress, 2 << 24);
                        let mut gi_consumer = gi_producer.cache_ref().consumer("bench").unwrap();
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
                                silver_network::create_server_config(&keypair, &congestion)
                                    .unwrap();
                            let server_endpoint = Endpoint::new(
                                Arc::new(EndpointConfig::default()),
                                Some(Arc::new(server_config)),
                                false,
                                None,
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

                            let p2p = P2p::new(
                                keypair,
                                server_endpoint,
                                1024,
                                Default::default(),
                                InboundLimits::UNLIMITED,
                                congestion,
                                BacklogMarks::default(),
                                GossipWriter::new(MIN_GOSSIP_POOL_SIZE).deliveries(),
                            );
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

                        let server_handle = std::thread::spawn(move || {
                            let mut recv = 0;
                            let deadline = Instant::now() + Duration::from_secs(60);
                            loop {
                                assert!(Instant::now() < deadline, "stalled after {recv} bytes");
                                server_tile.context_mut().loop_start();
                                server_tile.spin(&mut |_: NetworkTileEvent| {});
                                while let Ok((read, _)) = gi_consumer.read() {
                                    let payload = &read[size_of::<P2pStreamId>()..];
                                    if payload != &GOSSIP_EXTENSIONS_ANNOUNCEMENT_FRAME[1..] {
                                        recv += payload.len();
                                    }
                                    gi_consumer.free();
                                }

                                assert!(recv <= total * i, "duplicate deliveries");
                                if recv == total * i {
                                    silver_log::info!("server completed");
                                    break;
                                }
                            }
                        });

                        let mut clients = vec![];
                        for n in 0..i {
                            let mut data = data.clone();

                            let secret = secp256k1::SecretKey::new(&mut rng);
                            let key_bytes: [u8; 32] = secret.secret_bytes();
                            let keypair = Keypair::from_secret(&key_bytes).unwrap();
                            let client_endpoint = Endpoint::new(
                                Arc::new(EndpointConfig::default()),
                                None,
                                false,
                                None,
                            );

                            let gi_producer = TCache::producer(TCacheId::NetworkIngress, 32);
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

                            let addr = format!("127.0.0.1:{}", 20002 + n);
                            let mut p2p = P2p::new(
                                keypair,
                                client_endpoint,
                                1024,
                                Default::default(),
                                InboundLimits::UNLIMITED,
                                TolerantCubicConfig::default(),
                                BacklogMarks::default(),
                                go_producer.deliveries(),
                            );
                            p2p.connect(
                                server_id.clone(),
                                "127.0.0.1:20001".parse().unwrap(),
                                Instant::now(),
                            )
                            .unwrap();

                            let mut tile = NetworkTileInner::new(
                                addr.parse().unwrap(),
                                p2p,
                                context,
                                format!("0.0.0.0:{}", 12346 + n).parse().unwrap(),
                                DummyDisc,
                            )
                            .unwrap();
                            tile.context_mut().open_tcaches().unwrap();

                            // Encode on enqueue so the 81,920-message batch
                            // can exceed the bounded descriptor table.
                            data.reverse();
                            clients.push((tile, go_producer, data));
                        }

                        std::thread::sleep(Duration::from_millis(200));
                        (server_handle, clients)
                    },
                    |(handle, clients)| {
                        let run = Arc::new(AtomicBool::new(true));
                        let mut workers = Vec::new();
                        for (mut client, mut writer, mut msgs) in clients {
                            let run = run.clone();
                            workers.push(thread::spawn(move || {
                                let mut remote = None;
                                while run.load(Ordering::Relaxed) {
                                    client.context_mut().loop_start();
                                    client.spin(&mut |evt| {
                                        if let NetworkTileEvent::P2pNet(NetEvent::PeerConnected {
                                            peer,
                                            ..
                                        }) = evt
                                        {
                                            remote = Some(peer.connection);
                                        }
                                    });
                                    if let Some(peer) = remote &&
                                        client.p2p_mut().pending(peer.index()) < 1000 &&
                                        let Some(payload) = msgs.last() &&
                                        support::enqueue(&mut client, &mut writer, peer, payload)
                                    {
                                        msgs.pop();
                                    }
                                }
                            }));
                        }

                        let result = handle.join();
                        run.store(false, Ordering::Relaxed);
                        for worker in workers {
                            worker.join().unwrap();
                        }
                        result.unwrap();
                    },
                    criterion_batch_size,
                );
            },
        );
    }
}

fn random_data() -> (Vec<Vec<u8>>, usize) {
    let mut rng = rand::rngs::StdRng::seed_from_u64(23);
    let mut data = Vec::with_capacity(BATCH_SIZE);
    let mut total = 0;
    for _ in 0..BATCH_SIZE {
        let len = rng.gen_range(1024..4096);
        total += len;
        let mut vec = vec![0u8; len];
        rng.fill_bytes(&mut vec);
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

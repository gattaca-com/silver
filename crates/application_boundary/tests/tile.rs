use std::{
    collections::HashMap,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    sync::mpsc::{self, Receiver, TryRecvError},
    thread::JoinHandle,
    time::{Duration, Instant},
};

#[cfg(feature = "metrics")]
use flux::{Timer, utils::directories::shmem_dir_queues_with_base};
use flux::{spine::SpineAdapter, tile::Tile, timing::Nanos};
use serde_json::{Value, json};
use silver_application_boundary::ApplicationBoundaryTile;
use silver_beacon_api::HeadStatus;
use silver_beacon_state_data::{BeaconStateOwner, SLOTS_PER_EPOCH, SpecConfig};
#[cfg(feature = "metrics")]
use silver_common::APP_NAME;
use silver_common::{
    BeaconApiRequest, BeaconApiResponse, BeaconStateEvent, BlockLookup, BlockSource, BlockStage,
    ClientVersion, ColumnOrigin, DataColumnsEvent, ELSyncStatus, EngineFcuReq, EngineGetPayloadReq,
    EnginePreparePayloadReq, EngineReq, EngineResp, Enr, ForkName, GossipTopic, HeadChange,
    HeadRoots, Identify, IpBytes, Keypair, MessageId, P2pStreamId, PayloadResolution,
    PayloadValidationStatus, PeerConnectionId, PeerEvent, ServedBlock, SilverSpine, StreamProtocol,
    SyncUpdate, TCache, TCacheId, TCacheProducer, TCacheRead, TCacheTable, TProducer,
    block_root_fulu,
    column_util::block_root_from_sidecar,
    routes,
    ssz_view::{
        BEACON_BLOCK_BODY_FIXED, BYTES_PER_KZG_COMMITMENT, DATA_COLUMN_SIDECAR_GLOAS_MIN,
        DATA_COLUMN_SIDECAR_MIN, DataColumnSidecarFuluView, SIGNED_BEACON_BLOCK_MIN,
        STATUS_V2_SIZE,
    },
    test_util::ShmemDir,
    ticker::SlotTicker,
    typed,
};
use silver_config::EngineConfig;
use silver_engine_api::test_el::{FCU_VALID_RESULT, FakeEl, write_jwt};
use silver_httpcore::Bind;

struct Injector;
impl Tile<SilverSpine> for Injector {
    fn loop_body(&mut self, _: &mut SpineAdapter<SilverSpine>) {}
}

/// Opened: for tests that drive `loop_body` directly, bypassing `try_init`.
fn boundary_tile(bind: &Bind, engine_config: EngineConfig) -> ApplicationBoundaryTile {
    boundary_tile_with_objects(bind, engine_config).0
}

fn boundary_tile_with_objects(
    bind: &Bind,
    engine_config: EngineConfig,
) -> (ApplicationBoundaryTile, TProducer, TProducer, TProducer) {
    let (mut tile, gossip_p, rpc_p, delivery) =
        boundary_tile_with_spec(bind, engine_config, &SpecConfig::mainnet());
    tile.open_tcaches().unwrap();
    (tile, gossip_p, rpc_p, delivery)
}

fn boundary_tile_with_spec(
    bind: &Bind,
    engine_config: EngineConfig,
    spec: &SpecConfig,
) -> (ApplicationBoundaryTile, TProducer, TProducer, TProducer) {
    let keypair = Keypair::from_secret(&[1u8; 32]).unwrap();
    let local_enr = Enr::builder().cgc(8).build(keypair.secret_key()).unwrap();
    let gossip_p = TCache::producer(TCacheId::ControlProcessing, 1 << 16);
    let rpc_p = TCache::producer(TCacheId::RpcColumns, 1 << 16);
    let resp_p = TCache::producer(TCacheId::BoundaryProcessing, 1 << 16);
    let delivery = TCache::producer(TCacheId::StorageDelivery, 1 << 16);
    let tcaches = TCacheTable::from_iter(
        [TCacheId::ControlSlot, TCacheId::BeaconStateHandoff, TCacheId::NetworkProcessing]
            .map(|id| TCache::producer(id, 1 << 16).cache_ref())
            .into_iter()
            .chain([
                gossip_p.cache_ref(),
                rpc_p.cache_ref(),
                resp_p.cache_ref(),
                delivery.cache_ref(),
            ]),
    );
    let tile = ApplicationBoundaryTile::new(
        std::slice::from_ref(bind),
        &[],
        64,
        Duration::from_secs(75),
        &keypair,
        local_enr,
        &Identify::default(),
        spec,
        Some(SlotTicker::new(0, spec, Duration::from_secs(4))),
        BeaconStateOwner::published_empty_test(0).reader(),
        engine_config,
        None,
        Duration::from_millis(600),
        tcaches,
        resp_p,
        ClientVersion::silver(""),
    );
    (tile, gossip_p, rpc_p, delivery)
}

fn identity_client(addr: SocketAddr) -> JoinHandle<String> {
    std::thread::spawn(move || {
        let stream = TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        http_get(stream, "/eth/v1/node/identity")
    })
}

/// A keep-alive client that hangs up the moment it has its answer, leaving a
/// half-closed peer on a connection the server still has registered.
fn identity_client_that_hangs_up(addr: SocketAddr) -> JoinHandle<String> {
    std::thread::spawn(move || {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        write!(stream, "GET /eth/v1/node/identity HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
        let mut answer = Vec::new();
        let mut chunk = [0u8; 4096];
        while !whole_response(&answer) {
            let read = stream.read(&mut chunk).unwrap();
            assert!(read > 0, "server closed a keep-alive connection before answering");
            answer.extend_from_slice(&chunk[..read]);
        }
        String::from_utf8(answer).unwrap()
    })
}

fn whole_response(received: &[u8]) -> bool {
    let text = String::from_utf8_lossy(received);
    let Some(headers_end) = text.find("\r\n\r\n") else { return false };
    let declared: usize = text[..headers_end]
        .lines()
        .find_map(|line| line.strip_prefix("Content-Length: "))
        .expect("beacon api frames every answer with its length")
        .parse()
        .unwrap();
    received.len() >= headers_end + "\r\n\r\n".len() + declared
}

fn no_el() -> EngineConfig {
    EngineConfig { unsafe_no_el: true, ..EngineConfig::default() }
}

#[test]
fn peers_include_connections_published_before_boundary_starts() {
    let base = ShmemDir::new().unwrap();
    let mut spine = Box::new(SilverSpine::new_with_base_dir(base.path(), None));
    // Unopened: `tile_runner` runs `try_init`.
    let tile =
        boundary_tile_with_spec(&Bind::parse("127.0.0.1:0"), no_el(), &SpecConfig::mainnet()).0;
    let [Bind::Tcp(addr)] = tile.beacon.local_addrs()[..] else { panic!("expected one tcp bind") };
    let peer_id = Keypair::from_secret(&[2; 32]).unwrap().peer_id();

    let response = std::thread::scope(|scope| {
        let mut scoped =
            flux::spine::ScopedSpine { spine: &mut *spine, scope, stop_flag: Default::default() };
        let run = flux::tile::tile_runner(
            tile,
            &mut scoped,
            flux::tile::TileConfig::background(None, None).without_metrics(),
        );
        let mut inj = SpineAdapter::connect_tile_with_stop_flag(
            &Injector,
            scoped.spine,
            scoped.stop_flag.clone(),
        );
        inj.produce(PeerEvent::P2pNewConnection {
            p2p_peer_id: PeerConnectionId::new(1, 1),
            peer_id_full: peer_id,
            ip: IpBytes::V4([127, 0, 0, 1]),
            port: 9000,
            local_dial: false,
        });
        let worker = scope.spawn(run);
        let response = (|| -> Result<Value, Box<dyn std::error::Error>> {
            let response = ureq::get(&format!("http://{addr}/eth/v1/node/peers"))
                .timeout(Duration::from_secs(10))
                .call()?;
            Ok(serde_json::from_reader(response.into_reader())?)
        })();
        inj.request_stop_scope();
        worker.join().unwrap();
        response.unwrap()
    });

    let peers = response["data"].as_array().unwrap();
    assert_eq!(peers.len(), 1);
    let peer_addr = silver_common::Eth2Addr::PeerId(peer_id).to_string();
    assert_eq!(peers[0]["peer_id"], peer_addr.strip_prefix("/p2p/").unwrap());
    assert_eq!(peers[0]["state"], "connected");
}

fn http_get(mut stream: impl Read + Write, path: &str) -> String {
    write!(stream, "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").unwrap();
    stream.flush().unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    String::from_utf8(response).unwrap()
}

fn assert_identity_ok(response: &str) {
    assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "unexpected response: {response}");
    let body = &response[response.find("\r\n\r\n").unwrap() + 4..];
    let json: serde_json::Value = serde_json::from_str(body).unwrap();
    assert!(json["data"]["peer_id"].as_str().is_some_and(|id| !id.is_empty()));
    assert!(json["data"]["enr"].as_str().unwrap().starts_with("enr:"));
    assert!(json["data"]["metadata"]["seq_number"].is_string());
}

fn fcu_req(byte: u8) -> EngineReq {
    EngineReq::Fcu(EngineFcuReq {
        block_root: [byte; 32],
        head_block_hash: [byte; 32],
        safe_block_hash: [0u8; 32],
        finalized_block_hash: [0u8; 32],
        is_gloas: false,
    })
}

fn head_block_hash_json(byte: u8) -> String {
    format!("\"headBlockHash\":\"0x{}\"", hex::encode([byte; 32]))
}

fn drain_fcu_completions(
    inj: &mut SpineAdapter<SilverSpine>,
    out: &mut Vec<([u8; 32], PayloadValidationStatus)>,
) {
    inj.consume(|resp: EngineResp, _| {
        if let EngineResp::Fcu(r) = resp {
            out.push((r.block_root, r.status));
        }
    });
}

fn block_received(slot: u64, byte: u8, stage: BlockStage) -> BeaconStateEvent {
    BeaconStateEvent::BlockReceived {
        slot,
        block_root: [byte; 32],
        stage,
        source: BlockSource::Gossip,
        parent_root: [0; 32],
        parent_slot: Some(slot - 1),
        parent_empty: false,
    }
}

fn write_object(producer: &mut TProducer, bytes: &[u8]) -> TCacheRead {
    let mut reservation = producer.reserve(bytes.len(), false).unwrap();
    reservation.write_all(bytes).unwrap();
    reservation.flush().unwrap();
    reservation.read()
}

/// Synthetic block for field extraction, not consensus validation. The fixed
/// body prefix exercises fork-specific hashing instead of the short-body
/// fallback. Varying the state root gives fixtures distinct block roots.
fn block_bytes(slot: u64, byte: u8) -> Vec<u8> {
    let mut body = vec![0u8; BEACON_BLOCK_BODY_FIXED];
    for offset in [200, 204, 208, 212, 216, 380, 384, 388, 392] {
        body[offset..offset + 4].copy_from_slice(&(BEACON_BLOCK_BODY_FIXED as u32).to_le_bytes());
    }
    let mut block = vec![0u8; SIGNED_BEACON_BLOCK_MIN];
    block[0..4].copy_from_slice(&100u32.to_le_bytes());
    block[100..108].copy_from_slice(&slot.to_le_bytes());
    block[148..180].copy_from_slice(&[byte; 32]);
    block[180..184].copy_from_slice(&84u32.to_le_bytes());
    block.extend_from_slice(&body);
    block
}

/// Contains two distinct commitments for field extraction, without
/// consensus-valid column or proof lists.
fn fulu_sidecar_bytes(slot: u64, byte: u8, index: u64) -> Vec<u8> {
    let commitments =
        [[byte; BYTES_PER_KZG_COMMITMENT], [!byte; BYTES_PER_KZG_COMMITMENT]].concat();
    let mut sidecar = vec![0u8; DATA_COLUMN_SIDECAR_MIN];
    sidecar[0..8].copy_from_slice(&index.to_le_bytes());
    let proofs = DATA_COLUMN_SIDECAR_MIN + commitments.len();
    for (offset, start) in
        [(8, DATA_COLUMN_SIDECAR_MIN), (12, DATA_COLUMN_SIDECAR_MIN), (16, proofs)]
    {
        sidecar[offset..offset + 4].copy_from_slice(&(start as u32).to_le_bytes());
    }
    sidecar[20..28].copy_from_slice(&slot.to_le_bytes());
    sidecar[68..100].copy_from_slice(&[byte; 32]);
    sidecar.extend_from_slice(&commitments);
    sidecar
}

/// Empty Gloas sidecar for field extraction; consensus validation is outside
/// this fixture.
fn gloas_sidecar_bytes(slot: u64, byte: u8, index: u64) -> Vec<u8> {
    let mut sidecar = vec![0u8; DATA_COLUMN_SIDECAR_GLOAS_MIN];
    sidecar[0..8].copy_from_slice(&index.to_le_bytes());
    for offset in [8, 12] {
        sidecar[offset..offset + 4]
            .copy_from_slice(&(DATA_COLUMN_SIDECAR_GLOAS_MIN as u32).to_le_bytes());
    }
    sidecar[16..24].copy_from_slice(&slot.to_le_bytes());
    sidecar[24..56].copy_from_slice(&[byte; 32]);
    sidecar
}

fn send_gossip(topic: GossipTopic, byte: u8, ssz: TCacheRead) -> PeerEvent {
    PeerEvent::SendGossip {
        originator_stream_id: P2pStreamId::new(
            PeerConnectionId::new(0, 1),
            0,
            StreamProtocol::GossipSub,
            false,
        ),
        topic,
        domain: silver_common::GossipDomain::new([0; 4], silver_common::ForkName::Fulu),
        ssz_cache: silver_common::SszCache::Gossip,
        msg_hash: MessageId { id: [byte; 20] },
        recv_ts: Nanos::now(),
        // The boundary does not read protobuf, so no encoded payload is needed.
        protobuf: ssz,
        ssz,
    }
}

fn block_relay(gossip: &mut TProducer, slot: u64, byte: u8) -> (PeerEvent, SseEvent) {
    let block = block_bytes(slot, byte);
    let event = send_gossip(GossipTopic::BeaconBlock, byte, write_object(gossip, &block));
    (event, SseEvent::block_gossip(slot, &block_root_fulu(&block)))
}

fn gossip_column(
    columns: &mut typed::Reader<routes::Columns>,
    gossip: &mut TProducer,
    slot: u64,
    byte: u8,
    index: u64,
) -> (DataColumnsEvent, SseEvent) {
    let sidecar = fulu_sidecar_bytes(slot, byte, index);
    let commitments = DataColumnSidecarFuluView::kzg_commitments(&sidecar);
    assert_eq!(commitments.len(), 2 * BYTES_PER_KZG_COMMITMENT, "the fixture carries two");
    let block_root = block_root_from_sidecar(&sidecar);
    let event = DataColumnsEvent::Validated {
        block_root,
        column_index: index,
        slot,
        origin: ColumnOrigin::Gossip,
        ssz: {
            let read = write_object(gossip, &sidecar);
            silver_common::ValidatedColumn::Gossip(
                columns.acquire(typed::Read::produced(read)).to_read(),
            )
        },
    };
    (event, SseEvent::column(slot, &block_root, index, Some(commitments)))
}

fn rpc_column(
    columns: &mut typed::Reader<routes::Columns>,
    rpc: &mut TProducer,
    slot: u64,
    byte: u8,
    index: u64,
) -> (DataColumnsEvent, SseEvent) {
    let event = DataColumnsEvent::Validated {
        block_root: [byte; 32],
        column_index: index,
        slot,
        origin: ColumnOrigin::Rpc,
        ssz: {
            let read = write_object(rpc, &gloas_sidecar_bytes(slot, byte, index));
            silver_common::ValidatedColumn::Rpc(
                columns.acquire(typed::Read::produced(read)).to_read(),
            )
        },
    };
    (event, SseEvent::column(slot, &[byte; 32], index, None))
}

/// Expected fields are matched individually; additional fields are allowed
/// unless listed in `absent`.
#[derive(Clone, Debug)]
struct SseEvent {
    name: String,
    data: Value,
    absent: Vec<&'static str>,
}

impl SseEvent {
    fn block(slot: u64, byte: u8) -> Self {
        Self {
            name: "block".to_owned(),
            data: json!({"slot": slot.to_string(), "block": format!("0x{}", hex::encode([byte; 32]))}),
            absent: Vec::new(),
        }
    }

    fn block_gossip(slot: u64, block_root: &[u8; 32]) -> Self {
        Self {
            name: "block_gossip".to_owned(),
            data: json!({"slot": slot.to_string(), "block": format!("0x{}", hex::encode(block_root))}),
            absent: Vec::new(),
        }
    }

    fn column(
        slot: u64,
        block_root: &[u8; 32],
        index: u64,
        kzg_commitments: Option<&[u8]>,
    ) -> Self {
        let mut data = json!({"block_root": format!("0x{}", hex::encode(block_root)), "index": index.to_string(), "slot": slot.to_string()});
        let mut absent = Vec::new();
        match kzg_commitments {
            Some(commitments) => {
                let list: Vec<_> = commitments
                    .chunks_exact(BYTES_PER_KZG_COMMITMENT)
                    .map(|commitment| format!("0x{}", hex::encode(commitment)))
                    .collect();
                data["kzg_commitments"] = json!(list);
            }
            None => absent.push("kzg_commitments"),
        }
        Self { name: "data_column_sidecar".to_owned(), data, absent }
    }

    fn assert_matches(&self, expected: &Self) {
        assert_eq!(self.name, expected.name);
        for (key, value) in expected.data.as_object().unwrap() {
            assert_eq!(self.data.get(key), Some(value), "field {key} in {}", self.name);
        }
        for key in &expected.absent {
            assert!(self.data.get(key).is_none(), "field {key} present in {}", self.name);
        }
    }

    fn assert_block(&self, name: &str, slot: u64, byte: u8) {
        assert_eq!(self.name, name);
        assert_eq!(self.data["slot"], slot.to_string());
        assert_eq!(self.data["block"], format!("0x{}", hex::encode([byte; 32])));
    }
}

struct EventsSubscriber {
    client: JoinHandle<()>,
    events: Receiver<SseEvent>,
}

impl EventsSubscriber {
    fn new(addr: SocketAddr, topics: &str, count: usize, pump: impl FnMut()) -> Self {
        let (subscribed, on_subscribed) = mpsc::channel();
        let (send, events) = mpsc::channel();
        let url = format!("http://{addr}/eth/v1/events?topics={topics}");
        let client = std::thread::spawn(move || {
            let response = ureq::get(&url).timeout(Duration::from_secs(10)).call().unwrap();
            assert_eq!(response.status(), 200);
            assert_eq!(response.content_type(), "text/event-stream");
            subscribed.send(()).unwrap();

            let mut name = String::new();
            let mut data = String::new();
            let mut received = 0;
            for line in BufReader::new(response.into_reader()).lines() {
                let line = line.unwrap();
                if line.is_empty() {
                    if !data.is_empty() {
                        send.send(SseEvent {
                            name: if name.is_empty() { "message".to_owned() } else { name.clone() },
                            data: serde_json::from_str(&data).expect("event data is JSON"),
                            absent: Vec::new(),
                        })
                        .unwrap();
                        received += 1;
                        if received == count {
                            return;
                        }
                    }
                    name.clear();
                    data.clear();
                } else if let Some((field, value)) = line.split_once(':') {
                    let value = value.strip_prefix(' ').unwrap_or(value);
                    match field {
                        "event" => name = value.to_owned(),
                        "data" => {
                            data.push_str(value);
                            data.push('\n');
                        }
                        _ => {}
                    }
                }
            }
            panic!("event stream closed before {count} events arrived");
        });
        receive_while_pumping(&on_subscribed, pump);
        Self { client, events }
    }

    fn next(&self, pump: impl FnMut()) -> SseEvent {
        receive_while_pumping(&self.events, pump)
    }

    fn assert_topic_sequences(&self, expected: &[SseEvent], mut pump: impl FnMut()) {
        let mut actual = (0..expected.len()).map(|_| self.next(&mut pump)).collect::<Vec<_>>();
        let mut expected = expected.iter().collect::<Vec<_>>();
        // Stable sorting preserves each topic's sequence without fixing their
        // interleaving.
        actual.sort_by(|a, b| a.name.cmp(&b.name));
        expected.sort_by(|a, b| a.name.cmp(&b.name));
        for (actual, expected) in actual.iter().zip(expected) {
            actual.assert_matches(expected);
        }
    }
}

fn receive_while_pumping<T>(receiver: &Receiver<T>, mut pump: impl FnMut()) -> T {
    loop {
        match receiver.try_recv() {
            Ok(value) => return value,
            Err(TryRecvError::Empty) => pump(),
            Err(TryRecvError::Disconnected) => {
                panic!("subscriber stopped before sending its result")
            }
        }
    }
}

fn status_event(head_slot: u64, wall_slot: u64, head_optimistic: bool) -> BeaconStateEvent {
    let mut ssz = [0u8; STATUS_V2_SIZE];
    ssz[36..44].copy_from_slice(&3u64.to_le_bytes());
    BeaconStateEvent::Status {
        ssz,
        latest_block_slot: head_slot,
        sync_ancestor: None,
        wall_slot,
        head_optimistic,
        enr_fork_id: [0u8; 16],
        head_roots: None,
        head_payload: PayloadResolution::Full,
        head_ptc: Default::default(),
        build_on_full: true,
        head_change: HeadChange::None,
        epoch_transition: false,
    }
}

fn head_roots() -> HeadRoots {
    HeadRoots {
        state_root: [0x60; 32],
        previous_duty_dependent_root: [0x5e; 32],
        current_duty_dependent_root: [0x91; 32],
    }
}

fn head_status(
    slot: u64,
    block_root: u8,
    optimistic: bool,
    payload: PayloadResolution,
    head_change: HeadChange,
) -> BeaconStateEvent {
    let mut ssz = [0u8; STATUS_V2_SIZE];
    ssz[44..76].copy_from_slice(&[block_root; 32]);
    ssz[76..84].copy_from_slice(&slot.to_le_bytes());
    BeaconStateEvent::Status {
        ssz,
        latest_block_slot: slot,
        sync_ancestor: None,
        wall_slot: slot,
        head_optimistic: optimistic,
        enr_fork_id: [0u8; 16],
        head_roots: Some(head_roots()),
        head_payload: payload,
        head_ptc: Default::default(),
        build_on_full: true,
        head_change,
        epoch_transition: false,
    }
}

fn head_events_subscriber(
    addr: SocketAddr,
    topic: &str,
    sentinel_slot: u64,
) -> (JoinHandle<Vec<Value>>, Receiver<()>) {
    let (subscribed, on_subscribed) = mpsc::channel();
    let topic = topic.to_string();
    let client = std::thread::spawn(move || {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        write!(stream, "GET /eth/v1/events?topics={topic} HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line.split_whitespace().nth(1), Some("200"));
        let mut headers = HashMap::new();
        loop {
            line.clear();
            assert!(reader.read_line(&mut line).unwrap() > 0);
            if line == "\r\n" {
                break;
            }
            let (name, value) = line.trim_end().split_once(':').unwrap();
            headers.insert(name.to_ascii_lowercase(), value.trim().to_string());
        }
        assert_eq!(headers["content-type"], "text/event-stream");
        assert_eq!(headers["transfer-encoding"], "chunked");
        subscribed.send(()).unwrap();

        let mut events = Vec::new();
        loop {
            line.clear();
            assert!(reader.read_line(&mut line).unwrap() > 0);
            let size = usize::from_str_radix(line.trim().split(';').next().unwrap(), 16).unwrap();
            assert!(size > 0, "subscription ended before the sentinel");
            let mut chunk = vec![0; size];
            reader.read_exact(&mut chunk).unwrap();
            let mut end = [0; 2];
            reader.read_exact(&mut end).unwrap();
            assert_eq!(end, *b"\r\n");
            let frame = std::str::from_utf8(&chunk).unwrap().strip_suffix("\n\n").unwrap();
            if frame.starts_with(':') {
                continue;
            }
            let (name, data) =
                frame.strip_prefix("event: ").unwrap().split_once("\ndata: ").unwrap();
            assert_eq!(name, topic);
            let body: Value = serde_json::from_str(data).unwrap();
            let data = if topic == "head_v2" { &body["data"] } else { &body };
            if data["slot"] == sentinel_slot.to_string() {
                return events;
            }
            events.push(body);
        }
    });
    (client, on_subscribed)
}

/// ADR 0004's core claim: all pumps are non-blocking, so an unanswered EL
/// call never stalls beacon-api serving, and the EL completion still lands
/// once the response arrives.
#[test]
fn serves_beacon_api_while_engine_call_in_flight() {
    concurrent_api_and_engine(false, 1);
}

#[cfg(feature = "metrics")]
#[test]
fn busy_metrics_source_and_slow_scraper_allow_engine_and_beacon_progress() {
    concurrent_api_and_engine(true, 1);
}

#[cfg(feature = "metrics")]
#[test]
#[ignore = "local boundary latency measurement"]
fn measure_metrics_boundary_latency() {
    concurrent_api_and_engine(false, 500);
    concurrent_api_and_engine(true, 500);
}

fn concurrent_api_and_engine(metrics_enabled: bool, requests: usize) {
    let base = ShmemDir::new().unwrap();
    let mut spine = Box::new(SilverSpine::new_with_base_dir(base.path(), None));
    let (mut el, endpoint) = FakeEl::tcp();
    let jwt_path = write_jwt(base.path());

    let config = EngineConfig {
        execution_endpoint: endpoint,
        jwt_secret: jwt_path.to_str().unwrap().to_string(),
        ..EngineConfig::default()
    };
    let mut tile = boundary_tile(&Bind::parse("127.0.0.1:0"), config);
    #[cfg(feature = "metrics")]
    let timer = (metrics_enabled || requests > 1)
        .then(|| Timer::new_with_base_dir(base.path(), APP_NAME, "boundary-progress-test"));
    #[cfg(feature = "metrics")]
    let _stalled_client = metrics_enabled.then(|| {
        let sources = shmem_dir_queues_with_base(base.path(), APP_NAME);
        let addr = tile.listen_metrics(([127, 0, 0, 1], 0).into(), sources).unwrap();
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n").unwrap();
        stream
    });
    #[cfg(not(feature = "metrics"))]
    assert!(!metrics_enabled);
    let mut adapter = SpineAdapter::connect_tile(&tile, &mut *spine);
    let mut inj = SpineAdapter::connect_tile(&Injector, &mut *spine);
    inj.consume(|_: EngineResp, _| {});
    if metrics_enabled {
        inj.produce(status_event(1, 1, false));
    }

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut spins = Vec::new();
    let mut crank = |tile: &mut ApplicationBoundaryTile, el: &mut FakeEl, msg: &str| {
        assert!(Instant::now() < deadline, "timeout: {msg}");
        #[cfg(feature = "metrics")]
        if let Some(timer) = &timer {
            for _ in 0..256 {
                timer.emit_latency_from_nanos_without_first(Nanos(1), Nanos(1025));
            }
        }
        let started = Instant::now();
        tile.loop_body(&mut adapter);
        spins.push(started.elapsed());
        el.pump();
        std::thread::yield_now();
    };

    // Crank until the startup healthcheck trio is on the wire: the tile's
    // EngineReq cursor initializes on its first consume, so injecting before
    // the first loop_body would be skipped. The trio stays unanswered — three
    // more in-flight EL calls.
    while el.requests.len() < 3 {
        crank(&mut tile, &mut el, "startup healthcheck trio");
    }

    inj.produce(fcu_req(42));
    let fcu_on_wire =
        |el: &FakeEl| el.requests.iter().position(|r| r.method == "engine_forkchoiceUpdatedV3");
    while fcu_on_wire(&el).is_none() {
        crank(&mut tile, &mut el, "fcu on the wire");
    }

    // The FCU (and the startup healthcheck trio) sit unanswered on the EL;
    // the API request must be served anyway.
    let [Bind::Tcp(addr)] = tile.beacon.local_addrs()[..] else { panic!("expected one tcp bind") };
    let mut latencies = Vec::new();
    for _ in 0..requests {
        let client = std::thread::spawn(move || {
            let start = Instant::now();
            let response = http_get(TcpStream::connect(addr).unwrap(), "/eth/v1/node/identity");
            (response, start.elapsed())
        });
        while !client.is_finished() {
            crank(&mut tile, &mut el, "identity served while fcu in flight");
        }
        let (response, elapsed) = client.join().unwrap();
        assert_identity_ok(&response);
        latencies.push(elapsed);
    }
    let mut completed = Vec::new();
    inj.consume(|resp: EngineResp, _| {
        if let EngineResp::Fcu(r) = resp {
            completed.push(r.block_root);
        }
    });
    assert!(completed.is_empty(), "engine call must still be in flight after the API response");

    el.respond(fcu_on_wire(&el).unwrap(), FCU_VALID_RESULT);
    while completed.is_empty() {
        crank(&mut tile, &mut el, "fcu completion on the spine");
        inj.consume(|resp: EngineResp, _| {
            if let EngineResp::Fcu(r) = resp {
                completed.push(r.block_root);
            }
        });
    }
    if requests > 1 {
        latencies.sort_unstable();
        spins.sort_unstable();
        eprintln!(
            "metrics={metrics_enabled}, {} requests: API p50 {:?}, p99 {:?}; tile p50 {:?}, p99 {:?}",
            requests,
            latencies[requests / 2],
            latencies[requests * 99 / 100 - 1],
            spins[spins.len() / 2],
            spins[spins.len() * 99 / 100 - 1]
        );
    }
    assert_eq!(completed, vec![[42u8; 32]]);
}

#[test]
fn gloas_engine_requests_use_v4_and_v6_through_the_spine() {
    let base = ShmemDir::new().unwrap();
    let mut spine = Box::new(SilverSpine::new_with_base_dir(base.path(), None));
    let (mut el, endpoint) = FakeEl::tcp();
    let jwt_path = write_jwt(base.path());
    let config = EngineConfig {
        execution_endpoint: endpoint,
        jwt_secret: jwt_path.to_str().unwrap().to_string(),
        ..EngineConfig::default()
    };
    let mut tile = boundary_tile(&Bind::parse("127.0.0.1:0"), config);
    let mut adapter = SpineAdapter::connect_tile(&tile, &mut *spine);
    let mut inj = SpineAdapter::connect_tile(&Injector, &mut *spine);
    inj.consume(|_: EngineResp, _| {});

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut crank = |tile: &mut ApplicationBoundaryTile, el: &mut FakeEl| {
        assert!(Instant::now() < deadline, "timeout waiting for Gloas engine round trip");
        tile.loop_body(&mut adapter);
        el.pump();
        std::thread::sleep(Duration::from_millis(1));
    };
    while el.requests.len() < 3 {
        crank(&mut tile, &mut el);
    }

    let EngineReq::Fcu(mut fcu) = fcu_req(42) else { unreachable!() };
    fcu.is_gloas = true;
    inj.produce(EngineReq::Fcu(fcu));
    inj.produce(EngineReq::PreparePayload(EnginePreparePayloadReq {
        id: 7,
        head_block_hash: fcu.head_block_hash,
        safe_block_hash: fcu.safe_block_hash,
        finalized_block_hash: fcu.finalized_block_hash,
        attrs_timestamp: 768,
        attrs_prev_randao: [4; 32],
        attrs_fee_recipient: [5; 20],
        attrs_parent_beacon_block_root: [6; 32],
        attrs_withdrawals: Default::default(),
        is_gloas: true,
        attrs_slot_number: 64,
        attrs_target_gas_limit: 60_000_000,
    }));
    while el.requests.len() < 5 {
        crank(&mut tile, &mut el);
    }

    let keypair = Keypair::from_secret(&[1; 32]).unwrap();
    let columns = Enr::empty(keypair.secret_key()).unwrap().node_id().custody_groups(8);
    let columns = format!("0x{}", hex::encode(columns.to_le_bytes()));
    let mut prepare = None;
    for i in 3..5 {
        assert_eq!(el.requests[i].method, "engine_forkchoiceUpdatedV4");
        let body: Value = serde_json::from_str(&el.requests[i].body).unwrap();
        assert_eq!(body["params"].as_array().unwrap().len(), 3);
        assert_eq!(body["params"][2], columns);
        if body["params"][1].is_null() {
            el.respond(i, FCU_VALID_RESULT);
        } else {
            let attrs = &body["params"][1];
            assert_eq!(attrs["timestamp"], "0x300");
            assert_eq!(attrs["slotNumber"], "0x40");
            assert_eq!(attrs["targetGasLimit"], "0x3938700");
            assert_eq!(attrs["parentBeaconBlockRoot"], format!("0x{}", hex::encode([6; 32])));
            prepare = Some(i);
        }
    }
    el.respond(prepare.unwrap(), r#"{"payloadStatus":{"status":"VALID","latestValidHash":null,"validationError":null},"payloadId":"0x0102030405060708"}"#);
    let mut payload_id = None;
    while payload_id.is_none() {
        crank(&mut tile, &mut el);
        inj.consume(|resp: EngineResp, _| {
            if let EngineResp::PreparePayload(r) = resp {
                assert_eq!(r.id, 7);
                payload_id = r.payload_id;
            }
        });
    }
    assert_eq!(payload_id, Some([1, 2, 3, 4, 5, 6, 7, 8]));
    inj.produce(EngineReq::GetPayload(EngineGetPayloadReq {
        id: 8,
        payload_id: payload_id.unwrap(),
        fork: ForkName::Gloas,
    }));
    while el.requests.len() < 6 {
        crank(&mut tile, &mut el);
    }
    assert_eq!(el.requests[5].method, "engine_getPayloadV6");
    let body: Value = serde_json::from_str(&el.requests[5].body).unwrap();
    assert_eq!(body["params"], json!(["0x0102030405060708"]));
    let hash = format!("0x{}", "00".repeat(32));
    let result = json!({
        "executionPayload": {
            "parentHash": hash, "feeRecipient": format!("0x{}", "00".repeat(20)),
            "stateRoot": hash, "receiptsRoot": hash, "logsBloom": format!("0x{}", "00".repeat(256)),
            "prevRandao": hash, "blockNumber": "0x1", "gasLimit": "0x3938700", "gasUsed": "0x0",
            "timestamp": "0x300", "extraData": "0x", "baseFeePerGas": "0x1", "blockHash": hash,
            "transactions": [], "withdrawals": [], "blobGasUsed": "0x0", "excessBlobGas": "0x0",
            "blockAccessList": "0xc0", "slotNumber": "0x40"
        },
        "blobsBundle": {"commitments": [], "proofs": [], "blobs": []},
        "executionRequests": [format!("0x03{}", "00".repeat(184)), format!("0x04{}", "00".repeat(68))],
        "blockValue": "0x1", "shouldOverrideBuilder": false
    });
    el.respond(5, &result.to_string());
    let mut fetched = None;
    while fetched.is_none() {
        crank(&mut tile, &mut el);
        inj.consume(|resp: EngineResp, _| {
            if let EngineResp::GetPayload(r) = resp {
                assert_eq!(r.id, 8);
                fetched = Some(r.data);
            }
        });
    }
    assert!(fetched.unwrap().is_some(), "V6 decoded into the response tcache");
}

/// (cap+1) concurrent spine requests with `max_connections = cap`: the
/// last one must stay queued on the spine until a completion frees a
/// connection, and completions must correlate out of order.
#[test]
fn pool_cap_gates_spine_intake() {
    let base = ShmemDir::new().unwrap();
    let mut spine = Box::new(SilverSpine::new_with_base_dir(base.path(), None));
    let (mut el, endpoint) = FakeEl::tcp();
    let jwt_path = write_jwt(base.path());

    let config = EngineConfig {
        execution_endpoint: endpoint,
        jwt_secret: jwt_path.to_str().unwrap().to_string(),
        max_connections: 3,
        ..EngineConfig::default()
    };
    let mut tile = boundary_tile(&Bind::parse("127.0.0.1:0"), config);
    let mut adapter = SpineAdapter::connect_tile(&tile, &mut *spine);
    let mut inj = SpineAdapter::connect_tile(&Injector, &mut *spine);
    inj.consume(|_: EngineResp, _| {});

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut crank = |tile: &mut ApplicationBoundaryTile, el: &mut FakeEl, msg: &str| {
        assert!(Instant::now() < deadline, "timeout: {msg}");
        tile.loop_body(&mut adapter);
        el.pump();
        std::thread::sleep(Duration::from_millis(1));
    };

    // First loop_body fires the startup healthcheck trio; answer it so all
    // three pooled connections are free before the capped scenario.
    while el.requests.len() < 3 {
        crank(&mut tile, &mut el, "startup healthcheck trio");
    }
    for i in 0..3 {
        el.respond(i, "false");
    }

    for byte in [11u8, 12, 13, 14] {
        inj.produce(fcu_req(byte));
    }

    let fcu_count = |el: &FakeEl| {
        el.requests.iter().filter(|r| r.method == "engine_forkchoiceUpdatedV3").count()
    };
    while fcu_count(&el) < 3 {
        crank(&mut tile, &mut el, "first three FCUs sent");
    }
    for _ in 0..50 {
        crank(&mut tile, &mut el, "cap holds");
        assert_eq!(fcu_count(&el), 3, "4th request must wait while pool is at cap");
    }

    // Free one connection by answering the SECOND fcu; the gated request
    // must then be sent, and the completion must carry the responded
    // request's block root.
    let second = el
        .requests
        .iter()
        .position(|r| r.body.contains(&head_block_hash_json(12)))
        .expect("fcu for root 12 on the wire");
    el.respond(second, FCU_VALID_RESULT);

    while fcu_count(&el) < 4 {
        crank(&mut tile, &mut el, "gated FCU sent after a connection freed");
    }

    let mut completed = Vec::new();
    inj.consume(|resp: EngineResp, _| {
        if let EngineResp::Fcu(r) = resp {
            completed.push(r.block_root);
        }
    });
    assert_eq!(completed, vec![[12u8; 32]], "out-of-order completion correlated");
}

/// Taking a request off the spine flips its pooled connection's readiness
/// interest to WRITABLE, so the wait feeding the engine's dispatch has to run
/// after that intake: a request reaches the EL in the iteration that took it,
/// not the one after.
#[test]
fn engine_request_reaches_the_el_in_the_iteration_that_takes_it() {
    let base = ShmemDir::new().unwrap();
    let mut spine = Box::new(SilverSpine::new_with_base_dir(base.path(), None));
    let (mut el, endpoint) = FakeEl::tcp();
    let jwt_path = write_jwt(base.path());

    let config = EngineConfig {
        execution_endpoint: endpoint,
        jwt_secret: jwt_path.to_str().unwrap().to_string(),
        ..EngineConfig::default()
    };
    let mut tile = boundary_tile(&Bind::parse("127.0.0.1:0"), config);
    let mut adapter = SpineAdapter::connect_tile(&tile, &mut *spine);
    let mut inj = SpineAdapter::connect_tile(&Injector, &mut *spine);
    inj.consume(|_: EngineResp, _| {});

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut crank = |tile: &mut ApplicationBoundaryTile, el: &mut FakeEl, msg: &str| {
        assert!(Instant::now() < deadline, "timeout: {msg}");
        tile.loop_body(&mut adapter);
        el.pump();
        std::thread::sleep(Duration::from_millis(1));
    };

    // Answering the startup trio leaves the pooled connections connected and
    // free, so the requests below wait on nothing but the interest change.
    while el.requests.len() < 3 {
        crank(&mut tile, &mut el, "startup healthcheck trio");
    }
    for i in 0..3 {
        el.respond(i, "false");
    }
    while tile.beacon.node_status().el != ELSyncStatus::Synced {
        crank(&mut tile, &mut el, "startup healthcheck answered");
    }
    for _ in 0..20 {
        crank(&mut tile, &mut el, "pooled connections idle again");
    }

    let fcu_count = |el: &FakeEl| {
        el.requests.iter().filter(|r| r.method == "engine_forkchoiceUpdatedV3").count()
    };
    let mut produce_to_wire = Vec::new();
    for byte in [51u8, 52, 53, 54, 55] {
        let already_sent = fcu_count(&el);
        inj.produce(fcu_req(byte));

        let mut iterations = 0;
        while fcu_count(&el) == already_sent {
            crank(&mut tile, &mut el, "fcu on the wire");
            iterations += 1;
        }
        produce_to_wire.push(iterations);

        let on_wire = el
            .requests
            .iter()
            .position(|r| r.body.contains(&head_block_hash_json(byte)))
            .expect("fcu on the wire");
        el.respond(on_wire, FCU_VALID_RESULT);
        let mut completed = Vec::new();
        while completed.is_empty() {
            crank(&mut tile, &mut el, "fcu completion frees its connection");
            drain_fcu_completions(&mut inj, &mut completed);
        }
    }
    assert_eq!(produce_to_wire, [1; 5], "iterations from produce to wire, per request");
}

#[test]
fn peer_table_follows_connections_and_disconnects() {
    let base = ShmemDir::new().unwrap();
    let mut spine = Box::new(SilverSpine::new_with_base_dir(base.path(), None));
    let mut tile = boundary_tile(&Bind::parse("127.0.0.1:0"), no_el());
    let mut adapter = SpineAdapter::connect_tile(&tile, &mut *spine);
    let mut inj = SpineAdapter::connect_tile(&Injector, &mut *spine);
    tile.loop_body(&mut adapter);

    let peer_id = |secret: u8| Keypair::from_secret(&[secret; 32]).unwrap().peer_id();
    let outbound_conn = PeerConnectionId::new(4, 2);
    for (p2p_peer_id, seed, local_dial) in
        [(PeerConnectionId::new(3, 1), 3, false), (outbound_conn, 4, true)]
    {
        inj.produce(PeerEvent::P2pNewConnection {
            p2p_peer_id,
            peer_id_full: peer_id(seed),
            ip: IpBytes::V4([10, 0, 0, seed]),
            port: 9000,
            local_dial,
        });
    }
    tile.loop_body(&mut adapter);

    let [Bind::Tcp(addr)] = tile.beacon.local_addrs()[..] else { panic!("expected one tcp bind") };
    let peers = |tile: &mut ApplicationBoundaryTile,
                 adapter: &mut SpineAdapter<SilverSpine>,
                 query: &str|
     -> Value {
        let path = format!("/eth/v1/node/peers{query}");
        let client = std::thread::spawn(move || {
            let stream = TcpStream::connect(addr).unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            http_get(stream, &path)
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        while !client.is_finished() {
            assert!(Instant::now() < deadline, "timeout: peers answered");
            tile.loop_body(adapter);
            std::thread::sleep(Duration::from_millis(1));
        }
        let response = client.join().unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "unexpected response: {response}");
        serde_json::from_str(&response[response.find("\r\n\r\n").unwrap() + 4..]).unwrap()
    };

    assert_eq!(peers(&mut tile, &mut adapter, "")["meta"]["count"], 2);
    let outbound = peers(&mut tile, &mut adapter, "?direction=outbound");
    assert_eq!(outbound["meta"]["count"], 1);
    assert!(
        outbound["data"][0]["last_seen_p2p_address"]
            .as_str()
            .unwrap()
            .starts_with("/ip4/10.0.0.4/udp/9000/quic-v1/p2p/")
    );

    inj.produce(PeerEvent::P2pDisconnect {
        p2p_peer: PeerConnectionId::new(4, 1),
        peer_id: peer_id(4),
    });
    tile.loop_body(&mut adapter);
    assert_eq!(peers(&mut tile, &mut adapter, "?direction=outbound")["meta"]["count"], 1);

    inj.produce(PeerEvent::P2pDisconnect { p2p_peer: outbound_conn, peer_id: peer_id(4) });
    tile.loop_body(&mut adapter);
    assert_eq!(peers(&mut tile, &mut adapter, "")["meta"]["count"], 1);
}

/// A broadcast consumer's cursor jumps to the producer's write head on its
/// first read, so anything published before the tile's first `loop_body` is
/// gone — which is why the tile reads these queues unconditionally from that
/// first iteration on.
#[test]
fn node_status_tracks_the_spine_once_the_cursor_snaps() {
    let base = ShmemDir::new().unwrap();
    let mut spine = Box::new(SilverSpine::new_with_base_dir(base.path(), None));
    let mut tile = boundary_tile(&Bind::parse("127.0.0.1:0"), no_el());
    let mut adapter = SpineAdapter::connect_tile(&tile, &mut *spine);
    let mut inj = SpineAdapter::connect_tile(&Injector, &mut *spine);

    inj.produce(status_event(1, 1, true));
    tile.loop_body(&mut adapter);
    assert_eq!(
        tile.beacon.node_status().head,
        HeadStatus { slot: 0, optimistic: false },
        "a status published before the first consume is skipped, not delivered"
    );

    inj.produce(status_event(7, 9, true));
    inj.produce(SyncUpdate::SyncingHead { head_root: [3u8; 32], head_slot: 9 });
    tile.loop_body(&mut adapter);

    let status = *tile.beacon.node_status();
    assert_eq!(status.head, HeadStatus { slot: 7, optimistic: true });
    assert_eq!(status.finalized_epoch, 3);
    assert_eq!(status.target, Some(SyncUpdate::SyncingHead { head_root: [3u8; 32], head_slot: 9 }));

    inj.produce(status_event(9, 9, false));
    inj.produce(SyncUpdate::Following);
    tile.loop_body(&mut adapter);
    let status = *tile.beacon.node_status();
    assert_eq!(
        status.head,
        HeadStatus { slot: 9, optimistic: false },
        "each status replaces the last, execution status included"
    );
    assert_eq!(
        status.target,
        Some(SyncUpdate::Following),
        "reaching the target clears the syncing flag"
    );
}

/// The engine's spine intake is gated on free pool connections; node status
/// must not be. A queue left unread for a few iterations does not stall — it
/// loses its whole backlog.
#[test]
fn node_status_updates_while_the_engine_pool_is_at_cap() {
    let base = ShmemDir::new().unwrap();
    let mut spine = Box::new(SilverSpine::new_with_base_dir(base.path(), None));
    let (mut el, endpoint) = FakeEl::tcp();
    let jwt_path = write_jwt(base.path());

    let config = EngineConfig {
        execution_endpoint: endpoint,
        jwt_secret: jwt_path.to_str().unwrap().to_string(),
        max_connections: 3,
        ..EngineConfig::default()
    };
    let mut tile = boundary_tile(&Bind::parse("127.0.0.1:0"), config);
    let mut adapter = SpineAdapter::connect_tile(&tile, &mut *spine);
    let mut inj = SpineAdapter::connect_tile(&Injector, &mut *spine);
    inj.consume(|_: EngineResp, _| {});

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut crank = |tile: &mut ApplicationBoundaryTile, el: &mut FakeEl, msg: &str| {
        assert!(Instant::now() < deadline, "timeout: {msg}");
        tile.loop_body(&mut adapter);
        el.pump();
        std::thread::sleep(Duration::from_millis(1));
    };

    while el.requests.len() < 3 {
        crank(&mut tile, &mut el, "startup healthcheck trio");
    }
    // `eth_syncing: false` is the EL reporting itself synced; the trio also
    // frees all three pooled connections.
    for i in 0..3 {
        el.respond(i, "false");
    }
    while tile.beacon.node_status().el != ELSyncStatus::Synced {
        crank(&mut tile, &mut el, "EL sync status reaches the api");
    }

    for byte in [11u8, 12, 13, 14] {
        inj.produce(fcu_req(byte));
    }
    let fcu_count = |el: &FakeEl| {
        el.requests.iter().filter(|r| r.method == "engine_forkchoiceUpdatedV3").count()
    };
    while fcu_count(&el) < 3 {
        crank(&mut tile, &mut el, "pool saturated with unanswered FCUs");
    }

    inj.produce(status_event(7, 9, false));
    inj.produce(SyncUpdate::Following);
    while tile.beacon.node_status().head.slot != 7 {
        crank(&mut tile, &mut el, "status consumed while the pool is at cap");
        assert_eq!(fcu_count(&el), 3, "the 4th request must stay gated on the spine");
    }

    let status = *tile.beacon.node_status();
    assert_eq!(status.head, HeadStatus { slot: 7, optimistic: false });
    assert_eq!(status.target, Some(SyncUpdate::Following));
    assert_eq!(status.el, ELSyncStatus::Synced);
}

/// Both tenants register into one readiness loop, where a token either could
/// allocate would deliver one's socket to the other's dispatch. Every socket
/// here is well past its tenant's first token, and every one of them is live
/// at the same time.
#[test]
fn concurrent_clients_and_engine_calls_keep_their_own_sockets() {
    let base = ShmemDir::new().unwrap();
    let mut spine = Box::new(SilverSpine::new_with_base_dir(base.path(), None));
    let (mut el, endpoint) = FakeEl::tcp();
    let jwt_path = write_jwt(base.path());

    let config = EngineConfig {
        execution_endpoint: endpoint,
        jwt_secret: jwt_path.to_str().unwrap().to_string(),
        max_connections: 4,
        ..EngineConfig::default()
    };
    let mut tile = boundary_tile(&Bind::parse("127.0.0.1:0"), config);
    let mut adapter = SpineAdapter::connect_tile(&tile, &mut *spine);
    let mut inj = SpineAdapter::connect_tile(&Injector, &mut *spine);
    inj.consume(|_: EngineResp, _| {});

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut crank = |tile: &mut ApplicationBoundaryTile, el: &mut FakeEl, msg: &str| {
        assert!(Instant::now() < deadline, "timeout: {msg}");
        tile.loop_body(&mut adapter);
        el.pump();
        std::thread::sleep(Duration::from_millis(1));
    };

    // The startup healthcheck trio takes three pooled connections; answering
    // it leaves all three registered and free for the FCUs below.
    while el.requests.len() < 3 {
        crank(&mut tile, &mut el, "startup healthcheck trio");
    }
    for i in 0..3 {
        el.respond(i, "false");
    }

    let roots = [21u8, 22, 23, 24];
    for byte in roots {
        inj.produce(fcu_req(byte));
    }
    let fcu_count = |el: &FakeEl| {
        el.requests.iter().filter(|r| r.method == "engine_forkchoiceUpdatedV3").count()
    };
    while fcu_count(&el) < roots.len() {
        crank(&mut tile, &mut el, "four engine calls on the wire");
    }

    // Each client hangs up on its own connection while the engine calls are
    // still in flight: a shared token would deliver that hangup to the engine
    // pool, which would fail the call it is waiting on.
    let [Bind::Tcp(addr)] = tile.beacon.local_addrs()[..] else { panic!("expected one tcp bind") };
    let clients = roots.map(|_| identity_client_that_hangs_up(addr));
    while !clients.iter().all(JoinHandle::is_finished) {
        crank(&mut tile, &mut el, "four api clients served while the engine calls wait");
    }
    for client in clients {
        assert_identity_ok(&client.join().unwrap());
    }
    for _ in 0..10 {
        crank(&mut tile, &mut el, "hangups delivered");
    }

    let mut completed = Vec::new();
    drain_fcu_completions(&mut inj, &mut completed);
    assert!(completed.is_empty(), "a client hanging up must not complete an engine call");

    for byte in roots {
        let on_wire = el
            .requests
            .iter()
            .position(|r| r.body.contains(&head_block_hash_json(byte)))
            .expect("fcu on the wire");
        el.respond(on_wire, FCU_VALID_RESULT);
    }
    while completed.len() < roots.len() {
        crank(&mut tile, &mut el, "every engine completion on the spine");
        drain_fcu_completions(&mut inj, &mut completed);
    }
    completed.sort_by_key(|(root, _)| *root);
    assert_eq!(
        completed,
        roots.map(|byte| ([byte; 32], PayloadValidationStatus::Valid)),
        "each call must carry its own EL answer, not a transport failure"
    );
}

/// In unsafe no-EL mode the engine has no client and registers nothing, so the
/// beacon-api server is the only tenant of the loop and must serve as if it
/// had one to itself.
#[test]
fn serves_concurrent_clients_with_no_engine_registered() {
    let base = ShmemDir::new().unwrap();
    let mut spine = Box::new(SilverSpine::new_with_base_dir(base.path(), None));
    let mut tile = boundary_tile(&Bind::parse("127.0.0.1:0"), no_el());
    let mut adapter = SpineAdapter::connect_tile(&tile, &mut *spine);

    let [Bind::Tcp(addr)] = tile.beacon.local_addrs()[..] else { panic!("expected one tcp bind") };
    let clients = [(); 3].map(|()| identity_client(addr));

    let deadline = Instant::now() + Duration::from_secs(10);
    while !clients.iter().all(JoinHandle::is_finished) {
        assert!(Instant::now() < deadline, "timeout: three clients served with no engine");
        tile.loop_body(&mut adapter);
        std::thread::sleep(Duration::from_millis(1));
    }
    for client in clients {
        assert_identity_ok(&client.join().unwrap());
    }
}

#[test]
fn applied_block_on_the_spine_reaches_an_events_subscriber() {
    let base = ShmemDir::new().unwrap();
    let mut spine = Box::new(SilverSpine::new_with_base_dir(base.path(), None));
    let mut tile = boundary_tile(&Bind::parse("127.0.0.1:0"), no_el());
    let mut adapter = SpineAdapter::connect_tile(&tile, &mut *spine);
    let mut inj = SpineAdapter::connect_tile(&Injector, &mut *spine);
    tile.loop_body(&mut adapter);

    let [Bind::Tcp(addr)] = tile.beacon.local_addrs()[..] else { panic!("expected one tcp bind") };
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut crank = || {
        assert!(Instant::now() < deadline, "timeout: block subscription");
        tile.loop_body(&mut adapter);
        std::thread::sleep(Duration::from_millis(1));
    };
    let client = EventsSubscriber::new(addr, "block", 1, &mut crank);

    inj.produce(block_received(7, 0x07, BlockStage::AlreadyKnown));
    inj.produce(block_received(8, 0x08, BlockStage::AwaitParent));
    inj.produce(block_received(9, 0x09, BlockStage::AwaitData));
    inj.produce(block_received(10, 0xab, BlockStage::Applied));
    let event = client.next(&mut crank);
    event.assert_block("block", 10, 0xab);
    assert_eq!(event.data["execution_optimistic"], true);
    client.client.join().unwrap();
}

#[test]
fn subscriptions_select_their_topics_and_preserve_repeated_requests() {
    let base = ShmemDir::new().unwrap();
    let mut spine = Box::new(SilverSpine::new_with_base_dir(base.path(), None));
    let (mut tile, mut gossip, mut rpc, _delivery) =
        boundary_tile_with_objects(&Bind::parse("127.0.0.1:0"), no_el());
    let mut columns = silver_common::test_util::column_forwarder(&[&gossip, &rpc]);
    let mut adapter = SpineAdapter::connect_tile(&tile, &mut *spine);
    let mut inj = SpineAdapter::connect_tile(&Injector, &mut *spine);
    tile.loop_body(&mut adapter);

    let [Bind::Tcp(addr)] = tile.beacon.local_addrs()[..] else { panic!("expected one tcp bind") };
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut crank = || {
        assert!(Instant::now() < deadline, "timeout: subscription routing");
        tile.loop_body(&mut adapter);
        std::thread::sleep(Duration::from_millis(1));
    };
    let block = EventsSubscriber::new(addr, "block", 2, &mut crank);
    let block_gossip = EventsSubscriber::new(addr, "block_gossip", 3, &mut crank);
    let column = EventsSubscriber::new(addr, "data_column_sidecar", 5, &mut crank);
    let mixed =
        EventsSubscriber::new(addr, "block,block_gossip,data_column_sidecar", 10, &mut crank);

    // Topic selection must exclude this request even though its bytes resemble a
    // block.
    let unrelated = write_object(&mut gossip, &block_bytes(9, 0xaf));
    inj.produce(send_gossip(GossipTopic::BeaconAttestation(0), 0xaf, unrelated));
    inj.produce(PeerEvent::EarliestSlot(99));

    let (relay, relayed) = gossip_column(&mut columns, &mut gossip, 10, 0xac, 3);
    let (published, publication) = rpc_column(&mut columns, &mut rpc, 11, 0xad, 5);
    let (block_relayed, relayed_block) = block_relay(&mut gossip, 12, 0xae);
    inj.produce(relay);
    inj.produce(relay);
    inj.produce(published);
    inj.produce(block_relayed);
    inj.produce(block_relayed);
    inj.produce(block_received(13, 0xab, BlockStage::Applied));

    // Observe every topic before sending sentinels, so leaks remain inside the
    // events read.
    mixed.assert_topic_sequences(
        &[
            SseEvent::block(13, 0xab),
            relayed_block.clone(),
            relayed_block.clone(),
            relayed.clone(),
            relayed.clone(),
            publication.clone(),
        ],
        &mut crank,
    );
    inj.produce(relay);
    let (sentinel, sentinel_publication) = rpc_column(&mut columns, &mut rpc, 14, 0xaf, 7);
    inj.produce(sentinel);
    let (last_block, last_relayed_block) = block_relay(&mut gossip, 15, 0xb0);
    inj.produce(last_block);
    inj.produce(block_received(16, 0xb1, BlockStage::Applied));

    block.assert_topic_sequences(
        &[SseEvent::block(13, 0xab), SseEvent::block(16, 0xb1)],
        &mut crank,
    );
    block_gossip.assert_topic_sequences(
        &[relayed_block.clone(), relayed_block.clone(), last_relayed_block.clone()],
        &mut crank,
    );
    column.assert_topic_sequences(
        &[
            relayed.clone(),
            relayed.clone(),
            publication.clone(),
            relayed.clone(),
            sentinel_publication.clone(),
        ],
        &mut crank,
    );
    mixed.assert_topic_sequences(
        &[SseEvent::block(16, 0xb1), last_relayed_block, relayed, sentinel_publication],
        &mut crank,
    );
    for subscriber in [block, block_gossip, column, mixed] {
        subscriber.client.join().unwrap();
    }
}

#[test]
fn late_subscriber_receives_only_relay_requests_published_after_it() {
    let base = ShmemDir::new().unwrap();
    let mut spine = Box::new(SilverSpine::new_with_base_dir(base.path(), None));
    let (mut tile, mut gossip, mut rpc, _delivery) =
        boundary_tile_with_objects(&Bind::parse("127.0.0.1:0"), no_el());
    let mut columns = silver_common::test_util::column_forwarder(&[&gossip, &rpc]);
    let mut adapter = SpineAdapter::connect_tile(&tile, &mut *spine);
    let mut inj = SpineAdapter::connect_tile(&Injector, &mut *spine);
    tile.loop_body(&mut adapter);

    let [Bind::Tcp(addr)] = tile.beacon.local_addrs()[..] else { panic!("expected one tcp bind") };
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut crank = || {
        assert!(Instant::now() < deadline, "timeout: late subscription");
        tile.loop_body(&mut adapter);
        std::thread::sleep(Duration::from_millis(1));
    };
    let topics = "block_gossip,data_column_sidecar";
    let early = EventsSubscriber::new(addr, topics, 4, &mut crank);
    let (block, relayed_block) = block_relay(&mut gossip, 20, 0x11);
    let (relay, relayed) = gossip_column(&mut columns, &mut gossip, 20, 0x11, 3);
    let (dc_relay, dc_relayed) = gossip_column(&mut columns, &mut gossip, 20, 0x11, 4);
    let (published, publication) = rpc_column(&mut columns, &mut rpc, 21, 0x12, 5);
    inj.produce(block);
    inj.produce(relay);
    inj.produce(dc_relay);
    inj.produce(published);
    early.assert_topic_sequences(&[relayed_block, relayed, dc_relayed, publication], &mut crank);
    early.client.join().unwrap();

    let late = EventsSubscriber::new(addr, topics, 3, &mut crank);
    let (block, relayed_block) = block_relay(&mut gossip, 22, 0x22);
    let (relay, relayed) = gossip_column(&mut columns, &mut gossip, 22, 0x22, 7);
    let (published, publication) = rpc_column(&mut columns, &mut rpc, 23, 0x23, 9);
    inj.produce(block);
    inj.produce(relay);
    inj.produce(published);
    late.assert_topic_sequences(&[relayed_block, relayed, publication], &mut crank);
    late.client.join().unwrap();
}

#[test]
fn idle_boundary_follows_the_object_rings_producer_floors() {
    let base = ShmemDir::new().unwrap();
    let mut spine = Box::new(SilverSpine::new_with_base_dir(base.path(), None));
    let (mut tile, mut gossip, mut rpc, _delivery) =
        boundary_tile_with_objects(&Bind::parse("127.0.0.1:0"), no_el());
    let mut adapter = SpineAdapter::connect_tile(&tile, &mut *spine);
    tile.loop_body(&mut adapter);

    let chunk = [0u8; 1 << 10];
    let fill = |producer: &mut TProducer| {
        let mut written = 0;
        while let Some(mut reservation) = producer.reserve(chunk.len(), false) {
            reservation.write_all(&chunk).unwrap();
            reservation.flush().unwrap();
            written += 1;
            assert!(written < 1_000, "the ring never filled");
        }
        // The producing tile publishes at its loop end.
        producer.loop_start();
    };
    fill(&mut gossip);
    fill(&mut rpc);

    // An idle reader follows the published producer floor over two passes:
    // the first takes the snapshot, the second applies it.
    tile.loop_body(&mut adapter);
    tile.loop_body(&mut adapter);
    assert!(gossip.reserve(chunk.len(), false).is_some(), "the gossip ring is held by the tile");
    assert!(rpc.reserve(chunk.len(), false).is_some(), "the RPC ring is held by the tile");
}

#[test]
fn gossip_events_are_served_while_the_engine_pool_is_saturated() {
    let base = ShmemDir::new().unwrap();
    let mut spine = Box::new(SilverSpine::new_with_base_dir(base.path(), None));
    let (mut el, endpoint) = FakeEl::tcp();
    let jwt_path = write_jwt(base.path());
    let capacity = 8;
    let config = EngineConfig {
        execution_endpoint: endpoint,
        jwt_secret: jwt_path.to_str().unwrap().to_string(),
        max_connections: capacity,
        ..EngineConfig::default()
    };
    let (mut tile, mut gossip, mut rpc, _delivery) =
        boundary_tile_with_objects(&Bind::parse("127.0.0.1:0"), config);
    let mut columns = silver_common::test_util::column_forwarder(&[&gossip, &rpc]);
    let mut adapter = SpineAdapter::connect_tile(&tile, &mut *spine);
    let mut inj = SpineAdapter::connect_tile(&Injector, &mut *spine);
    tile.loop_body(&mut adapter);
    for byte in 0..capacity {
        inj.produce(fcu_req(byte as u8));
    }

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut handled = 0;
    let mut pending = 0;
    let mut crank = |tile: &mut ApplicationBoundaryTile, el: &mut FakeEl| {
        assert!(Instant::now() < deadline, "timeout: saturated engine pool");
        tile.loop_body(&mut adapter);
        el.pump();
        for i in handled..el.requests.len() {
            let method = el.requests[i].method.as_str();
            if method.starts_with("engine_forkchoiceUpdated") {
                pending += 1;
            } else {
                el.respond(i, if method == "eth_syncing" { "false" } else { "[]" });
            }
        }
        handled = el.requests.len();
        std::thread::sleep(Duration::from_millis(1));
        pending
    };
    while crank(&mut tile, &mut el) < capacity {}
    inj.produce(fcu_req(0xff));

    let [Bind::Tcp(addr)] = tile.beacon.local_addrs()[..] else { panic!("expected one tcp bind") };
    let mut pump = || {
        crank(&mut tile, &mut el);
    };
    let client = EventsSubscriber::new(addr, "block_gossip,data_column_sidecar", 3, &mut pump);
    let (block, relayed_block) = block_relay(&mut gossip, 30, 0x33);
    let (relay, relayed) = gossip_column(&mut columns, &mut gossip, 31, 0x34, 7);
    let (published, publication) = rpc_column(&mut columns, &mut rpc, 32, 0x35, 9);
    inj.produce(block);
    inj.produce(relay);
    inj.produce(published);
    client.assert_topic_sequences(&[relayed_block, relayed, publication], &mut pump);
    client.client.join().unwrap();
    assert_eq!(pending, capacity, "the additional FCU stays queued while SSE is served");
}

#[test]
fn head_subscribers_receive_changes_for_their_topics() {
    let base = ShmemDir::new().unwrap();
    let mut spine = Box::new(SilverSpine::new_with_base_dir(base.path(), None));
    let mut spec = SpecConfig::mainnet();
    spec.gloas_fork_epoch = spec.fulu_fork_epoch + 2;
    let (mut tile, _gossip, _rpc, _delivery) =
        boundary_tile_with_spec(&Bind::parse("127.0.0.1:0"), no_el(), &spec);
    tile.open_tcaches().unwrap();
    let mut adapter = SpineAdapter::connect_tile(&tile, &mut *spine);
    let mut inj = SpineAdapter::connect_tile(&Injector, &mut *spine);
    tile.loop_body(&mut adapter);

    let [Bind::Tcp(addr)] = tile.beacon.local_addrs()[..] else { panic!("expected one tcp bind") };
    let gloas = spec.gloas_fork_epoch * SLOTS_PER_EPOCH;
    let slot = gloas + 8;
    let sentinel_slot = slot + 1;
    let (legacy, legacy_subscribed) = head_events_subscriber(addr, "head", sentinel_slot);
    let (v2, v2_subscribed) = head_events_subscriber(addr, "head_v2", sentinel_slot);

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut crank = |tile: &mut ApplicationBoundaryTile, msg: &str| {
        assert!(Instant::now() < deadline, "timeout: {msg}");
        tile.loop_body(&mut adapter);
        std::thread::sleep(Duration::from_millis(1));
    };
    for subscribed in [legacy_subscribed, v2_subscribed] {
        while subscribed.try_recv().is_err() {
            crank(&mut tile, "both stream heads reach their subscribers");
        }
    }
    inj.produce(SyncUpdate::Following);
    crank(&mut tile, "the node is following");

    for status in [
        head_status(slot, 0xab, true, PayloadResolution::Empty, HeadChange::Head),
        head_status(slot, 0xab, true, PayloadResolution::Empty, HeadChange::None),
        head_status(slot, 0xab, true, PayloadResolution::Full, HeadChange::Payload),
        head_status(slot, 0xab, false, PayloadResolution::Full, HeadChange::Head),
    ] {
        inj.produce(status);
    }
    crank(&mut tile, "head observations update node status");
    assert_eq!(tile.beacon.node_status().head, HeadStatus { slot, optimistic: false });

    // A later head delimits all preceding frames, including unwanted repeats.
    inj.produce(head_status(sentinel_slot, 0xcd, false, PayloadResolution::Full, HeadChange::Head));
    while !legacy.is_finished() || !v2.is_finished() {
        crank(&mut tile, "every frame reaches its subscriber");
    }
    let legacy = legacy.join().unwrap();
    let v2 = v2.join().unwrap();
    assert_eq!(legacy.len(), 1);
    assert_eq!(v2.len(), 3);
    let roots = head_roots();
    for (events, is_v2) in [(&legacy, false), (&v2, true)] {
        for (index, body) in events.iter().enumerate() {
            let data = if is_v2 {
                assert_eq!(body["version"], "gloas");
                assert_eq!(
                    body["data"]["payload_status"],
                    if index == 0 { "empty" } else { "full" }
                );
                &body["data"]
            } else {
                body
            };
            assert_eq!(data["slot"], slot.to_string());
            assert_eq!(data["block"], format!("0x{}", hex::encode([0xab; 32])));
            assert_eq!(data["state"], format!("0x{}", hex::encode(roots.state_root)));
            assert_eq!(data["epoch_transition"], false);
            assert_eq!(data["execution_optimistic"], index + 1 < events.len());
            let (previous, current) = if is_v2 {
                ("current_epoch_dependent_root", "next_epoch_dependent_root")
            } else {
                ("previous_duty_dependent_root", "current_duty_dependent_root")
            };
            assert_eq!(
                data[previous],
                format!("0x{}", hex::encode(roots.previous_duty_dependent_root))
            );
            assert_eq!(
                data[current],
                format!("0x{}", hex::encode(roots.current_duty_dependent_root))
            );
        }
    }
}

/// Head events describe changes observed while following. Observations in
/// any other mode update node status silently.
#[test]
fn head_events_describe_changes_observed_while_following() {
    let base = ShmemDir::new().unwrap();
    let mut spine = Box::new(SilverSpine::new_with_base_dir(base.path(), None));
    let mut tile = boundary_tile(&Bind::parse("127.0.0.1:0"), no_el());
    let mut adapter = SpineAdapter::connect_tile(&tile, &mut *spine);
    let mut inj = SpineAdapter::connect_tile(&Injector, &mut *spine);
    tile.loop_body(&mut adapter);

    let [Bind::Tcp(addr)] = tile.beacon.local_addrs()[..] else { panic!("expected one tcp bind") };
    let sentinel_slot = 40;
    let (client, on_subscribed) = head_events_subscriber(addr, "head_v2", sentinel_slot);

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut crank = |tile: &mut ApplicationBoundaryTile, msg: &str| {
        assert!(Instant::now() < deadline, "timeout: {msg}");
        tile.loop_body(&mut adapter);
        std::thread::sleep(Duration::from_millis(1));
    };
    while on_subscribed.try_recv().is_err() {
        crank(&mut tile, "stream head reaches the subscriber");
    }

    // Restoration and catch-up: Control has not concluded, so heads move silently.
    inj.produce(head_status(33, 0xaa, true, PayloadResolution::Full, HeadChange::Head));
    inj.produce(head_status(34, 0xab, true, PayloadResolution::Full, HeadChange::Head));
    crank(&mut tile, "observations outside following update node status");
    assert_eq!(tile.beacon.node_status().head, HeadStatus { slot: 34, optimistic: true });

    // Following: the latest observation is already the baseline, so the next
    // change is reported at once.
    inj.produce(SyncUpdate::Following);
    crank(&mut tile, "the mode change is consumed");
    inj.produce(head_status(35, 0xac, true, PayloadResolution::Full, HeadChange::Head));
    inj.produce(head_status(35, 0xac, false, PayloadResolution::Full, HeadChange::Head));
    crank(&mut tile, "changes while following are reported");

    // Falling behind silences the stream while the head keeps moving.
    inj.produce(SyncUpdate::SyncingHead { head_root: [0xff; 32], head_slot: 100 });
    crank(&mut tile, "the mode change is consumed");
    inj.produce(head_status(36, 0xad, true, PayloadResolution::Full, HeadChange::Head));
    crank(&mut tile, "changes while syncing are silent");

    // Following again: a repeat of the head reached while syncing is no change.
    inj.produce(SyncUpdate::Following);
    crank(&mut tile, "the mode change is consumed");
    inj.produce(head_status(36, 0xad, true, PayloadResolution::Full, HeadChange::None));
    inj.produce(head_status(37, 0xae, true, PayloadResolution::Full, HeadChange::Head));
    inj.produce(head_status(sentinel_slot, 0xcd, true, PayloadResolution::Full, HeadChange::Head));
    while !client.is_finished() {
        crank(&mut tile, "every frame reaches the subscriber");
    }

    let events = client.join().unwrap();
    assert_eq!(events.len(), 3);
    for (event, (slot, optimistic)) in events.iter().zip([(35, true), (35, false), (37, true)]) {
        assert_eq!(event["data"]["slot"], slot.to_string());
        assert_eq!(event["data"]["execution_optimistic"], optimistic);
    }
}

/// The request leaves on `beacon_api_requests` in the pass that parks the
/// connection, and the answer on `beacon_api_responses` frees it.
#[test]
fn block_by_root_round_trips_over_the_storage_queues() {
    let base = ShmemDir::new().unwrap();
    let mut spine = Box::new(SilverSpine::new_with_base_dir(base.path(), None));
    let (mut tile, _gossip, _rpc, mut served) =
        boundary_tile_with_objects(&Bind::parse("127.0.0.1:0"), no_el());
    let mut adapter = SpineAdapter::connect_tile(&tile, &mut *spine);
    let mut inj = SpineAdapter::connect_tile(&Injector, &mut *spine);
    tile.loop_body(&mut adapter);
    inj.consume(|_: BeaconApiRequest, _| {});
    inj.produce(SyncUpdate::Following);
    tile.loop_body(&mut adapter);

    let [Bind::Tcp(addr)] = tile.beacon.local_addrs()[..] else { panic!("expected one tcp bind") };
    let client = std::thread::spawn(move || {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        write!(
            stream,
            "GET /eth/v2/beacon/blocks/0x{} HTTP/1.1\r\nHost: localhost\r\n\
             Accept: application/octet-stream\r\nConnection: close\r\n\r\n",
            "ab".repeat(32)
        )
        .unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).unwrap();
        response
    });

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut request = None;
    while request.is_none() {
        assert!(Instant::now() < deadline, "timeout: block request on the spine");
        tile.loop_body(&mut adapter);
        inj.consume(|r: BeaconApiRequest, _| request = Some(r));
        std::thread::sleep(Duration::from_millis(1));
    }
    let Some(BeaconApiRequest::Block { request_id, lookup, with_bytes: true }) = request else {
        panic!("expected a block request, got {request:?}");
    };
    assert_eq!(lookup, BlockLookup::Root([0xab; 32]));
    assert!(!client.is_finished(), "the connection waits on storage");

    let block = block_bytes(10, 0xab);
    let ssz = write_object(&mut served, &block);
    inj.produce(BeaconApiResponse::Block {
        request_id,
        block: Some(ServedBlock {
            slot: 10,
            root: [0xab; 32],
            finalized: true,
            canonical: true,
            ssz: Some(ssz),
        }),
    });
    while !client.is_finished() {
        assert!(Instant::now() < deadline, "timeout: block response");
        tile.loop_body(&mut adapter);
        std::thread::sleep(Duration::from_millis(1));
    }
    let response = client.join().unwrap();
    let head = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
                 Eth-Consensus-Version: phase0\r\n";
    assert!(response.starts_with(head), "{}", String::from_utf8_lossy(&response));
    assert!(response.ends_with(&block), "the body is the served bytes verbatim");
}

use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use flux::{spine::SpineAdapter, tile::Tile, timing::Nanos};
use serde::Deserialize;
use silver_beacon_state::{
    ssz_hash::{hash_tree_root_body_fulu, hash_tree_root_state},
    tile::{BeaconStateTile, ValidatorCustody},
};
use silver_beacon_state_data::{
    B256, BeaconBlockHeader, BeaconState, CheckpointState, SpecConfig, hash_tree_root_block_header,
};
use silver_common::{
    BeaconStateEvent, BlockStage, DataColumnsEvent, DataKind, EngineFcuReq, EngineNewPayloadResp,
    EngineReq, EngineResp, GossipTopic, MessageId, NewGossipMsg, NodeId, Origin, P2pStreamId,
    PayloadValidationStatus, PeerConnectionId, PeerEvent, RequestId, RpcInbound,
    RpcResponseInbound, SilverSpine, StreamProtocol, SyncNeed, SyncUpdate, TCache, TCacheId,
    TCacheProducer, TCacheTable, TProducer, block_root,
    body_offsets::BodyFork,
    hex32,
    ssz_view::{
        BeaconBlockBodyGloasView, ExecutionPayloadBidView, STATUS_V2_SIZE, SignedBeaconBlockView,
        SignedExecutionPayloadBidView,
    },
    test_util::ShmemDir,
    ticker::SlotTicker,
    typed,
};
use silver_config::{EngineConfig, SyncingConfig};

fn null_stream_id() -> P2pStreamId {
    P2pStreamId::new(PeerConnectionId::new(0, 0), 0, StreamProtocol::Unset, false)
}

const RPC_RING_BYTES: usize = 1 << 24;

#[derive(Debug, Deserialize)]
pub struct Setup {
    /// Startup checkpoint state path (required; use `null` for no
    /// checkpoint — scenario 2 shape).
    /// - relative: resolved against `consensus-spec-tests/`
    /// - absolute (leading `/`): taken as-is
    pub startup_checkpoint: Option<String>,
    /// Slots the wall clock sits ahead of the checkpoint state. When no
    /// checkpoint is present, this is absolute (checkpoint slot is taken
    /// as 0). The harness forces `wall_slot >= checkpoint_slot + 3` so
    /// bootstrap picks Syncing rather than Following.
    pub slots_missing: u64,
    /// Activates Gloas from genesis alongside Fulu.
    #[serde(default)]
    pub gloas: bool,
    pub steps: Vec<Step>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Step {
    /// Advance the tile one `loop_body` call, then drain outbound.
    Step,
    /// Inject an inbound gossip block.
    GossipBlock { from: String },
    /// Inject an RPC BlocksByRange response chunk.
    BlocksRangeResp { from: String },
    /// Inject `blocks_0..blocks_{blocks_count}` of an EF case as RPC
    /// BlocksByRange chunks, stepping after each.
    EfBlocks { case: String },
    /// Inject an RPC ExecutionPayloadEnvelopesByRoot response chunk.
    EnvelopeResp { from: String },
    /// Inject the EL's newPayload verdict for `block_root`. An INVALID
    /// without `latest_valid_hash` rejects the body before execution.
    EngineVerdict {
        block_root: String,
        status: String,
        #[serde(default)]
        latest_valid_hash: Option<String>,
    },
    /// Inject a `DataColumnsAvailable` for the block at `from`.
    DataColumnsAvailable { from: String },
    /// Turn the RPC ring over, so a block held only by its ring handle is gone.
    LapRpcRing,
    /// Inject an inbound Status from a peer.
    Status { head_slot: u64, finalized_epoch: u64, finalized_root: String },
    /// Inject a `SyncUpdate` from peer-manager. `target` is one of:
    /// `syncing_finalized`, `syncing_head`, `following`. Syncing variants
    /// take `target_slot` (mapped to the appropriate enum payload).
    SyncTarget { target: String, target_slot: Option<u64> },
    /// Assertions against observable state and accumulated outbound.
    Check(Checks),
    /// Assert the tile's current head state has `hash_tree_root` equal to the
    /// EF post-state at `from`. Path resolves like `GossipBlock { from }`:
    /// relative is rooted at `consensus-spec-tests/`.
    StateRootMatches { from: String },
}

#[derive(Debug, Default, Deserialize)]
pub struct Checks {
    #[serde(default)]
    pub outbound_has: Vec<String>,
    #[serde(default)]
    pub outbound_lacks: Vec<String>,
    /// The last FCU's finalized hash is the finalized block's bid
    /// `parent_block_hash`, and that block is not the anchor.
    #[serde(default)]
    pub fcu_finalized_is_bid_parent: bool,
}

struct Injector;

impl Tile<SilverSpine> for Injector {
    fn loop_body(&mut self, _: &mut SpineAdapter<SilverSpine>) {}
}

pub struct Harness {
    tile: BeaconStateTile,
    tile_adapter: SpineAdapter<SilverSpine>,
    inj_adapter: SpineAdapter<SilverSpine>,
    gossip_in_producer: TProducer,
    relay_producer: TProducer,
    rpc_in_producer: TProducer,
    // Kept alive to back the tile's replay consumer; unused by these tests.
    _replay_in_producer: TProducer,
    outbound_log: Vec<OutboundKind>,
    last_fcu: Option<EngineFcuReq>,
    bid_parent_hashes: HashMap<B256, B256>,
    gloas: bool,
    _spine: Box<SilverSpine>,
    _base_dir: ShmemDir,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundKind {
    Status,
    PersistBlock,
    EnvelopeAvailable,
    BlockRejected,
    SendGossip,
    ReplayComplete,
    BlockReceived,
    BlockStaged,
    BlockApplied,
    RequestBlock,
    RequestEnvelope,
    Reorg,
    SyncGap,
    AttestersShuffling,
    LocalGossipVerdict,
    ProposedPayload,
    PoolChange,
    PayloadAttributes,
    CustodyChange,
    PublishSlashing,
    NewPayload,
    NewPayloadEnvelope,
    Fcu,
    RpcMisbehaviour,
}

impl OutboundKind {
    fn from_str(s: &str) -> Option<Self> {
        Some(match s {
            "status" => Self::Status,
            "persist_block" => Self::PersistBlock,
            "envelope_available" => Self::EnvelopeAvailable,
            "block_rejected" => Self::BlockRejected,
            "send_gossip" => Self::SendGossip,
            "replay_complete" => Self::ReplayComplete,
            "block_received" => Self::BlockReceived,
            "block_staged" => Self::BlockStaged,
            "block_applied" => Self::BlockApplied,
            "request_block" => Self::RequestBlock,
            "request_envelope" => Self::RequestEnvelope,
            "reorg" => Self::Reorg,
            "sync_gap" => Self::SyncGap,
            "attesters_shuffling" => Self::AttestersShuffling,
            "local_gossip_verdict" => Self::LocalGossipVerdict,
            "proposed_payload" => Self::ProposedPayload,
            "pool_change" => Self::PoolChange,
            "payload_attributes" => Self::PayloadAttributes,
            "publish_slashing" => Self::PublishSlashing,
            "new_payload" => Self::NewPayload,
            "new_payload_envelope" => Self::NewPayloadEnvelope,
            "fcu" => Self::Fcu,
            "rpc_misbehaviour" => Self::RpcMisbehaviour,
            _ => return None,
        })
    }

    fn classify(ev: &BeaconStateEvent) -> Self {
        match ev {
            BeaconStateEvent::Status { .. } => Self::Status,
            BeaconStateEvent::PersistBlock { .. } => Self::PersistBlock,
            BeaconStateEvent::EnvelopeAvailable { .. } => Self::EnvelopeAvailable,
            BeaconStateEvent::BlockRejected { .. } => Self::BlockRejected,
            BeaconStateEvent::ReplayComplete => Self::ReplayComplete,
            BeaconStateEvent::BlockReceived { .. } => Self::BlockReceived,
            BeaconStateEvent::Reorg { .. } => Self::Reorg,
            BeaconStateEvent::SyncGap { .. } => Self::SyncGap,
            BeaconStateEvent::AttestersShuffling { .. } => Self::AttestersShuffling,
            BeaconStateEvent::LocalGossipVerdict { .. } => Self::LocalGossipVerdict,
            BeaconStateEvent::ProposedPayload(_) => Self::ProposedPayload,
            BeaconStateEvent::PoolChange(_) => Self::PoolChange,
            BeaconStateEvent::PayloadAttributes(_) => Self::PayloadAttributes,
            BeaconStateEvent::CustodyChange { .. } => Self::CustodyChange,
            BeaconStateEvent::PublishSlashing { .. } => Self::PublishSlashing,
        }
    }

    /// The stage a `BlockReceived` carries, logged beside `BlockReceived`.
    fn classify_stage(ev: &BeaconStateEvent) -> Option<Self> {
        match ev {
            BeaconStateEvent::BlockReceived { stage: BlockStage::AwaitData, .. } => {
                Some(Self::BlockStaged)
            }
            BeaconStateEvent::BlockReceived { stage: BlockStage::Applied, .. } => {
                Some(Self::BlockApplied)
            }
            _ => None,
        }
    }

    fn classify_engine(req: &EngineReq) -> Option<Self> {
        match req {
            EngineReq::NewPayload(_) => Some(Self::NewPayload),
            EngineReq::NewPayloadEnvelope(_) => Some(Self::NewPayloadEnvelope),
            EngineReq::Fcu(_) => Some(Self::Fcu),
            EngineReq::PreparePayload(_) | EngineReq::GetPayload(_) | EngineReq::GetBlobs(_) => {
                None
            }
        }
    }

    fn classify_need(need: &SyncNeed) -> Option<Self> {
        match need {
            SyncNeed::Lookup { kind: DataKind::Block, .. } |
            SyncNeed::Dependency { kind: DataKind::Block, slot: Some(_), .. } |
            SyncNeed::Missing { kind: DataKind::Block, .. } => Some(Self::RequestBlock),
            SyncNeed::Lookup { kind: DataKind::Envelope, .. } |
            SyncNeed::Dependency { kind: DataKind::Envelope, slot: Some(_), .. } |
            SyncNeed::Missing { kind: DataKind::Envelope, .. } => Some(Self::RequestEnvelope),
            SyncNeed::Lookup { .. } |
            SyncNeed::Dependency { .. } |
            SyncNeed::Missing { .. } |
            SyncNeed::LostColumn { .. } |
            SyncNeed::Arrived { .. } |
            SyncNeed::Waiting { .. } |
            SyncNeed::Persisted { .. } |
            SyncNeed::BackfillPrefill(_) => None,
        }
    }
}

/// EF fixtures are generated with the fork under test active from genesis,
/// so the config must activate it there too: a block's signature is verified
/// against the fork version the config says is active at the block's epoch,
/// and these fixtures sit in the first epochs.
fn fulu_from_genesis() -> SpecConfig {
    SpecConfig { fulu_fork_epoch: 0, ..SpecConfig::reference() }
}

fn gloas_from_genesis() -> SpecConfig {
    SpecConfig { gloas_fork_epoch: 0, ..fulu_from_genesis() }
}

impl Harness {
    pub fn new(wall_slot: u64, checkpoint_ssz: &[u8], gloas: bool) -> Self {
        let spec = if gloas { gloas_from_genesis() } else { fulu_from_genesis() };
        let mut h = Self::build(wall_slot, &spec, |ticker, tcaches| {
            BeaconStateTile::new(
                ticker,
                Arc::new(spec.clone()),
                &SyncingConfig::default(),
                tcaches,
                TCache::producer(TCacheId::BeaconStateHandoff, 1 << 20),
                true,
                CheckpointState::trusted(checkpoint_ssz, &spec, &[]),
                None,
                EngineConfig::default().get_payload_timeout(),
                ValidatorCustody::new(NodeId::new(&[0; 32]), 8),
                0,
            )
        });
        h.gloas = gloas;
        h
    }

    fn build<F>(wall_slot: u64, spec: &SpecConfig, build_tile: F) -> Self
    where
        F: FnOnce(SlotTicker, TCacheTable) -> BeaconStateTile,
    {
        let base = ShmemDir::new().expect("create temp base");
        let mut spine = Box::new(SilverSpine::new_with_base_dir(base.path(), None));

        // Ticker: genesis positioned so `current_slot()` == wall_slot at
        // construction.
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let genesis = now.saturating_sub(wall_slot * 12);
        let ticker = SlotTicker::new(genesis, spec, Duration::from_secs(4));

        let gossip_in_producer = TCache::producer(TCacheId::ControlProcessing, 1 << 24);
        let rpc_in_producer = TCache::producer(TCacheId::NetworkProcessing, RPC_RING_BYTES);
        let engine_resp_producer = TCache::producer(TCacheId::BoundaryProcessing, 1 << 24);
        let replay_in_producer = TCache::producer(TCacheId::StorageDelivery, 1 << 24);
        let relay_producer = TCache::producer(TCacheId::ControlGossip, 1 << 16);
        let tcaches = TCacheTable::from_iter(
            [
                &gossip_in_producer,
                &rpc_in_producer,
                &engine_resp_producer,
                &replay_in_producer,
                &relay_producer,
            ]
            .map(|p| p.cache_ref()),
        );

        let mut tile = build_tile(ticker, tcaches);
        tile.open_tcaches().unwrap();

        // Order matters: attach tile first so its tile_id stays 0 for the
        // real consumer of `inbound`; Injector gets tile_id 1.
        let tile_adapter = SpineAdapter::connect_tile(&tile, &mut spine);
        let inj = Injector;
        let mut inj_adapter = SpineAdapter::connect_tile(&inj, &mut spine);

        // flux consumers initialize their cursor to the queue's current head
        // on first consume. Call consume once now, while queues are empty, so
        // the injector's cursors don't skip past messages produced by the
        // tile between now and the first `drain_outbound` call.
        inj_adapter.consume(|_: BeaconStateEvent, _| {});
        inj_adapter.consume(|_: PeerEvent, _| {});
        inj_adapter.consume(|_: SyncNeed, _| {});
        inj_adapter.consume(|_: EngineReq, _| {});

        Self {
            tile,
            tile_adapter,
            inj_adapter,
            gossip_in_producer,
            relay_producer,
            rpc_in_producer,
            _replay_in_producer: replay_in_producer,
            outbound_log: Vec::new(),
            last_fcu: None,
            bid_parent_hashes: HashMap::new(),
            gloas: false,
            _spine: spine,
            _base_dir: base,
        }
    }

    pub fn step(&mut self) {
        self.tile.loop_body(&mut self.tile_adapter);
        self.drain_outbound();
    }

    fn drain_outbound(&mut self) {
        let log = &mut self.outbound_log;
        self.inj_adapter.consume(|ev: BeaconStateEvent, _| {
            log.push(OutboundKind::classify(&ev));
            log.extend(OutboundKind::classify_stage(&ev));
        });
        self.inj_adapter.consume(|need: SyncNeed, _| {
            if let Some(kind) = OutboundKind::classify_need(&need) {
                log.push(kind);
            }
        });
        self.inj_adapter.consume(|ev: PeerEvent, _| match ev {
            PeerEvent::SendGossip { .. } => log.push(OutboundKind::SendGossip),
            PeerEvent::RpcMisbehaviour { .. } => log.push(OutboundKind::RpcMisbehaviour),
            _ => {}
        });
        let last_fcu = &mut self.last_fcu;
        self.inj_adapter.consume(|req: EngineReq, _| {
            log.extend(OutboundKind::classify_engine(&req));
            if let EngineReq::Fcu(fcu) = req {
                *last_fcu = Some(fcu);
            }
        });
    }

    fn inj_reserve(
        producer: &mut TProducer,
        len: usize,
        fill: impl FnOnce(&mut [u8]),
    ) -> silver_common::TCacheRead {
        let mut r = producer.reserve(len, true).expect("tcache reserve");
        if let Ok(buf) = r.buffer() {
            fill(buf);
        }
        r.increment_offset(len);
        let read = r.read();
        producer.loop_start();
        read
    }

    pub fn inject_gossip_block(&mut self, ssz: &[u8]) {
        let len = ssz.len();
        let tcache = Self::inj_reserve(&mut self.gossip_in_producer, len, |buf| {
            buf[..len].copy_from_slice(ssz)
        });
        // The harness observes relay requests without decoding their frames.
        let frame = Self::inj_reserve(&mut self.relay_producer, 1, |buf| buf[0] = 1);
        self.inj_adapter.producers.produce_gossip(NewGossipMsg {
            gossip_peer: null_stream_id().peer(),
            stream_id: null_stream_id(),
            topic: GossipTopic::BeaconBlock,
            domain: silver_common::GossipDomain::new([0; 4], silver_common::ForkName::Fulu),
            ssz_cache: silver_common::SszCache::Gossip,
            msg_hash: MessageId { id: [0u8; 20] },
            recv_ts: Nanos(0),
            ssz: tcache,
            protobuf: Some(frame),
            validation: silver_common::BroadcastValidation::Gossip,
        });
    }

    pub fn inject_blocks_range_resp(&mut self, ssz: &[u8]) {
        if self.gloas {
            self.bid_parent_hashes
                .insert(block_root(ssz, BodyFork::Gloas), bid_parent_block_hash(ssz));
        }
        let len = ssz.len();
        let tcache = Self::inj_reserve(&mut self.rpc_in_producer, len, |buf| {
            buf[..len].copy_from_slice(ssz)
        });
        self.inj_adapter.produce(RpcInbound::Response(RpcResponseInbound {
            application_id: 0,
            stream_id: null_stream_id(),
            requested_range: None,
            response: silver_common::RpcResponse::BeaconBlock {
                fork_digest: [0, 0, 0, 0],
                ssz: typed::Read::produced(tcache),
            },
        }));
    }

    pub fn inject_envelope_resp(&mut self, ssz: &[u8]) {
        let len = ssz.len();
        let tcache = Self::inj_reserve(&mut self.rpc_in_producer, len, |buf| {
            buf[..len].copy_from_slice(ssz)
        });
        let id = RequestId { kind: DataKind::Envelope, origin: Origin::Live, seq: 0 };
        self.inj_adapter.produce(RpcInbound::Response(RpcResponseInbound {
            application_id: id.into(),
            stream_id: null_stream_id(),
            requested_range: None,
            response: silver_common::RpcResponse::ExecutionPayloadEnvelope {
                fork_digest: [0, 0, 0, 0],
                ssz: typed::Read::produced(tcache),
            },
        }));
    }

    pub fn inject_engine_verdict(
        &mut self,
        block_root: B256,
        status: PayloadValidationStatus,
        latest_valid_hash: Option<B256>,
    ) {
        self.inj_adapter.produce(EngineResp::NewPayload(EngineNewPayloadResp {
            block_root,
            status,
            latest_valid_hash,
        }));
    }

    /// Each junk chunk fails the block size check and is released, so the
    /// consumer tail follows the producer and the ring wraps.
    pub fn lap_rpc_ring(&mut self) {
        const JUNK_BYTES: usize = 1 << 16;
        let junk = vec![0u8; JUNK_BYTES];
        for _ in 0..(RPC_RING_BYTES / JUNK_BYTES + 2) {
            self.inject_blocks_range_resp(&junk);
            self.step();
        }
    }

    pub fn inject_sync_target(&mut self, target: SyncUpdate) {
        self.inj_adapter.produce(target);
    }

    pub fn inject_data_columns_available(&mut self, block: &[u8]) {
        let block_root = hash_tree_root_block_header(&BeaconBlockHeader {
            slot: SignedBeaconBlockView::slot(block),
            proposer_index: SignedBeaconBlockView::proposer_index(block),
            parent_root: *SignedBeaconBlockView::parent_root(block),
            state_root: *SignedBeaconBlockView::state_root(block),
            body_root: hash_tree_root_body_fulu(SignedBeaconBlockView::body(block)),
        });
        self.inj_adapter.produce(DataColumnsEvent::Available {
            block_root,
            slot: SignedBeaconBlockView::slot(block),
        });
    }

    pub fn inject_status(
        &mut self,
        head_slot: u64,
        finalized_epoch: u64,
        finalized_root: [u8; 32],
    ) {
        let mut buf = [0u8; STATUS_V2_SIZE];
        buf[0..4].fill(0);
        buf[4..36].copy_from_slice(&finalized_root);
        buf[36..44].copy_from_slice(&finalized_epoch.to_le_bytes());
        buf[44..76].fill(0);
        buf[76..84].copy_from_slice(&head_slot.to_le_bytes());
        buf[84..92].copy_from_slice(&(finalized_epoch * 32).to_le_bytes());

        self.inj_adapter.produce(RpcInbound::Response(RpcResponseInbound {
            application_id: 0,
            stream_id: null_stream_id(),
            requested_range: None,
            response: silver_common::RpcResponse::StatusV2(buf),
        }));
    }

    pub fn assert_state_root(&mut self, post_ssz: &[u8]) {
        // Decompose the EF post-state into per-tier finalized bases with an
        // empty anchored delta, then hash via `StateWriterView` (mirrors
        // ef_common).
        let mut bs = BeaconState::decompose(post_ssz, &fulu_from_genesis(), None)
            .expect("decompose post.ssz");

        // Anchor a fresh fork at the decoded base and hold its writers;
        // epoch/longtail stay lazy (`None` reads the base).
        let anchor = bs.roll_fresh();
        let (mut view, epoch, longtail) = bs.roll_from(anchor);

        let expected = {
            let rv = view.read(epoch.view_opt(None), longtail.view_opt(None));
            hash_tree_root_state(&rv)
        };
        let got = self.tile.head_state_root();
        assert_eq!(
            got,
            expected,
            "head state root mismatch: got {} expected {}",
            hex32(&got),
            hex32(&expected),
        );
    }

    pub fn assert_checks(&mut self, c: &Checks) {
        for want in &c.outbound_has {
            let want = OutboundKind::from_str(want)
                .unwrap_or_else(|| panic!("unknown outbound kind: {want}"));
            assert!(
                self.outbound_log.contains(&want),
                "expected outbound {want:?} in log {:?}",
                self.outbound_log,
            );
        }
        for want in &c.outbound_lacks {
            let want = OutboundKind::from_str(want)
                .unwrap_or_else(|| panic!("unknown outbound kind: {want}"));
            assert!(
                !self.outbound_log.contains(&want),
                "unexpected outbound {want:?} in log {:?}",
                self.outbound_log,
            );
        }
        if c.fcu_finalized_is_bid_parent {
            let finalized_root = self.tile.fork_choice_finalized_root();
            let expected = self.bid_parent_hashes.get(&finalized_root).unwrap_or_else(|| {
                panic!("finalized block {} was not injected", hex32(&finalized_root))
            });
            let fcu = self.last_fcu.expect("expected an FCU");
            assert_eq!(
                fcu.finalized_block_hash,
                *expected,
                "FCU finalized hash {} is not the bid parent {}",
                hex32(&fcu.finalized_block_hash),
                hex32(expected),
            );
        }
        self.outbound_log.clear();
    }
}

pub fn run_scenario(case_dir: &Path) {
    let transcript_yaml = fs::read_to_string(case_dir.join("steps.yaml")).expect("read steps.yaml");
    let t: Setup = serde_yml::from_str(&transcript_yaml).expect("parse steps.yaml");

    let spec_root = spec_tests_dir().join("tests").join(silver_preset::PRESET_BASE);
    let resolve = |p: &str| -> PathBuf {
        if p.starts_with('/') { PathBuf::from(p) } else { spec_root.join(p) }
    };

    // Skip when the referenced EF vectors aren't fetched (CI or fresh
    // checkout without `make` in the crate dir).
    for p in t.startup_checkpoint.iter().chain(t.steps.iter().filter_map(|s| match s {
        Step::GossipBlock { from } |
        Step::BlocksRangeResp { from } |
        Step::EnvelopeResp { from } |
        Step::EfBlocks { case: from } |
        Step::DataColumnsAvailable { from } |
        Step::StateRootMatches { from } => Some(from),
        _ => None,
    })) {
        if !resolve(p).exists() {
            eprintln!("{}: missing EF vector {p}, skipping", case_dir.display());
            return;
        }
    }

    let checkpoint_ssz = match &t.startup_checkpoint {
        Some(p) => snappy_decode(&resolve(p)),
        None => Vec::new(),
    };

    // BeaconState SSZ layout: genesis_time (8B), genesis_validators_root (32B),
    // slot (8B). Pull slot out directly; don't decompose the whole state.
    let checkpoint_slot = if checkpoint_ssz.len() >= 48 {
        u64::from_le_bytes(checkpoint_ssz[40..48].try_into().unwrap())
    } else {
        0
    };
    // Force Syncing: bootstrap compares `wall_slot > slot + 2`.
    let wall_slot = checkpoint_slot + t.slots_missing.max(3);

    let mut h = Harness::new(wall_slot, &checkpoint_ssz, t.gloas);
    // First `step` to let the tile do its post-bootstrap work (emit sync req
    // if needed) before the scenario's explicit steps run.
    h.step();

    for step in &t.steps {
        match step {
            Step::Step => h.step(),
            Step::GossipBlock { from } => {
                let ssz = snappy_decode(&resolve(from));
                h.inject_gossip_block(&ssz);
            }
            Step::BlocksRangeResp { from } => {
                let ssz = snappy_decode(&resolve(from));
                h.inject_blocks_range_resp(&ssz);
            }
            Step::EfBlocks { case } => {
                let dir = resolve(case);
                for i in 0..ef_blocks_count(&dir) {
                    let ssz = snappy_decode(&dir.join(format!("blocks_{i}.ssz_snappy")));
                    h.inject_blocks_range_resp(&ssz);
                    h.step();
                }
            }
            Step::EnvelopeResp { from } => {
                let ssz = snappy_decode(&resolve(from));
                h.inject_envelope_resp(&ssz);
            }
            Step::EngineVerdict { block_root, status, latest_valid_hash } => {
                let status = match status.as_str() {
                    "valid" => PayloadValidationStatus::Valid,
                    "invalid" => PayloadValidationStatus::Invalid,
                    other => panic!("unknown verdict: {other}"),
                };
                let latest_valid_hash = latest_valid_hash.as_deref().map(parse_b256);
                h.inject_engine_verdict(parse_b256(block_root), status, latest_valid_hash);
            }
            Step::DataColumnsAvailable { from } => {
                let ssz = snappy_decode(&resolve(from));
                h.inject_data_columns_available(&ssz);
            }
            Step::LapRpcRing => h.lap_rpc_ring(),
            Step::Status { head_slot, finalized_epoch, finalized_root } => {
                h.inject_status(*head_slot, *finalized_epoch, parse_b256(finalized_root));
            }
            Step::SyncTarget { target, target_slot } => {
                let upd = match target.as_str() {
                    "syncing_finalized" => SyncUpdate::SyncingFinalized {
                        target_epoch: target_slot.expect("target_slot required") / 32,
                        target_root: [0u8; 32],
                    },
                    "syncing_head" => SyncUpdate::SyncingHead {
                        head_slot: target_slot.expect("target_slot required"),
                        head_root: [0u8; 32],
                    },
                    "following" => SyncUpdate::Following,
                    other => panic!("unknown sync target: {other}"),
                };
                h.inject_sync_target(upd);
            }
            Step::Check(c) => {
                h.assert_checks(c);
            }
            Step::StateRootMatches { from } => {
                let ssz = snappy_decode(&resolve(from));
                h.assert_state_root(&ssz);
            }
        }
    }
}

fn ef_blocks_count(case_dir: &Path) -> usize {
    #[derive(Deserialize)]
    struct Meta {
        blocks_count: usize,
    }
    let meta = fs::read_to_string(case_dir.join("meta.yaml")).expect("read meta.yaml");
    serde_yml::from_str::<Meta>(&meta).expect("parse meta.yaml").blocks_count
}

fn bid_parent_block_hash(signed_block: &[u8]) -> B256 {
    let body = SignedBeaconBlockView::body(signed_block);
    let bid_off = BeaconBlockBodyGloasView::signed_execution_payload_bid_offset(body) as usize;
    let bid_end = BeaconBlockBodyGloasView::payload_attestations_offset(body) as usize;
    let bid = SignedExecutionPayloadBidView::message(&body[bid_off..bid_end]);
    *ExecutionPayloadBidView::parent_block_hash(bid)
}

fn parse_b256(s: &str) -> [u8; 32] {
    let s = s.strip_prefix("0x").unwrap_or(s);
    let mut out = [0u8; 32];
    for (i, chunk) in s.as_bytes().chunks_exact(2).enumerate().take(32) {
        out[i] = u8::from_str_radix(std::str::from_utf8(chunk).unwrap(), 16).unwrap();
    }
    out
}

pub fn snappy_decode(path: &Path) -> Vec<u8> {
    let compressed = fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    snap::Decoder::new()
        .decompress_vec(&compressed)
        .unwrap_or_else(|e| panic!("{}: snappy: {e}", path.display()))
}

pub fn spec_tests_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("consensus-spec-tests")
}

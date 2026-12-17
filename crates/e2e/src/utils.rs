//! Shared PM + BS harness for the `sync_pm_bs*` integration tests.

use std::{sync::Arc, time::Duration};

use flux::{spine::SpineAdapter, tile::Tile};
use silver_beacon_state::tile::{BeaconStateTile, ValidatorCustody};
use silver_beacon_state_data::{BeaconStateReader, CheckpointState, SpecConfig};
#[cfg(test)]
use silver_common::TCacheRef;
use silver_common::{
    BeaconStateEvent, DataColumnsEvent, IpBytes, Keypair, NodeId, P2pSend, P2pStreamId,
    PeerConnectionId, PeerControl, PeerEvent, PeerId, RpcInbound, RpcOutbound, RpcRequest,
    RpcRequestOutbound, RpcResponse, RpcResponseInbound, SLOTS_PER_EPOCH, SilverSpine, SlotRange,
    StreamProtocol, SyncUpdate, TCache, TCacheId, TCacheProducer, TCacheRead, TCacheTable,
    TProducer, block_root_fulu,
    ssz_view::{
        BeaconBlocksByRangeRequestView, METADATA_SIZE, STATUS_V2_SIZE, SignedBeaconBlockView,
        StatusView,
    },
    test_util::ShmemDir,
    ticker::SlotTicker,
    typed,
};
use silver_config::{EngineConfig, ScoreParams, SyncingConfig};
use silver_control::{Controller, sync_engine::SyncEngine};
use silver_gossip::GossipHandler;
use silver_peer::PeerManager;

use crate::perf::BlockFixtures;

type StatusBytes = [u8; STATUS_V2_SIZE];
type SpineConn = SpineAdapter<SilverSpine>;

pub const SYNTH_PEER_CONN_ID: PeerConnectionId = PeerConnectionId::new(1, 1);

pub fn block_slot(ssz: &[u8]) -> u64 {
    SignedBeaconBlockView::slot(ssz)
}

pub fn data_columns_available(block: &[u8]) -> Option<DataColumnsEvent> {
    if !SignedBeaconBlockView::has_data_columns_fulu(block) {
        return None;
    }
    let block_root = block_root_fulu(block);
    Some(DataColumnsEvent::Available { block_root, slot: SignedBeaconBlockView::slot(block) })
}

pub fn scan_checkpoint_fixtures(min_blocks: usize) -> Option<(Vec<u8>, Vec<Vec<u8>>)> {
    let dir = BlockFixtures::checkpoints();
    let (cp, _) = dir.root().read_finalized_state().ok()?;
    let blocks: Vec<Vec<u8>> = dir.read_sorted_next_blocks().into_iter().map(|(_, b)| b).collect();
    (blocks.len() >= min_blocks).then_some((cp, blocks))
}

/// No-op tile so a test can own a `SpineAdapter` for injecting events.
pub struct Injector;
impl Tile<SilverSpine> for Injector {
    fn loop_body(&mut self, _: &mut SpineConn) {}
}

/// Synthetic mainnet peer Status: same fork_digest + finalized as ours,
/// head pinned to the block the fixture ends on.
fn peer_status(local: &StatusBytes, head: &[u8]) -> StatusBytes {
    let mut s = [0u8; STATUS_V2_SIZE];
    s[0..4].copy_from_slice(StatusView::fork_digest(local));
    s[4..36].copy_from_slice(StatusView::finalized_root(local));
    s[36..44].copy_from_slice(&StatusView::finalized_epoch(local).to_le_bytes());
    s[44..76].copy_from_slice(&block_root_fulu(head));
    s[76..84].copy_from_slice(&block_slot(head).to_le_bytes());
    s[84..92].copy_from_slice(&(StatusView::finalized_epoch(local) * 32).to_le_bytes());
    s
}

/// Deterministic but valid secp256k1 identity — PM derefs
/// `peer_id_full.pubkey()` and panics on an invalid curve point.
fn synth_peer_id() -> PeerId {
    let mut secret = [0u8; 32];
    secret[0] = 0x42;
    secret[31] = 1;
    Keypair::from_secret(&secret).expect("valid synthetic secret").peer_id()
}

pub fn tcache_write(producer: &mut TProducer, bytes: &[u8]) -> TCacheRead {
    let mut r = producer.reserve(bytes.len(), true).expect("tcache reserve");
    r.buffer().expect("tcache buffer").copy_from_slice(bytes);
    r.increment_offset(bytes.len());
    let read = r.read();
    producer.loop_start();
    read
}

/// A `PeerManager` + `BeaconStateTile` wired on one spine against the
/// synthetic peer [`SYNTH_PEER_CONN_ID`], bootstrapped from a checkpoint and
/// run through the initial Status handshake. Owns every piece the `sync_pm_bs*`
/// tests drive.
pub struct PmBsHarness {
    // Declaration order is drop order: the spine connections and the BS tile
    // must drop before the spine and the producers backing their caches.
    inj_a: SpineConn,
    ctl_a: SpineConn,
    ctl: Controller,
    bs_a: SpineConn,
    bs: BeaconStateTile,
    rpc_p: TProducer,
    #[cfg(test)]
    control_rpc: TCacheRef,
    _gossip_p: TProducer,
    _spine: Box<SilverSpine>,
    _base: ShmemDir,
    local: StatusBytes,
    fork_digest: [u8; 4],
}

impl PmBsHarness {
    pub fn new(checkpoint: &[u8], blocks: &[Vec<u8>]) -> Self {
        Self::with_pubkeys(checkpoint, &[], blocks)
    }

    /// `pubkeys` is a checkpoint pubkey sidecar; empty decompresses every key
    /// from the SSZ.
    pub fn with_pubkeys(checkpoint: &[u8], pubkeys: &[u8], blocks: &[Vec<u8>]) -> Self {
        let base = ShmemDir::new().expect("tempdir");
        let mut spine = Box::new(SilverSpine::new_with_base_dir(base.path(), None));

        // Use the fixture's clock. At today's wall slot the first blocks
        // after an old checkpoint can be ineligible for fork choice.
        let genesis_time = u64::from_le_bytes(checkpoint[0..8].try_into().unwrap());
        let mut ticker =
            SlotTicker::new(genesis_time, &SpecConfig::mainnet(), Duration::from_secs(4));
        let anchor = CheckpointState::trusted(checkpoint, &SpecConfig::mainnet(), pubkeys);
        let anchor_slot = anchor.state().slot_states.finalized_view().slot_number();
        // A peer could only have finalized the anchor two epochs later.
        let wall_slot = blocks.last().map_or(anchor_slot, |head| block_slot(head) + 1);
        ticker.set_current_slot(wall_slot.max(anchor_slot + 2 * SLOTS_PER_EPOCH));

        let gossip_p = TCache::producer(TCacheId::ControlProcessing, 1 << 20);
        let rpc_cap = (blocks.len() * 300 * 1024).next_power_of_two().max(1 << 22);
        let rpc_p = TCache::producer(TCacheId::NetworkProcessing, rpc_cap);
        let engine_resp_p = TCache::producer(TCacheId::BoundaryProcessing, 1 << 24);
        let delivery_p = TCache::producer(TCacheId::StorageDelivery, 1 << 20);
        let columns_p = TCache::producer(TCacheId::ControlSlot, 1 << 16);
        let frames = TCache::producer(TCacheId::ControlGossip, 1 << 16);
        let bs_tcaches = TCacheTable::from_iter(
            [&gossip_p, &rpc_p, &engine_resp_p, &delivery_p, &columns_p, &frames]
                .map(|p| p.cache_ref()),
        );

        let handoff = TCache::producer(TCacheId::BeaconStateHandoff, 1 << 25);
        let handoff_cache = handoff.cache_ref();
        let mut bs = BeaconStateTile::new(
            ticker,
            Arc::new(SpecConfig::mainnet()),
            &SyncingConfig::default(),
            bs_tcaches,
            handoff,
            // Replays a committed fixture whose anchor is intentionally old; the
            // weak-subjectivity guard is for live bootstrap, not fixed replay.
            false,
            anchor,
            None,
            EngineConfig::default().get_payload_timeout(),
            ValidatorCustody::new(NodeId::new(&[0; 32]), 8),
            0,
        );
        bs.open_tcaches().expect("bs tcaches");
        let mut bs_a = SpineAdapter::connect_tile(&bs, &mut *spine);
        bs.on_attach(&mut bs_a);

        // One config for both: the engine used to read this off the PM, so a
        // divergence here would silently change what the harness exercises.
        let syncing = SyncingConfig { head_lag_threshold_slots: 1, ..SyncingConfig::default() };
        let pm = PeerManager::new(
            PeerId::default(),
            Vec::new(),
            Vec::new(),
            ScoreParams::default(),
            syncing.clone(),
            [0u8; 4], // overwritten via set_status from BS's first emission
            [0u8; METADATA_SIZE],
            0,
        );

        let dummy_gossip_in = TCache::producer(TCacheId::NetworkIngress, 32);
        let gossip_handler = GossipHandler::new(
            TCacheTable::from_iter([dummy_gossip_in.cache_ref(), frames.cache_ref()]),
            TCache::producer(TCacheId::ControlProcessing, 32),
            frames,
            None,
            Duration::from_secs(12),
            128,
        )
        .unwrap();
        let cluster_in = TCache::producer(TCacheId::ClusterInbound, 1 << 12);
        let control_rpc = TCache::producer(TCacheId::ControlRpc, 1 << 16);
        #[cfg(test)]
        let outbound = control_rpc.cache_ref();
        let mut ctl = Controller::new(
            pm,
            gossip_handler,
            control_rpc,
            TCacheTable::from_iter([
                rpc_p.cache_ref(),
                TCache::producer(TCacheId::RpcColumns, 32).cache_ref(),
                cluster_in.cache_ref(),
                TCache::producer(TCacheId::BoundaryProcessing, 32).cache_ref(),
                TCache::producer(TCacheId::ProposedColumns, 32).cache_ref(),
                handoff_cache,
            ]),
            TCache::producer(TCacheId::ClusterOutbound, 1 << 12),
            None,
            SyncEngine::new(syncing, false, 0, Arc::new(SpecConfig::mainnet())),
            Arc::new(SpecConfig::mainnet()),
            0,
            0,
        )
        .expect("controller");
        ctl.open_tcaches().expect("ctl tcaches");
        let mut ctl_a = SpineAdapter::connect_tile(&ctl, &mut spine);
        ctl.on_attach(&mut ctl_a);

        let mut inj_a = SpineAdapter::connect_tile(&Injector, &mut spine);
        // Snap every cursor we consume on to head=0 before anyone produces.
        inj_a.consume(|_: P2pSend, _| {});
        inj_a.consume(|_: PeerControl, _| {});
        inj_a.consume(|_: BeaconStateEvent, _| {});

        bs.loop_body(&mut bs_a);
        ctl.loop_body(&mut ctl_a);

        let mut local_status: Option<StatusBytes> = None;
        inj_a.consume::<BeaconStateEvent, _>(|ev, _| {
            if let BeaconStateEvent::Status { ssz, .. } = ev {
                local_status = Some(ssz);
            }
        });
        let local = local_status.expect("BS emitted initial Status");
        let fork_digest = *StatusView::fork_digest(&local);

        Self {
            inj_a,
            ctl_a,
            ctl,
            bs_a,
            bs,
            rpc_p,
            #[cfg(test)]
            control_rpc: outbound,
            _gossip_p: gossip_p,
            _spine: spine,
            _base: base,
            local,
            fork_digest,
        }
    }

    /// BS's initial Status SSZ — carries the fork digest and local head the
    /// peer's advertised Status should mirror.
    pub fn local_status(&self) -> &StatusBytes {
        &self.local
    }

    /// Connect a synthetic peer advertising the given block as its head.
    pub fn connect_peer(&mut self, head: &[u8]) {
        self.inj_a.produce(PeerEvent::P2pNewConnection {
            p2p_peer_id: SYNTH_PEER_CONN_ID,
            peer_id_full: synth_peer_id(),
            ip: IpBytes::V4([127, 0, 0, 1]),
            port: 9000,
            local_dial: false,
        });
        self.advertise_head(head);
    }

    pub fn advertise_head(&mut self, head: &[u8]) {
        let status = peer_status(&self.local, head);
        self.inj_a.produce(RpcInbound::Response(RpcResponseInbound {
            application_id: 0,
            stream_id: P2pStreamId::new(SYNTH_PEER_CONN_ID, 0, StreamProtocol::StatusV2, true),
            requested_range: None,
            response: RpcResponse::StatusV2(status),
        }));
        self.pump_bs();
        self.pump_ctl();
    }

    pub fn selected_head_slot(&self) -> u64 {
        StatusView::head_slot(self.ctl.peer_manager().status().unwrap())
    }

    pub fn sync_target(&self) -> SyncUpdate {
        self.ctl.peer_manager().current_sync_target()
    }

    /// Next `BlocksByRange` request on `p2p_send` as `(range, peer,
    /// request_id)`. Control holds the next range until beacon state
    /// reports the previous range's blocks, so both tiles are pumped until it
    /// appears.
    pub fn next_range_request(&mut self) -> (SlotRange, PeerConnectionId, u64) {
        const MAX_PASSES: usize = 1024;
        for _ in 0..MAX_PASSES {
            if let Some(request) = self.take_range_request() {
                return request;
            }
            self.pump_bs();
            self.pump_ctl();
        }
        panic!("expected a BlocksByRange request on p2p_send");
    }

    fn take_range_request(&mut self) -> Option<(SlotRange, PeerConnectionId, u64)> {
        let mut hit = None;
        self.inj_a.consume::<P2pSend, _>(|ev, _| {
            if hit.is_none() &&
                let P2pSend::Rpc(RpcOutbound::Request(RpcRequestOutbound {
                    peer,
                    request: RpcRequest::BlocksByRange(ssz),
                    application_id,
                })) = ev
            {
                hit = Some((
                    SlotRange {
                        start: BeaconBlocksByRangeRequestView::start_slot(&ssz),
                        count: BeaconBlocksByRangeRequestView::count(&ssz),
                    },
                    peer,
                    application_id,
                ));
            }
        });
        hit
    }

    /// Feed one block response from the peer to request `request_id`.
    pub fn inject_block(&mut self, request_id: u64, range: SlotRange, block: &[u8]) {
        let ssz = tcache_write(&mut self.rpc_p, block);
        self.inj_a.produce(RpcInbound::Response(RpcResponseInbound {
            application_id: request_id,
            stream_id: P2pStreamId::new(
                SYNTH_PEER_CONN_ID,
                0,
                StreamProtocol::BeaconBlocksByRange,
                true,
            ),
            requested_range: Some(range),
            response: RpcResponse::BeaconBlock {
                fork_digest: self.fork_digest,
                ssz: typed::Read::produced(ssz),
            },
        }));
    }

    pub fn inject_response_complete(&mut self, application_id: u64, range: SlotRange) {
        self.inj_a.produce(RpcInbound::Response(RpcResponseInbound {
            application_id,
            stream_id: P2pStreamId::new(
                SYNTH_PEER_CONN_ID,
                0,
                StreamProtocol::BeaconBlocksByRange,
                true,
            ),
            requested_range: Some(range),
            response: RpcResponse::Complete,
        }));
    }

    pub fn emit_data_columns_available(&mut self, sig: DataColumnsEvent) {
        self.inj_a.produce(sig);
    }

    /// Assert the next `BlocksByRange` request matches `expected = (start,
    /// count)`, mark data columns available, feed all `blocks`, and pump BS.
    pub fn drive_batch(&mut self, expected: (u64, u64), blocks: &[Vec<u8>]) {
        let (range, peer, request_id) = self.next_range_request();
        assert_eq!((range.start, range.count, peer), (expected.0, expected.1, SYNTH_PEER_CONN_ID));
        // DA events first so blob-carrying blocks import on arrival instead
        // of staging (same ordering as perf::replay).
        for sig in blocks.iter().filter_map(|b| data_columns_available(b)) {
            self.emit_data_columns_available(sig);
        }
        self.pump_bs();
        for b in blocks {
            self.inject_block(request_id, range, b);
        }
        self.inject_response_complete(request_id, range);
        self.pump_bs();
    }

    pub fn pump_bs(&mut self) {
        self.bs.loop_body(&mut self.bs_a);
    }

    pub fn pump_ctl(&mut self) {
        self.ctl.loop_body(&mut self.ctl_a);
    }

    pub fn head_state_slot(&self) -> u64 {
        self.bs.head_state_slot()
    }

    pub fn head_state_root(&mut self) -> [u8; 32] {
        self.bs.head_state_root()
    }

    pub fn head_validator_count(&self) -> usize {
        self.bs.head_validator_count()
    }

    pub fn fork_choice_finalized_epoch(&self) -> u64 {
        self.bs.fork_choice_finalized_epoch()
    }

    pub fn fork_choice_finalized_root(&self) -> [u8; 32] {
        self.bs.fork_choice_finalized_root()
    }

    pub fn state_reader(&self) -> BeaconStateReader {
        self.bs.reader()
    }
}

#[test]
#[ignore = "requires the mainnet perf fixtures from Git LFS"]
fn columns_before_the_parent_still_allow_recovery_by_root() {
    use silver_common::{
        BlockStage, DataKind, Identify, Origin, RequestId, TReadMode, routes::Network,
        test_util::reader,
    };
    use silver_control::sync_engine::BATCH;

    use crate::perf::Fixtures;

    let fixtures = Fixtures::load(BlockFixtures::perf()).unwrap();
    let batch = &fixtures.blocks[..BATCH as usize];
    let head = batch.last().unwrap();
    let parent = batch.iter().position(|b| data_columns_available(b).is_some()).unwrap();
    let child = parent + 1;
    let mut h = fixtures.harness();
    let mut outbound = reader::<Network>(h.control_rpc, "by_root", TReadMode::Sliding).unwrap();
    h.connect_peer(head);
    let (range, _, range_id) = h.next_range_request();
    let identify = Identify {
        protocols: (1 << StreamProtocol::BeaconBlocksByRoot.ordinal()) |
            (1 << StreamProtocol::BeaconBlocksByRange.ordinal()),
        ..Identify::default()
    };
    h.inj_a.produce(PeerEvent::P2pPeerIdentity { p2p_peer: SYNTH_PEER_CONN_ID, identify });
    h.pump_ctl();

    // Hold the range open so neither its terminator nor a retry can repair the gap.
    for event in batch.iter().filter_map(|b| data_columns_available(b)) {
        h.emit_data_columns_available(event);
    }
    h.pump_bs();
    for block in &batch[..parent] {
        h.inject_block(range_id, range, block);
    }
    h.inject_block(range_id, range, &batch[child]);
    h.pump_bs();
    h.pump_ctl();

    let mut request = None;
    h.inj_a.consume(|ev: P2pSend, _| {
        if let P2pSend::Rpc(RpcOutbound::Request(RpcRequestOutbound {
            request: RpcRequest::BlockByRoot(read),
            application_id,
            ..
        })) = ev
        {
            let pin = outbound.acquire(read);
            assert_eq!(pin.buffer().unwrap().0, block_root_fulu(&batch[parent]));
            assert!(request.replace(application_id).is_none());
        }
    });
    let application_id = request.expect("immediate parent request");
    assert!(RequestId::from(application_id).is(DataKind::Block, Origin::Live));
    let ssz = tcache_write(&mut h.rpc_p, &batch[parent]);
    h.inj_a.produce(RpcInbound::Response(RpcResponseInbound {
        application_id,
        stream_id: P2pStreamId::new(
            SYNTH_PEER_CONN_ID,
            2,
            StreamProtocol::BeaconBlocksByRoot,
            true,
        ),
        requested_range: None,
        response: RpcResponse::BeaconBlock {
            fork_digest: h.fork_digest,
            ssz: typed::Read::produced(ssz),
        },
    }));
    h.pump_bs();
    let mut applied = Vec::new();
    h.inj_a.consume(|ev: BeaconStateEvent, _| {
        if let BeaconStateEvent::BlockReceived { slot, stage: BlockStage::Applied, .. } = ev {
            applied.push(slot);
        }
    });
    assert!(applied.ends_with(&[block_slot(&batch[parent]), block_slot(&batch[child])]));

    for block in &batch[child + 1..] {
        h.inject_block(range_id, range, block);
    }
    h.inject_response_complete(range_id, range);
    h.pump_bs();
    h.pump_ctl();
    assert_eq!(h.sync_target(), SyncUpdate::Following);
    assert_eq!(h.selected_head_slot(), block_slot(head));
    assert_eq!(&h.head_state_root(), SignedBeaconBlockView::state_root(head));
}

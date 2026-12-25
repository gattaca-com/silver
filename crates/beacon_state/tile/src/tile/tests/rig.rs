use std::time::{SystemTime, UNIX_EPOCH};

use flux::timing::Nanos;
use silver_beacon_state_data::SyncCommittee;
use silver_common::{
    EngineFcuResp, LocalGossipResult, NodeId, Pending,
    routes::BlockPin,
    ssz_view::{EXECUTION_REQUESTS_FULU_FIXED, SIGNED_EXECUTION_PAYLOAD_ENVELOPE_MIN},
};
use silver_config::EngineConfig;
use silver_slashing::Selection;
use silver_ssz::ssz_view::EXECUTION_PAYLOAD_ENVELOPE_MIN;

use super::*;
use crate::{
    components::pending_blocks::BlockArrival,
    shared::payload_votes::{PTC_MASK_WORDS, PayloadVotes},
};

pub(super) const MAX_EFFECTIVE_BALANCE: u64 = 32_000_000_000;

pub(super) const TEST_RING_BYTES: usize = 1 << 20;

pub(super) const ANCHOR_ROOT: B256 = [0x01u8; 32];

/// Non-zero so the anchor has complete head metadata.
pub(super) const ANCHOR_STATE_ROOT: B256 = [0xA1u8; 32];

pub(super) fn state_root_of(block_root: B256) -> B256 {
    let mut r = block_root;
    r[31] = 0xFF;
    r
}

pub(super) fn payload_hash_of(block_root: B256) -> B256 {
    let mut hash = block_root;
    hash[31] = 0xEE;
    hash
}

/// Byte position of the body inside a `SignedBeaconBlock`.
pub(super) const BODY: usize = SIGNED_BEACON_BLOCK_MIN;

pub(super) fn put_u32(b: &mut [u8], at: usize, v: usize) {
    b[at..at + 4].copy_from_slice(&(v as u32).to_le_bytes());
}

/// Smallest canonical Fulu `SignedBeaconBlock`: every list empty, the
/// execution payload at its fixed size, and every offset table pointing where
/// a strict decoder expects. Fields go in at their fixed offsets.
pub(super) fn empty_block() -> Vec<u8> {
    let payload_end = BEACON_BLOCK_BODY_FIXED + EXECUTION_PAYLOAD_FIXED;
    let mut b = vec![0u8; BODY + payload_end + EXECUTION_REQUESTS_FULU_FIXED];
    put_u32(&mut b, 0, 100);
    put_u32(&mut b, 180, 84);
    for off in [200, 204, 208, 212, 216, 380] {
        put_u32(&mut b, BODY + off, BEACON_BLOCK_BODY_FIXED);
    }
    for off in [384, 388, 392] {
        put_u32(&mut b, BODY + off, payload_end);
    }
    let payload = BODY + BEACON_BLOCK_BODY_FIXED;
    for off in [436, 504, 508] {
        put_u32(&mut b, payload + off, EXECUTION_PAYLOAD_FIXED);
    }
    let requests = BODY + payload_end;
    for off in [0, 4, 8] {
        put_u32(&mut b, requests + off, EXECUTION_REQUESTS_FULU_FIXED);
    }
    b
}

pub(super) fn make_tile() -> BeaconStateTile {
    make_tile_at_wall_slot(1)
}

/// Tile whose ticker reports `wall_slot` as the current slot.
pub(super) fn make_tile_at_wall_slot(wall_slot: u64) -> BeaconStateTile {
    make_tile_at_wall_slot_ws(wall_slot, true)
}

pub(super) fn make_tile_at_wall_slot_ws(
    wall_slot: u64,
    verify_weak_subjectivity: bool,
) -> BeaconStateTile {
    let secs_per_slot = 12u64;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let genesis = now.saturating_sub(wall_slot * secs_per_slot + 1);
    let ticker = SlotTicker::new(genesis, &SpecConfig::mainnet(), Duration::from_secs(4));
    let gossip_p = GossipProducer::new();
    let event_p = TCache::producer(TCacheId::NetworkProcessing, 1 << 20);
    let engine_p = TCache::producer(TCacheId::BoundaryProcessing, 1 << 20);
    let delivery_p = TCache::producer(TCacheId::StorageDelivery, 1 << 20);
    let mut tile = BeaconStateTile::new(
        ticker,
        Arc::new(SpecConfig::mainnet()),
        &SyncingConfig::default(),
        TCacheTable::from_iter(
            [&gossip_p.ssz, &event_p, &engine_p, &delivery_p, &gossip_p.frames]
                .map(|p| p.cache_ref()),
        ),
        TCache::producer(TCacheId::BeaconStateHandoff, 1 << 20),
        verify_weak_subjectivity,
        CheckpointState::Trusted(BeaconState::empty_test(0)),
        None,
        EngineConfig::default().get_payload_timeout(),
        ValidatorCustody::new(NodeId::new(&[0; 32]), 8),
        0,
    );
    tile.open_tcaches().unwrap();
    tile
}

/// Like `make_tile_at_wall_slot` but returns the gossip producer so tests
/// can write real block buffers the tile's consumer can read back.
pub(super) fn make_tile_with_gossip(
    wall_slot: u64,
    state: BeaconState,
) -> (BeaconStateTile, GossipProducer, TProducer) {
    let (tile, gossip, rpc, _replay) =
        make_tile_with_producers(wall_slot, state, SpecConfig::mainnet());
    (tile, gossip, rpc)
}

/// Keeps the replay producer alive for tests that feed cached block bytes.
pub(super) fn make_tile_with_producers(
    wall_slot: u64,
    state: BeaconState,
    spec: SpecConfig,
) -> (BeaconStateTile, GossipProducer, TProducer, TProducer) {
    let (tile, gossip, rpc, replay, _) = make_tile_and_caches(wall_slot, state, spec);
    (tile, gossip, rpc, replay)
}

pub(super) fn tile_for_production(
    wall_slot: u64,
    state: BeaconState,
    spec: SpecConfig,
) -> (BeaconStateTile, TProducer, GossipProducer, TestSpine, SpineAdapter<SilverSpine>) {
    let (tile, gossip, _, _, boundary) = make_tile_and_caches(wall_slot, state, spec);
    let (spine, adapter) = spine_adapter(&tile);
    (tile, boundary, gossip, spine, adapter)
}

pub(super) fn make_tile_and_caches(
    wall_slot: u64,
    state: BeaconState,
    spec: SpecConfig,
) -> (BeaconStateTile, GossipProducer, TProducer, TProducer, TProducer) {
    let secs_per_slot = 12u64;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let genesis = now.saturating_sub(wall_slot * secs_per_slot + 1);
    let ticker = SlotTicker::new(genesis, &spec, Duration::from_secs(4));
    let gossip_p = GossipProducer::new();
    let event_p = TCache::producer(TCacheId::NetworkProcessing, TEST_RING_BYTES);
    let engine_p = TCache::producer(TCacheId::BoundaryProcessing, 1 << 20);
    let delivery_p = TCache::producer(TCacheId::StorageDelivery, 1 << 20);
    let mut tile = BeaconStateTile::new(
        ticker,
        Arc::new(spec),
        &SyncingConfig::default(),
        TCacheTable::from_iter(
            [&gossip_p.ssz, &event_p, &engine_p, &delivery_p, &gossip_p.frames]
                .map(|p| p.cache_ref()),
        ),
        TCache::producer(TCacheId::BeaconStateHandoff, 1 << 20),
        true,
        CheckpointState::Trusted(state),
        None,
        EngineConfig::default().get_payload_timeout(),
        ValidatorCustody::new(NodeId::new(&[0; 32]), 8),
        0,
    );
    tile.open_tcaches().unwrap();
    (tile, gossip_p, event_p, delivery_p, engine_p)
}

/// Publish a minimal block (slot at offset 100) into `producer` and wrap it
/// as a buffered gossip orphan whose slot the tile can read back.
pub(super) fn gossip_pending(
    tile: &mut BeaconStateTile,
    producer: &mut TProducer,
    slot: u64,
) -> Pending<BlockArrival, BlockPin> {
    let mut bytes = empty_block();
    bytes[100..108].copy_from_slice(&slot.to_le_bytes());
    let mut r = producer.reserve(bytes.len(), true).expect("reserve");
    if let Ok(buf) = r.buffer() {
        buf[..bytes.len()].copy_from_slice(&bytes);
    }
    r.increment_offset(bytes.len());
    let read = r.read();
    producer.loop_start();
    let pin = tile.reader.acquire_in::<routes::PersistCaches>(read);
    let arrival = BlockArrival::Gossip(NewGossipMsg {
        gossip_peer: TEST_STREAM_ID.peer(),
        stream_id: TEST_STREAM_ID,
        topic: GossipTopic::BeaconBlock,
        domain: silver_common::GossipDomain::new([0; 4], silver_common::ForkName::Fulu),
        ssz_cache: silver_common::SszCache::Gossip,
        msg_hash: MessageId { id: [0u8; 20] },
        recv_ts: Nanos(0),
        ssz: read,
        protobuf: None,
        validation: silver_common::BroadcastValidation::Gossip,
    });
    Pending { read: pin, meta: arrival }
}

pub(super) fn placeholder_pubkey(i: usize) -> BLSPubkey {
    let mut pk = [0u8; 48];
    pk[..4].copy_from_slice(&(i as u32).to_le_bytes());
    pk
}

/// Epoch-tier base with the given checkpoints seeded — the harness analog of
/// a decomposed anchor.
pub(super) fn epoch_base_with(justified: Checkpoint, finalized: Checkpoint) -> EpochStateFinalized {
    EpochStateFinalized::from_state(EpochState {
        current_justified_checkpoint: justified,
        finalized_checkpoint: finalized,
        ..Default::default()
    })
}

/// Build seed bases with `n` active validators (MAX effective balance,
/// activation epoch 0, exit FAR_FUTURE) at `start_slot`. With `real_keys`,
/// install spec BLS test pubkeys (+ BLS-prefix withdrawal creds) so
/// signature-checking handlers accept; otherwise collision-free
/// placeholder pubkeys.
pub(super) fn build_seed_finalized(
    n: usize,
    real_keys: bool,
) -> (EpochStateFinalized, Vec<Validator>) {
    let cp_fin = Checkpoint { epoch: 0, root: ANCHOR_ROOT };
    let seeds: Vec<Validator> = (0..n)
        .map(|i| {
            let (pubkey, withdrawal_credentials) = if real_keys {
                let sk_idx = i % test_signing::PRIVKEY_HEX.len();
                let pk_bytes = test_signing::pubkey_pk(sk_idx).to_bytes();
                // BLS-prefix creds: [0]=0x00, [1..]=hash(pk)[1..].
                let mut creds = Withdrawals(merkle::sha256(&pk_bytes));
                creds.0[0] = 0x00;
                (pk_bytes, creds)
            } else {
                (placeholder_pubkey(i), Withdrawals::default())
            };
            Validator {
                pubkey,
                withdrawal_credentials,
                effective_balance: MAX_EFFECTIVE_BALANCE,
                activation_epoch: 0,
                ..Default::default()
            }
        })
        .collect();
    // The finalized slot lives in the slot-group base (seeded in
    // `arm_tile` from `start_slot`); the validator registry rides its own
    // group (seeded in `arm_tile` from `seeds`); the epoch tier rides its
    // own group (built in `arm_tile` from this base).
    (epoch_base_with(cp_fin, cp_fin), seeds)
}

/// Install the seed bases as the tile's state, anchor an empty per-fork
/// delta seeded with the finalized slot scalars, and arm fork choice + the
/// start-epoch attester shuffling at the anchor.
pub(super) fn arm_tile(
    tile: &mut BeaconStateTile,
    epoch_base: EpochStateFinalized,
    seeds: &[Validator],
    start_slot: Slot,
) {
    // Test-built state: epoch base from `epoch_base`, registry + balances
    // column from `seeds`, slot base anchored at `start_slot`, the rest
    // empty.
    let bs = BeaconState::for_test(epoch_base, seeds, start_slot);
    arm_tile_state(tile, bs, seeds, start_slot);
}

/// As `arm_tile`, for tests that mutate the built state (e.g. its immutable
/// tier) before the owner wraps it.
pub(super) fn arm_tile_state(
    tile: &mut BeaconStateTile,
    mut bs: BeaconState,
    seeds: &[Validator],
    start_slot: Slot,
) {
    // Anchor each tier's fork at the base (the slot tier at `start_slot`);
    // epoch stays lazy. Rolled before the owner wraps the state.
    let mut writer = bs.fresh_fork_writer();
    writer.view.slot.state_mut().latest_block_root = ANCHOR_ROOT;
    let mut anchor = writer.commit();

    // An unrotated bundle names no seat holder, so the sync paths need the
    // seeding a real state gets from `decompose` or a period rotation. Every
    // seat goes to validator zero, whose key the signed-object builders use.
    let mut longtail = bs.longtail.roll_fresh();
    longtail.rotate_sync_committees(&SyncCommittee::default(), [0; SYNC_COMMITTEE_SIZE]);
    anchor.longtail_idx = Some(longtail.commit());

    let mut owner = BeaconStateOwner::new(bs);
    owner.publish_state_id(anchor);

    tile.states = StateStore::new(owner, anchor);
    tile.sync_target = SyncUpdate::Following;

    let cp = Checkpoint { epoch: 0, root: ANCHOR_ROOT };
    tile.fork_choice = ForkChoice::init(
        cp,
        cp,
        start_slot,
        ANCHOR_ROOT,
        ANCHOR_STATE_ROOT,
        AnchorPayload::PreGloas([0u8; 32]),
        anchor,
        seeds.len(),
        tile.spec.gloas_fork_epoch,
    );

    let (view, shufflings) = tile.states.shufflings(anchor);
    shufflings.for_block(&view, start_slot / SLOTS_PER_EPOCH).unwrap();
}

pub(super) fn seed_tile(tile: &mut BeaconStateTile, n: usize, start_slot: Slot) {
    let (epoch_base, seeds) = build_seed_finalized(n, false);
    arm_tile(tile, epoch_base, &seeds, start_slot);
}

pub(super) fn seed_tile_with_keys(tile: &mut BeaconStateTile, n: usize, start_slot: Slot) {
    let (epoch_base, seeds) = build_seed_finalized(n, true);
    arm_tile(tile, epoch_base, &seeds, start_slot);
}

/// Immutable tier the signed-object builders sign against. `seed_*` leave
/// the base immutable all-default, so a default crate `Immutable` matches
/// the common one the handlers read, field-for-field (fork versions + gvr
/// all zero → identical signing domains).
pub(super) fn seed_immutable(_tile: &BeaconStateTile) -> Immutable {
    Immutable::default()
}

pub(super) fn keyed_tile_at(start_slot: Slot) -> BeaconStateTile {
    let mut tile = make_tile();
    seed_tile_with_keys(&mut tile, 4, start_slot);
    tile
}

/// A wins the equal-weight root tie-break, regardless of import order.
pub(super) const A_ROOT: B256 = [0xAA; 32];

pub(super) const B_ROOT: B256 = [0x0B; 32];

/// Decision slots for a head in epoch 2: `start(2) - 1` and `start(1) - 1`.
pub(super) const CURRENT_DECISION_SLOT: Slot = 63;

pub(super) const PREVIOUS_DECISION_SLOT: Slot = 31;

#[derive(Debug, PartialEq, Eq)]
pub(super) struct StatusHead {
    pub(super) root: B256,
    pub(super) slot: Slot,
    pub(super) optimistic: bool,
    pub(super) roots: Option<HeadRoots>,
    pub(super) payload: PayloadResolution,
}

pub(super) struct Published(pub(super) Vec<BeaconStateEvent>);

impl Published {
    pub(super) fn drain(sink: &mut SpineAdapter<SilverSpine>) -> Self {
        let mut events = Vec::new();
        sink.consume(|event: BeaconStateEvent, _| events.push(event));
        Self(events)
    }

    pub(super) fn heads(&self) -> Vec<StatusHead> {
        self.0
            .iter()
            .filter_map(|event| match event {
                BeaconStateEvent::Status {
                    ssz, head_optimistic, head_roots, head_payload, ..
                } => Some(StatusHead {
                    root: *StatusView::head_root(ssz),
                    slot: StatusView::head_slot(ssz),
                    optimistic: *head_optimistic,
                    roots: *head_roots,
                    payload: *head_payload,
                }),
                _ => None,
            })
            .collect()
    }

    pub(super) fn changes(&self) -> Vec<HeadChange> {
        self.0
            .iter()
            .filter_map(|event| match event {
                BeaconStateEvent::Status { head_change, .. } => Some(*head_change),
                _ => None,
            })
            .collect()
    }

    pub(super) fn wall_slots(&self) -> Vec<Slot> {
        self.0
            .iter()
            .filter_map(|event| match event {
                BeaconStateEvent::Status { wall_slot, .. } => Some(*wall_slot),
                _ => None,
            })
            .collect()
    }

    pub(super) fn transitions(&self) -> Vec<bool> {
        self.0
            .iter()
            .filter_map(|event| match event {
                BeaconStateEvent::Status { epoch_transition, .. } => Some(*epoch_transition),
                _ => None,
            })
            .collect()
    }

    pub(super) fn reorgs(&self) -> Vec<Slot> {
        self.0
            .iter()
            .filter_map(|event| match event {
                BeaconStateEvent::Reorg { lca_slot } => Some(*lca_slot),
                _ => None,
            })
            .collect()
    }

    pub(super) fn gaps(&self) -> Vec<(Slot, Slot, B256)> {
        self.0
            .iter()
            .filter_map(|event| match *event {
                BeaconStateEvent::SyncGap { parent_slot, child_slot, child_root } => {
                    Some((parent_slot, child_slot, child_root))
                }
                _ => None,
            })
            .collect()
    }

    pub(super) fn last_head(&self) -> StatusHead {
        self.heads().pop().expect("expected a published head")
    }
}

/// Synthetic fork-choice setup with spine injection and publication capture.
/// `crank` runs the tile loop; setup helpers also call tile methods directly.
pub(super) struct HeadRig {
    pub(super) sink: SpineAdapter<SilverSpine>,
    pub(super) adapter: SpineAdapter<SilverSpine>,
    pub(super) tile: BeaconStateTile,
    pub(super) anchor: StateId,
    pub(super) gossip: GossipProducer,
    pub(super) _rpc: TProducer,
    pub(super) _spine: TestSpine,
}

impl HeadRig {
    /// Anchored at slot 70 (epoch 2) and cranked once, so every cursor has
    /// snapped and the startup Status is behind us.
    pub(super) fn new() -> Self {
        const ANCHOR_SLOT: Slot = 70;
        let (mut tile, gossip, rpc, mut spine, adapter) = tile_with_producers(ANCHOR_SLOT);
        seed_tile(&mut tile, 8, ANCHOR_SLOT);
        tile.sync_target = SyncUpdate::Following;
        let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
        sink.consume(|_: BeaconStateEvent, _| {});

        // Distinct anchor roots expose accidental reads from a child's history.
        let anchor = {
            let base = tile.states.last_applied();
            let mut g = tile.states.owner().write();
            let mut w = g.block_roots.roll_from(base.block_roots_idx);
            w.set(PREVIOUS_DECISION_SLOT as u32, ANCHOR_PREVIOUS);
            w.set(CURRENT_DECISION_SLOT as u32, ANCHOR_CURRENT);
            StateId { block_roots_idx: w.commit(), ..base }
        };
        let unsent = tile.states.adopt(anchor);
        tile.states.publish(unsent);
        let cp = Checkpoint { epoch: 0, root: ANCHOR_ROOT };
        tile.fork_choice = ForkChoice::init(
            cp,
            cp,
            ANCHOR_SLOT,
            ANCHOR_ROOT,
            ANCHOR_STATE_ROOT,
            AnchorPayload::PreGloas([0u8; 32]),
            anchor,
            8,
            tile.spec.gloas_fork_epoch,
        );
        tile.last_announced = LastAnnounced::new(ANCHOR_SLOT, ANCHOR_ROOT);
        let mut rig = Self { sink, adapter, tile, anchor, gossip, _rpc: rpc, _spine: spine };
        let _ = rig.crank();
        rig
    }

    pub(super) fn crank(&mut self) -> Published {
        self.tile.loop_body(&mut self.adapter);
        self.drain()
    }

    pub(super) fn drain(&mut self) -> Published {
        Published::drain(&mut self.sink)
    }

    /// Builds a synthetic state with distinct roots at the two decision slots.
    pub(super) fn post_state(
        &mut self,
        parent: StateId,
        block_root: B256,
        slot: Slot,
        previous: B256,
        current: B256,
    ) -> StateId {
        let mut g = self.tile.states.owner().write();
        let mut sw = g.slot_states.roll_from(parent.slot_idx);
        sw.state_mut().slot = slot;
        sw.state_mut().latest_block_root = block_root;
        let slot_idx = sw.commit();
        let mut w = g.block_roots.roll_from(parent.block_roots_idx);
        w.set(PREVIOUS_DECISION_SLOT as u32, previous);
        w.set(CURRENT_DECISION_SLOT as u32, current);
        let block_roots_idx = w.commit();
        StateId { slot_idx, block_roots_idx, ..parent }
    }

    /// Seeds fork choice and runs the accept notification without parsing a
    /// block or executing its state transition.
    pub(super) fn import(
        &mut self,
        block_root: B256,
        slot: Slot,
        previous: B256,
        current: B256,
    ) -> StateId {
        let anchor = self.anchor;
        self.import_child(block_root, slot, ANCHOR_ROOT, anchor, previous, current)
    }

    pub(super) fn import_child(
        &mut self,
        block_root: B256,
        slot: Slot,
        parent_root: B256,
        parent_state: StateId,
        previous: B256,
        current: B256,
    ) -> StateId {
        let payload = PayloadAxis {
            bid_block_hash: [0u8; 32],
            parent_status: PayloadStatus::Full,
            verified: true,
            is_gloas: false,
        };
        self.import_node(block_root, slot, parent_root, parent_state, previous, current, payload)
    }

    pub(super) fn import_gloas(
        &mut self,
        block_root: B256,
        slot: Slot,
        previous: B256,
        current: B256,
        payload_verified: bool,
    ) -> StateId {
        let payload = PayloadAxis {
            bid_block_hash: block_root,
            parent_status: PayloadStatus::Full,
            verified: payload_verified,
            is_gloas: true,
        };
        let anchor = self.anchor;
        self.import_node(block_root, slot, ANCHOR_ROOT, anchor, previous, current, payload)
    }

    /// A verified Gloas block extending `parent_root`'s empty payload.
    pub(super) fn import_empty_child(
        &mut self,
        block_root: B256,
        slot: Slot,
        parent_root: B256,
        parent_state: StateId,
        previous: B256,
        current: B256,
    ) -> StateId {
        let payload = PayloadAxis {
            bid_block_hash: block_root,
            parent_status: PayloadStatus::Empty,
            verified: true,
            is_gloas: true,
        };
        self.import_node(block_root, slot, parent_root, parent_state, previous, current, payload)
    }

    pub(super) fn import_node(
        &mut self,
        block_root: B256,
        slot: Slot,
        parent_root: B256,
        parent_state: StateId,
        previous: B256,
        current: B256,
        payload: PayloadAxis,
    ) -> StateId {
        let state_id = self.post_state(parent_state, block_root, slot, previous, current);
        let anchor_cp = Checkpoint { epoch: 0, root: ANCHOR_ROOT };
        self.tile.fork_choice.on_block(BlockImport {
            slot,
            block_root,
            state_root: state_root_of(block_root),
            parent_root,
            execution_block_hash: block_root,
            justified: anchor_cp,
            unrealized_justified: anchor_cp,
            unrealized_finalized: anchor_cp,
            state_id,
            bid_block_hash: payload.bid_block_hash,
            parent_payload_status: payload.parent_status,
            payload_verified: payload.verified,
            is_gloas: payload.is_gloas,
            timely: true,
            ptc_timely: true,
            proposer_index: 0,
        });
        *self.tile.states.last_applied_mut() = state_id;
        self.tile.recompute_head(|_| {});
        self.tile.publish_status(&mut self.adapter.producers);
        state_id
    }

    /// An envelope as gossip hands it to the EL, its verdict outstanding.
    pub(super) fn envelope_awaiting_verdict(&mut self, block_root: B256, slot: Slot) {
        let len = SIGNED_EXECUTION_PAYLOAD_ENVELOPE_MIN;
        let mut reservation = self.gossip.reserve(len, true).expect("reserve");
        reservation.increment_offset(len);
        let read = self.tile.reader.acquire_in::<routes::EnvelopeCaches>(reservation.read());
        self.gossip.loop_start();
        let meta = EnvelopeMeta::new(slot, EnvelopeArrival::Network(BlockSource::Rpc));
        let verdict = EnvelopeBlocker::Verdict(block_root);
        self.tile.pending_envelopes.park(verdict, silver_common::Pending { read, meta });
    }

    pub(super) fn verdict(&mut self, block_root: B256, status: PayloadValidationStatus) {
        self.sink.produce(EngineResp::NewPayload(EngineNewPayloadResp {
            block_root,
            status,
            latest_valid_hash: None,
        }));
    }

    /// The payload hashed correctly and failed execution on the anchor's.
    pub(super) fn execution_failure(&mut self, block_root: B256) {
        self.sink.produce(EngineResp::NewPayload(EngineNewPayloadResp {
            block_root,
            status: PayloadValidationStatus::Invalid,
            latest_valid_hash: Some([0u8; 32]),
        }));
    }

    /// Sends the FCU an import would send and answers it as the EL would.
    pub(super) fn fcu_verdict(&mut self, status: PayloadValidationStatus) {
        let request = self.tile.fork_choice.fcu_request();
        self.sink.produce(EngineResp::Fcu(EngineFcuResp {
            block_root: request.block_root,
            status,
            latest_valid_hash: Some(request.head_block_hash),
        }));
    }

    pub(super) fn execution_status(&self, block_root: B256) -> ExecutionStatus {
        self.tile.fork_choice.block(&block_root).expect("imported").execution_status
    }

    pub(super) fn advance_to_slot(&mut self, slot: Slot) {
        self.tile.ticker.set_since_genesis_ms(slot * 12_000);
    }

    /// Bypasses gossip validation and supplies the recomputation normally
    /// performed after committing PTC votes.
    pub(super) fn ptc_majority(&mut self, block_root: B256) {
        let positions = [u64::MAX; PTC_MASK_WORDS];
        let votes = PayloadVotes { block_root, positions, present: true, da: true };
        self.tile.fork_choice.record_ptc_votes(&votes);
        self.tile.recompute_head(|_| {});
    }

    pub(super) fn vote_for(&mut self, block_root: B256, validators: std::ops::Range<u32>) {
        self.vote(block_root, validators, 71, true);
    }

    /// Slot-72 votes can distinguish the slot-71 block's empty/full payload.
    pub(super) fn vote_on_payload(
        &mut self,
        block_root: B256,
        validators: std::ops::Range<u32>,
        present: bool,
    ) {
        self.vote(block_root, validators, 72, present);
    }

    fn vote(
        &mut self,
        block_root: B256,
        validators: std::ops::Range<u32>,
        attestation_slot: Slot,
        payload_present: bool,
    ) {
        let n = self.tile.head_validator_count();
        let validators = validators.collect::<Vec<_>>();
        self.tile.fork_choice.record_votes(
            &VoteTarget { block_root, target_epoch: 2, attestation_slot, payload_present },
            &validators,
            n,
        );
    }
}

/// Distinct roots expose snapshots that mix metadata from different forks.
pub(super) const A_PREVIOUS: B256 = [0xA1; 32];

pub(super) const A_CURRENT: B256 = [0xA2; 32];

pub(super) const B_PREVIOUS: B256 = [0xB1; 32];

pub(super) const B_CURRENT: B256 = [0xB2; 32];

pub(super) const ANCHOR_PREVIOUS: B256 = [0x71; 32];

pub(super) const ANCHOR_CURRENT: B256 = [0x72; 32];

pub(super) fn insert_attester_slashing(block: &mut Vec<u8>, slashing: &[u8]) {
    let list = [&4u32.to_le_bytes()[..], slashing].concat();
    for field in [208, 212, 216, 380, 384, 388, 392] {
        let at = BODY + field;
        let offset = u32::from_le_bytes(block[at..at + 4].try_into().unwrap());
        put_u32(block, at, offset as usize + list.len());
    }
    let at = BODY + BEACON_BLOCK_BODY_FIXED;
    block.splice(at..at, list);
}

/// The tile reads gossip blocks out of its own tcache, so a test buffer has
/// to be published there to be readable back as `apply_block` sees it.
pub(super) fn publish_block_bytes(producer: &mut TProducer, bytes: &[u8]) -> (Vec<u8>, TCacheRead) {
    let mut r = producer.reserve(bytes.len().max(1), true).expect("reserve");
    // An empty block leaves its one-byte record uncommitted.
    let read = r.descriptor();
    if let Ok(buf) = r.buffer() {
        buf[..bytes.len()].copy_from_slice(bytes);
    }
    r.increment_offset(bytes.len());
    producer.loop_start();
    (bytes.to_vec(), read)
}

pub(super) struct Sink;

impl Tile<SilverSpine> for Sink {
    fn loop_body(&mut self, _: &mut SpineAdapter<SilverSpine>) {}
}

pub(super) fn anchor_child(block_root: B256, state_id: StateId) -> BlockImport {
    let anchor_cp = Checkpoint { epoch: 0, root: ANCHOR_ROOT };
    BlockImport {
        slot: 11,
        block_root,
        state_root: state_root_of(block_root),
        parent_root: ANCHOR_ROOT,
        execution_block_hash: [0u8; 32],
        justified: anchor_cp,
        unrealized_justified: anchor_cp,
        unrealized_finalized: anchor_cp,
        state_id,
        bid_block_hash: [0u8; 32],
        parent_payload_status: PayloadStatus::Full,
        payload_verified: true,
        is_gloas: false,
        timely: true,
        ptc_timely: true,
        proposer_index: 0,
    }
}

/// The fixtures sign under Fulu from genesis; mainnet's fork schedule would
/// put a Phase0 domain on their signatures.
#[cfg(feature = "ef_tests")]
pub(super) fn fulu_from_genesis() -> SpecConfig {
    SpecConfig { fulu_fork_epoch: 0, ..SpecConfig::mainnet() }
}

/// `pre`, `blocks_0` and `post` of a mainnet Fulu sanity fixture, decompressed.
#[cfg(feature = "ef_tests")]
pub(super) fn sanity_fixture(name: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    sanity_fixture_of("fulu", name)
}

#[cfg(feature = "ef_tests")]
pub(super) fn sanity_fixture_of(fork: &str, name: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("consensus-spec-tests/tests")
        .join(silver_preset::PRESET_BASE)
        .join(fork)
        .join("sanity/blocks/pyspec_tests")
        .join(name);
    let read = |file: &str| {
        let path = dir.join(file);
        let raw = fs::read(&path)
            .unwrap_or_else(|e| panic!("{}: {e} (run `just ef-tests-download`)", path.display()));
        snap::Decoder::new()
            .decompress_vec(&raw)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    };
    (read("pre.ssz_snappy"), read("blocks_0.ssz_snappy"), read("post.ssz_snappy"))
}

pub(super) struct TestSpine {
    pub(super) spine: Box<SilverSpine>,
    _dir: ShmemDir,
}

/// Tile (seed separately) plus a spine + adapter, so tests can drive
/// `buffer_orphan`, which produces into `adapter.producers`. The spine is
/// returned to keep it alive for the adapter.
pub(super) fn tile_with_producers(
    wall_slot: u64,
) -> (BeaconStateTile, GossipProducer, TProducer, TestSpine, SpineAdapter<SilverSpine>) {
    tile_with_producers_on(wall_slot, BeaconState::empty_test(0), SpecConfig::mainnet())
}

pub(super) fn tile_with_producers_on(
    wall_slot: u64,
    state: BeaconState,
    spec: SpecConfig,
) -> (BeaconStateTile, GossipProducer, TProducer, TestSpine, SpineAdapter<SilverSpine>) {
    let (tile, gp, rp, _replay) = make_tile_with_producers(wall_slot, state, spec);
    let (spine, adapter) = spine_adapter(&tile);
    (tile, gp, rp, spine, adapter)
}

/// A spine plus the tile's adapter on it, so tests can hand `adapter.producers`
/// to methods that produce. The spine is returned to keep the adapter alive.
pub(super) fn spine_adapter(tile: &BeaconStateTile) -> (TestSpine, SpineAdapter<SilverSpine>) {
    let dir = ShmemDir::new().expect("temp base");
    let mut spine = Box::new(SilverSpine::new_with_base_dir(dir.path(), None));
    let adapter = SpineAdapter::connect_tile(tile, &mut spine);
    (TestSpine { spine, _dir: dir }, adapter)
}

/// Signed block just well-formed enough to reach the parent lookup: the
/// message's slot sits at [100..108), its proposer at [108..116) and its
/// parent root at [116..148).
pub(super) fn empty_block_at(slot: u64, proposer_index: u64, parent_root: B256) -> Vec<u8> {
    let mut bytes = empty_block();
    bytes[100..108].copy_from_slice(&slot.to_le_bytes());
    bytes[108..116].copy_from_slice(&proposer_index.to_le_bytes());
    bytes[116..148].copy_from_slice(&parent_root);
    sign_block(&mut bytes);
    bytes
}

/// Signs with the key `seed_tile_with_keys` gives the block's proposer, under
/// the all-default signing domain of `seed_immutable`.
pub(super) fn sign_block(bytes: &mut [u8]) {
    let body = SignedBeaconBlockView::body(bytes);
    let offsets = BodyOffsets::validated(body, BodyFork::Fulu).unwrap();
    let proposer_index = SignedBeaconBlockView::proposer_index(bytes);
    let header = BeaconBlockHeader {
        slot: SignedBeaconBlockView::slot(bytes),
        proposer_index,
        parent_root: *SignedBeaconBlockView::parent_root(bytes),
        state_root: *SignedBeaconBlockView::state_root(bytes),
        body_root: HashedBody::of(&offsets).root,
    };
    let domain = bls::compute_domain(bls::DOMAIN_BEACON_PROPOSER, [0; 4], &[0; 32]);
    let signing_root = bls::compute_signing_root(&hash_tree_root_block_header(&header), &domain);
    let key = proposer_index as usize % test_signing::PRIVKEY_HEX.len();
    bytes[4..100].copy_from_slice(&test_signing::sign(key, &signing_root));
}

pub(super) fn live_block_response(ssz: TCacheRead) -> RpcInbound {
    RpcInbound::Response(RpcResponseInbound {
        application_id: RequestId { kind: DataKind::Block, origin: Origin::Live, seq: 0 }.into(),
        stream_id: TEST_STREAM_ID,
        requested_range: None,
        response: RpcResponse::BeaconBlock {
            fork_digest: [0u8; 4],
            ssz: typed::Read::produced(ssz),
        },
    })
}

pub(super) fn missing_blocks(sink: &mut SpineAdapter<SilverSpine>) -> Vec<(B256, u64)> {
    let mut needs = Vec::new();
    sink.consume(|need: SyncNeed, _| {
        if let SyncNeed::Missing { root, slot, kind: DataKind::Block, .. } = need {
            needs.push((root, slot));
        }
    });
    needs
}

pub(super) fn unscheduled(slot: Slot, proposer_index: u64) -> ProposerSlot {
    ProposerSlot { slot, proposer_index, scheduled: false }
}

pub(super) fn scheduled(slot: Slot, proposer_index: u64) -> ProposerSlot {
    ProposerSlot { slot, proposer_index, scheduled: true }
}

/// Signed envelope just well-formed enough to reach the block lookup: the
/// wrapper declares its 100B prefix at [0..4), the message declares its own
/// (empty) payload region at [100..108), and `beacon_block_root` sits at
/// [116..148).
pub(super) fn rpc_envelope(
    producer: &mut TProducer,
    block_root: B256,
) -> silver_common::TCacheRead {
    let mut bytes = vec![0u8; SIGNED_EXECUTION_PAYLOAD_ENVELOPE_MIN];
    bytes[0..4].copy_from_slice(&100u32.to_le_bytes());
    let envelope_fixed = EXECUTION_PAYLOAD_ENVELOPE_MIN as u32;
    bytes[100..104].copy_from_slice(&envelope_fixed.to_le_bytes());
    bytes[104..108].copy_from_slice(&envelope_fixed.to_le_bytes());
    bytes[116..148].copy_from_slice(&block_root);
    let mut r = producer.reserve(bytes.len(), true).expect("reserve");
    if let Ok(buf) = r.buffer() {
        buf[..bytes.len()].copy_from_slice(&bytes);
    }
    r.increment_offset(bytes.len());
    let read = r.read();
    producer.loop_start();
    read
}

pub(super) fn write_ssz(producer: &mut TProducer, ssz: &[u8]) -> silver_common::TCacheRead {
    let read = producer.write_with(ssz.len(), |buf| buf.copy_from_slice(ssz)).expect("reserve");
    producer.loop_start();
    read
}

/// IndexedAttestation with `attesting_indices = indices`, zero sig — for
/// structural / state-derived reject tests only.
pub(super) fn build_ia_with_indices(target_epoch: u64, bbr_marker: u8, indices: &[u64]) -> Vec<u8> {
    let mut buf = vec![0u8; 228 + indices.len() * 8];
    buf[0..4].copy_from_slice(&228u32.to_le_bytes());
    buf[20] = bbr_marker;
    buf[92..100].copy_from_slice(&target_epoch.to_le_bytes());
    for (i, &vi) in indices.iter().enumerate() {
        buf[228 + i * 8..228 + (i + 1) * 8].copy_from_slice(&vi.to_le_bytes());
    }
    buf
}

pub(super) fn wrap_attester_slashing(ia1: &[u8], ia2: &[u8]) -> Vec<u8> {
    let off1: u32 = 8;
    let off2: u32 = off1 + ia1.len() as u32;
    let mut buf = Vec::with_capacity(8 + ia1.len() + ia2.len());
    buf.extend_from_slice(&off1.to_le_bytes());
    buf.extend_from_slice(&off2.to_le_bytes());
    buf.extend_from_slice(ia1);
    buf.extend_from_slice(ia2);
    buf
}

/// The slashings, exits and credential changes a block may carry on `state`.
pub(super) fn selected(tile: &BeaconStateTile, state: StateId) -> (Selection, Vec<u8>, Vec<u8>) {
    let (mut slashings, mut exits, mut changes) = Default::default();
    let view = tile.states.read_view(state);
    tile.operation_pools.select(&tile.spec, &view, &mut slashings, &mut exits, &mut changes);
    (slashings, exits, changes)
}

pub(super) fn pooled(
    tile: &BeaconStateTile,
) -> (Vec<[u8; PROPOSER_SLASHING_SIZE]>, Option<Vec<u8>>) {
    let (selection, ..) = selected(tile, tile.canonical_state_id());
    let proposer_slashings = selection.proposer_slashings().as_chunks().0.to_vec();
    let attester_slashing = selection.attester_slashings().get(size_of::<u32>()..);
    (proposer_slashings, attester_slashing.map(<[u8]>::to_vec))
}

/// Locate `(slot, committee_index, pos_in_committee, committee_size)` for
/// `validator` in epoch 0.
pub(super) fn find_committee_for(
    tile: &BeaconStateTile,
    validator: u32,
) -> (Slot, usize, usize, usize) {
    let view = tile.states.read_view(tile.canonical_state_id());
    let mut indices = Vec::new();
    let shuffling = stf::EpochShuffling::from_state(&view, 0, &mut indices);
    for s in 0..SLOTS_PER_EPOCH {
        for ci in 0..shuffling.committees_per_slot {
            let c = shuffling.committee(s, ci);
            if let Some(pos) = c.iter().position(|&v| v == validator) {
                return (s, ci, pos, c.len());
            }
        }
    }
    panic!("validator {validator} in some committee")
}

pub(super) fn find_committee_for_vi0(tile: &BeaconStateTile) -> (Slot, usize, usize, usize) {
    find_committee_for(tile, 0)
}

/// Spec `compute_subnet_for_attestation`, recomputed independently of the
/// production helper.
pub(super) fn expected_subnet(tile: &BeaconStateTile, slot: Slot, ci: usize) -> u64 {
    let view = tile.states.read_view(tile.canonical_state_id());
    let mut indices = Vec::new();
    let shuffling = stf::EpochShuffling::from_state(&view, slot / SLOTS_PER_EPOCH, &mut indices);
    let cps = shuffling.committees_per_slot;
    (cps as u64 * (slot % SLOTS_PER_EPOCH) + ci as u64) % 64
}

pub(super) fn build_agg_for_vi0(tile: &BeaconStateTile) -> Vec<u8> {
    build_agg_for_vi0_voting(tile, tile.head_block_root())
}

pub(super) fn build_agg_for_vi0_voting(tile: &BeaconStateTile, beacon_block_root: B256) -> Vec<u8> {
    let imm = seed_immutable(tile);
    let target_root = tile.head_block_root();
    let (slot, ci, pos, csize) = find_committee_for_vi0(tile);
    test_signing::sign_aggregate_and_proof(
        0,
        0,
        slot,
        slot / SLOTS_PER_EPOCH,
        beacon_block_root,
        target_root,
        ci,
        pos,
        csize,
        &imm,
    )
}

/// Slot processing records the anchor under its header root, so fork choice
/// must name it the same way for decision roots to agree after an advance.
pub(super) fn anchor_at_header_root(tile: &mut BeaconStateTile) -> B256 {
    let base = tile.states.last_applied();
    let (root, anchor) = {
        let mut g = tile.states.owner().write();
        let mut sw = g.slot_states.roll_from(base.slot_idx);
        let state = sw.state_mut();
        state.latest_block_header.state_root = ANCHOR_STATE_ROOT;
        let root = hash_tree_root_block_header(&state.latest_block_header);
        state.latest_block_root = root;
        (root, StateId { slot_idx: sw.commit(), ..base })
    };
    let unsent = tile.states.adopt(anchor);
    tile.states.publish(unsent);
    let cp = Checkpoint { epoch: 0, root };
    let slot = tile.states.slot_state(anchor).slot;
    let validators = tile.head_validator_count();
    tile.fork_choice = ForkChoice::init(
        cp,
        cp,
        slot,
        root,
        ANCHOR_STATE_ROOT,
        AnchorPayload::PreGloas([0u8; 32]),
        anchor,
        validators,
        tile.spec.gloas_fork_epoch,
    );
    root
}

pub(super) fn gossip_att_msg(
    producer: &mut GossipProducer,
    att: &[u8; SINGLE_ATT_SIZE],
    subnet: u64,
) -> NewGossipMsg {
    gossip_msg(producer, att, GossipTopic::BeaconAttestation(subnet))
}

/// Build a signed single attestation for `validator` voting the anchor,
/// signed with `sk_idx` (== validator for a genuine one).
pub(super) fn batched_att(
    tile: &BeaconStateTile,
    sk_idx: usize,
    validator: u32,
) -> ([u8; SINGLE_ATT_SIZE], u64) {
    let imm = seed_immutable(tile);
    let bbr = tile.head_block_root();
    let (slot, ci, _, _) = find_committee_for(tile, validator);
    let subnet = expected_subnet(tile, slot, ci);
    let buf = test_signing::sign_single_attestation(
        sk_idx,
        validator as u64,
        ci as u64,
        slot,
        bbr,
        slot / SLOTS_PER_EPOCH,
        bbr,
        &imm,
    );
    (buf, subnet)
}

pub(super) fn node_weight(tile: &BeaconStateTile, root: B256) -> u64 {
    tile.fork_choice.weight(&root)
}

pub(super) fn voted_weight(tile: &mut BeaconStateTile, root: B256) -> u64 {
    tile.recompute_head(|_| {});
    node_weight(tile, root)
}

pub(super) const F_ROOT: B256 = [0x0F; 32];

pub(super) const D_ROOT: B256 = [0x0D; 32];

pub(super) const F2_ROOT: B256 = [0xF2; 32];

/// Three forks off the anchor, ready for `maybe_finalize` to promote F:
/// F (finality target, child of anchor), D (head, child of F), F2 (sibling of
/// F, pruned). Each bundle copies its parent's and re-points the rolled
/// tiers (slot + balances + block roots; the others shared).
pub(super) struct ThreeForks {
    pub(super) tile: BeaconStateTile,
    pub(super) f2_id: StateId,
    pub(super) d_id: StateId,
}

impl ThreeForks {
    fn roll(&mut self, parent: StateId, slot: Slot, root: B256) -> StateId {
        let mut g = self.tile.states.owner().write();
        let balances_idx = g.balances.roll_from(parent.balances_idx).commit();
        let mut sw = g.slot_states.roll_from(parent.slot_idx);
        sw.state_mut().slot = slot;
        sw.state_mut().latest_block_root = root;
        let slot_idx = sw.commit();
        // Slot zero is a synthetic marker for detecting reads from the
        // wrong bundle after finalization.
        let mut w = g.block_roots.roll_from(parent.block_roots_idx);
        w.set((slot % SLOTS_PER_HISTORICAL_ROOT as u64) as u32, root);
        w.set(0, root);
        let block_roots_idx = w.commit();
        StateId { balances_idx, slot_idx, block_roots_idx, ..parent }
    }

    fn node(
        &mut self,
        slot: Slot,
        block_root: B256,
        parent_root: B256,
        cp: Checkpoint,
        id: StateId,
    ) {
        self.tile.fork_choice.on_block(BlockImport {
            slot,
            block_root,
            state_root: state_root_of(block_root),
            parent_root,
            execution_block_hash: payload_hash_of(block_root),
            justified: cp,
            unrealized_justified: cp,
            unrealized_finalized: cp,
            state_id: id,
            bid_block_hash: payload_hash_of(block_root),
            parent_payload_status: PayloadStatus::Full,
            payload_verified: true,
            is_gloas: false,
            timely: true,
            ptc_timely: true,
            proposer_index: 0,
        });
    }

    pub(super) fn new() -> Self {
        let mut tile = make_tile();
        seed_tile(&mut tile, 4, 0);
        let anchor_id = tile.states.last_applied();
        let mut forks = Self { tile, f2_id: anchor_id, d_id: anchor_id };
        let f_cp = Checkpoint { epoch: 0, root: F_ROOT };

        let f_id = forks.roll(anchor_id, 1, F_ROOT);
        forks.d_id = forks.roll(f_id, 2, D_ROOT);
        forks.f2_id = forks.roll(anchor_id, 1, F2_ROOT);

        // Insert F2 first so its idx is below F's — fork choice's `prune`
        // only drops the prefix below the finalized node, so the sibling has
        // to live ahead of the to-be-finalized node to be reclaimed.
        forks.node(1, F2_ROOT, ANCHOR_ROOT, Checkpoint::default(), forks.f2_id);
        forks.node(1, F_ROOT, ANCHOR_ROOT, f_cp, f_id);
        forks.node(2, D_ROOT, F_ROOT, f_cp, forks.d_id);

        // Head is D; finality target is F.
        let unsent = forks.tile.states.adopt(forks.d_id);
        forks.tile.fork_choice.set_finalized_checkpoint(f_cp);
        // Republish so the seqlock control matches the new head.
        forks.tile.states.publish(unsent);
        forks
    }

    pub(super) fn block_roots(&self, id: StateId, slots: &[Slot]) -> Vec<B256> {
        let view = self.tile.states.read_view(id);
        slots.iter().map(|&s| view.block_roots.at_slot(s)).collect()
    }

    /// A block staged on its data columns: STF committed to `id`, not in
    /// fork choice.
    pub(super) fn stage(
        &mut self,
        producer: &mut TProducer,
        root: B256,
        parent_root: B256,
        parent: StateId,
        slot: Slot,
    ) -> StateId {
        let id = self.roll(parent, slot, root);
        let Pending { read: ssz, .. } = gossip_pending(&mut self.tile, producer, slot);
        let parsed = ParsedBlock {
            header: BeaconBlockHeader {
                slot,
                proposer_index: 0,
                parent_root,
                state_root: [0u8; 32],
                body_root: [0u8; 32],
            },
            block_root: root,
            has_data_columns: true,
            parent_state_id: parent,
            fork: BlockFork::Fulu { payload_roots: Default::default() },
            parent_payload_status: PayloadStatus::Full,
        };
        self.tile.pending_blocks.stage(StagedBlock::with_state_id(
            parsed,
            id,
            ssz,
            BlockSource::Gossip,
            BlockVotes::default(),
        ));
        id
    }
}

pub(super) struct GossipPublications {
    pub(super) events: Vec<BeaconStateEvent>,
    pub(super) relayed: Vec<(GossipTopic, Vec<u8>)>,
    pub(super) originated: Vec<(GossipTopic, Vec<u8>)>,
    pub(super) invalid_msgs: usize,
}

impl GossipPublications {
    pub(super) fn drain(
        sink: &mut SpineAdapter<SilverSpine>,
        gossip: &mut TestReader,
        handoff: &mut TestReader,
    ) -> Self {
        let mut events = Vec::new();
        let mut originated = Vec::new();
        sink.consume(|event: BeaconStateEvent, _| {
            if let BeaconStateEvent::PublishSlashing { kind, ssz } = event {
                let bytes = handoff.acquire(ssz);
                let ssz = bytes.buffer().expect("originated bytes").0.to_vec();
                originated.push((kind.topic(), ssz));
            }
            events.push(event)
        });
        let mut relayed = Vec::new();
        let mut invalid_msgs = 0;
        sink.consume(|event: PeerEvent, _| match event {
            PeerEvent::SendGossip { topic, ssz, .. } => {
                let bytes = gossip.acquire(ssz);
                relayed.push((topic, bytes.buffer().expect("relayed bytes readable").0.to_vec()));
            }
            PeerEvent::P2pGossipInvalidMsg { .. } => invalid_msgs += 1,
            _ => {}
        });
        Self { events, relayed, originated, invalid_msgs }
    }

    pub(super) fn relayed_votes(&self) -> usize {
        let is_vote = |topic| {
            matches!(
                topic,
                GossipTopic::BeaconAttestation(_) | GossipTopic::BeaconAggregateAndProof
            )
        };
        self.relayed.iter().filter(|(topic, _)| is_vote(*topic)).count()
    }

    pub(super) fn verdicts(&self) -> Vec<LocalGossipResult> {
        self.events
            .iter()
            .filter_map(|event| match *event {
                BeaconStateEvent::LocalGossipVerdict { result, .. } => Some(result),
                _ => None,
            })
            .collect()
    }
}

pub(super) fn slash_head(tile: &mut BeaconStateTile, validator: u32) {
    let head = tile.canonical_state_id();
    let validators = {
        let mut state = tile.states.owner().write();
        let mut registry = state.validators.roll_from(head.validators_idx);
        registry.set_slashed(validator, true);
        registry.commit()
    };
    for id in tile.fork_choice.live_state_ids_mut() {
        if *id == head {
            id.validators_idx = validators;
        }
    }
    if tile.states.last_applied() == head {
        tile.states.last_applied_mut().validators_idx = validators;
    }
}

pub(super) fn non_block_relays(adapter: &mut SpineAdapter<SilverSpine>) -> Vec<GossipTopic> {
    let mut topics = Vec::new();
    adapter.consume(|event: PeerEvent, _| {
        if let PeerEvent::SendGossip { topic, .. } = event {
            topics.push(topic);
        }
    });
    topics
}

pub(super) fn assert_non_block_relay(
    tile: &mut BeaconStateTile,
    gossip: &mut GossipProducer,
    bytes: &[u8],
    topic: GossipTopic,
) {
    let (_spine, mut adapter) = spine_adapter(tile);
    adapter.consume(|_: PeerEvent, _| {});
    let msg = gossip_msg(gossip, bytes, topic);
    let msg_seq = msg.ssz.seq();
    tile.on_gossip(msg, &mut adapter.producers);
    tile.flush_votes(&mut adapter.producers);
    tile.flush_aggregates(&mut adapter.producers);
    let mut relays = Vec::new();
    adapter.consume(|event: PeerEvent, _| {
        if let PeerEvent::SendGossip { topic, ssz, .. } = event {
            relays.push((topic, ssz.seq()));
        }
    });
    assert_eq!(relays, [(topic, msg_seq)], "the relay names the message's own decompressed bytes");
}

pub(super) fn relayed(adapter: &mut SpineAdapter<SilverSpine>) -> Vec<(GossipTopic, u64)> {
    let mut relays = Vec::new();
    adapter.consume(|event: PeerEvent, _| {
        if let PeerEvent::SendGossip { topic, ssz, .. } = event {
            relays.push((topic, ssz.seq()));
        }
    });
    relays
}

pub(super) fn register_proposer(
    tile: &mut BeaconStateTile,
    validator_index: u64,
    fee_recipient: [u8; 20],
) {
    let mut encoded = [0; ProposerPreparation::SIZE];
    ProposerPreparation { validator_index, fee_recipient }.encode(&mut encoded);
    tile.proposer_settings.record_preparations(&encoded, 0);
}

pub(super) fn engine_requests(sink: &mut SpineAdapter<SilverSpine>) -> Vec<EngineReq> {
    let mut requests = Vec::new();
    sink.consume(|request: EngineReq, _| requests.push(request));
    requests
}

/// Validator 0, the seeded proposer, signs with test key 0.
/// Local only, so no sidecar bid is asked.
pub(super) fn proposal(tile: &BeaconStateTile, slot: Slot) -> Proposal {
    let randao_reveal = test_signing::sign_randao_reveal(0, slot, &Immutable::default());
    Proposal {
        slot,
        parent_root: tile.head_block_root(),
        randao_reveal,
        graffiti: [0; 32],
        bid_policy: BidPolicy { builder_boost_factor: 0, ..BidPolicy::default() },
        builder_config_hash: None,
    }
}

/// Each answer's request id and failure, `None` for a produced block.
pub(super) fn produced_blocks(
    sink: &mut SpineAdapter<SilverSpine>,
) -> Vec<(u64, Option<ProduceBlockFailure>)> {
    let mut answers = Vec::new();
    sink.consume(|response: BeaconApiResponse, _| {
        if let BeaconApiResponse::ProducedBlock { request_id, block } = response {
            answers.push((request_id, block.err()));
        }
    });
    answers
}

pub(super) fn prepared(
    tile: &mut BeaconStateTile,
    id: u64,
    payload_id: [u8; 8],
    producers: &mut Producers,
) {
    let response = EnginePreparePayloadResp { id, payload_id: Some(payload_id) };
    tile.handle_engine_response(EngineResp::PreparePayload(response), producers);
}

pub(super) fn no_payload(tile: &mut BeaconStateTile, id: u64, producers: &mut Producers) {
    let response = EngineGetPayloadResp { id, data: None };
    tile.handle_engine_response(EngineResp::GetPayload(response), producers);
}

#[cfg(feature = "ef_tests")]
pub(super) fn wei_le(wei: u128) -> [u8; 32] {
    let mut value = [0; 32];
    value[..16].copy_from_slice(&wei.to_le_bytes());
    value
}

/// Fixture validator `vi` signs with the spec's test key `vi + 1`.
#[cfg(feature = "ef_tests")]
pub(super) fn fixture_secret_key(vi: usize) -> blst::min_pk::SecretKey {
    let mut scalar = [0u8; 32];
    scalar[24..].copy_from_slice(&(vi as u64 + 1).to_be_bytes());
    blst::min_pk::SecretKey::from_bytes(&scalar).unwrap()
}

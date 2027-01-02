use std::time::{Duration, SystemTime, UNIX_EPOCH};
#[cfg(feature = "ef_tests")]
use std::{fs, path::PathBuf};

use flux::timing::Nanos;
use silver_beacon_state_data::{
    BLSPubkey, BeaconBlockHeader, BeaconState, BodyFork, BodyOffsets,
    EPOCHS_PER_SYNC_COMMITTEE_PERIOD, EpochState, EpochStateFinalized, Eth1Data, HistoricalSummary,
    Id, Immutable, PROPOSER_LOOKAHEAD_SIZE, PendingDeposit, PendingPartialWithdrawal,
    SLOTS_PER_HISTORICAL_ROOT, SYNC_COMMITTEE_SIZE, SYNC_SUBCOMMITTEE_SIZE, ShufflingId, StateView,
    SyncCommittee, TreeGroup, TreeSpec, Validator, Withdrawals, hash_tree_root_block_header,
};
use silver_common::{
    BeaconApiResponse, BidPolicy, BlockStage, EngineFcuResp, EngineGetPayloadResp,
    EngineNewPayloadResp, EnginePreparePayloadResp, EngineReq, GossipTopic, HeadChange,
    LOCAL_GOSSIP_STREAM_ID, LocalGossipFailure, LocalGossipResult, MessageId, NodeId, P2pStreamId,
    PayloadResolution, PayloadValidationStatus, PeerConnectionId, PeerEvent, Pending, PoolChange,
    ProduceBlockFailure, ProposerPreparation, RpcOffence, RpcResponseInbound, SYNC_FETCH_CEILING,
    SlotRange, StreamProtocol, SyncNeed, TCache, TCacheId, TCacheProducer, TCacheRead, TCacheTable,
    TProducer, block_root_fulu, routes,
    routes::BlockPin,
    ssz_hash::{BlockFork, HashedBody},
    ssz_view::{
        ATTESTATION_DATA_SIZE, AttestationView, BEACON_BLOCK_BODY_FIXED, BYTES_PER_KZG_COMMITMENT,
        EXECUTION_PAYLOAD_FIXED, EXECUTION_REQUESTS_FULU_FIXED, PROPOSER_SLASHING_SIZE,
        ProposerSlashingView, SIGNED_AGG_PROOF_MIN, SIGNED_BEACON_BLOCK_MIN,
        SIGNED_BLS_CHANGE_SIZE, SIGNED_EXECUTION_PAYLOAD_ENVELOPE_MIN, SIGNED_VOLUNTARY_EXIT_SIZE,
        SINGLE_ATT_SIZE, SYNC_AGGREGATE_SIZE, SignedAggregateAndProofView, SignedBeaconBlockView,
        SignedSyncCommitteeProofView, SignedVoluntaryExitView, SingleAttestationView, StatusView,
    },
    test_util::{ShmemDir, TestReader, empty_signed_envelope},
    typed,
};
#[cfg(feature = "ef_tests")]
use silver_common::{ProducedBlock, SidecarBidRequest, SidecarBidResponse};
use silver_config::EngineConfig;
use silver_slashing::{Admission, Selection};
use silver_ssz::ssz_view::{
    EXECUTION_PAYLOAD_ENVELOPE_MIN, SYNC_SUBCOMMITTEE_BITS_SIZE, SyncCommitteeContributionView,
    bitvector_word,
};

#[cfg(feature = "ef_tests")]
use super::block_production::Operations;
use super::{
    block::{ParsedBlock, StagedBlock, lookahead_proposer},
    block_production::Proposal,
    pending_blocks::{BlockArrival, BlockBlocker, ORPHAN_TIMEOUT_SLOTS, ProposerSlot},
    pending_envelopes::{EnvelopeArrival, EnvelopeBlocker, EnvelopeMeta},
    shuffling_cache::ShufflingRequest,
    *,
};
use crate::{
    counters::BeaconStateCounters,
    error::{PrecheckError, RejectReason},
    fork_choice::{
        AnchorPayload, BlockImport, PROPOSER_SCORE_BOOST_PERCENT, PTC_MASK_WORDS, PayloadAxis,
        PayloadStatus,
    },
    merkle, ssz_hash,
    stf::{self, BlockVote, BlockVotes, VoteTarget},
    test_signing,
};

const MAX_EFFECTIVE_BALANCE: u64 = 32_000_000_000;

#[cfg(feature = "ef_tests")]
mod gloas_production;
#[cfg(feature = "ef_tests")]
mod payload_preparation;

const TEST_STREAM_ID: P2pStreamId =
    P2pStreamId::new(PeerConnectionId::new(0, 0), 0, StreamProtocol::Unset, false);
const TEST_RING_BYTES: usize = 1 << 20;
const ANCHOR_ROOT: B256 = [0x01u8; 32];
/// Non-zero so the anchor has complete head metadata.
const ANCHOR_STATE_ROOT: B256 = [0xA1u8; 32];

fn state_root_of(block_root: B256) -> B256 {
    let mut r = block_root;
    r[31] = 0xFF;
    r
}

fn payload_hash_of(block_root: B256) -> B256 {
    let mut hash = block_root;
    hash[31] = 0xEE;
    hash
}

/// Byte position of the body inside a `SignedBeaconBlock`.
const BODY: usize = SIGNED_BEACON_BLOCK_MIN;

fn put_u32(b: &mut [u8], at: usize, v: usize) {
    b[at..at + 4].copy_from_slice(&(v as u32).to_le_bytes());
}

/// Smallest canonical Fulu `SignedBeaconBlock`: every list empty, the
/// execution payload at its fixed size, and every offset table pointing where
/// a strict decoder expects. Fields go in at their fixed offsets.
fn empty_block() -> Vec<u8> {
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

/// Zeroed `SignedAggregateAndProof` with the three offsets
/// `SignedAggregateAndProofView` pins and an empty, well-formed bitlist.
fn empty_aggregate() -> Vec<u8> {
    let mut buf = vec![0u8; SIGNED_AGG_PROOF_MIN + 1];
    buf[0..4].copy_from_slice(&100u32.to_le_bytes());
    buf[108..112].copy_from_slice(&108u32.to_le_bytes());
    buf[208..212].copy_from_slice(&236u32.to_le_bytes());
    buf[SIGNED_AGG_PROOF_MIN] = 0b1; // bitlist sentinel
    buf
}

fn make_tile() -> BeaconStateTile {
    make_tile_at_wall_slot(1)
}

/// Tile whose ticker reports `wall_slot` as the current slot.
fn make_tile_at_wall_slot(wall_slot: u64) -> BeaconStateTile {
    make_tile_at_wall_slot_ws(wall_slot, true)
}

fn make_tile_at_wall_slot_ws(wall_slot: u64, verify_weak_subjectivity: bool) -> BeaconStateTile {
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

struct GossipProducer {
    ssz: TProducer,
    frames: TProducer,
}

impl GossipProducer {
    fn new() -> Self {
        Self {
            ssz: TCache::producer(TCacheId::ControlProcessing, 1 << 20),
            frames: TCache::producer(TCacheId::ControlGossip, 1 << 20),
        }
    }
}

impl std::ops::Deref for GossipProducer {
    type Target = TProducer;
    fn deref(&self) -> &Self::Target {
        &self.ssz
    }
}

impl std::ops::DerefMut for GossipProducer {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.ssz
    }
}

/// Like `make_tile_at_wall_slot` but returns the gossip producer so tests
/// can write real block buffers the tile's consumer can read back.
fn make_tile_with_gossip(
    wall_slot: u64,
    state: BeaconState,
) -> (BeaconStateTile, GossipProducer, TProducer) {
    let (tile, gossip, rpc, _replay) =
        make_tile_with_producers(wall_slot, state, SpecConfig::mainnet());
    (tile, gossip, rpc)
}

/// Keeps the replay producer alive for tests that feed cached block bytes.
fn make_tile_with_producers(
    wall_slot: u64,
    state: BeaconState,
    spec: SpecConfig,
) -> (BeaconStateTile, GossipProducer, TProducer, TProducer) {
    let (tile, gossip, rpc, replay, _) = make_tile_and_caches(wall_slot, state, spec);
    (tile, gossip, rpc, replay)
}

fn tile_for_production(
    wall_slot: u64,
    state: BeaconState,
    spec: SpecConfig,
) -> (BeaconStateTile, TProducer, GossipProducer, TestSpine, SpineAdapter<SilverSpine>) {
    let (tile, gossip, _, _, boundary) = make_tile_and_caches(wall_slot, state, spec);
    let (spine, adapter) = spine_adapter(&tile);
    (tile, boundary, gossip, spine, adapter)
}

fn make_tile_and_caches(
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
fn gossip_pending(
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

fn placeholder_pubkey(i: usize) -> BLSPubkey {
    let mut pk = [0u8; 48];
    pk[..4].copy_from_slice(&(i as u32).to_le_bytes());
    pk
}

/// Epoch-tier base with the given checkpoints seeded — the harness analog of
/// a decomposed anchor.
fn epoch_base_with(justified: Checkpoint, finalized: Checkpoint) -> EpochStateFinalized {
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
fn build_seed_finalized(n: usize, real_keys: bool) -> (EpochStateFinalized, Vec<Validator>) {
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
fn arm_tile(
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
fn arm_tile_state(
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

    tile.state = owner;
    tile.shuffling_cache = ShufflingCache::with_capacity(seeds.len());
    tile.last_applied = anchor;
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

    let view = tile.state.read_view(anchor);
    tile.shuffling_cache.for_block(&view, start_slot / SLOTS_PER_EPOCH).unwrap();
}

fn seed_tile(tile: &mut BeaconStateTile, n: usize, start_slot: Slot) {
    let (epoch_base, seeds) = build_seed_finalized(n, false);
    arm_tile(tile, epoch_base, &seeds, start_slot);
}

fn seed_tile_with_keys(tile: &mut BeaconStateTile, n: usize, start_slot: Slot) {
    let (epoch_base, seeds) = build_seed_finalized(n, true);
    arm_tile(tile, epoch_base, &seeds, start_slot);
}

/// Immutable tier the signed-object builders sign against. `seed_*` leave
/// the base immutable all-default, so a default crate `Immutable` matches
/// the common one the handlers read, field-for-field (fork versions + gvr
/// all zero → identical signing domains).
fn seed_immutable(_tile: &BeaconStateTile) -> Immutable {
    Immutable::default()
}

#[test]
fn slot_advance_skip_multiple() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 10);
    tile.on_slot_start(15, |_| {});
    assert_eq!(tile.head_state_slot(), 15);
}

#[test]
fn slot_advance_noop_past_slot() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 10);
    tile.on_slot_start(5, |_| {});
    assert_eq!(tile.head_state_slot(), 10);
}

#[test]
fn slot_advance_crosses_epoch_boundary() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 30);
    tile.on_slot_start(34, |_| {});
    assert_eq!(tile.head_state_slot(), 34);
    // Crossing into epoch 1 allocated the head fork its own epoch delta.
    assert!(tile.last_applied.epoch_idx.is_some());
}

fn inline_tile_at(slot: Slot) -> BeaconStateTile {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 31);
    tile.on_slot_start(slot, |_| {});
    tile
}

#[test]
fn precomputed_epoch_matches_an_inline_advance() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 31);

    tile.epoch_start_state(tile.last_applied, 32);
    tile.on_slot_start(32, |_| {});

    assert_eq!(tile.head_state_root(), inline_tile_at(32).head_state_root());
}

#[test]
fn tick_past_the_precomputed_boundary_matches_an_inline_advance() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 31);

    tile.epoch_start_state(tile.last_applied, 32);
    tile.on_slot_start(33, |_| {});

    assert_eq!(tile.head_state_root(), inline_tile_at(33).head_state_root());
}

fn keyed_tile_at(start_slot: Slot) -> BeaconStateTile {
    let mut tile = make_tile();
    seed_tile_with_keys(&mut tile, 4, start_slot);
    tile
}

/// An empty last slot leaves the boundary to the state-advance tick: it warms
/// the next epoch's start state and, on it, the epoch after's shuffling, so
/// the slot start publishes next-epoch duties without computing either.
/// Transition, shuffle and aggregates run as separate pieces.
#[test]
fn state_advance_on_an_epoch_s_last_slot_precomputes_the_boundary() {
    let mut tile = keyed_tile_at(31);
    tile.on_state_advance(31);
    assert_eq!(tile.precomputed_epochs.state_ids_mut().count(), 0);

    let mut transition_pieces = 0;
    while tile.precomputed_epochs.state_ids_mut().count() == 0 {
        assert!(tile.boundary_precompute_step(), "epoch 1 start state not warmed");
        transition_pieces += 1;
    }
    assert!(transition_pieces > 1, "transitioned in one step");
    let start = tile.epoch_start_state(tile.last_applied, 32);
    let next = ShufflingId::from_state(&tile.state.read_view(start), 2).unwrap();
    assert!(tile.shuffling_cache.find(next).is_none(), "shuffled with the transition");

    let mut shuffle_steps = 0;
    while tile.shuffling_cache.find(next).is_none() {
        assert!(tile.boundary_precompute_step(), "epoch 2 shuffling not warmed");
        shuffle_steps += 1;
    }
    assert!(shuffle_steps > 1, "shuffled in one step");
    let shuffling = tile.shuffling_cache.find(next).unwrap();
    assert!(shuffling.committee_aggs.is_none(), "aggregated with the shuffle");

    assert!(tile.boundary_precompute_step());
    let shuffling = tile.shuffling_cache.find(next).unwrap();
    assert!(shuffling.committee_aggs.is_none(), "exposed before every slot's aggregates");

    tile.run_boundary_precompute();
    let shuffling = tile.shuffling_cache.find(next).unwrap();
    assert!(shuffling.committee_aggs.is_some(), "epoch 2 aggregates not warmed");

    tile.on_slot_start(32, |_| {});
    let mut inline = keyed_tile_at(31);
    inline.on_slot_start(32, |_| {});
    assert_eq!(tile.head_state_root(), inline.head_state_root());
}

/// Following, an epoch's last block before the state-advance tick leaves the
/// boundary to that tick. A block after it still precomputes inline.
#[test]
fn last_block_of_an_epoch_leaves_the_boundary_to_the_state_advance_tick() {
    let slot_ms = SpecConfig::mainnet().slot_duration_ms();
    for (into_slot_ms, precomputed) in [(slot_ms / 4, 0), (slot_ms - 1, 1)] {
        let mut tile = keyed_tile_at(31);
        tile.sync_target = SyncUpdate::Following;
        tile.ticker.set_since_genesis_ms(31 * slot_ms + into_slot_ms);
        let mut fork = tile.state.apply_block_view(tile.last_applied);
        fork.view.slot.state_mut().latest_block_header.slot = 31;
        tile.last_applied = fork.commit();

        tile.precompute_for_next_block();
        tile.run_boundary_precompute();
        assert_eq!(tile.precomputed_epochs.state_ids_mut().count(), precomputed, "{into_slot_ms}");

        tile.on_state_advance(31);
        tile.run_boundary_precompute();
        assert_eq!(tile.precomputed_epochs.state_ids_mut().count(), 1);
    }
}

/// A sync batch imports in one turn, so the boundary cannot wait for later
/// ones.
#[test]
fn syncing_precomputes_the_boundary_at_once() {
    let mut tile = keyed_tile_at(31);
    tile.sync_target = SyncUpdate::SyncingHead { head_slot: 400, head_root: [9; 32] };
    tile.on_state_advance(31);

    let start = tile.epoch_start_state(tile.last_applied, 32);
    let next = ShufflingId::from_state(&tile.state.read_view(start), 2).unwrap();
    assert!(tile.shuffling_cache.find(next).is_some_and(|s| s.committee_aggs.is_some()));
    assert!(!tile.boundary_precompute_step());
}

/// Following, a block import only marks the justified balances: the next step
/// builds them, in a turn of its own. Syncing builds them inline.
#[test]
fn justified_balances_wait_for_their_own_step_when_following() {
    let mut tile = keyed_tile_at(10);
    tile.precompute_for_next_block();
    assert!(tile.justified_balances_pending);
    assert!(tile.justified_balances_step());
    assert!(!tile.justified_balances_pending);
    assert!(!tile.justified_balances_step());

    tile.sync_target = SyncUpdate::SyncingHead { head_slot: 400, head_root: [9; 32] };
    tile.precompute_for_next_block();
    assert!(!tile.justified_balances_pending);
}

/// Justified at epoch 1 with slot 32 skipped, the checkpoint root is the
/// slot-31 block. Its weights come from the state after the epoch-1 transition,
/// which lowers validator 0's effective balance.
#[test]
fn justified_balances_cross_a_skipped_boundary_slot() {
    let mut tile = make_tile();
    let (epoch_base, seeds) = build_seed_finalized(4, false);
    let mut bs = BeaconState::for_test(epoch_base, &seeds, 31);
    let mut balances = bs.balances.roll_fresh();
    balances.set(0, MAX_EFFECTIVE_BALANCE / 2);
    let halved = balances.commit();
    bs.balances.finalize(halved, &[halved], |&id| id);
    arm_tile_state(&mut tile, bs, &seeds, 31);

    tile.fork_choice.justified_checkpoint = Checkpoint { epoch: 1, root: ANCHOR_ROOT };
    tile.refresh_justified_balances();

    let (_, balances, _) = tile.fork_choice.justified.pending_weight_update();
    assert_eq!(balances, [
        MAX_EFFECTIVE_BALANCE / 2,
        MAX_EFFECTIVE_BALANCE,
        MAX_EFFECTIVE_BALANCE,
        MAX_EFFECTIVE_BALANCE
    ]);
}

#[cfg(feature = "ef_tests")]
#[test]
fn deposit_signature_verdicts_outlive_an_unfinalized_gloas_head() {
    let (pre, block, _) = sanity_fixture("empty_epoch_transition");
    let fork_slot = SignedBeaconBlockView::slot(&block);
    let gloas_fork_epoch = fork_slot / SLOTS_PER_EPOCH;
    let spec = SpecConfig { fulu_fork_epoch: 0, gloas_fork_epoch, ..SpecConfig::mainnet() };
    let state = BeaconState::from_checkpoint(&pre, &spec, &[]).unwrap();
    let (mut tile, _gossip, _rpc, _spine, _adapter) =
        tile_with_producers_on(fork_slot - 1, state, spec);
    let unsigned = PendingDeposit {
        pubkey: [0; 48],
        withdrawal_credentials: Withdrawals([0; 32]),
        amount: 0,
        signature: [0; 96],
        slot: 0,
    };
    let leaf = [7; 32];
    assert!(!tile.stf_scratch.deposit_signatures.is_valid([0; 4], &unsigned, leaf));

    let gloas_head = tile.epoch_start_state(tile.last_applied, fork_slot);
    let head = tile.state.read_view(gloas_head);
    assert!(head.since_gloas());
    let signatures = &mut tile.stf_scratch.deposit_signatures;
    assert!(!signatures.verify_before_gloas(gloas_fork_epoch, &head));

    assert_eq!(signatures.misses(), 1);
    signatures.is_valid([0; 4], &unsigned, leaf);
    assert_eq!(signatures.misses(), 1);
}

#[test]
fn state_advance_within_an_epoch_precomputes_nothing() {
    let mut tile = keyed_tile_at(10);
    tile.on_state_advance(10);
    tile.run_boundary_precompute();
    assert_eq!(tile.precomputed_epochs.state_ids_mut().count(), 0);
}

#[test]
fn precomputed_epoch_survives_finalization() {
    let mut forks = ThreeForks::new();
    let before = forks.tile.epoch_start_state(forks.d_id, SLOTS_PER_EPOCH);
    let before_root = ssz_hash::hash_tree_root_state(&forks.tile.state.read_view(before));

    forks.tile.maybe_finalize();

    let after = forks.tile.epoch_start_state(forks.tile.last_applied, SLOTS_PER_EPOCH);
    assert_ne!(after, before, "stale bundle replaced");
    assert_eq!(ssz_hash::hash_tree_root_state(&forks.tile.state.read_view(after)), before_root);
}

/// Epoch 2's start state off a head at slot 63, in one turn.
fn one_shot_epoch_2_root() -> B256 {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 63);
    let start = BeaconStateTile::process_slots_advance(
        &mut tile.state,
        &tile.spec,
        &mut tile.stf_scratch,
        tile.last_applied,
        64,
    );
    ssz_hash::hash_tree_root_state(&tile.state.read_view(start))
}

fn following_tile_at_slot_63() -> BeaconStateTile {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 63);
    tile.sync_target = SyncUpdate::Following;
    tile
}

#[test]
fn piecewise_epoch_transition_matches_one_shot() {
    let mut tile = following_tile_at_slot_63();

    let mut pieces = 0;
    while tile.epoch_start_piece(2) {
        pieces += 1;
        assert_eq!(tile.precomputed_epochs.state_ids_mut().count(), 0, "cached mid-transition");
    }
    assert!(pieces >= 3, "{pieces} pieces");
    assert!(tile.epoch_transition_job.is_none());

    let start = tile.epoch_start_state(tile.last_applied, 64);
    assert_eq!(tile.slot_state_at(start).slot, 64);
    let root = ssz_hash::hash_tree_root_state(&tile.state.read_view(start));
    assert_eq!(root, one_shot_epoch_2_root());
}

/// A block import between two pieces reloads the tree writers from its own
/// parent and reuses the STF scratch.
#[test]
fn piecewise_epoch_transition_survives_other_forks_between_pieces() {
    let mut tile = following_tile_at_slot_63();

    while tile.epoch_start_piece(2) {
        BeaconStateTile::process_slots_advance(
            &mut tile.state,
            &tile.spec,
            &mut tile.stf_scratch,
            tile.last_applied,
            130,
        );
    }

    let start = tile.epoch_start_state(tile.last_applied, 64);
    let root = ssz_hash::hash_tree_root_state(&tile.state.read_view(start));
    assert_eq!(root, one_shot_epoch_2_root());
}

#[test]
fn epoch_start_state_finishes_a_transition_under_way() {
    let mut tile = following_tile_at_slot_63();
    assert!(tile.epoch_start_piece(2));
    assert!(tile.epoch_start_piece(2));

    let start = tile.epoch_start_state(tile.last_applied, 64);

    assert!(tile.epoch_transition_job.is_none());
    assert!(!tile.epoch_start_piece(2));
    let root = ssz_hash::hash_tree_root_state(&tile.state.read_view(start));
    assert_eq!(root, one_shot_epoch_2_root());
}

#[test]
fn syncing_transitions_in_one_step() {
    let mut tile = following_tile_at_slot_63();
    tile.sync_target = SyncUpdate::SyncingHead { head_slot: 400, head_root: [9; 32] };

    assert!(!tile.epoch_start_piece(2));
    assert_eq!(tile.precomputed_epochs.state_ids_mut().count(), 1);
}

#[test]
fn epoch_transition_under_way_survives_finalization() {
    let mut one_shot = ThreeForks::new();
    let start = one_shot.tile.epoch_start_state(one_shot.d_id, SLOTS_PER_EPOCH);
    let one_shot_root = ssz_hash::hash_tree_root_state(&one_shot.tile.state.read_view(start));

    let mut forks = ThreeForks::new();
    forks.tile.sync_target = SyncUpdate::Following;
    assert!(forks.tile.epoch_start_piece(1));
    assert!(forks.tile.epoch_start_piece(1));

    forks.tile.maybe_finalize();

    assert!(forks.tile.epoch_transition_job.is_some());
    while forks.tile.epoch_start_piece(1) {}
    let start = forks.tile.epoch_start_state(forks.tile.last_applied, SLOTS_PER_EPOCH);
    let root = ssz_hash::hash_tree_root_state(&forks.tile.state.read_view(start));
    assert_eq!(root, one_shot_root);
}

#[test]
fn finalization_drops_a_transition_off_a_pruned_block() {
    let mut forks = ThreeForks::new();
    forks.tile.sync_target = SyncUpdate::Following;
    forks.tile.last_applied = forks.f2_id;
    assert!(forks.tile.epoch_start_piece(1));
    forks.tile.last_applied = forks.d_id;

    forks.tile.maybe_finalize();

    assert!(forks.tile.epoch_transition_job.is_none());
}

/// A multi-epoch advance in one fork matches stepping one epoch at a time.
#[test]
fn long_gap_advance_matches_stepping_epoch_by_epoch() {
    let mut stepped = make_tile();
    seed_tile(&mut stepped, 4, 31);
    let mut id = stepped.last_applied;
    for epoch in 1..=5 {
        id = stepped.epoch_start_state(id, epoch * SLOTS_PER_EPOCH);
    }
    let stepped_root = ssz_hash::hash_tree_root_state(&stepped.state.read_view(id));

    let mut jumped = make_tile();
    seed_tile(&mut jumped, 4, 31);
    let id = jumped.epoch_start_state(jumped.last_applied, 5 * SLOTS_PER_EPOCH);

    assert_eq!(ssz_hash::hash_tree_root_state(&jumped.state.read_view(id)), stepped_root);
}

/// Sustained non-finality: slot advances far past the rings' initial
/// capacity (slot tiers past `SLOTS_RING_N` twice over, the epoch tier
/// past `EPOCHS_RING_N`) must grow the rings instead of panicking on
/// wrap, with the head still resolving after every advance.
#[test]
fn slot_advance_grows_rings_under_non_finality() {
    use silver_beacon_state_data::{SLOTS_PER_EPOCH, SLOTS_RING_N};

    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 0);
    let target = SLOTS_RING_N as u64 * 2 + 3 * SLOTS_PER_EPOCH;
    for s in 1..=target {
        tile.on_slot_start(s, |_| {});
        assert_eq!(tile.head_state_slot(), s);
    }
}

/// Regression: advancing the head over an empty epoch-boundary slot must
/// COW the epoch tier, not shift the parent's shared `proposer_lookahead`
/// in place. The parent stays a live fork-choice node the proposer
/// precheck reads; an in-place shift left its next-epoch slice one epoch
/// too far, rejecting valid boundary blocks.
#[test]
fn empty_slot_advance_preserves_parent_lookahead() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 31); // anchor at epoch-0's last slot

    // Give the anchor its own epoch entry with a recognizable lookahead —
    // rolled, mutated through the held writer, committed (append-only).
    // The anchor bundle is rebuilt with the new epoch id and re-installed
    // as the head (the fork-choice anchor node keeps the lazy bundle —
    // this test never reads it).
    let anchor_epoch_idx = {
        let mut g = tile.state.write();
        let mut w = g.epoch.roll_inheriting(tile.last_applied.epoch_idx);
        let es = w.state_mut();
        for i in 0..PROPOSER_LOOKAHEAD_SIZE {
            es.proposer_lookahead[i] = i as u64;
        }
        w.commit()
    };
    tile.last_applied.epoch_idx = Some(anchor_epoch_idx);
    let before = tile.state.state().epoch.view(anchor_epoch_idx).state().proposer_lookahead;

    // Advance across the epoch 0 -> 1 boundary on empty slots.
    tile.on_slot_start(32, |_| {});
    assert_eq!(tile.head_state_slot(), 32);

    // Head forked onto a private epoch delta; the anchor's is untouched.
    let head_epoch_idx = tile.last_applied.epoch_idx.unwrap();
    assert_ne!(head_epoch_idx, anchor_epoch_idx, "head must COW its epoch delta");
    let after = tile.state.state().epoch.view(anchor_epoch_idx).state().proposer_lookahead;
    assert_eq!(before, after, "parent proposer_lookahead shifted in place");
}

#[test]
fn slot_advance_crosses_two_epoch_boundaries() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 30);
    tile.on_slot_start(66, |_| {});
    assert_eq!(tile.head_state_slot(), 66);
}

/// Every status event carries the execution status of the head its `ssz`
/// names: an imported block is optimistic until an EL verdict lifts it, while
/// the checkpoint anchor is valid before any EL exchange.
#[test]
fn status_event_carries_the_head_s_execution_status() {
    const CHILD_ROOT: B256 = [0x0C; 32];

    let head_optimistic = |tile: &mut BeaconStateTile| match tile.status_event(tile.selected_head())
    {
        BeaconStateEvent::Status { ssz, head_optimistic, .. } => {
            assert_eq!(*StatusView::head_root(&ssz), tile.fork_choice.find_head());
            head_optimistic
        }
        ev => panic!("status_event produced {ev:?}"),
    };

    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 10);
    assert!(!head_optimistic(&mut tile), "the trusted anchor is valid");

    // The child's post-state sits at its own slot, as an import leaves it.
    let child_state = {
        let anchor = tile.last_applied;
        let mut g = tile.state.write();
        let mut sw = g.slot_states.roll_from(anchor.slot_idx);
        sw.state_mut().slot = 11;
        StateId { slot_idx: sw.commit(), ..anchor }
    };
    let anchor_cp = Checkpoint { epoch: 0, root: ANCHOR_ROOT };
    tile.fork_choice.on_block(BlockImport {
        slot: 11,
        block_root: CHILD_ROOT,
        state_root: state_root_of(CHILD_ROOT),
        parent_root: ANCHOR_ROOT,
        execution_block_hash: [0u8; 32],
        justified: anchor_cp,
        unrealized_justified: anchor_cp,
        unrealized_finalized: anchor_cp,
        state_id: child_state,
        bid_block_hash: [0u8; 32],
        parent_payload_status: PayloadStatus::Full,
        payload_verified: true,
        is_gloas: false,
        timely: true,
        ptc_timely: true,
        proposer_index: 0,
    });
    assert_eq!(tile.fork_choice.find_head(), CHILD_ROOT);
    assert!(head_optimistic(&mut tile));

    tile.fork_choice.on_payload_valid(&CHILD_ROOT);
    assert!(!head_optimistic(&mut tile));
}

/// A wins the equal-weight root tie-break, regardless of import order.
const A_ROOT: B256 = [0xAA; 32];
const B_ROOT: B256 = [0x0B; 32];
/// Decision slots for a head in epoch 2: `start(2) - 1` and `start(1) - 1`.
const CURRENT_DECISION_SLOT: Slot = 63;
const PREVIOUS_DECISION_SLOT: Slot = 31;

#[derive(Debug, PartialEq, Eq)]
struct StatusHead {
    root: B256,
    slot: Slot,
    optimistic: bool,
    roots: Option<HeadRoots>,
    payload: PayloadResolution,
}

struct Published(Vec<BeaconStateEvent>);

impl Published {
    fn drain(sink: &mut SpineAdapter<SilverSpine>) -> Self {
        let mut events = Vec::new();
        sink.consume(|event: BeaconStateEvent, _| events.push(event));
        Self(events)
    }

    fn heads(&self) -> Vec<StatusHead> {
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

    fn changes(&self) -> Vec<HeadChange> {
        self.0
            .iter()
            .filter_map(|event| match event {
                BeaconStateEvent::Status { head_change, .. } => Some(*head_change),
                _ => None,
            })
            .collect()
    }

    fn wall_slots(&self) -> Vec<Slot> {
        self.0
            .iter()
            .filter_map(|event| match event {
                BeaconStateEvent::Status { wall_slot, .. } => Some(*wall_slot),
                _ => None,
            })
            .collect()
    }

    fn transitions(&self) -> Vec<bool> {
        self.0
            .iter()
            .filter_map(|event| match event {
                BeaconStateEvent::Status { epoch_transition, .. } => Some(*epoch_transition),
                _ => None,
            })
            .collect()
    }

    fn reorgs(&self) -> Vec<Slot> {
        self.0
            .iter()
            .filter_map(|event| match event {
                BeaconStateEvent::Reorg { lca_slot } => Some(*lca_slot),
                _ => None,
            })
            .collect()
    }

    fn gaps(&self) -> Vec<(Slot, Slot, B256)> {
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

    fn last_head(&self) -> StatusHead {
        self.heads().pop().expect("expected a published head")
    }
}

/// Synthetic fork-choice setup with spine injection and publication capture.
/// `crank` runs the tile loop; setup helpers also call tile methods directly.
struct HeadRig {
    sink: SpineAdapter<SilverSpine>,
    adapter: SpineAdapter<SilverSpine>,
    tile: BeaconStateTile,
    anchor: StateId,
    gossip: GossipProducer,
    _rpc: TProducer,
    _spine: TestSpine,
}

impl HeadRig {
    /// Anchored at slot 70 (epoch 2) and cranked once, so every cursor has
    /// snapped and the startup Status is behind us.
    fn new() -> Self {
        const ANCHOR_SLOT: Slot = 70;
        let (mut tile, gossip, rpc, mut spine, adapter) = tile_with_producers(ANCHOR_SLOT);
        seed_tile(&mut tile, 8, ANCHOR_SLOT);
        tile.sync_target = SyncUpdate::Following;
        let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
        sink.consume(|_: BeaconStateEvent, _| {});

        // Distinct anchor roots expose accidental reads from a child's history.
        let anchor = {
            let base = tile.last_applied;
            let mut g = tile.state.write();
            let mut w = g.block_roots.roll_from(base.block_roots_idx);
            w.set(PREVIOUS_DECISION_SLOT as u32, ANCHOR_PREVIOUS);
            w.set(CURRENT_DECISION_SLOT as u32, ANCHOR_CURRENT);
            StateId { block_roots_idx: w.commit(), ..base }
        };
        tile.last_applied = anchor;
        tile.state.publish_state_id(anchor);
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
        tile.last_seen_head_root = ANCHOR_ROOT;
        let mut rig = Self { sink, adapter, tile, anchor, gossip, _rpc: rpc, _spine: spine };
        let _ = rig.crank();
        rig
    }

    fn crank(&mut self) -> Published {
        self.tile.loop_body(&mut self.adapter);
        self.drain()
    }

    fn drain(&mut self) -> Published {
        Published::drain(&mut self.sink)
    }

    /// Builds a synthetic state with distinct roots at the two decision slots.
    fn post_state(
        &mut self,
        parent: StateId,
        block_root: B256,
        slot: Slot,
        previous: B256,
        current: B256,
    ) -> StateId {
        let mut g = self.tile.state.write();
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
    fn import(&mut self, block_root: B256, slot: Slot, previous: B256, current: B256) -> StateId {
        let anchor = self.anchor;
        self.import_child(block_root, slot, ANCHOR_ROOT, anchor, previous, current)
    }

    fn import_child(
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

    fn import_gloas(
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
    fn import_empty_child(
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

    fn import_node(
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
        self.tile.last_applied = state_id;
        self.tile.recompute_head(|_| {});
        self.tile.publish_status(&mut self.adapter.producers);
        state_id
    }

    /// An envelope as gossip hands it to the EL, its verdict outstanding.
    fn envelope_awaiting_verdict(&mut self, block_root: B256, slot: Slot) {
        let len = SIGNED_EXECUTION_PAYLOAD_ENVELOPE_MIN;
        let mut reservation = self.gossip.reserve(len, true).expect("reserve");
        reservation.increment_offset(len);
        let read = self.tile.reader.acquire_in::<routes::EnvelopeCaches>(reservation.read());
        self.gossip.loop_start();
        let meta = EnvelopeMeta::new(slot, EnvelopeArrival::Network(BlockSource::Rpc));
        let verdict = EnvelopeBlocker::Verdict(block_root);
        self.tile.pending_envelopes.park(verdict, silver_common::Pending { read, meta });
    }

    fn verdict(&mut self, block_root: B256, status: PayloadValidationStatus) {
        self.sink.produce(EngineResp::NewPayload(EngineNewPayloadResp {
            block_root,
            status,
            latest_valid_hash: None,
        }));
    }

    /// The payload hashed correctly and failed execution on the anchor's.
    fn execution_failure(&mut self, block_root: B256) {
        self.sink.produce(EngineResp::NewPayload(EngineNewPayloadResp {
            block_root,
            status: PayloadValidationStatus::Invalid,
            latest_valid_hash: Some([0u8; 32]),
        }));
    }

    /// Sends the FCU an import would send and answers it as the EL would.
    fn fcu_verdict(&mut self, status: PayloadValidationStatus) {
        let request = self.tile.fork_choice_update();
        self.sink.produce(EngineResp::Fcu(EngineFcuResp {
            block_root: request.block_root,
            status,
            latest_valid_hash: Some(request.head_block_hash),
        }));
    }

    fn execution_status(&self, block_root: B256) -> ExecutionStatus {
        let idx = self.tile.fork_choice.find_node_idx(&block_root).expect("imported");
        self.tile.fork_choice.node(idx).execution_status
    }

    fn advance_to_slot(&mut self, slot: Slot) {
        self.tile.ticker.set_since_genesis_ms(slot * 12_000);
    }

    /// Bypasses gossip validation and supplies the recomputation normally
    /// performed after committing PTC votes.
    fn ptc_majority(&mut self, block_root: B256) {
        self.tile.fork_choice.record_ptc_votes(
            &block_root,
            &[u64::MAX; PTC_MASK_WORDS],
            true,
            true,
        );
        self.tile.recompute_head(|_| {});
    }

    fn vote_for(&mut self, block_root: B256, validators: std::ops::Range<u32>) {
        self.vote(block_root, validators, 71, true);
    }

    /// Slot-72 votes can distinguish the slot-71 block's empty/full payload.
    fn vote_on_payload(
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
const A_PREVIOUS: B256 = [0xA1; 32];
const A_CURRENT: B256 = [0xA2; 32];
const B_PREVIOUS: B256 = [0xB1; 32];
const B_CURRENT: B256 = [0xB2; 32];
const ANCHOR_PREVIOUS: B256 = [0x71; 32];
const ANCHOR_CURRENT: B256 = [0x72; 32];

fn head_a(optimistic: bool) -> StatusHead {
    StatusHead {
        root: A_ROOT,
        slot: 71,
        optimistic,
        roots: Some(HeadRoots {
            state_root: state_root_of(A_ROOT),
            previous_duty_dependent_root: A_PREVIOUS,
            current_duty_dependent_root: A_CURRENT,
        }),
        payload: PayloadResolution::Full,
    }
}

fn head_b(optimistic: bool) -> StatusHead {
    StatusHead {
        root: B_ROOT,
        slot: 71,
        optimistic,
        roots: Some(HeadRoots {
            state_root: state_root_of(B_ROOT),
            previous_duty_dependent_root: B_PREVIOUS,
            current_duty_dependent_root: B_CURRENT,
        }),
        payload: PayloadResolution::Full,
    }
}

fn head_anchor() -> StatusHead {
    StatusHead {
        root: ANCHOR_ROOT,
        slot: 70,
        optimistic: false,
        roots: Some(HeadRoots {
            state_root: ANCHOR_STATE_ROOT,
            previous_duty_dependent_root: ANCHOR_PREVIOUS,
            current_duty_dependent_root: ANCHOR_CURRENT,
        }),
        payload: PayloadResolution::Full,
    }
}

#[test]
fn startup_status_uses_the_seeded_anchor_on_both_forks() {
    for is_gloas in [false, true] {
        for state_slot in [0, 70] {
            let mut epoch = EpochState::default();
            if is_gloas {
                epoch.fork.current_version = Immutable::default().gloas_fork_version;
            }
            let state =
                BeaconState::for_test(EpochStateFinalized::from_state(epoch), &[], state_slot);
            let (mut tile, _gp, _rp, mut spine, mut adapter) =
                tile_with_producers_on(state_slot, state, SpecConfig::mainnet());
            let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
            sink.consume(|_: BeaconStateEvent, _| {});
            let root = tile.head_block_root();
            let state_root =
                ssz_hash::hash_tree_root_state(&tile.state.read_view(tile.last_applied));
            assert_ne!(root, [0; 32], "the constructor seeded a real anchor");

            tile.loop_body(&mut adapter);

            // `for_test` jumps to `state_slot` without the `process_slot`
            // calls that fill the ring, so only a state still at slot zero
            // has its decision slot answered by the head.
            let dependent = if state_slot == 0 { root } else { [0; 32] };
            assert_eq!(
                Published::drain(&mut sink).last_head(),
                StatusHead {
                    root,
                    slot: 0,
                    optimistic: false,
                    roots: Some(HeadRoots {
                        state_root,
                        previous_duty_dependent_root: dependent,
                        current_duty_dependent_root: dependent,
                    }),
                    payload: if is_gloas {
                        PayloadResolution::Empty
                    } else {
                        PayloadResolution::Full
                    },
                },
                "startup at state slot {state_slot}, Gloas: {is_gloas}"
            );
        }
    }
}

#[test]
fn a_batch_reports_every_selected_gap_including_a_skip_longer_than_the_window() {
    let mut rig = HeadRig::new();
    let a = rig.import(A_ROOT, 200, A_PREVIOUS, A_CURRENT);
    rig.import(B_ROOT, 201, B_PREVIOUS, B_CURRENT);
    let c = rig.import_child([3; 32], 201, A_ROOT, a, A_PREVIOUS, A_CURRENT);
    rig.import_child([4; 32], 205, [3; 32], c, A_PREVIOUS, A_CURRENT);

    let gaps = [(70, 200, A_ROOT), (201, 205, [4; 32])];
    assert_eq!(rig.crank().gaps(), gaps);
    rig.tile.publish_status(&mut rig.adapter.producers);
    assert!(rig.crank().gaps().is_empty());

    let target = SyncUpdate::SyncingHead { head_slot: 400, head_root: [9; 32] };
    rig.sink.produce(target);
    assert_eq!(rig.crank().gaps(), gaps);
    rig.sink.produce(target);
    assert!(rig.crank().gaps().is_empty());
}

#[test]
fn a_deep_branch_reports_older_gaps_on_the_next_pass() {
    let mut rig = HeadRig::new();
    let mut parent_root = ANCHOR_ROOT;
    for slot in 72..=72 + SYNC_FETCH_CEILING {
        let root = [slot as u8; 32];
        rig.tile.fork_choice.on_block(BlockImport {
            slot,
            parent_root,
            ..anchor_child(root, rig.anchor)
        });
        parent_root = root;
    }
    assert!(rig.crank().gaps().is_empty());
    assert_eq!(rig.crank().gaps(), [(70, 72, [72; 32])]);
    rig.sink.produce(SyncUpdate::SyncingHead { head_slot: 400, head_root: [9; 32] });
    assert!(rig.crank().gaps().is_empty());
    assert_eq!(rig.crank().gaps(), [(70, 72, [72; 32])], "a retarget also replays deeper gaps");
    assert!(rig.crank().gaps().is_empty());
}

#[test]
fn a_late_sync_target_gets_the_selected_ancestor_even_across_a_skip() {
    let mut rig = HeadRig::new();
    let a = rig.import(A_ROOT, 95, A_PREVIOUS, A_CURRENT);
    rig.import(B_ROOT, 95, B_PREVIOUS, B_CURRENT);
    let child = [0xCC; 32];
    rig.import_child(child, 97, A_ROOT, a, B_PREVIOUS, B_CURRENT);
    rig.crank();

    for target in [
        SyncUpdate::SyncingHead { head_slot: 95, head_root: B_ROOT },
        SyncUpdate::SyncingFinalized { target_epoch: 3, target_root: A_ROOT },
    ] {
        rig.sink.produce(target);
        let published = rig.crank();
        assert_eq!(published.gaps(), [(70, 95, A_ROOT), (95, 97, child)]);
        let (ssz, ancestor) = published
            .0
            .iter()
            .find_map(|event| match event {
                BeaconStateEvent::Status { ssz, sync_ancestor: Some(ancestor), .. } => {
                    Some((ssz, ancestor))
                }
                _ => None,
            })
            .expect("a fresh status with the target ancestor");
        assert_eq!(StatusView::head_root(ssz), &child);
        assert_eq!(ancestor.target_slot, target.target_slot().unwrap());
        assert_eq!((ancestor.block_slot, ancestor.block_root), (95, A_ROOT));
    }
}

#[test]
fn fulu_head_change_is_classified_against_the_last_complete_status() {
    let mut rig = HeadRig::new();
    rig.import(A_ROOT, 71, A_PREVIOUS, A_CURRENT);
    assert_eq!(rig.crank().changes(), [HeadChange::Head]);

    rig.verdict(A_ROOT, PayloadValidationStatus::Valid);
    assert_eq!(rig.crank().changes(), [HeadChange::Head], "the head stopped being optimistic");

    rig.tile.publish_status(&mut rig.adapter.producers);
    assert_eq!(rig.drain().changes(), [HeadChange::None]);
}

#[test]
fn gloas_head_change_is_classified_against_the_last_complete_status() {
    let mut rig = HeadRig::new();
    rig.import_gloas(A_ROOT, 71, A_PREVIOUS, A_CURRENT, false);
    assert_eq!(rig.crank().changes(), [HeadChange::Head]);

    // Judged first, so verifying it moves only the resolution, not optimism.
    rig.tile.fork_choice.on_payload_valid(&A_ROOT);
    rig.tile.fork_choice.mark_payload_verified(&A_ROOT);
    assert_eq!(rig.crank().changes(), [HeadChange::Payload]);

    rig.tile.publish_status(&mut rig.adapter.producers);
    assert_eq!(rig.drain().changes(), [HeadChange::None]);
}

/// Stalled nodes keep publishing slot updates for Control's clock and the API's
/// distance. A selected sync target suppresses these updates.
#[test]
fn stalled_target_keeps_the_slot_ticker() {
    let mut stalled = HeadRig::new();
    stalled.tile.on_sync_update(SyncUpdate::Stalled, &mut stalled.adapter.producers);
    stalled.advance_to_slot(71);
    assert_eq!(stalled.crank().wall_slots(), [71]);

    let mut chasing = HeadRig::new();
    let target = SyncUpdate::SyncingHead { head_root: [9; 32], head_slot: 400 };
    chasing.tile.on_sync_update(target, &mut chasing.adapter.producers);
    chasing.advance_to_slot(71);
    assert!(chasing.crank().wall_slots().is_empty());

    chasing.tile.on_sync_update(SyncUpdate::Stalled, &mut chasing.adapter.producers);
    assert_eq!(chasing.crank().wall_slots(), [71]);
}

/// Both reorg heads are in epoch 3, with a parent in epoch 2.
/// The flag stays true even though the observed head epoch does not advance.
#[test]
fn epoch_transition_follows_the_parent_through_a_reorg() {
    let mut same_epoch = HeadRig::new();
    same_epoch.import(A_ROOT, 71, A_PREVIOUS, A_CURRENT);
    assert_eq!(same_epoch.crank().transitions(), [false]);

    let mut rig = HeadRig::new();
    rig.import(A_ROOT, 96, A_PREVIOUS, A_CURRENT);
    rig.import(B_ROOT, 97, B_PREVIOUS, B_CURRENT);
    let events = rig.crank();
    assert_eq!(events.last_head().root, A_ROOT);
    assert_eq!(events.gaps(), [(70, 96, A_ROOT)]);
    assert!(events.transitions().iter().all(|&t| t), "epoch 3 heads over the epoch 2 anchor");

    rig.verdict(A_ROOT, PayloadValidationStatus::Invalid);
    let events = rig.crank();
    assert_eq!(events.reorgs(), [70], "the head left A's branch for its sibling");
    assert!(events.0.windows(2).any(|pair| matches!(pair, [
        BeaconStateEvent::Reorg { lca_slot: 70 },
        BeaconStateEvent::SyncGap { parent_slot: 70, child_slot: 97, child_root: B_ROOT }
    ])));
    assert_eq!(events.last_head().root, B_ROOT);
    assert_eq!(
        events.transitions().last(),
        Some(&true),
        "B's parent is in epoch 2 although the previous head was in epoch 3"
    );
}

#[test]
fn an_import_is_not_republished_by_idle_iterations() {
    let mut rig = HeadRig::new();
    rig.import(A_ROOT, 71, A_PREVIOUS, A_CURRENT);

    assert_eq!(rig.crank().heads(), [head_a(true)]);
    for _ in 0..2 {
        assert!(rig.crank().heads().is_empty(), "an idle iteration has nothing new to report");
    }
}

#[test]
fn a_non_head_import_publishes_a_status_naming_the_head_it_did_not_take() {
    let mut rig = HeadRig::new();
    rig.import(A_ROOT, 71, A_PREVIOUS, A_CURRENT);
    let _ = rig.crank();

    rig.import(B_ROOT, 71, B_PREVIOUS, B_CURRENT);
    assert_eq!(rig.crank().last_head(), head_a(true));
}

/// The published state is the head's: a sibling that loses fork choice does
/// not take it, and a verdict that moves the head moves the state with it.
#[test]
fn published_state_follows_the_fork_choice_head() {
    let mut rig = HeadRig::new();
    let published_root =
        |rig: &HeadRig| rig.tile.reader().read(|view| view.slot.state().latest_block_root).unwrap();
    rig.import(A_ROOT, 71, A_PREVIOUS, A_CURRENT);
    rig.import(B_ROOT, 71, B_PREVIOUS, B_CURRENT);
    assert_eq!(rig.tile.fork_choice_head(), A_ROOT);
    assert_eq!(rig.tile.head_block_root(), A_ROOT);
    assert_eq!(published_root(&rig), A_ROOT);

    rig.verdict(A_ROOT, PayloadValidationStatus::Invalid);
    let _ = rig.crank();
    assert_eq!(rig.tile.head_block_root(), B_ROOT);
    assert_eq!(published_root(&rig), B_ROOT);
}

#[test]
fn a_verdict_after_an_import_observation_is_not_lost() {
    let mut rig = HeadRig::new();
    rig.import(A_ROOT, 71, A_PREVIOUS, A_CURRENT);

    rig.verdict(A_ROOT, PayloadValidationStatus::Valid);
    assert_eq!(rig.crank().last_head(), head_a(false));
}

#[test]
fn an_invalid_verdict_publishes_the_snapshot_of_the_head_it_moved_to() {
    let mut rig = HeadRig::new();
    rig.import(A_ROOT, 71, A_PREVIOUS, A_CURRENT);
    rig.import(B_ROOT, 71, B_PREVIOUS, B_CURRENT);
    let _ = rig.crank();

    rig.verdict(A_ROOT, PayloadValidationStatus::Invalid);
    let events = rig.crank();
    assert_eq!(events.last_head(), head_b(true));
    assert_eq!(events.reorgs(), [70], "the head left A's branch for its sibling");
}

#[test]
fn invalidating_the_only_branch_publishes_the_resident_anchor() {
    let mut rig = HeadRig::new();
    let a = rig.import(A_ROOT, 71, A_PREVIOUS, A_CURRENT);
    rig.import_child(B_ROOT, 72, A_ROOT, a, B_PREVIOUS, B_CURRENT);
    assert_eq!(rig.crank().last_head().root, B_ROOT);

    rig.verdict(A_ROOT, PayloadValidationStatus::Invalid);

    let events = rig.crank();
    assert_eq!(events.last_head(), head_anchor());
    assert_eq!(events.reorgs(), [70]);
}

fn head_a_empty(optimistic: bool) -> StatusHead {
    StatusHead { payload: PayloadResolution::Empty, ..head_a(optimistic) }
}

/// Mark verification directly to isolate publication from envelope validation.
/// A head that resolves FULL runs its own payload, so it is optimistic until
/// the EL judges that payload; resolved EMPTY, it runs the anchor's.
#[test]
fn a_full_gloas_head_is_optimistic_until_its_own_payload_is_judged() {
    let mut rig = HeadRig::new();
    rig.import_gloas(A_ROOT, 71, A_PREVIOUS, A_CURRENT, false);
    assert_eq!(rig.crank().last_head(), head_a_empty(false));

    rig.tile.fork_choice.mark_payload_verified(&A_ROOT);
    let events = rig.crank();
    assert_eq!(events.last_head(), head_a(true));
    assert!(events.reorgs().is_empty(), "the head block did not move");

    rig.verdict(A_ROOT, PayloadValidationStatus::Valid);
    let events = rig.crank();
    assert_eq!(events.last_head(), head_a(false));
    assert_eq!(events.changes(), [HeadChange::Head], "re-announced once its payload is valid");
}

/// An invalid Gloas payload can leave its block selected with an empty
/// resolution.
#[test]
fn an_invalid_verdict_on_a_gloas_head_publishes_the_empty_resolution_without_a_reorg() {
    let mut rig = HeadRig::new();
    rig.import_gloas(A_ROOT, 71, A_PREVIOUS, A_CURRENT, true);
    // Its payload passed consensus checks but has no EL verdict yet.
    assert_eq!(rig.crank().last_head(), head_a(true));

    rig.execution_failure(A_ROOT);
    let events = rig.crank();
    assert_eq!(events.last_head(), head_a_empty(false));
    assert!(events.reorgs().is_empty());
}

/// The FCU for an EMPTY head carries an ancestor's hash, so its verdict says
/// nothing about the head's own payload.
#[test]
fn an_fcu_verdict_for_an_ancestor_payload_leaves_an_unjudged_gloas_payload_optimistic() {
    let mut rig = HeadRig::new();
    rig.import_gloas(A_ROOT, 71, A_PREVIOUS, A_CURRENT, false);
    let _ = rig.crank();

    rig.fcu_verdict(PayloadValidationStatus::Valid);
    let _ = rig.crank();
    assert_eq!(rig.execution_status(A_ROOT), ExecutionStatus::Optimistic);
}

#[test]
fn an_fcu_verdict_for_an_ancestor_payload_does_not_revive_a_rejected_gloas_payload() {
    let mut rig = HeadRig::new();
    rig.import_gloas(A_ROOT, 71, A_PREVIOUS, A_CURRENT, true);
    rig.execution_failure(A_ROOT);
    assert_eq!(rig.crank().last_head(), head_a_empty(false));

    rig.fcu_verdict(PayloadValidationStatus::Valid);
    let _ = rig.crank();
    assert_eq!(rig.execution_status(A_ROOT), ExecutionStatus::Invalid);
    assert_eq!(rig.tile.fork_choice_update().head_block_hash, [0u8; 32], "FCU stays on the anchor");
}

/// An envelope body the EL rejects before execution says nothing about the
/// committed payload, so nothing built on that payload may be invalidated: the
/// real envelope can still arrive and prove it valid.
#[test]
fn a_rejected_envelope_body_leaves_blocks_built_on_its_payload_alone() {
    let mut rig = HeadRig::new();
    let a = rig.import_gloas(A_ROOT, 71, A_PREVIOUS, A_CURRENT, false);
    let built_on_full = PayloadAxis {
        bid_block_hash: B_ROOT,
        parent_status: PayloadStatus::Full,
        verified: true,
        is_gloas: true,
    };
    rig.import_node(B_ROOT, 72, A_ROOT, a, B_PREVIOUS, B_CURRENT, built_on_full);
    let _ = rig.crank();

    rig.envelope_awaiting_verdict(A_ROOT, 71);
    rig.verdict(A_ROOT, PayloadValidationStatus::Invalid);
    let _ = rig.crank();
    assert!(!rig.tile.fork_choice.is_payload_verified(&A_ROOT), "awaits a real envelope");
    assert_eq!(rig.execution_status(A_ROOT), ExecutionStatus::Optimistic);
    assert_eq!(rig.execution_status(B_ROOT), ExecutionStatus::Optimistic);

    rig.envelope_awaiting_verdict(A_ROOT, 71);
    rig.verdict(A_ROOT, PayloadValidationStatus::Valid);
    let _ = rig.crank();
    assert_eq!(rig.execution_status(A_ROOT), ExecutionStatus::Valid);
    assert_eq!(rig.execution_status(B_ROOT), ExecutionStatus::Optimistic);
}

/// Inject slot-72 votes early so their weight is already folded while the
/// previous-slot rule still applies. This isolates the rule's expiry and
/// Status publication; normal gossip would defer these votes until slot 73.
#[test]
fn the_tick_closing_the_previous_slot_window_publishes_the_vote_weighted_resolution() {
    let mut rig = HeadRig::new();
    rig.import_gloas(A_ROOT, 71, A_PREVIOUS, A_CURRENT, true);
    let _ = rig.crank();

    rig.vote_on_payload(A_ROOT, 0..8, false);
    rig.advance_to_slot(72);
    // Its payload passed consensus checks but has no EL verdict yet.
    assert_eq!(rig.crank().last_head(), head_a(true));

    rig.advance_to_slot(73);
    let events = rig.crank();
    assert_eq!(events.last_head(), head_a_empty(false));
    assert!(events.reorgs().is_empty());
}

/// The boosted empty-edge child makes the parent's resolution depend on PTC
/// votes. Here the child is viable, so the majority also changes the head root.
#[test]
fn a_ptc_majority_returns_the_head_to_the_parent_with_its_full_payload() {
    let mut rig = HeadRig::new();
    let a = rig.import_gloas(A_ROOT, 71, A_PREVIOUS, A_CURRENT, true);
    rig.advance_to_slot(72);
    let _ = rig.crank();

    rig.tile.fork_choice.set_proposer_boost(B_ROOT);
    rig.import_empty_child(B_ROOT, 72, A_ROOT, a, B_PREVIOUS, B_CURRENT);
    let b = StatusHead { slot: 72, ..head_b(true) };
    assert_eq!(rig.crank().last_head(), b, "boost on the empty child resolves A empty");

    rig.ptc_majority(A_ROOT);
    let events = rig.crank();
    assert_eq!(events.last_head(), head_a(true));
    assert_eq!(events.reorgs(), [71], "the head left B for its parent");
}

/// Slashings arriving after the boost still make its parent strong.
#[test]
fn equivocators_marked_after_the_boost_release_it() {
    const SIBLING_ROOT: B256 = [0x0C; 32];
    let mut rig = HeadRig::new();
    let a = rig.import_gloas(A_ROOT, 71, A_PREVIOUS, A_CURRENT, true);
    rig.import_gloas(SIBLING_ROOT, 71, A_PREVIOUS, A_CURRENT, true);
    rig.advance_to_slot(72);
    let _ = rig.crank();
    rig.import_empty_child(B_ROOT, 72, A_ROOT, a, B_PREVIOUS, B_CURRENT);
    rig.tile.fork_choice.set_proposer_boost(B_ROOT);
    assert_eq!(voted_weight(&mut rig.tile, B_ROOT), 0, "withheld on a weak parent");

    for validator in 0..8 {
        rig.tile.fork_choice.mark_equivocating(validator);
    }
    let boost = rig.tile.fork_choice.proposer_boost_score();
    assert_ne!(boost, 0);
    assert_eq!(voted_weight(&mut rig.tile, B_ROOT), boost);
}

/// Votes take effect when the next slot tick recomputes the head.
#[test]
fn a_vote_driven_reorg_publishes_the_new_head_and_reports_the_reorg() {
    let mut rig = HeadRig::new();
    rig.import(A_ROOT, 71, A_PREVIOUS, A_CURRENT);
    rig.import(B_ROOT, 71, B_PREVIOUS, B_CURRENT);
    let _ = rig.crank();

    rig.vote_for(B_ROOT, 0..8);

    rig.advance_to_slot(72);
    let events = rig.crank();
    assert_eq!(events.last_head(), head_b(true));
    assert_eq!(events.reorgs(), [70]);
}

#[test]
fn a_status_that_already_named_the_new_head_does_not_hide_the_reorg() {
    let mut rig = HeadRig::new();
    rig.import(A_ROOT, 71, A_PREVIOUS, A_CURRENT);
    rig.import(B_ROOT, 71, B_PREVIOUS, B_CURRENT);
    let _ = rig.crank();

    rig.vote_for(B_ROOT, 0..8);
    rig.tile.recompute_head(|_| {});
    rig.tile.publish_status(&mut rig.adapter.producers);
    let events = rig.crank();
    assert_eq!(events.reorgs(), [70], "the reorg is reported anyway");
    assert_eq!(events.last_head(), head_b(true));
}

#[test]
fn validating_a_sibling_does_not_validate_the_head() {
    let mut rig = HeadRig::new();
    rig.import(A_ROOT, 71, A_PREVIOUS, A_CURRENT);
    rig.import(B_ROOT, 71, B_PREVIOUS, B_CURRENT);
    let _ = rig.crank();

    rig.verdict(B_ROOT, PayloadValidationStatus::Valid);
    assert!(rig.crank().heads().iter().all(|head| *head == head_a(true)));

    rig.vote_for(B_ROOT, 0..8);
    rig.advance_to_slot(72);
    assert_eq!(rig.crank().last_head(), head_b(false));
}

#[test]
fn block_unknown_parent_rejected() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 10);

    // Minimal SignedBeaconBlock: message at fixed offset 100 (4-byte
    // offset + 96-byte signature), parent_root @ 116 set to an unknown
    // root so precheck bails with ParentMissing before any state change.
    let mut buf = empty_block();
    buf[100..108].copy_from_slice(&11u64.to_le_bytes()); // slot
    buf[108..116].copy_from_slice(&0u64.to_le_bytes()); // proposer_index
    buf[116] = 0xFF; // parent_root[0]

    let head_before = tile.last_applied;
    let nodes_before = tile.fork_choice.nodes.len();

    let _ = tile.try_apply_block(&buf, |_| {});

    assert_eq!(tile.last_applied, head_before, "head must be unchanged");
    assert_eq!(tile.fork_choice.nodes.len(), nodes_before, "no node added");
}

/// A gossip block shorter than the fixed prefix must not reach any
/// `SignedBeaconBlockView` accessor: they slice compile-time offsets and
/// `unwrap`, and `release-prod` aborts on panic.
#[test]
fn short_gossip_block_rejected_before_any_field_read() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile_with_keys(&mut tile, 4, 10);
    tile.sync_target = SyncUpdate::Following;

    for len in [0, 1, 100, 107, SIGNED_BEACON_BLOCK_MIN - 1] {
        let (data, read) = publish_block_bytes(&mut gp, &vec![0u8; len]);
        let pinned = tile.reader.acquire_in::<routes::PersistCaches>(read);
        let feedback = tile.apply_block(
            &data,
            &pinned,
            BlockSource::Gossip,
            false,
            &mut adapter.producers,
            |_, _| panic!("a malformed block must never be relayed"),
        );
        assert!(
            matches!(feedback, Feedback::Reject { block_root: None, .. }),
            "len {len}: {feedback:?}"
        );
    }

    // Control: a well-formed block gets through the gate, so the assertions
    // above are about the bound and not about a blanket reject.
    let mut bytes = empty_block();
    bytes[100..108].copy_from_slice(&11u64.to_le_bytes());
    bytes[116] = 0xFF; // unknown parent_root
    sign_block(&mut bytes);
    let (data, read) = publish_block_bytes(&mut gp, &bytes);
    let pinned = tile.reader.acquire_in::<routes::PersistCaches>(read);
    let feedback = tile.apply_block(
        &data,
        &pinned,
        BlockSource::Gossip,
        false,
        &mut adapter.producers,
        |_, _| panic!("an unimportable block must never be relayed"),
    );
    assert!(matches!(feedback, Feedback::RequestParent { .. }), "{feedback:?}");
}

fn insert_attester_slashing(block: &mut Vec<u8>, slashing: &[u8]) {
    let list = [&4u32.to_le_bytes()[..], slashing].concat();
    for field in [208, 212, 216, 380, 384, 388, 392] {
        let at = BODY + field;
        let offset = u32::from_le_bytes(block[at..at + 4].try_into().unwrap());
        put_u32(block, at, offset as usize + list.len());
    }
    let at = BODY + BEACON_BLOCK_BODY_FIXED;
    block.splice(at..at, list);
}

/// EIP-8560's test cases. The clock is past the epoch throughout: the block's
/// own epoch decides, whenever it arrives.
#[test]
fn block_with_attester_slashings_is_rejected_from_the_disabled_epoch() {
    let mut tile = make_tile_at_wall_slot(200);
    seed_tile_with_keys(&mut tile, 4, 10);
    Arc::make_mut(&mut tile.spec).attester_slashings_disabled_epoch = 3;
    let slashing = wrap_attester_slashing(
        &build_ia_with_indices(0, 0xAA, &[1]),
        &build_ia_with_indices(0, 0xBB, &[1]),
    );

    for (epoch, slashed, rejected) in
        [(2, false, false), (2, true, false), (3, false, false), (3, true, true), (4, true, true)]
    {
        let mut block = empty_block();
        block[100..108].copy_from_slice(&(epoch * SLOTS_PER_EPOCH).to_le_bytes());
        block[116] = 0xFF; // unknown parent_root
        if slashed {
            insert_attester_slashing(&mut block, &slashing);
        }
        sign_block(&mut block);

        let feedback = tile.try_apply_block(&block, |_| {});

        let case = format!("epoch {epoch}, slashed {slashed}: {feedback:?}");
        if rejected {
            let reason = "block carries attester slashings";
            assert!(
                matches!(feedback, Feedback::Reject { reason: r, .. } if r == reason),
                "{case}"
            );
        } else {
            assert!(matches!(feedback, Feedback::RequestParent { .. }), "{case}");
        }
    }
}

/// The tile reads gossip blocks out of its own tcache, so a test buffer has
/// to be published there to be readable back as `apply_block` sees it.
fn publish_block_bytes(producer: &mut TProducer, bytes: &[u8]) -> (Vec<u8>, TCacheRead) {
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

#[cfg(feature = "ef_tests")]
#[test]
fn api_block_reaches_storage_through_control_and_beacon_state() {
    use silver_common::{BlockSource, TReadMode, TileId};
    use silver_storage::tile::StorageTile;

    let (pre_ssz, block_ssz, _) = sanity_fixture_of("gloas", "empty_block_transition");
    let spec = SpecConfig { fulu_fork_epoch: 0, gloas_fork_epoch: 0, ..SpecConfig::mainnet() };
    let state = BeaconState::from_checkpoint(&pre_ssz, &spec, &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, _gp, _rp, _delivery) = make_tile_with_producers(slot, state, spec.clone());
    let mut boundary = TCache::producer(TCacheId::BoundaryProcessing, TEST_RING_BYTES);
    let proposed = TCache::producer(TCacheId::ProposedColumns, TEST_RING_BYTES);
    let rpc_columns = TCache::producer(TCacheId::RpcColumns, TEST_RING_BYTES);
    let columns = TCache::producer(TCacheId::ControlSlot, TEST_RING_BYTES);
    let mut table = *tile.reader.table();
    table.set(columns.cache_ref());
    table.set(boundary.cache_ref());
    table.set(proposed.cache_ref());
    table.set(rpc_columns.cache_ref());
    tile.reader = typed::Reader::new(table);
    tile.open_tcaches().unwrap();

    let mut control = typed::Reader::<routes::Control>::new(table);
    control
        .dynamic()
        .open_forwarder(TileId::Control, TCacheId::BoundaryProcessing, TReadMode::Sliding)
        .unwrap();
    let directory = ShmemDir::new().unwrap();
    let mut storage = StorageTile::new(
        table,
        TCache::producer(TCacheId::StorageDelivery, TEST_RING_BYTES),
        tile.state.reader(),
        0,
        Arc::new(spec),
        directory.path().to_str().unwrap().to_owned(),
        false,
        &[],
    )
    .unwrap();
    storage.open_tcaches().unwrap();
    let (mut spine, mut adapter) = spine_adapter(&tile);
    let mut storage_adapter = SpineAdapter::connect_tile(&storage, &mut *spine.spine);
    storage.on_attach(&mut storage_adapter);
    storage.loop_body(&mut storage_adapter);

    let (_, read) = publish_block_bytes(&mut boundary, &block_ssz);
    let control_read = control.acquire(typed::Read::<routes::BoundaryProcessing>::produced(read));
    let state_read = tile.reader.acquire(control_read.to_read());
    assert_eq!(state_read.buffer().unwrap().0, block_ssz);
    let forwarded = state_read.to_read();
    assert_eq!(
        (forwarded.id(), forwarded.seq()),
        (read.id(), read.seq()),
        "forwarding keeps the original cache and sequence"
    );
    adapter.produce(BeaconStateEvent::PersistBlock {
        ssz: forwarded.into(),
        source: BlockSource::Gossip,
        slot,
        block_root: [0; 32],
    });
    // The write lands over a few storage turns.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let files = loop {
        storage.loop_body(&mut storage_adapter);
        let files: Vec<_> = fs::read_dir(directory.path().join("unfinalized"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        if files.len() == 1 && fs::read(&files[0]).unwrap() == block_ssz {
            break files;
        }
        assert!(std::time::Instant::now() < deadline, "the block was not written: {files:?}");
    };
    assert_eq!(files.len(), 1);
}

struct Sink;

impl Tile<SilverSpine> for Sink {
    fn loop_body(&mut self, _: &mut SpineAdapter<SilverSpine>) {}
}

fn block_stages(sink: &mut SpineAdapter<SilverSpine>) -> Vec<(B256, BlockStage)> {
    let mut stages = Vec::new();
    sink.consume(|event: BeaconStateEvent, _| {
        if let BeaconStateEvent::BlockReceived { block_root, stage, .. } = event {
            stages.push((block_root, stage));
        }
    });
    stages
}

fn anchor_child(block_root: B256, state_id: StateId) -> BlockImport {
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

#[test]
fn heze_block_reports_empty_or_full_parent_from_its_bid() {
    use silver_common::test_util::{SynthBid, SynthBlock};

    let (mut tile, _gp, _rp, mut spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);
    Arc::make_mut(&mut tile.spec).heze_fork_epoch = 0;
    let parent = tile.fork_choice.find_node_idx(&ANCHOR_ROOT).unwrap();
    let parent_hash = tile.fork_choice.node(parent).payload.bid_block_hash;
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: BeaconStateEvent, _| {});
    for (hash, expected) in [(parent_hash, false), ([0xff; 32], true)] {
        let heze = SynthBlock::heze(11, SynthBid::new(&[]).parent_block_hash(hash))
            .parent_root(ANCHOR_ROOT);
        tile.emit_block_received(
            heze.bytes(),
            [3; 32],
            BlockStage::Applied,
            BlockSource::Rpc,
            &mut adapter.producers,
        );
        let mut result = None;
        sink.consume(|event: BeaconStateEvent, _| {
            if let BeaconStateEvent::BlockReceived { parent_root, parent_empty, .. } = event {
                assert_eq!(parent_root, ANCHOR_ROOT);
                result = Some(parent_empty);
            }
        });
        assert_eq!(result, Some(expected));
    }
}

#[test]
fn a_block_already_in_fork_choice_is_reported_already_known() {
    let (mut tile, mut gp, _rp, mut spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: BeaconStateEvent, _| {});

    let mut bytes = empty_block();
    bytes[100..108].copy_from_slice(&11u64.to_le_bytes());
    bytes[116..148].copy_from_slice(&ANCHOR_ROOT);
    let header = BeaconBlockHeader {
        slot: 11,
        proposer_index: 0,
        parent_root: ANCHOR_ROOT,
        state_root: [0u8; 32],
        body_root: ssz_hash::hash_tree_root_body(
            SignedBeaconBlockView::body(&bytes),
            BodyFork::Fulu,
        ),
    };
    let block_root = hash_tree_root_block_header(&header);
    tile.fork_choice.on_block(anchor_child(block_root, tile.last_applied));

    let (data, read) = publish_block_bytes(&mut gp, &bytes);
    let pinned = tile.reader.acquire_in::<routes::PersistCaches>(read);
    let feedback = tile.apply_block(
        &data,
        &pinned,
        BlockSource::Rpc,
        false,
        &mut adapter.producers,
        |_, _| panic!("a repeat is never relayed"),
    );
    assert_eq!(feedback, Feedback::BlockKnown(block_root));
    assert_eq!(block_stages(&mut sink), [(block_root, BlockStage::AlreadyKnown)]);
}

/// The fixtures sign under Fulu from genesis; mainnet's fork schedule would
/// put a Phase0 domain on their signatures.
#[cfg(feature = "ef_tests")]
fn fulu_from_genesis() -> SpecConfig {
    SpecConfig { fulu_fork_epoch: 0, ..SpecConfig::mainnet() }
}

/// `pre`, `blocks_0` and `post` of a mainnet Fulu sanity fixture, decompressed.
#[cfg(feature = "ef_tests")]
fn sanity_fixture(name: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    sanity_fixture_of("fulu", name)
}

#[cfg(feature = "ef_tests")]
fn sanity_fixture_of(fork: &str, name: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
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

/// Read expected roots from the block header and EF post-state, independently
/// of the duty-dependent lookup under test.
#[cfg(feature = "ef_tests")]
fn fixture_head_roots(block_ssz: &[u8], post_ssz: &[u8]) -> HeadRoots {
    let epoch = SignedBeaconBlockView::slot(block_ssz) / SLOTS_PER_EPOCH;
    let mut post = BeaconState::from_checkpoint(post_ssz, &fulu_from_genesis(), &[])
        .unwrap_or_else(|e| panic!("decompose post: {e}"));
    let id = post.roll_fresh();
    let ring = post.block_roots.view(id.block_roots_idx);
    HeadRoots {
        state_root: *SignedBeaconBlockView::state_root(block_ssz),
        previous_duty_dependent_root: ring
            .at_slot((epoch.saturating_sub(1) * SLOTS_PER_EPOCH).saturating_sub(1)),
        current_duty_dependent_root: ring.at_slot((epoch * SLOTS_PER_EPOCH).saturating_sub(1)),
    }
}

#[cfg(feature = "ef_tests")]
#[test]
fn a_block_is_applied_once_and_already_known_on_repeat() {
    let (pre_ssz, block_ssz, _) = sanity_fixture("attestation");
    let state = BeaconState::from_checkpoint(&pre_ssz, &SpecConfig::mainnet(), &[])
        .unwrap_or_else(|e| panic!("decompose checkpoint: {e}"));
    let block_slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, mut gp, _rp, mut spine, mut adapter) =
        tile_with_producers_on(block_slot + 1, state, SpecConfig::mainnet());
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: BeaconStateEvent, _| {});

    // The checkpoint was loaded without decompressed pubkeys, so this import
    // bypasses proposer-signature verification.
    let (data, read) = publish_block_bytes(&mut gp, &block_ssz);
    let pinned = tile.reader.acquire_in::<routes::PersistCaches>(read);
    let feedback = tile.apply_block(
        &data,
        &pinned,
        BlockSource::Gossip,
        true,
        &mut adapter.producers,
        |_, _| {},
    );
    let Feedback::BlockImported(block_root) = feedback else { panic!("{feedback:?}") };
    assert_eq!(block_stages(&mut sink), [(block_root, BlockStage::Applied)]);

    let (data, read) = publish_block_bytes(&mut gp, &block_ssz);
    let pinned = tile.reader.acquire_in::<routes::PersistCaches>(read);
    let feedback = tile.apply_block(
        &data,
        &pinned,
        BlockSource::Rpc,
        false,
        &mut adapter.producers,
        |_, _| panic!("a repeat is never relayed"),
    );
    assert_eq!(feedback, Feedback::BlockKnown(block_root));
    assert_eq!(block_stages(&mut sink), [(block_root, BlockStage::AlreadyKnown)]);
}

/// A timely block imported before its slot's tick still takes the proposer
/// boost: the store time advances before the block joins, as in the spec.
#[cfg(feature = "ef_tests")]
#[test]
fn block_before_slot_tick_takes_proposer_boost() {
    let (pre_ssz, block_ssz, _) = sanity_fixture("attestation");
    let state = BeaconState::from_checkpoint(&pre_ssz, &SpecConfig::mainnet(), &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, mut gp, _rp, _spine, mut adapter) =
        tile_with_producers_on(slot - 1, state, SpecConfig::mainnet());
    tile.fork_choice.set_proposer_boost(tile.head_block_root());

    tile.ticker.set_current_slot(slot);
    let (data, read) = publish_block_bytes(&mut gp, &block_ssz);
    let pinned = tile.reader.acquire_in::<routes::PersistCaches>(read);
    let feedback = tile.apply_block(
        &data,
        &pinned,
        BlockSource::Gossip,
        true,
        &mut adapter.producers,
        |_, _| {},
    );

    assert_eq!(feedback, Feedback::BlockImported(tile.fork_choice.proposer_boost_root));
}

#[cfg(feature = "ef_tests")]
#[test]
fn an_imported_block_publishes_its_own_head_metadata() {
    let (pre_ssz, block_ssz, post_ssz) = sanity_fixture("attestation");
    let state = BeaconState::from_checkpoint(&pre_ssz, &fulu_from_genesis(), &[])
        .unwrap_or_else(|e| panic!("decompose checkpoint: {e}"));
    let expected = fixture_head_roots(&block_ssz, &post_ssz);
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let block_root = block_root_fulu(&block_ssz);
    let (mut tile, _gp, mut rp, mut spine, mut adapter) =
        tile_with_producers_on(slot + 1, state, fulu_from_genesis());
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: BeaconStateEvent, _| {});
    tile.loop_body(&mut adapter);
    let _ = Published::drain(&mut sink);

    let (_, read) = publish_block_bytes(&mut rp, &block_ssz);
    sink.produce(live_block_response(read));
    tile.loop_body(&mut adapter);

    assert_eq!(Published::drain(&mut sink).last_head(), StatusHead {
        root: block_root,
        slot,
        optimistic: true,
        roots: Some(expected),
        payload: PayloadResolution::Full,
    });
}

#[cfg(feature = "ef_tests")]
#[test]
fn a_replayed_block_publishes_its_own_head_metadata() {
    let (pre_ssz, block_ssz, post_ssz) = sanity_fixture("skipped_slots");
    let state = BeaconState::from_checkpoint(&pre_ssz, &fulu_from_genesis(), &[])
        .unwrap_or_else(|e| panic!("decompose checkpoint: {e}"));
    let parent_slot = state.slot_states.finalized_view().state().latest_block_header.slot;
    let expected = fixture_head_roots(&block_ssz, &post_ssz);
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, _gp, _rp, mut replay) =
        make_tile_with_producers(slot + 1, state, fulu_from_genesis());
    let (mut spine, mut adapter) = spine_adapter(&tile);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: BeaconStateEvent, _| {});
    tile.loop_body(&mut adapter);
    let _ = Published::drain(&mut sink);

    let (_, read) = publish_block_bytes(&mut replay, &block_ssz);
    sink.produce(ReplayBlock::Block { ssz: read });
    tile.loop_body(&mut adapter);

    let events = Published::drain(&mut sink);
    assert_eq!(events.gaps(), [(parent_slot, slot, block_root_fulu(&block_ssz))]);
    assert_eq!(events.last_head(), StatusHead {
        root: block_root_fulu(&block_ssz),
        slot,
        optimistic: true,
        roots: Some(expected),
        payload: PayloadResolution::Full,
    });
}

#[cfg(feature = "ef_tests")]
#[test]
fn the_anchor_reports_its_block_slot_not_the_checkpoint_state_slot() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("consensus-spec-tests/tests")
        .join(silver_preset::PRESET_BASE)
        .join("fulu/sanity/slots/pyspec_tests/slots_2/post.ssz_snappy");
    let raw = fs::read(&path)
        .unwrap_or_else(|e| panic!("{}: {e} (run `just ef-tests-download`)", path.display()));
    let ssz = snap::Decoder::new().decompress_vec(&raw).expect("snappy post");
    let state = BeaconState::from_checkpoint(&ssz, &SpecConfig::mainnet(), &[])
        .unwrap_or_else(|e| panic!("decompose checkpoint: {e}"));

    let header = state.slot_states.finalized_view().state().latest_block_header;
    let state_slot = state.slot_states.finalized_view().slot_number();
    assert!(state_slot > header.slot, "fixture premise: state {state_slot}, block {}", header.slot);
    assert_ne!(header.state_root, [0u8; 32], "fixture premise: the header names its state");

    let (mut tile, _gp, _rp, _replay) =
        make_tile_with_producers(state_slot, state, SpecConfig::mainnet());
    let BeaconStateEvent::Status { ssz, head_roots, .. } = tile.status_event(tile.selected_head())
    else {
        panic!("status_event produces Status")
    };
    assert_eq!(StatusView::head_slot(&ssz), header.slot, "p2p Status names the anchor block");
    assert_eq!(*StatusView::head_root(&ssz), tile.head_block_root());
    assert_eq!(
        head_roots.map(|roots| roots.state_root),
        Some(header.state_root),
        "the anchor block's declared state"
    );
}

#[test]
fn an_anchor_whose_state_outran_the_ring_reports_no_head_metadata() {
    let anchor_at = |state_slot: Slot| {
        let mut tile = make_tile();
        seed_tile(&mut tile, 4, state_slot);
        let cp = Checkpoint { epoch: 0, root: ANCHOR_ROOT };
        tile.fork_choice = ForkChoice::init(
            cp,
            cp,
            70,
            ANCHOR_ROOT,
            ANCHOR_STATE_ROOT,
            AnchorPayload::PreGloas([0u8; 32]),
            tile.last_applied,
            4,
            tile.spec.gloas_fork_epoch,
        );
        tile
    };
    // The previous decision slot for a head in epoch 2 is slot 31.
    let edge = SLOTS_PER_HISTORICAL_ROOT as u64 + 31;

    let tile = anchor_at(edge);
    assert!(
        tile.head_roots(tile.selected_head()).is_some(),
        "a state at {edge} still holds slot 31, the oldest slot in its ring"
    );

    let tile = anchor_at(edge + 1);
    assert_eq!(
        tile.head_roots(tile.selected_head()),
        None,
        "one slot later that root is gone, and so is the whole snapshot"
    );
}

/// Fulu requires the execution timestamp and the active blob limit before a
/// block is propagated. The STF checks both, but that runs after the relay.
#[test]
fn payload_timestamp_and_blob_count_are_checked_before_relay() {
    const PARENT_SLOT: u64 = 10;
    let slot = PARENT_SLOT + 1;

    let spec = SpecConfig::mainnet();
    let max_blobs = spec.blob_params_at(0).max_blobs_per_block as usize;
    // The test state's genesis_time is 0, so the stamp is purely slot-derived.
    let good_stamp = slot * spec.seconds_per_slot();

    for (stamp, commitments, want_accepted) in [
        (good_stamp, max_blobs, true),
        (good_stamp + 1, 0, false),
        (good_stamp - 1, 0, false),
        (good_stamp, max_blobs + 1, false),
    ] {
        let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(PARENT_SLOT + 2);
        seed_tile(&mut tile, 4, PARENT_SLOT);
        tile.sync_target = SyncUpdate::Following;

        let bytes = fulu_block_with_payload(slot, stamp, commitments);
        let (data, read) = publish_block_bytes(&mut gp, &bytes);

        let mut relayed = false;
        let pinned = tile.reader.acquire_in::<routes::PersistCaches>(read);
        let feedback = tile.apply_block(
            &data,
            &pinned,
            BlockSource::Gossip,
            true, // the signature is not what these cases are about
            &mut adapter.producers,
            |_, _| relayed = true,
        );

        // The well-formed case still fails the STF (synthetic parent root), so
        // only the precheck rejections are observable through the feedback.
        if !want_accepted {
            assert!(
                matches!(feedback, Feedback::Reject { .. }),
                "stamp={stamp} commitments={commitments}: {feedback:?}"
            );
        }
        assert_eq!(
            relayed, want_accepted,
            "stamp={stamp} commitments={commitments}: relay must follow the precheck"
        );
    }
}

/// `empty_block` on the anchor at `slot`, its payload stamped `timestamp` and
/// followed by `n_commitments` (zeroed) blob commitments.
fn fulu_block_with_payload(slot: u64, timestamp: u64, n_commitments: usize) -> Vec<u8> {
    let mut b = empty_block();
    b[100..108].copy_from_slice(&slot.to_le_bytes());
    b[116..148].copy_from_slice(&ANCHOR_ROOT);

    let payload = BODY + BEACON_BLOCK_BODY_FIXED;
    b[payload + 428..payload + 436].copy_from_slice(&timestamp.to_le_bytes());

    let commitments_at = payload + EXECUTION_PAYLOAD_FIXED;
    let commitments_len = n_commitments * BYTES_PER_KZG_COMMITMENT;
    b.splice(commitments_at..commitments_at, std::iter::repeat_n(0u8, commitments_len));
    put_u32(&mut b, BODY + 392, commitments_at - BODY + commitments_len); // execution_requests
    b
}

/// Non-canonical re-encoding of a Fulu block with the same field contents:
/// a 4-byte gap between the body's fixed part and its first list, every body
/// offset shifted past it.
fn body_with_gap(block: &[u8]) -> Vec<u8> {
    let mut b = block.to_vec();
    let gap = BODY + BEACON_BLOCK_BODY_FIXED;
    b.splice(gap..gap, [0u8; 4]);
    for off in [200, 204, 208, 212, 216, 380, 384, 388, 392] {
        let at = BODY + off;
        let v = u32::from_le_bytes(b[at..at + 4].try_into().unwrap()) as usize;
        put_u32(&mut b, at, v + 4);
    }
    b
}

/// The gap re-encoding hashes to the honest body root, so the proposer's
/// signature still verifies over it; only the canonical check stands between
/// it and a relay that every strict peer would penalise.
#[test]
fn non_canonical_body_is_rejected_before_relay() {
    const PARENT_SLOT: u64 = 10;
    let slot = PARENT_SLOT + 1;
    let stamp = slot * SpecConfig::mainnet().seconds_per_slot();

    let honest = fulu_block_with_payload(slot, stamp, 0);
    let gapped = body_with_gap(&honest);
    assert_eq!(
        ssz_hash::hash_tree_root_body_fulu(&honest[BODY..]),
        ssz_hash::hash_tree_root_body_fulu(&gapped[BODY..]),
        "the attack premise: the gap is invisible to the hash"
    );

    for (bytes, want_reject) in [(honest, false), (gapped, true)] {
        let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(PARENT_SLOT + 2);
        seed_tile(&mut tile, 4, PARENT_SLOT);
        tile.sync_target = SyncUpdate::Following;
        let (data, read) = publish_block_bytes(&mut gp, &bytes);

        let mut relayed = false;
        let pinned = tile.reader.acquire_in::<routes::PersistCaches>(read);
        let feedback = tile.apply_block(
            &data,
            &pinned,
            BlockSource::Gossip,
            true,
            &mut adapter.producers,
            |_, _| relayed = true,
        );

        assert_eq!(
            matches!(feedback, Feedback::Reject { block_root: None, .. }),
            want_reject,
            "{feedback:?}"
        );
        assert_eq!(relayed, !want_reject, "relay must follow the canonical check");
    }
}

/// Spec: a block must sit strictly after the finalized checkpoint's start
/// slot, not merely in or after its epoch.
#[test]
fn block_at_the_finalized_start_slot_is_ignored() {
    const PARENT_SLOT: u64 = 31;
    let finalized_slot = SLOTS_PER_EPOCH;

    for (slot, want_ignore) in [(finalized_slot, true), (finalized_slot + 1, false)] {
        let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(slot + 1);
        seed_tile(&mut tile, 4, PARENT_SLOT);
        tile.sync_target = SyncUpdate::Following;
        let finalized = Checkpoint { epoch: 1, ..tile.fork_choice.finalized_checkpoint() };
        tile.fork_choice.set_finalized_checkpoint(finalized);

        let stamp = slot * SpecConfig::mainnet().seconds_per_slot();
        let bytes = fulu_block_with_payload(slot, stamp, 0);
        let (data, read) = publish_block_bytes(&mut gp, &bytes);
        let pinned = tile.reader.acquire_in::<routes::PersistCaches>(read);
        let feedback = tile.apply_block(
            &data,
            &pinned,
            BlockSource::Gossip,
            true,
            &mut adapter.producers,
            |_, _| {},
        );

        assert_eq!(matches!(feedback, Feedback::Ignore), want_ignore, "slot {slot}: {feedback:?}");
    }
}

/// Fixture bypass: signature checking is skipped to isolate proposer lookup.
/// Past the parent's lookahead the proposer comes from the block's epoch-start
/// state, and a wrong one is rejected before the transition.
#[test]
fn block_relay_requires_the_expected_proposer() {
    const PARENT_SLOT: u64 = 10;
    const VALIDATORS: u64 = 4;
    let last_in_window = PROPOSER_LOOKAHEAD_SIZE as u64 - 1;
    for target in
        [SyncUpdate::Following, SyncUpdate::SyncingHead { head_slot: 400, head_root: [9; 32] }]
    {
        for slot in
            [PARENT_SLOT + 1, last_in_window, last_in_window + 1, last_in_window + SLOTS_PER_EPOCH]
        {
            for want_relay in [true, false] {
                let (mut tile, mut gp, _rp, mut spine, mut adapter) = tile_with_producers(slot);
                seed_tile(&mut tile, VALIDATORS as usize, PARENT_SLOT);
                tile.sync_target = target;
                adapter.consume(|_: PeerEvent, _| {});

                let epoch_start = tile.epoch_start_state(tile.last_applied, slot);
                let expected =
                    lookahead_proposer(&tile.state.read_view(epoch_start), slot).unwrap();
                let proposer = if want_relay { expected } else { (expected + 1) % VALIDATORS };

                let stamp = slot * SpecConfig::mainnet().seconds_per_slot();
                let mut bytes = fulu_block_with_payload(slot, stamp, 0);
                bytes[108..116].copy_from_slice(&proposer.to_le_bytes());
                let msg = gossip_msg(&mut gp, &bytes, GossipTopic::BeaconBlock);
                let msg_seq = msg.ssz.seq();
                let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
                engine_requests(&mut sink);
                assert!(tile.handle_gossip(msg.ssz, msg, true, &mut adapter.producers));

                let mut relays = Vec::new();
                adapter.consume(|event: PeerEvent, _| {
                    if let PeerEvent::SendGossip { topic, ssz, .. } = event {
                        assert_eq!(topic, GossipTopic::BeaconBlock);
                        relays.push(ssz.seq());
                    }
                });
                assert_eq!(
                    relays,
                    if want_relay { vec![msg_seq] } else { vec![] },
                    "{target:?}, slot {slot}, proposer {proposer}"
                );
                let sent_payload = engine_requests(&mut sink)
                    .iter()
                    .any(|request| matches!(request, EngineReq::NewPayload(_)));
                let applies = want_relay && target == SyncUpdate::Following;
                assert_eq!(sent_payload, applies, "{target:?}, slot {slot}, proposer {proposer}");
            }
        }
    }
}

// ── pending-block bounds ──

#[test]
fn pending_admission_window_bounds() {
    let mut tile = make_tile_at_wall_slot(50);
    seed_tile(&mut tile, 4, 10);
    let fin = tile.head_finalized_checkpoint().epoch * SLOTS_PER_EPOCH;
    let tol = tile.pending_bounds.future_tolerance;
    // At/below the finalized boundary: rejected.
    assert!(!tile.within_pending_window(fin));
    // Above finalized and within the future tolerance: admitted.
    assert!(tile.within_pending_window(fin + 1));
    assert!(tile.within_pending_window(50 + tol));
    // Beyond the future tolerance: rejected.
    assert!(!tile.within_pending_window(50 + tol + 1));
}

struct TestSpine {
    spine: Box<SilverSpine>,
    _dir: ShmemDir,
}

/// Tile (seed separately) plus a spine + adapter, so tests can drive
/// `buffer_orphan`, which produces into `adapter.producers`. The spine is
/// returned to keep it alive for the adapter.
fn tile_with_producers(
    wall_slot: u64,
) -> (BeaconStateTile, GossipProducer, TProducer, TestSpine, SpineAdapter<SilverSpine>) {
    tile_with_producers_on(wall_slot, BeaconState::empty_test(0), SpecConfig::mainnet())
}

fn tile_with_producers_on(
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
fn spine_adapter(tile: &BeaconStateTile) -> (TestSpine, SpineAdapter<SilverSpine>) {
    let dir = ShmemDir::new().expect("temp base");
    let mut spine = Box::new(SilverSpine::new_with_base_dir(dir.path(), None));
    let adapter = SpineAdapter::connect_tile(tile, &mut spine);
    (TestSpine { spine, _dir: dir }, adapter)
}

fn root_with(idx: u64, tag: u8) -> B256 {
    let mut r = [0u8; 32];
    r[..8].copy_from_slice(&idx.to_le_bytes());
    r[31] = tag;
    r
}

/// Buffer an orphan under a distinct missing parent `idx`, just ahead of
/// the head so the slot-distance fallback stays clear. Its own root is in a
/// separate tag namespace so it never collides with another entry.
fn buffer_orphan_idx(
    tile: &mut BeaconStateTile,
    gp: &mut TProducer,
    producers: &mut Producers,
    idx: u64,
) {
    let slot = tile.head_state_slot() + 1;
    park_orphan_idx(tile, gp, producers, idx, unscheduled(slot, idx));
}

fn park_orphan_idx(
    tile: &mut BeaconStateTile,
    gp: &mut TProducer,
    producers: &mut Producers,
    idx: u64,
    proposer_slot: ProposerSlot,
) -> bool {
    let msg = gossip_pending(tile, gp, proposer_slot.slot);
    tile.buffer_orphan(root_with(idx, 0x00), root_with(idx, 0xFF), msg, proposer_slot, producers)
}

/// Signed block just well-formed enough to reach the parent lookup: the
/// message's slot sits at [100..108), its proposer at [108..116) and its
/// parent root at [116..148).
fn empty_block_at(slot: u64, proposer_index: u64, parent_root: B256) -> Vec<u8> {
    let mut bytes = empty_block();
    bytes[100..108].copy_from_slice(&slot.to_le_bytes());
    bytes[108..116].copy_from_slice(&proposer_index.to_le_bytes());
    bytes[116..148].copy_from_slice(&parent_root);
    sign_block(&mut bytes);
    bytes
}

/// Signs with the key `seed_tile_with_keys` gives the block's proposer, under
/// the all-default signing domain of `seed_immutable`.
fn sign_block(bytes: &mut [u8]) {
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

/// A block that would park is checked against the head state first: an
/// unsigned one is rejected. Without its parent the head's lookahead does not
/// bind it, as it may sit on a branch with another seed, so one from another
/// proposer still asks for its parent.
#[test]
fn orphan_parks_only_with_its_proposers_signature() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile_with_keys(&mut tile, 4, 10);
    tile.sync_target = SyncUpdate::Following;
    let mut apply = |tile: &mut BeaconStateTile, bytes: &[u8]| {
        let (data, read) = publish_block_bytes(&mut gp, bytes);
        let pinned = tile.reader.acquire_in::<routes::PersistCaches>(read);
        tile.apply_block(
            &data,
            &pinned,
            BlockSource::Gossip,
            false,
            &mut adapter.producers,
            |_, _| panic!("an unimportable block must never be relayed"),
        )
    };

    let signed = empty_block_at(11, 0, [0xFF; 32]);
    let mut unsigned = signed.clone();
    unsigned[4..100].fill(0);
    let feedback = apply(&mut tile, &unsigned);
    assert!(matches!(feedback, Feedback::Reject { .. }), "{feedback:?}");

    let mut other_proposer = signed.clone();
    other_proposer[108..116].copy_from_slice(&1u64.to_le_bytes());
    sign_block(&mut other_proposer);
    let feedback = apply(&mut tile, &other_proposer);
    assert!(matches!(feedback, Feedback::RequestParent { .. }), "{feedback:?}");

    let feedback = apply(&mut tile, &signed);
    assert!(matches!(feedback, Feedback::RequestParent { .. }), "{feedback:?}");
}

fn rpc_block(producer: &mut TProducer, slot: u64, parent_root: B256) -> TCacheRead {
    publish_block_bytes(producer, &empty_block_at(slot, 0, parent_root)).1
}

fn live_block_response(ssz: TCacheRead) -> RpcInbound {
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

fn sync_needs(sink: &mut SpineAdapter<SilverSpine>) -> Vec<SyncNeed> {
    let mut needs = Vec::new();
    sink.consume(|need: SyncNeed, _| needs.push(need));
    needs
}

/// A parked child's bytes live only in the RPC ring. They are pinned while it
/// is parked, so the ring blocks at the child instead of turning over it, and
/// the replay always finds them.
#[test]
fn parked_orphan_pins_its_bytes_until_replay() {
    const JUNK_BYTES: usize = 1 << 16;
    let (mut tile, _gp, mut rp, mut spine, mut adapter) = tile_with_producers(200);
    seed_tile_with_keys(&mut tile, 4, 10);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: SyncNeed, _| {});
    sink.consume(|_: BeaconStateEvent, _| {});

    let child = empty_block_at(11, 0, A_ROOT);
    let (_, ssz) = publish_block_bytes(&mut rp, &child);
    tile.on_rpc_inbound(live_block_response(ssz), &mut adapter.producers);
    let blocker = BlockBlocker::ParentImported(A_ROOT);
    assert_eq!(sync_needs(&mut sink), [
        SyncNeed::block_arrived(block_root_fulu(&child), 11),
        blocker.dependency(Some(11))
    ]);
    assert!(matches!(Published::drain(&mut sink).0.as_slice(), [
        BeaconStateEvent::BlockReceived {
            stage: BlockStage::AwaitParent,
            parent_root: A_ROOT,
            parent_slot: None,
            ..
        }
    ]));

    // Junk responses fail the size check and are released like real traffic;
    // the tail follows them up to the pinned child and the producer blocks.
    let junk = vec![0u8; JUNK_BYTES];
    let mut produced = 0;
    while let Some(mut r) = rp.reserve(JUNK_BYTES, true) {
        r.buffer().unwrap().copy_from_slice(&junk);
        r.increment_offset(JUNK_BYTES);
        tile.on_rpc_inbound(live_block_response(r.read()), &mut adapter.producers);
        tile.reader.free();
        produced += 1;
        assert!(produced <= TEST_RING_BYTES / JUNK_BYTES, "the ring turned over the parked child");
    }
    assert!(sync_needs(&mut sink).is_empty(), "junk asks for nothing");

    // The parent is still unknown here, so the intact child parks again and
    // chases it; a lapped child would have had to ask for itself.
    tile.replay_blocked(BlockBlocker::ParentImported(A_ROOT), &mut adapter.producers);
    assert_eq!(sync_needs(&mut sink), [
        SyncNeed::block_arrived(block_root_fulu(&child), 11),
        blocker.dependency(Some(11))
    ]);
    assert_eq!(tile.pending_blocks.orphan_parents(), 1);
}

/// Once its reader runs most of a ring ahead, a parked child's pin is dropped
/// and its bytes go. Its parent's import then asks for it by root.
#[test]
fn lapped_orphan_is_requested_at_its_parents_import() {
    const JUNK_BYTES: usize = 1 << 12;
    let (mut tile, _gp, mut rp, mut spine, mut adapter) = tile_with_producers(200);
    seed_tile_with_keys(&mut tile, 4, 10);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    let parent_root = [0xAAu8; 32];
    let child = empty_block_at(11, 0, parent_root);
    let (_, ssz) = publish_block_bytes(&mut rp, &child);
    tile.on_rpc_inbound(live_block_response(ssz), &mut adapter.producers);

    for _ in 0..2 * TEST_RING_BYTES / JUNK_BYTES {
        let (_, ssz) = publish_block_bytes(&mut rp, &[0; JUNK_BYTES]);
        tile.on_rpc_inbound(live_block_response(ssz), &mut adapter.producers);
        tile.reader.free();
    }
    sync_needs(&mut sink);
    tile.replay_blocked(BlockBlocker::ParentImported(parent_root), &mut adapter.producers);
    let child_root = silver_common::block_root_fulu(&child);
    assert_eq!(sync_needs(&mut sink), [SyncNeed::missing_block(child_root, 11),]);
    assert_eq!(tile.pending_blocks.orphan_parents(), 0);
}

/// A lapped child is not held, and its fetched copy parks in its place, so
/// the parent's import replays the copy.
#[test]
fn fetched_copy_replaces_a_lapped_orphan() {
    const JUNK_BYTES: usize = 1 << 12;
    let (mut tile, _gp, mut rp, mut spine, mut adapter) = tile_with_producers(200);
    seed_tile_with_keys(&mut tile, 4, 10);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    let parent_root = [0xAAu8; 32];
    let child = empty_block_at(11, 0, parent_root);
    let child_root = silver_common::block_root_fulu(&child);
    let (_, ssz) = publish_block_bytes(&mut rp, &child);
    tile.on_rpc_inbound(live_block_response(ssz), &mut adapter.producers);
    for _ in 0..2 * TEST_RING_BYTES / JUNK_BYTES {
        let (_, ssz) = publish_block_bytes(&mut rp, &[0; JUNK_BYTES]);
        tile.on_rpc_inbound(live_block_response(ssz), &mut adapter.producers);
        tile.reader.free();
    }
    assert!(!tile.pending_blocks.holds(&child_root));

    let (_, ssz) = publish_block_bytes(&mut rp, &child);
    tile.on_rpc_inbound(live_block_response(ssz), &mut adapter.producers);
    let blocker = BlockBlocker::ParentImported(parent_root);
    assert_eq!(tile.pending_blocks.len_of(blocker), 1, "the copy takes the lapped one's place");
    sync_needs(&mut sink);

    tile.replay_blocked(blocker, &mut adapter.producers);
    assert_eq!(sync_needs(&mut sink), [
        SyncNeed::block_arrived(child_root, 11),
        blocker.dependency(Some(11))
    ]);
}

#[test]
fn child_requests_parent_after_columns_arrive_and_retries_once_on_expiry() {
    let (mut tile, mut gp, _rp, mut spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: SyncNeed, _| {});
    let (parent, block_root) = (root_with(0, 0x00), root_with(0, 0xFF));
    let slot = tile.head_state_slot() + 2;
    tile.handle_data_columns_available(parent, slot - 1, &mut adapter.producers);
    assert!(tile.pending_blocks.is_available(&parent));
    assert!(!tile.pending_blocks.holds(&parent));
    let msg = gossip_pending(&mut tile, &mut gp, slot);
    tile.buffer_orphan(parent, block_root, msg, unscheduled(slot, 0), &mut adapter.producers);
    assert_eq!(sync_needs(&mut sink), [
        SyncNeed::block_arrived(block_root, slot),
        SyncNeed::Dependency { root: parent, slot: Some(slot), kind: DataKind::Block },
    ]);
    let parked_at = tile.ticker.current_slot();

    tile.expire_orphans(parked_at + ORPHAN_TIMEOUT_SLOTS, &mut adapter.producers);
    assert_eq!(tile.pending_blocks.orphan_parents(), 1, "kept within the timeout");
    assert!(sync_needs(&mut sink).is_empty());

    tile.expire_orphans(parked_at + ORPHAN_TIMEOUT_SLOTS + 1, &mut adapter.producers);
    assert_eq!(tile.pending_blocks.orphan_parents(), 0, "dropped after the timeout");
    assert_eq!(sync_needs(&mut sink), [
        SyncNeed::lookup_block(parent, slot),
        SyncNeed::Dependency { root: parent, slot: None, kind: DataKind::Block },
    ]);
    assert!(tile.pending_blocks.is_available(&parent));
}

#[test]
fn a_parent_parked_on_its_own_parent_already_answers_the_child() {
    let (mut tile, _gp, mut rp, mut spine, mut adapter) = tile_with_producers(20);
    seed_tile_with_keys(&mut tile, 4, 10);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: SyncNeed, _| {});
    let parent = empty_block_at(11, 0, A_ROOT);
    let root = block_root_fulu(&parent);
    let blocker = BlockBlocker::ParentImported(root);
    let child = empty_block_at(12, 0, root);
    tile.ticker.set_current_slot(20);
    let (_, ssz) = publish_block_bytes(&mut rp, &child);
    tile.on_rpc_inbound(live_block_response(ssz), &mut adapter.producers);
    assert_eq!(sync_needs(&mut sink), [
        SyncNeed::block_arrived(block_root_fulu(&child), 12),
        blocker.dependency(Some(12))
    ]);
    tile.ticker.set_current_slot(21);
    let (_, ssz) = publish_block_bytes(&mut rp, &parent);
    tile.on_rpc_inbound(live_block_response(ssz), &mut adapter.producers);
    assert_eq!(sync_needs(&mut sink), [
        SyncNeed::block_arrived(root, 11),
        BlockBlocker::ParentImported(A_ROOT).dependency(Some(11)),
    ]);
    tile.expire_orphans(21 + ORPHAN_TIMEOUT_SLOTS, &mut adapter.producers);
    assert!(tile.pending_blocks.holds(&root));
    assert_eq!(sync_needs(&mut sink), [blocker.dependency(None)]);
}

#[test]
fn retained_child_requests_its_parent_again_when_the_parent_expires() {
    let (mut tile, mut gp, _rp, mut spine, mut adapter) = tile_with_producers(20);
    seed_tile(&mut tile, 4, 10);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: SyncNeed, _| {});
    let parent = [0xBB; 32];
    for (slot, root, missing) in [(20, parent, A_ROOT), (21, [0xCC; 32], parent)] {
        tile.ticker.set_current_slot(slot);
        let msg = gossip_pending(&mut tile, &mut gp, slot);
        assert!(tile.buffer_orphan(
            missing,
            root,
            msg,
            unscheduled(slot, 0),
            &mut adapter.producers
        ));
    }
    let wait = BlockBlocker::ParentImported(parent).dependency(Some(21));
    assert!(!sync_needs(&mut sink).contains(&wait), "the parent is still held");
    tile.expire_orphans(21 + ORPHAN_TIMEOUT_SLOTS, &mut adapter.producers);
    assert_eq!(sync_needs(&mut sink), [
        SyncNeed::lookup_block(A_ROOT, 20),
        BlockBlocker::ParentImported(A_ROOT).dependency(None),
        wait,
    ]);
}

#[test]
fn a_replay_that_drops_a_parent_requests_it_for_its_child() {
    let (mut tile, mut gp, mut rp, mut spine, mut adapter) = tile_with_producers(12);
    seed_tile_with_keys(&mut tile, 4, 10);
    tile.sync_target = SyncUpdate::Following;
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: SyncNeed, _| {});
    let parent = empty_block_at(11, 0, A_ROOT);
    let root = block_root_fulu(&parent);
    let msg = gossip_msg(&mut gp, &parent, GossipTopic::BeaconBlock);
    assert!(tile.handle_gossip(msg.ssz, msg, false, &mut adapter.producers));
    assert!(tile.pending_blocks.holds(&root));
    let child = empty_block_at(12, 0, root);
    let (_, ssz) = publish_block_bytes(&mut rp, &child);
    tile.on_rpc_inbound(live_block_response(ssz), &mut adapter.producers);
    let wait = BlockBlocker::ParentImported(root).dependency(Some(12));
    assert!(!sync_needs(&mut sink).contains(&wait), "the parent is still held");

    for tag in [0xD1, 0xD2] {
        let other = empty_block_at(11, 0, [tag; 32]);
        let header = silver_slashing::SignedHeader::of_block(&other, &[0; 32]);
        tile.detection.proposals.observe(header, false);
    }
    tile.replay_blocked(BlockBlocker::ParentImported(A_ROOT), &mut adapter.producers);
    assert!(!tile.pending_blocks.holds(&root), "the replay dropped it");
    assert_eq!(sync_needs(&mut sink), [wait]);
}

#[test]
fn a_parent_rejected_at_replay_is_not_requested_again() {
    let (mut tile, mut gp, _rp, mut spine, mut adapter) = tile_with_producers(12);
    seed_tile_with_keys(&mut tile, 4, 10);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    let mut parent = empty_block_at(11, 0, A_ROOT);
    parent[4..100].fill(0);
    let root = block_root_fulu(&parent);
    let msg = gossip_msg(&mut gp, &parent, GossipTopic::BeaconBlock);
    let read = tile.reader.acquire_in::<routes::PersistCaches>(msg.ssz);
    let pending = Pending { read, meta: BlockArrival::Gossip(msg) };
    assert!(tile.buffer_orphan(A_ROOT, root, pending, unscheduled(11, 0), &mut adapter.producers));
    let child = gossip_pending(&mut tile, &mut gp, 12);
    assert!(tile.buffer_orphan(
        root,
        [0xCC; 32],
        child,
        unscheduled(12, 0),
        &mut adapter.producers
    ));
    sync_needs(&mut sink);
    tile.fork_choice.on_block(anchor_child(A_ROOT, tile.last_applied));

    tile.replay_blocked(BlockBlocker::ParentImported(A_ROOT), &mut adapter.producers);
    assert!(!tile.pending_blocks.holds(&root));
    assert_eq!(sync_needs(&mut sink), []);
}

#[test]
fn a_parent_expiring_beside_its_child_is_requested_for_the_survivor() {
    let (mut tile, mut gp, _rp, mut spine, mut adapter) = tile_with_producers(20);
    seed_tile(&mut tile, 4, 10);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    let parent = [0xBB; 32];
    for (wall_slot, slot, root, missing) in
        [(20, 20, parent, A_ROOT), (20, 22, [0xCC; 32], parent), (21, 21, [0xDD; 32], parent)]
    {
        tile.ticker.set_current_slot(wall_slot);
        let msg = gossip_pending(&mut tile, &mut gp, slot);
        let proposer_slot = unscheduled(slot, 0);
        assert!(tile.buffer_orphan(missing, root, msg, proposer_slot, &mut adapter.producers));
    }
    sync_needs(&mut sink);

    tile.expire_orphans(21 + ORPHAN_TIMEOUT_SLOTS, &mut adapter.producers);
    assert_eq!(sync_needs(&mut sink), [
        SyncNeed::lookup_block(A_ROOT, 20),
        BlockBlocker::ParentImported(A_ROOT).dependency(None),
        BlockBlocker::ParentImported(parent).dependency(Some(21)),
    ]);
}

#[test]
fn a_lost_checkpoint_envelope_is_requested_by_its_live_child() {
    let (mut tile, mut gp, _rp, mut spine, mut adapter) = tile_with_producers(33);
    seed_tile(&mut tile, 4, 32);
    let root = A_ROOT;
    tile.fork_choice.on_block(BlockImport {
        slot: 32,
        bid_block_hash: root,
        payload_verified: false,
        is_gloas: true,
        ..anchor_child(root, tile.last_applied)
    });
    tile.fork_choice.set_finalized_checkpoint(Checkpoint { epoch: 1, root });
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: SyncNeed, _| {});
    let msg = gossip_pending(&mut tile, &mut gp, 33);
    assert!(tile.buffer_awaiting_payload(
        root,
        [0xCC; 32],
        msg,
        unscheduled(33, 0),
        &mut adapter.producers
    ));
    sync_needs(&mut sink);
    tile.request_envelope(root, &mut adapter.producers);
    assert_eq!(sync_needs(&mut sink), [
        BlockBlocker::ParentPayloadVerified(root).dependency(Some(33))
    ]);
}

#[test]
fn last_child_releases_the_parents_envelope() {
    let (mut tile, mut gp, _rp, mut spine, mut adapter) = tile_with_producers(20);
    seed_tile(&mut tile, 4, 10);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: SyncNeed, _| {});
    let root = [0xAA; 32];
    let kind = DataKind::Envelope;
    for (clock, slot) in [(20, 21), (21, 20)] {
        tile.ticker.set_current_slot(clock);
        let msg = gossip_pending(&mut tile, &mut gp, slot);
        assert!(tile.buffer_awaiting_payload(
            root,
            [slot as u8; 32],
            msg,
            unscheduled(slot, 0),
            &mut adapter.producers
        ));
        assert_eq!(sync_needs(&mut sink), [
            SyncNeed::block_arrived([slot as u8; 32], slot),
            SyncNeed::Dependency { root, slot: Some(21), kind }
        ]);
    }
    tile.expire_orphans(21 + ORPHAN_TIMEOUT_SLOTS, &mut adapter.producers);
    assert_eq!(
        sync_needs(&mut sink),
        [SyncNeed::Dependency { root, slot: Some(20), kind }],
        "one sibling remains"
    );
    tile.expire_orphans(22 + ORPHAN_TIMEOUT_SLOTS, &mut adapter.producers);
    assert_eq!(sync_needs(&mut sink), [
        SyncNeed::Lookup { root, slot: 20, kind, columns: 0 },
        SyncNeed::Dependency { root, slot: None, kind },
    ]);
}

fn unscheduled(slot: Slot, proposer_index: u64) -> ProposerSlot {
    ProposerSlot { slot, proposer_index, scheduled: false }
}

fn scheduled(slot: Slot, proposer_index: u64) -> ProposerSlot {
    ProposerSlot { slot, proposer_index, scheduled: true }
}

/// Any registered key can sign orphans the head cannot check. Once old ones
/// fill the pool, a fresh child of a missed parent still parks and asks for
/// its parent, scheduled or not: after a partition heals, the canonical
/// branch's schedule differs from the head's.
#[test]
fn old_orphans_make_room_for_fresh_ones() {
    let (mut tile, mut gp, _rp, mut spine, mut adapter) = tile_with_producers(81);
    seed_tile_with_keys(&mut tile, 3, 80);
    tile.sync_target = SyncUpdate::Following;
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: SyncNeed, _| {});
    let mut gossip = |tile: &mut BeaconStateTile, bytes: &[u8]| {
        let msg = gossip_msg(&mut gp, bytes, GossipTopic::BeaconBlock);
        assert!(tile.handle_gossip(msg.ssz, msg, false, &mut adapter.producers));
    };

    let cap = tile.pending_bounds.max_parents as u64;
    for idx in 0..cap {
        let (slot, proposer_index) = (1 + idx / 3, idx % 3);
        gossip(&mut tile, &empty_block_at(slot, proposer_index, root_with(idx, 0xAB)));
    }
    assert_eq!(tile.pending_blocks.orphan_parents() as u64, cap);
    assert_eq!(sync_needs(&mut sink).len() as u64, 2 * cap);

    let child_slot = 81;
    let expected = lookahead_proposer(&tile.state.read_view(tile.last_applied), child_slot)
        .expect("the head's lookahead covers the next slot");
    for (proposer_index, parent) in [(expected, [0x5A; 32]), ((expected + 1) % 3, [0x5B; 32])] {
        let child = empty_block_at(child_slot, proposer_index, parent);
        gossip(&mut tile, &child);
        assert!(tile.pending_blocks.holds(&block_root_fulu(&child)), "proposer {proposer_index}");
        let needs = sync_needs(&mut sink);
        let [
            SyncNeed::Arrived { kind: DataKind::Block, .. },
            SyncNeed::Dependency { root: evicted, slot: None, kind: DataKind::Block },
            added,
        ] = needs[..]
        else {
            panic!("expected the eviction before the new request, got {needs:?}");
        };
        assert_eq!(tile.pending_blocks.len_of(BlockBlocker::ParentImported(evicted)), 0);
        assert_eq!(added, SyncNeed::Dependency {
            root: parent,
            slot: Some(child_slot),
            kind: DataKind::Block
        });
    }
    assert_eq!(tile.pending_blocks.orphan_parents() as u64, cap);
    let oldest_held = (0..3).filter(|&idx| {
        tile.pending_blocks.len_of(BlockBlocker::ParentImported(root_with(idx, 0xAB))) > 0
    });
    assert_eq!(oldest_held.count(), 1, "two parents of the oldest slot are evicted");
}

/// A newcomer evicts only an entry it outranks: a fresher slot, or a
/// scheduled orphan over an unscheduled one. Scheduled orphans are never
/// evicted for unscheduled ones.
#[test]
fn full_pool_evicts_only_lower_ranked_orphans() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);
    let (gp, producers) = (&mut gp, &mut adapter.producers);
    let slot = tile.head_state_slot() + 1;
    let cap = tile.pending_bounds.max_parents as u64;
    assert!(park_orphan_idx(&mut tile, gp, producers, 0, scheduled(slot, 0)));
    for idx in 1..cap {
        assert!(park_orphan_idx(&mut tile, gp, producers, idx, unscheduled(slot, idx)));
    }

    assert!(!park_orphan_idx(&mut tile, gp, producers, cap, unscheduled(slot, cap)), "same rank");
    let fresher = unscheduled(slot + 1, cap + 1);
    assert!(park_orphan_idx(&mut tile, gp, producers, cap + 1, fresher), "fresher slot");
    let older_scheduled = scheduled(slot - 1, cap + 2);
    assert!(park_orphan_idx(&mut tile, gp, producers, cap + 2, older_scheduled), "scheduled");
    assert_eq!(tile.pending_blocks.orphan_parents() as u64, cap);

    let fresh = cap + 3;
    for idx in fresh..fresh + cap - 2 {
        assert!(park_orphan_idx(&mut tile, gp, producers, idx, unscheduled(slot + 2, idx)));
    }
    let late = unscheduled(slot + 2, fresh + cap);
    assert!(!park_orphan_idx(&mut tile, gp, producers, fresh + cap, late), "scheduled stay");
    assert!(tile.pending_blocks.holds(&root_with(0, 0xFF)));
    assert!(tile.pending_blocks.holds(&root_with(cap + 2, 0xFF)));
}

/// An ancestor fetched by root ranks as fresh as the orphan waiting on it, so
/// a full pool of fresher fakes does not break the walk.
#[test]
fn ancestor_ranks_as_its_waiting_orphan() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);
    let (gp, producers) = (&mut gp, &mut adapter.producers);
    let slot = tile.head_state_slot() + 2;
    let cap = tile.pending_bounds.max_parents as u64;
    assert!(park_orphan_idx(&mut tile, gp, producers, 0, unscheduled(slot + 1, 0)));
    for idx in 1..cap {
        assert!(park_orphan_idx(&mut tile, gp, producers, idx, unscheduled(slot, idx)));
    }

    let ancestor = unscheduled(slot - 1, cap);
    let msg = gossip_pending(&mut tile, gp, ancestor.slot);
    let (grandparent, parent) = (root_with(cap, 0x00), root_with(0, 0x00));
    assert!(tile.buffer_orphan(grandparent, parent, msg, ancestor, producers));
    assert_eq!(tile.pending_blocks.orphan_parents() as u64, cap);
}

/// Spec `beacon_block` gossip IGNOREs all but the first block of a proposer
/// at a slot, parked or not. A block fetched by root is wanted, so RPC parks
/// it anyway.
#[test]
fn proposer_parks_one_gossip_orphan_per_slot() {
    let (mut tile, mut gp, mut rp, mut spine, mut adapter) = tile_with_producers(81);
    seed_tile_with_keys(&mut tile, 3, 80);
    tile.sync_target = SyncUpdate::Following;
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: SyncNeed, _| {});
    let mut gossip = |tile: &mut BeaconStateTile, bytes: &[u8]| {
        let msg = gossip_msg(&mut gp, bytes, GossipTopic::BeaconBlock);
        assert!(tile.handle_gossip(msg.ssz, msg, false, &mut adapter.producers));
        tile.pending_blocks.holds(&block_root_fulu(bytes))
    };

    assert!(gossip(&mut tile, &empty_block_at(81, 1, [0x5A; 32])));
    let second = empty_block_at(81, 1, [0x5B; 32]);
    assert!(!gossip(&mut tile, &second), "second orphan of the proposer and slot");
    assert!(gossip(&mut tile, &empty_block_at(79, 1, [0x5C; 32])), "another slot");
    assert!(gossip(&mut tile, &empty_block_at(81, 2, [0x5D; 32])), "another proposer");

    let (_, ssz) = publish_block_bytes(&mut rp, &second);
    tile.on_rpc_inbound(live_block_response(ssz), &mut adapter.producers);
    assert!(tile.pending_blocks.holds(&block_root_fulu(&second)), "fetched by root");
}

/// The per-parent cap yields the same way: anyone may sign siblings under a
/// parent the node is missing.
#[test]
fn scheduled_orphan_evicts_an_unscheduled_sibling() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);
    let slot = tile.head_state_slot() + 1;
    let parent = root_with(0, 0x00);
    let mut park = |tile: &mut BeaconStateTile, idx: u64, proposer_slot: ProposerSlot| {
        let msg = gossip_pending(tile, &mut gp, slot);
        tile.buffer_orphan(parent, root_with(idx, 0xFF), msg, proposer_slot, &mut adapter.producers)
    };
    let mut idx = 0;
    while park(&mut tile, idx, unscheduled(slot, idx)) {
        idx += 1;
    }

    assert!(park(&mut tile, idx + 1, scheduled(slot, idx + 1)));
    assert!(tile.pending_blocks.holds(&root_with(idx + 1, 0xFF)));
    assert_eq!(tile.pending_blocks.len_of(BlockBlocker::ParentImported(parent)) as u64, idx);
}

/// Signed envelope just well-formed enough to reach the block lookup: the
/// wrapper declares its 100B prefix at [0..4), the message declares its own
/// (empty) payload region at [100..108), and `beacon_block_root` sits at
/// [116..148).
fn rpc_envelope(producer: &mut TProducer, block_root: B256) -> silver_common::TCacheRead {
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

fn write_ssz(producer: &mut TProducer, ssz: &[u8]) -> silver_common::TCacheRead {
    let read = producer.write_with(ssz.len(), |buf| buf.copy_from_slice(ssz)).expect("reserve");
    producer.loop_start();
    read
}

/// Storage's backfill blocks ride the same response queue, and they are not
/// ours: storage persists history. Importing one here spends a tcache
/// acquire and a size check to reach a below-finality guard that discards
/// it, once per historical block in the chain.
#[test]
fn backfill_block_response_is_not_parked() {
    let (mut tile, _gp, mut rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile_with_keys(&mut tile, 4, 10);

    let unknown_parent = [0xB5u8; 32];
    let response = |kind, origin, ssz| {
        RpcInbound::Response(RpcResponseInbound {
            application_id: RequestId { kind, origin, seq: 0 }.into(),
            stream_id: TEST_STREAM_ID,
            requested_range: None,
            response: RpcResponse::BeaconBlock {
                fork_digest: [0u8; 4],
                ssz: typed::Read::produced(ssz),
            },
        })
    };

    for kind in [DataKind::Block, DataKind::Envelope] {
        let ssz = rpc_block(&mut rp, 11, unknown_parent);
        tile.on_rpc_inbound(response(kind, Origin::Backfill, ssz), &mut adapter.producers);
        assert!(tile.pending_blocks.orphan_parents() == 0, "backfill {kind:?} response not parked");
    }

    // Control: the live origin on the same bytes *does* park, so the
    // assertions above are about the guard and not about malformed input.
    let ssz = rpc_block(&mut rp, 11, unknown_parent);
    tile.on_rpc_inbound(response(DataKind::Block, Origin::Live, ssz), &mut adapter.producers);
    assert_eq!(tile.pending_blocks.orphan_parents(), 1, "live block parks on its missing parent");
}

#[test]
fn block_outside_the_requested_range_is_dropped_and_charged() {
    let (mut tile, _gp, mut rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile_with_keys(&mut tile, 4, 10);

    adapter.consume(|_: PeerEvent, _| {});

    let mut deliver = |tile: &mut BeaconStateTile, start| {
        let mut response = live_block_response(rpc_block(&mut rp, 11, [0xB5u8; 32]));
        if let RpcInbound::Response(inbound) = &mut response {
            inbound.requested_range = Some(SlotRange { start, count: 8 });
        }
        tile.on_rpc_inbound(response, &mut adapter.producers);

        let mut charged = 0;
        adapter.consume(|event: PeerEvent, _| {
            if let PeerEvent::RpcMisbehaviour { offence: RpcOffence::OutsideRange { .. }, .. } =
                event
            {
                charged += 1;
            }
        });
        charged
    };

    assert_eq!(deliver(&mut tile, 12), 1, "slot 11 was not asked for");
    assert_eq!(tile.pending_blocks.orphan_parents(), 0, "the block is dropped");

    assert_eq!(deliver(&mut tile, 11), 0);
    assert_eq!(tile.pending_blocks.orphan_parents(), 1, "a block in the range parks");
}

#[test]
fn envelope_outside_the_requested_range_is_dropped_before_parking() {
    let (mut tile, _gp, mut rpc, _spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);
    adapter.consume(|_: PeerEvent, _| {});
    let root = [0xE5; 32];
    let ssz = write_ssz(&mut rpc, &empty_signed_envelope(12, root));
    let application_id =
        RequestId { kind: DataKind::Envelope, origin: Origin::Live, seq: 23 }.into();
    let inbound = RpcResponseInbound {
        application_id,
        stream_id: TEST_STREAM_ID,
        requested_range: Some(SlotRange { start: 10, count: 2 }),
        response: RpcResponse::ExecutionPayloadEnvelope {
            fork_digest: [0; 4],
            ssz: typed::Read::produced(ssz),
        },
    };
    tile.on_rpc_inbound(RpcInbound::Response(inbound), &mut adapter.producers);
    let mut charges = Vec::new();
    adapter.consume(|event: PeerEvent, _| {
        if let PeerEvent::RpcMisbehaviour {
            offence: RpcOffence::OutsideRange { request_id }, ..
        } = event
        {
            charges.push(request_id);
        }
    });
    assert_eq!(charges, [application_id]);
    assert!(!tile.pending_envelopes.holds(&root));
}

/// Storage's historical envelopes ride the same response queue. Their block
/// is long gone from fork choice, so handling one spends a signature check on
/// traffic that is not ours.
#[test]
fn backfill_envelope_response_is_not_parked() {
    let (mut tile, _gp, mut rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);

    let unknown_root = [0xE5u8; 32];
    let envelope = |ssz| RpcResponse::ExecutionPayloadEnvelope {
        fork_digest: [0u8; 4],
        ssz: typed::Read::produced(ssz),
    };
    let response = |kind, origin, ssz| {
        RpcInbound::Response(RpcResponseInbound {
            application_id: RequestId { kind, origin, seq: 0 }.into(),
            stream_id: TEST_STREAM_ID,
            requested_range: None,
            response: envelope(ssz),
        })
    };

    for kind in [DataKind::Envelope, DataKind::Block] {
        let ssz = rpc_envelope(&mut rp, unknown_root);
        tile.on_rpc_inbound(response(kind, Origin::Backfill, ssz), &mut adapter.producers);
        assert!(
            !tile.pending_envelopes.holds(&unknown_root),
            "backfill {kind:?} response not parked"
        );
    }
}

/// A replayed block can wait, e.g. on its parent's payload, while its envelope
/// replays right after it: the envelope parks until the block imports.
#[test]
fn replayed_envelope_before_its_block_imports_parks() {
    let (mut tile, _gp, _rp, mut replay) =
        make_tile_with_producers(200, BeaconState::empty_test(0), SpecConfig::mainnet());
    seed_tile(&mut tile, 4, 10);

    let waiting_root = [0xE6u8; 32];
    tile.replay_envelope(write_ssz(&mut replay, &empty_signed_envelope(11, waiting_root)), |_| {});
    assert!(tile.pending_envelopes.holds(&waiting_root));
}

#[test]
fn orphan_below_cap_is_buffered() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10); // Following, finalized epoch 0
    let cap = tile.pending_bounds.max_parents;
    for i in 0..cap as u64 - 1 {
        buffer_orphan_idx(&mut tile, &mut gp, &mut adapter.producers, i);
    }
    assert_eq!(tile.pending_blocks.orphan_parents(), cap - 1);
    // A new distinct missing parent while below the cap is buffered.
    buffer_orphan_idx(&mut tile, &mut gp, &mut adapter.producers, u64::MAX);
    assert_eq!(tile.pending_blocks.orphan_parents(), cap, "orphan buffered below cap");
}

#[test]
fn orphan_at_cap_is_refused() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);
    let cap = tile.pending_bounds.max_parents;
    for i in 0..cap as u64 {
        buffer_orphan_idx(&mut tile, &mut gp, &mut adapter.producers, i);
    }
    assert_eq!(tile.pending_blocks.orphan_parents(), cap);
    // At the cap, a new distinct missing parent is refused — chain capped.
    buffer_orphan_idx(&mut tile, &mut gp, &mut adapter.producers, u64::MAX);
    assert_eq!(tile.pending_blocks.orphan_parents(), cap, "orphan refused at cap");
}

#[test]
fn orphan_too_far_ahead_falls_back_to_syncing() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10); // Following, head slot 10
    let head = tile.head_state_slot();
    let limit = tile.pending_bounds.max_chain_len as u64;

    // At the edge of the gap: still buffered (by-root backtrack).
    let edge = head + limit;
    let msg = gossip_pending(&mut tile, &mut gp, edge);
    tile.buffer_orphan(
        root_with(0, 0x00),
        root_with(0, 0xFF),
        msg,
        unscheduled(edge, 0),
        &mut adapter.producers,
    );
    assert_eq!(tile.pending_blocks.orphan_parents(), 1, "edge orphan buffered");

    // One slot past the gap: refused before insert, syncing takes over.
    let beyond = head + limit + 1;
    let msg = gossip_pending(&mut tile, &mut gp, beyond);
    tile.buffer_orphan(
        root_with(1, 0x00),
        root_with(1, 0xFF),
        msg,
        unscheduled(beyond, 0),
        &mut adapter.producers,
    );
    assert_eq!(tile.pending_blocks.orphan_parents(), 1, "too-far orphan not buffered");
}

/// The gap bound is not a Following-only courtesy: syncing is when the tip is
/// furthest from the head, so it is when tip gossip would otherwise fill the
/// pool with orphans whose parents the range walk is already fetching.
#[test]
fn orphan_too_far_ahead_is_refused_while_syncing_too() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);
    tile.sync_target = SyncUpdate::SyncingHead { head_slot: 400, head_root: [9; 32] };
    let beyond = tile.head_state_slot() + tile.pending_bounds.max_chain_len as u64 + 1;

    let msg = gossip_pending(&mut tile, &mut gp, beyond);
    tile.buffer_orphan(
        root_with(1, 0x00),
        root_with(1, 0xFF),
        msg,
        unscheduled(beyond, 0),
        &mut adapter.producers,
    );

    assert!(
        tile.pending_blocks.orphan_parents() == 0,
        "a far-ahead orphan is left to the range walk"
    );
}

#[test]
fn duplicate_orphan_not_rebuffered() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);
    let (parent, block_root) = (root_with(0, 0x00), root_with(0, 0xFF));
    let slot = tile.head_state_slot() + 1;
    let buffer = |tile: &mut BeaconStateTile, gp: &mut TProducer, prods: &mut Producers| {
        let msg = gossip_pending(tile, gp, slot);
        tile.buffer_orphan(parent, block_root, msg, unscheduled(slot, 0), prods);
    };
    buffer(&mut tile, &mut gp, &mut adapter.producers);
    buffer(&mut tile, &mut gp, &mut adapter.producers);
    assert_eq!(tile.pending_blocks.orphan_parents(), 1, "same parent");
    assert_eq!(
        tile.pending_blocks.len_of(BlockBlocker::ParentImported(parent)),
        1,
        "duplicate block_root dropped"
    );
}

/// The payload-orphan pool is the same pool under another dependency: a
/// block re-delivered while its parent's envelope is pending is held once,
/// not replayed once per copy.
#[test]
fn duplicate_payload_orphan_not_rebuffered() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);
    let (parent, block_root) = (root_with(0, 0x00), root_with(0, 0xFF));
    let slot = tile.head_state_slot() + 1;
    for _ in 0..2 {
        let pending = gossip_pending(&mut tile, &mut gp, slot);
        tile.buffer_awaiting_payload(
            parent,
            block_root,
            pending,
            unscheduled(slot, 0),
            &mut adapter.producers,
        );
    }
    assert_eq!(
        tile.pending_blocks.len_of(BlockBlocker::ParentPayloadVerified(parent)),
        1,
        "duplicate block_root dropped"
    );
}

/// A full orphan pool leaves room for a block waiting on its parent's payload.
#[test]
fn payload_waiters_are_not_crowded_out_by_orphans() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);
    let cap = tile.pending_bounds.max_parents;
    for i in 0..cap as u64 {
        buffer_orphan_idx(&mut tile, &mut gp, &mut adapter.producers, i);
    }
    assert_eq!(tile.pending_blocks.orphan_parents(), cap);

    let (parent, block_root) = (root_with(u64::MAX, 0x00), root_with(u64::MAX, 0xFF));
    let slot = tile.head_state_slot() + 1;
    let pending = gossip_pending(&mut tile, &mut gp, slot);
    let producers = &mut adapter.producers;
    assert!(tile.buffer_awaiting_payload(
        parent,
        block_root,
        pending,
        unscheduled(slot, 0),
        producers
    ));
}

// ── gossip handlers ──

#[test]
fn attestation_too_short_ignored() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 10);
    let anchor = tile.head_block_root();
    let buf = [0u8; 100];
    tile.handle_attestation(&buf, 0);
    assert_eq!(voted_weight(&mut tile, anchor), 0);
}

#[test]
fn ve_unknown_validator_rejected() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 0);
    let mut buf = [0u8; SIGNED_VOLUNTARY_EXIT_SIZE];
    buf[8..16].copy_from_slice(&999u64.to_le_bytes());
    assert!(matches!(tile.handle_voluntary_exit(&buf), Feedback::Reject { block_root: None, .. }));
}

#[test]
fn ve_accept() {
    let (mut tile, mut gossip, _rpc) = make_tile_with_gossip(1, BeaconState::empty_test(0));
    // Past shard-committee-period so the exit is permitted.
    seed_tile_with_keys(&mut tile, 4, 256 * SLOTS_PER_EPOCH);
    let imm = seed_immutable(&tile);
    let buf = test_signing::sign_voluntary_exit(0, 0, 0, &imm);
    assert_non_block_relay(&mut tile, &mut gossip, &buf, GossipTopic::VoluntaryExit);
}

#[test]
fn ve_with_pending_partial_withdrawal_ignored_until_drained() {
    let mut tile = make_tile();
    seed_tile_with_keys(&mut tile, 4, 256 * SLOTS_PER_EPOCH);

    // Roll a pending fork carrying a withdrawal for validator 0 and repoint
    // every live state id, the canonical head's included, at it.
    let old = tile.last_applied.pending_idx;
    let new = {
        let mut g = tile.state.write();
        let mut pw = g.pending.roll_from(old);
        pw.partial_withdrawals.push(PendingPartialWithdrawal {
            index: 0,
            amount: 1,
            withdrawable_epoch: u64::MAX,
        });
        pw.commit()
    };
    tile.last_applied.pending_idx = new;
    for id in tile.fork_choice.live_state_ids_mut() {
        if id.pending_idx == old {
            id.pending_idx = new;
        }
    }
    let canon = tile.canonical_state_id();
    let rv = tile.state.read_view(canon);
    assert_ne!(
        stf::get_pending_balance_to_withdraw(&rv.pending, 0),
        0,
        "fixture: withdrawal pending"
    );

    let imm = seed_immutable(&tile);
    let buf = test_signing::sign_voluntary_exit(0, 0, 0, &imm);
    assert_eq!(tile.handle_voluntary_exit(&buf), Feedback::Ignore);
    assert_eq!(tile.exit_pool.len(), 0);

    tile.last_applied.pending_idx = old;
    for id in tile.fork_choice.live_state_ids_mut() {
        if id.pending_idx == new {
            id.pending_idx = old;
        }
    }
    assert_eq!(
        tile.handle_voluntary_exit(&buf),
        Feedback::Accept,
        "an ignored exit is not marked seen"
    );
}

#[test]
fn ps_identical_headers_rejected() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 0);
    let buf = [0u8; PROPOSER_SLASHING_SIZE];
    assert!(matches!(tile.handle_proposer_slashing(&buf), Feedback::Reject {
        block_root: None,
        ..
    }));
}

#[test]
fn ps_unknown_proposer_rejected() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 0);
    let mut buf = [0u8; PROPOSER_SLASHING_SIZE];
    buf[8..16].copy_from_slice(&999u64.to_le_bytes());
    buf[216..224].copy_from_slice(&999u64.to_le_bytes());
    buf[208 + 80] = 0xFF; // distinct body_root in h2
    assert!(matches!(tile.handle_proposer_slashing(&buf), Feedback::Reject {
        block_root: None,
        ..
    }));
}

#[test]
fn ps_accept() {
    let (mut tile, mut gossip, _rpc) = make_tile_with_gossip(1, BeaconState::empty_test(0));
    seed_tile_with_keys(&mut tile, 4, 0);
    let imm = seed_immutable(&tile);
    let buf = test_signing::sign_proposer_slashing(0, 0, 0, &imm);
    assert_non_block_relay(&mut tile, &mut gossip, &buf, GossipTopic::ProposerSlashing);
}

#[test]
fn ps_mismatched_slot_rejected() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 0);
    let mut buf = [0u8; PROPOSER_SLASHING_SIZE];
    buf[208] = 1; // h2.slot differs
    assert!(matches!(tile.handle_proposer_slashing(&buf), Feedback::Reject {
        block_root: None,
        ..
    }));
}

#[test]
fn ps_mismatched_proposer_rejected() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 0);
    let mut buf = [0u8; PROPOSER_SLASHING_SIZE];
    buf[208 + 8] = 1; // h2.proposer_index differs
    assert!(matches!(tile.handle_proposer_slashing(&buf), Feedback::Reject {
        block_root: None,
        ..
    }));
}

/// Spec `proposer_slashing`: the seen-proposer IGNORE comes before every
/// REJECT, so a second slashing for that proposer is ignored even if invalid.
#[test]
fn ps_seen_proposer_ignored_before_validation() {
    let mut tile = make_tile();
    seed_tile_with_keys(&mut tile, 4, 0);
    let imm = seed_immutable(&tile);
    let buf = test_signing::sign_proposer_slashing(0, 0, 0, &imm);
    assert_eq!(tile.handle_proposer_slashing(&buf), Feedback::Accept);

    let mut identical = buf;
    identical[208..416].copy_from_slice(&buf[0..208]);
    assert_eq!(tile.handle_proposer_slashing(&identical), Feedback::AlreadySeen);
}

/// IndexedAttestation with `attesting_indices = indices`, zero sig — for
/// structural / state-derived reject tests only.
fn build_ia_with_indices(target_epoch: u64, bbr_marker: u8, indices: &[u64]) -> Vec<u8> {
    let mut buf = vec![0u8; 228 + indices.len() * 8];
    buf[0..4].copy_from_slice(&228u32.to_le_bytes());
    buf[20] = bbr_marker;
    buf[92..100].copy_from_slice(&target_epoch.to_le_bytes());
    for (i, &vi) in indices.iter().enumerate() {
        buf[228 + i * 8..228 + (i + 1) * 8].copy_from_slice(&vi.to_le_bytes());
    }
    buf
}

fn wrap_attester_slashing(ia1: &[u8], ia2: &[u8]) -> Vec<u8> {
    let off1: u32 = 8;
    let off2: u32 = off1 + ia1.len() as u32;
    let mut buf = Vec::with_capacity(8 + ia1.len() + ia2.len());
    buf.extend_from_slice(&off1.to_le_bytes());
    buf.extend_from_slice(&off2.to_le_bytes());
    buf.extend_from_slice(ia1);
    buf.extend_from_slice(ia2);
    buf
}

/// Spec order: "no index left to slash" is the IGNORE that precedes every
/// validity REJECT, so an empty intersection is ignored.
#[test]
fn as_zero_intersection_ignored() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 0);
    let ia1 = build_ia_with_indices(0, 0xAA, &[0]);
    let ia2 = build_ia_with_indices(0, 0xBB, &[1]);
    let buf = wrap_attester_slashing(&ia1, &ia2);
    assert_eq!(tile.handle_attester_slashing(&buf), Feedback::Ignore);
}

/// Spec: the IGNORE reads the attesting indices as sets, so an unsorted list
/// whose intersection names an unseen validator reaches its REJECT.
#[test]
fn as_unsorted_indices_rejected() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 0);
    let ia1 = build_ia_with_indices(0, 0xAA, &[3, 1]);
    let ia2 = build_ia_with_indices(0, 0xBB, &[1]);
    let buf = wrap_attester_slashing(&ia1, &ia2);
    assert!(matches!(tile.handle_attester_slashing(&buf), Feedback::Reject {
        block_root: None,
        ..
    }));
}

#[test]
fn as_unsorted_indices_seen_ignored() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 0);
    tile.seen_attester_slashed.mark(1);
    let ia1 = build_ia_with_indices(0, 0xAA, &[3, 1]);
    let ia2 = build_ia_with_indices(0, 0xBB, &[1, 0]);
    let buf = wrap_attester_slashing(&ia1, &ia2);
    assert_eq!(tile.handle_attester_slashing(&buf), Feedback::Ignore);
}

#[test]
fn as_accept() {
    let (mut tile, mut gossip, _rpc) = make_tile_with_gossip(1, BeaconState::empty_test(0));
    seed_tile_with_keys(&mut tile, 4, 0);
    let imm = seed_immutable(&tile);
    let buf = test_signing::sign_attester_slashing_double_vote(0, 0, 0, 0, &imm);
    assert_non_block_relay(&mut tile, &mut gossip, &buf, GossipTopic::AttesterSlashing);
}

#[test]
fn as_zero_intersection_with_valid_sigs_ignored() {
    let mut tile = make_tile();
    seed_tile_with_keys(&mut tile, 4, 0);
    let imm = seed_immutable(&tile);
    let ia1 = test_signing::build_indexed_attestation(0, 0, 0, 0, 0, 0xAA, &imm);
    let ia2 = test_signing::build_indexed_attestation(1, 1, 0, 0, 0, 0xBB, &imm);
    let buf = wrap_attester_slashing(&ia1, &ia2);
    assert_eq!(tile.handle_attester_slashing(&buf), Feedback::Ignore);
}

// Reads the private pool because the tile has no block-production consumer.
fn pooled(tile: &BeaconStateTile) -> (Vec<[u8; PROPOSER_SLASHING_SIZE]>, Option<Vec<u8>>) {
    let view = tile.state.read_view(tile.canonical_state_id());
    let mut selection = Selection::default();
    tile.slashing_pool.select(&tile.spec, &view, &mut selection);
    let proposer_slashings = selection.proposer_slashings().as_chunks().0.to_vec();
    let attester_slashing = selection.attester_slashings().get(size_of::<u32>()..);
    (proposer_slashings, attester_slashing.map(<[u8]>::to_vec))
}

// Exercises slashing processing and signature verification, not full block
// validation.
fn block_accepts(
    tile: &mut BeaconStateTile,
    proposer_slashings: &[[u8; PROPOSER_SLASHING_SIZE]],
    attester_slashing: Option<&[u8]>,
) -> bool {
    let head = tile.canonical_state_id();
    let mut fork = tile.state.apply_block_view(head);
    let epoch = fork.epoch.view_opt(fork.epoch_idx);
    let proposers = proposer_slashings.concat();
    let attesters = attester_slashing.map(|a| [&4u32.to_le_bytes()[..], a].concat());
    let attesters = attesters.unwrap_or_default();

    let mut sigs = bls::SigBatch::new();
    let validators = fork.view.validators.reader();
    let imm = fork.view.imm;
    let collected =
        stf::collect_sigs_proposer_slashings(imm, &epoch, &validators, &proposers, &mut sigs)
            .is_ok() &&
            stf::collect_sigs_attester_slashings(
                imm,
                &epoch,
                &validators,
                &attesters,
                &mut Vec::new(),
                &mut sigs,
            )
            .is_ok();
    if !collected || !sigs.verify_all() {
        return false;
    }

    stf::process_proposer_slashings(&mut fork.view, epoch, &tile.spec, &proposers).is_ok() &&
        stf::process_attester_slashings(
            &mut fork.view,
            epoch,
            &tile.spec,
            &attesters,
            &mut Vec::new(),
        )
        .is_ok()
}

#[test]
fn an_attester_slashing_must_still_penalise_someone() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 0);
    let mut fork = tile.state.apply_block_view(tile.canonical_state_id());
    let epoch = fork.epoch.view_opt(fork.epoch_idx);
    fork.view.validators.set_slashed(1, true);
    let slashing = wrap_attester_slashing(
        &build_ia_with_indices(0, 0xAA, &[0, 1]),
        &build_ia_with_indices(0, 0xBB, &[1, 2]),
    );
    let list = [&4u32.to_le_bytes()[..], &slashing].concat();
    assert!(matches!(
        stf::process_attester_slashings(&mut fork.view, epoch, &tile.spec, &list, &mut Vec::new()),
        Err(crate::error::AttesterSlashingError::NoSlashedIntersection)
    ));
    assert_eq!(fork.view.slashings.get(0), 0);
}

#[test]
fn slashing_transition_checks_indices_outside_the_intersection() {
    let mut tile = make_tile();
    seed_tile_with_keys(&mut tile, 4, 0);
    let mut fork = tile.state.apply_block_view(tile.canonical_state_id());
    let epoch = fork.epoch.view_opt(fork.epoch_idx);
    let count = fork.view.validators.count();
    for invalid_first in [true, false] {
        let indices = [0, count as u64];
        let (first, second): (&[u64], &[u64]) =
            if invalid_first { (&indices, &[0]) } else { (&[0], &indices) };
        let slashing = wrap_attester_slashing(
            &build_ia_with_indices(0, 0xAA, first),
            &build_ia_with_indices(0, 0xBB, second),
        );
        let list = [&4u32.to_le_bytes()[..], &slashing].concat();
        assert!(matches!(
            stf::process_attester_slashings(&mut fork.view, epoch, &tile.spec, &list, &mut Vec::new()),
            Err(crate::error::AttesterSlashingError::ValidatorOutOfRange { vi, .. }) if vi == count
        ));
    }
}

#[test]
fn ps_accept_pools_the_proof() {
    let mut tile = make_tile();
    seed_tile_with_keys(&mut tile, 4, 0);
    let imm = seed_immutable(&tile);
    let buf = test_signing::sign_proposer_slashing(0, 0, 0, &imm);
    assert_eq!(tile.handle_proposer_slashing(&buf), Feedback::Accept);
    assert_eq!(pooled(&tile).0, [buf]);
}

#[test]
fn ps_rejected_is_not_pooled() {
    let mut tile = make_tile();
    seed_tile_with_keys(&mut tile, 4, 0);
    let imm = seed_immutable(&tile);
    let valid = test_signing::sign_proposer_slashing(0, 0, 0, &imm);
    let mut buf = test_signing::sign_proposer_slashing(1, 0, 0, &imm);
    buf[208..320].copy_from_slice(&valid[208..320]);
    assert!(matches!(tile.handle_proposer_slashing(&buf), Feedback::Reject {
        block_root: None,
        ..
    }));
    assert!(pooled(&tile).0.is_empty());
}

#[test]
fn as_accept_pools_the_proof() {
    let mut tile = make_tile();
    seed_tile_with_keys(&mut tile, 4, 0);
    let imm = seed_immutable(&tile);
    let buf = test_signing::sign_attester_slashing_double_vote(0, 0, 0, 0, &imm);
    assert_eq!(tile.handle_attester_slashing(&buf), Feedback::Accept);
    assert_eq!(pooled(&tile).1, Some(buf));
}

#[test]
fn as_ignored_before_any_check_from_the_disabled_epoch() {
    let mut tile = make_tile_at_wall_slot(2 * SLOTS_PER_EPOCH);
    seed_tile_with_keys(&mut tile, 4, 0);
    let imm = seed_immutable(&tile);
    let valid = test_signing::sign_attester_slashing_double_vote(0, 0, 0, 0, &imm);
    Arc::make_mut(&mut tile.spec).attester_slashings_disabled_epoch = 2;

    for slashing in [&valid[..], &[]] {
        assert_eq!(tile.handle_attester_slashing(slashing), Feedback::Ignore);
    }
    assert!(!tile.seen_attester_slashed.contains(0));

    Arc::make_mut(&mut tile.spec).attester_slashings_disabled_epoch = 3;
    assert_eq!(tile.handle_attester_slashing(&valid), Feedback::Accept);
}

#[test]
fn as_ignored_is_not_pooled() {
    let mut tile = make_tile();
    seed_tile_with_keys(&mut tile, 4, 0);
    let imm = seed_immutable(&tile);
    let ia1 = test_signing::build_indexed_attestation(0, 0, 0, 0, 0, 0xAA, &imm);
    let ia2 = test_signing::build_indexed_attestation(1, 1, 0, 0, 0, 0xBB, &imm);
    let buf = wrap_attester_slashing(&ia1, &ia2);
    assert_eq!(tile.handle_attester_slashing(&buf), Feedback::Ignore);
    assert_eq!(pooled(&tile).1, None);
}

#[test]
fn pooled_selection_applies_as_block_operations() {
    let mut tile = make_tile();
    seed_tile_with_keys(&mut tile, 4, 0);
    let imm = seed_immutable(&tile);
    let proposer = test_signing::sign_proposer_slashing(0, 0, 0, &imm);
    let same_offender = test_signing::sign_attester_slashing_double_vote(0, 0, 0, 0, &imm);
    let other_offender = test_signing::sign_attester_slashing_double_vote(1, 1, 0, 0, &imm);
    assert_eq!(tile.handle_proposer_slashing(&proposer), Feedback::Accept);
    assert_eq!(tile.handle_attester_slashing(&same_offender), Feedback::Accept);
    assert_eq!(tile.handle_attester_slashing(&other_offender), Feedback::Accept);

    let (proposers, attester) = pooled(&tile);
    assert_eq!(proposers, [proposer]);
    assert_eq!(attester.as_deref(), Some(&other_offender[..]));
    assert!(block_accepts(&mut tile, &proposers, attester.as_deref()));

    assert!(!block_accepts(&mut tile, &proposers, Some(&same_offender)));
    let mut forged = other_offender.clone();
    let first_signature = 2 * 4 + 4 + ATTESTATION_DATA_SIZE;
    forged[first_signature] ^= 1;
    assert!(!block_accepts(&mut tile, &proposers, Some(&forged)));
}

// A proof used only on the head must survive finalization for possible reorgs.
#[test]
fn finalization_prunes_proofs_against_the_finalized_state() {
    let mut forks = ThreeForks::new();
    let (finalized_registry, head_registry) = {
        let mut g = forks.tile.state.write();
        let mut w = g.validators.roll_from(forks.d_id.validators_idx);
        w.set_slashed(1, true);
        let finalized = w.commit();
        let mut w = g.validators.roll_from(finalized);
        w.set_slashed(0, true);
        (finalized, w.commit())
    };
    for id in forks.tile.fork_choice.live_state_ids_mut() {
        id.validators_idx = finalized_registry;
    }
    forks.tile.last_applied.validators_idx = head_registry;

    let head = forks.tile.state.read_view(forks.tile.last_applied);
    for vi in [0u64, 1] {
        let mut proof = [0u8; PROPOSER_SLASHING_SIZE];
        proof[8..16].copy_from_slice(&vi.to_le_bytes());
        forks.tile.slashing_pool.insert_proposer_slashing(
            &proof,
            &head,
            &mut forks.tile.events_producer,
        );
    }

    forks.tile.maybe_finalize();

    let tile = &mut forks.tile;
    let base = tile.fork_choice.node(0).state_id;
    let both_slashable = {
        let mut g = tile.state.write();
        let mut w = g.validators.roll_from(base.validators_idx);
        w.set_slashed(0, false);
        w.set_slashed(1, false);
        StateId { validators_idx: w.commit(), ..base }
    };
    let view = tile.state.read_view(both_slashable);
    let mut selection = Selection::default();
    tile.slashing_pool.select(&tile.spec, &view, &mut selection);
    let offenders: Vec<_> = selection
        .proposer_slashings()
        .as_chunks()
        .0
        .iter()
        .map(ProposerSlashingView::h1_proposer_index)
        .collect();
    assert_eq!(offenders, [0]);
}

#[test]
fn bls_change_unknown_validator_rejected() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 0);
    let mut buf = [0u8; SIGNED_BLS_CHANGE_SIZE];
    buf[0..8].copy_from_slice(&999u64.to_le_bytes());
    assert!(matches!(tile.handle_bls_to_execution_change(&buf), Feedback::Reject {
        block_root: None,
        ..
    }));
}

#[test]
fn bls_change_wrong_prefix_rejected() {
    let mut tile = make_tile();
    // Validator 0 has ETH1-prefixed credentials in the base; the
    // canonical head (anchor over the base) then rejects the change.
    let mut eth1 = Withdrawals([0u8; 32]);
    eth1.0[0] = 0x01;
    let seeds: Vec<Validator> = (0..4)
        .map(|i| Validator {
            pubkey: placeholder_pubkey(i),
            withdrawal_credentials: if i == 0 { eth1 } else { Withdrawals::default() },
            effective_balance: MAX_EFFECTIVE_BALANCE,
            activation_epoch: 0,
            ..Default::default()
        })
        .collect();
    let cp = Checkpoint { epoch: 0, root: ANCHOR_ROOT };
    let epoch_base = epoch_base_with(cp, cp);
    arm_tile(&mut tile, epoch_base, &seeds, 0);
    let buf = [0u8; SIGNED_BLS_CHANGE_SIZE]; // vi = 0
    assert!(matches!(tile.handle_bls_to_execution_change(&buf), Feedback::Reject {
        block_root: None,
        ..
    }));
}

#[test]
fn bls_change_accept() {
    let (mut tile, mut gossip, _rpc) = make_tile_with_gossip(1, BeaconState::empty_test(0));
    seed_tile_with_keys(&mut tile, 4, 0);
    let imm = seed_immutable(&tile);
    let to_addr = [0x42u8; 20];
    let buf = test_signing::sign_bls_to_execution_change(0, 0, &to_addr, &imm);
    assert_non_block_relay(&mut tile, &mut gossip, &buf, GossipTopic::BlsToExecutionChange);
}

/// The slashing pool publishes an admission with its bytes handed off, and a
/// prune by the admission's id.
#[test]
fn slashing_pool_publishes_admissions_and_prunes() {
    let (mut tile, _gp, _rp, _spine, mut adapter) = tile_with_producers(1);
    seed_tile_with_keys(&mut tile, 4, 0);
    tile.slashing_pool.with_producer(adapter.producers.beacon_events);
    // The consumer attaches on first use; what was produced before is unseen.
    adapter.consume(|_: BeaconStateEvent, _| {});
    let mut proof = [0u8; PROPOSER_SLASHING_SIZE];
    for header in [0, PROPOSER_SLASHING_SIZE / 2] {
        proof[header + 8..header + 16].copy_from_slice(&1u64.to_le_bytes());
    }
    proof[PROPOSER_SLASHING_SIZE / 2 + 80] = 1;
    let head_id = tile.canonical_state_id();
    let admission = {
        let head = tile.state.read_view(head_id);
        tile.slashing_pool.insert_proposer_slashing(&proof, &head, &mut tile.events_producer)
    };
    assert_eq!(admission, Admission::Stored);

    let mut changes = Vec::new();
    let mut drain = |adapter: &mut SpineAdapter<SilverSpine>| {
        adapter.consume(|event: BeaconStateEvent, _| {
            if let BeaconStateEvent::PoolChange(change) = event {
                changes.push(change);
            }
        });
        std::mem::take(&mut changes)
    };
    let added = drain(&mut adapter);
    let [PoolChange::ProposerSlashingAdded { id, ssz }] = added[..] else {
        panic!("one admission: {added:?}")
    };
    assert_eq!(tile.events_producer.read_buffer(ssz).unwrap(), proof);

    let validators_idx = {
        let mut g = tile.state.write();
        let mut w = g.validators.roll_from(head_id.validators_idx);
        w.set_slashed(1, true);
        w.commit()
    };
    tile.slashing_pool.prune(&tile.state.read_view(StateId { validators_idx, ..head_id }));
    assert_eq!(drain(&mut adapter), [PoolChange::ProposerSlashingRemoved { id }]);
}

/// A tile past the shard-committee period, with accepted exits for `vis`.
fn tile_with_pooled_exits(vis: &[u64]) -> BeaconStateTile {
    let mut tile = make_tile();
    seed_tile_with_keys(&mut tile, 4, 256 * SLOTS_PER_EPOCH);
    let imm = seed_immutable(&tile);
    for &vi in vis {
        let buf = test_signing::sign_voluntary_exit(vi as usize, 0, vi, &imm);
        assert_eq!(tile.handle_voluntary_exit(&buf), Feedback::Accept);
    }
    tile
}

fn selected_exits(tile: &BeaconStateTile, state: StateId, slashed: &[usize]) -> Vec<u64> {
    let mut out = Vec::new();
    tile.exit_pool.select(&tile.spec, &tile.state.read_view(state), slashed, &mut out);
    out.chunks_exact(SIGNED_VOLUNTARY_EXIT_SIZE)
        .map(|c| SignedVoluntaryExitView::validator_index(c.try_into().unwrap()))
        .collect()
}

#[test]
fn exit_pool_packs_accepted_exits_in_validator_order() {
    let tile = tile_with_pooled_exits(&[1, 0]);
    assert_eq!(tile.exit_pool.len(), 2);
    let head = tile.canonical_state_id();
    assert_eq!(selected_exits(&tile, head, &[]), [0, 1]);
    assert_eq!(
        selected_exits(&tile, head, &[0]),
        [1],
        "an exit after its slashing fails the block"
    );
}

#[test]
fn exit_pool_holds_exits_until_withdrawals_drain() {
    let mut tile = tile_with_pooled_exits(&[0]);
    let head = tile.canonical_state_id();
    let pending_idx = {
        let mut g = tile.state.write();
        let mut pw = g.pending.roll_from(head.pending_idx);
        pw.partial_withdrawals.push(PendingPartialWithdrawal {
            index: 0,
            amount: 1,
            withdrawable_epoch: u64::MAX,
        });
        pw.commit()
    };
    assert!(selected_exits(&tile, StateId { pending_idx, ..head }, &[]).is_empty());
    tile.exit_pool.prune(&tile.state.read_view(StateId { pending_idx, ..head }));
    assert_eq!(tile.exit_pool.len(), 1, "includable once the withdrawal is paid out");
}

#[test]
fn exit_pool_prunes_exits_whose_exit_is_initiated() {
    let mut tile = tile_with_pooled_exits(&[0, 1]);
    let head = tile.canonical_state_id();
    let validators_idx = {
        let mut g = tile.state.write();
        let mut w = g.validators.roll_from(head.validators_idx);
        w.set_exit_epoch(0, 300);
        w.commit()
    };
    tile.exit_pool.prune(&tile.state.read_view(StateId { validators_idx, ..head }));
    assert_eq!(tile.exit_pool.len(), 1);
    assert_eq!(selected_exits(&tile, head, &[]), [1]);
}

#[test]
fn bls_change_pool_packs_until_credentials_change() {
    let mut tile = make_tile();
    seed_tile_with_keys(&mut tile, 4, 0);
    let imm = seed_immutable(&tile);
    let buf = test_signing::sign_bls_to_execution_change(0, 0, &[0x42; 20], &imm);
    assert_eq!(tile.handle_bls_to_execution_change(&buf), Feedback::Accept);
    let rebuf = test_signing::sign_bls_to_execution_change(0, 0, &[0x43; 20], &imm);
    assert_eq!(tile.handle_bls_to_execution_change(&rebuf), Feedback::AlreadySeen);

    let head = tile.canonical_state_id();
    let mut out = Vec::new();
    tile.bls_change_pool.select(&tile.state.read_view(head), &mut out);
    assert_eq!(out, buf, "the first valid change, alone");

    let validators_idx = {
        let mut g = tile.state.write();
        let mut w = g.validators.roll_from(head.validators_idx);
        w.set_credentials(0, Withdrawals([0x01; 32]));
        w.commit()
    };
    let changed = tile.state.read_view(StateId { validators_idx, ..head });
    out.clear();
    tile.bls_change_pool.select(&changed, &mut out);
    assert!(out.is_empty(), "credentials already changed");
    tile.bls_change_pool.prune(&changed);
    assert_eq!(tile.bls_change_pool.len(), 0);
}

#[test]
fn block_known_parent_bad_sig_rejected() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 128, 10);

    // Known latest_block_header → derive a realistic parent_root and
    // anchor fork choice on it.
    let genesis_header = BeaconBlockHeader {
        slot: 10,
        proposer_index: 0,
        parent_root: [0u8; 32],
        state_root: [0x01; 32],
        body_root: [0u8; 32],
    };
    {
        // Roll a fresh slot fork off the anchor with the known header set
        // on the writer, commit, and repoint the head bundle's slot index
        // — append-only, no re-open of the published anchor fork.
        let new_slot_idx = {
            let mut g = tile.state.write();
            let mut sw = g.slot_states.roll_from(tile.last_applied.slot_idx);
            sw.state_mut().latest_block_header = genesis_header;
            sw.commit()
        };
        tile.last_applied.slot_idx = new_slot_idx;
    }
    let parent_root = hash_tree_root_block_header(&genesis_header);

    let cp = Checkpoint { epoch: 0, root: parent_root };
    tile.fork_choice = ForkChoice::init(
        cp,
        cp,
        10,
        parent_root,
        state_root_of(parent_root),
        AnchorPayload::PreGloas([0u8; 32]),
        tile.last_applied,
        0,
        tile.spec.gloas_fork_epoch,
    );

    // Valid structure, zeroed BLS signature → precheck reaches and fails
    // signature verification, so no fork-choice node is added.
    let mut buf = empty_block();
    buf[100..108].copy_from_slice(&11u64.to_le_bytes()); // slot
    buf[108..116].copy_from_slice(&0u64.to_le_bytes()); // proposer_index
    buf[116..148].copy_from_slice(&parent_root); // parent_root

    let _ = tile.try_apply_block(&buf, |_| {});

    assert_eq!(tile.fork_choice.nodes.len(), 1);
}

// ── attestation / aggregate (committee resolution via shuffling cache) ──

/// Locate `(slot, committee_index, pos_in_committee, committee_size)` for
/// `validator` in epoch 0.
fn find_committee_for(tile: &BeaconStateTile, validator: u32) -> (Slot, usize, usize, usize) {
    let view = tile.state.read_view(tile.canonical_state_id());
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

fn find_committee_for_vi0(tile: &BeaconStateTile) -> (Slot, usize, usize, usize) {
    find_committee_for(tile, 0)
}

/// Spec `compute_subnet_for_attestation`, recomputed independently of the
/// production helper.
fn expected_subnet(tile: &BeaconStateTile, slot: Slot, ci: usize) -> u64 {
    let view = tile.state.read_view(tile.canonical_state_id());
    let mut indices = Vec::new();
    let shuffling = stf::EpochShuffling::from_state(&view, slot / SLOTS_PER_EPOCH, &mut indices);
    let cps = shuffling.committees_per_slot;
    (cps as u64 * (slot % SLOTS_PER_EPOCH) + ci as u64) % 64
}

fn build_agg_for_vi0(tile: &BeaconStateTile) -> Vec<u8> {
    build_agg_for_vi0_voting(tile, tile.head_block_root())
}

fn build_agg_for_vi0_voting(tile: &BeaconStateTile, beacon_block_root: B256) -> Vec<u8> {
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

#[test]
fn block_import_preserves_the_previous_vote_until_the_voted_block_arrives() {
    let slot = SLOTS_PER_EPOCH + 3;
    let (mut tile, mut gossip, _rpc, _spine, mut adapter) = tile_with_producers(slot + 1);
    seed_tile(&mut tile, 1, 0);
    let parent_root = anchor_at_header_root(&mut tile);
    let parent = tile.last_applied;

    // Stage the transition result, then let the tile import each sibling
    // and recompute the head when its columns arrive.
    let mut import = |tile: &mut BeaconStateTile, block_root, slot, votes| {
        let mut id = tile.state_at(parent, slot);
        {
            let mut state = tile.state.write();
            let mut writer = state.slot_states.roll_from(id.slot_idx);
            writer.state_mut().latest_block_root = block_root;
            id.slot_idx = writer.commit();
        }
        let parsed = ParsedBlock {
            header: BeaconBlockHeader { slot, parent_root, ..Default::default() },
            block_root,
            has_data_columns: true,
            parent_state_id: parent,
            fork: BlockFork::Fulu { payload_roots: Default::default() },
            parent_payload_status: PayloadStatus::Full,
        };
        let ssz = gossip_pending(tile, &mut gossip, slot).read;
        let staged = StagedBlock::with_state_id(parsed, id, ssz, BlockSource::Gossip, votes);
        tile.pending_blocks.stage(staged);
        tile.handle_data_columns_available(block_root, slot, &mut adapter.producers);
    };

    let vote_for = |block_root, attestation_slot| {
        let target = VoteTarget {
            block_root,
            target_epoch: attestation_slot / SLOTS_PER_EPOCH,
            attestation_slot,
            payload_present: false,
        };
        let mut votes = BlockVotes::default();
        votes.votes.push(BlockVote { target, target_root: parent_root }, &[0]);
        votes
    };

    let prior = [0x11; 32];
    let late = [0x22; 32];
    import(&mut tile, prior, 1, BlockVotes::default());
    import(&mut tile, [0x33; 32], 3, vote_for(prior, 2));
    assert_eq!(node_weight(&tile, prior), MAX_EFFECTIVE_BALANCE);

    import(&mut tile, [0x44; 32], slot, vote_for(late, slot - 1));
    assert_eq!(node_weight(&tile, prior), MAX_EFFECTIVE_BALANCE);

    import(&mut tile, late, slot - 2, BlockVotes::default());
    assert_eq!(node_weight(&tile, prior), 0);
    assert_eq!(node_weight(&tile, late), MAX_EFFECTIVE_BALANCE);
    assert_eq!(node_weight(&tile, parent_root), MAX_EFFECTIVE_BALANCE);
}

#[test]
fn attestation_weighs_its_block() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let (slot, ci, _, _) = find_committee_for_vi0(&tile);
    let subnet = expected_subnet(&tile, slot, ci);
    let imm = seed_immutable(&tile);
    // Vote for the (known) anchor block; target is the anchor's checkpoint
    // block, so the spec target/ancestor checks accept.
    let bbr = tile.head_block_root();
    let buf = test_signing::sign_single_attestation(
        0,
        0,
        ci as u64,
        slot,
        bbr,
        slot / SLOTS_PER_EPOCH,
        bbr,
        &imm,
    );
    assert_eq!(tile.handle_attestation(&buf, subnet), Feedback::Accept);
    assert_eq!(voted_weight(&mut tile, bbr), MAX_EFFECTIVE_BALANCE);
}

/// Slot processing records the anchor under its header root, so fork choice
/// must name it the same way for decision roots to agree after an advance.
fn anchor_at_header_root(tile: &mut BeaconStateTile) -> B256 {
    let base = tile.last_applied;
    let (root, anchor) = {
        let mut g = tile.state.write();
        let mut sw = g.slot_states.roll_from(base.slot_idx);
        let state = sw.state_mut();
        state.latest_block_header.state_root = ANCHOR_STATE_ROOT;
        let root = hash_tree_root_block_header(&state.latest_block_header);
        state.latest_block_root = root;
        (root, StateId { slot_idx: sw.commit(), ..base })
    };
    tile.last_applied = anchor;
    tile.state.publish_state_id(anchor);
    let cp = Checkpoint { epoch: 0, root };
    let slot = tile.slot_state_at(anchor).slot;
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

fn import_test_block(
    tile: &mut BeaconStateTile,
    block_root: B256,
    slot: Slot,
    parent_root: B256,
    state_id: StateId,
) {
    let cp = tile.fork_choice.justified_checkpoint;
    tile.fork_choice.on_block(BlockImport {
        slot,
        block_root,
        state_root: state_root_of(block_root),
        parent_root,
        execution_block_hash: [0u8; 32],
        justified: cp,
        unrealized_justified: cp,
        unrealized_finalized: cp,
        state_id,
        bid_block_hash: [0u8; 32],
        parent_payload_status: PayloadStatus::Full,
        payload_verified: true,
        is_gloas: false,
        timely: true,
        ptc_timely: true,
        proposer_index: 0,
    });
}

/// The head's committees cannot vouch for a branch that left the head before
/// the shuffling's decision slot.
#[test]
fn attestations_from_another_decision_branch_are_ignored() {
    const HEAD: B256 = [0xCC; 32];
    const SIDE: B256 = [0xBB; 32];
    let epoch = 2;
    let first_slot = epoch * SLOTS_PER_EPOCH;
    for aggregate in [false, true] {
        for (voted, expected) in [(HEAD, Feedback::Accept), (SIDE, Feedback::Ignore)] {
            let mut tile = make_tile_at_wall_slot(first_slot + SLOTS_PER_EPOCH - 1);
            seed_tile_with_keys(&mut tile, 128, 0);
            let anchor_root = anchor_at_header_root(&mut tile);
            let anchor = tile.last_applied;
            let advanced = tile.epoch_start_state(anchor, first_slot);
            let head_state = {
                let mut g = tile.state.write();
                let mut sw = g.slot_states.roll_from(advanced.slot_idx);
                sw.state_mut().latest_block_root = HEAD;
                StateId { slot_idx: sw.commit(), ..advanced }
            };
            import_test_block(&mut tile, HEAD, first_slot, anchor_root, head_state);
            import_test_block(&mut tile, SIDE, 20, anchor_root, anchor);
            assert_eq!(tile.fork_choice.find_head(), HEAD);

            let view = tile.state.read_view(head_state);
            assert_eq!(
                ShufflingId::from_state(&view, epoch).unwrap().dependent_root,
                anchor_root,
                "the head inherits the anchor's decision",
            );
            let mut indices = Vec::new();
            let shuffling = stf::EpochShuffling::from_state(&view, epoch, &mut indices);
            let (slot, ci, position, size) = (first_slot..first_slot + SLOTS_PER_EPOCH)
                .find_map(|slot| {
                    (0..shuffling.committees_per_slot).find_map(|ci| {
                        let committee = shuffling.committee(slot, ci);
                        committee
                            .iter()
                            .position(|&vi| vi == 0)
                            .map(|position| (slot, ci, position, committee.len()))
                    })
                })
                .unwrap();
            let subnet =
                (shuffling.committees_per_slot as u64 * (slot % SLOTS_PER_EPOCH) + ci as u64) % 64;
            let imm = seed_immutable(&tile);
            let result = if aggregate {
                let bytes = test_signing::sign_aggregate_and_proof(
                    0, 0, slot, epoch, voted, voted, ci, position, size, &imm,
                );
                tile.handle_aggregate_and_proof(&bytes, false)
            } else {
                let bytes = test_signing::sign_single_attestation(
                    0, 0, ci as u64, slot, voted, epoch, voted, &imm,
                );
                tile.handle_attestation(&bytes, subnet)
            };
            assert_eq!(result, expected, "aggregate={aggregate}");
        }
    }
}

#[test]
fn gossip_verification_resolves_shufflings_after_multiple_empty_epochs() {
    let epoch = 3;
    let first_slot = epoch * SLOTS_PER_EPOCH;
    for aggregate in [false, true] {
        let mut tile = make_tile_at_wall_slot(first_slot + SLOTS_PER_EPOCH - 1);
        seed_tile_with_keys(&mut tile, 128, 0);
        anchor_at_header_root(&mut tile);
        let canonical = tile.canonical_state_id();
        let advanced = tile.epoch_start_state(canonical, first_slot);
        let view = tile.state.read_view(advanced);
        let mut indices = Vec::new();
        let shuffling = stf::EpochShuffling::from_state(&view, epoch, &mut indices);
        let (slot, ci, position, size) = (first_slot..first_slot + SLOTS_PER_EPOCH)
            .find_map(|slot| {
                (0..shuffling.committees_per_slot).find_map(|ci| {
                    let committee = shuffling.committee(slot, ci);
                    committee
                        .iter()
                        .position(|&vi| vi == 0)
                        .map(|position| (slot, ci, position, committee.len()))
                })
            })
            .unwrap();
        let subnet =
            (shuffling.committees_per_slot as u64 * (slot % SLOTS_PER_EPOCH) + ci as u64) % 64;
        let imm = seed_immutable(&tile);
        let root = tile.head_block_root();
        assert_eq!(tile.slot_state_at(tile.canonical_state_id()).slot, 0);
        let result = if aggregate {
            let bytes = test_signing::sign_aggregate_and_proof(
                0, 0, slot, epoch, root, root, ci, position, size, &imm,
            );
            tile.handle_aggregate_and_proof(&bytes, false)
        } else {
            let bytes = test_signing::sign_single_attestation(
                0, 0, ci as u64, slot, root, epoch, root, &imm,
            );
            tile.handle_attestation(&bytes, subnet)
        };
        assert_eq!(result, Feedback::Accept, "aggregate={aggregate}");
        assert_eq!(tile.canonical_state_id(), canonical, "verification does not replace the head");
    }
}

/// Distinct payloads expose relays that substitute the protobuf handle for SSZ.
/// The protobuf bytes are a placeholder; beacon-state forwards them without
/// decoding.
fn gossip_msg(producer: &mut GossipProducer, bytes: &[u8], topic: GossipTopic) -> NewGossipMsg {
    let ssz = tcache_write(producer, bytes);
    let protobuf = tcache_write(&mut producer.frames, b"encoded frame");
    NewGossipMsg {
        gossip_peer: TEST_STREAM_ID.peer(),
        stream_id: TEST_STREAM_ID,
        topic,
        domain: silver_common::GossipDomain::new([0; 4], silver_common::ForkName::Fulu),
        ssz_cache: silver_common::SszCache::Gossip,
        msg_hash: MessageId { id: [0u8; 20] },
        recv_ts: Nanos(0),
        ssz,
        protobuf: Some(protobuf),
        validation: silver_common::BroadcastValidation::Gossip,
    }
}

fn tcache_write(producer: &mut TProducer, bytes: &[u8]) -> TCacheRead {
    let mut r = producer.reserve(bytes.len(), true).expect("reserve");
    r.buffer().unwrap()[..bytes.len()].copy_from_slice(bytes);
    r.increment_offset(bytes.len());
    let read = r.read();
    producer.loop_start();
    read
}

fn gossip_att_msg(
    producer: &mut GossipProducer,
    att: &[u8; SINGLE_ATT_SIZE],
    subnet: u64,
) -> NewGossipMsg {
    gossip_msg(producer, att, GossipTopic::BeaconAttestation(subnet))
}

/// Build a signed single attestation for `validator` voting the anchor,
/// signed with `sk_idx` (== validator for a genuine one).
fn batched_att(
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

#[test]
fn attestation_batch_flush_applies_all() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    adapter.consume(|_: PeerEvent, _| {});
    let bbr = tile.head_block_root();

    let mut expected_topics = Vec::new();
    for vi in [0u32, 1] {
        let (buf, subnet) = batched_att(&tile, vi as usize, vi);
        expected_topics.push(GossipTopic::BeaconAttestation(subnet));
        let m = gossip_att_msg(&mut gp, &buf, subnet);
        tile.defer_vote(m, &mut adapter.producers);
    }
    assert_eq!(voted_weight(&mut tile, bbr), 0, "vote before flush");

    tile.flush_votes(&mut adapter.producers);
    assert_eq!(voted_weight(&mut tile, bbr), 2 * MAX_EFFECTIVE_BALANCE);
    assert!(tile.votes.batch.is_empty());
    assert!(tile.votes.pending.is_empty());
    assert_eq!(non_block_relays(&mut adapter), expected_topics);
}

/// A forged signature (valid G2 point, wrong key) fails the batch verify;
/// the fallback must reject only the forgery.
#[test]
fn attestation_batch_fallback_rejects_only_forged() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let bbr = tile.head_block_root();

    let (good, good_subnet) = batched_att(&tile, 0, 0);
    let (forged, forged_subnet) = batched_att(&tile, 2, 1);
    let m = gossip_att_msg(&mut gp, &good, good_subnet);
    tile.defer_vote(m, &mut adapter.producers);
    let m = gossip_att_msg(&mut gp, &forged, forged_subnet);
    tile.defer_vote(m, &mut adapter.producers);

    tile.flush_votes(&mut adapter.producers);
    assert_eq!(voted_weight(&mut tile, bbr), MAX_EFFECTIVE_BALANCE, "forged vote dropped");
}

/// The API checked a local attestation's signature, so it stays out of the
/// batch; a forgery from the network beside it is still dropped.
#[test]
fn local_attestation_skips_the_batch_verify() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let bbr = tile.head_block_root();

    let (unchecked, local_subnet) = batched_att(&tile, 2, 0);
    let (forged, forged_subnet) = batched_att(&tile, 2, 1);
    let local = NewGossipMsg {
        stream_id: LOCAL_GOSSIP_STREAM_ID,
        ..gossip_att_msg(&mut gp, &unchecked, local_subnet)
    };
    tile.defer_vote(local, &mut adapter.producers);
    tile.defer_vote(gossip_att_msg(&mut gp, &forged, forged_subnet), &mut adapter.producers);

    tile.flush_votes(&mut adapter.producers);
    assert_eq!(voted_weight(&mut tile, bbr), MAX_EFFECTIVE_BALANCE, "only the local vote counts");
}

#[test]
fn rejection_blocks_later_votes_from_the_same_peer_and_subnet_until_the_next_slot() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    adapter.consume(|_: PeerEvent, _| {});
    let bbr = tile.head_block_root();
    let (forged, subnet) = batched_att(&tile, 1, 0);
    let (valid, _) = batched_att(&tile, 0, 0);
    let bad = gossip_att_msg(&mut gp, &forged, subnet);
    let good = gossip_att_msg(&mut gp, &valid, subnet);
    tile.on_gossip(bad, &mut adapter.producers);
    tile.on_gossip(good, &mut adapter.producers);
    tile.flush_votes(&mut adapter.producers);
    assert_eq!(voted_weight(&mut tile, bbr), 0);
    let mut rejections = 0;
    adapter.consume(|event: PeerEvent, _| {
        if let PeerEvent::P2pGossipInvalidMsg { rejection: Some(rejection), .. } = event {
            assert_eq!(rejection.peer, bad.gossip_peer);
            assert_eq!(rejection.slot, tile.ticker.current_slot());
            rejections += 1;
        }
    });
    assert_eq!(rejections, 1);
    tile.on_gossip(good, &mut adapter.producers);
    assert!(tile.votes.batch.is_empty());
    let other = NewGossipMsg { topic: GossipTopic::BeaconAttestation(subnet ^ 1), ..good };
    assert!(!tile.gossip_bans.contains(&other));
    let local = NewGossipMsg { stream_id: LOCAL_GOSSIP_STREAM_ID, ..good };
    assert!(!tile.gossip_bans.contains(&local));
    tile.ticker.set_current_slot(tile.ticker.current_slot() + 1);
    tile.loop_body(&mut adapter);
    assert!(!tile.gossip_bans.contains(&good));
}

#[test]
fn a_late_cheap_rejection_does_not_cancel_an_earlier_valid_vote() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let bbr = tile.head_block_root();
    let (valid, subnet) = batched_att(&tile, 0, 0);
    tile.on_gossip(gossip_att_msg(&mut gp, &valid, subnet), &mut adapter.producers);
    let bad = gossip_msg(&mut gp, &[1], GossipTopic::BeaconAttestation(subnet));
    tile.on_gossip(bad, &mut adapter.producers);
    tile.flush_votes(&mut adapter.producers);
    assert!(tile.gossip_bans.contains(&bad));
    assert_eq!(voted_weight(&mut tile, bbr), MAX_EFFECTIVE_BALANCE);
}

#[test]
fn invalid_vote_does_not_deduplicate_later_valid_vote() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let bbr = tile.head_block_root();

    // Both messages have the same gossip dedup key. The first is a valid BLS
    // point signed by the wrong key; only the second may establish "seen".
    let (forged, subnet) = batched_att(&tile, 1, 0);
    let (valid, valid_subnet) = batched_att(&tile, 0, 0);
    assert_eq!(subnet, valid_subnet);
    tile.defer_vote(gossip_att_msg(&mut gp, &forged, subnet), &mut adapter.producers);
    let mut other = gossip_att_msg(&mut gp, &valid, subnet);
    other.gossip_peer = PeerConnectionId::new(18, 1);
    other.stream_id = P2pStreamId::new(other.gossip_peer, 1, StreamProtocol::GossipSub, true);
    tile.defer_vote(other, &mut adapter.producers);

    tile.flush_votes(&mut adapter.producers);
    assert_eq!(voted_weight(&mut tile, bbr), MAX_EFFECTIVE_BALANCE);
}

/// In the last 500 ms of an epoch the vote window spans three epochs. A
/// second vote from the same attester for the oldest one is a duplicate.
#[test]
fn boundary_vote_for_previous_epoch_is_deduplicated() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    adapter.consume(|_: PeerEvent, _| {});
    let bbr = tile.head_block_root();

    let (valid, subnet) = batched_att(&tile, 0, 0);
    let mut forged = valid;
    // Another beacon block root under the same signature and key.
    forged[16 + 16] ^= 1;
    let target_epoch = SingleAttestationView::target_epoch(&valid);
    let slot_ms = tile.ticker.slot_duration().as_millis() as u64;
    let next_epoch_start = (target_epoch + 2) * SLOTS_PER_EPOCH * slot_ms;
    tile.ticker.set_since_genesis_ms(next_epoch_start - 200);

    tile.defer_vote(gossip_att_msg(&mut gp, &valid, subnet), &mut adapter.producers);
    let mut other = gossip_att_msg(&mut gp, &forged, subnet);
    other.gossip_peer = PeerConnectionId::new(18, 1);
    other.stream_id = P2pStreamId::new(other.gossip_peer, 1, StreamProtocol::GossipSub, true);
    tile.defer_vote(other, &mut adapter.producers);

    tile.flush_votes(&mut adapter.producers);
    assert!(tile.seen_attesters.contains(target_epoch, 0));
    assert_eq!(voted_weight(&mut tile, bbr), MAX_EFFECTIVE_BALANCE);
    assert_eq!(non_block_relays(&mut adapter), [GossipTopic::BeaconAttestation(subnet)]);
    assert!(!tile.gossip_bans.contains(&other), "a duplicate is ignored, not rejected");
}

#[test]
fn malformed_signature_does_not_deduplicate_later_valid_vote() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let bbr = tile.head_block_root();

    let (valid, subnet) = batched_att(&tile, 0, 0);
    let mut malformed = valid;
    let signature_start = SINGLE_ATT_SIZE - 96;
    assert_eq!(&malformed[signature_start..], SingleAttestationView::signature(&valid));
    // Without the compression flag, no G2 decoder accepts the bytes.
    malformed[signature_start] &= 0x7f;
    tile.defer_vote(gossip_att_msg(&mut gp, &malformed, subnet), &mut adapter.producers);
    let mut other = gossip_att_msg(&mut gp, &valid, subnet);
    other.gossip_peer = PeerConnectionId::new(18, 1);
    other.stream_id = P2pStreamId::new(other.gossip_peer, 1, StreamProtocol::GossipSub, true);
    tile.defer_vote(other, &mut adapter.producers);

    tile.flush_votes(&mut adapter.producers);
    assert_eq!(voted_weight(&mut tile, bbr), MAX_EFFECTIVE_BALANCE);
}

#[test]
fn ignored_local_attestation_emits_a_terminal_verdict() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    // Prime both cursors before producing into their queues.
    adapter.consume(|_: PeerEvent, _| {});
    adapter.consume(|_: BeaconStateEvent, _| {});

    // An unknown block is an ordinary gossip IGNORE, rather than a peer
    // penalty, but a local request still needs a terminal result.
    let (mut unknown_root, subnet) = batched_att(&tile, 0, 0);
    unknown_root[32..64].fill(0xAA);
    test_signing::resign_single_attestation(0, &mut unknown_root, &seed_immutable(&tile));
    let mut message = gossip_att_msg(&mut gp, &unknown_root, subnet);
    message.stream_id = LOCAL_GOSSIP_STREAM_ID;
    message.msg_hash = MessageId { id: [0x55; 20] };
    tile.defer_vote(message, &mut adapter.producers);
    tile.flush_votes(&mut adapter.producers);

    // A second vote from an attester already committed for the epoch is
    // already on the network, which a local request is told apart from a
    // failure.
    let (valid, subnet) = batched_att(&tile, 0, 0);
    let message = gossip_att_msg(&mut gp, &valid, subnet);
    tile.defer_vote(message, &mut adapter.producers);
    tile.flush_votes(&mut adapter.producers);
    let mut message = gossip_att_msg(&mut gp, &valid, subnet);
    message.stream_id = LOCAL_GOSSIP_STREAM_ID;
    message.msg_hash = MessageId { id: [0x66; 20] };
    tile.defer_vote(message, &mut adapter.producers);
    tile.flush_votes(&mut adapter.producers);

    let mut verdicts = Vec::new();
    adapter.consume(|event: BeaconStateEvent, _| {
        if let BeaconStateEvent::LocalGossipVerdict { hash, result, .. } = event {
            verdicts.push((hash, result));
        }
    });
    let mut invalid = 0;
    adapter.consume(|event: PeerEvent, _| {
        if let PeerEvent::P2pGossipInvalidMsg { .. } = event {
            invalid += 1;
        }
    });
    assert_eq!(verdicts, [
        (MessageId { id: [0x55; 20] }, Err(LocalGossipFailure::Unverifiable)),
        (MessageId { id: [0x66; 20] }, Ok(())),
    ]);
    assert_eq!(invalid, 0, "a local message never counts against a peer");
}

#[test]
fn accepted_local_attestation_is_relayed_and_emits_success() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    adapter.consume(|_: PeerEvent, _| {});
    adapter.consume(|_: BeaconStateEvent, _| {});

    let (valid, subnet) = batched_att(&tile, 0, 0);
    let mut message = gossip_att_msg(&mut gp, &valid, subnet);
    message.stream_id = LOCAL_GOSSIP_STREAM_ID;
    message.msg_hash = MessageId { id: [0x77; 20] };
    tile.defer_vote(message, &mut adapter.producers);
    tile.flush_votes(&mut adapter.producers);

    let mut verdicts = Vec::new();
    adapter.consume(|event: BeaconStateEvent, _| {
        if let BeaconStateEvent::LocalGossipVerdict { hash, result, .. } = event {
            verdicts.push((hash, result));
        }
    });
    let mut relayed = 0;
    adapter.consume(|event: PeerEvent, _| {
        if let PeerEvent::SendGossip { .. } = event {
            relayed += 1;
        }
    });
    assert_eq!(verdicts, [(MessageId { id: [0x77; 20] }, Ok(()))]);
    assert_eq!(relayed, 1);
}

/// A verdict that lands before the columns leaves the payload unverified, so
/// a vote on it stays buffered until the columns release the envelope.
#[test]
fn column_release_promotes_votes_on_the_payload() {
    let spec = SpecConfig { gloas_fork_epoch: 0, ..SpecConfig::mainnet() };
    let (mut tile, mut gp, mut rp, _spine, mut adapter) =
        tile_with_producers_on(31, BeaconState::empty_test(0), spec);
    seed_tile_with_keys(&mut tile, 128, 0);
    let unseen = [0x42; 32];
    tile.fork_choice.on_block(BlockImport {
        bid_block_hash: unseen,
        payload_verified: false,
        is_gloas: true,
        ..anchor_child(unseen, tile.last_applied)
    });
    let (mut payload_present, subnet) = batched_att(&tile, 0, 0);
    payload_present[24] = 1;
    payload_present[32..64].copy_from_slice(&unseen);
    let fork_version =
        tile.spec.fork_version_at(SingleAttestationView::target_epoch(&payload_present));
    let genesis_validators_root = seed_immutable(&tile).genesis_validators_root;
    let domain =
        bls::compute_domain(bls::DOMAIN_BEACON_ATTESTER, fork_version, &genesis_validators_root);
    let data_root =
        ssz_hash::hash_attestation_data(SingleAttestationView::data(&payload_present).as_bytes());
    payload_present[144..240]
        .copy_from_slice(&test_signing::sign(0, &bls::compute_signing_root(&data_root, &domain)));
    let slot = SingleAttestationView::slot(&payload_present);
    tile.unknown_root_votes.on_slot(slot);
    tile.defer_vote(gossip_att_msg(&mut gp, &payload_present, subnet), &mut adapter.producers);
    tile.flush_votes(&mut adapter.producers);
    let buffered = |tile: &BeaconStateTile| {
        tile.unknown_root_votes.next_with_known_block(0, |root| *root == unseen).is_some()
    };

    let read = tile.reader.acquire_in::<routes::EnvelopeCaches>(rpc_envelope(&mut rp, unseen));
    let meta = EnvelopeMeta::new(slot, EnvelopeArrival::Network(BlockSource::Gossip));
    let columns = EnvelopeBlocker::ColumnsAvailable(unseen);
    assert!(tile.pending_envelopes.park(columns, silver_common::Pending { read, meta }));
    tile.on_payload_verdict(&unseen, None, PayloadValidationStatus::Valid, |_| {});
    tile.promote_unknown_root_votes(&mut adapter.producers);
    assert!(buffered(&tile), "the verdict alone leaves the payload unverified");

    tile.handle_data_columns_available(unseen, slot, &mut adapter.producers);
    assert!(tile.fork_choice.is_payload_verified(&unseen));
    assert!(!buffered(&tile), "the column release promotes the vote");
}

/// A vote naming a payload not yet seen asks for the envelope, and a local
/// one still gets its terminal verdict.
#[test]
fn vote_on_an_unseen_payload_requests_the_envelope() {
    let spec = SpecConfig { gloas_fork_epoch: 0, ..SpecConfig::mainnet() };
    let (mut tile, mut gp, _rp, _spine, mut adapter) =
        tile_with_producers_on(31, BeaconState::empty_test(0), spec);
    seed_tile_with_keys(&mut tile, 128, 0);
    adapter.consume(|_: SyncNeed, _| {});
    adapter.consume(|_: BeaconStateEvent, _| {});

    let unseen = [0x42; 32];
    tile.fork_choice.on_block(BlockImport {
        bid_block_hash: unseen,
        payload_verified: false,
        is_gloas: true,
        ..anchor_child(unseen, tile.last_applied)
    });

    let (mut payload_present, subnet) = batched_att(&tile, 0, 0);
    payload_present[24] = 1;
    payload_present[32..64].copy_from_slice(&unseen);
    let fork_version =
        tile.spec.fork_version_at(SingleAttestationView::target_epoch(&payload_present));
    let domain = bls::compute_domain(
        bls::DOMAIN_BEACON_ATTESTER,
        fork_version,
        &seed_immutable(&tile).genesis_validators_root,
    );
    let data_root =
        ssz_hash::hash_attestation_data(SingleAttestationView::data(&payload_present).as_bytes());
    payload_present[144..240]
        .copy_from_slice(&test_signing::sign(0, &bls::compute_signing_root(&data_root, &domain)));
    let mut message = gossip_att_msg(&mut gp, &payload_present, subnet);
    message.stream_id = LOCAL_GOSSIP_STREAM_ID;
    message.msg_hash = MessageId { id: [0x88; 20] };
    tile.defer_vote(message, &mut adapter.producers);
    tile.flush_votes(&mut adapter.producers);

    let mut requested = Vec::new();
    adapter.consume(|need: SyncNeed, _| {
        if let SyncNeed::Lookup { root, slot, kind: DataKind::Envelope, .. } = need {
            requested.push((root, slot));
        }
    });
    let att_slot = SingleAttestationView::slot(&payload_present);
    assert_eq!(requested, [(unseen, att_slot)]);
    let mut verdicts = Vec::new();
    adapter.consume(|event: BeaconStateEvent, _| {
        if let BeaconStateEvent::LocalGossipVerdict { hash, result, .. } = event {
            verdicts.push((hash, result));
        }
    });
    assert_eq!(verdicts, [(MessageId { id: [0x88; 20] }, Err(LocalGossipFailure::Unverifiable))]);
}

/// A local aggregate is told apart the same way: a gossip IGNORE it cannot
/// verify is a failure, and one the network already covers is not.
#[test]
fn ignored_local_aggregate_emits_a_terminal_verdict() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    adapter.consume(|_: PeerEvent, _| {});
    adapter.consume(|_: BeaconStateEvent, _| {});
    let aggregate = build_agg_for_vi0(&tile);

    let unknown_root = build_agg_for_vi0_voting(&tile, [0xAA; 32]);
    let mut message = gossip_msg(&mut gp, &unknown_root, GossipTopic::BeaconAggregateAndProof);
    message.stream_id = LOCAL_GOSSIP_STREAM_ID;
    message.msg_hash = MessageId { id: [0x55; 20] };
    tile.handle_gossip(message.ssz, message, false, &mut adapter.producers);

    let message = gossip_msg(&mut gp, &aggregate, GossipTopic::BeaconAggregateAndProof);
    tile.handle_gossip(message.ssz, message, false, &mut adapter.producers);
    let mut message = gossip_msg(&mut gp, &aggregate, GossipTopic::BeaconAggregateAndProof);
    message.stream_id = LOCAL_GOSSIP_STREAM_ID;
    message.msg_hash = MessageId { id: [0x66; 20] };
    tile.handle_gossip(message.ssz, message, false, &mut adapter.producers);

    let mut verdicts = Vec::new();
    adapter.consume(|event: BeaconStateEvent, _| {
        if let BeaconStateEvent::LocalGossipVerdict { hash, result, .. } = event {
            verdicts.push((hash, result));
        }
    });
    assert_eq!(verdicts, [
        (MessageId { id: [0x55; 20] }, Err(LocalGossipFailure::Unverifiable)),
        (MessageId { id: [0x66; 20] }, Ok(())),
    ]);
}

#[test]
fn gossip_reject_carries_its_reason_and_penalizes_the_peer() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    adapter.consume(|_: PeerEvent, _| {});

    assert_eq!(
        tile.handle_aggregate_and_proof(&[0u8; 10], false),
        Feedback::reject("aggregate malformed")
    );

    let message = gossip_msg(&mut gp, &[0u8; 10], GossipTopic::BeaconAggregateAndProof);
    tile.handle_gossip(message.ssz, message, false, &mut adapter.producers);
    let mut invalid = 0;
    adapter.consume(|event: PeerEvent, _| {
        if let PeerEvent::P2pGossipInvalidMsg { .. } = event {
            invalid += 1;
        }
    });
    assert_eq!(invalid, 1);
}

/// A non-attestation gossip message flushes the pending batch first, so
/// queue order is preserved.
#[test]
fn attestation_batch_flushed_before_other_gossip() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let bbr = tile.head_block_root();

    let (buf, subnet) = batched_att(&tile, 0, 0);
    let m = gossip_att_msg(&mut gp, &buf, subnet);
    tile.defer_vote(m, &mut adapter.producers);
    assert_eq!(voted_weight(&mut tile, bbr), 0);

    let mut exit = gossip_att_msg(&mut gp, &[0u8; SINGLE_ATT_SIZE], 0);
    exit.topic = GossipTopic::VoluntaryExit;
    tile.on_gossip(exit, &mut adapter.producers);
    assert_eq!(voted_weight(&mut tile, bbr), MAX_EFFECTIVE_BALANCE);
}

/// Validators sign for a fork from its first slot, while the canonical head
/// can still be a pre-fork state; the domain must follow the fork schedule.
#[test]
fn sync_message_at_fork_boundary_verifies_against_the_scheduled_fork() {
    let spec = SpecConfig { gloas_fork_epoch: 1, ..SpecConfig::mainnet() };
    let fork_slot = SLOTS_PER_EPOCH;
    let fork_version = spec.fork_version_at(1);
    let (mut tile, mut gp, _rp, _spine, mut adapter) =
        tile_with_producers_on(fork_slot, BeaconState::empty_test(0), spec);
    seed_tile_with_keys(&mut tile, 128, 0);
    let imm = seed_immutable(&tile);
    adapter.consume(|_: PeerEvent, _| {});
    let bbr = tile.head_block_root();
    assert_ne!(
        tile.state.read_view(tile.canonical_state_id()).epoch.fork_version_at(1),
        fork_version,
        "the head state has not upgraded yet"
    );

    let mut msg = test_signing::sign_sync_committee_message(0, 0, fork_slot, bbr, &imm);
    let domain =
        bls::compute_domain(bls::DOMAIN_SYNC_COMMITTEE, fork_version, &imm.genesis_validators_root);
    msg[48..144].copy_from_slice(&test_signing::sign(0, &bls::compute_signing_root(&bbr, &domain)));
    let m = gossip_msg(&mut gp, &msg, GossipTopic::SyncCommittee(1));
    tile.defer_vote(m, &mut adapter.producers);
    tile.flush_votes(&mut adapter.producers);

    assert!(tile.seen_sync_msgs[1].contains(fork_slot, 0), "accepted under the new fork");
    assert_eq!(non_block_relays(&mut adapter), [GossipTopic::SyncCommittee(1)]);
}

#[test]
fn sync_message_batch_applies_and_marks_seen() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let imm = seed_immutable(&tile);
    adapter.consume(|_: PeerEvent, _| {});
    let bbr = tile.head_block_root();
    let wall = tile.ticker.current_slot();

    let msg = test_signing::sign_sync_committee_message(0, 0, wall, bbr, &imm);
    let m = gossip_msg(&mut gp, &msg, GossipTopic::SyncCommittee(1));
    tile.defer_vote(m, &mut adapter.producers);
    assert!(!tile.seen_sync_msgs[1].contains(wall, 0), "not applied before flush");
    assert_eq!(tile.sync_contribution_pool.contribution_ssz(wall, 1, bbr), None);

    tile.flush_votes(&mut adapter.producers);
    assert!(tile.seen_sync_msgs[1].contains(wall, 0));
    let contribution =
        tile.sync_contribution_pool.contribution_ssz(wall, 1, bbr).expect("pooled contribution");
    // The test state's default current committee repeats validator 0 in every
    // position of each subcommittee.
    assert_eq!(
        SyncCommitteeContributionView::aggregation_bits(&contribution),
        &[0xff; SYNC_SUBCOMMITTEE_BITS_SIZE]
    );
    assert!(tile.votes.batch.is_empty() && tile.votes.pending.is_empty());
    assert_eq!(non_block_relays(&mut adapter), [GossipTopic::SyncCommittee(1)]);
}

#[test]
fn sync_message_uses_gossip_clock_disparity() {
    let wall = 31;
    let mut tile = make_tile_at_wall_slot(wall);
    seed_tile_with_keys(&mut tile, 128, 0);
    let imm = seed_immutable(&tile);
    let bbr = tile.head_block_root();

    // During the final 500 ms, the next slot is already admissible.
    tile.ticker.set_since_genesis_ms(wall * 12_000 + 11_750);
    let next = test_signing::sign_sync_committee_message(0, 0, wall + 1, bbr, &imm);
    assert!(tile.prepare_sync_message(&next, 0).is_ok());

    // Outside that window it is still from the future.
    tile.ticker.set_since_genesis_ms(wall * 12_000 + 10_000);
    assert!(matches!(tile.prepare_sync_message(&next, 0), Err(Feedback::Future)));
}

#[test]
fn sync_message_uses_next_committee_at_period_handoff() {
    let period_slots = EPOCHS_PER_SYNC_COMMITTEE_PERIOD * SLOTS_PER_EPOCH;
    let handoff_slot = period_slots - 1;
    assert!(!silver_beacon_state_data::uses_next_sync_committee(
        handoff_slot - 1,
        handoff_slot - 1
    ));
    assert!(silver_beacon_state_data::uses_next_sync_committee(handoff_slot - 1, handoff_slot));

    // The test state's cached current committee contains validator 0, while
    // its default next-committee pubkeys do not. The same current member is
    // therefore accepted one slot before handoff and rejected at handoff.
    let imm = Immutable::default();
    let mut current = make_tile_at_wall_slot(handoff_slot - 1);
    seed_tile_with_keys(&mut current, 128, handoff_slot - 1);
    let msg = test_signing::sign_sync_committee_message(
        0,
        0,
        handoff_slot - 1,
        current.head_block_root(),
        &imm,
    );
    assert!(current.prepare_sync_message(&msg, 0).is_ok());

    let mut handoff = make_tile_at_wall_slot(handoff_slot);
    seed_tile_with_keys(&mut handoff, 128, handoff_slot);
    let msg = test_signing::sign_sync_committee_message(
        0,
        0,
        handoff_slot,
        handoff.head_block_root(),
        &imm,
    );
    assert!(matches!(
        handoff.prepare_sync_message(&msg, 0),
        Err(Feedback::Reject { block_root: None, .. })
    ));
}

#[test]
fn sync_message_committee_follows_message_slot_not_head() {
    let period_slots = EPOCHS_PER_SYNC_COMMITTEE_PERIOD * SLOTS_PER_EPOCH;
    let handoff_slot = period_slots - 1;
    let imm = Immutable::default();

    // The handoff block is missing, so the head stays a slot behind. A message
    // for the handoff slot is still checked against the next committee, which
    // does not hold validator 0.
    let mut stale = make_tile_at_wall_slot(handoff_slot);
    seed_tile_with_keys(&mut stale, 128, handoff_slot - 1);
    let msg = test_signing::sign_sync_committee_message(
        0,
        0,
        handoff_slot,
        stale.head_block_root(),
        &imm,
    );
    assert!(matches!(
        stale.prepare_sync_message(&msg, 0),
        Err(Feedback::Reject { block_root: None, .. })
    ));

    // The head reached the handoff slot, but a late message for the slot
    // before it is still signed by the current committee.
    let mut late = make_tile_at_wall_slot(handoff_slot);
    seed_tile_with_keys(&mut late, 128, handoff_slot);
    late.ticker.set_since_genesis_ms(handoff_slot * 12_000 + 250);
    let msg = test_signing::sign_sync_committee_message(
        0,
        0,
        handoff_slot - 1,
        late.head_block_root(),
        &imm,
    );
    assert!(late.prepare_sync_message(&msg, 0).is_ok());
}

#[test]
fn sync_message_from_non_member_is_rejected() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let imm = seed_immutable(&tile);
    let wall = tile.ticker.current_slot();

    let msg = test_signing::sign_sync_committee_message(2, 5, wall, tile.head_block_root(), &imm);
    let m = gossip_msg(&mut gp, &msg, GossipTopic::SyncCommittee(0));
    tile.defer_vote(m, &mut adapter.producers);
    tile.flush_votes(&mut adapter.producers);
    assert!(!tile.seen_sync_msgs[0].contains(wall, 5));
}

#[test]
fn sync_message_forged_signature_rejected_by_fallback() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let imm = seed_immutable(&tile);
    let bbr = tile.head_block_root();
    let wall = tile.ticker.current_slot();

    let good = test_signing::sign_sync_committee_message(0, 0, wall, bbr, &imm);
    let forged = test_signing::sign_sync_committee_message(1, 0, wall, bbr, &imm);
    let m = gossip_msg(&mut gp, &good, GossipTopic::SyncCommittee(0));
    tile.defer_vote(m, &mut adapter.producers);
    let m = gossip_msg(&mut gp, &forged, GossipTopic::SyncCommittee(2));
    tile.defer_vote(m, &mut adapter.producers);

    tile.flush_votes(&mut adapter.producers);
    assert!(tile.seen_sync_msgs[0].contains(wall, 0), "honest message applied");
    assert!(!tile.seen_sync_msgs[2].contains(wall, 0), "forgery rejected");
    assert!(tile.sync_contribution_pool.contribution_ssz(wall, 0, bbr).is_some());
    assert_eq!(tile.sync_contribution_pool.contribution_ssz(wall, 2, bbr), None);
}

#[test]
fn sync_message_on_several_subnets_applies_on_each() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let imm = seed_immutable(&tile);
    let bbr = tile.head_block_root();
    let wall = tile.ticker.current_slot();

    let msg = test_signing::sign_sync_committee_message(0, 0, wall, bbr, &imm);
    for subnet in [0, 2] {
        let m = gossip_msg(&mut gp, &msg, GossipTopic::SyncCommittee(subnet));
        tile.defer_vote(m, &mut adapter.producers);
    }

    tile.flush_votes(&mut adapter.producers);
    for subnet in [0, 2] {
        assert!(tile.seen_sync_msgs[subnet].contains(wall, 0), "{subnet}");
        assert!(tile.sync_contribution_pool.contribution_ssz(wall, subnet as u64, bbr).is_some());
    }
}

#[test]
fn mixed_vote_batch_applies_all_kinds() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let imm = seed_immutable(&tile);
    let bbr = tile.head_block_root();
    let wall = tile.ticker.current_slot();

    let (att, subnet) = batched_att(&tile, 0, 0);
    let m = gossip_att_msg(&mut gp, &att, subnet);
    tile.defer_vote(m, &mut adapter.producers);
    let msg = test_signing::sign_sync_committee_message(0, 0, wall, bbr, &imm);
    let m = gossip_msg(&mut gp, &msg, GossipTopic::SyncCommittee(3));
    tile.defer_vote(m, &mut adapter.producers);

    tile.flush_votes(&mut adapter.producers);
    assert_eq!(voted_weight(&mut tile, bbr), MAX_EFFECTIVE_BALANCE);
    assert!(tile.seen_sync_msgs[3].contains(wall, 0));
}

fn sync_aggregator_slot(imm: &Immutable, qualify: bool) -> (u64, u64) {
    for slot in 31..4096 {
        for sub in 0..4u64 {
            let proof = test_signing::sync_selection_proof(0, slot, sub, imm);
            if super::gossip::is_sync_aggregator(&proof) == qualify {
                return (slot, sub);
            }
        }
    }
    panic!("no qualifying (slot, subcommittee) found");
}

fn sync_aggregator_slot_for_two_subcommittees(imm: &Immutable) -> (u64, u64, u64) {
    for slot in 31..4096 {
        let mut first = None;
        for sub in 0..4u64 {
            let proof = test_signing::sync_selection_proof(0, slot, sub, imm);
            if super::gossip::is_sync_aggregator(&proof) {
                if let Some(other) = first {
                    return (slot, other, sub);
                }
                first = Some(sub);
            }
        }
    }
    panic!("no slot qualifying for two subcommittees found");
}

#[test]
fn sync_contribution_accepted_then_superset_ignored() {
    let imm = Immutable::default();
    let (slot, sub) = sync_aggregator_slot(&imm, true);
    let (mut tile, mut gossip, _rpc) = make_tile_with_gossip(slot, BeaconState::empty_test(0));
    seed_tile_with_keys(&mut tile, 128, slot);
    let bbr = tile.head_block_root();

    let buf = test_signing::sign_contribution_and_proof(0, 0, slot, sub, 3, 0, bbr, &imm);
    assert_non_block_relay(
        &mut tile,
        &mut gossip,
        &buf,
        GossipTopic::SyncCommitteeContributionAndProof,
    );
    assert!(matches!(tile.handle_sync_contribution(&buf), Feedback::AlreadySeen));

    // No messages were seen, so a block on `bbr` carries the contribution alone.
    let mut aggregate = [0; SYNC_AGGREGATE_SIZE];
    tile.sync_contribution_pool.write_sync_aggregate(slot, bbr, &mut aggregate);
    let bits_at = sub as usize * SYNC_SUBCOMMITTEE_SIZE / 8;
    let signed = buf[..].try_into().unwrap();
    assert_eq!(
        &aggregate[bits_at..bits_at + SYNC_SUBCOMMITTEE_SIZE / 8],
        SignedSyncCommitteeProofView::aggregation_bits(signed)
    );
    assert_eq!(
        &aggregate[SYNC_COMMITTEE_SIZE / 8..],
        SignedSyncCommitteeProofView::contribution_signature(signed)
    );
}

#[test]
fn sync_contribution_dedup_is_per_subcommittee() {
    let imm = Immutable::default();
    let (slot, first_sub, second_sub) = sync_aggregator_slot_for_two_subcommittees(&imm);
    let mut tile = make_tile_at_wall_slot(slot);
    seed_tile_with_keys(&mut tile, 128, slot);
    let bbr = tile.head_block_root();

    let first = test_signing::sign_contribution_and_proof(0, 0, slot, first_sub, 3, 0, bbr, &imm);
    let second = test_signing::sign_contribution_and_proof(0, 0, slot, second_sub, 3, 0, bbr, &imm);
    assert!(matches!(tile.handle_sync_contribution(&first), Feedback::Accept));
    assert!(matches!(tile.handle_sync_contribution(&second), Feedback::Accept));
}

#[test]
fn sync_contribution_non_aggregator_rejected() {
    let imm = Immutable::default();
    let (slot, sub) = sync_aggregator_slot(&imm, false);
    let mut tile = make_tile_at_wall_slot(slot);
    seed_tile_with_keys(&mut tile, 128, slot);
    let bbr = tile.head_block_root();

    let buf = test_signing::sign_contribution_and_proof(0, 0, slot, sub, 3, 0, bbr, &imm);
    assert!(matches!(tile.handle_sync_contribution(&buf), Feedback::Reject {
        block_root: None,
        ..
    }));
}

#[test]
fn sync_contribution_forged_outer_signature_rejected() {
    let imm = Immutable::default();
    let (slot, sub) = sync_aggregator_slot(&imm, true);
    let mut tile = make_tile_at_wall_slot(slot);
    seed_tile_with_keys(&mut tile, 128, slot);
    let bbr = tile.head_block_root();

    let mut buf = test_signing::sign_contribution_and_proof(0, 0, slot, sub, 3, 0, bbr, &imm);
    buf[300] ^= 0x01;
    assert!(matches!(tile.handle_sync_contribution(&buf), Feedback::Reject {
        block_root: None,
        ..
    }));
}

#[test]
fn ptc_rejects_non_canonical_bool_bytes() {
    let slot = 31;
    let mut tile = make_tile_at_wall_slot(slot);
    seed_tile_with_keys(&mut tile, 128, slot);
    let msg = test_signing::sign_payload_attestation_message(
        0,
        0,
        slot,
        tile.head_block_root(),
        2,
        1,
        &seed_immutable(&tile),
    );

    assert!(matches!(tile.prepare_ptc(&msg), Err(Feedback::Reject { block_root: None, .. })));
}

#[test]
fn ptc_requires_referenced_block_at_message_slot() {
    let message_slot = 31;
    let mut tile = make_tile_at_wall_slot(message_slot);
    seed_tile_with_keys(&mut tile, 128, message_slot - 1);
    let msg = test_signing::sign_payload_attestation_message(
        0,
        0,
        message_slot,
        tile.head_block_root(),
        1,
        1,
        &seed_immutable(&tile),
    );

    assert!(matches!(tile.prepare_ptc(&msg), Err(Feedback::Ignore)));
}

#[test]
fn ptc_vote_records_every_matching_committee_position() {
    let slot = 31;
    let spec = SpecConfig { gloas_fork_epoch: 0, ..SpecConfig::mainnet() };
    let (mut tile, mut gp, _rp, _spine, mut adapter) =
        tile_with_producers_on(slot, BeaconState::empty_test(0), spec);
    seed_tile_with_keys(&mut tile, 128, slot);
    adapter.consume(|_: PeerEvent, _| {});
    let root = tile.head_block_root();
    let msg = test_signing::sign_payload_attestation_message(
        0,
        0,
        slot,
        root,
        1,
        1,
        &seed_immutable(&tile),
    );

    let prepared = tile.prepare_ptc(&msg).expect("valid PTC message");
    assert_eq!(
        prepared.ptc_positions.iter().map(|word| word.count_ones()).sum::<u32>(),
        512,
        "the test PTC repeats validator 0 in every position",
    );
    drop(prepared);

    let gossip = gossip_msg(&mut gp, &msg, GossipTopic::PayloadAttestationMessage);
    tile.defer_vote(gossip, &mut adapter.producers);
    tile.flush_votes(&mut adapter.producers);
    assert!(tile.seen_ptc.contains(slot, 0));
    assert!(tile.fork_choice.ptc_timeliness_votes(&root).iter().all(|vote| *vote == Some(true)));
    assert!(
        tile.fork_choice.ptc_data_availability_votes(&root).iter().all(|vote| *vote == Some(true))
    );
    assert_eq!(non_block_relays(&mut adapter), [GossipTopic::PayloadAttestationMessage]);
}

#[test]
fn block_ptc_checks_the_parent_slot_and_expands_signers_in_body_order() {
    use silver_beacon_state_data::gloas::zeroed_ptc_window;
    use silver_ssz::{
        block_body::{BeaconBlockBodyGloas, EMPTY_SYNC_AGGREGATE},
        ssz_view::{PAYLOAD_ATTESTATION_SIZE, PTC_AGGREGATION_BITS_SIZE},
    };

    let slot = 30;
    let spec = SpecConfig { gloas_fork_epoch: 0, ..SpecConfig::mainnet() };
    let (mut tile, ..) = tile_with_producers_on(slot, BeaconState::empty_test(0), spec);
    seed_tile_with_keys(&mut tile, 4, slot);
    let root = tile.head_block_root();
    let mut window = zeroed_ptc_window();
    let members = &mut window[(SLOTS_PER_EPOCH + slot) as usize];
    for i in [0, 65] {
        members[i] = 1;
        members[i + 1] = 2;
    }
    tile.fork_choice.nodes[0].state_id.epoch_idx = Some({
        let mut state = tile.state.write();
        let mut epoch = state.epoch.roll_fresh();
        epoch.set_ptc_window(window);
        epoch.commit()
    });

    let block = |vote_slot: Slot| {
        let aggregate = |bits, present, da| {
            let mut pa = [0; PAYLOAD_ATTESTATION_SIZE];
            pa[0] = bits;
            let data = &mut pa[PTC_AGGREGATION_BITS_SIZE..];
            data[..32].copy_from_slice(&root);
            data[32..40].copy_from_slice(&vote_slot.to_le_bytes());
            data[40] = present;
            data[41] = da;
            pa
        };
        let attestations = [aggregate(0b11, 1, 0), aggregate(0b01, 0, 1)];
        let body = BeaconBlockBodyGloas {
            randao_reveal: &[0; 96],
            eth1_data: Some(&[0; 72]),
            graffiti: &[0; 32],
            proposer_slashings: &[],
            attester_slashings: &[],
            attestations: &[],
            deposits: &[],
            voluntary_exits: &[],
            sync_aggregate: &EMPTY_SYNC_AGGREGATE,
            bls_to_execution_changes: &[],
            signed_execution_payload_bid: &[],
            payload_attestations: attestations.as_flattened(),
            parent_execution_requests: &[],
        };
        let mut signed = vec![0; BODY + body.ssz_len()];
        body.encode(&mut signed[BODY..]);
        signed
    };

    tile.notify_ptc_from_block(&block(slot + 1), BodyFork::Gloas);
    assert!(tile.fork_choice.ptc_timeliness_votes(&root).iter().all(Option::is_none));
    assert!(tile.fork_choice.ptc_data_availability_votes(&root).iter().all(Option::is_none));

    tile.notify_ptc_from_block(&block(slot), BodyFork::Gloas);
    let present = tile.fork_choice.ptc_timeliness_votes(&root);
    let da = tile.fork_choice.ptc_data_availability_votes(&root);
    for i in 0..present.len() {
        let expected = match i {
            0 | 65 => Some(false),
            1 | 66 => Some(true),
            _ => None,
        };
        assert_eq!(present[i], expected);
        assert_eq!(da[i], expected.map(|v| !v));
    }
    assert!(!tile.seen_ptc.contains(slot, 1));
}

/// The vote is buffered; the block it names is fetched by root.
#[test]
fn single_att_requests_unknown_block_even_when_columns_arrived_first() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let (slot, ci, _, _) = find_committee_for_vi0(&tile);
    let subnet = expected_subnet(&tile, slot, ci);
    let imm = seed_immutable(&tile);
    let unknown = [0xAAu8; 32];
    tile.pending_blocks.mark_available(unknown, slot);
    assert!(tile.pending_blocks.is_available(&unknown));
    let buf = test_signing::sign_single_attestation(
        0,
        0,
        ci as u64,
        slot,
        unknown,
        slot / SLOTS_PER_EPOCH,
        unknown,
        &imm,
    );
    assert_eq!(
        tile.handle_attestation(&buf, subnet),
        Feedback::Request(SyncNeed::lookup_block(unknown, slot))
    );
}

/// Later votes for the same data join the first one's buffer candidate
/// without asking for the block again.
#[test]
fn unknown_block_requested_once_per_vote_data() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let (slot, ci, _, _) = find_committee_for_vi0(&tile);
    tile.unknown_root_votes.on_slot(slot);
    let peer = (1..128)
        .find(|&vi| {
            let (peer_slot, peer_ci, _, _) = find_committee_for(&tile, vi);
            peer_slot == slot && peer_ci == ci
        })
        .expect("vi0's committee has another member");
    let subnet = expected_subnet(&tile, slot, ci);
    let unknown = [0xAA; 32];
    let imm = seed_immutable(&tile);
    let [first, second] = [0, peer].map(|vi| {
        test_signing::sign_single_attestation(
            vi as usize % test_signing::PRIVKEY_HEX.len(),
            vi as u64,
            ci as u64,
            slot,
            unknown,
            slot / SLOTS_PER_EPOCH,
            unknown,
            &imm,
        )
    });

    assert_eq!(
        tile.handle_attestation(&first, subnet),
        Feedback::Request(SyncNeed::lookup_block(unknown, slot))
    );
    assert_eq!(tile.handle_attestation(&second, subnet), Feedback::Ignore);
}

/// The head's committees may not be the unknown block's, so a mismatch
/// against them is no proof of a bad vote.
#[test]
fn single_att_unknown_block_wrong_subnet_ignored() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let (slot, ci, _, _) = find_committee_for_vi0(&tile);
    let subnet = expected_subnet(&tile, slot, ci);
    let unknown = [0xAAu8; 32];
    let buf = test_signing::sign_single_attestation(
        0,
        0,
        ci as u64,
        slot,
        unknown,
        slot / SLOTS_PER_EPOCH,
        unknown,
        &seed_immutable(&tile),
    );
    assert_eq!(tile.handle_attestation(&buf, (subnet + 1) % 64), Feedback::Ignore);
}

/// Spec `validate_on_attestation`: a known-block vote whose target does not
/// match the block's target-epoch ancestor is rejected.
#[test]
fn single_att_mismatched_target_rejected() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let (slot, ci, _, _) = find_committee_for_vi0(&tile);
    let subnet = expected_subnet(&tile, slot, ci);
    let imm = seed_immutable(&tile);
    let bbr = tile.head_block_root(); // known anchor
    let wrong_target = [0x77u8; 32];
    let buf = test_signing::sign_single_attestation(
        0,
        0,
        ci as u64,
        slot,
        bbr,
        slot / SLOTS_PER_EPOCH,
        wrong_target,
        &imm,
    );
    assert!(matches!(tile.handle_attestation(&buf, subnet), Feedback::Reject {
        block_root: None,
        ..
    }));
}

/// Fulu: a single attestation with a non-zero `AttestationData.index` is
/// rejected (the committee belongs in `committee_index`). Checked before
/// signature verification, so a zero-signed buffer suffices.
#[test]
fn single_att_nonzero_data_index_rejected() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let (slot, ci, _, _) = find_committee_for_vi0(&tile);
    let subnet = expected_subnet(&tile, slot, ci);
    let imm = seed_immutable(&tile);
    let bbr = tile.head_block_root();
    let mut buf = test_signing::sign_single_attestation(
        0,
        0,
        ci as u64,
        slot,
        bbr,
        slot / SLOTS_PER_EPOCH,
        bbr,
        &imm,
    );
    // AttestationData.index @ buf[24..32]; non-zero is illegal post-Electra.
    buf[24] = 1;
    assert!(matches!(tile.handle_attestation(&buf, subnet), Feedback::Reject {
        block_root: None,
        ..
    }));
}

/// Spec `validate_on_attestation`: a current-slot vote is held until the
/// next slot. It is accepted but not folded until `drain_pending_votes`.
#[test]
fn current_slot_vote_deferred_until_drain() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let (slot, ci, _, _) = find_committee_for_vi0(&tile);
    let subnet = expected_subnet(&tile, slot, ci);
    // Make the committee slot the current slot → the vote must defer.
    tile.ticker.set_current_slot(slot);
    let imm = seed_immutable(&tile);
    let bbr = tile.head_block_root();
    let buf = test_signing::sign_single_attestation(
        0,
        0,
        ci as u64,
        slot,
        bbr,
        slot / SLOTS_PER_EPOCH,
        bbr,
        &imm,
    );
    assert_eq!(tile.handle_attestation(&buf, subnet), Feedback::Accept);
    // Deferred: carries no weight yet, and a drain within the same slot
    // keeps it deferred.
    assert_eq!(voted_weight(&mut tile, bbr), 0);
    let n = tile.head_validator_count();
    tile.fork_choice.drain_pending_votes(n, tile.ticker.current_slot());
    assert_eq!(voted_weight(&mut tile, bbr), 0);
    tile.fork_choice.drain_pending_votes(n, tile.ticker.current_slot() + 1);
    assert_eq!(voted_weight(&mut tile, bbr), MAX_EFFECTIVE_BALANCE);
}

/// Spec [REJECT]: an attestation must arrive on the subnet its committee
/// maps to.
#[test]
fn single_att_wrong_subnet_rejected() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let (slot, ci, _, _) = find_committee_for_vi0(&tile);
    let subnet = expected_subnet(&tile, slot, ci);
    let imm = seed_immutable(&tile);
    let bbr = tile.head_block_root();
    let buf = test_signing::sign_single_attestation(
        0,
        0,
        ci as u64,
        slot,
        bbr,
        slot / SLOTS_PER_EPOCH,
        bbr,
        &imm,
    );
    assert!(matches!(tile.handle_attestation(&buf, (subnet + 1) % 64), Feedback::Reject {
        block_root: None,
        ..
    }));
    // The reject must not have marked the attester seen.
    assert_eq!(tile.handle_attestation(&buf, subnet), Feedback::Accept);
}

/// Spec [IGNORE]: at most one attestation per (attester, target epoch) —
/// byte-identical or not — and the ignored resend never reaches the pool.
#[test]
fn single_att_repeat_attester_epoch_ignored() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let (slot, ci, _, _) = find_committee_for_vi0(&tile);
    let subnet = expected_subnet(&tile, slot, ci);
    let imm = seed_immutable(&tile);
    let bbr = tile.head_block_root();
    let mut buf = test_signing::sign_single_attestation(
        0,
        0,
        ci as u64,
        slot,
        bbr,
        slot / SLOTS_PER_EPOCH,
        bbr,
        &imm,
    );
    assert_eq!(tile.handle_attestation(&buf, subnet), Feedback::Accept);
    let data_root = ssz_hash::hash_attestation_data(SingleAttestationView::data(&buf).as_bytes());
    let first = tile.attestation_pool.aggregate_ssz(slot, ci as u64, data_root).unwrap();

    assert_eq!(tile.handle_attestation(&buf, subnet), Feedback::AlreadySeen);
    assert_eq!(tile.attestation_pool.aggregate_ssz(slot, ci as u64, data_root).unwrap(), first);

    // Same attester+epoch, different source epoch (the one AttestationData
    // field the handler doesn't validate): first-seen keys on the pair,
    // not the content, so the variant must not open a new pool entry.
    buf[64..72].copy_from_slice(&1u64.to_le_bytes());
    test_signing::resign_single_attestation(0, &mut buf, &imm);
    assert_eq!(tile.handle_attestation(&buf, subnet), Feedback::AlreadySeen);
    let new_root = ssz_hash::hash_attestation_data(SingleAttestationView::data(&buf).as_bytes());
    assert_eq!(tile.attestation_pool.aggregate_ssz(slot, ci as u64, new_root), None);
}

/// A rejected attestation must not mark the attester seen, or a forged
/// message would censor the validator's honest vote for the epoch.
#[test]
fn single_att_failed_validation_does_not_mark_seen() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let (slot, ci, _, _) = find_committee_for_vi0(&tile);
    let subnet = expected_subnet(&tile, slot, ci);
    let imm = seed_immutable(&tile);
    let bbr = tile.head_block_root();
    // Signed with sk 1; validator 0's registry key is pubkey_pk(0).
    let bad = test_signing::sign_single_attestation(
        1,
        0,
        ci as u64,
        slot,
        bbr,
        slot / SLOTS_PER_EPOCH,
        bbr,
        &imm,
    );
    assert!(matches!(tile.handle_attestation(&bad, subnet), Feedback::Reject {
        block_root: None,
        ..
    }));

    let honest = test_signing::sign_single_attestation(
        0,
        0,
        ci as u64,
        slot,
        bbr,
        slot / SLOTS_PER_EPOCH,
        bbr,
        &imm,
    );
    assert_eq!(tile.handle_attestation(&honest, subnet), Feedback::Accept);
}

/// An accepted single attestation lands in the pool: participant bit at
/// the attester's committee position, bitlist sized to the real committee,
/// data bytes carried over verbatim.
#[test]
fn single_att_accept_inserts_into_pool() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let (slot, ci, pos, csize) = find_committee_for_vi0(&tile);
    let subnet = expected_subnet(&tile, slot, ci);
    let imm = seed_immutable(&tile);
    let bbr = tile.head_block_root();
    let buf = test_signing::sign_single_attestation(
        0,
        0,
        ci as u64,
        slot,
        bbr,
        slot / SLOTS_PER_EPOCH,
        bbr,
        &imm,
    );
    assert_eq!(tile.handle_attestation(&buf, subnet), Feedback::Accept);

    let data_root = ssz_hash::hash_attestation_data(SingleAttestationView::data(&buf).as_bytes());
    let out =
        tile.attestation_pool.aggregate_ssz(slot, ci as u64, data_root).expect("pooled aggregate");
    let bits = AttestationView::aggregation_bits(&out);
    assert!(bits[pos / 8] & (1 << (pos % 8)) != 0);
    assert_eq!(merkle::bitlist_len(bits), csize);
    assert_eq!(
        AttestationView::data(&out).as_bytes(),
        SingleAttestationView::data(&buf).as_bytes()
    );
}

/// Marking a validator equivocating zeroes its live vote and blocks future
/// votes (spec `equivocating_indices` exclusion).
#[test]
fn equivocator_excluded_from_votes() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 8, 0);
    let anchor = tile.head_block_root();
    let n = tile.head_validator_count();
    tile.fork_choice.record_votes(
        &VoteTarget {
            block_root: anchor,
            target_epoch: 0,
            attestation_slot: 0,
            payload_present: false,
        },
        &[3],
        n,
    );
    assert_eq!(voted_weight(&mut tile, anchor), MAX_EFFECTIVE_BALANCE);

    tile.fork_choice.mark_equivocating(3);
    assert_eq!(voted_weight(&mut tile, anchor), 0);

    // A later attestation from an equivocator is ignored.
    tile.fork_choice.record_votes(
        &VoteTarget {
            block_root: anchor,
            target_epoch: 5,
            attestation_slot: 5,
            payload_present: false,
        },
        &[3],
        n,
    );
    assert_eq!(voted_weight(&mut tile, anchor), 0);
}

/// The justified-balance snapshot is rebuilt only when the justified
/// checkpoint moves; the first build is a full pass, the next is a no-op.
fn vote_all_for(tile: &mut BeaconStateTile, block_root: B256) {
    let n = tile.head_validator_count();
    let validators = (0..n as u32).collect::<Vec<_>>();
    tile.fork_choice.record_votes(
        &VoteTarget { block_root, target_epoch: 0, attestation_slot: 0, payload_present: false },
        &validators,
        n,
    );
}

fn node_weight(tile: &BeaconStateTile, root: B256) -> u64 {
    tile.fork_choice.node(tile.fork_choice.find_node_idx(&root).unwrap()).weight
}

fn voted_weight(tile: &mut BeaconStateTile, root: B256) -> u64 {
    tile.recompute_head(|_| {});
    node_weight(tile, root)
}

/// Votes weigh the justified state's effective balances; the proposer boost
/// follows its total active balance.
#[test]
fn votes_weigh_justified_effective_balances() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 8, 0);
    let anchor = tile.head_block_root();
    vote_all_for(&mut tile, anchor);
    tile.recompute_head(|_| {});
    assert_eq!(node_weight(&tile, anchor), 8 * MAX_EFFECTIVE_BALANCE);

    tile.fork_choice.set_proposer_boost(anchor);
    let committee_weight = 8 * MAX_EFFECTIVE_BALANCE / SLOTS_PER_EPOCH;
    assert_eq!(
        tile.fork_choice.proposer_boost_score(),
        committee_weight * PROPOSER_SCORE_BOOST_PERCENT / 100
    );
}

/// Two justified moves between head recomputes weigh votes by the latest
/// snapshot, whether or not the first was precomputed.
#[test]
fn justified_moves_between_recomputes_weigh_latest_snapshot() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 8, 0);
    let anchor = tile.head_block_root();
    vote_all_for(&mut tile, anchor);
    tile.recompute_head(|_| {});

    let mut fork = tile.state.apply_block_view(tile.last_applied);
    fork.view.validators.set_effective_balance(2, MAX_EFFECTIVE_BALANCE / 2);
    let lowered = fork.commit();
    let mut fork = tile.state.apply_block_view(tile.last_applied);
    fork.view.validators.set_slashed(5, true);
    let slashed = fork.commit();

    let cp1 = Checkpoint { epoch: 1, root: [1; 32] };
    let cp2 = Checkpoint { epoch: 2, root: [2; 32] };
    tile.fork_choice.justified.precompute(cp1, tile.state.read_view(lowered).validators);
    tile.fork_choice.justified.install(cp1, tile.state.read_view(lowered).validators);
    tile.fork_choice.justified.install(cp2, tile.state.read_view(slashed).validators);
    tile.fork_choice.recompute_head();
    assert_eq!(node_weight(&tile, anchor), 7 * MAX_EFFECTIVE_BALANCE);
    assert_eq!(tile.fork_choice.justified.total_weight(), 7 * MAX_EFFECTIVE_BALANCE);
}

#[test]
fn agg_multi_committee_bits_rejected() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 0);
    let mut buf = empty_aggregate();
    buf[436] = 0b0000_0011; // two committee bits
    assert!(matches!(tile.handle_aggregate_and_proof(&buf, false), Feedback::Reject {
        block_root: None,
        ..
    }));
}

mod unknown_aggregates;

/// Spec `beacon_attestation_{subnet_id}` and `beacon_aggregate_and_proof`:
/// a vote for a block that failed validation is a REJECT, not an unknown root.
#[test]
fn vote_for_transition_failed_block_is_rejected() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let (slot, ci, _, _) = find_committee_for_vi0(&tile);
    let subnet = expected_subnet(&tile, slot, ci);
    let failed = [0xAA; 32];
    tile.pending_blocks.reject(failed, slot, RejectReason::FailedTransition, None);
    let single = test_signing::sign_single_attestation(
        0,
        0,
        ci as u64,
        slot,
        failed,
        slot / SLOTS_PER_EPOCH,
        tile.head_block_root(),
        &seed_immutable(&tile),
    );
    let aggregate = build_agg_for_vi0_voting(&tile, failed);

    assert!(matches!(tile.handle_attestation(&single, subnet), Feedback::Reject {
        block_root: None,
        ..
    }));
    assert!(matches!(tile.handle_aggregate_and_proof(&aggregate, false), Feedback::Reject {
        block_root: None,
        ..
    }));
}

/// The vote is held, not pooled or counted, until its block imports; then it
/// lands in both.
#[test]
fn unknown_root_vote_reaches_pool_and_fork_choice_once_its_block_imports() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let (slot, ci, _, _) = find_committee_for_vi0(&tile);
    tile.unknown_root_votes.on_slot(slot);
    let subnet = expected_subnet(&tile, slot, ci);
    let late = [0x42; 32];
    let vote = test_signing::sign_single_attestation(
        0,
        0,
        ci as u64,
        slot,
        late,
        slot / SLOTS_PER_EPOCH,
        tile.head_block_root(),
        &seed_immutable(&tile),
    );
    let data_root = ssz_hash::hash_attestation_data(SingleAttestationView::data(&vote).as_bytes());

    assert_eq!(
        tile.handle_attestation(&vote, subnet),
        Feedback::Request(SyncNeed::lookup_block(late, slot))
    );
    assert_eq!(tile.attestation_pool.aggregate_ssz(slot, ci as u64, data_root), None);

    tile.fork_choice.on_block(BlockImport { slot, ..anchor_child(late, tile.last_applied) });
    let (_spine, mut adapter) = spine_adapter(&tile);
    tile.promote_unknown_root_votes(&mut adapter.producers);

    assert!(tile.attestation_pool.aggregate_ssz(slot, ci as u64, data_root).is_some());
    assert_eq!(voted_weight(&mut tile, late), MAX_EFFECTIVE_BALANCE);
    assert_eq!(tile.unknown_root_votes.next_with_known_block(0, |_| true), None, "promoted once");
}

#[test]
fn agg_accept() {
    let (mut tile, mut gossip, _rpc) = make_tile_with_gossip(31, BeaconState::empty_test(0));
    seed_tile_with_keys(&mut tile, 128, 0);
    let buf = build_agg_for_vi0(&tile);
    let beacon_block_root = tile.head_block_root();
    assert_non_block_relay(&mut tile, &mut gossip, &buf, GossipTopic::BeaconAggregateAndProof);
    assert_eq!(voted_weight(&mut tile, beacon_block_root), MAX_EFFECTIVE_BALANCE);
}

#[test]
fn agg_accept_pools_the_aggregate() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let buf = build_agg_for_vi0(&tile);
    assert_eq!(tile.handle_aggregate_and_proof(&buf, false), Feedback::Accept);

    let (slot, ci, _, _) = find_committee_for_vi0(&tile);
    let data_root =
        ssz_hash::hash_attestation_data(SignedAggregateAndProofView::agg_data(&buf).as_bytes());
    let pooled = tile.attestation_pool.aggregate_ssz(slot, ci as u64, data_root).unwrap();
    assert_eq!(
        AttestationView::aggregation_bits(&pooled),
        SignedAggregateAndProofView::agg_aggregation_bits(&buf)
    );
    assert_eq!(
        AttestationView::signature(&pooled),
        SignedAggregateAndProofView::agg_signature(&buf)
    );
}

/// `handle_attestation` derives the attester domain from the state's
/// `genesis_validators_root` (through the tile's `ForkDataRoots`). Every
/// other signing test runs with gvr = 0 (`seed_immutable`), so this is the
/// only pin on that wiring: a wrong or stale gvr rejects the attestation.
#[test]
fn single_att_accept_with_nonzero_genesis_validators_root() {
    const GVR: B256 = [0x77; 32];
    let mut tile = make_tile_at_wall_slot(31);
    let (epoch_base, seeds) = build_seed_finalized(128, true);
    let mut bs = BeaconState::for_test(epoch_base, &seeds, 0);
    bs.immutable.genesis_validators_root = GVR;
    arm_tile_state(&mut tile, bs, &seeds, 0);

    let (slot, ci, _, _) = find_committee_for_vi0(&tile);
    let subnet = expected_subnet(&tile, slot, ci);
    let bbr = tile.head_block_root();

    // Signed against the wrong gvr (= the zero one every other test uses),
    // the attestation must not verify. Runs first: a Reject leaves the
    // attester unseen.
    let bad = test_signing::sign_single_attestation(
        0,
        0,
        ci as u64,
        slot,
        bbr,
        slot / SLOTS_PER_EPOCH,
        bbr,
        &Immutable::default(),
    );
    assert!(matches!(tile.handle_attestation(&bad, subnet), Feedback::Reject {
        block_root: None,
        ..
    }));

    let mut imm = Immutable::default();
    imm.genesis_validators_root = GVR;
    let good = test_signing::sign_single_attestation(
        0,
        0,
        ci as u64,
        slot,
        bbr,
        slot / SLOTS_PER_EPOCH,
        bbr,
        &imm,
    );
    assert_eq!(tile.handle_attestation(&good, subnet), Feedback::Accept);
}

/// The root memo is keyed on AttestationData alone, so the single and
/// aggregate paths deduplicate into one entry when they carry the same vote.
#[test]
fn att_root_memo_dedups_across_single_and_aggregate_paths() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let (slot, ci, _, _) = find_committee_for_vi0(&tile);
    let subnet = expected_subnet(&tile, slot, ci);
    let imm = seed_immutable(&tile);
    let bbr = tile.head_block_root();
    let single = test_signing::sign_single_attestation(
        0,
        0,
        ci as u64,
        slot,
        bbr,
        slot / SLOTS_PER_EPOCH,
        bbr,
        &imm,
    );
    assert_eq!(tile.handle_attestation(&single, subnet), Feedback::Accept);
    assert_eq!(tile.attestation_root_memo.len(), 1);

    let agg = build_agg_for_vi0(&tile);
    assert_eq!(tile.handle_aggregate_and_proof(&agg, false), Feedback::Accept);
    assert_eq!(tile.attestation_root_memo.len(), 1);
}

/// The slot tick prunes the memo through the same floor as the pool.
#[test]
fn att_root_memo_pruned_on_slot_tick() {
    let (mut tile, _gossip, _rpc, _spine, mut adapter) = tile_with_producers(30);
    seed_tile(&mut tile, 4, 30);
    let domain = [0xD0u8; 32];
    let mut expired = [0u8; ATTESTATION_DATA_SIZE];
    expired[..8].copy_from_slice(&30u64.to_le_bytes());
    let mut kept = [0u8; ATTESTATION_DATA_SIZE];
    kept[..8].copy_from_slice(&33u64.to_le_bytes());
    kept[16] = 1;
    tile.attestation_root_memo.roots(&expired, &domain);
    tile.attestation_root_memo.roots(&kept, &domain);
    assert_eq!(tile.attestation_root_memo.len(), 2);

    tile.slot_tick(34, &mut adapter.producers);
    assert_eq!(tile.attestation_root_memo.len(), 1);
}

#[test]
fn next_epoch_shuffling_is_posted_before_the_rolled_state_is_published() {
    let (mut tile, _gossip, _rpc, _spine, _adapter) = tile_with_producers(30);
    seed_tile(&mut tile, 4, 30);
    tile.sync_target = SyncUpdate::Following;
    let reader = tile.state.reader();
    let published_epoch = || reader.read(|view| view.slot.current_epoch()).unwrap();

    let mut posted = Vec::new();
    tile.on_slot_start(SLOTS_PER_EPOCH + 2, |event| {
        if let BeaconStateEvent::AttestersShuffling { id, .. } = event {
            posted.push((id.epoch, published_epoch()));
        }
    });

    assert!(posted.contains(&(2, 0)), "{posted:?}");
    assert_eq!(published_epoch(), 1);
}

#[test]
fn syncing_publishes_the_rolled_state_without_posting_shufflings() {
    let (mut tile, _gossip, _rpc, _spine, _adapter) = tile_with_producers(30);
    seed_tile(&mut tile, 4, 30);
    tile.sync_target = SyncUpdate::default();

    let mut posted = 0;
    tile.on_slot_start(SLOTS_PER_EPOCH + 2, |_| posted += 1);

    assert_eq!(posted, 0);
    assert_eq!(tile.state.reader().read(|view| view.slot.current_epoch()).unwrap(), 1);
}

#[test]
fn agg_respects_epoch_monotonicity() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);

    // Validator 0 already voted at epoch 1 for a block outside the tree.
    let bbr = tile.head_block_root();
    let n = tile.head_validator_count();
    tile.fork_choice.record_votes(
        &VoteTarget {
            block_root: [0x99u8; 32],
            target_epoch: 1,
            attestation_slot: 0,
            payload_present: false,
        },
        &[0],
        n,
    );

    let buf = build_agg_for_vi0(&tile);
    assert_eq!(SignedAggregateAndProofView::agg_target_epoch(&buf), 0);
    assert_eq!(tile.handle_aggregate_and_proof(&buf, false), Feedback::Accept);

    // Older-epoch aggregate must not overwrite the newer vote.
    assert_eq!(voted_weight(&mut tile, bbr), 0);
}

#[test]
fn agg_slot_too_old_ignored() {
    let mut tile = make_tile_at_wall_slot(100);
    seed_tile_with_keys(&mut tile, 128, 0);
    let buf = build_agg_for_vi0(&tile);
    // Older than the previous epoch: outside Deneb's attestation window.
    assert!(
        SignedAggregateAndProofView::agg_slot(&buf) / SLOTS_PER_EPOCH + 1 < 100 / SLOTS_PER_EPOCH
    );
    assert_eq!(tile.handle_aggregate_and_proof(&buf, false), Feedback::TooOld);
}

#[test]
fn agg_slot_too_future_ignored() {
    let mut tile = make_tile_at_wall_slot(0);
    seed_tile(&mut tile, 128, 0);
    let mut buf = empty_aggregate();
    buf[436] = 0b0000_0001;
    buf[212] = 5; // slot = 5 > wall (0)
    assert_eq!(tile.handle_aggregate_and_proof(&buf, false), Feedback::Future);
}

#[test]
fn agg_committee_index_oor_rejected() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let mut buf = build_agg_for_vi0(&tile);
    for i in 0..8 {
        buf[436 + i] = 0;
    }
    buf[436] = 0b0000_0010; // committee_index 1, OOR for committees_per_slot=1
    assert!(matches!(tile.handle_aggregate_and_proof(&buf, false), Feedback::Reject {
        block_root: None,
        ..
    }));
}

#[test]
fn agg_is_aggregator_false_rejected() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 1024, 0);
    let mut buf = build_agg_for_vi0(&tile);
    let (_, _, _, csize) = find_committee_for_vi0(&tile);
    assert_eq!(csize, 32, "committee_len drives the aggregator modulo");

    let sp_off = 112usize;
    let mut sig_arr: [u8; 96] = buf[sp_off..sp_off + 96].try_into().unwrap();
    let mut b: u16 = 0;
    loop {
        sig_arr[0] = b as u8;
        if !gossip::is_aggregator(csize, &sig_arr) {
            break;
        }
        b += 1;
        assert!(b < 256, "no parity-flipping byte found (impossible)");
    }
    buf[sp_off..sp_off + 96].copy_from_slice(&sig_arr);
    assert!(matches!(tile.handle_aggregate_and_proof(&buf, false), Feedback::Reject {
        block_root: None,
        ..
    }));
}

/// Spec [IGNORE]: at most one aggregate per (aggregator, target epoch) —
/// a byte-identical resend dies on the seen probe.
#[test]
fn agg_repeat_aggregator_epoch_ignored() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let buf = build_agg_for_vi0(&tile);
    assert_eq!(tile.handle_aggregate_and_proof(&buf, false), Feedback::Accept);
    assert_eq!(tile.handle_aggregate_and_proof(&buf, false), Feedback::AlreadySeen);
}

/// A rejected aggregate must not mark the aggregator seen, or a forged
/// message would censor the aggregator's real aggregate for the epoch.
#[test]
fn agg_failed_validation_does_not_mark_aggregator() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let buf = build_agg_for_vi0(&tile);
    let mut forged = buf.clone();
    forged[50] ^= 0xFF; // outer signature = buf[4..100)
    assert!(matches!(tile.handle_aggregate_and_proof(&forged, false), Feedback::Reject {
        block_root: None,
        ..
    }));
    assert_eq!(tile.handle_aggregate_and_proof(&buf, false), Feedback::Accept);
}

#[test]
fn agg_bits_length_mismatch_rejected() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let imm = seed_immutable(&tile);
    let root = tile.head_block_root();
    let (slot, ci, pos, committee_len) = find_committee_for_vi0(&tile);
    let epoch = slot / SLOTS_PER_EPOCH;
    let sign = |vi: u32, pos, bitlist_len| {
        let key = vi as usize % 3;
        test_signing::sign_aggregate_and_proof(
            key,
            vi as u64,
            slot,
            epoch,
            root,
            root,
            ci,
            pos,
            bitlist_len,
            &imm,
        )
    };

    let short_len = committee_len - 2;
    let sentinel_member = committee_of(&tile, slot, ci)[short_len];
    let short = sign(sentinel_member, short_len, short_len);
    let long = sign(0, pos, committee_len + 1);
    for wrong in [short, long] {
        assert!(matches!(tile.handle_aggregate_and_proof(&wrong, false), Feedback::Reject {
            block_root: None,
            ..
        }));
    }
    let exact = sign(0, pos, committee_len);
    assert_eq!(tile.handle_aggregate_and_proof(&exact, false), Feedback::Accept);
}

/// First committee (skipping the wall slot) holding two members whose
/// registry keys differ (vi % 3), so the aggregate is genuinely multi-key.
fn find_committee_with_two_signers(tile: &BeaconStateTile) -> (Slot, usize, u32, u32) {
    let view = tile.state.read_view(tile.canonical_state_id());
    let mut indices = Vec::new();
    let shuffling = stf::EpochShuffling::from_state(&view, 0, &mut indices);
    for s in 0..SLOTS_PER_EPOCH - 1 {
        for ci in 0..shuffling.committees_per_slot {
            let c = shuffling.committee(s, ci);
            for (i, &a) in c.iter().enumerate() {
                if let Some(&b) = c[i + 1..].iter().find(|&&b| b % 3 != a % 3) {
                    return (s, ci, a, b);
                }
            }
        }
    }
    panic!("two distinct-key members in some committee")
}

fn committee_of(tile: &BeaconStateTile, slot: Slot, ci: usize) -> Vec<u32> {
    let view = tile.state.read_view(tile.canonical_state_id());
    let mut indices = Vec::new();
    let shuffling = stf::EpochShuffling::from_state(&view, slot / SLOTS_PER_EPOCH, &mut indices);
    shuffling.committee(slot, ci).to_vec()
}

/// Wrap an inner aggregate with `vi` as aggregator (registry keys cycle
/// `vi % 3`).
fn wrap_by(imm: &Immutable, vi: u32, aggregate: &[u8]) -> Vec<u8> {
    test_signing::wrap_aggregate_and_proof(vi as usize % 3, vi as u64, aggregate, imm)
}

/// Sign `vi`'s single attestation for the anchor at `(slot, ci)`, feed it
/// through `handle_attestation`, and return the grown pooled aggregate.
fn pool_single_then_aggregate(
    tile: &mut BeaconStateTile,
    vi: u32,
    slot: Slot,
    ci: usize,
) -> Vec<u8> {
    let imm = seed_immutable(tile);
    let bbr = tile.head_block_root();
    let buf = test_signing::sign_single_attestation(
        vi as usize % 3,
        vi as u64,
        ci as u64,
        slot,
        bbr,
        slot / SLOTS_PER_EPOCH,
        bbr,
        &imm,
    );
    let data_root = ssz_hash::hash_attestation_data(SingleAttestationView::data(&buf).as_bytes());
    let subnet = expected_subnet(tile, slot, ci);
    assert_eq!(tile.handle_attestation(&buf, subnet), Feedback::Accept);
    tile.attestation_pool.aggregate_ssz(slot, ci as u64, data_root).expect("pooled aggregate")
}

#[test]
fn pool_aggregate_accepted_by_aggregate_and_proof_path() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let imm = seed_immutable(&tile);
    let (slot, ci, vi_a, vi_b) = find_committee_with_two_signers(&tile);

    pool_single_then_aggregate(&mut tile, vi_a, slot, ci);
    let aggregate = pool_single_then_aggregate(&mut tile, vi_b, slot, ci);

    // Committee of 4 < 16 ⇒ any member trivially passes is_aggregator.
    let wrapped = wrap_by(&imm, vi_a, &aggregate);
    // Accept requires verify_aggregate_and_proof_sigs: selection proof,
    // outer signature, and the pooled aggregate signature against the two
    // participants' aggregated registry pubkeys.
    assert_eq!(tile.handle_aggregate_and_proof(&wrapped, false), Feedback::Accept);
}

/// First-seen keys on (aggregator, target epoch), not message bytes: a
/// second, different-but-valid aggregate from the same aggregator is
/// still ignored.
#[test]
fn agg_repeat_keys_on_aggregator_not_bytes() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let imm = seed_immutable(&tile);
    let (slot, ci, vi_a, vi_b) = find_committee_with_two_signers(&tile);

    let agg_one = pool_single_then_aggregate(&mut tile, vi_a, slot, ci);
    assert_eq!(
        tile.handle_aggregate_and_proof(&wrap_by(&imm, vi_a, &agg_one), false),
        Feedback::Accept
    );

    // A second participant grows the pooled aggregate: different bytes,
    // fully valid, same (aggregator, target epoch).
    let agg_two = pool_single_then_aggregate(&mut tile, vi_b, slot, ci);
    assert_ne!(agg_two, agg_one);
    assert_eq!(
        tile.handle_aggregate_and_proof(&wrap_by(&imm, vi_a, &agg_two), false),
        Feedback::AlreadySeen
    );
}

/// Neither admission rule keys on the attestation data alone: aggregates
/// over the same data from two distinct aggregators both accept, provided
/// the second grows bit coverage (equal bits die on the superset rule).
#[test]
fn agg_distinct_aggregators_same_data_both_accept() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let imm = seed_immutable(&tile);
    let (slot, ci, vi_a, vi_b) = find_committee_with_two_signers(&tile);

    let agg_one = pool_single_then_aggregate(&mut tile, vi_a, slot, ci);
    assert_eq!(
        tile.handle_aggregate_and_proof(&wrap_by(&imm, vi_a, &agg_one), false),
        Feedback::Accept
    );

    let agg_two = pool_single_then_aggregate(&mut tile, vi_b, slot, ci);
    assert_eq!(
        tile.handle_aggregate_and_proof(&wrap_by(&imm, vi_b, &agg_two), false),
        Feedback::Accept
    );
}

/// Spec [IGNORE]: bits ⊆ an already-seen valid aggregate's — equal or
/// strictly smaller — die on the coverage probe regardless of who
/// aggregated them.
#[test]
fn agg_subset_from_other_aggregator_ignored() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let imm = seed_immutable(&tile);
    let (slot, ci, vi_a, vi_b) = find_committee_with_two_signers(&tile);

    let agg_one = pool_single_then_aggregate(&mut tile, vi_a, slot, ci);
    let agg_two = pool_single_then_aggregate(&mut tile, vi_b, slot, ci);
    assert_eq!(
        tile.handle_aggregate_and_proof(&wrap_by(&imm, vi_a, &agg_two), false),
        Feedback::Accept
    );

    // Both from an aggregator the epoch has not seen, so only the
    // coverage rule can be what ignores them.
    assert_eq!(
        tile.handle_aggregate_and_proof(&wrap_by(&imm, vi_b, &agg_two), false),
        Feedback::AlreadySeen
    );
    assert_eq!(
        tile.handle_aggregate_and_proof(&wrap_by(&imm, vi_b, &agg_one), false),
        Feedback::AlreadySeen
    );
}

/// The superset gate fires before signature verification: a covered
/// message with a corrupted outer signature probes Ignore instead of
/// reaching the Reject the signature would earn. Skipping that ~1 ms
/// batch verify is the point of the coverage rule.
#[test]
fn agg_superset_gate_precedes_signature_verify() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let imm = seed_immutable(&tile);
    let (slot, ci, vi_a, vi_b) = find_committee_with_two_signers(&tile);

    let agg_one = pool_single_then_aggregate(&mut tile, vi_a, slot, ci);
    let agg_two = pool_single_then_aggregate(&mut tile, vi_b, slot, ci);
    assert_eq!(
        tile.handle_aggregate_and_proof(&wrap_by(&imm, vi_a, &agg_two), false),
        Feedback::Accept
    );

    let mut forged = wrap_by(&imm, vi_b, &agg_one);
    forged[50] ^= 0xFF; // outer signature = buf[4..100)
    assert_eq!(tile.handle_aggregate_and_proof(&forged, false), Feedback::AlreadySeen);
}

/// Union-covered bits (inside the OR of seen patterns, ⊆ none singly)
/// must still verify and relay: union coverage sheds only the local vote
/// fold, never forwarding.
#[test]
fn agg_union_covered_still_relays() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let imm = seed_immutable(&tile);
    let bbr = tile.head_block_root();
    let (slot, ci, vi_a, vi_b) = find_committee_with_two_signers(&tile);
    let committee = committee_of(&tile, slot, ci);
    let vi_c = *committee.iter().find(|&&v| v != vi_a && v != vi_b).expect("committee of 4");
    let pos_b = committee.iter().position(|&v| v == vi_b).unwrap();

    // {a} from aggregator a, then {b} alone from aggregator b: disjoint
    // patterns whose union is {a, b}.
    let agg_a = pool_single_then_aggregate(&mut tile, vi_a, slot, ci);
    assert_eq!(
        tile.handle_aggregate_and_proof(&wrap_by(&imm, vi_a, &agg_a), false),
        Feedback::Accept
    );
    let agg_b_only = test_signing::sign_aggregate_and_proof(
        vi_b as usize % 3,
        vi_b as u64,
        slot,
        slot / SLOTS_PER_EPOCH,
        bbr,
        bbr,
        ci,
        pos_b,
        committee.len(),
        &imm,
    );
    assert_eq!(tile.handle_aggregate_and_proof(&agg_b_only, false), Feedback::Accept);

    // {a, b} from a third aggregator: within the union, inside neither.
    let agg_ab = pool_single_then_aggregate(&mut tile, vi_b, slot, ci);
    assert_eq!(
        tile.handle_aggregate_and_proof(&wrap_by(&imm, vi_c, &agg_ab), false),
        Feedback::Accept
    );
}

// ── finalization (deposit append lands on the delta, not the base) ──

/// A `PendingDeposit` for a brand-new validator (spec key 0), signed under
/// the genesis deposit domain (fork version + gvr both zero).
fn signed_new_validator_deposit() -> (BLSPubkey, PendingDeposit) {
    const DOMAIN_DEPOSIT: u32 = 0x03;
    let pk = test_signing::pubkey_bytes(0);
    let wc = Withdrawals([0xAAu8; 32]);
    let amount = 32_000_000_000u64;

    let msg_root =
        merkle::merkleize(&[merkle::hash_fixed_bytes(&pk), wc.0, merkle::uint64_chunk(amount)]);
    let domain = bls::compute_domain(DOMAIN_DEPOSIT, [0; 4], &[0u8; 32]);
    let signing_root = bls::compute_signing_root(&msg_root, &domain);
    let sig = test_signing::sign(0, &signing_root);

    (pk, PendingDeposit { pubkey: pk, withdrawal_credentials: wc, amount, signature: sig, slot: 0 })
}

/// Speculative validator appends from deposit processing must land on the
/// head fork's `validators` delta, not on the shared finalized base —
/// the base only advances at Casper finality.
#[test]
fn epoch_transition_keeps_base_until_finality() {
    let mut tile = make_tile();
    // Arm with epoch 1 already finalized in the base (finality lives in the
    // base, so this is equivalent to advancing it — and avoids mutating the
    // published base mid-test) so slot-0 deposits are eligible.
    let (_eb, seeds) = build_seed_finalized(1, false);
    let epoch_base = epoch_base_with(Checkpoint { epoch: 0, root: ANCHOR_ROOT }, Checkpoint {
        epoch: 1,
        root: ANCHOR_ROOT,
    });
    arm_tile(&mut tile, epoch_base, &seeds, 0);

    let (pk, deposit) = signed_new_validator_deposit();
    // Queue the deposit append-only: roll a fresh pending fork off the
    // head, push, and repoint the head bundle at the committed id.
    tile.last_applied.pending_idx = {
        let mut g = tile.state.write();
        let mut pw = g.pending.roll_from(tile.last_applied.pending_idx);
        pw.deposits.push(deposit);
        pw.commit()
    };

    tile.on_slot_start(SLOTS_PER_EPOCH, |_| {});

    // Base unchanged; the new validator lives on the head fork's delta.
    assert_eq!(
        tile.state.state().validators.finalized().validator_count(),
        1,
        "base must wait for finality"
    );
    let head_validators = tile.state.state().validators.view(tile.last_applied.validators_idx);
    assert_eq!(head_validators.count(), 2);
    assert_eq!(*head_validators.pubkey(1), pk);
}

const F_ROOT: B256 = [0x0F; 32];
const D_ROOT: B256 = [0x0D; 32];
const F2_ROOT: B256 = [0xF2; 32];

/// Three forks off the anchor, ready for `maybe_finalize` to promote F:
/// F (finality target, child of anchor), D (head, child of F), F2 (sibling of
/// F, pruned). Each bundle copies its parent's and re-points the rolled
/// tiers (slot + balances + block roots; the others shared).
struct ThreeForks {
    tile: BeaconStateTile,
    f2_id: StateId,
    d_id: StateId,
}

impl ThreeForks {
    fn roll(&mut self, parent: StateId, slot: Slot, root: B256) -> StateId {
        let mut g = self.tile.state.write();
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

    fn new() -> Self {
        let mut tile = make_tile();
        seed_tile(&mut tile, 4, 0);
        let anchor_id = tile.last_applied;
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
        forks.tile.last_applied = forks.d_id;
        forks.tile.fork_choice.set_finalized_checkpoint(f_cp);
        // Republish so the seqlock control matches the new head.
        forks.tile.state.publish_state_id(forks.d_id);
        forks
    }

    fn block_roots(&self, id: StateId, slots: &[Slot]) -> Vec<B256> {
        let roots = self.tile.state.state().block_roots.view(id.block_roots_idx);
        slots.iter().map(|&s| roots.at_slot(s)).collect()
    }

    /// A block staged on its data columns: STF committed to `id`, not in
    /// fork choice.
    fn stage(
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

/// `maybe_finalize` with `fin_idx > 0` must (a) promote the finalized
/// delta into the base, (b) prune non-descendant siblings from fork
/// choice, (c) leave the surviving descendant reading the same values it
/// read before the promote, and (d) hand the survivor its re-anchored
/// bundle. This is the only place the survivor re-base path is exercised —
/// single-fork tests take the no-promote branch (`fin_idx == 0`).
#[test]
fn multi_fork_finalize_promotes_and_rebases() {
    let mut forks = ThreeForks::new();
    let d_id = forks.d_id;

    // Sanity: pre-finalize state.
    assert_eq!(forks.tile.state.state().slot_states.finalized_view().slot_number(), 0);
    assert_eq!(forks.block_roots(d_id, &[1, 2]), [F_ROOT, D_ROOT]);
    assert!(forks.tile.fork_choice.find_node_idx(&F2_ROOT).is_some());

    forks.tile.maybe_finalize();
    let tile = &forks.tile;

    // (a) Base advanced to F's slot scalars.
    let base = tile.state.state().slot_states.finalized_view();
    assert_eq!(base.slot_number(), 1, "base slot promoted to F's slot");

    // (b) F2 pruned from fork choice; F is now node 0 (anchor); D survives.
    assert!(tile.fork_choice.find_node_idx(&F2_ROOT).is_none(), "F2 dropped");
    assert_eq!(tile.fork_choice.find_node_idx(&F_ROOT), Some(0), "F is the new anchor");
    let d_node = tile.fork_choice.find_node_idx(&D_ROOT).expect("D survives");

    // (c) D still reads both roots: F's through the pages the promote moved
    //     into the base, D's through its own. Finalize re-anchored D into a
    //     fresh slot fork, so re-read its bundle from the fork-choice node.
    let d_rebased = tile.fork_choice.node(d_node).state_id;
    assert_eq!(forks.block_roots(d_rebased, &[1, 2]), [F_ROOT, D_ROOT], "D's roots survive");

    // (d) D was the head, so `last_applied` got the same re-anchored
    //     bundle (not the stale pre-finalize one).
    assert_eq!(tile.last_applied, d_rebased, "head bundle refreshed");
    assert_ne!(tile.last_applied, d_id, "stale head bundle replaced");
}

/// Distinct slot-zero markers identify which state bundle supplies the roots
/// after finalization remaps the surviving head.
#[test]
fn status_reads_the_surviving_head_after_finalization_remaps_its_node() {
    let mut forks = ThreeForks::new();
    // Justification follows finality here, as `lift_checkpoints` would have it.
    forks.tile.fork_choice.justified_checkpoint = Checkpoint { epoch: 0, root: F_ROOT };
    let (_, _gp, _rp, mut spine, mut adapter) = tile_with_producers(2);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: BeaconStateEvent, _| {});
    forks.tile.ticker.set_since_genesis_ms(2 * 12_000);
    forks.tile.loop_body(&mut adapter);
    assert_eq!(Published::drain(&mut sink).last_head().root, D_ROOT);
    let old_idx = forks.tile.fork_choice.find_node_idx(&D_ROOT).unwrap();

    forks.tile.maybe_finalize();
    let new_idx = forks.tile.fork_choice.find_node_idx(&D_ROOT).unwrap();
    assert_ne!(old_idx, new_idx, "pruning moved the surviving head's index");
    forks.tile.ticker.set_since_genesis_ms(3 * 12_000);
    forks.tile.loop_body(&mut adapter);

    assert_eq!(
        Published::drain(&mut sink).last_head(),
        StatusHead {
            root: D_ROOT,
            slot: 2,
            optimistic: true,
            roots: Some(HeadRoots {
                state_root: state_root_of(D_ROOT),
                previous_duty_dependent_root: D_ROOT,
                current_duty_dependent_root: D_ROOT,
            }),
            payload: PayloadResolution::Full,
        },
        "epoch 0 decides at slot 0, where each bundle carries its own root"
    );
}

/// A block staged on its data columns holds a committed state off a live
/// parent: finalization re-anchors it like a node when its parent survives
/// and drops it when its parent is pruned.
#[test]
fn staged_blocks_follow_finalization() {
    const S_ROOT: B256 = [0x05; 32];
    const S2_ROOT: B256 = [0x52; 32];
    let mut forks = ThreeForks::new();
    let mut producer = TCache::producer(TCacheId::ControlProcessing, 1 << 12);
    let s_id = forks.stage(&mut producer, S_ROOT, D_ROOT, forks.d_id, 3);
    forks.stage(&mut producer, S2_ROOT, F2_ROOT, forks.f2_id, 2);

    forks.tile.maybe_finalize();

    let held = &mut forks.tile.pending_blocks;
    assert!(!held.is_staged(&S2_ROOT), "S2 dropped with F2");
    assert!(held.is_staged(&S_ROOT), "S survives");
    let s_rebased = *held.state_ids_mut().next().expect("S is the only staged block");
    assert_ne!(s_rebased, s_id, "stale staged bundle replaced");
    assert_eq!(
        forks.block_roots(s_rebased, &[1, 2, 3]),
        [F_ROOT, D_ROOT, S_ROOT],
        "S's roots survive"
    );
}

/// The EL's verdict on a staged block arrives while the block waits for its
/// columns, before it is in fork choice. An INVALID must still drop it, or it
/// imports optimistic once its columns land and can become head.
#[test]
fn el_invalid_drops_staged_block() {
    const S_ROOT: B256 = [0x05; 32];
    let mut forks = ThreeForks::new();
    let (mut spine, mut adapter) = spine_adapter(&forks.tile);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: BeaconStateEvent, _| {});
    let mut producer = TCache::producer(TCacheId::ControlProcessing, 1 << 12);
    forks.stage(&mut producer, S_ROOT, D_ROOT, forks.d_id, 3);

    let verdict = EngineResp::NewPayload(EngineNewPayloadResp {
        block_root: S_ROOT,
        status: PayloadValidationStatus::Invalid,
        latest_valid_hash: None,
    });
    forks.tile.handle_engine_response(verdict, &mut adapter.producers);

    assert!(!forks.tile.pending_blocks.is_staged(&S_ROOT), "no longer waiting");
    let mut rejected = Vec::new();
    sink.consume(|event: BeaconStateEvent, _| {
        if let BeaconStateEvent::BlockRejected { block_root, .. } = event {
            rejected.push(block_root);
        }
    });
    assert_eq!(rejected, [S_ROOT], "the peer that served it is told");
}

/// The latest valid hash also judges the imported payloads the staged block
/// builds on. A hash that names none of them judges only the staged block.
#[test]
fn el_invalid_staged_block_judges_its_imported_ancestors() {
    use ExecutionStatus::{Invalid, Optimistic, Valid};

    const S_ROOT: B256 = [0x05; 32];
    for (latest_valid_hash, f_status, d_status, head) in [
        (Some(payload_hash_of(F_ROOT)), Valid, Invalid, F_ROOT),
        (Some(payload_hash_of(D_ROOT)), Valid, Valid, D_ROOT),
        (Some(payload_hash_of(F2_ROOT)), Optimistic, Optimistic, D_ROOT),
        (None, Optimistic, Optimistic, D_ROOT),
    ] {
        let mut forks = ThreeForks::new();
        forks.tile.fork_choice.justified_checkpoint = Checkpoint { epoch: 0, root: F_ROOT };
        let (_spine, mut adapter) = spine_adapter(&forks.tile);
        let mut producer = TCache::producer(TCacheId::ControlProcessing, 1 << 12);
        forks.stage(&mut producer, S_ROOT, D_ROOT, forks.d_id, 3);
        assert_eq!(forks.tile.fork_choice.find_head(), D_ROOT);

        let verdict = EngineResp::NewPayload(EngineNewPayloadResp {
            block_root: S_ROOT,
            status: PayloadValidationStatus::Invalid,
            latest_valid_hash,
        });
        forks.tile.handle_engine_response(verdict, &mut adapter.producers);

        let fork_choice = &forks.tile.fork_choice;
        let status = |root| {
            fork_choice.node(fork_choice.find_node_idx(&root).expect("imported")).execution_status
        };
        assert_eq!(status(F_ROOT), f_status, "F, {latest_valid_hash:?}");
        assert_eq!(status(D_ROOT), d_status, "D, {latest_valid_hash:?}");
        assert_eq!(status(F2_ROOT), Optimistic, "F2, {latest_valid_hash:?}");
        assert_eq!(fork_choice.find_head(), head, "{latest_valid_hash:?}");
        assert_eq!(forks.tile.head_block_root(), head, "{latest_valid_hash:?}");
    }
}

/// `newPayload` leaves before the transition runs, so an INVALID can follow a
/// failed transition. Its latest valid hash judges the imported ancestors only
/// when the payload builds on the parent's: a proposer could otherwise fork the
/// payload chain below a good payload to condemn it.
#[test]
fn el_invalid_after_a_failed_transition_judges_the_payload_chain_it_extends() {
    use ExecutionStatus::{Invalid, Optimistic, Valid};

    const TIMESTAMP: usize = 32 + 20 + 32 + 32 + 256 + 32 + 8 + 8 + 8;
    for (payload_parent, f_status, d_status, head) in
        [(D_ROOT, Valid, Invalid, F_ROOT), (F_ROOT, Optimistic, Optimistic, D_ROOT)]
    {
        let mut forks = ThreeForks::new();
        forks.tile.fork_choice.justified_checkpoint = Checkpoint { epoch: 0, root: F_ROOT };
        forks.tile.ticker.set_since_genesis_ms(3 * 12_000);
        let (_spine, mut adapter) = spine_adapter(&forks.tile);

        let mut block = empty_block_at(3, 0, D_ROOT);
        let payload = BODY + BEACON_BLOCK_BODY_FIXED;
        block[payload..payload + 32].copy_from_slice(&payload_hash_of(payload_parent));
        block[payload + TIMESTAMP..payload + TIMESTAMP + 8]
            .copy_from_slice(&(3 * 12u64).to_le_bytes());
        let mut producer = TCache::producer(TCacheId::ControlProcessing, 1 << 12);
        let (data, read) = publish_block_bytes(&mut producer, &block);
        let pinned = forks.tile.reader.acquire_in::<routes::PersistCaches>(read);
        let feedback = forks.tile.apply_block(
            &data,
            &pinned,
            BlockSource::Gossip,
            true,
            &mut adapter.producers,
            |_, _| {},
        );
        let Feedback::Reject { block_root: Some(block_root), .. } = feedback else {
            panic!("the transition fails: {feedback:?}");
        };
        assert!(forks.tile.pending_blocks.failed_transition(&block_root));

        let verdict = EngineResp::NewPayload(EngineNewPayloadResp {
            block_root,
            status: PayloadValidationStatus::Invalid,
            latest_valid_hash: Some(payload_hash_of(F_ROOT)),
        });
        forks.tile.handle_engine_response(verdict, &mut adapter.producers);

        let fork_choice = &forks.tile.fork_choice;
        let status = |root| {
            fork_choice.node(fork_choice.find_node_idx(&root).expect("imported")).execution_status
        };
        assert_eq!(status(F_ROOT), f_status);
        assert_eq!(status(D_ROOT), d_status);
        assert_eq!(fork_choice.find_head(), head);
    }
}

/// Spec optimistic sync: a block whose parent's payload is INVALIDATED must not
/// be imported. The parent can turn invalid while the block waits.
#[test]
fn staged_block_is_rejected_on_release_when_its_parent_turned_invalid() {
    const S_ROOT: B256 = [0x05; 32];
    let mut forks = ThreeForks::new();
    let (mut spine, mut adapter) = spine_adapter(&forks.tile);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: BeaconStateEvent, _| {});
    let mut producer = TCache::producer(TCacheId::ControlProcessing, 1 << 12);
    forks.stage(&mut producer, S_ROOT, D_ROOT, forks.d_id, 3);

    forks.tile.fork_choice.on_payload_invalid(&D_ROOT, None);
    forks.tile.handle_data_columns_available(S_ROOT, 3, &mut adapter.producers);

    assert!(forks.tile.fork_choice.find_node_idx(&S_ROOT).is_none(), "not imported");
    assert_eq!(
        forks.tile.pending_blocks.rejected_reason(&S_ROOT),
        Some(RejectReason::InvalidPayload)
    );
    let (mut rejected, mut persisted) = (Vec::new(), 0);
    sink.consume(|event: BeaconStateEvent, _| match event {
        BeaconStateEvent::BlockRejected { block_root, .. } => rejected.push(block_root),
        BeaconStateEvent::PersistBlock { .. } => persisted += 1,
        _ => {}
    });
    assert_eq!((rejected, persisted), (vec![S_ROOT], 0));
}

#[test]
fn el_valid_is_kept_on_a_staged_block() {
    const S_ROOT: B256 = [0x05; 32];
    let mut forks = ThreeForks::new();
    let (_spine, mut adapter) = spine_adapter(&forks.tile);
    let mut producer = TCache::producer(TCacheId::ControlProcessing, 1 << 12);
    forks.stage(&mut producer, S_ROOT, D_ROOT, forks.d_id, 3);

    let verdict = EngineResp::NewPayload(EngineNewPayloadResp {
        block_root: S_ROOT,
        status: PayloadValidationStatus::Valid,
        latest_valid_hash: None,
    });
    forks.tile.handle_engine_response(verdict, &mut adapter.producers);
    assert!(forks.tile.pending_blocks.is_staged(&S_ROOT), "Valid does not drop the hold");
    let staged = forks.tile.pending_blocks.mark_available(S_ROOT, 3).expect("released");
    assert!(staged.el_valid);
}

/// Once dropped, an EL-invalid staged block is nowhere: not in fork choice,
/// not staged. Without a memory of the rejection its next child would chase
/// it by root, the re-fetched copy would stage and fail the EL again, and
/// every round would restart range sync.
#[test]
fn el_invalid_staged_block_is_remembered_as_rejected() {
    const S_ROOT: B256 = [0x05; 32];
    let mut forks = ThreeForks::new();
    let (_spine, mut adapter) = spine_adapter(&forks.tile);
    let mut producer = TCache::producer(TCacheId::ControlProcessing, 1 << 12);
    forks.stage(&mut producer, S_ROOT, D_ROOT, forks.d_id, 3);

    let verdict = EngineResp::NewPayload(EngineNewPayloadResp {
        block_root: S_ROOT,
        status: PayloadValidationStatus::Invalid,
        latest_valid_hash: None,
    });
    forks.tile.handle_engine_response(verdict, &mut adapter.producers);

    forks.tile.ticker.set_since_genesis_ms(4 * 12_000);
    let child = empty_block_at(4, 0, S_ROOT);
    let Err(err) = forks.tile.parse_and_verify_block(&child, false) else {
        panic!("a child of the rejected block is not parked");
    };
    assert!(matches!(err, PrecheckError::ParentRejected {
        parent_root: S_ROOT,
        reason: RejectReason::InvalidPayload,
        ..
    }));
    assert_eq!(err.feedback(), Feedback::Ignore, "spec: parent valid, its payload invalid");
}

/// Spec `beacon_block` gossip: a parent that failed its state transition never
/// reached the EL, so its child is a REJECT; only an EL-invalid payload on a
/// consensus-valid parent is an IGNORE.
#[test]
fn child_of_transition_failed_block_is_rejected() {
    const X_ROOT: B256 = [0x06; 32];
    let mut forks = ThreeForks::new();
    forks.tile.pending_blocks.reject(X_ROOT, 3, RejectReason::FailedTransition, None);

    forks.tile.ticker.set_since_genesis_ms(4 * 12_000);
    let child = empty_block_at(4, 0, X_ROOT);
    let Err(err) = forks.tile.parse_and_verify_block(&child, false) else {
        panic!("a child of the rejected block is not parked");
    };
    assert!(matches!(err, PrecheckError::ParentRejected {
        parent_root: X_ROOT,
        reason: RejectReason::FailedTransition,
        ..
    }));
    assert!(matches!(
        err.feedback(),
        Feedback::Reject { block_root: Some(r), .. } if r == block_root_fulu(&child)
    ));
}

/// At or below a finalized target nothing waits for its columns, and range
/// sync re-delivers the staged slots; a copy left staged would answer that
/// delivery with `AwaitingData` and the slot would never be covered. Above
/// the target the columns are still fetched, so the DA gate stays.
#[test]
fn a_finalized_target_drops_staged_blocks_at_or_below_it() {
    const S_ROOT: B256 = [0x05; 32];
    const T_ROOT: B256 = [0x06; 32];
    let mut forks = ThreeForks::new();
    let (_spine, mut adapter) = spine_adapter(&forks.tile);
    let mut producer = TCache::producer(TCacheId::ControlProcessing, 1 << 12);
    forks.stage(&mut producer, S_ROOT, D_ROOT, forks.d_id, 3);
    forks.stage(&mut producer, T_ROOT, D_ROOT, forks.d_id, 2 * SLOTS_PER_EPOCH + 1);

    let head = SyncUpdate::SyncingHead { head_root: [9; 32], head_slot: 40 };
    forks.tile.on_sync_update(head, &mut adapter.producers);
    assert!(forks.tile.pending_blocks.is_staged(&S_ROOT), "a head target keeps the DA gate");

    let finalized = SyncUpdate::SyncingFinalized { target_epoch: 2, target_root: [8; 32] };
    forks.tile.on_sync_update(finalized, &mut adapter.producers);
    assert!(!forks.tile.pending_blocks.is_staged(&S_ROOT), "a finalized target lifts it");
    assert!(forks.tile.pending_blocks.is_staged(&T_ROOT), "but not above the target");
}

/// The columns tile and range sync still fetch columns above a finalized
/// target, so a blob block there must wait for them.
#[test]
fn a_finalized_target_keeps_the_da_gate_above_it() {
    let mut forks = ThreeForks::new();
    let (_spine, mut adapter) = spine_adapter(&forks.tile);
    let finalized = SyncUpdate::SyncingFinalized { target_epoch: 2, target_root: [8; 32] };
    forks.tile.on_sync_update(finalized, &mut adapter.producers);

    let floor = 2 * SLOTS_PER_EPOCH;
    assert!(!forks.tile.columns_pending(&[0x05; 32], floor), "the target slot is settled");
    assert!(forks.tile.columns_pending(&[0x05; 32], floor + 1));
}

/// A child parked on a staged block leaves with it when finalization prunes
/// the staged block's fork: nothing would ever import that parent.
#[test]
fn pruned_staged_block_takes_its_children() {
    const S2_ROOT: B256 = [0x52; 32];
    let mut forks = ThreeForks::new();
    let (_spine, mut adapter) = spine_adapter(&forks.tile);
    let mut producer = TCache::producer(TCacheId::ControlProcessing, 1 << 12);
    forks.stage(&mut producer, S2_ROOT, F2_ROOT, forks.f2_id, 2);
    let child = gossip_pending(&mut forks.tile, &mut producer, 3);
    let parked = forks.tile.buffer_orphan(
        S2_ROOT,
        [0x53; 32],
        child,
        unscheduled(3, 0),
        &mut adapter.producers,
    );
    assert!(parked, "child parked on S2");

    forks.tile.maybe_finalize();

    assert!(!forks.tile.pending_blocks.is_staged(&S2_ROOT), "S2 dropped with F2");
    assert_eq!(
        forks.tile.pending_blocks.len_of(BlockBlocker::ParentImported(S2_ROOT)),
        0,
        "its child goes with it"
    );
}

/// Availability is announced once, so it must outlive a release the caller
/// could not import: the re-fetched copy still finds its columns available.
#[test]
fn availability_outlives_a_failed_release() {
    const S_ROOT: B256 = [0x05; 32];
    let mut forks = ThreeForks::new();
    let mut producer = TCache::producer(TCacheId::ControlProcessing, 1 << 12);
    forks.stage(&mut producer, S_ROOT, D_ROOT, forks.d_id, 3);

    let held = &mut forks.tile.pending_blocks;
    assert!(held.mark_available(S_ROOT, 3).is_some(), "the held block is released");
    assert!(held.is_available(&S_ROOT), "availability is kept until finalization");
}

/// Write a sentinel into every tier on a fork, finalize it, and require the
/// encoded→decomposed state to carry each sentinel and match the live head's
/// field roots — the check a restart's `seed_anchor` performs. A tier missing
/// its `finalize` wiring stays live-correct (reads go through fork ids) but
/// persists its boot-time base: the slashings checkpoint-corruption bug.
#[test]
fn finalize_promotes_every_tier_into_checkpoint_encode() {
    fn set1<C: TreeSpec>(
        g: &mut TreeGroup<C>,
        parent: Id<TreeGroup<C>>,
        ix: u32,
        v: C::Val,
    ) -> Id<TreeGroup<C>> {
        let mut w = g.roll_from(parent);
        w.set(ix, v);
        w.commit()
    }

    let mut tile = make_tile();
    // Real keys: decompose re-derives decompressed pubkeys from the encoded
    // registry, so they must be valid points.
    seed_tile_with_keys(&mut tile, 4, 0);
    let anchor_id = tile.last_applied;

    const F_ROOT: B256 = [0x0F; 32];
    let f_cp = Checkpoint { epoch: 0, root: F_ROOT };

    let f_id = {
        let mut g = tile.state.write();
        let bs = &mut *g;

        let mut w = bs.slot_states.roll_from(anchor_id.slot_idx);
        w.state_mut().slot = 1;
        w.state_mut().latest_block_root = F_ROOT;
        w.state_mut().eth1_deposit_index = 77;
        let slot_idx = w.commit();

        let mut w = bs.eth1.roll_from(anchor_id.eth1_idx);
        w.push(Eth1Data { deposit_root: [0xE1; 32], deposit_count: 17, block_hash: [0xE2; 32] });
        let eth1_idx = w.commit();

        let mut w = bs.pending.roll_from(anchor_id.pending_idx);
        w.deposits.push(PendingDeposit {
            pubkey: placeholder_pubkey(0),
            withdrawal_credentials: Withdrawals::default(),
            amount: 888,
            signature: [0u8; 96],
            slot: 0,
        });
        let pending_idx = w.commit();

        let mut w = bs.validators.roll_from(anchor_id.validators_idx);
        w.set_effective_balance(0, 31_000_000_000);
        let validators_idx = w.commit();

        let mut w = bs.epoch.roll_inheriting(anchor_id.epoch_idx);
        w.state_mut().deposit_balance_to_consume = 55;
        let epoch_idx = Some(w.commit());

        let mut w = bs.longtail.roll_inheriting(anchor_id.longtail_idx);
        w.push_historical_summary(HistoricalSummary {
            block_summary_root: [0xB5; 32],
            state_summary_root: [0x55; 32],
        });
        let longtail_idx = Some(w.commit());

        // Deliberately no `..anchor_id` shorthand: every field is written out,
        // so adding a field to `StateId` is a compile error here. Whoever adds
        // one must then write a sentinel for it in this test and call its
        // `finalize` in `BeaconState::finalize`. Builders get no sentinel: the
        // field is Gloas-only and a Fulu encode never reads it.
        let a = &anchor_id;
        StateId {
            slot_idx,
            eth1_idx,
            pending_idx,
            validators_idx,
            epoch_idx,
            longtail_idx,
            balances_idx: set1(&mut bs.balances, a.balances_idx, 0, 111),
            previous_participation_idx: set1(
                &mut bs.previous_participation,
                a.previous_participation_idx,
                0,
                5,
            ),
            current_participation_idx: set1(
                &mut bs.current_participation,
                a.current_participation_idx,
                0,
                6,
            ),
            inactivity_idx: set1(&mut bs.inactivity, a.inactivity_idx, 0, 42),
            slashings_idx: set1(&mut bs.slashings, a.slashings_idx, 3, 999),
            block_roots_idx: set1(&mut bs.block_roots, a.block_roots_idx, 1, [0xB1; 32]),
            state_roots_idx: set1(&mut bs.state_roots, a.state_roots_idx, 1, [0x51; 32]),
            randao_mixes_idx: set1(&mut bs.randao_mixes, a.randao_mixes_idx, 0, [0xAA; 32]),
            builders_idx: a.builders_idx,
            validator_pq_registrations_idx: a.validator_pq_registrations_idx,
            builder_pq_registrations_idx: a.builder_pq_registrations_idx,
        }
    };

    tile.fork_choice.on_block(BlockImport {
        slot: 1,
        block_root: F_ROOT,
        state_root: state_root_of(F_ROOT),
        parent_root: ANCHOR_ROOT,
        execution_block_hash: [0u8; 32],
        justified: f_cp,
        unrealized_justified: f_cp,
        unrealized_finalized: f_cp,
        state_id: f_id,
        bid_block_hash: [0u8; 32],
        parent_payload_status: PayloadStatus::Full,
        payload_verified: true,
        is_gloas: false,
        timely: true,
        ptc_timely: true,
        proposer_index: 0,
    });
    tile.last_applied = f_id;
    tile.fork_choice.set_finalized_checkpoint(f_cp);
    tile.state.publish_state_id(f_id);

    tile.maybe_finalize();
    assert_eq!(
        tile.state.state().slot_states.finalized_view().slot_number(),
        1,
        "finalize did not promote"
    );

    let mut ssz = Vec::new();
    tile.state.state().encode_ssz(&mut ssz).expect("encode");
    let reloaded =
        BeaconState::decompose(&ssz, &SpecConfig::mainnet(), None).expect("decompose own encode");
    let mut owner = BeaconStateOwner::new(reloaded);
    let reload_anchor = owner.roll_fresh();
    let rv = owner.read_view(reload_anchor);

    assert_eq!(rv.slot.state().slot, 1, "slot scalars");
    assert_eq!(rv.slot.state().eth1_deposit_index, 77, "slot scalars");
    assert_eq!(rv.balances.get(0), 111, "balances");
    assert_eq!(rv.previous_participation.get(0), 5, "previous_participation");
    assert_eq!(rv.current_participation.get(0), 6, "current_participation");
    assert_eq!(rv.inactivity.get(0), 42, "inactivity");
    assert_eq!(rv.slashings.get(3), 999, "slashings");
    assert_eq!(rv.block_roots.at_slot(1), [0xB1; 32], "block_roots");
    assert_eq!(rv.state_roots.get(1), [0x51; 32], "state_roots");
    assert_eq!(rv.randao_mixes.get(0), [0xAA; 32], "randao_mixes");
    assert_eq!(rv.eth1.len(), 1, "eth1 votes");
    assert_eq!(rv.eth1.iter().next().unwrap().deposit_count, 17, "eth1 votes");
    assert_eq!(rv.pending.deposits.len(), 1, "pending deposits");
    assert_eq!(rv.pending.deposits.get(0).amount, 888, "pending deposits");
    assert_eq!(rv.validators.effective_balance(0), 31_000_000_000, "validators");
    assert_eq!(rv.epoch.state().deposit_balance_to_consume, 55, "epoch scalars");
    assert_eq!(rv.longtail.historical_summaries_len(), 1, "historical summaries");
    assert_eq!(
        rv.longtail.historical_summary(0).unwrap().block_summary_root,
        [0xB5; 32],
        "historical summaries"
    );

    // Reload must match the live head field-by-field, so a divergence names
    // the guilty field instead of "root mismatch".
    const FIELD_NAMES: [&str; 38] = [
        "genesis_time",
        "genesis_validators_root",
        "slot",
        "fork",
        "latest_block_header",
        "block_roots",
        "state_roots",
        "historical_roots",
        "eth1_data",
        "eth1_data_votes",
        "eth1_deposit_index",
        "validators",
        "balances",
        "randao_mixes",
        "slashings",
        "previous_epoch_participation",
        "current_epoch_participation",
        "justification_bits",
        "previous_justified_checkpoint",
        "current_justified_checkpoint",
        "finalized_checkpoint",
        "inactivity_scores",
        "current_sync_committee",
        "next_sync_committee",
        "latest_execution_payload_header",
        "next_withdrawal_index",
        "next_withdrawal_validator_index",
        "historical_summaries",
        "deposit_requests_start_index",
        "deposit_balance_to_consume",
        "exit_balance_to_consume",
        "earliest_exit_epoch",
        "consolidation_balance_to_consume",
        "earliest_consolidation_epoch",
        "pending_deposits",
        "pending_partial_withdrawals",
        "pending_consolidations",
        "proposer_lookahead",
    ];
    let live = tile.state.read_view(tile.last_applied);
    let field_roots = |v: &StateView| {
        let eph = ssz_hash::hash_execution_payload_header(
            &v.slot.state().latest_execution_payload_header,
        );
        ssz_hash::hash_common_fields(v, eph)
    };
    for ((name, reload_root), live_root) in
        FIELD_NAMES.iter().zip(field_roots(&rv)).zip(field_roots(&live))
    {
        assert_eq!(
            reload_root, live_root,
            "persisted checkpoint diverges from the live state at `{name}`"
        );
    }
}

struct GossipPublications {
    events: Vec<BeaconStateEvent>,
    relayed: Vec<(GossipTopic, Vec<u8>)>,
    originated: Vec<(GossipTopic, Vec<u8>)>,
    invalid_msgs: usize,
}

impl GossipPublications {
    fn drain(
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

    fn relayed_votes(&self) -> usize {
        let is_vote = |topic| {
            matches!(
                topic,
                GossipTopic::BeaconAttestation(_) | GossipTopic::BeaconAggregateAndProof
            )
        };
        self.relayed.iter().filter(|(topic, _)| is_vote(*topic)).count()
    }

    fn verdicts(&self) -> Vec<LocalGossipResult> {
        self.events
            .iter()
            .filter_map(|event| match *event {
                BeaconStateEvent::LocalGossipVerdict { result, .. } => Some(result),
                _ => None,
            })
            .collect()
    }
}

fn slash_head(tile: &mut BeaconStateTile, validator: u32) {
    let head = tile.canonical_state_id();
    let validators = {
        let mut state = tile.state.write();
        let mut registry = state.validators.roll_from(head.validators_idx);
        registry.set_slashed(validator, true);
        registry.commit()
    };
    for id in tile.fork_choice.live_state_ids_mut() {
        if *id == head {
            id.validators_idx = validators;
        }
    }
    if tile.last_applied == head {
        tile.last_applied.validators_idx = validators;
    }
}

#[cfg(feature = "ef_tests")]
mod block_relay;
mod slashable_votes;

fn non_block_relays(adapter: &mut SpineAdapter<SilverSpine>) -> Vec<GossipTopic> {
    let mut topics = Vec::new();
    adapter.consume(|event: PeerEvent, _| {
        if let PeerEvent::SendGossip { topic, .. } = event {
            topics.push(topic);
        }
    });
    topics
}

fn assert_non_block_relay(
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

fn relayed(adapter: &mut SpineAdapter<SilverSpine>) -> Vec<(GossipTopic, u64)> {
    let mut relays = Vec::new();
    adapter.consume(|event: PeerEvent, _| {
        if let PeerEvent::SendGossip { topic, ssz, .. } = event {
            relays.push((topic, ssz.seq()));
        }
    });
    relays
}

/// Two aggregators, `vi_a` and `vi_b`, and `vi_a`'s aggregate alone and grown
/// by `vi_b`'s single.
struct AggBatchRig {
    tile: BeaconStateTile,
    gossip: GossipProducer,
    imm: Immutable,
    epoch: Epoch,
    vi_a: u32,
    vi_b: u32,
    agg_one: Vec<u8>,
    agg_two: Vec<u8>,
}

impl AggBatchRig {
    fn new() -> Self {
        let (mut tile, gossip, _rpc) = make_tile_with_gossip(31, BeaconState::empty_test(0));
        seed_tile_with_keys(&mut tile, 128, 0);
        let imm = seed_immutable(&tile);
        let (slot, ci, vi_a, vi_b) = find_committee_with_two_signers(&tile);
        let agg_one = pool_single_then_aggregate(&mut tile, vi_a, slot, ci);
        let agg_two = pool_single_then_aggregate(&mut tile, vi_b, slot, ci);
        let epoch = slot / SLOTS_PER_EPOCH;
        Self { tile, gossip, imm, epoch, vi_a, vi_b, agg_one, agg_two }
    }

    /// Defers `aggregates` into one batch, flushes it, and returns the
    /// sequence numbers of the relayed ones.
    fn flush(&mut self, aggregates: &[Vec<u8>]) -> Vec<u64> {
        let (_spine, mut adapter) = spine_adapter(&self.tile);
        relayed(&mut adapter);
        let mut seqs = Vec::new();
        for bytes in aggregates {
            let msg = gossip_msg(&mut self.gossip, bytes, GossipTopic::BeaconAggregateAndProof);
            seqs.push(msg.ssz.seq());
            self.tile.on_gossip(msg, &mut adapter.producers);
        }
        assert_eq!(self.tile.aggregates.batch.len(), aggregates.len(), "deferred until the flush");
        assert!(relayed(&mut adapter).is_empty());
        self.tile.flush_aggregates(&mut adapter.producers);
        let relays = relayed(&mut adapter);
        assert!(relays.iter().all(|(topic, _)| *topic == GossipTopic::BeaconAggregateAndProof));
        relays.into_iter().map(|(_, seq)| seq).filter(|seq| seqs.contains(seq)).collect()
    }

    fn seen(&self, vi: u32) -> bool {
        self.tile.seen_aggregators.contains(self.epoch, vi as usize)
    }
}

/// One batch verify serves every aggregate in it.
#[test]
fn agg_batch_accepts_and_relays_each_valid_aggregate() {
    let mut rig = AggBatchRig::new();
    let one = wrap_by(&rig.imm, rig.vi_a, &rig.agg_one);
    let two = wrap_by(&rig.imm, rig.vi_b, &rig.agg_two);
    assert_eq!(rig.flush(&[one, two]).len(), 2);
    assert!(rig.seen(rig.vi_a) && rig.seen(rig.vi_b));
}

/// Checked again at commit, a batch's second aggregate from one aggregator is
/// a duplicate, as it is without the batch.
#[test]
fn agg_batch_second_from_the_same_aggregator_is_seen() {
    let mut rig = AggBatchRig::new();
    let one = wrap_by(&rig.imm, rig.vi_a, &rig.agg_one);
    let two = wrap_by(&rig.imm, rig.vi_a, &rig.agg_two);
    let relays = rig.flush(&[one, two]);
    assert_eq!(relays.len(), 1, "only the first");
    assert!(rig.seen(rig.vi_a));
}

/// In the last 500 ms of an epoch the previous epoch is still open, and its
/// aggregators are still deduplicated.
#[test]
fn boundary_aggregate_for_previous_epoch_is_deduplicated() {
    let mut rig = AggBatchRig::new();
    let one = wrap_by(&rig.imm, rig.vi_a, &rig.agg_one);
    let two = wrap_by(&rig.imm, rig.vi_a, &rig.agg_two);
    let slot_ms = rig.tile.ticker.slot_duration().as_millis() as u64;
    let next_epoch_start = (rig.epoch + 2) * SLOTS_PER_EPOCH * slot_ms;
    rig.tile.ticker.set_since_genesis_ms(next_epoch_start - 200);

    assert_eq!(rig.flush(&[one, two]).len(), 1, "only the first");
    assert!(rig.seen(rig.vi_a));
}

/// A forged signature fails the batch; the fallback rejects only its owner,
/// whose aggregator stays unseen.
#[test]
fn agg_batch_with_a_forged_signature_rejects_only_it() {
    let mut rig = AggBatchRig::new();
    let valid = wrap_by(&rig.imm, rig.vi_a, &rig.agg_one);
    let mut forged = wrap_by(&rig.imm, rig.vi_b, &rig.agg_two);
    forged[50] ^= 0xFF; // outer signature = buf[4..100)
    let fallbacks = BeaconStateCounters::AggregateBatchFallback.get();
    assert_eq!(rig.flush(&[valid, forged]).len(), 1);
    assert!(rig.seen(rig.vi_a));
    assert!(!rig.seen(rig.vi_b));
    assert!(BeaconStateCounters::AggregateBatchFallback.get() > fallbacks);
}

/// Votes and sync contributions pass pending aggregates; any other topic
/// flushes both batches first.
#[test]
fn agg_batch_passes_votes_and_contributions_but_not_other_topics() {
    let mut rig = AggBatchRig::new();
    let (_spine, mut adapter) = spine_adapter(&rig.tile);
    let aggregate = wrap_by(&rig.imm, rig.vi_a, &rig.agg_one);
    let msg = gossip_msg(&mut rig.gossip, &aggregate, GossipTopic::BeaconAggregateAndProof);
    rig.tile.on_gossip(msg, &mut adapter.producers);

    let vote = gossip_att_msg(&mut rig.gossip, &[0; SINGLE_ATT_SIZE], 0);
    rig.tile.on_gossip(vote, &mut adapter.producers);
    let contribution =
        gossip_msg(&mut rig.gossip, &[0; 8], GossipTopic::SyncCommitteeContributionAndProof);
    rig.tile.on_gossip(contribution, &mut adapter.producers);
    assert_eq!(rig.tile.aggregates.batch.len(), 1);
    assert!(!rig.seen(rig.vi_a));

    let exit = gossip_msg(&mut rig.gossip, &[0; 8], GossipTopic::VoluntaryExit);
    rig.tile.on_gossip(exit, &mut adapter.producers);
    assert!(rig.tile.aggregates.batch.is_empty());
    assert!(rig.tile.votes.batch.is_empty());
    assert!(rig.seen(rig.vi_a));
}

/// Publication follows the selected head, even when a reorg restores a
/// previously posted branch. Computing a losing branch must not publish it.
#[test]
fn shufflings_follow_head_selection_across_reorgs() {
    let mut rig = HeadRig::new();
    let posted = |published: Published| {
        let mut ids = published
            .0
            .into_iter()
            .filter_map(|event| match event {
                BeaconStateEvent::AttestersShuffling { id, .. } => Some(id),
                _ => None,
            })
            .collect::<Vec<_>>();
        ids.sort_by_key(|id| id.epoch);
        ids
    };
    let selected_ids = |tile: &BeaconStateTile| {
        let view = tile.state.read_view(tile.last_applied);
        let epoch = view.slot.current_epoch();
        [epoch, epoch + 1].map(|epoch| ShufflingId::from_state(&view, epoch).unwrap())
    };
    let original = selected_ids(&rig.tile);
    rig.tile.post_shufflings(|event| rig.adapter.producers.produce(event));
    assert!(posted(rig.drain()).is_empty(), "unchanged selection is already posted");

    for branch in 10..20 {
        let fork = rig.post_state(rig.anchor, [branch; 32], 70, [branch; 32], [branch; 32]);
        let view = rig.tile.state.read_view(fork);
        rig.tile.shuffling_cache.for_block(&view, 2).unwrap();
    }
    rig.tile.post_shufflings(|event| rig.adapter.producers.produce(event));
    assert!(posted(rig.drain()).is_empty(), "eviction does not change the published selection");

    let fork = rig.post_state(rig.anchor, [0xB0; 32], 70, [0xBB; 32], [0xCC; 32]);
    let fork = {
        let mut fork = rig.tile.state.apply_block_view(fork);
        fork.view.randao_mixes.mix_in_reveal(0, &[0xBB; 32]);
        fork.view.randao_mixes.mix_in_reveal(1, &[0xCC; 32]);
        fork.commit()
    };
    let view = rig.tile.state.read_view(fork);
    rig.tile.shuffling_cache.precompute(&view, view.slot.current_epoch() + 1);
    rig.tile.post_shufflings(|event| rig.adapter.producers.produce(event));
    assert!(posted(rig.drain()).is_empty(), "computing a losing branch cannot replace API duties");

    rig.tile.last_applied = fork;
    let fork_ids = selected_ids(&rig.tile);
    assert_ne!(original, fork_ids, "fixture has different decision roots");
    rig.tile.post_shufflings(|event| rig.adapter.producers.produce(event));
    assert_eq!(posted(rig.drain()), fork_ids);
    rig.tile.post_shufflings(|event| rig.adapter.producers.produce(event));
    assert!(posted(rig.drain()).is_empty());

    rig.tile.last_applied = rig.anchor;
    rig.tile.post_shufflings(|event| rig.adapter.producers.produce(event));
    assert_eq!(posted(rig.drain()), original, "restored branch must be reposted");
}

#[test]
fn selected_head_shufflings_survive_side_branch_cache_pressure() {
    let mut rig = HeadRig::new();
    for branch in 2..5 {
        let root = [branch; 32];
        rig.import(root, 71, root, root);
        assert_eq!(rig.tile.head_block_root(), root);
        let head = rig.tile.last_applied;
        {
            let view = rig.tile.state.read_view(head);
            rig.tile.shuffling_cache.precompute(&view, 2);
            rig.tile.shuffling_cache.precompute(&view, 3);
        }
        for other in 10..20 {
            let root = [other; 32];
            let fork = rig.post_state(rig.anchor, root, 71, root, root);
            let view = rig.tile.state.read_view(fork);
            rig.tile.shuffling_cache.precompute(&view, 2);
            rig.tile.shuffling_cache.for_block(&view, 2).unwrap();
        }
        let view = rig.tile.state.read_view(head);
        for epoch in 1..=3 {
            assert!(
                rig.tile
                    .shuffling_cache
                    .get(ShufflingRequest::new(&view, epoch).unwrap())
                    .committee_aggs
                    .is_some(),
                "selected head's shuffling must remain cached after competing branch requests",
            );
        }
    }
}

/// A matching RANDAO mix alone does not identify the active validator set.
#[test]
fn published_shuffling_uses_the_selected_branches_active_set() {
    let mut rig = HeadRig::new();
    let fork = rig.post_state(rig.anchor, [0xB0; 32], 70, [0xBB; 32], [0xCC; 32]);
    let fork = {
        let mut fork = rig.tile.state.apply_block_view(fork);
        fork.view.validators.set_exit_epoch(7, 2);
        fork.commit()
    };
    let original = rig.tile.state.read_view(rig.anchor);
    let selected = rig.tile.state.read_view(fork);
    for epoch in [2, 3] {
        assert_eq!(original.randao_mixes.seed_mix(epoch), selected.randao_mixes.seed_mix(epoch));
    }
    rig.tile.last_applied = fork;
    rig.tile.post_shufflings(|event| rig.adapter.producers.produce(event));
    let published = rig.drain();
    let mut epochs = Vec::new();
    for event in published.0 {
        if let BeaconStateEvent::AttestersShuffling { id, indices } = event {
            epochs.push(id.epoch);
            let bytes = rig.tile.events_producer.read_buffer(indices).unwrap();
            let mut validators = bytes
                .chunks_exact(4)
                .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap()))
                .collect::<Vec<_>>();
            validators.sort_unstable();
            assert_eq!(
                validators,
                (0..7).collect::<Vec<_>>(),
                "exited validator must not have duties"
            );
        }
    }
    epochs.sort_unstable();
    assert_eq!(epochs, [2, 3]);
}

fn register_proposer(tile: &mut BeaconStateTile, validator_index: u64, fee_recipient: [u8; 20]) {
    let mut encoded = [0; ProposerPreparation::SIZE];
    ProposerPreparation { validator_index, fee_recipient }.encode(&mut encoded);
    tile.proposer_preparations.record(&encoded, 0);
}

fn engine_requests(sink: &mut SpineAdapter<SilverSpine>) -> Vec<EngineReq> {
    let mut requests = Vec::new();
    sink.consume(|request: EngineReq, _| requests.push(request));
    requests
}

#[test]
fn following_services_ticks_and_duties_between_full_gossip_passes() {
    let (mut tile, mut gp, _rp, mut spine, mut adapter) = tile_with_producers(10);
    seed_tile(&mut tile, 4, 10);
    tile.on_attach(&mut adapter);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.subscribe_broadcast::<BeaconApiResponse>();
    sink.subscribe_broadcast::<BeaconStateEvent>();

    let count = 2 * gossip::VOTE_BATCH_CAP + 1;
    for _ in 0..count {
        let mut msg = gossip_msg(&mut gp, &[0; 32], GossipTopic::BeaconAttestation(0));
        msg.stream_id = LOCAL_GOSSIP_STREAM_ID;
        sink.producers.produce_gossip(msg);
    }

    let mut completed = 0;
    for (slot, expected) in [(10, gossip::VOTE_BATCH_CAP), (11, count - 1), (12, count)] {
        tile.ticker.set_current_slot(slot);
        sink.produce(BeaconApiRequest::AggregateAttestation {
            request_id: slot,
            slot,
            committee_index: 0,
            data_root: [0; 32],
        });
        tile.loop_body(&mut adapter);
        assert_eq!(tile.head_state_slot(), slot);
        assert!(sink.consume_one(|r: BeaconApiResponse, _| assert_eq!(r.request_id(), slot)));
        assert!(tile.votes.batch.is_empty());

        sink.consume(|event: BeaconStateEvent, _| {
            if matches!(event, BeaconStateEvent::LocalGossipVerdict { .. }) {
                completed += 1;
            }
        });
        assert_eq!(completed, expected);
    }
}

#[test]
fn syncing_preserves_unread_gossip_until_following() {
    let (mut tile, mut gp, _rp, mut spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    tile.sync_target = SyncUpdate::default();
    tile.on_attach(&mut adapter);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.subscribe_broadcast::<PeerEvent>();
    for _ in 0..2 * gossip::VOTE_BATCH_CAP {
        sink.producers.produce_gossip(gossip_msg(
            &mut gp,
            &[0; 32],
            GossipTopic::BeaconAttestation(0),
        ));
    }
    let (attestation, subnet) = batched_att(&tile, 1, 1);
    sink.producers.produce_gossip(gossip_att_msg(&mut gp, &attestation, subnet));
    // Advance the published floor beyond the unread vote. The syncing passes
    // skip SSZ reads, so only the undrained queue keeps this vote live.
    gp.write_with(TEST_RING_BYTES / 8, |bytes| bytes.fill(0)).unwrap();
    gp.loop_start();

    tile.loop_body(&mut adapter);
    sink.produce(SyncUpdate::Following);
    tile.loop_body(&mut adapter);
    assert!(non_block_relays(&mut sink).is_empty());
    tile.loop_body(&mut adapter);
    assert_eq!(non_block_relays(&mut sink), [GossipTopic::BeaconAttestation(subnet)]);
}

#[test]
fn following_flushes_both_signature_batches_in_one_pass() {
    let (mut tile, mut gp, _rp, mut spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    tile.on_attach(&mut adapter);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.subscribe_broadcast::<PeerEvent>();
    let (attestation, subnet) = batched_att(&tile, 1, 1);
    let vote = GossipTopic::BeaconAttestation(subnet);
    let aggregate = GossipTopic::BeaconAggregateAndProof;
    sink.producers.produce_gossip(gossip_msg(&mut gp, &attestation, vote));
    sink.producers.produce_gossip(gossip_msg(&mut gp, &build_agg_for_vi0(&tile), aggregate));
    tile.loop_body(&mut adapter);

    let mut api =
        TestReader::single(gp.cache_ref(), "relay_ssz_observer", silver_common::TReadMode::Sliding)
            .unwrap();
    api.declare(TCacheId::ControlProcessing, &[silver_common::TileId::BeaconState]);
    let mut relayed = Vec::new();
    sink.consume(|event: PeerEvent, _| {
        if let PeerEvent::SendGossip { topic, ssz, .. } = event {
            // The unsplit API consumer can only accept a new Beacon State stamp.
            let bytes = api.acquire(ssz);
            assert!(bytes.buffer().is_ok());
            relayed.push(topic);
        }
    });
    assert_eq!(relayed.len(), 2);
    assert!(relayed.contains(&vote) && relayed.contains(&aggregate));
}

#[test]
fn early_gossip_runs_one_round_per_pass_across_queues() {
    let (mut tile, mut gp, _rp, mut spine, mut adapter) = tile_with_producers(10);
    let sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    tile.on_attach(&mut adapter);
    for topic in [
        GossipTopic::BeaconBlock,
        GossipTopic::BeaconBlock,
        GossipTopic::BeaconAttestation(4),
        GossipTopic::BeaconAttestation(5),
        GossipTopic::ExecutionPayload,
    ] {
        sink.producers.produce_gossip(gossip_msg(&mut gp, &[0; 32], topic));
    }
    let mut seen = Vec::new();
    for _ in 0..2 {
        let mut pass = Vec::new();
        tile.consume_gossip(&mut adapter, |tile, m, _| {
            tile.discard_gossip(&m);
            pass.push(m.topic);
        });
        seen.push(pass);
    }
    assert_eq!(seen[0], [
        GossipTopic::BeaconBlock,
        GossipTopic::ExecutionPayload,
        GossipTopic::BeaconAttestation(4),
        GossipTopic::BeaconAttestation(5)
    ]);
    assert_eq!(seen[1], [GossipTopic::BeaconBlock]);
}

#[test]
fn api_request_sent_during_the_first_sync_is_handled_once_following() {
    let (mut tile, _gp, _rp, mut spine, mut adapter) = tile_with_producers(10);
    seed_tile(&mut tile, 4, 10);
    tile.sync_target = SyncUpdate::default();
    tile.on_attach(&mut adapter);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    tile.loop_body(&mut adapter);

    sink.produce(BeaconApiRequest::PayloadAttributesWanted(true));
    tile.loop_body(&mut adapter);
    assert!(!tile.payload_attributes.wanted, "the syncing loop leaves requests queued");

    sink.produce(SyncUpdate::Following);
    tile.loop_body(&mut adapter);
    tile.loop_body(&mut adapter);
    assert!(tile.payload_attributes.wanted);
}

/// Seeded states name validator 0 in every lookahead seat.
#[test]
fn registered_proposer_gets_a_payload_prepared_on_the_head() {
    let (mut tile, _gp, _rp, mut spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    engine_requests(&mut sink);
    sink.consume(|_: BeaconStateEvent, _| {});
    register_proposer(&mut tile, 0, [7; 20]);
    tile.payload_attributes.wanted = true;

    assert!(tile.prepare_payload(11, None, &mut adapter.producers).is_ok());
    let mut parent_block_numbers = Vec::new();
    sink.consume(|event: BeaconStateEvent, _| {
        if let BeaconStateEvent::PayloadAttributes(attributes) = event {
            parent_block_numbers.push(attributes.parent_block_number);
        }
    });
    let head = tile.state.read_view(tile.last_applied);
    let parent_block_number = head.slot.state().latest_execution_payload_header.block_number;
    assert_eq!(parent_block_numbers, [Some(parent_block_number)]);

    let [EngineReq::PreparePayload(request)] = engine_requests(&mut sink)[..] else {
        panic!("expected one payload preparation");
    };
    assert_eq!(request.attrs_fee_recipient, [7; 20]);
    assert_eq!(request.attrs_parent_beacon_block_root, ANCHOR_ROOT);
    assert_eq!(request.attrs_timestamp, 11 * 12);
    assert!(!request.is_gloas);

    tile.handle_engine_response(
        EngineResp::PreparePayload(EnginePreparePayloadResp {
            id: request.id,
            payload_id: Some([9; 8]),
        }),
        &mut adapter.producers,
    );
    assert_eq!(tile.block_production.payload_id(11, ANCHOR_ROOT), Some([9; 8]));
    tile.block_production.prune_before(12, &mut adapter.producers);
    assert_eq!(tile.block_production.payload_id(11, ANCHOR_ROOT), None);
}

fn prepared_parents(sink: &mut SpineAdapter<SilverSpine>) -> Vec<B256> {
    engine_requests(sink)
        .into_iter()
        .filter_map(|request| match request {
            EngineReq::PreparePayload(request) => Some(request.attrs_parent_beacon_block_root),
            _ => None,
        })
        .collect()
}

/// A late block that moves the head after the preparation tick gets a
/// payload of its own; a head already prepared for is not asked for twice.
#[test]
fn head_that_moves_after_preparation_is_prepared_again() {
    let mut rig = HeadRig::new();
    register_proposer(&mut rig.tile, 0, [7; 20]);
    engine_requests(&mut rig.sink);

    let first = rig.tile.prepare_payload(72, None, &mut rig.adapter.producers);
    assert_eq!(rig.tile.prepare_payload(72, None, &mut rig.adapter.producers), first);
    assert_eq!(prepared_parents(&mut rig.sink), [ANCHOR_ROOT]);

    rig.import(A_ROOT, 71, A_PREVIOUS, A_CURRENT);
    assert_eq!(prepared_parents(&mut rig.sink), [A_ROOT]);
}

#[test]
fn unregistered_proposer_gets_no_payload_prepared() {
    let (mut tile, _gp, _rp, mut spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    engine_requests(&mut sink);
    register_proposer(&mut tile, 1, [7; 20]);

    assert_eq!(
        tile.prepare_payload(11, None, &mut adapter.producers),
        Err(ProduceBlockFailure::NoFeeRecipient)
    );

    assert!(engine_requests(&mut sink).is_empty());
}

/// Validator 0, the seeded proposer, signs with test key 0.
/// Local only, so no sidecar bid is asked.
fn proposal(tile: &BeaconStateTile, slot: Slot) -> Proposal {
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
fn produced_blocks(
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

fn prepared(tile: &mut BeaconStateTile, id: u64, payload_id: [u8; 8], producers: &mut Producers) {
    let response = EnginePreparePayloadResp { id, payload_id: Some(payload_id) };
    tile.handle_engine_response(EngineResp::PreparePayload(response), producers);
}

fn no_payload(tile: &mut BeaconStateTile, id: u64, producers: &mut Producers) {
    let response = EngineGetPayloadResp { id, data: None };
    tile.handle_engine_response(EngineResp::GetPayload(response), producers);
}

fn production_rig()
-> (BeaconStateTile, TestSpine, SpineAdapter<SilverSpine>, SpineAdapter<SilverSpine>) {
    let (mut tile, _gp, _rp, mut spine, adapter) = tile_with_producers(200);
    seed_tile_with_keys(&mut tile, 4, 10);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    engine_requests(&mut sink);
    produced_blocks(&mut sink);
    (tile, spine, adapter, sink)
}

#[test]
fn block_for_an_unregistered_proposer_is_refused() {
    let (mut tile, _spine, mut adapter, mut sink) = production_rig();

    tile.produce_block(5, proposal(&tile, 11), &mut adapter.producers);

    assert_eq!(produced_blocks(&mut sink), [(5, Some(ProduceBlockFailure::NoFeeRecipient))]);
    assert!(engine_requests(&mut sink).is_empty());
}

#[test]
fn block_for_a_slot_the_head_already_holds_is_refused() {
    let (mut tile, _spine, mut adapter, mut sink) = production_rig();
    register_proposer(&mut tile, 0, [7; 20]);

    let slot = tile.last_applied_block_slot();
    tile.produce_block(5, proposal(&tile, slot), &mut adapter.producers);

    assert_eq!(produced_blocks(&mut sink), [(5, Some(ProduceBlockFailure::SlotNotProposable))]);
}

/// The reveal is checked after the payload is asked for, so the EL builds
/// meanwhile; a bad one refuses the block without waiting on the EL.
#[test]
fn block_with_a_foreign_randao_reveal_is_refused() {
    let (mut tile, _spine, mut adapter, mut sink) = production_rig();
    register_proposer(&mut tile, 0, [7; 20]);
    let randao_reveal = test_signing::sign_randao_reveal(1, 11, &Immutable::default());

    tile.produce_block(
        5,
        Proposal { randao_reveal, ..proposal(&tile, 11) },
        &mut adapter.producers,
    );

    let refused = Some(ProduceBlockFailure::InvalidRandaoReveal);
    assert_eq!(produced_blocks(&mut sink), [(5, refused)]);
    assert!(matches!(engine_requests(&mut sink)[..], [EngineReq::PreparePayload(_)]));
}

/// No preparation tick ran, so the payload is prepared on demand, then
/// fetched under the id the EL returned.
#[test]
fn block_without_a_prepared_payload_prepares_one_then_fetches_it() {
    let (mut tile, _spine, mut adapter, mut sink) = production_rig();
    register_proposer(&mut tile, 0, [7; 20]);

    tile.produce_block(5, proposal(&tile, 11), &mut adapter.producers);
    let [EngineReq::PreparePayload(prepare)] = engine_requests(&mut sink)[..] else {
        panic!("expected a payload preparation");
    };
    prepared(&mut tile, prepare.id, [9; 8], &mut adapter.producers);
    let [EngineReq::GetPayload(fetch)] = engine_requests(&mut sink)[..] else {
        panic!("expected a payload fetch");
    };
    assert_eq!(fetch.payload_id, [9; 8]);
    assert!(!fetch.fork.since_gloas());
    assert!(produced_blocks(&mut sink).is_empty());

    no_payload(&mut tile, fetch.id, &mut adapter.producers);
    assert_eq!(produced_blocks(&mut sink), [(5, Some(ProduceBlockFailure::PayloadUnavailable))]);
}

#[test]
fn block_with_a_prepared_payload_fetches_it_directly() {
    let (mut tile, _spine, mut adapter, mut sink) = production_rig();
    register_proposer(&mut tile, 0, [7; 20]);
    assert!(tile.prepare_payload(11, None, &mut adapter.producers).is_ok());
    let [EngineReq::PreparePayload(prepare)] = engine_requests(&mut sink)[..] else {
        panic!("expected a payload preparation");
    };
    prepared(&mut tile, prepare.id, [3; 8], &mut adapter.producers);

    tile.produce_block(5, proposal(&tile, 11), &mut adapter.producers);

    let [EngineReq::GetPayload(fetch)] = engine_requests(&mut sink)[..] else {
        panic!("expected only a payload fetch");
    };
    assert_eq!(fetch.payload_id, [3; 8]);
}

#[test]
fn default_fee_recipient_pays_a_requested_block_but_not_the_tick() {
    let (mut tile, _spine, mut adapter, mut sink) = production_rig();
    tile.default_fee_recipient = Some([8; 20]);

    let tick = tile.prepare_payload(11, None, &mut adapter.producers);
    assert_eq!(tick, Err(ProduceBlockFailure::NoFeeRecipient));
    assert!(engine_requests(&mut sink).is_empty());

    tile.produce_block(5, proposal(&tile, 11), &mut adapter.producers);
    let [EngineReq::PreparePayload(prepare)] = engine_requests(&mut sink)[..] else {
        panic!("expected a payload preparation");
    };
    assert_eq!(prepare.attrs_fee_recipient, [8; 20]);
}

#[test]
fn far_future_request_does_not_block_the_next_slot() {
    let (mut tile, _spine, mut adapter, mut sink) = production_rig();
    register_proposer(&mut tile, 0, [7; 20]);

    tile.produce_block(4, proposal(&tile, 1000), &mut adapter.producers);
    tile.produce_block(5, proposal(&tile, 11), &mut adapter.producers);

    assert_eq!(produced_blocks(&mut sink), [(4, Some(ProduceBlockFailure::SlotNotProposable))]);
    assert!(matches!(engine_requests(&mut sink)[..], [EngineReq::PreparePayload(_)]));
}

#[test]
fn request_the_el_never_answers_expires_with_its_slot() {
    let (mut tile, _spine, mut adapter, mut sink) = production_rig();
    register_proposer(&mut tile, 0, [7; 20]);
    tile.produce_block(5, proposal(&tile, 11), &mut adapter.producers);

    tile.block_production.prune_before(12, &mut adapter.producers);

    assert_eq!(produced_blocks(&mut sink), [(5, Some(ProduceBlockFailure::PayloadUnavailable))]);
}

#[test]
fn request_waits_for_the_el_until_the_payload_deadline() {
    for (timeout, expected) in [
        (Duration::from_secs(60), vec![]),
        (Duration::ZERO, vec![(5, Some(ProduceBlockFailure::PayloadUnavailable))]),
    ] {
        let (mut tile, _spine, mut adapter, mut sink) = production_rig();
        tile.block_production = BlockProduction::new(timeout);
        register_proposer(&mut tile, 0, [7; 20]);
        tile.produce_block(5, proposal(&tile, 11), &mut adapter.producers);

        tile.expire_payload_waits(&mut adapter.producers);
        assert_eq!(produced_blocks(&mut sink), expected, "{timeout:?}");
    }
}

/// A request the EL cannot build for still has its reveal checked before a
/// bid is asked: the bid is built on that reveal.
#[test]
fn reveal_is_checked_when_the_el_builds_nothing() {
    let (mut tile, _spine, mut adapter, mut sink) = production_rig();
    let bid_policy = BidPolicy::default();
    let proposal = Proposal { randao_reveal: [0; 96], bid_policy, ..proposal(&tile, 11) };
    tile.produce_block(5, proposal, &mut adapter.producers);
    assert_eq!(produced_blocks(&mut sink), [(5, Some(ProduceBlockFailure::InvalidRandaoReveal))]);
}

/// Only a waiting request starts the payload deadline, so a payload prepared
/// ahead of its slot never expires.
#[test]
fn prepared_payload_without_a_request_never_expires() {
    let (mut tile, _spine, mut adapter, _sink) = production_rig();
    tile.block_production = BlockProduction::new(Duration::ZERO);
    register_proposer(&mut tile, 0, [7; 20]);
    tile.prepare_payload(11, None, &mut adapter.producers).unwrap();

    tile.expire_payload_waits(&mut adapter.producers);
    let head = tile.head_block_root();
    assert!(tile.block_production.awaits_local_payload(11, head));
}

#[test]
fn preparing_another_slot_fails_the_requests_on_the_replaced_build() {
    let (mut tile, _spine, mut adapter, mut sink) = production_rig();
    register_proposer(&mut tile, 0, [7; 20]);
    tile.produce_block(5, proposal(&tile, 11), &mut adapter.producers);
    assert_eq!(produced_blocks(&mut sink), [], "waits on the EL");

    tile.prepare_payload(12, Some([1; 20]), &mut adapter.producers).unwrap();
    assert_eq!(produced_blocks(&mut sink), [(5, Some(ProduceBlockFailure::PayloadUnavailable))]);
    let head = tile.head_block_root();
    assert_eq!(tile.block_production.payload_id(11, head), None);
}

/// A retry for the block being built waits on the same build, and one
/// answer settles both.
#[test]
fn repeated_request_joins_the_build_in_flight() {
    let (mut tile, _spine, mut adapter, mut sink) = production_rig();
    register_proposer(&mut tile, 0, [7; 20]);

    tile.produce_block(5, proposal(&tile, 11), &mut adapter.producers);
    tile.produce_block(6, proposal(&tile, 11), &mut adapter.producers);

    let [EngineReq::PreparePayload(prepare)] = engine_requests(&mut sink)[..] else {
        panic!("expected one payload preparation");
    };
    prepared(&mut tile, prepare.id, [9; 8], &mut adapter.producers);
    let [EngineReq::GetPayload(fetch)] = engine_requests(&mut sink)[..] else {
        panic!("expected one payload fetch");
    };
    no_payload(&mut tile, fetch.id, &mut adapter.producers);
    let failure = Some(ProduceBlockFailure::PayloadUnavailable);
    assert_eq!(produced_blocks(&mut sink), [(5, failure), (6, failure)]);
}

/// Both blocks build on the one payload fetch.
#[test]
fn request_for_another_block_shares_the_payload() {
    let (mut tile, _spine, mut adapter, mut sink) = production_rig();
    register_proposer(&mut tile, 0, [7; 20]);

    tile.produce_block(5, proposal(&tile, 11), &mut adapter.producers);
    let [EngineReq::PreparePayload(first)] = engine_requests(&mut sink)[..] else {
        panic!("expected a payload preparation");
    };
    let other_graffiti = Proposal { graffiti: [1; 32], ..proposal(&tile, 11) };
    tile.produce_block(6, other_graffiti, &mut adapter.producers);
    assert!(produced_blocks(&mut sink).is_empty());
    assert!(engine_requests(&mut sink).is_empty(), "the payload in preparation is shared");

    prepared(&mut tile, first.id, [9; 8], &mut adapter.producers);
    let [EngineReq::GetPayload(fetch)] = engine_requests(&mut sink)[..] else {
        panic!("expected one payload fetch");
    };
    no_payload(&mut tile, fetch.id, &mut adapter.producers);
    let failure = Some(ProduceBlockFailure::PayloadUnavailable);
    assert_eq!(produced_blocks(&mut sink), [(5, failure), (6, failure)]);
}

/// Importing the produced block through the full state transition checks the
/// roots it carries.
#[cfg(feature = "ef_tests")]
#[test]
fn produced_block_contents_match_the_fixture_block() {
    import_produced_fixture_block(false);
}

#[cfg(feature = "ef_tests")]
#[test]
fn imported_produced_block_reuses_its_post_state() {
    import_produced_fixture_block(true);
}

/// Fed the `one_blob` block's payload, commitments and requests, the tile
/// assembles that block's message, and the bundle's proofs and blobs follow
/// it from the payload frame. The fixture votes a zeroed `eth1_data` where the
/// tile votes the state's, so those bytes and the state root differ.
#[cfg(feature = "ef_tests")]
fn import_produced_fixture_block(reuse_produced_state: bool) {
    use silver_common::PayloadFrame;

    let (pre_ssz, block_ssz, _) = sanity_fixture("one_blob");
    let state = BeaconState::from_checkpoint(&pre_ssz, &SpecConfig::mainnet(), &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, mut boundary, mut gossip, mut spine, mut adapter) =
        tile_for_production(slot, state, SpecConfig::mainnet());

    let message = &block_ssz[100..];
    let frame = fixture_payload_frame(&block_ssz);
    let (block, read) =
        produce_fixture_block(&mut tile, &mut boundary, &mut spine, &mut adapter, &block_ssz);
    assert_eq!(block.execution_payload_value, wei_le(FIXTURE_BLOCK_VALUE));
    assert_eq!(block.payload, Some(read), "the engine's bytes stay in the payload frame");
    let header = tile.events_producer.read_buffer(block.header).unwrap();
    let (before_payload, bls_changes) = header.split_at(block.payload_at as usize);
    let frame = PayloadFrame::parse(&frame).unwrap();
    let contents =
        [before_payload, frame.execution_payload, bls_changes, frame.after_payload].concat();
    let proofs_at = 12 + message.len();
    let blobs_at = proofs_at + frame.cell_proofs.len();
    let offsets: Vec<_> =
        contents[..12].chunks_exact(4).map(|o| u32::from_le_bytes(o.try_into().unwrap())).collect();
    assert_eq!(offsets, [12, proofs_at as u32, blobs_at as u32]);
    let produced_message = &contents[12..proofs_at];
    let eth1_data = 84 + 96..84 + 96 + 72;
    let mut expected = message.to_vec();
    expected[48..80].copy_from_slice(&produced_message[48..80]);
    expected[eth1_data.clone()].copy_from_slice(&pre_ssz[524468..524468 + 72]);
    assert_eq!(produced_message, expected, "the fixture block's message");
    assert_eq!(&contents[proofs_at..blobs_at], frame.cell_proofs);
    assert_eq!(&contents[blobs_at..], frame.blobs);

    // The checkpoint was loaded without decompressed pubkeys, so this import
    // bypasses proposer-signature verification.
    let mut signed = 100u32.to_le_bytes().to_vec();
    signed.extend_from_slice(&[0; 96]);
    signed.extend_from_slice(produced_message);
    let (data, read) = publish_block_bytes(&mut gossip, &signed);
    if !reuse_produced_state {
        tile.block_production.drop_outdated(|_| false);
    }
    let body = SignedBeaconBlockView::body(&signed);
    let matched = tile.built_body_hash(slot, body).is_some();
    assert_eq!(matched, reuse_produced_state, "the built body is matched, not hashed");
    let mut altered = body.to_vec();
    *altered.last_mut().unwrap() ^= 1;
    assert!(tile.built_body_hash(slot, &altered).is_none(), "another body is hashed");
    let produced_states = tile.block_production.state_ids_mut().count();
    assert_eq!(produced_states, usize::from(reuse_produced_state));
    let pinned = tile.reader.acquire_in::<routes::PersistCaches>(read);
    let feedback = tile.apply_block(
        &data,
        &pinned,
        BlockSource::Gossip,
        true,
        &mut adapter.producers,
        |_, _| {},
    );
    // Checked before a blob block is staged on its columns.
    assert!(matches!(feedback, Feedback::AwaitData(_)), "{feedback:?}");
    assert_eq!(tile.block_production.state_ids_mut().count(), 0, "import takes the post-state");
}

#[cfg(feature = "ef_tests")]
fn stage_produced_block(
    tile: &mut BeaconStateTile,
    gossip: &mut TProducer,
    adapter: &mut SpineAdapter<SilverSpine>,
    block: &ProducedBlock,
    fixture: &[u8],
) -> B256 {
    let frame = fixture_payload_frame(fixture);
    let frame = silver_common::PayloadFrame::parse(&frame).unwrap();
    let header = tile.events_producer.read_buffer(block.header).unwrap();
    let (before, after) = header.split_at(block.payload_at as usize);
    let end = frame.commitments.len() + frame.execution_requests.len();
    let signed = [
        &100u32.to_le_bytes()[..],
        &[0; 96],
        &before[12..],
        frame.execution_payload,
        after,
        &frame.after_payload[..end],
    ]
    .concat();
    let (data, read) = publish_block_bytes(gossip, &signed);
    let pin = tile.reader.acquire_in::<routes::PersistCaches>(read);
    let feedback =
        tile.apply_block(&data, &pin, BlockSource::Gossip, true, &mut adapter.producers, |_, _| {});
    let Feedback::AwaitData(root) = feedback else {
        panic!("expected a staged block, got {feedback:?}")
    };
    root
}

/// Serves a block request on the `one_blob` fixture's payload through the
/// engine round trip.
#[cfg(feature = "ef_tests")]
fn produce_fixture_block(
    tile: &mut BeaconStateTile,
    boundary: &mut TProducer,
    spine: &mut TestSpine,
    adapter: &mut SpineAdapter<SilverSpine>,
    block_ssz: &[u8],
) -> (ProducedBlock, TCacheRead) {
    let proposal = fixture_proposal(tile, block_ssz);
    let frame = fixture_payload_frame(block_ssz);
    let answers = Answers { frame: Some(&frame), signed_bid: None, bid_first: false };
    let (block, read) =
        produce_on_frame(tile, boundary, spine, adapter, block_ssz, proposal, answers);
    (block, read.expect("the EL answered a payload"))
}

/// What the EL and the PBS client answer a proposal with, and in which order.
#[cfg(feature = "ef_tests")]
struct Answers<'a> {
    frame: Option<&'a [u8]>,
    signed_bid: Option<&'a [u8]>,
    bid_first: bool,
}

/// Serves `proposal` through the engine and sidecar round trips. A request
/// weighting the bid at zero asks for none.
#[cfg(feature = "ef_tests")]
fn produce_on_frame(
    tile: &mut BeaconStateTile,
    boundary: &mut TProducer,
    spine: &mut TestSpine,
    adapter: &mut SpineAdapter<SilverSpine>,
    block_ssz: &[u8],
    proposal: Proposal,
    answers: Answers<'_>,
) -> (ProducedBlock, Option<TCacheRead>) {
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    engine_requests(&mut sink);
    produced_blocks(&mut sink);
    sidecar_bid_requests(&mut sink);
    register_proposer(tile, SignedBeaconBlockView::proposer_index(block_ssz), [7; 20]);

    tile.produce_block(5, proposal, &mut adapter.producers);
    let bid_request = match sidecar_bid_requests(&mut sink)[..] {
        [request] => Some(request),
        [] => None,
        ref requests => panic!("one bid request at most: {requests:?}"),
    };
    assert_eq!(bid_request.is_some(), proposal.bid_policy.builder_boost_factor != 0);
    if answers.bid_first {
        answer_bid(tile, boundary, adapter, bid_request, answers.signed_bid);
    }
    let [EngineReq::PreparePayload(prepare)] = engine_requests(&mut sink)[..] else {
        panic!("expected a payload preparation");
    };
    prepared(tile, prepare.id, [1; 8], &mut adapter.producers);
    let [EngineReq::GetPayload(fetch)] = engine_requests(&mut sink)[..] else {
        panic!("expected a payload fetch");
    };
    let read = answers.frame.map(|frame| {
        if let Some(request) = bid_request {
            assert_bid_request_matches(&request, frame);
        }
        publish_block_bytes(boundary, frame).1
    });
    let response = EngineGetPayloadResp { id: fetch.id, data: read };
    tile.handle_engine_response(EngineResp::GetPayload(response), &mut adapter.producers);
    if !answers.bid_first {
        answer_bid(tile, boundary, adapter, bid_request, answers.signed_bid);
    }

    let mut produced = Vec::new();
    sink.consume(|response: BeaconApiResponse, _| {
        if let BeaconApiResponse::ProducedBlock { block, .. } = response {
            produced.push(block);
        }
    });
    let [Ok(block)] = produced[..] else { panic!("expected one produced block: {produced:?}") };
    (block, read)
}

/// The fixture's payload is valid on the parent, so its header carries
/// everything the request asks of a bid's header.
#[cfg(feature = "ef_tests")]
fn assert_bid_request_matches(request: &SidecarBidRequest, frame: &[u8]) {
    use silver_beacon_state_data::Payload;
    use silver_common::ssz_view::ExecutionPayloadView;

    let payload = silver_common::PayloadFrame::parse(frame).unwrap().execution_payload;
    assert_eq!(&request.parent_hash, ExecutionPayloadView::parent_hash(payload));
    assert_eq!(&request.prev_randao, ExecutionPayloadView::prev_randao(payload));
    assert_eq!(request.block_number, ExecutionPayloadView::block_number(payload));
    let roots = ssz_hash::PayloadRoots::of(Payload::new(payload).unwrap());
    assert_eq!(request.withdrawals_root, roots.withdrawals);
}

#[cfg(feature = "ef_tests")]
fn sidecar_bid_requests(sink: &mut SpineAdapter<SilverSpine>) -> Vec<SidecarBidRequest> {
    let mut requests = Vec::new();
    sink.consume(|request: SidecarBidRequest, _| requests.push(request));
    requests
}

#[cfg(feature = "ef_tests")]
fn answer_bid(
    tile: &mut BeaconStateTile,
    boundary: &mut TProducer,
    adapter: &mut SpineAdapter<SilverSpine>,
    request: Option<SidecarBidRequest>,
    signed_bid: Option<&[u8]>,
) {
    let Some(SidecarBidRequest { slot, parent_hash, .. }) = request else { return };
    let signed_bid = signed_bid.map(|signed_bid| publish_block_bytes(boundary, signed_bid).1);
    let answer = SidecarBidResponse { slot, parent_hash, signed_bid };
    tile.on_sidecar_bid(answer, &mut adapter.producers);
}

/// A Gloas block commits to the pool's best bid on the branch fork choice
/// builds on, carries no payload, and passes the state transition; with no
/// bid the request admits there is no block.
#[cfg(feature = "ef_tests")]
#[test]
fn a_gloas_block_commits_to_the_pooled_bid() {
    use silver_beacon_state_data::{BUILDER_INDEX_SELF_BUILD, BodyFork, BodyOffsets};
    use silver_common::ssz_view::{BeaconBlockBodyGloasView, SignedExecutionPayloadBidView};

    let (pre_ssz, block_ssz, _) = sanity_fixture_of("gloas", "empty_block_transition");
    let spec = SpecConfig { fulu_fork_epoch: 0, gloas_fork_epoch: 0, ..SpecConfig::mainnet() };
    let state = BeaconState::from_checkpoint(&pre_ssz, &spec, &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, _gp, _gossip, mut spine, mut adapter) = tile_for_production(slot, state, spec);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    produced_blocks(&mut sink);

    let body = SignedBeaconBlockView::body(&block_ssz);
    let signed_bid = BodyOffsets::new(body, BodyFork::Gloas).unwrap().signed_bid().unwrap();
    let bid = stf::decode_bid(signed_bid).unwrap();
    let parent_root = tile.head_block_root();
    let proposal = |min_bid| Proposal {
        slot,
        parent_root,
        randao_reveal: *BeaconBlockBodyGloasView::randao_reveal(body),
        graffiti: *BeaconBlockBodyGloasView::graffiti(body),
        bid_policy: BidPolicy { min_bid, ..BidPolicy::default() },
        builder_config_hash: None,
    };
    let mut produce = |tile: &mut BeaconStateTile, proposal| {
        tile.produce_block(1, proposal, &mut adapter.producers);
        let mut answers = Vec::new();
        sink.consume(|response: BeaconApiResponse, _| {
            if let BeaconApiResponse::ProducedBlock { block, .. } = response {
                answers.push(block);
            }
        });
        let [answer] = answers[..] else { panic!("one answer: {answers:?}") };
        answer
    };

    let produced_bid = |tile: &BeaconStateTile, block: ProducedBlock| {
        let produced = tile.events_producer.read_buffer(block.header).unwrap();
        let produced_body = BodyOffsets::validated(&produced[84..], BodyFork::Gloas).unwrap();
        produced_body.signed_bid().unwrap().to_vec()
    };
    let is_empty_self_build = |signed_bid: &[u8]| {
        let bid = stf::decode_bid(signed_bid).unwrap();
        bid.builder_index == BUILDER_INDEX_SELF_BUILD && bid.block_hash == [0; 32]
    };

    let unpooled = Proposal { graffiti: [9; 32], ..proposal(0) };
    let empty = produce(&mut tile, unpooled).expect("built empty");
    assert!(is_empty_self_build(&produced_bid(&tile, empty)));

    tile.payload_bids_pool.add(bid.clone(), *SignedExecutionPayloadBidView::signature(signed_bid));
    let block = produce(&mut tile, proposal(0)).expect("built on the pooled bid");
    assert!(block.payload.is_none());
    assert_eq!(produced_bid(&tile, block), signed_bid);

    let above_the_bid = proposal(bid.value + 1);
    let empty = produce(&mut tile, above_the_bid).expect("built empty");
    assert!(is_empty_self_build(&produced_bid(&tile, empty)));
}

/// The proposal waits on its builders' answer and then commits to the pool's
/// bid when no builder bid passes. The anchor's fork choice knows no payload
/// owner for the fixture bid's parent hash, so the builder bid is refused as
/// gossip would ignore it.
#[cfg(feature = "ef_tests")]
#[test]
fn a_proposal_waits_on_its_builders_and_falls_back_to_the_pool() {
    use silver_beacon_state_data::{BodyFork, BodyOffsets};
    use silver_common::{
        BuilderBid, BuilderBidsRequest, BuilderBidsResponse, BuilderTerms,
        ssz_view::{BeaconBlockBodyGloasView, SignedExecutionPayloadBidView},
    };

    use super::seen_proposer_preferences::ProposerPreferences;

    let (pre_ssz, block_ssz, _) = sanity_fixture_of("gloas", "empty_block_transition");
    let spec = SpecConfig { fulu_fork_epoch: 0, gloas_fork_epoch: 0, ..SpecConfig::mainnet() };
    let state = BeaconState::from_checkpoint(&pre_ssz, &spec, &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, mut boundary, _gossip, mut spine, mut adapter) =
        tile_for_production(slot, state, spec);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    produced_blocks(&mut sink);
    sink.consume(|_: BuilderBidsRequest, _| {});
    engine_requests(&mut sink);

    let body = SignedBeaconBlockView::body(&block_ssz);
    let signed_bid = BodyOffsets::new(body, BodyFork::Gloas).unwrap().signed_bid().unwrap();
    let bid = stf::decode_bid(signed_bid).unwrap();
    let parent_root = tile.head_block_root();
    let dependent_root =
        tile.fork_choice.shuffling_dependent_root(&parent_root, slot / SLOTS_PER_EPOCH).unwrap();
    tile.seen_proposer_preferences.insert(
        slot,
        dependent_root,
        ProposerPreferences { fee_recipient: bid.fee_recipient, target_gas_limit: bid.gas_limit },
        false,
    );
    tile.payload_bids_pool.add(bid.clone(), *SignedExecutionPayloadBidView::signature(signed_bid));
    let mut produce = |tile: &mut BeaconStateTile,
                       builder_config_hash,
                       builder_bid: Option<&[u8]>| {
        let proposal = Proposal {
            slot,
            parent_root,
            randao_reveal: *BeaconBlockBodyGloasView::randao_reveal(body),
            graffiti: *BeaconBlockBodyGloasView::graffiti(body),
            bid_policy: BidPolicy::default(),
            builder_config_hash: Some(builder_config_hash),
        };
        tile.produce_block(1, proposal, &mut adapter.producers);
        let mut requests = Vec::new();
        sink.consume(|request: BuilderBidsRequest, _| requests.push(request));
        let [request] = requests[..] else { panic!("one bid request: {requests:?}") };
        assert_eq!((request.request_id, request.slot), (1, slot));
        assert_eq!(
            (request.parent_root, request.parent_hash),
            (parent_root, bid.parent_block_hash)
        );
        assert!(produced_blocks(&mut sink).is_empty(), "answered before the bids");

        let bids = builder_bid.map(|frame| publish_block_bytes(&mut boundary, frame).1);
        tile.on_builder_bids(BuilderBidsResponse { request_id: 1, bids }, &mut adapter.producers);
        for request in engine_requests(&mut sink) {
            if let EngineReq::PreparePayload(request) = request {
                tile.on_payload_prepared(
                    EnginePreparePayloadResp { id: request.id, payload_id: None },
                    &mut adapter.producers,
                );
            }
        }
        let mut answers = Vec::new();
        sink.consume(|response: BeaconApiResponse, _| {
            if let BeaconApiResponse::ProducedBlock { block, .. } = response {
                answers.push(block);
            }
        });
        let [answer] = answers[..] else { panic!("one answer: {answers:?}") };
        answer.expect("built on a bid").builder_entry
    };

    let terms = BuilderTerms { min_bid: 0, builder_boost_factor: 500, max_execution_payment: 0 };
    let mut frame = Vec::new();
    BuilderBid { entry: 3, terms, builder_pubkeys: &[], signed_bid }.write(&mut frame);
    assert_eq!(
        produce(&mut tile, [1; 32], Some(&frame)),
        None,
        "the refused bid leaves the pool's"
    );
    assert_eq!(produce(&mut tile, [2; 32], None), None, "changed builders are asked again");
}

#[cfg(feature = "ef_tests")]
#[test]
fn concurrent_builder_configs_report_their_winning_bids_total_payment() {
    use silver_beacon_state_data::{BodyFork, BodyOffsets, Builder, bid_signing_root};
    use silver_common::{
        BuilderBid, BuilderBidsRequest, BuilderBidsResponse, BuilderTerms,
        ssz_view::BeaconBlockBodyGloasView,
    };

    use super::seen_proposer_preferences::ProposerPreferences;
    use crate::ssz_hash_gloas::hash_execution_payload_bid;

    let (pre_ssz, block_ssz, _) = sanity_fixture_of("gloas", "builder_payment_after_missed_epochs");
    let spec = SpecConfig { fulu_fork_epoch: 0, gloas_fork_epoch: 0, ..SpecConfig::mainnet() };
    let mut state = BeaconState::from_checkpoint(&pre_ssz, &spec, &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let body = SignedBeaconBlockView::body(&block_ssz);
    let signed_bid = BodyOffsets::new(body, BodyFork::Gloas).unwrap().signed_bid().unwrap();
    let mut bid = stf::decode_bid(signed_bid).unwrap();

    let mut builders = state.builders.roll_fresh();
    bid.builder_index = builders.len() as u64;
    builders.push(Builder {
        pubkey: test_signing::pubkey_bytes(0),
        balance: 32_000_000_000,
        withdrawable_epoch: u64::MAX,
        ..Builder::default()
    });
    let builders = builders.commit();
    state.builders.finalize(builders, &[builders]);
    let mut epoch = state.epoch.roll_fresh();
    epoch.state_mut().finalized_checkpoint.epoch = 1;
    let epoch = epoch.commit();
    state.epoch.finalize(epoch, &[epoch]);
    let mut parent_slot = state.slot_states.roll_fresh();
    let parent = parent_slot.state_mut();
    parent.latest_execution_payload_bid.block_hash = parent.latest_block_hash;
    parent.latest_execution_payload_bid.gas_limit = bid.gas_limit;
    let parent_slot = parent_slot.commit();
    state.slot_states.finalize(parent_slot, &[parent_slot]);

    let (mut tile, mut boundary, _gossip, mut spine, mut adapter) =
        tile_for_production(slot, state, spec);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    produced_blocks(&mut sink);
    sink.consume(|_: BuilderBidsRequest, _| {});
    engine_requests(&mut sink);
    let parent_root = tile.head_block_root();
    tile.fork_choice.mark_payload_verified(&parent_root);
    bid.parent_block_root = parent_root;
    bid.value = 10;
    let dependent_root =
        tile.fork_choice.shuffling_dependent_root(&parent_root, slot / SLOTS_PER_EPOCH).unwrap();
    tile.seen_proposer_preferences.insert(
        slot,
        dependent_root,
        ProposerPreferences { fee_recipient: bid.fee_recipient, target_gas_limit: bid.gas_limit },
        false,
    );
    for id in [1, 2] {
        let proposal = Proposal {
            slot,
            parent_root,
            randao_reveal: *BeaconBlockBodyGloasView::randao_reveal(body),
            graffiti: *BeaconBlockBodyGloasView::graffiti(body),
            bid_policy: BidPolicy::default(),
            builder_config_hash: Some([id; 32]),
        };
        tile.produce_block(u64::from(id), proposal, &mut adapter.producers);
    }
    let mut requests = Vec::new();
    sink.consume(|request: BuilderBidsRequest, _| requests.push(request.request_id));
    assert_eq!(requests, [1, 2]);
    assert!(produced_blocks(&mut sink).is_empty());

    for request in engine_requests(&mut sink) {
        if let EngineReq::PreparePayload(request) = request {
            tile.on_payload_prepared(
                EnginePreparePayloadResp { id: request.id, payload_id: None },
                &mut adapter.producers,
            );
        }
    }

    for (id, payment) in [(1, 9), (2, u64::MAX)] {
        bid.execution_payment = payment;
        let parent = tile.fork_choice.node(tile.fork_choice.find_node_idx(&parent_root).unwrap());
        let view = tile.state.read_view(parent.state_id);
        let signing_root = bid_signing_root(
            view.imm,
            &view.epoch,
            &hash_execution_payload_bid(&bid),
            slot / SLOTS_PER_EPOCH,
        );
        let signature = test_signing::sign(0, &signing_root);
        let checked = tile.check_bid_on_parent(&bid, &signature, |_, _| true);
        assert!(checked.is_ok(), "{checked:?}");
        let mut signed_bid = 100u32.to_le_bytes().to_vec();
        signed_bid.extend_from_slice(&signature);
        bid.write_ssz(&mut signed_bid).unwrap();
        let mut frame = Vec::new();
        BuilderBid {
            entry: id as u32,
            terms: BuilderTerms {
                min_bid: 15,
                builder_boost_factor: 150,
                max_execution_payment: 5,
            },
            builder_pubkeys: &test_signing::pubkey_bytes(0),
            signed_bid: &signed_bid,
        }
        .write(&mut frame);
        let bids = Some(publish_block_bytes(&mut boundary, &frame).1);
        tile.on_builder_bids(BuilderBidsResponse { request_id: id, bids }, &mut adapter.producers);
        let mut answers = Vec::new();
        sink.consume(|response: BeaconApiResponse, _| {
            if let BeaconApiResponse::ProducedBlock { request_id, block } = response {
                answers.push((request_id, block));
            }
        });
        let [(request_id, Ok(block))] = answers[..] else { panic!("{answers:?}") };
        assert_eq!(request_id, id);
        assert_eq!(block.builder_entry, Some(id as u32));
        assert_eq!(
            block.execution_payload_value,
            wei_le((10 + u128::from(payment)) * 1_000_000_000)
        );
    }
}

/// A blinded block on a bid carrying the fixture payload's header is the full
/// block with the payload swapped for its header: same body root, same state
/// root, so the same block root and signature.
#[cfg(feature = "ef_tests")]
#[test]
fn blinded_block_on_a_bid_matches_the_full_block() {
    use silver_beacon_state_data::{BodyFork, BodyOffsets};
    use silver_common::PayloadFrame;

    let (pre_ssz, block_ssz, _) = sanity_fixture("one_blob");
    let state = BeaconState::from_checkpoint(&pre_ssz, &SpecConfig::mainnet(), &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, mut boundary, _gossip, mut spine, mut adapter) =
        tile_for_production(slot, state, SpecConfig::mainnet());

    let (full, _) =
        produce_fixture_block(&mut tile, &mut boundary, &mut spine, &mut adapter, &block_ssz);
    let frame_bytes = fixture_payload_frame(&block_ssz);
    let frame = PayloadFrame::parse(&frame_bytes).unwrap();
    let contents = tile.events_producer.read_buffer(full.header).unwrap();
    let (before_payload, bls_changes) = contents.split_at(full.payload_at as usize);
    let requests_end = frame.commitments.len() + frame.execution_requests.len();
    let full_message = [
        &before_payload[12..],
        frame.execution_payload,
        bls_changes,
        &frame.after_payload[..requests_end],
    ]
    .concat();
    tile.block_production.drop_outdated(|_| false);

    let header = payload_header_of(frame.execution_payload);
    let signed_bid =
        signed_builder_bid(&header, frame.commitments, frame.execution_requests, [5; 32]);
    let proposal = fixture_proposal(&tile, &block_ssz);
    let blinded = tile.produce_on_sidecar_bid(proposal, &signed_bid).expect("built on the bid");
    assert!(blinded.payload.is_none());
    assert_eq!(blinded.execution_payload_value, [5; 32]);

    let message = tile.events_producer.read_buffer(blinded.header).unwrap();
    assert_eq!(&message[..80], &full_message[..80], "slot, proposer, parent and state root");
    let offsets = BodyOffsets::validated(&message[84..], BodyFork::FuluBlinded).unwrap();
    assert_eq!(offsets.payload_header(), &header[..]);
    assert_eq!(offsets.blob_commitments_fulu(), frame.commitments);
    let body_root = HashedBody::of(&offsets).root;
    assert_eq!(body_root, ssz_hash::hash_tree_root_body_fulu(&full_message[84..]));
}

/// The EL's payload is worth `FIXTURE_BLOCK_VALUE`; the sidecar bid carries
/// the same payload at `bid_wei`.
#[cfg(feature = "ef_tests")]
fn bid_against_local(
    bid_wei: u128,
    should_override_builder: bool,
    builder_boost_factor: u64,
    bid_first: bool,
) -> ProducedBlock {
    use silver_common::PayloadFrame;

    let (pre_ssz, block_ssz, _) = sanity_fixture("one_blob");
    let state = BeaconState::from_checkpoint(&pre_ssz, &SpecConfig::mainnet(), &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, mut boundary, _gossip, mut spine, mut adapter) =
        tile_for_production(slot, state, SpecConfig::mainnet());

    let mut frame_bytes = fixture_payload_frame(&block_ssz);
    let frame = PayloadFrame::parse(&frame_bytes).unwrap();
    let header = payload_header_of(frame.execution_payload);
    let signed_bid =
        signed_builder_bid(&header, frame.commitments, frame.execution_requests, wei_le(bid_wei));

    frame_bytes[9] = should_override_builder as u8;
    let proposal = Proposal {
        bid_policy: BidPolicy { builder_boost_factor, ..BidPolicy::default() },
        ..fixture_proposal(&tile, &block_ssz)
    };
    let answers = Answers { frame: Some(&frame_bytes), signed_bid: Some(&signed_bid), bid_first };
    produce_on_frame(
        &mut tile,
        &mut boundary,
        &mut spine,
        &mut adapter,
        &block_ssz,
        proposal,
        answers,
    )
    .0
}

#[cfg(feature = "ef_tests")]
#[test]
fn sidecar_bid_worth_more_than_the_local_payload_is_built_blinded() {
    for bid_first in [false, true] {
        let block = bid_against_local(2 * FIXTURE_BLOCK_VALUE, false, 100, bid_first);
        assert!(block.payload.is_none(), "bid first: {bid_first}");
        assert_eq!(block.execution_payload_value, wei_le(2 * FIXTURE_BLOCK_VALUE));
    }
}

#[cfg(feature = "ef_tests")]
#[test]
fn local_payload_is_built_when_the_sidecar_bid_does_not_win() {
    for (bid_wei, should_override_builder, boost) in [
        (FIXTURE_BLOCK_VALUE, false, 100),
        (2 * FIXTURE_BLOCK_VALUE, true, 100),
        (2 * FIXTURE_BLOCK_VALUE, false, 0),
        (2 * FIXTURE_BLOCK_VALUE, false, 40),
    ] {
        let block = bid_against_local(bid_wei, should_override_builder, boost, false);
        assert!(block.payload.is_some(), "{bid_wei} {should_override_builder} {boost}");
        assert_eq!(block.execution_payload_value, wei_le(FIXTURE_BLOCK_VALUE));
    }
}

/// The EL builds nothing, so the bid is what the slot gets.
#[cfg(feature = "ef_tests")]
#[test]
fn sidecar_bid_is_built_when_the_el_has_no_payload() {
    use silver_common::PayloadFrame;

    let (pre_ssz, block_ssz, _) = sanity_fixture("one_blob");
    let state = BeaconState::from_checkpoint(&pre_ssz, &SpecConfig::mainnet(), &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, mut boundary, _gossip, mut spine, mut adapter) =
        tile_for_production(slot, state, SpecConfig::mainnet());

    let frame_bytes = fixture_payload_frame(&block_ssz);
    let frame = PayloadFrame::parse(&frame_bytes).unwrap();
    let header = payload_header_of(frame.execution_payload);
    let signed_bid =
        signed_builder_bid(&header, frame.commitments, frame.execution_requests, wei_le(1));
    let proposal = fixture_proposal(&tile, &block_ssz);
    let answers = Answers { frame: None, signed_bid: Some(&signed_bid), bid_first: false };
    let (block, _) = produce_on_frame(
        &mut tile,
        &mut boundary,
        &mut spine,
        &mut adapter,
        &block_ssz,
        proposal,
        answers,
    );
    assert!(block.payload.is_none(), "built on the bid");
}

/// The EL never answers; at the payload deadline the bid is what the slot
/// gets.
#[cfg(feature = "ef_tests")]
#[test]
fn late_el_payload_leaves_the_bid_at_the_payload_deadline() {
    use silver_common::PayloadFrame;

    let (pre_ssz, block_ssz, _) = sanity_fixture("one_blob");
    let state = BeaconState::from_checkpoint(&pre_ssz, &SpecConfig::mainnet(), &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, mut boundary, _gossip, mut spine, mut adapter) =
        tile_for_production(slot, state, SpecConfig::mainnet());
    tile.block_production = BlockProduction::new(Duration::ZERO);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    engine_requests(&mut sink);
    produced_blocks(&mut sink);
    sidecar_bid_requests(&mut sink);
    register_proposer(&mut tile, SignedBeaconBlockView::proposer_index(&block_ssz), [7; 20]);

    let frame_bytes = fixture_payload_frame(&block_ssz);
    let frame = PayloadFrame::parse(&frame_bytes).unwrap();
    let header = payload_header_of(frame.execution_payload);
    let signed_bid =
        signed_builder_bid(&header, frame.commitments, frame.execution_requests, wei_le(1));
    tile.produce_block(5, fixture_proposal(&tile, &block_ssz), &mut adapter.producers);
    let [request] = sidecar_bid_requests(&mut sink)[..] else { panic!("one bid request") };
    answer_bid(&mut tile, &mut boundary, &mut adapter, Some(request), Some(&signed_bid));
    assert!(produced_blocks(&mut sink).is_empty(), "waits for the EL");

    tile.expire_payload_waits(&mut adapter.producers);
    let mut produced = Vec::new();
    sink.consume(|response: BeaconApiResponse, _| {
        if let BeaconApiResponse::ProducedBlock { block, .. } = response {
            produced.push(block);
        }
    });
    let [Ok(block)] = produced[..] else { panic!("expected one produced block: {produced:?}") };
    assert!(block.payload.is_none(), "built on the bid");
}

#[cfg(feature = "ef_tests")]
const FIXTURE_BLOCK_VALUE: u128 = 1_000_000_000;

#[cfg(feature = "ef_tests")]
fn wei_le(wei: u128) -> [u8; 32] {
    let mut value = [0; 32];
    value[..16].copy_from_slice(&wei.to_le_bytes());
    value
}

#[cfg(feature = "ef_tests")]
fn payload_header_of(payload: &[u8]) -> Vec<u8> {
    use silver_beacon_state_data::Payload;
    use silver_common::ssz_view::{EXECUTION_PAYLOAD_HEADER_FIXED, ExecutionPayloadView};

    let roots = ssz_hash::PayloadRoots::of(Payload::new(payload).unwrap());
    let mut header = payload[..504].to_vec();
    header[436..440].copy_from_slice(&(EXECUTION_PAYLOAD_HEADER_FIXED as u32).to_le_bytes());
    header.extend_from_slice(&roots.transactions);
    header.extend_from_slice(&roots.withdrawals);
    header.extend_from_slice(&payload[512..528]);
    header.extend_from_slice(ExecutionPayloadView::extra_data(payload));
    header
}

/// The tile does not check the signature.
#[cfg(feature = "ef_tests")]
fn signed_builder_bid(
    header: &[u8],
    commitments: &[u8],
    requests: &[u8],
    value: [u8; 32],
) -> Vec<u8> {
    use silver_common::ssz_view::BUILDER_BID_FULU_FIXED;

    let commitments_at = BUILDER_BID_FULU_FIXED + header.len();
    let requests_at = commitments_at + commitments.len();
    let mut signed = 100u32.to_le_bytes().to_vec();
    signed.extend_from_slice(&[0; 96]);
    for offset in [BUILDER_BID_FULU_FIXED, commitments_at, requests_at] {
        signed.extend_from_slice(&(offset as u32).to_le_bytes());
    }
    signed.extend_from_slice(&value);
    signed.extend_from_slice(&[0; 48]);
    for part in [header, commitments, requests] {
        signed.extend_from_slice(part);
    }
    signed
}

/// The `PayloadFrame` the EL would answer with for `block_ssz`'s payload,
/// with placeholder cell proofs and blobs.
#[cfg(feature = "ef_tests")]
fn fixture_payload_frame(block_ssz: &[u8]) -> Vec<u8> {
    use silver_common::{
        PayloadFrame,
        ssz_view::{BYTES_PER_BLOB, BeaconBlockBodyFuluView},
    };

    let body = SignedBeaconBlockView::body(block_ssz);
    let field = |from: u32, to: usize| &body[from as usize..to];
    let execution_payload = field(
        BeaconBlockBodyFuluView::execution_payload_offset(body),
        BeaconBlockBodyFuluView::bls_to_execution_changes_offset(body) as usize,
    );
    let commitments = field(
        BeaconBlockBodyFuluView::blob_kzg_commitments_offset(body),
        BeaconBlockBodyFuluView::execution_requests_offset(body) as usize,
    );
    let requests = field(BeaconBlockBodyFuluView::execution_requests_offset(body), body.len());
    let blob_count = commitments.len() / BYTES_PER_KZG_COMMITMENT;
    assert_eq!(blob_count, 1, "fixture premise: one blob");

    let mut frame = vec![0; PayloadFrame::HEADER_LEN];
    PayloadFrame::write_header(
        &mut frame,
        execution_payload.len(),
        requests.len(),
        blob_count as u8,
        false,
        &wei_le(FIXTURE_BLOCK_VALUE),
    );
    frame.extend_from_slice(execution_payload);
    frame.extend_from_slice(commitments);
    frame.extend_from_slice(requests);
    frame.resize(frame.len() + blob_count * PayloadFrame::CELL_PROOFS_PER_BLOB_LEN, 0x11);
    frame.resize(frame.len() + blob_count * BYTES_PER_BLOB, 0x22);
    frame
}

#[cfg(feature = "ef_tests")]
fn fixture_proposal(tile: &BeaconStateTile, block_ssz: &[u8]) -> Proposal {
    use silver_common::ssz_view::BeaconBlockBodyFuluView;

    let body = SignedBeaconBlockView::body(block_ssz);
    Proposal {
        slot: SignedBeaconBlockView::slot(block_ssz),
        parent_root: tile.head_block_root(),
        randao_reveal: *BeaconBlockBodyFuluView::randao_reveal(body),
        graffiti: *BeaconBlockBodyFuluView::graffiti(body),
        bid_policy: BidPolicy::default(),
        builder_config_hash: None,
    }
}

#[cfg(feature = "ef_tests")]
#[test]
fn pooled_slashings_land_in_the_produced_block() {
    use silver_common::ssz_view::BeaconBlockBodyFuluView;

    let (pre_ssz, block_ssz, _) = sanity_fixture("one_blob");
    let state = BeaconState::from_checkpoint(&pre_ssz, &SpecConfig::mainnet(), &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, mut boundary, mut gossip, mut spine, mut adapter) =
        tile_for_production(slot, state, SpecConfig::mainnet());

    let head = tile.state.read_view(tile.canonical_state_id());
    let count = head.validators.count() as u64;
    let proposer = SignedBeaconBlockView::proposer_index(&block_ssz);
    let [equivocator, double_voter] = [1, 2].map(|i| (proposer + i) % count);
    let proposer_slashing = |offender: u64| {
        let mut proof = [0u8; PROPOSER_SLASHING_SIZE];
        for header in [0, 208] {
            proof[header..header + 8].copy_from_slice(&slot.to_le_bytes());
            proof[header + 8..header + 16].copy_from_slice(&offender.to_le_bytes());
        }
        proof[208 + 80] = 1;
        proof
    };
    let equivocation = proposer_slashing(equivocator);
    let epoch = slot / SLOTS_PER_EPOCH;
    // The proposer slashing runs first. The attester proof must exclude
    // both signers from fork choice but only penalise the other signer.
    let mut indices = [equivocator, double_voter];
    indices.sort_unstable();
    let voters = indices.map(|vi| vi as u32);
    let double_vote = wrap_attester_slashing(
        &build_ia_with_indices(epoch, 0xAA, &indices),
        &build_ia_with_indices(epoch, 0xBB, &indices),
    );
    tile.slashing_pool.insert_proposer_slashing(&equivocation, &head, &mut tile.events_producer);
    tile.slashing_pool.insert_proposer_slashing(
        &proposer_slashing(count + 5),
        &head,
        &mut tile.events_producer,
    );
    tile.slashing_pool.insert_attester_slashing(
        &double_vote,
        &voters,
        &head,
        &mut tile.events_producer,
    );

    let (block, _) =
        produce_fixture_block(&mut tile, &mut boundary, &mut spine, &mut adapter, &block_ssz);

    let header = tile.events_producer.read_buffer(block.header).unwrap();
    let body = &header[12 + 84..];
    let field = |from: u32, to: u32| &body[from as usize..to as usize];
    let proposer_slashings = field(
        BeaconBlockBodyFuluView::proposer_slashings_offset(body),
        BeaconBlockBodyFuluView::attester_slashings_offset(body),
    );
    let attester_slashings = field(
        BeaconBlockBodyFuluView::attester_slashings_offset(body),
        BeaconBlockBodyFuluView::attestations_offset(body),
    );
    assert_eq!(proposer_slashings, equivocation, "the unknown offender is filtered out");
    assert_eq!(attester_slashings, [&4u32.to_le_bytes()[..], &double_vote].concat());

    let post_state = *tile.block_production.state_ids_mut().next().unwrap();
    let validators = tile.state.read_view(post_state).validators;
    assert!(validators.is_slashed(equivocator as usize));
    assert!(validators.is_slashed(double_voter as usize));

    let pre_state = tile.state.read_view(tile.canonical_state_id());
    let whistleblower_rewards: u64 = [equivocator, double_voter]
        .map(|vi| pre_state.validators.effective_balance(vi as usize) / 4096)
        .iter()
        .sum();
    assert_eq!(consensus_value_gwei(&block), whistleblower_rewards);

    let parent = tile.head_block_root();
    let target = VoteTarget {
        block_root: parent,
        target_epoch: epoch,
        attestation_slot: slot - 1,
        payload_present: false,
    };
    tile.fork_choice.record_votes(&target, &voters, count as usize);
    let weight = voted_weight(&mut tile, parent);
    assert!(weight > 0);
    let root = stage_produced_block(&mut tile, &mut gossip, &mut adapter, &block, &block_ssz);
    assert_eq!(voted_weight(&mut tile, parent), weight, "no exclusions before import");
    tile.handle_data_columns_available(root, slot, &mut adapter.producers);
    assert_eq!(node_weight(&tile, parent), node_weight(&tile, root), "both votes removed");

    let later =
        VoteTarget { target_epoch: epoch + 1, attestation_slot: slot + SLOTS_PER_EPOCH, ..target };
    tile.fork_choice.record_votes(&later, &voters, count as usize);
    assert_eq!(voted_weight(&mut tile, parent), node_weight(&tile, root), "both remain excluded");
}

/// The produced block's `consensus_block_value`, which is a whole number of
/// gwei.
#[cfg(feature = "ef_tests")]
fn consensus_value_gwei(block: &ProducedBlock) -> u64 {
    let wei = u128::from_le_bytes(block.consensus_block_value[..16].try_into().unwrap());
    assert_eq!(block.consensus_block_value[16..], [0; 16]);
    assert_eq!(wei % 1_000_000_000, 0);
    (wei / 1_000_000_000) as u64
}

#[cfg(feature = "ef_tests")]
#[test]
fn pooled_sync_messages_land_in_the_produced_block() {
    use blst::min_pk::{AggregateSignature, Signature};
    use silver_beacon_state_data::SyncSubcommittee;
    use silver_common::ssz_view::BeaconBlockBodyFuluView;
    use silver_ssz::block_body::EMPTY_SYNC_AGGREGATE;

    let (pre_ssz, block_ssz, _) = sanity_fixture("one_blob");
    let state = BeaconState::from_checkpoint(&pre_ssz, &SpecConfig::mainnet(), &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, mut boundary, _gossip, mut spine, mut adapter) =
        tile_for_production(slot, state, SpecConfig::mainnet());

    let head = tile.state.read_view(tile.canonical_state_id());
    let committee = SyncSubcommittee::of(&head, slot - 1, 1);
    let participant = committee.validator_at(3, &head.validators).unwrap();
    let positions = committee.positions(participant, &head.validators);
    let balance_before = head.balances.get(participant);
    let signature = Signature::from_bytes(&test_signing::sign(0, &[0xCD; 32])).unwrap();
    let parent_root = tile.head_block_root();
    tile.sync_contribution_pool.insert_verified(slot - 1, 1, parent_root, &positions, &signature);
    tile.sync_contribution_pool.insert_verified(slot - 1, 2, [0xBC; 32], &positions, &signature);

    let (block, _) =
        produce_fixture_block(&mut tile, &mut boundary, &mut spine, &mut adapter, &block_ssz);

    let header = tile.events_producer.read_buffer(block.header).unwrap();
    let sync_aggregate = BeaconBlockBodyFuluView::sync_aggregate(&header[12 + 84..]);
    let mut expected = EMPTY_SYNC_AGGREGATE;
    for (word, bytes) in positions.iter().zip(expected[16..32].as_chunks_mut().0) {
        *bytes = word.to_le_bytes();
    }
    let copies = positions.iter().map(|word| word.count_ones()).sum::<u32>();
    let copies = vec![&signature; copies as usize];
    let expected_signature = AggregateSignature::aggregate(&copies, false).unwrap();
    expected[64..].copy_from_slice(&expected_signature.to_signature().to_bytes());
    assert_eq!(sync_aggregate, &expected, "only the parent's messages are packed");

    let post_state = *tile.block_production.state_ids_mut().next().unwrap();
    let balance_after = tile.state.read_view(post_state).balances.get(participant);
    assert!(balance_after > balance_before, "{balance_after} <= {balance_before}");
    assert!(consensus_value_gwei(&block) > 0, "the aggregate pays the proposer");
}

/// Fixture validator `vi` signs with the spec's test key `vi + 1`.
#[cfg(feature = "ef_tests")]
fn fixture_secret_key(vi: usize) -> blst::min_pk::SecretKey {
    let mut scalar = [0u8; 32];
    scalar[24..].copy_from_slice(&(vi as u64 + 1).to_be_bytes());
    blst::min_pk::SecretKey::from_bytes(&scalar).unwrap()
}

/// Every member of the parent slot's first committee but one attests the
/// parent, singly. The packed attestation carries their bits and verifies
/// against the parent state. A larger vote with the wrong source is left out.
#[cfg(feature = "ef_tests")]
#[test]
fn pooled_attestations_land_in_the_produced_block() {
    use silver_common::ssz_view::BeaconBlockBodyFuluView;

    let (pre_ssz, block_ssz, _) = sanity_fixture("one_blob");
    let state = BeaconState::from_checkpoint(&pre_ssz, &SpecConfig::mainnet(), &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, mut boundary, mut gossip, mut spine, mut adapter) =
        tile_for_production(slot, state, SpecConfig::mainnet());

    let parent = tile.canonical_state_id();
    let parent_root = tile.head_block_root();
    let (att_slot, epoch) = (slot - 1, slot / SLOTS_PER_EPOCH);
    assert_eq!(att_slot / SLOTS_PER_EPOCH, epoch, "fixture premise: one epoch");
    let view = tile.state.read_view(parent);
    assert_eq!(
        fixture_secret_key(0).sk_to_pk().to_bytes(),
        *view.validators.pubkey(0),
        "fixture premise: spec test keys"
    );
    let request = ShufflingRequest::new(&view, epoch).unwrap();
    let committee = tile.shuffling_cache.get(request).committee(att_slot, 0).to_vec();
    assert!(committee.len() > 1, "fixture premise: a committee to leave one out of");

    let mut data = [0u8; ATTESTATION_DATA_SIZE];
    let justified = view.epoch.state().current_justified_checkpoint;
    let epoch_start = epoch * SLOTS_PER_EPOCH;
    let target_root = if epoch_start < view.slot.slot_number() {
        view.block_roots.at_slot(epoch_start)
    } else {
        parent_root
    };
    data[0..8].copy_from_slice(&att_slot.to_le_bytes());
    data[16..48].copy_from_slice(&parent_root);
    data[48..56].copy_from_slice(&justified.epoch.to_le_bytes());
    data[56..88].copy_from_slice(&justified.root);
    data[88..96].copy_from_slice(&epoch.to_le_bytes());
    data[96..128].copy_from_slice(&target_root);
    let data_root = ssz_hash::hash_attestation_data(&data);
    let domain = bls::compute_domain(
        bls::DOMAIN_BEACON_ATTESTER,
        view.epoch.fork_version_at(epoch),
        &view.imm.genesis_validators_root,
    );
    let signing_root = bls::compute_signing_root(&data_root, &domain);
    let attesters = &committee[1..];
    for (position, &vi) in committee.iter().enumerate().skip(1) {
        let signature = fixture_secret_key(vi as usize).sign(&signing_root, bls::DST, &[]);
        let mut single = [0u8; SINGLE_ATT_SIZE];
        single[8..16].copy_from_slice(&(vi as u64).to_le_bytes());
        single[16..144].copy_from_slice(&data);
        single[144..].copy_from_slice(&signature.to_bytes());
        let verified = bls::VerifiedSingleAttestation { data_root, signature };
        tile.attestation_pool.insert_verified(&single, position, committee.len(), &verified);
    }

    let mut wrong_source = data;
    wrong_source[56] ^= 1;
    let data_root = ssz_hash::hash_attestation_data(&wrong_source);
    for position in 0..committee.len() {
        let mut single = [0u8; SINGLE_ATT_SIZE];
        single[16..144].copy_from_slice(&wrong_source);
        let signature = fixture_secret_key(0).sign(&signing_root, bls::DST, &[]);
        let verified = bls::VerifiedSingleAttestation { data_root, signature };
        tile.attestation_pool.insert_verified(&single, position, committee.len(), &verified);
    }

    let (block, _) =
        produce_fixture_block(&mut tile, &mut boundary, &mut spine, &mut adapter, &block_ssz);

    let header = tile.events_producer.read_buffer(block.header).unwrap();
    let body = &header[12 + 84..];
    let attestations = &body[BeaconBlockBodyFuluView::attestations_offset(body) as usize..
        BeaconBlockBodyFuluView::deposits_offset(body) as usize];
    let attestation = &attestations[4..];
    assert_eq!(&attestations[..4], &4u32.to_le_bytes(), "one attestation");
    assert_eq!(AttestationView::data(attestation).as_bytes(), &data, "not the wrong source");
    assert_eq!(bitvector_word(AttestationView::committee_bits(attestation)), 1);

    let view = tile.state.read_view(parent);
    let shuffling = tile.shuffling_cache.for_block(&view, epoch).unwrap();
    let mut sigs = bls::SigBatch::new();
    stf::collect_sigs_attestations(
        view.imm,
        &view.epoch,
        &view.validators,
        attestations,
        slot,
        &shuffling,
        &mut sigs,
    )
    .unwrap();
    assert!(sigs.verify_all(), "the packed signature verifies");

    let post_state = *tile.block_production.state_ids_mut().next().unwrap();
    let post_state = tile.state.read_view(post_state);
    assert_eq!(post_state.current_participation.get(committee[0] as usize), 0);
    for &vi in attesters {
        assert_ne!(post_state.current_participation.get(vi as usize), 0, "validator {vi}");
    }
    assert!(consensus_value_gwei(&block) > 0, "the attestation pays the proposer");

    let attesting_balance: u64 =
        attesters.iter().map(|&vi| view.validators.effective_balance(vi as usize)).sum();
    let root = stage_produced_block(&mut tile, &mut gossip, &mut adapter, &block, &block_ssz);
    assert_eq!(voted_weight(&mut tile, parent_root), 0, "still awaiting columns");
    tile.handle_data_columns_available(root, slot, &mut adapter.producers);
    // The child and parent both carry any proposer boost.
    assert_eq!(node_weight(&tile, parent_root) - node_weight(&tile, root), attesting_balance);
}

#[cfg(feature = "ef_tests")]
#[test]
fn operations_the_block_rejects_are_dropped_not_the_block() {
    use silver_common::ssz_view::{BeaconBlockBodyFuluView, SIGNED_VOLUNTARY_EXIT_SIZE};

    let (pre_ssz, block_ssz, _) = sanity_fixture("one_blob");
    let state = BeaconState::from_checkpoint(&pre_ssz, &SpecConfig::mainnet(), &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, mut boundary, _gossip, _spine, _adapter) =
        tile_for_production(slot, state, SpecConfig::mainnet());
    let (_, payload) = publish_block_bytes(&mut boundary, &fixture_payload_frame(&block_ssz));
    let exit = [0; SIGNED_VOLUNTARY_EXIT_SIZE];
    let operations = Operations { voluntary_exits: &exit, ..Operations::NONE };

    let proposal = fixture_proposal(&tile, &block_ssz);
    let block = tile.block_for(proposal, payload, operations).expect("built without the exit");

    let header = tile.events_producer.read_buffer(block.header).unwrap();
    let body_fixed = &header[12 + 84..];
    assert_eq!(
        BeaconBlockBodyFuluView::voluntary_exits_offset(body_fixed),
        BeaconBlockBodyFuluView::execution_payload_offset(body_fixed),
        "the exit is left out"
    );
}

/// Exits and BLS changes accepted on gossip land in the produced block, minus
/// the exit of a validator the same block slashes.
#[cfg(feature = "ef_tests")]
#[test]
fn pooled_exits_and_bls_changes_land_in_the_produced_block() {
    use silver_common::ssz_view::{
        BeaconBlockBodyFuluView, SIGNED_BLS_CHANGE_SIZE, SIGNED_VOLUNTARY_EXIT_SIZE,
    };

    let (pre_ssz, block_ssz, _) = sanity_fixture("one_blob");
    // The fixture sits in its first epochs; exits need no seasoning here.
    let spec = SpecConfig { shard_committee_period: 0, ..SpecConfig::mainnet() };
    let state = BeaconState::from_checkpoint(&pre_ssz, &spec, &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, mut boundary, _gossip, mut spine, mut adapter) =
        tile_for_production(slot, state, spec);

    let head = tile.state.read_view(tile.canonical_state_id());
    let count = head.validators.count() as u64;
    let proposer = SignedBeaconBlockView::proposer_index(&block_ssz);
    let [exiter, slashed_exiter] = [1, 2].map(|i| (proposer + i) % count);
    let changer = (3..count)
        .map(|i| (proposer + i) % count)
        .find(|&vi| head.validators.credentials(vi as usize).0[0] == 0x00)
        .expect("fixture premise: a validator with BLS credentials");
    let (genesis_validators_root, capella_fork_version, genesis_fork_version) = (
        head.imm.genesis_validators_root,
        head.imm.capella_fork_version,
        head.imm.genesis_fork_version,
    );
    let sign = |key: usize, object_root: B256, domain_type, version| {
        let domain = bls::compute_domain(domain_type, version, &genesis_validators_root);
        let signing_root = bls::compute_signing_root(&object_root, &domain);
        fixture_secret_key(key).sign(&signing_root, bls::DST, &[]).to_bytes()
    };
    let exit = |vi: u64| {
        let mut buf = [0u8; SIGNED_VOLUNTARY_EXIT_SIZE];
        buf[8..16].copy_from_slice(&vi.to_le_bytes());
        let root = ssz_hash::hash_tree_root_voluntary_exit(0, vi);
        buf[16..].copy_from_slice(&sign(
            vi as usize,
            root,
            bls::DOMAIN_VOLUNTARY_EXIT,
            capella_fork_version,
        ));
        buf
    };
    let mut change = [0u8; SIGNED_BLS_CHANGE_SIZE];
    // Mock genesis commits validator `i` to withdrawal key `8191 - i`.
    let withdrawal_key = 32 * 256 - 1 - changer as usize;
    let from_pubkey = fixture_secret_key(withdrawal_key).sk_to_pk().to_bytes();
    change[0..8].copy_from_slice(&changer.to_le_bytes());
    change[8..56].copy_from_slice(&from_pubkey);
    change[56..76].copy_from_slice(&[0x42; 20]);
    let root = ssz_hash::hash_tree_root_bls_change(changer, &from_pubkey, &[0x42; 20]);
    change[76..].copy_from_slice(&sign(
        withdrawal_key,
        root,
        bls::DOMAIN_BLS_TO_EXECUTION_CHANGE,
        genesis_fork_version,
    ));

    let kept_exit = exit(exiter);
    assert_eq!(tile.handle_voluntary_exit(&kept_exit), Feedback::Accept);
    assert_eq!(tile.handle_voluntary_exit(&exit(slashed_exiter)), Feedback::Accept);
    assert_eq!(tile.handle_bls_to_execution_change(&change), Feedback::Accept);
    let mut equivocation = [0u8; PROPOSER_SLASHING_SIZE];
    for header in [0, 208] {
        equivocation[header..header + 8].copy_from_slice(&slot.to_le_bytes());
        equivocation[header + 8..header + 16].copy_from_slice(&slashed_exiter.to_le_bytes());
    }
    equivocation[208 + 80] = 1;
    let head = tile.state.read_view(tile.canonical_state_id());
    tile.slashing_pool.insert_proposer_slashing(&equivocation, &head, &mut tile.events_producer);

    let (block, _) =
        produce_fixture_block(&mut tile, &mut boundary, &mut spine, &mut adapter, &block_ssz);

    let header = tile.events_producer.read_buffer(block.header).unwrap();
    let body = &header[12 + 84..];
    let field = |from: u32, to: u32| &body[from as usize..to as usize];
    let proposer_slashings = field(
        BeaconBlockBodyFuluView::proposer_slashings_offset(body),
        BeaconBlockBodyFuluView::attester_slashings_offset(body),
    );
    let exits = field(
        BeaconBlockBodyFuluView::voluntary_exits_offset(body),
        BeaconBlockBodyFuluView::execution_payload_offset(body),
    );
    // The header buffer stops at the payload and carries the changes after it.
    let bls_changes = &header[block.payload_at as usize..];
    assert_eq!(proposer_slashings, equivocation);
    assert_eq!(exits, kept_exit, "the slashed validator's exit is left out");
    assert_eq!(bls_changes, change);

    let post_state = *tile.block_production.state_ids_mut().next().unwrap();
    let validators = tile.state.read_view(post_state).validators;
    assert_ne!(validators.exit_epoch(exiter as usize), u64::MAX);
    assert_eq!(validators.credentials(changer as usize).0[0], 0x01);
}

/// Fulu applies no parent payload before the body, so an exit the block
/// rejects is not retried alone: the block is rebuilt without any operation.
#[cfg(feature = "ef_tests")]
#[test]
fn fulu_block_rejecting_an_exit_drops_every_operation() {
    use silver_common::ssz_view::{
        BeaconBlockBodyFuluView, PROPOSER_SLASHING_SIZE, SIGNED_VOLUNTARY_EXIT_SIZE,
    };

    let (pre_ssz, block_ssz, _) = sanity_fixture("one_blob");
    let state = BeaconState::from_checkpoint(&pre_ssz, &SpecConfig::mainnet(), &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, mut boundary, _gossip, _spine, _adapter) =
        tile_for_production(slot, state, SpecConfig::mainnet());
    let (_, payload) = publish_block_bytes(&mut boundary, &fixture_payload_frame(&block_ssz));

    // Two signed headers of validator 1 for one slot, differing in body.
    let offender = 1;
    let view = tile.state.read_view(tile.canonical_state_id());
    let domain = bls::compute_domain(
        bls::DOMAIN_BEACON_PROPOSER,
        view.epoch.fork_version_at(slot / SLOTS_PER_EPOCH),
        &view.imm.genesis_validators_root,
    );
    let mut slashing = [0u8; PROPOSER_SLASHING_SIZE];
    for (i, body_root) in [[1u8; 32], [2u8; 32]].into_iter().enumerate() {
        let header =
            BeaconBlockHeader { slot, proposer_index: offender, body_root, ..Default::default() };
        let root = hash_tree_root_block_header(&header);
        let signing_root = bls::compute_signing_root(&root, &domain);
        let signature = fixture_secret_key(offender as usize).sign(&signing_root, bls::DST, &[]);
        let signed = &mut slashing[i * 208..(i + 1) * 208];
        signed[0..8].copy_from_slice(&slot.to_le_bytes());
        signed[8..16].copy_from_slice(&offender.to_le_bytes());
        signed[80..112].copy_from_slice(&body_root);
        signed[112..].copy_from_slice(&signature.to_bytes());
    }
    let exit = [0; SIGNED_VOLUNTARY_EXIT_SIZE];
    let operations =
        Operations { proposer_slashings: &slashing, voluntary_exits: &exit, ..Operations::NONE };

    let proposal = fixture_proposal(&tile, &block_ssz);
    let block = tile.block_for(proposal, payload, operations).expect("built without the exit");

    let header = tile.events_producer.read_buffer(block.header).unwrap();
    let body = &header[12 + 84..];
    let slashings = BeaconBlockBodyFuluView::proposer_slashings_offset(body)..
        BeaconBlockBodyFuluView::attester_slashings_offset(body);
    assert!(slashings.is_empty(), "the valid slashing goes too");
    assert_eq!(
        BeaconBlockBodyFuluView::voluntary_exits_offset(body),
        BeaconBlockBodyFuluView::execution_payload_offset(body),
        "the exit is left out"
    );
}

fn block_with_columns(tile: &BeaconStateTile, fork: BlockFork) -> ParsedBlock {
    ParsedBlock {
        header: BeaconBlockHeader {
            slot: 11,
            proposer_index: 0,
            parent_root: ANCHOR_ROOT,
            state_root: [0u8; 32],
            body_root: [0u8; 32],
        },
        block_root: [0x0C; 32],
        has_data_columns: true,
        parent_state_id: tile.last_applied,
        fork,
        parent_payload_status: PayloadStatus::Full,
    }
}

#[test]
fn fulu_block_with_blobs_waits_for_its_columns() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 10);
    let fulu = BlockFork::Fulu { payload_roots: Default::default() };
    assert!(tile.waits_for_columns(&block_with_columns(&tile, fulu)));
}

#[test]
fn gloas_block_with_bid_commitments_imports_without_its_columns() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 10);
    assert!(!tile.waits_for_columns(&block_with_columns(&tile, BlockFork::Gloas)));
}

/// The envelope's availability wait ends at `DataColumnsAvailable` for a block
/// that was never staged. The fake envelope fails validation on release, so
/// the drain is what empties the buffer.
#[test]
fn gloas_columns_available_releases_the_parked_envelope() {
    let mut forks = ThreeForks::new();
    let (_, _gp, mut rp, _spine, mut adapter) = tile_with_producers(2);
    let read =
        forks.tile.reader.acquire_in::<routes::EnvelopeCaches>(rpc_envelope(&mut rp, D_ROOT));
    let meta = EnvelopeMeta::new(2, EnvelopeArrival::Network(BlockSource::Gossip));
    let columns = EnvelopeBlocker::ColumnsAvailable(D_ROOT);
    forks.tile.pending_envelopes.park(columns, silver_common::Pending { read, meta });

    forks.tile.handle_data_columns_available(D_ROOT, 2, &mut adapter.producers);

    assert!(!forks.tile.pending_envelopes.holds(&D_ROOT));
    assert!(forks.tile.pending_blocks.is_available(&D_ROOT), "availability outlives the release");
}

/// An envelope verified against its block waits only on columns, so a
/// signed one for another root under the same signer cannot hold it out.
#[test]
fn verified_envelope_parks_beside_a_signed_one_from_its_signer() {
    let mut forks = ThreeForks::new();
    let (_, _gp, mut rp, _spine, _adapter) = tile_with_producers(2);
    // The signer is read from the parked bytes, so they must be in this ring.
    let mut table = *forks.tile.reader.table();
    table.set(rp.cache_ref());
    forks.tile.reader = typed::Reader::new(table);
    forks.tile.open_tcaches().unwrap();
    let mut park = |blocker, root| {
        let mut ssz = empty_signed_envelope(2, root);
        ssz[108..116].copy_from_slice(&7u64.to_le_bytes());
        let read = forks.tile.reader.acquire_in::<routes::EnvelopeCaches>(write_ssz(&mut rp, &ssz));
        let meta = EnvelopeMeta::new(2, EnvelopeArrival::Network(BlockSource::Gossip));
        forks.tile.pending_envelopes.park(blocker, silver_common::Pending { read, meta });
    };
    park(EnvelopeBlocker::BlockImported(F2_ROOT), F2_ROOT);
    park(EnvelopeBlocker::ColumnsAvailable(D_ROOT), D_ROOT);

    let envelopes = &forks.tile.pending_envelopes;
    assert!(envelopes.holds(&F2_ROOT) && envelopes.holds(&D_ROOT));
    assert!(!envelopes.admits_signed(&[0xAB; 32], 2, 7));
    assert!(envelopes.admits_signed(&[0xAB; 32], 3, 7));
}

#[test]
fn status_carries_the_head_block_ptc_observation() {
    let mut rig = HeadRig::new();
    rig.import_gloas(A_ROOT, 71, A_PREVIOUS, A_CURRENT, false);
    let _ = rig.crank();
    let observed = |tile: &mut BeaconStateTile| match tile.status_event(tile.selected_head()) {
        BeaconStateEvent::Status { ssz, head_ptc, .. } => {
            assert_eq!(*StatusView::head_root(&ssz), A_ROOT);
            head_ptc
        }
        ev => panic!("status_event produced {ev:?}"),
    };
    let blobless = PtcObservation { slot: 71, payload_present: false, blob_data_available: true };
    assert_eq!(observed(&mut rig.tile), blobless);

    rig.tile.envelope_arrivals.record(A_ROOT, 71, 71 * 12_000);
    assert_eq!(observed(&mut rig.tile), PtcObservation { payload_present: true, ..blobless });
}

#[test]
fn gloas_head_on_a_pending_full_parent_payload_is_optimistic_until_that_verdict() {
    let mut rig = HeadRig::new();
    let a = rig.import_gloas(A_ROOT, 71, A_PREVIOUS, A_CURRENT, true);
    rig.advance_to_slot(72);
    let _ = rig.crank();

    rig.verdict(A_ROOT, PayloadValidationStatus::Syncing);
    let full_child = PayloadAxis {
        bid_block_hash: B_ROOT,
        parent_status: PayloadStatus::Full,
        verified: false,
        is_gloas: true,
    };
    rig.import_node(B_ROOT, 72, A_ROOT, a, B_PREVIOUS, B_CURRENT, full_child);
    let b = |optimistic| StatusHead {
        slot: 72,
        payload: PayloadResolution::Empty,
        ..head_b(optimistic)
    };
    let a_full_payload_pending = b(true);
    assert_eq!(rig.crank().last_head(), a_full_payload_pending);

    rig.verdict(A_ROOT, PayloadValidationStatus::Valid);
    assert_eq!(rig.crank().last_head(), b(false));
}

#[test]
fn attached_validators_raise_custody_at_the_epoch_boundary() {
    let (mut tile, _gossip, _rpc, mut spine, mut adapter) = tile_with_producers(30);
    seed_tile(&mut tile, 16, 30);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: BeaconStateEvent, _| {});
    for index in 0..16 {
        register_proposer(&mut tile, index, [0; 20]);
    }

    let custody_changes = |sink: &mut SpineAdapter<SilverSpine>| -> Vec<(u64, u32, Slot)> {
        Published::drain(sink)
            .0
            .into_iter()
            .filter_map(|event| match event {
                BeaconStateEvent::CustodyChange { custody_group_count, columns, from_slot } => {
                    Some((custody_group_count, columns.count_ones(), from_slot))
                }
                _ => None,
            })
            .collect()
    };
    tile.slot_tick(31, &mut adapter.producers);
    assert!(custody_changes(&mut sink).is_empty(), "checked only at an epoch start");
    tile.slot_tick(32, &mut adapter.producers);
    assert_eq!(custody_changes(&mut sink), [(16, 16, 64)]);
    tile.slot_tick(64, &mut adapter.producers);
    assert!(custody_changes(&mut sink).is_empty(), "announced once");
}

#[test]
fn held_blocks_at_or_below_the_finalized_slot_are_dropped() {
    const S_ROOT: B256 = [0x05; 32];
    let mut forks = ThreeForks::new();
    let mut producer = TCache::producer(TCacheId::ControlProcessing, 1 << 12);
    forks.stage(&mut producer, S_ROOT, D_ROOT, forks.d_id, 3);

    forks.tile.pending_blocks.drop_outdated(2, |_| true);
    assert!(forks.tile.pending_blocks.is_staged(&S_ROOT));
    forks.tile.pending_blocks.drop_outdated(3, |_| true);
    assert!(!forks.tile.pending_blocks.is_staged(&S_ROOT));
}

#[test]
fn a_staged_block_counts_toward_equivocation() {
    const S_ROOT: B256 = [0x05; 32];
    let mut forks = ThreeForks::new();
    let mut producer = TCache::producer(TCacheId::ControlProcessing, 1 << 12);
    forks.stage(&mut producer, S_ROOT, D_ROOT, forks.d_id, 3);

    assert!(forks.tile.equivocates(3, 0, &[0x06; 32]));
    assert!(!forks.tile.equivocates(3, 0, &S_ROOT), "not against itself");
    assert!(!forks.tile.equivocates(3, 1, &[0x06; 32]), "another proposer");
}

#[test]
fn a_rejected_block_drops_its_orphans() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);
    buffer_orphan_idx(&mut tile, &mut gp, &mut adapter.producers, 1);
    let (parent, child) = (root_with(1, 0x00), root_with(1, 0xFF));
    assert!(tile.pending_blocks.holds(&child));

    tile.pending_blocks.reject(
        parent,
        tile.head_state_slot(),
        RejectReason::FailedTransition,
        None,
    );
    assert!(!tile.pending_blocks.holds(&child));
}

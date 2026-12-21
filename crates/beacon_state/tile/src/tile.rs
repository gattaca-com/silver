use std::{
    fmt::Debug,
    os::fd::RawFd,
    sync::Arc,
    time::{Duration, Instant},
};

use flux::{
    spine::{FluxSpine, SpineAdapter, SpineProducers},
    tile::Tile,
};
use flux_profiler::timed;
use rustc_hash::FxHashMap;
use silver_beacon_state_data::{
    B256, BeaconBlockHeader, BeaconStateOwner, BeaconStateReader, Checkpoint, CheckpointState,
    Epoch, ExecutionAddress, SLOTS_PER_EPOCH, Slot, SlotState, SpecConfig, StateId,
    bls::{self, CheckedSignature, Signature, SignatureChecker},
    hash_tree_root_block_header,
};
use silver_common::{
    BeaconApiRequest, BeaconApiResponse, BeaconStateEvent, BlockSource, BuilderBidsResponse,
    DataColumnsEvent, DataKind, EngineResp, GossipKind, GossipTopic, HeadChange, HeadRoots,
    NewGossipMsg, Origin, PayloadResolution, PayloadValidationStatus, PtcObservation, ReplayBlock,
    RequestId, RpcInbound, RpcResponse, SidecarBidResponse, SilverSpine, SyncAncestor, SyncNeed,
    SyncUpdate, TCacheError, TCacheProducer, TCacheRead, TCacheTable, TProducer, hex32, routes,
    ssz_view::{MAX_ATTESTING_INDICES, STATUS_V2_SIZE, SYNC_COMMITTEE_CONTRIBUTION_SIZE},
    ticker::{MAXIMUM_GOSSIP_CLOCK_DISPARITY, SlotTicker, TickEvent},
    typed,
};
use silver_config::{PendingBounds, SyncingConfig};
use silver_slashing::{Offence, SlashingDetection, SlashingPool};

use crate::{
    error::RejectReason,
    fork_choice::{AnchorPayload, ExecutionStatus, ForkChoice},
    ssz_hash, stf,
    tile::{
        attestation_pool::{AttestationPool, UnknownRootVotes},
        attestation_root_memo::AttestationRootMemo,
        bid_pool::BidPool,
        block_production::{BlockProduction, Proposal},
        bls_change_pool::BlsChangePool,
        envelope_arrivals::EnvelopeArrivals,
        epoch_boundary_precompute::{EpochBoundaryPrecompute, EpochTransitionJob},
        exit_pool::ExitPool,
        fork_data_roots::ForkDataRoots,
        gossip::BatchedVote,
        payload_attestation_pool::PayloadAttestationPool,
        payload_attributes::PayloadAttributes,
        payload_execution_requests::PayloadExecutionRequests,
        pending_aggregates::PendingAggregates,
        pending_blocks::{PendingBlocks, StagedVerdict},
        pending_envelopes::{BLOCK_WAIT_SLOTS, EnvelopeBlocker, PendingEnvelopes},
        precomputed_epochs::PrecomputedEpochs,
        proposer_preparations::ProposerPreparations,
        seen_aggregates::SeenAggregates,
        seen_proposer_preferences::SeenProposerPreferences,
        seen_validators::{SeenIndices, SeenValidators},
        shuffling_cache::ShufflingCache,
        sync_contribution_pool::SyncContributionPool,
    },
    weak_subjectivity::{weak_subjectivity_period_fulu, weak_subjectivity_period_gloas},
};

mod attestation_pool;
mod precomputed_epochs;
// `pub` for the crate's `attestation_root_memo` criterion bench.
pub mod attestation_root_memo;
mod bid_pool;
mod block;
mod block_production;
mod bls_change_pool;
mod envelope_arrivals;
mod epoch_boundary_precompute;
mod exit_pool;
mod finalize;
mod fork_choice;
mod fork_data_roots;
mod gossip;
mod orphan_pool;
mod payload_attestation_pool;
mod payload_attributes;
mod payload_execution_requests;
mod payload_publication;
mod pending_aggregates;
mod pending_blocks;
mod pending_envelopes;
mod proposer_preparations;
mod seen_aggregates;
mod seen_proposer_preferences;
mod seen_validators;
mod shuffling_cache;
mod slashing_detection;
mod sync_contribution_pool;
mod validator_custody;

pub use validator_custody::ValidatorCustody;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Feedback {
    Accept,
    /// `block_root` is set (only) when the reject came from a
    /// post-`body_root`/STF path in block validation, so PM can blacklist
    /// the chain.
    Reject {
        block_root: Option<B256>,
        reason: &'static str,
    },
    /// The block was added to fork choice and its status is published.
    BlockImported(B256),
    BlockKnown(B256),
    RequestParent {
        parent_root: B256,
        block_root: B256,
        scheduled: bool,
    },
    AwaitData(B256),
    AwaitParentPayload {
        parent_root: B256,
        block_root: B256,
        scheduled: bool,
    },
    Request(SyncNeed),
    Ignore,
    /// Ignored: a local message slashable against one seen on public gossip.
    Slashable(Offence),
    AlreadySeen,
    TooOld,
    Future,
}

// Manual Debug to hex-encode the `B256` roots (`B256 = [u8; 32]`, whose
// derived Debug prints a raw byte array).
impl Debug for Feedback {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Accept => f.write_str("Accept"),
            Self::BlockImported(r) => write!(f, "BlockImported(0x{})", hex32(r)),
            Self::Ignore => f.write_str("Ignore"),
            Self::Slashable(offence) => write!(f, "Slashable({offence:?})"),
            Self::AlreadySeen => f.write_str("AlreadySeen"),
            Self::TooOld => f.write_str("TooOld"),
            Self::Future => f.write_str("Future"),
            Self::Reject { block_root: Some(r), reason } => {
                write!(f, "Reject(0x{}, {reason})", hex32(r))
            }
            Self::Reject { block_root: None, reason } => write!(f, "Reject({reason})"),
            Self::RequestParent { parent_root, block_root, .. } => write!(
                f,
                "RequestParent(parent=0x{}, block=0x{})",
                hex32(parent_root),
                hex32(block_root)
            ),
            Self::AwaitData(r) => write!(f, "AwaitData(0x{})", hex32(r)),
            Self::AwaitParentPayload { parent_root, block_root, .. } => write!(
                f,
                "AwaitPayload(parent=0x{}, block=0x{})",
                hex32(parent_root),
                hex32(block_root)
            ),
            Self::Request(need) => write!(f, "Request({need:?})"),
            Self::BlockKnown(r) => write!(f, "BlockKnown(0x{})", hex32(r)),
        }
    }
}

impl Feedback {
    pub(crate) const fn reject(reason: &'static str) -> Self {
        Self::Reject { block_root: None, reason }
    }

    pub(crate) const fn reject_block(block_root: B256, reason: &'static str) -> Self {
        Self::Reject { block_root: Some(block_root), reason }
    }
}

/// Resolved once so each Status uses one fork's head metadata.
#[derive(Clone, Copy)]
struct SelectedHead {
    observation: HeadObservation,
    idx: usize,
}

/// Head changes that require a Status even without an import or slot tick.
#[derive(Clone, Copy, PartialEq, Eq)]
struct HeadObservation {
    root: B256,
    optimistic: bool,
    payload: PayloadResolution,
}

struct Votes {
    // Pinned: the tail moves as later reads in the same pass arrive.
    batch: Vec<BatchedVote>,
    prepared: Vec<(BatchedVote, gossip::PreparedVote)>,
    checker: SignatureChecker,
    checked: Vec<Option<CheckedSignature>>,
    pending: Vec<(BatchedVote, gossip::PreparedVote, CheckedSignature)>,
}

impl Votes {
    fn new() -> Self {
        Self {
            batch: Vec::with_capacity(gossip::VOTE_BATCH_CAP),
            prepared: Vec::with_capacity(gossip::VOTE_BATCH_CAP),
            checker: SignatureChecker::with_capacity(gossip::VOTE_BATCH_CAP),
            checked: Vec::with_capacity(gossip::VOTE_BATCH_CAP),
            pending: Vec::with_capacity(gossip::VOTE_BATCH_CAP),
        }
    }
}

struct AggregateBatch {
    // Pinned until the flush, like `Votes::batch`.
    batch: Vec<BatchedVote>,
    /// Index into `batch` and aggregate signature of each aggregate whose
    /// signatures joined the tile's `sig_batch`.
    pending: Vec<(usize, Signature)>,
}

impl AggregateBatch {
    fn new() -> Self {
        Self {
            batch: Vec::with_capacity(gossip::AGGREGATE_BATCH_CAP),
            pending: Vec::with_capacity(gossip::AGGREGATE_BATCH_CAP),
        }
    }
}

pub struct BeaconStateTile {
    sync_target: SyncUpdate,
    ticker: SlotTicker,

    spec: Arc<SpecConfig>,

    fork_choice: ForkChoice,
    shuffling_cache: Box<ShufflingCache>,
    events_producer: TProducer,
    gossip_bans: gossip::GossipBans,
    seen_attesters: SeenValidators,
    seen_aggregators: SeenValidators,
    seen_aggregates: SeenAggregates,
    attestation_pool: AttestationPool,
    pending_aggregates: PendingAggregates,
    unknown_root_votes: UnknownRootVotes,
    attestation_root_memo: AttestationRootMemo,
    votes: Votes,
    aggregates: AggregateBatch,
    seen_sync_msgs: [SeenValidators; silver_common::SYNC_COMMITTEE_SUBNETS],
    sync_contribution_pool: SyncContributionPool,
    proposer_preparations: ProposerPreparations,
    validator_custody: ValidatorCustody,
    default_fee_recipient: Option<ExecutionAddress>,
    payload_attributes: PayloadAttributes,
    block_production: BlockProduction,
    seen_contribution_aggregators: [SeenValidators; silver_common::SYNC_COMMITTEE_SUBNETS],
    seen_ptc: SeenValidators,
    seen_exits: SeenIndices,
    seen_bls_changes: SeenIndices,
    seen_proposer_slashings: SeenIndices,
    seen_attester_slashed: SeenIndices,
    attester_slashing_sort_buf: Vec<u64>,
    slashing_pool: SlashingPool,
    detection: SlashingDetection,
    proof_handoff_stalled: bool,
    exit_pool: ExitPool,
    bls_change_pool: BlsChangePool,
    fork_data_roots: ForkDataRoots,

    /// Canonical in-process state: finalized base + per-fork per-tier rings.
    /// Other tiles read via `state.reader()` (raw-ptr + seqlock).
    state: BeaconStateOwner,

    /// Index bundle of the canonical head's post-state.
    last_applied: StateId,

    precomputed_epochs: PrecomputedEpochs,
    boundary_precompute: EpochBoundaryPrecompute,
    epoch_transition_job: Option<EpochTransitionJob>,
    justified_balances_pending: bool,

    bootstrap_root: B256,
    last_seen_head_root: B256,
    replay_sync_gaps: bool,
    remaining_sync_gaps: Option<(usize, Slot)>,
    /// Kept separate from the reorg marker: an early Status must not hide a
    /// reorg that the end-of-loop check has yet to report.
    emitted_head: Option<HeadObservation>,
    sent_fcu: Option<[B256; 3]>,

    initial_status_emitted: bool,
    cached_fork_digest: Option<(Epoch, [u8; 4])>,

    stf_scratch: stf::StfScratch,
    /// Every BLS verification the tile runs, for blocks and for gossip alike.
    ///
    /// A block's pre-validation pass collects its signatures here, then
    /// `verify_all` runs once before pass 2 mutates state. Each gossip handler
    /// builds its own batch the same way. They share one instance for two
    /// reasons: no two of them are ever live at once, and sharing lets them
    /// reuse each other's cache of hashed signing roots.
    sig_batch: bls::SigBatch,
    pending_blocks: PendingBlocks,
    /// Gloas: payload envelopes seen before their block entered fork choice.
    pending_envelopes: PendingEnvelopes,
    /// Signature → block root.
    el_rejected_envelopes: FxHashMap<[u8; 96], B256>,
    envelope_arrivals: EnvelopeArrivals,
    /// Gload: payload bids for the current slot
    payload_bids_pool: BidPool,
    payload_execution_requests: PayloadExecutionRequests,
    payload_attestation_pool: PayloadAttestationPool,
    seen_proposer_preferences: SeenProposerPreferences,
    /// Resolved pending-buffer admission / eviction / fallback bounds.
    pending_bounds: PendingBounds,

    verify_weak_subjectivity: bool,

    // Last: acquired reads above point into it.
    reader: typed::Reader<routes::BeaconState>,
}

type Producers = <SilverSpine as FluxSpine>::Producers;

// A full sweep visits every subscribed queue before returning to ticks and
// duties.
fn gossip_budget(kind: GossipKind) -> usize {
    match kind {
        GossipKind::BeaconAttestation => gossip::VOTE_BATCH_CAP,
        GossipKind::BeaconAggregateAndProof |
        GossipKind::PayloadAttestationMessage |
        GossipKind::SyncCommittee => 16,
        GossipKind::SyncCommitteeContributionAndProof => 4,
        GossipKind::DataColumnSidecar => 0,
        _ => 1,
    }
}

impl BeaconStateTile {
    /// Builds the tile owning the checkpoint `state` (from
    /// [`BeaconState::from_checkpoint`]), seeds the anchor + fork choice, and
    /// publishes. Boots Syncing; PM flips it to `Following` once
    /// caught up to head. Wire other tiles' read handles afterwards with
    /// [`reader`](Self::reader) (valid across the publish — same allocation).
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        ticker: SlotTicker,
        spec: Arc<SpecConfig>,
        syncing: &SyncingConfig,
        tcaches: TCacheTable,
        events_producer: TProducer,
        verify_weak_subjectivity: bool,
        checkpoint: CheckpointState,
        default_fee_recipient: Option<ExecutionAddress>,
        payload_timeout: Duration,
        validator_custody: ValidatorCustody,
        surround_epochs: u8,
    ) -> Self {
        let (state, expected_root) = match checkpoint {
            CheckpointState::Trusted(state) => (state, None),
            CheckpointState::Downloaded { state, block_root } => (state, Some(block_root)),
        };
        let mut owner = BeaconStateOwner::new(state);
        let val_cap = owner.state().validators.finalized().capacity();
        let validators = owner.state().validators.finalized().validator_count();
        let detection = SlashingDetection::new(surround_epochs, validators);
        if surround_epochs > 0 {
            silver_log::info!(
                surround_epochs,
                validators,
                reserved_mib = detection.reserved_bytes() >> 20,
                "reserved surround vote history"
            );
        }
        let (anchor, anchor_header) = Self::roll_anchor(&mut owner, expected_root);
        let mut tile = Self {
            sync_target: SyncUpdate::default(),
            ticker,
            spec,
            state: owner,
            fork_choice: ForkChoice::default(),
            shuffling_cache: ShufflingCache::with_capacity(val_cap),
            events_producer,
            gossip_bans: gossip::GossipBans::default(),
            seen_attesters: SeenValidators::new(val_cap),
            seen_aggregators: SeenValidators::new(val_cap),
            seen_aggregates: SeenAggregates::new(),
            attestation_pool: AttestationPool::new(),
            pending_aggregates: PendingAggregates::new(),
            unknown_root_votes: UnknownRootVotes::new(),
            votes: Votes::new(),
            aggregates: AggregateBatch::new(),
            seen_sync_msgs: std::array::from_fn(|_| SeenValidators::new(val_cap)),
            sync_contribution_pool: SyncContributionPool::new(),
            proposer_preparations: ProposerPreparations::default(),
            validator_custody,
            default_fee_recipient,
            payload_attributes: PayloadAttributes::default(),
            block_production: BlockProduction::new(payload_timeout),
            seen_contribution_aggregators: std::array::from_fn(|_| SeenValidators::new(val_cap)),
            seen_ptc: SeenValidators::new(val_cap),
            seen_exits: SeenIndices::new(val_cap),
            seen_bls_changes: SeenIndices::new(val_cap),
            seen_proposer_slashings: SeenIndices::new(val_cap),
            seen_attester_slashed: SeenIndices::new(val_cap),
            attester_slashing_sort_buf: Vec::with_capacity(2 * MAX_ATTESTING_INDICES),
            slashing_pool: SlashingPool::default(),
            detection,
            proof_handoff_stalled: false,
            exit_pool: ExitPool::default(),
            bls_change_pool: BlsChangePool::default(),
            attestation_root_memo: AttestationRootMemo::default(),
            fork_data_roots: ForkDataRoots::default(),
            last_applied: anchor,
            precomputed_epochs: PrecomputedEpochs::default(),
            boundary_precompute: EpochBoundaryPrecompute::Idle,
            epoch_transition_job: None,
            justified_balances_pending: false,
            bootstrap_root: [0; 32],
            last_seen_head_root: [0u8; 32],
            replay_sync_gaps: false,
            remaining_sync_gaps: None,
            emitted_head: None,
            sent_fcu: None,
            initial_status_emitted: false,
            cached_fork_digest: None,
            stf_scratch: stf::StfScratch::new(val_cap),
            sig_batch: bls::SigBatch::new(),
            pending_blocks: PendingBlocks::new(&syncing.pending),
            pending_envelopes: PendingEnvelopes::new(syncing.pending.max_dc),
            el_rejected_envelopes: FxHashMap::default(),
            envelope_arrivals: EnvelopeArrivals::default(),
            payload_bids_pool: BidPool::default(),
            payload_execution_requests: PayloadExecutionRequests::default(),
            payload_attestation_pool: PayloadAttestationPool::default(),
            seen_proposer_preferences: SeenProposerPreferences::default(),
            pending_bounds: syncing.pending,
            verify_weak_subjectivity,
            reader: typed::Reader::new(tcaches),
        };
        tile.seed_anchor(anchor, anchor_header, val_cap);
        silver_log::info!("created BeaconStateTile: head_state_slot is {}", tile.head_state_slot());
        tile
    }

    pub fn open_tcaches(&mut self) -> Result<(), TCacheError> {
        self.reader.open()?;
        let mut queues = 0;
        for kind in GossipKind::ALL {
            if gossip_budget(kind) != 0 {
                queues |= kind.queue_bit();
            }
        }
        self.reader.split_queues::<routes::ControlProcessing>(None, queues);
        self.reader.split_queues::<routes::ControlGossip>(None, queues);
        // Submitted attestations and payloads are copied to ControlProcessing.
        let boundary = queues &
            !(GossipKind::BeaconAttestation.queue_bit() |
                GossipKind::ExecutionPayload.queue_bit() |
                GossipKind::ExecutionPayloadBid.queue_bit());
        self.reader.split_queues::<routes::BoundaryProcessing>(
            Some(silver_common::TileId::Control),
            boundary,
        );
        Ok(())
    }

    /// A read handle on the owned state, for wiring other tiles (lock-free
    /// seqlock reads). Valid across the anchor publish — same allocation.
    pub fn reader(&self) -> BeaconStateReader {
        self.state.reader()
    }

    pub fn head_block_root(&self) -> B256 {
        self.slot_state_at(self.last_applied).latest_block_root
    }

    pub fn fork_choice_head(&self) -> B256 {
        self.fork_choice.find_head()
    }

    /// Effective `SlotState` for a state bundle, resolved through its
    /// slot-group view (the slot tier lives in `slot_states`, keyed by
    /// `slot_idx`).
    fn slot_state_at(&self, state_id: StateId) -> &SlotState {
        self.state.state().slot_states.view(state_id.slot_idx).state()
    }

    pub fn head_state_slot(&self) -> Slot {
        self.slot_state_at(self.last_applied).slot
    }

    pub fn head_validator_count(&self) -> usize {
        self.state.state().validators.view(self.last_applied.validators_idx).count()
    }

    /// Fork-choice finalized epoch — advances only when `finalize` promotes a
    /// new base. The perf harness asserts this moved past the anchor so the
    /// replay actually exercises finalization.
    pub fn fork_choice_finalized_epoch(&self) -> u64 {
        self.fork_choice.finalized_checkpoint().epoch
    }

    /// Fork-choice finalized block root — what a restart's `seed_anchor`
    /// re-derives from the persisted checkpoint. Test/harness surface.
    pub fn fork_choice_finalized_root(&self) -> B256 {
        self.fork_choice.finalized_checkpoint().root
    }

    /// `(current_justified, finalized)` as seen by the canonical head's
    /// post-state. Reads the epoch delta if the head fork owns one; otherwise
    /// falls back to the finalized base epoch state.
    fn head_checkpoints(&self) -> (Checkpoint, Checkpoint) {
        let es = self.state.state().epoch.view_opt(self.last_applied.epoch_idx).state();
        (es.current_justified_checkpoint, es.finalized_checkpoint)
    }

    fn head_finalized_checkpoint(&self) -> Checkpoint {
        self.head_checkpoints().1
    }

    /// SSZ `hash_tree_root` of the most-recently-applied block's full
    /// BeaconState. Used by integration tests to cross-check tile-applied
    /// STF output against EF post-state vectors.
    pub fn head_state_root(&mut self) -> B256 {
        let rv = self.state.read_view(self.last_applied);
        ssz_hash::hash_tree_root_state(&rv)
    }

    /// Anchor block root. Compute on a local header copy so the state's
    /// `latest_block_header.state_root` stays `[0;32]` — the first
    /// post-bootstrap `process_slot` hashes that canonical state and a
    /// patched value would shift the result.
    fn roll_anchor(
        owner: &mut BeaconStateOwner,
        expected_root: Option<B256>,
    ) -> (StateId, BeaconBlockHeader) {
        let mut writer = owner.fresh_fork_writer();
        let rv = writer.read();
        let mut header = rv.slot.state().latest_block_header;
        if header.state_root == [0u8; 32] {
            header.state_root = ssz_hash::hash_tree_root_state(&rv);
        }
        let real_root = hash_tree_root_block_header(&header);
        if let Some(expected) = expected_root {
            assert_eq!(
                real_root,
                expected,
                "checkpoint state anchors to 0x{}, expected 0x{}",
                hex32(&real_root),
                hex32(&expected)
            );
        }
        writer.view.slot.state_mut().latest_block_root = real_root;
        (writer.commit(), header)
    }

    /// Seed fork choice from the freshly-anchored real state and publish the
    /// `anchor` — the second half of `new` for a non-stub state. (Caches are
    /// already sized for the real validator count in `new`.)
    fn seed_anchor(
        &mut self,
        anchor: StateId,
        header: BeaconBlockHeader,
        validators_capacity: usize,
    ) {
        let slot = self.state.state().slot_states.finalized_view().slot_number();

        let (block_root, anchor_payload) = {
            let rv = self.state.read_view(anchor);
            let slot_state = rv.slot.state();
            let anchor_payload = if rv.since_gloas() {
                AnchorPayload::Gloas {
                    latest_block_hash: slot_state.latest_block_hash,
                    bid_block_hash: slot_state.latest_execution_payload_bid.block_hash,
                }
            } else {
                AnchorPayload::PreGloas(slot_state.latest_execution_payload_header.block_hash)
            };
            (slot_state.latest_block_root, anchor_payload)
        };

        let trusted = Checkpoint { epoch: slot.div_ceil(SLOTS_PER_EPOCH), root: block_root };
        self.bootstrap_root = block_root;
        self.last_seen_head_root = block_root;

        // A checkpoint state can be ahead of its latest block. Peers need
        // the block's slot in Status.
        self.fork_choice = ForkChoice::init(
            trusted,
            trusted,
            header.slot,
            block_root,
            header.state_root,
            anchor_payload,
            anchor,
            validators_capacity,
            self.spec.gloas_fork_epoch,
        );

        self.state.publish_state_id(anchor);

        self.assert_within_weak_subjectivity();

        // Warm {E-1, E, E+1} shufflings and aggregates before the first
        // message, so no block or attestation pays a shuffle inline.
        let anchor_epoch = slot / SLOTS_PER_EPOCH;
        let view = self.state.read_view(anchor);
        self.shuffling_cache.protect_head(&view);
        self.shuffling_cache.precompute(&view, anchor_epoch + 1);
        self.shuffling_cache.precompute(&view, anchor_epoch);
        self.fork_choice.justified.precompute(trusted, view.validators);
    }

    fn fork_digest(&mut self) -> [u8; 4] {
        let epoch = self.ticker.current_slot() / SLOTS_PER_EPOCH;
        if let Some((cached_epoch, d)) = self.cached_fork_digest &&
            cached_epoch == epoch
        {
            return d;
        }

        let gvr = self.state.state().immutable.genesis_validators_root;
        let d = self.spec.fork_digest_at(epoch, &gvr);
        self.cached_fork_digest = Some((epoch, d));
        d
    }

    fn enr_fork_id(&mut self) -> [u8; 16] {
        let digest = self.fork_digest();
        let epoch = self.ticker.current_slot() / SLOTS_PER_EPOCH;
        self.spec.enr_fork_id(epoch, digest)
    }

    pub fn assert_within_weak_subjectivity(&mut self) {
        if !self.verify_weak_subjectivity {
            return;
        }

        let ws_period = {
            let view = self.state.read_view(self.last_applied);
            if view.since_gloas() {
                weak_subjectivity_period_gloas(&self.spec, &view, &mut self.stf_scratch.active)
            } else {
                weak_subjectivity_period_fulu(&self.spec, &view, &mut self.stf_scratch.active)
            }
        };

        let checkpoint_epoch = self.head_state_slot() / SLOTS_PER_EPOCH;
        let current_epoch = self.ticker.current_slot() / SLOTS_PER_EPOCH;
        assert!(
            current_epoch <= checkpoint_epoch + ws_period,
            "checkpoint epoch {checkpoint_epoch} is outside the weak-subjectivity period \
             ({ws_period} epochs); wall epoch {current_epoch} — refusing stale anchor \
             (override with `disable_weak_subjectivity_check = true` in the config)",
        );
    }

    fn status_payload(&mut self, head_root: B256, head_idx: usize) -> [u8; STATUS_V2_SIZE] {
        let fork_digest = self.fork_digest();
        let slot = self.fork_choice.node(head_idx).slot;
        let finalized = self.fork_choice.finalized_checkpoint();

        let earliest = finalized.epoch * SLOTS_PER_EPOCH;

        let mut buf = [0u8; STATUS_V2_SIZE];
        buf[0..4].copy_from_slice(&fork_digest);
        buf[4..36].copy_from_slice(&finalized.root);
        buf[36..44].copy_from_slice(&finalized.epoch.to_le_bytes());
        buf[44..76].copy_from_slice(&head_root);
        buf[76..84].copy_from_slice(&slot.to_le_bytes());
        buf[84..92].copy_from_slice(&earliest.to_le_bytes());
        buf
    }

    /// Slot of the last applied block, which may differ from the selected head.
    fn last_applied_block_slot(&self) -> Slot {
        self.slot_state_at(self.last_applied).latest_block_header.slot
    }

    fn selected_head(&self) -> SelectedHead {
        let root = self.fork_choice.find_head();
        let idx =
            self.fork_choice.find_node_idx(&root).expect("find_head returns a node-resident root");
        let optimistic = self.fork_choice.selected_execution_status(idx) != ExecutionStatus::Valid;
        let payload = self.fork_choice.payload_resolution(idx);
        SelectedHead { observation: HeadObservation { root, optimistic, payload }, idx }
    }

    /// Overwritten checkpoint history makes the whole root bundle unavailable;
    /// partial metadata cannot describe the head.
    fn head_roots(&self, head: SelectedHead) -> Option<HeadRoots> {
        let node = self.fork_choice.node(head.idx);
        let epoch = node.slot / SLOTS_PER_EPOCH;
        let view = self.state.read_view(node.state_id);
        let state_slot = view.slot.state().slot;
        let dependent =
            |epoch| view.block_roots.duty_dependent_root(epoch, head.observation.root, state_slot);
        Some(HeadRoots {
            state_root: node.state_root,
            previous_duty_dependent_root: dependent(epoch.saturating_sub(1))?,
            current_duty_dependent_root: dependent(epoch)?,
        })
    }

    fn sync_ancestor(&self, head: SelectedHead) -> Option<SyncAncestor> {
        let target_slot = self.sync_target.target_slot()?;
        if target_slot == 0 || self.fork_choice.node(head.idx).slot <= target_slot {
            return None;
        }
        let block_root = self.fork_choice.checkpoint_block_of(head.idx, target_slot)?;
        let idx = self.fork_choice.find_node_idx(&block_root)?;
        Some(SyncAncestor { target_slot, block_root, block_slot: self.fork_choice.node(idx).slot })
    }

    fn status_event(&mut self, head: SelectedHead) -> BeaconStateEvent {
        let curr = head.observation;
        let roots = self.head_roots(head);
        let prev = self.emitted_head.filter(|_| roots.is_some());
        let head_change = match prev {
            Some(prev) if prev.root != curr.root || prev.optimistic != curr.optimistic => {
                HeadChange::Head
            }
            Some(prev) if prev.payload != curr.payload => HeadChange::Payload,
            _ => HeadChange::None,
        };

        let node = self.fork_choice.node(head.idx);
        let view = self.state.read_view(node.state_id);
        let epoch_state = view.epoch.state();
        crate::BeaconStateCounters::HeadFinalizedEpoch.set(epoch_state.finalized_checkpoint.epoch);
        crate::BeaconStateCounters::HeadCurrentJustifiedEpoch
            .set(epoch_state.current_justified_checkpoint.epoch);
        crate::BeaconStateCounters::HeadActiveValidators.set(view.slot.active_validator_count());
        let blob_count = view.slot.state().latest_execution_payload_bid.blob_kzg_commitments.len();
        let head_ptc = PtcObservation {
            slot: node.slot,
            payload_present: self
                .envelope_arrivals
                .timely(&curr.root, self.ticker.slot_duration().as_millis() as u64),
            blob_data_available: blob_count == 0 || !self.columns_pending(&curr.root),
        };
        let epoch = node.slot / SLOTS_PER_EPOCH;
        let epoch_transition = self
            .fork_choice
            .parent(head.idx)
            .is_some_and(|parent| epoch > parent.slot / SLOTS_PER_EPOCH);
        let build_on_full = self.fork_choice.should_build_on_full(head.idx, node.slot + 1);

        BeaconStateEvent::Status {
            ssz: self.status_payload(curr.root, head.idx),
            latest_block_slot: self.last_applied_block_slot(),
            sync_ancestor: self.sync_ancestor(head),
            wall_slot: self.ticker.current_slot(),
            head_optimistic: curr.optimistic,
            enr_fork_id: self.enr_fork_id(),
            head_roots: roots,
            head_payload: curr.payload,
            head_ptc,
            build_on_full,
            head_change,
            epoch_transition,
        }
    }

    pub(super) fn publish_status(&mut self, producers: &mut Producers) {
        self.publish_selected_head(self.selected_head(), producers);
    }

    fn publish_selected_head(&mut self, head: SelectedHead, producers: &mut Producers) {
        let event = self.status_event(head);
        self.emitted_head = Some(head.observation);
        producers.produce(event);
        self.refresh_payload_preparation(producers);
        self.refresh_payload_attributes(producers);
    }

    fn serve_aggregate(
        &mut self,
        request_id: u64,
        slot: Slot,
        committee_index: u64,
        data_root: B256,
        producers: &mut Producers,
    ) {
        let aggregate = self.attestation_pool.aggregate(slot, committee_index, data_root);
        let ssz = aggregate.and_then(|aggregate| {
            let mut verifiable = false;
            let written = self
                .events_producer
                .write_with(aggregate.ssz_len(), |buffer| verifiable = aggregate.write_ssz(buffer));
            if written.is_none() {
                silver_log::error!(
                    slot,
                    committee_index,
                    "beacon_state tcache full; aggregate not served"
                );
            }
            written.filter(|_| verifiable)
        });
        producers.produce(BeaconApiResponse::AggregateAttestation { request_id, ssz });
    }

    fn serve_contribution(
        &mut self,
        request_id: u64,
        slot: Slot,
        subcommittee_index: u64,
        beacon_block_root: B256,
        producers: &mut Producers,
    ) {
        let contribution =
            self.sync_contribution_pool.contribution(slot, subcommittee_index, beacon_block_root);
        let ssz = contribution.and_then(|contribution| {
            let written =
                self.events_producer.write_with(SYNC_COMMITTEE_CONTRIBUTION_SIZE, |buffer| {
                    contribution.write_ssz(buffer.try_into().expect("reserved to size"))
                });
            if written.is_none() {
                silver_log::error!(
                    slot,
                    subcommittee_index,
                    "beacon_state tcache full; contribution not served"
                );
            }
            written
        });
        producers.produce(BeaconApiResponse::SyncCommitteeContribution { request_id, ssz });
    }

    fn record_proposer_preparations(
        &mut self,
        preparations: TCacheRead,
        producers: &mut Producers,
    ) {
        let acquired = self.reader.acquire_in::<routes::BoundaryProcessing>(preparations);
        let Ok((encoded, _)) = acquired.buffer() else {
            silver_log::error!(
                seq = acquired.seq(),
                "proposer preparations overwritten before read"
            );
            return;
        };
        let epoch = self.ticker.current_slot() / SLOTS_PER_EPOCH;
        self.proposer_preparations.record(encoded, epoch);
        self.refresh_payload_preparation(producers);
        self.refresh_payload_attributes(producers);
    }

    fn post_shufflings(&mut self, emit: impl FnMut(BeaconStateEvent)) {
        let view = self.state.read_view(self.last_applied);
        self.shuffling_cache.post_fresh(&view, &mut self.events_producer, emit);
    }

    /// Duties are served off the published state, so its shufflings go first.
    fn publish_head_state(&mut self, emit: impl FnMut(BeaconStateEvent)) {
        if !self.sync_target.is_syncing() {
            self.post_shufflings(emit);
        }
        self.state.publish_state_id(self.last_applied);
    }

    fn announce_head_change(&mut self, producers: &mut Producers) {
        let head = self.selected_head();
        self.publish_chain_change(head, producers);
        if Some(head.observation) != self.emitted_head {
            self.publish_selected_head(head, producers);
        }
        self.send_fcu_on_change(producers);
    }

    /// Returns `true` iff at least one slot was processed (so head_slot
    /// definitely advanced, and finalized may have advanced via an epoch
    /// transition along the way).
    fn on_slot_start(&mut self, target_slot: Slot, emit: impl FnMut(BeaconStateEvent)) -> bool {
        let curr_slot = self.slot_state_at(self.last_applied).slot;
        if target_slot <= curr_slot {
            return false;
        }

        let new_id = self.state_at(self.last_applied, target_slot);
        self.last_applied = new_id;
        self.shuffling_cache.protect_head(&self.state.read_view(new_id));
        self.publish_head_state(emit);
        // Empty-slot epoch transitions can advance justified/finalized in the
        // head post-state; reflect that in fork choice before finalizing.
        self.lift_checkpoints();
        self.maybe_finalize();
        true
    }

    fn state_at(&mut self, from: StateId, slot: Slot) -> StateId {
        let from = self.epoch_start_state(from, slot);
        if self.slot_state_at(from).slot == slot {
            return from;
        }
        Self::process_slots_advance(&mut self.state, &self.spec, &mut self.stf_scratch, from, slot)
    }

    /// `from` advanced to the first slot of `slot`'s epoch when `slot` is in a
    /// later one, else `from`.
    #[timed]
    fn epoch_start_state(&mut self, from: StateId, slot: Slot) -> StateId {
        let epoch = slot / SLOTS_PER_EPOCH;
        let from_state = self.slot_state_at(from);
        if epoch <= from_state.slot / SLOTS_PER_EPOCH {
            return from;
        }
        let root = from_state.latest_block_root;
        if let Some(start) = self.precomputed_epochs.find(root, epoch) {
            return start;
        }

        let (state, spec, scratch) = (&mut self.state, &self.spec, &mut self.stf_scratch);
        let start = match self.epoch_transition_job.take_if(|job| job.is_for(root, epoch)) {
            Some(job) => job.finish(state, spec, scratch),
            None => {
                Self::process_slots_advance(state, spec, scratch, from, epoch * SLOTS_PER_EPOCH)
            }
        };
        self.precomputed_epochs.insert(root, epoch, start);
        start
    }

    /// Always a child fork: `process_epoch` shifts `proposer_lookahead` in the
    /// shared epoch entry, and sibling blocks still build on `from`.
    fn process_slots_advance(
        state: &mut BeaconStateOwner,
        spec: &SpecConfig,
        scratch: &mut stf::StfScratch,
        from: StateId,
        to: Slot,
    ) -> StateId {
        let mut fork = state.apply_block_view(from);
        stf::process_slots(spec, &mut fork, to, scratch);
        fork.commit()
    }

    /// 3/4 into `slot`. Covers a boundary the block path did not reach
    /// because the epoch's last slot is empty.
    fn on_state_advance(&mut self, slot: Slot) {
        self.precompute_epoch_start(slot + 1);
    }

    /// When `slot` opens a later epoch than the head state's: its epoch start
    /// state, and on it the next epoch's shuffling. Publishing that state at
    /// the boundary posts both shufflings first, so without this the epoch
    /// transition and a full shuffle run between the tick and the publish,
    /// and next-epoch duties asked for at the boundary meet the old state.
    fn precompute_epoch_start(&mut self, slot: Slot) {
        let epoch = slot / SLOTS_PER_EPOCH;
        if epoch > self.slot_state_at(self.last_applied).slot / SLOTS_PER_EPOCH {
            self.precompute_next_epoch_shuffling(epoch);
        }
    }

    fn raise_validator_custody(&mut self, from_slot: Slot, producers: &mut Producers) {
        let view = self.state.read_view(self.last_applied);
        let finalized = view.validators.finalized();
        let balances = self
            .proposer_preparations
            .validator_indices()
            .map(|index| finalized.effective_balance(index as usize).unwrap_or(0));
        if let Some(event) = self.validator_custody.raise(balances, from_slot) {
            producers.produce(event);
        }
    }

    fn on_fc_lookahead(&mut self, _slot: Slot) {
        // Pre-emptive get_head for next slot.
        // TODO: self.get_head() and cache result
    }

    /// Per-slot fork-choice tick (spec `on_tick_per_slot`): advance the head
    /// state across empty slots, then run the fork-choice tick. Returns whether
    /// a state advance occurred.
    fn slot_tick(&mut self, slot: Slot, producers: &mut Producers) -> bool {
        let advanced = self.on_slot_start(slot, |event| producers.produce(event));
        if advanced {
            // Head-derived epoch, never the wall clock (wall-clock epochs
            // diverge from the head during sync and poison the cache).
            // Covers epochs with no blocks, where no post-apply hook fired.
            let state_epoch = self.slot_state_at(self.last_applied).slot / SLOTS_PER_EPOCH;
            self.precompute_next_epoch_shuffling(state_epoch);
        }
        self.fork_choice_tick(|event| producers.produce(event));
        let floor = slot.saturating_sub(1);
        let inclusion_floor = (slot / SLOTS_PER_EPOCH).saturating_sub(1) * SLOTS_PER_EPOCH;
        self.attestation_pool.prune_before(inclusion_floor);
        // Block `slot` packs slot `slot - 1` member by member; older singles
        // only as their committee's sum.
        self.attestation_pool.collapse_before(floor);
        self.pending_aggregates.on_slot(slot);
        self.unknown_root_votes.on_slot(slot);
        self.sync_contribution_pool.prune_before(floor);
        self.payload_attestation_pool.prune_before(floor);
        self.seen_aggregates.prune_before(floor);
        self.attestation_root_memo.prune_before(floor);
        self.payload_bids_pool.on_slot(slot);
        self.seen_proposer_preferences.on_slot(slot);
        self.envelope_arrivals.on_slot(slot);
        if slot.is_multiple_of(SLOTS_PER_EPOCH) {
            self.raise_validator_custody(slot + SLOTS_PER_EPOCH, producers);
            self.proposer_preparations.prune(slot / SLOTS_PER_EPOCH);
        }
        advanced
    }

    fn handle_engine_response(&mut self, eng_resp: EngineResp, producers: &mut Producers) {
        match eng_resp {
            EngineResp::NewPayload(r) => {
                match self.pending_blocks.on_payload_verdict(&r.block_root, r.status) {
                    StagedVerdict::Rejected(source) => {
                        silver_log::warn!(
                            block = hex32(&r.block_root),
                            "EL rejected a staged block; dropped"
                        );
                        producers.produce(BeaconStateEvent::BlockRejected {
                            block_root: r.block_root,
                            source,
                        });
                    }
                    StagedVerdict::Kept => {}
                    StagedVerdict::NotStaged => {
                        let forged = r.rejects_body() &&
                            self.pending_envelopes.awaits_verdict(&r.block_root);
                        let verdict = EnvelopeBlocker::Verdict(r.block_root);
                        let envelope = self.pending_envelopes.unblock(verdict, producers);
                        match r.status {
                            _ if forged => {
                                if let Some(envelope) = &envelope {
                                    self.refetch_forged_envelope(r.block_root, envelope, producers);
                                }
                                return;
                            }
                            PayloadValidationStatus::Refused => {
                                if let Some(envelope) = &envelope {
                                    self.remember_el_rejected_envelope(r.block_root, envelope);
                                }
                                return;
                            }
                            PayloadValidationStatus::Unanswered => {
                                if let Some(envelope) = envelope {
                                    self.pending_envelopes.park_unanswered(
                                        r.block_root,
                                        envelope,
                                        producers,
                                    );
                                }
                                return;
                            }
                            _ => {}
                        }
                        self.on_payload_verdict(
                            &r.block_root,
                            r.latest_valid_hash,
                            r.status,
                            |event| producers.produce(event),
                        );
                        match envelope {
                            Some(envelope) => self.on_envelope_verdict(
                                r.block_root,
                                envelope,
                                r.status,
                                producers,
                            ),
                            None if r.status == PayloadValidationStatus::Valid => {
                                self.promote_unknown_root_votes(producers)
                            }
                            None => {}
                        }
                    }
                }
            }
            EngineResp::Fcu(r) => {
                self.on_payload_verdict(&r.block_root, r.latest_valid_hash, r.status, |event| {
                    producers.produce(event)
                });
                if r.status == PayloadValidationStatus::Valid {
                    self.promote_unknown_root_votes(producers);
                }
            }
            EngineResp::PreparePayload(r) => self.on_payload_prepared(r, producers),
            EngineResp::GetPayload(r) => self.on_payload(r, producers),
            // EL-mempool blob fetch. Belongs to the storage tile (it owns
            // column validation/availability), not here; see the TODO at its
            // column-request path.
            EngineResp::GetBlobs(_) => {}
        }
    }

    fn syncing_loop(&mut self, adapter: &mut SpineAdapter<SilverSpine>) {
        self.consume_shared(adapter);

        self.consume_gossip(adapter, |tile, m, producers| {
            silver_log::trace!(
                topic = ?m.topic,
                p2p_peer = ?m.stream_id.peer(),
                staged_len = tile.pending_blocks.staged_len(),
                head_slot = tile.head_state_slot(),
                "gossip dropped: BeaconState in Syncing mode"
            );
            tile.discard_gossip(&m);
            Self::local_verdict(&m, Feedback::Ignore, producers);
        });
    }

    fn following_loop(&mut self, adapter: &mut SpineAdapter<SilverSpine>) {
        self.consume_shared(adapter);

        match self.ticker.tick() {
            TickEvent::SlotStart(slot) => {
                self.expire_orphans(slot, &mut adapter.producers);
                self.pending_envelopes
                    .drop_signed_before((slot + 1).saturating_sub(BLOCK_WAIT_SLOTS));
                self.block_production.prune_before(slot, &mut adapter.producers);
                let prev_head = self.fork_choice.find_head();
                let advanced = self.slot_tick(slot, &mut adapter.producers);
                if advanced || self.fork_choice.find_head() != prev_head {
                    self.publish_status(&mut adapter.producers);
                }
            }
            TickEvent::AnnouncePayload(slot) => {
                self.announce_payload_attributes(slot + 1, &mut adapter.producers)
            }
            TickEvent::StateAdvance(slot) => self.on_state_advance(slot),
            TickEvent::ForkChoiceLookahead(slot) => self.on_fc_lookahead(slot),
            TickEvent::PreparePayload(slot) => {
                self.prepare_or_announce_payload(slot + 1, &mut adapter.producers)
            }
            TickEvent::None => {}
        }
        self.expire_payload_waits(&mut adapter.producers);

        adapter.consume(|request: BeaconApiRequest, producers| match request {
            BeaconApiRequest::PublishPayloadEnvelope {
                request_id,
                ssz,
                blob_data_included,
                validation,
            } => {
                self.publish_payload_envelope(
                    request_id,
                    ssz,
                    blob_data_included,
                    validation,
                    producers,
                );
            }
            BeaconApiRequest::PublishBlock { ssz, hashed_body: Some(body), .. } => {
                self.hold_submitted_body(ssz, body)
            }
            BeaconApiRequest::AggregateAttestation {
                request_id,
                slot,
                committee_index,
                data_root,
            } => self.serve_aggregate(request_id, slot, committee_index, data_root, producers),
            BeaconApiRequest::SyncCommitteeContribution {
                request_id,
                slot,
                subcommittee_index,
                beacon_block_root,
            } => self.serve_contribution(
                request_id,
                slot,
                subcommittee_index,
                beacon_block_root,
                producers,
            ),
            BeaconApiRequest::ProposerPreparations { preparations } => {
                self.record_proposer_preparations(preparations, producers)
            }
            BeaconApiRequest::PayloadAttributesWanted(wanted) => {
                self.set_payload_attributes_wanted(wanted, producers)
            }
            BeaconApiRequest::ExecutionPayloadEnvelope { request_id, slot, beacon_block_root } => {
                let envelope = self.local_payload_envelope(slot, &beacon_block_root);
                producers
                    .produce(BeaconApiResponse::ExecutionPayloadEnvelope { request_id, envelope });
            }
            BeaconApiRequest::ProduceBlock {
                request_id,
                slot,
                randao_reveal,
                graffiti,
                bid_policy,
                builder_config_hash,
            } => {
                let parent_root = self.head_block_root();
                let proposal = Proposal {
                    slot,
                    parent_root,
                    randao_reveal,
                    graffiti,
                    bid_policy,
                    builder_config_hash,
                };
                self.produce_block(request_id, proposal, producers)
            }
            _ => {}
        });

        self.consume_gossip(adapter, Self::on_gossip);
        self.publish_slashings(&mut adapter.producers);

        self.post_shufflings(|event| adapter.producers.produce(event));

        let head = self.state.read_view(self.last_applied);
        let signatures = &mut self.stf_scratch.deposit_signatures;
        if signatures.verify_before_gloas(self.spec.gloas_fork_epoch, &head) {
            adapter.mark_work();
        }
    }

    fn consume_gossip(
        &mut self,
        adapter: &mut SpineAdapter<SilverSpine>,
        mut handle: impl FnMut(&mut Self, NewGossipMsg, &mut Producers),
    ) {
        let mut undrained = 0;
        for kind in GossipKind::ALL {
            let budget = gossip_budget(kind);
            if budget != 0 {
                undrained |=
                    kind.consume(adapter, budget, |m, producers| handle(self, m, producers));
            }
        }
        self.flush_votes(&mut adapter.producers);
        self.flush_aggregates(&mut adapter.producers);
        self.reader.free_except(undrained);
    }

    /// Votes and aggregates may be verified independently. Flush before a
    /// later operation can observe their effects.
    fn on_gossip(&mut self, m: NewGossipMsg, producers: &mut Producers) {
        if self.gossip_bans.contains(&m) {
            self.discard_gossip(&m);
            return;
        }
        match m.topic {
            GossipTopic::BeaconAttestation(_) |
            GossipTopic::SyncCommittee(_) |
            GossipTopic::PayloadAttestationMessage => return self.defer_vote(m, producers),
            GossipTopic::BeaconAggregateAndProof => return self.defer_aggregate(m, producers),
            GossipTopic::SyncCommitteeContributionAndProof => {}
            _ => self.flush_aggregates(producers),
        }
        self.flush_votes(producers);
        self.handle_gossip(m.ssz, m, false, producers);
    }

    fn consume_shared(&mut self, adapter: &mut SpineAdapter<SilverSpine>) {
        adapter.consume(|target: SyncUpdate, producers| self.on_sync_update(target, producers));

        adapter.consume(|m: RpcInbound, producers| self.on_rpc_inbound(m, producers));

        adapter.consume(|m: DataColumnsEvent, producers| {
            if let DataColumnsEvent::Available { block_root, slot } = m {
                self.handle_data_columns_available(block_root, slot, producers);
            }
        });

        adapter.consume(|eng_resp: EngineResp, producers| {
            self.handle_engine_response(eng_resp, producers);
        });

        adapter.consume(|answer: SidecarBidResponse, producers| {
            self.on_sidecar_bid(answer, producers);
        });

        adapter.consume(|answer: BuilderBidsResponse, producers| {
            self.on_builder_bids(answer, producers);
        });

        adapter.consume(|m: ReplayBlock, producers| self.on_replay(m, producers));
    }

    fn on_sync_update(&mut self, target: SyncUpdate, producers: &mut Producers) {
        if target.is_syncing() != self.sync_target.is_syncing() {
            silver_log::info!(from = ?self.sync_target, to = ?target, "BeaconState mode transition");
        }
        // Wait until the batch has finished pruning fork choice before
        // starting a walk that can continue into the next pass.
        self.replay_sync_gaps =
            target.is_syncing() && (self.replay_sync_gaps || target != self.sync_target);
        self.sync_target = target;
        // A batch can cross the target before Control's selection reaches us.
        if let Some(slot) = target.target_slot().filter(|&s| s != 0) {
            let head = self.selected_head();
            if self.fork_choice.node(head.idx).slot > slot {
                self.publish_selected_head(head, producers);
            }
        }
        if !self.da_required() {
            let dropped = self.pending_blocks.drop_all_staged();
            if dropped > 0 {
                silver_log::warn!(dropped, "staged blocks dropped: chasing a finalized target");
            }
            self.release_envelopes_awaiting_columns(producers);
        }
    }

    fn on_rpc_inbound(&mut self, m: RpcInbound, producers: &mut Producers) {
        let RpcInbound::Response(rsp) = m else { return };
        let id = RequestId::from(rsp.application_id);
        let stream_id = rsp.stream_id;
        match rsp.response {
            RpcResponse::BeaconBlock { fork_digest: _, ssz }
                if id.is(DataKind::Block, Origin::Live) =>
            {
                silver_log::debug!(?stream_id, "received beacon block over rpc");
                let Some(acquired) = rsp.acquire(ssz, &mut self.reader, |e| producers.produce(e))
                else {
                    return
                };
                self.handle_rpc_block(
                    stream_id,
                    typed::Pin::<routes::PayloadCaches, _>::from(acquired).into(),
                    false,
                    producers,
                );
            }
            RpcResponse::ExecutionPayloadEnvelope { fork_digest: _, ssz }
                if id.is(DataKind::Envelope, Origin::Live) =>
            {
                let Some(acquired) = rsp.acquire(ssz, &mut self.reader, |e| producers.produce(e))
                else {
                    return
                };
                match acquired.buffer() {
                    Ok((data, _)) => {
                        self.handle_execution_payload_envelope(
                            typed::Pin::<routes::PayloadCaches, _>::from(acquired.clone()).into(),
                            data,
                            BlockSource::Rpc,
                            producers,
                        );
                    }
                    Err(e) => silver_log::error!(
                        ?e,
                        seq = acquired.seq(),
                        "rpc envelope buffer acquire failed"
                    ),
                }
            }
            _ => {}
        }
    }

    /// Replay an on-disk block stream (no EL notify / producer events), then
    /// emit completion status on `Done`.
    fn on_replay(&mut self, m: ReplayBlock, producers: &mut Producers) {
        match m {
            ReplayBlock::Block { ssz } => {
                self.replay_block(ssz, |event| producers.produce(event));
            }
            ReplayBlock::Envelope { ssz } => {
                self.replay_envelope(ssz, |event| producers.produce(event));
            }
            ReplayBlock::Done => {
                producers.produce(BeaconStateEvent::ReplayComplete);
                self.publish_status(producers);
            }
        }
    }
}

/// EF `fork_choice`/`sync` vector harness API: thin gated wrappers over the
/// private production methods.
#[cfg(feature = "ef_tests")]
impl BeaconStateTile {
    pub fn ef_fork_choice(&self) -> &ForkChoice {
        &self.fork_choice
    }

    pub fn ef_tick(&mut self, since_genesis_ms: u64) {
        self.ticker.set_since_genesis_ms(since_genesis_ms);
        self.fork_choice_tick(|_| {});
    }

    pub fn ef_apply_block(&mut self, ssz: &[u8]) -> Option<B256> {
        match self.try_apply_block(ssz, |_| {}) {
            Feedback::BlockImported(r) => Some(r),
            _ => None,
        }
    }

    pub fn ef_apply_attestation(&mut self, ssz: &[u8]) {
        self.apply_attestation(ssz);
        self.recompute_head(|_| {});
    }

    pub fn ef_apply_attester_slashing(&mut self, ssz: &[u8]) {
        if self.handle_attester_slashing(ssz) == Feedback::Accept {
            self.recompute_head(|_| {});
        }
    }

    pub fn ef_apply_execution_payload(&mut self, ssz: &[u8]) -> bool {
        // EF vectors have no execution client: validate against the committed bid
        // and mark the payload valid synchronously (production notifies the EL).
        let Some(block_root) = self.ef_processable_envelope(ssz) else { return false };
        self.mark_envelope_verified(block_root, ssz);
        self.fork_choice.on_payload_valid(&block_root);
        self.recompute_head(|_| {});
        true
    }

    fn ef_processable_envelope(&self, ssz: &[u8]) -> Option<B256> {
        match self.validate_execution_payload_envelope(ssz) {
            gossip::EnvelopeCheck::Ready { block_root, .. } => Some(block_root),
            gossip::EnvelopeCheck::AwaitBlock(_) |
            gossip::EnvelopeCheck::Ignore |
            gossip::EnvelopeCheck::Reject => None,
        }
    }

    pub fn ef_apply_payload_attestation(&mut self, ssz: &[u8]) -> bool {
        match self.prepare_ptc(ssz) {
            Ok(p) => {
                let Some(signature) = CheckedSignature::parse(&p.signature) else {
                    return false;
                };
                self.commit_ptc(&p, &signature);
                self.recompute_head(|_| {});
                true
            }
            Err(_) => false,
        }
    }

    /// The production verdict path minus the staged-block and envelope
    /// branches, which EF setups never reach.
    pub fn ef_payload_verdict(
        &mut self,
        block_root: B256,
        status: PayloadValidationStatus,
        latest_valid_hash: Option<B256>,
    ) {
        if matches!(
            self.pending_blocks.on_payload_verdict(&block_root, status),
            StagedVerdict::NotStaged
        ) {
            self.on_payload_verdict(&block_root, latest_valid_hash, status, |_| {});
        }
    }

    /// A setup block the vector declares failed: recorded as a failed
    /// transition, as importing it would.
    pub fn ef_mark_block_failed(&mut self, block_root: B256, slot: Slot) {
        self.pending_blocks.reject(block_root, slot, RejectReason::FailedTransition);
    }

    /// An envelope seen on gossip and verified against its bid, with the EL
    /// verdict still outstanding (`ef_payload_verdict` delivers it).
    pub fn ef_receive_execution_payload(&mut self, ssz: &[u8]) -> bool {
        let Some(block_root) = self.ef_processable_envelope(ssz) else { return false };
        self.mark_envelope_verified(block_root, ssz);
        self.recompute_head(|_| {});
        true
    }

    pub fn ef_set_finalized_checkpoint(&mut self, cp: Checkpoint) {
        self.fork_choice.lift_finalized(cp);
        self.recompute_head(|_| {});
    }

    /// Overwrites `block_root`'s post-state `finalized_checkpoint` in a new
    /// epoch entry; siblings sharing the old entry keep theirs.
    pub fn ef_set_state_finalized_checkpoint(&mut self, block_root: &B256, cp: Checkpoint) {
        let old = self.ef_state_of(block_root);
        let epoch_idx = {
            let mut g = self.state.write();
            let mut w = g.epoch.roll_inheriting(old.epoch_idx);
            w.state_mut().finalized_checkpoint = cp;
            w.commit()
        };
        self.ef_replace_state(block_root, StateId { epoch_idx: Some(epoch_idx), ..old });
    }

    /// Overwrites `block_root`'s post-state committed bid `gas_limit` in a
    /// child fork.
    pub fn ef_set_state_bid_gas_limit(&mut self, block_root: &B256, gas_limit: u64) {
        let mut fork = self.state.apply_block_view(self.ef_state_of(block_root));
        fork.view.slot.state_mut().latest_execution_payload_bid.gas_limit = gas_limit;
        let new = fork.commit();
        self.ef_replace_state(block_root, new);
    }

    pub fn ef_set_block_timely(&mut self, block_root: &B256, timely: bool) {
        let idx = self.fork_choice.find_node_idx(block_root).expect("block in fork choice");
        self.fork_choice.nodes[idx].timely = timely;
    }

    fn ef_state_of(&self, block_root: &B256) -> StateId {
        let idx = self.fork_choice.find_node_idx(block_root).expect("block in fork choice");
        self.fork_choice.node(idx).state_id
    }

    fn ef_replace_state(&mut self, block_root: &B256, new: StateId) {
        let idx = self.fork_choice.find_node_idx(block_root).expect("block in fork choice");
        let state_id = &mut self.fork_choice.nodes[idx].state_id;
        let old = *state_id;
        *state_id = new;
        if self.last_applied == old {
            self.last_applied = new;
        }
    }

    /// The `beacon_block` gossip verdict: precheck plus proposer signature,
    /// which is what production relays on.
    pub fn ef_gossip_block(&mut self, ssz: &[u8]) -> Feedback {
        match self.admit_block(ssz, BlockSource::Gossip, false) {
            Ok(_) => Feedback::Accept,
            Err(err) => err.feedback(),
        }
    }

    pub fn ef_gossip_attestation(&mut self, ssz: &[u8], subnet: u64) -> Feedback {
        self.handle_attestation(ssz, subnet)
    }

    pub fn ef_gossip_aggregate_and_proof(&mut self, ssz: &[u8]) -> Feedback {
        self.handle_aggregate_and_proof(ssz, false)
    }

    pub fn ef_gossip_voluntary_exit(&mut self, ssz: &[u8]) -> Feedback {
        self.handle_voluntary_exit(ssz)
    }

    pub fn ef_gossip_proposer_slashing(&mut self, ssz: &[u8]) -> Feedback {
        self.handle_proposer_slashing(ssz)
    }

    pub fn ef_gossip_attester_slashing(&mut self, ssz: &[u8]) -> Feedback {
        self.handle_attester_slashing(ssz)
    }

    pub fn ef_gossip_bls_to_execution_change(&mut self, ssz: &[u8]) -> Feedback {
        self.handle_bls_to_execution_change(ssz)
    }

    pub fn ef_gossip_sync_contribution(&mut self, ssz: &[u8]) -> Feedback {
        self.handle_sync_contribution(ssz)
    }

    /// The gossip envelope path minus the EL round-trip and the spine.
    pub fn ef_gossip_execution_payload(&mut self, ssz: &[u8]) -> Feedback {
        match self.validate_execution_payload_envelope(ssz) {
            gossip::EnvelopeCheck::Ready { block_root, .. } => {
                if self.fork_choice.is_payload_verified(&block_root) {
                    return Feedback::AlreadySeen;
                }
                if !gossip::envelope_block_hash_matches(ssz) {
                    return Feedback::reject("envelope block hash");
                }
                self.mark_envelope_verified(block_root, ssz);
                self.recompute_head(|_| {});
                Feedback::Accept
            }
            gossip::EnvelopeCheck::AwaitBlock(block_root)
                if self.pending_blocks.failed_transition(&block_root) =>
            {
                Feedback::reject("envelope block failed validation")
            }
            gossip::EnvelopeCheck::AwaitBlock(_) | gossip::EnvelopeCheck::Ignore => {
                Feedback::Ignore
            }
            gossip::EnvelopeCheck::Reject => Feedback::reject("envelope invalid"),
        }
    }
}

impl Tile<SilverSpine> for BeaconStateTile {
    fn on_attach(&mut self, adapter: &mut SpineAdapter<SilverSpine>) {
        // Control can publish before this tile's thread attaches.
        for kind in GossipKind::ALL {
            if gossip_budget(kind) != 0 {
                kind.subscribe(adapter);
            }
        }
        adapter.subscribe_broadcast::<SyncUpdate>();
        adapter.subscribe_broadcast::<ReplayBlock>();
        // Read only once Following; requests made while syncing must wait.
        adapter.subscribe_broadcast::<BeaconApiRequest>();
    }

    fn wait_sources(&mut self, _fds: &mut Vec<RawFd>) -> Option<Instant> {
        if !self.sync_target.is_syncing() {
            return Some(self.ticker.next_tick_at());
        }
        // Only following_loop advances the ticker; unanswered envelopes are
        // still resent each slot.
        let (_, slot_start) = self.ticker.current_slot_start();
        Some(slot_start + self.ticker.slot_duration())
    }

    fn try_init(&mut self, adapter: &mut SpineAdapter<SilverSpine>) -> bool {
        self.open_tcaches().expect("tcache wiring");
        self.bls_change_pool.with_producer(&adapter.producers);
        self.exit_pool.with_producer(&adapter.producers);
        self.slashing_pool.with_producer(adapter.producers.beacon_events);
        true
    }

    fn loop_body(&mut self, adapter: &mut SpineAdapter<SilverSpine>) {
        let wall_slot = self.ticker.current_slot();
        self.gossip_bans.advance(wall_slot);
        self.events_producer.loop_start();
        self.resend_unanswered_envelopes(wall_slot, &mut adapter.producers);
        // Finish a deep branch change before any new input can prune or replace its
        // nodes.
        if let Some((idx, floor)) = self.remaining_sync_gaps.take() {
            self.remaining_sync_gaps = self.publish_sync_gaps(idx, floor, &mut adapter.producers);
            adapter.mark_work();
            return;
        }
        if !self.initial_status_emitted {
            silver_log::info!("producing initial status");
            self.publish_status(&mut adapter.producers);
            self.initial_status_emitted = true;
        }

        if !self.sync_target.is_syncing() {
            self.following_loop(adapter)
        } else {
            self.syncing_loop(adapter)
        }

        if self.fork_choice.take_head_moved() || self.replay_sync_gaps {
            self.announce_head_change(&mut adapter.producers);
            if self.remaining_sync_gaps.is_some() {
                adapter.mark_work();
            }
        }

        if self.boundary_precompute_step() || self.justified_balances_step() {
            adapter.mark_work();
        }
    }
}

/// Parsed view over a SignedAggregateAndProof gossip message.

#[cfg(test)]
mod tests;

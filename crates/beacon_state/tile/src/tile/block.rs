use flux::spine::SpineProducers;
use flux_profiler::timed;
use silver_beacon_state_data::{
    B256, BeaconBlockHeader, BodyFork, BodyOffsets, Checkpoint, Epoch, FAR_FUTURE_EPOCH,
    ForkWriter, SLOTS_PER_EPOCH, ShufflingId, Slot, StateId, StateReadView, StateView, bls,
    hash_tree_root_block_header,
};
use silver_common::{
    BeaconStateEvent, BlockSource, BlockStage, EngineFcuReq, EngineNewPayloadReq, EngineReq,
    SyncNeed, TCacheRead, hex32,
    routes::{BlockPin, BlockRead, EnvelopePin, PayloadCaches, StorageDelivery},
    ssz_hash::{BlockFork, HashedBody},
    ssz_view::{self, SignedBeaconBlockView, SignedExecutionPayloadEnvelopeView},
    typed::Read,
};

use super::{
    BeaconStateTile, Feedback, MAXIMUM_GOSSIP_CLOCK_DISPARITY, Producers, gossip::EnvelopeCheck,
    pending_blocks::BlockBlocker, pending_envelopes::EnvelopeArrival,
};
use crate::{
    Error,
    error::{BlockError, PrecheckError, RejectReason},
    fork_choice::{BlockImport, ExecutionStatus, ForkChoiceNode, PayloadStatus},
    stf::{self, BlockInput},
};

/// Fulu proposer selection via `proposer_lookahead`, fixed at the state's
/// prior epoch boundary. `None` outside its current and next epoch.
pub(super) fn lookahead_proposer(rv: &StateView<'_>, block_slot: Slot) -> Option<u64> {
    let state_epoch = rv.slot.slot_number() / SLOTS_PER_EPOCH;
    let lookahead_idx = block_slot.checked_sub(state_epoch * SLOTS_PER_EPOCH)?;
    rv.epoch.proposer_at(lookahead_idx as usize)
}

/// Whether some descendant of `base` lets validator `index` propose at `epoch`.
/// An activation `base` has not assigned yet waits out `max_seed_lookahead`.
fn can_propose_at(base: &StateView<'_>, max_seed_lookahead: u64, index: u64, epoch: Epoch) -> bool {
    let index = index as usize;
    let validators = &base.validators;
    let mut activation_epoch = FAR_FUTURE_EPOCH;
    if index < validators.count() {
        if validators.is_slashed(index) || validators.exit_epoch(index) <= epoch {
            return false;
        }
        activation_epoch = validators.activation_epoch(index);
    }
    if activation_epoch == FAR_FUTURE_EPOCH {
        activation_epoch = base.slot.current_epoch() + 1 + max_seed_lookahead;
    }
    activation_epoch <= epoch
}

pub(super) struct ParsedBlock {
    pub(super) header: BeaconBlockHeader,
    pub(super) block_root: B256,
    pub(super) has_data_columns: bool,
    pub(super) parent_state_id: StateId,
    pub(super) fork: BlockFork,
    pub(super) parent_payload_status: PayloadStatus,
}

pub(super) struct AppliedBlock {
    id: StateId,
    justified: Checkpoint,
    unrealized: (Checkpoint, Checkpoint),
    execution_block_hash: B256,
    bid_block_hash: B256,
    votes: stf::BlockVotes,
}

impl AppliedBlock {
    /// Snapshots what the import reads off the live fork, then commits it.
    pub(super) fn commit(
        fork: ForkWriter<'_>,
        header: &BeaconBlockHeader,
        block_fork: BlockFork,
        votes: stf::BlockVotes,
    ) -> Self {
        let es = fork.epoch_view().state();
        let justified = es.current_justified_checkpoint;
        // Spec `compute_pulled_up_tip`: the j/f this post-state would realize at
        // its epoch boundary, read-only on the live view.
        let unrealized = stf::unrealized_checkpoints(&fork.view, es, header.slot / SLOTS_PER_EPOCH);
        let slot_state = fork.view.slot.state();
        let execution_block_hash = if block_fork.since_gloas() {
            slot_state.latest_block_hash
        } else {
            slot_state.latest_execution_payload_header.block_hash
        };
        let bid_block_hash = slot_state.latest_execution_payload_bid.block_hash;

        Self {
            id: fork.commit(),
            justified,
            unrealized,
            execution_block_hash,
            bid_block_hash,
            votes,
        }
    }

    pub(super) fn state_id_mut(&mut self) -> &mut StateId {
        &mut self.id
    }

    /// Gwei.
    pub(super) fn proposer_reward(&self) -> u64 {
        self.votes.proposer_reward
    }
}

/// A block whose post-state is committed but which waits for its data columns
/// before entering fork choice. The pin keeps its bytes until import.
pub(super) struct StagedBlock {
    pub(super) parsed: ParsedBlock,
    applied: AppliedBlock,
    pub(super) ssz: BlockPin,
    pub(super) source: BlockSource,
    pub(super) el_valid: bool,
}

impl StagedBlock {
    pub(super) fn state_id_mut(&mut self) -> &mut StateId {
        &mut self.applied.id
    }

    #[cfg(test)]
    pub(super) fn with_state_id(
        parsed: ParsedBlock,
        id: StateId,
        ssz: BlockPin,
        source: BlockSource,
        votes: stf::BlockVotes,
    ) -> Self {
        let applied = AppliedBlock {
            id,
            justified: Checkpoint::default(),
            unrealized: Default::default(),
            execution_block_hash: [0u8; 32],
            bid_block_hash: [0u8; 32],
            votes,
        };
        Self { parsed, applied, ssz, source, el_valid: false }
    }
}

/// The first wall slot at which a remote source may have another distant
/// proposer computed, whatever its keys and peers.
#[derive(Default)]
pub(super) struct DistantPace {
    gossip: Slot,
    rpc: Slot,
}

impl DistantPace {
    /// Charges `source` for crossing `epochs` boundaries, if it may.
    fn admit(&mut self, source: BlockSource, wall_slot: Slot, epochs: u64) -> bool {
        const EPOCHS_PER_EXTRA_SLOT: u64 = 8;
        let next_slot = match source {
            BlockSource::Gossip => &mut self.gossip,
            BlockSource::Rpc => &mut self.rpc,
            BlockSource::LocalGossip => return true,
        };
        if wall_slot < *next_slot {
            return false;
        }
        *next_slot = wall_slot + 1 + epochs / EPOCHS_PER_EXTRA_SLOT;
        true
    }
}

impl BeaconStateTile {
    pub fn try_apply_block(&mut self, data: &[u8], emit: impl FnMut(BeaconStateEvent)) -> Feedback {
        match self.admit_block(data, None, false) {
            Ok(parsed) => {
                let feedback = self.apply_and_import(parsed, data, None, emit);
                self.maybe_finalize();
                feedback
            }
            Err(err) => err.feedback(),
        }
    }

    /// The timer spans the post-publication work too, so it is not the
    /// tick-to-attestable latency.
    #[timed]
    pub(super) fn apply_block(
        &mut self,
        data: &[u8],
        ssz: &BlockPin,
        source: BlockSource,
        pre_verified: bool,
        producers: &mut Producers,
        mut send_gossip: impl FnMut(B256, &mut Producers),
    ) -> Feedback {
        if let Err(e) = Self::check_block_size(data) {
            silver_log::warn!(?source, "{e}");
            return e.feedback();
        }

        let slot = SignedBeaconBlockView::slot(data);
        let parsed = match self.admit_block(data, Some(source), pre_verified) {
            Ok(parsed) => {
                send_gossip(parsed.block_root, producers);
                parsed
            }
            Err(PrecheckError::AwaitingData { block_root }) => {
                if matches!(source, BlockSource::Rpc) {
                    self.emit_block_received(
                        data,
                        block_root,
                        BlockStage::AwaitData,
                        source,
                        producers,
                    );
                }
                return Feedback::AwaitData(block_root);
            }
            Err(e) => {
                let f = e.feedback();
                if let Feedback::BlockKnown(block_root) = f {
                    self.emit_block_received(
                        data,
                        block_root,
                        BlockStage::AlreadyKnown,
                        source,
                        producers,
                    );
                    producers.produce(BeaconStateEvent::PersistBlock {
                        ssz: ssz.to_read(),
                        source,
                        slot,
                        block_root,
                    });
                }
                return f;
            }
        };

        let waits_for_columns = self.waits_for_columns(&parsed);
        if waits_for_columns && self.pending_blocks.staged_len() >= self.pending_bounds.max_dc {
            silver_log::warn!(
                block = hex32(&parsed.block_root),
                "too many blocks awaiting data availability; dropped"
            );
            return Feedback::Ignore;
        }

        if !parsed.fork.since_gloas() {
            let Some(payload) = ssz.try_to_read::<PayloadCaches>() else {
                silver_log::error!(
                    ?source,
                    slot,
                    "pre-Gloas block outside the engine's payload caches"
                );
                return Feedback::Ignore;
            };
            producers.produce(EngineReq::NewPayload(EngineNewPayloadReq {
                data: payload,
                block_root: parsed.block_root,
                slot,
                block_source: source,
            }));
        }

        let block_root = parsed.block_root;
        let hold = waits_for_columns.then(|| (ssz.clone(), source));
        let f = self.apply_and_import(parsed, data, hold, |event| producers.produce(event));
        match f {
            Feedback::BlockImported(_) => {
                self.announce_imported(block_root, slot, data, ssz.to_read(), source, producers)
            }
            Feedback::AwaitData(_) => {
                self.emit_block_received(data, block_root, BlockStage::AwaitData, source, producers)
            }
            Feedback::Reject { .. } => {
                producers.produce(BeaconStateEvent::BlockRejected { block_root, source })
            }
            _ => {}
        }
        silver_log::info!(
            ?source,
            head_slot = self.head_state_slot(),
            slot,
            wall_slot = self.ticker.current_slot(),
            time_into_slot = ?self.ticker.slot_time_elapsed(),
            "applied block: {:?}",
            f
        );
        f
    }

    /// Everything the rest of the node learns from an import, in the order it
    /// needs it: the stage, the bytes to persist, the FCU, the head, the
    /// storage rebase onto new finality (before any other block imports, so
    /// pruned branches can no longer be built on), the blocks that waited on
    /// this one, and last the work the next block would otherwise do inline.
    /// A parked envelope decides the head's payload
    /// resolution, so it is applied before the Status that carries it; orphans
    /// only extend beyond the head, so they follow it.
    fn announce_imported(
        &mut self,
        block_root: B256,
        slot: Slot,
        data: &[u8],
        ssz: BlockRead,
        source: BlockSource,
        producers: &mut Producers,
    ) {
        self.emit_block_received(data, block_root, BlockStage::Applied, source, producers);
        producers.produce(BeaconStateEvent::PersistBlock { ssz, source, slot, block_root });

        self.send_fcu(producers);

        self.promote_unknown_root_votes(producers);
        self.drain_pending_envelope(block_root, producers);
        self.retry_pending_aggregates(&block_root, producers);
        self.publish_status(producers);
        self.maybe_finalize();

        debug_assert!(self.met(BlockBlocker::ParentImported(block_root)));
        self.replay_blocked(BlockBlocker::ParentImported(block_root), producers);
        self.precompute_for_next_block();
    }

    fn send_fcu(&mut self, producers: &mut Producers) {
        let fcu = self.fork_choice_update();
        self.sent_fcu = Some(forkchoice_hashes(&fcu));
        producers.produce(EngineReq::Fcu(fcu));
    }

    pub(super) fn send_fcu_on_change(&mut self, producers: &mut Producers) {
        let fcu = self.fork_choice_update();
        let hashes = Some(forkchoice_hashes(&fcu));
        if self.sent_fcu != hashes {
            self.sent_fcu = hashes;
            producers.produce(EngineReq::Fcu(fcu));
        }
    }

    pub(super) fn fork_choice_update(&self) -> EngineFcuReq {
        let hashes = self.fork_choice.fcu_execution_hashes();
        EngineFcuReq {
            block_root: hashes.head_payload_root,
            head_block_hash: hashes.head_block_hash,
            safe_block_hash: hashes.safe_block_hash,
            finalized_block_hash: hashes.finalized_block_hash,
            is_gloas: self
                .fork_choice
                .find_node_idx(&hashes.head_root)
                .is_some_and(|idx| self.fork_choice.node(idx).payload.is_gloas),
        }
    }

    /// Work the next block would otherwise do inline, run off the newest
    /// applied block once every consumer has been told about it.
    pub(super) fn precompute_for_next_block(&mut self) {
        let block_slot = self.last_applied_block_slot();
        self.precompute_next_epoch_shuffling(block_slot / SLOTS_PER_EPOCH);
        // An epoch boundary costs ~260 ms on mainnet. The state-advance tick
        // runs it in the slot's idle tail, out of the block and vote window.
        if self.sync_target.is_syncing() || !self.ticker.is_before_state_advance(block_slot) {
            self.precompute_epoch_start(block_slot + 1);
        }
        if self.sync_target.is_syncing() {
            self.precompute_justified_balances();
        } else {
            self.justified_balances_pending = true;
        }
    }

    /// Queue epoch `epoch + 1`'s attester shuffling and committee aggregates,
    /// on the head state advanced to `epoch` if it is behind: their inputs
    /// (the `epoch - 1` randao mix, the active set) are fixed once `epoch`
    /// begins, so the boundary block's shuffling lookup becomes a cache hit
    /// and every block's `collect_sigs` gets the aggregate-subtract path.
    /// Syncing runs it at once: a batch imports in one turn, so the next block
    /// would arrive before any later turn.
    pub(super) fn precompute_next_epoch_shuffling(&mut self, epoch: Epoch) {
        self.boundary_precompute.request(epoch);
        if self.sync_target.is_syncing() {
            self.run_boundary_precompute();
        }
    }

    /// Every block at or below it counts as available.
    pub(super) fn data_availability_floor(&self) -> Slot {
        let finalized_slot = self.fork_choice.finalized_checkpoint().epoch * SLOTS_PER_EPOCH;
        self.sync_target.data_availability_floor(finalized_slot)
    }

    pub(super) fn da_required(&self, slot: Slot) -> bool {
        slot > self.data_availability_floor()
    }

    /// Gloas checks data availability on the payload envelope, not the block.
    pub(super) fn waits_for_columns(&self, parsed: &ParsedBlock) -> bool {
        !parsed.fork.since_gloas() &&
            parsed.has_data_columns &&
            self.columns_pending(&parsed.block_root, parsed.header.slot)
    }

    pub(super) fn columns_pending(&self, block_root: &B256, slot: Slot) -> bool {
        self.da_required(slot) && !self.pending_blocks.is_available(block_root)
    }

    pub(super) fn replay_block(&mut self, read: TCacheRead, emit: impl FnMut(BeaconStateEvent)) {
        let acquired = self.reader.acquire(Read::<StorageDelivery>::produced(read));
        let Some((data, _)) = acquired.buffer().ok() else {
            return;
        };

        if !SignedBeaconBlockView::check_size(data) {
            silver_log::error!(len = data.len(), "replayed on-disk block malformed");
            return;
        }

        let block_slot = SignedBeaconBlockView::slot(data);
        let feedback = self.try_apply_block(data, emit);

        match feedback {
            Feedback::Reject { block_root, reason } => silver_log::error!(
                block_slot,
                block_root = ?block_root.map(|r| hex32(&r)),
                reason,
                "replayed block rejected",
            ),
            _ => silver_log::info!(
                head_slot = self.head_state_slot(),
                block_slot,
                "replayed block: {:?}",
                feedback
            ),
        }

        if matches!(feedback, Feedback::BlockImported(_)) {
            self.precompute_next_epoch_shuffling(block_slot / SLOTS_PER_EPOCH);
        }
    }

    pub(super) fn replay_envelope(&mut self, read: TCacheRead, emit: impl FnMut(BeaconStateEvent)) {
        let acquired = self.reader.acquire(Read::<StorageDelivery>::produced(read));
        self.apply_disk_envelope(acquired.into(), emit);
    }

    pub(super) fn apply_disk_envelope(
        &mut self,
        acquired: EnvelopePin,
        emit: impl FnMut(BeaconStateEvent),
    ) {
        let Some((data, _)) = acquired.buffer().ok() else {
            return;
        };

        match self.validate_execution_payload_envelope(data) {
            EnvelopeCheck::Ready { block_root, .. } => {
                self.mark_envelope_verified(block_root, data);
                self.recompute_head(emit);
            }
            EnvelopeCheck::AwaitBlock(block_root) => {
                silver_log::info!(
                    block = hex32(&block_root),
                    "replayed envelope parked until its block imports"
                );
                if !SignedExecutionPayloadEnvelopeView::check_canonical(data) {
                    silver_log::warn!("replayed on-disk envelope rejected");
                    return;
                }
                let arrival = EnvelopeArrival::Disk;
                self.park_unchecked_envelope(block_root, acquired.clone(), data, arrival);
            }
            EnvelopeCheck::Ignore | EnvelopeCheck::Reject => {
                silver_log::warn!("replayed on-disk envelope rejected")
            }
        }
    }

    #[timed]
    pub(super) fn parse_and_verify_block(
        &mut self,
        data: &[u8],
        pre_verified: bool,
    ) -> Result<ParsedBlock, PrecheckError> {
        let parsed = match self.precheck_block(data) {
            Ok(p) => p,
            Err(err) => {
                let err = self.check_parking_proposer(data, err);
                silver_log::warn!(head_slot = self.head_state_slot(), "{err}");
                return Err(err);
            }
        };

        if !pre_verified &&
            !self.verify_block_signature(data, parsed.parent_state_id, &parsed.block_root)
        {
            silver_log::warn!(
                head_slot = self.head_state_slot(),
                block_root = ?hex32(&parsed.block_root),
                "block BLS proposer signature invalid"
            );
            return Err(PrecheckError::InvalidSignature { block_root: parsed.block_root });
        }

        Ok(parsed)
    }

    /// The parent's lookahead ends with the epoch after it. Further out the
    /// proposer takes a state advanced from the parent, which costs one epoch
    /// transition or more, so remote sources are paced.
    pub(super) fn check_distant_proposer(
        &mut self,
        parsed: &ParsedBlock,
        source: Option<BlockSource>,
    ) -> Result<(), PrecheckError> {
        let BeaconBlockHeader { slot, parent_root, proposer_index: got, .. } = parsed.header;
        let parent = self.state.read_view(parsed.parent_state_id);
        if lookahead_proposer(&parent, slot).is_some() {
            return Ok(());
        }
        let epoch = slot / SLOTS_PER_EPOCH;
        let epochs = epoch - parent.slot.current_epoch();

        let expected = if let Some(known) = self.advanced_proposer(parent_root, slot) {
            known
        } else {
            let wall_slot = self.ticker.current_slot();
            let range_sync = source == Some(BlockSource::Rpc) && self.sync_target.is_syncing();
            if !range_sync && source.is_some_and(|s| !self.distant_pace.admit(s, wall_slot, epochs))
            {
                return Err(PrecheckError::UnconfirmedProposer {
                    proposer_index: got,
                    block_root: parsed.block_root,
                });
            }
            self.advance_to_distant_proposer(parsed)
        };

        if got != expected {
            return Err(PrecheckError::ProposerLookaheadMismatch {
                expected,
                got,
                block_root: parsed.block_root,
            });
        }
        Ok(())
    }

    /// The proposer at `slot` on `parent_root`, if a state already advanced
    /// from that block covers it.
    fn advanced_proposer(&self, parent_root: B256, slot: Slot) -> Option<u64> {
        let head = Some(self.last_applied)
            .filter(|&head| self.slot_state_at(head).latest_block_root == parent_root);
        let epoch_start = self.precomputed_epochs.find(parent_root, slot / SLOTS_PER_EPOCH);
        [head, epoch_start]
            .into_iter()
            .flatten()
            .find_map(|id| lookahead_proposer(&self.state.read_view(id), slot))
    }

    /// The proposer at the block's slot, read one epoch early: the lookahead is
    /// final by then. Only the right proposer's block pays for the last
    /// boundary and keeps its epoch start state.
    fn advance_to_distant_proposer(&mut self, parsed: &ParsedBlock) -> u64 {
        let BeaconBlockHeader { slot, parent_root, proposer_index, .. } = parsed.header;
        let epoch = slot / SLOTS_PER_EPOCH;
        let (spec, scratch) = (&self.spec, &mut self.stf_scratch);
        let mut fork = self.state.apply_block_view(parsed.parent_state_id);
        stf::process_slots(spec, &mut fork, (epoch - 1) * SLOTS_PER_EPOCH, scratch);
        let expected = lookahead_proposer(&fork.read(), slot)
            .expect("a state's lookahead covers its next epoch");
        if proposer_index != expected {
            fork.discard(parsed.parent_state_id);
            return expected;
        }
        stf::process_slots(spec, &mut fork, epoch * SLOTS_PER_EPOCH, scratch);
        let epoch_start = fork.commit();
        self.precomputed_epochs.insert(parent_root, epoch, epoch_start);
        expected
    }

    /// The STF, then the fork-choice import, unless the block still waits for
    /// its data columns: then its applied state is staged under `hold` until
    /// they arrive.
    #[timed]
    pub(super) fn apply_and_import(
        &mut self,
        parsed: ParsedBlock,
        data: &[u8],
        hold: Option<(BlockPin, BlockSource)>,
        emit: impl FnMut(BeaconStateEvent),
    ) -> Feedback {
        let applied = match self.apply_or_reject(&parsed, data) {
            Ok(applied) => applied,
            Err(feedback) => return feedback,
        };
        let block_root = parsed.block_root;
        match hold {
            Some((ssz, source)) => {
                let staged = StagedBlock { parsed, applied, ssz, source, el_valid: false };
                self.pending_blocks.stage(staged);
                Feedback::AwaitData(block_root)
            }
            None => {
                self.import_block(parsed, applied, data, emit);
                Feedback::BlockImported(block_root)
            }
        }
    }

    #[timed]
    fn apply_or_reject(
        &mut self,
        parsed: &ParsedBlock,
        data: &[u8],
    ) -> Result<AppliedBlock, Feedback> {
        match self.apply_stf_and_commit(parsed, data) {
            Ok(applied) => Ok(applied),
            Err(e) => {
                silver_log::error!(
                    error = %e,
                    block_slot = %parsed.header.slot,
                    head_slot = self.head_state_slot(),
                    "block rejected"
                );
                let payload_parent = self.payload_parent(parsed, data);
                self.pending_blocks.reject(
                    parsed.block_root,
                    parsed.header.slot,
                    RejectReason::FailedTransition,
                    payload_parent,
                );
                Err(Feedback::reject_block(parsed.block_root, "block failed transition"))
            }
        }
    }

    /// The parent, when the block's own payload builds on the parent's.
    fn payload_parent(&self, parsed: &ParsedBlock, data: &[u8]) -> Option<B256> {
        if parsed.fork.since_gloas() {
            return None;
        }
        let body = SignedBeaconBlockView::body(data);
        let offsets = BodyOffsets::new(body, parsed.fork.body_fork()).ok()?;
        let parent_hash = ssz_view::ExecutionPayloadView::parent_hash(offsets.payload().bytes());
        let parent =
            self.fork_choice.node(self.fork_choice.find_node_idx(&parsed.header.parent_root)?);
        (*parent_hash == parent.payload.bid_block_hash).then_some(parent.block_root)
    }

    pub(super) fn handle_data_columns_available(
        &mut self,
        block_root: B256,
        slot: Slot,
        producers: &mut Producers,
    ) {
        let Some(staged) = self.pending_blocks.mark_available(block_root, slot) else {
            silver_log::debug!(block = hex32(&block_root), slot, "DataColumnsAvailable received");
            self.release_available_envelope(block_root, producers);
            self.publish_status(producers);
            return;
        };
        let StagedBlock { parsed, applied, ssz, source, el_valid } = staged;

        let BeaconBlockHeader { slot: block_slot, parent_root, .. } = parsed.header;
        if self.fork_choice.is_payload_invalid(&parent_root) {
            silver_log::warn!(
                block = hex32(&block_root),
                slot,
                "staged block dropped: its parent's payload is invalid"
            );
            self.pending_blocks.reject(
                block_root,
                block_slot,
                RejectReason::InvalidPayload,
                Some(parent_root),
            );
            producers.produce(BeaconStateEvent::BlockRejected { block_root, source });
            self.stf_scratch.votes.recycle(applied.votes);
            return;
        }

        // Only lag eviction of the pin can lose the bytes; counted as a fault.
        let Ok((data, _)) = ssz.buffer() else {
            silver_log::error!(
                block = hex32(&block_root),
                slot,
                "staged block evicted from the tcache before its data columns arrived; re-requesting"
            );
            producers.produce(SyncNeed::missing_block(block_root, slot));
            self.stf_scratch.votes.recycle(applied.votes);
            return;
        };

        self.import_block(parsed, applied, data, |event| producers.produce(event));
        if el_valid {
            self.fork_choice.on_payload_valid(&block_root);
        }
        self.announce_imported(block_root, slot, data, ssz.to_read(), source, producers);
    }

    /// Run the per-block STF against a COW child of the parent post-state and
    /// commit it. Holds the `&mut self.state` borrow for the whole transition
    /// (ending at `commit`), then returns the committed `StateId`, the post-
    /// state justified checkpoint, and the execution block hash.
    #[timed]
    fn apply_stf_and_commit(
        &mut self,
        parsed: &ParsedBlock,
        data: &[u8],
    ) -> crate::Result<AppliedBlock> {
        if let Some(applied) = self.block_production.take_produced_state(&parsed.block_root) {
            return Ok(applied);
        }
        let block_epoch = parsed.header.slot / SLOTS_PER_EPOCH;

        // The parent's epoch-start state when the block crossed a boundary;
        // `apply_block` bridges the rest.
        let parent = self.epoch_start_state(parsed.parent_state_id, parsed.header.slot);

        // Per-block attester shuffling against the pre-block state (active set
        // + seed for an epoch are fixed at its prior boundary). Done before
        // the held-writer view takes the `&mut self.state` borrow. Reuse the
        // branch-aware cache so consecutive same-epoch blocks skip the
        // O(rounds·n) shuffle.
        let sref = {
            let view = self.state.read_view(parent);
            self.shuffling_cache.for_block(&view, block_epoch).ok_or_else(|| {
                silver_log::error!(
                    block_epoch,
                    state_epoch = view.slot.current_epoch(),
                    "block shuffling unavailable from the parent state"
                );
                Error::invalid_block(parsed.header.state_root, BlockError::SlotStateMismatch {
                    block: parsed.header.slot,
                    state: view.slot.slot_number(),
                })
            })?
        };

        let body =
            BodyOffsets::validated(SignedBeaconBlockView::body(data), parsed.fork.body_fork())
                .map_err(|e| Error::invalid_block(parsed.header.state_root, e.into()))?;
        let mut fork = self.state.apply_block_view(parent);
        let mut votes = self.stf_scratch.votes.take();
        let input = BlockInput {
            header: &parsed.header,
            block_root: parsed.block_root,
            body,
            fork: parsed.fork,
            shuffling: &sref,
        };
        let transition = stf::apply_block(
            &self.spec,
            &mut fork,
            &input,
            &mut self.stf_scratch,
            &mut self.sig_batch,
            &mut votes,
        );
        if let Err(e) = transition {
            self.stf_scratch.votes.recycle(votes);
            return Err(e);
        }

        Ok(AppliedBlock::commit(fork, &parsed.header, parsed.fork, votes))
    }

    /// Fork-choice import and head publish; the tick-to-attestable window
    /// ends when this returns.
    #[timed]
    fn import_block(
        &mut self,
        parsed: ParsedBlock,
        applied: AppliedBlock,
        block_data: &[u8],
        mut emit: impl FnMut(BeaconStateEvent),
    ) {
        let AppliedBlock {
            id: new_id,
            justified,
            unrealized,
            execution_block_hash,
            bid_block_hash,
            votes,
        } = applied;

        let is_gloas = parsed.fork.since_gloas();
        let (parent_payload_status, bid_block_hash, payload_verified) = if is_gloas {
            (parsed.parent_payload_status, bid_block_hash, false)
        } else {
            (PayloadStatus::Full, execution_block_hash, true)
        };

        let current_slot = self.ticker.current_slot();
        self.fork_choice.on_tick(current_slot);
        let is_current_slot = parsed.header.slot == current_slot;
        let timely = is_current_slot && self.ticker.is_before_attesting_interval(is_gloas);
        let ptc_timely =
            is_current_slot && self.ticker.is_before_payload_attestation_due(current_slot);

        let view = self.state.read_view(new_id);
        for (vote, validators) in votes.votes.iter() {
            if let Some(shuffling) = ShufflingId::from_state(&view, vote.target.target_epoch) {
                self.fork_choice.record_block_vote(
                    *vote,
                    shuffling,
                    validators,
                    view.validators.count(),
                );
            }
        }

        // Spec `on_block` takes the head before the new block joins the store.
        let head_before = self.fork_choice.find_head();
        self.fork_choice.on_block(BlockImport {
            slot: parsed.header.slot,
            block_root: parsed.block_root,
            state_root: parsed.header.state_root,
            parent_root: parsed.header.parent_root,
            execution_block_hash,
            justified,
            unrealized_justified: unrealized.0,
            unrealized_finalized: unrealized.1,
            state_id: new_id,
            bid_block_hash,
            parent_payload_status,
            payload_verified,
            is_gloas,
            timely,
            ptc_timely,
            proposer_index: parsed.header.proposer_index,
        });

        for &idx in &votes.equivocators {
            self.fork_choice.mark_equivocating(idx as usize);
        }
        self.stf_scratch.votes.recycle(votes);

        // Spec `update_proposer_boost_root`: the FIRST current-slot block that
        // arrived before the attesting deadline gets a transient weight bonus,
        // expired at the next slot boundary by the fork-choice tick, and only
        // when it shares the head's shuffling dependent root, so a block whose
        // proposer was chosen on another branch cannot pull the head over. Set
        // before `recompute_head` so `apply_score_changes` folds it in.
        let same_dependent_root = || {
            let epoch = current_slot / SLOTS_PER_EPOCH;
            self.fork_choice.shuffling_dependent_root(&head_before, epoch) ==
                self.fork_choice.shuffling_dependent_root(&parsed.block_root, epoch)
        };

        if timely && self.fork_choice.proposer_boost_root == [0u8; 32] && same_dependent_root() {
            self.fork_choice.set_proposer_boost(parsed.block_root);
        }

        // Adopt the new block before recompute so `lift_checkpoints` reads ITS
        // post-state checkpoints — an epoch-boundary block's justified advance
        // lands this import, not one recompute later. Recompute moves
        // `last_applied` back to the head if this block lost.
        self.last_applied = new_id;

        if is_gloas {
            self.notify_ptc_from_block(block_data, parsed.fork.body_fork());
        }

        self.recompute_head(&mut emit);
        if self.last_applied == new_id {
            self.publish_head_state(emit);
        }
        self.fork_choice.lift_finalized(self.head_finalized_checkpoint());
    }

    fn check_block_size(data: &[u8]) -> Result<(), PrecheckError> {
        if SignedBeaconBlockView::check_size(data) {
            return Ok(());
        }
        Err(PrecheckError::SizeMismatch {
            expected_min: ssz_view::SIGNED_BEACON_BLOCK_MIN,
            expected_max: ssz_view::SIGNED_BEACON_BLOCK_MAX,
            got: data.len(),
        })
    }

    pub(super) fn decode_body<'a>(&self, data: &'a [u8]) -> Result<BodyOffsets<'a>, PrecheckError> {
        debug_assert!(SignedBeaconBlockView::check_size(data));
        let block_slot = SignedBeaconBlockView::slot(data);
        let body = SignedBeaconBlockView::body(data);
        let body_fork = self.spec.body_fork_at_slot(block_slot);
        if !body_fork.check_canonical(body) {
            return Err(PrecheckError::NonCanonicalBody { block_slot, body_len: body.len() });
        }

        BodyOffsets::validated(body, body_fork)
            .map_err(|kind| PrecheckError::BodyOverLimits { block_slot, kind })
    }

    fn precheck_block(&mut self, data: &[u8]) -> Result<ParsedBlock, PrecheckError> {
        Self::check_block_size(data)?;

        let block_slot = SignedBeaconBlockView::slot(data);
        let block_epoch = block_slot / SLOTS_PER_EPOCH;
        let proposer_index = SignedBeaconBlockView::proposer_index(data);
        let parent_root = *SignedBeaconBlockView::parent_root(data);
        let state_root = *SignedBeaconBlockView::state_root(data);

        let body = SignedBeaconBlockView::body(data);
        let offsets = self.decode_body(data)?;
        let is_gloas = self.spec.gloas_active_at(block_epoch);
        let HashedBody { root: body_root, fork } =
            self.built_body_hash(block_slot, body).unwrap_or_else(|| HashedBody::of(&offsets));

        let block_header = BeaconBlockHeader {
            slot: block_slot,
            proposer_index,
            parent_root,
            state_root,
            body_root,
        };

        let block_root = hash_tree_root_block_header(&block_header);
        if self.fork_choice.find_node_idx(&block_root).is_some() {
            return Err(PrecheckError::BlockKnown { block_root });
        }
        if self.pending_blocks.is_staged(&block_root) {
            return Err(PrecheckError::AwaitingData { block_root });
        }
        if let Some(reason) = self.pending_blocks.rejected_reason(&block_root) {
            return Err(PrecheckError::Rejected { block_root, reason });
        }

        // EIP-8560 binds importing a block; its transition still allows them.
        if self.spec.attester_slashings_disabled_at(block_epoch) &&
            offsets.attester_slashings().is_some_and(|section| !section.is_empty())
        {
            return Err(PrecheckError::AttesterSlashingsDisabled { block_root });
        }

        let finalized_slot = self.fork_choice.finalized_checkpoint().epoch * SLOTS_PER_EPOCH;
        if block_slot <= finalized_slot {
            return Err(PrecheckError::PreFinalized { block_slot, finalized_slot });
        }

        if block_slot > self.ticker.latest_slot_with_disparity(MAXIMUM_GOSSIP_CLOCK_DISPARITY) {
            return Err(PrecheckError::FutureSlot {
                block_slot,
                wall_slot: self.ticker.current_slot(),
            });
        }

        if let Some(reason) = self.pending_blocks.rejected_reason(&parent_root) {
            let payload_processed = self.pending_blocks.payload_processed(&parent_root);
            return Err(PrecheckError::ParentRejected {
                parent_root,
                block_root,
                reason,
                payload_processed,
            });
        }
        let Some(parent_idx) = self.fork_choice.find_node_idx(&parent_root) else {
            let last_applied_slot = self.head_state_slot();
            return Err(PrecheckError::ParentMissing {
                parent_root,
                block_root,
                last_applied_slot,
                block_slot,
                scheduled: false,
            });
        };

        let parent_node = self.fork_choice.node(parent_idx);
        let parent_state_id = parent_node.state_id;

        let rv = self.state.read_view(parent_state_id);
        let parent_slot = rv.slot.slot_number();

        let parent_payload_status = if is_gloas {
            self.precheck_gloas_bid(
                &offsets,
                parent_node,
                &rv,
                block_epoch,
                parent_root,
                block_root,
            )?
        } else {
            PayloadStatus::Full
        };

        if parent_payload_status == PayloadStatus::Full &&
            parent_node.execution_status == ExecutionStatus::Invalid
        {
            let reason = RejectReason::InvalidPayload;
            return Err(PrecheckError::ParentRejected {
                parent_root,
                block_root,
                reason,
                payload_processed: true,
            });
        }

        // A block must strictly extend its parent's slot.
        if block_slot <= parent_slot {
            return Err(PrecheckError::PastSlot { block_slot, parent_slot });
        }

        if let Some(expected) = lookahead_proposer(&rv, block_slot) &&
            proposer_index != expected
        {
            return Err(PrecheckError::ProposerLookaheadMismatch {
                expected,
                got: proposer_index,
                block_root,
            });
        }

        let validator_count = rv.validators.count();
        if proposer_index as usize >= validator_count {
            return Err(PrecheckError::ProposerIndexTooBig {
                got: proposer_index,
                validator_count,
                block_root,
            });
        }

        if !is_gloas {
            self.precheck_fulu_payload(body, block_slot, block_epoch, &rv, block_root)?;
        }

        let has_data_columns = offsets.has_blob_commitments();

        Ok(ParsedBlock {
            header: block_header,
            block_root,
            has_data_columns,
            parent_state_id,
            fork,
            parent_payload_status,
        })
    }

    /// The Fulu gossip rules require the execution timestamp and the active
    /// blob limit before propagation. The STF re-checks both, but that runs
    /// after the relay has already gone out.
    fn precheck_fulu_payload(
        &self,
        body: &[u8],
        block_slot: Slot,
        block_epoch: Epoch,
        rv: &StateReadView<'_>,
        block_root: B256,
    ) -> Result<(), PrecheckError> {
        let Ok(offsets) = BodyOffsets::new(body, BodyFork::Fulu) else {
            return Err(PrecheckError::NonCanonicalBody { block_slot, body_len: body.len() });
        };
        let expected = rv.imm.genesis_time + block_slot * self.spec.seconds_per_slot();
        let got = ssz_view::ExecutionPayloadView::timestamp(offsets.payload().bytes());
        if got != expected {
            return Err(PrecheckError::PayloadTimestamp { expected, got, block_root });
        }

        let max = self.spec.blob_params_at(block_epoch).max_blobs_per_block as usize;
        let got = offsets.blob_commitments_fulu().len() / ssz_view::BYTES_PER_KZG_COMMITMENT;
        if got > max {
            return Err(PrecheckError::TooManyCommitments { got, max, block_root });
        }

        Ok(())
    }

    /// The proposer's key is read from `state_id`, where its index must exist.
    fn verify_block_signature(&self, data: &[u8], state_id: StateId, block_root: &B256) -> bool {
        let block_epoch = SignedBeaconBlockView::slot(data) / SLOTS_PER_EPOCH;
        let rv = self.state.read_view(state_id);
        let fork_version = self.spec.fork_version_at(block_epoch);
        let proposer_index = SignedBeaconBlockView::proposer_index(data);
        let proposer_pubkey = rv.validators.pubkey_decompressed(proposer_index as usize);
        let domain = bls::compute_domain(
            bls::DOMAIN_BEACON_PROPOSER,
            fork_version,
            &rv.imm.genesis_validators_root,
        );
        let signing_root = bls::compute_signing_root(block_root, &domain);
        bls::verify_one(proposer_pubkey, SignedBeaconBlockView::signature(data), &signing_root)
    }

    /// A block that parks on `err` pins its bytes, and precheck returned before
    /// the proposer checks. Without the parent the head state stands in for
    /// the registry, which is the same up to recent deposits. Its lookahead is
    /// not: a block on another branch has the seed of that branch, so a
    /// mismatch there would drop the very block that leads to the other head.
    /// Nor are its exits, slashings and newest keys, so without the parent
    /// only the finalized state tells who can propose.
    fn check_parking_proposer(&self, data: &[u8], mut err: PrecheckError) -> PrecheckError {
        let (PrecheckError::ParentMissing { block_root, ref mut scheduled, .. } |
        PrecheckError::UnverifiedParentPayload { block_root, ref mut scheduled, .. }) = err
        else {
            return err;
        };
        let parent_root = SignedBeaconBlockView::parent_root(data);
        let parent_state_id = self
            .fork_choice
            .find_node_idx(parent_root)
            .map(|idx| self.fork_choice.node(idx).state_id);
        let state_id = parent_state_id.unwrap_or(self.last_applied);
        let rv = self.state.read_view(state_id);

        let block_slot = SignedBeaconBlockView::slot(data);
        let proposer_index = SignedBeaconBlockView::proposer_index(data);
        let unconfirmed = PrecheckError::UnconfirmedProposer { proposer_index, block_root };
        if proposer_index as usize >= rv.validators.count() {
            return unconfirmed;
        }
        let expected = lookahead_proposer(&rv, block_slot);
        if parent_state_id.is_some() && expected.is_some_and(|expected| expected != proposer_index)
        {
            return unconfirmed;
        }

        let finalized_state_id = self.fork_choice.node(0).state_id;
        let base = self.state.read_view(parent_state_id.unwrap_or(finalized_state_id));
        if !self.verify_block_signature(data, state_id, &block_root) {
            // On the block's branch the index may hold another key.
            if proposer_index as usize >= base.validators.count() {
                return unconfirmed;
            }
            return PrecheckError::InvalidSignature { block_root };
        }
        let block_epoch = block_slot / SLOTS_PER_EPOCH;
        if !can_propose_at(&base, self.spec.max_seed_lookahead, proposer_index, block_epoch) {
            return unconfirmed;
        }
        *scheduled = expected == Some(proposer_index);
        err
    }

    /// The Gloas gossip rules on the bid: blob count, parent root, and, for a
    /// block declaring its parent EMPTY, that it builds on the parent's
    /// execution head. Returns the parent payload status the bid declares.
    #[allow(clippy::too_many_arguments)]
    fn precheck_gloas_bid(
        &self,
        body: &BodyOffsets<'_>,
        parent_node: &ForkChoiceNode,
        rv: &StateReadView<'_>,
        block_epoch: Epoch,
        parent_root: B256,
        block_root: B256,
    ) -> Result<PayloadStatus, PrecheckError> {
        let bid = body
            .bid()
            .ok_or(PrecheckError::NonCanonicalBody { block_slot: 0, body_len: body.ssz_len() })?;

        let max = self.spec.blob_params_at(block_epoch).max_blobs_per_block as usize;
        let got = ssz_view::ExecutionPayloadBidView::blob_kzg_commitments(bid).len() /
            ssz_view::BYTES_PER_KZG_COMMITMENT;
        if got > max {
            return Err(PrecheckError::TooManyCommitments { got, max, block_root });
        }
        if *ssz_view::ExecutionPayloadBidView::parent_block_root(bid) != parent_root {
            return Err(PrecheckError::BidParentRootMismatch { block_root });
        }

        let parent_block_hash = *ssz_view::ExecutionPayloadBidView::parent_block_hash(bid);
        let full = parent_block_hash == parent_node.payload.bid_block_hash;
        if full && !parent_node.payload.verified {
            return Err(PrecheckError::UnverifiedParentPayload {
                parent_root,
                block_root,
                scheduled: false,
            });
        }
        if !full && parent_block_hash != rv.slot.state().latest_block_hash {
            return Err(PrecheckError::BidNotOnExecutionHead { block_root });
        }
        if full { Ok(PayloadStatus::Full) } else { Ok(PayloadStatus::Empty) }
    }
}

fn forkchoice_hashes(fcu: &EngineFcuReq) -> [B256; 3] {
    [fcu.head_block_hash, fcu.safe_block_hash, fcu.finalized_block_hash]
}

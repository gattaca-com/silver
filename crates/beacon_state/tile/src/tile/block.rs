use flux::spine::SpineProducers;
use flux_profiler::timed;
use silver_beacon_state_data::{
    B256, BeaconBlockHeader, BodyOffsets, Epoch, SLOTS_PER_EPOCH, Slot,
};
use silver_common::{
    BeaconStateEvent, BlockSource, BlockStage, EngineNewPayloadReq, EngineReq, SyncNeed,
    TCacheRead, hex32,
    routes::{BlockPin, BlockRead, EnvelopePin, PayloadCaches, StorageDelivery},
    ssz_hash::HashedBody,
    ssz_view::{self, SignedBeaconBlockView, SignedExecutionPayloadEnvelopeView},
    typed::Read,
};

use super::{BeaconStateTile, Feedback, Producers, gossip::EnvelopeCheck};
use crate::{
    block::{AppliedBlock, ParsedBlock, StagedBlock, UncheckedBlock},
    error::{PrecheckError, RejectReason},
    pending_blocks::BlockBlocker,
    pending_envelopes::EnvelopeArrival,
};

impl BeaconStateTile {
    pub fn try_apply_block(&mut self, data: &[u8], emit: impl FnMut(BeaconStateEvent)) -> Feedback {
        match self.admit_block(data, BlockSource::Rpc, false) {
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
        if let Err(e) = UncheckedBlock::check_size(data) {
            silver_log::warn!(?source, "{e}");
            return e.feedback();
        }

        let slot = SignedBeaconBlockView::slot(data);
        let parsed = match self.admit_block(data, source, pre_verified) {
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
        if waits_for_columns && !self.pending_blocks.can_stage() {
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

        self.send_fcu(true, producers);

        self.promote_unknown_root_votes(producers);
        self.drain_pending_envelope(block_root, producers);
        self.retry_pending_aggregates(&block_root, producers);
        self.publish_status(producers);
        self.maybe_finalize();

        debug_assert!(self.met(BlockBlocker::ParentImported(block_root)));
        self.replay_blocked(BlockBlocker::ParentImported(block_root), producers);
        self.precompute_for_next_block();
    }

    pub(super) fn send_fcu(&mut self, imported: bool, producers: &mut Producers) {
        let fcu = self.fork_choice.fcu_request();
        if self.last_announced.record_fcu(&fcu, imported) {
            producers.produce(EngineReq::Fcu(fcu));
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
        self.states.request_boundary_precompute(epoch);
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
                self.pending_envelopes.park_unchecked(block_root, acquired.clone(), data, arrival);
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
        let (block, parsed) = match self.precheck_block(data) {
            Ok(checked) => checked,
            Err(err) => {
                silver_log::warn!(head_slot = self.head_state_slot(), "{err}");
                return Err(err);
            }
        };

        if !pre_verified &&
            !block.signed_by_proposer(&self.states.read_view(parsed.parent_state_id), &self.spec)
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

    /// The parent's lookahead ends with the epoch after it, so a block further
    /// out has its proposer read from its own epoch-start state.
    pub(super) fn check_distant_proposer(
        &mut self,
        parsed: &ParsedBlock,
    ) -> Result<(), PrecheckError> {
        let slot = parsed.header.slot;
        if self.states.expected_proposer(parsed.parent_state_id, slot).is_some() {
            return Ok(());
        }
        let epoch_start = self.epoch_start_state(parsed.parent_state_id, slot);
        let expected = self.states.expected_proposer(epoch_start, slot).ok_or(
            PrecheckError::UnconfirmedProposer {
                proposer_index: parsed.header.proposer_index,
                block_root: parsed.block_root,
            },
        )?;
        parsed.check_proposer(expected)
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
        if let Some(applied) = self.block_production.take_produced_state(&parsed.block_root) {
            return Ok(applied);
        }
        match self.states.apply(&self.spec, parsed, data, &mut self.sig_batch) {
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
        let parent = self.fork_choice.block(&parsed.header.parent_root)?;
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
            self.states.recycle(applied.votes);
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
            self.states.recycle(applied.votes);
            return;
        };

        self.import_block(parsed, applied, data, |event| producers.produce(event));
        if el_valid {
            self.fork_choice.on_payload_valid(&block_root);
        }
        self.announce_imported(block_root, slot, data, ssz.to_read(), source, producers);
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
        let new_id = applied.id;
        let view = self.states.read_view(new_id);
        self.fork_choice.import_block(&parsed, &applied, &view, &self.ticker);
        self.states.recycle(applied.votes);

        // Adopt the new block before recompute so `lift_checkpoints` reads ITS
        // post-state checkpoints — an epoch-boundary block's justified advance
        // lands this import, not one recompute later. Recompute moves
        // `last_applied` back to the head if this block lost.
        let adopted = self.states.adopt(new_id);

        if parsed.fork.since_gloas() {
            self.notify_ptc_from_block(block_data, parsed.fork.body_fork());
        }

        self.recompute_head(&mut emit);
        if self.states.last_applied() == new_id {
            self.publish_head_state(adopted, emit);
        }
        self.fork_choice.lift_finalized(self.head_finalized_checkpoint());
    }

    fn precheck_block<'a>(
        &mut self,
        data: &'a [u8],
    ) -> Result<(UncheckedBlock<'a>, ParsedBlock), PrecheckError> {
        let body = UncheckedBlock::decode_body(data, &self.spec)?;
        let hashed = self
            .built_body_hash(SignedBeaconBlockView::slot(data), SignedBeaconBlockView::body(data))
            .unwrap_or_else(|| HashedBody::of(&body));
        let block = UncheckedBlock::new(data, body, hashed);
        let BeaconBlockHeader { slot: block_slot, parent_root, .. } = block.header;
        let block_root = block.block_root;

        if self.fork_choice.contains(&block_root) {
            return Err(PrecheckError::BlockKnown { block_root });
        }
        self.pending_blocks.check_block(block_root)?;

        let finalized_slot = self.fork_choice.finalized_checkpoint().epoch * SLOTS_PER_EPOCH;
        block.check_slot(finalized_slot, &self.ticker, &self.spec)?;

        self.pending_blocks.check_parent(parent_root, block_root)?;
        let Some(parent) = self.fork_choice.block(&parent_root) else {
            let head = self.states.last_applied();
            let expected_proposer = self.states.expected_proposer(head, block_slot);
            let head = self.states.read_view(head);
            let scheduled = block.check_parking_proposer(&head, expected_proposer, &self.spec)?;
            return Err(PrecheckError::ParentMissing {
                parent_root,
                block_root,
                last_applied_slot: self.head_state_slot(),
                block_slot,
                scheduled,
            });
        };

        let expected_proposer = self.states.expected_proposer(parent.state_id, block_slot);
        let state = self.states.read_view(parent.state_id);
        let parsed = block.check_on_parent(parent, &state, expected_proposer, &self.spec)?;
        Ok((block, parsed))
    }
}

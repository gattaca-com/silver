use flux::spine::SpineProducers;
use flux_profiler::timed;
use rustc_hash::FxHashMap;
use silver_beacon_state_data::{B256, Slot, StateId};
use silver_common::{
    BlockSource, EngineNewPayloadEnvelopeReq, PayloadValidationStatus, Pending, Released, SyncNeed,
    routes::{BlockPin, EnvelopePin},
    ssz_view::{
        ExecutionPayloadEnvelopeView as Envelope, ExecutionPayloadView,
        SignedExecutionPayloadEnvelopeView as SignedPayload,
    },
    ticker::{MAXIMUM_GOSSIP_CLOCK_DISPARITY, SlotTicker},
};
use silver_config::PendingBounds;

use super::{
    Producers,
    block::StagedBlock,
    envelope_arrivals::EnvelopeArrivals,
    pending_blocks::{
        BlockArrival, BlockBlocker, BlockMeta, PendingBlocks, ProposerSlot, StagedVerdict,
    },
    pending_envelopes::{
        BLOCK_WAIT_SLOTS, EnvelopeArrival, EnvelopeBlocker, EnvelopeMeta, PendingEnvelopes,
    },
};
use crate::{
    error::{PrecheckError, RejectReason},
    feedback::Feedback,
    validate,
};

/// Blocks and payload envelopes until what they wait for arrives, and those
/// that never import.
pub(super) struct BlockIntake {
    blocks: PendingBlocks,
    /// Gloas: payload envelopes seen before their block entered fork choice.
    envelopes: PendingEnvelopes,
    /// Signature → block root.
    el_rejected_envelopes: FxHashMap<[u8; 96], B256>,
    envelope_arrivals: EnvelopeArrivals,
    /// Resolved pending-buffer admission / eviction / fallback bounds.
    bounds: PendingBounds,
    bootstrap_root: B256,
}

pub(super) enum EnvelopeVerdict {
    /// Says nothing about the payload the block committed to.
    NotJudged,
    /// With the envelope that waited for it.
    Judged(Option<Pending<EnvelopeMeta, EnvelopePin>>),
}

impl BlockIntake {
    pub(super) fn new(bounds: PendingBounds) -> Self {
        Self {
            blocks: PendingBlocks::new(&bounds),
            envelopes: PendingEnvelopes::new(bounds.max_dc),
            el_rejected_envelopes: FxHashMap::default(),
            envelope_arrivals: EnvelopeArrivals::default(),
            bounds,
            bootstrap_root: [0; 32],
        }
    }

    pub(super) fn set_bootstrap(&mut self, block_root: B256) {
        self.bootstrap_root = block_root;
    }

    pub(super) fn is_bootstrap(&self, block_root: &B256) -> bool {
        self.bootstrap_root == *block_root
    }

    pub(super) fn check_block(&self, block_root: B256) -> Result<(), PrecheckError> {
        if self.blocks.is_staged(&block_root) {
            return Err(PrecheckError::AwaitingData { block_root });
        }
        match self.blocks.rejected_reason(&block_root) {
            Some(reason) => Err(PrecheckError::Rejected { block_root, reason }),
            None => Ok(()),
        }
    }

    pub(super) fn check_parent(
        &self,
        parent_root: B256,
        block_root: B256,
    ) -> Result<(), PrecheckError> {
        let Some(reason) = self.blocks.rejected_reason(&parent_root) else { return Ok(()) };
        let payload_processed = self.blocks.payload_processed(&parent_root);
        Err(PrecheckError::ParentRejected { parent_root, block_root, reason, payload_processed })
    }

    pub(super) fn admits_orphan(
        &self,
        proposer_slot: &ProposerSlot,
        finalized_slot: Slot,
        head_slot: Slot,
        clock: &SlotTicker,
    ) -> bool {
        let block_slot = proposer_slot.slot();
        if !self.within_window(block_slot, finalized_slot, clock) {
            silver_log::debug!(
                block_slot,
                wall_slot = clock.current_slot(),
                "orphan outside the pending window; dropped"
            );
            return false;
        }
        if block_slot.saturating_sub(head_slot) > self.bounds.max_chain_len as u64 {
            silver_log::warn!(
                block_slot,
                head_slot,
                limit = self.bounds.max_chain_len,
                "orphan too far ahead"
            );
            return false;
        }
        true
    }

    /// True iff `block_slot` is inside the pending admission window:
    /// above the finalized boundary and at most `future_tolerance` slots ahead
    /// of the wall clock.
    pub(super) fn within_window(
        &self,
        block_slot: Slot,
        finalized_slot: Slot,
        clock: &SlotTicker,
    ) -> bool {
        block_slot > finalized_slot &&
            block_slot <= clock.current_slot() + self.bounds.future_tolerance
    }

    /// Requests what the block waits for, unless that waits here too. False
    /// when there is no room for the block.
    pub(super) fn park_block(
        &mut self,
        blocker: BlockBlocker,
        root: B256,
        block: Pending<BlockArrival, BlockPin>,
        proposer_slot: ProposerSlot,
        wall_slot: Slot,
        producers: &mut Producers,
    ) -> bool {
        let slot = proposer_slot.slot();
        let Pending { read, meta: arrival } = block;
        let meta = BlockMeta::new(root, proposer_slot, arrival, wall_slot);
        if !self.blocks.park(blocker, Pending { read, meta }) {
            return false;
        }
        match blocker {
            BlockBlocker::ParentImported(parent) => {
                if !self.blocks.holds(&parent) {
                    producers.produce(SyncNeed::missing_block(parent, slot));
                }
            }
            BlockBlocker::ParentPayloadVerified(parent) => {
                self.envelopes.request(parent, slot, producers)
            }
        }
        true
    }

    /// Hand the blocks back with `recycle` once drained.
    pub(super) fn unblock(&mut self, blocker: BlockBlocker) -> Released<BlockMeta, BlockPin> {
        self.blocks.unblock(blocker)
    }

    pub(super) fn recycle(
        &mut self,
        blocker: BlockBlocker,
        released: Released<BlockMeta, BlockPin>,
    ) {
        self.blocks.recycle(blocker, released);
    }

    /// Following only: while syncing, parents arrive by range, not by root,
    /// and an orphan may legitimately wait for the range to reach it.
    pub(super) fn expire(&mut self, wall_slot: Slot, producers: &mut Producers) {
        let envelopes = &self.envelopes;
        self.blocks.expire(wall_slot, |blocker, slot| match blocker {
            BlockBlocker::ParentImported(parent) => {
                producers.produce(SyncNeed::missing_block(parent, slot))
            }
            BlockBlocker::ParentPayloadVerified(parent) => {
                envelopes.request(parent, slot, producers)
            }
        });
        self.envelopes.drop_signed_before((wall_slot + 1).saturating_sub(BLOCK_WAIT_SLOTS));
    }

    pub(super) fn holds_block(&self, block_root: &B256) -> bool {
        self.blocks.holds(block_root)
    }

    pub(super) fn holds_other_proposal(
        &self,
        slot: Slot,
        proposer: u64,
        block_root: &B256,
    ) -> bool {
        self.blocks.holds_other_proposal(slot, proposer, block_root)
    }

    pub(super) fn can_stage(&self) -> bool {
        self.blocks.staged_len() < self.bounds.max_dc
    }

    pub(super) fn staged_len(&self) -> usize {
        self.blocks.staged_len()
    }

    pub(super) fn stage(&mut self, staged: StagedBlock) {
        self.blocks.stage(staged);
    }

    /// The block, when it was staged on these columns.
    pub(super) fn mark_available(&mut self, block_root: B256, slot: Slot) -> Option<StagedBlock> {
        self.blocks.mark_available(block_root, slot)
    }

    pub(super) fn is_available(&self, block_root: &B256) -> bool {
        self.blocks.is_available(block_root)
    }

    pub(super) fn drop_staged_through(&mut self, data_availability_floor: Slot) {
        let dropped = self.blocks.drop_staged_through(data_availability_floor);
        if dropped > 0 {
            silver_log::warn!(
                dropped,
                floor = data_availability_floor,
                "staged blocks dropped: at or below the data availability floor"
            );
        }
    }

    pub(super) fn on_staged_verdict(
        &mut self,
        block_root: &B256,
        status: PayloadValidationStatus,
    ) -> StagedVerdict {
        self.blocks.on_payload_verdict(block_root, status)
    }

    /// `payload_parent` is the block's parent, when its payload builds on the
    /// parent's.
    pub(super) fn reject(
        &mut self,
        block_root: B256,
        slot: Slot,
        reason: RejectReason,
        payload_parent: Option<B256>,
    ) {
        self.blocks.reject(block_root, slot, reason, payload_parent);
    }

    pub(super) fn rejected_reason(&self, block_root: &B256) -> Option<RejectReason> {
        self.blocks.rejected_reason(block_root)
    }

    pub(super) fn failed_transition(&self, block_root: &B256) -> bool {
        self.blocks.failed_transition(block_root)
    }

    /// BLS signatures are deterministic: a rejected one either repeats the
    /// rejected envelope or fails verification.
    pub(super) fn is_el_rejected(&self, ssz: &[u8]) -> bool {
        SignedPayload::check_size(ssz) &&
            self.el_rejected_envelopes.contains_key(SignedPayload::signature(ssz))
    }

    /// The gossip checks on an envelope for an unseen block that come before
    /// its signature. Returns its slot.
    pub(super) fn admit_signed_envelope(
        &self,
        block_root: &B256,
        ssz: &[u8],
        clock: &SlotTicker,
    ) -> Result<Slot, Feedback> {
        if !SignedPayload::check_canonical(ssz) {
            return Err(Feedback::reject("envelope malformed"));
        }
        if self.blocks.failed_transition(block_root) {
            return Err(Feedback::reject("envelope block failed validation"));
        }
        let envelope = SignedPayload::message(ssz);
        let slot = ExecutionPayloadView::slot_number(Envelope::payload(envelope));
        let builder_index = Envelope::builder_index(envelope);
        let awaits_block =
            clock.is_within_slot_range(slot, BLOCK_WAIT_SLOTS - 1, MAXIMUM_GOSSIP_CLOCK_DISPARITY);
        if !awaits_block || !self.envelopes.admits_signed(block_root, slot, builder_index) {
            return Err(Feedback::Ignore);
        }
        Ok(slot)
    }

    /// Every check runs when its block imports, and a copy that fails it is
    /// refetched by root. The first copy parked stays.
    pub(super) fn park_synced_envelope(
        &mut self,
        block_root: B256,
        acquired: EnvelopePin,
        ssz: &[u8],
        producers: &mut Producers,
    ) -> Feedback {
        if !SignedPayload::check_canonical(ssz) {
            return Feedback::reject("envelope malformed");
        }
        // Sync forgets what it was told on a reorg or retarget and fetches
        // again, so a copy of a parked envelope reports it again.
        let arrival = EnvelopeArrival::Network(BlockSource::Rpc);
        let waiting = self
            .envelopes
            .awaiting_block(&block_root)
            .or_else(|| self.park_unchecked_envelope(block_root, acquired, ssz, arrival));
        if let Some(slot) = waiting {
            producers.produce(SyncNeed::envelope_waiting(block_root, slot));
        }
        Feedback::Ignore
    }

    /// Until its block imports. The first copy parked stays. The slot of a
    /// newly parked one.
    pub(super) fn park_unchecked_envelope(
        &mut self,
        block_root: B256,
        acquired: EnvelopePin,
        ssz: &[u8],
        arrival: EnvelopeArrival,
    ) -> Option<Slot> {
        if self.envelopes.holds(&block_root) {
            return None;
        }
        let envelope = SignedPayload::message(ssz);
        let slot = ExecutionPayloadView::slot_number(Envelope::payload(envelope));
        let pending = Pending { read: acquired, meta: EnvelopeMeta::new(slot, arrival) };
        self.envelopes.park(EnvelopeBlocker::BlockImported(block_root), pending).then_some(slot)
    }

    /// For an envelope that passed its block's checks. False when there is no
    /// room for it: it is fetched again.
    pub(super) fn park_checked_envelope(
        &mut self,
        blocker: EnvelopeBlocker,
        envelope: Pending<EnvelopeMeta, EnvelopePin>,
        producers: &mut Producers,
    ) -> bool {
        let slot = envelope.meta.slot();
        let parked = self.envelopes.park(blocker, envelope);
        if !parked {
            self.envelopes.request(blocker.root(), slot, producers);
        }
        parked
    }

    /// A lapped envelope is fetched again.
    pub(super) fn unblock_envelope(
        &mut self,
        blocker: EnvelopeBlocker,
        producers: &mut Producers,
    ) -> Option<Pending<EnvelopeMeta, EnvelopePin>> {
        self.envelopes.unblock(blocker, producers)
    }

    pub(super) fn holds_envelope(&self, block_root: &B256) -> bool {
        self.envelopes.holds(block_root)
    }

    /// The envelope passed its block's checks and waits on.
    pub(super) fn holds_checked_envelope(&self, block_root: &B256) -> bool {
        self.envelopes.checked(block_root)
    }

    /// A held envelope needs no second copy.
    pub(super) fn request_envelope(&self, block_root: B256, slot: Slot, producers: &mut Producers) {
        self.envelopes.request(block_root, slot, producers);
    }

    /// Hand the buffer back with `recycle_roots`.
    pub(super) fn awaiting_columns_through(&mut self, slot: Slot) -> Vec<B256> {
        self.envelopes.awaiting_columns_through(slot)
    }

    pub(super) fn recycle_roots(&mut self, roots: Vec<B256>) {
        self.envelopes.recycle_roots(roots);
    }

    /// The EL's answer to the envelope of an imported block.
    pub(super) fn on_envelope_verdict(
        &mut self,
        block_root: B256,
        status: PayloadValidationStatus,
        producers: &mut Producers,
    ) -> EnvelopeVerdict {
        let awaited = self.envelopes.awaits_verdict(&block_root);
        let envelope = self.envelopes.unblock(EnvelopeBlocker::Verdict(block_root), producers);
        // Gossip hashed its copy on arrival.
        let committed = |envelope: &Pending<EnvelopeMeta, EnvelopePin>| {
            envelope.meta.arrival() == EnvelopeArrival::Network(BlockSource::Gossip) ||
                envelope
                    .read
                    .buffer()
                    .is_ok_and(|(ssz, _)| validate::envelope_block_hash_matches(ssz))
        };
        match status {
            // A body that does not hash to the bid's block hash is not the
            // committed payload: another envelope may carry it. A lapped copy
            // cannot be hashed, and `unblock` has already asked for it again.
            PayloadValidationStatus::Invalid
                if awaited && !envelope.as_ref().is_some_and(committed) =>
            {
                if let Some(envelope) = &envelope {
                    self.remember_el_rejected(block_root, envelope);
                    self.envelopes.request(block_root, envelope.meta.slot(), producers);
                }
            }
            PayloadValidationStatus::Refused => {
                if let Some(envelope) = &envelope {
                    self.remember_el_rejected(block_root, envelope);
                }
            }
            PayloadValidationStatus::Unanswered => {
                if let Some(envelope) = envelope {
                    self.envelopes.park_unanswered(block_root, envelope, producers);
                }
            }
            PayloadValidationStatus::Valid |
            PayloadValidationStatus::Invalid |
            PayloadValidationStatus::Syncing |
            PayloadValidationStatus::Accepted => return EnvelopeVerdict::Judged(envelope),
        }
        EnvelopeVerdict::NotJudged
    }

    fn remember_el_rejected(
        &mut self,
        block_root: B256,
        envelope: &Pending<EnvelopeMeta, EnvelopePin>,
    ) {
        if let Ok((ssz, _)) = envelope.read.buffer() {
            self.el_rejected_envelopes.insert(*SignedPayload::signature(ssz), block_root);
        }
    }

    /// Runs once per `wall_slot`. `request` builds the EL request; an envelope
    /// it has none for waits on.
    pub(super) fn resend_unanswered(
        &mut self,
        wall_slot: Slot,
        producers: &mut Producers,
        request: impl Fn(
            B256,
            &Pending<EnvelopeMeta, EnvelopePin>,
        ) -> Option<EngineNewPayloadEnvelopeReq>,
    ) {
        self.envelopes.resend_unanswered(wall_slot, producers, request);
    }

    pub(super) fn record_envelope_arrival(
        &mut self,
        block_root: B256,
        slot: Slot,
        clock: &SlotTicker,
    ) {
        self.envelope_arrivals.record(block_root, slot, clock.millis_since_genesis());
    }

    pub(super) fn is_envelope_timely(&self, block_root: &B256, clock: &SlotTicker) -> bool {
        self.envelope_arrivals.timely(block_root, clock.slot_duration().as_millis() as u64)
    }

    pub(super) fn drop_old_arrivals(&mut self, slot: Slot) {
        self.envelope_arrivals.on_slot(slot);
    }

    #[timed]
    pub(super) fn drop_outdated(&mut self, finalized_slot: Slot, known: impl Fn(&B256) -> bool) {
        self.blocks.drop_outdated(finalized_slot, &known);
        silver_log::debug!(
            orphan_parents = self.blocks.orphan_parents(),
            finalized_slot,
            "clear held blocks at finalization"
        );
        self.blocks.clear_outdated(finalized_slot);

        self.envelopes.drop_checked_unless(&known);
        self.envelopes.drop_synced_through(finalized_slot);
        self.el_rejected_envelopes.retain(|_, root| known(root));
    }

    pub(super) fn state_ids_mut(&mut self) -> impl Iterator<Item = &mut StateId> {
        self.blocks.state_ids_mut()
    }
}

#[cfg(test)]
impl BlockIntake {
    pub(super) fn blocks(&mut self) -> &mut PendingBlocks {
        &mut self.blocks
    }

    pub(super) fn envelopes(&mut self) -> &mut PendingEnvelopes {
        &mut self.envelopes
    }

    pub(super) fn bounds(&self) -> &PendingBounds {
        &self.bounds
    }
}

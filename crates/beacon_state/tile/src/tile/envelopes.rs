use flux::spine::SpineProducers;
use flux_profiler::timed;
use silver_beacon_state_data::{B256, SLOTS_PER_EPOCH, Slot, SlotStateView, StateId};
use silver_common::{
    BeaconStateEvent, BlockSource, EngineNewPayloadEnvelopeReq, EngineNewPayloadResp, EngineReq,
    MAX_BLOBS_PER_BLOCK, PayloadValidationStatus, Pending, SyncNeed, TCacheRead, hex32,
    routes::{EnvelopePin, PayloadCaches, StorageDelivery},
    ssz_view::{
        ExecutionPayloadEnvelopeView as Envelope, ExecutionPayloadView,
        SignedExecutionPayloadEnvelopeView as SignedPayload, SignedExecutionPayloadEnvelopeView,
    },
    typed::Read,
};

use super::{BeaconStateTile, Feedback, Producers};
use crate::{
    components::{
        fork_choice::ForkChoiceNode,
        pending_blocks::BlockBlocker,
        pending_envelopes::{EnvelopeArrival, EnvelopeBlocker, EnvelopeMeta, EnvelopeVerdict},
    },
    error::EnvelopeError,
    stf::{self, max_gas_limit_after},
    validate,
};

/// Spec config: a lower bound on any transaction's gas, so a gas limit
/// bounds a payload's transaction count.
pub(super) const MIN_TRANSACTION_GAS: u64 = 4096;

pub(super) enum EnvelopeCheck {
    Ready { block_root: B256, state_id: StateId },
    AwaitBlock(B256),
    Ignore,
    Reject,
}

impl BeaconStateTile {
    pub(super) fn payload_gas_limit(&self, owner: &ForkChoiceNode) -> u64 {
        let owner_slot = self.states.read_view(owner.state_id).slot.state();
        // Envelope verification pins a payload's gas limit to its block's
        // committed bid; pre-Gloas the block carries the payload itself.
        if owner.payload.is_gloas {
            owner_slot.latest_execution_payload_bid.gas_limit
        } else {
            owner_slot.latest_execution_payload_header.gas_limit
        }
    }

    /// Spec `get_max_payload_gas_limit`. A parent payload not yet held bounds
    /// nothing, so the block's own bid does.
    fn max_payload_gas_limit(&self, block: &ForkChoiceNode, bid_gas_limit: u64) -> u64 {
        self.fork_choice
            .verified_payload_parent(block)
            .map_or(bid_gas_limit, |owner| max_gas_limit_after(self.payload_gas_limit(owner)))
    }

    pub(super) fn validate_execution_payload_envelope(&self, ssz: &[u8]) -> EnvelopeCheck {
        if !SignedPayload::check_size(ssz) || !Envelope::check_size(SignedPayload::message(ssz)) {
            return EnvelopeCheck::Reject;
        }
        let block_root = *Envelope::beacon_block_root(SignedPayload::message(ssz));
        let Some(block) = self.fork_choice.block(&block_root) else {
            return EnvelopeCheck::AwaitBlock(block_root);
        };
        let finalized = self.fork_choice.finalized_checkpoint();
        if block.slot < finalized.epoch * SLOTS_PER_EPOCH && block_root != finalized.root {
            return EnvelopeCheck::Ignore;
        }
        let state_id = block.state_id;
        let rv = self.states.read_view(state_id);
        let bid_gas_limit = rv.slot.state().latest_execution_payload_bid.gas_limit;
        let max_transactions =
            self.max_payload_gas_limit(block, bid_gas_limit) / MIN_TRANSACTION_GAS;
        if let Err(e) =
            stf::verify_execution_payload_envelope(&rv, &self.spec, ssz, max_transactions)
        {
            silver_log::info!(error = %e, "execution_payload_envelope rejected");
            return EnvelopeCheck::Reject;
        }
        EnvelopeCheck::Ready { block_root, state_id }
    }

    /// `signed` passed `verify_execution_payload_envelope`.
    pub(super) fn mark_envelope_verified(&mut self, block_root: B256, signed: &[u8]) {
        self.fork_choice.mark_payload_verified(&block_root);
        self.payload_execution_requests
            .insert(block_root, stf::envelope_execution_requests(signed));
    }

    pub(super) fn on_new_payload_verdict(
        &mut self,
        r: EngineNewPayloadResp,
        producers: &mut Producers,
    ) {
        let EnvelopeVerdict::Judged(envelope) =
            self.pending_envelopes.on_verdict(r.block_root, r.status, producers)
        else {
            return;
        };

        self.on_payload_verdict(&r.block_root, r.latest_valid_hash, r.status, |event| {
            producers.produce(event)
        });
        match envelope {
            Some(envelope) => self.on_envelope_verdict(r.block_root, envelope, r.status, producers),
            None if r.status == PayloadValidationStatus::Valid => {
                self.promote_unknown_root_votes(producers)
            }
            None => {}
        }
    }

    /// A payload with blobs is available only once its columns are; an invalid
    /// one is judged at once.
    fn on_envelope_verdict(
        &mut self,
        block_root: B256,
        envelope: Pending<EnvelopeMeta, EnvelopePin>,
        status: PayloadValidationStatus,
        producers: &mut Producers,
    ) {
        let columns = EnvelopeBlocker::ColumnsAvailable(block_root);
        let valid = status != PayloadValidationStatus::Invalid;
        // The trusted bootstrap block lies below the column fetch floor.
        if valid &&
            block_root != self.bootstrap_root &&
            self.bid_has_blobs(&block_root) &&
            !self.envelope_met(columns)
        {
            let slot = envelope.meta.slot;
            if !self.pending_envelopes.park(columns, envelope) {
                self.pending_envelopes.request(block_root, slot, producers);
            }
        } else if valid {
            self.release_el_verified_envelope(block_root, envelope, producers);
        } else {
            self.settle_judged_payload(block_root, producers);
        }
    }

    /// A rising floor is no event: every envelope waiting on columns at or
    /// below it is available.
    pub(super) fn release_envelopes_awaiting_columns(
        &mut self,
        data_availability_floor: Slot,
        producers: &mut Producers,
    ) {
        let roots = self.pending_envelopes.awaiting_columns_through(data_availability_floor);
        for &root in &roots {
            let columns = EnvelopeBlocker::ColumnsAvailable(root);
            if let Some(envelope) = self.pending_envelopes.unblock(columns, producers) {
                self.release_el_verified_envelope(root, envelope, producers);
            }
        }
        self.pending_envelopes.recycle_roots(roots);
    }

    pub(super) fn release_available_envelope(
        &mut self,
        block_root: B256,
        producers: &mut Producers,
    ) {
        let columns = EnvelopeBlocker::ColumnsAvailable(block_root);
        debug_assert!(self.envelope_met(columns));
        if let Some(envelope) = self.pending_envelopes.unblock(columns, producers) {
            self.release_el_verified_envelope(block_root, envelope, producers);
        }
    }

    fn envelope_met(&self, blocker: EnvelopeBlocker) -> bool {
        match blocker {
            EnvelopeBlocker::BlockImported(root) => self.fork_choice.contains(&root),
            EnvelopeBlocker::Verdict(root) => self.fork_choice.is_payload_verified(&root),
            EnvelopeBlocker::ColumnsAvailable(root) => {
                self.pending_blocks.is_available(&root) ||
                    self.fork_choice
                        .block(&root)
                        .is_some_and(|block| !self.da_required(block.slot))
            }
        }
    }

    fn bid_has_blobs(&self, block_root: &B256) -> bool {
        let Some(block) = self.fork_choice.block(block_root) else { return false };
        let view = self.states.read_view(block.state_id);
        !view.slot.state().latest_execution_payload_bid.blob_kzg_commitments.is_empty()
    }

    fn release_el_verified_envelope(
        &mut self,
        block_root: B256,
        envelope: Pending<EnvelopeMeta, EnvelopePin>,
        producers: &mut Producers,
    ) {
        let Pending { read, meta } = envelope;
        let source = meta.arrival.source();
        Self::emit_envelope_available(&read, source, meta.slot, block_root, true, producers);
        self.settle_judged_payload(block_root, producers);
    }

    /// The spec stores a payload only once the EL has verified it, SYNCING and
    /// ACCEPTED optimistically, so it counts as verified from here on. One that
    /// failed execution is verified too: it is judged, so its copies and votes
    /// meet that verdict instead of fetching it again.
    fn settle_judged_payload(&mut self, block_root: B256, producers: &mut Producers) {
        self.fork_choice.mark_payload_verified(&block_root);
        debug_assert!(self.met(BlockBlocker::ParentPayloadVerified(block_root)));
        self.replay_blocked(BlockBlocker::ParentPayloadVerified(block_root), producers);
        self.recompute_head(|event| producers.produce(event));
        self.promote_unknown_root_votes(producers);
    }

    fn emit_envelope_available(
        acquired: &EnvelopePin,
        source: BlockSource,
        slot: u64,
        block_root: B256,
        newly_verified: bool,
        producers: &mut Producers,
    ) {
        producers.produce(BeaconStateEvent::EnvelopeAvailable {
            ssz: acquired
                .try_to_read::<PayloadCaches>()
                .expect("disk envelopes are never published"),
            source,
            slot,
            block_root,
            newly_verified,
        });
    }

    #[timed]
    pub(super) fn handle_execution_payload_envelope(
        &mut self,
        acquired: EnvelopePin,
        ssz: &[u8],
        source: BlockSource,
        producers: &mut Producers,
    ) -> Feedback {
        if self.pending_envelopes.is_el_rejected(ssz) {
            return Feedback::Ignore;
        }
        let (block_root, state_id) = match self.validate_execution_payload_envelope(ssz) {
            EnvelopeCheck::Ready { block_root, state_id } => (block_root, state_id),
            EnvelopeCheck::AwaitBlock(block_root) => {
                debug_assert!(!self.envelope_met(EnvelopeBlocker::BlockImported(block_root)));
                return match source {
                    BlockSource::Rpc => {
                        self.pending_envelopes.park_synced(block_root, acquired, ssz, producers)
                    }
                    BlockSource::Gossip | BlockSource::LocalGossip => {
                        self.park_signed_envelope(block_root, acquired, ssz, source)
                    }
                };
            }
            EnvelopeCheck::Ignore => return Feedback::Ignore,
            EnvelopeCheck::Reject => return Feedback::reject("envelope invalid"),
        };
        if source == BlockSource::Gossip &&
            !self.envelope_seen(&block_root) &&
            !validate::envelope_block_hash_matches(ssz)
        {
            silver_log::info!(
                block = hex32(&block_root),
                "execution_payload_envelope rejected: block hash not computed correctly"
            );
            return Feedback::reject("envelope block hash");
        }
        self.submit_verified_envelope(acquired, ssz, block_root, state_id, source, producers)
    }

    /// `ssz` passed `verify_execution_payload_envelope` against `state_id`, the
    /// state of `block_root`.
    fn submit_verified_envelope(
        &mut self,
        acquired: EnvelopePin,
        ssz: &[u8],
        block_root: B256,
        state_id: StateId,
        source: BlockSource,
        producers: &mut Producers,
    ) -> Feedback {
        let rv = self.states.read_view(state_id);
        let slot = rv.slot.state().latest_block_header.slot;
        self.pending_envelopes.record_seen(block_root, slot, self.ticker.millis_since_genesis());

        if self.envelope_seen(&block_root) {
            let verified = self.fork_choice.is_payload_verified(&block_root);
            producers.produce(SyncNeed::envelope_arrived(block_root, slot));
            // The copy awaiting its verdict is announced once judged, and an
            // invalid payload is never announced.
            if verified && !self.fork_choice.is_payload_invalid(&block_root) {
                Self::emit_envelope_available(
                    &acquired, source, slot, block_root, false, producers,
                );
            }
            return Feedback::AlreadySeen;
        }

        let meta = EnvelopeMeta::new(slot, EnvelopeArrival::Network(source));
        let pending = Pending { read: acquired, meta };
        let Some(request) = new_payload_envelope_req(block_root, &rv.slot, &pending) else {
            return Feedback::reject("envelope bid versioned hashes");
        };

        // Parked first: a verdict nothing waits for would judge the block.
        let verdict = EnvelopeBlocker::Verdict(block_root);
        debug_assert!(!self.envelope_met(verdict));
        if !self.pending_envelopes.park(verdict, pending) {
            self.pending_envelopes.request(block_root, slot, producers);
            return Feedback::Ignore;
        }

        self.payload_execution_requests.insert(block_root, stf::envelope_execution_requests(ssz));
        producers.produce(SyncNeed::envelope_arrived(block_root, slot));
        producers.produce(EngineReq::NewPayloadEnvelope(request));

        Feedback::Accept
    }

    /// The EL answered nothing about these payloads; each is sent again once
    /// per slot.
    pub(super) fn resend_unanswered_envelopes(
        &mut self,
        wall_slot: Slot,
        producers: &mut Producers,
    ) {
        let (fork_choice, states) = (&self.fork_choice, &self.states);
        self.pending_envelopes.resend_unanswered(wall_slot, producers, |block_root, envelope| {
            let rv = states.read_view(fork_choice.block(&block_root)?.state_id);
            new_payload_envelope_req(block_root, &rv.slot, envelope)
        });
    }

    fn envelope_seen(&self, block_root: &B256) -> bool {
        self.fork_choice.is_payload_verified(block_root) ||
            self.pending_envelopes.checked(block_root)
    }

    /// The spec only ignores an envelope for an unseen block. Checking its
    /// signature first keeps a peer without the signer's key from displacing
    /// the real envelope, or from filling the buffer.
    fn park_signed_envelope(
        &mut self,
        block_root: B256,
        acquired: EnvelopePin,
        ssz: &[u8],
        source: BlockSource,
    ) -> Feedback {
        if !SignedPayload::check_canonical(ssz) {
            return Feedback::reject("envelope malformed");
        }
        if self.pending_blocks.failed_transition(&block_root) {
            return Feedback::reject("envelope block failed validation");
        }
        let envelope = SignedPayload::message(ssz);
        let slot = ExecutionPayloadView::slot_number(Envelope::payload(envelope));
        if !self.pending_envelopes.admits_signed(&block_root, ssz, &self.ticker) {
            return Feedback::Ignore;
        }

        // The block's own state is unknown; its parent's has the same signer
        // keys unless the parent's payload itself registered this builder.
        let Some(parent) = self.fork_choice.block(Envelope::parent_beacon_block_root(envelope))
        else {
            return Feedback::Ignore;
        };
        let rv = self.states.read_view(parent.state_id);
        let fork_version = self.spec.fork_version_at(slot / SLOTS_PER_EPOCH);
        // Whether the block builds on its parent's payload is unknown. Either
        // payload's gas limit is within 1/1024 of the parent's, and real
        // transactions cost at least 21000 gas, far above MIN_TRANSACTION_GAS.
        let max_transactions =
            max_gas_limit_after(self.payload_gas_limit(parent)) / MIN_TRANSACTION_GAS;
        let checked = stf::check_transaction_count(Envelope::payload(envelope), max_transactions)
            .and_then(|()| {
                stf::verify_envelope_signature(
                    &rv,
                    ssz,
                    fork_version,
                    self.states.expected_proposer(parent.state_id, slot),
                )
            });
        match checked {
            Ok(()) => {}
            Err(EnvelopeError::BuilderOutOfRange { .. }) => return Feedback::Ignore,
            Err(e) => {
                silver_log::info!(
                    error = %e,
                    block = hex32(&block_root),
                    "envelope for an unseen block rejected"
                );
                return Feedback::reject("envelope signature");
            }
        }

        let meta = EnvelopeMeta::new(slot, EnvelopeArrival::Network(source));
        let pending = Pending { read: acquired, meta };
        self.pending_envelopes.park(EnvelopeBlocker::BlockImported(block_root), pending);
        Feedback::Ignore
    }

    pub(super) fn drain_pending_envelope(&mut self, block_root: B256, producers: &mut Producers) {
        let imported = EnvelopeBlocker::BlockImported(block_root);
        debug_assert!(self.envelope_met(imported));
        let Some(Pending { read, meta }) = self.pending_envelopes.unblock(imported, producers)
        else {
            return;
        };
        let Ok((ssz, _)) = read.buffer() else { return };
        let slot = meta.slot;

        // Its block's state checks the signer again: the block can change the
        // builder registry the parking check read.
        let feedback = match meta.arrival {
            EnvelopeArrival::Disk => {
                return self.apply_disk_envelope(read.clone(), |event| producers.produce(event));
            }
            EnvelopeArrival::Network(source) => {
                self.handle_execution_payload_envelope(read.clone(), ssz, source, producers)
            }
        };
        // Its signer can still have signed a body the bid does not commit to,
        // and the honest copy was not parked beside it.
        if matches!(feedback, Feedback::Reject { .. }) {
            silver_log::info!(
                block = hex32(&block_root),
                slot,
                "parked envelope rejected; refetching"
            );
            self.pending_envelopes.request(block_root, slot, producers);
        }
    }

    pub(super) fn replay_envelope(&mut self, read: TCacheRead, emit: impl FnMut(BeaconStateEvent)) {
        let acquired = self.reader.acquire(Read::<StorageDelivery>::produced(read));
        self.apply_disk_envelope(acquired.into(), emit);
    }

    fn apply_disk_envelope(&mut self, acquired: EnvelopePin, emit: impl FnMut(BeaconStateEvent)) {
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
}

/// Versioned hashes come from the committed bid's KZG commitments — the
/// envelope does not carry them. None when they overflow the request.
fn new_payload_envelope_req(
    block_root: B256,
    slot_state: &SlotStateView,
    envelope: &Pending<EnvelopeMeta, EnvelopePin>,
) -> Option<EngineNewPayloadEnvelopeReq> {
    let mut versioned_hashes = [[0u8; 32]; MAX_BLOBS_PER_BLOCK];
    let hash_count = slot_state.bid_versioned_hashes_len(&mut versioned_hashes)? as u8;
    let data =
        envelope.read.try_to_read::<PayloadCaches>().expect("disk envelopes bypass the engine");
    Some(EngineNewPayloadEnvelopeReq {
        data,
        block_root,
        block_source: envelope.meta.arrival.source(),
        hash_count,
        versioned_hashes,
    })
}

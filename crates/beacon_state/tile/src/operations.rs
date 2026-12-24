use flux::spine::SpineProducer;
use silver_beacon_state_data::{B256, SLOTS_PER_EPOCH, Slot, SpecConfig, StateView, bls};
use silver_common::{
    BeaconStateEvent, BlockSource, LOCAL_GOSSIP_STREAM_ID, NewGossipMsg, SlashingKind,
    TCacheProducer, TProducer,
    ssz_view::{
        AttesterSlashingView, MAX_ATTESTING_INDICES, PROPOSER_SLASHING_SIZE, ProposerSlashingView,
        SIGNED_BLS_CHANGE_SIZE, SIGNED_VOLUNTARY_EXIT_SIZE, SINGLE_ATT_SIZE, SignedBeaconBlockView,
        SignedBlsToExecutionChangeView, SignedVoluntaryExitView, SingleAttestationView,
    },
    ticker::{MAXIMUM_GOSSIP_CLOCK_DISPARITY, SlotTicker},
};
use silver_slashing::{Offence, Selection, SignedHeader, SlashingDetection, SlashingPool};

use self::{bls_change_pool::BlsChangePool, exit_pool::ExitPool};
use crate::{
    error::{PrecheckError, VoluntaryExitError},
    feedback::Feedback,
    seen_validators::SeenIndices,
    ssz_hash, stf, validate,
};

mod bls_change_pool;
mod exit_pool;

/// The operations a block carries besides votes and deposits: voluntary exits,
/// credential changes and slashings.
pub(super) struct Operations {
    seen_exits: SeenIndices,
    seen_bls_changes: SeenIndices,
    seen_proposer_slashings: SeenIndices,
    seen_attester_slashed: SeenIndices,
    /// Offenders of the attester slashing under check.
    offenders: Vec<u32>,
    attester_slashing_sort_buf: Vec<u64>,
    exit_pool: ExitPool,
    bls_change_pool: BlsChangePool,
    slashing_pool: SlashingPool,
    detection: SlashingDetection,
    proof_handoff_stalled: bool,
}

impl Operations {
    pub(super) fn new(validator_capacity: usize, validators: usize, surround_epochs: u8) -> Self {
        let detection = SlashingDetection::new(surround_epochs, validators);
        if surround_epochs > 0 {
            silver_log::info!(
                surround_epochs,
                validators,
                reserved_mib = detection.reserved_bytes() >> 20,
                "reserved surround vote history"
            );
        }
        Self {
            seen_exits: SeenIndices::new(validator_capacity),
            seen_bls_changes: SeenIndices::new(validator_capacity),
            seen_proposer_slashings: SeenIndices::new(validator_capacity),
            seen_attester_slashed: SeenIndices::new(validator_capacity),
            offenders: Vec::with_capacity(MAX_ATTESTING_INDICES),
            attester_slashing_sort_buf: Vec::with_capacity(2 * MAX_ATTESTING_INDICES),
            exit_pool: ExitPool::default(),
            bls_change_pool: BlsChangePool::default(),
            slashing_pool: SlashingPool::default(),
            detection,
            proof_handoff_stalled: false,
        }
    }

    pub(super) fn with_producer(&mut self, events: SpineProducer<BeaconStateEvent>) {
        self.bls_change_pool.with_producer(events);
        self.exit_pool.with_producer(events);
        self.slashing_pool.with_producer(events);
    }

    pub(super) fn pool_voluntary_exit(
        &mut self,
        data: &[u8],
        head: &StateView<'_>,
        spec: &SpecConfig,
        clock: &SlotTicker,
    ) -> Feedback {
        let Ok(buf) = <&[u8; SIGNED_VOLUNTARY_EXIT_SIZE]>::try_from(data) else {
            return Feedback::reject("exit size");
        };
        let exit_epoch = SignedVoluntaryExitView::epoch(buf);
        let vi = SignedVoluntaryExitView::validator_index(buf);

        if self.seen_exits.contains(vi as usize) {
            return Feedback::AlreadySeen;
        }
        let exit_start = exit_epoch.saturating_mul(SLOTS_PER_EPOCH);
        if clock.is_future_slot(exit_start, MAXIMUM_GOSSIP_CLOCK_DISPARITY) {
            return Feedback::Ignore;
        }
        let current_epoch = head.slot.current_epoch();
        match validate::validate_exit_eligibility(spec, &head.validators, vi, current_epoch) {
            Ok(()) => {}
            Err(VoluntaryExitError::AlreadyExiting { .. }) => return Feedback::Ignore,
            Err(e) => {
                silver_log::debug!(error = %e, "voluntary_exit gossip rejected");
                return Feedback::reject("exit invalid");
            }
        }

        if stf::get_pending_balance_to_withdraw(&head.pending, vi as u32) != 0 {
            return Feedback::Ignore;
        }

        let object_root = ssz_hash::hash_tree_root_voluntary_exit(exit_epoch, vi);
        let imm = head.imm;
        let domain = bls::compute_domain(
            bls::DOMAIN_VOLUNTARY_EXIT,
            imm.capella_fork_version,
            &imm.genesis_validators_root,
        );
        let signing_root = bls::compute_signing_root(&object_root, &domain);
        let sig = SignedVoluntaryExitView::signature(buf);
        if !bls::verify_one(head.validators.pubkey_decompressed(vi as usize), sig, &signing_root) {
            return Feedback::reject("exit bad signature");
        }
        self.seen_exits.mark(vi as usize);
        self.exit_pool.insert(buf);
        Feedback::Accept
    }

    pub(super) fn pool_bls_change(&mut self, data: &[u8], head: &StateView<'_>) -> Feedback {
        let Ok(buf) = <&[u8; SIGNED_BLS_CHANGE_SIZE]>::try_from(data) else {
            return Feedback::reject("bls change size");
        };
        let vi_u = SignedBlsToExecutionChangeView::validator_index(buf);
        let vi = vi_u as usize;
        if self.seen_bls_changes.contains(vi) {
            return Feedback::AlreadySeen;
        }
        if vi >= head.validators.count() {
            return Feedback::reject("bls change validator out of range");
        }
        let from_pubkey = SignedBlsToExecutionChangeView::from_bls_pubkey(buf);
        let to_address = SignedBlsToExecutionChangeView::to_execution_address(buf);
        if let Err(e) =
            validate::validate_bls_to_execution_change(&head.validators, vi_u, from_pubkey)
        {
            silver_log::debug!(error = %e, "bls_to_execution_change gossip rejected");
            return Feedback::reject("bls change invalid");
        }

        let object_root = ssz_hash::hash_tree_root_bls_change(vi_u, from_pubkey, to_address);
        let imm = head.imm;
        let domain = bls::compute_domain(
            bls::DOMAIN_BLS_TO_EXECUTION_CHANGE,
            imm.genesis_fork_version,
            &imm.genesis_validators_root,
        );
        let signing_root = bls::compute_signing_root(&object_root, &domain);
        let sig = SignedBlsToExecutionChangeView::signature(buf);
        // Signer is the message's `from_bls_pubkey`, not a cached key.
        if !bls::verify_one_compressed(from_pubkey, sig, &signing_root) {
            return Feedback::reject("bls change bad signature");
        }
        self.seen_bls_changes.mark(vi);
        self.bls_change_pool.insert(buf);
        Feedback::Accept
    }

    pub(super) fn pool_proposer_slashing(
        &mut self,
        data: &[u8],
        head: &StateView<'_>,
        sigs: &mut bls::SigBatch,
        handoff: &mut TProducer,
    ) -> Feedback {
        let Ok(buf) = <&[u8; PROPOSER_SLASHING_SIZE]>::try_from(data) else {
            return Feedback::reject("proposer slashing size");
        };
        let proposer_index = ProposerSlashingView::h1_proposer_index(buf) as usize;
        if self.seen_proposer_slashings.contains(proposer_index) {
            return Feedback::AlreadySeen;
        }
        if let Err(e) = validate::validate_proposer_slashing(buf) {
            silver_log::debug!(error = %e, "proposer_slashing gossip rejected");
            return Feedback::reject("proposer slashing invalid");
        }
        if proposer_index >= head.validators.count() {
            return Feedback::reject("proposer slashing index out of range");
        }
        if !head.validators.is_slashable(proposer_index, head.slot.current_epoch()) {
            return Feedback::reject("proposer not slashable");
        }

        let h1_epoch = ProposerSlashingView::h1_slot(buf) / SLOTS_PER_EPOCH;
        let fv = head.epoch.fork_version_at(h1_epoch);
        let domain =
            bls::compute_domain(bls::DOMAIN_BEACON_PROPOSER, fv, &head.imm.genesis_validators_root);
        let sr1 = stf::signing_root_for_block_header(&buf[0..208], &domain);
        let sr2 = stf::signing_root_for_block_header(&buf[208..416], &domain);
        let sig1 = ProposerSlashingView::h1_signature(buf);
        let sig2 = ProposerSlashingView::h2_signature(buf);
        let pubkey = head.validators.pubkey_decompressed(proposer_index);

        sigs.clear();
        sigs.push_one(pubkey, sig1, sr1);
        sigs.push_one(pubkey, sig2, sr2);
        if !sigs.verify_all() {
            return Feedback::reject("proposer slashing bad signature");
        }
        self.seen_proposer_slashings.mark(proposer_index);
        let admission = self.slashing_pool.insert_proposer_slashing(buf, head, handoff);
        silver_log::info!(proposer_index, ?admission, "proposer slashing pooled");
        Feedback::Accept
    }

    /// Returns the offenders of an accepted slashing.
    pub(super) fn pool_attester_slashing(
        &mut self,
        data: &[u8],
        head: &StateView<'_>,
        spec: &SpecConfig,
        clock: &SlotTicker,
        sigs: &mut bls::SigBatch,
        handoff: &mut TProducer,
    ) -> Result<&[u32], Feedback> {
        if attester_slashings_disabled(spec, clock) {
            return Err(Feedback::Ignore);
        }
        if !AttesterSlashingView::check_size(data) {
            return Err(Feedback::reject("attester slashing size"));
        }
        // Spec order: no validator left to slash is an IGNORE before any
        // validity REJECT.
        let seen = |vi| self.seen_attester_slashed.contains(vi);
        match stf::attester_slashing_names_unseen(data, seen, &mut self.attester_slashing_sort_buf)
        {
            None => return Err(Feedback::reject("attester slashing invalid")),
            Some(false) => return Err(Feedback::Ignore),
            Some(true) => {}
        }
        if !stf::validate_attester_slashing_for_gossip(head, data, &mut self.offenders, sigs) {
            return Err(Feedback::reject("attester slashing bad signature"));
        }

        for &idx in &self.offenders {
            self.seen_attester_slashed.mark(idx as usize);
        }
        let admission =
            self.slashing_pool.insert_attester_slashing(data, &self.offenders, head, handoff);
        silver_log::info!(offenders = self.offenders.len(), ?admission, "attester slashing pooled");
        Ok(&self.offenders)
    }

    /// Before the block is hashed or verified. Refuses one whose slot is closed
    /// to its proposer: it cannot add evidence.
    pub(super) fn admit_proposal<'a>(
        &self,
        block: &[u8],
        head: impl FnOnce() -> StateView<'a>,
    ) -> Result<(), PrecheckError> {
        let slot = SignedBeaconBlockView::slot(block);
        let proposer_index = SignedBeaconBlockView::proposer_index(block);
        let closed = self.detection.proposals.is_closed(slot, proposer_index, |index| {
            slashable(&head(), &self.seen_proposer_slashings, index)
        });
        if closed { Err(PrecheckError::SecondProposal { slot, proposer_index }) } else { Ok(()) }
    }

    /// Takes a verified block. Refuses a proposer's second one for a slot,
    /// unless it was pulled: sync may need either.
    pub(super) fn record_proposal(
        &mut self,
        block: &[u8],
        body_root: &B256,
        source: BlockSource,
    ) -> Result<(), PrecheckError> {
        let header = SignedHeader::of_block(block, body_root);
        if !self.detection.proposals.observe(header, source == BlockSource::LocalGossip) {
            return Ok(());
        }
        let slot = SignedBeaconBlockView::slot(block);
        let proposer_index = SignedBeaconBlockView::proposer_index(block);
        match source {
            BlockSource::Rpc => Ok(()),
            BlockSource::LocalGossip => {
                refuse_local(Offence::DoubleProposal, proposer_index, slot);
                Err(PrecheckError::SlashableProposal { slot, proposer_index })
            }
            BlockSource::Gossip => Err(PrecheckError::SecondProposal { slot, proposer_index }),
        }
    }

    /// The API verified a local vote's signature under the spec's fork
    /// version, as gossip verified the public one. Refusal publishes nothing,
    /// so the head's fork schedule does not matter.
    pub(super) fn local_conflict(
        &self,
        m: &NewGossipMsg,
        single: &[u8; SINGLE_ATT_SIZE],
    ) -> Option<Offence> {
        if m.stream_id != LOCAL_GOSSIP_STREAM_ID {
            return None;
        }
        let offence = self.detection.conflicts_with_public(single)?;
        let validator_index = SingleAttestationView::attester_index(single);
        refuse_local(offence, validator_index, SingleAttestationView::slot(single));
        Some(offence)
    }

    /// Takes a public vote whose signature verified.
    pub(super) fn record_vote(&mut self, single: &[u8; SINGLE_ATT_SIZE]) {
        self.detection.record_vote(single);
    }

    /// Takes a public `Attestation` whose signature verified against
    /// `committee`.
    pub(super) fn record_aggregate(&mut self, attestation: &[u8], committee: &[u32]) {
        self.detection.record_aggregate(attestation, committee);
    }

    pub(super) fn has_proofs(&self, wall_slot: Slot) -> bool {
        self.detection.has_proofs(wall_slot)
    }

    /// At most one proof of each kind per call, so the tile loop paces them.
    pub(super) fn publish_proofs(
        &mut self,
        head: &StateView<'_>,
        spec: &SpecConfig,
        clock: &SlotTicker,
        handoff: &mut TProducer,
        mut emit: impl FnMut(BeaconStateEvent),
    ) {
        let wall_slot = clock.current_slot();
        let Self { detection, proof_handoff_stalled: stalled, .. } = self;

        let slashable_proposer = |index| slashable(head, &self.seen_proposer_slashings, index);
        if let Some(proof) = detection.proposals.next_proof(slashable_proposer) {
            let slot = ProposerSlashingView::h1_slot(proof);
            let proposer_index = ProposerSlashingView::h1_proposer_index(proof);
            let (len, write) = (proof.len(), |ssz: &mut [u8]| ssz.copy_from_slice(proof));
            if publish_slashing(handoff, stalled, SlashingKind::Proposer, len, write, &mut emit) {
                silver_log::info!(slot, proposer_index, "detected a double proposal");
                detection.proposals.pop_proof();
            }
        }

        let slashable_attester = |index| slashable(head, &self.seen_attester_slashed, index);
        let verifiable = |epoch| spec.fork_version_at(epoch) == head.epoch.fork_version_at(epoch);
        if let Some(proof) =
            detection.next_attester_proof(wall_slot, slashable_attester, verifiable)
        {
            let (offence, validator_index) = (proof.offence, proof.offenders().next());
            let offenders = proof.offenders().count();
            let (len, write) = (proof.slashing_len(), |ssz: &mut [u8]| proof.write_slashing(ssz));
            let disabled = attester_slashings_disabled(spec, clock);
            if disabled ||
                publish_slashing(handoff, stalled, SlashingKind::Attester, len, write, &mut emit)
            {
                silver_log::info!(
                    ?offence,
                    validator_index,
                    offenders,
                    published = !disabled,
                    "detected an attester offence"
                );
                detection.pop_attester_proof(wall_slot);
            }
        }
    }

    /// Replaces the contents of `slashings`, `exits` and `bls_changes` with
    /// what a block may carry on `pre_state`, its parent advanced into its
    /// epoch.
    pub(super) fn select(
        &self,
        spec: &SpecConfig,
        pre_state: &StateView<'_>,
        slashings: &mut Selection,
        exits: &mut Vec<u8>,
        bls_changes: &mut Vec<u8>,
    ) {
        self.slashing_pool.select(spec, pre_state, slashings);
        exits.clear();
        self.exit_pool.select(spec, pre_state, slashings.offenders(), exits);
        bls_changes.clear();
        self.bls_change_pool.select(pre_state, bls_changes);
    }

    pub(super) fn prune(&mut self, finalized: &StateView<'_>, finalized_slot: Slot) {
        self.detection.proposals.prune_finalized(finalized_slot);
        self.slashing_pool.prune(finalized);
        self.exit_pool.prune(finalized);
        self.bls_change_pool.prune(finalized);
    }

    /// For proofs gossip would refuse: unsigned, or against unknown validators.
    #[cfg(test)]
    pub(super) fn slashing_pool(&mut self) -> &mut SlashingPool {
        &mut self.slashing_pool
    }
}

/// EIP-8560, at the newest epoch the clock's disparity allows.
fn attester_slashings_disabled(spec: &SpecConfig, clock: &SlotTicker) -> bool {
    let slot = clock.latest_slot_with_disparity(MAXIMUM_GOSSIP_CLOCK_DISPARITY);
    spec.attester_slashings_disabled_at(slot / SLOTS_PER_EPOCH)
}

fn refuse_local(offence: Offence, validator_index: u64, slot: Slot) {
    silver_log::error!(
        ?offence,
        validator_index,
        slot,
        "refused a slashable message from our validator client"
    );
}

/// False when the tcache has no room this loop; the caller keeps the message.
/// A stall is logged once, not on every retry.
fn publish_slashing(
    handoff: &mut TProducer,
    stalled: &mut bool,
    kind: SlashingKind,
    len: usize,
    write: impl FnOnce(&mut [u8]),
    emit: &mut impl FnMut(BeaconStateEvent),
) -> bool {
    let Some(ssz_read) = handoff.write_with(len, write) else {
        if !std::mem::replace(stalled, true) {
            silver_log::error!(?kind, "beacon_state tcache full; slashing publication deferred");
        }
        return false;
    };
    *stalled = false;
    emit(BeaconStateEvent::PublishSlashing { kind, ssz: ssz_read });
    true
}

/// Spec `is_slashable_validator` at the head's epoch, for a validator no seen
/// slashing covers yet.
fn slashable(head: &StateView<'_>, seen: &SeenIndices, index: u64) -> bool {
    let index = index as usize;
    !seen.contains(index) &&
        index < head.validators.count() &&
        head.validators.is_slashable(index, head.slot.current_epoch())
}

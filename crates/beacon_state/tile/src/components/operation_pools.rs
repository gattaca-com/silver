use std::collections::hash_map::Entry;

use flux::spine::SpineProducer;
use rustc_hash::FxHashMap;
use silver_beacon_state_data::{SLOTS_PER_EPOCH, SpecConfig, StateReadView, StateView, bls};
use silver_common::{
    BeaconStateEvent, PoolChange, SlashingKind, TProducer,
    ssz_view::{
        AttesterSlashingView, MAX_ATTESTING_INDICES, MAX_BLS_TO_EXECUTION_CHANGES,
        MAX_VOLUNTARY_EXITS, PROPOSER_SLASHING_SIZE, ProposerSlashingView, SIGNED_BLS_CHANGE_SIZE,
        SIGNED_VOLUNTARY_EXIT_SIZE, SignedBlsToExecutionChangeView, SignedVoluntaryExitView,
    },
    ticker::{MAXIMUM_GOSSIP_CLOCK_DISPARITY, SlotTicker},
};
use silver_slashing::{Selection, SlashingPool};

use crate::{
    error::VoluntaryExitError,
    shared::{feedback::Feedback, seen_validators::SeenIndices},
    ssz_hash, stf, validate,
};

pub struct OperationPools {
    seen_exits: SeenIndices,
    seen_bls_changes: SeenIndices,
    seen_proposer_slashings: SeenIndices,
    seen_attester_slashed: SeenIndices,
    offenders: Vec<u32>,
    attester_slashing_sort_buf: Vec<u64>,
    slashing_pool: SlashingPool,
    /// Gossip-verified voluntary exits, one per validator: the first valid exit
    /// wins, as on gossip, and a block holds at most one exit per validator.
    ///
    /// The signature is checked once, at admission. Its domain is pinned to
    /// Capella (EIP-7044) and the signer's index is finalized in practice
    /// (active for `SHARD_COMMITTEE_PERIOD`), so it holds on every fork
    /// built on.
    exits: FxHashMap<u32, [u8; SIGNED_VOLUNTARY_EXIT_SIZE]>,
    /// Gossip-verified BLS to execution changes, one per validator: the first
    /// valid change wins, as on gossip, and a block holds at most one change
    /// per validator.
    ///
    /// The signature is checked once, at admission: its domain is fork-agnostic
    /// and its signer is the message's own `from_bls_pubkey`. Only the
    /// credentials it must match can differ between forks, so `select`
    /// re-checks those.
    bls_changes: FxHashMap<u32, [u8; SIGNED_BLS_CHANGE_SIZE]>,
    events: Option<SpineProducer<BeaconStateEvent>>,
}

impl OperationPools {
    pub fn new(validator_capacity: usize) -> Self {
        Self {
            seen_exits: SeenIndices::new(validator_capacity),
            seen_bls_changes: SeenIndices::new(validator_capacity),
            seen_proposer_slashings: SeenIndices::new(validator_capacity),
            seen_attester_slashed: SeenIndices::new(validator_capacity),
            offenders: Vec::with_capacity(MAX_ATTESTING_INDICES),
            attester_slashing_sort_buf: Vec::with_capacity(2 * MAX_ATTESTING_INDICES),
            slashing_pool: SlashingPool::default(),
            exits: FxHashMap::default(),
            bls_changes: FxHashMap::default(),
            events: None,
        }
    }

    pub fn with_producer(&mut self, events: SpineProducer<BeaconStateEvent>) {
        self.events = Some(events);
        self.slashing_pool.with_producer(events);
    }

    pub fn pool_exit(
        &mut self,
        buf: &[u8; SIGNED_VOLUNTARY_EXIT_SIZE],
        head: &StateView<'_>,
        spec: &SpecConfig,
        clock: &SlotTicker,
    ) -> Feedback {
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
        if let Entry::Vacant(slot) = self.exits.entry(vi as u32) {
            slot.insert(*buf);
            if let Some(events) = &mut self.events {
                events.produce(&BeaconStateEvent::PoolChange(PoolChange::ExitAdded(*buf)).into());
            }
        }
        Feedback::Accept
    }

    pub fn pool_bls_change(
        &mut self,
        buf: &[u8; SIGNED_BLS_CHANGE_SIZE],
        head: &StateView<'_>,
    ) -> Feedback {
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
        if let Entry::Vacant(slot) = self.bls_changes.entry(vi as u32) {
            slot.insert(*buf);
            if let Some(events) = &mut self.events {
                events.produce(
                    &BeaconStateEvent::PoolChange(PoolChange::BlsChangeAdded(*buf)).into(),
                );
            }
        }
        Feedback::Accept
    }

    pub fn pool_proposer_slashing(
        &mut self,
        buf: &[u8; PROPOSER_SLASHING_SIZE],
        head: &StateView<'_>,
        sigs: &mut bls::SigBatch,
        handoff: &mut TProducer,
    ) -> Feedback {
        let proposer_index = ProposerSlashingView::h1_proposer_index(buf) as usize;
        if self.seen_proposer_slashings.contains(proposer_index) {
            return Feedback::AlreadySeen;
        }
        if let Err(e) = validate::validate_proposer_slashing(buf) {
            silver_log::debug!(error = %e, "proposer_slashing gossip rejected");
            return Feedback::reject("proposer slashing invalid");
        }
        let current_epoch = head.slot.current_epoch();
        if proposer_index >= head.validators.count() {
            return Feedback::reject("proposer slashing index out of range");
        }
        if !head.validators.is_slashable(proposer_index, current_epoch) {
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

    /// EIP-8560, at the newest epoch the clock's disparity allows.
    pub fn attester_slashings_disabled(spec: &SpecConfig, clock: &SlotTicker) -> bool {
        let slot = clock.latest_slot_with_disparity(MAXIMUM_GOSSIP_CLOCK_DISPARITY);
        spec.attester_slashings_disabled_at(slot / SLOTS_PER_EPOCH)
    }

    /// The offenders of an accepted slashing.
    pub fn pool_attester_slashing(
        &mut self,
        data: &[u8],
        head: &StateView<'_>,
        spec: &SpecConfig,
        clock: &SlotTicker,
        sigs: &mut bls::SigBatch,
        handoff: &mut TProducer,
    ) -> Result<&[u32], Feedback> {
        if Self::attester_slashings_disabled(spec, clock) {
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

    /// Spec `is_slashable_validator` at the head's epoch, for a validator no
    /// seen slashing of `kind` covers yet.
    pub fn slashable(&self, kind: SlashingKind, head: &StateView<'_>, index: u64) -> bool {
        let seen = match kind {
            SlashingKind::Proposer => &self.seen_proposer_slashings,
            SlashingKind::Attester => &self.seen_attester_slashed,
        };
        let index = index as usize;
        !seen.contains(index) &&
            index < head.validators.count() &&
            head.validators.is_slashable(index, head.slot.current_epoch())
    }

    /// Replaces `slashings`, `exits` and `bls_changes` with what a block may
    /// carry on `pre_state`, the proposal's parent advanced into its epoch.
    /// Exits and changes come in validator order.
    pub fn select(
        &self,
        spec: &SpecConfig,
        pre_state: &StateView<'_>,
        slashings: &mut Selection,
        exits: &mut Vec<u8>,
        bls_changes: &mut Vec<u8>,
    ) {
        self.slashing_pool.select(spec, pre_state, slashings);

        // Slashing initiates the exit of the validators slashed earlier in the
        // same block, so their exits would fail the block.
        let slashed = slashings.offenders();
        let current_epoch = pre_state.slot.current_epoch();
        let mut indices: Vec<_> = self.exits.keys().copied().collect();
        indices.sort_unstable();
        let includable = indices
            .iter()
            .map(|vi| (*vi, &self.exits[vi]))
            .filter(|&(vi, ssz)| {
                !slashed.contains(&(vi as usize)) &&
                    validate::validate_voluntary_exit(
                        spec,
                        &pre_state.validators,
                        vi.into(),
                        SignedVoluntaryExitView::epoch(ssz),
                        current_epoch,
                    )
                    .is_ok() &&
                    // Electra: the exit waits until the validator's partial
                    // withdrawals drain.
                    stf::get_pending_balance_to_withdraw(&pre_state.pending, vi) == 0
            })
            .take(MAX_VOLUNTARY_EXITS);
        exits.clear();
        for (_, ssz) in includable {
            exits.extend_from_slice(ssz);
        }

        // Checks lazily in index order, so a large pool costs one pubkey hash
        // per candidate up to the limit, not one per entry.
        indices.clear();
        indices.extend(self.bls_changes.keys());
        indices.sort_unstable();
        let includable = indices
            .iter()
            .map(|vi| (*vi, &self.bls_changes[vi]))
            .filter(|&(vi, ssz)| credentials_match(pre_state, vi, ssz))
            .take(MAX_BLS_TO_EXECUTION_CHANGES);
        bls_changes.clear();
        for (_, ssz) in includable {
            bls_changes.extend_from_slice(ssz);
        }
    }

    pub fn prune(&mut self, finalized: &StateView<'_>) {
        self.slashing_pool.prune(finalized);

        // Drops exits that can never be included again: the validator's exit is
        // initiated in `finalized`, by this exit, an earlier one or a slashing.
        // Exits not yet includable stay.
        let validators = &finalized.validators;
        self.exits.retain(|&vi, _| {
            let keep =
                vi as usize >= validators.count() || validators.exit_epoch(vi as usize) == u64::MAX;
            if !keep && let Some(events) = &mut self.events {
                events.produce(
                    &BeaconStateEvent::PoolChange(PoolChange::ExitRemoved { validator_index: vi })
                        .into(),
                );
            }
            keep
        });

        // Drops changes `finalized` rules out for good: the credentials already
        // changed, or the finalized validator at the index is not the signer's.
        // Changes for validators past the finalized registry stay.
        self.bls_changes.retain(|&vi, ssz| {
            let keep = vi as usize >= validators.count() || credentials_match(finalized, vi, ssz);
            if !keep && let Some(events) = &mut self.events {
                events.produce(
                    &BeaconStateEvent::PoolChange(PoolChange::BlsChangeRemoved {
                        validator_index: vi,
                    })
                    .into(),
                );
            }
            keep
        });
    }
}

fn credentials_match(state: &StateReadView, vi: u32, ssz: &[u8; SIGNED_BLS_CHANGE_SIZE]) -> bool {
    let from_pubkey = SignedBlsToExecutionChangeView::from_bls_pubkey(ssz);
    validate::validate_bls_to_execution_change(&state.validators, vi.into(), from_pubkey).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    impl OperationPools {
        /// For proofs gossip would refuse: unsigned, or against unknown
        /// validators.
        pub fn slashing_pool(&mut self) -> &mut SlashingPool {
            &mut self.slashing_pool
        }
    }
}

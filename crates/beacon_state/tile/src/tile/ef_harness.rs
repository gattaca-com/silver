use silver_beacon_state_data::{
    B256, Checkpoint, SLOTS_PER_EPOCH, ShufflingId, Slot, StateId,
    bls::{self, CheckedSignature},
};
use silver_common::{BlockSource, PayloadValidationStatus};

use super::{BeaconStateTile, Feedback, envelopes::EnvelopeCheck};
use crate::{
    components::{
        fork_choice::{ForkChoice, VoteSource, VoteStatus},
        pending_blocks::StagedVerdict,
        vote_pools::Vote,
    },
    error::RejectReason,
    shared::unverified::Unverified,
    stf, validate,
};

/// EF `fork_choice`/`sync` vector harness API: thin gated wrappers over the
/// private production methods.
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
            EnvelopeCheck::Ready { block_root, .. } => Some(block_root),
            EnvelopeCheck::AwaitBlock(_) | EnvelopeCheck::Ignore | EnvelopeCheck::Reject => None,
        }
    }

    pub fn ef_apply_payload_attestation(&mut self, ssz: &[u8]) -> bool {
        match self.prepare_ptc(ssz) {
            Ok(p) => {
                let Some(signature) = CheckedSignature::parse(&p.signature) else {
                    return false;
                };
                self.commit_ptc(&p.vote, &signature);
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
        self.pending_blocks.reject(block_root, slot, RejectReason::FailedTransition, None);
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
            let mut g = self.states.owner().write();
            let mut w = g.epoch.roll_inheriting(old.epoch_idx);
            w.state_mut().finalized_checkpoint = cp;
            w.commit()
        };
        self.ef_replace_state(block_root, StateId { epoch_idx: Some(epoch_idx), ..old });
    }

    /// Overwrites `block_root`'s post-state committed bid `gas_limit` in a
    /// child fork.
    pub fn ef_set_state_bid_gas_limit(&mut self, block_root: &B256, gas_limit: u64) {
        let mut fork = self.states.draft(self.ef_state_of(block_root));
        fork.view.slot.state_mut().latest_execution_payload_bid.gas_limit = gas_limit;
        let new = fork.commit();
        self.ef_replace_state(block_root, new);
    }

    pub fn ef_set_block_timely(&mut self, block_root: &B256, timely: bool) {
        self.fork_choice.block_mut(block_root).timely = timely;
    }

    fn ef_state_of(&self, block_root: &B256) -> StateId {
        self.fork_choice.block(block_root).expect("block in fork choice").state_id
    }

    fn ef_replace_state(&mut self, block_root: &B256, new: StateId) {
        let state_id = &mut self.fork_choice.block_mut(block_root).state_id;
        let old = *state_id;
        *state_id = new;
        if self.states.last_applied() == old {
            let _ = self.states.adopt(new);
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
            EnvelopeCheck::Ready { block_root, .. } => {
                if self.fork_choice.is_payload_verified(&block_root) {
                    return Feedback::AlreadySeen;
                }
                if !validate::envelope_block_hash_matches(ssz) {
                    return Feedback::reject("envelope block hash");
                }
                self.mark_envelope_verified(block_root, ssz);
                self.recompute_head(|_| {});
                Feedback::Accept
            }
            EnvelopeCheck::AwaitBlock(block_root)
                if self.pending_blocks.failed_transition(&block_root) =>
            {
                Feedback::reject("envelope block failed validation")
            }
            EnvelopeCheck::AwaitBlock(_) | EnvelopeCheck::Ignore => Feedback::Ignore,
            EnvelopeCheck::Reject => Feedback::reject("envelope invalid"),
        }
    }

    /// EF `fork_choice` vector path only: production gossip reaches the same
    /// work through `handle_attestation` / `handle_aggregate_and_proof`, which
    /// have already resolved the committee by the time votes are recorded.
    fn apply_attestation(&mut self, att: &[u8]) -> Feedback {
        use silver_common::ssz_view::AttestationView;

        let data = AttestationView::data(att);
        if !validate::attestation_index_ok(
            self.spec.gloas_active_at(data.target_epoch()),
            data.index(),
        ) {
            return Feedback::reject("attestation data index");
        }
        let canon_id = self.epoch_start_state(self.canonical_state_id(), data.slot());
        let att_epoch = data.slot() / SLOTS_PER_EPOCH;
        let view = self.states.read_view(canon_id);
        let Some(shuffling_id) = ShufflingId::from_state(&view, att_epoch) else {
            return Feedback::Ignore;
        };
        if self.fork_choice.check_vote(&data.into(), shuffling_id, VoteSource::Block) !=
            VoteStatus::Eligible
        {
            return Feedback::Ignore;
        }
        let committees = self.states.committees(canon_id, shuffling_id);
        let n = committees.view.validators.count();
        let mut attesters = Vec::new();
        if stf::AttestedCommittees::new(att, &committees.shuffling)
            .and_then(|c| c.attesters_into(n, &mut attesters))
            .is_err()
        {
            return Feedback::reject("attestation committees invalid");
        }
        if attesters.is_empty() {
            return Feedback::reject("attestation has no attesters");
        }

        let target = stf::BlockVote::from(data).target;
        self.fork_choice.record_or_defer_votes(target, &attesters, n, self.ticker.current_slot());
        Feedback::Accept
    }
}

/// EF `gossip_validation` entry points for the batched vote topics: one
/// message at a time, verified alone and committed, as the batch path does for
/// each survivor.
impl BeaconStateTile {
    pub fn ef_gossip_proposer_preferences(&mut self, ssz: &[u8]) -> Feedback {
        self.handle_proposer_preferences(ssz, false)
    }

    pub fn ef_gossip_execution_payload_bid(&mut self, ssz: &[u8]) -> Feedback {
        self.handle_execution_payload_bid(ssz)
    }

    pub fn ef_gossip_sync_committee_message(&mut self, ssz: &[u8], subnet: u64) -> Feedback {
        match self.prepare_sync_message(ssz, subnet) {
            Ok(p) => self.ef_verify_and_commit(p.map(Vote::SyncMessage)),
            Err(feedback) => feedback,
        }
    }

    pub fn ef_gossip_payload_attestation(&mut self, ssz: &[u8]) -> Feedback {
        match self.prepare_ptc(ssz) {
            Ok(p) => self.ef_verify_and_commit(p.map(Vote::Ptc)),
            Err(feedback) => feedback,
        }
    }

    fn ef_verify_and_commit(&mut self, prepared: Unverified<Vote>) -> Feedback {
        let Some(sig) = CheckedSignature::parse(&prepared.signature) else {
            return Feedback::reject(prepared.vote.signature_malformed());
        };
        if !bls::verify_one_checked(&prepared.pubkey, &sig, &prepared.signing_root) {
            return Feedback::reject("vote bad signature");
        }
        let feedback = self.commit_vote(&prepared.vote, &sig);
        self.recompute_head(|_| {});
        feedback
    }
}

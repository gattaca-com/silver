use flux_profiler::timed;
use silver_beacon_state_data::{
    B256, Epoch, SLOTS_PER_EPOCH, ShufflingId, Slot, ValidatorsView, validator_capacity,
};
use silver_ssz::ssz_view::{MAX_ATTESTATIONS_ELECTRA, MAX_ATTESTING_INDICES};

use super::{ForkChoice, ForkChoiceNode, vote_targets::VoteTargets};
use crate::{
    BeaconStateCounters,
    shared::block::{ExecutionStatus, PayloadStatus},
    stf::{BlockVote, VoteInsert, VoteTarget},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum VoteSource {
    Block,
    Gossip,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VoteStatus {
    Eligible,
    UnknownBlock,
    AwaitingPayload,
    NewerThanVote,
    BadEpoch,
    WrongTarget,
    Unverifiable,
    SameSlotPayload,
    InvalidPayload,
}

impl VoteStatus {
    fn needs_evidence(self) -> bool {
        matches!(self, Self::UnknownBlock | Self::AwaitingPayload)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct PendingBlockVote {
    pub(super) vote: BlockVote,
    shuffling: ShufflingId,
    validator_count: usize,
}

impl VoteTarget {
    // Spec `update_latest_messages`. A Gloas vote can name a pre-fork
    // block after skipped slots, so the attestation determines the rule.
    fn supersedes(&self, previous: &Self, gloas_fork_epoch: Epoch) -> bool {
        if self.target_epoch >= gloas_fork_epoch {
            self.attestation_slot > previous.attestation_slot
        } else {
            self.target_epoch > previous.target_epoch
        }
    }
}

/// Each vote stores two small ids into `targets`, not the targets themselves.
/// A vote is then 8 bytes, so a scan over all validators reads far less memory.
#[derive(Default)]
pub(super) struct VoteTracker {
    pub(super) votes: Vec<Vote>,
    /// Validator indices whose vote moved since the last `recompute_head`.
    pub(super) dirty: Vec<u32>,
    equivocating: Vec<u64>,
    targets: VoteTargets,
    gloas_fork_epoch: Epoch,
}

impl VoteTracker {
    pub fn with_capacity(capacity: usize, gloas_fork_epoch: Epoch) -> Self {
        Self {
            votes: vec![Vote::default(); capacity],
            dirty: Vec::with_capacity(capacity),
            equivocating: vec![0u64; capacity.div_ceil(64)],
            targets: VoteTargets::default(),
            gloas_fork_epoch,
        }
    }

    /// Deposits grow the registry past the boot-time capacity.
    #[inline]
    pub(super) fn ensure_validators(&mut self, count: usize) {
        if count > self.votes.len() {
            self.grow(count);
        }
    }

    #[cold]
    fn grow(&mut self, count: usize) {
        let capacity = validator_capacity(count);
        self.votes.resize(capacity, Vote::default());
        self.equivocating.resize(capacity.div_ceil(64), 0);
        silver_log::info!(capacity, "fork-choice vote tracker grew");
    }

    pub fn record_votes(
        &mut self,
        target: &VoteTarget,
        validators: &[u32],
        validator_count: usize,
    ) {
        self.ensure_validators(validator_count);
        if self.targets.needs_compaction() {
            self.compact_targets();
        }
        let id = self.targets.get_or_insert(target);
        for &validator in validators {
            self.record_vote(id, target, validator, validator_count);
        }
    }

    fn record_vote(
        &mut self,
        id: u32,
        target: &VoteTarget,
        validator: u32,
        validator_count: usize,
    ) {
        let validator_idx = validator as usize;
        if validator_idx >= validator_count || self.is_equivocating(validator_idx) {
            return;
        }
        let v = &mut self.votes[validator_idx];
        if v.latest != 0 && !target.supersedes(self.targets.get(v.latest), self.gloas_fork_epoch) {
            return;
        }
        v.latest = id;
        self.dirty.push(validator);
    }

    fn is_equivocating(&self, idx: usize) -> bool {
        let (w, b) = (idx / 64, idx % 64);
        self.equivocating.get(w).is_some_and(|word| word & (1u64 << b) != 0)
    }

    pub fn mark_equivocating(&mut self, idx: usize) {
        self.ensure_validators(idx + 1);
        let (w, b) = (idx / 64, idx % 64);
        let word = &mut self.equivocating[w];
        if *word & (1u64 << b) != 0 {
            return;
        }
        *word |= 1u64 << b;
        let v = &mut self.votes[idx];
        if v.applied != 0 || v.latest != 0 {
            v.latest = 0;
            self.dirty.push(idx as u32);
        }
    }

    /// Walks every validator's vote. So it runs only at finalization, or when
    /// the target table has doubled, never per block.
    pub(super) fn compact_targets(&mut self) {
        self.targets.compact(self.votes.iter_mut().flat_map(|v| [&mut v.latest, &mut v.applied]));
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct Vote {
    latest: u32,
    applied: u32,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(super) struct WeightDelta {
    pub pending: i64,
    pub empty: i64,
    pub full: i64,
}

impl WeightDelta {
    #[inline]
    pub(super) fn total(&self) -> i64 {
        self.pending + self.empty + self.full
    }
}

#[inline]
pub(super) fn branch_voted_for(
    node: &ForkChoiceNode,
    vote_slot: Slot,
    present: bool,
) -> PayloadStatus {
    if node.payload.is_gloas && node.slot < vote_slot {
        if present { PayloadStatus::Full } else { PayloadStatus::Empty }
    } else {
        PayloadStatus::Pending
    }
}

#[inline]
fn add_vote_weight_changes(d: &mut WeightDelta, branch: PayloadStatus, v: i64) {
    match branch {
        PayloadStatus::Full => d.full += v,
        PayloadStatus::Empty => d.empty += v,
        PayloadStatus::Pending => d.pending += v,
    }
}

impl ForkChoice {
    /// Fold vote/balance movement into `self.weight_deltas` (staged for
    /// `apply_score_changes`). Unapplied balance moves fold first, so a dirty
    /// vote visited afterwards finds its weight already carried and returns.
    #[timed]
    pub(super) fn compute_weight_deltas(&mut self) {
        let Self { vote_tracker, lookup, nodes, justified, weight_deltas: deltas, .. } = self;
        let (applied_balances, balances, unapplied) = justified.pending_weight_update();
        let validator_count = balances.len();
        vote_tracker.ensure_validators(validator_count);
        let VoteTracker { votes, dirty, targets, .. } = vote_tracker;

        deltas.clear();
        deltas.resize(nodes.len(), WeightDelta::default());

        let resolved = targets.resolve(lookup, nodes);
        let mut apply = |vote: &mut Vote, old_balance: u64, new_balance: u64| {
            if vote.applied == vote.latest && old_balance == new_balance {
                return;
            }
            if let Some((node, branch)) = resolved[vote.applied as usize] {
                add_vote_weight_changes(&mut deltas[node], branch, -(old_balance as i64));
            }
            if let Some((node, branch)) = resolved[vote.latest as usize] {
                add_vote_weight_changes(&mut deltas[node], branch, new_balance as i64);
                vote.applied = vote.latest;
            } else {
                vote.applied = 0;
            }
        };

        // `applied_balances` may be shorter than the current validator set;
        // validators added since then carry no prior weight.
        for &vi in unapplied {
            let vi = vi as usize;
            if vi < validator_count {
                let applied_balance = applied_balances.get(vi).copied().unwrap_or(0);
                apply(&mut votes[vi], applied_balance, balances[vi]);
            }
        }
        for &vi in dirty.iter() {
            let vi = vi as usize;
            if vi < validator_count {
                apply(&mut votes[vi], balances[vi], balances[vi]);
            }
        }
    }
}

impl ForkChoice {
    /// Both sources have checked the data index and use signers from
    /// `shuffling`. Only the voted branch can establish the remaining facts.
    pub(crate) fn check_vote(
        &self,
        vote: &BlockVote,
        shuffling: ShufflingId,
        source: VoteSource,
    ) -> VoteStatus {
        let target = &vote.target;
        if target.target_epoch != target.attestation_slot / SLOTS_PER_EPOCH {
            return VoteStatus::BadEpoch;
        }
        let Some(idx) = self.find_node_idx(&target.block_root) else {
            return VoteStatus::UnknownBlock;
        };
        match self.ancestor_at(idx, target.target_epoch * SLOTS_PER_EPOCH) {
            Some(block) if block.block_root == vote.target_root => {}
            Some(_) => return VoteStatus::WrongTarget,
            None => return VoteStatus::Unverifiable,
        }
        if target.target_epoch != shuffling.epoch || !self.shares_shuffling(idx, shuffling) {
            return VoteStatus::Unverifiable;
        }
        let node = &self.nodes[idx];
        // Gossip can still pool a vote for a newer block, so its payload
        // checks apply even when the vote cannot carry weight.
        let newer = node.slot > target.attestation_slot;
        if target.payload_present && (!newer || source == VoteSource::Gossip) {
            if node.slot == target.attestation_slot {
                return VoteStatus::SameSlotPayload;
            }
            // An ancestor can invalidate the payload before its envelope
            // arrives. Gossip waits for the envelope before rejecting a vote.
            if node.execution_status == ExecutionStatus::Invalid &&
                (node.payload.verified || source == VoteSource::Block)
            {
                return VoteStatus::InvalidPayload;
            }
            // Optimistic sync admits a judged payload to the store while
            // gossip still needs the EL's final verdict.
            if !node.payload.verified ||
                (source == VoteSource::Gossip &&
                    node.execution_status == ExecutionStatus::Optimistic)
            {
                return VoteStatus::AwaitingPayload;
            }
        }
        if newer { VoteStatus::NewerThanVote } else { VoteStatus::Eligible }
    }

    pub(super) fn record_block_vote(
        &mut self,
        vote: BlockVote,
        shuffling: ShufflingId,
        validators: &[u32],
        validator_count: usize,
    ) {
        let pending = PendingBlockVote { vote, shuffling, validator_count };
        if self.apply_block_vote(&pending, validators).needs_evidence() &&
            vote.target.target_epoch >= self.finalized_checkpoint.epoch
        {
            self.park_block_vote(pending, validators);
        }
    }

    fn park_block_vote(&mut self, pending: PendingBlockVote, validators: &[u32]) {
        // Under pressure, prefer the two most recent target epochs.
        // Use the incoming vote's epoch because sync can lag the clock.
        let keep_from = pending.vote.target.target_epoch.saturating_sub(1);
        let result = self.pending_block_votes.push_unique(
            pending,
            validators,
            2 * SLOTS_PER_EPOCH as usize * MAX_ATTESTATIONS_ELECTRA,
            MAX_ATTESTATIONS_ELECTRA * MAX_ATTESTING_INDICES,
            |p| p.vote.target.target_epoch >= keep_from,
        );
        let (counter, reclaimed) = match result {
            VoteInsert::Duplicate => return,
            VoteInsert::Inserted { reclaimed } => {
                (BeaconStateCounters::BlockVotesParked, reclaimed)
            }
            VoteInsert::Full { reclaimed } => {
                (BeaconStateCounters::BlockVotesDroppedAtCapacity, reclaimed)
            }
        };
        counter.add(validators.len() as u64);
        if reclaimed != 0 {
            BeaconStateCounters::BlockVotesReclaimed.add(reclaimed as u64);
        }
    }

    fn apply_block_vote(&mut self, pending: &PendingBlockVote, validators: &[u32]) -> VoteStatus {
        let vote = &pending.vote;
        let status = self.check_vote(vote, pending.shuffling, VoteSource::Block);
        if status == VoteStatus::Eligible {
            self.record_or_defer_votes(
                vote.target,
                validators,
                pending.validator_count,
                self.current_slot,
            );
        }
        status
    }

    pub(super) fn retry_block_votes(&mut self, root: &B256) {
        let mut pending = std::mem::take(&mut self.pending_block_votes);
        pending.retain(|p, validators| {
            if p.vote.target.block_root != *root {
                return true;
            }
            let counter = match self.apply_block_vote(p, validators) {
                status if status.needs_evidence() => return true,
                VoteStatus::Eligible => BeaconStateCounters::BlockVotesPromoted,
                _ => BeaconStateCounters::BlockVotesRejectedOnRetry,
            };
            counter.add(validators.len() as u64);
            false
        });
        self.pending_block_votes = pending;
    }

    #[cfg(test)]
    pub fn record_votes(
        &mut self,
        target: &VoteTarget,
        validators: &[u32],
        validator_count: usize,
    ) {
        self.vote_tracker.record_votes(target, validators, validator_count);
    }

    pub fn mark_equivocating(&mut self, idx: usize) {
        self.vote_tracker.mark_equivocating(idx);
    }

    /// Spec `is_head_weak` counts equivocators at their raw effective balance,
    /// slashed or not, so `JustifiedBalances` cannot serve here.
    pub fn weigh_boost_parent_equivocators(
        &mut self,
        committees: impl Iterator<Item = u32>,
        justified: ValidatorsView<'_>,
    ) {
        let weight = committees
            .map(|vi| vi as usize)
            .filter(|&vi| self.vote_tracker.is_equivocating(vi))
            .map(|vi| justified.effective_balance(vi))
            .sum();
        self.boost_parent_equivocators = Some(weight);
    }

    /// Spec `on_attestation` folds a vote only once `current_slot >= slot + 1`;
    /// a vote for `current_slot` or later (clock disparity) stays deferred.
    pub fn record_or_defer_votes(
        &mut self,
        target: VoteTarget,
        validators: &[u32],
        validator_count: usize,
        current_slot: Slot,
    ) {
        if target.attestation_slot >= current_slot {
            self.pending_votes.push(target, validators);
        } else {
            self.vote_tracker.record_votes(&target, validators, validator_count);
        }
    }

    pub fn drain_pending_votes(&mut self, validator_count: usize, current_slot: Slot) {
        let Self { vote_tracker, pending_votes, .. } = self;
        pending_votes.retain(|target, validators| {
            if target.attestation_slot >= current_slot {
                return true;
            }
            vote_tracker.record_votes(target, validators, validator_count);
            false
        });
    }
}

#[cfg(test)]
mod tests {
    use super::VoteTracker;
    use crate::{components::fork_choice::vote_targets::MIN_COMPACT_AT, stf::VoteTarget};

    /// Without finality, `prune` never runs, yet every epoch adds new targets.
    /// The table must still shrink on its own and keep each validator's newest
    /// vote.
    #[test]
    fn targets_stay_bounded_without_finality() {
        const VALIDATORS: u32 = 64;
        let mut tracker = VoteTracker::with_capacity(VALIDATORS as usize, 0);
        let target = |epoch: u64, slot: u64| VoteTarget {
            block_root: [(slot % 251) as u8; 32],
            target_epoch: epoch,
            attestation_slot: slot,
            payload_present: false,
        };
        for epoch in 1..=1000u64 {
            for slot in epoch * 32..epoch * 32 + 32 {
                let validator = (slot % 32) as u32;
                tracker.record_votes(
                    &target(epoch, slot),
                    &[validator, validator + 32],
                    VALIDATORS as usize,
                );
            }
        }
        assert!(tracker.targets.len() <= 2 * MIN_COMPACT_AT, "{} targets", tracker.targets.len());
        for (validator, vote) in tracker.votes.iter().enumerate() {
            let epoch = tracker.targets.get(vote.latest).target_epoch;
            assert_eq!(epoch, 1000, "validator {validator} lost its newest vote");
        }
    }

    #[test]
    fn grows_past_boot_capacity() {
        let mut tracker = VoteTracker::with_capacity(4, 0);
        let target = VoteTarget {
            block_root: [1; 32],
            target_epoch: 1,
            attestation_slot: 32,
            payload_present: false,
        };
        tracker.mark_equivocating(200);
        tracker.record_votes(&target, &[4, 199, 200], 201);
        assert!(tracker.votes.len() >= 201);
        assert!(tracker.is_equivocating(200), "equivocation past capacity was dropped");
        assert_eq!(tracker.dirty, [4, 199]);
    }
}

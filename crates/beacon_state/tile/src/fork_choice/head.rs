use flux_profiler::timed;
use silver_beacon_state_data::{
    B256, Epoch, MIN_SEED_LOOKAHEAD, PTC_SIZE, SLOTS_PER_EPOCH, ShufflingId, Slot,
};
use silver_common::PayloadResolution;

use super::{
    ExecutionStatus, ForkChoice, GENESIS_EPOCH, NULL, PROPOSER_SCORE_BOOST_PERCENT, PayloadStatus,
    REORG_HEAD_WEIGHT_THRESHOLD, ROOT, WeightDelta, committee_fraction,
};

impl ForkChoice {
    /// Fold `self.weight_deltas` (staged by the caller) into the node weights.
    #[timed]
    pub fn apply_score_changes(&mut self) {
        debug_assert!(self.weight_deltas.len() >= self.nodes.len());
        self.add_proposer_boost(self.applied_boost_root, -(self.applied_boost_score as i64));
        let withheld = self.boost_parent_is_weak();
        self.applied_boost_root = self.proposer_boost_root;
        self.applied_boost_score = if withheld { 0 } else { self.proposer_boost_score() };
        self.add_proposer_boost(self.applied_boost_root, self.applied_boost_score as i64);
        self.fold_weight_deltas();

        for i in (0..self.nodes.len()).rev() {
            let parent = self.nodes[i].parent_ix;
            if parent != NULL {
                self.maybe_update_best_branch(parent, i);
            }
        }
        self.head_moved = true;
    }

    fn fold_weight_deltas(&mut self) {
        for i in (0..self.nodes.len()).rev() {
            let n = &mut self.nodes[i];
            let passed_up = n.apply_weight_delta(self.weight_deltas[i]);
            let (parent, edge) = (n.parent_ix, n.payload.parent_status);

            if parent != NULL {
                if edge == PayloadStatus::Full {
                    self.weight_deltas[parent].full += passed_up;
                } else {
                    self.weight_deltas[parent].empty += passed_up;
                }
            }
        }
    }

    fn add_proposer_boost(&mut self, root: B256, score: i64) {
        if root != [0u8; 32] &&
            let Some(i) = self.lookup.get(&root)
        {
            self.weight_deltas[i].pending = self.weight_deltas[i].pending.saturating_add(score);
        }
    }

    /// Spec `get_proposer_score`.
    pub fn proposer_boost_score(&self) -> u64 {
        committee_fraction(self.justified.total_weight(), PROPOSER_SCORE_BOOST_PERCENT)
    }

    /// Spec Gloas `is_head_weak` on the equivocated parent, if any. It weighs
    /// the parent without the boost, so the votes fold first.
    fn boost_parent_is_weak(&mut self) -> bool {
        let Some((parent, equivocators)) =
            self.equivocated_boost_parent().zip(self.boost_parent_equivocators)
        else {
            return false;
        };
        self.fold_weight_deltas();
        self.weight_deltas.fill(WeightDelta::default());

        let threshold =
            committee_fraction(self.justified.total_weight(), REORG_HEAD_WEIGHT_THRESHOLD);
        self.nodes[parent].weight + equivocators < threshold
    }

    /// The boosted block's parent, when the boost applies only if it is strong.
    pub fn equivocated_boost_parent(&self) -> Option<usize> {
        self.boost_parent_equivocators?;
        Some(self.nodes[self.find_node_idx(&self.proposer_boost_root)?].parent_ix)
    }

    /// The conditions of spec Gloas `should_apply_proposer_boost` that hold for
    /// the whole boost: PTC-timely blocks of the parent's slot arrived before
    /// the boosted block's slot began.
    pub(super) fn extends_equivocation(&self, root: &B256) -> bool {
        let Some(idx) = self.find_node_idx(root) else { return false };
        let Some(parent) = self.parent(idx) else { return false };
        let node = &self.nodes[idx];
        node.payload.is_gloas &&
            parent.slot + 1 == node.slot &&
            self.nodes.iter().any(|n| {
                n.slot == parent.slot &&
                    n.proposer_index == parent.proposer_index &&
                    n.ptc_timely &&
                    n.block_root != parent.block_root
            })
    }

    pub fn find_head(&self) -> B256 {
        let justified_idx = match self.find_node_idx(&self.justified_checkpoint.root) {
            Some(idx) => idx,
            None => return self.justified_checkpoint.root,
        };

        let best_desc = self.resolved_branch_best_desc(justified_idx);
        if self.node_is_viable_for_head(best_desc) {
            return self.nodes[best_desc].block_root;
        }

        debug_assert!(
            self.node_is_viable_for_head(best_desc),
            "find_head: non-viable best descendant (proto-array scoring bug)",
        );
        self.nodes[justified_idx].block_root
    }

    pub fn fcu_execution_hashes(&self) -> FcuExecutionHashes {
        let zero = [0u8; 32];
        let Some(ji) = self.find_node_idx(&self.justified_checkpoint.root) else {
            return FcuExecutionHashes {
                head_root: zero,
                head_payload_root: zero,
                head_block_hash: zero,
                safe_block_hash: zero,
                finalized_block_hash: zero,
            };
        };

        let best_desc = self.resolved_branch_best_desc(ji);
        let head_idx = if self.node_is_viable_for_head(best_desc) { best_desc } else { ji };
        let (owner_idx, head_block_hash) = self.head_payload(head_idx);
        let finalized_block_hash = self
            .find_node_idx(&self.finalized_checkpoint.root)
            .map(|i| self.nodes[i].execution_block_hash)
            .unwrap_or(zero);

        FcuExecutionHashes {
            head_root: self.nodes[head_idx].block_root,
            head_payload_root: self.nodes[owner_idx].block_root,
            head_block_hash,
            safe_block_hash: self.nodes[ji].execution_block_hash,
            finalized_block_hash,
        }
    }

    /// The node whose payload the chain ending at `idx` last ran, and that
    /// payload's hash. With no FULL edge up to the root, the root's chain hash.
    fn head_payload(&self, idx: usize) -> (usize, B256) {
        if self.resolves_to_full(idx) {
            return (idx, self.nodes[idx].payload.bid_block_hash);
        }
        match self.payload_parent(idx) {
            Some(owner) => (owner, self.nodes[owner].payload.bid_block_hash),
            None => (ROOT, self.nodes[ROOT].execution_block_hash),
        }
    }

    pub fn selected_execution_status(&self, idx: usize) -> ExecutionStatus {
        self.nodes[self.head_payload(idx).0].execution_status
    }

    /// Resolves the node's own payload using the same rule as head selection.
    pub fn payload_resolution(&self, idx: usize) -> PayloadResolution {
        if self.resolves_to_full(idx) { PayloadResolution::Full } else { PayloadResolution::Empty }
    }

    #[cfg(any(test, feature = "ef_tests"))]
    pub fn head_payload_present(&self) -> bool {
        let Some(ji) = self.find_node_idx(&self.justified_checkpoint.root) else {
            return true;
        };
        let head_idx = self.resolved_branch_best_desc(ji);
        self.resolves_to_full(head_idx)
    }

    /// Spec `get_checkpoint_block(store, root, epoch)`: nearest ancestor of
    /// `root` with `slot <= epoch_start_slot`.
    pub fn get_checkpoint_block(&self, root: &B256, epoch_start_slot: Slot) -> Option<B256> {
        self.checkpoint_block_of(self.find_node_idx(root)?, epoch_start_slot)
    }

    pub fn shuffling_dependent_root(&self, root: &B256, epoch: Epoch) -> Option<B256> {
        self.get_checkpoint_block(root, compute_shuffling_dependent_slot(epoch))
    }

    /// Spec `should_build_on_full`, with the head's payload resolved as head
    /// selection resolves it. FULL implies a verified payload, which covers
    /// the spec's unverified-counts-as-untimely case.
    pub fn should_build_on_full(&self, head_idx: usize, slot: Slot) -> bool {
        let head = &self.nodes[head_idx];
        let full = self.resolves_to_full(head_idx);
        if head.slot + 1 != slot {
            return full;
        }
        full && head.ptc.untimely_count() <= PTC_SIZE / 2 &&
            head.ptc.unavailable_count() <= PTC_SIZE / 2
    }

    /// Spec `is_valid_dependent_root`: on some branch the block is, or can
    /// still become, the latest block at or before `dependent_slot`.
    pub fn is_valid_dependent_root(&self, idx: usize, dependent_slot: Slot) -> bool {
        // Children follow their parent in `nodes`.
        self.nodes[idx + 1..].iter().any(|n| n.parent_ix == idx && n.slot > dependent_slot) ||
            self.find_head() == self.nodes[idx].block_root
    }

    /// Every branch shares the decision block when it precedes the anchor.
    pub(super) fn shares_shuffling(&self, idx: usize, id: ShufflingId) -> bool {
        self.checkpoint_block_of(idx, id.decision_slot())
            .is_none_or(|decision_root| decision_root == id.dependent_root)
    }

    pub fn checkpoint_block_of(&self, mut idx: usize, epoch_start_slot: Slot) -> Option<B256> {
        loop {
            let n = &self.nodes[idx];
            if n.slot <= epoch_start_slot {
                return Some(n.block_root);
            }
            if n.parent_ix == NULL {
                return None;
            }
            idx = n.parent_ix;
        }
    }

    fn node_is_viable_for_head(&self, idx: usize) -> bool {
        let n = &self.nodes[idx];
        // For Gloas EMPTY branch is still viable
        if !n.payload.is_gloas && n.execution_status == ExecutionStatus::Invalid {
            return false;
        }

        // Spec `get_voting_source`
        let block_epoch = n.slot / SLOTS_PER_EPOCH;
        let voting_source = if self.current_epoch() > block_epoch {
            n.checkpoints.unrealized_justified
        } else {
            n.checkpoints.justified
        };

        // Justified: the voting source is at the store's justified epoch, or no
        // more than two epochs behind the current epoch (the spec relaxation
        // that keeps a just-missed-justification branch viable).
        let correct_justified = self.justified_checkpoint.epoch == GENESIS_EPOCH ||
            voting_source.epoch == self.justified_checkpoint.epoch ||
            voting_source.epoch + 2 >= self.current_epoch();

        // Finalized: the node must descend from the store's finalized block (its
        // ancestor at the finalized epoch's start slot is the finalized root).
        debug_assert_eq!(
            n.descends_from_finalized,
            self.checkpoint_block_of(idx, self.finalized_checkpoint.epoch * SLOTS_PER_EPOCH) ==
                Some(self.finalized_checkpoint.root),
            "stale descends_from_finalized",
        );
        let correct_finalized =
            self.finalized_checkpoint.epoch == GENESIS_EPOCH || n.descends_from_finalized;

        correct_justified && correct_finalized
    }

    #[inline]
    fn leads_to_viable_head(&self, idx: usize) -> bool {
        let best = self.resolved_branch_best_desc(idx);
        self.node_is_viable_for_head(best) || self.node_is_viable_for_head(idx)
    }

    #[inline]
    fn resolves_to_full(&self, idx: usize) -> bool {
        let n = &self.nodes[idx];
        if !n.payload.verified || n.execution_status == ExecutionStatus::Invalid {
            return false;
        }
        if n.payload.is_gloas {
            match (self.variant_is_viable(idx, true), self.variant_is_viable(idx, false)) {
                (false, _) => return false,
                (true, false) => return true,
                (true, true) => {}
            }
        }
        // [Gloas] spec `get_weight` forces 0 for the *previous-slot* payload
        // decision, so the empty/full choice for the just-passed slot is made
        // purely by `should_extend_payload`, independent of subtree weight.
        if n.slot + 1 == self.current_slot {
            return self.should_extend_payload(idx);
        }

        n.full.weight >= n.empty.weight
    }

    #[inline]
    fn variant_is_viable(&self, idx: usize, full: bool) -> bool {
        let branch = self.nodes[idx].branch(full);
        if branch.best_desc == idx {
            self.node_is_viable_for_head(idx)
        } else {
            branch.best_child != NULL
        }
    }

    #[inline]
    fn resolved_branch_best_desc(&self, idx: usize) -> usize {
        let bd = self.nodes[idx].branch(self.resolves_to_full(idx)).best_desc;
        if bd != NULL { bd } else { idx }
    }

    /// Prefer the FULL resolution on a tie when the PTC saw the payload timely
    /// and available, or when proposer boost does not point at a conflicting
    /// (empty-extending) child of this node.
    fn should_extend_payload(&self, idx: usize) -> bool {
        let n = &self.nodes[idx];
        if !n.payload.verified {
            return false;
        }
        if n.ptc.present_count() > PTC_SIZE / 2 && n.ptc.da_count() > PTC_SIZE / 2 {
            return true;
        }
        let boost = self.proposer_boost_root;
        if boost == [0u8; 32] {
            return true;
        }
        let Some(bidx) = self.find_node_idx(&boost) else {
            return true;
        };

        let b = &self.nodes[bidx];
        // Boost does not extend this node, or extends its FULL payload → extend.
        b.parent_ix != idx || b.payload.parent_status == PayloadStatus::Full
    }

    /// Update `parent_idx`'s best child / best-descendant on the payload branch
    /// that `child_idx` attaches to (its `parent_status` edge).
    pub(super) fn maybe_update_best_branch(&mut self, parent_idx: usize, child_idx: usize) {
        let is_full = self.nodes[child_idx].payload.parent_status == PayloadStatus::Full;
        let old_best = self.nodes[parent_idx].branch(is_full).best_child;
        let child_viable = self.leads_to_viable_head(child_idx);

        let (new_child, new_desc) = if old_best == NULL || old_best == child_idx {
            if child_viable {
                (child_idx, self.resolved_branch_best_desc(child_idx))
            } else {
                (NULL, NULL)
            }
        } else {
            let old_viable = self.leads_to_viable_head(old_best);
            match (child_viable, old_viable) {
                (true, true) => {
                    if self.is_heavier_or_eq(child_idx, old_best) {
                        (child_idx, self.resolved_branch_best_desc(child_idx))
                    } else {
                        (old_best, self.resolved_branch_best_desc(old_best))
                    }
                }
                (true, false) => (child_idx, self.resolved_branch_best_desc(child_idx)),
                (false, true) => (old_best, self.resolved_branch_best_desc(old_best)),
                (false, false) => (NULL, NULL),
            }
        };

        let branch = self.nodes[parent_idx].branch_mut(is_full);
        branch.best_child = new_child;
        branch.best_desc = new_desc;
    }

    #[inline]
    fn is_heavier_or_eq(&self, a: usize, b: usize) -> bool {
        let na = &self.nodes[a];
        let nb = &self.nodes[b];
        (na.weight, na.block_root) >= (nb.weight, nb.block_root)
    }
}

/// `head_payload_root` owns `head_block_hash`. It differs from `head_root`
/// when the head's own payload resolves EMPTY, and the EL verdict on the FCU
/// belongs to it.
pub struct FcuExecutionHashes {
    pub head_root: B256,
    pub head_payload_root: B256,
    pub head_block_hash: B256,
    pub safe_block_hash: B256,
    pub finalized_block_hash: B256,
}

/// Spec `compute_shuffling_lookahead_start_slot`: the first slot whose state
/// holds `epoch` in its `proposer_lookahead`.
pub(crate) fn compute_shuffling_lookahead_start_slot(epoch: Epoch) -> Slot {
    epoch.saturating_sub(MIN_SEED_LOOKAHEAD) * SLOTS_PER_EPOCH
}

/// Spec `compute_shuffling_dependent_slot`: the last slot whose block can
/// still change `epoch`'s shuffling.
pub(crate) fn compute_shuffling_dependent_slot(epoch: Epoch) -> Slot {
    compute_shuffling_lookahead_start_slot(epoch).saturating_sub(1)
}

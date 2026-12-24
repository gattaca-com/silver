use std::mem;

use flux_profiler::timed;
use silver_beacon_state_data::{
    B256, Checkpoint, Epoch, SLOTS_PER_EPOCH, ShufflingId, Slot, StateId, StateView, ValidatorsView,
};
use silver_common::{BeaconStateEvent, SYNC_FETCH_CEILING, hex32, ticker::SlotTicker};
use silver_log::error;

use crate::{
    BeaconStateCounters,
    block::{AppliedBlock, ParsedBlock},
    stf::VoteBatch,
};

mod head;
mod justified_balances;
mod lookup;
mod node;
mod payload;
#[cfg(test)]
mod tests;
mod vote;
mod vote_targets;

pub use head::{HeadObservation, SelectedHead};
pub(crate) use head::{compute_shuffling_dependent_slot, compute_shuffling_lookahead_start_slot};
use justified_balances::JustifiedBalances;
use lookup::NodeLookup;
use node::{Branch, NodeCheckpoints, PtcVotes};
pub use node::{ExecutionStatus, ForkChoiceNode, PayloadAxis, PayloadStatus};
use vote::{PendingBlockVote, VoteTracker, WeightDelta};
pub(crate) use vote::{VoteSource, VoteStatus};

/// Pre-allocation hint only — the node table and the state rings both grow
/// under sustained non-finality.
const FORK_CHOICE_NODES_HINT: usize = 256;

const NULL: usize = usize::MAX;
/// `prune` keeps the finalized node first.
const ROOT: usize = 0;

const GENESIS_EPOCH: Epoch = 0;

pub const PROPOSER_SCORE_BOOST_PERCENT: u64 = 40;
const REORG_HEAD_WEIGHT_THRESHOLD: u64 = 20;

/// Spec `calculate_committee_fraction`.
fn committee_fraction(total_weight: u64, percent: u64) -> u64 {
    (total_weight / SLOTS_PER_EPOCH) * percent / 100
}

#[derive(Default)]
pub struct ForkChoice {
    nodes: Vec<ForkChoiceNode>,
    lookup: NodeLookup,
    finalized_checkpoint: Checkpoint,
    justified_checkpoint: Checkpoint,
    unrealized_justified_checkpoint: Checkpoint,
    unrealized_finalized_checkpoint: Checkpoint,

    // Spec proposer boost. `proposer_boost_root` is the *current* target, set on
    // a timely current-slot block import and zeroed at the next slot boundary.
    // `applied_*` is what the last `apply_score_changes` folded into weights, so
    // the next call can net the previous boost out before applying the current.
    proposer_boost_root: B256,
    applied_boost_root: B256,
    applied_boost_score: u64,
    /// Weight of the equivocators in the boosted parent's committees. `None`
    /// when the boost applies whatever the parent weighs.
    boost_parent_equivocators: Option<u64>,

    vote_tracker: VoteTracker,
    /// Eligible gossip and block votes waiting for their slot to pass.
    pending_votes: VoteBatch,
    /// Block votes waiting for a missing block or payload.
    pending_block_votes: VoteBatch<PendingBlockVote>,

    justified: JustifiedBalances,
    justified_balances_pending: bool,

    current_slot: Slot,

    /// `recompute_head` scratch, reused so the per-attestation path stays
    /// allocation-free once warm.
    weight_deltas: Vec<WeightDelta>,

    head_moved: bool,
}

/// A Gloas anchor's own payload is not in the store at boot: the EL has run
/// the chain up to `latest_block_hash`, while children of the revealed payload
/// name `bid_block_hash`. A Gloas genesis has a zero bid hash.
#[derive(Clone, Copy)]
pub enum AnchorPayload {
    PreGloas(B256),
    Gloas { latest_block_hash: B256, bid_block_hash: B256 },
}

pub struct BlockImport {
    pub slot: Slot,
    pub block_root: B256,
    pub state_root: B256,
    pub parent_root: B256,
    pub execution_block_hash: B256,
    pub justified: Checkpoint,
    pub unrealized_justified: Checkpoint,
    pub unrealized_finalized: Checkpoint,
    pub state_id: StateId,
    pub bid_block_hash: B256,
    pub parent_payload_status: PayloadStatus,
    pub payload_verified: bool,
    pub is_gloas: bool,
    pub timely: bool,
    pub ptc_timely: bool,
    pub proposer_index: u64,
}

impl ForkChoice {
    #[allow(clippy::too_many_arguments)]
    pub fn init(
        finalized_checkpoint: Checkpoint,
        justified_checkpoint: Checkpoint,
        finalized_slot: Slot,
        finalized_block_root: B256,
        finalized_state_root: B256,
        anchor_payload: AnchorPayload,
        state_id: StateId,
        capacity: usize,
        gloas_fork_epoch: Epoch,
    ) -> Self {
        let (execution_block_hash, bid_block_hash, anchor_is_gloas) = match anchor_payload {
            AnchorPayload::PreGloas(block_hash) => (block_hash, block_hash, false),
            AnchorPayload::Gloas { latest_block_hash, bid_block_hash } => {
                (latest_block_hash, bid_block_hash, true)
            }
        };
        let mut nodes = Vec::with_capacity(FORK_CHOICE_NODES_HINT);
        let mut lookup = NodeLookup::default();

        nodes.push(ForkChoiceNode {
            ix: ROOT,
            slot: finalized_slot,
            block_root: finalized_block_root,
            state_root: finalized_state_root,
            execution_block_hash,
            parent_ix: NULL,
            execution_status: ExecutionStatus::Valid,
            descends_from_finalized: finalized_slot <=
                finalized_checkpoint.epoch * SLOTS_PER_EPOCH &&
                finalized_block_root == finalized_checkpoint.root,
            state_id,
            weight: 0,
            full: Branch::new_leaf(0),
            empty: Branch::new_leaf(0),
            checkpoints: NodeCheckpoints {
                justified: justified_checkpoint,
                unrealized_justified: justified_checkpoint,
            },
            // A pre-Gloas anchor is fully-resolved (full, verified); a Gloas
            // anchor presents EMPTY (its envelope is not in the store at boot).
            payload: PayloadAxis {
                bid_block_hash,
                parent_status: PayloadStatus::Full,
                verified: !anchor_is_gloas,
                is_gloas: anchor_is_gloas,
            },
            ptc: PtcVotes::default(),
            timely: true,
            ptc_timely: true,
            // Unknown, and no other stored block shares the anchor's slot.
            proposer_index: u64::MAX,
        });
        lookup.insert(finalized_block_root, 0);

        Self {
            nodes,
            lookup,
            finalized_checkpoint,
            justified_checkpoint,
            unrealized_justified_checkpoint: justified_checkpoint,
            unrealized_finalized_checkpoint: finalized_checkpoint,
            proposer_boost_root: [0u8; 32],
            applied_boost_root: [0u8; 32],
            applied_boost_score: 0,
            boost_parent_equivocators: None,
            vote_tracker: VoteTracker::with_capacity(capacity, gloas_fork_epoch),
            pending_votes: VoteBatch::with_capacity(capacity / SLOTS_PER_EPOCH as usize),
            pending_block_votes: VoteBatch::default(),
            justified: JustifiedBalances::with_capacity(capacity),
            justified_balances_pending: false,
            current_slot: finalized_slot,
            weight_deltas: Vec::with_capacity(FORK_CHOICE_NODES_HINT),
            head_moved: false,
        }
    }

    pub fn take_head_moved(&mut self) -> bool {
        mem::take(&mut self.head_moved)
    }

    /// Everything `parsed` brings to the store, in the spec's order. `state` is
    /// its post-state. Its boost folds in at the next `recompute_head`.
    pub fn import_block(
        &mut self,
        parsed: &ParsedBlock,
        applied: &AppliedBlock,
        state: &StateView<'_>,
        ticker: &SlotTicker,
    ) {
        let AppliedBlock { execution_block_hash, votes, .. } = applied;
        let is_gloas = parsed.fork.since_gloas();
        let (parent_payload_status, bid_block_hash, payload_verified) = if is_gloas {
            (parsed.parent_payload_status, applied.bid_block_hash, false)
        } else {
            (PayloadStatus::Full, *execution_block_hash, true)
        };

        let current_slot = ticker.current_slot();
        self.on_tick(current_slot);
        let is_current_slot = parsed.header.slot == current_slot;
        let timely = is_current_slot && ticker.is_before_attesting_interval(is_gloas);
        let ptc_timely = is_current_slot && ticker.is_before_payload_attestation_due(current_slot);

        for (vote, validators) in votes.votes.iter() {
            if let Some(shuffling) = ShufflingId::from_state(state, vote.target.target_epoch) {
                self.record_block_vote(*vote, shuffling, validators, state.validators.count());
            }
        }

        // Spec `on_block` takes the head before the new block joins the store.
        let head_before = self.find_head();
        self.on_block(BlockImport {
            slot: parsed.header.slot,
            block_root: parsed.block_root,
            state_root: parsed.header.state_root,
            parent_root: parsed.header.parent_root,
            execution_block_hash: *execution_block_hash,
            justified: applied.justified,
            unrealized_justified: applied.unrealized.0,
            unrealized_finalized: applied.unrealized.1,
            state_id: applied.id,
            bid_block_hash,
            parent_payload_status,
            payload_verified,
            is_gloas,
            timely,
            ptc_timely,
            proposer_index: parsed.header.proposer_index,
        });

        for &idx in &votes.equivocators {
            self.mark_equivocating(idx as usize);
        }

        // Spec `update_proposer_boost_root`: the FIRST current-slot block that
        // arrived before the attesting deadline gets a transient weight bonus,
        // expired at the next slot boundary by the fork-choice tick, and only
        // when it shares the head's shuffling dependent root, so a block whose
        // proposer was chosen on another branch cannot pull the head over.
        let same_dependent_root = || {
            let epoch = current_slot / SLOTS_PER_EPOCH;
            self.shuffling_dependent_root(&head_before, epoch) ==
                self.shuffling_dependent_root(&parsed.block_root, epoch)
        };
        if timely && self.proposer_boost_root == [0u8; 32] && same_dependent_root() {
            self.set_proposer_boost(parsed.block_root);
        }
    }

    #[timed]
    pub fn on_block(&mut self, b: BlockImport) {
        if self.contains(&b.block_root) {
            return;
        }

        let node_idx = self.nodes.len();
        let parent = self.find_node_idx(&b.parent_root).unwrap_or(NULL);
        let descends_from_finalized = self.descends_from_finalized(b.slot, &b.block_root, parent);

        self.nodes.push(ForkChoiceNode {
            ix: node_idx,
            slot: b.slot,
            block_root: b.block_root,
            state_root: b.state_root,
            execution_block_hash: b.execution_block_hash,
            parent_ix: parent,
            execution_status: ExecutionStatus::Optimistic,
            descends_from_finalized,
            state_id: b.state_id,
            weight: 0,
            full: Branch::new_leaf(node_idx),
            empty: Branch::new_leaf(node_idx),
            checkpoints: NodeCheckpoints {
                justified: b.justified,
                unrealized_justified: b.unrealized_justified,
            },
            payload: PayloadAxis {
                bid_block_hash: b.bid_block_hash,
                parent_status: b.parent_payload_status,
                verified: b.payload_verified,
                is_gloas: b.is_gloas,
            },
            ptc: PtcVotes::default(),
            timely: b.timely,
            ptc_timely: b.ptc_timely,
            proposer_index: b.proposer_index,
        });
        self.lookup.insert(b.block_root, node_idx);
        self.inherit_invalid_payload(node_idx);
        self.retry_block_votes(&b.block_root);
        self.compute_pulled_up_tip(b.slot, b.unrealized_justified, b.unrealized_finalized);

        // Propagate best-child/best-descendant up to the root so find_head is
        // correct even before apply_score_changes (the new node carries no
        // weight yet; this routes it onto the matching-edge branch of each
        // ancestor).
        let mut child = node_idx;
        let mut ancestor = parent;
        while ancestor != NULL {
            self.maybe_update_best_branch(ancestor, child);
            child = ancestor;
            ancestor = self.nodes[ancestor].parent_ix;
        }
        self.head_moved = true;
    }

    /// Keep only the finalized block and its descendants. Callers re-anchor
    /// the survivors via `live_state_ids` after pruning — a survivor that does
    /// not descend from the finalized block would be re-based against a
    /// promoted delta that is not its ancestor.
    #[timed]
    pub fn prune(&mut self) {
        let Some(fin_idx) = self.find_node_idx(&self.finalized_checkpoint.root) else {
            return;
        };
        if fin_idx == 0 {
            return;
        }

        let mut new_idx = vec![NULL; self.nodes.len()];
        let mut kept = 0;
        for i in fin_idx..self.nodes.len() {
            let parent = self.nodes[i].parent_ix;
            debug_assert!(
                parent == NULL || parent < i,
                "on_block must append children after parents"
            );
            if i != fin_idx && (parent == NULL || new_idx[parent] == NULL) {
                continue;
            }
            new_idx[i] = kept;
            self.nodes.swap(kept, i);
            kept += 1;
        }
        self.nodes.truncate(kept);

        let remap = |ix: usize| if ix == NULL { NULL } else { new_idx[ix] };
        for n in self.nodes.iter_mut() {
            n.parent_ix = remap(n.parent_ix);
            n.full.best_child = remap(n.full.best_child);
            n.full.best_desc = remap(n.full.best_desc);
            n.empty.best_child = remap(n.empty.best_child);
            n.empty.best_desc = remap(n.empty.best_desc);
        }

        self.lookup.clear();
        for (i, n) in self.nodes.iter_mut().enumerate() {
            n.ix = i;
            self.lookup.insert(n.block_root, i);
        }
        // Only two conflicting justified checkpoints put the justified block
        // off the finalized chain. A finalized checkpoint is justified too.
        if !self.contains(&self.justified_checkpoint.root) {
            error!(
                justified_epoch = self.justified_checkpoint.epoch,
                justified_root = hex32(&self.justified_checkpoint.root),
                finalized_epoch = self.finalized_checkpoint.epoch,
                "finality pruned the justified block, the finalized checkpoint takes over"
            );
            self.justified_checkpoint = self.finalized_checkpoint;
        }
        self.vote_tracker.compact_targets();
        self.head_moved = true;
    }

    /// Fold accumulated vote/balance changes into weights and refresh
    /// best_descendant.
    #[timed]
    pub fn recompute_head(&mut self) {
        self.compute_weight_deltas();
        self.apply_score_changes();
        self.vote_tracker.dirty.clear();
        self.justified.mark_applied();
    }

    #[inline]
    fn find_node_idx(&self, root: &B256) -> Option<usize> {
        self.lookup.get(root)
    }

    #[inline]
    pub fn block(&self, root: &B256) -> Option<&ForkChoiceNode> {
        Some(&self.nodes[self.find_node_idx(root)?])
    }

    #[cfg(any(test, feature = "ef_tests"))]
    pub fn block_mut(&mut self, root: &B256) -> &mut ForkChoiceNode {
        let idx = self.find_node_idx(root).expect("block in fork choice");
        &mut self.nodes[idx]
    }

    #[inline]
    pub fn contains(&self, root: &B256) -> bool {
        self.find_node_idx(root).is_some()
    }

    pub fn blocks(&self) -> impl Iterator<Item = &ForkChoiceNode> {
        self.nodes.iter()
    }

    /// The oldest block held: the finalized one, once pruned to it.
    pub fn base(&self) -> &ForkChoiceNode {
        &self.nodes[ROOT]
    }

    /// The finalized block's state, until `prune` makes it the base.
    pub fn state_to_finalize(&self) -> Option<StateId> {
        let finalized = self.block(&self.finalized_checkpoint.root)?;
        (finalized.ix != ROOT).then_some(finalized.state_id)
    }

    /// Falls back to the finalized slot when we can't find a common ancestor
    /// between the two blocks.
    #[timed]
    pub fn lca_slot(&self, old: B256, new: B256) -> Option<Slot> {
        let finalized_slot = self.finalized_checkpoint.epoch * SLOTS_PER_EPOCH;
        let mut b = self.find_node_idx(&new)?;
        let Some(old_idx) = self.find_node_idx(&old) else {
            return Some(finalized_slot);
        };
        let mut a = old_idx;

        while a != b {
            if self.nodes[a].slot >= self.nodes[b].slot {
                a = self.nodes[a].parent_ix;
            } else {
                b = self.nodes[b].parent_ix;
            }
            if a == NULL || b == NULL {
                return Some(finalized_slot);
            }
        }

        // Met at `old` itself: `new` extends it.
        (a != old_idx).then(|| self.nodes[a].slot)
    }

    /// The gaps in the chain from `from` down to `floor`, oldest first, and
    /// where to go on. The walk is bounded by parent links: one link can skip
    /// more than a whole window.
    pub fn sync_gaps(
        &self,
        from: &B256,
        floor: Slot,
        mut emit: impl FnMut(BeaconStateEvent),
    ) -> Option<(B256, Slot)> {
        let mut child = self.block(from)?;
        let mut gaps = [None; SYNC_FETCH_CEILING as usize];
        for gap in &mut gaps {
            if child.slot <= floor {
                break;
            }
            let Some(parent) = self.parent(child) else { break };
            *gap = (child.slot.saturating_sub(parent.slot) > 1).then_some((parent, child));
            child = parent;
        }

        for (parent, child) in gaps.into_iter().rev().flatten() {
            emit(BeaconStateEvent::SyncGap {
                parent_slot: parent.slot,
                child_slot: child.slot,
                child_root: child.block_root,
            });
        }
        (child.slot > floor && self.parent(child).is_some()).then_some((child.block_root, floor))
    }

    #[inline]
    fn parent(&self, block: &ForkChoiceNode) -> Option<&ForkChoiceNode> {
        self.nodes.get(block.parent_ix)
    }

    pub fn set_proposer_boost(&mut self, root: B256) {
        self.proposer_boost_root = root;
        self.boost_parent_equivocators = self.extends_equivocation(&root).then_some(0);
        self.head_moved = true;
    }

    #[inline]
    pub fn justified_checkpoint(&self) -> Checkpoint {
        self.justified_checkpoint
    }

    pub fn justified_balances_stale(&self) -> bool {
        self.justified.stale(self.justified_checkpoint)
    }

    /// `validators` of the justified checkpoint's state.
    pub fn install_justified_balances(&mut self, validators: ValidatorsView<'_>) {
        self.justified.install(self.justified_checkpoint, validators);
    }

    /// The checkpoint `epoch` would justify on `head`'s chain, if its balances
    /// are still to be built.
    pub fn next_justified(&self, head: &B256, epoch: Epoch) -> Option<Checkpoint> {
        let root = self.checkpoint_block(head, epoch * SLOTS_PER_EPOCH)?;
        Some(Checkpoint { epoch, root }).filter(|cp| self.justified.wants_candidate(*cp))
    }

    pub fn precompute_justified_balances(&mut self, cp: Checkpoint, v: ValidatorsView<'_>) {
        self.justified.precompute(cp, v);
    }

    pub fn defer_justified_balances(&mut self) {
        self.justified_balances_pending = true;
    }

    /// `false` when none is pending.
    pub fn take_deferred_justified_balances(&mut self) -> bool {
        mem::take(&mut self.justified_balances_pending)
    }

    fn lift_justified(&mut self, cp: Checkpoint) {
        if cp.epoch > self.justified_checkpoint.epoch && self.contains(&cp.root) {
            self.justified_checkpoint = cp;
            self.head_moved = true;
        }
    }

    pub fn lift_finalized(&mut self, cp: Checkpoint) {
        if cp.epoch > self.finalized_checkpoint.epoch && self.contains(&cp.root) {
            self.set_finalized(cp);
        }
    }

    #[inline]
    pub fn finalized_checkpoint(&self) -> Checkpoint {
        self.finalized_checkpoint
    }

    /// Bypasses `lift_finalized`'s monotonicity and residency checks.
    #[cfg(test)]
    pub(crate) fn set_finalized_checkpoint(&mut self, cp: Checkpoint) {
        self.set_finalized(cp);
    }

    fn set_finalized(&mut self, cp: Checkpoint) {
        self.finalized_checkpoint = cp;
        let expired =
            self.pending_block_votes.retain(|p, _| p.vote.target.target_epoch >= cp.epoch);
        if expired != 0 {
            BeaconStateCounters::BlockVotesExpired.add(expired as u64);
        }
        // Parents precede children, so one forward pass sees each parent's
        // refreshed flag before its children.
        for i in 0..self.nodes.len() {
            let n = &self.nodes[i];
            let descends = self.descends_from_finalized(n.slot, &n.block_root, n.parent_ix);
            self.nodes[i].descends_from_finalized = descends;
        }
        self.head_moved = true;
    }

    /// The one-step form of `checkpoint_block_of(.., finalized slot)`.
    #[inline]
    fn descends_from_finalized(&self, slot: Slot, block_root: &B256, parent: usize) -> bool {
        if slot <= self.finalized_checkpoint.epoch * SLOTS_PER_EPOCH {
            *block_root == self.finalized_checkpoint.root
        } else {
            parent != NULL && self.nodes[parent].descends_from_finalized
        }
    }

    /// Spec `update_checkpoints`, for roots resident in the tree only.
    pub fn update_checkpoints(&mut self, justified: Checkpoint, finalized: Checkpoint) {
        self.lift_justified(justified);
        self.lift_finalized(finalized);
    }

    /// Spec `update_unrealized_checkpoints`.
    fn update_unrealized_checkpoints(&mut self, justified: Checkpoint, finalized: Checkpoint) {
        if justified.epoch > self.unrealized_justified_checkpoint.epoch {
            self.unrealized_justified_checkpoint = justified;
        }
        if finalized.epoch > self.unrealized_finalized_checkpoint.epoch {
            self.unrealized_finalized_checkpoint = finalized;
        }
    }

    /// Spec `compute_pulled_up_tip`, given the block's unrealized checkpoints.
    fn compute_pulled_up_tip(&mut self, slot: Slot, justified: Checkpoint, finalized: Checkpoint) {
        self.update_unrealized_checkpoints(justified, finalized);

        let block_epoch = slot / SLOTS_PER_EPOCH;
        if block_epoch < self.current_epoch() {
            self.update_checkpoints(justified, finalized);
        }
    }

    /// Spec `on_tick`, in slots.
    pub fn on_tick(&mut self, slot: Slot) {
        while self.current_slot < slot {
            self.on_tick_per_slot(self.current_slot + 1);
        }
        self.head_moved = true;
    }

    /// Spec `on_tick_per_slot`, in slots.
    fn on_tick_per_slot(&mut self, current_slot: Slot) {
        let previous_slot = self.current_slot;
        self.current_slot = current_slot;

        if current_slot > previous_slot {
            self.proposer_boost_root = [0u8; 32];
        }

        if current_slot > previous_slot && current_slot.is_multiple_of(SLOTS_PER_EPOCH) {
            self.update_checkpoints(
                self.unrealized_justified_checkpoint,
                self.unrealized_finalized_checkpoint,
            );
        }
    }

    #[inline]
    fn current_epoch(&self) -> Epoch {
        self.current_slot / SLOTS_PER_EPOCH
    }

    pub fn live_state_ids_mut(&mut self) -> impl Iterator<Item = &mut StateId> {
        self.nodes.iter_mut().map(|node| &mut node.state_id)
    }
}

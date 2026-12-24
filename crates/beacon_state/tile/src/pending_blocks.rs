use std::collections::hash_map::Entry;

use flux_profiler::timed;
use rustc_hash::FxHashMap;
use silver_beacon_state_data::{B256, BeaconBlockHeader, Slot, StateId};
use silver_common::{
    BlockSource, LOCAL_GOSSIP_STREAM_ID, NewGossipMsg, P2pStreamId, PayloadValidationStatus,
    Pending, Released, Waiting, hex32, routes::BlockPin,
};
use silver_config::PendingBounds;

use crate::{
    block::StagedBlock,
    error::{PrecheckError, RejectReason},
};

const MAX_ORPHANS_PER_PARENT: usize = 4;
/// A parent still missing this many wall slots after the park is not coming
/// over gossip; sync fetches it and the pins stop holding the ring.
pub(super) const ORPHAN_TIMEOUT_SLOTS: Slot = 2;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(super) enum BlockBlocker {
    ParentImported(B256),
    ParentPayloadVerified(B256),
}

impl BlockBlocker {
    fn parent(self) -> B256 {
        match self {
            Self::ParentImported(root) | Self::ParentPayloadVerified(root) => root,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct ProposerSlot {
    pub(super) slot: Slot,
    pub(super) proposer_index: u64,
    pub(super) scheduled: bool,
}

/// Eviction order: unscheduled before scheduled, then oldest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Rank {
    scheduled: bool,
    slot: Slot,
}

pub(super) struct BlockMeta {
    pub(super) root: B256,
    pub(super) slot: Slot,
    proposer_index: u64,
    rank: Rank,
    pub(super) arrival: BlockArrival,
    parked_at: Slot,
}

impl BlockMeta {
    pub(super) fn new(
        root: B256,
        proposer_slot: ProposerSlot,
        arrival: BlockArrival,
        parked_at: Slot,
    ) -> Self {
        let ProposerSlot { slot, proposer_index, scheduled } = proposer_slot;
        let rank = Rank { scheduled, slot };
        Self { root, slot, proposer_index, rank, arrival, parked_at }
    }

    fn expired(&self, wall_slot: Slot) -> bool {
        wall_slot > self.parked_at + ORPHAN_TIMEOUT_SLOTS
    }
}

pub(super) enum BlockArrival {
    Gossip(NewGossipMsg),
    Rpc(P2pStreamId),
}

impl BlockArrival {
    pub(super) fn source(&self) -> BlockSource {
        match self {
            Self::Gossip(m) if m.stream_id == LOCAL_GOSSIP_STREAM_ID => BlockSource::LocalGossip,
            Self::Gossip(_) => BlockSource::Gossip,
            Self::Rpc(_) => BlockSource::Rpc,
        }
    }
}

struct Rejected {
    slot: Slot,
    reason: RejectReason,
    payload_processed: bool,
    payload_parent: Option<B256>,
}

pub(super) enum StagedVerdict {
    NotStaged,
    Kept,
    /// `dropped_from` is `None` when an earlier failure had dropped the block.
    Rejected {
        dropped_from: Option<BlockSource>,
        parent_root: B256,
    },
}

/// Blocks parked on a parent, keyed by its root.
struct Orphans {
    waiting: Waiting<B256, BlockMeta, BlockPin>,
}

impl Orphans {
    fn new(max_parents: usize) -> Self {
        Self { waiting: Waiting::new(max_parents) }
    }

    /// True when the block waits afterwards, including one already waiting. A
    /// copy lapped in the ring is replaced.
    ///
    /// Any registered key can sign an orphan, and the head cannot tell a fake
    /// from a block on a branch with another schedule. So a full pool evicts
    /// the lowest-ranked entry for a newcomer that outranks it: a fake must
    /// then be as fresh as the blocks it would keep out. An orphan ranks at
    /// least as high as the orphans waiting on it, so the ancestors a by-root
    /// walk fetches keep the rank of the walk's tip.
    fn park(&mut self, parent: B256, mut pending: Pending<BlockMeta, BlockPin>) -> bool {
        let root = pending.meta.root;
        let siblings = self.waiting.waiting_on_mut(&parent);
        if let Some(held) = siblings.iter_mut().find(|held| held.meta.root == root) {
            if !held.read.is_live() {
                *held = pending;
            }
            return true;
        }
        let at_parent_cap = siblings.len() >= MAX_ORPHANS_PER_PARENT;
        let at_pool_cap = siblings.is_empty() && self.waiting.is_full();

        if let Some(waiting) = self.best_rank_waiting_on(&root) {
            pending.meta.rank = pending.meta.rank.max(waiting);
        }
        let parked = if at_parent_cap {
            self.replace_sibling_below(&parent, pending)
        } else {
            (!at_pool_cap || self.evict_parent_below(pending.meta.rank)) &&
                self.waiting.park(parent, pending)
        };
        if parked {
            return true;
        }
        silver_log::warn!(
            parent = hex32(&parent),
            block = hex32(&root),
            at_parent_cap,
            parents = self.waiting.len(),
            "orphan buffer full; dropping orphan"
        );
        false
    }

    /// `expired` is called once per parent left with no children, with a
    /// dropped child's slot.
    fn expire(&mut self, wall_slot: Slot, mut expired: impl FnMut(B256, Slot)) {
        self.waiting.trim(|parent, children| {
            let Some(first) = children.iter().find(|p| p.meta.expired(wall_slot)) else { return };
            let slot = first.meta.slot;
            let before = children.len();
            children.retain(|p| !p.meta.expired(wall_slot));
            silver_log::warn!(
                parent = hex32(parent),
                dropped = before - children.len(),
                wall_slot,
                "orphans expired: parent still missing"
            );
            if children.is_empty() {
                expired(*parent, slot);
            }
        });
    }

    fn held(&self) -> impl Iterator<Item = &Pending<BlockMeta, BlockPin>> {
        self.waiting.iter().flat_map(|(_, children)| children)
    }

    fn best_rank_waiting_on(&self, block_root: &B256) -> Option<Rank> {
        self.waiting.waiting_on(block_root).iter().map(|p| p.meta.rank).max()
    }

    fn replace_sibling_below(
        &mut self,
        parent: &B256,
        pending: Pending<BlockMeta, BlockPin>,
    ) -> bool {
        let rank = pending.meta.rank;
        let Some(lowest) = self
            .waiting
            .waiting_on_mut(parent)
            .iter_mut()
            .filter(|sibling| sibling.meta.rank < rank)
            .min_by_key(|sibling| sibling.meta.rank)
        else {
            return false;
        };
        silver_log::debug!(
            parent = hex32(parent),
            block = hex32(&lowest.meta.root),
            slot = lowest.meta.slot,
            "orphan evicted for a higher-ranked sibling"
        );
        *lowest = pending;
        true
    }

    /// Evicts the parent whose best orphan ranks lowest.
    fn evict_parent_below(&mut self, rank: Rank) -> bool {
        let Some((victim, victim_rank)) = self
            .waiting
            .iter()
            .filter_map(|(parent, children)| {
                Some((*parent, children.iter().map(|p| p.meta.rank).max()?))
            })
            .filter(|&(_, parent_rank)| parent_rank < rank)
            .min_by_key(|&(_, parent_rank)| parent_rank)
        else {
            return false;
        };
        self.waiting.discard(&victim);
        silver_log::debug!(
            parent = hex32(&victim),
            scheduled = victim_rank.scheduled,
            slot = victim_rank.slot,
            "orphans evicted for a higher-ranked orphan"
        );
        true
    }

    /// A copy lapped in the ring is not held.
    fn holds(&self, block_root: &B256) -> bool {
        self.held().any(|p| p.meta.root == *block_root && p.read.is_live())
    }

    fn holds_other_proposal(&self, slot: Slot, proposer: u64, block_root: &B256) -> bool {
        self.held().any(|p| {
            p.meta.slot == slot && p.meta.proposer_index == proposer && p.meta.root != *block_root
        })
    }

    fn clear_outdated(&mut self, finalized_slot: Slot) {
        self.waiting.trim(|_, children| children.retain(|p| p.meta.slot > finalized_slot));
    }
}

/// Every block held for a dependency, and what travels with it. Orphans wait on
/// a parent's import or its payload; staged blocks wait on their data columns.
/// A staged root is in at most one of `staged` / `available` at rest.
pub(super) struct PendingBlocks {
    orphans: Orphans,
    payload_orphans: Orphans,
    staged: FxHashMap<B256, StagedBlock>,
    available: FxHashMap<B256, Slot>,
    /// Roots whose block failed the state transition or the EL, so a re-fetch
    /// or a child's parent chase does not run the same block again.
    rejected: FxHashMap<B256, Rejected>,
    bounds: PendingBounds,
}

impl PendingBlocks {
    pub(super) fn new(bounds: PendingBounds) -> Self {
        Self {
            orphans: Orphans::new(bounds.max_parents),
            payload_orphans: Orphans::new(bounds.max_dc),
            staged: FxHashMap::default(),
            available: FxHashMap::default(),
            rejected: FxHashMap::default(),
            bounds,
        }
    }

    fn orphans_of(&mut self, blocker: BlockBlocker) -> &mut Orphans {
        match blocker {
            BlockBlocker::ParentImported(_) => &mut self.orphans,
            BlockBlocker::ParentPayloadVerified(_) => &mut self.payload_orphans,
        }
    }

    /// False when the block may not wait. An orphan waits only above the
    /// finalized slot, at most `future_tolerance` slots ahead of the wall
    /// clock and `max_chain_len` slots ahead of the head.
    pub(super) fn park(
        &mut self,
        blocker: BlockBlocker,
        pending: Pending<BlockMeta, BlockPin>,
        finalized_slot: Slot,
        head_slot: Slot,
    ) -> bool {
        let BlockMeta { slot: block_slot, parked_at: wall_slot, .. } = pending.meta;
        if matches!(blocker, BlockBlocker::ParentImported(_)) {
            if block_slot <= finalized_slot || block_slot > wall_slot + self.bounds.future_tolerance
            {
                silver_log::debug!(
                    block_slot,
                    wall_slot,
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
        }
        self.orphans_of(blocker).park(blocker.parent(), pending)
    }

    pub(super) fn unblock(&mut self, blocker: BlockBlocker) -> Released<BlockMeta, BlockPin> {
        self.orphans_of(blocker).waiting.unblock(&blocker.parent())
    }

    pub(super) fn recycle(
        &mut self,
        blocker: BlockBlocker,
        released: Released<BlockMeta, BlockPin>,
    ) {
        self.orphans_of(blocker).waiting.recycle(released);
    }

    /// Drops orphans parked longer than `ORPHAN_TIMEOUT_SLOTS`; `expired` is
    /// called once per blocker left with no children, with a dropped child's
    /// slot, so the dependency can be requested again.
    pub(super) fn expire(&mut self, wall_slot: Slot, mut expired: impl FnMut(BlockBlocker, Slot)) {
        self.orphans
            .expire(wall_slot, |parent, slot| expired(BlockBlocker::ParentImported(parent), slot));
        self.payload_orphans.expire(wall_slot, |parent, slot| {
            expired(BlockBlocker::ParentPayloadVerified(parent), slot)
        });
    }

    pub(super) fn orphan_parents(&self) -> usize {
        self.orphans.waiting.len()
    }

    #[cfg(test)]
    pub(super) fn len_of(&self, blocker: BlockBlocker) -> usize {
        let orphans = match blocker {
            BlockBlocker::ParentImported(_) => &self.orphans,
            BlockBlocker::ParentPayloadVerified(_) => &self.payload_orphans,
        };
        orphans.waiting.waiting_on(&blocker.parent()).len()
    }

    pub(super) fn staged_len(&self) -> usize {
        self.staged.len()
    }

    pub(super) fn can_stage(&self) -> bool {
        self.staged.len() < self.bounds.max_dc
    }

    pub(super) fn is_staged(&self, block_root: &B256) -> bool {
        self.staged.contains_key(block_root)
    }

    /// Whether the block waits here on a dependency, so fetching it is waste.
    pub(super) fn holds(&self, block_root: &B256) -> bool {
        self.staged.contains_key(block_root) ||
            self.orphans.holds(block_root) ||
            self.payload_orphans.holds(block_root)
    }

    pub(super) fn is_available(&self, block_root: &B256) -> bool {
        self.available.contains_key(block_root)
    }

    pub(super) fn rejected_reason(&self, block_root: &B256) -> Option<RejectReason> {
        self.rejected.get(block_root).map(|r| r.reason)
    }

    pub(super) fn failed_transition(&self, block_root: &B256) -> bool {
        self.rejected_reason(block_root) == Some(RejectReason::FailedTransition)
    }

    /// A new copy of a block that is staged or rejected here.
    pub(super) fn check_block(&self, block_root: B256) -> Result<(), PrecheckError> {
        if self.is_staged(&block_root) {
            return Err(PrecheckError::AwaitingData { block_root });
        }
        match self.rejected_reason(&block_root) {
            Some(reason) => Err(PrecheckError::Rejected { block_root, reason }),
            None => Ok(()),
        }
    }

    pub(super) fn check_parent(
        &self,
        parent_root: B256,
        block_root: B256,
    ) -> Result<(), PrecheckError> {
        let Some(rejected) = self.rejected.get(&parent_root) else { return Ok(()) };
        let Rejected { reason, payload_processed, .. } = *rejected;
        Err(PrecheckError::ParentRejected { parent_root, block_root, reason, payload_processed })
    }

    /// The block can never import, so neither can its orphans. `payload_parent`
    /// is its parent, when its payload builds on the parent's: only then does
    /// the EL's latest valid hash judge the parent's chain.
    pub(super) fn reject(
        &mut self,
        block_root: B256,
        slot: Slot,
        reason: RejectReason,
        payload_parent: Option<B256>,
    ) {
        let payload_processed = reason == RejectReason::InvalidPayload;
        self.rejected.insert(block_root, Rejected {
            slot,
            reason,
            payload_processed,
            payload_parent,
        });
        self.orphans.waiting.discard(&block_root);
    }

    pub(super) fn stage(&mut self, staged: StagedBlock) -> B256 {
        let block_root = staged.parsed.block_root;
        debug_assert!(!self.staged.contains_key(&block_root));
        debug_assert!(!self.available.contains_key(&block_root));
        self.staged.insert(block_root, staged);
        block_root
    }

    /// Whether a held block other than `block_root` is `proposer`'s at `slot`.
    pub(super) fn holds_other_proposal(
        &self,
        slot: Slot,
        proposer: u64,
        block_root: &B256,
    ) -> bool {
        self.staged.iter().any(|(root, block)| {
            let header = &block.parsed.header;
            header.slot == slot && header.proposer_index == proposer && root != block_root
        }) || self.orphans.holds_other_proposal(slot, proposer, block_root) ||
            self.payload_orphans.holds_other_proposal(slot, proposer, block_root)
    }

    /// Availability is announced once, so the record outlives the release
    /// until finalization prunes it.
    pub(super) fn mark_available(&mut self, block_root: B256, slot: Slot) -> Option<StagedBlock> {
        self.available.insert(block_root, slot);
        self.staged.remove(&block_root)
    }

    /// A staged block is not in fork choice yet, so its verdict lands here.
    /// Valid waits on the hold and is replayed at import; Invalid drops the
    /// hold and is remembered as rejected so neither a re-fetch nor a child's
    /// parent chase runs the block again.
    pub(super) fn on_payload_verdict(
        &mut self,
        block_root: &B256,
        status: PayloadValidationStatus,
    ) -> StagedVerdict {
        let Entry::Occupied(mut staged) = self.staged.entry(*block_root) else {
            if let Some(rejected) = self.rejected.get_mut(block_root) {
                rejected.payload_processed |= matches!(
                    status,
                    PayloadValidationStatus::Valid | PayloadValidationStatus::Invalid
                );
                if status == PayloadValidationStatus::Invalid &&
                    let Some(parent_root) = rejected.payload_parent
                {
                    return StagedVerdict::Rejected { dropped_from: None, parent_root };
                }
            }
            return StagedVerdict::NotStaged;
        };
        match status {
            PayloadValidationStatus::Valid => staged.get_mut().el_valid = true,
            PayloadValidationStatus::Invalid => {
                let staged = staged.remove();
                let BeaconBlockHeader { slot, parent_root, .. } = staged.parsed.header;
                self.reject(*block_root, slot, RejectReason::InvalidPayload, Some(parent_root));
                return StagedVerdict::Rejected { dropped_from: Some(staged.source), parent_root };
            }
            PayloadValidationStatus::Syncing |
            PayloadValidationStatus::Accepted |
            PayloadValidationStatus::Unanswered |
            PayloadValidationStatus::Refused => {}
        }
        StagedVerdict::Kept
    }

    /// Finalization pruned fork choice. A held block no longer descends from
    /// the finalized block when its parent went with it, or when it sits at or
    /// below the finalized slot, beside that block. Its orphans go with it.
    #[timed]
    pub(super) fn drop_outdated(
        &mut self,
        finalized_slot: Slot,
        parent_known: impl Fn(&B256) -> bool,
    ) {
        let Self { staged, orphans, .. } = self;
        staged.retain(|root, block| {
            let header = &block.parsed.header;
            if header.slot > finalized_slot && parent_known(&header.parent_root) {
                return true;
            }
            silver_log::warn!(
                block = hex32(root),
                "held block dropped at finalization: it conflicts with the finalized block"
            );
            orphans.waiting.discard(root);
            false
        });

        silver_log::debug!(
            orphan_parents = self.orphan_parents(),
            finalized_slot,
            "clear held blocks at finalization"
        );
        self.available.retain(|_, slot| *slot > finalized_slot);
        self.rejected.retain(|_, r| r.slot > finalized_slot);
        self.orphans.clear_outdated(finalized_slot);
        self.payload_orphans.clear_outdated(finalized_slot);
    }

    /// At or below the data availability floor no block waits for its
    /// columns, and range sync re-delivers the staged ones; a copy left staged
    /// would shadow that delivery.
    pub(super) fn drop_staged_through(&mut self, slot: Slot) -> usize {
        let Self { staged, orphans, .. } = self;
        let before = staged.len();
        staged.retain(|root, block| {
            let waits = block.parsed.header.slot > slot;
            if !waits {
                orphans.waiting.discard(root);
            }
            waits
        });
        before - staged.len()
    }

    pub(super) fn state_ids_mut(&mut self) -> impl Iterator<Item = &mut StateId> {
        self.staged.values_mut().map(|staged| &mut staged.applied.id)
    }
}

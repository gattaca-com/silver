use std::collections::hash_map::Entry;

use rustc_hash::FxHashMap;
use silver_beacon_state_data::{B256, Slot, StateId};
use silver_common::{
    BlockSource, LOCAL_GOSSIP_STREAM_ID, NewGossipMsg, P2pStreamId, PayloadValidationStatus, TRead,
    hex32,
};
use silver_config::PendingBounds;

use super::block::StagedBlock;
use crate::error::RejectReason;

const MAX_ORPHANS_PER_PARENT: usize = 4;
/// A parent still missing this many wall slots after the park is not coming
/// over gossip; sync fetches it and the pins stop holding the ring.
pub(super) const ORPHAN_TIMEOUT_SLOTS: Slot = 2;

pub(super) struct Orphan {
    pub(super) block_root: B256,
    pub(super) slot: Slot,
    pub(super) msg: BlockSourceMsg,
    pub(super) parked_at: Slot,
}

impl Orphan {
    fn expired(&self, wall_slot: Slot) -> bool {
        wall_slot > self.parked_at + ORPHAN_TIMEOUT_SLOTS
    }
}

/// The block's bytes stay pinned until it is replayed or dropped.
pub(super) enum BlockSourceMsg {
    Gossip(NewGossipMsg, TRead),
    Rpc(P2pStreamId, TRead),
}

impl BlockSourceMsg {
    pub(super) fn source(&self) -> BlockSource {
        match self {
            Self::Gossip(m, _) if m.stream_id == LOCAL_GOSSIP_STREAM_ID => BlockSource::LocalGossip,
            Self::Gossip(..) => BlockSource::Gossip,
            Self::Rpc(..) => BlockSource::Rpc,
        }
    }
}

/// Blocks parked on a dependency, keyed by the root they wait for.
pub(super) struct OrphanPool {
    by_parent: FxHashMap<B256, Vec<Orphan>>,
    max_parents: usize,
}

impl OrphanPool {
    fn new(max_parents: usize) -> Self {
        Self { by_parent: FxHashMap::default(), max_parents }
    }

    pub(super) fn parents(&self) -> usize {
        self.by_parent.len()
    }

    /// True when the orphan is held afterwards, including one already held.
    pub(super) fn park(&mut self, parent_root: B256, orphan: Orphan) -> bool {
        let existing = self.by_parent.get(&parent_root);
        if existing.is_some_and(|v| v.iter().any(|held| held.block_root == orphan.block_root)) {
            return true;
        }

        let at_parent_cap = existing.is_some_and(|v| v.len() >= MAX_ORPHANS_PER_PARENT);
        let new_parent = existing.is_none();
        if at_parent_cap || (new_parent && self.by_parent.len() >= self.max_parents) {
            silver_log::warn!(
                parent = hex32(&parent_root),
                block = hex32(&orphan.block_root),
                at_parent_cap,
                parents = self.by_parent.len(),
                cap = self.max_parents,
                "orphan buffer full; dropping orphan"
            );
            return false;
        }

        self.by_parent.entry(parent_root).or_default().push(orphan);
        true
    }

    fn holds(&self, block_root: &B256) -> bool {
        self.by_parent.values().flatten().any(|orphan| orphan.block_root == *block_root)
    }

    pub(super) fn take(&mut self, parent_root: &B256) -> Vec<Orphan> {
        self.by_parent.remove(parent_root).unwrap_or_default()
    }

    fn drop_children(&mut self, parent_root: &B256) {
        self.by_parent.remove(parent_root);
    }

    fn clear_outdated(&mut self, finalized_slot: Slot) {
        self.by_parent.retain(|_, orphans| {
            orphans.retain(|orphan| orphan.slot > finalized_slot);
            !orphans.is_empty()
        });
    }

    /// Drops orphans parked longer than `ORPHAN_TIMEOUT_SLOTS`; `expired` is
    /// called once per parent left with no children, with a dropped child's
    /// slot, so the parent can be requested again.
    pub(super) fn expire(&mut self, wall_slot: Slot, mut expired: impl FnMut(&B256, Slot)) {
        self.by_parent.retain(|parent, orphans| {
            let Some(first) = orphans.iter().find(|o| o.expired(wall_slot)) else { return true };
            let slot = first.slot;
            silver_log::warn!(
                parent = hex32(parent),
                dropped = orphans.iter().filter(|o| o.expired(wall_slot)).count(),
                wall_slot,
                "orphans expired: parent still missing"
            );
            orphans.retain(|o| !o.expired(wall_slot));
            if orphans.is_empty() {
                expired(parent, slot);
                return false;
            }
            true
        });
    }
}

struct Rejected {
    slot: Slot,
    reason: RejectReason,
    payload_processed: bool,
}

pub(super) enum StagedVerdict {
    NotStaged,
    Kept,
    Rejected(BlockSource),
}

/// Every block held for a dependency, and what travels with it. Orphans wait on
/// a parent (or its payload envelope); staged blocks wait on their data
/// columns. A staged root is in at most one of `staged` / `available` at rest.
pub(super) struct PendingBlocks {
    pub(super) orphans: OrphanPool,
    pub(super) payload_orphans: OrphanPool,
    staged: FxHashMap<B256, StagedBlock>,
    available: FxHashMap<B256, Slot>,
    /// Roots whose block failed the state transition or the EL, so a re-fetch
    /// or a child's parent chase does not run the same block again.
    rejected: FxHashMap<B256, Rejected>,
}

impl PendingBlocks {
    pub(super) fn new(bounds: &PendingBounds) -> Self {
        Self {
            orphans: OrphanPool::new(bounds.max_parents),
            payload_orphans: OrphanPool::new(bounds.max_dc),
            staged: FxHashMap::default(),
            available: FxHashMap::default(),
            rejected: FxHashMap::default(),
        }
    }

    pub(super) fn staged_len(&self) -> usize {
        self.staged.len()
    }

    pub(super) fn is_staged(&self, block_root: &B256) -> bool {
        self.staged.contains_key(block_root)
    }

    /// Whether the block waits here on a dependency, so fetching it is waste.
    pub(super) fn holds(&self, block_root: &B256) -> bool {
        self.staged.contains_key(block_root) ||
            self.available.contains_key(block_root) ||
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

    pub(super) fn payload_processed(&self, block_root: &B256) -> bool {
        self.rejected.get(block_root).is_some_and(|r| r.payload_processed)
    }

    /// The block can never import, so neither can its orphans.
    pub(super) fn reject(&mut self, block_root: B256, slot: Slot, reason: RejectReason) {
        let payload_processed = reason == RejectReason::InvalidPayload;
        self.rejected.insert(block_root, Rejected { slot, reason, payload_processed });
        self.orphans.drop_children(&block_root);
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
        })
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
            }
            return StagedVerdict::NotStaged;
        };
        match status {
            PayloadValidationStatus::Valid => staged.get_mut().el_valid = true,
            PayloadValidationStatus::Invalid => {
                let staged = staged.remove();
                let slot = staged.parsed.header.slot;
                self.reject(*block_root, slot, RejectReason::InvalidPayload);
                return StagedVerdict::Rejected(staged.source);
            }
            PayloadValidationStatus::Syncing | PayloadValidationStatus::Accepted => {}
        }
        StagedVerdict::Kept
    }

    /// Finalization pruned fork choice. A held block no longer descends from
    /// the finalized block when its parent went with it, or when it sits at or
    /// below the finalized slot, beside that block. Its orphans go with it.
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
            orphans.drop_children(root);
            false
        });
    }

    /// Below a finalized target no block waits for its columns, and range sync
    /// re-delivers the staged ones; a copy left staged would shadow that
    /// delivery.
    pub(super) fn drop_all_staged(&mut self) -> usize {
        for root in self.staged.keys() {
            self.orphans.drop_children(root);
        }
        let dropped = self.staged.len();
        self.staged.clear();
        dropped
    }

    pub(super) fn clear_outdated(&mut self, finalized_slot: Slot) {
        self.available.retain(|_, slot| *slot > finalized_slot);
        self.rejected.retain(|_, r| r.slot > finalized_slot);
        self.orphans.clear_outdated(finalized_slot);
        self.payload_orphans.clear_outdated(finalized_slot);
    }

    pub(super) fn state_ids_mut(&mut self) -> impl Iterator<Item = &mut StateId> {
        self.staged.values_mut().map(StagedBlock::state_id_mut)
    }
}

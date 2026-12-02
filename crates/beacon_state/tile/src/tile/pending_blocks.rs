use std::{collections::hash_map::Entry, mem};

use rustc_hash::FxHashMap;
use silver_beacon_state_data::{B256, Slot, StateId};
use silver_common::{
    BlockSource, BroadcastValidation, LOCAL_GOSSIP_STREAM_ID, NewGossipMsg, P2pStreamId,
    PayloadValidationStatus, Pending, TRead, Unblocked, Waiting, hex32,
};
use silver_config::PendingBounds;

use super::block::StagedBlock;
use crate::error::RejectReason;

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

pub(super) struct BlockMeta {
    pub(super) root: B256,
    pub(super) slot: Slot,
    pub(super) arrival: BlockArrival,
    pub(super) parked_at: Slot,
}

impl BlockMeta {
    fn expired(&self, wall_slot: Slot) -> bool {
        wall_slot > self.parked_at + ORPHAN_TIMEOUT_SLOTS
    }
}

pub(super) enum BlockArrival {
    Gossip(NewGossipMsg),
    Rpc(P2pStreamId),
}

impl BlockArrival {
    /// A block parked after it parsed was relayed then, unless its broadcast
    /// validation waits for the state transition.
    pub(super) fn relayed_once_parsed(&self) -> bool {
        match self {
            Self::Gossip(m) => m.validation == BroadcastValidation::Gossip,
            Self::Rpc(_) => true,
        }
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

    pub(super) fn into_parts(self) -> (BlockArrival, TRead) {
        match self {
            Self::Gossip(m, read) => (BlockArrival::Gossip(m), read),
            Self::Rpc(stream_id, read) => (BlockArrival::Rpc(stream_id), read),
        }
    }
}

struct Rejected {
    slot: Slot,
    reason: RejectReason,
}

pub(super) enum StagedVerdict {
    NotStaged,
    Kept,
    Rejected(BlockSource),
}

/// Every block held for a dependency, and what travels with it. Orphans wait on
/// a parent's import or its payload; staged blocks wait on their data columns.
/// A staged root is in at most one of `staged` / `available` at rest.
pub(super) struct PendingBlocks {
    waiting: Waiting<BlockBlocker, BlockMeta>,
    max_parents: usize,
    max_payload_parents: usize,
    staged: FxHashMap<B256, StagedBlock>,
    available: FxHashMap<B256, Slot>,
    /// Roots whose block failed the state transition or the EL, so a re-fetch
    /// or a child's parent chase does not run the same block again.
    rejected: FxHashMap<B256, Rejected>,
}

impl PendingBlocks {
    pub(super) fn new(bounds: &PendingBounds) -> Self {
        Self {
            waiting: Waiting::new(bounds.max_parents + bounds.max_dc),
            max_parents: bounds.max_parents,
            max_payload_parents: bounds.max_dc,
            staged: FxHashMap::default(),
            available: FxHashMap::default(),
            rejected: FxHashMap::default(),
        }
    }

    /// True when the block waits afterwards, including one already waiting.
    /// Orphans and payload waiters have their own key caps, so neither crowds
    /// out the other.
    pub(super) fn park(&mut self, blocker: BlockBlocker, pending: Pending<BlockMeta>) -> bool {
        let siblings = self.waiting.waiting_on(&blocker);
        if siblings.iter().any(|sibling| sibling.meta.root == pending.meta.root) {
            return true;
        }

        let at_parent_cap = siblings.len() >= MAX_ORPHANS_PER_PARENT;
        let kind = mem::discriminant(&blocker);
        let parents = self.blockers().filter(|on| mem::discriminant(*on) == kind).count();
        let cap = match blocker {
            BlockBlocker::ParentImported(_) => self.max_parents,
            BlockBlocker::ParentPayloadVerified(_) => self.max_payload_parents,
        };
        if at_parent_cap || (siblings.is_empty() && parents >= cap) {
            silver_log::warn!(
                parent = hex32(&blocker.parent()),
                block = hex32(&pending.meta.root),
                at_parent_cap,
                parents,
                cap,
                "orphan buffer full; dropping orphan"
            );
            return false;
        }

        self.waiting.park(blocker, pending)
    }

    pub(super) fn unblock(
        &mut self,
        blocker: &BlockBlocker,
    ) -> impl Iterator<Item = Unblocked<BlockMeta>> + use<> {
        self.waiting.unblock(blocker)
    }

    /// Drops orphans parked longer than `ORPHAN_TIMEOUT_SLOTS`; `expired` is
    /// called once per blocker left with no children, with a dropped child's
    /// slot, so the dependency can be requested again.
    pub(super) fn expire(&mut self, wall_slot: Slot, mut expired: impl FnMut(BlockBlocker, Slot)) {
        let mut emptied = Vec::new();
        for (blocker, children) in self.waiting.iter() {
            let Some(first) = children.iter().find(|p| p.meta.expired(wall_slot)) else {
                continue;
            };
            let dropped = children.iter().filter(|p| p.meta.expired(wall_slot)).count();
            silver_log::warn!(
                parent = hex32(&blocker.parent()),
                dropped,
                wall_slot,
                "orphans expired: parent still missing"
            );
            if dropped == children.len() {
                emptied.push((*blocker, first.meta.slot));
            }
        }
        self.waiting.retain(|_, pending| !pending.meta.expired(wall_slot));
        for (blocker, slot) in emptied {
            expired(blocker, slot);
        }
    }

    pub(super) fn blockers(&self) -> impl Iterator<Item = &BlockBlocker> {
        self.waiting.iter().map(|(blocker, _)| blocker)
    }

    #[cfg(test)]
    pub(super) fn len_of(&self, blocker: &BlockBlocker) -> usize {
        self.waiting.waiting_on(blocker).len()
    }

    fn drop_children(&mut self, parent_root: &B256) {
        drop(self.waiting.unblock(&BlockBlocker::ParentImported(*parent_root)));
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
            self.waiting
                .iter()
                .flat_map(|(_, children)| children)
                .any(|p| p.meta.root == *block_root)
    }

    pub(super) fn is_available(&self, block_root: &B256) -> bool {
        self.available.contains_key(block_root)
    }

    pub(super) fn rejected_reason(&self, block_root: &B256) -> Option<RejectReason> {
        self.rejected.get(block_root).map(|r| r.reason)
    }

    pub(super) fn reject(&mut self, block_root: B256, slot: Slot) {
        let reason = RejectReason::FailedTransition;
        self.rejected.insert(block_root, Rejected { slot, reason });
    }

    pub(super) fn stage(&mut self, staged: StagedBlock) -> B256 {
        let block_root = staged.parsed.block_root;
        debug_assert!(!self.staged.contains_key(&block_root));
        debug_assert!(!self.available.contains_key(&block_root));
        self.staged.insert(block_root, staged);
        block_root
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
            return StagedVerdict::NotStaged;
        };
        match status {
            PayloadValidationStatus::Valid => staged.get_mut().el_valid = true,
            PayloadValidationStatus::Invalid => {
                let staged = staged.remove();
                let slot = staged.parsed.header.slot;
                let reason = RejectReason::InvalidPayload;
                self.rejected.insert(*block_root, Rejected { slot, reason });
                self.drop_children(block_root);
                return StagedVerdict::Rejected(staged.source);
            }
            PayloadValidationStatus::Syncing | PayloadValidationStatus::Accepted => {}
        }
        StagedVerdict::Kept
    }

    /// Finalization pruned fork choice; staged blocks whose parent went with
    /// it, and the orphans parked on them, no longer descend from it.
    pub(super) fn drop_outdated(&mut self, parent_known: impl Fn(&B256) -> bool) {
        let mut dropped = Vec::new();
        self.staged.retain(|root, block| {
            if parent_known(&block.parsed.header.parent_root) {
                return true;
            }
            silver_log::warn!(
                block = hex32(root),
                "staged block dropped at finalization: its parent left fork choice"
            );
            dropped.push(*root);
            false
        });
        for root in &dropped {
            self.drop_children(root);
        }
    }

    /// Below a finalized target no block waits for its columns, and range sync
    /// re-delivers the staged ones; a copy left staged would shadow that
    /// delivery.
    pub(super) fn drop_all_staged(&mut self) -> usize {
        let staged = mem::take(&mut self.staged);
        for root in staged.keys() {
            self.drop_children(root);
        }
        staged.len()
    }

    pub(super) fn clear_outdated(&mut self, finalized_slot: Slot) {
        self.available.retain(|_, slot| *slot > finalized_slot);
        self.rejected.retain(|_, r| r.slot > finalized_slot);
        self.waiting.retain(|_, pending| pending.meta.slot > finalized_slot);
    }

    pub(super) fn state_ids_mut(&mut self) -> impl Iterator<Item = &mut StateId> {
        self.staged.values_mut().map(StagedBlock::state_id_mut)
    }
}

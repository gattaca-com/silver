use std::time::Duration;

use silver_beacon_state_data::SLOTS_PER_EPOCH;
use silver_common::{Nanos, Pending, SszCache, Unblocked, Waiting, ssz_view::NUMBER_OF_COLUMNS};

use crate::{
    BlockRoot,
    validate::{ColumnSource, PendingColumn},
};

const MAX_GOSSIP_KEYS: usize = 2 * SLOTS_PER_EPOCH as usize;
/// Sync fetches columns at most this many slots above its tail, one key per
/// Gloas slot.
const MAX_FETCHED_KEYS: usize = 128;
const EXPIRY_SWEEP: Duration = Duration::from_secs(12);

pub(super) struct ColumnMeta {
    pub(super) block_root: BlockRoot,
    pub(super) column_index: u8,
    pub(super) source: ColumnSource,
}

/// Sidecars that cannot be checked until a block validates, keyed by that
/// block's root: its own on Gloas, its parent's on Fulu. Nothing ties a held
/// sidecar to its block yet, so a key keeps the first copy of each column.
/// Gossip opens at most its own quota of keys, so it never crowds out
/// sidecars this node asked for.
pub(super) struct PendingColumns {
    waiting: Waiting<BlockRoot, ColumnMeta>,
    /// An epoch: range sync delivers a batch's blocks well within it, and a
    /// missing parent is fetched by root sooner still.
    hold: Duration,
    swept_at: Nanos,
}

impl PendingColumns {
    pub(super) fn new(hold: Duration) -> Self {
        let waiting = Waiting::new(MAX_GOSSIP_KEYS + MAX_FETCHED_KEYS);
        Self { waiting, hold, swept_at: Nanos::now() }
    }

    pub(super) fn park(
        &mut self,
        blocker: BlockRoot,
        block_root: BlockRoot,
        column_index: u64,
        column: PendingColumn,
    ) -> bool {
        debug_assert!(column_index < NUMBER_OF_COLUMNS as u64);
        let column_index = column_index as u8;
        let siblings = self.waiting.waiting_on(&blocker);
        let gossip_keys = || {
            self.waiting
                .iter()
                .filter(|(_, held)| {
                    debug_assert!(!held.is_empty(), "an emptied key leaves `Waiting`");
                    held.first().is_some_and(|first| first.meta.source.gossip_subnet.is_some())
                })
                .count()
        };
        if siblings.is_empty() &&
            column.source.gossip_subnet.is_some() &&
            gossip_keys() >= MAX_GOSSIP_KEYS
        {
            return false;
        }
        let duplicate = siblings.iter().any(|held| {
            held.meta.block_root == block_root && held.meta.column_index == column_index
        });
        if duplicate || siblings.len() >= NUMBER_OF_COLUMNS {
            return false;
        }
        let PendingColumn { sidecar, source } = column;
        let meta = ColumnMeta { block_root, column_index, source };
        self.waiting.park(blocker, Pending { read: sidecar, meta })
    }

    pub(super) fn unblock(
        &mut self,
        blocker: &BlockRoot,
    ) -> impl Iterator<Item = Unblocked<ColumnMeta>> + use<> {
        if !self.waiting.waiting_on(blocker).is_empty() {
            silver_log::info!(root = hex::encode(blocker), "draining data columns for root");
        }
        self.waiting.unblock(blocker)
    }

    pub(super) fn reject(&mut self, blocker: &BlockRoot) {
        drop(self.waiting.unblock(blocker));
    }

    /// The age is the time since this reader took the sidecar.
    pub(super) fn expire(&mut self, now: Nanos, dropped: impl FnMut(&ColumnMeta)) {
        if now.saturating_sub(self.swept_at).0 < EXPIRY_SWEEP.as_nanos() as u64 {
            return;
        }
        self.swept_at = now;
        let hold = self.hold.as_nanos() as u64;
        self.drop_where(|held| now.saturating_sub(held.read.acquired).0 >= hold, dropped);
    }

    pub(super) fn retain_from(&mut self, seq: u64, dropped: impl FnMut(&ColumnMeta)) {
        self.drop_where(
            |held| held.meta.source.ssz_cache == SszCache::DataColumns && held.read.seq() < seq,
            dropped,
        );
    }

    fn drop_where(
        &mut self,
        mut drop: impl FnMut(&Pending<ColumnMeta>) -> bool,
        mut dropped: impl FnMut(&ColumnMeta),
    ) {
        self.waiting.retain(|_, held| {
            let drop = drop(held);
            if drop {
                dropped(&held.meta);
            }
            !drop
        });
    }

    #[cfg(test)]
    pub(super) fn contains(&self, key: &BlockRoot) -> bool {
        !self.waiting.waiting_on(key).is_empty()
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.waiting.iter().next().is_none()
    }

    #[cfg(test)]
    pub(super) fn len_of(&self, key: &BlockRoot) -> usize {
        self.waiting.waiting_on(key).len()
    }
}

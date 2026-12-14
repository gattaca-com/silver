use std::time::Duration;

use silver_beacon_state_data::SLOTS_PER_EPOCH;
use silver_common::{
    Nanos, Pending, Released, SYNC_FETCH_CEILING, Waiting, ssz_view::NUMBER_OF_COLUMNS,
};

use crate::{
    BlockRoot,
    validate::{ColumnSource, PendingColumn, Sidecar},
};

const MAX_GOSSIP_KEYS: usize = 2 * SLOTS_PER_EPOCH as usize;
/// One key per slot sync fetches ahead.
const MAX_FETCHED_KEYS: usize = SYNC_FETCH_CEILING as usize;
const EXPIRY_SWEEP: Duration = Duration::from_secs(12);

pub(super) struct ColumnMeta {
    pub(super) block_root: BlockRoot,
    pub(super) column_index: u64,
    pub(super) source: ColumnSource,
}

/// Sidecars that cannot be checked until a block validates, keyed by that
/// block's root: its own on Gloas, its parent's on Fulu. Nothing ties a held
/// sidecar to its block yet, so a key keeps the first copy of each column.
/// Gossip opens at most its own quota of keys, so it never crowds out
/// sidecars this node asked for.
pub(super) struct PendingColumns {
    waiting: Waiting<BlockRoot, ColumnMeta, Sidecar>,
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

    /// A copy lapped in the ring is replaced.
    pub(super) fn park(
        &mut self,
        blocker: BlockRoot,
        block_root: BlockRoot,
        column_index: u64,
        column: PendingColumn,
    ) -> bool {
        debug_assert!(column_index < NUMBER_OF_COLUMNS as u64);
        let PendingColumn { sidecar, source } = column;
        let pending =
            Pending { read: sidecar, meta: ColumnMeta { block_root, column_index, source } };
        let siblings = self.waiting.waiting_on_mut(&blocker);
        let held = siblings.iter_mut().find(|held| {
            held.meta.block_root == block_root && held.meta.column_index == column_index
        });
        if let Some(held) = held {
            if held.read.as_ref().is_live() {
                return false;
            }
            *held = pending;
            return true;
        }

        let siblings = siblings.len();
        let gossip_keys = || {
            self.waiting
                .iter()
                .filter(|(_, held)| held[0].meta.source.gossip_subnet.is_some())
                .count()
        };
        if siblings >= NUMBER_OF_COLUMNS ||
            (siblings == 0 && source.gossip_subnet.is_some() && gossip_keys() >= MAX_GOSSIP_KEYS)
        {
            return false;
        }
        self.waiting.park(blocker, pending)
    }

    pub(super) fn unblock(&mut self, blocker: &BlockRoot) -> Released<ColumnMeta, Sidecar> {
        if !self.waiting.waiting_on(blocker).is_empty() {
            silver_log::info!(root = hex::encode(blocker), "draining data columns for root");
        }
        self.waiting.unblock(blocker)
    }

    pub(super) fn recycle(&mut self, released: Released<ColumnMeta, Sidecar>) {
        self.waiting.recycle(released);
    }

    pub(super) fn reject(&mut self, blocker: &BlockRoot) {
        self.waiting.discard(blocker);
    }

    /// The age is the time since this reader took the sidecar.
    pub(super) fn expire(&mut self, now: Nanos, dropped: impl FnMut(&ColumnMeta)) {
        if now.saturating_sub(self.swept_at).0 < EXPIRY_SWEEP.as_nanos() as u64 {
            return;
        }
        self.swept_at = now;
        let hold = self.hold.as_nanos() as u64;
        self.drop_where(|held| now.saturating_sub(held.read.as_ref().acquired).0 >= hold, dropped);
    }

    pub(super) fn retain_from(&mut self, seq: u64, dropped: impl FnMut(&ColumnMeta)) {
        self.drop_where(
            |held| matches!(held.read, Sidecar::Retained(_)) && held.read.as_ref().seq() < seq,
            dropped,
        );
    }

    fn drop_where(
        &mut self,
        mut drop: impl FnMut(&Pending<ColumnMeta, Sidecar>) -> bool,
        mut dropped: impl FnMut(&ColumnMeta),
    ) {
        self.waiting.trim(|_, held| {
            held.retain(|pending| {
                let drop = drop(pending);
                if drop {
                    dropped(&pending.meta);
                }
                !drop
            })
        });
    }

    #[cfg(test)]
    pub(super) fn contains(&self, key: &BlockRoot) -> bool {
        !self.waiting.waiting_on(key).is_empty()
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.waiting.is_empty()
    }

    #[cfg(test)]
    pub(super) fn len_of(&self, key: &BlockRoot) -> usize {
        self.waiting.waiting_on(key).len()
    }
}

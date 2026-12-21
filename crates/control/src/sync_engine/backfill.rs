use std::time::Instant;

use silver_common::{DataKind, Origin, PREFILL_SLOTS, PeerConnectionId, Prefill};

use super::{
    BACKFILL_BATCH, BACKFILL_SETTLE_TIMEOUT, SyncAction,
    by_root::{ByRootRequests, Reason},
    peers::PeerView,
    ranges::Ranges,
    sync_window::{BlockState, Coverage, Needs, PayloadState, Slot, SyncWindow},
};

pub(super) struct Backfill {
    window: SyncWindow,
    pub(super) ranges: Ranges,
    prefill: Option<Prefill>,
    // When the range last had nothing left to ask.
    finished_at: Option<Instant>,
    chased: Option<[u8; 32]>,
}

impl Backfill {
    pub(super) fn new() -> Self {
        Self {
            window: SyncWindow::new(),
            ranges: Ranges::new(Origin::Backfill, BACKFILL_BATCH, 0, BACKFILL_SETTLE_TIMEOUT),
            prefill: None,
            finished_at: None,
            chased: None,
        }
    }

    /// Everything below finality is fetchable, and the prefill already carries
    /// the retention floors as coverage, so nothing here gates a kind. Storage
    /// takes backfilled columns as they land, so none wait in the ring.
    fn needs(custody: u128) -> Needs {
        Needs { data_availability_floor: 0, custody, gloas_fork_slot: 0, column_ceiling: Slot::MAX }
    }

    pub(super) fn on_prefill(&mut self, prefill: Prefill, root_requests: &mut ByRootRequests) {
        // Storage wants another root once the chased one landed.
        if let Some(root) = self.chased.take_if(|root| *root != prefill.wanted_parent) {
            root_requests.retire(&root, DataKind::Block, Origin::Backfill);
        }
        let new_range = self.prefill.is_none_or(|last| last.start != prefill.start);
        self.seed(prefill, new_range);
    }

    fn seed(&mut self, prefill: Prefill, new_range: bool) {
        let tail = prefill.start.saturating_sub(1);
        if new_range {
            // The ring keeps nothing from the last range, and the requests
            // that were out for it name slots no longer owed.
            self.window.drop_above(tail);
            self.ranges.reset();
        }
        self.prefill = Some(prefill);
        self.finished_at = None;

        self.window.set_tail(tail);
        self.ranges.set_columns(prefill.columns_missing);

        for offset in 0..PREFILL_SLOTS {
            let slot = prefill.start.saturating_add(offset);
            let bit = 1u32 << offset;
            let block = if prefill.have_block & bit != 0 {
                BlockState::Applied
            } else if prefill.known_empty & bit != 0 {
                BlockState::Empty
            } else {
                BlockState::Unknown
            };
            self.window.reseed(slot, Coverage {
                block,
                columns_covered: prefill.columns_covered & bit != 0,
                columns_received: 0,
                payload: if prefill.envelopes & bit != 0 {
                    PayloadState::Revealed
                } else {
                    PayloadState::Owed
                },
            });
        }
    }

    pub(super) fn on_persisted(
        &mut self,
        kind: DataKind,
        slot: Slot,
        columns_covered: bool,
        parent_slot: Option<Slot>,
    ) {
        match kind {
            DataKind::Block => {
                self.window.block_received(slot, [0u8; 32], true);
                // Storage walks by parent root from finalized history. Only
                // that linked walk can settle a gap from a parent slot alone.
                if let Some(parent) = parent_slot {
                    let first = parent.max(self.window.tail()).saturating_add(1);
                    for empty in first..slot.min(self.window.ceiling().saturating_add(1)) {
                        self.window.mark_empty(empty);
                    }
                }
            }
            DataKind::Columns if columns_covered => self.window.columns_covered(slot),
            DataKind::Columns => {}
            DataKind::Envelope => self.window.envelope_covered(slot),
        }
        self.ranges.note_report(kind, slot);
    }

    pub(super) fn on_terminator(
        &mut self,
        peers: &PeerView,
        root_requests: &mut ByRootRequests,
        request_id: u64,
        peer: PeerConnectionId,
        delivered: bool,
        now: Instant,
    ) {
        // Two empty replies trigger a by-root chase. Storage still needs a
        // parent link to advance past the gap.
        let Some((DataKind::Block, span)) =
            self.ranges.on_terminator(peers, request_id, peer, delivered, now)
        else {
            return;
        };
        for slot in span.0..=span.1 {
            self.window.mark_empty(slot);
        }
        // Storage links only from a block, so a range holding none can
        // move it only through the block below, reached by root.
        if let Some(prefill) = self.prefill {
            let root = prefill.wanted_parent;
            root_requests.want(
                root,
                DataKind::Block,
                0,
                Reason::Missing(Origin::Backfill),
                prefill.start,
                now,
            );
            self.chased = Some(root);
        }
    }

    pub(super) fn drive(
        &mut self,
        custody: u128,
        next_id: &mut u64,
        now: Instant,
        emit: &mut impl FnMut(SyncAction) -> bool,
    ) {
        let Some(prefill) = self.prefill else { return };
        let end = prefill.start.saturating_add(PREFILL_SLOTS - 1);
        let needs = Self::needs(custody);
        self.ranges.reoffer_unplaced(now, emit);
        self.window.advance_tail(end, needs);
        if self.window.tail() >= end {
            // Storage moves on once the range is on disk. Standing still
            // means what this side took as done never reached it, such as a
            // peer's silence: start the range over.
            let finished_at = *self.finished_at.get_or_insert(now);
            if now.saturating_duration_since(finished_at) >= BACKFILL_SETTLE_TIMEOUT {
                self.seed(prefill, true);
            }
        }
        self.ranges.retire_overtaken(self.window.tail());
        self.ranges.issue(&self.window, end, needs, next_id, now, emit);
    }
}

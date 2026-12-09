use std::{
    collections::hash_map::Entry,
    mem,
    time::{Duration, Instant},
};

use flux::spine::SpineProducers;
use silver_common::{
    Custody, DataColumnsEvent, DataKind, IngestionTime, SilverSpineProducers, SyncNeed, Wheel,
    ssz_view::NUMBER_OF_COLUMNS,
};

use crate::{BlockRoot, DataColumnCounters};

#[derive(Clone, Copy)]
struct CustodyMask(u128);

impl CustodyMask {
    fn contains_any(self, columns: u128) -> bool {
        self.0 & columns != 0
    }

    fn is_covered_by(self, validated: u128) -> bool {
        validated & self.0 == self.0
    }

    fn missed_from_custody(self, have: u128) -> u128 {
        self.0 & !have
    }

    /// Any half of the column set recovers the other half, so a node holding
    /// that many can declare the data available before its own set is complete.
    fn data_available(self, validated: u128) -> bool {
        validated.count_ones() as usize >= NUMBER_OF_COLUMNS / 2 || self.is_covered_by(validated)
    }

    fn becomes_available(self, validated: u128, columns: u128) -> bool {
        !self.data_available(validated) && self.data_available(validated | columns)
    }
}

#[derive(Default)]
struct BlockColumns {
    /// Columns of this block that passed KZG validation here.
    validated: u128,
    /// Validated, held until a block validates, or in the KZG batch.
    received: u128,
    /// Reported at the next `report_waiting`.
    report_queued: bool,
    /// Proposer signature already BLS-verified for this block root. The root
    /// does not pin the signature or signing fork, so both must match.
    signature: Option<([u8; 96], [u8; 4])>,
}

impl BlockColumns {
    /// True when `received` grew.
    fn receive(&mut self, columns: u128) -> bool {
        let grew = self.received | columns != self.received;
        self.received |= columns;
        grew
    }

    /// True when no report was queued yet.
    fn queue_report(&mut self) -> bool {
        !mem::replace(&mut self.report_queued, true)
    }
}

/// Which columns this node has for each block it still tracks, plus the custody
/// set it is required to keep. Every question needs both — which columns to ask
/// for next, and whether the custody set is complete — so they live together.
pub(crate) struct ColumnTracker {
    custody: Custody,
    blocks: Wheel<BlockRoot, BlockColumns, 4>,
    to_report: Vec<(BlockRoot, u64)>,
}

impl ColumnTracker {
    pub(crate) fn new(custody_columns: u128, retention: Duration) -> Self {
        Self {
            custody: Custody::new(custody_columns),
            blocks: Wheel::new(retention),
            to_report: Vec::new(),
        }
    }

    /// Sync keys what it is told by slot, so only a fetched or validated
    /// column reports its root: an unchecked gossip sidecar can name any root.
    pub(crate) fn receive(&mut self, root: BlockRoot, slot: u64, columns: u128, vouched: bool) {
        let block = self.blocks.entry(root).or_default();
        if block.receive(columns) && vouched && block.queue_report() {
            self.to_report.push((root, slot));
        }
    }

    /// Sync forgets what it was told on a reorg or retarget and fetches again,
    /// so a fetched copy of a received column reports the root again.
    pub(crate) fn report_again(&mut self, root: BlockRoot, slot: u64, column_index: u64) {
        let Entry::Occupied(mut block) = self.blocks.entry(root) else { return };
        let block = block.get_mut();
        if block.received & (1u128 << column_index) != 0 && block.queue_report() {
            self.to_report.push((root, slot));
        }
    }

    /// A validated column stays received.
    pub(crate) fn forget(&mut self, root: BlockRoot, column_index: u64) {
        if let Entry::Occupied(mut block) = self.blocks.entry(root) {
            let block = block.get_mut();
            block.received &= !(1u128 << column_index) | block.validated;
        }
    }

    /// Once per root and pass; a complete custody set reports `Arrived`
    /// instead. Only range sync reads these, so a synced node sends none.
    pub(crate) fn report_waiting(&mut self, syncing: bool, producers: &mut SilverSpineProducers) {
        for (root, slot) in self.to_report.drain(..) {
            let Entry::Occupied(mut block) = self.blocks.entry(root) else { continue };
            let block = block.get_mut();
            block.report_queued = false;
            if syncing && !CustodyMask(self.custody.at(slot)).is_covered_by(block.validated) {
                producers.produce(SyncNeed::columns_waiting(root, slot, block.received));
            }
        }
    }

    pub(crate) fn grow_custody(&mut self, from_slot: u64, columns: u128) -> bool {
        self.custody.grow(from_slot, columns)
    }

    fn custody_at(&self, slot: u64) -> CustodyMask {
        CustodyMask(self.custody.at(slot))
    }

    /// Returns `(data_available, custody_complete)` edges — each true only on
    /// the call that crosses its threshold, so both fire once per block.
    pub(crate) fn record(&mut self, root: BlockRoot, slot: u64, columns: u128) -> (bool, bool) {
        let custody = self.custody_at(slot);
        let block = self.blocks.entry(root).or_default();
        if block.receive(columns) && block.queue_report() {
            self.to_report.push((root, slot));
        }
        let before = block.validated;
        block.validated |= columns;
        (
            custody.becomes_available(before, columns),
            !custody.is_covered_by(before) && custody.is_covered_by(block.validated),
        )
    }

    /// The only place `Available` and custody completion are announced; both
    /// fire on their threshold edge, so each lands once per block.
    pub(crate) fn record_and_notify(
        &mut self,
        block_root: BlockRoot,
        slot: u64,
        columns: u128,
        recv_ts: IngestionTime,
        producers: &mut SilverSpineProducers,
    ) {
        let (available, custody_complete) = self.record(block_root, slot, columns);
        if available {
            DataColumnCounters::DataColumnsAvailableEmitted.inc();
            silver_log::info!(block = hex::encode(block_root), slot, "DataColumnsAvailable");
            producers
                .produce_with_ingestion(DataColumnsEvent::Available { block_root, slot }, recv_ts);
        }
        if custody_complete {
            silver_log::info!(block = hex::encode(block_root), slot, "custody set complete");
            producers.produce_with_ingestion(
                SyncNeed::Arrived { root: block_root, slot, kind: DataKind::Columns },
                recv_ts,
            );
        }
    }

    /// No column will ever arrive to re-announce a columnless block, so a
    /// re-persist (sync re-fetching it after a reorg dropped its coverage)
    /// announces it again.
    pub(crate) fn record_columnless(
        &mut self,
        block_root: BlockRoot,
        slot: u64,
        producers: &mut SilverSpineProducers,
    ) {
        if !self.reannounce_custody(block_root, slot, producers) {
            let custody = self.custody.at(slot);
            self.record_and_notify(block_root, slot, custody, IngestionTime::now(), producers);
        }
    }

    pub(crate) fn reannounce_custody(
        &self,
        root: BlockRoot,
        slot: u64,
        producers: &mut SilverSpineProducers,
    ) -> bool {
        let complete = self.custody_complete(&root, slot);
        if complete {
            producers.produce(SyncNeed::Arrived { root, slot, kind: DataKind::Columns });
        }
        complete
    }

    pub(crate) fn becomes_available(&self, root: &BlockRoot, slot: u64, columns: u128) -> bool {
        self.custody_at(slot).becomes_available(self.validated(root), columns)
    }

    /// Custody columns not yet validated for `root`.
    pub(crate) fn to_request(&self, root: &BlockRoot, slot: u64) -> u128 {
        self.custody_at(slot).missed_from_custody(self.validated(root))
    }

    /// Custody columns neither validated nor on their way to it: what a by-root
    /// request should ask for.
    pub(crate) fn not_received(&self, root: &BlockRoot, slot: u64) -> u128 {
        let received = self.blocks.get(root).map_or(0, |block| block.received);
        self.custody_at(slot).missed_from_custody(received)
    }

    pub(crate) fn custody_complete(&self, root: &BlockRoot, slot: u64) -> bool {
        self.custody_at(slot).is_covered_by(self.validated(root))
    }

    pub(crate) fn custody_columns(&self, slot: u64) -> u128 {
        self.custody.at(slot)
    }

    pub(crate) fn is_custody(&self, slot: u64, column: u64) -> bool {
        self.custody_at(slot).contains_any(1u128 << column)
    }

    pub(crate) fn holds(&self, root: &BlockRoot, column: u64) -> bool {
        self.blocks.get(root).is_some_and(|b| b.validated & (1u128 << column) != 0)
    }

    pub(crate) fn signature_verified(
        &self,
        root: &BlockRoot,
        signature: &[u8; 96],
        fork_version: [u8; 4],
    ) -> bool {
        self.blocks.get(root).is_some_and(|b| {
            b.signature.as_ref().is_some_and(|(verified, version)| {
                verified == signature && *version == fork_version
            })
        })
    }

    pub(crate) fn set_signature(
        &mut self,
        root: BlockRoot,
        signature: [u8; 96],
        fork_version: [u8; 4],
    ) {
        self.blocks.entry(root).or_default().signature = Some((signature, fork_version));
    }

    pub(crate) fn maybe_rotate(&mut self, now: Instant) {
        self.blocks.maybe_rotate(now);
    }

    fn validated(&self, root: &BlockRoot) -> u128 {
        self.blocks.get(root).map_or(0, |b| b.validated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HALF: usize = NUMBER_OF_COLUMNS / 2;
    const ROOT: BlockRoot = [1; 32];

    fn column(i: usize) -> u128 {
        1u128 << i
    }

    fn tracker(custody: u128) -> ColumnTracker {
        ColumnTracker::new(custody, Duration::from_secs(60))
    }

    #[test]
    fn supernode_declares_data_at_half_and_custody_at_all() {
        let mut tracker = tracker(u128::MAX);
        let edges: Vec<_> = (0..NUMBER_OF_COLUMNS)
            .map(|i| (i, tracker.record(ROOT, 0, column(i))))
            .filter(|(_, edges)| *edges != (false, false))
            .collect();
        assert_eq!(edges, vec![(HALF - 1, (true, false)), (NUMBER_OF_COLUMNS - 1, (false, true))]);
    }

    #[test]
    fn small_node_declares_both_on_its_last_custody_column() {
        let mut tracker = tracker(column(3) | column(7));
        assert_eq!(tracker.record(ROOT, 0, column(3)), (false, false));
        assert_eq!(tracker.record(ROOT, 0, column(7)), (true, true));
        assert_eq!(tracker.record(ROOT, 0, column(7)), (false, false), "edges fire once");
    }

    #[test]
    fn blocks_before_a_custody_change_owe_the_old_columns() {
        let mut tracker = tracker(column(3));
        assert!(tracker.grow_custody(32, column(3) | column(7)));
        let late = [2; 32];
        assert_eq!(tracker.record(ROOT, 31, column(3)), (true, true));
        assert_eq!(tracker.record(late, 32, column(3)), (false, false));
        assert_eq!(tracker.to_request(&ROOT, 31), 0);
        assert_eq!(tracker.to_request(&late, 32), column(7));
        assert!(!tracker.is_custody(31, 7));
        assert!(tracker.is_custody(32, 7));
        assert_eq!(tracker.record(late, 32, column(7)), (true, true));
    }
}

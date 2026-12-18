pub(super) use silver_common::SYNC_FETCH_CEILING as FETCH_CEILING;
use silver_common::{DataKind, RPC_COLUMNS_HOLDABLE_BYTES, column_util::data_column_sidecar_len};

use super::BATCH;

pub type Slot = u64;

const _: () = assert!(FETCH_CEILING == 2 * BATCH, "the window spans two batches");

/// Slots of columns fetched ahead of the tail that fit in the `RpcColumns`
/// ring without lapping the ones still waiting for their blocks. A Fulu
/// sidecar is the larger layout, so it sizes both forks.
pub(super) fn column_ceiling(custody: u128, max_blobs: u64) -> Slot {
    let sidecar = data_column_sidecar_len(max_blobs as usize) as u64;
    let per_slot = sidecar * u64::from(custody.count_ones().max(1));
    (RPC_COLUMNS_HOLDABLE_BYTES / per_slot).clamp(1, FETCH_CEILING)
}

const N: usize = FETCH_CEILING as usize;
const MASK: u64 = N as u64 - 1;

const _: () = assert!(N.is_power_of_two(), "ring index is a mask, not a modulo");

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum BlockState {
    #[default]
    Unknown,
    Empty,
    Parked,
    Applied,
}

#[derive(Clone, Copy, Default)]
pub(super) struct SeenBlocks {
    pub(super) root: [u8; 32],
    pub(super) count: u32,
}

#[derive(Clone, Copy)]
pub(super) struct Needs {
    pub(super) data_availability_floor: Slot,
    pub(super) custody: u128,
    pub(super) gloas_fork_slot: Slot,
    /// Caps normal ranges while columns are owed. Only block probes can pass
    /// it.
    pub(super) column_ceiling: Slot,
}

impl Needs {
    pub(super) fn reachable(self, kind: DataKind, last: Slot) -> bool {
        match kind {
            DataKind::Block => true,
            DataKind::Columns => self.custody != 0 && last > self.data_availability_floor,
            DataKind::Envelope => last >= self.gloas_fork_slot,
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum PayloadState {
    #[default]
    Owed,
    Revealed,
    Withheld,
    Silent,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Coverage {
    pub block: BlockState,
    pub columns_covered: bool,
    /// Columns stored for this slot, validated or waiting on their block.
    pub columns_received: u128,
    pub payload: PayloadState,
}

impl Coverage {
    pub(super) fn owes(self, kind: DataKind, slot: Slot, needs: Needs) -> bool {
        if self.block == BlockState::Empty {
            return false;
        }
        match kind {
            DataKind::Block => self.block == BlockState::Unknown,
            DataKind::Columns => {
                self.columns_missing(needs.custody) != 0 &&
                    !self.columns_covered &&
                    !matches!(self.payload, PayloadState::Withheld | PayloadState::Silent) &&
                    slot > needs.data_availability_floor
            }
            DataKind::Envelope => {
                self.payload == PayloadState::Owed && slot >= needs.gloas_fork_slot
            }
        }
    }

    pub(super) fn columns_missing(self, custody: u128) -> u128 {
        custody & !self.columns_received
    }

    fn complete(self, slot: Slot, needs: Needs) -> bool {
        matches!(self.block, BlockState::Empty | BlockState::Applied) &&
            DataKind::ALL.iter().all(|&kind| !self.owes(kind, slot, needs))
    }
}

#[derive(Clone, Copy, Default)]
struct Entry {
    slot: Slot,
    coverage: Coverage,
    seen_blocks: SeenBlocks,
    selected: bool,
}

impl Entry {
    // Data reports can arrive before their block. A change of root must
    // discard that data, even if we have not seen a block at this slot yet.
    fn use_root(&mut self, root: [u8; 32]) {
        if self.seen_blocks.root != root {
            self.coverage = Coverage::default();
            self.seen_blocks.root = root;
        }
    }
}

#[derive(Clone, Copy)]
struct Gap {
    parent: Slot,
    child: Slot,
    root: [u8; 32],
}

pub struct SyncWindow {
    slots: [Entry; N],
    // A selected link can cross the whole ring while its parent still owes data.
    deferred: Vec<Gap>,
    tail: Slot,
    /// The tail is never lowered past this.
    floor: Slot,
}

impl SyncWindow {
    pub fn new() -> Self {
        Self { slots: [Entry::default(); N], deferred: Vec::new(), tail: 0, floor: 0 }
    }

    pub(super) fn set_tail(&mut self, slot: Slot) {
        self.tail = slot.max(self.floor);
    }

    pub(super) fn set_floor(&mut self, floor: Slot) {
        self.floor = floor;
        self.tail = self.tail.max(floor);
    }

    pub fn tail(&self) -> Slot {
        self.tail
    }

    pub(super) fn advance_tail(&mut self, end: Slot, needs: Needs) -> bool {
        let before = self.tail;
        while self.tail < end {
            if let Some(&gap) = self.deferred.last() &&
                (gap.parent <= self.tail || gap.child <= self.ceiling())
            {
                self.deferred.pop();
                if gap.parent <= self.tail {
                    self.set_tail(self.tail.max((gap.child - 1).min(end)));
                }
                self.apply_gap(gap);
                continue;
            }
            let slot = self.tail + 1;
            if !self.coverage(slot).complete(slot, needs) {
                break;
            }
            self.tail = slot;
        }
        self.tail != before
    }

    pub fn ceiling(&self) -> Slot {
        self.tail.saturating_add(FETCH_CEILING)
    }

    pub fn coverage(&self, slot: Slot) -> Coverage {
        self.entry(slot).coverage
    }

    pub(super) fn seen_blocks(&self, slot: Slot) -> SeenBlocks {
        self.entry(slot).seen_blocks
    }

    pub(super) fn accepts_block(&self, slot: Slot, root: [u8; 32]) -> bool {
        let entry = self.entry(slot);
        entry.coverage.block != BlockState::Empty &&
            (!entry.selected || entry.seen_blocks.root == root)
    }

    pub(super) fn accepts_data(&mut self, slot: Slot, root: [u8; 32]) -> bool {
        let entry = self.entry(slot);
        if entry.selected || entry.seen_blocks.count != 0 {
            return entry.seen_blocks.root == root;
        }
        if entry.coverage.block == BlockState::Empty {
            return false;
        }
        self.update(slot, |e| e.use_root(root));
        true
    }

    fn entry(&self, slot: Slot) -> Entry {
        let entry = self.slots[(slot & MASK) as usize];
        if entry.slot == slot { entry } else { Entry::default() }
    }

    fn update(&mut self, slot: Slot, f: impl FnOnce(&mut Entry)) {
        if slot > self.ceiling() || slot <= self.tail {
            return;
        }
        let entry = &mut self.slots[(slot & MASK) as usize];
        if entry.slot != slot {
            debug_assert!(
                entry.slot <= self.tail,
                "slot {slot} would evict live slot {}",
                entry.slot
            );
            *entry = Entry { slot, ..Entry::default() };
        }
        f(entry);
    }

    pub fn block_received(&mut self, slot: Slot, block_root: [u8; 32], applied: bool) {
        let state = match applied {
            true => BlockState::Applied,
            false => BlockState::Parked,
        };
        // Never downgrade: a sibling at this slot may already have applied, and
        // parking another one says nothing about that.
        self.update(slot, |e| {
            if state == BlockState::Applied ||
                matches!(e.coverage.block, BlockState::Unknown | BlockState::Empty)
            {
                e.use_root(block_root);
                e.coverage.block = state;
            }
            e.seen_blocks.count += 1;
        });
    }

    /// A rejected block takes the blocks parked on it down with it. Nothing
    /// here says which those are, so every parked slot is owed again.
    pub(super) fn forget_parked(&mut self) {
        for entry in &mut self.slots {
            if entry.coverage.block == BlockState::Parked {
                entry.coverage.block = BlockState::Unknown;
            }
        }
    }

    pub fn mark_empty(&mut self, slot: Slot) {
        self.update(slot, |e| {
            if e.coverage.block == BlockState::Unknown {
                e.coverage.block = BlockState::Empty;
            }
        });
    }

    pub(super) fn selected_gap(&mut self, parent: Slot, child: Slot, root: [u8; 32]) {
        if child <= self.tail || child.saturating_sub(parent) <= 1 {
            return;
        }
        let gap = Gap { parent, child, root };
        if child <= self.ceiling() {
            self.apply_gap(gap);
        } else if let Err(i) = self.deferred.binary_search_by(|g| child.cmp(&g.child)) {
            // Newest first so an older link from a deep reorg is consumed first.
            let at = if self.deferred.len() == N {
                if i == 0 {
                    return;
                }
                self.deferred.remove(0);
                i - 1
            } else {
                i
            };
            self.deferred.insert(at, gap);
        }
    }

    fn apply_gap(&mut self, gap: Gap) {
        let last = (gap.child - 1).min(self.ceiling());
        for slot in gap.parent.max(self.tail).saturating_add(1)..=last {
            self.update(slot, |e| e.coverage.block = BlockState::Empty);
        }
        // A probe can import the child before this window can retain its data
        // reports. Ask for it again in that case so the holders reannounce them.
        self.update(gap.child, |e| {
            if e.seen_blocks.root != gap.root {
                e.seen_blocks.count = 0;
                e.use_root(gap.root);
            }
            e.selected = true;
        });
    }

    pub fn columns_covered(&mut self, slot: Slot) {
        self.update(slot, |e| e.coverage.columns_covered = true);
    }

    pub fn columns_received(&mut self, slot: Slot, columns: u128) {
        self.update(slot, |e| e.coverage.columns_received |= columns);
    }

    pub fn envelope_covered(&mut self, slot: Slot) {
        self.update(slot, |e| {
            if matches!(e.coverage.payload, PayloadState::Owed | PayloadState::Silent) {
                e.coverage.payload = PayloadState::Revealed;
            }
        });
    }

    pub(super) fn note_envelope_silence(&mut self, slot: Slot, needs: Needs) {
        self.update(slot, |e| {
            if matches!(e.coverage.block, BlockState::Parked | BlockState::Applied) &&
                e.coverage.owes(DataKind::Envelope, slot, needs)
            {
                e.coverage.payload = PayloadState::Silent;
            }
        });
    }

    pub fn payload_withheld(&mut self, slot: Slot) {
        self.update(slot, |e| e.coverage.payload = PayloadState::Withheld);
    }

    /// Slots above the tail, up to `up_to`, for which we have neither a block
    /// nor proof there was none — the run that says we are behind on *blocks*
    /// rather than on data or on a quiet chain.
    pub fn unknown_blocks_up_to_slot(&self, up_to: Slot) -> u64 {
        let last = up_to.min(self.ceiling());
        (self.tail.saturating_add(1)..=last)
            .take_while(|&s| self.coverage(s).block == BlockState::Unknown)
            .count() as u64
    }

    pub(super) fn drop_above(&mut self, up_to: Slot) {
        self.deferred.retain(|g| g.child <= up_to);
        for entry in &mut self.slots {
            if entry.slot > up_to {
                *entry = Entry::default();
            }
        }
    }

    /// Replace a slot's coverage with a fresh description of it. Emptiness
    /// proven by a peer's silence is kept where the description knows nothing.
    pub(super) fn reseed(&mut self, slot: Slot, coverage: Coverage) {
        self.update(slot, |e| {
            let silence = e.coverage.block == BlockState::Empty;
            e.coverage = coverage;
            if silence && coverage.block == BlockState::Unknown {
                e.coverage.block = BlockState::Empty;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn needs() -> Needs {
        Needs {
            data_availability_floor: 0,
            custody: 0,
            gloas_fork_slot: u64::MAX,
            column_ceiling: FETCH_CEILING,
        }
    }

    /// The ring must let the tail go wherever it is put, or the second range
    /// would be dropped for sitting under the first.
    #[test]
    fn bare_window_reseeds_onto_a_lower_range() {
        let mut window = SyncWindow::new();
        window.set_tail(999);
        window.block_received(1000, [1; 32], true);
        assert!(window.advance_tail(1031, needs()), "its own coverage moves the tail");
        assert_eq!(window.tail(), 1000);

        window.set_tail(967);
        window.drop_above(967);
        window.block_received(968, [2; 32], true);
        assert_eq!(
            window.coverage(968).block,
            BlockState::Applied,
            "the next range down is tracked, not discarded"
        );
    }

    #[test]
    fn far_future_block_does_not_change_the_window() {
        let mut window = SyncWindow::new();
        window.set_tail(9);
        window.block_received(u64::MAX, [1; 32], false);
        assert_eq!(window.coverage(11).block, BlockState::Unknown);
        assert_eq!(window.coverage(window.ceiling()).block, BlockState::Unknown);
    }

    #[test]
    fn reseeding_overwrites_coverage_but_keeps_silence() {
        let mut window = SyncWindow::new();
        window.set_tail(9);
        window.columns_covered(10);
        window.mark_empty(11);

        let unknown = Coverage::default();
        window.reseed(10, unknown);
        window.reseed(11, unknown);
        assert!(!window.coverage(10).columns_covered, "uncovered again");
        assert_eq!(window.coverage(11).block, BlockState::Empty, "silence survives");

        window.reseed(11, Coverage { block: BlockState::Applied, ..unknown });
        assert_eq!(window.coverage(11).block, BlockState::Applied, "a block beats silence");
    }
}

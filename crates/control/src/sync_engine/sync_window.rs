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
    /// While columns are owed, nothing is fetched further above the tail.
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
}

pub struct SyncWindow {
    slots: [Entry; N],
    tail: Slot,
    /// The tail is never lowered past this.
    floor: Slot,
}

impl SyncWindow {
    pub fn new() -> Self {
        Self { slots: [Entry::default(); N], tail: 0, floor: 0 }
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
        let mut tail = self.tail;
        while tail < end {
            let slot = tail.saturating_add(1);
            if !self.coverage(slot).complete(slot, needs) {
                break;
            }
            tail = slot;
        }
        self.set_tail(tail);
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

    pub fn block_received(
        &mut self,
        slot: Slot,
        block_root: [u8; 32],
        parent_slot: Option<Slot>,
        applied: bool,
    ) {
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
                e.coverage.block = state;
                e.seen_blocks.root = block_root;
            }
            e.seen_blocks.count += 1;
        });
        if let Some(parent) = parent_slot {
            let first = parent.max(self.tail).saturating_add(1);
            for empty in first..slot.min(self.ceiling().saturating_add(1)) {
                self.mark_empty(empty);
            }
        }
    }

    /// A rejected block takes the blocks parked on it down with it. Nothing
    /// here says which those are, so every parked slot is owed again.
    pub(super) fn forget_parked(&mut self) {
        let tail = self.tail;
        for entry in &mut self.slots {
            if entry.slot > tail && entry.coverage.block == BlockState::Parked {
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
        window.block_received(1000, [1; 32], None, true);
        assert!(window.advance_tail(1031, needs()), "its own coverage moves the tail");
        assert_eq!(window.tail(), 1000);

        window.set_tail(967);
        window.drop_above(967);
        window.block_received(968, [2; 32], None, true);
        assert_eq!(
            window.coverage(968).block,
            BlockState::Applied,
            "the next range down is tracked, not discarded"
        );
    }

    #[test]
    fn far_future_block_marks_only_window_slots_empty() {
        let mut window = SyncWindow::new();
        window.set_tail(9);
        window.block_received(u64::MAX, [1; 32], Some(10), false);
        assert_eq!(window.coverage(11).block, BlockState::Empty);
        assert_eq!(window.coverage(window.ceiling()).block, BlockState::Empty);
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

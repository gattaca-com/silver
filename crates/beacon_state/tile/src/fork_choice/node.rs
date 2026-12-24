use silver_beacon_state_data::{B256, Checkpoint, PTC_SIZE, Slot, StateId};

use super::{NULL, WeightDelta};
use crate::payload_votes::PTC_MASK_WORDS;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecutionStatus {
    Optimistic,
    Valid,
    Invalid,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PayloadStatus {
    Pending,
    Empty,
    Full,
}

#[cfg_attr(test, derive(Clone))]
pub struct ForkChoiceNode {
    pub(super) ix: usize,
    pub slot: Slot,
    pub block_root: B256,
    /// Retained because a reorg can select this block after its bytes have
    /// left the cache.
    pub state_root: B256,
    pub execution_block_hash: B256,

    pub(super) parent_ix: usize,

    pub execution_status: ExecutionStatus,

    pub(super) descends_from_finalized: bool,

    pub state_id: StateId,

    // Total subtree weight = pending + empty.weight + full.weight.
    pub(super) weight: u64,

    pub(super) full: Branch,
    pub(super) empty: Branch,

    pub(super) checkpoints: NodeCheckpoints,
    pub payload: PayloadAxis,
    pub(super) ptc: PtcVotes,
    pub timely: bool,
    pub(super) ptc_timely: bool,
    pub(super) proposer_index: u64,
}

impl ForkChoiceNode {
    /// Returns the change to pass to the parent. A dead payload's weight
    /// leaves on the first round after invalidation, and later deltas aimed at
    /// it are absorbed: the whole of a pre-Gloas block, but only the FULL side
    /// of a Gloas block, which outlives its payload.
    pub(super) fn apply_weight_delta(&mut self, mut d: WeightDelta) -> i64 {
        if self.execution_status == ExecutionStatus::Invalid {
            if !self.payload.is_gloas {
                self.full.weight = 0;
                self.empty.weight = 0;
                return -(std::mem::take(&mut self.weight) as i64);
            }
            d.full = -(self.full.weight as i64);
        }
        self.full.weight = shift(self.full.weight, d.full);
        self.empty.weight = shift(self.empty.weight, d.empty);
        self.weight = shift(self.weight, d.total());
        d.total()
    }

    #[inline]
    pub(super) fn branch(&self, full: bool) -> &Branch {
        if full { &self.full } else { &self.empty }
    }

    #[inline]
    pub(super) fn branch_mut(&mut self, full: bool) -> &mut Branch {
        if full { &mut self.full } else { &mut self.empty }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Branch {
    pub best_child: usize,
    pub best_desc: usize,
    pub weight: u64,
}

fn shift(weight: u64, delta: i64) -> u64 {
    (weight as i64 + delta).max(0) as u64
}

impl Branch {
    #[inline]
    pub(super) fn new_leaf(node_idx: usize) -> Self {
        Self { best_child: NULL, best_desc: node_idx, weight: 0 }
    }
}

#[derive(Clone, Copy)]
pub(super) struct NodeCheckpoints {
    pub justified: Checkpoint,
    pub unrealized_justified: Checkpoint,
}

/// Pre-Gloas the block itself carries the payload:
/// `parent_status = Full`, `verified = true`, `is_gloas = false`,
/// `bid_block_hash == execution_block_hash`.
#[derive(Clone, Copy)]
pub struct PayloadAxis {
    pub bid_block_hash: B256,
    pub parent_status: PayloadStatus,
    pub verified: bool,
    pub is_gloas: bool,
}

#[derive(Clone, Copy, Default)]
pub(super) struct PtcVotes {
    voted: [u64; PTC_MASK_WORDS],
    present: [u64; PTC_MASK_WORDS],
    da: [u64; PTC_MASK_WORDS],
}

impl PtcVotes {
    #[cfg(test)]
    pub(super) fn record(&mut self, idx: usize, present: bool, da: bool) {
        self.record_word(idx / 64, 1u64 << (idx % 64), present, da);
    }

    #[inline]
    pub(super) fn record_mask(
        &mut self,
        positions: &[u64; PTC_MASK_WORDS],
        present: bool,
        da: bool,
    ) {
        for (w, &positions) in positions.iter().enumerate() {
            self.record_word(w, positions, present, da);
        }
    }

    #[inline]
    fn record_word(&mut self, w: usize, positions: u64, present: bool, da: bool) {
        let assign = |word: &mut u64, value: bool| {
            *word = if value { *word | positions } else { *word & !positions };
        };
        self.voted[w] |= positions;
        assign(&mut self.present[w], present);
        assign(&mut self.da[w], da);
    }

    #[inline]
    pub(super) fn present_count(&self) -> usize {
        popcount(&self.present)
    }

    #[inline]
    pub(super) fn da_count(&self) -> usize {
        popcount(&self.da)
    }

    /// Cast "not timely" votes; an uncast vote counts for neither side.
    #[inline]
    pub(super) fn untimely_count(&self) -> usize {
        popcount_unset(&self.voted, &self.present)
    }

    #[inline]
    pub(super) fn unavailable_count(&self) -> usize {
        popcount_unset(&self.voted, &self.da)
    }

    #[cfg(any(test, feature = "ef_tests"))]
    pub(super) fn timeliness(&self) -> [Option<bool>; PTC_SIZE] {
        self.optional(&self.present)
    }

    /// Data-availability votes (see `timeliness`).
    #[cfg(any(test, feature = "ef_tests"))]
    pub(super) fn availability(&self) -> [Option<bool>; PTC_SIZE] {
        self.optional(&self.da)
    }

    #[cfg(any(test, feature = "ef_tests"))]
    fn optional(&self, value: &[u64; PTC_MASK_WORDS]) -> [Option<bool>; PTC_SIZE] {
        let mut out = [None; PTC_SIZE];
        for (i, slot) in out.iter_mut().enumerate() {
            let (w, b) = (i / 64, i % 64);
            if self.voted[w] & (1u64 << b) != 0 {
                *slot = Some(value[w] & (1u64 << b) != 0);
            }
        }
        out
    }
}

#[inline]
fn popcount(bits: &[u64; PTC_MASK_WORDS]) -> usize {
    bits.iter().map(|w| w.count_ones() as usize).sum()
}

#[inline]
fn popcount_unset(voted: &[u64; PTC_MASK_WORDS], set: &[u64; PTC_MASK_WORDS]) -> usize {
    voted.iter().zip(set).map(|(v, s)| (v & !s).count_ones() as usize).sum()
}

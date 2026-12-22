use flux_profiler::timed;

use super::{
    delta::EpochStateDelta, effective_increments::EffectiveIncrements, ptc_window::PtcWindow,
};
use crate::{
    decompose::{
        Sections, StateLayout,
        common::{read_checkpoint, u64_le},
        position,
    },
    encode::FixedPart,
    gloas::zeroed_ptc_window,
    types::{EpochState, Fork},
};

// size: ~680 B stack (Box headers + EpochState); the 393 KB PTC window and its
// 3 KB of cached roots are the only heap.
#[derive(Clone, Default)]
pub struct EpochStateFinalized {
    pub(crate) state: EpochState,
    /// [New in Gloas]
    pub(crate) ptc_window: PtcWindow,
    pub(crate) increments: EffectiveIncrements,
}

impl EpochStateFinalized {
    #[inline]
    pub fn state(&self) -> &EpochState {
        &self.state
    }

    /// The published base is mutated only via [`promote`](Self::promote).
    pub fn from_state(state: EpochState) -> Self {
        Self { state, ..Default::default() }
    }

    pub(crate) fn with_increments(mut self, effective_balances: impl Iterator<Item = u64>) -> Self {
        self.increments.refill(effective_balances);
        self
    }

    /// Adopt a fork's delta as the base — the data half of finalization.
    pub(super) fn promote(&mut self, delta: &EpochStateDelta) {
        self.state = delta.state;
        self.ptc_window.clone_from(&delta.ptc_window);
        self.increments.clone_from(&delta.increments);
    }

    #[timed]
    pub(crate) fn from_ssz(sections: &Sections<'_>) -> Self {
        let state = EpochState {
            proposer_lookahead: std::array::from_fn(|i| {
                sections.u64_at(position::PROPOSER_LOOKAHEAD + i * 8)
            }),
            justification_bits: sections.at(position::JUSTIFICATION_BITS)[0] & 0x0F,
            previous_justified_checkpoint: read_checkpoint(
                sections.at(position::PREVIOUS_JUSTIFIED_CHECKPOINT),
                0,
            ),
            current_justified_checkpoint: read_checkpoint(
                sections.at(position::CURRENT_JUSTIFIED_CHECKPOINT),
                0,
            ),
            finalized_checkpoint: read_checkpoint(sections.at(position::FINALIZED_CHECKPOINT), 0),
            deposit_balance_to_consume: sections.u64_at(position::DEPOSIT_BALANCE_TO_CONSUME),
            fork: Fork {
                previous_version: sections.at(position::FORK)[..4].try_into().unwrap(),
                current_version: sections.at(position::FORK)[4..8].try_into().unwrap(),
                epoch: sections.u64_at(position::FORK + 8),
            },
        };
        if sections.layout == StateLayout::Fulu {
            return Self::from_state(state);
        }

        let mut ptc_window = zeroed_ptc_window();
        let indices = sections.at(position::PTC_WINDOW).chunks_exact(8);
        for (index, ssz) in ptc_window.as_flattened_mut().iter_mut().zip(indices) {
            *index = u64_le(ssz, 0);
        }
        Self { state, ptc_window: PtcWindow::new(ptc_window), ..Default::default() }
    }
}

impl EpochState {
    pub(crate) fn write_fixed(&self, fixed: &mut FixedPart<'_>) {
        fixed.put(position::FORK, &self.fork.previous_version);
        fixed.put(position::FORK + 4, &self.fork.current_version);
        fixed.put_u64s(position::FORK + 8, [&self.fork.epoch]);
        fixed.put(position::JUSTIFICATION_BITS, &[self.justification_bits & 0x0F]);
        fixed.put_checkpoint(
            position::PREVIOUS_JUSTIFIED_CHECKPOINT,
            &self.previous_justified_checkpoint,
        );
        fixed.put_checkpoint(
            position::CURRENT_JUSTIFIED_CHECKPOINT,
            &self.current_justified_checkpoint,
        );
        fixed.put_checkpoint(position::FINALIZED_CHECKPOINT, &self.finalized_checkpoint);
        fixed.put_u64s(position::DEPOSIT_BALANCE_TO_CONSUME, [&self.deposit_balance_to_consume]);
        fixed.put_u64s(position::PROPOSER_LOOKAHEAD, &self.proposer_lookahead);
    }
}

impl PtcWindow {
    pub(crate) fn write_fixed(&self, fixed: &mut FixedPart<'_>) {
        if fixed.layout != StateLayout::Fulu {
            fixed.put_u64s(position::PTC_WINDOW, self.committees().as_flattened());
        }
    }
}

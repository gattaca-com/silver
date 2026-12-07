use silver_beacon_state_data::{Epoch, SLOTS_PER_EPOCH, ShufflingId};

use super::BeaconStateTile;

/// Warms epoch `epoch + 1`'s shuffling and committee aggregates off the head
/// advanced to `epoch`, one step per turn. On a mainnet state the transition,
/// the shuffle and each epoch's aggregates take ~60, ~40 and ~160 ms, and a
/// stack runs its other tiles between two steps.
#[derive(Clone, Copy)]
pub(super) enum EpochBoundaryPrecompute {
    Idle,
    Transition { epoch: Epoch },
    Shuffle { epoch: Epoch },
    Aggregate { id: ShufflingId, then: Option<ShufflingId> },
}

impl EpochBoundaryPrecompute {
    /// Unfinished work for a later epoch is needed first.
    pub(super) fn request(&mut self, epoch: Epoch) {
        if !matches!(*self, Self::Transition { epoch: e } | Self::Shuffle { epoch: e } if e > epoch)
        {
            *self = Self::Transition { epoch };
        }
    }
}

impl BeaconStateTile {
    /// `false` when idle.
    pub(super) fn boundary_precompute_step(&mut self) -> bool {
        self.boundary_precompute = match self.boundary_precompute {
            EpochBoundaryPrecompute::Idle => return false,
            EpochBoundaryPrecompute::Transition { epoch } => {
                self.epoch_start_state(self.last_applied, epoch * SLOTS_PER_EPOCH);
                EpochBoundaryPrecompute::Shuffle { epoch }
            }
            EpochBoundaryPrecompute::Shuffle { epoch } => {
                let start = self.epoch_start_state(self.last_applied, epoch * SLOTS_PER_EPOCH);
                let view = self.state.read_view(start);
                self.shuffling_cache.precompute_shufflings(&view, epoch + 1).map_or(
                    EpochBoundaryPrecompute::Idle,
                    |[next, current]| EpochBoundaryPrecompute::Aggregate {
                        id: current,
                        then: Some(next),
                    },
                )
            }
            EpochBoundaryPrecompute::Aggregate { id, then } => {
                let view = self.state.read_view(self.last_applied);
                self.shuffling_cache.precompute_committee_aggs(&view, id);
                then.map_or(EpochBoundaryPrecompute::Idle, |id| {
                    EpochBoundaryPrecompute::Aggregate { id, then: None }
                })
            }
        };
        true
    }

    pub(super) fn run_boundary_precompute(&mut self) {
        while self.boundary_precompute_step() {}
    }
}

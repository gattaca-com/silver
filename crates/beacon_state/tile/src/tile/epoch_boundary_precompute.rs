use silver_beacon_state_data::{Epoch, SLOTS_PER_EPOCH, ShufflingId};

use super::{BeaconStateTile, shuffling_cache::ShufflingRequest};

/// Warms epoch `epoch + 1`'s shuffling and committee aggregates off the head
/// advanced to `epoch`, one step per turn. On a mainnet state a transition
/// piece takes up to ~14 ms, and a shuffle or aggregate step ~5 ms. A stack
/// runs its other tiles between two steps.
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
                if self.epoch_start_piece(epoch) {
                    EpochBoundaryPrecompute::Transition { epoch }
                } else {
                    EpochBoundaryPrecompute::Shuffle { epoch }
                }
            }
            EpochBoundaryPrecompute::Shuffle { epoch } => {
                let start = self.epoch_start_state(self.last_applied, epoch * SLOTS_PER_EPOCH);
                let view = self.state.read_view(start);
                match ShufflingRequest::pair(&view, epoch + 1) {
                    None => EpochBoundaryPrecompute::Idle,
                    Some(requests) => {
                        let ids = requests.map(|request| request.id());
                        // `all` stops at the first shuffle not yet cached.
                        let cache = &mut self.shuffling_cache;
                        if requests.into_iter().all(|r| cache.precompute_shuffling(r, &ids)) {
                            let [next, current] = ids;
                            EpochBoundaryPrecompute::Aggregate { id: current, then: Some(next) }
                        } else {
                            EpochBoundaryPrecompute::Shuffle { epoch }
                        }
                    }
                }
            }
            EpochBoundaryPrecompute::Aggregate { id, then } => {
                let view = self.state.read_view(self.last_applied);
                match (self.shuffling_cache.precompute_committee_aggs(&view, id), then) {
                    (false, _) => EpochBoundaryPrecompute::Aggregate { id, then },
                    (true, Some(id)) => EpochBoundaryPrecompute::Aggregate { id, then: None },
                    (true, None) => EpochBoundaryPrecompute::Idle,
                }
            }
        };
        true
    }

    pub(super) fn epoch_start_piece(&mut self, epoch: Epoch) -> bool {
        self.state.epoch_start_piece(
            &self.spec,
            &mut self.stf_scratch,
            self.last_applied,
            epoch,
            self.sync_target.is_syncing(),
        )
    }

    pub(super) fn run_boundary_precompute(&mut self) {
        while self.boundary_precompute_step() {}
    }
}

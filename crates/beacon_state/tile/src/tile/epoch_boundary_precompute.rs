use silver_beacon_state_data::{
    B256, BeaconStateOwner, Epoch, SLOTS_PER_EPOCH, ShufflingId, SpecConfig, StateId, SteppedState,
};

use super::{
    BeaconStateTile, precomputed_epochs::PrecomputedEpochs, shuffling_cache::ShufflingRequest,
};
use crate::{
    fork_choice::ForkChoice,
    stf::{EpochTransition, StfScratch},
};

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

    /// One piece of the head's advance to `epoch`. `false` once its epoch
    /// start state is in `precomputed_epochs`, or was never needed.
    pub(super) fn epoch_start_piece(&mut self, epoch: Epoch) -> bool {
        let from = self.last_applied;
        let from_state = self.slot_state_at(from);
        let from_epoch = from_state.slot / SLOTS_PER_EPOCH;
        let root = from_state.latest_block_root;
        if epoch <= from_epoch || self.precomputed_epochs.find(root, epoch).is_some() {
            return false;
        }
        // A sync batch imports in one turn.
        if self.sync_target.is_syncing() {
            self.epoch_start_state(from, epoch * SLOTS_PER_EPOCH);
            return false;
        }

        let job = match &mut self.epoch_transition_job {
            Some(job) if job.is_for(root, epoch) => job,
            stale => stale.insert(EpochTransitionJob::new(root, epoch, from)),
        };
        if job.run_piece(&mut self.state, &self.spec, &mut self.stf_scratch) {
            return true;
        }
        job.store_in(&mut self.precomputed_epochs);
        self.epoch_transition_job = None;
        false
    }

    pub(super) fn run_boundary_precompute(&mut self) {
        while self.boundary_precompute_step() {}
    }
}

/// ~2.2 M mainnet validators make five ranges of ~5 ms each.
const VALIDATORS_PER_PIECE: usize = 1 << 19;

/// An advance to `epoch` under way, one piece per turn. `state` is the latest
/// piece's commit: an ordinary fork that is no spec state until the last
/// piece, so it stays here, unpublished and off `precomputed_epochs`.
pub(super) struct EpochTransitionJob {
    root: B256,
    epoch: Epoch,
    state: SteppedState,
    transition: EpochTransition,
}

impl EpochTransitionJob {
    /// Advances `from`, a state before `epoch` whose latest block is `root`.
    pub(super) fn new(root: B256, epoch: Epoch, from: StateId) -> Self {
        let transition = EpochTransition::new(VALIDATORS_PER_PIECE);
        Self { root, epoch, state: SteppedState::new(from), transition }
    }

    pub(super) fn root(&self) -> B256 {
        self.root
    }

    pub(super) fn state(&self) -> StateId {
        self.state.current
    }

    pub(super) fn is_for(&self, root: B256, epoch: Epoch) -> bool {
        self.root == root && self.epoch == epoch
    }

    /// As for a precomputed epoch.
    pub(super) fn is_outdated(&self, fork_choice: &ForkChoice) -> bool {
        self.epoch <= fork_choice.finalized_checkpoint().epoch ||
            fork_choice.find_node_idx(&self.root).is_none()
    }

    pub(super) fn state_ids_mut(&mut self) -> [&mut StateId; 2] {
        [&mut self.state.from, &mut self.state.current]
    }

    /// `false` once `state` is the epoch start state.
    pub(super) fn run_piece(
        &mut self,
        state: &mut BeaconStateOwner,
        spec: &SpecConfig,
        scratch: &mut StfScratch,
    ) -> bool {
        let mut fork = state.apply_block_view(self.state.current);
        let in_transition = self.transition.run_piece(spec, &mut fork, scratch);
        let advanced = fork.commit();
        state.advance_stepped(&mut self.state, advanced);
        if in_transition {
            return true;
        }
        self.transition = EpochTransition::new(VALIDATORS_PER_PIECE);
        state.read_view(self.state.current).slot.current_epoch() < self.epoch
    }

    pub(super) fn discard(&self, state: &mut BeaconStateOwner) {
        state.discard_stepped(self.state);
    }

    pub(super) fn store_in(&self, precomputed: &mut PrecomputedEpochs) {
        precomputed.insert(self.root, self.epoch, self.state.current);
    }

    /// The remaining pieces in one turn, for a consumer that cannot wait.
    pub(super) fn finish(
        mut self,
        state: &mut BeaconStateOwner,
        spec: &SpecConfig,
        scratch: &mut StfScratch,
    ) -> StateId {
        while self.run_piece(state, spec, scratch) {}
        self.state.current
    }
}

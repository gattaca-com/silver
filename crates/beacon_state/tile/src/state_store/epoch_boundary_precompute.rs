use silver_beacon_state_data::{B256, BeaconStateOwner, Epoch, ShufflingId, SpecConfig, StateId};

use crate::stf::{EpochTransition, StfScratch};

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

/// ~2.2 M mainnet validators make five ranges of ~5 ms each.
const VALIDATORS_PER_PIECE: usize = 1 << 19;

/// An epoch transition under way, one piece per turn. `state` is the latest
/// piece's commit: an ordinary fork that is no spec state until the last
/// piece, so it stays here, unpublished and off `precomputed_epochs`.
pub(super) struct EpochTransitionJob {
    root: B256,
    epoch: Epoch,
    state: StateId,
    transition: EpochTransition,
}

impl EpochTransitionJob {
    /// Advances `from`, a state of epoch `epoch - 1` whose latest block is
    /// `root`.
    pub(super) fn new(root: B256, epoch: Epoch, from: StateId) -> Self {
        Self { root, epoch, state: from, transition: EpochTransition::new(VALIDATORS_PER_PIECE) }
    }

    pub(super) fn is_for(&self, root: B256, epoch: Epoch) -> bool {
        self.root == root && self.epoch == epoch
    }

    /// As for a precomputed epoch.
    pub(super) fn is_outdated(
        &self,
        finalized_epoch: Epoch,
        known: impl Fn(&B256) -> bool,
    ) -> bool {
        self.epoch <= finalized_epoch || !known(&self.root)
    }

    pub(super) fn state_id(&self) -> StateId {
        self.state
    }

    pub(super) fn state_id_mut(&mut self) -> &mut StateId {
        &mut self.state
    }

    /// `false` once `state` is the epoch start state.
    pub(super) fn run_piece(
        &mut self,
        state: &mut BeaconStateOwner,
        spec: &SpecConfig,
        scratch: &mut StfScratch,
    ) -> bool {
        let mut fork = state.apply_block_view(self.state);
        let more = self.transition.run_piece(spec, &mut fork, scratch);
        self.state = fork.commit();
        more
    }

    /// The remaining pieces in one turn, for a consumer that cannot wait.
    pub(super) fn finish(
        mut self,
        state: &mut BeaconStateOwner,
        spec: &SpecConfig,
        scratch: &mut StfScratch,
    ) -> StateId {
        while self.run_piece(state, spec, scratch) {}
        self.state
    }
}

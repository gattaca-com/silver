use silver_beacon_state_data::{BeaconStateOwner, StateId, StateView};

use super::{
    epoch_boundary_precompute::EpochTransitionJob, fork_data_roots::ForkDataRoots,
    precomputed_epochs::PrecomputedEpochs, shuffling_cache::ShufflingCache,
};
use crate::stf::StfScratch;

/// The block states in memory, and what it takes to compute another one.
pub(super) struct StateStore {
    /// Finalized base and per-fork rings. Other tiles read it through
    /// `owner.reader()`.
    pub(super) owner: BeaconStateOwner,
    pub(super) shuffling_cache: Box<ShufflingCache>,
    pub(super) precomputed_epochs: PrecomputedEpochs,
    pub(super) epoch_transition_job: Option<EpochTransitionJob>,
    pub(super) stf_scratch: StfScratch,
    pub(super) fork_data_roots: ForkDataRoots,
}

impl StateStore {
    pub(super) fn new(owner: BeaconStateOwner) -> Self {
        let validator_capacity = owner.state().validators.finalized().capacity();
        Self {
            owner,
            shuffling_cache: ShufflingCache::with_capacity(validator_capacity),
            precomputed_epochs: PrecomputedEpochs::default(),
            epoch_transition_job: None,
            stf_scratch: StfScratch::new(validator_capacity),
            fork_data_roots: ForkDataRoots::default(),
        }
    }

    pub(super) fn read_view(&self, id: StateId) -> StateView<'_> {
        self.owner.read_view(id)
    }
}

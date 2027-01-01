use std::iter;
#[cfg(any(test, feature = "ef_tests"))]
use std::ops::DerefMut;

use flux_profiler::timed;
use silver_beacon_state_data::{
    B256, BeaconState, BeaconStateOwner, BeaconStateReader, Epoch, ForkWriter, SLOTS_PER_EPOCH,
    Slot, SlotState, SpecConfig, StateId, StateView,
};

use super::precomputed_epochs::PrecomputedEpochs;
use crate::stf::{self, EpochTransition, StfScratch};

/// Every beacon state in memory, and the advance of one across empty slots.
pub(super) struct StateStore {
    /// Finalized base and per-fork, per-tier rings.
    owner: BeaconStateOwner,
    precomputed_epochs: PrecomputedEpochs,
    epoch_transition_job: Option<EpochTransitionJob>,
}

impl StateStore {
    pub(super) fn new(owner: BeaconStateOwner) -> Self {
        Self { owner, precomputed_epochs: PrecomputedEpochs::default(), epoch_transition_job: None }
    }

    pub(super) fn reader(&self) -> BeaconStateReader {
        self.owner.reader()
    }

    pub(super) fn state(&self) -> &BeaconState {
        self.owner.state()
    }

    pub(super) fn read_view(&self, id: StateId) -> StateView<'_> {
        self.owner.read_view(id)
    }

    pub(super) fn apply_block_view(&mut self, parent: StateId) -> ForkWriter<'_> {
        self.owner.apply_block_view(parent)
    }

    pub(super) fn publish_state_id(&mut self, id: StateId) {
        self.owner.publish_state_id(id);
    }

    /// Effective `SlotState` for a state bundle, resolved through its
    /// slot-group view (the slot tier lives in `slot_states`, keyed by
    /// `slot_idx`).
    pub(super) fn slot_state_at(&self, state_id: StateId) -> &SlotState {
        self.owner.state().slot_states.view(state_id.slot_idx).state()
    }

    pub(super) fn state_at(
        &mut self,
        spec: &SpecConfig,
        scratch: &mut StfScratch,
        from: StateId,
        slot: Slot,
    ) -> StateId {
        let from = self.epoch_start_state(spec, scratch, from, slot);
        if self.slot_state_at(from).slot == slot {
            return from;
        }
        self.process_slots_advance(spec, scratch, from, slot)
    }

    /// `from` advanced to the first slot of `slot`'s epoch when `slot` is in a
    /// later one, else `from`.
    #[timed]
    pub(super) fn epoch_start_state(
        &mut self,
        spec: &SpecConfig,
        scratch: &mut StfScratch,
        from: StateId,
        slot: Slot,
    ) -> StateId {
        let epoch = slot / SLOTS_PER_EPOCH;
        let from_state = self.slot_state_at(from);
        if epoch <= from_state.slot / SLOTS_PER_EPOCH {
            return from;
        }
        let root = from_state.latest_block_root;
        if let Some(start) = self.precomputed_epochs.find(root, epoch) {
            return start;
        }

        let start = match self.epoch_transition_job.take_if(|job| job.is_for(root, epoch)) {
            Some(job) => job.finish(&mut self.owner, spec, scratch),
            None => self.process_slots_advance(spec, scratch, from, epoch * SLOTS_PER_EPOCH),
        };
        self.precomputed_epochs.insert(root, epoch, start);
        start
    }

    /// Always a child fork: `process_epoch` shifts `proposer_lookahead` in the
    /// shared epoch entry, and sibling blocks still build on `from`.
    pub(super) fn process_slots_advance(
        &mut self,
        spec: &SpecConfig,
        scratch: &mut StfScratch,
        from: StateId,
        to: Slot,
    ) -> StateId {
        let mut fork = self.owner.apply_block_view(from);
        stf::process_slots(spec, &mut fork, to, scratch);
        fork.commit()
    }

    /// One piece of `from`'s advance to `epoch`. `false` once its epoch
    /// start state is in `precomputed_epochs`, or was never needed.
    pub(super) fn epoch_start_piece(
        &mut self,
        spec: &SpecConfig,
        scratch: &mut StfScratch,
        from: StateId,
        epoch: Epoch,
        syncing: bool,
    ) -> bool {
        let from_state = self.slot_state_at(from);
        let from_epoch = from_state.slot / SLOTS_PER_EPOCH;
        let root = from_state.latest_block_root;
        if epoch <= from_epoch || self.precomputed_epochs.find(root, epoch).is_some() {
            return false;
        }
        // A sync batch imports in one turn, and a job crosses one boundary.
        if syncing || from_epoch + 1 != epoch {
            self.epoch_start_state(spec, scratch, from, epoch * SLOTS_PER_EPOCH);
            return false;
        }

        let job = match &mut self.epoch_transition_job {
            Some(job) if job.is_for(root, epoch) => job,
            stale => stale.insert(EpochTransitionJob::new(root, epoch, from)),
        };
        if job.run_piece(&mut self.owner, spec, scratch) {
            return true;
        }
        let start = job.state;
        self.epoch_transition_job = None;
        self.precomputed_epochs.insert(root, epoch, start);
        false
    }

    pub(super) fn drop_outdated(&mut self, finalized_epoch: Epoch, known: impl Fn(&B256) -> bool) {
        self.precomputed_epochs.drop_outdated(finalized_epoch, &known);
        self.epoch_transition_job.take_if(|job| job.is_outdated(finalized_epoch, &known));
    }

    /// Makes `winner` the finalized base and publishes `head`. Re-bases `head`,
    /// `held` and the store's own ids; every other state is freed.
    pub(super) fn finalize<'a>(
        &mut self,
        winner: StateId,
        head: &mut StateId,
        held: impl Iterator<Item = &'a mut StateId>,
    ) {
        // The head's rebased bundle must publish in the same seqlock
        // window as the tier rewrites.
        let mut guard = self.owner.write();
        guard.finalize(
            winner,
            held.map(|id| &mut *id)
                .chain(iter::once(&mut *head))
                .chain(self.precomputed_epochs.state_ids_mut())
                .chain(self.epoch_transition_job.as_mut().map(EpochTransitionJob::state_id_mut)),
        );
        guard.set_state_id(*head);
    }
}

/// ~2.2 M mainnet validators make five ranges of ~5 ms each.
const VALIDATORS_PER_PIECE: usize = 1 << 19;

/// An epoch transition under way, one piece per turn. `state` is the latest
/// piece's commit: an ordinary fork that is no spec state until the last
/// piece, so it stays here, unpublished and off `precomputed_epochs`.
struct EpochTransitionJob {
    root: B256,
    epoch: Epoch,
    state: StateId,
    transition: EpochTransition,
}

impl EpochTransitionJob {
    /// Advances `from`, a state of epoch `epoch - 1` whose latest block is
    /// `root`.
    fn new(root: B256, epoch: Epoch, from: StateId) -> Self {
        Self { root, epoch, state: from, transition: EpochTransition::new(VALIDATORS_PER_PIECE) }
    }

    fn is_for(&self, root: B256, epoch: Epoch) -> bool {
        self.root == root && self.epoch == epoch
    }

    /// As for a precomputed epoch.
    fn is_outdated(&self, finalized_epoch: Epoch, known: impl Fn(&B256) -> bool) -> bool {
        self.epoch <= finalized_epoch || !known(&self.root)
    }

    fn state_id_mut(&mut self) -> &mut StateId {
        &mut self.state
    }

    /// `false` once `state` is the epoch start state.
    fn run_piece(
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
    fn finish(
        mut self,
        state: &mut BeaconStateOwner,
        spec: &SpecConfig,
        scratch: &mut StfScratch,
    ) -> StateId {
        while self.run_piece(state, spec, scratch) {}
        self.state
    }
}

#[cfg(any(test, feature = "ef_tests"))]
impl StateStore {
    pub(super) fn write(&mut self) -> impl DerefMut<Target = BeaconState> + '_ {
        self.owner.write()
    }
}

#[cfg(test)]
impl StateStore {
    pub(super) fn precomputed_epoch_count(&mut self) -> usize {
        self.precomputed_epochs.state_ids_mut().count()
    }

    pub(super) fn is_mid_transition(&self) -> bool {
        self.epoch_transition_job.is_some()
    }
}

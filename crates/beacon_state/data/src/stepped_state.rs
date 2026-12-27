use crate::{BeaconState, StateId};

/// An unpublished state that advances in steps. Each step commits a child, and
/// that child takes over the state's own entries, so the steps keep one state
/// between them, not one each until finality.
#[derive(Clone, Copy)]
pub struct SteppedState {
    /// Shares its epoch and longtail entries until a step rolls them.
    pub from: StateId,
    pub current: StateId,
}

impl SteppedState {
    pub fn new(from: StateId) -> Self {
        Self { from, current: from }
    }

    fn owns_entries(&self) -> bool {
        self.current != self.from
    }

    /// `child` is the newest commit, off `current`.
    pub(crate) fn advance(&mut self, state: &mut BeaconState, child: StateId) {
        let Self { from, current } = *self;
        if !self.owns_entries() {
            self.current = child;
            return;
        }

        state.balances.replace(current.balances_idx, child.balances_idx);
        state
            .previous_participation
            .replace(current.previous_participation_idx, child.previous_participation_idx);
        state
            .current_participation
            .replace(current.current_participation_idx, child.current_participation_idx);
        state.inactivity.replace(current.inactivity_idx, child.inactivity_idx);
        state.slashings.replace(current.slashings_idx, child.slashings_idx);
        state.block_roots.replace(current.block_roots_idx, child.block_roots_idx);
        state.state_roots.replace(current.state_roots_idx, child.state_roots_idx);
        state.randao_mixes.replace(current.randao_mixes_idx, child.randao_mixes_idx);
        state.validators.replace(current.validators_idx, child.validators_idx);
        state.builders.replace(current.builders_idx, child.builders_idx);
        state.eth1.replace(current.eth1_idx, child.eth1_idx);
        state.pending.replace(current.pending_idx, child.pending_idx);
        state.slot_states.replace(current.slot_idx, child.slot_idx);
        state
            .pq_registrations
            .validators
            .replace(current.validator_pq_registrations_idx, child.validator_pq_registrations_idx);
        state
            .pq_registrations
            .builders
            .replace(current.builder_pq_registrations_idx, child.builder_pq_registrations_idx);

        if child.epoch_idx != current.epoch_idx {
            match (current.epoch_idx, child.epoch_idx) {
                (Some(old), Some(new)) if from.epoch_idx != Some(old) => {
                    state.epoch.replace(old, new)
                }
                _ => self.current.epoch_idx = child.epoch_idx,
            }
        }
        if child.longtail_idx != current.longtail_idx {
            match (current.longtail_idx, child.longtail_idx) {
                (Some(old), Some(new)) if from.longtail_idx != Some(old) => {
                    state.longtail.replace(old, new)
                }
                _ => self.current.longtail_idx = child.longtail_idx,
            }
        }
    }

    pub(crate) fn discard(self, state: &mut BeaconState) {
        if !self.owns_entries() {
            return;
        }
        let Self { from, current } = self;

        state.balances.discard(current.balances_idx);
        state.previous_participation.discard(current.previous_participation_idx);
        state.current_participation.discard(current.current_participation_idx);
        state.inactivity.discard(current.inactivity_idx);
        state.slashings.discard(current.slashings_idx);
        state.block_roots.discard(current.block_roots_idx);
        state.state_roots.discard(current.state_roots_idx);
        state.randao_mixes.discard(current.randao_mixes_idx);
        state.validators.discard(current.validators_idx);
        state.builders.discard(current.builders_idx);
        state.eth1.discard(current.eth1_idx);
        state.pending.discard(current.pending_idx);
        state.slot_states.discard(current.slot_idx);
        state.pq_registrations.validators.discard(current.validator_pq_registrations_idx);
        state.pq_registrations.builders.discard(current.builder_pq_registrations_idx);

        if let Some(epoch) = current.epoch_idx.filter(|_| current.epoch_idx != from.epoch_idx) {
            state.epoch.discard(epoch);
        }
        if let Some(longtail) =
            current.longtail_idx.filter(|_| current.longtail_idx != from.longtail_idx)
        {
            state.longtail.discard(longtail);
        }
    }
}

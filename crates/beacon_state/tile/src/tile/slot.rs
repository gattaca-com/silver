use flux::spine::SpineProducers;
use silver_beacon_state_data::{SLOTS_PER_EPOCH, Slot, StateId};
use silver_common::BeaconStateEvent;

use super::{BeaconStateTile, Producers};

impl BeaconStateTile {
    /// Returns `true` iff at least one slot was processed (so head_slot
    /// definitely advanced, and finalized may have advanced via an epoch
    /// transition along the way).
    pub(super) fn on_slot_start(
        &mut self,
        target_slot: Slot,
        emit: impl FnMut(BeaconStateEvent),
    ) -> bool {
        let Some(unsent) = self.states.roll_to(&self.spec, target_slot) else {
            return false;
        };
        self.publish_head_state(unsent, emit);
        // Empty-slot epoch transitions can advance justified/finalized in the
        // head post-state; reflect that in fork choice before finalizing.
        self.lift_checkpoints();
        self.maybe_finalize();
        true
    }

    pub(super) fn epoch_start_state(&mut self, from: StateId, slot: Slot) -> StateId {
        self.states.epoch_start(&self.spec, from, slot)
    }

    /// `false` when idle.
    pub(super) fn boundary_precompute_step(&mut self) -> bool {
        // A sync batch imports in one turn.
        let at_once = self.sync_target.is_syncing();
        self.states.boundary_precompute_step(&self.spec, at_once)
    }

    pub(super) fn run_boundary_precompute(&mut self) {
        while self.boundary_precompute_step() {}
    }

    /// 3/4 into `slot`. Covers a boundary the block path did not reach
    /// because the epoch's last slot is empty.
    pub(super) fn on_state_advance(&mut self, slot: Slot) {
        self.precompute_epoch_start(slot + 1);
    }

    /// When `slot` opens a later epoch than the head state's: its epoch start
    /// state, and on it the next epoch's shuffling. Publishing that state at
    /// the boundary posts both shufflings first, so without this the epoch
    /// transition and a full shuffle run between the tick and the publish,
    /// and next-epoch duties asked for at the boundary meet the old state.
    pub(super) fn precompute_epoch_start(&mut self, slot: Slot) {
        let epoch = slot / SLOTS_PER_EPOCH;
        if epoch > self.states.slot_state(self.states.last_applied()).slot / SLOTS_PER_EPOCH {
            self.precompute_next_epoch_shuffling(epoch);
        }
    }

    pub(super) fn on_fc_lookahead(&mut self, _slot: Slot) {
        // Pre-emptive get_head for next slot.
        // TODO: self.get_head() and cache result
    }

    /// Per-slot fork-choice tick (spec `on_tick_per_slot`): advance the head
    /// state across empty slots, then run the fork-choice tick. Returns whether
    /// a state advance occurred.
    pub(super) fn slot_tick(&mut self, slot: Slot, producers: &mut Producers) -> bool {
        let advanced = self.on_slot_start(slot, |event| producers.produce(event));
        // Finality rises on imports and slot starts alike, with no event of its own.
        self.release_envelopes_awaiting_columns(self.data_availability_floor(), producers);
        if advanced {
            // Head-derived epoch, never the wall clock (wall-clock epochs
            // diverge from the head during sync and poison the cache).
            // Covers epochs with no blocks, where no post-apply hook fired.
            let state_epoch =
                self.states.slot_state(self.states.last_applied()).slot / SLOTS_PER_EPOCH;
            self.precompute_next_epoch_shuffling(state_epoch);
        }
        self.fork_choice_tick(|event| producers.produce(event));
        self.vote_pools.on_slot(slot);
        self.builder_bids.on_slot(slot);
        let head = self.states.read_view(self.states.last_applied());
        if let Some(custody_raised) = self.proposer_settings.on_slot(slot, &head) {
            producers.produce(custody_raised);
        }
        self.pending_envelopes.expire_seen(slot);
        advanced
    }
}

use std::mem;

use flux_profiler::timed;
use silver_beacon_state_data::{B256, Checkpoint, SLOTS_PER_EPOCH, StateId};
use silver_common::{BeaconStateEvent, PayloadValidationStatus};

use super::BeaconStateTile;

impl BeaconStateTile {
    #[timed]
    pub(super) fn refresh_justified_balances(&mut self) {
        if !self.fork_choice.justified_balances_stale() {
            return;
        }

        let sid = self.justified_state();
        let validators = self.states.read_view(sid).validators;
        self.fork_choice.install_justified_balances(validators);
    }

    /// Justified is lifted only to resident roots; fall back to the head if
    /// somehow absent (boot before the anchor node is wired).
    fn justified_state(&mut self) -> StateId {
        self.checkpoint_state(self.fork_choice.justified_checkpoint())
            .unwrap_or(self.states.last_applied())
    }

    /// `false` when none is pending.
    pub(super) fn justified_balances_step(&mut self) -> bool {
        if !mem::take(&mut self.justified_balances_pending) {
            return false;
        }
        self.precompute_justified_balances();
        true
    }

    /// The checkpoint the head's epoch would justify is fixed by the head's
    /// first block; build its balance snapshot now, off the block frame.
    #[timed]
    pub(super) fn precompute_justified_balances(&mut self) {
        let epoch = self.last_applied_block_slot() / SLOTS_PER_EPOCH;
        let Some(cp) = self.fork_choice.next_justified(&self.head_block_root(), epoch) else {
            return;
        };
        let Some(sid) = self.checkpoint_state(cp) else {
            return;
        };
        let validators = self.states.read_view(sid).validators;
        self.fork_choice.precompute_justified_balances(cp, validators);
    }

    /// The spec's checkpoint state. With the boundary slot skipped, the root's
    /// post-state predates the epoch transition that sets effective balances.
    fn checkpoint_state(&mut self, cp: Checkpoint) -> Option<StateId> {
        let block_state = self.fork_choice.block(&cp.root)?.state_id;
        Some(self.epoch_start_state(block_state, cp.epoch * SLOTS_PER_EPOCH))
    }

    #[timed]
    pub(super) fn recompute_head(&mut self, emit: impl FnMut(BeaconStateEvent)) {
        self.fork_choice.on_tick(self.ticker.current_slot());
        // Lift first: an epoch-boundary block's post-state may advance the
        // justified checkpoint, and `lift_checkpoints` reads the head post-state
        // (`last_applied`). Lifting before the refresh lets
        // `refresh_justified_balances` rebuild the snapshot for the *new*
        // checkpoint and fold weight against the new balances in this same pass.
        self.lift_checkpoints();
        self.refresh_justified_balances();
        self.weigh_boost_parent_equivocators();
        self.fork_choice.recompute_head();
        if let Some(unsent) = self.states.follow(&self.spec, self.canonical_state_id()) {
            self.publish_head_state(unsent, emit);
        }
    }

    /// Runs on every recompute: a slashing can add equivocators mid-slot.
    fn weigh_boost_parent_equivocators(&mut self) {
        let Some(parent) = self.fork_choice.equivocated_boost_parent() else { return };
        let (slot, state_id) = (parent.slot, parent.state_id);
        let justified = self.justified_state();
        let (shuffling, validators) =
            self.states.shuffling_and_validators(state_id, slot / SLOTS_PER_EPOCH, justified);
        let committees = (0..shuffling.committees_per_slot)
            .flat_map(|index| shuffling.committee(slot, index).iter().copied());
        self.fork_choice.weigh_boost_parent_equivocators(committees, validators);
    }

    /// Monotonically lift fork-choice justified/finalized from the head post-
    /// state, but only to roots present in our node list — during sync the
    /// post-state often names checkpoints from blocks we never imported.
    pub(super) fn lift_checkpoints(&mut self) {
        let (j, f) = self.head_checkpoints();
        self.fork_choice.update_checkpoints(j, f);
    }

    /// Slot-start hook: fold the previous slot's deferred votes, then advance
    /// the store time and refold the head.
    #[timed]
    pub(super) fn fork_choice_tick(&mut self, emit: impl FnMut(BeaconStateEvent)) {
        let n = self.head_validator_count();
        self.fork_choice.drain_pending_votes(n, self.ticker.current_slot());
        self.recompute_head(emit);
    }

    /// Index bundle of fork-choice's canonical tip. For gossip-object
    /// validation per spec ("the head state").
    pub(super) fn canonical_state_id(&self) -> StateId {
        self.fork_choice.head().state_id
    }

    /// EL payload verdict, from either newPayload or an FCU response.
    pub(super) fn on_payload_verdict(
        &mut self,
        block_root: &B256,
        latest_valid_hash: Option<B256>,
        status: PayloadValidationStatus,
        emit: impl FnMut(BeaconStateEvent),
    ) {
        match status {
            PayloadValidationStatus::Valid => {
                self.fork_choice.on_payload_valid(block_root);
            }
            PayloadValidationStatus::Invalid => {
                self.fork_choice.on_payload_invalid(block_root, latest_valid_hash);
                self.recompute_head(emit);
            }
            // Optimistic: EL still syncing; verdict arrives on a later FCU.
            PayloadValidationStatus::Syncing | PayloadValidationStatus::Accepted => {}
            PayloadValidationStatus::Unanswered | PayloadValidationStatus::Refused => {
                unreachable!("fork choice only takes an EL answer that judged the payload")
            }
        }
    }
}

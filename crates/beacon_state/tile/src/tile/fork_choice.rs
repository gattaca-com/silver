use std::mem;

use flux::spine::SpineProducers;
use flux_profiler::timed;
use silver_beacon_state_data::{
    B256, BodyFork, BodyOffsets, Checkpoint, PtcCommittee, SLOTS_PER_EPOCH, Slot, StateId,
    StateView, bls::CheckedSignature,
};
use silver_common::{
    BeaconStateEvent, PayloadValidationStatus, hex32,
    ssz_view::{
        PAYLOAD_ATTESTATION_SIZE, PayloadAttestationDataView as PayloadAttestationData,
        PayloadAttestationMessageView as PayloadAttestationMessage,
        PayloadAttestationView as PayloadAttestation, SignedBeaconBlockView,
    },
};

use super::{BeaconStateTile, Feedback, Producers};
use crate::{
    fork_choice::SelectedHead, payload_attestation_pool::PtcVote, payload_votes::PayloadVotes,
    shuffling_cache::ShufflingRequest, stf, unverified::Unverified,
};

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
        self.checkpoint_state(self.fork_choice.justified_checkpoint()).unwrap_or(self.last_applied)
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
        self.follow_head(emit);
        self.shuffling_cache.protect_head(&self.states.read_view(self.last_applied));
    }

    /// Runs on every recompute: a slashing can add equivocators mid-slot.
    fn weigh_boost_parent_equivocators(&mut self) {
        let Some(parent) = self.fork_choice.equivocated_boost_parent() else { return };
        let (slot, state_id) = (parent.slot, parent.state_id);
        let justified = self.justified_state();
        let view = self.states.read_view(state_id);
        let request = ShufflingRequest::new(&view, slot / SLOTS_PER_EPOCH)
            .expect("shuffling decision is in the block's state history");
        let shuffling = self.shuffling_cache.get(request);
        let committees = (0..shuffling.committees_per_slot)
            .flat_map(|index| shuffling.committee(slot, index).iter().copied());
        let validators = self.states.read_view(justified).validators;
        self.fork_choice.weigh_boost_parent_equivocators(committees, validators);
    }

    /// A block that lost fork choice, or a reorg by weight alone, leaves
    /// `last_applied` off the head; move it to the head's state, advanced as
    /// far as `last_applied` was.
    fn follow_head(&mut self, emit: impl FnMut(BeaconStateEvent)) {
        let head = self.canonical_state_id();
        let head_slot = self.states.slot_state(head).slot;
        if self.states.slot_state(head).latest_block_root == self.head_block_root() {
            return;
        }
        let slot = head_slot.max(self.head_state_slot());
        self.last_applied = self.states.state_at(&self.spec, head, slot);
        self.publish_head_state(emit);
    }

    pub(super) fn publish_chain_change(
        &mut self,
        selected: SelectedHead,
        producers: &mut Producers,
    ) {
        let head = selected.observation.root;
        let replay = std::mem::take(&mut self.replay_sync_gaps);
        if head == self.last_seen_head_root && !replay {
            return;
        }

        let floor =
            if let Some(lca_slot) = self.fork_choice.lca_slot(self.last_seen_head_root, head) {
                crate::BeaconStateCounters::Reorgs.inc();
                silver_log::info!(
                    from = hex32(&self.last_seen_head_root),
                    to = hex32(&head),
                    lca_slot,
                    "fork-choice reorg"
                );
                producers.produce(BeaconStateEvent::Reorg { lca_slot });
                lca_slot
            } else {
                self.fork_choice.block(&self.last_seen_head_root).map_or(0, |old| old.slot)
            };

        // Control's tail can still be near finality after a retarget.
        let floor = if replay { 0 } else { floor };
        self.remaining_sync_gaps =
            self.fork_choice.sync_gaps(&head, floor, |gap| producers.produce(gap));
        self.last_seen_head_root = head;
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

    fn payload_committee(&self, root: &B256, slot: Slot) -> Option<(StateView<'_>, &PtcCommittee)> {
        let block = self.fork_choice.block(root).filter(|block| block.slot == slot)?;
        let view = self.states.read_view(block.state_id);
        let committee =
            stf::get_ptc(&view.epoch, self.spec.gloas_fork_epoch, view.slot.current_epoch(), slot)?;
        Some((view, committee))
    }

    pub(super) fn prepare_ptc(&mut self, ssz: &[u8]) -> Result<Unverified<PtcVote>, Feedback> {
        let message = ssz.try_into().map_err(|_| Feedback::reject("ptc message size"))?;
        self.payload_attestation_pool.admit(message, &self.ticker)?;
        let data = PayloadAttestationMessage::data(message);
        let root = PayloadAttestationData::beacon_block_root(data);
        let slot = PayloadAttestationData::slot(data);
        let Some((view, committee)) = self.payload_committee(root, slot) else {
            if self.pending_blocks.failed_transition(root) {
                return Err(Feedback::reject("ptc block failed validation"));
            }
            return Err(Feedback::Ignore);
        };
        let fork_version = view.epoch.fork_version_at(slot / SLOTS_PER_EPOCH);
        let fork_data_root = self.states.fork_data_root(fork_version);
        PtcVote::prepare(message, &view, committee, &fork_data_root)
    }

    pub(super) fn commit_ptc(&mut self, vote: &PtcVote, signature: &CheckedSignature) {
        self.fork_choice.record_ptc_votes(&vote.votes);
        self.payload_attestation_pool.record(vote, signature);
    }

    pub(super) fn notify_ptc_from_block(&mut self, block_data: &[u8], body_fork: BodyFork) {
        let body = SignedBeaconBlockView::body(block_data);
        let Some(section) =
            BodyOffsets::new(body, body_fork).ok().and_then(|body| body.payload_attestations())
        else {
            return;
        };

        for pa in section.as_chunks::<PAYLOAD_ATTESTATION_SIZE>().0 {
            let data = PayloadAttestation::data(pa);
            let root = PayloadAttestationData::beacon_block_root(data);
            let slot = PayloadAttestationData::slot(data);
            let Some((_, committee)) = self.payload_committee(root, slot) else {
                continue;
            };
            let votes = PayloadVotes::from_aggregate(pa, committee);
            self.fork_choice.record_ptc_votes(&votes);
        }
    }
}

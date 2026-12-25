use flux::spine::SpineProducers;
use silver_beacon_state_data::{B256, Epoch, SLOTS_PER_EPOCH, Slot};
use silver_common::{
    BeaconStateEvent, EngineReq, HeadRoots, PtcObservation, ssz_view::STATUS_V2_SIZE,
};

use super::{BeaconStateTile, Producers};
use crate::components::{fork_choice::SelectedHead, states::UnsentHead};

impl BeaconStateTile {
    fn fork_digest(&mut self, epoch: Epoch) -> [u8; 4] {
        if let Some((_, digest)) = self.cached_fork_digest.filter(|&(cached, _)| cached == epoch) {
            return digest;
        }
        let gvr = self.states.read_view(self.states.last_applied()).imm.genesis_validators_root;
        let digest = self.spec.fork_digest_at(epoch, &gvr);
        self.cached_fork_digest = Some((epoch, digest));
        digest
    }

    fn status_payload(
        &self,
        fork_digest: [u8; 4],
        head_root: B256,
        slot: Slot,
    ) -> [u8; STATUS_V2_SIZE] {
        let finalized = self.fork_choice.finalized_checkpoint();

        let earliest = finalized.epoch * SLOTS_PER_EPOCH;

        let mut buf = [0u8; STATUS_V2_SIZE];
        buf[0..4].copy_from_slice(&fork_digest);
        buf[4..36].copy_from_slice(&finalized.root);
        buf[36..44].copy_from_slice(&finalized.epoch.to_le_bytes());
        buf[44..76].copy_from_slice(&head_root);
        buf[76..84].copy_from_slice(&slot.to_le_bytes());
        buf[84..92].copy_from_slice(&earliest.to_le_bytes());
        buf
    }

    /// Overwritten checkpoint history makes the whole root bundle unavailable;
    /// partial metadata cannot describe the head.
    pub(super) fn head_roots(&self, head: SelectedHead) -> Option<HeadRoots> {
        let epoch = head.slot / SLOTS_PER_EPOCH;
        let view = self.states.read_view(head.state_id);
        let state_slot = view.slot.state().slot;
        let dependent =
            |epoch| view.block_roots.duty_dependent_root(epoch, head.observation.root, state_slot);
        Some(HeadRoots {
            state_root: head.state_root,
            previous_duty_dependent_root: dependent(epoch.saturating_sub(1))?,
            current_duty_dependent_root: dependent(epoch)?,
        })
    }

    pub(super) fn status_event(&mut self, head: SelectedHead) -> BeaconStateEvent {
        let curr = head.observation;
        let roots = self.head_roots(head);
        let head_change = self.last_announced.record_status(curr, roots.is_some());

        let view = self.states.read_view(head.state_id);
        let epoch_state = view.epoch.state();
        crate::BeaconStateCounters::HeadFinalizedEpoch.set(epoch_state.finalized_checkpoint.epoch);
        crate::BeaconStateCounters::HeadCurrentJustifiedEpoch
            .set(epoch_state.current_justified_checkpoint.epoch);
        crate::BeaconStateCounters::HeadActiveValidators.set(view.slot.active_validator_count());
        let blob_count = view.slot.state().latest_execution_payload_bid.blob_kzg_commitments.len();
        let head_ptc = PtcObservation {
            slot: head.slot,
            payload_present: self
                .pending_envelopes
                .seen_in_time(&curr.root, self.ticker.slot_duration().as_millis() as u64),
            blob_data_available: blob_count == 0 || !self.columns_pending(&curr.root, head.slot),
        };
        let wall_slot = self.ticker.current_slot();
        let wall_epoch = wall_slot / SLOTS_PER_EPOCH;
        let digest = self.fork_digest(wall_epoch);

        BeaconStateEvent::Status {
            ssz: self.status_payload(digest, curr.root, head.slot),
            latest_block_slot: self.last_applied_block_slot(),
            sync_ancestor: self
                .sync_target
                .target_slot()
                .and_then(|slot| self.fork_choice.sync_ancestor(&curr.root, slot)),
            wall_slot,
            head_optimistic: curr.optimistic,
            enr_fork_id: self.spec.enr_fork_id(wall_epoch, digest),
            head_roots: roots,
            head_payload: curr.payload,
            head_ptc,
            build_on_full: head.build_on_full,
            head_change,
            epoch_transition: head.epoch_transition,
        }
    }

    pub(super) fn publish_status(&mut self, producers: &mut Producers) {
        self.publish_selected_head(self.fork_choice.selected_head(), producers);
    }

    pub(super) fn publish_selected_head(&mut self, head: SelectedHead, producers: &mut Producers) {
        let event = self.status_event(head);
        producers.produce(event);
        self.refresh_payload_preparation(producers);
        self.refresh_payload_attributes(producers);
    }

    pub(super) fn post_shufflings(&mut self, emit: impl FnMut(BeaconStateEvent)) {
        self.states.post_shufflings(&mut self.events_producer, emit);
    }

    pub(super) fn publish_head_state(
        &mut self,
        unsent: UnsentHead,
        emit: impl FnMut(BeaconStateEvent),
    ) {
        if !self.sync_target.is_syncing() {
            self.post_shufflings(emit);
        }
        self.states.publish(unsent);
    }

    pub(super) fn announce_head_change(&mut self, producers: &mut Producers) {
        let head = self.fork_choice.selected_head();
        let root = head.observation.root;
        let reorg = self
            .last_announced
            .record_head(head.slot, root, |seen| self.fork_choice.lca_slot(seen, root));
        if let Some(reorg) = reorg {
            producers.produce(reorg);
        }
        self.publish_sync_gaps(producers);
        if self.last_announced.needs_status(&head.observation) {
            self.publish_selected_head(head, producers);
        }
        self.send_fcu(false, producers);
    }

    pub(super) fn publish_sync_gaps(&mut self, producers: &mut Producers) {
        self.last_announced.resume_sync_gaps(|from, floor| {
            self.fork_choice.sync_gaps(from, floor, |gap| producers.produce(gap))
        });
    }

    pub(super) fn send_fcu(&mut self, imported: bool, producers: &mut Producers) {
        let fcu = self.fork_choice.fcu_request();
        if self.last_announced.record_fcu(&fcu, imported) {
            producers.produce(EngineReq::Fcu(fcu));
        }
    }
}

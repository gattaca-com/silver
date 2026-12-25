use flux::spine::SpineProducers;
use silver_beacon_state_data::{ForkWriter, PayloadWithdrawals, SLOTS_PER_EPOCH, Slot, SpecConfig};
use silver_common::{EngineFcuReq, ProduceBlockFailure, ssz_hash_gloas::ExecutionRequestsView};

use super::{BeaconStateTile, Producers};
use crate::{
    components::{
        block_production::{PayloadBasis, PayloadContext, PayloadInputs},
        payload_execution_requests::requests_layout_at,
        proposer_settings::PayloadPurpose,
    },
    stf::{self, get_expected_withdrawals},
};

impl BeaconStateTile {
    /// Who proposes is resolved first, so a slot with no one to pay is refused
    /// before the execution parent or the head state is read.
    pub(super) fn payload_basis(
        &self,
        slot: Slot,
        purpose: PayloadPurpose,
    ) -> Result<PayloadBasis, ProduceBlockFailure> {
        if slot <= self.last_applied_block_slot() {
            return Err(ProduceBlockFailure::SlotNotProposable);
        }
        let proposer = self.proposer_on_head(slot).ok_or(ProduceBlockFailure::Internal)?;
        let is_gloas = self.spec.gloas_active_at_slot(slot);
        // Before Gloas there are no proposer preferences.
        let dependent_root = is_gloas
            .then(|| {
                self.fork_choice
                    .shuffling_dependent_root(&self.head_block_root(), slot / SLOTS_PER_EPOCH)
            })
            .flatten();
        let (fee_recipient, named_gas_limit) = self
            .proposer_settings
            .for_payload(purpose, slot, proposer, dependent_root)
            .ok_or(ProduceBlockFailure::NoFeeRecipient)?;

        let head_root = self.fork_choice.find_head();
        if head_root != self.head_block_root() {
            silver_log::warn!(slot, "head state does not follow fork choice; payload not prepared");
            return Err(ProduceBlockFailure::Internal);
        }
        let EngineFcuReq { head_block_hash, safe_block_hash, finalized_block_hash, .. } =
            self.fork_choice.fcu_request();
        let (head_block_hash, full_parent) = if is_gloas {
            let (branch, full) = self.execution_branch(slot, head_root)?;
            (branch.parent_hash, full)
        } else {
            (head_block_hash, true)
        };
        let target_gas_limit = match named_gas_limit {
            _ if !is_gloas => 0,
            Some(named) => named,
            None => self
                .spec
                .scheduled_gas_limit(slot / SLOTS_PER_EPOCH)
                .unwrap_or_else(|| self.head_gas_limit()),
        };

        let head = self.states.read_view(self.states.last_applied());
        let parent_block_number =
            (!is_gloas).then(|| head.slot.state().latest_execution_payload_header.block_number);
        Ok(PayloadBasis {
            slot,
            proposer,
            head_root,
            safe_block_hash,
            finalized_block_hash,
            parent_block_number,
            timestamp: head.imm.genesis_time + slot * self.spec.seconds_per_slot(),
            context: PayloadContext {
                head_block_hash,
                fee_recipient,
                target_gas_limit,
                fork: self.spec.fork_at_slot(slot),
                full_parent,
            },
        })
    }

    fn head_gas_limit(&self) -> u64 {
        let head = self.states.read_view(self.states.last_applied());
        if head.since_gloas() {
            head.slot.state().latest_execution_payload_bid.gas_limit
        } else {
            head.slot.state().latest_execution_payload_header.gas_limit
        }
    }

    pub(super) fn payload_inputs(
        &mut self,
        basis: &PayloadBasis,
    ) -> Result<PayloadInputs, ProduceBlockFailure> {
        if let Some(inputs) = self.payload_attributes.known_inputs(basis) {
            return Ok(inputs);
        }
        let PayloadBasis { slot, head_root, context, .. } = *basis;
        let state_id = self.epoch_start_state(self.states.last_applied(), slot);
        // Never committed.
        let mut fork = self.states.draft(state_id);
        let prev_randao = fork.view.randao_mixes.at_epoch(slot / SLOTS_PER_EPOCH);
        let withdrawals = match (context.fork.since_gloas(), context.full_parent) {
            (false, _) => get_expected_withdrawals(&fork.view).withdrawals,
            (true, true) => {
                let parent_slot = fork.view.slot.state().latest_execution_payload_bid.slot;
                let requests = self
                    .payload_execution_requests
                    .get(&head_root, requests_layout_at(&self.spec, parent_slot));
                withdrawals_after_parent_payload(&mut fork, &self.spec, requests, slot)?
            }
            (true, false) => withdrawals_owed_by_empty_parent(&fork),
        };
        Ok(PayloadInputs { prev_randao, withdrawals })
    }

    /// The EL builds for a local proposer; subscribers hear of every slot.
    pub(super) fn prepare_or_announce_payload(&mut self, slot: Slot, producers: &mut Producers) {
        match self.payload_basis(slot, PayloadPurpose::OwnProposer) {
            Ok(basis) => {
                let _ = self.prepare_payload_on(basis, producers);
            }
            Err(ProduceBlockFailure::NoFeeRecipient) => {
                self.announce_payload_attributes(slot, producers)
            }
            Err(_) => {}
        }
    }

    pub(super) fn set_payload_attributes_wanted(
        &mut self,
        wanted: bool,
        producers: &mut Producers,
    ) {
        self.payload_attributes.want(wanted);
        self.refresh_payload_attributes(producers);
    }

    pub(super) fn refresh_payload_attributes(&mut self, producers: &mut Producers) {
        let current = self.ticker.current_slot();
        let unproduced = current.max(self.last_applied_block_slot() + 1);
        let slot = self.payload_attributes.slot_to_announce(current, unproduced);
        self.announce_payload_attributes(slot, producers);
    }

    pub(super) fn announce_payload_attributes(&mut self, slot: Slot, producers: &mut Producers) {
        if !self.payload_attributes.wanted() {
            return;
        }
        if let Ok(basis) = self.payload_basis(slot, PayloadPurpose::Announcement) &&
            !self.payload_attributes.is_announced(&basis) &&
            let Ok(inputs) = self.payload_inputs(&basis)
        {
            self.publish_payload_attributes(&basis, &inputs, producers);
        }
    }

    pub(super) fn publish_payload_attributes(
        &mut self,
        basis: &PayloadBasis,
        inputs: &PayloadInputs,
        producers: &mut Producers,
    ) {
        if let Some(event) =
            self.payload_attributes.announce(basis, inputs, &mut self.events_producer)
        {
            producers.produce(event);
        }
    }
}

fn withdrawals_after_parent_payload(
    fork: &mut ForkWriter<'_>,
    spec: &SpecConfig,
    requests: &[u8],
    slot: Slot,
) -> Result<PayloadWithdrawals, ProduceBlockFailure> {
    let parent = fork.view.slot.state();
    if ExecutionRequestsView::hash_tree_root(requests) !=
        parent.latest_execution_payload_bid.execution_requests_root
    {
        silver_log::warn!(slot, "parent execution requests unavailable for payload preparation");
        return Err(ProduceBlockFailure::PayloadUnavailable);
    }
    let parent_slot = parent.latest_block_header.slot;
    let epoch = fork.epoch.view_opt(fork.epoch_idx);
    stf::apply_parent_execution_payload(&mut fork.view, &epoch, spec, requests, parent_slot);
    Ok(stf::get_expected_withdrawals_gloas(&fork.view).withdrawals)
}

fn withdrawals_owed_by_empty_parent(fork: &ForkWriter<'_>) -> PayloadWithdrawals {
    let mut withdrawals = PayloadWithdrawals::new();
    for withdrawal in fork.view.slot.state().payload_expected_withdrawals.iter() {
        withdrawals.push(*withdrawal);
    }
    withdrawals
}

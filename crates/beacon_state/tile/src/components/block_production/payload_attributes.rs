use silver_beacon_state_data::{
    B256, ExecutionAddress, ForkName, PayloadWithdrawals, Slot, SszRecord,
};
use silver_common::{
    BeaconStateEvent, PreparedPayloadAttributes, TCacheProducer, TCacheRead, TProducer,
    ssz_view::WITHDRAWAL_SIZE,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PayloadContext {
    pub head_block_hash: B256,
    pub fee_recipient: ExecutionAddress,
    pub target_gas_limit: u64,
    pub fork: ForkName,
    pub full_parent: bool,
}

/// What resolves without touching state, so a repeat is caught before the
/// withdrawal sweep.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PayloadBasis {
    pub slot: Slot,
    pub proposer: u64,
    pub head_root: B256,
    pub safe_block_hash: B256,
    pub finalized_block_hash: B256,
    pub parent_block_number: Option<u64>,
    pub timestamp: u64,
    pub context: PayloadContext,
}

impl PayloadBasis {
    /// RANDAO and withdrawals do not depend on who is paid.
    fn shares_inputs_with(&self, other: &PayloadBasis) -> bool {
        self.slot == other.slot &&
            self.head_root == other.head_root &&
            self.context.fork == other.context.fork &&
            self.context.full_parent == other.context.full_parent
    }
}

#[derive(Clone, Copy)]
pub struct PayloadInputs {
    pub prev_randao: B256,
    pub withdrawals: PayloadWithdrawals,
}

impl PayloadInputs {
    fn post_withdrawals(&self, slot: Slot, producer: &mut TProducer) -> Option<TCacheRead> {
        let len = self.withdrawals.len() * WITHDRAWAL_SIZE;
        let posted = producer.write_with(len, |mut out| {
            for withdrawal in self.withdrawals.iter() {
                withdrawal.write_ssz(&mut out).expect("reserved to size");
            }
        });
        if posted.is_none() {
            silver_log::warn!(slot, "beacon_state tcache full; payload attributes not posted");
        }
        posted
    }
}

/// What `payload_attributes` subscribers of the API were told: each basis
/// once, for every slot, ours or not.
#[derive(Default)]
pub struct PayloadAttributes {
    wanted: bool,
    announced: Option<PayloadBasis>,
    /// Kept for the basis they were computed on, so a slot both prepared and
    /// announced is swept once.
    inputs: Option<(PayloadBasis, PayloadInputs)>,
}

impl PayloadAttributes {
    pub fn want(&mut self, wanted: bool) {
        self.wanted = wanted;
        self.announced = None;
    }

    pub fn wanted(&self) -> bool {
        self.wanted
    }

    /// Follows the next slot still to be produced. The slot stays announced
    /// through its own start, where fork choice re-decides its parent payload.
    pub fn slot_to_announce(&self, current: Slot, unproduced: Slot) -> Slot {
        match self.announced {
            Some(announced) if announced.slot >= current => announced.slot.max(unproduced),
            _ => unproduced,
        }
    }

    pub fn is_announced(&self, basis: &PayloadBasis) -> bool {
        self.announced.as_ref() == Some(basis)
    }

    pub fn known_inputs(&self, basis: &PayloadBasis) -> Option<PayloadInputs> {
        let (computed_for, inputs) = self.inputs.as_ref()?;
        computed_for.shares_inputs_with(basis).then_some(*inputs)
    }

    /// Publishes each basis once, and only to subscribers.
    pub fn announce(
        &mut self,
        basis: &PayloadBasis,
        inputs: &PayloadInputs,
        producer: &mut TProducer,
    ) -> Option<BeaconStateEvent> {
        self.inputs = Some((*basis, *inputs));
        if !self.wanted || self.is_announced(basis) {
            return None;
        }
        let withdrawals = if inputs.withdrawals.is_empty() {
            None
        } else {
            Some(inputs.post_withdrawals(basis.slot, producer)?)
        };
        self.announced = Some(*basis);
        Some(BeaconStateEvent::PayloadAttributes(PreparedPayloadAttributes {
            proposal_slot: basis.slot,
            proposer_index: basis.proposer,
            parent_block_root: basis.head_root,
            parent_block_hash: basis.context.head_block_hash,
            parent_block_number: basis.parent_block_number,
            timestamp: basis.timestamp,
            prev_randao: inputs.prev_randao,
            fee_recipient: basis.context.fee_recipient,
            target_gas_limit: basis.context.target_gas_limit,
            withdrawals,
        }))
    }
}

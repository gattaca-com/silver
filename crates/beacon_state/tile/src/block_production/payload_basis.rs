use silver_beacon_state_data::{
    B256, ExecutionAddress, ForkName, PayloadWithdrawals, Slot, SszRecord,
};
use silver_common::{TCacheProducer, TCacheRead, TProducer, ssz_view::WITHDRAWAL_SIZE};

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
    pub(super) fn shares_inputs_with(&self, other: &PayloadBasis) -> bool {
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
    pub(super) fn post_withdrawals(
        &self,
        slot: Slot,
        producer: &mut TProducer,
    ) -> Option<TCacheRead> {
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

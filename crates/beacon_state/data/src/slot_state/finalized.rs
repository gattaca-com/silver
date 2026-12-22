use std::io;

use super::{delta::SlotStateDelta, epoch_balances::EpochBalances};
use crate::{
    DecomposeError,
    decompose::{
        Section, Sections, StateLayout,
        common::{b256, split_records},
        position,
    },
    encode::FixedPart,
    gloas::{
        BUILDER_PENDING_PAYMENT_SSZ, BuilderPendingPayment, EXECUTION_PAYLOAD_AVAILABILITY_BYTES,
        ExecutionPayloadBid, Withdrawal,
    },
    types::{
        BeaconBlockHeader, Eth1Data, ExecutionPayloadHeader, MAX_WITHDRAWALS_PER_PAYLOAD, SlotState,
    },
};

// SSZ-serialised sizes of the Gloas fixed-width records.
const WITHDRAWAL_SSZ: usize = 44;

// size: ~1 KB inline — the `SlotState` scalars.
#[derive(Default)]
pub struct SlotStateFinalized {
    pub(super) slot: SlotState,
    pub(super) epoch_balances: EpochBalances,
}

impl Clone for SlotStateFinalized {
    fn clone(&self) -> Self {
        Self { slot: self.slot.clone(), epoch_balances: self.epoch_balances }
    }

    fn clone_from(&mut self, source: &Self) {
        self.slot.clone_from(&source.slot);
        self.epoch_balances = source.epoch_balances;
    }
}

impl SlotStateFinalized {
    pub fn new(slot: SlotState) -> Self {
        Self { slot, epoch_balances: Default::default() }
    }

    #[inline]
    pub(crate) fn state(&self) -> &SlotState {
        &self.slot
    }

    pub(crate) fn with_epoch_balances(mut self, epoch_balances: EpochBalances) -> Self {
        self.epoch_balances = epoch_balances;
        self
    }

    /// Adopt a fork's delta as the base — the data half of finalization.
    pub(super) fn promote(&mut self, delta: &SlotStateDelta) {
        self.slot.clone_from(&delta.slot);
        self.epoch_balances = delta.epoch_balances;
    }

    pub(crate) fn from_ssz(sections: &Sections<'_>) -> Result<Self, DecomposeError> {
        let layout = sections.layout;
        let mut slot = SlotState {
            slot: sections.u64_at(position::SLOT),
            latest_block_header: BeaconBlockHeader::from_ssz(
                sections.at(position::LATEST_BLOCK_HEADER),
            ),
            next_withdrawal_index: sections.u64_at(position::NEXT_WITHDRAWAL_INDEX),
            next_withdrawal_validator_index: sections
                .u64_at(position::NEXT_WITHDRAWAL_VALIDATOR_INDEX),
            exit_balance_to_consume: sections.u64_at(position::EXIT_BALANCE_TO_CONSUME),
            earliest_exit_epoch: sections.u64_at(position::EARLIEST_EXIT_EPOCH),
            consolidation_balance_to_consume: sections
                .u64_at(position::CONSOLIDATION_BALANCE_TO_CONSUME),
            earliest_consolidation_epoch: sections.u64_at(position::EARLIEST_CONSOLIDATION_EPOCH),
            ..Default::default()
        };
        if layout.has_eth1() {
            slot.eth1_data = Eth1Data::from_ssz(sections.at(position::ETH1_DATA));
            slot.eth1_deposit_index = sections.u64_at(position::ETH1_DEPOSIT_INDEX);
            slot.deposit_requests_start_index =
                sections.u64_at(position::DEPOSIT_REQUESTS_START_INDEX);
        }
        if layout == StateLayout::Fulu {
            slot.latest_execution_payload_header =
                ExecutionPayloadHeader::from_ssz(sections.body(Section::ExecutionPayloadHeader))?;
            return Ok(Self::new(slot));
        }

        slot.latest_block_hash = b256(sections.at(position::LATEST_BLOCK_HASH), 0);
        slot.next_withdrawal_builder_index =
            sections.u64_at(position::NEXT_WITHDRAWAL_BUILDER_INDEX);
        slot.execution_payload_availability.copy_from_slice(
            &sections.at(position::EXECUTION_PAYLOAD_AVAILABILITY)
                [..EXECUTION_PAYLOAD_AVAILABILITY_BYTES],
        );
        let payments = sections.at(position::BUILDER_PENDING_PAYMENTS);
        slot.builder_pending_payments = std::array::from_fn(|i| {
            BuilderPendingPayment::from_ssz(&payments[i * BUILDER_PENDING_PAYMENT_SSZ..])
        });
        slot.latest_execution_payload_bid =
            ExecutionPayloadBid::from_ssz(sections.body(Section::LatestExecutionPayloadBid))?;
        for withdrawal in split_records(
            "payload_expected_withdrawals",
            sections.body(Section::PayloadExpectedWithdrawals),
            WITHDRAWAL_SSZ,
            MAX_WITHDRAWALS_PER_PAYLOAD,
        )? {
            slot.payload_expected_withdrawals.push(Withdrawal::from_ssz(withdrawal));
        }
        Ok(Self::new(slot))
    }
}

impl SlotState {
    pub(crate) fn write_fixed(&self, fixed: &mut FixedPart) -> io::Result<()> {
        fixed.put_u64s(position::SLOT, [&self.slot]);
        fixed.put(position::LATEST_BLOCK_HEADER, &self.latest_block_header.to_ssz());
        fixed.put_u64s(position::NEXT_WITHDRAWAL_INDEX, [
            &self.next_withdrawal_index,
            &self.next_withdrawal_validator_index,
        ]);
        fixed.put_u64s(position::EXIT_BALANCE_TO_CONSUME, [
            &self.exit_balance_to_consume,
            &self.earliest_exit_epoch,
            &self.consolidation_balance_to_consume,
            &self.earliest_consolidation_epoch,
        ]);
        if fixed.layout.has_eth1() {
            fixed.put(position::ETH1_DATA, &self.eth1_data.to_ssz());
            fixed.put_u64s(position::ETH1_DEPOSIT_INDEX, [&self.eth1_deposit_index]);
            fixed.put_u64s(position::DEPOSIT_REQUESTS_START_INDEX, [
                &self.deposit_requests_start_index
            ]);
        }
        if fixed.layout == StateLayout::Fulu {
            return Ok(());
        }

        fixed.put(position::LATEST_BLOCK_HASH, &self.latest_block_hash);
        fixed.put_u64s(position::NEXT_WITHDRAWAL_BUILDER_INDEX, [
            &self.next_withdrawal_builder_index
        ]);
        fixed.put(position::EXECUTION_PAYLOAD_AVAILABILITY, &self.execution_payload_availability);
        let mut payments = fixed.at(position::BUILDER_PENDING_PAYMENTS);
        self.builder_pending_payments.iter().try_for_each(|p| p.write_ssz(&mut payments))
    }
}

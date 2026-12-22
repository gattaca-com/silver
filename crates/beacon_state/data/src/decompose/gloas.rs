use super::{position, sections::Section};
use crate::{PTC_SIZE, gloas::PTC_WINDOW_LEN};

pub(super) const FIXED_PART: usize =
    position::PTC_WINDOW + PTC_WINDOW_LEN * PTC_SIZE * size_of::<u64>();

pub(super) const SECTIONS: [Section; 16] = [
    Section::FixedPart,
    Section::HistoricalRoots,
    Section::Eth1Votes,
    Section::Validators,
    Section::Balances,
    Section::PreviousParticipation,
    Section::CurrentParticipation,
    Section::InactivityScores,
    Section::HistoricalSummaries,
    Section::PendingDeposits,
    Section::PendingPartialWithdrawals,
    Section::PendingConsolidations,
    Section::Builders,
    Section::BuilderPendingWithdrawals,
    Section::LatestExecutionPayloadBid,
    Section::PayloadExpectedWithdrawals,
];

/// Fixed-part position of the field's offset.
pub(super) const fn offset_of(field: Section) -> usize {
    match field {
        Section::HistoricalRoots => position::HISTORICAL_ROOTS,
        Section::Eth1Votes => position::ETH1_DATA_VOTES,
        Section::Validators => position::VALIDATORS,
        Section::Balances => position::BALANCES,
        Section::PreviousParticipation => position::PREVIOUS_EPOCH_PARTICIPATION,
        Section::CurrentParticipation => position::CURRENT_EPOCH_PARTICIPATION,
        Section::InactivityScores => position::INACTIVITY_SCORES,
        Section::HistoricalSummaries => position::HISTORICAL_SUMMARIES,
        Section::PendingDeposits => position::PENDING_DEPOSITS,
        Section::PendingPartialWithdrawals => position::PENDING_PARTIAL_WITHDRAWALS,
        Section::PendingConsolidations => position::PENDING_CONSOLIDATIONS,
        Section::Builders => position::BUILDERS,
        Section::BuilderPendingWithdrawals => position::BUILDER_PENDING_WITHDRAWALS,
        Section::LatestExecutionPayloadBid => position::LATEST_EXECUTION_PAYLOAD_BID,
        Section::PayloadExpectedWithdrawals => position::PAYLOAD_EXPECTED_WITHDRAWALS,
        _ => panic!("not a variable-length Gloas field"),
    }
}

use super::{common::OFFSET, gloas, position, sections::Section};

/// EIP-8015 drops `eth1_data`, `eth1_data_votes` and `eth1_deposit_index`,
/// which sit between `historical_roots` and `validators`, and
/// `deposit_requests_start_index`. Every later field moves down.
const ETH1_FIELDS: usize = position::VALIDATORS - position::ETH1_DATA;
const DEPOSIT_REQUESTS_START_INDEX: usize =
    position::DEPOSIT_BALANCE_TO_CONSUME - position::DEPOSIT_REQUESTS_START_INDEX;

pub(super) const fn at(position: usize) -> usize {
    assert!(
        position <= position::ETH1_DATA || position >= position::VALIDATORS,
        "eth1 fields have no Heze position"
    );
    let mut pos = position;
    if position > position::HISTORICAL_ROOTS {
        pos -= ETH1_FIELDS;
    }
    if position > position::DEPOSIT_REQUESTS_START_INDEX {
        assert!(position >= position::DEPOSIT_BALANCE_TO_CONSUME, "removed in Heze");
        pos -= DEPOSIT_REQUESTS_START_INDEX;
    }
    pos
}

/// EIP-8483 appends the offsets of two registration lists.
const REGISTRATIONS: usize = at(gloas::FIXED_PART);
pub(super) const FIXED_PART: usize = REGISTRATIONS + 2 * OFFSET;

pub(super) const SECTIONS: [Section; 17] = [
    Section::FixedPart,
    Section::HistoricalRoots,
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
    Section::ValidatorPqRegistrations,
    Section::BuilderPqRegistrations,
];

pub(super) const fn offset_of(field: Section) -> usize {
    match field {
        Section::ValidatorPqRegistrations => REGISTRATIONS,
        Section::BuilderPqRegistrations => REGISTRATIONS + OFFSET,
        _ => at(gloas::offset_of(field)),
    }
}

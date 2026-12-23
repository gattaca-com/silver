use super::{
    Section, gloas,
    position::{self, OFFSET},
};

pub(super) const SECTIONS: [Section; 13] = [
    Section::FixedPart,
    Section::HistoricalRoots,
    Section::Eth1Votes,
    Section::Validators,
    Section::Balances,
    Section::PreviousParticipation,
    Section::CurrentParticipation,
    Section::InactivityScores,
    Section::ExecutionPayloadHeader,
    Section::HistoricalSummaries,
    Section::PendingDeposits,
    Section::PendingPartialWithdrawals,
    Section::PendingConsolidations,
];

/// Fulu has the offset of `latest_execution_payload_header` where Gloas has
/// `latest_block_hash`. The fields after it are the same up to `builders`.
const SHIFT: usize = position::NEXT_WITHDRAWAL_INDEX - (position::LATEST_BLOCK_HASH + OFFSET);

pub(super) const FIXED_PART: usize = position::BUILDERS - SHIFT;

pub(super) const fn at(position: usize) -> usize {
    assert!(
        position < position::BUILDERS && position != position::LATEST_BLOCK_HASH,
        "new in Gloas"
    );
    if position > position::LATEST_BLOCK_HASH { position - SHIFT } else { position }
}

pub(super) const fn offset_of(field: Section) -> usize {
    match field {
        Section::ExecutionPayloadHeader => position::LATEST_BLOCK_HASH,
        _ => at(gloas::offset_of(field)),
    }
}

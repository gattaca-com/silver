mod fulu;
mod gloas;
mod heze;
pub(crate) mod position;

use crate::ForkName;

pub const FULU_CHECKPOINT_SECTIONS: usize = StateLayout::Fulu.sections().len();

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Section {
    FixedPart,
    HistoricalRoots,
    Eth1Votes,
    Validators,
    Balances,
    PreviousParticipation,
    CurrentParticipation,
    InactivityScores,
    ExecutionPayloadHeader,
    HistoricalSummaries,
    PendingDeposits,
    PendingPartialWithdrawals,
    PendingConsolidations,
    Builders,
    BuilderPendingWithdrawals,
    LatestExecutionPayloadBid,
    PayloadExpectedWithdrawals,
    ValidatorPqRegistrations,
    BuilderPqRegistrations,
}

impl Section {
    pub(crate) const COUNT: usize = Section::BuilderPqRegistrations as usize + 1;
}

/// Where each fork has its fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StateLayout {
    Fulu,
    Gloas,
    Heze,
}

impl StateLayout {
    pub(crate) fn of(fork: ForkName) -> Self {
        match fork {
            ForkName::Heze => Self::Heze,
            ForkName::Gloas => Self::Gloas,
            _ => Self::Fulu,
        }
    }

    /// Where the fork has the field that [`position`] names.
    pub(crate) const fn at(self, position: usize) -> usize {
        match self {
            Self::Fulu => fulu::at(position),
            Self::Gloas => position,
            Self::Heze => heze::at(position),
        }
    }

    pub(crate) const fn fixed_part(self) -> usize {
        match self {
            Self::Fulu => fulu::FIXED_PART,
            Self::Gloas => gloas::FIXED_PART,
            Self::Heze => heze::FIXED_PART,
        }
    }

    /// Fixed-part position of a variable-length field's offset.
    pub(crate) const fn offset_of(self, field: Section) -> usize {
        match self {
            Self::Fulu => fulu::offset_of(field),
            Self::Gloas => gloas::offset_of(field),
            Self::Heze => heze::offset_of(field),
        }
    }

    /// In serialization order.
    pub(crate) const fn sections(self) -> &'static [Section] {
        match self {
            Self::Fulu => &fulu::SECTIONS,
            Self::Gloas => &gloas::SECTIONS,
            Self::Heze => &heze::SECTIONS,
        }
    }

    pub(crate) const fn has_eth1(self) -> bool {
        !matches!(self, Self::Heze)
    }
}

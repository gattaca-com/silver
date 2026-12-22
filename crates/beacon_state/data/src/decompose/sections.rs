use super::{
    common::{DecomposeError, u32_le, u64_le},
    layout::StateLayout,
};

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

/// A state's SSZ, cut at its offsets into the bodies of its variable-length
/// fields. A field the fork lacks has an empty body.
pub(crate) struct Sections<'a> {
    ssz: &'a [u8],
    pub(crate) layout: StateLayout,
    bodies: [&'a [u8]; Section::COUNT],
}

impl<'a> Sections<'a> {
    pub(crate) fn read(ssz: &'a [u8], layout: StateLayout) -> Result<Self, DecomposeError> {
        let (len, need) = (ssz.len(), layout.fixed_part());
        if len < need {
            return Err(DecomposeError::TruncatedFixedPart { len, need });
        }

        // From the last field back, so each one ends where the next starts.
        let mut bodies = [&[][..]; _];
        let mut end = len;
        for &field in layout.sections()[1..].iter().rev() {
            let off = u32_le(ssz, layout.offset_of(field)) as usize;
            bodies[field as usize] =
                ssz.get(off..end).ok_or(DecomposeError::OffsetPastEnd { off, end })?;
            end = off;
        }
        if end < need {
            return Err(DecomposeError::FirstOffsetBeforeFixedPart { off: end, fixed: need });
        }
        Ok(Self { ssz, layout, bodies })
    }

    /// The SSZ from a fixed-part field on.
    pub(crate) fn at(&self, position: usize) -> &'a [u8] {
        &self.ssz[self.layout.at(position)..]
    }

    pub(crate) fn u64_at(&self, position: usize) -> u64 {
        u64_le(self.at(position), 0)
    }

    pub(crate) fn body(&self, section: Section) -> &'a [u8] {
        self.bodies[section as usize]
    }
}

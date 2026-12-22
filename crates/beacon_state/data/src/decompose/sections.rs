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
        let [_fixed_part, fields @ ..] = layout.sections() else { unreachable!() };
        let starts = || fields.iter().map(|&field| u32_le(ssz, layout.offset_of(field)) as usize);
        validate_offsets(starts(), need, len)?;

        let mut bodies = [&[][..]; _];
        let ends = starts().skip(1).chain([len]);
        for (&field, (start, end)) in fields.iter().zip(starts().zip(ends)) {
            bodies[field as usize] = &ssz[start..end];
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

/// Checks variable-field offsets, in serialization order, start after the
/// fixed part, never decrease and end within `len`.
fn validate_offsets(
    offsets: impl IntoIterator<Item = usize>,
    fixed: usize,
    len: usize,
) -> Result<(), DecomposeError> {
    let mut last = None;
    for (i, off) in offsets.into_iter().enumerate() {
        match last {
            None if off < fixed => {
                return Err(DecomposeError::FirstOffsetBeforeFixedPart { off, fixed });
            }
            Some(prev) if prev > off => {
                return Err(DecomposeError::NonMonotonicOffsets { i: i - 1, a: prev, b: off });
            }
            _ => {}
        }
        last = Some(off);
    }
    match last {
        Some(off) if off > len => Err(DecomposeError::OffsetPastEnd { off, len }),
        _ => Ok(()),
    }
}

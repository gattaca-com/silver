use std::slice::ChunksExact;

use crate::{
    EPOCHS_PER_HISTORICAL_VECTOR, EPOCHS_PER_SLASHINGS_VECTOR, SLOTS_PER_HISTORICAL_ROOT,
    TreeLenMismatch, ValidatorsDecodeError,
    types::{B256, Checkpoint},
};

pub(crate) const ETH1_DATA_SSZ_SIZE: usize = 72;
pub(crate) const HISTORICAL_SUMMARY_SSZ_SIZE: usize = 64;
pub(super) const ROOT_RING_SSZ: usize = SLOTS_PER_HISTORICAL_ROOT * size_of::<B256>();
pub(super) const RANDAO_RING_SSZ: usize = EPOCHS_PER_HISTORICAL_VECTOR * size_of::<B256>();
pub(super) const SLASHINGS_SSZ: usize = EPOCHS_PER_SLASHINGS_VECTOR * size_of::<u64>();
pub(super) const OFFSET: usize = 4;

#[derive(Debug, thiserror::Error)]
pub enum DecomposeError {
    #[error("ssz shorter than fixed part: len={len} need={need}")]
    TruncatedFixedPart { len: usize, need: usize },
    #[error("first variable-field offset {off} < FIXED_PART {fixed}")]
    FirstOffsetBeforeFixedPart { off: usize, fixed: usize },
    #[error("non-monotonic variable-field offsets at pair {i}: {a} > {b}")]
    NonMonotonicOffsets { i: usize, a: usize, b: usize },
    #[error("variable-field offset {off} past end {len}")]
    OffsetPastEnd { off: usize, len: usize },
    #[error(transparent)]
    Validators(#[from] ValidatorsDecodeError),
    #[error(transparent)]
    Column(#[from] TreeLenMismatch),
    #[error("{field}: {len} bytes are not whole {size}-byte records")]
    FieldLen { field: &'static str, len: usize, size: usize },
    #[error("{field}: {count} records, more than {max}")]
    TooManyRecords { field: &'static str, count: usize, max: usize },
    #[error("{field}: first offset {off} != fixed part {fixed}")]
    FieldOffset { field: &'static str, off: usize, fixed: usize },
    #[error("execution_payload_header truncated: len={len} need={need}")]
    EphTruncated { len: usize, need: usize },
    #[error(
        "execution_payload_header extra_data offset invalid: off={off} fixed={fixed} len={len}"
    )]
    EphExtraDataOffsetInvalid { off: usize, fixed: usize, len: usize },
    #[error("execution_payload_header extra_data too long: {len} > 32")]
    EphExtraDataTooLong { len: usize },
    #[error("{field} {index} out of range: count {count}")]
    IndexOutOfRange { field: &'static str, index: u64, count: usize },
}

#[inline]
pub(crate) fn u32_le(s: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(s[off..off + 4].try_into().unwrap())
}

#[inline]
pub(crate) fn u64_le(s: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(s[off..off + 8].try_into().unwrap())
}

#[inline]
pub(crate) fn b256(s: &[u8], off: usize) -> B256 {
    s[off..off + 32].try_into().unwrap()
}

pub(crate) fn read_checkpoint(s: &[u8], off: usize) -> Checkpoint {
    Checkpoint { epoch: u64_le(s, off), root: b256(s, off + 8) }
}

/// The records of a list: whole ones, and at most `max` of them.
pub(crate) fn split_records<'a>(
    field: &'static str,
    bytes: &'a [u8],
    size: usize,
    max: usize,
) -> Result<ChunksExact<'a, u8>, DecomposeError> {
    if !bytes.len().is_multiple_of(size) {
        return Err(DecomposeError::FieldLen { field, len: bytes.len(), size });
    }
    let records = bytes.chunks_exact(size);
    if records.len() > max {
        return Err(DecomposeError::TooManyRecords { field, count: records.len(), max });
    }
    Ok(records)
}

use crate::{TreeLenMismatch, ValidatorsDecodeError};

#[derive(Debug, thiserror::Error)]
pub enum DecomposeError {
    #[error("ssz shorter than fixed part: len={len} need={need}")]
    TruncatedFixedPart { len: usize, need: usize },
    #[error("first variable-field offset {off} < FIXED_PART {fixed}")]
    FirstOffsetBeforeFixedPart { off: usize, fixed: usize },
    #[error("variable-field offset {off} past the field's end {end}")]
    OffsetPastEnd { off: usize, end: usize },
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

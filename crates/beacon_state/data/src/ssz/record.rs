use std::io::{self, Write};

use super::DecomposeError;

/// A fixed-size element of one of the state's lists.
pub trait SszRecord: Sized {
    /// The list, as errors name it.
    const FIELD: &'static str;
    const SSZ_SIZE: usize;
    /// The most elements the list may have.
    const SSZ_LIMIT: usize;

    fn read_ssz(src: &[u8]) -> Self;
    fn write_ssz<W: Write>(&self, w: &mut W) -> io::Result<()>;

    fn read_list(bytes: &[u8]) -> Result<impl ExactSizeIterator<Item = Self>, DecomposeError> {
        let (field, size, max) = (Self::FIELD, Self::SSZ_SIZE, Self::SSZ_LIMIT);
        if !bytes.len().is_multiple_of(size) {
            return Err(DecomposeError::FieldLen { field, len: bytes.len(), size });
        }
        let records = bytes.chunks_exact(size);
        if records.len() > max {
            return Err(DecomposeError::TooManyRecords { field, count: records.len(), max });
        }
        Ok(records.map(Self::read_ssz))
    }
}

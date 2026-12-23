use super::SectionOffsets;
use crate::{decompose::StateLayout, types::Checkpoint};

/// A state's fixed part at the end of a buffer, filled field by field.
pub(crate) struct FixedPart<'a> {
    pub(crate) layout: StateLayout,
    bytes: &'a mut [u8],
}

impl<'a> FixedPart<'a> {
    pub(super) fn append(
        layout: StateLayout,
        offsets: &SectionOffsets,
        w: &'a mut Vec<u8>,
    ) -> Self {
        let start = w.len();
        w.resize(start + layout.fixed_part(), 0);
        let bytes = &mut w[start..];
        for &field in &layout.sections()[1..] {
            let at = layout.offset_of(field);
            bytes[at..at + 4].copy_from_slice(&offsets[field as usize].to_le_bytes());
        }
        Self { layout, bytes }
    }

    pub(crate) fn at(&mut self, position: usize) -> &mut [u8] {
        &mut self.bytes[self.layout.at(position)..]
    }

    pub(crate) fn put(&mut self, position: usize, field: &[u8]) {
        self.at(position)[..field.len()].copy_from_slice(field);
    }

    pub(crate) fn put_u64s<'v>(
        &mut self,
        position: usize,
        values: impl IntoIterator<Item = &'v u64>,
    ) {
        for (field, value) in self.at(position).chunks_exact_mut(8).zip(values) {
            field.copy_from_slice(&value.to_le_bytes());
        }
    }

    pub(crate) fn put_checkpoint(&mut self, position: usize, checkpoint: &Checkpoint) {
        self.put_u64s(position, [&checkpoint.epoch]);
        self.put(position + 8, &checkpoint.root);
    }
}

use super::SectionOffsets;
use crate::{decompose::StateLayout, types::Checkpoint};

/// A state's fixed part, filled field by field.
pub(crate) struct FixedPart {
    pub(crate) layout: StateLayout,
    bytes: Vec<u8>,
}

impl FixedPart {
    pub(super) fn new(layout: StateLayout, offsets: &SectionOffsets) -> Self {
        let mut bytes = vec![0; layout.fixed_part()];
        for &field in &layout.sections()[1..] {
            let at = layout.offset_of(field);
            bytes[at..at + 4].copy_from_slice(&offsets[field as usize].to_le_bytes());
        }
        Self { layout, bytes }
    }

    pub(super) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub(crate) fn at(&mut self, position: usize) -> &mut [u8] {
        &mut self.bytes[self.layout.at(position)..]
    }

    pub(crate) fn put(&mut self, position: usize, field: &[u8]) {
        self.at(position)[..field.len()].copy_from_slice(field);
    }

    pub(crate) fn put_u64s<'a>(
        &mut self,
        position: usize,
        values: impl IntoIterator<Item = &'a u64>,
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

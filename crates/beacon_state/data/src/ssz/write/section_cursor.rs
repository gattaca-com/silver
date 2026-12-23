use std::io;

use super::SectionOffsets;
use crate::{BeaconState, ssz::Section};

/// The next chunk of a state's sections.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SectionCursor {
    sections: &'static [Section],
    offsets: SectionOffsets,
    pub(super) chunk_bytes: usize,
    section: usize,
    chunk: usize,
}

impl SectionCursor {
    pub(crate) fn new(state: &BeaconState, chunk_bytes: usize) -> Self {
        let (sections, offsets) = (state.checkpoint_sections(), state.checkpoint_offsets());
        Self { sections, offsets, chunk_bytes, section: 0, chunk: 0 }
    }

    /// `None` past the last one.
    pub(crate) fn section_index(&self) -> Option<usize> {
        (self.section < self.sections.len()).then_some(self.section)
    }

    /// `true` for the last chunk of its section.
    pub(crate) fn write_chunk(&self, state: &BeaconState, w: &mut Vec<u8>) -> io::Result<bool> {
        let Self { sections, offsets, chunk_bytes, section, chunk } = self;
        state.write_section_chunk(sections[*section], *chunk, offsets, *chunk_bytes, w)
    }

    pub(crate) fn advance(&mut self, was_last_chunk: bool) {
        if was_last_chunk {
            self.section += 1;
            self.chunk = 0;
        } else {
            self.chunk += 1;
        }
    }
}

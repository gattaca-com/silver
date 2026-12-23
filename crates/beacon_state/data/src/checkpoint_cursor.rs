use std::io;

use crate::{
    BeaconState, BeaconStateReader, PinnedState, PubkeysFile,
    decompose::Section,
    encode::{PERSIST_CHUNK_BYTES, SectionOffsets},
};

pub enum CheckpointChunk {
    Ssz,
    Pubkeys,
    /// A finalize replaced the state: drop the output so far. The next chunk is
    /// the newer state's first.
    Restarted,
    Done,
}

/// Reads out the finalized state's SSZ, then its [`PubkeysFile`], over many
/// turns.
#[derive(Debug, PartialEq, Eq)]
pub struct CheckpointCursor {
    pin: PinnedState,
    slot: u64,
    sections: &'static [Section],
    offsets: SectionOffsets,
    chunk_bytes: usize,
    /// Index into `sections`, which the pubkeys file follows.
    part: usize,
    chunk: usize,
}

impl CheckpointCursor {
    /// `None` until the first publish.
    pub fn new(reader: &BeaconStateReader) -> Option<Self> {
        Self::with_chunk_bytes(reader, PERSIST_CHUNK_BYTES)
    }

    /// Sections that are never cut ignore `chunk_bytes`.
    pub fn with_chunk_bytes(reader: &BeaconStateReader, chunk_bytes: usize) -> Option<Self> {
        reader.read_state(|pin, state| Self {
            pin,
            slot: state.slot_states.finalized().state().slot,
            sections: state.checkpoint_sections(),
            offsets: state.checkpoint_offsets(),
            chunk_bytes,
            part: 0,
            chunk: 0,
        })
    }

    /// Replaces the content of `buf`.
    pub fn next_chunk(
        &mut self,
        reader: &BeaconStateReader,
        buf: &mut Vec<u8>,
    ) -> io::Result<CheckpointChunk> {
        if self.part > self.sections.len() {
            return Ok(CheckpointChunk::Done);
        }
        buf.clear();
        let Some(last) = reader.read_state_at(self.pin, |state| self.write_chunk(state, buf))
        else {
            buf.clear();
            *self = Self::with_chunk_bytes(reader, self.chunk_bytes).expect("published before");
            return Ok(CheckpointChunk::Restarted);
        };
        let chunk = match self.section_index() {
            Some(_) => CheckpointChunk::Ssz,
            None => CheckpointChunk::Pubkeys,
        };
        if last? {
            self.part += 1;
            self.chunk = 0;
        } else {
            self.chunk += 1;
        }
        Ok(chunk)
    }

    /// `true` for the last chunk of its part.
    fn write_chunk(&self, state: &BeaconState, buf: &mut Vec<u8>) -> io::Result<bool> {
        match self.sections.get(self.part) {
            Some(&section) => {
                state.write_section_chunk(section, self.chunk, &self.offsets, self.chunk_bytes, buf)
            }
            None => {
                let pubkeys = state.validators.finalized().decompressed_pubkeys();
                PubkeysFile::write_chunk(pubkeys, self.chunk, buf)
            }
        }
    }

    /// Changes on [`CheckpointChunk::Restarted`].
    pub fn slot(&self) -> u64 {
        self.slot
    }

    /// `None` past the SSZ.
    pub fn section_index(&self) -> Option<usize> {
        (self.part < self.sections.len()).then_some(self.part)
    }
}

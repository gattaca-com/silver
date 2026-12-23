use std::io;

use super::{PERSIST_CHUNK_BYTES, SectionCursor};
use crate::{BeaconStateReader, PinnedState, PubkeysFile};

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
    ssz: SectionCursor,
    pubkeys_chunk: usize,
    is_done: bool,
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
            ssz: SectionCursor::new(state, chunk_bytes),
            pubkeys_chunk: 0,
            is_done: false,
        })
    }

    /// Replaces the content of `buf`.
    pub fn next_chunk(
        &mut self,
        reader: &BeaconStateReader,
        buf: &mut Vec<u8>,
    ) -> io::Result<CheckpointChunk> {
        if self.is_done {
            return Ok(CheckpointChunk::Done);
        }
        buf.clear();
        let is_ssz = self.section_index().is_some();
        let Some(written) = reader.read_state_at(self.pin, |state| {
            if is_ssz {
                return self.ssz.write_chunk(state, buf);
            }
            let pubkeys = state.validators.finalized().decompressed_pubkeys();
            PubkeysFile::write_chunk(pubkeys, self.pubkeys_chunk, buf)
        }) else {
            buf.clear();
            *self = Self::with_chunk_bytes(reader, self.ssz.chunk_bytes).expect("published before");
            return Ok(CheckpointChunk::Restarted);
        };
        let is_last = written?;
        if is_ssz {
            self.ssz.advance(is_last);
            return Ok(CheckpointChunk::Ssz);
        }
        self.pubkeys_chunk += 1;
        self.is_done = is_last;
        Ok(CheckpointChunk::Pubkeys)
    }

    /// Changes on [`CheckpointChunk::Restarted`].
    pub fn slot(&self) -> u64 {
        self.slot
    }

    /// `None` past the SSZ.
    pub fn section_index(&self) -> Option<usize> {
        self.ssz.section_index()
    }
}

use std::io::{self, Write};

use rustc_hash::FxHashMap;

use super::record::{PqRegistration, XmssPubkey};
use crate::{DecomposeError, types::B256};

/// The finalized registration list, kept as slots: an exit leaves `None`
/// behind rather than shifting later entries, so a slot index names the same
/// registration in the base and in every fork over it. The SSZ list is the
/// live slots in slot order. Emptied slots are never reclaimed; each costs
/// one entry here until the lists are dropped by the PQ fork.
pub(crate) struct Registry<R: PqRegistration> {
    slots: Vec<Option<R>>,
    /// Parallel to `slots`; an emptied slot's leaf is stale.
    leaves: Vec<B256>,
    live: usize,
    slot_of_key: FxHashMap<R::Key, u32>,
    slot_of_xmss_pubkey: FxHashMap<XmssPubkey, u32>,
}

impl<R: PqRegistration> Default for Registry<R> {
    fn default() -> Self {
        Self {
            slots: Vec::new(),
            leaves: Vec::new(),
            live: 0,
            slot_of_key: FxHashMap::default(),
            slot_of_xmss_pubkey: FxHashMap::default(),
        }
    }
}

impl<R: PqRegistration> Registry<R> {
    pub(crate) fn from_ssz(bytes: &[u8]) -> Result<Self, DecomposeError> {
        if !bytes.len().is_multiple_of(R::SSZ_SIZE) {
            return Err(DecomposeError::GloasFieldLen {
                field: R::FIELD,
                len: bytes.len(),
                size: R::SSZ_SIZE,
            });
        }
        let mut registry = Self::default();
        for registration in bytes.chunks_exact(R::SSZ_SIZE).map(R::read_ssz) {
            registry.push(registration);
        }
        Ok(registry)
    }

    pub(crate) fn ssz_len(&self) -> usize {
        self.live * R::SSZ_SIZE
    }

    pub(crate) fn write_ssz<W: Write>(&self, w: &mut W) -> io::Result<()> {
        self.slots.iter().flatten().try_for_each(|registration| registration.write_ssz(w))
    }

    /// Chunk `chunk` covers a fixed range of slots, so it writes fewer bytes
    /// where slots are empty. Returns `true` on the last chunk.
    pub(crate) fn write_ssz_chunk<W: Write>(
        &self,
        chunk: usize,
        chunk_bytes: usize,
        w: &mut W,
    ) -> io::Result<bool> {
        let slots_per_chunk = (chunk_bytes / R::SSZ_SIZE).max(1);
        let start = (chunk * slots_per_chunk).min(self.slots.len());
        let end = (start + slots_per_chunk).min(self.slots.len());
        self.slots[start..end].iter().flatten().try_for_each(|r| r.write_ssz(w))?;
        Ok(end == self.slots.len())
    }

    #[inline]
    pub(super) fn slot_count(&self) -> usize {
        self.slots.len()
    }

    #[inline]
    pub(super) fn live(&self) -> usize {
        self.live
    }

    #[inline]
    pub(super) fn slot(&self, slot: usize) -> Option<R> {
        debug_assert!(slot < self.slots.len());
        self.slots[slot]
    }

    #[inline]
    pub(super) fn leaf(&self, slot: usize) -> B256 {
        debug_assert!(self.slots[slot].is_some());
        self.leaves[slot]
    }

    #[inline]
    pub(super) fn slot_of_key(&self, key: &R::Key) -> Option<u32> {
        self.slot_of_key.get(key).copied()
    }

    #[inline]
    pub(super) fn slot_of_xmss_pubkey(&self, pubkey: &XmssPubkey) -> Option<u32> {
        self.slot_of_xmss_pubkey.get(pubkey).copied()
    }

    pub(super) fn push(&mut self, registration: R) {
        let slot = self.slots.len() as u32;
        self.slots.push(Some(registration));
        self.leaves.push(registration.leaf());
        self.index(slot, &registration);
    }

    /// Unindexes every changed slot before indexing any, so a key or public
    /// key that moved between two of them ends on its new slot.
    pub(super) fn set_slots(&mut self, changes: &[(u32, Option<R>)]) {
        for &(slot, _) in changes {
            if let Some(old) = self.slots[slot as usize] {
                self.live -= 1;
                if self.slot_of_key.get(&old.key()) == Some(&slot) {
                    self.slot_of_key.remove(&old.key());
                }
                if self.slot_of_xmss_pubkey.get(old.xmss_pubkey()) == Some(&slot) {
                    self.slot_of_xmss_pubkey.remove(old.xmss_pubkey());
                }
            }
        }
        for &(slot, new) in changes {
            self.slots[slot as usize] = new;
            if let Some(registration) = new {
                self.leaves[slot as usize] = registration.leaf();
                self.index(slot, &registration);
            }
        }
    }

    fn index(&mut self, slot: u32, registration: &R) {
        self.live += 1;
        self.slot_of_key.insert(registration.key(), slot);
        self.slot_of_xmss_pubkey.insert(*registration.xmss_pubkey(), slot);
    }
}

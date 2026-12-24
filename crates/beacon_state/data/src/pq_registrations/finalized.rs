use std::io::{self, Write};

use rustc_hash::FxHashMap;

use super::record::{PqRegistration, XmssPubkey};
use crate::{DecomposeError, types::B256};

/// The finalized registration list, in SSZ list order. A registration is never
/// removed, so its slot is its list position for good.
pub(crate) struct Registry<R: PqRegistration> {
    slots: Vec<R>,
    leaves: Vec<B256>,
    slot_of_key: FxHashMap<R::Key, u32>,
    slot_of_xmss_pubkey: FxHashMap<XmssPubkey, u32>,
}

impl<R: PqRegistration> Default for Registry<R> {
    fn default() -> Self {
        Self {
            slots: Vec::new(),
            leaves: Vec::new(),
            slot_of_key: FxHashMap::default(),
            slot_of_xmss_pubkey: FxHashMap::default(),
        }
    }
}

impl<R: PqRegistration> Registry<R> {
    pub(crate) fn from_ssz(bytes: &[u8]) -> Result<Self, DecomposeError> {
        let mut registry = Self::default();
        for registration in R::read_list(bytes)? {
            registry.push(registration);
        }
        Ok(registry)
    }

    /// How many registrations the list holds, and their size.
    pub(crate) fn records(&self) -> (usize, usize) {
        (self.slots.len(), R::SSZ_SIZE)
    }

    pub(crate) fn write_ssz<W: Write>(
        &self,
        start: usize,
        end: usize,
        w: &mut W,
    ) -> io::Result<()> {
        self.slots[start..end].iter().try_for_each(|registration| registration.write_ssz(w))
    }

    #[inline]
    pub(super) fn slot_count(&self) -> usize {
        self.slots.len()
    }

    #[inline]
    pub(super) fn slot(&self, slot: usize) -> R {
        self.slots[slot]
    }

    #[inline]
    pub(super) fn leaf(&self, slot: usize) -> B256 {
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

    fn push(&mut self, registration: R) {
        let slot = self.slots.len() as u32;
        self.slots.push(registration);
        self.leaves.push(registration.leaf());
        self.slot_of_key.insert(registration.key(), slot);
        self.index_xmss_pubkey(slot, &registration);
    }

    pub(super) fn promote(&mut self, appended: &[R], edits: &[(u32, R)]) {
        for &registration in appended {
            self.push(registration);
        }
        for &(slot, registration) in edits {
            self.overwrite(slot, registration);
        }
    }

    /// A public key may have moved to another slot already, whose entry stays.
    fn overwrite(&mut self, slot: u32, registration: R) {
        let old = std::mem::replace(&mut self.slots[slot as usize], registration);
        debug_assert!(old.key() == registration.key());
        self.leaves[slot as usize] = registration.leaf();
        if let Some(pubkey) = old.xmss_pubkey() &&
            self.slot_of_xmss_pubkey.get(pubkey) == Some(&slot)
        {
            self.slot_of_xmss_pubkey.remove(pubkey);
        }
        self.index_xmss_pubkey(slot, &registration);
    }

    fn index_xmss_pubkey(&mut self, slot: u32, registration: &R) {
        if let Some(pubkey) = registration.xmss_pubkey() {
            self.slot_of_xmss_pubkey.insert(*pubkey, slot);
        }
    }
}

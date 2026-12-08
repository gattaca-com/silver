use rustc_hash::FxHashMap;

use super::{
    finalized::Registry,
    group::RegistryGroup,
    record::{PqRegistration, XmssPubkey},
};
use crate::{
    B256,
    merkle::mix_in_length,
    progressive::ProgressiveHasher,
    ring::{Id, Reset, Slot},
    sparse::Edits,
};

/// Per-fork delta over a [`Registry`], in the slot space the base uses.
/// `appended` holds the creation content of new tail slots (`base_count + p`)
/// and is never mutated; an overwrite or a removal (`None`) goes through
/// `edits`, which keeps the winner-prefix drop in `rebase` safe.
///
/// `hasher` runs over the live leaves in slot order. An append extends it in
/// place; an overwrite or a removal marks it stale, and the next root rebuilds
/// it in O(slots). The live list survives a rebase unchanged, so the hasher
/// does too.
pub(crate) struct RegistryDelta<R: PqRegistration> {
    base_count: usize,
    appended: Vec<R>,
    edits: Edits<Option<R>>,
    live: usize,
    hasher: ProgressiveHasher,
    hasher_stale: bool,
}

impl<R: PqRegistration> Default for RegistryDelta<R> {
    fn default() -> Self {
        Self {
            base_count: 0,
            appended: Vec::new(),
            edits: Edits::default(),
            live: 0,
            hasher: ProgressiveHasher::new(),
            hasher_stale: false,
        }
    }
}

impl<R: PqRegistration> RegistryDelta<R> {
    pub(super) fn anchor_at(&mut self, base: &Registry<R>) {
        self.base_count = base.slot_count();
        self.live = base.live();
        self.rebuild_hasher(base);
    }

    #[inline]
    fn slot_count(&self) -> usize {
        self.base_count + self.appended.len()
    }

    #[inline]
    fn unedited(&self, base: &Registry<R>, slot: usize) -> Option<R> {
        debug_assert!(slot < self.slot_count());
        if slot < self.base_count {
            base.slot(slot)
        } else {
            Some(self.appended[slot - self.base_count])
        }
    }

    #[inline]
    fn slot(&self, base: &Registry<R>, slot: usize) -> Option<R> {
        match self.edits.get(slot) {
            Some(edited) => *edited,
            None => self.unedited(base, slot),
        }
    }

    fn rebuild_hasher(&mut self, base: &Registry<R>) {
        let mut hasher = ProgressiveHasher::new();
        let mut edits = self.edits.as_slice().iter().peekable();
        for slot in 0..self.slot_count() {
            let leaf = match edits.next_if(|(edited, _)| *edited as usize == slot) {
                Some((_, edited)) => edited.map(|registration| registration.leaf()),
                None if slot < self.base_count => base.slot(slot).map(|_| base.leaf(slot)),
                None => Some(self.appended[slot - self.base_count].leaf()),
            };
            if let Some(leaf) = leaf {
                hasher.push_chunk(leaf);
            }
        }
        self.hasher = hasher;
        self.hasher_stale = false;
    }

    /// Re-express `old` over the base `winner` is about to be promoted into.
    /// Reads `base` before that promotion.
    pub(super) fn rebase(&mut self, old: &Self, base: &Registry<R>, winner: &Self) {
        let new_count = winner.slot_count();
        let promoted = (new_count - old.base_count).min(old.appended.len());
        self.appended.clear();
        self.appended.extend_from_slice(&old.appended[promoted..]);
        self.base_count = new_count;
        self.edits.rebase_and_prune_from(&old.edits, &winner.edits, new_count as u32, |slot| {
            winner.unedited(base, slot as usize)
        });
        self.live = old.live;
        self.hasher = old.hasher;
        self.hasher_stale = old.hasher_stale;
    }

    pub(super) fn promote_into(&self, base: &mut Registry<R>) {
        debug_assert_eq!(base.slot_count(), self.base_count);
        for &registration in &self.appended {
            base.push(registration);
        }
        base.set_slots(self.edits.as_slice());
        debug_assert_eq!(base.live(), self.live);
    }
}

impl<R: PqRegistration> Reset for RegistryDelta<R> {
    fn reset(&mut self) {
        self.base_count = 0;
        self.appended.clear();
        self.edits.clear();
        self.live = 0;
        self.hasher = ProgressiveHasher::new();
        self.hasher_stale = false;
    }

    fn reset_from(&mut self, other: &Self) {
        self.base_count = other.base_count;
        self.appended.clone_from(&other.appended);
        self.edits.clone_from(&other.edits);
        self.live = other.live;
        self.hasher = other.hasher;
        self.hasher_stale = other.hasher_stale;
    }
}

/// Where the writer's fork registered each key and public key, on top of the
/// base's own maps. One instance serves every fork: it follows the last
/// committed fork and is rebuilt when a block builds elsewhere. An entry may
/// be stale (its slot since overwritten or emptied), so every hit is checked
/// against the slot.
pub(super) struct DeltaIndex<R: PqRegistration> {
    slot_of_key: FxHashMap<R::Key, u32>,
    slot_of_xmss_pubkey: FxHashMap<XmssPubkey, u32>,
    /// `None` while a fork is writing through it.
    pub(super) indexed: Option<Id<RegistryGroup<R>>>,
}

impl<R: PqRegistration> Default for DeltaIndex<R> {
    fn default() -> Self {
        Self {
            slot_of_key: FxHashMap::default(),
            slot_of_xmss_pubkey: FxHashMap::default(),
            indexed: None,
        }
    }
}

impl<R: PqRegistration> DeltaIndex<R> {
    /// In slot order, then the edits: a public key maps to whoever took it
    /// last.
    fn rebuild(&mut self, delta: &RegistryDelta<R>) {
        self.slot_of_key.clear();
        self.slot_of_xmss_pubkey.clear();
        for (slot, registration) in (delta.base_count as u32..).zip(&delta.appended) {
            self.slot_of_key.insert(registration.key(), slot);
            self.slot_of_xmss_pubkey.insert(*registration.xmss_pubkey(), slot);
        }
        for &(slot, edited) in delta.edits.as_slice() {
            if let Some(registration) = edited {
                self.slot_of_xmss_pubkey.insert(*registration.xmss_pubkey(), slot);
            }
        }
    }
}

#[derive(Clone, Copy)]
pub struct PqRegistryView<'a, R: PqRegistration> {
    base: &'a Registry<R>,
    delta: &'a RegistryDelta<R>,
}

impl<'a, R: PqRegistration> PqRegistryView<'a, R> {
    #[inline]
    pub(super) fn new(base: &'a Registry<R>, delta: &'a RegistryDelta<R>) -> Self {
        Self { base, delta }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.delta.live
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The SSZ list, in order.
    pub fn iter(self) -> impl Iterator<Item = R> + 'a {
        let Self { base, delta } = self;
        delta
            .edits
            .sweep(
                delta.base_count,
                delta.slot_count(),
                move |slot| base.slot(slot),
                move |slot| Some(delta.appended[slot - delta.base_count]),
            )
            .flatten()
    }

    #[inline]
    pub fn hash_root(&self) -> B256 {
        debug_assert!(!self.delta.hasher_stale);
        mix_in_length(&self.delta.hasher.root(), self.delta.live)
    }
}

pub struct PqRegistryWriteView<'a, R: PqRegistration> {
    base: &'a Registry<R>,
    fork: Slot<'a, RegistryGroup<R>>,
    index: &'a mut DeltaIndex<R>,
    parent: Option<Id<RegistryGroup<R>>>,
    index_claimed: bool,
}

impl<'a, R: PqRegistration> PqRegistryWriteView<'a, R> {
    #[inline]
    pub(super) fn new(
        base: &'a Registry<R>,
        fork: Slot<'a, RegistryGroup<R>>,
        index: &'a mut DeltaIndex<R>,
        parent: Option<Id<RegistryGroup<R>>>,
    ) -> Self {
        Self { base, fork, index, parent, index_claimed: false }
    }

    pub(super) fn commit(mut self) -> Id<RegistryGroup<R>> {
        if self.fork.hasher_stale {
            self.fork.rebuild_hasher(self.base);
        }
        // An unclaimed index that covered the parent covers this fork too: no
        // registration changed.
        let covered =
            self.index_claimed || (self.parent.is_some() && self.index.indexed == self.parent);
        let id = self.fork.commit();
        if covered {
            self.index.indexed = Some(id);
        }
        id
    }

    #[inline]
    pub fn reader(&self) -> PqRegistryView<'_, R> {
        PqRegistryView::new(self.base, &self.fork)
    }

    #[inline]
    pub fn hashed_reader(&mut self) -> PqRegistryView<'_, R> {
        if self.fork.hasher_stale {
            self.fork.rebuild_hasher(self.base);
        }
        self.reader()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.fork.live
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Claims the shared index for this fork. A fork dropped uncommitted
    /// leaves it unowned, so the next writer rebuilds it.
    fn claim_index(&mut self) {
        if self.index_claimed {
            return;
        }
        let indexed = self.index.indexed.take();
        if self.parent.is_none() || indexed != self.parent {
            self.index.rebuild(&self.fork);
        }
        self.index_claimed = true;
    }

    fn slot_of_key(&mut self, key: &R::Key) -> Option<u32> {
        self.claim_index();
        let holds_key = |slot: &u32| {
            self.fork.slot(self.base, *slot as usize).is_some_and(|held| held.key() == *key)
        };
        let forked = self.index.slot_of_key.get(key).copied().filter(holds_key);
        forked.or_else(|| self.base.slot_of_key(key).filter(holds_key))
    }

    /// The registrant's own registration does not count: it may be replaced
    /// by one with the same public key.
    pub fn is_xmss_pubkey_taken(&mut self, pubkey: &XmssPubkey, registrant: &R::Key) -> bool {
        if self.is_empty() {
            return false;
        }
        self.claim_index();
        let held_by_another = |slot: u32| {
            self.fork
                .slot(self.base, slot as usize)
                .is_some_and(|held| held.xmss_pubkey() == pubkey && held.key() != *registrant)
        };
        self.index.slot_of_xmss_pubkey.get(pubkey).copied().is_some_and(held_by_another) ||
            self.base.slot_of_xmss_pubkey(pubkey).is_some_and(held_by_another)
    }

    /// Overwrites the registrant's live registration in place, else appends.
    pub fn register(&mut self, registration: R) {
        match self.slot_of_key(&registration.key()) {
            Some(slot) => {
                self.fork.edits.merge_in_place(&[(slot, Some(registration))]);
                self.fork.hasher_stale = true;
                self.index.slot_of_xmss_pubkey.insert(*registration.xmss_pubkey(), slot);
            }
            None => {
                let slot = self.fork.slot_count() as u32;
                self.fork.appended.push(registration);
                self.fork.live += 1;
                if !self.fork.hasher_stale {
                    self.fork.hasher.push_chunk(registration.leaf());
                }
                self.index.slot_of_key.insert(registration.key(), slot);
                self.index.slot_of_xmss_pubkey.insert(*registration.xmss_pubkey(), slot);
            }
        }
    }

    pub fn remove(&mut self, key: &R::Key) {
        if self.is_empty() {
            return;
        }
        let Some(slot) = self.slot_of_key(key) else {
            return;
        };
        self.fork.edits.merge_in_place(&[(slot, None)]);
        self.fork.live -= 1;
        self.fork.hasher_stale = true;
    }
}

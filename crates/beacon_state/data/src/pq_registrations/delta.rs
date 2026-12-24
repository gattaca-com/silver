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
/// and is never mutated; every other write goes through `edits`, which keeps
/// the winner-prefix drop in `rebase` safe.
///
/// `hasher` runs over the leaves in slot order. A new registration extends it
/// in place; an overwrite marks it stale from that slot, and the next root
/// rebuilds it from the last checkpoint before it. The list survives a rebase
/// unchanged, so the hasher and its checkpoints do too.
pub(crate) struct RegistryDelta<R: PqRegistration> {
    base_count: usize,
    appended: Vec<R>,
    edits: Edits<R>,
    hasher: ProgressiveHasher,
    /// `checkpoints[i]` is the hasher over the slots before
    /// `(i + 1) * CHECKPOINT_SLOTS`. Valid below `stale_from`.
    checkpoints: Vec<ProgressiveHasher>,
    /// First slot changed since `hasher` was current, else `NOT_STALE`.
    stale_from: u32,
}

const CHECKPOINT_SLOTS: usize = if cfg!(test) { 4 } else { 1 << 14 };
const NOT_STALE: u32 = u32::MAX;

impl<R: PqRegistration> Default for RegistryDelta<R> {
    fn default() -> Self {
        Self {
            base_count: 0,
            appended: Vec::new(),
            edits: Edits::default(),
            hasher: ProgressiveHasher::new(),
            checkpoints: Vec::new(),
            stale_from: NOT_STALE,
        }
    }
}

impl<R: PqRegistration> RegistryDelta<R> {
    pub(super) fn anchor_at(&mut self, base: &Registry<R>) {
        self.base_count = base.slot_count();
        self.stale_from = 0;
        self.rebuild_hasher(base);
    }

    #[inline]
    fn slot_count(&self) -> usize {
        self.base_count + self.appended.len()
    }

    #[inline]
    fn unedited(&self, base: &Registry<R>, slot: usize) -> R {
        debug_assert!(slot < self.slot_count());
        if slot < self.base_count { base.slot(slot) } else { self.appended[slot - self.base_count] }
    }

    #[inline]
    fn read(&self, base: &Registry<R>, slot: usize) -> R {
        match self.edits.get(slot) {
            Some(edited) => *edited,
            None => self.unedited(base, slot),
        }
    }

    #[inline]
    fn is_hasher_stale(&self) -> bool {
        self.stale_from != NOT_STALE
    }

    #[inline]
    fn mark_stale_from(&mut self, slot: u32) {
        self.stale_from = self.stale_from.min(slot);
    }

    fn push(&mut self, registration: R) {
        self.appended.push(registration);
        if self.is_hasher_stale() {
            return;
        }
        self.hasher.push_chunk(registration.leaf());
        if self.slot_count().is_multiple_of(CHECKPOINT_SLOTS) {
            self.checkpoints.push(self.hasher);
        }
    }

    fn rebuild_hasher(&mut self, base: &Registry<R>) {
        debug_assert!(self.is_hasher_stale());
        self.checkpoints.truncate(self.stale_from as usize / CHECKPOINT_SLOTS);
        let start = self.checkpoints.len() * CHECKPOINT_SLOTS;
        let mut hasher = self.checkpoints.last().copied().unwrap_or_default();

        let edits = self.edits.as_slice();
        let first_edit = edits.partition_point(|(edited, _)| (*edited as usize) < start);
        let mut edits = edits[first_edit..].iter().peekable();
        for slot in start..self.slot_count() {
            let leaf = match edits.next_if(|(edited, _)| *edited as usize == slot) {
                Some((_, edited)) => edited.leaf(),
                None if slot < self.base_count => base.leaf(slot),
                None => self.appended[slot - self.base_count].leaf(),
            };
            hasher.push_chunk(leaf);
            if (slot + 1).is_multiple_of(CHECKPOINT_SLOTS) {
                self.checkpoints.push(hasher);
            }
        }
        self.hasher = hasher;
        self.stale_from = NOT_STALE;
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
        self.hasher = old.hasher;
        self.checkpoints.clone_from(&old.checkpoints);
        self.stale_from = old.stale_from;
    }

    pub(super) fn promote_into(&self, base: &mut Registry<R>) {
        debug_assert_eq!(base.slot_count(), self.base_count);
        base.promote(&self.appended, self.edits.as_slice());
    }
}

impl<R: PqRegistration> Reset for RegistryDelta<R> {
    fn reset(&mut self) {
        self.base_count = 0;
        self.appended.clear();
        self.edits.clear();
        self.hasher = ProgressiveHasher::new();
        self.checkpoints.clear();
        self.stale_from = NOT_STALE;
    }

    fn reset_from(&mut self, other: &Self) {
        self.base_count = other.base_count;
        self.appended.clone_from(&other.appended);
        self.edits.clone_from(&other.edits);
        self.hasher = other.hasher;
        self.checkpoints.clone_from(&other.checkpoints);
        self.stale_from = other.stale_from;
    }
}

/// Where the writer's fork registered each key and public key, on top of the
/// base's own maps. One instance serves every fork: it follows the last
/// committed fork and is rebuilt when a block builds elsewhere. A key keeps its
/// slot, but a public key's entry may be stale (its slot since overwritten), so
/// every such hit is checked against the slot.
pub(super) struct DeltaIndex<R: PqRegistration> {
    slot_of_key: FxHashMap<R::Key, u32>,
    slot_of_xmss_pubkey: FxHashMap<XmssPubkey, u32>,
    /// `None` while a fork is writing through it.
    indexed: Option<Id<RegistryGroup<R>>>,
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
    /// Takes the index for a fork rolled from `parent`. A fork dropped
    /// uncommitted leaves it unowned, so the next writer rebuilds it.
    fn claim(
        &mut self,
        parent: Option<Id<RegistryGroup<R>>>,
        base: &Registry<R>,
        delta: &RegistryDelta<R>,
    ) {
        let indexed = self.indexed.take();
        if parent.is_none() || indexed != parent {
            self.rebuild(base, delta);
        }
    }

    fn covers(&self, parent: Option<Id<RegistryGroup<R>>>) -> bool {
        parent.is_some() && self.indexed == parent
    }

    fn release_to(&mut self, committed: Id<RegistryGroup<R>>) {
        self.indexed = Some(committed);
    }

    pub(super) fn invalidate(&mut self) {
        self.indexed = None;
    }

    fn rebuild(&mut self, base: &Registry<R>, delta: &RegistryDelta<R>) {
        self.slot_of_key.clear();
        self.slot_of_xmss_pubkey.clear();
        let base_count = delta.base_count as u32;
        for (slot, registration) in
            delta.edits.as_slice().iter().take_while(|(slot, _)| *slot < base_count)
        {
            self.insert(*slot, registration);
        }
        for slot in delta.base_count..delta.slot_count() {
            self.insert(slot as u32, &delta.read(base, slot));
        }
    }

    fn insert(&mut self, slot: u32, registration: &R) {
        self.slot_of_key.insert(registration.key(), slot);
        if let Some(pubkey) = registration.xmss_pubkey() {
            self.slot_of_xmss_pubkey.insert(*pubkey, slot);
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
        self.delta.slot_count()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The SSZ list, in order.
    pub fn iter(self) -> impl Iterator<Item = R> + 'a {
        let Self { base, delta } = self;
        delta.edits.sweep(
            delta.base_count,
            0..delta.slot_count(),
            move |slot| base.slot(slot),
            move |slot| delta.appended[slot - delta.base_count],
        )
    }

    #[inline]
    pub fn hash_root(&self) -> B256 {
        debug_assert!(!self.delta.is_hasher_stale());
        mix_in_length(&self.delta.hasher.root(), self.len())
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

    pub(crate) fn commit(mut self) -> Id<RegistryGroup<R>> {
        if self.fork.is_hasher_stale() {
            self.fork.rebuild_hasher(self.base);
        }
        // An unclaimed index that covered the parent covers this fork too: no
        // registration changed.
        let covered = self.index_claimed || self.index.covers(self.parent);
        let id = self.fork.commit();
        if covered {
            self.index.release_to(id);
        }
        id
    }

    #[inline]
    pub fn reader(&self) -> PqRegistryView<'_, R> {
        PqRegistryView::new(self.base, &self.fork)
    }

    #[inline]
    pub fn hashed_reader(&mut self) -> PqRegistryView<'_, R> {
        if self.fork.is_hasher_stale() {
            self.fork.rebuild_hasher(self.base);
        }
        self.reader()
    }

    fn claim_index(&mut self) {
        if !self.index_claimed {
            self.index.claim(self.parent, self.base, &self.fork);
            self.index_claimed = true;
        }
    }

    fn slot_of_key(&mut self, key: &R::Key) -> Option<u32> {
        self.claim_index();
        self.index.slot_of_key.get(key).copied().or_else(|| self.base.slot_of_key(key))
    }

    /// The registrant's own registration does not count: it may be replaced
    /// by one with the same public key.
    pub(super) fn is_xmss_pubkey_taken(
        &mut self,
        pubkey: &XmssPubkey,
        registrant: &R::Key,
    ) -> bool {
        if self.fork.slot_count() == 0 {
            return false;
        }
        self.claim_index();
        let held_by_another = |slot: u32| {
            let held = self.fork.read(self.base, slot as usize);
            held.xmss_pubkey() == Some(pubkey) && held.key() != *registrant
        };
        self.index.slot_of_xmss_pubkey.get(pubkey).copied().is_some_and(held_by_another) ||
            self.base.slot_of_xmss_pubkey(pubkey).is_some_and(held_by_another)
    }

    pub fn get(&mut self, key: &R::Key) -> Option<R> {
        let slot = self.slot_of_key(key)?;
        Some(self.fork.read(self.base, slot as usize))
    }

    /// Ignored when another registrant holds the public key. Otherwise
    /// overwrites the registrant's registration in place, else adds it
    /// at the end of the list.
    pub fn register(&mut self, registration: R) {
        if let Some(pubkey) = registration.xmss_pubkey() &&
            self.is_xmss_pubkey_taken(pubkey, &registration.key())
        {
            return;
        }
        match self.slot_of_key(&registration.key()) {
            Some(slot) => {
                self.fork.edits.merge_in_place(&[(slot, registration)]);
                self.fork.mark_stale_from(slot);
                self.index.insert(slot, &registration);
            }
            None => {
                let slot = self.fork.slot_count() as u32;
                self.fork.push(registration);
                self.index.insert(slot, &registration);
            }
        }
    }
}

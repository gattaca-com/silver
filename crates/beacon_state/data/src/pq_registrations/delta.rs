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
/// the winner-prefix drop in `rebase` safe. Slots past `live` are stale.
///
/// `hasher` runs over the live leaves in slot order. A new registration
/// extends it in place; an overwrite or a removal marks it stale from that
/// slot, and the next root rebuilds it from the last checkpoint before it.
/// The live list survives a rebase unchanged, so the hasher and its
/// checkpoints do too.
pub(crate) struct RegistryDelta<R: PqRegistration> {
    base_count: usize,
    appended: Vec<R>,
    edits: Edits<R>,
    live: usize,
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
            live: 0,
            hasher: ProgressiveHasher::new(),
            checkpoints: Vec::new(),
            stale_from: NOT_STALE,
        }
    }
}

impl<R: PqRegistration> RegistryDelta<R> {
    pub(super) fn anchor_at(&mut self, base: &Registry<R>) {
        self.base_count = base.slot_count();
        self.live = base.live();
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
    fn live_slot(&self, base: &Registry<R>, slot: usize) -> Option<R> {
        (slot < self.live).then(|| self.read(base, slot))
    }

    #[inline]
    fn is_hasher_stale(&self) -> bool {
        self.stale_from != NOT_STALE
    }

    #[inline]
    fn mark_stale_from(&mut self, slot: u32) {
        self.stale_from = self.stale_from.min(slot);
    }

    fn push_live_leaf(&mut self, leaf: B256) {
        debug_assert!(!self.is_hasher_stale());
        self.hasher.push_chunk(leaf);
        if self.live.is_multiple_of(CHECKPOINT_SLOTS) {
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
        for slot in start..self.live {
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
        self.live = old.live;
        self.hasher = old.hasher;
        self.checkpoints.clone_from(&old.checkpoints);
        self.stale_from = old.stale_from;
    }

    pub(super) fn promote_into(&self, base: &mut Registry<R>) {
        debug_assert_eq!(base.slot_count(), self.base_count);
        base.promote(&self.appended, self.edits.as_slice(), self.live);
    }
}

impl<R: PqRegistration> Reset for RegistryDelta<R> {
    fn reset(&mut self) {
        self.base_count = 0;
        self.appended.clear();
        self.edits.clear();
        self.live = 0;
        self.hasher = ProgressiveHasher::new();
        self.checkpoints.clear();
        self.stale_from = NOT_STALE;
    }

    fn reset_from(&mut self, other: &Self) {
        self.base_count = other.base_count;
        self.appended.clone_from(&other.appended);
        self.edits.clone_from(&other.edits);
        self.live = other.live;
        self.hasher = other.hasher;
        self.checkpoints.clone_from(&other.checkpoints);
        self.stale_from = other.stale_from;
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

    /// `old` now names the fork that was `new`.
    pub(super) fn moved(&mut self, old: Id<RegistryGroup<R>>, new: Id<RegistryGroup<R>>) {
        self.forget(old);
        if self.indexed == Some(new) {
            self.indexed = Some(old);
        }
    }

    pub(super) fn forget(&mut self, dead: Id<RegistryGroup<R>>) {
        self.indexed.take_if(|indexed| *indexed == dead);
    }

    pub(super) fn invalidate(&mut self) {
        self.indexed = None;
    }

    /// The base's maps hold only its live slots, so every fork slot past them
    /// is indexed by its current value: a rebase may drop an edit that equals
    /// the stale value under it.
    fn rebuild(&mut self, base: &Registry<R>, delta: &RegistryDelta<R>) {
        self.slot_of_key.clear();
        self.slot_of_xmss_pubkey.clear();
        let base_live = base.live().min(delta.live) as u32;
        for (slot, registration) in
            delta.edits.as_slice().iter().take_while(|(slot, _)| *slot < base_live)
        {
            self.insert(*slot, registration);
        }
        for slot in base.live()..delta.live {
            self.insert(slot as u32, &delta.read(base, slot));
        }
    }

    fn insert(&mut self, slot: u32, registration: &R) {
        self.slot_of_key.insert(registration.key(), slot);
        self.slot_of_xmss_pubkey.insert(*registration.xmss_pubkey(), slot);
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
        delta.edits.sweep(
            delta.base_count,
            0..delta.live,
            move |slot| base.slot(slot),
            move |slot| delta.appended[slot - delta.base_count],
        )
    }

    #[inline]
    pub fn hash_root(&self) -> B256 {
        debug_assert!(!self.delta.is_hasher_stale());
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

    #[inline]
    pub fn len(&self) -> usize {
        self.fork.live
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn claim_index(&mut self) {
        if !self.index_claimed {
            self.index.claim(self.parent, self.base, &self.fork);
            self.index_claimed = true;
        }
    }

    fn slot_of_key(&mut self, key: &R::Key) -> Option<u32> {
        self.claim_index();
        let holds_key = |slot: &u32| {
            self.fork.live_slot(self.base, *slot as usize).is_some_and(|held| held.key() == *key)
        };
        let forked = self.index.slot_of_key.get(key).copied().filter(holds_key);
        forked.or_else(|| self.base.slot_of_key(key).filter(holds_key))
    }

    /// The registrant's own registration does not count: it may be replaced
    /// by one with the same public key.
    pub(super) fn is_xmss_pubkey_taken(
        &mut self,
        pubkey: &XmssPubkey,
        registrant: &R::Key,
    ) -> bool {
        if self.is_empty() {
            return false;
        }
        self.claim_index();
        let held_by_another = |slot: u32| {
            self.fork
                .live_slot(self.base, slot as usize)
                .is_some_and(|held| held.xmss_pubkey() == pubkey && held.key() != *registrant)
        };
        self.index.slot_of_xmss_pubkey.get(pubkey).copied().is_some_and(held_by_another) ||
            self.base.slot_of_xmss_pubkey(pubkey).is_some_and(held_by_another)
    }

    /// Ignored when another registrant holds the public key. Otherwise
    /// overwrites the registrant's live registration in place, else adds it
    /// at the end of the list.
    pub fn register(&mut self, registration: R) {
        if self.is_xmss_pubkey_taken(registration.xmss_pubkey(), &registration.key()) {
            return;
        }
        match self.slot_of_key(&registration.key()) {
            Some(slot) => {
                self.fork.edits.merge_in_place(&[(slot, registration)]);
                self.fork.mark_stale_from(slot);
                self.index.insert(slot, &registration);
            }
            None => self.push(registration),
        }
    }

    fn push(&mut self, registration: R) {
        let slot = self.fork.live as u32;
        if self.fork.live == self.fork.slot_count() {
            self.fork.appended.push(registration);
        } else {
            self.fork.edits.merge_in_place(&[(slot, registration)]);
        }
        self.fork.live += 1;
        if !self.fork.is_hasher_stale() {
            self.fork.push_live_leaf(registration.leaf());
        }
        self.index.insert(slot, &registration);
    }

    /// Moves the last registration into the removed one's slot, as the spec's
    /// `remove_*_pq_registration` does.
    pub fn remove(&mut self, key: &R::Key) {
        if self.is_empty() {
            return;
        }
        let Some(slot) = self.slot_of_key(key) else {
            return;
        };
        let last = self.fork.live as u32 - 1;
        if slot != last {
            let moved = self.fork.read(self.base, last as usize);
            self.fork.edits.merge_in_place(&[(slot, moved)]);
            self.index.insert(slot, &moved);
        }
        self.fork.live -= 1;
        self.fork.mark_stale_from(slot);
    }
}

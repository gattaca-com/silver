use super::sync_subcommittee::uses_next_sync_committee;
use crate::{
    ValidatorsView,
    merkle::B256,
    types::{SYNC_COMMITTEE_SIZE, SYNC_SUBCOMMITTEE_SIZE, Slot, SyncCommittee},
};

const UNRESOLVED: u32 = u32::MAX;

/// The two sync committees, their cached SSZ roots, and the current
/// committee's validator indices — one bundle because the period rotation
/// writes all five together. The rotation costs one committee hash (24 KB of
/// pubkeys): the promoted `next` brings its root with it.
pub struct SyncCommittees {
    current: SyncCommittee,
    next: SyncCommittee,
    /// Validator index per `current` pubkey, [`UNRESOLVED`] where unknown.
    indices: [u32; SYNC_COMMITTEE_SIZE],
    current_root: B256,
    next_root: B256,
}

// Manual, not derived: the derived `clone_from` would route through
// `clone()`, putting the two 24 KB committees on the stack — enough, layered
// under `decompose`, to overflow a test thread.
impl Clone for SyncCommittees {
    fn clone(&self) -> Self {
        let mut c = Self::default();
        c.clone_from(self);
        c
    }

    fn clone_from(&mut self, source: &Self) {
        self.current = source.current;
        self.next = source.next;
        self.indices = source.indices;
        self.current_root = source.current_root;
        self.next_root = source.next_root;
    }
}

impl Default for SyncCommittees {
    fn default() -> Self {
        let root = const { SyncCommittee::default_root() };
        Self {
            current: SyncCommittee::default(),
            next: SyncCommittee::default(),
            indices: [UNRESOLVED; SYNC_COMMITTEE_SIZE],
            current_root: root,
            next_root: root,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::SyncCommittee;

    #[test]
    fn default_committee_root_matches_recompute() {
        assert_eq!(SyncCommittee::default_root(), SyncCommittee::default().hash_root());
    }
}

impl SyncCommittees {
    /// Fill both committees in place (24 KB each never rides the stack), then
    /// re-derive the cached roots.
    pub(crate) fn fill_rehashing<R>(
        &mut self,
        fill: impl FnOnce(&mut SyncCommittee, &mut SyncCommittee) -> R,
    ) -> R {
        let result = fill(&mut self.current, &mut self.next);
        self.current_root = self.current.hash_root();
        self.next_root = self.next.hash_root();
        result
    }

    #[inline]
    pub fn current(&self) -> &SyncCommittee {
        &self.current
    }

    #[inline]
    pub fn next(&self) -> &SyncCommittee {
        &self.next
    }

    #[inline]
    pub fn indices(&self) -> &[u32; SYNC_COMMITTEE_SIZE] {
        &self.indices
    }

    /// Spec `compute_subnets_for_sync_committee` as a bitmask, for a message
    /// at `slot` checked against a state at `state_slot`.
    pub fn subnets_of(
        &self,
        state_slot: Slot,
        slot: Slot,
        validator: usize,
        validators: &ValidatorsView<'_>,
    ) -> u8 {
        if validator >= validators.count() {
            return 0;
        }
        let seat =
            |subnets: u8, position: usize| subnets | 1 << (position / SYNC_SUBCOMMITTEE_SIZE);
        if uses_next_sync_committee(state_slot, slot) {
            let pubkey = validators.pubkey(validator);
            (0..SYNC_COMMITTEE_SIZE)
                .filter(|&position| &self.next.pubkeys[position] == pubkey)
                .fold(0, seat)
        } else {
            (0..SYNC_COMMITTEE_SIZE)
                .filter(|&position| self.indices[position] as usize == validator)
                .fold(0, seat)
        }
    }

    #[inline]
    pub fn index_at(&self, position: usize) -> Option<u32> {
        Some(self.indices[position]).filter(|&index| index != UNRESOLVED)
    }

    #[inline]
    pub const fn unresolved() -> u32 {
        UNRESOLVED
    }

    #[inline]
    pub fn current_root(&self) -> B256 {
        self.current_root
    }

    #[inline]
    pub fn next_root(&self) -> B256 {
        self.next_root
    }

    pub(crate) fn set_indices(&mut self, indices: [u32; SYNC_COMMITTEE_SIZE]) {
        self.indices = indices;
    }

    /// `indices` addresses the freshly-promoted current committee (the old
    /// `next`), not `new_next`.
    pub(super) fn rotate(&mut self, new_next: &SyncCommittee, indices: [u32; SYNC_COMMITTEE_SIZE]) {
        self.current = self.next;
        self.current_root = self.next_root;
        self.next_root = new_next.hash_root();
        self.next = *new_next;
        self.indices = indices;
    }
}

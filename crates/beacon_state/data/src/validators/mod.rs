mod delta;
mod finalized;
mod pubkeys_file;
mod validator;

#[cfg(test)]
mod tests;

use delta::ValidatorsDelta;
pub use delta::{ValidatorsView, ValidatorsWriteView};
pub use finalized::{FinalizedValidators, ValidatorsDecodeError};
use flux_profiler::timed;
pub use pubkeys_file::PubkeysFile;
pub use validator::Validator;

use crate::{
    reanchor::reanchor_survivors,
    ring::{Id, Ring, RingGroup},
    tree::{TreeGroup, TreeView, ValidatorsHash},
    types::{HashFormat, SLOTS_RING_N},
};

/// A finalize moves the survivors' data entries but not their hash entries, so
/// one id cannot name both.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct ValidatorsId {
    data: Id<ValidatorsGroup>,
    hash: Id<TreeGroup<ValidatorsHash>>,
}

pub struct ValidatorsGroup {
    finalized: FinalizedValidators,
    deltas: Ring<Self>,
    hash: TreeGroup<ValidatorsHash>,
}

impl RingGroup for ValidatorsGroup {
    type Entry = ValidatorsDelta;
}

const LEAF_BATCH: usize = 1024;

impl ValidatorsGroup {
    #[timed]
    pub fn new(finalized: FinalizedValidators, format: HashFormat) -> Self {
        let n = finalized.validator_count();
        let leaves = (0..n)
            .step_by(LEAF_BATCH)
            .flat_map(|start| finalized.leaf_hashes(start..n.min(start + LEAF_BATCH)));
        let hash = TreeGroup::from_leaves(finalized.capacity(), n, leaves, format);
        Self { finalized, deltas: Ring::new(SLOTS_RING_N), hash }
    }

    #[inline]
    pub fn finalized(&self) -> &FinalizedValidators {
        &self.finalized
    }

    #[inline]
    pub fn view(&self, id: ValidatorsId) -> ValidatorsView<'_> {
        ValidatorsView::new(&self.finalized, self.deltas.get(id.data))
    }

    #[inline]
    pub fn hash_view(&self, id: ValidatorsId) -> TreeView<'_, ValidatorsHash> {
        self.hash.view(id.hash)
    }

    #[inline]
    pub fn roll_fresh(&mut self) -> ValidatorsWriteView<'_> {
        let Self { finalized, deltas, hash } = self;
        let mut fork = deltas.roll_fresh();
        fork.anchor_at(finalized);
        ValidatorsWriteView::new(finalized, fork, hash.roll_fresh())
    }

    #[inline]
    pub fn roll_from(&mut self, parent: ValidatorsId) -> ValidatorsWriteView<'_> {
        let Self { finalized, deltas, hash } = self;
        ValidatorsWriteView::new(
            finalized,
            deltas.roll_from(parent.data),
            hash.roll_from(parent.hash),
        )
    }

    pub(crate) fn replace(&mut self, old: ValidatorsId, new: ValidatorsId) {
        self.deltas.replace(old.data, new.data);
        self.hash.replace(old.hash, new.hash);
    }

    pub(crate) fn discard(&mut self, id: ValidatorsId) {
        self.deltas.discard(id.data);
        self.hash.discard(id.hash);
    }

    /// Runs before `winner` is promoted.
    fn reanchor(&mut self, survivor: Id<Self>, winner: Id<Self>) -> Id<Self> {
        let Self { finalized, deltas, .. } = self;
        let (mut fork, old, winner_delta) = deltas.roll_fresh_deriving(survivor, winner);
        fork.rebase_and_prune_from(old, finalized, winner_delta);
        fork.commit()
    }

    #[timed]
    pub fn finalize(
        &mut self,
        winner: ValidatorsId,
        survivors: &[ValidatorsId],
    ) -> Vec<ValidatorsId> {
        debug_assert!(survivors.contains(&winner), "winner must be among the survivors");
        let data_ids: Vec<_> = survivors.iter().map(|s| s.data).collect();
        self.deltas.free_outdated(&data_ids);

        let fresh = reanchor_survivors(survivors, |s| ValidatorsId {
            data: self.reanchor(s.data, winner.data),
            hash: s.hash,
        });

        let Self { finalized, deltas, hash } = self;
        deltas.get(winner.data).promote_into_base(finalized);

        hash.finalize(winner.hash, survivors, |s| s.hash);

        let fresh_data: Vec<_> = fresh.iter().map(|f| f.data).collect();
        deltas.free_outdated(&fresh_data);

        fresh
    }
}

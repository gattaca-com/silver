use parking_lot::Mutex;

use super::{
    delta::{QueueDelta, QueueView, QueueWriteView},
    finalized::{Queue, QueueItem},
};
use crate::{
    DecomposeError,
    reanchor::reanchor_survivors,
    ring::{Id, Reset, Ring, RingGroup},
    types::SLOTS_RING_N,
};

/// One isolated pending queue: its finalized base + a per-fork delta ring,
/// generic over the element `Q`. The four queues are distinct instantiations
/// (distinct ring-id types), bundled by [`PendingGroup`](super::PendingGroup).
/// Mirrors [`TreeGroup`](crate::TreeGroup); the growable finalized `Vec` is
/// read by the checkpoint-persist thread, so it's guarded by `persist_lock`.
pub struct QueueGroup<Q: QueueItem> {
    finalized: Queue<Q>,
    deltas: Ring<Self>,
    persist_lock: Mutex<()>,
    base_gloas: bool,
}

impl<Q: QueueItem> RingGroup for QueueGroup<Q> {
    type Entry = QueueDelta<Q>;
}

impl<Q: QueueItem> QueueGroup<Q> {
    /// The delta ring starts empty.
    pub(super) fn from_ssz(bytes: &[u8]) -> Result<Self, DecomposeError> {
        Ok(Self {
            finalized: Queue::from_ssz(bytes)?,
            deltas: Ring::new(SLOTS_RING_N),
            persist_lock: Mutex::new(()),
            base_gloas: false,
        })
    }

    /// Birth-shape flip for a post-gloas checkpoint: fresh forks anchor
    /// their hashers in the gloas shape from the start.
    pub(super) fn mark_gloas_base(&mut self) {
        self.base_gloas = true;
    }

    /// Run `f` over the finalized base under the promote barrier — the
    /// checkpoint encoder's (only) way in. Keep `f` to a bounded memcpy.
    #[inline]
    pub(crate) fn with_finalized_locked<R>(&self, f: impl FnOnce(&Queue<Q>) -> R) -> R {
        let _g = self.persist_lock.lock();
        f(&self.finalized)
    }

    #[inline]
    pub(super) fn view(&self, id: Id<Self>) -> QueueView<'_, Q> {
        QueueView::new(&self.finalized, self.deltas.get(id))
    }

    #[inline]
    pub(super) fn roll_fresh(&mut self) -> QueueWriteView<'_, Q> {
        let Self { finalized, deltas, base_gloas, .. } = self;
        let mut fork = deltas.roll_fresh();
        fork.rebuild_hasher(finalized, *base_gloas);
        QueueWriteView::new(finalized, fork)
    }

    #[inline]
    pub(super) fn roll_from(&mut self, parent: Id<Self>) -> QueueWriteView<'_, Q> {
        let Self { finalized, deltas, .. } = self;
        QueueWriteView::new(finalized, deltas.roll_from(parent))
    }

    pub(super) fn replace(&mut self, old: Id<Self>, new: Id<Self>) {
        self.deltas.replace(old, new);
    }

    pub(super) fn discard(&mut self, id: Id<Self>) {
        self.deltas.discard(id);
    }

    /// Re-anchor a survivor against the promoted `winner` into a fresh slot,
    /// pre-promote (so lock-free readers stay unblocked). `old_base_len` is the
    /// still-old base length, snapshotted before any promote.
    fn reanchor(
        &mut self,
        survivor: Id<Self>,
        winner: Id<Self>,
        old_base_len: usize,
    ) -> QueueWriteView<'_, Q> {
        let Self { finalized, deltas, .. } = self;
        let (mut fork, old, winner_delta) = deltas.roll_fresh_deriving(survivor, winner);
        fork.reset_from(old);
        fork.rebase(winner_delta, old_base_len);
        QueueWriteView::new(finalized, fork)
    }

    /// Re-anchor each survivor against the promoted `winner` into fresh slots
    /// (deduped for shared survivors), then promote the winner into the
    /// finalized base. Mirrors [`TreeGroup::finalize`](crate::TreeGroup).
    pub(super) fn finalize(&mut self, winner: Id<Self>, survivors: &[Id<Self>]) -> Vec<Id<Self>> {
        let old_base_len = self.finalized.len();
        debug_assert!(survivors.contains(&winner), "winner must be among the survivors");
        self.deltas.free_outdated(survivors);

        let fresh =
            reanchor_survivors(survivors, |s| self.reanchor(s, winner, old_base_len).commit());

        {
            let _g = self.persist_lock.lock();
            let winner_delta = self.deltas.get(winner);
            self.base_gloas |= winner_delta.hasher_is_gloas();
            winner_delta.promote_into(&mut self.finalized);
        }

        self.deltas.free_outdated(&fresh);

        fresh
    }
}

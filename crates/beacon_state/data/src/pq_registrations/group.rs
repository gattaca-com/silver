use flux_profiler::timed;
use parking_lot::Mutex;

use super::{
    delta::{DeltaIndex, PqRegistryView, PqRegistryWriteView, RegistryDelta},
    finalized::Registry,
    record::PqRegistration,
};
use crate::{
    reanchor::reanchor_survivors,
    ring::{Id, Ring, RingGroup},
    types::SLOTS_RING_N,
};

/// One registration list: its finalized base, a per-fork delta ring, and the
/// writer's lookup index over the fork it last committed. Owner-thread only,
/// apart from the checkpoint encoder, which reads the base under
/// `persist_lock`.
pub struct RegistryGroup<R: PqRegistration> {
    finalized: Registry<R>,
    deltas: Ring<Self>,
    index: DeltaIndex<R>,
    persist_lock: Mutex<()>,
}

impl<R: PqRegistration> RingGroup for RegistryGroup<R> {
    type Entry = RegistryDelta<R>;
}

impl<R: PqRegistration> RegistryGroup<R> {
    pub(super) fn new(finalized: Registry<R>) -> Self {
        Self {
            finalized,
            deltas: Ring::new(SLOTS_RING_N),
            index: DeltaIndex::default(),
            persist_lock: Mutex::new(()),
        }
    }

    #[inline]
    pub(crate) fn with_finalized_locked<T>(&self, f: impl FnOnce(&Registry<R>) -> T) -> T {
        let _g = self.persist_lock.lock();
        f(&self.finalized)
    }

    #[inline]
    pub(super) fn view(&self, id: Id<Self>) -> PqRegistryView<'_, R> {
        PqRegistryView::new(&self.finalized, self.deltas.get(id))
    }

    pub(super) fn roll_fresh(&mut self) -> PqRegistryWriteView<'_, R> {
        let Self { finalized, deltas, index, .. } = self;
        let mut fork = deltas.roll_fresh();
        fork.anchor_at(finalized);
        PqRegistryWriteView::new(finalized, fork, index, None)
    }

    #[inline]
    pub(super) fn roll_from(&mut self, parent: Id<Self>) -> PqRegistryWriteView<'_, R> {
        let Self { finalized, deltas, index, .. } = self;
        PqRegistryWriteView::new(finalized, deltas.roll_from(parent), index, Some(parent))
    }

    pub(crate) fn replace(&mut self, old: Id<Self>, new: Id<Self>) {
        self.deltas.replace(old, new);
        self.index.moved(old, new);
    }

    pub(crate) fn discard(&mut self, id: Id<Self>) {
        self.deltas.discard(id);
        self.index.forget(id);
    }

    fn reanchor(&mut self, survivor: Id<Self>, winner: Id<Self>) -> Id<Self> {
        let Self { finalized, deltas, .. } = self;
        let (mut fork, old, winner_delta) = deltas.roll_fresh_deriving(survivor, winner);
        fork.rebase(old, finalized, winner_delta);
        fork.commit()
    }

    #[timed]
    pub(crate) fn finalize(&mut self, winner: Id<Self>, survivors: &[Id<Self>]) -> Vec<Id<Self>> {
        debug_assert!(survivors.contains(&winner), "winner must be among the survivors");
        self.deltas.free_outdated(survivors);

        let fresh = reanchor_survivors(survivors, |s| self.reanchor(s, winner));

        {
            let Self { finalized, deltas, persist_lock, .. } = self;
            let _g = persist_lock.lock();
            deltas.get(winner).promote_into(finalized);
        }

        self.deltas.free_outdated(&fresh);
        self.index.invalidate();

        fresh
    }
}

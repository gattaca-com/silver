use std::{
    cell::UnsafeCell,
    ops::{Deref, DerefMut},
    sync::{self, Arc, atomic::Ordering},
};

use flux::communication::Seqlock;
use flux_profiler::timed;

use crate::{BeaconState, ForkWriter, StateId, StateReadView, StateView, SteppedState};

struct StateCell(UnsafeCell<BeaconState>);

// SAFETY: `BeaconStateOwner` is the only writer. Readers on other threads check
// the finalize counter after each read and drop torn results.
unsafe impl Sync for StateCell {}

impl StateCell {
    fn get(&self) -> &BeaconState {
        unsafe { &*self.0.get() }
    }

    /// Sound because the owner is the only writer and takes `&mut self`.
    #[allow(clippy::mut_from_ref)]
    fn get_mut(&self) -> &mut BeaconState {
        unsafe { &mut *self.0.get() }
    }
}

pub struct BeaconStateOwner {
    state: Arc<StateCell>,
    inner: Arc<Seqlock<ControlInner>>,
}

impl BeaconStateOwner {
    /// Readers see nothing until the first [`Self::publish_state_id`].
    pub fn new(state: BeaconState) -> Self {
        Self {
            state: Arc::new(StateCell(UnsafeCell::new(state))),
            inner: Arc::new(Seqlock::default()),
        }
    }

    #[doc(hidden)]
    pub fn empty_test(slot: u64) -> Self {
        Self::new(BeaconState::empty_test(slot))
    }

    #[doc(hidden)]
    pub fn published_empty_test(slot: u64) -> Self {
        let mut owner = Self::empty_test(slot);
        let anchor = owner.roll_fresh();
        owner.publish_state_id(anchor);
        owner
    }

    pub fn state(&self) -> &BeaconState {
        self.state.get()
    }

    /// A state equal to the finalized one, to build on.
    pub fn roll_fresh(&mut self) -> StateId {
        self.state.get_mut().roll_fresh()
    }

    pub fn fresh_fork_writer(&mut self) -> ForkWriter<'_> {
        self.state.get_mut().fresh_fork_writer()
    }

    /// An unpublished child of `parent`.
    #[timed]
    pub fn apply_block_view(&mut self, parent: StateId) -> ForkWriter<'_> {
        let s = self.state.get_mut();
        assert!(
            s.validators.finalized().validator_count() > 0,
            "apply_block_view: operating on empty finalized state",
        );
        s.fork_writer(parent)
    }

    /// `child` is the newest commit, off `stepped`'s current state.
    pub fn advance_stepped(&mut self, stepped: &mut SteppedState, child: StateId) {
        stepped.advance(self.state.get_mut(), child);
    }

    pub fn discard_stepped(&mut self, stepped: SteppedState) {
        stepped.discard(self.state.get_mut());
    }

    pub fn read_view(&self, state_id: StateId) -> StateView<'_> {
        self.state.get().read_view(state_id)
    }

    fn current_control(&self) -> ControlInner {
        self.inner.read_copy().map_or_else(|_| ControlInner::default(), |(value, _)| value)
    }

    /// Makes `state_id` the head that readers see. Its entries must not change
    /// afterwards.
    pub fn publish_state_id(&mut self, state_id: StateId) {
        let mut value = self.current_control();
        debug_assert!(value.finalize_version & 1 == 0, "publish inside a write window");
        value.state_id = Some(state_id);
        self.inner.write(&value);
    }

    /// Opens the finalize window: readers wait until the guard drops.
    pub fn write(&mut self) -> WriteGuard<'_> {
        let mut value = self.current_control();
        debug_assert!(value.finalize_version & 1 == 0, "nested finalize write window");
        value.finalize_version += 1;
        self.inner.write(&value);
        // Keeps the state mutations after the odd counter.
        sync::atomic::fence(Ordering::Release);

        value.finalize_version += 1;
        WriteGuard { beacon_state: self.state.get_mut(), value, inner: &self.inner }
    }

    pub fn reader(&self) -> BeaconStateReader {
        BeaconStateReader { state: self.state.clone(), inner: self.inner.clone() }
    }
}

#[derive(Clone)]
pub struct BeaconStateReader {
    state: Arc<StateCell>,
    inner: Arc<Seqlock<ControlInner>>,
}

impl BeaconStateReader {
    fn finalize_version(&self) -> Option<u64> {
        self.inner.read_copy().ok().map(|(control, _)| control.finalize_version)
    }

    /// Runs `reader` again when a finalize overlapped it. A publish does not
    /// disturb it: entries only change in a finalize. `None` until the first
    /// publish.
    #[timed]
    pub fn read<F, R>(&self, mut reader: F) -> Option<R>
    where
        F: FnMut(StateReadView<'_>) -> R,
    {
        self.read_state(|pin, state| reader(state.state_read_view(pin.state_id)))
    }

    pub(crate) fn read_state<R>(
        &self,
        mut reader: impl FnMut(PinnedState, &BeaconState) -> R,
    ) -> Option<R> {
        loop {
            let pin = self.pin()?;
            if let Some(result) = self.read_unless_finalized(pin, |state| reader(pin, state)) {
                return Some(result);
            }
        }
    }

    /// The published head, for several reads of the same state.
    pub fn pin(&self) -> Option<PinnedState> {
        loop {
            let Ok((control, _)) = self.inner.read_copy() else { return None };
            if control.finalize_version & 1 == 0 {
                let state_id = control.state_id?;
                return Some(PinnedState { state_id, finalize_version: control.finalize_version });
            }
            std::hint::spin_loop();
        }
    }

    /// `None` once a finalize has begun since `pin`: its state may be gone.
    pub fn read_pinned<R>(
        &self,
        pin: PinnedState,
        reader: impl FnOnce(StateReadView<'_>) -> R,
    ) -> Option<R> {
        self.read_state_at(pin, |state| reader(state.state_read_view(pin.state_id)))
    }

    pub(crate) fn read_state_at<R>(
        &self,
        pin: PinnedState,
        reader: impl FnOnce(&BeaconState) -> R,
    ) -> Option<R> {
        if !self.is_current(pin) {
            return None;
        }
        self.read_unless_finalized(pin, reader)
    }

    fn read_unless_finalized<R>(
        &self,
        pin: PinnedState,
        reader: impl FnOnce(&BeaconState) -> R,
    ) -> Option<R> {
        sync::atomic::fence(Ordering::Acquire);
        let result = reader(self.state.get());
        sync::atomic::fence(Ordering::Acquire);
        self.is_current(pin).then_some(result)
    }

    fn is_current(&self, pin: PinnedState) -> bool {
        self.finalize_version() == Some(pin.finalize_version)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PinnedState {
    state_id: StateId,
    finalize_version: u64,
}

pub struct WriteGuard<'a> {
    beacon_state: &'a mut BeaconState,
    value: ControlInner,
    inner: &'a Seqlock<ControlInner>,
}

impl<'a> Deref for WriteGuard<'a> {
    type Target = BeaconState;

    fn deref(&self) -> &Self::Target {
        self.beacon_state
    }
}

impl<'a> DerefMut for WriteGuard<'a> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.beacon_state
    }
}

impl<'a> WriteGuard<'a> {
    /// Published when the guard drops. The finalize moved the entries that the
    /// old head's ids name, so readers must never pair the two.
    pub fn set_state_id(&mut self, state_id: StateId) {
        self.value.state_id = Some(state_id);
    }
}

impl<'a> Drop for WriteGuard<'a> {
    fn drop(&mut self) {
        debug_assert!(self.value.finalize_version & 1 == 0, "staged close must be even");
        // Keeps the state mutations before the closing write.
        sync::atomic::fence(Ordering::Release);
        self.inner.write(&self.value);
    }
}

/// `finalize_version` is odd while a finalize runs; a publish leaves it as it
/// is.
#[derive(Clone, Copy, Default)]
struct ControlInner {
    state_id: Option<StateId>,
    finalize_version: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_reads_hold_across_publishes_and_end_at_a_finalize() {
        let mut owner = BeaconStateOwner::published_empty_test(64);
        let reader = owner.reader();
        let pin = reader.pin().unwrap();
        let slot = |view: StateReadView<'_>| view.slot.state().slot;

        let child = owner.roll_fresh();
        owner.publish_state_id(child);
        assert_eq!(reader.read_pinned(pin, slot), Some(64));

        drop(owner.write());
        assert_eq!(reader.read_pinned(pin, slot), None);
        assert!(reader.read_pinned(reader.pin().unwrap(), slot).is_some());
    }

    #[test]
    fn nothing_is_pinned_before_the_first_publish() {
        assert!(BeaconStateOwner::empty_test(64).reader().pin().is_none());
    }
}

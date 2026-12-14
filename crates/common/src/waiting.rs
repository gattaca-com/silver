use std::{hash::Hash, mem};

use fxhash::FxHashMap;

use crate::TRead;

/// Items pinned in a tcache until their blocker clears, bucketed by it. An
/// item waits for one blocker; a chain of waits is an unblock, then a park on
/// the next blocker. Duplicates and expiry are the owner's rules. Emptied
/// buckets are kept for later parks, so a steady state allocates nothing.
pub struct Waiting<Blocker, Meta, P = TRead> {
    blocked_on: FxHashMap<Blocker, Vec<Pending<Meta, P>>>,
    spare: SpareBuckets<Meta, P>,
    max_keys: usize,
}

pub struct Pending<Meta, P = TRead> {
    pub read: P,
    pub meta: Meta,
}

#[must_use]
pub enum Unblocked<Meta, P = TRead> {
    Ready(Pending<Meta, P>),
    /// The ring overwrote the bytes; the pin is already dropped.
    Lost(Meta),
}

/// An unblocked bucket, yielded in park order. It owns its items, so the
/// caller can park while it iterates.
#[must_use]
pub struct Released<Meta, P = TRead> {
    reversed: Vec<Pending<Meta, P>>,
}

impl<Meta, P: AsRef<TRead>> Iterator for Released<Meta, P> {
    type Item = Unblocked<Meta, P>;

    fn next(&mut self) -> Option<Unblocked<Meta, P>> {
        let pending = self.reversed.pop()?;
        Some(if pending.read.as_ref().is_live() {
            Unblocked::Ready(pending)
        } else {
            Unblocked::Lost(pending.meta)
        })
    }
}

impl<Blocker: Copy + Eq + Hash, Meta, P> Waiting<Blocker, Meta, P> {
    pub fn new(max_keys: usize) -> Self {
        assert!(max_keys > 0);
        let blocked_on = FxHashMap::with_capacity_and_hasher(max_keys, Default::default());
        Self { blocked_on, spare: SpareBuckets(Vec::with_capacity(max_keys)), max_keys }
    }

    /// False when a new blocker would pass `max_keys`.
    pub fn park(&mut self, blocker: Blocker, pending: Pending<Meta, P>) -> bool {
        if self.is_full() && !self.blocked_on.contains_key(&blocker) {
            return false;
        }
        let spare = &mut self.spare;
        self.blocked_on.entry(blocker).or_insert_with(|| spare.take()).push(pending);
        true
    }

    /// The bucket leaves the map first, so an item parked again on the same
    /// blocker while the caller iterates is not yielded. Hand it back to
    /// `recycle` once drained.
    pub fn unblock(&mut self, blocker: &Blocker) -> Released<Meta, P> {
        let mut reversed = self.blocked_on.remove(blocker).unwrap_or_default();
        reversed.reverse();
        Released { reversed }
    }

    /// Items not yet yielded are dropped.
    pub fn recycle(&mut self, released: Released<Meta, P>) {
        self.spare.keep(released.reversed);
    }

    pub fn discard(&mut self, blocker: &Blocker) {
        let released = self.unblock(blocker);
        self.recycle(released);
    }

    /// `trim` edits each bucket in place; a bucket it empties leaves the map.
    pub fn trim(&mut self, mut trim: impl FnMut(&Blocker, &mut Vec<Pending<Meta, P>>)) {
        let spare = &mut self.spare;
        self.blocked_on.retain(|blocker, bucket| {
            trim(blocker, bucket);
            if !bucket.is_empty() {
                return true;
            }
            spare.keep(mem::take(bucket));
            false
        });
    }

    /// Blockers with items waiting.
    pub fn len(&self) -> usize {
        self.blocked_on.len()
    }

    pub fn is_empty(&self) -> bool {
        self.blocked_on.is_empty()
    }

    /// A new blocker would pass `max_keys`.
    pub fn is_full(&self) -> bool {
        self.blocked_on.len() >= self.max_keys
    }

    pub fn waiting_on(&self, blocker: &Blocker) -> &[Pending<Meta, P>] {
        self.blocked_on.get(blocker).map_or(&[], Vec::as_slice)
    }

    /// Items can be replaced, not removed, so no bucket empties here.
    pub fn waiting_on_mut(&mut self, blocker: &Blocker) -> &mut [Pending<Meta, P>] {
        self.blocked_on.get_mut(blocker).map_or(&mut [], Vec::as_mut_slice)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Blocker, &[Pending<Meta, P>])> {
        self.blocked_on.iter().map(|(blocker, bucket)| (blocker, bucket.as_slice()))
    }
}

/// Sized for a bucket per key, so keeping one never reallocates.
struct SpareBuckets<Meta, P>(Vec<Vec<Pending<Meta, P>>>);

impl<Meta, P> SpareBuckets<Meta, P> {
    fn take(&mut self) -> Vec<Pending<Meta, P>> {
        self.0.pop().unwrap_or_default()
    }

    fn keep(&mut self, mut bucket: Vec<Pending<Meta, P>>) {
        if bucket.capacity() > 0 && self.0.len() < self.0.capacity() {
            bucket.clear();
            self.0.push(bucket);
        }
    }
}

#[cfg(test)]
mod tests;

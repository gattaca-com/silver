use std::hash::Hash;

use fxhash::FxHashMap;

use crate::TRead;

/// Items pinned in a tcache until their blocker clears, bucketed by it. An
/// item waits for one blocker; a chain of waits is an unblock, then a park on
/// the next blocker. Duplicates and expiry are the owner's rules.
pub struct Waiting<Blocker, Meta> {
    blocked_on: FxHashMap<Blocker, Vec<Pending<Meta>>>,
    max_keys: usize,
}

pub struct Pending<Meta> {
    pub read: TRead,
    pub meta: Meta,
}

#[must_use]
pub enum Unblocked<Meta> {
    Ready(Pending<Meta>),
    /// The ring overwrote the bytes; the pin is already dropped.
    Lost(Meta),
}

impl<Blocker: Copy + Eq + Hash, Meta> Waiting<Blocker, Meta> {
    pub fn new(max_keys: usize) -> Self {
        assert!(max_keys > 0);
        Self { blocked_on: FxHashMap::default(), max_keys }
    }

    /// False when a new blocker would pass `max_keys`.
    pub fn park(&mut self, blocker: Blocker, pending: Pending<Meta>) -> bool {
        let admitted =
            self.blocked_on.len() < self.max_keys || self.blocked_on.contains_key(&blocker);
        if admitted {
            self.blocked_on.entry(blocker).or_default().push(pending);
        }
        admitted
    }

    /// The bucket leaves the map first, so an item parked again on the same
    /// blocker while the caller iterates is not yielded.
    pub fn unblock(
        &mut self,
        blocker: &Blocker,
    ) -> impl Iterator<Item = Unblocked<Meta>> + use<Blocker, Meta> {
        let bucket = self.blocked_on.remove(blocker).unwrap_or_default();
        bucket.into_iter().map(|pending| {
            if pending.read.is_live() {
                Unblocked::Ready(pending)
            } else {
                Unblocked::Lost(pending.meta)
            }
        })
    }

    pub fn retain(&mut self, mut keep: impl FnMut(&Blocker, &Pending<Meta>) -> bool) {
        self.blocked_on.retain(|blocker, bucket| {
            bucket.retain(|pending| keep(blocker, pending));
            !bucket.is_empty()
        });
    }

    pub fn waiting_on(&self, blocker: &Blocker) -> &[Pending<Meta>] {
        self.blocked_on.get(blocker).map_or(&[], Vec::as_slice)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&Blocker, &[Pending<Meta>])> {
        self.blocked_on.iter().map(|(blocker, bucket)| (blocker, bucket.as_slice()))
    }
}

#[cfg(test)]
mod tests;

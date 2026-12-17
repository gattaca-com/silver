use std::sync::atomic::Ordering;

use super::{PRODUCER_EMITTER, TCacheCounters, TCacheRead, TCacheRef};

const NONE: u64 = u64::MAX;
const UNRESOLVED: u8 = u8::MAX;

/// A logical emitter. A stamp orders reads only within its own spine queue.
#[derive(Clone, Copy)]
struct Floor {
    bound: u64,
    // A snapshot can only be applied once this queue has subsequently run empty.
    pending: u64,
    heard: bool,
}

impl Floor {
    fn new(bound: u64) -> Self {
        Self { bound, pending: NONE, heard: false }
    }

    fn advance(&mut self, floor: u64) {
        self.bound = if self.bound == NONE { floor } else { self.bound.max(floor) };
    }

    fn pass(&mut self, drained: bool, snapshot: impl FnOnce() -> u64) {
        if drained && self.pending != NONE {
            self.advance(self.pending);
            self.pending = NONE;
        }
        if self.pending == NONE && !self.heard {
            let tail = snapshot();
            if tail == NONE {
                self.bound = NONE;
            } else if self.bound == NONE || tail > self.bound {
                self.pending = tail;
            }
        }
        self.heard = false;
    }
}

/// A physical emitter (producer or forwarding consumer). Queue zero is the
/// ordinary, jointly drained input. Independently scheduled queues opt in at
/// open, before *any* input can advance the tail.
struct Emitter {
    name: &'static str,
    slot: u8,
    default: Floor,
    mask: u64,
    queues: Box<[Floor]>,
}

impl Emitter {
    fn new(name: &'static str, slot: u8, bound: u64) -> Self {
        Self { name, slot, default: Floor::new(bound), mask: 0, queues: Box::default() }
    }
}

/// The tail never passes the lowest bound. Fold the additional queues into
/// one conservative limit once per pass, not at every acquisition.
pub(super) struct Bounds {
    own: u8,
    emitters: Vec<Emitter>,
    claims_seen: u64,
    queued_limit: u64,
}

impl Bounds {
    pub(super) fn new(own: usize, tail: u64) -> Self {
        let producer = Emitter::new("", PRODUCER_EMITTER, tail);
        Self { own: own as u8, emitters: vec![producer], claims_seen: 0, queued_limit: NONE }
    }

    pub(super) fn declare(&mut self, cache: TCacheRef, name: &'static str, tail: u64) {
        let slot = cache.consumer_index(name).map_or(UNRESOLVED, |slot| slot as u8);
        self.emitters.push(Emitter::new(name, slot, if slot == UNRESOLVED { NONE } else { tail }));
        self.claims_seen = cache.head().claims.load(Ordering::Acquire);
    }

    pub(super) fn split(&mut self, name: &'static str, mask: u64, tail: u64) {
        assert!(mask != 0 && mask & 1 == 0);
        let e = self.emitters.iter_mut().find(|e| e.name == name).expect("undeclared source");
        assert_eq!(e.mask, 0);
        e.mask = mask;
        let initial = if e.slot == UNRESOLVED { NONE } else { tail };
        e.queues =
            vec![Floor::new(initial); (64 - mask.leading_zeros()) as usize].into_boxed_slice();
        self.queued_limit = self.queued_limit.min(initial);
    }

    /// Re-acquisitions can carry older stamps. Only raise the bound within
    /// the corresponding (physical emitter, queue) pair.
    pub(super) fn note(&mut self, cache: TCacheRef, read: TCacheRead, tail: u64) -> bool {
        if read.emitter == self.own {
            return true;
        }
        // A forwarder can close and reclaim the very same slot between
        // passes. Check its generation before trusting even a known slot.
        // Producer stamps (the high-volume path) need no claims load.
        if read.emitter != PRODUCER_EMITTER {
            self.resolve(cache, tail);
        }
        let Some(e) = self.emitters.iter_mut().find(|e| e.slot == read.emitter) else {
            TCacheCounters::UndeclaredEmitter.inc();
            let mut spare = Emitter::new("", read.emitter, read.floor);
            spare.default.heard = true;
            self.emitters.push(spare);
            return false;
        };
        let floor = if read.queue == 0 || (e.name.is_empty() && e.slot != PRODUCER_EMITTER) {
            &mut e.default
        } else {
            assert_ne!(e.mask & (1 << read.queue), 0, "undeclared TCache queue");
            let floor = &mut e.queues[read.queue as usize];
            if floor.bound == NONE {
                self.queued_limit = self.queued_limit.min(read.floor);
            }
            floor
        };
        floor.advance(read.floor);
        floor.heard = true;
        true
    }

    /// A named forwarder can reopen on a new slot or with a lower tail.
    /// Restart all of its queue bounds conservatively at the reader's tail.
    fn resolve(&mut self, cache: TCacheRef, tail: u64) {
        let claims = cache.head().claims.load(Ordering::Acquire);
        if claims == self.claims_seen {
            return;
        }
        self.claims_seen = claims;
        for e in self.emitters.iter_mut().filter(|e| !e.name.is_empty()) {
            e.slot = cache.consumer_index(e.name).map_or(UNRESOLVED, |slot| slot as u8);
            e.default = Floor::new(if e.slot == UNRESOLVED { NONE } else { tail });
            if e.mask != 0 {
                e.queues.fill(e.default);
                self.queued_limit = self.queued_limit.min(e.default.bound);
            }
        }
    }

    pub(super) fn limit(&self) -> u64 {
        self.emitters.iter().fold(self.queued_limit, |limit, e| limit.min(e.default.bound))
    }

    pub(super) fn pass(&mut self, cache: TCacheRef, undrained: u64, tail: u64) {
        self.resolve(cache, tail);
        self.queued_limit = NONE;
        for e in &mut self.emitters {
            if e.slot == UNRESOLVED {
                continue;
            }
            // One acquire load serves all idle queues of this physical source.
            let mut sample = None;
            let mut snapshot = || {
                *sample.get_or_insert_with(|| {
                    if e.slot == PRODUCER_EMITTER {
                        cache.producer_floor()
                    } else {
                        cache.tail_of(e.slot as usize)
                    }
                })
            };
            e.default.pass(undrained & 1 == 0, &mut snapshot);
            let mut mask = e.mask;
            while mask != 0 {
                let i = mask.trailing_zeros();
                let floor = &mut e.queues[i as usize];
                floor.pass(undrained & (1 << i) == 0, &mut snapshot);
                self.queued_limit = self.queued_limit.min(floor.bound);
                mask &= mask - 1;
            }
        }
    }
}

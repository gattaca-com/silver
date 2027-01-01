use std::collections::VecDeque;

use bytes::Bytes;
use silver_common::{
    TCache, TCacheId, TCacheProducer, TCacheRead, TProducer, TRead, TReadMode, TReservation,
    test_util::TestReader,
};
use silver_relay_pool::{Deliveries, Refused, RelayPool, Reservation, Retained, Ticket};

use super::{Row, Stats};

pub trait Store {
    type Pending;
    type Cached;
    type Writer;
    fn begin(&mut self, now: u64, stats: &mut Stats);
    fn end(&mut self) {}
    fn write(&mut self, row: Row, fill: impl FnOnce(&mut [u8])) -> Result<Self::Pending, Refused>;
    fn approve(&mut self, frame: Self::Pending) -> Option<Self::Cached>;
    fn reject(&mut self, frame: Self::Pending);
    fn send(&mut self, frame: &Self::Cached, len: usize) -> Option<Bytes>;
    fn retained(&self, frame: &Self::Cached, check: impl FnOnce(&[u8])) -> bool;
    fn reserve(&mut self, len: usize) -> Result<Self::Writer, Refused>;
    fn abort(&mut self, writer: Self::Writer);
    fn sample(&self, _stats: &mut Stats) {}
    fn finish(&mut self) {}
}

pub struct Ring {
    producer: TProducer,
    validator: TestReader,
    cache: TestReader,
    network: TestReader,
}

impl Ring {
    pub fn new(cap: usize) -> Self {
        // This private ring only borrows the ID. Reproduce the old relay
        // forwarding graph independently of the node's current TCache routes.
        const ID: TCacheId = TCacheId::ControlProcessing;
        const VALIDATOR: &str = "replay_validator";
        const CACHE: &str = "replay_cache";
        let producer = TCache::producer(ID, cap);
        let ring = producer.cache_ref();
        let validator = TestReader::single(ring, VALIDATOR, TReadMode::Sliding).unwrap();
        let mut cache = TestReader::single(ring, CACHE, TReadMode::SlidingManualFree).unwrap();
        cache.declare_names(ID, &[VALIDATOR]);
        let mut network = TestReader::single(ring, "replay_network", TReadMode::Strict).unwrap();
        network.declare_names(ID, &[CACHE]);
        Self { producer, validator, cache, network }
    }
}

pub enum Ingress {
    Peer(TRead),
    Local(TCacheRead),
}

impl Store for Ring {
    type Pending = Ingress;
    type Cached = TRead;
    type Writer = TReservation;

    fn begin(&mut self, _now: u64, _stats: &mut Stats) {
        self.producer.loop_start();
    }

    fn end(&mut self) {
        self.validator.free();
        self.cache.free();
        self.network.free();
    }

    fn write(&mut self, row: Row, fill: impl FnOnce(&mut [u8])) -> Result<Ingress, Refused> {
        let read = self.producer.write_with(row.len, fill).ok_or(Refused::Bytes)?;
        Ok(if row.kind == super::LOCAL {
            Ingress::Local(read)
        } else {
            Ingress::Peer(self.validator.acquire(read))
        })
    }

    fn approve(&mut self, frame: Ingress) -> Option<Self::Cached> {
        let pin = match frame {
            Ingress::Local(read) => self.cache.acquire(read),
            Ingress::Peer(pin) if pin.is_live() => self.cache.acquire(pin.to_read()),
            Ingress::Peer(_) => return None,
        };
        pin.is_live().then_some(pin)
    }

    fn reject(&mut self, frame: Ingress) {
        drop(frame);
    }

    fn send(&mut self, frame: &Self::Cached, len: usize) -> Option<Bytes> {
        let pin = self.network.acquire_strict(frame.to_read())?;
        Some(Bytes::from_owner(pin.with_range(0, len).unwrap()))
    }

    fn retained(&self, frame: &Self::Cached, check: impl FnOnce(&[u8])) -> bool {
        if !frame.is_live() {
            return false;
        }
        check(frame.buffer().unwrap().0);
        true
    }

    fn reserve(&mut self, len: usize) -> Result<TReservation, Refused> {
        self.producer.reserve(len, false).ok_or(Refused::Bytes)
    }

    fn abort(&mut self, writer: TReservation) {
        self.producer.abort(writer);
    }
}

pub struct Pooled {
    pool: RelayPool,
    network: Deliveries,
    cap: usize,
    now: u64,
    timeout: u64,
    staged: VecDeque<(u64, Ticket)>,
}

impl Pooled {
    pub fn new(cap: usize, descriptors: usize) -> Self {
        let pool = RelayPool::new(cap, descriptors);
        // Longer than the slowest synthetic validator (11s).
        let timeout = std::env::var("VERDICT_TIMEOUT_MS")
            .map_or(12000, |s| s.parse::<u64>().unwrap()) *
            super::MS;
        Self { network: pool.deliveries(), pool, cap, now: 0, timeout, staged: VecDeque::new() }
    }
}

impl Store for Pooled {
    type Pending = Ticket;
    type Cached = Retained;
    type Writer = Reservation;

    fn begin(&mut self, now: u64, stats: &mut Stats) {
        self.now = now;
        while let Some(&(deadline, ticket)) = self.staged.front() &&
            deadline <= now
        {
            self.staged.pop_front();
            stats.timeouts += usize::from(self.pool.reject(ticket));
        }
    }

    fn write(&mut self, row: Row, fill: impl FnOnce(&mut [u8])) -> Result<Ticket, Refused> {
        let ticket = self.pool.write_with(row.len, fill)?;
        if row.kind != super::LOCAL {
            self.staged.push_back((self.now.saturating_add(self.timeout), ticket));
        }
        Ok(ticket)
    }

    fn approve(&mut self, frame: Ticket) -> Option<Retained> {
        self.pool.approve(frame)
    }

    fn reject(&mut self, frame: Ticket) {
        self.pool.reject(frame); // May have already expired.
    }

    fn send(&mut self, frame: &Retained, _len: usize) -> Option<Bytes> {
        self.network.claim(frame.ticket())
    }

    fn retained(&self, frame: &Retained, check: impl FnOnce(&[u8])) -> bool {
        check(self.network.claim_owner(frame.ticket()).expect("unexpired relay").as_ref());
        true
    }

    fn reserve(&mut self, len: usize) -> Result<Reservation, Refused> {
        self.pool.reserve(len)
    }

    fn abort(&mut self, writer: Reservation) {
        drop(writer);
    }

    fn sample(&self, stats: &mut Stats) {
        stats.peak_charged = stats.peak_charged.max(self.pool.used());
        stats.peak_descriptors = stats.peak_descriptors.max(self.pool.outstanding());
        if stats.snapshot_needed {
            stats.free_at_fragmentation = self.cap - self.pool.used();
            stats.hole_at_fragmentation = self.pool.largest_free();
            stats.snapshot_needed = false;
        }
    }

    fn finish(&mut self) {
        self.pool.reclaim();
        assert_eq!(self.pool.outstanding(), 0);
        assert_eq!(self.pool.used(), 0);
        assert_eq!(self.pool.largest_free(), self.cap);
    }
}

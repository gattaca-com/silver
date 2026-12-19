//! One producer and one Network cursor per process-local send queue.
use std::{
    cmp::Reverse,
    collections::BinaryHeap,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Instant,
};

use bytes::Bytes;
use silver_common::{
    CacheFrameError, CacheFrameRef, CacheFrameWriter, RelayFrame, SLOTS_PER_EPOCH,
};

use crate::{Claim, Deliveries, QUANTUM, Refused, RelayPool, Retained, Ticket};

#[derive(Default)]
struct Progress {
    processed: AtomicUsize,
    gap: AtomicBool,
}

/// Network's lookup tables. Clones share a **single** consumer cursor.
/// Create a new writer and tables when replacing the send queue.
#[derive(Clone)]
pub struct GossipDeliveries {
    tables: [(u64, Deliveries); 3],
    progress: Arc<Progress>,
}

impl GossipDeliveries {
    /// Claim one independent send. Stale, pending and foreign tickets fail
    /// closed.
    pub fn claim_owner(&self, ticket: Ticket) -> Option<Claim> {
        self.tables.iter().find(|(id, _)| *id == ticket.instance)?.1.claim_owner(ticket)
    }

    /// Share one claim across slices of the same frame.
    pub fn claim(&self, ticket: Ticket) -> Option<Bytes> {
        self.claim_owner(ticket).map(Bytes::from_owner)
    }

    /// Report an exclusive queue position after every preceding item has
    /// been claimed or declined. Existing claims remain valid across
    /// retirement.
    pub fn complete_through(&self, end: usize) {
        self.progress.processed.store(end, Ordering::Release);
    }

    /// Signal an overrun so Control can retry partial column announcements.
    pub fn report_gap(&self) {
        self.progress.gap.store(true, Ordering::Release);
    }
}

// A frame may be sent repeatedly from the cache, or never get a
// recipient. Keep one entry per descriptor, independent of fanout.
#[derive(Default)]
struct Handoff {
    serial: u64,
    end: usize,
    retired: Option<Retained>,
}

/// Control-owned storage. Inbound pressure cannot consume local or control
/// capacity. Local traffic may borrow unused inbound space.
pub struct GossipWriter {
    inbound: RelayPool,
    local: RelayPool,
    controls: RelayPool,
    sequence: u64,
    progress: Arc<Progress>,
    handoffs: Box<[Handoff]>,
    unsealed: Vec<usize>,
    // Cache rotation order can differ from the last use of each frame.
    waiting: BinaryHeap<Reverse<(usize, usize)>>,
}

impl GossipWriter {
    /// Allocate two payload budgets of `capacity` bytes, one for inbound
    /// and one split 7:1 between local messages and transient controls.
    /// The descriptor tables and allocator bookkeeping are separate.
    ///
    /// # Panics
    /// Requires at least eight allocation quanta.
    pub fn new(capacity: usize) -> Self {
        Self::for_validators(capacity, 0)
    }

    /// Size the inbound table for a slot of attestations across all subnets
    /// in addition to the base budget for other traffic. Use the checkpoint
    /// validator count used to size the Spine queues. Duties can change the
    /// subscribed subnets after startup. Payload budgets match [Self::new].
    ///
    /// # Panics
    /// Requires at least eight allocation quanta.
    pub fn for_validators(capacity: usize, validator_count: usize) -> Self {
        const { assert!(silver_common::MIN_GOSSIP_POOL_SIZE == 8 * QUANTUM) }
        assert!(capacity >= silver_common::MIN_GOSSIP_POOL_SIZE);
        let controls = (capacity / 8 / QUANTUM) * QUANTUM;
        let arena = |bytes: usize, max: usize| RelayPool::new(bytes, max.min(bytes / QUANTUM));
        let votes_per_slot = validator_count.div_ceil(SLOTS_PER_EPOCH as usize);
        let inbound = arena(capacity, 32_768 + votes_per_slot);
        let local = arena(capacity - controls, 16384);
        let controls = arena(controls, 16384);
        // A stalled Network can leave one retirement per descriptor.
        let descriptors = inbound.free.len() + local.free.len() + controls.free.len();
        Self {
            inbound,
            local,
            controls,
            sequence: 0,
            progress: Arc::default(),
            handoffs: (0..descriptors).map(|_| Handoff::default()).collect(),
            unsealed: Vec::with_capacity(descriptors),
            waiting: BinaryHeap::with_capacity(descriptors),
        }
    }

    /// Obtain the matching Network lookup tables before attaching tiles.
    pub fn deliveries(&self) -> GossipDeliveries {
        GossipDeliveries {
            tables: [&self.inbound, &self.local, &self.controls]
                .map(|p| (p.instance, p.deliveries())),
            progress: self.progress.clone(),
        }
    }

    /// Number of successful transient encodes, independent of descriptor reuse.
    pub fn next_seq(&self) -> u64 {
        self.sequence
    }

    /// Stage an inbound relay. Use the same monotonic clock for all deadlines
    /// and expiry.
    pub fn stage_inbound(
        &mut self,
        len: usize,
        deadline: u64,
        encode: impl FnOnce(&mut [u8]),
    ) -> Result<RelayFrame, Refused> {
        let ticket = self.inbound.write_with(len, encode)?;
        assert!(self.inbound.set_deadline(ticket, deadline));
        Ok(ticket.into())
    }

    /// Stage a local publication, borrowing inbound space only if the
    /// protected reservation failed. The encoder runs at most once.
    pub fn stage_local(
        &mut self,
        len: usize,
        deadline: u64,
        encode: impl FnOnce(&mut [u8]),
    ) -> Result<RelayFrame, Refused> {
        let Ok(mut loan) = self.local.reserve(len) else {
            return self.stage_inbound(len, deadline, encode);
        };
        encode(loan.buffer_mut());
        let ticket = self.local.commit(loan).ok().expect("local loan");
        assert!(self.local.set_deadline(ticket, deadline));
        Ok(ticket.into())
    }

    fn pending_pool(&mut self, ticket: Ticket) -> &mut RelayPool {
        if self.local.instance == ticket.instance { &mut self.local } else { &mut self.inbound }
    }

    /// Publish the original allocation. Duplicate and late decisions return
    /// None.
    pub fn approve(&mut self, ticket: Ticket) -> Option<Retained> {
        let owner = self.pending_pool(ticket).approve(ticket)?;
        self.open(ticket);
        Some(owner)
    }

    /// Release a still-pending frame, ignoring a duplicate or foreign decision.
    pub fn reject(&mut self, ticket: Ticket) -> bool {
        self.pending_pool(ticket).reject(ticket)
    }

    /// Recover abandoned validations. Approved frames have no deadline.
    pub fn expire_pending(&mut self, now: u64) -> usize {
        self.inbound.expire_pending(now) + self.local.expire_pending(now)
    }

    /// Publish a transient control frame for any number of sends in this pass.
    /// Call `finish_pass` after the last enqueue, including on zero recipients.
    pub fn write_with(
        &mut self,
        len: usize,
        encode: impl FnOnce(&mut [u8]),
    ) -> Result<RelayFrame, Refused> {
        let ticket = self.controls.write_with(len, encode)?;
        Ok(self.publish(ticket))
    }

    fn publish(&mut self, ticket: Ticket) -> RelayFrame {
        let owner = self.controls.approve(ticket).expect("fresh control");
        self.open(ticket);
        self.retire(owner);
        self.sequence = self.sequence.checked_add(1).expect("send id exhausted");
        RelayFrame { ticket, seq: self.sequence }
    }

    fn index(&self, ticket: Ticket) -> Option<usize> {
        let mut base = 0;
        for pool in [&self.inbound, &self.local, &self.controls] {
            let slots = pool.pending.len();
            if pool.instance == ticket.instance {
                return (ticket.index < slots).then(|| base + ticket.index);
            }
            base += slots;
        }
        None
    }

    fn open(&mut self, ticket: Ticket) {
        let index = self.index(ticket).expect("writer owns newly approved frame");
        let entry = &mut self.handoffs[index];
        debug_assert!(entry.retired.is_none());
        entry.serial = ticket.serial;
        entry.end = 0;
    }

    /// Record the exclusive position returned by a successful enqueue.
    /// Call for every recipient, including IWANT replies, before sealing
    /// the pass. Foreign and stale tickets cannot delay a replacement.
    pub fn record_send(&mut self, ticket: Ticket, end: usize) {
        if let Some(index) = self.index(ticket) {
            let entry = &mut self.handoffs[index];
            if entry.serial == ticket.serial {
                entry.end = entry.end.max(end);
            }
        }
    }

    /// Stop issuing sends for this cache entry. Preserve access through
    /// its last queued recipient, including when replacing a duplicate ID.
    /// A foreign owner is dropped immediately.
    pub fn retire(&mut self, owner: Retained) {
        let Some(index) = self.index(owner.ticket()) else { return };
        let entry = &mut self.handoffs[index];
        debug_assert!(entry.retired.is_none());
        entry.retired = Some(owner);
        self.unsealed.push(index);
    }

    /// Seal all transient and evicted owners after the last enqueue.
    /// Use zero when every send used [Self::record_send]. A caller without
    /// per-send positions can supply a conservative exclusive upper bound
    /// for all frames retiring this pass. Only Network's post-handler cursor
    /// permits closing queued frames. Unsent frames close immediately.
    pub fn finish_pass(&mut self, upper_bound: usize) {
        if self.unsealed.is_empty() {
            return;
        }
        let done = self.progress.processed.load(Ordering::Acquire);
        for index in self.unsealed.drain(..) {
            let entry = &mut self.handoffs[index];
            let end = entry.end.max(upper_bound);
            if end <= done {
                entry.retired = None;
            } else {
                self.waiting.push(Reverse((end, index)));
            }
        }
        self.release_completed(done);
    }

    fn release_completed(&mut self, done: usize) {
        while let Some(&Reverse((end, index))) = self.waiting.peek() {
            if end > done {
                break;
            }
            self.waiting.pop();
            self.handoffs[index].retired = None;
        }
    }

    /// Drain completed handoffs and final releases, including while idle.
    pub fn reclaim(&mut self) {
        if !self.waiting.is_empty() {
            self.release_completed(self.progress.processed.load(Ordering::Acquire));
        }
        self.controls.reclaim();
        self.inbound.reclaim();
        self.local.reclaim();
    }

    /// Consume a coalesced loss signal once per observed Network overrun.
    pub fn take_gap(&self) -> bool {
        self.progress.gap.load(Ordering::Acquire) && self.progress.gap.swap(false, Ordering::AcqRel)
    }
}

impl CacheFrameWriter for GossipWriter {
    fn write_descriptor(
        &mut self,
        expires: Instant,
        len: usize,
        encode: impl FnOnce(&mut [u8]) -> Result<(), CacheFrameError>,
    ) -> Result<CacheFrameRef, CacheFrameError> {
        let mut loan = self.controls.reserve(len).map_err(|_| CacheFrameError::CacheFull)?;
        encode(loan.buffer_mut())?;
        let ticket = self.controls.commit(loan).ok().expect("descriptor loan");
        Ok(CacheFrameRef::pooled(self.publish(ticket), expires))
    }
}

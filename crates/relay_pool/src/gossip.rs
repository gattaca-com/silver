//! One producer and one Network cursor per process-local send queue.
use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use silver_common::{
    CacheFrameError, CacheFrameRef, CacheFrameWriter, MIN_GOSSIP_POOL_SIZE, RelayFrame,
    SLOTS_PER_EPOCH,
};

use crate::{Claim, Deliveries, QUANTUM, Refused, RelayPool, Retained, Ticket};

/// Validators return every ticket they finish with. This recovers the ones
/// whose verdict was lost, so it must outlast any wait for a block.
pub const PENDING_TIMEOUT: Duration = Duration::from_secs(60);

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

/// Frames that found no room, by the budget that ran out.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[allow(missing_docs)]
pub struct Refusals {
    pub descriptors: u64,
    pub bytes: u64,
    pub fragmentation: u64,
}

impl Refusals {
    fn count(&mut self, refused: Refused) {
        match refused {
            Refused::InvalidLength => {}
            Refused::Descriptors => self.descriptors += 1,
            Refused::Bytes => self.bytes += 1,
            Refused::Fragmentation => self.fragmentation += 1,
        }
    }
}

/// Control-owned storage. Inbound pressure cannot consume local or control
/// capacity. Local traffic may borrow unused inbound space.
pub struct GossipWriter {
    inbound: RelayPool,
    local: RelayPool,
    controls: RelayPool,
    sequence: u64,
    progress: Arc<Progress>,
    /// Every pending ticket, oldest first, and some already resolved.
    staged: VecDeque<(Instant, Ticket)>,
    unsealed: Vec<Retained>,
    waiting: VecDeque<(usize, Retained)>,
    refusals: Refusals,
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
        const { assert!(MIN_GOSSIP_POOL_SIZE == 8 * QUANTUM) }
        assert!(capacity >= MIN_GOSSIP_POOL_SIZE);
        let controls = (capacity / 8 / QUANTUM) * QUANTUM;
        let arena = |bytes: usize, max: usize| RelayPool::new(bytes, max.min(bytes / QUANTUM));
        let votes_per_slot = validator_count.div_ceil(SLOTS_PER_EPOCH as usize);
        let inbound = arena(capacity, 32_768 + votes_per_slot);
        let local = arena(capacity - controls, 16384);
        let controls = arena(controls, 16384);
        let stageable = inbound.free.len() + local.free.len();
        // A stalled Network can leave one retirement per descriptor.
        let descriptors = stageable + controls.free.len();
        Self {
            inbound,
            local,
            controls,
            sequence: 0,
            progress: Arc::default(),
            staged: VecDeque::with_capacity(2 * stageable),
            unsealed: Vec::with_capacity(descriptors),
            waiting: VecDeque::with_capacity(descriptors),
            refusals: Refusals::default(),
        }
    }

    /// Obtain the matching Network lookup tables before attaching tiles.
    pub fn deliveries(&self) -> GossipDeliveries {
        GossipDeliveries {
            tables: self.pools().map(|p| (p.instance, p.deliveries())),
            progress: self.progress.clone(),
        }
    }

    /// The inbound, local and control pools, in that order.
    pub fn pools(&self) -> [&RelayPool; 3] {
        [&self.inbound, &self.local, &self.controls]
    }

    /// Refusals since the previous call. A local publication that borrows
    /// inbound space is not refused.
    pub fn take_refusals(&mut self) -> Refusals {
        std::mem::take(&mut self.refusals)
    }

    /// Number of successful transient encodes, independent of descriptor reuse.
    pub fn next_seq(&self) -> u64 {
        self.sequence
    }

    /// Stage an inbound relay.
    pub fn stage_inbound(
        &mut self,
        len: usize,
        encode: impl FnOnce(&mut [u8]),
    ) -> Result<RelayFrame, Refused> {
        let ticket = self
            .inbound
            .write_with(len, encode)
            .inspect_err(|&refused| self.refusals.count(refused))?;
        self.track(ticket);
        Ok(ticket.into())
    }

    /// Stage a local publication, borrowing inbound space only if the
    /// protected reservation failed. The encoder runs at most once.
    pub fn stage_local(
        &mut self,
        len: usize,
        encode: impl FnOnce(&mut [u8]),
    ) -> Result<RelayFrame, Refused> {
        let Ok(mut loan) = self.local.reserve(len) else {
            return self.stage_inbound(len, encode);
        };
        encode(loan.buffer_mut());
        let ticket = self.local.commit(loan).ok().expect("local loan");
        self.track(ticket);
        Ok(ticket.into())
    }

    fn track(&mut self, ticket: Ticket) {
        if self.staged.len() == self.staged.capacity() {
            // At most one entry per descriptor stays, so half of the queue
            // empties and this runs again only after as many stages.
            self.staged.retain(|&(_, t)| self.inbound.is_pending(t) || self.local.is_pending(t));
        }
        self.staged.push_back((Instant::now(), ticket));
    }

    fn pending_pool(&mut self, ticket: Ticket) -> &mut RelayPool {
        if self.local.instance == ticket.instance { &mut self.local } else { &mut self.inbound }
    }

    /// Publish the original allocation. Duplicate and late decisions return
    /// None.
    pub fn approve(&mut self, ticket: Ticket) -> Option<Retained> {
        self.pending_pool(ticket).approve(ticket)
    }

    /// Release a still-pending frame, ignoring a duplicate or foreign decision.
    pub fn reject(&mut self, ticket: Ticket) -> bool {
        self.pending_pool(ticket).reject(ticket)
    }

    /// Reject every ticket pending for [`PENDING_TIMEOUT`] at `now` and return
    /// their count.
    pub fn expire_pending(&mut self, now: Instant) -> usize {
        let mut expired = 0;
        while let Some(&(staged, ticket)) = self.staged.front() &&
            staged + PENDING_TIMEOUT <= now
        {
            self.staged.pop_front();
            expired += usize::from(self.reject(ticket));
        }
        expired
    }

    /// Publish a transient control frame for any number of sends in this pass.
    /// Call `finish_pass` after the last enqueue, including on zero recipients.
    pub fn write_with(
        &mut self,
        len: usize,
        encode: impl FnOnce(&mut [u8]),
    ) -> Result<RelayFrame, Refused> {
        let ticket = self
            .controls
            .write_with(len, encode)
            .inspect_err(|&refused| self.refusals.count(refused))?;
        Ok(self.publish(ticket))
    }

    fn publish(&mut self, ticket: Ticket) -> RelayFrame {
        let owner = self.controls.approve(ticket).expect("fresh control");
        self.retire(owner);
        self.sequence = self.sequence.checked_add(1).expect("send id exhausted");
        RelayFrame { ticket, seq: self.sequence }
    }

    /// Stop issuing sends for this cache entry. Sends already queued in this
    /// pass can still claim it.
    pub fn retire(&mut self, owner: Retained) {
        self.unsealed.push(owner);
    }

    /// Call after the last enqueue of a pass, with the exclusive end of the
    /// send queue. Frames retired since the previous call close to new claims
    /// once Network has passed that position.
    pub fn finish_pass(&mut self, queue_end: usize) {
        if self.unsealed.is_empty() {
            return;
        }
        debug_assert!(self.waiting.back().is_none_or(|&(end, _)| end <= queue_end));
        self.waiting.extend(self.unsealed.drain(..).map(|owner| (queue_end, owner)));
        self.release_completed();
    }

    fn release_completed(&mut self) {
        if self.waiting.is_empty() {
            return;
        }
        let done = self.progress.processed.load(Ordering::Acquire);
        while self.waiting.front().is_some_and(|&(end, _)| end <= done) {
            self.waiting.pop_front();
        }
    }

    /// Drain completed handoffs and final releases, including while idle.
    pub fn reclaim(&mut self) {
        self.release_completed();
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
        let mut loan = self.controls.reserve(len).map_err(|refused| {
            self.refusals.count(refused);
            CacheFrameError::CacheFull
        })?;
        encode(loan.buffer_mut())?;
        let ticket = self.controls.commit(loan).ok().expect("descriptor loan");
        Ok(CacheFrameRef::new(self.publish(ticket), expires))
    }
}

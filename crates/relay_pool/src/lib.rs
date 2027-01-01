//! Single-writer storage for in-process gossip relay frames.
//!
//! Control owns the [`RelayPool`]. A validator receives only a [`Ticket`].
//! Network can clone [`Deliveries`] and claim frames from any thread.
//! A successful claim always refers to the original contiguous payload.
//!
//! # Ownership and progress
//!
//! 1. [Reserve](RelayPool::reserve) one buffer. Drop cancels an unfinished
//!    write.
//! 2. [Commit](RelayPool::commit) transfers ownership to Control until a
//!    verdict. Reject the ticket after a timeout if the verdict can be lost.
//! 3. [Reject](RelayPool::reject) frees the frame immediately.
//!    [Approve](RelayPool::approve) publishes it and gives the cache a
//!    [`Retained`] owner.
//! 4. Dropping that owner closes admission. Each [`Claim`] or shared [`Bytes`]
//!    view keeps its frame alive independently, even across pool teardown.
//! 5. [Reclaim](RelayPool::reclaim) makes returned storage available to the
//!    next writer. A frame charges one descriptor until it is reclaimed, even
//!    with many sends.
//!
//! No timer runs in the background. Control must drive reclaim during idle
//! periods. A lost pending ticket or a leaked owner can consume capacity
//! indefinitely. Tickets have meaning only inside this process. Never replay
//! them across restarts.
//!
//! The byte budget covers rounded payloads. The preallocated table adds
//! one cell per descriptor. Its allocation remains live while any lookup
//! handle, cache owner or send claim exists.
//!
//! # Example
//!
//! ```
//! use silver_relay_pool::RelayPool;
//!
//! let mut pool = RelayPool::new(1024, 4);
//! let network = pool.deliveries();
//! let ticket = pool.write_with(4, |buf| buf.copy_from_slice(b"data")).unwrap();
//! assert!(network.claim(ticket).is_none());
//! let cached = pool.approve(ticket).unwrap();
//! let sent = network.claim(cached.ticket()).unwrap();
//! drop(cached);
//! assert!(network.claim(ticket).is_none());
//! assert_eq!(&sent[..], b"data");
//! drop(sent);
//! pool.reclaim();
//! assert_eq!(pool.used(), 0);
//! ```

#![deny(missing_docs)]
#![deny(unsafe_op_in_unsafe_fn)]
use std::{
    borrow::Borrow,
    cell::UnsafeCell,
    fmt, process,
    ptr::NonNull,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicU64, Ordering, fence},
    },
};

use bytes::Bytes;
pub use silver_common::{MAX_GOSSIP_FRAME_SIZE, RelayTicket as Ticket};

mod direct;
mod gossip;
pub use gossip::{GossipDeliveries, GossipWriter, PENDING_TIMEOUT, Refusals};
mod returns;

use direct::{Arena, Span};
use returns::{Rx, Tx};

/// Byte charges round up to this unit. Addresses have no alignment guarantee.
pub const QUANTUM: usize = 128;

/// A failed admission consumes no new capacity. Checks run in declaration
/// order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refused {
    /// The requested length is zero or exceeds [`MAX_GOSSIP_FRAME_SIZE`].
    InvalidLength,
    /// Every descriptor is charged, including any returns still in transit.
    Descriptors,
    /// The rounded request exceeds the remaining byte budget.
    Bytes,
    /// An arena has enough free bytes but no single hole fits the request.
    Fragmentation,
}

struct Returned {
    index: usize,
    span: Span,
}

struct Frame {
    ticket: Ticket,
    len: usize,
    span: Span,
}

impl Frame {
    fn write<'a>(&'a mut self, tx: &'a Tx) -> &'a mut [u8] {
        // SAFETY: a frame is paired only with its pool's Tx. The
        // sole writable Frame is unpublished and owns this span.
        unsafe { tx.region.write(&mut self.span, self.len) }
    }

    fn read<'a>(&'a self, tx: &'a Tx) -> &'a [u8] {
        // SAFETY: only the writer or a live reference to this Frame
        // can borrow its range, for at most that borrow's lifetime.
        unsafe { tx.region.read(&self.span, self.len) }
    }

    fn into_return(self) -> Returned {
        Returned { index: self.ticket.index, span: self.span }
    }
}

// Inline writes borrow the sender for cancellation during unwinding. Only
// writers and published frames that can leave Control need a sender clone.
struct Loan<S: Borrow<Tx>> {
    frame: Option<Frame>,
    returns: S,
}

impl<S: Borrow<Tx>> Loan<S> {
    fn buffer_mut(&mut self) -> &mut [u8] {
        let frame = self.frame.as_mut().unwrap();
        frame.write(self.returns.borrow())
    }

    fn finish(mut self) -> Frame {
        self.frame.take().unwrap()
    }
}

impl<S: Borrow<Tx>> Drop for Loan<S> {
    fn drop(&mut self) {
        if let Some(frame) = self.frame.take() {
            // Each descriptor can return exactly once and remains charged until
            // drained. A disconnected pool needs no return.
            self.returns.borrow().post(frame);
        }
    }
}

/// Exclusive writer for an unpublished frame. [`AsRef`] reads the same buffer.
///
/// Commit consumes this writer. Dropping it instead queues its storage for
/// reclamation, including during unwinding.
#[must_use = "dropping an unfinished reservation cancels the write"]
pub struct Reservation(Loan<Tx>);

impl Reservation {
    fn ticket(&self) -> Ticket {
        self.0.frame.as_ref().unwrap().ticket
    }

    /// Returns exactly the requested length. The contents are unspecified, so
    /// overwrite every byte before commit. Padding stays private.
    pub fn buffer_mut(&mut self) -> &mut [u8] {
        self.0.buffer_mut()
    }
}

impl AsRef<[u8]> for Reservation {
    fn as_ref(&self) -> &[u8] {
        let frame = self.0.frame.as_ref().unwrap();
        frame.read(&self.0.returns)
    }
}

// Fixed, process-local slot storage. The top bit is acquisition permission.
// The low bits count strong owners, including the cache while admission is
// open. The descriptor itself is only made free by Control after a channel
// receive.
const OPEN: u64 = 1 << 63;
const COUNT: u64 = OPEN - 1;
#[derive(Default)]
struct Slot {
    state: AtomicU64,
    // Keep one strong reference for the whole publication. This intentionally
    // refers back to the table. The count, not Arc::drop, breaks that link.
    cell: UnsafeCell<Option<(Reservation, Deliveries)>>,
}

// SAFETY: exactly one Control publisher, no reuse until after the sole
// final-drop notification has transferred the range. All data references
// are guarded by an owned count. No safe API gives out the cell.
unsafe impl Sync for Slot {}
impl Slot {
    fn publish(&self, r: Reservation, table: Deliveries) {
        // A zero count alone is insufficient. The caller has just taken the
        // exclusive pending Frame from the writer's table after initial
        // allocation or an earlier MPSC transfer from the last owner.
        assert_eq!(self.state.load(Ordering::Relaxed), 0);
        // SAFETY: no reader can enter before the Release publication.
        unsafe {
            assert!((*self.cell.get()).replace((r, table)).is_none());
        }
        self.state.store(OPEN | 1, Ordering::Release);
    }
    fn acquire(&self) -> bool {
        let mut x = self.state.load(Ordering::Relaxed);
        loop {
            if x & OPEN == 0 {
                return false;
            }
            assert!((x & COUNT) < COUNT);
            match self.state.compare_exchange_weak(x, x + 1, Ordering::Acquire, Ordering::Relaxed) {
                Ok(_) => return true,
                Err(now) => x = now,
            }
        }
    }
}

/// Immutable frame owner. May be cloned even after new admission closes.
/// One count keeps the table's publication reference and frame alive.
pub struct Claim(NonNull<Slot>);
// SAFETY: the table is immutable except for the atomic state and guarded
// cell. The table's own reference lives until the unique last count is
// released. Transferring a claim transfers its count. Sharing it grants only
// immutable access, bounded by the borrow of the claim.
unsafe impl Send for Claim {}
unsafe impl Sync for Claim {}
impl Claim {
    fn slot(&self) -> &Slot {
        // SAFETY: the immutable table has stable addresses. Publication
        // installs its own Arc before opening admission. Neither a new
        // generation nor dropping all external table handles can remove it
        // while this count exists. Drop stops using the slot at release,
        // except for the unique last owner taking out both fields.
        unsafe { self.0.as_ref() }
    }
    fn frame(&self) -> &Reservation {
        // SAFETY: an existing Claim contributes one owner throughout this
        // borrow. Only the final decrement permits taking the reservation.
        unsafe { &(*self.slot().cell.get()).as_ref().unwrap().0 }
    }
}

impl fmt::Debug for Claim {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Claim").field("ticket", &self.ticket()).finish()
    }
}

impl Claim {
    /// Non-owning identity, useful for reporting a dropped send. Retaining
    /// the ticket alone does not keep the frame alive.
    pub fn ticket(&self) -> Ticket {
        self.frame().ticket()
    }
}

impl Clone for Claim {
    fn clone(&self) -> Self {
        let old = self.slot().state.fetch_add(1, Ordering::Relaxed);
        // Do not let the owner count carry into the permission bit.
        if (old & COUNT) >= (1 << 62) {
            process::abort();
        }
        Self(self.0)
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        let slot = self.slot();
        let old = slot.state.fetch_sub(1, Ordering::Release);
        if old == 1 {
            fence(Ordering::Acquire);
            // SAFETY: the cache has closed admission, and the count changed
            // from one to zero. All preceding readers released their counts.
            // Finish the cell mutation *before* handing the range to Control.
            let (frame, table) = unsafe { (*slot.cell.get()).take().unwrap() };
            // Never access the cell after handing the range back. Control
            // can republish it while we drop the old table reference.
            drop(frame);
            drop(table);
        }
    }
}

impl AsRef<[u8]> for Claim {
    fn as_ref(&self) -> &[u8] {
        self.frame().as_ref()
    }
}

/// Cloneable table. Holding this alone never pins a published frame.
#[derive(Clone)]
pub struct Deliveries(Arc<[Slot]>);
impl Deliveries {
    /// Acquire the original frame while the ticket is live. A stale or
    /// foreign ticket or an out-of-bounds index returns `None`. Racing
    /// retirement may either grant a stable owner or return `None`.
    pub fn claim_owner(&self, ticket: Ticket) -> Option<Claim> {
        let slot = self.0.get(ticket.index)?;
        if !slot.acquire() {
            return None;
        }
        let c = Claim(NonNull::from(slot));
        // A recycled slot can have the same count. Check full identity under
        // the acquired count, so stale lookups can never expose new bytes.
        (c.frame().ticket() == ticket).then_some(c)
    }

    /// Like [`Self::claim_owner`], wrapped in [`Bytes`] without a payload copy.
    /// All clones and nonempty slices share that claim until the final drop.
    pub fn claim(&self, ticket: Ticket) -> Option<Bytes> {
        self.claim_owner(ticket).map(Bytes::from_owner)
    }
}

/// Unique cache owner for a published frame.
///
/// Dropping it closes admission for queued tickets. Existing send owners
/// remain valid. Keep it through the entire IWANT window.
#[must_use = "dropping the cache owner stops new send claims"]
pub struct Retained(Claim);
impl Retained {
    /// The original ticket for queued sends.
    pub fn ticket(&self) -> Ticket {
        self.0.frame().ticket()
    }
}

impl Drop for Retained {
    fn drop(&mut self) {
        let old = self.0.slot().state.fetch_and(COUNT, Ordering::Release);
        assert_ne!(old & OPEN, 0);
        // The cache's Claim field drops after this method.
    }
}

/// Writer-side allocation, validation and reclamation state.
///
/// Only the writer mutates this state. Remote drops return ownership without
/// waiting for Control to run. Dropping the pool discards pending validations.
/// Existing cache owners and claims remain valid until their own final drops.
pub struct RelayPool {
    arena: Arena,
    capacity: usize,
    used: usize,
    free: Vec<usize>,
    pending: Box<[Option<Frame>]>,
    deliveries: Deliveries,
    returns: Tx,
    returned: Rx,
    instance: u64,
    serial: u64,
}

impl RelayPool {
    /// Preallocate one contiguous payload arena and a fixed descriptor table.
    /// The arena uses best-fit placement and coalesces adjacent free spans.
    /// Live frames never move, so fragmentation can prevent a large allocation.
    ///
    /// `capacity` includes rounding to [`QUANTUM`]. Account separately for
    /// descriptor storage, allocator metadata and delivery owners.
    /// A capacity below one quantum admits no frames.
    ///
    /// # Panics
    ///
    /// Panics on either zero budget, an unrepresentable allocation size,
    /// or exhaustion of the process-wide pool identifier space.
    pub fn new(capacity: usize, descriptors: usize) -> Self {
        // A process restart must not make a queued ticket valid in a new pool.
        static NEXT: LazyLock<AtomicU64> =
            LazyLock::new(|| AtomicU64::new(rand::random::<u64>() >> 1));
        assert!(capacity > 0 && descriptors > 0);
        let instance = NEXT
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| v.checked_add(1))
            .expect("relay instance exhausted");
        let (returns, returned) = returns::new(descriptors, capacity);
        Self {
            arena: Arena::new(capacity),
            capacity,
            used: 0,
            free: (0..descriptors).rev().collect(),
            pending: (0..descriptors).map(|_| None).collect(),
            deliveries: Deliveries((0..descriptors).map(|_| Slot::default()).collect()),
            returns,
            returned,
            instance,
            serial: 0,
        }
    }

    /// Share the lookup table with Network. This allocates no payload space.
    pub fn deliveries(&self) -> Deliveries {
        self.deliveries.clone()
    }

    /// Rounded bytes charged to writers, pending validations, retained frames,
    /// outstanding sends and returns awaiting [`Self::reclaim`].
    pub fn used(&self) -> usize {
        self.used
    }

    /// Charged descriptors, one per frame regardless of its send count.
    pub fn outstanding(&self) -> usize {
        self.pending.len() - self.free.len()
    }

    /// Largest contiguous free region in the arena.
    /// This ignores descriptors, size rounding and the maximum frame length.
    pub fn largest_free(&self) -> usize {
        self.arena.largest()
    }

    fn release(&mut self, returned: Returned) {
        self.used -= returned.span.len();
        self.free.push(returned.index);
        self.arena.release(returned.span);
    }

    /// Drain currently available returns, restoring descriptor and byte
    /// credits. A concurrent final drop can require another call. Never
    /// waits for an owner.
    pub fn reclaim(&mut self) {
        while let Ok(buffer) = self.returned.try_recv() {
            self.release(buffer);
        }
    }

    /// Reserve exclusive, contiguous space for `len` bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Refused`] on invalid length or resource pressure. Valid
    /// lengths trigger reclamation before admission. No existing owner is
    /// ever evicted.
    ///
    /// # Panics
    ///
    /// Panics if the pool exhausts its 64-bit reservation counter.
    pub fn reserve(&mut self, len: usize) -> Result<Reservation, Refused> {
        let frame = self.allocate(len)?;
        Ok(self.loan(frame))
    }

    fn loan(&self, frame: Frame) -> Reservation {
        Reservation(Loan { frame: Some(frame), returns: self.returns.clone() })
    }

    fn allocate(&mut self, len: usize) -> Result<Frame, Refused> {
        if !(1..=MAX_GOSSIP_FRAME_SIZE).contains(&len) {
            return Err(Refused::InvalidLength);
        }
        self.reclaim();
        let index = *self.free.last().ok_or(Refused::Descriptors)?;
        let size = len.next_multiple_of(QUANTUM);
        if size > self.capacity - self.used {
            return Err(Refused::Bytes);
        }
        let serial = self.serial.checked_add(1).expect("relay serial exhausted");
        let span = self.arena.allocate(size).ok_or(Refused::Fragmentation)?;

        self.serial = serial;
        self.free.pop();
        self.used += size;
        Ok(Frame { ticket: Ticket { instance: self.instance, serial, index }, len, span })
    }

    /// Move a finished writer into pending validation without copying bytes.
    /// The ticket cannot yet be claimed.
    ///
    /// # Errors
    ///
    /// Returns the unchanged writer if it belongs to another pool.
    pub fn commit(&mut self, writer: Reservation) -> Result<Ticket, Reservation> {
        if writer.ticket().instance != self.instance {
            return Err(writer);
        }
        Ok(self.stage(writer.0.finish()))
    }

    fn stage(&mut self, frame: Frame) -> Ticket {
        let ticket = frame.ticket;
        let slot = &mut self.pending[ticket.index];
        debug_assert!(slot.is_none());
        *slot = Some(frame);
        ticket
    }

    /// Reserve, call `write` exactly once, then commit for validation.
    ///
    /// # Errors
    ///
    /// A [`Refused`] admission skips `write` entirely.
    ///
    /// # Panics
    ///
    /// Propagates panics from [`Self::reserve`] or `write`. Unwinding from
    /// `write` cancels the reservation and leaves no pending ticket.
    pub fn write_with(
        &mut self,
        len: usize,
        write: impl FnOnce(&mut [u8]),
    ) -> Result<Ticket, Refused> {
        let mut writer = Loan { frame: Some(self.allocate(len)?), returns: &self.returns };
        write(writer.buffer_mut());
        let frame = writer.finish();
        Ok(self.stage(frame))
    }

    fn is_pending(&self, ticket: Ticket) -> bool {
        matches!(self.pending.get(ticket.index), Some(Some(frame)) if frame.ticket == ticket)
    }

    fn take(&mut self, ticket: Ticket) -> Option<Frame> {
        self.pending.get_mut(ticket.index)?.take_if(|f| f.ticket == ticket)
    }

    /// Immediately return a pending frame's credits. A duplicate, foreign
    /// or late rejection returns `false` and cannot revoke any publication.
    pub fn reject(&mut self, ticket: Ticket) -> bool {
        let Some(frame) = self.take(ticket) else {
            return false;
        };
        self.release(frame.into_return());
        true
    }

    /// Publish a pending frame in place.
    ///
    /// Returns `None` for stale, foreign or already resolved tickets. A
    /// successful approval creates the sole cache owner. Drop it to stop
    /// new claims.
    pub fn approve(&mut self, ticket: Ticket) -> Option<Retained> {
        let frame = self.take(ticket)?;
        let slot = &self.deliveries.0[ticket.index];
        slot.publish(self.loan(frame), self.deliveries.clone());
        Some(Retained(Claim(NonNull::from(slot))))
    }
}

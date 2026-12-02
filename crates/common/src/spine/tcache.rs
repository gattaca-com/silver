use std::{
    alloc::{self, Layout},
    array,
    ffi::c_void,
    ops::Deref,
    ptr::addr_of,
    slice,
    sync::atomic::{AtomicU8, AtomicU64, Ordering},
};

pub use cache_frame::{
    AcquiredCacheFrame, AcquiredCacheSegment, CacheFrameError, CacheFrameRef, CacheFrameSegment,
    CacheFrameView, CacheSegment, MAX_CACHE_SEGMENTS,
};
pub use consumer::{
    AcquiredRange, AcquiredRead, AcquiredWithOffset, Consumer, RandomAccessConsumer, TCacheRead,
};
pub use counters::TCacheCounters;
pub use emitters::TileId;
use flux::{Timer, timing::Nanos};
pub use id::TCacheId;
pub use producer::{Producer, Reservation, TCacheProducer};
pub use reader::{ReadMode, TCacheReader, TCacheTable};
pub use sub_reservation::{
    AcquiredSubReservation, PendingSubReservation, SubLayout, SubReservation, SubReservationError,
    SubReservationRef, SubReservationView, SubValidation, SubWrite,
};
pub use sub_reservation_list::{AcquiredSubReservationList, SubReservationList};
use thiserror::Error;

use crate::spine::tcache::{bounds::Bounds, consumer::Buckets};

const MAGIC: [u8; 3] = [0xEA, 0x51, 0xEE];
const MAX_CONSUMERS: usize = 32;
// Consumer name bytes: the rest of the consumer's line after its tail.
const NAME_WORDS: usize = 7;
// Emitter id of a cache's producer; consumer slots take 0..MAX_CONSUMERS.
const PRODUCER_EMITTER: u8 = MAX_CONSUMERS as u8;
const ALIGN: usize = size_of::<Slot>();

// TCacheHead rounded up to Slot alignment.
const DATA_OFFSET: usize = const {
    let h = size_of::<TCacheHead>();
    let a = size_of::<Slot>();
    (h + a - 1) & !(a - 1)
};

// idle time that triggers an occupancy check
const IDLE_INTERVAL_NS: Nanos = Nanos(5_000_000_000); // 5s

// % of capacity occupancy that triggers evictions
const fn lag_threshold(len: u32) -> u64 {
    (len as u64 / 10) * 9
}

pub const RPC_COLUMNS_BYTES: usize = 64 << 20;
/// Column bytes a reader of the `RpcColumns` ring can hold before its oldest
/// pins are dropped.
pub const RPC_COLUMNS_HOLDABLE_BYTES: u64 = lag_threshold(RPC_COLUMNS_BYTES as u32);

/// Up to `NAME_WORDS * 8` bytes of `name` as little-endian words; longer names
/// are cut.
fn pack_name(name: &str) -> [u64; NAME_WORDS] {
    let mut bytes = [0u8; NAME_WORDS * 8];
    let len = name.len().min(bytes.len());
    bytes[..len].copy_from_slice(&name.as_bytes()[..len]);
    array::from_fn(|i| u64::from_le_bytes(bytes[i * 8..(i + 1) * 8].try_into().unwrap()))
}

mod bounds;
mod cache_frame;
mod consumer;
mod counters;
mod emitters;
mod id;
mod metrics;
mod producer;
mod reader;
mod sub_reservation;
mod sub_reservation_list;

use metrics::TCacheMetrics;

/// Single or multi producer, multi consumer cache buffer with a Tail
///
/// _     /)---(\
/// \\   (/ . . \)
///  \\__)-\(*)/
///  \_       (_
///  (___/-(____) _
pub struct TCache {
    id: TCacheId,
    /// Flat buffer: [TCacheHead | padding | data…]
    /// Aligned to ALIGN. DATA_OFFSET bytes precede the data region.
    ptr: *mut u8,
    /// Data capacity (excludes the header).
    len: u32,
    backing: Backing,
    /// `None` when name is empty, or if mmap'ing the metrics file
    /// fails (tile continues to function without surfer visibility).
    metrics: Option<TCacheMetrics>,
    /// Write latency timer
    timer: Option<Timer>,
}

unsafe impl Send for TCache {}
unsafe impl Sync for TCache {}

enum Backing {
    Heap {
        layout: Layout,
    },
    #[cfg(unix)]
    Shmem {
        fd: libc::c_int,
        total_len: usize,
        owner: bool,
        name: std::ffi::CString,
    },
}

impl Drop for TCache {
    fn drop(&mut self) {
        match &self.backing {
            Backing::Heap { layout } => unsafe {
                alloc::dealloc(self.ptr, *layout);
            },
            #[cfg(unix)]
            Backing::Shmem { fd, total_len, owner, name } => unsafe {
                libc::munmap(self.ptr as *mut libc::c_void, *total_len);
                libc::close(*fd);
                if *owner {
                    libc::shm_unlink(name.as_ptr());
                }
            },
        }
    }
}

#[derive(Copy, Clone, Debug)]
#[repr(C)]
pub struct TCacheRef {
    // SAFETY: take care when dereferencing
    cache: *const c_void,
}

unsafe impl Send for TCacheRef {}
unsafe impl Sync for TCacheRef {}

impl Deref for TCacheRef {
    type Target = TCache;

    fn deref(&self) -> &Self::Target {
        unsafe { &*(self.cache as *const TCache) }
    }
}

#[derive(Error, Debug)]
pub enum Error {
    #[error("missing magic bytes")]
    NoMagic,
    #[error("invalid seq: {slot}, expected: {expected}")]
    WrongSeq { expected: u64, slot: u64 },
    #[error("too many consumers")]
    MaxConsumers,
    #[error("Unexpected cache ref")]
    UnexpectedCacheRef,
    #[error("tcache {0:?} not in table")]
    Unregistered(TCacheId),
    #[error("stale seq: {seq} < {tail}")]
    StaleSeq { name: &'static str, seq: u64, tail: u64 },
    #[error("reservation is incomplete")]
    Incomplete,
    #[error("reservation is already committed")]
    Committed,
    #[error("range exceeds reservation")]
    InvalidRange,
}

impl TCache {
    pub fn producer(id: TCacheId, n: usize) -> Producer {
        Producer::new(Self::alloc_heap(id, n))
    }

    pub fn id(&self) -> TCacheId {
        self.id
    }

    pub fn name(&self) -> &'static str {
        self.id.name()
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.len as usize
    }

    #[inline]
    pub fn max_payload_len(&self) -> usize {
        self.capacity() - size_of::<Slot>()
    }

    /// Attach to a named shmem segment as a producer, creating it if needed.
    /// Either side (producer or consumer) may start first. `n` must be
    /// identical on both sides.
    /// Writers must be trusted cooperating processes. Pointer-bearing payloads
    /// are process-local, not portable between processes.
    #[cfg(unix)]
    pub fn shm_producer(id: TCacheId, n: usize) -> Producer {
        Producer::new(Self::attach_shmem(id, n))
    }

    /// Attach to a named shmem segment as a reader, creating it if needed.
    /// Either side (producer or reader) may start first. `n` must be
    /// identical on both sides.
    /// The trust and payload restrictions of [`Self::shm_producer`] also apply.
    #[cfg(unix)]
    pub fn shm_reader(id: TCacheId, n: usize) -> Result<TCacheReader, Error> {
        // Leaked like the producer-side caches.
        let tcache = Box::leak(Self::attach_shmem(id, n));
        let cache = TCacheRef { cache: addr_of!(*tcache) as *const c_void };
        TCacheReader::single(cache, "", ReadMode::Sliding)
    }

    pub fn consumer(&self, name: &'static str) -> Result<Consumer, Error> {
        let seq = self.head().seq.load(Ordering::Acquire);
        let index = self.claim_slot(seq, name)?;

        Ok(Consumer {
            cache: TCacheRef { cache: addr_of!(*self) as *const c_void },
            index,
            seq,
            next_seq: seq,
            timer: self.create_consumer_timer(name),
            last_read: Nanos::now(),
            last_head: seq,
            lag_threshold: lag_threshold(self.len),
        })
    }

    /// Tail is claimed at `seq`; the producer must not have reclaimed past it.
    pub(super) fn ra_consumer_from(
        &self,
        seq: u64,
        name: &'static str,
        strict: bool,
    ) -> Result<RandomAccessConsumer, Error> {
        let index = self.claim_slot(seq, name)?;

        silver_log::info!(
            tcache_name = self.name(),
            name,
            index,
            "new random access consumer with tail seq {seq}"
        );

        let active = if strict {
            Buckets::strict(32 * 1024, self.len as u64, seq)
        } else {
            Buckets::new(32 * 1024, self.len as u64, seq)
        };

        Ok(RandomAccessConsumer {
            cache: TCacheRef { cache: addr_of!(*self) as *const c_void },
            index,
            name,
            active,
            bounds: Bounds::new(index, seq),
            timer: self.create_consumer_timer(name),
            last_read: Nanos::now(),
            last_head: seq,
            lag_threshold: lag_threshold(self.len),
            strict,
            published_tail: seq,
        })
    }

    /// Claims a tail slot at `seq` and publishes its name.
    fn claim_slot(&self, seq: u64, name: &'static str) -> Result<usize, Error> {
        let head = self.head();
        let index = head
            .consumers
            .iter()
            .position(|c| {
                c.tail.compare_exchange(u64::MAX, seq, Ordering::Release, Ordering::Relaxed).is_ok()
            })
            .ok_or(Error::MaxConsumers)?;

        let words = pack_name(name);
        let slot = &head.consumers[index];
        for (word, value) in slot.name.iter().zip(words).skip(1) {
            word.store(value, Ordering::Relaxed);
        }
        slot.name[0].store(words[0], Ordering::Release);
        head.claims.fetch_add(1, Ordering::Release);

        // A baseline tail so surfer has a value before the first free.
        self.record_tail(index, seq);
        self.record_consumer_name(index, name);
        Ok(index)
    }

    pub(super) fn release_slot(&self, index: usize) {
        let head = self.head();
        head.consumers[index].name[0].store(0, Ordering::Relaxed);
        head.consumers[index].tail.store(u64::MAX, Ordering::Release);
        self.record_tail(index, u64::MAX);
    }

    /// The claimed slot publishing `name`, if any. The empty name never
    /// matches.
    pub(super) fn consumer_index(&self, name: &str) -> Option<usize> {
        let words = pack_name(name);
        if words[0] == 0 {
            return None;
        }
        let head = self.head();
        head.consumers.iter().position(|c| {
            c.tail.load(Ordering::Acquire) != u64::MAX &&
                c.name[0].load(Ordering::Acquire) == words[0] &&
                c.name.iter().zip(words).skip(1).all(|(w, v)| w.load(Ordering::Relaxed) == v)
        })
    }

    /// The name a claimed slot published; empty for a free or unnamed slot.
    pub(super) fn consumer_name(&self, index: usize) -> String {
        let head = self.head();
        let bytes: Vec<u8> = head.consumers[index]
            .name
            .iter()
            .flat_map(|word| word.load(Ordering::Relaxed).to_le_bytes())
            .take_while(|&b| b != 0)
            .collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    #[inline]
    pub(super) fn publish_tail(&self, index: usize, tail: u64) {
        self.head().consumers[index].tail.store(tail, Ordering::Release);
        self.record_tail(index, tail);
    }

    #[inline]
    pub(super) fn tail_of(&self, index: usize) -> u64 {
        self.head().consumers[index].tail.load(Ordering::Acquire)
    }

    #[inline]
    pub(super) fn producer_floor(&self) -> u64 {
        self.head().floor.load(Ordering::Acquire)
    }

    #[inline]
    fn record_consumer_name(&self, idx: usize, name: &'static str) {
        if let Some(m) = &self.metrics {
            m.set_consumer_name(idx, name);
        }
    }

    /// Build a per-consumer flux Timer named
    /// `tcache-{tcache_name}-{consumer_name}`. Result file paths are
    /// `timing-tcache-{tcache_name}-{consumer_name}` and
    /// `latency-tcache-{tcache_name}-{consumer_name}` under flux's
    /// `shmem/queues` directory — surfer picks up the latency queue
    /// via the existing timings discovery.
    ///
    /// Returns `None` when this TCache has no metrics (unnamed or
    /// metrics file open failed) so the consumer's read path is a
    /// no-op for latency.
    fn create_consumer_timer(&self, consumer_name: &'static str) -> Option<flux::Timer> {
        self.metrics.as_ref()?;
        let label = format!("tcache-{}-{}", self.id.name(), consumer_name);
        Some(flux::Timer::new("silver", &label))
    }

    fn index(&self, seq: u64) -> usize {
        (seq & (self.len - 1) as u64) as usize
    }

    /// Zero while a consumer's tail sits more than a ring behind the head,
    /// which a consumer opened after a wrap does until its first free.
    fn space(&self, head_seq: u64, min_allocation: u64) -> u32 {
        let min_tail = self.min_tail(min_allocation);
        u64::from(self.len).saturating_sub(head_seq - min_tail).min(u64::from(self.len)) as u32
    }

    fn min_tail(&self, seq: u64) -> u64 {
        let mut min = seq;
        for consumer in &self.head().consumers {
            min = min.min(consumer.tail.load(Ordering::Acquire));
        }
        min
    }

    fn read(&self, seq: u64) -> Result<(&[u8], u64, Nanos), Error> {
        let idx = self.index(seq);
        let slot: &Slot = self.slot_at(idx);
        if slot.magic != MAGIC {
            return Err(Error::NoMagic);
        }

        let slot_seq = slot.seq.load(Ordering::Acquire);
        if slot_seq != seq {
            return Err(Error::WrongSeq { expected: seq, slot: slot_seq });
        }
        let skip = slot.skip.load(Ordering::Acquire);
        if skip != 0 {
            if skip == sub_reservation::INCOMPLETE {
                return Err(Error::Incomplete);
            }
            return Ok((&[], slot.reservation_len as u64, slot.reserve_ns));
        }

        Ok((
            unsafe {
                slice::from_raw_parts(
                    self.data_ptr().add(slot.data_start as usize),
                    slot.data_end as usize - slot.data_start as usize,
                )
            },
            slot.reservation_len as u64,
            slot.reserve_ns,
        ))
    }

    // Callers only expose ranges whose writers have permanently relinquished
    // ownership.
    #[inline]
    fn read_range(&self, seq: u64, offset: usize, length: usize) -> Result<&[u8], Error> {
        let slot = self.slot_at(self.index(seq));
        if slot.magic != MAGIC {
            return Err(Error::NoMagic);
        }
        let actual = slot.seq.load(Ordering::Acquire);
        if actual != seq {
            return Err(Error::WrongSeq { expected: seq, slot: actual });
        }
        let end = offset.checked_add(length).ok_or(Error::InvalidRange)?;
        if end > (slot.data_end - slot.data_start) as usize {
            return Err(Error::InvalidRange);
        }
        Ok(unsafe {
            slice::from_raw_parts(self.data_ptr().add(slot.data_start as usize + offset), length)
        })
    }

    fn slot_ts(&self, seq: u64) -> Result<Nanos, Error> {
        let idx = self.index(seq);
        let slot: &Slot = self.slot_at(idx);
        if slot.magic != MAGIC {
            return Err(Error::NoMagic);
        }

        let slot_seq = slot.seq.load(Ordering::Acquire);
        if slot_seq != seq {
            return Err(Error::WrongSeq { expected: seq, slot: slot_seq });
        }
        Ok(slot.reserve_ns)
    }

    fn check_seq(&self, seq: u64) -> bool {
        let idx = self.index(seq);
        let slot: &Slot = self.slot_at(idx);
        if slot.magic != MAGIC {
            return false;
        }

        let slot_seq = slot.seq.load(Ordering::Acquire);
        slot_seq == seq
    }

    fn reserve_len(&self, seq: u64, requested_len: usize) -> usize {
        let mut data_len = requested_len + size_of::<Slot>();

        let idx = self.index(seq);

        if idx + data_len > self.len as usize {
            let offset = self.len as usize - idx;
            data_len += offset;
        }

        align::<ALIGN>(data_len)
    }

    fn reserve(&self, seq: u64, space: u32, len: u32) -> Option<(u64, usize)> {
        let mut data_len = len as usize + size_of::<Slot>();

        let reserve_seq = seq;
        let idx = self.index(reserve_seq);

        let data_offset = if idx + data_len > self.len as usize {
            let offset = self.len as usize - idx;
            data_len += offset;
            offset
        } else {
            size_of::<Slot>()
        };

        let reserve_len = align::<ALIGN>(data_len);

        (space >= reserve_len as u32).then(|| {
            let start = self.index((idx + data_offset) as u64);
            let end = start + len as usize;

            let slot: &mut Slot = unsafe {
                let mut_ptr = self.data_ptr().add(idx);
                slice::from_raw_parts_mut(mut_ptr, size_of::<Slot>()).into()
            };

            slot.seq = AtomicU64::new(u64::MAX);
            slot.reservation_len = reserve_len as u32;
            slot.reserve_ns = Nanos::now();
            slot.data_start = start as u32;
            slot.data_end = end as u32;
            slot.skip = AtomicU8::new(1);
            slot.magic = MAGIC;

            (reserve_seq, reserve_len)
        })
    }

    /// SAFETY: This must only be called by a single `Reservation` owner for a
    /// given `seq`.
    #[allow(clippy::mut_from_ref)]
    fn write(&self, seq: u64) -> Result<&mut [u8], Error> {
        let idx = self.index(seq);
        let slot: &Slot = self.slot_at(idx);
        if slot.magic != MAGIC {
            return Err(Error::NoMagic);
        }

        let slot_seq = slot.seq.load(Ordering::Acquire);
        if slot_seq != u64::MAX {
            return Err(Error::WrongSeq { expected: seq, slot: slot_seq });
        }

        unsafe {
            let ptr = self.data_ptr().add(slot.data_start as usize);
            Ok(slice::from_raw_parts_mut(ptr, slot.data_end as usize - slot.data_start as usize))
        }
    }

    /// SAFETY: as [`Self::write`].
    fn truncate(&self, seq: u64, len: usize) {
        let idx = self.index(seq);
        let slot: &mut Slot = unsafe {
            let mut_ptr = self.data_ptr().add(idx);
            slice::from_raw_parts_mut(mut_ptr, size_of::<Slot>()).into()
        };
        assert_eq!(slot.seq.load(Ordering::Relaxed), u64::MAX, "truncate after commit");
        let len = u32::try_from(len).expect("reservations are u32 long");
        assert!(len <= slot.data_end - slot.data_start, "truncate past the reservation");
        slot.data_end = slot.data_start + len;
    }

    fn commit(&self, seq: u64, success: bool) {
        let idx = self.index(seq);

        let slot: &mut Slot = unsafe {
            let mut_ptr = self.data_ptr().add(idx);
            slice::from_raw_parts_mut(mut_ptr, size_of::<Slot>()).into()
        };
        if success {
            let now = Nanos::now();
            if let Some(timer) = self.timer.as_ref() {
                timer.emit_latency_from_nanos_without_first(slot.reserve_ns, now);
            }

            // Update the slot ts - used in the consumer to measure queue latency.
            slot.reserve_ns = now;
            slot.skip.store(0, Ordering::Relaxed);
        }
        let new_head = seq + slot.reservation_len as u64;
        slot.seq.store(seq, Ordering::Release);
        // Track the producer's actual progress for the metrics layer.
        // `head.seq` (visible to joining consumers) is only updated by
        // `publish_head` on out-of-space, but surfer wants the live
        // production cursor.
        self.record_head(new_head);

        self.notify_readers();
    }

    fn complete_sub_reservation(&self, seq: u64, success: bool) -> Result<(), u8> {
        let slot = self.slot_at(self.index(seq));
        slot.skip.compare_exchange(
            sub_reservation::INCOMPLETE,
            u8::from(!success),
            Ordering::AcqRel,
            Ordering::Acquire,
        )?;
        if success {
            if let Some(timer) = &self.timer {
                // Strict readers can already observe this timestamp; do not rewrite it.
                timer.emit_latency_from_nanos_without_first(slot.reserve_ns, Nanos::now());
            }
        }
        self.notify_readers();
        Ok(())
    }

    #[inline]
    fn notify_readers(&self) {
        #[cfg(feature = "thread_park")]
        flux::park::SIGNAL.signal();
    }

    // --- backing accessors ---

    #[inline]
    pub(super) fn head(&self) -> &TCacheHead {
        // SAFETY: ptr is always valid and aligned; TCacheHead is at offset 0.
        unsafe { &*(self.ptr as *const TCacheHead) }
    }

    #[inline]
    fn data_ptr(&self) -> *mut u8 {
        // SAFETY: ptr + DATA_OFFSET is within the allocated buffer.
        unsafe { self.ptr.add(DATA_OFFSET) }
    }

    #[inline]
    fn slot_at(&self, idx: usize) -> &Slot {
        unsafe { &*self.data_ptr().add(idx).cast::<Slot>() }
    }

    // --- allocators ---

    fn alloc_heap(id: TCacheId, size: usize) -> Box<Self> {
        assert!(
            size.is_power_of_two() && size.is_multiple_of(ALIGN),
            "n must be a power-of-two multiple of {ALIGN}"
        );
        let total = DATA_OFFSET + size;
        let layout = Layout::from_size_align(total, ALIGN.max(align_of::<TCacheHead>())).unwrap();
        let name = id.name();
        let label = format!("tcache-write-{}", name);
        let timer = Some(flux::Timer::new("silver", &label));
        let metrics = TCacheMetrics::new(name, MAX_CONSUMERS, size as u64)
            .map_err(|e| silver_log::warn!(?name, ?e, "TCacheMetrics::new failed"))
            .ok();
        // Map the fault counters here, not on their first hit: that keeps the
        // lazy mmap out of allocation-free paths and tests.
        if let Err(e) = TCacheCounters::init() {
            silver_log::warn!(?e, "TCacheCounters::init failed");
        }
        let ptr = unsafe {
            let p = alloc::alloc_zeroed(layout);
            if p.is_null() {
                alloc::handle_alloc_error(layout);
            }
            p
        };
        Self::init_head(ptr);
        Box::new(Self {
            id,
            ptr,
            len: size as u32,
            backing: Backing::Heap { layout },
            metrics,
            timer,
        })
    }

    /// Attach to a named shmem segment, creating it if it doesn't exist yet.
    /// Safe to call from multiple processes concurrently: `O_CREAT | O_EXCL`
    /// is the atomic gate — exactly one caller becomes the creator (sizes +
    /// inits the segment), all others wait until it is ready.
    ///
    /// Readiness is signalled by `ready == u64::MAX`, set as the last
    /// store in `init_head`.
    #[cfg(unix)]
    fn attach_shmem(id: TCacheId, size: usize) -> Box<Self> {
        use std::ffi::CString;
        let name = id.name();
        assert!(
            size.is_power_of_two() && size.is_multiple_of(ALIGN),
            "n must be a power-of-two multiple of {ALIGN}"
        );
        let total = DATA_OFFSET + size;
        let cname = CString::new(name).expect("shmem name must not contain null bytes");

        // Race to create. Exactly one caller wins O_EXCL; losers open existing.
        let fd = unsafe {
            libc::shm_open(cname.as_ptr(), libc::O_CREAT | libc::O_EXCL | libc::O_RDWR, 0o600)
        };

        if fd >= 0 {
            // Creator: size the segment, map it, init.
            // On any failure, unlink so joiners don't spin forever on a zombie segment.
            struct Cleanup(i32, *const libc::c_char);
            impl Drop for Cleanup {
                fn drop(&mut self) {
                    unsafe { libc::shm_unlink(self.1) };
                    unsafe { libc::close(self.0) };
                }
            }
            let cleanup = Cleanup(fd, cname.as_ptr());

            let rc = unsafe { libc::ftruncate(fd, total as libc::off_t) };
            assert_eq!(rc, 0, "ftruncate({name}): {}", std::io::Error::last_os_error());

            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    total,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    fd,
                    0,
                )
            };
            assert_ne!(ptr, libc::MAP_FAILED, "mmap({name}): {}", std::io::Error::last_os_error());

            let ptr = ptr as *mut u8;
            // Sets ready = u64::MAX as the last store (release) in init_head.
            Self::init_head(ptr);
            std::mem::forget(cleanup); // init complete, segment is valid
            Box::new(Self {
                id,
                ptr,
                len: size as u32,
                backing: Backing::Shmem { fd, total_len: total, owner: true, name: cname },
                metrics: None,
                timer: None,
            })
        } else {
            // Joiner: open existing, wait for creator to finish sizing + init.
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EEXIST),
                "shm_open({name}): {}",
                std::io::Error::last_os_error(),
            );

            let fd = loop {
                let fd = unsafe { libc::shm_open(cname.as_ptr(), libc::O_RDWR, 0) };
                if fd >= 0 {
                    break fd;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            };

            // Wait for ftruncate.
            loop {
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                unsafe { libc::fstat(fd, &mut st) };
                if st.st_size as usize >= total {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(1));
            }

            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    total,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    fd,
                    0,
                )
            };
            assert_ne!(ptr, libc::MAP_FAILED, "mmap({name}): {}", std::io::Error::last_os_error());

            // Wait for init_head (acquire load pairs with creator's release store on
            // ready).
            let head = unsafe { &*(ptr as *const TCacheHead) };
            while head.ready.load(Ordering::Acquire) != u64::MAX {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }

            Box::new(Self {
                id,
                ptr: ptr as *mut u8,
                len: size as u32,
                backing: Backing::Shmem { fd, total_len: total, owner: false, name: cname },
                metrics: None,
                timer: None,
            })
        }
    }

    fn init_head(ptr: *mut u8) {
        // SAFETY: ptr is freshly allocated/mapped with at least DATA_OFFSET bytes.
        unsafe {
            let head = &mut *(ptr as *mut TCacheHead);
            head.seq = AtomicU64::new(0);
            head.floor = AtomicU64::new(0);
            head.claims = AtomicU64::new(0);
            head.consumers = array::from_fn(|_| ConsumerSlot {
                tail: AtomicU64::new(u64::MAX),
                name: array::from_fn(|_| AtomicU64::new(0)),
            });
            // Release store — pairs with the joiner's acquire load on ready.
            head.ready.store(u64::MAX, Ordering::Release);
        }
    }

    #[inline]
    pub(super) fn record_head(&self, seq: u64) {
        if let Some(m) = &self.metrics {
            m.set_head_seq(seq);
        }
    }

    /// Record a consumer's tail seq into the per-tcache metrics slot.
    /// A seq of 0 is interpreted as "no real progress" and is mapped
    /// to the `u64::MAX` sentinel — surfer then treats it as
    /// "tail == head" rather than dragging `min_tail` to 0. The
    /// in-memory tail is unaffected; this is purely the
    /// metrics view.
    #[inline]
    pub(super) fn record_tail(&self, idx: usize, seq: u64) {
        if let Some(m) = &self.metrics {
            let v = if seq == 0 { u64::MAX } else { seq };
            m.set_tail_seq(idx, v);
        }
    }
}

/// A consumer's tail and name share one line; no two consumers share one.
#[repr(C, align(64))]
struct ConsumerSlot {
    tail: AtomicU64,
    /// Packed little-endian; word 0 is written last.
    name: [AtomicU64; NAME_WORDS],
}

/// The producer's fields share one line; the consumers' tails sit on lines of
/// their own, so a consumer's store invalidates no other party's line.
#[repr(C, align(64))]
pub(super) struct TCacheHead {
    seq: AtomicU64,
    /// The producer's floor: nothing it emits later lies below. The oldest
    /// uncommitted reservation, or the owner's retention boundary if lower.
    floor: AtomicU64,
    /// Bumped on every slot claim, so followers know when to re-resolve names.
    claims: AtomicU64,
    consumers: [ConsumerSlot; MAX_CONSUMERS],
    /// Written last in init_head as the readiness signal; never modified after
    /// init.
    ready: AtomicU64,
}

const _: () = assert!(size_of::<ConsumerSlot>() == 64);

#[repr(C)]
struct Slot {
    seq: AtomicU64,
    reserve_ns: Nanos,
    data_start: u32,
    data_end: u32,
    reservation_len: u32,
    skip: AtomicU8,
    magic: [u8; 3],
}

impl Default for Slot {
    fn default() -> Self {
        Self {
            seq: AtomicU64::new(0),
            reserve_ns: Nanos::now(),
            data_start: 0,
            data_end: 0,
            reservation_len: 0,
            skip: AtomicU8::new(0),
            magic: MAGIC,
        }
    }
}

impl Clone for Slot {
    fn clone(&self) -> Self {
        Self {
            seq: AtomicU64::new(self.seq.load(Ordering::Relaxed)),
            data_start: self.data_start,
            data_end: self.data_end,
            reserve_ns: self.reserve_ns,
            reservation_len: self.reservation_len,
            skip: AtomicU8::new(self.skip.load(Ordering::Relaxed)),
            magic: MAGIC,
        }
    }
}

impl AsRef<[u8]> for Slot {
    fn as_ref(&self) -> &[u8] {
        let ptr = addr_of!(*self) as *const u8;
        unsafe { slice::from_raw_parts(ptr, size_of::<Slot>()) }
    }
}

impl From<&[u8]> for &Slot {
    fn from(value: &[u8]) -> Self {
        let slot = value.as_ptr() as *const Slot;
        unsafe { &*slot }
    }
}

impl From<&mut [u8]> for &mut Slot {
    fn from(value: &mut [u8]) -> Self {
        let slot = value.as_mut_ptr() as *mut Slot;
        unsafe { &mut *slot }
    }
}

#[inline]
fn align<const A: usize>(val: usize) -> usize {
    debug_assert!(A.is_power_of_two());
    let d = val & (A - 1);
    if d == 0 { val } else { val + A - d }
}

#[cfg(test)]
mod tests {
    use std::{
        io::Write,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering as AOrdering},
        },
        thread,
        time::{Duration, Instant},
    };

    use rand::Rng;

    use super::*;
    use crate::spine::tcache::producer::TCacheProducer;

    // ---- multi-producer / multi-consumer integrity helpers ----

    /// 12-byte header on every test message: [producer_id u32 LE]
    /// [seq_in_producer u32 LE] [checksum u32 LE]. Followed by random
    /// payload bytes. Lets each consumer verify per-producer monotonic
    /// ordering and detect torn writes.
    const HEADER_LEN: usize = 12;

    fn checksum(buf: &[u8]) -> u32 {
        // Cheap deterministic 32-bit hash. Multiplicative + LCG-ish; good
        // enough to catch any non-trivial corruption (not a security
        // primitive).
        let mut h: u32 = 0x12345678;
        for &b in buf {
            h = h.wrapping_mul(31).wrapping_add(b as u32);
        }
        h
    }

    /// Read all available messages from `consumer` until `done` is signalled
    /// AND no more readable bytes remain at our seq. Returns
    /// (per-producer-count, per-producer-max-seq, total bytes consumed).
    /// Asserts checksum integrity + per-producer monotonic seq inline.
    fn drain_consumer(
        consumer: &mut Consumer,
        done: &AtomicBool,
        producers: usize,
    ) -> (Vec<u32>, Vec<u32>, usize) {
        let mut count = vec![0u32; producers];
        let mut max_seq = vec![0u32; producers];
        let mut have_seen = vec![false; producers];
        let mut total_bytes = 0usize;
        let deadline = Instant::now() + Duration::from_secs(30);

        loop {
            match consumer.read() {
                Ok((buf, _)) => {
                    if !buf.is_empty() {
                        assert!(
                            buf.len() >= HEADER_LEN,
                            "msg shorter than header ({} < {HEADER_LEN})",
                            buf.len()
                        );
                        let pid = u32::from_le_bytes(buf[0..4].try_into().unwrap()) as usize;
                        let seq = u32::from_le_bytes(buf[4..8].try_into().unwrap());
                        let csum = u32::from_le_bytes(buf[8..12].try_into().unwrap());
                        let payload = &buf[HEADER_LEN..];
                        assert!(pid < producers, "producer_id {pid} out of range");
                        assert_eq!(
                            checksum(payload),
                            csum,
                            "checksum mismatch p={pid} seq={seq} payload_len={}",
                            payload.len()
                        );
                        if have_seen[pid] {
                            assert!(
                                max_seq[pid] < seq,
                                "non-monotonic per-producer: p={pid} prev={} cur={seq}",
                                max_seq[pid]
                            );
                        }
                        have_seen[pid] = true;
                        max_seq[pid] = seq;
                        count[pid] += 1;
                        total_bytes += buf.len();
                    }
                    consumer.free();
                }
                Err(_) => {
                    // No data ready. If producers are done and no further
                    // bytes will arrive, exit; otherwise yield + retry.
                    if done.load(AOrdering::Acquire) {
                        // One more drain pass then bail — producers may
                        // have committed bytes after we last polled.
                        let mut empty_polls = 0;
                        while empty_polls < 64 {
                            match consumer.read() {
                                Ok((buf, _)) if !buf.is_empty() => {
                                    let pid =
                                        u32::from_le_bytes(buf[0..4].try_into().unwrap()) as usize;
                                    let seq = u32::from_le_bytes(buf[4..8].try_into().unwrap());
                                    let csum = u32::from_le_bytes(buf[8..12].try_into().unwrap());
                                    let payload = &buf[HEADER_LEN..];
                                    assert_eq!(checksum(payload), csum);
                                    if have_seen[pid] {
                                        assert!(max_seq[pid] < seq);
                                    }
                                    have_seen[pid] = true;
                                    max_seq[pid] = seq;
                                    count[pid] += 1;
                                    total_bytes += buf.len();
                                    empty_polls = 0;
                                }
                                Ok(_) => {
                                    empty_polls += 1;
                                }
                                Err(_) => {
                                    empty_polls += 1;
                                    thread::yield_now();
                                }
                            }
                            consumer.free();
                        }
                        return (count, max_seq, total_bytes);
                    }
                    if Instant::now() > deadline {
                        panic!("consumer deadline exceeded; counts so far: {:?}", count);
                    }
                    thread::yield_now();
                }
            }
        }
    }

    fn drive_producer<F>(
        msgs_per_producer: u32,
        producer_id: u32,
        rng_seed: u64,
        mut reserve_one: F,
    ) -> usize
    where
        F: FnMut(usize, bool) -> Reservation,
    {
        use rand::{SeedableRng, rngs::StdRng};
        let mut rng = StdRng::seed_from_u64(rng_seed);
        let mut total = 0usize;

        for seq_in_p in 0..msgs_per_producer {
            // Payload length chosen to mix small + slot-spanning sizes.
            // Picking 64..=1024 ensures no single request exceeds the
            // 4 KB tcache used in the multi-producer wrap test, while
            // total writes (4 producers * 4096 msgs * ~544B avg ≈ 8 MB)
            // are well above the buffer size → buffer wraps many times.
            let payload_len = rng.gen_range(64..=1024);
            let total_len = HEADER_LEN + payload_len;

            let mut reservation = reserve_one(total_len, true);

            // Build the message in-place inside a scoped borrow so the
            // mutable slice ref drops before we call increment_offset.
            {
                let buf = reservation.buffer().expect("reservation buffer");
                buf[0..4].copy_from_slice(&producer_id.to_le_bytes());
                buf[4..8].copy_from_slice(&seq_in_p.to_le_bytes());
                // Random payload first so we can checksum it before
                // writing the header's checksum slot.
                for b in &mut buf[HEADER_LEN..] {
                    *b = rng.r#gen::<u8>();
                }
                let csum = checksum(&buf[HEADER_LEN..]);
                buf[8..12].copy_from_slice(&csum.to_le_bytes());
            }
            reservation.increment_offset(total_len);
            total += total_len;
        }
        total
    }

    /// Single producer + multiple consumers + buffer wrapping.
    #[test]
    fn single_producer_multi_consumer_wraps_buffer() {
        const TCACHE_SIZE: usize = 1 << 14; // 16 KB — small enough to wrap many times
        const CONSUMERS: usize = 4;
        const MSGS: u32 = 4096;

        let mut producer = TCache::producer(TCacheId::NetworkIngress, TCACHE_SIZE);
        let mut consumers: Vec<Consumer> =
            (0..CONSUMERS).map(|_| producer.cache_ref().consumer("test").unwrap()).collect();

        let done = Arc::new(AtomicBool::new(false));

        let consumer_threads: Vec<_> = consumers
            .drain(..)
            .enumerate()
            .map(|(i, mut c)| {
                let done = Arc::clone(&done);
                thread::spawn(move || {
                    let r = drain_consumer(&mut c, &done, 1);
                    (i, r)
                })
            })
            .collect();

        let total_written = drive_producer(MSGS, 0, 0xC0FFEE, |len, ac| {
            // Block-wait for space; the existing Producer returns None when
            // the ring is full, signal of slow consumer.
            loop {
                if let Some(r) = producer.reserve(len, ac) {
                    return r;
                }
                thread::yield_now();
            }
        });
        producer.loop_start();
        done.store(true, AOrdering::Release);

        for h in consumer_threads {
            let (i, (count, max_seq, total)) = h.join().unwrap();
            assert_eq!(count[0], MSGS, "consumer {i}: expected {MSGS} msgs, got {}", count[0]);
            assert_eq!(max_seq[0], MSGS - 1);
            assert_eq!(total, total_written, "consumer {i}: byte total mismatch");
        }
    }

    #[test]
    fn produce_consume() {
        let mut producer = TCache::producer(TCacheId::NetworkIngress, 2 << 14);
        let mut consumer = producer.cache_ref().consumer("test").unwrap();

        let prod = std::thread::spawn(move || {
            let mut rng = rand::thread_rng();
            let mut total = 0;
            let start = Instant::now();
            while total < (2 << 32) {
                if let Some(mut buffer) = producer.reserve(rng.gen_range(512..8192), true) {
                    let remaining = buffer.remaining().unwrap();
                    total += remaining;
                    buffer.flush().unwrap();
                    //println!("wrote: {remaining} / {total} {buffer:?}");
                }
                std::thread::yield_now();
            }
            println!("production latency: {:?}", start.elapsed());
            total
        });

        let mut total = consumer.seq as usize;
        while total < (2 << 32) {
            match consumer.read() {
                Ok((buf, _)) => {
                    total += buf.len();
                    //println!("Read: {} / {total} @ {seq_was}", buf.len());
                    assert!(buf.len() > 0);
                }
                _ => {}
            }
            consumer.free();
        }

        let prod_total = prod.join().unwrap();
        assert_eq!(prod_total, total);
    }
}

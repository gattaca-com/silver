use std::sync::atomic::Ordering;

use super::{AcquiredRead, Error, RandomAccessConsumer, TCacheId, TCacheRead, TCacheRef, TileId};

#[derive(Copy, Clone, Default)]
pub struct TCacheTable([Option<TCacheRef>; TCacheId::COUNT]);

impl TCacheTable {
    pub fn set(&mut self, cache: TCacheRef) {
        self.0[cache.id() as usize] = Some(cache);
    }

    pub fn get(&self, id: TCacheId) -> Result<TCacheRef, Error> {
        self.0[id as usize].ok_or(Error::Unregistered(id))
    }
}

impl FromIterator<TCacheRef> for TCacheTable {
    fn from_iter<I: IntoIterator<Item = TCacheRef>>(caches: I) -> Self {
        let mut table = Self::default();
        caches.into_iter().for_each(|cache| table.set(cache));
        table
    }
}

#[derive(Copy, Clone, Debug)]
pub enum ReadMode {
    Sliding,
    /// Identical to `Sliding` since tails publish only at the reader's
    /// `free()`; kept to mark readers that hold pins across passes.
    SlidingManualFree,
    /// Never force-reset on idle, so a stalled consumer blocks the producer.
    /// Only for high-throughput consumers, and for caches whose producer
    /// retains by `retain_from`.
    Strict,
}

/// Internal storage for a typed reader. One consumer per id, routed by
/// `TCacheRead::id`. Consumers live inline and `AcquiredRead` points at them,
/// so the reader must not move while reads are held (box it if it must).
pub struct TCacheReader {
    tcaches: TCacheTable,
    consumers: [Option<RandomAccessConsumer>; TCacheId::COUNT],
}

impl TCacheReader {
    pub fn new(tcaches: TCacheTable) -> Self {
        Self { tcaches, consumers: [const { None }; TCacheId::COUNT] }
    }

    /// A reader over one cache, opened.
    #[cfg(any(test, feature = "test-util"))]
    pub fn single(cache: TCacheRef, name: &'static str, mode: ReadMode) -> Result<Self, Error> {
        let mut reader = Self::new(TCacheTable::from_iter([cache]));
        reader.open(cache.id(), name, mode)?;
        Ok(reader)
    }

    /// The tail is claimed one ring behind the published head, so everything
    /// still in the ring at open stays readable; before the first wrap that
    /// is seq 0. The producer blocks until this consumer's first free if its
    /// unpublished progress puts the head further ahead than that.
    pub fn open(&mut self, id: TCacheId, name: &'static str, mode: ReadMode) -> Result<(), Error> {
        let cache = self.tcaches.get(id)?;
        let slot = &mut self.consumers[id as usize];
        assert!(slot.is_none(), "{name}: {id:?} already open");
        let head = cache.head().seq.load(Ordering::Acquire);
        let tail = head.saturating_sub(cache.capacity() as u64);
        let consumer = match mode {
            ReadMode::Sliding | ReadMode::SlidingManualFree => {
                cache.ra_consumer_from(tail, name, false)?
            }
            ReadMode::Strict => cache.ra_consumer_from(tail, name, true)?,
        };
        *slot = Some(consumer);
        Ok(())
    }

    /// Opens the consumer through which `tile` forwards reads of `id`, under
    /// the name receivers declare.
    pub fn open_forwarder(
        &mut self,
        tile: TileId,
        id: TCacheId,
        mode: ReadMode,
    ) -> Result<(), Error> {
        self.open(id, tile.emitter(id), mode)
    }

    /// The tiles that forward reads of `id` to this reader. A declared
    /// emitter bounds the tail from the moment its slot is claimed.
    pub fn declare(&mut self, id: TCacheId, emitters: &[TileId]) {
        let consumer = self.consumer(id);
        for tile in emitters {
            consumer.declare(tile.emitter(id));
        }
    }

    /// `declare` by consumer name, for harnesses whose forwarders are not
    /// tiles.
    #[cfg(any(test, feature = "test-util"))]
    pub fn declare_names(&mut self, id: TCacheId, emitters: &[&'static str]) {
        let consumer = self.consumer(id);
        for emitter in emitters {
            consumer.declare(emitter);
        }
    }

    pub fn is_open(&self, id: TCacheId) -> bool {
        self.consumers[id as usize].is_some()
    }

    #[cfg(any(test, feature = "test-util"))]
    pub fn close(&mut self, id: TCacheId) {
        debug_assert_eq!(
            self.consumers[id as usize].as_ref().map_or(0, RandomAccessConsumer::active_count),
            0,
            "closing {id:?} with reads acquired"
        );
        self.consumers[id as usize] = None;
    }

    #[inline]
    pub(super) fn get(&mut self, id: TCacheId) -> Option<&mut RandomAccessConsumer> {
        self.consumers[id as usize].as_mut()
    }

    #[inline]
    pub(super) fn consumer(&mut self, id: TCacheId) -> &mut RandomAccessConsumer {
        self.get(id).unwrap_or_else(|| panic!("tcache {id:?} not open"))
    }

    /// False when `id` is not open.
    pub fn is_strict(&self, id: TCacheId) -> bool {
        self.consumers[id as usize].as_ref().is_some_and(RandomAccessConsumer::is_strict)
    }

    #[cfg(test)]
    pub(super) fn active_count(&self, id: TCacheId) -> usize {
        self.consumers[id as usize].as_ref().map_or(0, RandomAccessConsumer::active_count)
    }

    #[inline]
    pub fn acquire(&mut self, read: TCacheRead) -> AcquiredRead {
        self.consumer(read.id).acquire(read)
    }

    #[inline]
    pub fn acquire_strict(&mut self, read: TCacheRead) -> Option<AcquiredRead> {
        self.consumer(read.id).acquire_strict(read)
    }

    pub fn table(&self) -> &TCacheTable {
        &self.tcaches
    }

    /// Once per pass, after every queue carrying reads of these caches ran
    /// empty at least once since the previous call. Publishes the tails and
    /// lets emitter snapshots taken before the drain take effect.
    pub fn free(&mut self) {
        self.free_except(0);
    }

    /// A publish after a pass that left a queue undrained; snapshots stay
    /// pending. Also for extra publishes inside a pass.
    pub fn free_undrained(&mut self) {
        self.free_except(u64::MAX);
    }

    pub(super) fn free_except(&mut self, undrained: u64) {
        for consumer in self.consumers.iter_mut().flatten() {
            consumer.pass_except(undrained);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spine::tcache::{PRODUCER_EMITTER, TCache, TCacheProducer};

    fn write(producer: &mut impl TCacheProducer, bytes: &[u8]) -> TCacheRead {
        let mut reservation = producer.reserve(bytes.len(), true).unwrap();
        reservation.buffer().unwrap().copy_from_slice(bytes);
        reservation.increment_offset(bytes.len());
        producer.loop_start();
        reservation.read()
    }

    #[test]
    fn routes_by_id_and_reads_before_open() {
        let mut gossip = TCache::producer(TCacheId::ControlProcessing, 1 << 16);
        let mut rpc = TCache::producer(TCacheId::NetworkProcessing, 1 << 16);
        let early = write(&mut gossip, b"early");

        let table = TCacheTable::from_iter([gossip.cache_ref(), rpc.cache_ref()]);
        let mut reader = TCacheReader::new(table);
        reader.open(TCacheId::ControlProcessing, "g", ReadMode::Sliding).unwrap();
        reader.open(TCacheId::NetworkProcessing, "r", ReadMode::Strict).unwrap();
        assert!(matches!(
            reader.open(TCacheId::ControlRpc, "x", ReadMode::Strict),
            Err(Error::Unregistered(TCacheId::ControlRpc))
        ));

        let late = write(&mut rpc, b"rpc");
        assert_eq!(reader.acquire(early).buffer().unwrap().0, b"early");
        assert_eq!(reader.acquire_strict(late).unwrap().buffer().unwrap().0, b"rpc");
        assert!(reader.is_strict(TCacheId::NetworkProcessing));
        assert!(
            !reader.is_strict(TCacheId::ControlProcessing) &&
                !reader.is_strict(TCacheId::ControlSlot)
        );
        reader.free();
    }

    /// The stamp is the pinning consumer's slot and tail; identity ignores it.
    #[test]
    fn to_read_stamps_the_pinning_consumer() {
        let mut gossip = TCache::producer(TCacheId::ControlProcessing, 1 << 18);
        let table = TCacheTable::from_iter([gossip.cache_ref()]);
        let mut first = TCacheReader::new(table);
        let mut second = TCacheReader::new(table);
        first.open(TCacheId::ControlProcessing, "first", ReadMode::Sliding).unwrap();
        second.open(TCacheId::ControlProcessing, "second", ReadMode::Sliding).unwrap();

        let produced = write(&mut gossip, b"x");
        assert_eq!(produced.emitter, PRODUCER_EMITTER);
        let pinned = second.acquire(produced);
        let forwarded = pinned.to_read();
        assert_eq!(forwarded, produced);
        assert_eq!((forwarded.id, forwarded.seq), (produced.id, produced.seq));
        assert_eq!(forwarded.emitter, 1);
        assert_eq!(forwarded.floor, 0);
        drop(pinned);

        // Release everything behind, wrap past the guard, and the floor follows the
        // tail.
        let big = vec![0u8; 1 << 15];
        let mut last = write(&mut gossip, &big);
        for _ in 0..5 {
            drop(second.acquire(last));
            second.free();
            last = write(&mut gossip, &big);
        }
        let pinned = second.acquire(last);
        let forwarded = pinned.to_read();
        assert!(0 < forwarded.floor && forwarded.floor <= forwarded.seq, "{forwarded:?}");
        drop(pinned);
        first.free();
        second.free();
    }

    /// A reader with nothing addressed to it follows its declared emitter
    /// and the producer floor, one drained pass after taking the snapshot.
    #[test]
    fn idle_reader_follows_declared_emitter_after_a_drained_pass() {
        let mut gossip = TCache::producer(TCacheId::ControlProcessing, 1 << 18);
        let table = TCacheTable::from_iter([gossip.cache_ref()]);
        let mut forwarder = TCacheReader::new(table);
        let mut receiver = TCacheReader::new(table);
        forwarder
            .open_forwarder(TileId::BeaconState, TCacheId::ControlProcessing, ReadMode::Sliding)
            .unwrap();
        receiver.open(TCacheId::ControlProcessing, "receiver", ReadMode::Sliding).unwrap();
        receiver.declare(TCacheId::ControlProcessing, &[TileId::BeaconState]);
        let slot = |reader: &TCacheReader| {
            reader.consumers[TCacheId::ControlProcessing as usize].as_ref().unwrap().index
        };
        let cache = gossip.cache_ref();

        let big = vec![0u8; 1 << 15];
        for _ in 0..6 {
            let read = write(&mut gossip, &big);
            drop(forwarder.acquire(read));
            forwarder.free();
        }
        assert!(cache.tail_of(slot(&forwarder)) > 0);

        // Undrained passes take snapshots but never apply them.
        receiver.free_undrained();
        receiver.free_undrained();
        assert_eq!(cache.tail_of(slot(&receiver)), 0);

        // The first drained pass licenses the snapshot; the tail moves to
        // the lower of the forwarder's tail and the producer floor.
        receiver.free();
        let followed = cache.tail_of(slot(&receiver));
        assert!(followed > 0, "receiver did not follow");
        assert!(followed <= cache.tail_of(slot(&forwarder)).min(cache.producer_floor()));
    }

    #[test]
    fn one_backlogged_queue_survives_newer_reads_and_idle_snapshots() {
        const SLOW: u64 = 1 << 1;
        const FAST: u64 = 1 << 2;
        let id = TCacheId::ControlProcessing;
        let mut producer = TCache::producer(id, 1 << 18);
        let cache = producer.cache_ref();
        let mut reader = TCacheReader::single(cache, "sink", ReadMode::Sliding).unwrap();
        reader.consumer(id).split_queues("", SLOW | FAST);
        let slot = reader.consumer(id).index;
        let old = write(&mut producer, b"old").on_queue(1);
        let big = [7; 1 << 15];
        for _ in 0..6 {
            let next = write(&mut producer, &big).on_queue(2);
            drop(reader.acquire(next));
            reader.free_except(SLOW | FAST);
        }
        // Only the fast queue has run empty. The old descriptor has never
        // been acquired, so no pin would save it from an incorrect floor.
        reader.free_except(SLOW);
        reader.free_except(SLOW);
        assert_eq!(cache.tail_of(slot), 0);
        assert!(producer.reserve(2 << 15, false).is_none());
        let pin = reader.acquire(old);
        assert_eq!(pin.buffer().unwrap().0, b"old");
        assert_eq!(pin.to_read().queue, 0);
        reader.free();
        assert_eq!(cache.tail_of(slot), 0);
        drop(pin);
        reader.free();
        assert!(cache.tail_of(slot) > 0);
        // The slow queue stays busy, discarding messages. The other queue
        // follows idle snapshots independently as the ring wraps repeatedly.
        for _ in 0..30 {
            let read = write(&mut producer, &big).on_queue(1);
            reader.consumer(id).note(read);
            reader.free_except(SLOW);
        }
        assert!(cache.tail_of(slot) > 1 << 19);
    }

    #[test]
    fn split_forwarder_protects_unread_queue_after_original_pin_is_gone() {
        let id = TCacheId::ControlProcessing;
        let mut producer = TCache::producer(id, 1 << 18);
        let cache = producer.cache_ref();
        let mut reader = TCacheReader::single(cache, "sink", ReadMode::Sliding).unwrap();
        reader.declare_names(id, &["source"]);
        reader.consumer(id).split_queues("source", 0b110);
        let mut source = TCacheReader::single(cache, "source", ReadMode::Sliding).unwrap();
        let old = source.acquire(write(&mut producer, b"old")).to_read().on_queue(1);
        for _ in 0..6 {
            let pin = source.acquire(write(&mut producer, &[8; 1 << 15]));
            let new = pin.to_read().on_queue(2);
            drop(pin);
            source.free();
            drop(reader.acquire(new));
            reader.free_except(0b10);
        }
        let slot = reader.consumer(id).index;
        assert_eq!(cache.tail_of(slot), 0);
        assert_eq!(reader.acquire(old).buffer().unwrap().0, b"old");
        reader.free();
        reader.free();
        assert!(cache.tail_of(slot) > 0);
    }

    #[test]
    fn split_forwarder_reopening_on_the_same_slot_restarts_both_floors() {
        use crate::{routes, typed::Reader};
        for observed_close in [false, true] {
            let id = TCacheId::BoundaryProcessing;
            let mut producer = TCache::producer(id, 1 << 18);
            let cache = producer.cache_ref();
            let mut sink = Reader::<routes::BeaconState>::new(TCacheTable::from_iter([cache]));
            sink.dynamic().open(id, "sink", ReadMode::Strict).unwrap();
            sink.dynamic().declare(id, &[TileId::Control]);
            sink.split_queues::<routes::BoundaryProcessing>(Some(TileId::Control), 0b110);
            let mut source = TCacheReader::new(*sink.table());
            let data = write(&mut producer, b"old");
            let guard = sink.acquire_in::<routes::BoundaryProcessing>(data);
            let name = TileId::Control.emitter(id);
            source.open(id, name, ReadMode::Sliding).unwrap();
            let slot = source.consumer(id).index;
            for _ in 0..5 {
                let read = write(&mut producer, &[1; 1 << 15]);
                sink.discard(read);
                drop(source.acquire(read));
                source.free();
                sink.free();
            }
            assert!(cache.tail_of(slot) > 0);
            source.close(id);
            if observed_close {
                sink.free();
                sink.free();
            }
            source.open(id, name, ReadMode::Sliding).unwrap();
            assert_eq!(source.consumer(id).index, slot);
            let forwarded = source.acquire(data).to_read();
            sink.discard(forwarded.on_queue(1));
            drop(guard);
            let pin = sink
                .acquire_strict_in::<routes::BoundaryProcessing>(forwarded.on_queue(2))
                .unwrap();
            assert_eq!(pin.buffer().unwrap().0, b"old");
        }
    }

    #[test]
    #[should_panic(expected = "not open")]
    fn acquire_on_unopened_id_panics() {
        let mut gossip = TCache::producer(TCacheId::ControlProcessing, 1 << 16);
        let read = write(&mut gossip, b"x");
        let mut reader = TCacheReader::new(TCacheTable::default());
        reader.acquire(read);
    }
}

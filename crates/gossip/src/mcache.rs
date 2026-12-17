use std::{
    collections::HashMap,
    slice,
    time::{Duration, Instant},
};

use silver_common::{
    GossipDomain, GossipTopic, GossipTraffic, MessageId, MessageIdHashState, TCacheRead, Wheel,
    routes::{ControlGossip, Gossip},
    typed::{Pin, Reader},
};

/// Another rotating bucket cache. Each bucket optionally maps a message id to
/// TCacheRead. This cache maintains a tail of the TCache containing the cached
/// messages.
const ROTATION_INTERVAL: Duration = Duration::from_millis(700);
const BUCKETS: usize = 12;
const IHAVE_BUCKETS: usize = 3;
const MAX_IHAVES_PER_TOPIC: usize = 500;
const IHAVE_GENERATION_INTERVAL: Duration = Duration::from_millis(700);

#[derive(Clone)]
struct Bucket {
    messages: HashMap<MessageId, (Pin<ControlGossip, Gossip>, GossipTraffic), MessageIdHashState>,
    ihaves: HashMap<(GossipTopic, GossipDomain), Vec<MessageId>>,
    tcache_min_seq: u64,
}

impl Default for Bucket {
    fn default() -> Self {
        Self { messages: Default::default(), ihaves: Default::default(), tcache_min_seq: u64::MAX }
    }
}

pub(crate) struct MessageCache {
    buckets: Box<[Bucket]>,
    history: Wheel<MessageId, Instant, 64>, // last 64 * 700ms cached messages = ~45seconds
    current_bucket: usize,
    last_rotation: Instant,
    last_ihaves: Instant,
}

impl MessageCache {
    pub(crate) fn new() -> Self {
        Self {
            buckets: vec![Bucket::default(); BUCKETS].into_boxed_slice(),
            history: Wheel::new(ROTATION_INTERVAL),
            current_bucket: 0,
            last_rotation: Instant::now(),
            last_ihaves: Instant::now(),
        }
    }

    pub(crate) fn insert(
        &mut self,
        id: MessageId,
        topic: GossipTopic,
        domain: GossipDomain,
        tcache: TCacheRead,
        consumer: &mut Reader<Gossip>,
    ) -> Option<TCacheRead> {
        let acquired = consumer.acquire_if_live_in::<ControlGossip>(tcache)?;
        let forwarded = acquired.to_read().into_untyped();
        let bucket = &mut self.buckets[self.current_bucket];

        // TODO could have a preallocated ring of max ihaves per gossip topic.
        bucket.ihaves.entry((topic, domain)).and_modify(|v| v.push(id)).or_insert_with(|| vec![id]);
        bucket.tcache_min_seq = bucket.tcache_min_seq.min(acquired.seq());
        bucket.messages.insert(id, (acquired, GossipTraffic::of(topic)));
        self.history.insert(id, Instant::now());
        Some(forwarded)
    }

    pub(crate) fn has(&self, id: &MessageId) -> bool {
        self.buckets.iter().any(|b| b.messages.contains_key(id))
    }

    pub(crate) fn get(&self, id: &MessageId) -> Option<(TCacheRead, GossipTraffic)> {
        self.buckets
            .iter()
            .find_map(|b| b.messages.get(id).filter(|(pin, _)| pin.is_live()))
            .map(|(read, traffic)| (read.to_read().into_untyped(), *traffic))
    }

    pub(crate) fn history(&self, id: &MessageId) -> Option<&Instant> {
        self.history.get(id)
    }

    pub(crate) fn get_ihaves(
        &self,
        topic: GossipTopic,
        domain: GossipDomain,
    ) -> impl ExactSizeIterator<Item = &MessageId> {
        IHaveIterator::new((topic, domain), self)
    }

    pub(crate) fn topics(&self) -> impl Iterator<Item = &(GossipTopic, GossipDomain)> {
        self.buckets.iter().flat_map(|b| b.ihaves.keys())
    }

    pub(crate) fn generate_ihaves(&mut self, now: Instant) -> bool {
        if self.last_ihaves.elapsed() > IHAVE_GENERATION_INTERVAL {
            self.last_ihaves = now;
            true
        } else {
            false
        }
    }

    pub(crate) fn maybe_rotate(&mut self, now: Instant) {
        if self.last_rotation.elapsed() > ROTATION_INTERVAL {
            self.current_bucket = (self.current_bucket + 1) % BUCKETS;

            // oldest bucket has the min TCache seq
            let bucket = &mut self.buckets[self.current_bucket];
            bucket.tcache_min_seq = u64::MAX;
            bucket.messages.clear();
            bucket.ihaves.clear();

            self.last_rotation = now;
            self.history.maybe_rotate(now);
        }
    }
}

struct IHaveIterator<'a> {
    key: (GossipTopic, GossipDomain),
    count: usize,
    len: usize,
    bucket: usize,
    buckets_left: usize,
    mcache: &'a MessageCache,
    iter: Option<slice::Iter<'a, MessageId>>,
}

impl<'a> IHaveIterator<'a> {
    fn new(key: (GossipTopic, GossipDomain), mcache: &'a MessageCache) -> Self {
        let mut len = 0;
        for i in 0..IHAVE_BUCKETS {
            let idx = (mcache.current_bucket + BUCKETS - i) % BUCKETS;
            len += mcache.buckets[idx].ihaves.get(&key).map(|v| v.len()).unwrap_or_default();
        }
        let iter = mcache.buckets[mcache.current_bucket].ihaves.get(&key).map(|v| v.iter());
        Self {
            key,
            count: 0,
            len: len.min(MAX_IHAVES_PER_TOPIC),
            bucket: mcache.current_bucket,
            buckets_left: IHAVE_BUCKETS - 1,
            iter,
            mcache,
        }
    }
}

impl<'a> Iterator for IHaveIterator<'a> {
    type Item = &'a MessageId;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            match self.iter.as_mut().and_then(|i| i.next()) {
                Some(id) if self.count < MAX_IHAVES_PER_TOPIC => {
                    self.count += 1;
                    return Some(id);
                }
                Some(_) => return None,
                None if self.buckets_left == 0 => return None,
                None => {
                    self.buckets_left -= 1;
                    self.bucket = (self.bucket + BUCKETS - 1) % BUCKETS;
                    self.iter =
                        self.mcache.buckets[self.bucket].ihaves.get(&self.key).map(|v| v.iter());
                }
            }
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.len - self.count, Some(self.len - self.count))
    }
}

impl<'a> ExactSizeIterator for IHaveIterator<'a> {}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use silver_common::{ForkName, MessageId, TCache, TCacheId, TCacheProducer, TReadMode};

    const TEST_DOMAIN: GossipDomain = GossipDomain::new([0; 4], ForkName::Fulu);

    use super::*;

    // Bound last, the cache drops first: its acquired reads point at the
    // consumer.
    fn mk_mcache() -> (silver_common::TProducer, Reader<Gossip>, MessageCache) {
        let producer = TCache::producer(TCacheId::ControlGossip, 1 << 14);
        let consumer = silver_common::test_util::reader(
            producer.cache_ref(),
            "test",
            TReadMode::SlidingManualFree,
        )
        .unwrap();
        (producer, consumer, MessageCache::new())
    }

    fn mk_tcache_read(producer: &mut silver_common::TProducer) -> TCacheRead {
        let mut reservation = producer.reserve(64, true).unwrap();
        reservation.write_all(&[0u8; 64]).unwrap();
        reservation.read()
    }

    #[test]
    fn delayed_approval_then_fanout_and_iwant_use_successive_owners() {
        use silver_common::{TCacheTable, TileId, routes, test_util::TestReader};

        let mut relay = TCache::producer(TCacheId::ControlGossip, 1 << 18);
        let ingress = TCache::producer(TCacheId::NetworkIngress, 1 << 16);
        let table = TCacheTable::from_iter([ingress.cache_ref(), relay.cache_ref()]);
        let mut state = Reader::<routes::BeaconState>::new(table);
        state
            .dynamic()
            .open_forwarder(TileId::BeaconState, TCacheId::ControlGossip, TReadMode::Sliding)
            .unwrap();
        let mut control = Reader::<Gossip>::new(table);
        control.open().unwrap();
        let mut network =
            TestReader::single(relay.cache_ref(), "network", TReadMode::Strict).unwrap();
        network.declare(TCacheId::ControlGossip, &[TileId::Control]);
        let mut cache = MessageCache::new();
        let id = MessageId { id: [1; 20] };
        let copy = relay.write_with(40_000, |buf| buf.fill(42)).unwrap();
        let pin = state.acquire_if_live_in::<ControlGossip>(copy).unwrap();
        for _ in 0..4 {
            let next = relay.write_with(40_000, |_| {}).unwrap();
            relay.loop_start();
            drop(state.acquire_in::<ControlGossip>(next));
            state.free();
            control.free();
            network.free();
        }
        let approved = pin.to_read().into_untyped();
        drop(pin);
        // State releases its pin before Control consumes the queued approval.
        for _ in 0..3 {
            state.free();
            control.free_undrained();
            network.free();
        }
        let fanout = cache
            .insert(id, GossipTopic::BeaconBlock, TEST_DOMAIN, approved, &mut control)
            .unwrap();
        for _ in 0..3 {
            control.free();
            network.free_undrained();
        }
        assert_eq!(network.acquire_strict(fanout).unwrap().buffer().unwrap().0[0], 42);
        network.free();
        let (iwant, _) = cache.get(&id).unwrap();
        assert_eq!(network.acquire_strict(iwant).unwrap().buffer().unwrap().0[0], 42);
        assert!(relay.reserve(1 << 16, false).is_none());
        for _ in 0..BUCKETS {
            force_rotate(&mut cache);
        }
        for _ in 0..5 {
            control.free();
            network.free();
        }
        assert!(relay.reserve(1 << 16, false).is_some());
        assert!(
            cache
                .insert(id, GossipTopic::BeaconBlock, TEST_DOMAIN, approved, &mut control)
                .is_none()
        );
        assert!(!cache.has(&id));
        assert_eq!(cache.get_ihaves(GossipTopic::BeaconBlock, TEST_DOMAIN).len(), 0);
    }

    #[test]
    fn serve_iwant() {
        let (mut producer, mut consumer, mut mcache) = mk_mcache();
        let id = MessageId { id: [1u8; 20] };
        let tc = mk_tcache_read(&mut producer);
        mcache.insert(id, GossipTopic::BeaconBlock, TEST_DOMAIN, tc, &mut consumer);
        assert!(matches!(mcache.get(&id), Some(_)));
    }

    fn force_rotate(mcache: &mut MessageCache) {
        mcache.last_rotation -= ROTATION_INTERVAL * 2;
        mcache.maybe_rotate(Instant::now());
    }

    #[test]
    fn ihaves_cover_three_most_recent_buckets() {
        let (mut producer, mut consumer, mut mcache) = mk_mcache();

        let ids: Vec<_> = (1u8..=4).map(|b| MessageId { id: [b; 20] }).collect();
        for (i, id) in ids.iter().enumerate() {
            let tc = mk_tcache_read(&mut producer);
            mcache.insert(*id, GossipTopic::BeaconBlock, TEST_DOMAIN, tc, &mut consumer);
            if i < ids.len() - 1 {
                force_rotate(&mut mcache);
            }
        }
        assert_eq!(mcache.current_bucket, 3);

        let iter = mcache.get_ihaves(GossipTopic::BeaconBlock, TEST_DOMAIN);
        assert_eq!(iter.len(), 3);
        let mut ihaves: Vec<_> = iter.copied().collect();
        ihaves.sort_by_key(|m| m.id);
        assert_eq!(ihaves, ids[1..]);
    }

    #[test]
    fn serve_iwant_unknown_for_missing_id() {
        let (_producer, _consumer, mcache) = mk_mcache();
        let id = MessageId { id: [2u8; 20] };
        assert!(matches!(mcache.get(&id), None));
    }
}

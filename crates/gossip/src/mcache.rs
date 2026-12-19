use std::{
    collections::HashMap,
    slice,
    time::{Duration, Instant},
};

use silver_common::{
    GossipDomain, GossipTopic, GossipTraffic, MessageId, MessageIdHashState, RelayFrame, Wheel,
};
use silver_relay_pool::Retained;

const ROTATION_INTERVAL: Duration = Duration::from_millis(700);
const BUCKETS: usize = 12;
const IHAVE_BUCKETS: usize = 3;
const MAX_IHAVES_PER_TOPIC: usize = 500;
const IHAVE_GENERATION_INTERVAL: Duration = Duration::from_millis(700);

#[derive(Default)]
struct Bucket {
    messages: HashMap<MessageId, (Retained, GossipTraffic), MessageIdHashState>,
    ihaves: HashMap<(GossipTopic, GossipDomain), Vec<MessageId>>,
}

/// A rotating bucket owns a frame until the last opportunity to serve IWANT.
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
            buckets: (0..BUCKETS).map(|_| Bucket::default()).collect(),
            history: Wheel::new(ROTATION_INTERVAL),
            current_bucket: 0,
            last_rotation: Instant::now(),
            last_ihaves: Instant::now(),
        }
    }

    pub(crate) fn remember(
        &mut self,
        id: MessageId,
        topic: GossipTopic,
        domain: GossipDomain,
        frame: Retained,
    ) -> Option<Retained> {
        let bucket = &mut self.buckets[self.current_bucket];

        // TODO could have a preallocated ring of max ihaves per gossip topic.
        bucket.ihaves.entry((topic, domain)).and_modify(|v| v.push(id)).or_insert_with(|| vec![id]);
        let replaced = bucket.messages.insert(id, (frame, GossipTraffic::of(topic)));
        self.history.insert(id, Instant::now());
        replaced.map(|(owner, _)| owner)
    }

    pub(crate) fn has(&self, id: &MessageId) -> bool {
        self.buckets.iter().any(|b| b.messages.contains_key(id))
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

    pub(crate) fn maybe_rotate(&mut self, now: Instant, mut retire: impl FnMut(Retained)) {
        if now.saturating_duration_since(self.last_rotation) >= ROTATION_INTERVAL {
            self.current_bucket = (self.current_bucket + 1) % BUCKETS;

            let bucket = &mut self.buckets[self.current_bucket];
            for (_, (owner, _)) in bucket.messages.drain() {
                retire(owner);
            }
            bucket.ihaves.clear();

            self.last_rotation = now;
            self.history.maybe_rotate(now);
        }
    }

    pub(crate) fn get(&self, id: &MessageId) -> Option<(RelayFrame, GossipTraffic)> {
        self.buckets.iter().find_map(|b| {
            let (cached, traffic) = b.messages.get(id)?;
            Some((cached.ticket().into(), *traffic))
        })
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
    use silver_common::{ForkName, MessageId};
    use silver_relay_pool::GossipWriter;

    use super::*;

    const TEST_DOMAIN: GossipDomain = GossipDomain::new([0; 4], ForkName::Fulu);

    fn publication(writer: &mut GossipWriter) -> Retained {
        let frame = writer.stage_inbound(128, u64::MAX, |out| out.fill(42)).unwrap();
        writer.approve(frame.ticket).unwrap()
    }

    #[test]
    fn queued_iwant_survives_replacement_rotation_and_a_delayed_lease() {
        let mut writer = GossipWriter::new(1024);
        let network = writer.deliveries();
        let mut cache = MessageCache::new();
        let id = MessageId { id: [1; 20] };
        cache.remember(id, GossipTopic::BeaconBlock, TEST_DOMAIN, publication(&mut writer));
        let first = cache.get(&id).unwrap().0;
        let old = cache
            .remember(id, GossipTopic::BeaconBlock, TEST_DOMAIN, publication(&mut writer))
            .unwrap();
        writer.retire(old);
        writer.finish_pass(1);
        let last = cache.get(&id).unwrap().0;
        for _ in 0..BUCKETS {
            cache.maybe_rotate(cache.last_rotation + ROTATION_INTERVAL, |frame| {
                writer.retire(frame)
            });
        }
        writer.finish_pass(3);
        assert!(!cache.has(&id));
        let held = network.claim(first.ticket).unwrap();
        network.complete_through(2);
        writer.reclaim();
        assert!(network.claim(first.ticket).is_none());
        assert!(network.claim(last.ticket).is_some());
        network.complete_through(3);
        writer.reclaim();
        assert!(network.claim(last.ticket).is_none());
        assert_eq!(&held[..], &[42; 128]);
        assert!(writer.stage_inbound(1024, 0, |_| {}).is_err());
        drop(held);
        writer.stage_inbound(1024, 0, |_| {}).unwrap();
    }

    fn force_rotate(mcache: &mut MessageCache) {
        mcache.last_rotation -= ROTATION_INTERVAL * 2;
        mcache.maybe_rotate(Instant::now(), drop);
    }

    #[test]
    fn ihaves_cover_three_most_recent_buckets() {
        let mut writer = GossipWriter::new(1024);
        let mut mcache = MessageCache::new();

        let ids: Vec<_> = (1u8..=4).map(|b| MessageId { id: [b; 20] }).collect();
        for (i, id) in ids.iter().enumerate() {
            let tc = publication(&mut writer);
            mcache.remember(*id, GossipTopic::BeaconBlock, TEST_DOMAIN, tc);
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
        let mcache = MessageCache::new();
        let id = MessageId { id: [2u8; 20] };
        assert!(matches!(mcache.get(&id), None));
    }
}

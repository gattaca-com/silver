use std::collections::VecDeque;

use fxhash::FxHashMap;
use silver_common::{GossipKind, NewGossipMsg, PeerConnectionId, SszCache, TProducer};

struct ControlConfig {
    capacity: usize,
    peer_limit: usize,
    evict_oldest: bool,
}

impl ControlConfig {
    fn for_kind(kind: GossipKind, validators: usize) -> Self {
        use GossipKind::*;
        let capacity = match kind {
            BeaconBlock | ExecutionPayload => 8,
            DataColumnSidecar | VoluntaryExit | ProposerSlashing | AttesterSlashing |
            BlsToExecutionChange => 256,
            BeaconAggregateAndProof => 2048,
            BeaconAttestation => (validators / 32).max(1),
            PayloadAttestationMessage | SyncCommittee => 1024,
            SyncCommitteeContributionAndProof => 128,
            ExecutionPayloadBid | ProposerPreferences => 64,
        };
        let peer_limit = if kind == BeaconBlock { 3 } else { (capacity / 4).max(1) };
        let evict_oldest = matches!(
            kind,
            BeaconAggregateAndProof |
                BeaconAttestation |
                PayloadAttestationMessage |
                SyncCommittee |
                SyncCommitteeContributionAndProof
        );
        Self { capacity, peer_limit, evict_oldest }
    }
}

struct Queue {
    config: ControlConfig,
    messages: Box<[Option<NewGossipMsg>]>,
    head: usize,
    len: usize,
    by_peer: FxHashMap<PeerConnectionId, usize>,
    // Either reference may be missing from the oldest message. Track each
    // subsequence so advancing a floor never searches the message ring.
    processing: VecDeque<u64>,
    relay: VecDeque<u64>,
}

impl Queue {
    fn new(config: ControlConfig) -> Self {
        let capacity = config.capacity;
        Self {
            config,
            messages: vec![None; capacity].into_boxed_slice(),
            head: 0,
            len: 0,
            by_peer: FxHashMap::with_capacity_and_hasher(capacity, Default::default()),
            processing: VecDeque::with_capacity(capacity),
            relay: VecDeque::with_capacity(capacity),
        }
    }

    fn admits(&self, peer: PeerConnectionId) -> bool {
        (self.len < self.config.capacity || self.config.evict_oldest) &&
            self.by_peer.get(&peer).is_none_or(|&count| count < self.config.peer_limit)
    }

    fn push(&mut self, message: NewGossipMsg) {
        debug_assert!(self.admits(message.stream_id.peer()));
        if self.len == self.config.capacity {
            self.pop();
        }

        *self.by_peer.entry(message.stream_id.peer()).or_default() += 1;
        if message.ssz_cache == SszCache::Gossip {
            self.processing.push_back(message.ssz.seq());
        }
        if let Some(copy) = message.protobuf {
            self.relay.push_back(copy.seq());
        }
        self.messages[(self.head + self.len) % self.config.capacity] = Some(message);
        self.len += 1;
    }

    fn pop(&mut self) -> NewGossipMsg {
        let message = self.messages[self.head].take().unwrap();
        self.head = (self.head + 1) % self.config.capacity;
        self.len -= 1;
        let peer = message.stream_id.peer();
        let count = self.by_peer.get_mut(&peer).unwrap();
        *count -= 1;
        if *count == 0 {
            self.by_peer.remove(&peer);
        }
        if message.ssz_cache == SszCache::Gossip {
            self.processing.pop_front();
        }
        if message.protobuf.is_some() {
            self.relay.pop_front();
        }
        message
    }
}

pub(crate) struct GossipQueues {
    queues: Box<[Queue; GossipKind::COUNT]>,
    pending: usize,
}

impl Default for GossipQueues {
    fn default() -> Self {
        let queues =
            GossipKind::ALL.map(|kind| Queue::new(ControlConfig::for_kind(kind, 32 * 2048)));
        Self { queues: Box::new(queues), pending: 0 }
    }
}

impl GossipQueues {
    pub(crate) fn configure(&mut self, validators: usize) {
        let kind = GossipKind::BeaconAttestation;
        let queue = &mut self.queues[kind as usize];
        assert_eq!(queue.len, 0);
        *queue = Queue::new(ControlConfig::for_kind(kind, validators));
    }

    pub(crate) fn admits(&self, kind: GossipKind, peer: PeerConnectionId) -> bool {
        self.queues[kind as usize].admits(peer)
    }

    pub(crate) fn push(&mut self, kind: GossipKind, message: NewGossipMsg) {
        self.queues[kind as usize].push(message);
        self.pending |= 1 << kind as usize;
    }

    pub(crate) fn release(&mut self) -> Option<NewGossipMsg> {
        if self.pending == 0 {
            return None;
        }
        let index = self.pending.trailing_zeros() as usize;
        let queue = &mut self.queues[index];
        let message = queue.pop();
        if queue.len == 0 {
            self.pending &= !(1 << index);
        }
        Some(message)
    }

    // Producer floors take effect at loop_start. Coalesce all changes in
    // this pass, including replacement of the last reference on eviction.
    pub(crate) fn retain(&self, processing: &mut TProducer, relay: &mut TProducer) {
        let mut ssz = processing.next_seq();
        let mut copy = relay.next_seq();
        let mut pending = self.pending;
        while pending != 0 {
            let queue = &self.queues[pending.trailing_zeros() as usize];
            if let Some(&seq) = queue.processing.front() {
                ssz = ssz.min(seq);
            }
            if let Some(&seq) = queue.relay.front() {
                copy = copy.min(seq);
            }
            pending &= pending - 1;
        }
        processing.retain_from(ssz);
        relay.retain_from(copy);
    }
}

#[cfg(test)]
mod tests {
    use silver_common::{
        BroadcastValidation, ForkName, GossipDomain, GossipTopic, MessageId, Nanos, P2pStreamId,
        StreamProtocol, TCache, TCacheId, TCacheProducer, TCacheRead, TReadMode,
        test_util::{TestReader, follow_producer_floor},
    };

    use super::*;

    fn message(
        topic: GossipTopic,
        peer: usize,
        ssz: TCacheRead,
        protobuf: Option<TCacheRead>,
    ) -> NewGossipMsg {
        NewGossipMsg {
            stream_id: P2pStreamId::new(
                PeerConnectionId::new(peer, 1),
                1,
                StreamProtocol::GossipSubV13,
                true,
            ),
            topic,
            domain: GossipDomain::new([0; 4], ForkName::Fulu),
            ssz_cache: match ssz.id() {
                TCacheId::ControlSlot => SszCache::DataColumns,
                _ => SszCache::Gossip,
            },
            validation: BroadcastValidation::Gossip,
            msg_hash: MessageId::default(),
            recv_ts: Nanos::now(),
            ssz,
            protobuf,
        }
    }

    #[test]
    fn each_cache_retains_only_its_queued_references_across_kinds() {
        const HALF: usize = 1 << 15;
        let mut processing = TCache::producer(TCacheId::ControlProcessing, 2 * HALF);
        let mut relay = TCache::producer(TCacheId::ControlGossip, 2 * HALF);
        let mut slot = TCache::producer(TCacheId::ControlSlot, 2 * HALF);
        let mut readers = [&processing, &relay].map(|producer| {
            TestReader::single(producer.cache_ref(), "", TReadMode::Strict).unwrap()
        });
        let half = processing.cache_ref().max_payload_len() - HALF;
        let mut advance =
            |queues: &GossipQueues, processing: &mut TProducer, relay: &mut TProducer| {
                queues.retain(processing, relay);
                processing.loop_start();
                relay.loop_start();
                for reader in &mut readers {
                    follow_producer_floor(reader);
                }
            };

        let mut queues = GossipQueues::default();
        queues.configure(32);
        let column = GossipTopic::DataColumnSidecar(0);
        let vote = GossipTopic::BeaconAttestation(0);
        let slot_read = slot.write_with(8, |_| {}).unwrap();
        let first = processing.write_with(half, |_| {}).unwrap();
        let copy = relay.write_with(half, |_| {}).unwrap();
        let second = processing.write_with(half, |_| {}).unwrap();
        let last_copy = relay.write_with(half, |_| {}).unwrap();
        queues.push(GossipKind::DataColumnSidecar, message(column, 0, slot_read, None));
        queues.push(GossipKind::DataColumnSidecar, message(column, 1, first, None));
        queues.push(GossipKind::DataColumnSidecar, message(column, 2, slot_read, Some(copy)));
        queues.push(GossipKind::BeaconAttestation, message(vote, 1, second, Some(last_copy)));

        advance(&queues, &mut processing, &mut relay);
        assert!(processing.reserve(1, false).is_none());
        assert!(relay.reserve(1, false).is_none());
        assert_eq!(queues.release().unwrap().ssz, slot_read);
        assert_eq!(queues.release().unwrap().ssz, first);
        advance(&queues, &mut processing, &mut relay);
        let replacement = processing.write_with(half, |_| {}).unwrap();
        assert!(processing.reserve(1, false).is_none());
        assert!(relay.reserve(1, false).is_none());

        assert_eq!(queues.release().unwrap().protobuf, Some(copy));
        advance(&queues, &mut processing, &mut relay);
        relay.write_with(half, |_| {}).unwrap();
        assert!(relay.reserve(1, false).is_none());
        queues.push(GossipKind::BeaconAttestation, message(vote, 2, replacement, None));
        advance(&queues, &mut processing, &mut relay);
        assert!(processing.write_with(half, |_| {}).is_some());
        assert!(processing.reserve(1, false).is_none());
        assert!(relay.write_with(half, |_| {}).is_some());
        assert!(relay.write_with(half, |_| {}).is_some());

        assert_eq!(queues.release().unwrap().ssz, replacement);
        assert!(queues.release().is_none());
        advance(&queues, &mut processing, &mut relay);
        assert!(processing.write_with(half, |_| {}).is_some());
        assert!(relay.write_with(half, |_| {}).is_some());
    }
}

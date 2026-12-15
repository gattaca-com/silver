use std::collections::VecDeque;

use fxhash::FxHashMap;
use silver_common::{
    GossipKind, GossipOwner, NewGossipMsg, PeerConnectionId, PeerId, SszCache, TCacheRead,
    TProducer,
};

const VOTES: [GossipKind; 3] = [
    GossipKind::BeaconAttestation,
    GossipKind::PayloadAttestationMessage,
    GossipKind::SyncCommittee,
];
const VOTE_BUDGET: u32 = 2048;
const _: () = assert!(GossipKind::COUNT <= usize::BITS as usize);

struct ControlConfig {
    capacity: usize,
    peer_limit: usize,
    evict_oldest: bool,
    budget: u32,
}

impl ControlConfig {
    fn for_kind(kind: GossipKind, attestation_capacity: usize) -> Self {
        use GossipKind::*;
        let capacity = match kind {
            BeaconBlock | ExecutionPayload => 8,
            DataColumnSidecar | VoluntaryExit | ProposerSlashing | AttesterSlashing |
            BlsToExecutionChange => 256,
            BeaconAggregateAndProof => 2048,
            BeaconAttestation => attestation_capacity,
            PayloadAttestationMessage | SyncCommittee => 1024,
            SyncCommitteeContributionAndProof => 128,
            ExecutionPayloadBid | ProposerPreferences => 64,
        };
        let peer_limit = if kind == BeaconBlock { 3 } else { (capacity / 4).max(1) };
        let evict_oldest = VOTES.contains(&kind) ||
            matches!(kind, BeaconAggregateAndProof | SyncCommitteeContributionAndProof);
        let budget = match kind {
            BeaconBlock | ExecutionPayload => 4,
            BeaconAggregateAndProof => 512,
            _ if VOTES.contains(&kind) => VOTE_BUDGET,
            _ => 64,
        };
        Self { capacity, peer_limit, evict_oldest, budget }
    }
}

// Keep the admission key with the entry. A connection can disappear or
// reuse its slot while messages from that peer are still waiting.
#[derive(Clone, Copy, Hash, PartialEq, Eq)]
enum Sender {
    Peer(PeerId),
    Connection(PeerConnectionId),
}

struct RelayFloor {
    seq: u64,
    through: u32,
}

struct Queue {
    config: ControlConfig,
    messages: Box<[Option<(Sender, NewGossipMsg)>]>,
    head: usize,
    len: usize,
    by_peer: FxHashMap<Sender, usize>,
    // Either reference may be missing from the oldest message. Track each
    // subsequence so advancing a floor never searches the message ring.
    processing: VecDeque<u64>,
    relay: VecDeque<u64>,
    // Beacon State returns the producer's descriptor on approval without
    // pinning it. Protect that handoff until its first pass finishes.
    validating: VecDeque<RelayFloor>,
    published: u32,
    finished: u32,
}

impl Queue {
    fn new(config: ControlConfig) -> Self {
        let capacity = config.capacity;
        let budget = config.budget as usize;
        Self {
            config,
            messages: vec![None; capacity].into_boxed_slice(),
            head: 0,
            len: 0,
            by_peer: FxHashMap::with_capacity_and_hasher(capacity, Default::default()),
            processing: VecDeque::with_capacity(capacity),
            relay: VecDeque::with_capacity(capacity),
            validating: VecDeque::with_capacity(budget),
            published: 0,
            finished: 0,
        }
    }

    fn outstanding(&self) -> u32 {
        self.published.wrapping_sub(self.finished)
    }

    fn hold_relay(&mut self, seq: u64) {
        // A local submission can precede release of an older waiting frame.
        // The older frame now protects both, until the later completion.
        while self.validating.back().is_some_and(|last| last.seq >= seq) {
            self.validating.pop_back();
        }
        if self.validating.len() == self.config.budget as usize {
            // Local submissions bypass the limit. Extend the last range
            // rather than allocating for each extra submission.
            self.validating.back_mut().unwrap().through = self.published;
        } else {
            self.validating.push_back(RelayFloor { seq, through: self.published });
        }
    }

    fn admits(&self, peer: Sender) -> bool {
        (self.len < self.config.capacity || self.config.evict_oldest) &&
            self.by_peer.get(&peer).is_none_or(|&count| count < self.config.peer_limit)
    }

    fn push(&mut self, peer: Sender, message: NewGossipMsg) {
        debug_assert!(self.admits(peer));
        if self.len == self.config.capacity {
            self.pop();
        }

        *self.by_peer.entry(peer).or_default() += 1;
        if message.ssz_cache == SszCache::Gossip {
            self.processing.push_back(message.ssz.seq());
        }
        if let Some(copy) = message.protobuf {
            self.relay.push_back(copy.seq());
        }
        self.messages[(self.head + self.len) % self.config.capacity] = Some((peer, message));
        self.len += 1;
    }

    fn pop(&mut self) -> NewGossipMsg {
        let (peer, message) = self.messages[self.head].take().unwrap();
        self.head = (self.head + 1) % self.config.capacity;
        self.len -= 1;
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
    peers: FxHashMap<PeerConnectionId, PeerId>,
    pending: usize,
    validating: usize,
    blocked: usize,
    next_vote: usize,
}

impl GossipQueues {
    pub(crate) fn new(validator_count: usize) -> Self {
        let capacity = (validator_count / 32).max(1);
        let queues =
            GossipKind::ALL.map(|kind| Queue::new(ControlConfig::for_kind(kind, capacity)));
        Self {
            queues: Box::new(queues),
            peers: FxHashMap::default(),
            pending: 0,
            validating: 0,
            blocked: 0,
            next_vote: 0,
        }
    }

    pub(super) fn connected(&mut self, connection: PeerConnectionId, id: PeerId) {
        self.peers.insert(connection, id);
    }

    pub(super) fn disconnected(&mut self, connection: PeerConnectionId) {
        self.peers.remove(&connection);
    }

    fn sender(&self, connection: PeerConnectionId) -> Sender {
        // Frames and connection notifications travel over separate queues.
        self.peers.get(&connection).copied().map_or(Sender::Connection(connection), Sender::Peer)
    }

    pub(crate) fn admits(&self, kind: GossipKind, peer: PeerConnectionId) -> bool {
        self.queues[kind as usize].admits(self.sender(peer))
    }

    pub(crate) fn push(&mut self, kind: GossipKind, message: NewGossipMsg) {
        debug_assert_eq!(message.topic.kind(), Some(kind));
        let peer = self.sender(message.stream_id.peer());
        self.queues[kind as usize].push(peer, message);
        self.pending |= 1 << kind as usize;
    }

    fn update_budget(&mut self, kind: GossipKind) {
        let queue = &self.queues[kind as usize];
        let (mask, outstanding) = if VOTES.contains(&kind) {
            let mut mask = 0;
            let mut total = 0;
            for vote in VOTES {
                mask |= 1 << vote as usize;
                total += self.queues[vote as usize].outstanding();
            }
            (mask, total)
        } else {
            (1 << kind as usize, queue.outstanding())
        };
        if outstanding >= queue.config.budget {
            self.blocked |= mask;
        } else {
            self.blocked &= !mask;
        }
    }

    pub(crate) fn charge(&mut self, kind: GossipKind, protobuf: Option<TCacheRead>) {
        let queue = &mut self.queues[kind as usize];
        queue.published = queue.published.wrapping_add(1);
        if GossipOwner::BeaconState.owns(kind) &&
            let Some(copy) = protobuf
        {
            queue.hold_relay(copy.seq());
            self.validating |= 1 << kind as usize;
        }
        self.update_budget(kind);
    }

    pub(crate) fn finished(&mut self, owner: GossipOwner, finished: &[u32; GossipKind::COUNT]) {
        for kind in GossipKind::ALL {
            if !owner.owns(kind) {
                continue;
            }
            let queue = &mut self.queues[kind as usize];
            let count = finished[kind as usize];
            let advance = count.wrapping_sub(queue.finished);
            if advance != 0 && advance <= queue.outstanding() {
                while queue
                    .validating
                    .front()
                    .is_some_and(|floor| floor.through.wrapping_sub(queue.finished) <= advance)
                {
                    queue.validating.pop_front();
                }
                if queue.validating.is_empty() {
                    self.validating &= !(1 << kind as usize);
                }
                queue.finished = count;
                self.update_budget(kind);
            }
        }
    }

    pub(crate) fn release(&mut self) -> Option<NewGossipMsg> {
        let ready = self.pending & !self.blocked;
        if ready == 0 {
            return None;
        }
        let mut kind = GossipKind::ALL[ready.trailing_zeros() as usize];
        if VOTES.contains(&kind) {
            loop {
                kind = VOTES[self.next_vote];
                self.next_vote = (self.next_vote + 1) % VOTES.len();
                if ready & (1 << kind as usize) != 0 {
                    break;
                }
            }
        }
        let index = kind as usize;
        let queue = &mut self.queues[index];
        let message = queue.pop();
        if queue.len == 0 {
            self.pending &= !(1 << index);
        }
        self.charge(kind, message.protobuf);
        Some(message)
    }

    // Producer floors take effect at loop_start. Coalesce all changes in
    // this pass, including replacement of the last reference on eviction.
    pub(crate) fn retain(&self, processing: &mut TProducer, relay: &mut TProducer) {
        let mut ssz = processing.next_seq();
        let mut copy = relay.next_seq();
        let mut pending = self.pending | self.validating;
        while pending != 0 {
            let queue = &self.queues[pending.trailing_zeros() as usize];
            if let Some(&seq) = queue.processing.front() {
                ssz = ssz.min(seq);
            }
            if let Some(&seq) = queue.relay.front() {
                copy = copy.min(seq);
            }
            if let Some(floor) = queue.validating.front() {
                copy = copy.min(floor.seq);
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
    fn snapshots_restore_each_owners_capacity_once() {
        let mut queues = GossipQueues::new(256);
        let block = GossipKind::BeaconBlock;
        let column = GossipKind::DataColumnSidecar;
        let mut cache = TCache::producer(TCacheId::ControlProcessing, 1 << 16);
        let ssz = cache.write_with(1, |_| {}).unwrap();
        for peer in 0..8 {
            queues.push(block, message(GossipTopic::BeaconBlock, peer, ssz, None));
        }
        for _ in 0..4 {
            assert_eq!(queues.release().unwrap().topic, GossipTopic::BeaconBlock);
        }
        for _ in 0..64 {
            queues.charge(column, None);
        }
        queues.push(column, message(GossipTopic::DataColumnSidecar(1), 0, ssz, None));
        assert!(queues.release().is_none());

        let mut finished = [0; GossipKind::COUNT];
        finished[block as usize] = 3;
        finished[column as usize] = 1;
        queues.finished(GossipOwner::DataColumns, &finished);
        assert_eq!(queues.release().unwrap().topic, GossipTopic::DataColumnSidecar(1));
        assert!(queues.release().is_none());
        queues.finished(GossipOwner::BeaconState, &finished);
        for _ in 0..3 {
            assert_eq!(queues.release().unwrap().topic, GossipTopic::BeaconBlock);
        }
        for count in [3, 2, 8] {
            finished[block as usize] = count;
            queues.finished(GossipOwner::BeaconState, &finished);
            assert!(queues.release().is_none());
        }
        finished[block as usize] = 4;
        queues.finished(GossipOwner::BeaconState, &finished);
        assert_eq!(queues.release().unwrap().stream_id.peer(), PeerConnectionId::new(7, 1));
    }

    #[test]
    fn completion_and_publication_counts_wrap_independently() {
        let mut queues = GossipQueues::new(256);
        let kind = GossipKind::ExecutionPayload;
        let index = kind as usize;
        queues.queues[index].published = u32::MAX - 1;
        queues.queues[index].finished = u32::MAX - 1;
        for _ in 0..4 {
            queues.charge(kind, None);
        }
        let mut finished = [0; GossipKind::COUNT];
        for (count, outstanding) in [(u32::MAX, 3), (1, 1), (0, 1), (3, 1), (2, 0)] {
            finished[index] = count;
            queues.finished(GossipOwner::BeaconState, &finished);
            assert_eq!(queues.queues[index].outstanding(), outstanding);
        }
    }

    #[test]
    fn votes_share_one_budget_and_rotate_at_each_refill_behind_blocks() {
        let mut queues = GossipQueues::new(256);
        let mut cache = TCache::producer(TCacheId::ControlProcessing, 1 << 16);
        let ssz = cache.write_with(1, |_| {}).unwrap();
        for _ in 0..VOTE_BUDGET {
            queues.charge(GossipKind::BeaconAttestation, None);
        }
        let topics = [
            GossipTopic::BeaconAttestation(0),
            GossipTopic::PayloadAttestationMessage,
            GossipTopic::SyncCommittee(0),
        ];
        for topic in topics.repeat(2) {
            queues.push(topic.kind().unwrap(), message(topic, 0, ssz, None));
        }
        assert!(queues.release().is_none());
        let block = message(GossipTopic::BeaconBlock, 0, ssz, None);
        queues.push(GossipKind::BeaconBlock, block);
        assert_eq!(queues.release().unwrap().topic, block.topic);

        let mut finished = [0; GossipKind::COUNT];
        for topic in topics.repeat(2) {
            assert!(queues.release().is_none());
            finished[GossipKind::BeaconAttestation as usize] += 1;
            queues.finished(GossipOwner::BeaconState, &finished);
            assert_eq!(queues.release().unwrap().topic, topic);
        }
    }

    #[test]
    fn delayed_block_approval_keeps_the_relay_and_iwant_bytes_live() {
        use silver_common::{TCacheTable, TileId, routes, test_util::column_forwarder, typed};

        use crate::mcache::MessageCache;

        let mut queues = GossipQueues::new(128);
        let mut processing = TCache::producer(TCacheId::ControlProcessing, 1 << 16);
        let mut relay = TCache::producer(TCacheId::ControlGossip, 1 << 22);
        let ingress = TCache::producer(TCacheId::NetworkIngress, 1 << 16);
        let mut columns = column_forwarder(&[&relay]);
        let mut reader = typed::Reader::<routes::Gossip>::new(TCacheTable::from_iter([
            ingress.cache_ref(),
            relay.cache_ref(),
        ]));
        reader.open().unwrap();
        let mut network =
            TestReader::single(relay.cache_ref(), "network", TReadMode::Strict).unwrap();
        network.declare(TCacheId::ControlGossip, &[TileId::Control, TileId::Columns]);
        let mut cache = MessageCache::new();
        let topic = GossipTopic::BeaconBlock;
        let kind = GossipKind::BeaconBlock;
        let ssz = processing.write_with(8, |_| {}).unwrap();
        // Cross a tail bucket without reaching the producer's normal publish threshold.
        let copy = relay.write_with(40_000, |buf| buf.fill(42)).unwrap();
        queues.push(kind, message(topic, 1, ssz, Some(copy)));
        let local = relay.write_with(40_000, |buf| buf.fill(9)).unwrap();
        queues.charge(kind, Some(local));
        let block = queues.release().unwrap();
        let mut finished = [0; GossipKind::COUNT];
        for count in 0..=2 {
            finished[kind as usize] = count;
            queues.finished(GossipOwner::BeaconState, &finished);
            for _ in 0..8 {
                queues.retain(&mut processing, &mut relay);
                relay.loop_start();
                columns.free();
                reader.free();
                network.free();
            }
            match count {
                0 => assert!(network.acquire_strict(local).is_some()),
                1 => {
                    assert!(!cache.has(&block.msg_hash));
                    cache.insert(block.msg_hash, topic, block.domain, copy, &mut reader);
                    assert_eq!(network.acquire_strict(copy).unwrap().buffer().unwrap().0[0], 42);
                }
                _ => {
                    assert_eq!(queues.validating, 0);
                    let (iwant, _) = cache.get(&block.msg_hash).unwrap();
                    assert_eq!(network.acquire_strict(iwant).unwrap().buffer().unwrap().0[0], 42);
                }
            }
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

        let mut queues = GossipQueues::new(32);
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

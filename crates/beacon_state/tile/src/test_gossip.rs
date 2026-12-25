use flux::timing::Nanos;
use silver_beacon_state_data::B256;
use silver_common::{
    GossipTopic, MessageId, NewGossipMsg, P2pStreamId, PeerConnectionId, StreamProtocol, TCache,
    TCacheId, TCacheProducer, TCacheRead, TProducer,
};

pub const TEST_STREAM_ID: P2pStreamId =
    P2pStreamId::new(PeerConnectionId::new(0, 0), 0, StreamProtocol::Unset, false);

pub struct GossipProducer {
    pub ssz: TProducer,
    pub frames: TProducer,
}

impl GossipProducer {
    pub fn new() -> Self {
        Self {
            ssz: TCache::producer(TCacheId::ControlProcessing, 1 << 20),
            frames: TCache::producer(TCacheId::ControlGossip, 1 << 20),
        }
    }
}

impl std::ops::Deref for GossipProducer {
    type Target = TProducer;
    fn deref(&self) -> &Self::Target {
        &self.ssz
    }
}

impl std::ops::DerefMut for GossipProducer {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.ssz
    }
}

pub fn root_with(idx: u64, tag: u8) -> B256 {
    let mut r = [0u8; 32];
    r[..8].copy_from_slice(&idx.to_le_bytes());
    r[31] = tag;
    r
}

/// Distinct payloads expose relays that substitute the protobuf handle for SSZ.
/// The protobuf bytes are a placeholder; beacon-state forwards them without
/// decoding.
pub fn gossip_msg(producer: &mut GossipProducer, bytes: &[u8], topic: GossipTopic) -> NewGossipMsg {
    let ssz = tcache_write(producer, bytes);
    let protobuf = tcache_write(&mut producer.frames, b"encoded frame");
    NewGossipMsg {
        gossip_peer: TEST_STREAM_ID.peer(),
        stream_id: TEST_STREAM_ID,
        topic,
        domain: silver_common::GossipDomain::new([0; 4], silver_common::ForkName::Fulu),
        ssz_cache: silver_common::SszCache::Gossip,
        msg_hash: MessageId { id: [0u8; 20] },
        recv_ts: Nanos(0),
        ssz,
        protobuf: Some(protobuf),
        validation: silver_common::BroadcastValidation::Gossip,
    }
}

pub fn tcache_write(producer: &mut TProducer, bytes: &[u8]) -> TCacheRead {
    let mut r = producer.reserve(bytes.len(), true).expect("reserve");
    r.buffer().unwrap()[..bytes.len()].copy_from_slice(bytes);
    r.increment_offset(bytes.len());
    let read = r.read();
    producer.loop_start();
    read
}

pub fn from_peer(mut msg: NewGossipMsg, peer: usize, stream: u64) -> NewGossipMsg {
    msg.gossip_peer = PeerConnectionId::new(peer, 0);
    msg.stream_id =
        P2pStreamId::new(PeerConnectionId::new(peer, 0), stream, StreamProtocol::GossipSub, true);
    msg
}

use std::time::Instant;

use silver_common::{GossipMsgOut, GossipTopic, GossipTraffic, PeerConnectionId, encode_varint};
use silver_discovery::Discovery;
use silver_network::{NetworkTileInner, SendResult};
use silver_relay_pool::{GossipWriter, Refused};

/// GossipWriter allocates separate inbound and outbound budgets. Match the
/// original 512 MiB per-client footprint, including the control reservation.
pub const CLIENT_BUDGET: usize = 256 << 20;

/// The benches drive Network directly, so all claims for this frame have
/// happened by the time enqueue returns. Retry an allocation refusal after
/// spinning QUIC to collect ACKs. Never count a dropped frame as sent.
pub fn enqueue(
    tile: &mut NetworkTileInner<impl Discovery>,
    writer: &mut GossipWriter,
    peer_id: PeerConnectionId,
    payload: &[u8],
) -> bool {
    let mut prefix = [0u8; 10];
    let len = encode_varint(payload.len() as u64, &mut prefix).unwrap();
    let frame = match writer.stage_local(len + payload.len(), u64::MAX, |buf| {
        buf[..len].copy_from_slice(&prefix[..len]);
        buf[len..].copy_from_slice(payload);
    }) {
        Ok(frame) => frame,
        Err(Refused::InvalidLength) => panic!("invalid frame length {}", len + payload.len()),
        Err(_) => return false,
    };
    let owner = writer.approve(frame.ticket).expect("new local publication");
    let msg = GossipMsgOut { peer_id, frame, traffic: GossipTraffic::of(GossipTopic::BeaconBlock) };
    let result = tile.enqueue_gossip(msg, Instant::now());
    writer.retire(owner);
    writer.finish_pass(0);
    assert!(matches!(result, SendResult::Ok), "gossip dispatch failed {result:?}");
    true
}

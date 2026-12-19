//! Synthetic gossip publish: build a protobuf `RPC { publish[0] = Message {
//! topic, data: snappy } }` frame directly in the publisher's relay pool.
//!
//! Same wire layout as `silver_gossip`'s internal helper, replicated
//! here to avoid making production code pub for test-only use.

use buffa::{
    encoding::{Tag, WireType, encode_varint, varint_len},
    types::{bytes_encoded_len, encode_bytes, encode_string, string_encoded_len},
};
use silver_common::RelayFrame;
use silver_relay_pool::{GossipWriter, Refused};

#[derive(Debug)]
pub enum InjectError {
    Disconnected,
    Refused(Refused),
}

impl std::fmt::Display for InjectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Disconnected => f.write_str("publisher is disconnected"),
            Self::Refused(reason) => write!(f, "relay pool refused publish: {reason:?}"),
        }
    }
}

impl std::error::Error for InjectError {}

/// After enqueueing the frame, finish the writer pass with the send queue
/// count.
pub fn build_publish_frame(
    writer: &mut GossipWriter,
    wire_topic: &str,
    snappy_data: &[u8],
) -> Result<RelayFrame, InjectError> {
    let (len, encode) = publish_payload(wire_topic, snappy_data);
    build_local_frame(writer, len, encode)
}

/// Encode a topic payload in local publication storage. The synthetic
/// publisher has no validator or message cache. Approve immediately and
/// keep the owner through the caller's next send-queue handoff.
///
/// The caller must invoke [GossipWriter::finish_pass] after enqueueing
/// all sends of this frame, including when there are no recipients.
pub fn build_local_frame(
    writer: &mut GossipWriter,
    len: usize,
    encode: impl FnOnce(&mut [u8]),
) -> Result<RelayFrame, InjectError> {
    let frame = writer.stage_local(len, u64::MAX, encode).map_err(InjectError::Refused)?;
    let owner = writer.approve(frame.ticket).expect("new local publication");
    writer.retire(owner);
    Ok(frame)
}

pub(crate) fn publish_payload<'a>(
    wire_topic: &'a str,
    snappy_data: &'a [u8],
) -> (usize, impl FnOnce(&mut [u8]) + 'a) {
    // Fields 1..=15 encode as 1-byte tags. RPC.publish = 2; Message.data = 2;
    // Message.topic = 4.
    const TAG_LEN: usize = 1;

    let inner_len =
        TAG_LEN + bytes_encoded_len(snappy_data) + TAG_LEN + string_encoded_len(wire_topic);
    let rpc_len = TAG_LEN + varint_len(inner_len as u64) + inner_len;
    let total = varint_len(rpc_len as u64) + rpc_len;

    (total, move |mut cursor: &mut [u8]| {
        encode_varint(rpc_len as u64, &mut cursor);

        Tag::new(2, WireType::LengthDelimited).encode(&mut cursor); // RPC.publish
        encode_varint(inner_len as u64, &mut cursor);

        Tag::new(2, WireType::LengthDelimited).encode(&mut cursor); // Message.data
        encode_bytes(snappy_data, &mut cursor);

        Tag::new(4, WireType::LengthDelimited).encode(&mut cursor); // Message.topic
        encode_string(wire_topic, &mut cursor);
    })
}

/// snappy-raw compress. Tests craft opaque "SSZ-shaped" random payloads; the
/// echo side's GossipCompressionTile will reject them as invalid on the
/// downstream validator but the compression/dedup/mcache path will succeed —
/// which is what we're exercising.
pub fn snappy_compress(raw: &[u8]) -> Vec<u8> {
    snap::raw::Encoder::new().compress_vec(raw).expect("snappy encode")
}

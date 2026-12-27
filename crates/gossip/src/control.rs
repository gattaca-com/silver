use buffa::{
    RepeatedView,
    encoding::{Tag, WireType, encode_varint, varint_len},
    types::{bytes_encoded_len, encode_bytes, encode_string, string_encoded_len},
};
use silver_common::{
    Error, GossipDomain, GossipOffer, GossipTopic, MESSAGE_ID_LEN, MessageId, P2pStreamId,
    PeerEvent, TCacheProducer, TCacheRead, TProducer, cell_store::PartialColumnsMode,
};

use crate::{
    GossipHandlerEvent, GossipTx, SpinEvent,
    dedup::DedupCache,
    field_budget::MAX_RPC_FIELDS,
    generated::{
        ControlGraftView, ControlIDontWantView, ControlIHaveView, ControlIWantView,
        ControlPruneView, rpc::SubOptsView,
    },
    handler::{ActiveDomains, Dispatch},
    mcache::MessageCache,
    topic_preview,
};

/// Encoded bytes of the IHAVE entries in a `ControlMessage`: each its field
/// tag, length prefix and body.
pub(super) fn ihave_entries_len<'a>(haves: &RepeatedView<'a, ControlIHaveView<'a>>) -> usize {
    haves
        .into_iter()
        .map(|ihave| {
            let topic = ihave.topic_id.map_or(0, |topic| 1 + string_encoded_len(topic));
            entry_len(topic + message_ids_len(&ihave.message_ids))
        })
        .sum()
}

pub(super) fn iwant_entries_len<'a>(wants: &RepeatedView<'a, ControlIWantView<'a>>) -> usize {
    wants.into_iter().map(|iwant| entry_len(message_ids_len(&iwant.message_ids))).sum()
}

pub(super) fn idontwant_entries_len<'a>(
    dontwants: &RepeatedView<'a, ControlIDontWantView<'a>>,
) -> usize {
    dontwants.into_iter().map(|idontwant| entry_len(message_ids_len(&idontwant.message_ids))).sum()
}

fn message_ids_len(ids: &RepeatedView<'_, &[u8]>) -> usize {
    ids.into_iter().map(|id| 1 + bytes_encoded_len(id)).sum()
}

fn entry_len(body: usize) -> usize {
    1 + varint_len(body as u64) + body
}

pub(super) fn handle_subscriptions<'a>(
    stream_id: &P2pStreamId,
    subscriptions: RepeatedView<'a, SubOptsView<'a>>,
    domains: &ActiveDomains,
    emit: &mut impl FnMut(GossipHandlerEvent),
) {
    for subscription in subscriptions {
        if let Some(topic) = subscription.topic_id &&
            let Some(subscribe) = subscription.subscribe
        {
            let Ok((topic, digest)) = gossip_topic(topic, domains.parse_subscription(topic)) else {
                continue;
            };
            if subscribe {
                emit(GossipHandlerEvent::PeerEvent(PeerEvent::P2pGossipTopicSubscribe {
                    p2p_peer: stream_id.peer(),
                    topic,
                    digest,
                }));
                if let GossipTopic::DataColumnSidecar(subnet) = topic {
                    // Replacement semantics: absent flags clear earlier bits.
                    let requests = subscription.requests_partial.unwrap_or(false);
                    let advertised = subscription.supports_sending_partial.unwrap_or(false);
                    emit(GossipHandlerEvent::PeerEvent(PeerEvent::P2pGossipPartialCaps {
                        digest,
                        p2p_peer: stream_id.peer(),
                        subnet,
                        requests,
                        supports_sending: requests || advertised,
                    }));
                }
            } else {
                emit(GossipHandlerEvent::PeerEvent(PeerEvent::P2pGossipTopicUnsubscribe {
                    p2p_peer: stream_id.peer(),
                    topic,
                    digest,
                }));
            }
        }
    }
}

pub(super) fn handle_grafts<'a>(
    stream_id: &P2pStreamId,
    grafts: &RepeatedView<'a, ControlGraftView<'a>>,
    domains: &ActiveDomains,
    emit: &mut impl FnMut(GossipHandlerEvent),
) {
    for graft in grafts {
        if let Some(topic) = graft.topic_id {
            let Ok((topic, digest)) = gossip_topic(topic, domains.parse(topic)) else {
                continue;
            };
            silver_log::debug!(?stream_id, ?topic, "GRAFT received");
            emit(GossipHandlerEvent::PeerEvent(PeerEvent::P2pGossipTopicGraft {
                p2p_peer: stream_id.peer(),
                topic,
                digest,
            }));
        }
    }
}

pub(super) fn handle_prunes<'a>(
    stream_id: &P2pStreamId,
    prunes: &RepeatedView<'a, ControlPruneView<'a>>,
    domains: &ActiveDomains,
    emit: &mut impl FnMut(GossipHandlerEvent),
) {
    for prune in prunes {
        if let Some(topic) = prune.topic_id {
            let Ok((topic, digest)) = gossip_topic(topic, domains.parse(topic)) else {
                continue;
            };
            silver_log::debug!(?stream_id, ?topic, "PRUNE received");

            // TODO: prune.peers may contain list of signed peer records of alternate peers
            // but e.g. Lighthouse does not send peer records. So maybe just ignore?
            emit(GossipHandlerEvent::PeerEvent(PeerEvent::P2pGossipTopicPrune {
                p2p_peer: stream_id.peer(),
                topic,
                digest,
                backoff_seconds: prune.backoff,
            }));
        }
    }
}

// A frame's fields besides its ids: control, ihave, topic_id.
const MAX_IHAVE_IDS: usize = MAX_RPC_FIELDS as usize - 3;
// control, then iwant or idontwant.
pub(super) const MAX_WANT_IDS: usize = MAX_RPC_FIELDS as usize - 2;

pub(super) fn handle_iwants<'a>(
    stream_id: &P2pStreamId,
    wants: &RepeatedView<'a, ControlIWantView<'a>>,
    mcache: &mut MessageCache,
    emit: &mut impl FnMut(GossipHandlerEvent),
) {
    for iwant in wants {
        for want in &iwant.message_ids {
            let Some(hash) = message_id(want, stream_id, emit) else {
                continue;
            };

            if let Some((tcache, traffic)) = mcache.get(&hash) {
                emit(GossipHandlerEvent::PeerEvent(PeerEvent::P2pGossipWant {
                    p2p_peer: stream_id.peer(),
                    hash,
                    tcache,
                    traffic,
                }));
            } else {
                match mcache.history(&hash) {
                    Some(ts) => {
                        silver_log::debug!(?stream_id, ?hash, elapsed=?ts.elapsed(),  "IWANT for message > 8.4s old");
                    }
                    None => {
                        silver_log::debug!(?stream_id, ?hash, "WANT message not in cache");
                    }
                }
            }
        }
    }
}

pub(super) fn handle_idontwants<'a>(
    stream_id: &P2pStreamId,
    wants: &RepeatedView<'a, ControlIDontWantView<'a>>,
    emit: &mut impl FnMut(GossipHandlerEvent),
) {
    for idontwant in wants {
        for dontwant in &idontwant.message_ids {
            let Some(hash) = message_id(dontwant, stream_id, emit) else {
                continue;
            };
            emit(GossipHandlerEvent::PeerEvent(PeerEvent::P2pGossipDontWant {
                p2p_peer: stream_id.peer(),
                hash,
            }));
        }
    }
}

/// Count all advertised IDs and offer the unseen ones to the peer manager.
pub(super) fn handle_ihaves<'a, I, F>(
    stream_id: &P2pStreamId,
    haves: &RepeatedView<'a, ControlIHaveView<'a>>,
    domains: &ActiveDomains,
    mcache: &MessageCache,
    dedup: &DedupCache,
    out: &mut Dispatch<'_, I, F>,
    scratch_buffer: &mut Vec<GossipOffer>,
) where
    F: FnMut(SpinEvent<'_>, &mut GossipTx, Option<&mut I>),
{
    if haves.is_empty() {
        return;
    }
    scratch_buffer.clear();
    let mut received = 0;
    for ihave in haves {
        if let Some(topic) = ihave.topic_id {
            let Ok((topic, digest)) = gossip_topic(topic, domains.parse(topic)) else {
                continue;
            };
            let observable = topic.kind().is_some() && out.tx.subscribed(topic, digest);
            for have in &ihave.message_ids {
                let Some(hash) = message_id(have, stream_id, &mut |e| out.emit(e)) else {
                    continue;
                };
                received += 1;
                if observable && !mcache.has(&hash) && !dedup.has(&hash) {
                    scratch_buffer.push(GossipOffer { id: hash, topic, digest });
                }
            }
        }
    }
    out.dispatch(SpinEvent::IHave { peer: stream_id.peer(), received, wanted: scratch_buffer });
}

/// Encode an `RPC { control: ControlMessage { ihave: [ ControlIHave { topic_id,
/// message_ids } ] } }` frame directly into a TCache reservation. Single copy
/// per `MessageId` (via `encode_bytes`'s `put_slice`), no intermediate heap.
pub(crate) fn copy_ihaves_to_protobuf_output<'a>(
    producer: &mut TProducer,
    topic: &str,
    message_ids: impl ExactSizeIterator<Item = &'a MessageId>,
) -> Result<TCacheRead, Error> {
    // Fields 1..=15 encode as 1-byte tags (varint < 128).
    // RPC.control = field 3, ControlMessage.ihave = field 1,
    // ControlIHave.topic_id = field 1, ControlIHave.message_ids = field 2.
    const TAG_LEN: usize = 1;
    let message_ids = message_ids.take(MAX_IHAVE_IDS);
    let (id_count, _) = message_ids.size_hint();
    let ids_len = id_count * (TAG_LEN + varint_len(MESSAGE_ID_LEN as u64) + MESSAGE_ID_LEN);
    //let ids_len: usize =
    //    message_ids.iter().map(|id| TAG_LEN + bytes_encoded_len(&id[..])).sum();
    let ihave_inner_len = TAG_LEN + string_encoded_len(topic) + ids_len;
    let control_inner_len = TAG_LEN + varint_len(ihave_inner_len as u64) + ihave_inner_len;
    let rpc_len = TAG_LEN + varint_len(control_inner_len as u64) + control_inner_len;
    let total = varint_len(rpc_len as u64) + rpc_len;

    let mut reservation = producer.reserve(total, true).ok_or(Error::BufferTooSmall)?;
    let out = producer.reservation_buffer(&mut reservation)?;
    // `&mut [u8]` implements `BufMut` and advances in-place on each put.
    let mut cursor: &mut [u8] = &mut out[..total];

    encode_varint(rpc_len as u64, &mut cursor);

    // RPC.control (field 3, LD).
    Tag::new(3, WireType::LengthDelimited).encode(&mut cursor);
    encode_varint(control_inner_len as u64, &mut cursor);

    // ControlMessage.ihave (field 1, LD) — single ControlIHave entry.
    Tag::new(1, WireType::LengthDelimited).encode(&mut cursor);
    encode_varint(ihave_inner_len as u64, &mut cursor);

    // ControlIHave.topic_id (field 1, string).
    Tag::new(1, WireType::LengthDelimited).encode(&mut cursor);
    encode_string(topic, &mut cursor);

    // ControlIHave.message_ids (field 2, bytes, repeated).
    for id in message_ids {
        Tag::new(2, WireType::LengthDelimited).encode(&mut cursor);
        encode_bytes(&id[..], &mut cursor);
    }

    reservation.increment_offset(total);
    Ok(reservation.read())
}

/// Encode an `RPC { control: ControlMessage { iwant: [ ControlIWant {
/// message_ids } ] } }` frame directly into a TCache reservation. No
/// topic_id field (IWANT is not topic-scoped).
pub fn copy_iwants_to_protobuf_output<'a>(
    producer: &mut TProducer,
    message_ids: impl ExactSizeIterator<Item = &'a MessageId>,
) -> Result<TCacheRead, Error> {
    // RPC.control = field 3, ControlMessage.iwant = field 2,
    // ControlIWant.message_ids = field 1. All ≤ 15 → 1-byte tags.
    const TAG_LEN: usize = 1;
    let message_ids = message_ids.take(MAX_WANT_IDS);
    let (id_count, _) = message_ids.size_hint();
    let ids_len = id_count * (TAG_LEN + varint_len(MESSAGE_ID_LEN as u64) + MESSAGE_ID_LEN);
    let iwant_inner_len = ids_len;
    let control_inner_len = TAG_LEN + varint_len(iwant_inner_len as u64) + iwant_inner_len;
    let rpc_len = TAG_LEN + varint_len(control_inner_len as u64) + control_inner_len;
    let total = varint_len(rpc_len as u64) + rpc_len;

    let mut reservation = producer.reserve(total, true).ok_or(Error::BufferTooSmall)?;
    let out = producer.reservation_buffer(&mut reservation)?;
    let mut cursor: &mut [u8] = &mut out[..total];

    encode_varint(rpc_len as u64, &mut cursor);

    // RPC.control (field 3, LD).
    Tag::new(3, WireType::LengthDelimited).encode(&mut cursor);
    encode_varint(control_inner_len as u64, &mut cursor);

    // ControlMessage.iwant (field 2, LD) — single ControlIWant entry.
    Tag::new(2, WireType::LengthDelimited).encode(&mut cursor);
    encode_varint(iwant_inner_len as u64, &mut cursor);

    // ControlIWant.message_ids (field 1, bytes, repeated).
    for id in message_ids {
        Tag::new(1, WireType::LengthDelimited).encode(&mut cursor);
        encode_bytes(&id[..], &mut cursor);
    }

    reservation.increment_offset(total);
    Ok(reservation.read())
}

/// Encode an `RPC { control: ControlMessage { idontwant: [ ControlIDontWant
/// { message_ids } ] } }` frame directly into a TCache reservation. IDONTWANT
/// is not topic-scoped.
pub(crate) fn copy_idontwants_to_protobuf_output<'a>(
    producer: &mut TProducer,
    message_ids: impl ExactSizeIterator<Item = &'a MessageId>,
) -> Result<TCacheRead, Error> {
    // RPC.control = field 3, ControlMessage.idontwant = field 5,
    // ControlIDontWant.message_ids = field 1. All ≤ 15 → 1-byte tags.
    const TAG_LEN: usize = 1;
    let message_ids = message_ids.take(MAX_WANT_IDS);
    let (id_count, _) = message_ids.size_hint();
    let ids_len = id_count * (TAG_LEN + varint_len(MESSAGE_ID_LEN as u64) + MESSAGE_ID_LEN);
    let idontwant_inner_len = ids_len;
    let control_inner_len = TAG_LEN + varint_len(idontwant_inner_len as u64) + idontwant_inner_len;
    let rpc_len = TAG_LEN + varint_len(control_inner_len as u64) + control_inner_len;
    let total = varint_len(rpc_len as u64) + rpc_len;

    let mut reservation = producer.reserve(total, true).ok_or(Error::BufferTooSmall)?;
    let out = producer.reservation_buffer(&mut reservation)?;
    let mut cursor: &mut [u8] = &mut out[..total];

    encode_varint(rpc_len as u64, &mut cursor);

    // RPC.control (field 3, LD).
    Tag::new(3, WireType::LengthDelimited).encode(&mut cursor);
    encode_varint(control_inner_len as u64, &mut cursor);

    // ControlMessage.idontwant (field 5, LD) — single ControlIDontWant entry.
    Tag::new(5, WireType::LengthDelimited).encode(&mut cursor);
    encode_varint(idontwant_inner_len as u64, &mut cursor);

    // ControlIDontWant.message_ids (field 1, bytes, repeated).
    for id in message_ids {
        Tag::new(1, WireType::LengthDelimited).encode(&mut cursor);
        encode_bytes(&id[..], &mut cursor);
    }

    reservation.increment_offset(total);
    Ok(reservation.read())
}

/// Encode an `RPC { subscriptions: [SubOpts { subscribe = true, topic_id }*] }`
/// frame — one entry per topic. `topics` are wire-form strings (the result
/// of `GossipTopic::to_wire`).
pub fn copy_subscribes_to_protobuf_output(
    producer: &mut TProducer,
    topics: &[&str],
) -> Result<TCacheRead, Error> {
    copy_subscriptions(producer, topics, PartialColumnsMode::Off)
}

pub(crate) fn copy_subscriptions(
    producer: &mut TProducer,
    topics: &[&str],
    mode: PartialColumnsMode,
) -> Result<TCacheRead, Error> {
    encode_sub_opts(producer, topics, true, mode)
}

/// As `copy_subscribes_to_protobuf_output` but with `subscribe = false`
/// in every entry.
pub fn copy_unsubscribes_to_protobuf_output(
    producer: &mut TProducer,
    topics: &[&str],
) -> Result<TCacheRead, Error> {
    encode_sub_opts(producer, topics, false, PartialColumnsMode::Off)
}

/// Subscribe / unsubscribe share wire shape; only the bool differs.
fn encode_sub_opts(
    producer: &mut TProducer,
    topics: &[&str],
    subscribe: bool,
    mode: PartialColumnsMode,
) -> Result<TCacheRead, Error> {
    let partial = mode.supports_sending().then_some(mode);
    let rpc_len: usize = topics.iter().map(|topic| sub_opts_len(topic, partial)).sum();
    let total = varint_len(rpc_len as u64) + rpc_len;

    let mut reservation = producer.reserve(total, true).ok_or(Error::BufferTooSmall)?;
    let out = producer.reservation_buffer(&mut reservation)?;
    let mut cursor: &mut [u8] = &mut out[..total];
    encode_varint(rpc_len as u64, &mut cursor);
    for topic in topics {
        write_sub_opts(&mut cursor, topic, subscribe, partial);
    }

    reservation.increment_offset(total);
    Ok(reservation.read())
}

/// Appends one `RPC.subscriptions` entry subscribing to `topic`, carrying the
/// partial-columns options of `partial` when given.
pub(crate) fn append_subscription(
    out: &mut Vec<u8>,
    topic: &str,
    partial: Option<PartialColumnsMode>,
) {
    let start = out.len();
    out.resize(start + sub_opts_len(topic, partial), 0);
    let mut cursor: &mut [u8] = &mut out[start..];
    write_sub_opts(&mut cursor, topic, true, partial);
}

/// Copies an already encoded RPC frame into the publish tcache, prepending
/// its varint length prefix.
pub(crate) fn copy_encoded(producer: &mut TProducer, frame: &[u8]) -> Result<TCacheRead, Error> {
    let rpc_len = frame.len();
    let total = varint_len(rpc_len as u64) + rpc_len;
    let mut reservation = producer.reserve(total, true).ok_or(Error::BufferTooSmall)?;
    let out = producer.reservation_buffer(&mut reservation)?;
    let mut cursor: &mut [u8] = &mut out[..total];
    encode_varint(rpc_len as u64, &mut cursor);
    cursor.copy_from_slice(frame);
    reservation.increment_offset(total);
    Ok(reservation.read())
}

// RPC.subscriptions = field 1 (LD, repeated SubOpts).
// SubOpts.subscribe = field 1 (varint), topic_id = field 2 (string).
// All field numbers ≤ 15 → 1-byte tags. Bool encodes as 1-byte varint.
const SUB_OPTS_TAG_LEN: usize = 1;
const SUB_OPTS_BOOL_LEN: usize = 1;

fn sub_opts_inner_len(topic: &str, partial: Option<PartialColumnsMode>) -> usize {
    SUB_OPTS_TAG_LEN +
        SUB_OPTS_BOOL_LEN +
        SUB_OPTS_TAG_LEN +
        string_encoded_len(topic) +
        usize::from(partial.is_some()) * 4
}

fn sub_opts_len(topic: &str, partial: Option<PartialColumnsMode>) -> usize {
    let inner = sub_opts_inner_len(topic, partial);
    SUB_OPTS_TAG_LEN + varint_len(inner as u64) + inner
}

fn write_sub_opts(
    cursor: &mut &mut [u8],
    topic: &str,
    subscribe: bool,
    partial: Option<PartialColumnsMode>,
) {
    // RPC.subscriptions (field 1, LD) — one wrap per entry.
    Tag::new(1, WireType::LengthDelimited).encode(cursor);
    encode_varint(sub_opts_inner_len(topic, partial) as u64, cursor);
    // SubOpts.subscribe (field 1, varint).
    Tag::new(1, WireType::Varint).encode(cursor);
    encode_varint(subscribe as u64, cursor);
    // SubOpts.topic_id (field 2, string).
    Tag::new(2, WireType::LengthDelimited).encode(cursor);
    encode_string(topic, cursor);
    if let Some(mode) = partial {
        Tag::new(3, WireType::Varint).encode(cursor);
        encode_varint(u64::from(mode.requests()), cursor);
        Tag::new(4, WireType::Varint).encode(cursor);
        encode_varint(1, cursor);
    }
}

/// Encode `RPC { control: ControlMessage { graft: [ControlGraft { topic_id }*]
/// } }`.
pub fn copy_grafts_to_protobuf_output(
    producer: &mut TProducer,
    topics: &[&str],
) -> Result<TCacheRead, Error> {
    encode_control_topics(producer, topics, /* ControlMessage.graft */ 3, None)
}

/// Encode `RPC { control: ControlMessage { prune: [ControlPrune { topic_id,
/// backoff }*] } }`. `backoff` (field 3) tells the remote how long we will
/// refuse their re-GRAFT; omitting it leaves them on their own default,
/// which no longer matches ours once futility escalation kicks in. PX peer
/// hints (`ControlPrune.peers`, field 2) stay omitted — peer-exchange isn't
/// wired up and most clients (e.g. Lighthouse) don't send peer records.
pub fn copy_prunes_to_protobuf_output(
    producer: &mut TProducer,
    topics: &[&str],
    backoff_seconds: Option<u64>,
) -> Result<TCacheRead, Error> {
    encode_control_topics(producer, topics, /* ControlMessage.prune */ 4, backoff_seconds)
}

/// Graft and prune share wire shape: a `ControlGraft`/`ControlPrune` per
/// topic carrying `topic_id` (field 1, string), wrapped in a single
/// `ControlMessage` whose field number distinguishes them. `backoff` is
/// prune-only (field 3, varint seconds).
fn encode_control_topics(
    producer: &mut TProducer,
    topics: &[&str],
    cm_field: u32,
    backoff_seconds: Option<u64>,
) -> Result<TCacheRead, Error> {
    // RPC.control = field 3 (LD), ControlMessage.{graft|prune} = field 3|4
    // (LD, repeated), {ControlGraft|ControlPrune}.topic_id = field 1
    // (string), ControlPrune.backoff = field 3 (varint). All field numbers
    // ≤ 15 → 1-byte tags.
    const TAG_LEN: usize = 1;

    let backoff_len = backoff_seconds.map_or(0, |b| TAG_LEN + varint_len(b));
    let cm_inner: usize = topics
        .iter()
        .map(|t| {
            let entry = TAG_LEN + string_encoded_len(t) + backoff_len;
            TAG_LEN + varint_len(entry as u64) + entry
        })
        .sum();
    let rpc_len = TAG_LEN + varint_len(cm_inner as u64) + cm_inner;
    let total = varint_len(rpc_len as u64) + rpc_len;

    let mut reservation = producer.reserve(total, true).ok_or(Error::BufferTooSmall)?;
    let out = producer.reservation_buffer(&mut reservation)?;
    let mut cursor: &mut [u8] = &mut out[..total];

    encode_varint(rpc_len as u64, &mut cursor);

    // RPC.control (field 3, LD).
    Tag::new(3, WireType::LengthDelimited).encode(&mut cursor);
    encode_varint(cm_inner as u64, &mut cursor);

    for topic in topics {
        let entry = TAG_LEN + string_encoded_len(topic) + backoff_len;
        // ControlMessage.{graft|prune} (LD, repeated).
        Tag::new(cm_field, WireType::LengthDelimited).encode(&mut cursor);
        encode_varint(entry as u64, &mut cursor);
        // ControlGraft|ControlPrune.topic_id (field 1, string).
        Tag::new(1, WireType::LengthDelimited).encode(&mut cursor);
        encode_string(topic, &mut cursor);
        if let Some(backoff) = backoff_seconds {
            // ControlPrune.backoff (field 3, varint seconds).
            Tag::new(3, WireType::Varint).encode(&mut cursor);
            encode_varint(backoff, &mut cursor);
        }
    }

    reservation.increment_offset(total);
    Ok(reservation.read())
}

fn gossip_topic(
    topic: &str,
    parsed: Result<(GossipTopic, GossipDomain), Error>,
) -> Result<(GossipTopic, [u8; 4]), Error> {
    parsed.map(|(topic, domain)| (topic, domain.digest())).inspect_err(|_| {
        silver_log::debug!(
            topic = topic_preview(topic),
            topic_len = topic.len(),
            "invalid gossipsub topic"
        );
    })
}

fn message_id(
    bytes: &[u8],
    stream_id: &P2pStreamId,
    emit: &mut impl FnMut(GossipHandlerEvent),
) -> Option<MessageId> {
    match (bytes).try_into() {
        Ok(hash) => Some(MessageId { id: hash }),
        Err(_) => {
            silver_log::debug!(message_id_len = bytes.len(), ?stream_id, "invalid message hash");
            emit(GossipHandlerEvent::PeerEvent(PeerEvent::P2pGossipInvalidControl {
                p2p_peer: stream_id.peer(),
            }));
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use buffa::{MessageView, encoding::decode_varint};
    use silver_common::{
        GossipDomain, PeerConnectionId, TCache, TCacheId, TReadMode, test_util::TestReader,
    };

    use super::*;
    use crate::generated::RPCView;

    #[test]
    fn invalid_control_logs_bound_peer_fields() {
        use std::sync::Mutex;

        use silver_common::LOCAL_GOSSIP_STREAM_ID;
        use tracing_subscriber::{filter::LevelFilter, fmt::MakeWriter, util::SubscriberInitExt};

        static LOGS: Mutex<Vec<u8>> = Mutex::new(Vec::new());
        let _guard = tracing_subscriber::fmt()
            .with_max_level(LevelFilter::DEBUG)
            .without_time()
            .with_ansi(false)
            .with_writer(|| LOGS.make_writer())
            .finish()
            .set_default();

        assert!(gossip_topic("short", Err(Error::ParseTopicError)).is_err());
        // The byte limit falls inside a multibyte character.
        let prefix = "a".repeat(63);
        let topic = format!("{prefix}é{}", "z".repeat(4096));
        assert!(gossip_topic(&topic, Err(Error::ParseTopicError)).is_err());
        assert!(message_id(&[42; 4096], &LOCAL_GOSSIP_STREAM_ID, &mut |_| {}).is_none());

        let logs = String::from_utf8(std::mem::take(&mut *LOGS.lock().unwrap())).unwrap();
        assert!(logs.len() < 1024);
        assert!(logs.contains("topic=\"short\""));
        assert!(logs.contains(&format!("topic=\"{prefix}\"")));
        assert!(logs.contains(&format!("topic_len={}", topic.len())));
        assert!(logs.contains("message_id_len=4096"));
        assert!(!logs.contains("[42,"));
    }

    fn read_bytes(tc: TCacheRead, producer: &silver_common::TProducer) -> Vec<u8> {
        let mut consumer =
            TestReader::single(producer.cache_ref(), "test", TReadMode::SlidingManualFree).unwrap();
        let read = consumer.acquire(tc);
        let (mut bytes, _) = read.buffer().unwrap();
        let len = decode_varint(&mut bytes).unwrap() as usize;
        assert_eq!(bytes.len(), len);
        bytes.to_vec()
    }

    /// A control message of only IHAVE (or only IWANT) entries encodes to
    /// exactly their computed length; 40 ids push the length prefixes past
    /// one byte.
    #[test]
    fn ihave_and_iwant_lengths_match_their_encoding() {
        use buffa::Message;

        use crate::generated::{ControlIHave, ControlIWant, ControlMessage, ControlMessageView};

        let ids = |n: usize| (0..n).map(|i| vec![i as u8; MESSAGE_ID_LEN]).collect::<Vec<_>>();
        let ihaves = ControlMessage {
            ihave: vec![
                ControlIHave {
                    topic_id: Some("/eth2/00000000/beacon_block/ssz_snappy".into()),
                    message_ids: ids(40),
                    ..Default::default()
                },
                ControlIHave { topic_id: None, message_ids: ids(1), ..Default::default() },
            ],
            ..Default::default()
        }
        .encode_to_vec();
        let view = ControlMessageView::decode_view(&ihaves).unwrap();
        assert_eq!(ihave_entries_len(&view.ihave), ihaves.len());
        assert_eq!(iwant_entries_len(&view.iwant), 0);

        let iwants = ControlMessage {
            iwant: vec![ControlIWant { message_ids: ids(40), ..Default::default() }],
            ..Default::default()
        }
        .encode_to_vec();
        let view = ControlMessageView::decode_view(&iwants).unwrap();
        assert_eq!(iwant_entries_len(&view.iwant), iwants.len());
    }

    #[test]
    fn id_lists_are_cut_to_the_field_budget() {
        use crate::field_budget::count_fields;

        let ids = vec![MessageId::default(); MAX_RPC_FIELDS as usize + 1];
        let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 20);

        let read = copy_ihaves_to_protobuf_output(&mut producer, "t", ids.iter()).unwrap();
        let frame = read_bytes(read, &producer);
        assert_eq!(count_fields(&frame, MAX_RPC_FIELDS), Some(MAX_RPC_FIELDS));
        let rpc = RPCView::decode_view(&frame).unwrap();
        let ihave = rpc.control.as_option().unwrap().ihave.iter().next().unwrap();
        assert_eq!(ihave.message_ids.len(), MAX_IHAVE_IDS);

        let read = copy_iwants_to_protobuf_output(&mut producer, ids.iter()).unwrap();
        let frame = read_bytes(read, &producer);
        assert_eq!(count_fields(&frame, MAX_RPC_FIELDS), Some(MAX_RPC_FIELDS));
        let rpc = RPCView::decode_view(&frame).unwrap();
        let iwant = rpc.control.as_option().unwrap().iwant.iter().next().unwrap();
        assert_eq!(iwant.message_ids.len(), MAX_WANT_IDS);

        let read = copy_idontwants_to_protobuf_output(&mut producer, ids.iter()).unwrap();
        let frame = read_bytes(read, &producer);
        assert_eq!(count_fields(&frame, MAX_RPC_FIELDS), Some(MAX_RPC_FIELDS));
    }

    /// Charge all IDs to the budget. Only request IDs we could recognise.
    #[test]
    fn iwant_carries_only_the_ids_kept() {
        use buffa::Message;

        use crate::generated::{ControlIHave, ControlMessage, RPC};

        let domains = ActiveDomains::new(Some(GossipDomain::new(
            [0x8c, 0x9f, 0x62, 0xfe],
            silver_common::ForkName::Fulu,
        )));
        let ids: Vec<_> = (0..5u8).map(|i| MessageId { id: [i; MESSAGE_ID_LEN] }).collect();
        let mut dedup = DedupCache::default();
        dedup.insert(1, ids[0]);
        let rpc = RPC {
            control: buffa::MessageField::some(ControlMessage {
                ihave: vec![
                    ControlIHave {
                        topic_id: Some("/eth2/8c9f62fe/beacon_block/ssz_snappy".into()),
                        message_ids: ids.iter().map(|id| id.id.to_vec()).collect(),
                        ..Default::default()
                    },
                    ControlIHave {
                        topic_id: Some("/eth2/8c9f62fe/voluntary_exit/ssz_snappy".into()),
                        message_ids: vec![vec![9; MESSAGE_ID_LEN]],
                        ..Default::default()
                    },
                    ControlIHave {
                        topic_id: Some(
                            "/eth2/8c9f62fe/light_client_finality_update/ssz_snappy".into(),
                        ),
                        message_ids: vec![vec![10; MESSAGE_ID_LEN]],
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }),
            ..Default::default()
        }
        .encode_to_vec();
        let view = RPCView::decode_view(&rpc).unwrap();
        let ihave = &view.control.as_option().unwrap().ihave;
        let stream_id = P2pStreamId::new(
            PeerConnectionId::new(7, 2),
            0,
            silver_common::StreamProtocol::GossipSub,
            true,
        );
        let producer = TCache::producer(TCacheId::ControlGossip, 1 << 16);

        let mut iwant = None;
        let mut tx = GossipTx::new(producer);
        let digest = [0x8c, 0x9f, 0x62, 0xfe];
        tx.set_subscriptions([
            (GossipTopic::BeaconBlock, digest),
            (GossipTopic::LightClientFinalityUpdate, digest),
        ]);
        handle_ihaves(
            &stream_id,
            ihave,
            &domains,
            &MessageCache::new(),
            &dedup,
            &mut Dispatch::new(&mut tx, None::<&mut TProducer>, |event, tx, _| {
                let SpinEvent::IHave { peer, received, wanted } = event else {
                    panic!("unexpected event");
                };
                assert_eq!((peer, received), (stream_id.peer(), 7));
                let expected = ids[1..]
                    .iter()
                    .map(|&id| GossipOffer { id, topic: GossipTopic::BeaconBlock, digest })
                    .collect::<Vec<_>>();
                assert_eq!(wanted, expected, "skip seen, unsubscribed and unsupported IDs");
                assert!(iwant.replace(tx.encode_iwant(peer, &wanted[..2]).unwrap()).is_none());
            }),
            &mut Vec::new(),
        );
        let iwant = iwant.expect("IWANT sent");
        assert_eq!(
            (iwant.peer_id, iwant.traffic),
            (stream_id.peer(), silver_common::GossipTraffic::IWANT)
        );
        let frame = read_bytes(iwant.tcache, &tx.writer);
        let rpc = RPCView::decode_view(&frame).unwrap();
        let sent = rpc.control.as_option().unwrap().iwant.iter().next().unwrap();
        let sent: Vec<_> = sent.message_ids.iter().map(|id| id.to_vec()).collect();
        assert_eq!(sent, [ids[1].id.to_vec(), ids[2].id.to_vec()]);
    }

    /// Data-column subscriptions carry partial capability flags with the
    /// registry implication applied; other topics emit no caps event.
    #[test]
    fn data_column_subscription_emits_partial_caps() {
        use buffa::Message;

        use crate::generated::{RPC, rpc::SubOpts};

        let digest = "8c9f62fe";
        let domains = ActiveDomains::new(Some(GossipDomain::new(
            [0x8c, 0x9f, 0x62, 0xfe],
            silver_common::ForkName::Fulu,
        )));
        let column_topic = format!("/eth2/{digest}/data_column_sidecar_3/ssz_snappy");
        let block_topic = format!("/eth2/{digest}/beacon_block/ssz_snappy");
        let rpc = RPC {
            subscriptions: vec![
                SubOpts {
                    subscribe: Some(true),
                    topic_id: Some(column_topic),
                    requests_partial: Some(true),
                    supports_sending_partial: None,
                    ..Default::default()
                },
                SubOpts {
                    subscribe: Some(true),
                    topic_id: Some(block_topic),
                    requests_partial: Some(true),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }
        .encode_to_vec();
        let view = RPCView::decode_view(&rpc).unwrap();
        let stream_id = P2pStreamId::new(
            PeerConnectionId::new(7, 2),
            0,
            silver_common::StreamProtocol::GossipSub,
            true,
        );

        let mut caps = Vec::new();
        let mut subscribes = 0;
        handle_subscriptions(&stream_id, view.subscriptions, &domains, &mut |event| match event {
            GossipHandlerEvent::PeerEvent(PeerEvent::P2pGossipPartialCaps {
                p2p_peer,
                digest,
                subnet,
                requests,
                supports_sending,
            }) => {
                assert_eq!(digest, [0x8c, 0x9f, 0x62, 0xfe]);
                caps.push((p2p_peer, subnet, requests, supports_sending));
            }
            GossipHandlerEvent::PeerEvent(PeerEvent::P2pGossipTopicSubscribe { .. }) => {
                subscribes += 1;
            }
            _ => panic!("unexpected event"),
        });
        assert_eq!(subscribes, 2);
        assert_eq!(caps, [(stream_id.peer(), 3, true, true)]);
    }

    #[test]
    fn subscribes_round_trip() {
        let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 14);
        let topics = ["beacon_block", "voluntary_exit"];
        let topic_refs: Vec<&str> = topics.iter().copied().collect();
        let tc = copy_subscribes_to_protobuf_output(&mut producer, &topic_refs).unwrap();

        let bytes = read_bytes(tc, &producer);
        let rpc = RPCView::decode_view(&bytes).unwrap();
        let subs: Vec<_> = (&rpc.subscriptions).into_iter().collect();
        assert_eq!(subs.len(), 2);
        for (s, expect) in subs.iter().zip(topics.iter()) {
            assert_eq!(s.subscribe, Some(true));
            assert_eq!(s.topic_id, Some(*expect));
            assert_eq!(s.requests_partial, None);
            assert_eq!(s.supports_sending_partial, None);
        }
    }

    #[test]
    fn send_only_subscription_advertises_sending_without_requesting() {
        let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 14);
        let read = copy_subscriptions(
            &mut producer,
            &["/eth2/00000000/data_column_sidecar_3/ssz_snappy"],
            PartialColumnsMode::SendOnly,
        )
        .unwrap();
        let bytes = read_bytes(read, &producer);
        let rpc = RPCView::decode_view(&bytes).unwrap();
        let subscription = rpc.subscriptions.iter().next().unwrap();
        assert_eq!(subscription.requests_partial, Some(false));
        assert_eq!(subscription.supports_sending_partial, Some(true));
    }

    #[test]
    fn requesting_subscription_always_advertises_support_for_sending() {
        let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 14);
        let read = copy_subscriptions(
            &mut producer,
            &["/eth2/00000000/data_column_sidecar_3/ssz_snappy"],
            PartialColumnsMode::Enabled,
        )
        .unwrap();
        let bytes = read_bytes(read, &producer);
        let rpc = RPCView::decode_view(&bytes).unwrap();
        let subscription = rpc.subscriptions.iter().next().unwrap();
        assert_eq!(subscription.requests_partial, Some(true));
        assert_eq!(subscription.supports_sending_partial, Some(true));
    }

    /// The cached frame is the per-call encoding, concatenated, with partial
    /// options only where asked for; copying it out yields the same bytes.
    #[test]
    fn appended_subscriptions_match_the_tcache_encoding() {
        const BLOCK: &str = "/eth2/00000000/beacon_block/ssz_snappy";
        const COLUMN: &str = "/eth2/00000000/data_column_sidecar_3/ssz_snappy";
        let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 14);
        let mode = PartialColumnsMode::Enabled;
        let block = copy_subscriptions(&mut producer, &[BLOCK], PartialColumnsMode::Off).unwrap();
        let block = read_bytes(block, &producer);
        let column = copy_subscriptions(&mut producer, &[COLUMN], mode).unwrap();
        let column = read_bytes(column, &producer);

        let mut frame = Vec::new();
        append_subscription(&mut frame, BLOCK, None);
        append_subscription(&mut frame, COLUMN, Some(mode));
        assert_eq!(frame, [block, column].concat());

        let copied = copy_encoded(&mut producer, &frame).unwrap();
        assert_eq!(read_bytes(copied, &producer), frame);
        let rpc = RPCView::decode_view(&frame).unwrap();
        assert_eq!(rpc.subscriptions.iter().count(), 2);
    }

    #[test]
    fn unsubscribes_round_trip() {
        let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 14);
        let topic_refs: Vec<&str> = vec!["beacon_block"];
        let tc = copy_unsubscribes_to_protobuf_output(&mut producer, &topic_refs).unwrap();

        let bytes = read_bytes(tc, &producer);
        let rpc = RPCView::decode_view(&bytes).unwrap();
        let subs: Vec<_> = (&rpc.subscriptions).into_iter().collect();
        assert_eq!(subs.len(), 1);
        assert_eq!(subs[0].subscribe, Some(false));
        assert_eq!(subs[0].topic_id, Some("beacon_block"));
    }

    #[test]
    fn grafts_round_trip() {
        let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 14);
        let topic_refs: Vec<&str> = vec!["beacon_block", "sync_committee_3"];
        let tc = copy_grafts_to_protobuf_output(&mut producer, &topic_refs).unwrap();

        let bytes = read_bytes(tc, &producer);
        let rpc = RPCView::decode_view(&bytes).unwrap();
        let ctrl = rpc.control.as_option().expect("control present");
        let grafts: Vec<_> = (&ctrl.graft).into_iter().collect();
        assert_eq!(grafts.len(), 2);
        assert_eq!(grafts[0].topic_id, Some("beacon_block"));
        assert_eq!(grafts[1].topic_id, Some("sync_committee_3"));
        // Prune list is empty in a graft frame.
        assert_eq!((&ctrl.prune).into_iter().count(), 0);
    }

    #[test]
    fn prunes_round_trip() {
        let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 14);
        let topic_refs: Vec<&str> = vec!["data_column_sidecar_42"];
        let tc = copy_prunes_to_protobuf_output(&mut producer, &topic_refs, None).unwrap();

        let bytes = read_bytes(tc, &producer);
        let rpc = RPCView::decode_view(&bytes).unwrap();
        let ctrl = rpc.control.as_option().expect("control present");
        let prunes: Vec<_> = (&ctrl.prune).into_iter().collect();
        assert_eq!(prunes.len(), 1);
        assert_eq!(prunes[0].topic_id, Some("data_column_sidecar_42"));
        assert_eq!(prunes[0].backoff, None);
        assert_eq!((&ctrl.graft).into_iter().count(), 0);
    }

    /// The backoff we advertise must survive the round trip: a remote that
    /// re-GRAFTs early is penalised against this value.
    #[test]
    fn prunes_carry_backoff() {
        let mut producer = TCache::producer(TCacheId::NetworkIngress, 1 << 14);
        let topic_refs: Vec<&str> = vec!["beacon_attestation_7"];
        let tc = copy_prunes_to_protobuf_output(&mut producer, &topic_refs, Some(960)).unwrap();

        let bytes = read_bytes(tc, &producer);
        let rpc = RPCView::decode_view(&bytes).unwrap();
        let ctrl = rpc.control.as_option().expect("control present");
        let prunes: Vec<_> = (&ctrl.prune).into_iter().collect();
        assert_eq!(prunes.len(), 1);
        assert_eq!(prunes[0].topic_id, Some("beacon_attestation_7"));
        assert_eq!(prunes[0].backoff, Some(960));
    }
}

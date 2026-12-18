use std::io::Write;

use buffa::{
    encoding::{Tag, WireType, encode_varint, varint_len},
    types::{bytes_encoded_len, encode_bytes, encode_string, string_encoded_len},
};
use flux::timing::Nanos;
use silver_common::{
    BroadcastValidation, Error, GossipDomain, GossipTopic, MAX_GOSSIP_COMPRESSED_PAYLOAD_SIZE,
    MAX_GOSSIP_FRAME_SIZE, MessageId, NewGossipMsg, P2pStreamId, PeerEvent, SszCache,
    TCacheProducer, TCacheRead, TProducer, TReservation, msg_id_invalid_snappy,
    msg_id_valid_snappy,
};

use crate::{
    ColumnIngress, GossipHandlerEvent, GossipTx, SpinEvent,
    admission::{Decision, GossipAdmission},
    control::copy_idontwants_to_protobuf_output,
    dedup::DedupCache,
    handler::Dispatch,
    topic_preview,
};

const IDONTWANT_MESSAGE_LEN_THRESHOLD: usize = 1000;

#[allow(clippy::too_many_arguments)]
pub(super) fn handle_incoming<I: ColumnIngress, F>(
    topic_string: &str,
    parsed: Result<(GossipTopic, GossipDomain), Error>,
    snappy_data: &[u8],
    stream_id: &P2pStreamId,
    recv_ts: Nanos,
    dedup_cache: &mut DedupCache,
    admission: &mut GossipAdmission,
    writable: impl FnOnce(silver_common::GossipKind) -> usize,
    incoming_gossip_publish: &mut TProducer,
    out: &mut Dispatch<'_, I, F>,
) -> Result<(), Error>
where
    F: FnMut(SpinEvent<'_>, &mut GossipTx, Option<&mut I>),
{
    validate_compressed_payload_size(snappy_data.len()).inspect_err(|_| {
        silver_log::warn!(
            ?stream_id,
            topic_string = topic_preview(topic_string),
            topic_len = topic_string.len(),
            "invalid gossip frame"
        );
        out.emit(GossipHandlerEvent::PeerEvent(PeerEvent::P2pGossipInvalidFrame {
            p2p_peer: stream_id.peer(),
        }));
    })?;

    let (topic, domain) = parsed?;
    if !out.tx.subscribed(topic, domain.digest()) ||
        admission.peers.is_banned(stream_id.peer(), topic)
    {
        return Ok(());
    }

    // Fast duplicate check.
    let fast_id = match dedup_cache.contains_fast(topic_string, snappy_data) {
        Ok(fast_hash) => fast_hash,
        Err(msg_id) => {
            out.emit(GossipHandlerEvent::PeerEvent(PeerEvent::GossipDuplicate {
                p2p_peer: stream_id.peer(),
                topic,
                hash: msg_id,
                recv_ts,
            }));
            return Ok(());
        }
    };

    let Some(kind) = topic.kind() else { return Ok(()) };
    if !admission.has_room(kind, false, writable) {
        out.unobserved(stream_id.peer());
        return Ok(());
    }

    let gossip_peer = match admission.peers.admit(stream_id.peer(), topic) {
        Decision::Admit(key) => key,
        Decision::Penalise => {
            out.dispatch(SpinEvent::RateLimited(stream_id.peer()));
            return Ok(());
        }
        Decision::Drop => return Ok(()),
    };

    silver_log::trace!(?stream_id, ?topic, "Gossip message received");

    // Decompress: block snappy.
    let len = read_message_length(snappy_data, &topic).inspect_err(|e| {
        let hash = msg_id_invalid_snappy(topic_string, snappy_data);
        if dedup_cache.insert(fast_id, hash) {
            silver_log::warn!(?stream_id, ?topic, ?e, "gossip rejected: bad snappy length");
            out.emit(GossipHandlerEvent::PeerEvent(PeerEvent::P2pGossipInvalidMsg {
                rejection: None,
                p2p_peer: stream_id.peer(),
                topic,
                hash,
            }));
        }
    })?;

    // Serving retention must not prevent ordinary full-sidecar validation.
    let retained = out
        .columns
        .as_deref_mut()
        .map(ColumnIngress::producer_mut)
        .filter(|_| matches!(topic, GossipTopic::DataColumnSidecar(_)))
        .and_then(|producer| {
            producer.reserve(len, false).map(|reservation| (producer, reservation))
        });
    let (publish, ssz_cache, mut reservation) = match retained {
        Some((producer, reservation)) => (producer, SszCache::DataColumns, reservation),
        None => {
            let reservation = incoming_gossip_publish
                .reserve(len, false)
                .ok_or(Error::BufferTooSmall)
                .inspect_err(|e| {
                    out.unobserved(stream_id.peer());
                    silver_log::error!(
                        ?e,
                        len,
                        topic_string = topic_preview(topic_string),
                        topic_len = topic_string.len(),
                        "failed to reserve incoming gossip SSZ"
                    );
                })?;
            (incoming_gossip_publish, SszCache::Gossip, reservation)
        }
    };

    let msg_id =
        match decompress_to_reservation(publish, snappy_data, &mut reservation, topic_string) {
            Ok(msg_id) => msg_id,
            Err(e) => {
                publish.abort(reservation);
                if matches!(&e, Error::SnappyError(_)) {
                    let hash = msg_id_invalid_snappy(topic_string, snappy_data);
                    if dedup_cache.insert(fast_id, hash) {
                        silver_log::warn!(
                            ?stream_id,
                            ?topic,
                            ?e,
                            "gossip rejected: bad snappy body"
                        );
                        out.emit(GossipHandlerEvent::PeerEvent(PeerEvent::P2pGossipInvalidMsg {
                            rejection: None,
                            p2p_peer: stream_id.peer(),
                            topic,
                            hash,
                        }));
                    }
                } else {
                    out.unobserved(stream_id.peer());
                    silver_log::error!(
                        ?stream_id,
                        ?topic,
                        ?e,
                        topic_string = topic_preview(topic_string),
                        topic_len = topic_string.len(),
                        "failed to decompress gossip msg"
                    );
                }
                return Err(e);
            }
        };
    // Different Snappy encodings can decompress to the same message.
    if !dedup_cache.insert(fast_id, msg_id) {
        publish.abort(reservation);
        out.emit(GossipHandlerEvent::PeerEvent(PeerEvent::GossipDuplicate {
            p2p_peer: stream_id.peer(),
            topic,
            hash: msg_id,
            recv_ts,
        }));
        return Ok(());
    }

    // A full relay cache only costs the relay: the message is still processed
    // and stays deduplicated, so other peers' copies count as duplicates
    // rather than retrying the copy.
    let mcache_read =
        match copy_compressed_to_protobuf_output(&mut out.tx.writer, snappy_data, topic_string) {
            Ok(read) => Some(read),
            Err(Error::BufferTooSmall) => {
                silver_log::error!(?stream_id, ?topic, "gossip relay cache full; not relaying");
                None
            }
            Err(e) => {
                publish.abort(reservation);
                silver_log::error!(?e, "failed to write incoming gossip protobuf");
                let hash = msg_id_invalid_snappy(topic_string, snappy_data);
                if dedup_cache.insert(fast_id, hash) {
                    silver_log::warn!(?stream_id, ?topic, ?e, "gossip rejected: bad snappy frame");
                    out.emit(GossipHandlerEvent::PeerEvent(PeerEvent::P2pGossipInvalidMsg {
                        rejection: None,
                        p2p_peer: stream_id.peer(),
                        topic,
                        hash,
                    }));
                }
                return Err(e);
            }
        };

    // Flush the reservation matching the gossip message available downstream.
    reservation.flush()?;
    let ssz_read = reservation.read();

    admission.published(kind, None);
    out.emit(GossipHandlerEvent::NewGossip(NewGossipMsg {
        gossip_peer,
        stream_id: *stream_id,
        topic,
        domain,
        ssz_cache,
        msg_hash: msg_id,
        recv_ts,
        ssz: ssz_read,
        protobuf: mcache_read,
        validation: BroadcastValidation::Gossip,
    }));

    // Pre-encode an IDONTWANT control frame carrying this single id; the
    // peer manager fans it out to mesh peers (except the sender) as a
    // `P2pGossipSendDontWant` control.
    let message_len = 1 + bytes_encoded_len(snappy_data) + 1 + string_encoded_len(topic_string);
    // Best effort, like the relay copy: a full cache must not hide the
    // message's arrival from the peer manager.
    let idontwant = if message_len > IDONTWANT_MESSAGE_LEN_THRESHOLD {
        match copy_idontwants_to_protobuf_output(&mut out.tx.writer, std::iter::once(&msg_id)) {
            Ok(read) => Some(read),
            Err(Error::BufferTooSmall) => None,
            Err(e) => return Err(e),
        }
    } else {
        None
    };
    out.emit(GossipHandlerEvent::PeerEvent(PeerEvent::NewGossip {
        p2p_peer: stream_id.peer(),
        topic,
        msg_hash: msg_id,
        recv_ts,
        idontwant,
    }));
    Ok(())
}

fn decompress_to_reservation(
    producer: &TProducer,
    data: &[u8],
    reservation: &mut TReservation,
    topic: &str,
) -> Result<MessageId, Error> {
    let mut snap_decoder = snap::raw::Decoder::new();
    let output_buffer = producer.reservation_buffer(reservation)?;

    let decompressed_len = snap_decoder.decompress(data, output_buffer)?;
    let msg_id = msg_id_valid_snappy(topic, &output_buffer[..decompressed_len]);
    reservation.increment_offset(decompressed_len);
    Ok(msg_id)
}

pub(crate) fn copy_compressed_to_protobuf_output(
    producer: &mut TProducer,
    snappy_data: &[u8],
    topic: &str,
) -> Result<TCacheRead, Error> {
    validate_compressed_payload_size(snappy_data.len())?;

    // Fields 1..=15 encode as 1-byte tags (varint < 128).
    // RPC.publish = field 2, Message.data = field 2, Message.topic = field 4.
    const TAG_LEN: usize = 1;

    let inner_len = TAG_LEN + bytes_encoded_len(snappy_data) + TAG_LEN + string_encoded_len(topic);

    let rpc_len = TAG_LEN + varint_len(inner_len as u64) + inner_len;
    if rpc_len > MAX_GOSSIP_FRAME_SIZE {
        return Err(Error::GossipFrameTooLarge);
    }
    let total = varint_len(rpc_len as u64) + rpc_len;

    let mut reservation = producer.reserve(total, true).ok_or(Error::BufferTooSmall)?;
    let out = producer.reservation_buffer(&mut reservation)?;
    // `&mut [u8]` implements `BufMut` and advances in-place on each put,
    // giving a single copy of `snappy_data` into the reservation via the
    // `put_slice` inside `encode_bytes`.
    let mut cursor: &mut [u8] = &mut out[..total];

    encode_varint(rpc_len as u64, &mut cursor);

    Tag::new(2, WireType::LengthDelimited).encode(&mut cursor); // RPC.publish
    encode_varint(inner_len as u64, &mut cursor);

    Tag::new(2, WireType::LengthDelimited).encode(&mut cursor); // Message.data
    encode_bytes(snappy_data, &mut cursor);

    Tag::new(4, WireType::LengthDelimited).encode(&mut cursor); // Message.topic
    encode_string(topic, &mut cursor);

    reservation.increment_offset(total);
    Ok(reservation.read())
}

fn validate_compressed_payload_size(len: usize) -> Result<(), Error> {
    if len > MAX_GOSSIP_COMPRESSED_PAYLOAD_SIZE {
        return Err(Error::GossipPayloadTooLarge);
    }
    Ok(())
}

fn read_message_length(msg: &[u8], gossip_topic: &GossipTopic) -> Result<usize, Error> {
    let len = snap::raw::decompress_len(msg).map_err(|_| Error::InvalidSnappy)?;
    if len > gossip_topic.max_uncompressed_size() {
        return Err(Error::GossipPayloadTooLarge);
    }
    if len < gossip_topic.min_uncompressed_size() {
        return Err(Error::GossipPayloadTooSmall);
    }
    Ok(len)
}

#[cfg(test)]
mod tests {
    use silver_common::{
        ForkName, PeerConnectionId, StreamProtocol, TCache, TCacheId, TReadMode, encode_varint,
        test_util::TestReader,
    };

    use super::*;
    use crate::handler::ActiveDomains;

    const PEER_A: PeerConnectionId = PeerConnectionId::new(1, 1);
    const PEER_B: PeerConnectionId = PeerConnectionId::new(2, 1);

    fn collect_events(
        events: &mut Vec<GossipHandlerEvent>,
    ) -> impl FnMut(SpinEvent<'_>, &mut GossipTx, Option<&mut TProducer>) {
        |event, _, _| match event {
            SpinEvent::Event(event) => events.push(*event),
            _ => panic!("unexpected event while decoding a publication"),
        }
    }

    fn snappy_length_prefix(len: usize) -> Vec<u8> {
        let mut buf = [0; 10];
        let encoded = encode_varint(len as u64, &mut buf).unwrap();
        buf[..encoded].to_vec()
    }

    #[test]
    fn compressed_payload_boundaries() {
        assert!(validate_compressed_payload_size(MAX_GOSSIP_COMPRESSED_PAYLOAD_SIZE).is_ok());
        assert!(matches!(
            validate_compressed_payload_size(MAX_GOSSIP_COMPRESSED_PAYLOAD_SIZE + 1),
            Err(Error::GossipPayloadTooLarge)
        ));
    }

    #[test]
    fn uncompressed_payload_uses_topic_bound() {
        let topic = GossipTopic::BeaconAttestation(0);
        assert_eq!(read_message_length(&snappy_length_prefix(240), &topic).unwrap(), 240);
        assert!(matches!(
            read_message_length(&snappy_length_prefix(241), &topic),
            Err(Error::GossipPayloadTooLarge)
        ));
    }

    #[test]
    fn uncompressed_payload_uses_global_bound() {
        let topic = GossipTopic::BeaconBlock;
        assert_eq!(
            read_message_length(&snappy_length_prefix(topic.max_uncompressed_size()), &topic)
                .unwrap(),
            topic.max_uncompressed_size()
        );
        assert!(matches!(
            read_message_length(&snappy_length_prefix(topic.max_uncompressed_size() + 1), &topic),
            Err(Error::GossipPayloadTooLarge)
        ));
    }

    #[test]
    fn local_capacity_loss_is_reported_before_recognition() {
        let topic = GossipTopic::BeaconBlock;
        let wire = topic.to_wire("00000000");
        let domains = ActiveDomains::new(Some(GossipDomain::new([0; 4], ForkName::Fulu)));
        let stream = P2pStreamId::new(PEER_A, 3, StreamProtocol::GossipSubV13, true);
        let compressed = snap::raw::Encoder::new()
            .compress_vec(&vec![1; topic.min_uncompressed_size()])
            .unwrap();
        let mut tx = GossipTx::new(TCache::producer(TCacheId::ControlGossip, 1 << 16));
        tx.set_subscriptions([(topic, [0; 4])]);
        let mut ssz = TCache::producer(TCacheId::ControlProcessing, 1 << 16);
        let mut dedup = DedupCache::default();
        let _reader = TestReader::single(ssz.cache_ref(), "full_ssz", TReadMode::Strict).unwrap();
        ssz.write_with(ssz.cache_ref().max_payload_len(), |_| {}).unwrap();
        for writable in [0, 1] {
            let mut events = Vec::new();
            let result = handle_incoming(
                &wire,
                domains.parse(&wire),
                &compressed,
                &stream,
                Nanos::now(),
                &mut dedup,
                &mut GossipAdmission::default(),
                |_| writable,
                &mut ssz,
                &mut Dispatch::new(&mut tx, None, collect_events(&mut events)),
            );
            if writable == 0 {
                result.unwrap();
            } else {
                assert!(matches!(result, Err(Error::BufferTooSmall)));
            }
            assert!(matches!(events.as_slice(), [GossipHandlerEvent::PeerEvent(
                PeerEvent::P2pGossipUnobserved { p2p_peer: PEER_A }
            )]));
        }
    }

    #[test]
    fn corrupt_snappy_body_is_penalised_once_then_deduped() {
        let topic = GossipTopic::BeaconBlock;
        let mut corrupt = snappy_length_prefix(topic.min_uncompressed_size() + 64);
        corrupt.extend_from_slice(&[0xFF; 16]);
        let mut ssz = TCache::producer(TCacheId::NetworkIngress, 1 << 16);
        let mut protobuf = GossipTx::new(TCache::producer(TCacheId::NetworkIngress, 1 << 16));
        protobuf.set_subscriptions([(topic, [0; 4])]);
        let stream = P2pStreamId::new(PEER_A, 3, StreamProtocol::GossipSubV13, true);
        let domains = ActiveDomains::new(Some(GossipDomain::new([0; 4], ForkName::Fulu)));
        let wire = topic.to_wire("00000000");
        let mut dedup = DedupCache::default();

        let mut deliver = || {
            let mut events = Vec::new();
            let _ = handle_incoming(
                &wire,
                domains.parse(&wire),
                &corrupt,
                &stream,
                Nanos::now(),
                &mut dedup,
                &mut GossipAdmission::default(),
                |_| usize::MAX,
                &mut ssz,
                &mut Dispatch::new(&mut protobuf, None, collect_events(&mut events)),
            );
            events
        };

        let first = deliver();
        assert!(matches!(first.as_slice(), [GossipHandlerEvent::PeerEvent(
            PeerEvent::P2pGossipInvalidMsg { p2p_peer: PEER_A, .. }
        )]));
        let replay = deliver();
        assert!(matches!(replay.as_slice(), [GossipHandlerEvent::PeerEvent(
            PeerEvent::GossipDuplicate { p2p_peer: PEER_A, .. }
        )]));
    }

    #[test]
    fn subscription_refresh_filters_by_digest_and_subnet_before_dedup() {
        let topic = GossipTopic::BeaconAttestation(63);
        let wire = topic.to_wire("00000000");
        let domain = GossipDomain::new([0; 4], ForkName::Fulu);
        let domains = ActiveDomains::new(Some(domain));
        let stream = P2pStreamId::new(PEER_A, 3, StreamProtocol::GossipSubV13, true);
        let compressed = snap::raw::Encoder::new()
            .compress_vec(&vec![1; topic.min_uncompressed_size()])
            .unwrap();
        let mut ssz = TCache::producer(TCacheId::ControlProcessing, 1 << 16);
        let mut tx = GossipTx::new(TCache::producer(TCacheId::ControlGossip, 1 << 16));
        let mut dedup = DedupCache::default();

        let mut deliver = |tx: &mut GossipTx, ssz: &mut TProducer| {
            let mut events = Vec::new();
            handle_incoming(
                &wire,
                domains.parse(&wire),
                &compressed,
                &stream,
                Nanos::now(),
                &mut dedup,
                &mut GossipAdmission::default(),
                |_| usize::MAX,
                ssz,
                &mut Dispatch::new(tx, None, collect_events(&mut events)),
            )
            .unwrap();
            events
        };
        let before = (ssz.next_seq(), tx.writer.next_seq());
        tx.set_subscriptions([(topic, [1; 4]), (GossipTopic::BeaconAttestation(62), [0; 4])]);
        assert!(deliver(&mut tx, &mut ssz).is_empty());
        assert_eq!((ssz.next_seq(), tx.writer.next_seq()), before);

        tx.set_subscriptions([(topic, [0; 4])]);
        assert!(matches!(deliver(&mut tx, &mut ssz).as_slice(), [
            GossipHandlerEvent::NewGossip(_),
            _
        ]));
        tx.set_subscriptions([]);
        assert!(deliver(&mut tx, &mut ssz).is_empty());
    }

    #[test]
    fn full_retention_cache_falls_back_to_normal_gossip_ingress() {
        let mut columns = TCache::producer(TCacheId::NetworkIngress, 1 << 16);
        let _retained =
            Box::new(TestReader::single(columns.cache_ref(), "", TReadMode::Strict).unwrap());
        while let Some(mut reservation) = columns.reserve(1024, false) {
            reservation.buffer().unwrap().fill(0);
            reservation.flush().unwrap();
        }
        let mut ssz = TCache::producer(TCacheId::NetworkIngress, 1 << 16);
        let mut protobuf = GossipTx::new(TCache::producer(TCacheId::NetworkIngress, 1 << 16));
        let topic = GossipTopic::DataColumnSidecar(0);
        protobuf.set_subscriptions([(topic, [0; 4])]);
        let bytes = vec![0x33; topic.min_uncompressed_size() + 2048 + 96];
        let compressed = snap::raw::Encoder::new().compress_vec(&bytes).unwrap();
        let stream = P2pStreamId::new(PEER_A, 3, StreamProtocol::GossipSubV13, true);
        let domains = ActiveDomains::new(Some(GossipDomain::new([0; 4], ForkName::Fulu)));
        let mut message = None;
        let wire = topic.to_wire("00000000");
        handle_incoming(
            &wire,
            domains.parse(&wire),
            &compressed,
            &stream,
            Nanos::now(),
            &mut DedupCache::default(),
            &mut GossipAdmission::default(),
            |_| usize::MAX,
            &mut ssz,
            &mut Dispatch::new(&mut protobuf, Some(&mut columns), |event, _, _| {
                if let SpinEvent::Event(GossipHandlerEvent::NewGossip(msg)) = event {
                    message = Some(*msg);
                }
            }),
        )
        .unwrap();
        let message = message.unwrap();
        assert_eq!(message.ssz_cache, SszCache::Gossip);
        assert_eq!(ssz.read_buffer(message.ssz).unwrap(), bytes);
    }

    /// A body that fails to decompress leaves the SSZ ring as it found it:
    /// frames that declare most of the ring and carry nothing cannot fill it.
    #[test]
    fn rejected_bodies_return_their_ssz_reservation() {
        let mut ssz = TCache::producer(TCacheId::NetworkIngress, 1 << 16);
        let _held = Box::new(TestReader::single(ssz.cache_ref(), "", TReadMode::Strict).unwrap());
        let mut protobuf = GossipTx::new(TCache::producer(TCacheId::NetworkIngress, 1 << 16));
        let topic = GossipTopic::DataColumnSidecar(0);
        protobuf.set_subscriptions([(topic, [0; 4])]);
        let domains = ActiveDomains::new(Some(GossipDomain::new([0; 4], ForkName::Fulu)));
        let wire = topic.to_wire("00000000");
        let stream = P2pStreamId::new(PEER_A, 3, StreamProtocol::GossipSubV13, true);
        let mut dedup = DedupCache::default();
        let mut deliver = |ssz: &mut TProducer, data: &[u8]| {
            let mut events = Vec::new();
            let result = handle_incoming(
                &wire,
                domains.parse(&wire),
                data,
                &stream,
                Nanos::now(),
                &mut dedup,
                &mut GossipAdmission::default(),
                |_| usize::MAX,
                ssz,
                &mut Dispatch::new(&mut protobuf, None, collect_events(&mut events)),
            );
            (result, events)
        };

        let declared = 40_000usize;
        assert!(declared >= topic.min_uncompressed_size() && 2 * declared > 1 << 16);
        let head = ssz.next_seq();
        for unique in 0..8u8 {
            // The length, then a one-byte literal: the body is short of it.
            let mut bogus = snappy_length_prefix(declared);
            bogus.extend([0x00, unique]);
            let (result, events) = deliver(&mut ssz, &bogus);
            assert!(matches!(result, Err(Error::SnappyError(_))));
            assert!(matches!(events.as_slice(), [GossipHandlerEvent::PeerEvent(
                PeerEvent::P2pGossipInvalidMsg { p2p_peer: PEER_A, .. }
            )]));
            assert_eq!(ssz.next_seq(), head);
        }

        let bytes = vec![0x33; declared];
        let compressed = snap::raw::Encoder::new().compress_vec(&bytes).unwrap();
        let (result, events) = deliver(&mut ssz, &compressed);
        result.unwrap();
        let [GossipHandlerEvent::NewGossip(message), _] = events.as_slice() else {
            panic!("expected the message and its arrival, got {} events", events.len());
        };
        assert_eq!(ssz.read_buffer(message.ssz).unwrap(), bytes);
    }

    /// A full relay cache costs only the relay: the message is processed and
    /// its arrival reported, without a relay copy or IDONTWANT, and another
    /// peer's copy of it is a duplicate rather than a retry.
    #[test]
    fn full_relay_cache_still_processes_the_message() {
        let mut relay = TCache::producer(TCacheId::ControlGossip, 1 << 16);
        let _sending =
            Box::new(TestReader::single(relay.cache_ref(), "", TReadMode::Strict).unwrap());
        for size in [1024, 8] {
            while let Some(mut reservation) = relay.reserve(size, true) {
                reservation.buffer().unwrap().fill(0);
                reservation.flush().unwrap();
            }
        }
        let mut ssz = TCache::producer(TCacheId::NetworkIngress, 1 << 16);
        let topic = GossipTopic::DataColumnSidecar(0);
        // Incompressible, so the frame is past the IDONTWANT threshold.
        let mut seed = 0x9E37_79B9_u32;
        let bytes: Vec<u8> = (0..topic.min_uncompressed_size() + 2048)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                seed as u8
            })
            .collect();
        let compressed = snap::raw::Encoder::new().compress_vec(&bytes).unwrap();
        assert!(compressed.len() > IDONTWANT_MESSAGE_LEN_THRESHOLD);
        let domains = ActiveDomains::new(Some(GossipDomain::new([0; 4], ForkName::Fulu)));
        let wire = topic.to_wire("00000000");
        let mut dedup = DedupCache::default();
        let mut relay = GossipTx::new(relay);
        relay.set_subscriptions([(topic, [0; 4])]);

        let mut deliver = |peer| {
            let mut events = Vec::new();
            handle_incoming(
                &wire,
                domains.parse(&wire),
                &compressed,
                &P2pStreamId::new(peer, 3, StreamProtocol::GossipSubV13, true),
                Nanos::now(),
                &mut dedup,
                &mut GossipAdmission::default(),
                |_| usize::MAX,
                &mut ssz,
                &mut Dispatch::new(&mut relay, None, collect_events(&mut events)),
            )
            .unwrap();
            events
        };

        let first = deliver(PEER_A);
        let [
            GossipHandlerEvent::NewGossip(message),
            GossipHandlerEvent::PeerEvent(PeerEvent::NewGossip {
                p2p_peer: PEER_A,
                idontwant: None,
                ..
            }),
        ] = first.as_slice()
        else {
            panic!("expected the message and its arrival, got {} events", first.len());
        };
        assert_eq!(message.protobuf, None, "nothing to relay from");

        let second = deliver(PEER_B);
        assert!(matches!(second.as_slice(), [GossipHandlerEvent::PeerEvent(
            PeerEvent::GossipDuplicate { p2p_peer: PEER_B, .. }
        )]));
        assert_eq!(ssz.read_buffer(message.ssz).unwrap(), bytes);
    }
}

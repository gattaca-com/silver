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
    control::copy_idontwants_to_protobuf_output, dedup::DedupCache, handler::Dispatch,
    queues::GossipQueues, topic_preview,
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
    queues: &mut GossipQueues,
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
    if !out.tx.subscribed(topic, domain.digest()) {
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
    if !queues.admits(kind, stream_id.peer()) {
        return Ok(());
    }
    silver_log::trace!(?stream_id, ?topic, "Gossip message received");

    // Decompress: block snappy.
    let len = read_message_length(snappy_data, &topic).inspect_err(|e| {
        let hash = msg_id_invalid_snappy(topic_string, snappy_data);
        if dedup_cache.insert(fast_id, hash) {
            silver_log::warn!(?stream_id, ?topic, ?e, "gossip rejected: bad snappy length");
            out.emit(GossipHandlerEvent::PeerEvent(PeerEvent::P2pGossipInvalidMsg {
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
                            p2p_peer: stream_id.peer(),
                            topic,
                            hash,
                        }));
                    }
                } else {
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

    queues.push(kind, NewGossipMsg {
        stream_id: *stream_id,
        topic,
        domain,
        ssz_cache,
        msg_hash: msg_id,
        recv_ts,
        ssz: ssz_read,
        protobuf: mcache_read,
        validation: BroadcastValidation::Gossip,
    });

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
        let mut queues = GossipQueues::new(256);

        let mut deliver = || {
            let mut events = Vec::new();
            let _ = handle_incoming(
                &wire,
                domains.parse(&wire),
                &corrupt,
                &stream,
                Nanos::now(),
                &mut dedup,
                &mut queues,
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

    struct Intake {
        topic: GossipTopic,
        ssz: TProducer,
        tx: GossipTx,
        queues: GossipQueues,
        dedup: DedupCache,
    }

    impl Intake {
        fn new(topic: GossipTopic) -> Self {
            let mut tx = GossipTx::new(TCache::producer(TCacheId::ControlGossip, 1 << 16));
            tx.set_subscriptions([(topic, [0; 4])]);
            Self {
                topic,
                ssz: TCache::producer(TCacheId::ControlProcessing, 1 << 16),
                tx,
                queues: GossipQueues::new(256),
                dedup: DedupCache::default(),
            }
        }

        fn deliver(&mut self, peer: PeerConnectionId, byte: u8) -> Option<PeerEvent> {
            let compressed = snap::raw::Encoder::new()
                .compress_vec(&vec![byte; self.topic.min_uncompressed_size()])
                .unwrap();
            self.receive(peer, &compressed).unwrap()
        }

        fn receive(
            &mut self,
            peer: PeerConnectionId,
            data: &[u8],
        ) -> Result<Option<PeerEvent>, Error> {
            let before = (self.ssz.next_seq(), self.tx.writer.next_seq());
            let wire = self.topic.to_wire("00000000");
            let domains = ActiveDomains::new(Some(GossipDomain::new([0; 4], ForkName::Fulu)));
            let mut events = Vec::new();
            handle_incoming(
                &wire,
                domains.parse(&wire),
                data,
                &P2pStreamId::new(peer, 3, StreamProtocol::GossipSubV13, true),
                Nanos::now(),
                &mut self.dedup,
                &mut self.queues,
                &mut self.ssz,
                &mut Dispatch::new(&mut self.tx, None, collect_events(&mut events)),
            )?;
            Ok(match events.as_slice() {
                [] => {
                    assert_eq!((self.ssz.next_seq(), self.tx.writer.next_seq()), before);
                    None
                }
                [GossipHandlerEvent::PeerEvent(event)] => Some(*event),
                _ => panic!("only the peer event may be emitted inline"),
            })
        }
    }

    #[test]
    fn subscription_refresh_filters_by_digest_and_subnet_before_dedup() {
        let topic = GossipTopic::BeaconAttestation(63);
        let mut intake = Intake::new(topic);
        intake
            .tx
            .set_subscriptions([(topic, [1; 4]), (GossipTopic::BeaconAttestation(62), [0; 4])]);
        assert!(intake.deliver(PEER_A, 1).is_none());
        intake.tx.set_subscriptions([(topic, [0; 4])]);
        assert!(matches!(intake.deliver(PEER_A, 1), Some(PeerEvent::NewGossip { .. })));
        intake.tx.set_subscriptions([]);
        assert!(intake.deliver(PEER_A, 1).is_none());
        assert_eq!(intake.queues.release().unwrap().topic, topic);
        assert!(intake.queues.release().is_none());
    }

    #[test]
    fn block_admission_checks_duplicates_before_peer_and_queue_caps() {
        let mut intake = Intake::new(GossipTopic::BeaconBlock);
        for byte in 1..=3 {
            assert!(matches!(intake.deliver(PEER_A, byte), Some(PeerEvent::NewGossip { .. })));
        }
        assert!(matches!(intake.deliver(PEER_A, 1), Some(PeerEvent::GossipDuplicate { .. })));
        assert!(intake.deliver(PEER_A, 4).is_none());
        let reconnect = PeerConnectionId::new(1, 2);
        for byte in 4..=8 {
            let peer = if byte <= 6 { reconnect } else { PEER_B };
            assert!(matches!(intake.deliver(peer, byte), Some(PeerEvent::NewGossip { .. })));
        }
        assert!(intake.deliver(PEER_B, 9).is_none());
        let first = intake.queues.release().unwrap();
        assert_eq!(intake.ssz.read_buffer(first.ssz).unwrap()[0], 1);
        assert!(matches!(intake.deliver(PEER_A, 9), Some(PeerEvent::NewGossip { .. })));
    }

    #[test]
    fn waiting_share_follows_the_peer_across_connections() {
        let mut intake = Intake::new(GossipTopic::BeaconBlock);
        let id = silver_common::PeerId::from_protobuf_encoded(&[1; 37]);
        intake.queues.connected(PEER_A, id);
        for byte in 1..=3 {
            assert!(intake.deliver(PEER_A, byte).is_some());
        }
        intake.queues.disconnected(PEER_A);
        let reconnect = PeerConnectionId::new(2, 2);
        intake.queues.connected(reconnect, id);
        assert!(intake.deliver(reconnect, 4).is_none());
        let reused_slot = PeerConnectionId::new(1, 2);
        intake
            .queues
            .connected(reused_slot, silver_common::PeerId::from_protobuf_encoded(&[2; 37]));
        assert!(intake.deliver(reused_slot, 4).is_some());
        assert_eq!(intake.queues.release().unwrap().stream_id.peer(), PEER_A);
        assert!(intake.deliver(reconnect, 5).is_some());
    }

    #[test]
    fn only_a_successful_replacement_evicts_and_the_old_vote_stays_deduplicated() {
        let mut intake = Intake::new(GossipTopic::BeaconAttestation(0));
        intake.queues = GossipQueues::new(32);
        assert!(matches!(intake.deliver(PEER_A, 1), Some(PeerEvent::NewGossip { .. })));
        assert!(intake.receive(PEER_B, &[0x80]).is_err());
        assert!(intake.deliver(PEER_A, 2).is_none());
        assert!(matches!(intake.deliver(PEER_B, 2), Some(PeerEvent::NewGossip { .. })));
        assert!(matches!(intake.deliver(PEER_A, 1), Some(PeerEvent::GossipDuplicate { .. })));
        let message = intake.queues.release().unwrap();
        assert_eq!(message.stream_id.peer(), PEER_B);
        assert!(intake.queues.release().is_none());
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
        let mut queues = GossipQueues::new(256);
        let wire = topic.to_wire("00000000");
        handle_incoming(
            &wire,
            domains.parse(&wire),
            &compressed,
            &stream,
            Nanos::now(),
            &mut DedupCache::default(),
            &mut queues,
            &mut ssz,
            &mut Dispatch::new(&mut protobuf, Some(&mut columns), |_, _, _| {}),
        )
        .unwrap();
        let message = queues.release().unwrap();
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
        let mut queues = GossipQueues::new(256);
        let mut deliver = |ssz: &mut TProducer, data: &[u8]| {
            let mut events = Vec::new();
            let result = handle_incoming(
                &wire,
                domains.parse(&wire),
                data,
                &stream,
                Nanos::now(),
                &mut dedup,
                &mut queues,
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
        assert!(matches!(events.as_slice(), [GossipHandlerEvent::PeerEvent(
            PeerEvent::NewGossip { .. }
        )]));
        let message = queues.release().unwrap();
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
        let mut queues = GossipQueues::new(256);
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
                &mut queues,
                &mut ssz,
                &mut Dispatch::new(&mut relay, None, collect_events(&mut events)),
            )
            .unwrap();
            events
        };

        let first = deliver(PEER_A);
        assert!(matches!(first.as_slice(), [GossipHandlerEvent::PeerEvent(
            PeerEvent::NewGossip { p2p_peer: PEER_A, idontwant: None, .. }
        ),]));

        let second = deliver(PEER_B);
        assert!(matches!(second.as_slice(), [GossipHandlerEvent::PeerEvent(
            PeerEvent::GossipDuplicate { p2p_peer: PEER_B, .. }
        )]));
        let message = queues.release().unwrap();
        assert_eq!(message.protobuf, None, "nothing to relay from");
        assert_eq!(ssz.read_buffer(message.ssz).unwrap(), bytes);
    }
}

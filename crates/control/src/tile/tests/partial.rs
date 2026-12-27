use buffa::{Message, MessageView};
use silver_common::{
    MESSAGE_ID_LEN, TCacheId, TCacheTable, TReadMode,
    cell_store::{AssemblyRequest, CellStoreEvent, ColumnAvailability, CommitmentContext},
    decode_varint,
    routes::{Cells, Network},
    ssz_view::{
        BYTES_PER_CELL, BYTES_PER_KZG_PROOF,
        partial_column::{
            PartialDataColumnSidecarGloasView, PartialLayout, PartialSidecarPlan, gloas_group_id,
            parts_metadata_len, write_parts_metadata,
        },
    },
    typed::Reader,
};

use super::*;

#[path = "../../../../gossip/src/generated/protobuf.gossipsub.rs"]
#[allow(dead_code, clippy::all)]
#[rustfmt::skip]
mod protobuf;

fn queue_gossip(tile: &mut GossipPublications, stream: P2pStreamId, rpc: &[u8]) {
    let mut packet = stream.as_ref().to_vec();
    packet.extend_from_slice(rpc);
    let tcache = write_bytes(&mut tile.incoming, &packet);
    tile.observer.produce(GossipMsgIn { p2p_id: stream, tcache });
}

fn rpc_body(frame: &[u8]) -> &[u8] {
    let (len, offset) = decode_varint(frame, 0).unwrap();
    assert_eq!(frame.len() - offset, len as usize);
    &frame[offset..]
}

#[test]
fn mode_off_allocates_assemblies_without_enabling_partial_exchange() {
    let topic = GossipTopic::DataColumnSidecar(0);
    let mut capture = GossipPublications::new(topic, &[]);
    let now = Instant::now();
    let spec = Arc::new(SpecConfig {
        fulu_fork_epoch: 0,
        gloas_fork_epoch: 0,
        max_blobs_per_block_electra: 2,
        blob_schedule: Vec::new(),
        ..SpecConfig::mainnet()
    });
    let config = CellStoreConfig::new(spec.clone(), 1, Duration::ZERO).unwrap();
    let columns = TCache::producer(TCacheId::ControlSlot, config.cache_capacity());
    let mut reader =
        silver_common::test_util::reader::<Cells>(columns.cache_ref(), "", TReadMode::Strict)
            .unwrap();
    capture.controller.spec = spec;
    capture.controller = capture
        .controller
        .with_data_columns_cache(config, 1, columns, 0, now, PartialColumnsMode::Off)
        .unwrap();
    assert!(capture.controller.partial_exchange.is_none());
    capture.crank();
    let request = AssemblyRequest {
        id: 1,
        context: CommitmentContext {
            block_root: [7; 32],
            slot: 0,
            format: ForkName::Gloas,
            blob_count: 2,
        },
        domain: GossipDomain::new([0; 4], ForkName::Gloas),
        columns: 1,
    };
    capture.observer.consume(|_: CellStoreEvent, _| {});
    capture.observer.produce(CellStoreEvent::Allocate(request));
    capture.crank();
    let mut allocated = false;
    capture.observer.consume(|event: CellStoreEvent, _| {
        if let CellStoreEvent::Allocated { request: actual, set } = event {
            assert_eq!(actual.id, request.id);
            let set = set.unwrap();
            assert_eq!(set.reservations.acquire(&mut reader).unwrap().entries().len(), 1);
            allocated = true;
        }
    });
    assert!(allocated);

    let message = capture
        .controller
        .gossip_handler
        .tx
        .encode_peer_control(PeerControl::P2pGossipSubscribe {
            p2p: PeerId::default(),
            p2p_connection: PEER_1,
            topic,
            digest: [0; 4],
        })
        .unwrap();
    capture.adapter.produce(P2pSend::Gossip(message));
    capture.crank();
    let mut subscriptions = 0;
    for (_, bytes) in capture.sent() {
        let (len, offset) = silver_common::decode_varint(&bytes, 0).unwrap();
        assert_eq!(bytes[offset..].len(), len as usize);
        let rpc = protobuf::RPCView::decode_view(&bytes[offset..]).unwrap();
        for subscription in &rpc.subscriptions {
            subscriptions += 1;
            assert!(!subscription.requests_partial.unwrap_or(false));
            assert!(!subscription.supports_sending_partial.unwrap_or(false));
        }
    }
    assert!(subscriptions > 0);
}

fn full_gloas_column(
    columns: &mut TProducer,
    domain: GossipDomain,
    slot: u64,
    expires: Instant,
) -> ColumnAvailability {
    let mut bytes = vec![0; 56];
    bytes[8..12].copy_from_slice(&56u32.to_le_bytes());
    bytes[12..16].copy_from_slice(&((56 + 2 * BYTES_PER_CELL) as u32).to_le_bytes());
    bytes[16..24].copy_from_slice(&slot.to_le_bytes());
    bytes[24..56].fill(7);
    bytes.extend_from_slice(&[0x11; BYTES_PER_CELL]);
    bytes.extend_from_slice(&[0x22; BYTES_PER_CELL]);
    bytes.extend_from_slice(&[0x33; BYTES_PER_KZG_PROOF]);
    bytes.extend_from_slice(&[0x44; BYTES_PER_KZG_PROOF]);
    let full = write_bytes(columns, &bytes);
    ColumnAvailability {
        block_root: [7; 32],
        column: 0,
        slot,
        blob_count: 2,
        domain,
        available: 3,
        full: Some((full, 56, 56 + 2 * BYTES_PER_CELL)),
        assembly: None,
        header: None,
        expires,
    }
}

fn partial_network_reader(capture: &GossipPublications, columns: &TProducer) -> Reader<Network> {
    let mut network_reader = Reader::<Network>::new(TCacheTable::from_iter([
        columns.cache_ref(),
        capture.controller.gossip_handler.tx.writer.cache_ref(),
    ]));
    network_reader.dynamic().open(TCacheId::ControlSlot, "", TReadMode::Strict).unwrap();
    network_reader.dynamic().open(TCacheId::ControlGossip, "", TReadMode::Strict).unwrap();
    network_reader
}

fn assert_requested_gloas_cell(
    capture: &mut GossipPublications,
    network_reader: &mut Reader<Network>,
) -> IngestionTime {
    let mut sent = None;
    capture.observer.consume_internal_message::<P2pSend, _>(|msg, _| {
        if let P2pSend::SegmentedGossip { peer_id, frame, partial_cells, .. } = *msg.data() {
            assert_eq!(peer_id, PEER_1);
            assert_eq!(partial_cells, Some(1));
            assert!(sent.replace((frame, msg.ingestion_time())).is_none());
        }
    });
    let (frame, ingestion) = sent.expect("metadata must reach the exchange coordinator");
    let view = frame.acquire(network_reader, Instant::now()).unwrap();
    let descriptor = view.descriptor_range();
    let mut wire = Vec::new();
    for segment in view.segments() {
        if let Some(range) = segment.framing_range() {
            wire.extend_from_slice(&descriptor.as_ref()[range]);
        } else {
            wire.extend_from_slice(segment.acquire(network_reader).unwrap().as_ref());
        }
    }
    let (len, offset) = silver_common::decode_varint(&wire, 0).unwrap();
    assert_eq!(wire[offset..].len(), len as usize);
    let decoded = protobuf::RPCView::decode_view(&wire[offset..]).unwrap();
    let payload = decoded.partial.as_option().unwrap().partial_message.unwrap();
    assert_eq!(PartialDataColumnSidecarGloasView::check_size(payload, 2), Some(2));
    assert_eq!(PartialDataColumnSidecarGloasView::cells(payload), &[0x22; BYTES_PER_CELL]);
    assert_eq!(PartialDataColumnSidecarGloasView::proofs(payload), &[0x44; BYTES_PER_KZG_PROOF]);
    ingestion
}

#[test]
fn metadata_crosses_ingress_control_and_segmented_send_spine_queues() {
    let topic = GossipTopic::DataColumnSidecar(0);
    let mut capture = GossipPublications::new(topic, &[]);
    let now = Instant::now();
    let spec = Arc::new(SpecConfig {
        fulu_fork_epoch: 0,
        gloas_fork_epoch: 0,
        max_blobs_per_block_electra: 2,
        blob_schedule: Vec::new(),
        ..SpecConfig::mainnet()
    });
    let config = CellStoreConfig::new(spec.clone(), 1, Duration::from_secs(11)).unwrap();
    let mut columns = TCache::producer(TCacheId::ControlSlot, config.cache_capacity());
    let mut network_reader = partial_network_reader(&capture, &columns);
    let domain = GossipDomain::new([0; 4], ForkName::Gloas);
    let column = full_gloas_column(&mut columns, domain, 0, now + config.slot_duration());
    capture.controller.spec = spec;
    capture.controller = capture
        .controller
        .with_data_columns_cache(config, 1, columns, 0, now, PartialColumnsMode::SendOnly)
        .unwrap();
    capture.controller.gossip_handler.set_domains(domain, None);
    capture.crank();
    capture.observer.produce(CellStoreEvent::Available(column));
    queue_partial_frame(&mut capture, 0, FrameParts::Metadata);
    let unrelated = P2pStreamId::new(PEER_2, 0, StreamProtocol::GossipSub, true);
    let unrelated_ingestion = capture.observer.ingestion_t();
    queue_gossip(&mut capture, unrelated, &[]);
    capture.crank();
    let reply = assert_requested_gloas_cell(&mut capture, &mut network_reader);
    assert_ne!(reply, unrelated_ingestion);
    // No successful-send feedback is needed to suppress duplicate responses.
    capture.crank();
    capture
        .observer
        .consume(|event: P2pSend, _| assert!(!matches!(event, P2pSend::SegmentedGossip { .. })));
}

#[test]
fn partial_payload_only_frames_stage_directly_and_require_the_receive_gate_and_v13() {
    use silver_common::ssz_view::partial_column::fulu_group_id;

    for format in [ForkName::Fulu, ForkName::Gloas] {
        let topic = GossipTopic::DataColumnSidecar(0);
        let mut capture = GossipPublications::new(topic, &[]);
        let now = Instant::now();
        let spec = Arc::new(SpecConfig {
            fulu_fork_epoch: 0,
            gloas_fork_epoch: if format == ForkName::Gloas { 0 } else { u64::MAX },
            max_blobs_per_block_electra: 2,
            blob_schedule: Vec::new(),
            ..SpecConfig::mainnet()
        });
        let config = CellStoreConfig::new(spec.clone(), 1, Duration::from_secs(11)).unwrap();
        let columns = TCache::producer(TCacheId::ControlSlot, config.cache_capacity());
        let cache = columns.cache_ref();
        let _reader =
            silver_common::test_util::reader::<Cells>(cache, "", TReadMode::Strict).unwrap();
        capture.controller.spec = spec;
        capture.controller = capture
            .controller
            .with_data_columns_cache(config, 1, columns, 0, now, PartialColumnsMode::SendOnly)
            .unwrap();
        capture.controller.gossip_handler.set_domains(GossipDomain::new([0; 4], format), None);
        capture.observer.consume(|_: CellStoreEvent, _| {});
        capture.crank();

        let fixed = if format == ForkName::Fulu { 16 } else { 12 };
        let end = fixed + 1 + BYTES_PER_CELL + BYTES_PER_KZG_PROOF;
        let mut payload = vec![0; end];
        payload[..4].copy_from_slice(&(fixed as u32).to_le_bytes());
        payload[4..8].copy_from_slice(&((fixed + 1) as u32).to_le_bytes());
        payload[8..12].copy_from_slice(&((fixed + 1 + BYTES_PER_CELL) as u32).to_le_bytes());
        if format == ForkName::Fulu {
            payload[12..16].copy_from_slice(&(end as u32).to_le_bytes());
        }
        payload[fixed] = 0b101; // Row zero, with two total rows.
        payload[fixed + 1..].fill(0x11);
        let rpc = protobuf::RPC {
            partial: buffa::MessageField::some(protobuf::PartialMessagesExtension {
                topic_id: Some(topic.to_wire("00000000").into_bytes()),
                group_id: Some(if format == ForkName::Fulu {
                    fulu_group_id(&[7; 32]).to_vec()
                } else {
                    gloas_group_id(&[7; 32], 0).to_vec()
                }),
                partial_message: Some(payload),
                ..Default::default()
            }),
            ..Default::default()
        };
        for (mode, protocol, expected) in [
            (PartialColumnsMode::Off, StreamProtocol::GossipSubV13, 0),
            (PartialColumnsMode::SendOnly, StreamProtocol::GossipSubV13, 0),
            (PartialColumnsMode::Enabled, StreamProtocol::GossipSub, 0),
            (PartialColumnsMode::Enabled, StreamProtocol::GossipSubV13, 1),
            (PartialColumnsMode::Enabled, StreamProtocol::GossipSubV13, 0),
        ] {
            capture.controller.gossip_handler.set_partial_columns_mode(mode);
            let stream = P2pStreamId::new(PEER_1, 3, protocol, true);
            queue_gossip(&mut capture, stream, &rpc.encode_to_vec());
            capture.crank();
            let mut count = 0;
            capture.observer.consume(|event: CellStoreEvent, _| {
                if let CellStoreEvent::Validate(request) = event {
                    count += 1;
                    assert_eq!(request.pending.data.reservation().read().id(), cache.id());
                    assert_eq!(request.pending.key.row, 0);
                    assert_eq!(request.domain.format(), format);
                }
            });
            assert_eq!(count, expected);
        }
    }
}

#[test]
fn enabled_subscriptions_keep_request_flags_across_the_live_fork_cutover() {
    let topic = GossipTopic::DataColumnSidecar(0);
    let mut capture = GossipPublications::new(topic, &[]);
    let spec = Arc::new(SpecConfig {
        fulu_fork_epoch: 0,
        gloas_fork_epoch: 10,
        blob_schedule: Vec::new(),
        ..SpecConfig::mainnet()
    });
    let config = CellStoreConfig::new(spec.clone(), 1, Duration::from_secs(11)).unwrap();
    let columns = TCache::producer(TCacheId::ControlSlot, config.cache_capacity());
    let _reader =
        silver_common::test_util::reader::<Cells>(columns.cache_ref(), "", TReadMode::Strict)
            .unwrap();
    capture.controller.spec = spec.clone();
    capture.controller = capture
        .controller
        .with_data_columns_cache(config, 1, columns, 0, Instant::now(), PartialColumnsMode::Enabled)
        .unwrap();
    let mut ticker = SlotTicker::new(0, &spec, Duration::from_secs(3));
    ticker.set_current_slot(7 * SLOTS_PER_EPOCH);
    capture.controller.set_gossip_clock(ticker, &[0; 32]);
    for epoch in [7, 8, 10] {
        capture
            .controller
            .gossip_schedule
            .as_mut()
            .unwrap()
            .ticker
            .set_current_slot(epoch * SLOTS_PER_EPOCH);
        capture.crank();
        let mut subscriptions = 0;
        for (_, bytes) in capture.sent() {
            let (len, offset) = silver_common::decode_varint(&bytes, 0).unwrap();
            assert_eq!(bytes[offset..].len(), len as usize);
            let rpc = protobuf::RPCView::decode_view(&bytes[offset..]).unwrap();
            for subscription in &rpc.subscriptions {
                if subscription.subscribe != Some(true) {
                    continue;
                }
                if subscription
                    .topic_id
                    .as_deref()
                    .is_some_and(|topic| topic.contains("/data_column_sidecar_0/"))
                {
                    subscriptions += 1;
                    assert_eq!(subscription.requests_partial, Some(true));
                    assert_eq!(subscription.supports_sending_partial, Some(true));
                } else {
                    assert_eq!(subscription.requests_partial, None);
                    assert_eq!(subscription.supports_sending_partial, None);
                }
            }
        }
        if epoch < 10 {
            assert!(subscriptions != 0);
        }
        assert_eq!(
            capture.controller.gossip_handler.current_domain().unwrap().format(),
            if epoch < 10 { ForkName::Fulu } else { ForkName::Gloas }
        );
    }
    let message = capture
        .controller
        .gossip_handler
        .tx
        .encode_peer_control(PeerControl::P2pGossipSubscribe {
            p2p: PeerId::default(),
            p2p_connection: PEER_1,
            topic: GossipTopic::BeaconBlock,
            digest: [0; 4],
        })
        .unwrap();
    let read = capture.outbound.acquire(message.tcache);
    let bytes = read.buffer().unwrap().0;
    let (len, offset) = silver_common::decode_varint(bytes, 0).unwrap();
    assert_eq!(bytes[offset..].len(), len as usize);
    let rpc = protobuf::RPCView::decode_view(&bytes[offset..]).unwrap();
    let subscription = rpc.subscriptions.iter().next().unwrap();
    assert_eq!(subscription.requests_partial, None);
    assert_eq!(subscription.supports_sending_partial, None);
}

fn connect_gossip_peer(tile: &mut GossipPublications) {
    tile.crank();
    tile.observer.produce(PeerEvent::P2pNewConnection {
        p2p_peer_id: PEER_1,
        peer_id_full: Keypair::from_secret(&[1; 32]).unwrap().peer_id(),
        ip: IpBytes::V4([10, 0, 0, 1]),
        port: 4001,
        local_dial: false,
    });
    tile.crank();
    tile.sent();
}

fn queue_ihave(
    tile: &mut GossipPublications,
    peer: PeerConnectionId,
    wire: &str,
    ids: Vec<Vec<u8>>,
    subscribe: bool,
) {
    let mut rpc = protobuf::RPC {
        control: buffa::MessageField::some(protobuf::ControlMessage {
            ihave: vec![protobuf::ControlIHave {
                topic_id: Some(wire.to_owned()),
                message_ids: ids,
                ..Default::default()
            }],
            ..Default::default()
        }),
        ..Default::default()
    };
    if subscribe {
        rpc.subscriptions.push(protobuf::rpc::SubOpts {
            subscribe: Some(true),
            topic_id: Some(wire.to_owned()),
            ..Default::default()
        });
    }
    let stream = P2pStreamId::new(peer, 0, StreamProtocol::GossipSub, true);
    queue_gossip(tile, stream, &rpc.encode_to_vec());
}

#[test]
fn final_frame_keeps_its_publication_but_only_the_new_connection_announces() {
    let topic = GossipTopic::VoluntaryExit;
    let mut sender = GossipPublications::attach(topic, &[]);
    let bytes = vec![0x42; topic.min_uncompressed_size()];
    let built = sender.controller.gossip_handler.publish(topic, &bytes).unwrap();
    let outgoing = sender.outbound.acquire(built.protobuf);
    let subscription = |subscribe| protobuf::rpc::SubOpts {
        subscribe: Some(subscribe),
        topic_id: Some(GossipTopic::DataColumnSidecar(3).to_wire("00000000")),
        requests_partial: Some(true),
        ..Default::default()
    };
    let announcements = protobuf::RPC {
        subscriptions: vec![subscription(true), subscription(false)],
        ..Default::default()
    }
    .encode_to_vec();
    let mut tile = GossipPublications::attach(topic, &[]);
    tile.adapter.subscribe_broadcast::<GossipMsgIn>();
    let stream = |peer| P2pStreamId::new(peer, 0, StreamProtocol::GossipSubV13, true);
    let next = PeerConnectionId::new(PEER_1.index(), PEER_1.generation() + 1);
    let mut last = announcements.clone();
    last.extend_from_slice(rpc_body(outgoing.buffer().unwrap().0));
    queue_gossip(&mut tile, stream(PEER_1), &last);
    queue_gossip(&mut tile, stream(next), &announcements);
    tile.controller.gossip_handler.set_subscriptions([(topic, test_domain().digest())]);
    tile.controller.gossip_handler.on_disconnect(PEER_1, IngestionTime::now().internal());

    let mut announced = Vec::new();
    let mut published = Vec::new();
    tile.controller.gossip_handler.spin(
        &mut tile.adapter,
        None::<&mut TProducer>,
        &mut |event, _, _, _| match event {
            SpinEvent::Event(GossipHandlerEvent::PeerEvent(
                PeerEvent::P2pGossipExtensions { p2p_peer, .. } |
                PeerEvent::P2pGossipTopicSubscribe { p2p_peer, .. } |
                PeerEvent::P2pGossipPartialCaps { p2p_peer, .. } |
                PeerEvent::P2pGossipTopicUnsubscribe { p2p_peer, .. },
            )) => announced.push(*p2p_peer),
            SpinEvent::Event(GossipHandlerEvent::NewGossip(msg)) => {
                published.push((msg.stream_id, msg.msg_hash));
            }
            _ => {}
        },
    );
    assert_eq!(announced, [next; 4]);
    assert_eq!(published, [(stream(PEER_1), built.msg_id)]);
}

#[test]
fn subscription_graft_precedes_iwant_from_the_same_rpc() {
    let topic = GossipTopic::BeaconBlock;
    let mut tile = GossipPublications::attach(topic, &[]);
    connect_gossip_peer(&mut tile);
    let wire = topic.to_wire("00000000");
    let advertised = [1; MESSAGE_ID_LEN];
    queue_ihave(&mut tile, PEER_1, &wire, vec![advertised.to_vec()], true);
    tile.crank();

    let frames = tile.sent();
    let [(PEER_1, first), (PEER_1, second)] = frames.as_slice() else {
        panic!("expected two gossip frames for the subscribing peer, got {frames:?}");
    };
    let first = protobuf::RPCView::decode_view(rpc_body(first)).unwrap();
    let first = first.control.as_option().unwrap();
    assert_eq!(first.graft.len(), 1);
    assert_eq!(first.graft[0].topic_id, Some(wire.as_str()));
    assert!(first.iwant.is_empty());

    let second = protobuf::RPCView::decode_view(rpc_body(second)).unwrap();
    let second = second.control.as_option().unwrap();
    assert!(second.graft.is_empty());
    assert_eq!(second.iwant.len(), 1);
    assert_eq!(&second.iwant[0].message_ids[..], &[advertised.as_slice()]);
}

#[test]
fn iwant_is_attributed_to_the_control_tile() {
    let topic = GossipTopic::BeaconBlock;
    let mut tile = GossipPublications::attach(topic, &[]);
    connect_gossip_peer(&mut tile);
    queue_ihave(
        &mut tile,
        PEER_1,
        &topic.to_wire("00000000"),
        vec![vec![1; MESSAGE_ID_LEN]],
        false,
    );
    tile.crank();

    let control_id = tile.adapter.producers.timestamp().tile_id();
    assert_ne!(control_id, 0);
    assert!(tile.observer.consume_internal_message_one::<P2pSend, _>(|msg, _| {
        assert!(
            matches!(msg.data(), P2pSend::Gossip(frame) if frame.traffic == GossipTraffic::IWANT)
        );
        assert_eq!(msg.tile_id(), control_id);
    }));
}

#[test]
fn a_reply_behind_the_frame_limit_clears_only_its_own_iwant() {
    let topic = GossipTopic::BeaconBlock;
    let params = ScoreParams { behaviour_penalty_threshold: 0.0, ..Default::default() };
    let penalty = params.behaviour_penalty_weight;
    let followup = params.iwant_followup;
    let mut capture = GossipPublications::with_peers(topic, &[], params);

    let mut sender = GossipPublications::attach(topic, &[]);
    let answer = sender
        .controller
        .gossip_handler
        .publish_in_domain(topic, test_domain(), &vec![7; topic.min_uncompressed_size()])
        .unwrap();
    let wire = topic.to_wire("00000000");
    queue_ihave(&mut capture, PEER_1, &wire, vec![vec![1; MESSAGE_ID_LEN]], false);
    queue_ihave(&mut capture, PEER_2, &wire, vec![answer.msg_id.id.to_vec()], false);
    queue_ihave(&mut capture, PEER_2, &wire, vec![vec![3; MESSAGE_ID_LEN]], false);
    capture.crank();
    let mut sent = Vec::new();
    capture.observer.consume(|event: P2pSend, _| {
        if let P2pSend::Gossip(frame) = event &&
            frame.traffic == GossipTraffic::IWANT
        {
            sent.push((frame.peer_id, frame.tcache.seq()));
        }
    });
    // Peer 1 misses. Peer 2 replies to the second IWANT. The third
    // frame never leaves our local send queue.
    assert_eq!(sent.len(), 3);
    for &(p2p_peer, seq) in &sent[..2] {
        capture.observer.produce(PeerEvent::P2pIWantWritten { p2p_peer, seq });
    }
    GossipKind::BeaconBlock.subscribe(&mut capture.observer);
    let stream = P2pStreamId::new(PEER_2, 0, StreamProtocol::GossipSub, true);
    for _ in 0..256 {
        queue_gossip(&mut capture, stream, &[]);
    }
    let frame = sender.outbound.acquire(answer.protobuf);
    queue_gossip(&mut capture, stream, rpc_body(frame.buffer().unwrap().0));
    capture.crank();
    capture.observer.consume(|_: GossipBlock, _| panic!("reply passed the frame limit"));

    let due = Instant::now() + followup;
    let through = capture.controller.gossip_handler.processed_through();
    let scores = |manager: &mut PeerManager, now, through| {
        manager.tick(now, through);
        let mut scores = Vec::new();
        manager.sweep(now, &mut |output| {
            if let SweepOutput::Scores(score) = output {
                scores.push((score.id, score.p7_behaviour));
            }
        });
        scores
    };
    let first = Keypair::from_secret(&[1; 32]).unwrap().peer_id();
    let second = Keypair::from_secret(&[2; 32]).unwrap().peer_id();
    let waiting = scores(&mut capture.controller.peer_manager, due, through);
    assert!(waiting.contains(&(first, 0.0)) && waiting.contains(&(second, 0.0)));
    capture.crank();
    assert!(
        capture.observer.consume_one(|GossipBlock(msg), _| assert_eq!(msg.msg_hash, answer.msg_id))
    );
    let caught_up = scores(&mut capture.controller.peer_manager, due + Duration::from_secs(1), due);
    assert!(caught_up.contains(&(first, penalty)) && caught_up.contains(&(second, 0.0)));
}

#[test]
fn a_peer_over_its_field_allowance_keeps_its_score() {
    let topic = GossipTopic::BeaconBlock;
    let params = ScoreParams { behaviour_penalty_threshold: 0.0, ..Default::default() };
    let followup = params.iwant_followup;
    let mut capture = GossipPublications::with_peers(topic, &[], params);
    let wire = topic.to_wire("00000000");
    queue_ihave(&mut capture, PEER_2, &wire, vec![vec![1; MESSAGE_ID_LEN]], false);
    capture.crank();
    let mut asked = None;
    capture.observer.consume(|event: P2pSend, _| {
        if let P2pSend::Gossip(frame) = event &&
            frame.traffic == GossipTraffic::IWANT
        {
            asked = Some(frame.tcache.seq());
        }
    });
    capture.observer.produce(PeerEvent::P2pIWantWritten { p2p_peer: PEER_2, seq: asked.unwrap() });
    capture.crank();

    // Well-formed messages of three fields each, on a topic we do not follow.
    let publish =
        protobuf::Message { data: Some(vec![]), topic: "t".to_owned(), ..Default::default() };
    let flood =
        protobuf::RPC { publish: vec![publish; 2000], ..Default::default() }.encode_to_vec();
    let stream = P2pStreamId::new(PEER_2, 0, StreamProtocol::GossipSub, true);
    for _ in 0..200 {
        capture.incoming.loop_start();
        queue_gossip(&mut capture, stream, &flood);
        capture.crank();
    }

    let due = Instant::now() + followup;
    let manager = &mut capture.controller.peer_manager;
    manager.tick(due, due);
    manager.sweep(due, &mut |_| {});
    let score = manager.score(PEER_2).expect("the peer stays connected");
    assert!(score >= 0.0, "neither the flood nor the reply it may hide costs score: {score}");
}

#[test]
fn iwant_cache_failure_preserves_only_the_promise_for_the_written_frame() {
    let topic = GossipTopic::BeaconBlock;
    let followup = Duration::from_secs(3);
    let scores = ScoreParams {
        behaviour_penalty_threshold: 0.0,
        iwant_followup: followup,
        ..Default::default()
    };
    let mut tile = GossipPublications::attach_with_scores(topic, &[], Some(test_domain()), scores);
    // Hold the start of the ring so the writer cannot wrap into already consumed
    // frames.
    let _reader =
        tile.controller.gossip_handler.tx.writer.cache_ref().consumer("slow_network").unwrap();
    connect_gossip_peer(&mut tile);
    let now = Instant::now();
    let later = now + Duration::from_secs(1);
    let wire = topic.to_wire("00000000");
    let first = vec![vec![1; MESSAGE_ID_LEN], vec![2; MESSAGE_ID_LEN]];
    queue_ihave(&mut tile, PEER_1, &wire, first.clone(), false);
    let start = tile.controller.gossip_handler.tx.writer.next_seq();
    tile.controller.spin_gossip(&mut tile.adapter, now);
    let frames = tile.sent();
    let [(PEER_1, frame)] = frames.as_slice() else { panic!("expected the first IWANT") };
    let rpc = protobuf::RPCView::decode_view(rpc_body(frame)).unwrap();
    assert_eq!(&rpc.control.as_option().unwrap().iwant[0].message_ids[..], first.as_slice());

    tile.controller.peer_manager.handle_event(
        PeerEvent::P2pIWantWritten { p2p_peer: PEER_1, seq: start },
        now,
        &mut |_| {},
    );

    // Leave exactly the space used by the previous IWANT. Either reply fits
    // individually.
    let writer = &mut tile.controller.gossip_handler.tx.writer;
    let used = writer.next_seq() as usize;
    let iwant_size = used - start as usize;
    let _held =
        writer.reserve(writer.cache_ref().max_payload_len() - used - iwant_size, false).unwrap();
    assert_eq!(writer.cache_ref().capacity() - writer.next_seq() as usize, iwant_size);
    queue_ihave(
        &mut tile,
        PEER_1,
        &wire,
        vec![vec![3; MESSAGE_ID_LEN], vec![4; MESSAGE_ID_LEN]],
        true,
    );
    tile.controller.spin_gossip(&mut tile.adapter, later);
    let frames = tile.sent();
    let [(PEER_1, frame)] = frames.as_slice() else { panic!("only the GRAFT should fit") };
    let rpc = protobuf::RPCView::decode_view(rpc_body(frame)).unwrap();
    let control = rpc.control.as_option().unwrap();
    assert_eq!(control.graft[0].topic_id, Some(wire.as_str()));
    assert!(control.iwant.is_empty());

    let mut p7_at = |time| {
        let manager = &mut tile.controller.peer_manager;
        manager.tick(time, time);
        let mut p7 = None;
        manager.sweep(time, &mut |output| {
            if let SweepOutput::Scores(scores) = output {
                p7 = Some(scores.p7_behaviour);
            }
        });
        p7.expect("connected peer score")
    };
    let first_penalty = p7_at(now + followup);
    assert!(first_penalty < 0.0, "the first IWANT was written and never fulfilled");
    assert_eq!(p7_at(later + followup), first_penalty, "the unsent IWANT adds no penalty");
}

fn gloas_cell_config() -> CellStoreConfig {
    let spec = Arc::new(SpecConfig {
        fulu_fork_epoch: 0,
        gloas_fork_epoch: 0,
        max_blobs_per_block_electra: 2,
        blob_schedule: Vec::new(),
        ..SpecConfig::mainnet()
    });
    CellStoreConfig::new(spec, 1, Duration::from_secs(11)).unwrap()
}

#[derive(Clone, Copy)]
enum FrameParts {
    Payload,
    Metadata,
    Both,
}

fn queue_partial_frame(tile: &mut GossipPublications, slot: u64, parts: FrameParts) {
    let topic = GossipTopic::DataColumnSidecar(0);
    let plan = PartialSidecarPlan::new(PartialLayout::Gloas, 1, 2).unwrap();
    let mut payload = vec![0; plan.ssz_len()];
    plan.write_prefix(&mut payload[..plan.prefix_len()]);
    let mut metadata = vec![0; parts_metadata_len(2)];
    write_parts_metadata(1, 2, 2, &mut metadata);
    let rpc = protobuf::RPC {
        subscriptions: vec![protobuf::rpc::SubOpts {
            subscribe: Some(true),
            topic_id: Some(topic.to_wire("00000000")),
            requests_partial: Some(true),
            supports_sending_partial: Some(false),
            ..Default::default()
        }],
        control: buffa::MessageField::some(protobuf::ControlMessage {
            extensions: buffa::MessageField::some(protobuf::ControlExtensions {
                partial_messages: Some(true),
                ..Default::default()
            }),
            ..Default::default()
        }),
        partial: buffa::MessageField::some(protobuf::PartialMessagesExtension {
            topic_id: Some(topic.to_wire("00000000").into_bytes()),
            group_id: Some(gloas_group_id(&[7; 32], slot).to_vec()),
            partial_message: matches!(parts, FrameParts::Payload | FrameParts::Both)
                .then_some(payload),
            parts_metadata: matches!(parts, FrameParts::Metadata | FrameParts::Both)
                .then_some(metadata),
            ..Default::default()
        }),
        ..Default::default()
    };
    let stream = P2pStreamId::new(PEER_1, 3, StreamProtocol::GossipSubV13, true);
    queue_gossip(tile, stream, &rpc.encode_to_vec());
}

#[test]
fn combined_partial_metadata_sees_the_slot_of_its_payload() {
    let topic = GossipTopic::DataColumnSidecar(0);
    let mut tile =
        GossipPublications::attach_on(topic, &[], Some(GossipDomain::new([0; 4], ForkName::Gloas)));
    tile.controller.gossip_handler.set_partial_columns_mode(PartialColumnsMode::Enabled);
    tile.adapter.subscribe_broadcast::<GossipMsgIn>();
    queue_partial_frame(&mut tile, 10, FrameParts::Both);

    let config = gloas_cell_config();
    let columns = TCache::producer(TCacheId::ControlSlot, config.cache_capacity());
    let slot_start = Instant::now() - config.slot_duration();
    let mut cells = CellIngress::new(config, 1, columns, 9, slot_start).unwrap();
    assert_eq!(cells.slot_window().0, 9);

    let mut metadata_slot = None;
    tile.controller.gossip_handler.spin(
        &mut tile.adapter,
        Some(&mut cells),
        &mut |event, _, ingress, producers| {
            let ingress = ingress.unwrap();
            match event {
                SpinEvent::Partial(payload) => ingress.receive_partial(payload, producers),
                SpinEvent::Event(GossipHandlerEvent::PartialMetadata(metadata)) => {
                    assert_eq!(metadata.slot, Some(10));
                    assert!(metadata_slot.replace(ingress.slot_window().0).is_none());
                }
                _ => {}
            }
        },
    );
    assert_eq!(cells.slot_window().0, 10);
    assert_eq!(metadata_slot, Some(10));
}

#[test]
fn partial_rollover_recovers_the_old_slot_and_preserves_new_requests() {
    for parts in [FrameParts::Payload, FrameParts::Metadata, FrameParts::Both] {
        let topic = GossipTopic::DataColumnSidecar(0);
        let domain = GossipDomain::new([0; 4], ForkName::Gloas);
        let mut tile = GossipPublications::new(topic, &[]);
        let config = gloas_cell_config();
        let columns = TCache::producer(TCacheId::ControlSlot, config.cache_capacity());
        let mut network_reader = partial_network_reader(&tile, &columns);
        let boundary = Instant::now();
        let slot_start = boundary - config.slot_duration();
        tile.controller = tile
            .controller
            .with_data_columns_cache(config, 1, columns, 9, slot_start, PartialColumnsMode::Enabled)
            .unwrap();
        tile.controller.gossip_handler.set_domains(domain, None);
        tile.adapter.subscribe_broadcast::<CellStoreEvent>();
        let old_request = AssemblyRequest {
            id: 1,
            context: CommitmentContext {
                block_root: [8; 32],
                slot: 9,
                format: ForkName::Gloas,
                blob_count: 2,
            },
            domain,
            columns: 1,
        };
        tile.controller.partial_exchange.as_mut().unwrap().context(
            old_request,
            boundary,
            slot_start,
        );
        tile.observer.subscribe_broadcast::<SyncNeed>();
        let frame_ingestion = tile.observer.ingestion_t();
        queue_partial_frame(&mut tile, 10, parts);

        // The loop began in slot 9. This inbound frame is the first to see slot 10.
        assert_eq!(tile.controller.cell_ingress.as_ref().unwrap().slot_window().0, 9);
        tile.controller.spin_gossip(&mut tile.adapter, boundary - Duration::from_millis(1));
        let ingress = tile.controller.cell_ingress.as_mut().unwrap();
        let (slot, expires) = ingress.slot_window();
        assert_eq!(slot, 10);
        assert!(tile.observer.consume_internal_message_one::<SyncNeed, _>(|msg, _| {
            assert_eq!(msg.data(), &SyncNeed::missing_columns([8; 32], 9, 1));
            assert_ne!(msg.ingestion_time(), frame_ingestion);
        }));
        if matches!(parts, FrameParts::Payload) {
            continue;
        }

        // Only the next iteration learns that the requested cell is available.
        let column = full_gloas_column(ingress.producer_mut(), domain, slot, expires);
        tile.observer.produce(CellStoreEvent::Available(column));
        tile.crank();
        assert_requested_gloas_cell(&mut tile, &mut network_reader);
    }
}

#[test]
fn validation_handoff_precedes_partial_ingress_in_the_next_frame() {
    let topic = GossipTopic::VoluntaryExit;
    let domain = GossipDomain::new([0; 4], ForkName::Gloas);
    let mut sender = GossipPublications::attach_on(topic, &[], Some(domain));
    let bytes = vec![0x42; topic.min_uncompressed_size()];
    let built = sender.controller.gossip_handler.publish_in_domain(topic, domain, &bytes).unwrap();
    let outgoing = sender.outbound.acquire(built.protobuf);
    let wire = outgoing.buffer().unwrap().0;

    let mut tile = GossipPublications::attach_on(topic, &[], Some(domain));
    let config = gloas_cell_config();
    let columns = TCache::producer(TCacheId::ControlSlot, config.cache_capacity());
    tile.controller = tile
        .controller
        .with_data_columns_cache(
            config,
            1,
            columns,
            10,
            Instant::now(),
            PartialColumnsMode::Enabled,
        )
        .unwrap();
    tile.crank();
    tile.observer.subscribe_broadcast::<silver_common::GossipVoluntaryExit>();
    tile.observer.subscribe_broadcast::<CellStoreEvent>();

    let stream = P2pStreamId::new(PEER_1, 2, StreamProtocol::GossipSubV13, true);
    queue_gossip(&mut tile, stream, rpc_body(wire));
    queue_partial_frame(&mut tile, 10, FrameParts::Both);
    tile.crank();

    let mut publication = None;
    tile.observer.consume_internal_message::<silver_common::GossipVoluntaryExit, _>(|msg, _| {
        assert_eq!(msg.data().0.msg_hash, built.msg_id);
        assert!(publication.replace(msg.publish_t_internal()).is_none());
    });
    let mut partial = None;
    tile.observer.consume_internal_message::<CellStoreEvent, _>(|msg, _| {
        if let CellStoreEvent::Validate(request) = msg.data() {
            assert_eq!(request.slot, 10);
            assert_eq!(request.pending.key.block_root, [7; 32]);
            assert!(partial.replace(msg.publish_t_internal()).is_none());
        }
    });
    // Both stamps are taken by the same Control tile at their respective queue
    // writes.
    assert!(
        publication.expect("voluntary exit publication") < partial.expect("partial validation")
    );
}

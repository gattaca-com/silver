use silver_common::{NewGossipMsg, RelayPin, RelayRejected, RelayTicket, encode_varint};
use silver_relay_pool::{PENDING_TIMEOUT, QUANTUM};

use super::*;

fn field(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut prefix = [0; 10];
    let n = encode_varint(body.len() as u64, &mut prefix).unwrap();
    [&[tag], &prefix[..n], body].concat()
}

fn queue_inbound(
    capture: &mut GossipPublications,
    peer: PeerConnectionId,
    topic: GossipTopic,
    byte: u8,
) -> Vec<u8> {
    let stream = P2pStreamId::new(peer, 0, StreamProtocol::GossipSub, true);
    let data =
        snap::raw::Encoder::new().compress_vec(&vec![byte; topic.min_uncompressed_size()]).unwrap();
    let wire = topic.to_wire("00000000");
    let message = [field(0x12, &data), field(0x22, wire.as_bytes())].concat();
    let rpc = field(0x12, &message);
    let input = [stream.as_ref(), &rpc].concat();
    let tcache = write_bytes(&mut capture.incoming, &input);
    capture.observer.produce(GossipMsgIn { p2p_id: stream, tcache });
    rpc
}

// Feed a real inbound RPC through Control and receive its validation message.
fn inbound(
    capture: &mut GossipPublications,
    topic: GossipTopic,
    byte: u8,
) -> (NewGossipMsg, Vec<u8>) {
    let rpc = queue_inbound(capture, PEER_1, topic, byte);
    capture.crank();
    let mut messages = Vec::new();
    topic.kind().unwrap().consume(&mut capture.observer, 8, |msg, _| messages.push(msg));
    let [msg] = messages[..] else { panic!("expected one validation message") };
    let mut prefix = [0; 10];
    let n = encode_varint(rpc.len() as u64, &mut prefix).unwrap();
    (msg, [&prefix[..n], &rpc].concat())
}

#[test]
fn relay_rejections_keep_the_deciding_producers_id() {
    let mut capture = GossipPublications::attach(GossipTopic::BeaconBlock);
    capture.observer.subscribe_broadcast::<RelayRejected>();
    let discarded = capture.stage_relay(b"discard");
    let cancelled = capture.stage_relay(b"cancel");
    let producers = &capture.adapter.producers;
    let sender = producers.timestamp().tile_id();
    assert_ne!(sender, 0);
    discarded.discard(producers);
    drop(RelayPin::acquire(cancelled, producers));

    for frame in [discarded, cancelled] {
        assert!(capture.observer.consume_internal_message_one::<RelayRejected, _>(|msg, _| {
            assert_eq!(msg.data().0, frame.ticket);
            assert_eq!(msg.tile_id(), sender);
        }));
    }
}

#[test]
fn full_block_queue_refuses_excess_before_allocating_relay_tickets() {
    let topic = GossipTopic::BeaconBlock;
    let kind = topic.kind().unwrap();
    let mut capture = GossipPublications::attach(topic);
    capture.controller.on_attach(&mut capture.adapter);
    kind.subscribe(&mut capture.observer);
    capture.crank();

    let capacity = capture.observer.producers.gossip_writable(kind);
    assert_eq!(capacity, 32);
    // One block per peer keeps per-peer limits out of this queue pressure test.
    for i in 1..=capacity + 8 {
        queue_inbound(&mut capture, PeerConnectionId::new(i, 1), topic, i as u8);
    }
    capture.crank();
    let mut received = 0;
    kind.consume(&mut capture.observer, capacity + 8, |msg, producers| {
        msg.protobuf.expect("relay budget available").discard(producers);
        received += 1;
    });
    assert_eq!(received, capacity);
    capture.crank();
    assert_eq!(
        capture.controller.gossip_writer_mut().expire_pending(Instant::now() + PENDING_TIMEOUT),
        0
    );
    let (msg, _) = inbound(&mut capture, topic, 90);
    msg.protobuf.unwrap().discard(&capture.observer.producers);
    capture.crank();
    assert_eq!(
        capture.controller.gossip_writer_mut().expire_pending(Instant::now() + PENDING_TIMEOUT),
        0
    );
}

fn sends(capture: &mut GossipPublications) -> Vec<(PeerConnectionId, RelayTicket)> {
    let mut frames = Vec::new();
    capture.observer.consume(|event: P2pSend, _| {
        if let P2pSend::Gossip(GossipMsgOut { peer_id, frame, traffic }) = event &&
            traffic.topic_slot().is_some()
        {
            assert!(capture.outbound.claim(frame.ticket).is_some());
            frames.push((peer_id, frame.ticket));
        }
    });
    capture.complete_sends();
    frames
}

#[test]
fn pooled_inbound_rejection_replay_fanout_and_iwant_share_one_slot() {
    let topic = GossipTopic::BeaconBlock;
    let mut capture = GossipPublications::new(topic);
    let deliveries = capture.outbound.clone();
    topic.kind().unwrap().subscribe(&mut capture.observer);

    let (first, _) = inbound(&mut capture, topic, 1);
    let old = first.protobuf.unwrap().ticket;
    assert!(deliveries.claim(old).is_none());
    // An early validator return without a PeerEvent still frees the slot.
    drop(RelayPin::acquire(first.protobuf.unwrap(), &capture.observer.producers));
    capture.crank();
    let (msg, expected) = inbound(&mut capture, topic, 2);
    let frame = msg.protobuf.unwrap();
    let ticket = frame.ticket;
    assert_eq!(old.index, ticket.index);
    assert_ne!(old, ticket);
    let guard = RelayPin::acquire(frame, &capture.observer.producers);
    capture.crank();
    let approved = guard.forward().unwrap();
    drop(guard);
    assert!(deliveries.claim(ticket).is_none());
    let verdict = PeerEvent::SendGossip {
        originator_stream_id: msg.stream_id,
        topic,
        domain: msg.domain,
        ssz_cache: msg.ssz_cache,
        msg_hash: msg.msg_hash,
        recv_ts: msg.recv_ts,
        protobuf: approved,
        ssz: msg.ssz,
    };
    capture.observer.produce(verdict);
    capture.observer.produce(verdict);
    capture.crank();
    assert_eq!(sends(&mut capture), [(PEER_2, ticket)]);
    assert!(deliveries.claim(old).is_none());
    let fanout = deliveries.claim(ticket).unwrap();
    assert_eq!(&fanout[..], expected);
    capture.iwant(PEER_1, msg.msg_hash);
    assert_eq!(sends(&mut capture), [(PEER_1, ticket)]);
    let iwant = deliveries.claim(ticket).unwrap();
    assert_eq!(iwant.as_ptr(), fanout.as_ptr());

    // Hold the remaining inbound capacity in pending validations. Local
    // publication must retain its protected budget.
    let writer = capture.controller.gossip_writer_mut();
    let remaining = GOSSIP_CAPACITY - expected.len().next_multiple_of(QUANTUM);
    writer.stage_inbound(remaining, |_| {}).unwrap();
    let (overflow, _) = inbound(&mut capture, topic, 3);
    assert!(overflow.protobuf.is_none(), "full pool still dispatches SSZ");
    let built = capture.controller.gossip_handler.publish(topic, b"local").unwrap();
    assert!(!deliveries.claim(built.protobuf.ticket).unwrap().is_empty());
    assert_eq!(&iwant[..], expected);
    assert_eq!(&fanout[..], expected);
}

#[test]
fn lost_verdict_expires_without_allowing_late_approval_of_a_reused_slot() {
    let topic = GossipTopic::BeaconBlock;
    let mut capture = GossipPublications::new(topic);
    topic.kind().unwrap().subscribe(&mut capture.observer);
    let before = Instant::now();
    let (lost, _) = inbound(&mut capture, topic, 1);
    let after = Instant::now();
    let writer = capture.controller.gossip_writer_mut();
    assert_eq!(writer.expire_pending(before + PENDING_TIMEOUT - Duration::from_nanos(1)), 0);
    assert_eq!(writer.expire_pending(after + PENDING_TIMEOUT), 1);

    let (fresh, expected) = inbound(&mut capture, topic, 2);
    let old = lost.protobuf.unwrap();
    let current = fresh.protobuf.unwrap();
    assert_eq!(old.ticket.index, current.ticket.index);
    assert_ne!(old.ticket.serial, current.ticket.serial);
    let approve = |msg: NewGossipMsg| PeerEvent::SendGossip {
        originator_stream_id: msg.stream_id,
        topic,
        domain: msg.domain,
        ssz_cache: msg.ssz_cache,
        msg_hash: msg.msg_hash,
        recv_ts: msg.recv_ts,
        protobuf: msg.protobuf.unwrap(),
        ssz: msg.ssz,
    };
    old.discard(&capture.observer.producers);
    capture.observer.produce(approve(lost));
    capture.crank();
    assert!(sends(&mut capture).is_empty());
    assert!(capture.outbound.claim(current.ticket).is_none());
    capture.observer.produce(approve(fresh));
    capture.crank();
    assert_eq!(sends(&mut capture), [(PEER_2, current.ticket)]);
    assert_eq!(&capture.outbound.claim(current.ticket).unwrap()[..], expected);
}

#[test]
fn rejection_before_the_first_control_pass_releases_pending_capacity() {
    let mut capture = GossipPublications::attach(GossipTopic::BeaconBlock);
    capture.controller.on_attach(&mut capture.adapter);
    let pending =
        capture.controller.gossip_writer_mut().stage_inbound(GOSSIP_CAPACITY, |_| {}).unwrap();
    pending.discard(&capture.observer.producers);
    capture.crank();

    let writer = capture.controller.gossip_writer_mut();
    assert!(writer.approve(pending.ticket).is_none());
    assert!(writer.stage_inbound(GOSSIP_CAPACITY, |_| {}).is_ok());
}

#[test]
fn retired_frames_stay_claimable_until_network_passes_the_whole_pass() {
    let mut capture = GossipPublications::attach(GossipTopic::BeaconBlock);
    let frame = capture.controller.gossip_writer_mut().write_with(1, |buf| buf[0] = 23).unwrap();
    let rpc = P2pSend::Rpc(RpcOutbound::Request(RpcRequestOutbound {
        peer: PEER_1,
        application_id: 17,
        request: RpcRequest::Ping([0; 8]),
    }));
    for peer in [PEER_1, PEER_2] {
        capture.observer.produce(frame.send(peer, GossipTraffic::CONTROL));
        capture.observer.produce(rpc);
    }
    capture.controller.loop_body(&mut capture.adapter);

    let end = capture.adapter.producers.p2p_send.queue.count();
    capture.outbound.complete_through(end - 1);
    capture.controller.gossip_writer_mut().reclaim();
    assert_eq!(capture.outbound.claim(frame.ticket).unwrap().as_ref(), &[23]);
    capture.outbound.complete_through(end);
    capture.controller.gossip_writer_mut().reclaim();
    assert!(capture.outbound.claim(frame.ticket).is_none());
}

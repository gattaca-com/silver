use std::{
    mem::discriminant,
    time::{Duration, Instant},
};

use flux::tile::Tile;
use silver_common::{
    CacheFrameRef, CacheSegment, GossipTraffic, P2pSend, P2pStreamId, PeerConnectionId, PeerEvent,
    RpcOutbound, RpcRequest, RpcRequestOutbound, RpcResponse, RpcResponseOutbound, StreamProtocol,
    test_util::ShmemDir,
};
use silver_e2e::{PublisherStack, keypair_from_seed};

#[test]
fn unknown_peer_reports_every_send_variant_as_dropped() {
    let dir = ShmemDir::new().expect("create test shared-memory directory");
    let addr = "127.0.0.1:0".parse().expect("test address is valid");
    let mut stack =
        PublisherStack::new(dir.path(), "send_failures", addr, addr, keypair_from_seed(1))
            .expect("create test publisher stack");
    stack.network.loop_body(&mut stack.network_adapter);
    stack.injector_adapter.consume(|_: PeerEvent, _| {});

    let writer = stack.controller.gossip_writer_mut();
    let deliveries = writer.deliveries();
    let payload = writer.write_with(1, |buf| buf[0] = 0).expect("write gossip payload");
    assert!(deliveries.claim_owner(payload.ticket).is_some());
    let frame = CacheFrameRef::write(
        writer,
        Instant::now() + Duration::from_secs(1),
        &[0],
        [CacheSegment::Framing { offset: 0, length: 1 }].into_iter(),
    )
    .expect("write segmented gossip frame");
    assert!(frame.seq() > payload.seq(), "outbound sequences must span frame types");
    let peer = PeerConnectionId::new(123, 1);
    for attempted in [
        payload.send(peer, GossipTraffic::CONTROL),
        P2pSend::SegmentedGossip {
            peer_id: peer,
            frame,
            traffic: GossipTraffic::CONTROL,
            partial_cells: Some(0),
        },
        P2pSend::Identify(peer),
        P2pSend::Rpc(RpcOutbound::Request(RpcRequestOutbound {
            peer,
            application_id: 7,
            request: RpcRequest::Ping([1; 8]),
        })),
        P2pSend::Rpc(RpcOutbound::Response(RpcResponseOutbound {
            stream_id: P2pStreamId::new(peer, 3, StreamProtocol::Ping, true),
            response: RpcResponse::Ping([2; 8]),
        })),
    ] {
        stack.injector_adapter.produce(attempted);
        let last_gossip = matches!(attempted, P2pSend::SegmentedGossip { .. });
        if last_gossip {
            writer.finish_pass(stack.injector_adapter.producers.p2p_send.queue.count());
        }
        stack.network.loop_body(&mut stack.network_adapter);
        if last_gossip {
            // A failed send must advance progress without a trailing publication.
            writer.reclaim();
            assert!(deliveries.claim_owner(payload.ticket).is_none());
        }
        let mut dropped = None;
        stack.injector_adapter.consume(|event: PeerEvent, _| {
            if let PeerEvent::P2pOutboundMessageDropped { p2p_peer, protocol, msg } = event {
                assert_eq!(p2p_peer, peer);
                assert_eq!(protocol, attempted.protocol());
                assert!(dropped.replace(msg).is_none(), "one event per failed send");
            }
        });
        let dropped = dropped.expect("every rejected send must be reported");
        assert_eq!(discriminant(&dropped), discriminant(&attempted));
        assert_eq!(dropped.peer_id(), peer);
        if let (P2pSend::Rpc(dropped), P2pSend::Rpc(attempted)) = (dropped, attempted) {
            assert_eq!(discriminant(&dropped), discriminant(&attempted));
        }
    }
}

#[test]
fn overwritten_final_send_releases_without_a_later_gossip_message() {
    use flux::spine::SpineAdapter;
    use silver_common::{SilverSpine, SilverSpineConfig};

    let dir = ShmemDir::new().unwrap();
    let addr = "127.0.0.1:0".parse().unwrap();
    let mut stack =
        PublisherStack::new(dir.path(), "lap", addr, addr, keypair_from_seed(2)).unwrap();
    // Attach the Network consumer to a fresh, deliberately small send queue
    // before any publication. Only unrelated traffic follows the lost send.
    let mut config = SilverSpineConfig::default();
    config.p2p_send.size = 4;
    let mut spine =
        Box::new(SilverSpine::new_with_base_dir_and_config(dir.path(), Some("tiny"), config));
    let mut network = SpineAdapter::connect_tile(&stack.network, &mut spine);
    stack.network.on_attach(&mut network);
    let mut sender = SpineAdapter::connect_tile(&stack.controller, &mut spine);
    let writer = stack.controller.gossip_writer_mut();
    let deliveries = writer.deliveries();
    let peer = PeerConnectionId::new(321, 1);
    let lost = writer.write_with(8, |buf| buf.fill(1)).unwrap();
    sender.produce(lost.send(peer, GossipTraffic::CONTROL));
    writer.finish_pass(sender.producers.p2p_send.queue.count());
    for _ in 0..4 {
        sender.produce(P2pSend::Identify(peer));
    }
    writer.reclaim();
    assert!(deliveries.claim(lost.ticket).is_some());
    stack.network.loop_body(&mut network);
    writer.reclaim();
    assert!(writer.take_gap());
    assert!(!writer.take_gap());
    assert!(deliveries.claim(lost.ticket).is_none());

    // The item at the resume position has not been processed yet.
    let next = writer.write_with(8, |buf| buf.fill(2)).unwrap();
    sender.produce(next.send(peer, GossipTraffic::CONTROL));
    writer.finish_pass(sender.producers.p2p_send.queue.count());
    let lease = deliveries.claim(next.ticket).unwrap();
    stack.network.loop_body(&mut network);
    writer.reclaim();
    assert!(!writer.take_gap());
    assert!(deliveries.claim(next.ticket).is_none());
    assert_eq!(lease.as_ref(), &[2; 8]);
    drop(lease);
    writer.reclaim();
    let dir = flux::utils::directories::shmem_dir_queues_with_base(dir.path(), "silver");
    for prefix in ["timing", "latency"] {
        assert!(dir.join(format!("{prefix}-NetworkTile-Controller-P2pSend")).exists());
    }
}

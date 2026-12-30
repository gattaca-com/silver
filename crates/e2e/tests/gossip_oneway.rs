//! First integration profile: publisher sends N synthetic gossip messages
//! on a single topic; echo side must receive all of them with zero invalid.

use std::time::{Duration, Instant};

use rand::RngCore;
use silver_common::{GossipTopic, IpBytes, P2pSend, PeerConnectionId, PeerEvent};
use silver_e2e::TwoStackHarness;
use silver_relay_pool::PENDING_TIMEOUT;
use tracing_subscriber::filter::LevelFilter;

const FORK_DIGEST_HEX: &str = "abcd1234";

#[test]
fn publisher_echo_one_way() {
    tracing_subscriber::fmt().with_max_level(LevelFilter::DEBUG).try_init().ok();

    let mut harness = TwoStackHarness::new(FORK_DIGEST_HEX).expect("harness");
    harness.connect();

    assert!(
        harness.spin_until(|h| h.is_connected(), Duration::from_secs(5)),
        "publisher never saw PeerConnected for echo within 5s"
    );

    const N: usize = 100;
    let mut rng = rand::thread_rng();
    let mut payload = vec![0u8; 512];
    for i in 0..N {
        // Pace the synthetic publisher so the echo tile keeps up with its block queue.
        assert!(
            harness.spin_until(
                |h| i < h.echo.stats.gossip_received as usize + 3,
                Duration::from_secs(5),
            )
        );
        rng.fill_bytes(&mut payload);
        harness
            .publish_synthetic(GossipTopic::BeaconBlock, &payload)
            .unwrap_or_else(|e| panic!("publish_synthetic #{i}: {e}"));
        silver_log::debug!("published: {i}");
        harness.spin_once();
    }

    let got_all =
        harness.spin_until(|h| h.echo.stats.gossip_received as usize >= N, Duration::from_secs(5));

    // Control consumes the stats sink's final rejections on the next pass.
    harness.spin_once();
    assert_eq!(
        harness
            .echo
            .controller
            .gossip_writer_mut()
            .expire_pending(Instant::now() + PENDING_TIMEOUT),
        0,
        "completed echo frames must not wait for deadline reclamation"
    );
    let stats = harness.echo.stats;
    assert!(
        got_all,
        "echo received {}/{N} within 5s; invalid={}",
        stats.gossip_received, stats.invalid_msgs
    );
    assert_eq!(stats.invalid_msgs, 0, "unexpected invalid msgs on echo side");
    assert_eq!(stats.relay_misses, 0, "unexpected relay refusal during paced delivery");
}

#[test]
fn republish_after_slot_reuse_targets_the_current_connection() {
    let mut harness = TwoStackHarness::new(FORK_DIGEST_HEX).expect("harness");
    harness.spin_once();
    let peer_id = harness.echo.peer_id;
    let first = PeerConnectionId::new(1, 1);
    let next = PeerConnectionId::new(1, 2);
    let port = harness.echo.addr.port();
    let connected = |conn| PeerEvent::P2pNewConnection {
        p2p_peer_id: conn,
        peer_id_full: peer_id,
        ip: IpBytes::V4([127, 0, 0, 1]),
        port,
        local_dial: true,
    };
    let closed = PeerEvent::P2pDisconnect { p2p_peer: first, peer_id };
    harness.publisher.injector_adapter.produce(connected(first));
    harness.spin_once();
    harness.publisher.injector_adapter.consume(|_: P2pSend, _| {});
    harness.publish_synthetic(GossipTopic::BeaconBlock, &[1; 512]).unwrap();
    let mut original = None;
    harness.publisher.injector_adapter.consume(|send: P2pSend, _| {
        if let P2pSend::Gossip(msg) = send {
            assert!(original.replace(msg.frame).is_none());
        }
    });
    let original = original.expect("synthetic publication");
    harness.publisher.injector_adapter.produce(closed);
    harness.spin_once();
    assert!(!harness.republish_last());

    harness.publisher.injector_adapter.produce(connected(next));
    harness.publisher.injector_adapter.produce(closed);
    harness.spin_once();
    harness.publisher.injector_adapter.consume(|_: P2pSend, _| {});
    assert!(harness.republish_last());
    let mut recipients = Vec::new();
    harness.publisher.injector_adapter.consume(|send: P2pSend, _| {
        if let P2pSend::Gossip(msg) = send {
            assert_eq!(msg.frame, original, "replay must reuse the retained publication");
            recipients.push(msg.peer_id);
        }
    });
    assert_eq!(recipients, [next]);

    // Replace the replayed publication before Network gets a turn. The
    // queued replay can still claim it, and that claim outlives retirement.
    harness.publish_synthetic(GossipTopic::BeaconBlock, &[2; 512]).unwrap();
    let deliveries = harness.publisher.controller.gossip_writer_mut().deliveries();
    let held = deliveries.claim_owner(original.ticket).expect("queued replay is still live");
    let bytes = held.as_ref().to_vec();
    harness.spin_once();
    harness.publisher.controller.gossip_writer_mut().reclaim();
    assert!(deliveries.claim_owner(original.ticket).is_none());
    assert_eq!(held.as_ref(), bytes.as_slice());
}

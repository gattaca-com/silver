use super::*;
use crate::tile::pending_aggregates::{MAX_BLOCKS, MAX_PER_BLOCK};

const TOPIC: GossipTopic = GossipTopic::BeaconAggregateAndProof;

fn from_peer(mut msg: NewGossipMsg, peer: usize, stream: u64) -> NewGossipMsg {
    msg.gossip_peer = PeerConnectionId::new(peer, 0);
    msg.stream_id =
        P2pStreamId::new(PeerConnectionId::new(peer, 0), stream, StreamProtocol::GossipSub, true);
    msg
}

fn parked(message: NewGossipMsg) -> ParkedGossip {
    ParkedGossip { message, relay: None }
}

#[test]
fn request_only_on_third_distinct_sender() {
    let (mut tile, mut gossip, _, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let root = [0xaa; 32];
    let aggregate = build_agg_for_vi0_voting(&tile, root);
    let slot = SignedAggregateAndProofView::agg_slot(&aggregate);
    missing_blocks(&mut adapter);
    let local = NewGossipMsg {
        stream_id: LOCAL_GOSSIP_STREAM_ID,
        ..gossip_msg(&mut gossip, &aggregate, TOPIC)
    };
    tile.on_gossip(local, &mut adapter.producers);
    tile.flush_aggregates(&mut adapter.producers);
    assert!(tile.pending_aggregates.take(&root).is_none());
    for (i, peer) in [0, 0, 1, 1, 0, 2, 3, 2].into_iter().enumerate() {
        let msg = from_peer(gossip_msg(&mut gossip, &aggregate, TOPIC), peer, i as u64);
        tile.on_gossip(msg, &mut adapter.producers);
        tile.flush_aggregates(&mut adapter.producers);
        let requests = missing_blocks(&mut adapter);
        if i == 5 {
            assert_eq!(requests, [(root, slot)]);
        } else {
            assert!(requests.is_empty(), "unexpected request at {i}");
        }
    }
    assert!(!tile.seen_aggregators.contains(slot / SLOTS_PER_EPOCH, 0));
    assert_eq!(tile.unknown_root_votes.next_with_known_block(0, |_| true), None);
}

#[test]
fn defer_before_signatures_then_revalidate_each_on_import() {
    let (mut tile, mut gossip, _, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let root = [0x42; 32];
    let valid = build_agg_for_vi0_voting(&tile, root);
    let slot = SignedAggregateAndProofView::agg_slot(&valid);
    let mut forged = valid.clone();
    forged[4..100].fill(0);
    let bad = from_peer(gossip_msg(&mut gossip, &forged, TOPIC), 1, 0);
    let good = from_peer(gossip_msg(&mut gossip, &valid, TOPIC), 2, 0);
    adapter.consume(|_: PeerEvent, _| {});
    adapter.consume(|_: RelayRejected, _| {});
    tile.on_gossip(bad, &mut adapter.producers);
    tile.on_gossip(good, &mut adapter.producers);
    tile.flush_aggregates(&mut adapter.producers);
    assert!(tile.sig_batch.is_empty(), "unknown roots must contribute no BLS work");
    assert!(!tile.seen_aggregators.contains(slot / SLOTS_PER_EPOCH, 0));
    adapter.consume(|_: PeerEvent, _| panic!("premature gossip verdict"));
    adapter.consume(|_: RelayRejected, _| panic!("parked ticket rejected"));

    tile.fork_choice.on_block(BlockImport { slot, ..anchor_child(root, tile.last_applied) });
    tile.retry_pending_aggregates(&root, &mut adapter.producers);
    let mut rejected = vec![];
    let mut relayed = vec![];
    adapter.consume(|event: PeerEvent, _| match event {
        PeerEvent::P2pGossipInvalidMsg { p2p_peer, .. } => rejected.push(p2p_peer),
        PeerEvent::SendGossip { ssz, protobuf, .. } => relayed.push((ssz, protobuf.ticket)),
        _ => {}
    });
    assert_eq!(rejected, [bad.stream_id.peer()]);
    assert_eq!(relayed, [(good.ssz, good.protobuf.unwrap().ticket)]);
    assert_eq!(returned_tickets(&mut adapter), [bad.protobuf.unwrap().ticket]);
    assert!(tile.seen_aggregators.contains(slot / SLOTS_PER_EPOCH, 0));
    assert!(tile.pending_aggregates.take(&root).is_none());
    assert_eq!(voted_weight(&mut tile, root), MAX_EFFECTIVE_BALANCE);
}

#[test]
fn missing_relay_ticket_does_not_prevent_validation_on_import() {
    let (mut tile, mut gossip, _, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let root = [0x42; 32];
    let valid = build_agg_for_vi0_voting(&tile, root);
    let slot = SignedAggregateAndProofView::agg_slot(&valid);
    let msg = NewGossipMsg { protobuf: None, ..gossip_msg(&mut gossip, &valid, TOPIC) };
    adapter.consume(|_: PeerEvent, _| {});
    tile.on_gossip(msg, &mut adapter.producers);
    tile.flush_aggregates(&mut adapter.producers);
    tile.fork_choice.on_block(BlockImport { slot, ..anchor_child(root, tile.last_applied) });
    tile.retry_pending_aggregates(&root, &mut adapter.producers);
    adapter.consume(|_: PeerEvent, _| panic!("missing relay ticket produced a verdict"));
    assert!(tile.seen_aggregators.contains(slot / SLOTS_PER_EPOCH, 0));
    assert_eq!(voted_weight(&mut tile, root), MAX_EFFECTIVE_BALANCE);
}

#[test]
fn time_spent_waiting_for_the_block_does_not_penalise_the_sender() {
    let (mut tile, mut gossip, _, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let root = [0x42; 32];
    let valid = build_agg_for_vi0_voting(&tile, root);
    let slot = SignedAggregateAndProofView::agg_slot(&valid);
    tile.ticker.set_current_slot(2 * SLOTS_PER_EPOCH - 1);
    let msg = gossip_msg(&mut gossip, &valid, TOPIC);
    adapter.consume(|_: PeerEvent, _| {});
    tile.on_gossip(msg, &mut adapter.producers);
    tile.flush_aggregates(&mut adapter.producers);

    tile.ticker.set_since_genesis_ms(2 * SLOTS_PER_EPOCH * 12_000 + 1_000);
    tile.fork_choice.on_block(BlockImport { slot, ..anchor_child(root, tile.last_applied) });
    tile.retry_pending_aggregates(&root, &mut adapter.producers);
    adapter.consume(|_: PeerEvent, _| panic!("penalty or relay for a locally expired aggregate"));
    assert!(!tile.seen_aggregators.contains(0, 0));
}

#[test]
fn queued_reads_do_not_pin_the_cache_and_expired_reads_are_skipped() {
    let (mut tile, mut gossip, _, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let root = [0x42; 32];
    let valid = build_agg_for_vi0_voting(&tile, root);
    let slot = SignedAggregateAndProofView::agg_slot(&valid);
    let old = gossip_msg(&mut gossip, &valid, TOPIC);
    adapter.consume(|_: RelayRejected, _| {});
    tile.on_gossip(old, &mut adapter.producers);
    tile.flush_aggregates(&mut adapter.producers);
    let filler = vec![0; TEST_RING_BYTES / 16];
    for _ in 0..20 {
        let read = tcache_write(&mut gossip, &filler);
        drop(tile.reader.acquire_in::<routes::PersistCaches>(read));
        tile.reader.free();
    }
    tile.fork_choice.on_block(BlockImport { slot, ..anchor_child(root, tile.last_applied) });
    adapter.consume(|_: PeerEvent, _| {});
    tile.retry_pending_aggregates(&root, &mut adapter.producers);
    adapter.consume(|_: PeerEvent, _| panic!("stale read produced a verdict"));
    assert_eq!(returned_tickets(&mut adapter), [old.protobuf.unwrap().ticket]);
    assert!(tile.pending_aggregates.take(&root).is_none());
    assert!(!tile.seen_aggregators.contains(slot / SLOTS_PER_EPOCH, 0));
}

#[test]
fn use_vacancies_then_evict_the_oldest_uncorroborated_root() {
    let mut gossip = GossipProducer::new();
    let mut pending = PendingAggregates::new();
    let msg = gossip_msg(&mut gossip, b"aggregate", TOPIC);
    let root = |i| root_with(i as u64, 0xaa);
    for i in 0..MAX_BLOCKS {
        assert!(!pending.insert(root(i), 10, parked(msg)));
    }
    assert!(!pending.insert(root(0), 10, parked(from_peer(msg, 1, 0))));
    assert!(!pending.insert(root(1), 10, parked(from_peer(msg, 1, 0))));
    pending.take(&root(2)).unwrap();
    pending.insert(root(MAX_BLOCKS), 10, parked(msg));
    assert!(pending.insert(root(0), 10, parked(from_peer(msg, 2, 0))), "reused the vacancy");
    pending.insert(root(MAX_BLOCKS + 1), 10, parked(msg));
    assert!(pending.take(&root(1)).is_none());
    assert!(!pending.insert(root(1), 10, parked(from_peer(msg, 2, 0))), "old reports were evicted");
    assert!(pending.take(&root(3)).is_none(), "age follows arrival order, not array index");
    assert_eq!(pending.take(&root(0)).unwrap().len(), 3);
    assert_eq!(pending.take(&root(1)).unwrap().len(), 1);
    assert!(pending.take(&root(MAX_BLOCKS)).is_some());
}

#[test]
fn when_every_root_is_corroborated_evict_the_first_to_arrive() {
    let mut gossip = GossipProducer::new();
    let mut pending = PendingAggregates::new();
    let msg = gossip_msg(&mut gossip, b"aggregate", TOPIC);
    let root = |i| root_with(i as u64, 0xaa);
    for i in 0..MAX_BLOCKS {
        pending.insert(root(i), 10, parked(msg));
    }
    for i in (0..MAX_BLOCKS).rev() {
        assert!(!pending.insert(root(i), 10, parked(from_peer(msg, 1, 0))));
        assert!(pending.insert(root(i), 10, parked(from_peer(msg, 2, 0))));
    }
    pending.insert(root(MAX_BLOCKS), 11, parked(msg));
    assert!(pending.take(&root(0)).is_none());
    assert_eq!(pending.take(&root(MAX_BLOCKS)).unwrap().len(), 1);
    for i in 1..MAX_BLOCKS {
        assert_eq!(pending.take(&root(i)).unwrap().len(), 3);
    }
}

#[test]
fn per_block_bound_and_slot_expiry_are_independent_of_later_reports() {
    let mut gossip = GossipProducer::new();
    let mut pending = PendingAggregates::new();
    let msg = gossip_msg(&mut gossip, b"aggregate", TOPIC);
    let old = [0xaa; 32];
    let new = [0xbb; 32];
    pending.insert(old, 10, parked(msg));
    pending.on_slot(11);
    pending.insert(old, 11, parked(from_peer(msg, 1, 0)));
    assert!(pending.insert(old, 11, parked(from_peer(msg, 2, 0))));
    for i in 0..=MAX_PER_BLOCK {
        pending.insert(new, 11, parked(from_peer(msg, i, 0)));
    }
    pending.on_slot(12);
    assert!(pending.take(&old).is_none());
    let remaining = pending.take(&new).unwrap();
    assert_eq!(remaining.len(), MAX_PER_BLOCK);
    assert_eq!(remaining.front().unwrap().message.stream_id.peer().index(), 1);
}

#[test]
fn eviction_and_expiry_return_the_relay_tickets_of_parked_aggregates() {
    let (mut tile, mut gossip, _, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let mut park = |tile: &mut BeaconStateTile, adapter: &mut SpineAdapter<SilverSpine>, root| {
        let aggregate = build_agg_for_vi0_voting(tile, root);
        let msg = gossip_msg(&mut gossip, &aggregate, TOPIC);
        tile.on_gossip(msg, &mut adapter.producers);
        tile.flush_aggregates(&mut adapter.producers);
        msg.protobuf.unwrap().ticket
    };
    returned_tickets(&mut adapter);

    let root = |i| root_with(i as u64, 0xaa);
    let evicted = park(&mut tile, &mut adapter, root(0));
    let kept: Vec<_> = (1..MAX_BLOCKS).map(|i| park(&mut tile, &mut adapter, root(i))).collect();
    assert!(returned_tickets(&mut adapter).is_empty());
    let newest = park(&mut tile, &mut adapter, root(MAX_BLOCKS));
    assert_eq!(returned_tickets(&mut adapter), [evicted]);

    tile.pending_aggregates.on_slot(tile.ticker.current_slot() + 2);
    let mut expired = returned_tickets(&mut adapter);
    expired.sort_unstable_by_key(|ticket| ticket.serial);
    assert_eq!(expired, [&kept[..], &[newest]].concat());
}

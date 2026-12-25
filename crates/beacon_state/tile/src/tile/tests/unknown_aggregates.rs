use super::*;
use crate::components::vote_pools::pending_aggregates::{
    MAX_BLOCKS, MAX_PER_BLOCK, PendingAggregates,
};

const TOPIC: GossipTopic = GossipTopic::BeaconAggregateAndProof;

fn from_peer(mut msg: NewGossipMsg, peer: usize, stream: u64) -> NewGossipMsg {
    msg.gossip_peer = PeerConnectionId::new(peer, 0);
    msg.stream_id =
        P2pStreamId::new(PeerConnectionId::new(peer, 0), stream, StreamProtocol::GossipSub, true);
    msg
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
    assert!(tile.vote_pools.pending_aggregates.take(&root).is_none());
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
    assert!(!tile.vote_pools.attestations.has_seen_aggregator(slot / SLOTS_PER_EPOCH, 0));
    assert!(tile.vote_pools.attestations.next_buffered(0, |_| true).is_none());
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
    tile.on_gossip(bad, &mut adapter.producers);
    tile.on_gossip(good, &mut adapter.producers);
    tile.flush_aggregates(&mut adapter.producers);
    assert!(tile.sig_batch.is_empty(), "unknown roots must contribute no BLS work");
    assert!(!tile.vote_pools.attestations.has_seen_aggregator(slot / SLOTS_PER_EPOCH, 0));
    adapter.consume(|_: PeerEvent, _| panic!("premature gossip verdict"));

    tile.fork_choice
        .on_block(BlockImport { slot, ..anchor_child(root, tile.states.last_applied()) });
    tile.retry_pending_aggregates(&root, &mut adapter.producers);
    let mut rejected = vec![];
    let mut relayed = vec![];
    adapter.consume(|event: PeerEvent, _| match event {
        PeerEvent::P2pGossipInvalidMsg { p2p_peer, .. } => rejected.push(p2p_peer),
        PeerEvent::SendGossip { ssz, .. } => relayed.push(ssz),
        _ => {}
    });
    assert_eq!(rejected, [bad.stream_id.peer()]);
    assert_eq!(relayed, [good.ssz]);
    assert!(tile.vote_pools.attestations.has_seen_aggregator(slot / SLOTS_PER_EPOCH, 0));
    assert!(tile.vote_pools.pending_aggregates.take(&root).is_none());
    assert_eq!(voted_weight(&mut tile, root), MAX_EFFECTIVE_BALANCE);
}

#[test]
fn expired_relay_copy_does_not_prevent_validation_on_import() {
    let (mut tile, mut gossip, _, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let root = [0x42; 32];
    let valid = build_agg_for_vi0_voting(&tile, root);
    let slot = SignedAggregateAndProofView::agg_slot(&valid);
    let msg = gossip_msg(&mut gossip, &valid, TOPIC);
    adapter.consume(|_: PeerEvent, _| {});
    tile.on_gossip(msg, &mut adapter.producers);
    tile.flush_aggregates(&mut adapter.producers);
    for _ in 0..20 {
        let next = tcache_write(&mut gossip.frames, &[0; 1 << 16]);
        drop(tile.reader.acquire_in::<routes::ControlGossip>(next));
        tile.reader.free();
    }
    tile.fork_choice
        .on_block(BlockImport { slot, ..anchor_child(root, tile.states.last_applied()) });
    tile.retry_pending_aggregates(&root, &mut adapter.producers);
    adapter.consume(|_: PeerEvent, _| panic!("expired relay copy produced a verdict"));
    assert!(tile.vote_pools.attestations.has_seen_aggregator(slot / SLOTS_PER_EPOCH, 0));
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
    tile.fork_choice
        .on_block(BlockImport { slot, ..anchor_child(root, tile.states.last_applied()) });
    tile.retry_pending_aggregates(&root, &mut adapter.producers);
    adapter.consume(|_: PeerEvent, _| panic!("penalty or relay for a locally expired aggregate"));
    assert!(!tile.vote_pools.attestations.has_seen_aggregator(0, 0));
}

#[test]
fn queued_reads_do_not_pin_the_cache_and_expired_reads_are_skipped() {
    let (mut tile, mut gossip, _, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let root = [0x42; 32];
    let valid = build_agg_for_vi0_voting(&tile, root);
    let slot = SignedAggregateAndProofView::agg_slot(&valid);
    let old = gossip_msg(&mut gossip, &valid, TOPIC);
    tile.on_gossip(old, &mut adapter.producers);
    tile.flush_aggregates(&mut adapter.producers);
    let filler = vec![0; TEST_RING_BYTES / 16];
    for _ in 0..20 {
        let read = tcache_write(&mut gossip, &filler);
        drop(tile.reader.acquire_in::<routes::PersistCaches>(read));
        tile.reader.free();
    }
    tile.fork_choice
        .on_block(BlockImport { slot, ..anchor_child(root, tile.states.last_applied()) });
    adapter.consume(|_: PeerEvent, _| {});
    tile.retry_pending_aggregates(&root, &mut adapter.producers);
    adapter.consume(|_: PeerEvent, _| panic!("stale read produced a verdict"));
    assert!(tile.vote_pools.pending_aggregates.take(&root).is_none());
    assert!(!tile.vote_pools.attestations.has_seen_aggregator(slot / SLOTS_PER_EPOCH, 0));
}

#[test]
fn use_vacancies_then_evict_the_oldest_uncorroborated_root() {
    let mut gossip = GossipProducer::new();
    let mut pending = PendingAggregates::new();
    let msg = gossip_msg(&mut gossip, b"aggregate", TOPIC);
    let root = |i| root_with(i as u64, 0xaa);
    for i in 0..MAX_BLOCKS {
        assert!(!pending.insert(root(i), 10, msg));
    }
    assert!(!pending.insert(root(0), 10, from_peer(msg, 1, 0)));
    assert!(!pending.insert(root(1), 10, from_peer(msg, 1, 0)));
    pending.take(&root(2)).unwrap();
    pending.insert(root(MAX_BLOCKS), 10, msg);
    assert!(pending.insert(root(0), 10, from_peer(msg, 2, 0)), "reused the vacancy");
    pending.insert(root(MAX_BLOCKS + 1), 10, msg);
    assert!(pending.take(&root(1)).is_none());
    assert!(!pending.insert(root(1), 10, from_peer(msg, 2, 0)), "old reports were evicted");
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
        pending.insert(root(i), 10, msg);
    }
    for i in (0..MAX_BLOCKS).rev() {
        assert!(!pending.insert(root(i), 10, from_peer(msg, 1, 0)));
        assert!(pending.insert(root(i), 10, from_peer(msg, 2, 0)));
    }
    pending.insert(root(MAX_BLOCKS), 11, msg);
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
    pending.insert(old, 10, msg);
    pending.on_slot(11);
    pending.insert(old, 11, from_peer(msg, 1, 0));
    assert!(pending.insert(old, 11, from_peer(msg, 2, 0)));
    for i in 0..=MAX_PER_BLOCK {
        pending.insert(new, 11, from_peer(msg, i, 0));
    }
    pending.on_slot(12);
    assert!(pending.take(&old).is_none());
    let remaining = pending.take(&new).unwrap();
    assert_eq!(remaining.len(), MAX_PER_BLOCK);
    assert_eq!(remaining.front().unwrap().stream_id.peer().index(), 1);
}

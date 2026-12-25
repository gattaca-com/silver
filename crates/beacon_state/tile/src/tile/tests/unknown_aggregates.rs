use super::*;

const TOPIC: GossipTopic = GossipTopic::BeaconAggregateAndProof;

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

use super::*;
use crate::tile::votes::VOTE_BATCH_CAP;

/// Stalled nodes keep publishing slot updates for Control's clock and the API's
/// distance. A selected sync target suppresses these updates.
#[test]
fn stalled_target_keeps_the_slot_ticker() {
    let mut stalled = HeadRig::new();
    stalled.tile.on_sync_update(SyncUpdate::Stalled, &mut stalled.adapter.producers);
    stalled.advance_to_slot(71);
    assert_eq!(stalled.crank().wall_slots(), [71]);

    let mut chasing = HeadRig::new();
    let target = SyncUpdate::SyncingHead { head_root: [9; 32], head_slot: 400 };
    chasing.tile.on_sync_update(target, &mut chasing.adapter.producers);
    chasing.advance_to_slot(71);
    assert!(chasing.crank().wall_slots().is_empty());

    chasing.tile.on_sync_update(SyncUpdate::Stalled, &mut chasing.adapter.producers);
    assert_eq!(chasing.crank().wall_slots(), [71]);
}

#[test]
fn following_services_ticks_and_duties_between_full_gossip_passes() {
    let (mut tile, mut gp, _rp, mut spine, mut adapter) = tile_with_producers(10);
    seed_tile(&mut tile, 4, 10);
    tile.on_attach(&mut adapter);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.subscribe_broadcast::<BeaconApiResponse>();
    sink.subscribe_broadcast::<BeaconStateEvent>();

    let count = 2 * VOTE_BATCH_CAP + 1;
    for _ in 0..count {
        let mut msg = gossip_msg(&mut gp, &[0; 32], GossipTopic::BeaconAttestation(0));
        msg.stream_id = LOCAL_GOSSIP_STREAM_ID;
        sink.producers.produce_gossip(msg);
    }

    let mut completed = 0;
    for (slot, expected) in [(10, VOTE_BATCH_CAP), (11, count - 1), (12, count)] {
        tile.ticker.set_current_slot(slot);
        sink.produce(BeaconApiRequest::AggregateAttestation {
            request_id: slot,
            slot,
            committee_index: 0,
            data_root: [0; 32],
        });
        tile.loop_body(&mut adapter);
        assert_eq!(tile.head_state_slot(), slot);
        assert!(sink.consume_one(|r: BeaconApiResponse, _| assert_eq!(r.request_id(), slot)));
        assert!(tile.vote_batch.deferred.is_empty());

        sink.consume(|event: BeaconStateEvent, _| {
            if matches!(event, BeaconStateEvent::LocalGossipVerdict { .. }) {
                completed += 1;
            }
        });
        assert_eq!(completed, expected);
    }
}

#[test]
fn syncing_preserves_unread_gossip_until_following() {
    let (mut tile, mut gp, _rp, mut spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    tile.sync_target = SyncUpdate::default();
    tile.on_attach(&mut adapter);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.subscribe_broadcast::<PeerEvent>();
    for _ in 0..2 * VOTE_BATCH_CAP {
        sink.producers.produce_gossip(gossip_msg(
            &mut gp,
            &[0; 32],
            GossipTopic::BeaconAttestation(0),
        ));
    }
    let (attestation, subnet) = batched_att(&tile, 1, 1);
    sink.producers.produce_gossip(gossip_att_msg(&mut gp, &attestation, subnet));
    // Advance the published floor beyond the unread vote. The syncing passes
    // skip SSZ reads, so only the undrained queue keeps this vote live.
    gp.write_with(TEST_RING_BYTES / 8, |bytes| bytes.fill(0)).unwrap();
    gp.loop_start();

    tile.loop_body(&mut adapter);
    sink.produce(SyncUpdate::Following);
    tile.loop_body(&mut adapter);
    assert!(non_block_relays(&mut sink).is_empty());
    tile.loop_body(&mut adapter);
    assert_eq!(non_block_relays(&mut sink), [GossipTopic::BeaconAttestation(subnet)]);
}

#[test]
fn following_flushes_both_signature_batches_in_one_pass() {
    let (mut tile, mut gp, _rp, mut spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    tile.on_attach(&mut adapter);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.subscribe_broadcast::<PeerEvent>();
    let (attestation, subnet) = batched_att(&tile, 1, 1);
    let vote = GossipTopic::BeaconAttestation(subnet);
    let aggregate = GossipTopic::BeaconAggregateAndProof;
    sink.producers.produce_gossip(gossip_msg(&mut gp, &attestation, vote));
    sink.producers.produce_gossip(gossip_msg(&mut gp, &build_agg_for_vi0(&tile), aggregate));
    tile.loop_body(&mut adapter);

    let mut api =
        TestReader::single(gp.cache_ref(), "relay_ssz_observer", silver_common::TReadMode::Sliding)
            .unwrap();
    api.declare(TCacheId::ControlProcessing, &[silver_common::TileId::BeaconState]);
    let mut relayed = Vec::new();
    sink.consume(|event: PeerEvent, _| {
        if let PeerEvent::SendGossip { topic, ssz, .. } = event {
            // The unsplit API consumer can only accept a new Beacon State stamp.
            let bytes = api.acquire(ssz);
            assert!(bytes.buffer().is_ok());
            relayed.push(topic);
        }
    });
    assert_eq!(relayed.len(), 2);
    assert!(relayed.contains(&vote) && relayed.contains(&aggregate));
}

#[test]
fn early_gossip_runs_one_round_per_pass_across_queues() {
    let (mut tile, mut gp, _rp, mut spine, mut adapter) = tile_with_producers(10);
    let sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    tile.on_attach(&mut adapter);
    for topic in [
        GossipTopic::BeaconBlock,
        GossipTopic::BeaconBlock,
        GossipTopic::BeaconAttestation(4),
        GossipTopic::BeaconAttestation(5),
        GossipTopic::ExecutionPayload,
    ] {
        sink.producers.produce_gossip(gossip_msg(&mut gp, &[0; 32], topic));
    }
    let mut seen = Vec::new();
    for _ in 0..2 {
        let mut pass = Vec::new();
        tile.consume_gossip(&mut adapter, |tile, m, _| {
            tile.discard_gossip(&m);
            pass.push(m.topic);
        });
        seen.push(pass);
    }
    assert_eq!(seen[0], [
        GossipTopic::BeaconBlock,
        GossipTopic::ExecutionPayload,
        GossipTopic::BeaconAttestation(4),
        GossipTopic::BeaconAttestation(5)
    ]);
    assert_eq!(seen[1], [GossipTopic::BeaconBlock]);
}

#[test]
fn api_request_sent_during_the_first_sync_is_handled_once_following() {
    let (mut tile, _gp, _rp, mut spine, mut adapter) = tile_with_producers(10);
    seed_tile(&mut tile, 4, 10);
    tile.sync_target = SyncUpdate::default();
    tile.on_attach(&mut adapter);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    tile.loop_body(&mut adapter);

    sink.produce(BeaconApiRequest::PayloadAttributesWanted(true));
    tile.loop_body(&mut adapter);
    assert!(!tile.payload_attributes.wanted(), "the syncing loop leaves requests queued");

    sink.produce(SyncUpdate::Following);
    tile.loop_body(&mut adapter);
    tile.loop_body(&mut adapter);
    assert!(tile.payload_attributes.wanted());
}

use silver_common::{RpcOffence, SlotRange};

use super::*;

fn rpc_block(producer: &mut TProducer, slot: u64, parent_root: B256) -> TCacheRead {
    publish_block_bytes(producer, &empty_block_at(slot, 0, parent_root)).1
}

/// Storage's backfill blocks ride the same response queue, and they are not
/// ours: storage persists history. Importing one here spends a tcache
/// acquire and a size check to reach a below-finality guard that discards
/// it, once per historical block in the chain.
#[test]
fn backfill_block_response_is_not_parked() {
    let (mut tile, _gp, mut rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile_with_keys(&mut tile, 4, 10);

    let unknown_parent = [0xB5u8; 32];
    let response = |kind, origin, ssz| {
        RpcInbound::Response(RpcResponseInbound {
            application_id: RequestId { kind, origin, seq: 0 }.into(),
            stream_id: TEST_STREAM_ID,
            requested_range: None,
            response: RpcResponse::BeaconBlock {
                fork_digest: [0u8; 4],
                ssz: typed::Read::produced(ssz),
            },
        })
    };

    for kind in [DataKind::Block, DataKind::Envelope] {
        let ssz = rpc_block(&mut rp, 11, unknown_parent);
        tile.on_rpc_inbound(response(kind, Origin::Backfill, ssz), &mut adapter.producers);
        assert!(tile.pending_blocks.orphan_parents() == 0, "backfill {kind:?} response not parked");
    }

    // Control: the live origin on the same bytes *does* park, so the
    // assertions above are about the guard and not about malformed input.
    let ssz = rpc_block(&mut rp, 11, unknown_parent);
    tile.on_rpc_inbound(response(DataKind::Block, Origin::Live, ssz), &mut adapter.producers);
    assert_eq!(tile.pending_blocks.orphan_parents(), 1, "live block parks on its missing parent");
}

#[test]
fn block_outside_the_requested_range_is_dropped_and_charged() {
    let (mut tile, _gp, mut rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile_with_keys(&mut tile, 4, 10);

    adapter.consume(|_: PeerEvent, _| {});

    let mut deliver = |tile: &mut BeaconStateTile, start| {
        let mut response = live_block_response(rpc_block(&mut rp, 11, [0xB5u8; 32]));
        if let RpcInbound::Response(inbound) = &mut response {
            inbound.requested_range = Some(SlotRange { start, count: 8 });
        }
        tile.on_rpc_inbound(response, &mut adapter.producers);

        let mut charged = 0;
        adapter.consume(|event: PeerEvent, _| {
            if let PeerEvent::RpcMisbehaviour { offence: RpcOffence::OutsideRange { .. }, .. } =
                event
            {
                charged += 1;
            }
        });
        charged
    };

    assert_eq!(deliver(&mut tile, 12), 1, "slot 11 was not asked for");
    assert_eq!(tile.pending_blocks.orphan_parents(), 0, "the block is dropped");

    assert_eq!(deliver(&mut tile, 11), 0);
    assert_eq!(tile.pending_blocks.orphan_parents(), 1, "a block in the range parks");
}

#[test]
fn envelope_outside_the_requested_range_is_dropped_before_parking() {
    let (mut tile, _gp, mut rpc, _spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);
    adapter.consume(|_: PeerEvent, _| {});
    let root = [0xE5; 32];
    let ssz = write_ssz(&mut rpc, &empty_signed_envelope(12, root));
    let application_id =
        RequestId { kind: DataKind::Envelope, origin: Origin::Live, seq: 23 }.into();
    let inbound = RpcResponseInbound {
        application_id,
        stream_id: TEST_STREAM_ID,
        requested_range: Some(SlotRange { start: 10, count: 2 }),
        response: RpcResponse::ExecutionPayloadEnvelope {
            fork_digest: [0; 4],
            ssz: typed::Read::produced(ssz),
        },
    };
    tile.on_rpc_inbound(RpcInbound::Response(inbound), &mut adapter.producers);
    let mut charges = Vec::new();
    adapter.consume(|event: PeerEvent, _| {
        if let PeerEvent::RpcMisbehaviour {
            offence: RpcOffence::OutsideRange { request_id }, ..
        } = event
        {
            charges.push(request_id);
        }
    });
    assert_eq!(charges, [application_id]);
    assert!(!tile.pending_envelopes.holds(&root));
}

/// Storage's historical envelopes ride the same response queue. Their block
/// is long gone from fork choice, so handling one spends a signature check on
/// traffic that is not ours.
#[test]
fn backfill_envelope_response_is_not_parked() {
    let (mut tile, _gp, mut rp, _spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);

    let unknown_root = [0xE5u8; 32];
    let envelope = |ssz| RpcResponse::ExecutionPayloadEnvelope {
        fork_digest: [0u8; 4],
        ssz: typed::Read::produced(ssz),
    };
    let response = |kind, origin, ssz| {
        RpcInbound::Response(RpcResponseInbound {
            application_id: RequestId { kind, origin, seq: 0 }.into(),
            stream_id: TEST_STREAM_ID,
            requested_range: None,
            response: envelope(ssz),
        })
    };

    for kind in [DataKind::Envelope, DataKind::Block] {
        let ssz = rpc_envelope(&mut rp, unknown_root);
        tile.on_rpc_inbound(response(kind, Origin::Backfill, ssz), &mut adapter.producers);
        assert!(
            !tile.pending_envelopes.holds(&unknown_root),
            "backfill {kind:?} response not parked"
        );
    }
}

#[cfg(feature = "ef_tests")]
use silver_common::SidecarBidRequest;
#[cfg(feature = "ef_tests")]
use silver_ssz::ssz_view::bitvector_word;

use super::*;
#[cfg(feature = "ef_tests")]
use crate::components::block_production::{BodyOperations, PayloadSource};

/// Seeded states name validator 0 in every lookahead seat.
#[test]
fn registered_proposer_gets_a_payload_prepared_on_the_head() {
    let (mut tile, _gp, _rp, mut spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    engine_requests(&mut sink);
    sink.consume(|_: BeaconStateEvent, _| {});
    register_proposer(&mut tile, 0, [7; 20]);
    tile.payload_attributes.want(true);

    assert!(tile.prepare_payload(11, PayloadPurpose::OwnProposer, &mut adapter.producers).is_ok());
    let mut parent_block_numbers = Vec::new();
    sink.consume(|event: BeaconStateEvent, _| {
        if let BeaconStateEvent::PayloadAttributes(attributes) = event {
            parent_block_numbers.push(attributes.parent_block_number);
        }
    });
    let head = tile.states.read_view(tile.states.last_applied());
    let parent_block_number = head.slot.state().latest_execution_payload_header.block_number;
    assert_eq!(parent_block_numbers, [Some(parent_block_number)]);

    let [EngineReq::PreparePayload(request)] = engine_requests(&mut sink)[..] else {
        panic!("expected one payload preparation");
    };
    assert_eq!(request.attrs_fee_recipient, [7; 20]);
    assert_eq!(request.attrs_parent_beacon_block_root, ANCHOR_ROOT);
    assert_eq!(request.attrs_timestamp, 11 * 12);
    assert!(!request.is_gloas);

    tile.handle_engine_response(
        EngineResp::PreparePayload(EnginePreparePayloadResp {
            id: request.id,
            payload_id: Some([9; 8]),
        }),
        &mut adapter.producers,
    );
    assert_eq!(tile.block_production.payload_id(11, ANCHOR_ROOT), Some([9; 8]));
    tile.block_production.prune_before(12);
    assert_eq!(tile.block_production.payload_id(11, ANCHOR_ROOT), None);
}

fn prepared_parents(sink: &mut SpineAdapter<SilverSpine>) -> Vec<B256> {
    engine_requests(sink)
        .into_iter()
        .filter_map(|request| match request {
            EngineReq::PreparePayload(request) => Some(request.attrs_parent_beacon_block_root),
            _ => None,
        })
        .collect()
}

/// A late block that moves the head after the preparation tick gets a
/// payload of its own; a head already prepared for is not asked for twice.
#[test]
fn head_that_moves_after_preparation_is_prepared_again() {
    let mut rig = HeadRig::new();
    register_proposer(&mut rig.tile, 0, [7; 20]);
    engine_requests(&mut rig.sink);

    let first =
        rig.tile.prepare_payload(72, PayloadPurpose::OwnProposer, &mut rig.adapter.producers);
    assert_eq!(
        rig.tile.prepare_payload(72, PayloadPurpose::OwnProposer, &mut rig.adapter.producers),
        first
    );
    assert_eq!(prepared_parents(&mut rig.sink), [ANCHOR_ROOT]);

    rig.import(A_ROOT, 71, A_PREVIOUS, A_CURRENT);
    assert_eq!(prepared_parents(&mut rig.sink), [A_ROOT]);
}

#[test]
fn unregistered_proposer_gets_no_payload_prepared() {
    let (mut tile, _gp, _rp, mut spine, mut adapter) = tile_with_producers(200);
    seed_tile(&mut tile, 4, 10);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    engine_requests(&mut sink);
    register_proposer(&mut tile, 1, [7; 20]);

    assert_eq!(
        tile.prepare_payload(11, PayloadPurpose::OwnProposer, &mut adapter.producers),
        Err(ProduceBlockFailure::NoFeeRecipient)
    );

    assert!(engine_requests(&mut sink).is_empty());
}

fn production_rig()
-> (BeaconStateTile, TestSpine, SpineAdapter<SilverSpine>, SpineAdapter<SilverSpine>) {
    let (mut tile, _gp, _rp, mut spine, adapter) = tile_with_producers(200);
    seed_tile_with_keys(&mut tile, 4, 10);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    engine_requests(&mut sink);
    produced_blocks(&mut sink);
    (tile, spine, adapter, sink)
}

#[test]
fn block_for_an_unregistered_proposer_is_refused() {
    let (mut tile, _spine, mut adapter, mut sink) = production_rig();

    tile.produce_block(5, proposal(&tile, 11), &mut adapter.producers);

    assert_eq!(produced_blocks(&mut sink), [(5, Some(ProduceBlockFailure::NoFeeRecipient))]);
    assert!(engine_requests(&mut sink).is_empty());
}

#[test]
fn block_for_a_slot_the_head_already_holds_is_refused() {
    let (mut tile, _spine, mut adapter, mut sink) = production_rig();
    register_proposer(&mut tile, 0, [7; 20]);

    let slot = tile.last_applied_block_slot();
    tile.produce_block(5, proposal(&tile, slot), &mut adapter.producers);

    assert_eq!(produced_blocks(&mut sink), [(5, Some(ProduceBlockFailure::SlotNotProposable))]);
}

/// The reveal is checked after the payload is asked for, so the EL builds
/// meanwhile; a bad one refuses the block without waiting on the EL.
#[test]
fn block_with_a_foreign_randao_reveal_is_refused() {
    let (mut tile, _spine, mut adapter, mut sink) = production_rig();
    register_proposer(&mut tile, 0, [7; 20]);
    let randao_reveal = test_signing::sign_randao_reveal(1, 11, &Immutable::default());

    tile.produce_block(
        5,
        Proposal { randao_reveal, ..proposal(&tile, 11) },
        &mut adapter.producers,
    );

    let refused = Some(ProduceBlockFailure::InvalidRandaoReveal);
    assert_eq!(produced_blocks(&mut sink), [(5, refused)]);
    assert!(matches!(engine_requests(&mut sink)[..], [EngineReq::PreparePayload(_)]));
}

/// No preparation tick ran, so the payload is prepared on demand, then
/// fetched under the id the EL returned.
#[test]
fn block_without_a_prepared_payload_prepares_one_then_fetches_it() {
    let (mut tile, _spine, mut adapter, mut sink) = production_rig();
    register_proposer(&mut tile, 0, [7; 20]);

    tile.produce_block(5, proposal(&tile, 11), &mut adapter.producers);
    let [EngineReq::PreparePayload(prepare)] = engine_requests(&mut sink)[..] else {
        panic!("expected a payload preparation");
    };
    prepared(&mut tile, prepare.id, [9; 8], &mut adapter.producers);
    let [EngineReq::GetPayload(fetch)] = engine_requests(&mut sink)[..] else {
        panic!("expected a payload fetch");
    };
    assert_eq!(fetch.payload_id, [9; 8]);
    assert!(!fetch.fork.since_gloas());
    assert!(produced_blocks(&mut sink).is_empty());

    no_payload(&mut tile, fetch.id, &mut adapter.producers);
    assert_eq!(produced_blocks(&mut sink), [(5, Some(ProduceBlockFailure::PayloadUnavailable))]);
}

#[test]
fn block_with_a_prepared_payload_fetches_it_directly() {
    let (mut tile, _spine, mut adapter, mut sink) = production_rig();
    register_proposer(&mut tile, 0, [7; 20]);
    assert!(tile.prepare_payload(11, PayloadPurpose::OwnProposer, &mut adapter.producers).is_ok());
    let [EngineReq::PreparePayload(prepare)] = engine_requests(&mut sink)[..] else {
        panic!("expected a payload preparation");
    };
    prepared(&mut tile, prepare.id, [3; 8], &mut adapter.producers);

    tile.produce_block(5, proposal(&tile, 11), &mut adapter.producers);

    let [EngineReq::GetPayload(fetch)] = engine_requests(&mut sink)[..] else {
        panic!("expected only a payload fetch");
    };
    assert_eq!(fetch.payload_id, [3; 8]);
}

#[test]
fn default_fee_recipient_pays_a_requested_block_but_not_the_tick() {
    let (mut tile, _spine, mut adapter, mut sink) = production_rig();
    tile.proposer_settings.set_default_fee_recipient([8; 20]);

    let tick = tile.prepare_payload(11, PayloadPurpose::OwnProposer, &mut adapter.producers);
    assert_eq!(tick, Err(ProduceBlockFailure::NoFeeRecipient));
    assert!(engine_requests(&mut sink).is_empty());

    tile.produce_block(5, proposal(&tile, 11), &mut adapter.producers);
    let [EngineReq::PreparePayload(prepare)] = engine_requests(&mut sink)[..] else {
        panic!("expected a payload preparation");
    };
    assert_eq!(prepare.attrs_fee_recipient, [8; 20]);
}

#[test]
fn far_future_request_does_not_block_the_next_slot() {
    let (mut tile, _spine, mut adapter, mut sink) = production_rig();
    register_proposer(&mut tile, 0, [7; 20]);

    tile.produce_block(4, proposal(&tile, 1000), &mut adapter.producers);
    tile.produce_block(5, proposal(&tile, 11), &mut adapter.producers);

    assert_eq!(produced_blocks(&mut sink), [(4, Some(ProduceBlockFailure::SlotNotProposable))]);
    assert!(matches!(engine_requests(&mut sink)[..], [EngineReq::PreparePayload(_)]));
}

#[test]
fn request_the_el_never_answers_expires_with_its_slot() {
    let (mut tile, _spine, mut adapter, mut sink) = production_rig();
    register_proposer(&mut tile, 0, [7; 20]);
    tile.produce_block(5, proposal(&tile, 11), &mut adapter.producers);

    tile.block_production.prune_before(12);
    tile.answer_complete(&mut adapter.producers);

    assert_eq!(produced_blocks(&mut sink), [(5, Some(ProduceBlockFailure::PayloadUnavailable))]);
}

#[test]
fn request_waits_for_the_el_until_the_payload_deadline() {
    for (timeout, expected) in [
        (Duration::from_secs(60), vec![]),
        (Duration::ZERO, vec![(5, Some(ProduceBlockFailure::PayloadUnavailable))]),
    ] {
        let (mut tile, _spine, mut adapter, mut sink) = production_rig();
        tile.block_production = BlockProduction::new(timeout);
        register_proposer(&mut tile, 0, [7; 20]);
        tile.produce_block(5, proposal(&tile, 11), &mut adapter.producers);

        tile.expire_payload_waits(&mut adapter.producers);
        assert_eq!(produced_blocks(&mut sink), expected, "{timeout:?}");
    }
}

/// A request the EL cannot build for still has its reveal checked before a
/// bid is asked: the bid is built on that reveal.
#[test]
fn reveal_is_checked_when_the_el_builds_nothing() {
    let (mut tile, _spine, mut adapter, mut sink) = production_rig();
    let bid_policy = BidPolicy::default();
    let proposal = Proposal { randao_reveal: [0; 96], bid_policy, ..proposal(&tile, 11) };
    tile.produce_block(5, proposal, &mut adapter.producers);
    assert_eq!(produced_blocks(&mut sink), [(5, Some(ProduceBlockFailure::InvalidRandaoReveal))]);
}

/// Only a waiting request starts the payload deadline, so a payload prepared
/// ahead of its slot never expires.
#[test]
fn prepared_payload_without_a_request_never_expires() {
    let (mut tile, _spine, mut adapter, _sink) = production_rig();
    tile.block_production = BlockProduction::new(Duration::ZERO);
    register_proposer(&mut tile, 0, [7; 20]);
    tile.prepare_payload(11, PayloadPurpose::OwnProposer, &mut adapter.producers).unwrap();

    tile.expire_payload_waits(&mut adapter.producers);
    let head = tile.head_block_root();
    assert!(tile.block_production.awaits_local_payload(11, head));
}

#[test]
fn preparing_another_slot_fails_the_requests_on_the_replaced_build() {
    let (mut tile, _spine, mut adapter, mut sink) = production_rig();
    register_proposer(&mut tile, 0, [7; 20]);
    tile.produce_block(5, proposal(&tile, 11), &mut adapter.producers);
    assert_eq!(produced_blocks(&mut sink), [], "waits on the EL");

    tile.prepare_payload(12, PayloadPurpose::Request, &mut adapter.producers).unwrap();
    assert_eq!(produced_blocks(&mut sink), [(5, Some(ProduceBlockFailure::PayloadUnavailable))]);
    let head = tile.head_block_root();
    assert_eq!(tile.block_production.payload_id(11, head), None);
}

/// A retry for the block being built waits on the same build, and one
/// answer settles both.
#[test]
fn repeated_request_joins_the_build_in_flight() {
    let (mut tile, _spine, mut adapter, mut sink) = production_rig();
    register_proposer(&mut tile, 0, [7; 20]);

    tile.produce_block(5, proposal(&tile, 11), &mut adapter.producers);
    tile.produce_block(6, proposal(&tile, 11), &mut adapter.producers);

    let [EngineReq::PreparePayload(prepare)] = engine_requests(&mut sink)[..] else {
        panic!("expected one payload preparation");
    };
    prepared(&mut tile, prepare.id, [9; 8], &mut adapter.producers);
    let [EngineReq::GetPayload(fetch)] = engine_requests(&mut sink)[..] else {
        panic!("expected one payload fetch");
    };
    no_payload(&mut tile, fetch.id, &mut adapter.producers);
    let failure = Some(ProduceBlockFailure::PayloadUnavailable);
    assert_eq!(produced_blocks(&mut sink), [(5, failure), (6, failure)]);
}

/// Both blocks build on the one payload fetch.
#[test]
fn request_for_another_block_shares_the_payload() {
    let (mut tile, _spine, mut adapter, mut sink) = production_rig();
    register_proposer(&mut tile, 0, [7; 20]);

    tile.produce_block(5, proposal(&tile, 11), &mut adapter.producers);
    let [EngineReq::PreparePayload(first)] = engine_requests(&mut sink)[..] else {
        panic!("expected a payload preparation");
    };
    let other_graffiti = Proposal { graffiti: [1; 32], ..proposal(&tile, 11) };
    tile.produce_block(6, other_graffiti, &mut adapter.producers);
    assert!(produced_blocks(&mut sink).is_empty());
    assert!(engine_requests(&mut sink).is_empty(), "the payload in preparation is shared");

    prepared(&mut tile, first.id, [9; 8], &mut adapter.producers);
    let [EngineReq::GetPayload(fetch)] = engine_requests(&mut sink)[..] else {
        panic!("expected one payload fetch");
    };
    no_payload(&mut tile, fetch.id, &mut adapter.producers);
    let failure = Some(ProduceBlockFailure::PayloadUnavailable);
    assert_eq!(produced_blocks(&mut sink), [(5, failure), (6, failure)]);
}

/// Importing the produced block through the full state transition checks the
/// roots it carries.
#[cfg(feature = "ef_tests")]
#[test]
fn produced_block_contents_match_the_fixture_block() {
    import_produced_fixture_block(false);
}

#[cfg(feature = "ef_tests")]
#[test]
fn imported_produced_block_reuses_its_post_state() {
    import_produced_fixture_block(true);
}

/// Fed the `one_blob` block's payload, commitments and requests, the tile
/// assembles that block's message, and the bundle's proofs and blobs follow
/// it from the payload frame. The fixture votes a zeroed `eth1_data` where the
/// tile votes the state's, so those bytes and the state root differ.
#[cfg(feature = "ef_tests")]
fn import_produced_fixture_block(reuse_produced_state: bool) {
    use silver_common::PayloadFrame;

    let (pre_ssz, block_ssz, _) = sanity_fixture("one_blob");
    let state = BeaconState::from_checkpoint(&pre_ssz, &SpecConfig::mainnet(), &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, mut boundary, mut gossip, mut spine, mut adapter) =
        tile_for_production(slot, state, SpecConfig::mainnet());

    let message = &block_ssz[100..];
    let frame = fixture_payload_frame(&block_ssz);
    let (block, read) =
        produce_fixture_block(&mut tile, &mut boundary, &mut spine, &mut adapter, &block_ssz);
    assert_eq!(block.execution_payload_value, wei_le(FIXTURE_BLOCK_VALUE));
    assert_eq!(block.payload, Some(read), "the engine's bytes stay in the payload frame");
    let header = tile.events_producer.read_buffer(block.header).unwrap();
    let (before_payload, bls_changes) = header.split_at(block.payload_at as usize);
    let frame = PayloadFrame::parse(&frame).unwrap();
    let contents =
        [before_payload, frame.execution_payload, bls_changes, frame.after_payload].concat();
    let proofs_at = 12 + message.len();
    let blobs_at = proofs_at + frame.cell_proofs.len();
    let offsets: Vec<_> =
        contents[..12].chunks_exact(4).map(|o| u32::from_le_bytes(o.try_into().unwrap())).collect();
    assert_eq!(offsets, [12, proofs_at as u32, blobs_at as u32]);
    let produced_message = &contents[12..proofs_at];
    let eth1_data = 84 + 96..84 + 96 + 72;
    let mut expected = message.to_vec();
    expected[48..80].copy_from_slice(&produced_message[48..80]);
    expected[eth1_data.clone()].copy_from_slice(&pre_ssz[524468..524468 + 72]);
    assert_eq!(produced_message, expected, "the fixture block's message");
    assert_eq!(&contents[proofs_at..blobs_at], frame.cell_proofs);
    assert_eq!(&contents[blobs_at..], frame.blobs);

    // The checkpoint was loaded without decompressed pubkeys, so this import
    // bypasses proposer-signature verification.
    let mut signed = 100u32.to_le_bytes().to_vec();
    signed.extend_from_slice(&[0; 96]);
    signed.extend_from_slice(produced_message);
    let (data, read) = publish_block_bytes(&mut gossip, &signed);
    if !reuse_produced_state {
        tile.block_production.drop_outdated(|_| false);
    }
    let body = SignedBeaconBlockView::body(&signed);
    let matched = tile.block_production.body_hash(slot, body, &tile.events_producer).is_some();
    assert_eq!(matched, reuse_produced_state, "the built body is matched, not hashed");
    let mut altered = body.to_vec();
    *altered.last_mut().unwrap() ^= 1;
    assert!(
        tile.block_production.body_hash(slot, &altered, &tile.events_producer).is_none(),
        "another body is hashed"
    );
    let produced_states = tile.block_production.state_ids_mut().count();
    assert_eq!(produced_states, usize::from(reuse_produced_state));
    let pinned = tile.reader.acquire_in::<routes::PersistCaches>(read);
    let feedback = tile.apply_block(
        &data,
        &pinned,
        BlockSource::Gossip,
        true,
        &mut adapter.producers,
        |_, _| {},
    );
    // Checked before a blob block is staged on its columns.
    assert!(matches!(feedback, Feedback::AwaitData(_)), "{feedback:?}");
    assert_eq!(tile.block_production.state_ids_mut().count(), 0, "import takes the post-state");
}

#[cfg(feature = "ef_tests")]
fn stage_produced_block(
    tile: &mut BeaconStateTile,
    gossip: &mut TProducer,
    adapter: &mut SpineAdapter<SilverSpine>,
    block: &ProducedBlock,
    fixture: &[u8],
) -> B256 {
    let frame = fixture_payload_frame(fixture);
    let frame = silver_common::PayloadFrame::parse(&frame).unwrap();
    let header = tile.events_producer.read_buffer(block.header).unwrap();
    let (before, after) = header.split_at(block.payload_at as usize);
    let end = frame.commitments.len() + frame.execution_requests.len();
    let signed = [
        &100u32.to_le_bytes()[..],
        &[0; 96],
        &before[12..],
        frame.execution_payload,
        after,
        &frame.after_payload[..end],
    ]
    .concat();
    let (data, read) = publish_block_bytes(gossip, &signed);
    let pin = tile.reader.acquire_in::<routes::PersistCaches>(read);
    let feedback =
        tile.apply_block(&data, &pin, BlockSource::Gossip, true, &mut adapter.producers, |_, _| {});
    let Feedback::AwaitData(root) = feedback else {
        panic!("expected a staged block, got {feedback:?}")
    };
    root
}

#[cfg(feature = "ef_tests")]
fn build_on_local(
    tile: &mut BeaconStateTile,
    proposal: &Proposal,
    payload: TCacheRead,
    operations: BodyOperations<'_>,
) -> Result<ProducedBlock, ProduceBlockFailure> {
    let pin = tile.reader.acquire_in::<routes::BoundaryProcessing>(payload);
    let payload = PayloadSource::local(&pin, proposal.slot, u64::MAX).unwrap();
    let parent = tile.proposal_parent(proposal).unwrap();
    tile.build_with_fallbacks(proposal, &payload, parent, operations)
}

/// Serves a block request on the `one_blob` fixture's payload through the
/// engine round trip.
#[cfg(feature = "ef_tests")]
fn produce_fixture_block(
    tile: &mut BeaconStateTile,
    boundary: &mut TProducer,
    spine: &mut TestSpine,
    adapter: &mut SpineAdapter<SilverSpine>,
    block_ssz: &[u8],
) -> (ProducedBlock, TCacheRead) {
    let proposal = fixture_proposal(tile, block_ssz);
    let frame = fixture_payload_frame(block_ssz);
    let answers = Answers { frame: Some(&frame), signed_bid: None, bid_first: false };
    let (block, read) =
        produce_on_frame(tile, boundary, spine, adapter, block_ssz, proposal, answers);
    (block, read.expect("the EL answered a payload"))
}

/// What the EL and the PBS client answer a proposal with, and in which order.
#[cfg(feature = "ef_tests")]
struct Answers<'a> {
    frame: Option<&'a [u8]>,
    signed_bid: Option<&'a [u8]>,
    bid_first: bool,
}

/// Serves `proposal` through the engine and sidecar round trips. A request
/// weighting the bid at zero asks for none.
#[cfg(feature = "ef_tests")]
fn produce_on_frame(
    tile: &mut BeaconStateTile,
    boundary: &mut TProducer,
    spine: &mut TestSpine,
    adapter: &mut SpineAdapter<SilverSpine>,
    block_ssz: &[u8],
    proposal: Proposal,
    answers: Answers<'_>,
) -> (ProducedBlock, Option<TCacheRead>) {
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    engine_requests(&mut sink);
    produced_blocks(&mut sink);
    sidecar_bid_requests(&mut sink);
    register_proposer(tile, SignedBeaconBlockView::proposer_index(block_ssz), [7; 20]);

    tile.produce_block(5, proposal, &mut adapter.producers);
    let bid_request = match sidecar_bid_requests(&mut sink)[..] {
        [request] => Some(request),
        [] => None,
        ref requests => panic!("one bid request at most: {requests:?}"),
    };
    assert_eq!(bid_request.is_some(), proposal.bid_policy.builder_boost_factor != 0);
    if answers.bid_first {
        answer_bid(tile, boundary, adapter, bid_request, answers.signed_bid);
    }
    let [EngineReq::PreparePayload(prepare)] = engine_requests(&mut sink)[..] else {
        panic!("expected a payload preparation");
    };
    prepared(tile, prepare.id, [1; 8], &mut adapter.producers);
    let [EngineReq::GetPayload(fetch)] = engine_requests(&mut sink)[..] else {
        panic!("expected a payload fetch");
    };
    let read = answers.frame.map(|frame| {
        if let Some(request) = bid_request {
            assert_bid_request_matches(&request, frame);
        }
        publish_block_bytes(boundary, frame).1
    });
    let response = EngineGetPayloadResp { id: fetch.id, data: read };
    tile.handle_engine_response(EngineResp::GetPayload(response), &mut adapter.producers);
    if !answers.bid_first {
        answer_bid(tile, boundary, adapter, bid_request, answers.signed_bid);
    }

    let mut produced = Vec::new();
    sink.consume(|response: BeaconApiResponse, _| {
        if let BeaconApiResponse::ProducedBlock { block, .. } = response {
            produced.push(block);
        }
    });
    let [Ok(block)] = produced[..] else { panic!("expected one produced block: {produced:?}") };
    (block, read)
}

/// The fixture's payload is valid on the parent, so its header carries
/// everything the request asks of a bid's header.
#[cfg(feature = "ef_tests")]
fn assert_bid_request_matches(request: &SidecarBidRequest, frame: &[u8]) {
    use silver_beacon_state_data::Payload;
    use silver_common::ssz_view::ExecutionPayloadView;

    let payload = silver_common::PayloadFrame::parse(frame).unwrap().execution_payload;
    assert_eq!(&request.parent_hash, ExecutionPayloadView::parent_hash(payload));
    assert_eq!(&request.prev_randao, ExecutionPayloadView::prev_randao(payload));
    assert_eq!(request.block_number, ExecutionPayloadView::block_number(payload));
    let roots = ssz_hash::PayloadRoots::of(Payload::new(payload).unwrap());
    assert_eq!(request.withdrawals_root, roots.withdrawals);
}

#[cfg(feature = "ef_tests")]
fn sidecar_bid_requests(sink: &mut SpineAdapter<SilverSpine>) -> Vec<SidecarBidRequest> {
    let mut requests = Vec::new();
    sink.consume(|request: SidecarBidRequest, _| requests.push(request));
    requests
}

#[cfg(feature = "ef_tests")]
fn answer_bid(
    tile: &mut BeaconStateTile,
    boundary: &mut TProducer,
    adapter: &mut SpineAdapter<SilverSpine>,
    request: Option<SidecarBidRequest>,
    signed_bid: Option<&[u8]>,
) {
    let Some(SidecarBidRequest { slot, parent_hash, .. }) = request else { return };
    let signed_bid = signed_bid.map(|signed_bid| publish_block_bytes(boundary, signed_bid).1);
    let answer = SidecarBidResponse { slot, parent_hash, signed_bid };
    tile.on_sidecar_bid(answer, &mut adapter.producers);
}

/// A Gloas block commits to the pool's best bid on the branch fork choice
/// builds on, carries no payload, and passes the state transition; with no
/// bid the request admits there is no block.
#[cfg(feature = "ef_tests")]
#[test]
fn a_gloas_block_commits_to_the_pooled_bid() {
    use silver_beacon_state_data::{BUILDER_INDEX_SELF_BUILD, BodyFork, BodyOffsets};
    use silver_common::ssz_view::{BeaconBlockBodyGloasView, SignedExecutionPayloadBidView};

    let (pre_ssz, block_ssz, _) = sanity_fixture_of("gloas", "empty_block_transition");
    let spec = SpecConfig { fulu_fork_epoch: 0, gloas_fork_epoch: 0, ..SpecConfig::mainnet() };
    let state = BeaconState::from_checkpoint(&pre_ssz, &spec, &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, _gp, _gossip, mut spine, mut adapter) = tile_for_production(slot, state, spec);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    produced_blocks(&mut sink);

    let body = SignedBeaconBlockView::body(&block_ssz);
    let signed_bid = BodyOffsets::new(body, BodyFork::Gloas).unwrap().signed_bid().unwrap();
    let bid = stf::decode_bid(signed_bid).unwrap();
    let parent_root = tile.head_block_root();
    let proposal = |min_bid| Proposal {
        slot,
        parent_root,
        randao_reveal: *BeaconBlockBodyGloasView::randao_reveal(body),
        graffiti: *BeaconBlockBodyGloasView::graffiti(body),
        bid_policy: BidPolicy { min_bid, ..BidPolicy::default() },
        builder_config_hash: None,
    };
    let mut produce = |tile: &mut BeaconStateTile, proposal| {
        tile.produce_block(1, proposal, &mut adapter.producers);
        let mut answers = Vec::new();
        sink.consume(|response: BeaconApiResponse, _| {
            if let BeaconApiResponse::ProducedBlock { block, .. } = response {
                answers.push(block);
            }
        });
        let [answer] = answers[..] else { panic!("one answer: {answers:?}") };
        answer
    };

    let produced_bid = |tile: &BeaconStateTile, block: ProducedBlock| {
        let produced = tile.events_producer.read_buffer(block.header).unwrap();
        let produced_body = BodyOffsets::validated(&produced[84..], BodyFork::Gloas).unwrap();
        produced_body.signed_bid().unwrap().to_vec()
    };
    let is_empty_self_build = |signed_bid: &[u8]| {
        let bid = stf::decode_bid(signed_bid).unwrap();
        bid.builder_index == BUILDER_INDEX_SELF_BUILD && bid.block_hash == [0; 32]
    };

    let unpooled = Proposal { graffiti: [9; 32], ..proposal(0) };
    let empty = produce(&mut tile, unpooled).expect("built empty");
    assert!(is_empty_self_build(&produced_bid(&tile, empty)));

    tile.builder_bids.record(
        bid.clone(),
        *SignedExecutionPayloadBidView::signature(signed_bid),
        true,
    );
    let block = produce(&mut tile, proposal(0)).expect("built on the pooled bid");
    assert!(block.payload.is_none());
    assert_eq!(produced_bid(&tile, block), signed_bid);

    let above_the_bid = proposal(bid.value + 1);
    let empty = produce(&mut tile, above_the_bid).expect("built empty");
    assert!(is_empty_self_build(&produced_bid(&tile, empty)));
}

/// The proposal waits on its builders' answer and then commits to the pool's
/// bid when no builder bid passes. The anchor's fork choice knows no payload
/// owner for the fixture bid's parent hash, so the builder bid is refused as
/// gossip would ignore it.
#[cfg(feature = "ef_tests")]
#[test]
fn a_proposal_waits_on_its_builders_and_falls_back_to_the_pool() {
    use silver_beacon_state_data::{BodyFork, BodyOffsets};
    use silver_common::{
        BuilderBid, BuilderBidsRequest, BuilderBidsResponse, BuilderTerms,
        ssz_view::{BeaconBlockBodyGloasView, SignedExecutionPayloadBidView},
    };

    use crate::components::proposer_settings::ProposerPreferences;

    let (pre_ssz, block_ssz, _) = sanity_fixture_of("gloas", "empty_block_transition");
    let spec = SpecConfig { fulu_fork_epoch: 0, gloas_fork_epoch: 0, ..SpecConfig::mainnet() };
    let state = BeaconState::from_checkpoint(&pre_ssz, &spec, &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, mut boundary, _gossip, mut spine, mut adapter) =
        tile_for_production(slot, state, spec);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    produced_blocks(&mut sink);
    sink.consume(|_: BuilderBidsRequest, _| {});
    engine_requests(&mut sink);

    let body = SignedBeaconBlockView::body(&block_ssz);
    let signed_bid = BodyOffsets::new(body, BodyFork::Gloas).unwrap().signed_bid().unwrap();
    let bid = stf::decode_bid(signed_bid).unwrap();
    let parent_root = tile.head_block_root();
    let dependent_root =
        tile.fork_choice.shuffling_dependent_root(&parent_root, slot / SLOTS_PER_EPOCH).unwrap();
    tile.proposer_settings.seed_preferences(
        slot,
        dependent_root,
        ProposerPreferences { fee_recipient: bid.fee_recipient, target_gas_limit: bid.gas_limit },
        false,
    );
    tile.builder_bids.record(
        bid.clone(),
        *SignedExecutionPayloadBidView::signature(signed_bid),
        true,
    );
    let mut produce = |tile: &mut BeaconStateTile,
                       builder_config_hash,
                       builder_bid: Option<&[u8]>| {
        let proposal = Proposal {
            slot,
            parent_root,
            randao_reveal: *BeaconBlockBodyGloasView::randao_reveal(body),
            graffiti: *BeaconBlockBodyGloasView::graffiti(body),
            bid_policy: BidPolicy::default(),
            builder_config_hash: Some(builder_config_hash),
        };
        tile.produce_block(1, proposal, &mut adapter.producers);
        let mut requests = Vec::new();
        sink.consume(|request: BuilderBidsRequest, _| requests.push(request));
        let [request] = requests[..] else { panic!("one bid request: {requests:?}") };
        assert_eq!((request.request_id, request.slot), (1, slot));
        assert_eq!(
            (request.parent_root, request.parent_hash),
            (parent_root, bid.parent_block_hash)
        );
        assert!(produced_blocks(&mut sink).is_empty(), "answered before the bids");

        let bids = builder_bid.map(|frame| publish_block_bytes(&mut boundary, frame).1);
        tile.on_builder_bids(BuilderBidsResponse { request_id: 1, bids }, &mut adapter.producers);
        for request in engine_requests(&mut sink) {
            if let EngineReq::PreparePayload(request) = request {
                tile.on_payload_prepared(
                    EnginePreparePayloadResp { id: request.id, payload_id: None },
                    &mut adapter.producers,
                );
            }
        }
        let mut answers = Vec::new();
        sink.consume(|response: BeaconApiResponse, _| {
            if let BeaconApiResponse::ProducedBlock { block, .. } = response {
                answers.push(block);
            }
        });
        let [answer] = answers[..] else { panic!("one answer: {answers:?}") };
        answer.expect("built on a bid").builder_entry
    };

    let terms = BuilderTerms { min_bid: 0, builder_boost_factor: 500, max_execution_payment: 0 };
    let mut frame = Vec::new();
    BuilderBid { entry: 3, terms, builder_pubkeys: &[], signed_bid }.write(&mut frame);
    assert_eq!(
        produce(&mut tile, [1; 32], Some(&frame)),
        None,
        "the refused bid leaves the pool's"
    );
    assert_eq!(produce(&mut tile, [2; 32], None), None, "changed builders are asked again");
}

#[cfg(feature = "ef_tests")]
#[test]
fn concurrent_builder_configs_report_their_winning_bids_total_payment() {
    use silver_beacon_state_data::{BodyFork, BodyOffsets, Builder, bid_signing_root};
    use silver_common::{
        BuilderBid, BuilderBidsRequest, BuilderBidsResponse, BuilderTerms,
        ssz_view::BeaconBlockBodyGloasView,
    };

    use crate::{
        components::proposer_settings::ProposerPreferences,
        ssz_hash_gloas::hash_execution_payload_bid,
    };

    let (pre_ssz, block_ssz, _) = sanity_fixture_of("gloas", "builder_payment_after_missed_epochs");
    let spec = SpecConfig { fulu_fork_epoch: 0, gloas_fork_epoch: 0, ..SpecConfig::mainnet() };
    let mut state = BeaconState::from_checkpoint(&pre_ssz, &spec, &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let body = SignedBeaconBlockView::body(&block_ssz);
    let signed_bid = BodyOffsets::new(body, BodyFork::Gloas).unwrap().signed_bid().unwrap();
    let mut bid = stf::decode_bid(signed_bid).unwrap();

    let mut builders = state.builders.roll_fresh();
    bid.builder_index = builders.len() as u64;
    builders.push(Builder {
        pubkey: test_signing::pubkey_bytes(0),
        balance: 32_000_000_000,
        withdrawable_epoch: u64::MAX,
        ..Builder::default()
    });
    let builders = builders.commit();
    state.builders.finalize(builders, &[builders]);
    let mut epoch = state.epoch.roll_fresh();
    epoch.state_mut().finalized_checkpoint.epoch = 1;
    let epoch = epoch.commit();
    state.epoch.finalize(epoch, &[epoch]);
    let mut parent_slot = state.slot_states.roll_fresh();
    let parent = parent_slot.state_mut();
    parent.latest_execution_payload_bid.block_hash = parent.latest_block_hash;
    parent.latest_execution_payload_bid.gas_limit = bid.gas_limit;
    let parent_slot = parent_slot.commit();
    state.slot_states.finalize(parent_slot, &[parent_slot]);

    let (mut tile, mut boundary, _gossip, mut spine, mut adapter) =
        tile_for_production(slot, state, spec);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    produced_blocks(&mut sink);
    sink.consume(|_: BuilderBidsRequest, _| {});
    engine_requests(&mut sink);
    let parent_root = tile.head_block_root();
    tile.fork_choice.mark_payload_verified(&parent_root);
    bid.parent_block_root = parent_root;
    bid.value = 10;
    let dependent_root =
        tile.fork_choice.shuffling_dependent_root(&parent_root, slot / SLOTS_PER_EPOCH).unwrap();
    tile.proposer_settings.seed_preferences(
        slot,
        dependent_root,
        ProposerPreferences { fee_recipient: bid.fee_recipient, target_gas_limit: bid.gas_limit },
        false,
    );
    for id in [1, 2] {
        let proposal = Proposal {
            slot,
            parent_root,
            randao_reveal: *BeaconBlockBodyGloasView::randao_reveal(body),
            graffiti: *BeaconBlockBodyGloasView::graffiti(body),
            bid_policy: BidPolicy::default(),
            builder_config_hash: Some([id; 32]),
        };
        tile.produce_block(u64::from(id), proposal, &mut adapter.producers);
    }
    let mut requests = Vec::new();
    sink.consume(|request: BuilderBidsRequest, _| requests.push(request.request_id));
    assert_eq!(requests, [1, 2]);
    assert!(produced_blocks(&mut sink).is_empty());

    for request in engine_requests(&mut sink) {
        if let EngineReq::PreparePayload(request) = request {
            tile.on_payload_prepared(
                EnginePreparePayloadResp { id: request.id, payload_id: None },
                &mut adapter.producers,
            );
        }
    }

    for (id, payment) in [(1, 9), (2, u64::MAX)] {
        bid.execution_payment = payment;
        let parent = tile.fork_choice.block(&parent_root).unwrap();
        let view = tile.states.read_view(parent.state_id);
        let signing_root = bid_signing_root(
            view.imm,
            &view.epoch,
            &hash_execution_payload_bid(&bid),
            slot / SLOTS_PER_EPOCH,
        );
        let signature = test_signing::sign(0, &signing_root);
        let checked = tile.check_bid_on_parent(&bid, &signature, |_, _| true);
        assert!(checked.is_ok(), "{checked:?}");
        let mut signed_bid = 100u32.to_le_bytes().to_vec();
        signed_bid.extend_from_slice(&signature);
        bid.write_ssz(&mut signed_bid).unwrap();
        let mut frame = Vec::new();
        BuilderBid {
            entry: id as u32,
            terms: BuilderTerms {
                min_bid: 15,
                builder_boost_factor: 150,
                max_execution_payment: 5,
            },
            builder_pubkeys: &test_signing::pubkey_bytes(0),
            signed_bid: &signed_bid,
        }
        .write(&mut frame);
        let bids = Some(publish_block_bytes(&mut boundary, &frame).1);
        tile.on_builder_bids(BuilderBidsResponse { request_id: id, bids }, &mut adapter.producers);
        let mut answers = Vec::new();
        sink.consume(|response: BeaconApiResponse, _| {
            if let BeaconApiResponse::ProducedBlock { request_id, block } = response {
                answers.push((request_id, block));
            }
        });
        let [(request_id, Ok(block))] = answers[..] else { panic!("{answers:?}") };
        assert_eq!(request_id, id);
        assert_eq!(block.builder_entry, Some(id as u32));
        assert_eq!(
            block.execution_payload_value,
            wei_le((10 + u128::from(payment)) * 1_000_000_000)
        );
    }
}

/// A blinded block on a bid carrying the fixture payload's header is the full
/// block with the payload swapped for its header: same body root, same state
/// root, so the same block root and signature.
#[cfg(feature = "ef_tests")]
#[test]
fn blinded_block_on_a_bid_matches_the_full_block() {
    use silver_beacon_state_data::{BodyFork, BodyOffsets};
    use silver_common::PayloadFrame;

    let (pre_ssz, block_ssz, _) = sanity_fixture("one_blob");
    let state = BeaconState::from_checkpoint(&pre_ssz, &SpecConfig::mainnet(), &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, mut boundary, _gossip, mut spine, mut adapter) =
        tile_for_production(slot, state, SpecConfig::mainnet());

    let (full, _) =
        produce_fixture_block(&mut tile, &mut boundary, &mut spine, &mut adapter, &block_ssz);
    let frame_bytes = fixture_payload_frame(&block_ssz);
    let frame = PayloadFrame::parse(&frame_bytes).unwrap();
    let contents = tile.events_producer.read_buffer(full.header).unwrap();
    let (before_payload, bls_changes) = contents.split_at(full.payload_at as usize);
    let requests_end = frame.commitments.len() + frame.execution_requests.len();
    let full_message = [
        &before_payload[12..],
        frame.execution_payload,
        bls_changes,
        &frame.after_payload[..requests_end],
    ]
    .concat();
    tile.block_production.drop_outdated(|_| false);

    let header = payload_header_of(frame.execution_payload);
    let signed_bid =
        signed_builder_bid(&header, frame.commitments, frame.execution_requests, [5; 32]);
    let proposal = fixture_proposal(&tile, &block_ssz);
    let blinded = tile
        .build_packed(&proposal, &PayloadSource::Sidecar(&signed_bid))
        .expect("built on the bid");
    assert!(blinded.payload.is_none());
    assert_eq!(blinded.execution_payload_value, [5; 32]);

    let message = tile.events_producer.read_buffer(blinded.header).unwrap();
    assert_eq!(&message[..80], &full_message[..80], "slot, proposer, parent and state root");
    let offsets = BodyOffsets::validated(&message[84..], BodyFork::FuluBlinded).unwrap();
    assert_eq!(offsets.payload_header(), &header[..]);
    assert_eq!(offsets.blob_commitments_fulu(), frame.commitments);
    let body_root = HashedBody::of(&offsets).root;
    assert_eq!(body_root, ssz_hash::hash_tree_root_body_fulu(&full_message[84..]));
}

/// The EL's payload is worth `FIXTURE_BLOCK_VALUE`; the sidecar bid carries
/// the same payload at `bid_wei`.
#[cfg(feature = "ef_tests")]
fn bid_against_local(
    bid_wei: u128,
    should_override_builder: bool,
    builder_boost_factor: u64,
    bid_first: bool,
) -> ProducedBlock {
    use silver_common::PayloadFrame;

    let (pre_ssz, block_ssz, _) = sanity_fixture("one_blob");
    let state = BeaconState::from_checkpoint(&pre_ssz, &SpecConfig::mainnet(), &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, mut boundary, _gossip, mut spine, mut adapter) =
        tile_for_production(slot, state, SpecConfig::mainnet());

    let mut frame_bytes = fixture_payload_frame(&block_ssz);
    let frame = PayloadFrame::parse(&frame_bytes).unwrap();
    let header = payload_header_of(frame.execution_payload);
    let signed_bid =
        signed_builder_bid(&header, frame.commitments, frame.execution_requests, wei_le(bid_wei));

    frame_bytes[9] = should_override_builder as u8;
    let proposal = Proposal {
        bid_policy: BidPolicy { builder_boost_factor, ..BidPolicy::default() },
        ..fixture_proposal(&tile, &block_ssz)
    };
    let answers = Answers { frame: Some(&frame_bytes), signed_bid: Some(&signed_bid), bid_first };
    produce_on_frame(
        &mut tile,
        &mut boundary,
        &mut spine,
        &mut adapter,
        &block_ssz,
        proposal,
        answers,
    )
    .0
}

#[cfg(feature = "ef_tests")]
#[test]
fn sidecar_bid_worth_more_than_the_local_payload_is_built_blinded() {
    for bid_first in [false, true] {
        let block = bid_against_local(2 * FIXTURE_BLOCK_VALUE, false, 100, bid_first);
        assert!(block.payload.is_none(), "bid first: {bid_first}");
        assert_eq!(block.execution_payload_value, wei_le(2 * FIXTURE_BLOCK_VALUE));
    }
}

#[cfg(feature = "ef_tests")]
#[test]
fn local_payload_is_built_when_the_sidecar_bid_does_not_win() {
    for (bid_wei, should_override_builder, boost) in [
        (FIXTURE_BLOCK_VALUE, false, 100),
        (2 * FIXTURE_BLOCK_VALUE, true, 100),
        (2 * FIXTURE_BLOCK_VALUE, false, 0),
        (2 * FIXTURE_BLOCK_VALUE, false, 40),
    ] {
        let block = bid_against_local(bid_wei, should_override_builder, boost, false);
        assert!(block.payload.is_some(), "{bid_wei} {should_override_builder} {boost}");
        assert_eq!(block.execution_payload_value, wei_le(FIXTURE_BLOCK_VALUE));
    }
}

/// The EL builds nothing, so the bid is what the slot gets.
#[cfg(feature = "ef_tests")]
#[test]
fn sidecar_bid_is_built_when_the_el_has_no_payload() {
    use silver_common::PayloadFrame;

    let (pre_ssz, block_ssz, _) = sanity_fixture("one_blob");
    let state = BeaconState::from_checkpoint(&pre_ssz, &SpecConfig::mainnet(), &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, mut boundary, _gossip, mut spine, mut adapter) =
        tile_for_production(slot, state, SpecConfig::mainnet());

    let frame_bytes = fixture_payload_frame(&block_ssz);
    let frame = PayloadFrame::parse(&frame_bytes).unwrap();
    let header = payload_header_of(frame.execution_payload);
    let signed_bid =
        signed_builder_bid(&header, frame.commitments, frame.execution_requests, wei_le(1));
    let proposal = fixture_proposal(&tile, &block_ssz);
    let answers = Answers { frame: None, signed_bid: Some(&signed_bid), bid_first: false };
    let (block, _) = produce_on_frame(
        &mut tile,
        &mut boundary,
        &mut spine,
        &mut adapter,
        &block_ssz,
        proposal,
        answers,
    );
    assert!(block.payload.is_none(), "built on the bid");
}

/// The EL never answers; at the payload deadline the bid is what the slot
/// gets.
#[cfg(feature = "ef_tests")]
#[test]
fn late_el_payload_leaves_the_bid_at_the_payload_deadline() {
    use silver_common::PayloadFrame;

    let (pre_ssz, block_ssz, _) = sanity_fixture("one_blob");
    let state = BeaconState::from_checkpoint(&pre_ssz, &SpecConfig::mainnet(), &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, mut boundary, _gossip, mut spine, mut adapter) =
        tile_for_production(slot, state, SpecConfig::mainnet());
    tile.block_production = BlockProduction::new(Duration::ZERO);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    engine_requests(&mut sink);
    produced_blocks(&mut sink);
    sidecar_bid_requests(&mut sink);
    register_proposer(&mut tile, SignedBeaconBlockView::proposer_index(&block_ssz), [7; 20]);

    let frame_bytes = fixture_payload_frame(&block_ssz);
    let frame = PayloadFrame::parse(&frame_bytes).unwrap();
    let header = payload_header_of(frame.execution_payload);
    let signed_bid =
        signed_builder_bid(&header, frame.commitments, frame.execution_requests, wei_le(1));
    tile.produce_block(5, fixture_proposal(&tile, &block_ssz), &mut adapter.producers);
    let [request] = sidecar_bid_requests(&mut sink)[..] else { panic!("one bid request") };
    answer_bid(&mut tile, &mut boundary, &mut adapter, Some(request), Some(&signed_bid));
    assert!(produced_blocks(&mut sink).is_empty(), "waits for the EL");

    tile.expire_payload_waits(&mut adapter.producers);
    let mut produced = Vec::new();
    sink.consume(|response: BeaconApiResponse, _| {
        if let BeaconApiResponse::ProducedBlock { block, .. } = response {
            produced.push(block);
        }
    });
    let [Ok(block)] = produced[..] else { panic!("expected one produced block: {produced:?}") };
    assert!(block.payload.is_none(), "built on the bid");
}

#[cfg(feature = "ef_tests")]
const FIXTURE_BLOCK_VALUE: u128 = 1_000_000_000;

#[cfg(feature = "ef_tests")]
fn payload_header_of(payload: &[u8]) -> Vec<u8> {
    use silver_beacon_state_data::Payload;
    use silver_common::ssz_view::{EXECUTION_PAYLOAD_HEADER_FIXED, ExecutionPayloadView};

    let roots = ssz_hash::PayloadRoots::of(Payload::new(payload).unwrap());
    let mut header = payload[..504].to_vec();
    header[436..440].copy_from_slice(&(EXECUTION_PAYLOAD_HEADER_FIXED as u32).to_le_bytes());
    header.extend_from_slice(&roots.transactions);
    header.extend_from_slice(&roots.withdrawals);
    header.extend_from_slice(&payload[512..528]);
    header.extend_from_slice(ExecutionPayloadView::extra_data(payload));
    header
}

/// The tile does not check the signature.
#[cfg(feature = "ef_tests")]
fn signed_builder_bid(
    header: &[u8],
    commitments: &[u8],
    requests: &[u8],
    value: [u8; 32],
) -> Vec<u8> {
    use silver_common::ssz_view::BUILDER_BID_FULU_FIXED;

    let commitments_at = BUILDER_BID_FULU_FIXED + header.len();
    let requests_at = commitments_at + commitments.len();
    let mut signed = 100u32.to_le_bytes().to_vec();
    signed.extend_from_slice(&[0; 96]);
    for offset in [BUILDER_BID_FULU_FIXED, commitments_at, requests_at] {
        signed.extend_from_slice(&(offset as u32).to_le_bytes());
    }
    signed.extend_from_slice(&value);
    signed.extend_from_slice(&[0; 48]);
    for part in [header, commitments, requests] {
        signed.extend_from_slice(part);
    }
    signed
}

/// The `PayloadFrame` the EL would answer with for `block_ssz`'s payload,
/// with placeholder cell proofs and blobs.
#[cfg(feature = "ef_tests")]
fn fixture_payload_frame(block_ssz: &[u8]) -> Vec<u8> {
    use silver_common::{
        PayloadFrame,
        ssz_view::{BYTES_PER_BLOB, BeaconBlockBodyFuluView},
    };

    let body = SignedBeaconBlockView::body(block_ssz);
    let field = |from: u32, to: usize| &body[from as usize..to];
    let execution_payload = field(
        BeaconBlockBodyFuluView::execution_payload_offset(body),
        BeaconBlockBodyFuluView::bls_to_execution_changes_offset(body) as usize,
    );
    let commitments = field(
        BeaconBlockBodyFuluView::blob_kzg_commitments_offset(body),
        BeaconBlockBodyFuluView::execution_requests_offset(body) as usize,
    );
    let requests = field(BeaconBlockBodyFuluView::execution_requests_offset(body), body.len());
    let blob_count = commitments.len() / BYTES_PER_KZG_COMMITMENT;
    assert_eq!(blob_count, 1, "fixture premise: one blob");

    let mut frame = vec![0; PayloadFrame::HEADER_LEN];
    PayloadFrame::write_header(
        &mut frame,
        execution_payload.len(),
        requests.len(),
        blob_count as u8,
        false,
        &wei_le(FIXTURE_BLOCK_VALUE),
    );
    frame.extend_from_slice(execution_payload);
    frame.extend_from_slice(commitments);
    frame.extend_from_slice(requests);
    frame.resize(frame.len() + blob_count * PayloadFrame::CELL_PROOFS_PER_BLOB_LEN, 0x11);
    frame.resize(frame.len() + blob_count * BYTES_PER_BLOB, 0x22);
    frame
}

#[cfg(feature = "ef_tests")]
fn fixture_proposal(tile: &BeaconStateTile, block_ssz: &[u8]) -> Proposal {
    use silver_common::ssz_view::BeaconBlockBodyFuluView;

    let body = SignedBeaconBlockView::body(block_ssz);
    Proposal {
        slot: SignedBeaconBlockView::slot(block_ssz),
        parent_root: tile.head_block_root(),
        randao_reveal: *BeaconBlockBodyFuluView::randao_reveal(body),
        graffiti: *BeaconBlockBodyFuluView::graffiti(body),
        bid_policy: BidPolicy::default(),
        builder_config_hash: None,
    }
}

#[cfg(feature = "ef_tests")]
#[test]
fn pooled_slashings_land_in_the_produced_block() {
    use silver_common::ssz_view::BeaconBlockBodyFuluView;

    let (pre_ssz, block_ssz, _) = sanity_fixture("one_blob");
    let state = BeaconState::from_checkpoint(&pre_ssz, &SpecConfig::mainnet(), &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, mut boundary, mut gossip, mut spine, mut adapter) =
        tile_for_production(slot, state, SpecConfig::mainnet());

    let head = tile.states.read_view(tile.canonical_state_id());
    let count = head.validators.count() as u64;
    let proposer = SignedBeaconBlockView::proposer_index(&block_ssz);
    let [equivocator, double_voter] = [1, 2].map(|i| (proposer + i) % count);
    let proposer_slashing = |offender: u64| {
        let mut proof = [0u8; PROPOSER_SLASHING_SIZE];
        for header in [0, 208] {
            proof[header..header + 8].copy_from_slice(&slot.to_le_bytes());
            proof[header + 8..header + 16].copy_from_slice(&offender.to_le_bytes());
        }
        proof[208 + 80] = 1;
        proof
    };
    let equivocation = proposer_slashing(equivocator);
    let epoch = slot / SLOTS_PER_EPOCH;
    // The proposer slashing runs first. The attester proof must exclude
    // both signers from fork choice but only penalise the other signer.
    let mut indices = [equivocator, double_voter];
    indices.sort_unstable();
    let voters = indices.map(|vi| vi as u32);
    let double_vote = wrap_attester_slashing(
        &build_ia_with_indices(epoch, 0xAA, &indices),
        &build_ia_with_indices(epoch, 0xBB, &indices),
    );
    tile.operation_pools.slashing_pool().insert_proposer_slashing(
        &equivocation,
        &head,
        &mut tile.events_producer,
    );
    tile.operation_pools.slashing_pool().insert_proposer_slashing(
        &proposer_slashing(count + 5),
        &head,
        &mut tile.events_producer,
    );
    tile.operation_pools.slashing_pool().insert_attester_slashing(
        &double_vote,
        &voters,
        &head,
        &mut tile.events_producer,
    );

    let (block, _) =
        produce_fixture_block(&mut tile, &mut boundary, &mut spine, &mut adapter, &block_ssz);

    let header = tile.events_producer.read_buffer(block.header).unwrap();
    let body = &header[12 + 84..];
    let field = |from: u32, to: u32| &body[from as usize..to as usize];
    let proposer_slashings = field(
        BeaconBlockBodyFuluView::proposer_slashings_offset(body),
        BeaconBlockBodyFuluView::attester_slashings_offset(body),
    );
    let attester_slashings = field(
        BeaconBlockBodyFuluView::attester_slashings_offset(body),
        BeaconBlockBodyFuluView::attestations_offset(body),
    );
    assert_eq!(proposer_slashings, equivocation, "the unknown offender is filtered out");
    assert_eq!(attester_slashings, [&4u32.to_le_bytes()[..], &double_vote].concat());

    let post_state = *tile.block_production.state_ids_mut().next().unwrap();
    let validators = tile.states.read_view(post_state).validators;
    assert!(validators.is_slashed(equivocator as usize));
    assert!(validators.is_slashed(double_voter as usize));

    let pre_state = tile.states.read_view(tile.canonical_state_id());
    let whistleblower_rewards: u64 = [equivocator, double_voter]
        .map(|vi| pre_state.validators.effective_balance(vi as usize) / 4096)
        .iter()
        .sum();
    assert_eq!(consensus_value_gwei(&block), whistleblower_rewards);

    let parent = tile.head_block_root();
    let target = VoteTarget {
        block_root: parent,
        target_epoch: epoch,
        attestation_slot: slot - 1,
        payload_present: false,
    };
    tile.fork_choice.record_votes(&target, &voters, count as usize);
    let weight = voted_weight(&mut tile, parent);
    assert!(weight > 0);
    let root = stage_produced_block(&mut tile, &mut gossip, &mut adapter, &block, &block_ssz);
    assert_eq!(voted_weight(&mut tile, parent), weight, "no exclusions before import");
    tile.handle_data_columns_available(root, slot, &mut adapter.producers);
    assert_eq!(node_weight(&tile, parent), node_weight(&tile, root), "both votes removed");

    let later =
        VoteTarget { target_epoch: epoch + 1, attestation_slot: slot + SLOTS_PER_EPOCH, ..target };
    tile.fork_choice.record_votes(&later, &voters, count as usize);
    assert_eq!(voted_weight(&mut tile, parent), node_weight(&tile, root), "both remain excluded");
}

/// The produced block's `consensus_block_value`, which is a whole number of
/// gwei.
#[cfg(feature = "ef_tests")]
fn consensus_value_gwei(block: &ProducedBlock) -> u64 {
    let wei = u128::from_le_bytes(block.consensus_block_value[..16].try_into().unwrap());
    assert_eq!(block.consensus_block_value[16..], [0; 16]);
    assert_eq!(wei % 1_000_000_000, 0);
    (wei / 1_000_000_000) as u64
}

#[cfg(feature = "ef_tests")]
#[test]
fn pooled_sync_messages_land_in_the_produced_block() {
    use blst::min_pk::{AggregateSignature, Signature};
    use silver_beacon_state_data::SyncSubcommittee;
    use silver_common::ssz_view::BeaconBlockBodyFuluView;
    use silver_ssz::block_body::EMPTY_SYNC_AGGREGATE;

    let (pre_ssz, block_ssz, _) = sanity_fixture("one_blob");
    let state = BeaconState::from_checkpoint(&pre_ssz, &SpecConfig::mainnet(), &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, mut boundary, _gossip, mut spine, mut adapter) =
        tile_for_production(slot, state, SpecConfig::mainnet());

    let head = tile.states.read_view(tile.canonical_state_id());
    let committee = SyncSubcommittee::of(&head, slot - 1, 1);
    let participant = committee.validator_at(3, &head.validators).unwrap();
    let positions = committee.positions(participant, &head.validators);
    let balance_before = head.balances.get(participant);
    let signature = Signature::from_bytes(&test_signing::sign(0, &[0xCD; 32])).unwrap();
    let parent_root = tile.head_block_root();
    tile.vote_pools.sync_contributions.insert_verified(
        slot - 1,
        1,
        parent_root,
        &positions,
        &signature,
    );
    tile.vote_pools.sync_contributions.insert_verified(
        slot - 1,
        2,
        [0xBC; 32],
        &positions,
        &signature,
    );

    let (block, _) =
        produce_fixture_block(&mut tile, &mut boundary, &mut spine, &mut adapter, &block_ssz);

    let header = tile.events_producer.read_buffer(block.header).unwrap();
    let sync_aggregate = BeaconBlockBodyFuluView::sync_aggregate(&header[12 + 84..]);
    let mut expected = EMPTY_SYNC_AGGREGATE;
    for (word, bytes) in positions.iter().zip(expected[16..32].as_chunks_mut().0) {
        *bytes = word.to_le_bytes();
    }
    let copies = positions.iter().map(|word| word.count_ones()).sum::<u32>();
    let copies = vec![&signature; copies as usize];
    let expected_signature = AggregateSignature::aggregate(&copies, false).unwrap();
    expected[64..].copy_from_slice(&expected_signature.to_signature().to_bytes());
    assert_eq!(sync_aggregate, &expected, "only the parent's messages are packed");

    let post_state = *tile.block_production.state_ids_mut().next().unwrap();
    let balance_after = tile.states.read_view(post_state).balances.get(participant);
    assert!(balance_after > balance_before, "{balance_after} <= {balance_before}");
    assert!(consensus_value_gwei(&block) > 0, "the aggregate pays the proposer");
}

/// Every member of the parent slot's first committee but one attests the
/// parent, singly. The packed attestation carries their bits and verifies
/// against the parent state. A larger vote with the wrong source is left out.
#[cfg(feature = "ef_tests")]
#[test]
fn pooled_attestations_land_in_the_produced_block() {
    use silver_common::ssz_view::BeaconBlockBodyFuluView;

    let (pre_ssz, block_ssz, _) = sanity_fixture("one_blob");
    let state = BeaconState::from_checkpoint(&pre_ssz, &SpecConfig::mainnet(), &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, mut boundary, mut gossip, mut spine, mut adapter) =
        tile_for_production(slot, state, SpecConfig::mainnet());

    let parent = tile.canonical_state_id();
    let parent_root = tile.head_block_root();
    let (att_slot, epoch) = (slot - 1, slot / SLOTS_PER_EPOCH);
    assert_eq!(att_slot / SLOTS_PER_EPOCH, epoch, "fixture premise: one epoch");
    let (view, shuffling) = tile.states.shuffling(parent, epoch);
    assert_eq!(
        fixture_secret_key(0).sk_to_pk().to_bytes(),
        *view.validators.pubkey(0),
        "fixture premise: spec test keys"
    );
    let committee = shuffling.committee(att_slot, 0).to_vec();
    assert!(committee.len() > 1, "fixture premise: a committee to leave one out of");

    let mut data = [0u8; ATTESTATION_DATA_SIZE];
    let justified = view.epoch.state().current_justified_checkpoint;
    let epoch_start = epoch * SLOTS_PER_EPOCH;
    let target_root = if epoch_start < view.slot.slot_number() {
        view.block_roots.at_slot(epoch_start)
    } else {
        parent_root
    };
    data[0..8].copy_from_slice(&att_slot.to_le_bytes());
    data[16..48].copy_from_slice(&parent_root);
    data[48..56].copy_from_slice(&justified.epoch.to_le_bytes());
    data[56..88].copy_from_slice(&justified.root);
    data[88..96].copy_from_slice(&epoch.to_le_bytes());
    data[96..128].copy_from_slice(&target_root);
    let data_root = ssz_hash::hash_attestation_data(&data);
    let domain = bls::compute_domain(
        bls::DOMAIN_BEACON_ATTESTER,
        view.epoch.fork_version_at(epoch),
        &view.imm.genesis_validators_root,
    );
    let signing_root = bls::compute_signing_root(&data_root, &domain);
    let attesters = &committee[1..];
    for (position, &vi) in committee.iter().enumerate().skip(1) {
        let signature = fixture_secret_key(vi as usize).sign(&signing_root, bls::DST, &[]);
        let mut single = [0u8; SINGLE_ATT_SIZE];
        single[8..16].copy_from_slice(&(vi as u64).to_le_bytes());
        single[16..144].copy_from_slice(&data);
        single[144..].copy_from_slice(&signature.to_bytes());
        let verified = bls::VerifiedSingleAttestation { data_root, signature };
        tile.vote_pools.attestations.pool_single(&single, position, committee.len(), &verified);
    }

    let mut wrong_source = data;
    wrong_source[56] ^= 1;
    let data_root = ssz_hash::hash_attestation_data(&wrong_source);
    for position in 0..committee.len() {
        let mut single = [0u8; SINGLE_ATT_SIZE];
        single[16..144].copy_from_slice(&wrong_source);
        let signature = fixture_secret_key(0).sign(&signing_root, bls::DST, &[]);
        let verified = bls::VerifiedSingleAttestation { data_root, signature };
        tile.vote_pools.attestations.pool_single(&single, position, committee.len(), &verified);
    }

    let (block, _) =
        produce_fixture_block(&mut tile, &mut boundary, &mut spine, &mut adapter, &block_ssz);

    let header = tile.events_producer.read_buffer(block.header).unwrap();
    let body = &header[12 + 84..];
    let attestations = &body[BeaconBlockBodyFuluView::attestations_offset(body) as usize..
        BeaconBlockBodyFuluView::deposits_offset(body) as usize];
    let attestation = &attestations[4..];
    assert_eq!(&attestations[..4], &4u32.to_le_bytes(), "one attestation");
    assert_eq!(AttestationView::data(attestation).as_bytes(), &data, "not the wrong source");
    assert_eq!(bitvector_word(AttestationView::committee_bits(attestation)), 1);

    let (view, shufflings) = tile.states.shufflings(parent);
    let shuffling = shufflings.for_block(&view, epoch).unwrap();
    let mut sigs = bls::SigBatch::new();
    stf::collect_sigs_attestations(
        view.imm,
        &view.epoch,
        &view.validators,
        attestations,
        slot,
        &shuffling,
        &mut sigs,
    )
    .unwrap();
    assert!(sigs.verify_all(), "the packed signature verifies");

    let post_state = *tile.block_production.state_ids_mut().next().unwrap();
    let post_state = tile.states.read_view(post_state);
    assert_eq!(post_state.current_participation.get(committee[0] as usize), 0);
    for &vi in attesters {
        assert_ne!(post_state.current_participation.get(vi as usize), 0, "validator {vi}");
    }
    assert!(consensus_value_gwei(&block) > 0, "the attestation pays the proposer");

    let validators = tile.states.read_view(parent).validators;
    let attesting_balance: u64 =
        attesters.iter().map(|&vi| validators.effective_balance(vi as usize)).sum();
    let root = stage_produced_block(&mut tile, &mut gossip, &mut adapter, &block, &block_ssz);
    assert_eq!(voted_weight(&mut tile, parent_root), 0, "still awaiting columns");
    tile.handle_data_columns_available(root, slot, &mut adapter.producers);
    // The child and parent both carry any proposer boost.
    assert_eq!(node_weight(&tile, parent_root) - node_weight(&tile, root), attesting_balance);
}

#[cfg(feature = "ef_tests")]
#[test]
fn operations_the_block_rejects_are_dropped_not_the_block() {
    use silver_common::ssz_view::{BeaconBlockBodyFuluView, SIGNED_VOLUNTARY_EXIT_SIZE};

    let (pre_ssz, block_ssz, _) = sanity_fixture("one_blob");
    let state = BeaconState::from_checkpoint(&pre_ssz, &SpecConfig::mainnet(), &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, mut boundary, _gossip, _spine, _adapter) =
        tile_for_production(slot, state, SpecConfig::mainnet());
    let (_, payload) = publish_block_bytes(&mut boundary, &fixture_payload_frame(&block_ssz));
    let exit = [0; SIGNED_VOLUNTARY_EXIT_SIZE];
    let operations = BodyOperations { voluntary_exits: &exit, ..BodyOperations::NONE };

    let proposal = fixture_proposal(&tile, &block_ssz);
    let block =
        build_on_local(&mut tile, &proposal, payload, operations).expect("built without the exit");

    let header = tile.events_producer.read_buffer(block.header).unwrap();
    let body_fixed = &header[12 + 84..];
    assert_eq!(
        BeaconBlockBodyFuluView::voluntary_exits_offset(body_fixed),
        BeaconBlockBodyFuluView::execution_payload_offset(body_fixed),
        "the exit is left out"
    );
}

/// Exits and BLS changes accepted on gossip land in the produced block, minus
/// the exit of a validator the same block slashes.
#[cfg(feature = "ef_tests")]
#[test]
fn pooled_exits_and_bls_changes_land_in_the_produced_block() {
    use silver_common::ssz_view::{
        BeaconBlockBodyFuluView, SIGNED_BLS_CHANGE_SIZE, SIGNED_VOLUNTARY_EXIT_SIZE,
    };

    let (pre_ssz, block_ssz, _) = sanity_fixture("one_blob");
    // The fixture sits in its first epochs; exits need no seasoning here.
    let spec = SpecConfig { shard_committee_period: 0, ..SpecConfig::mainnet() };
    let state = BeaconState::from_checkpoint(&pre_ssz, &spec, &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, mut boundary, _gossip, mut spine, mut adapter) =
        tile_for_production(slot, state, spec);

    let head = tile.states.read_view(tile.canonical_state_id());
    let count = head.validators.count() as u64;
    let proposer = SignedBeaconBlockView::proposer_index(&block_ssz);
    let [exiter, slashed_exiter] = [1, 2].map(|i| (proposer + i) % count);
    let changer = (3..count)
        .map(|i| (proposer + i) % count)
        .find(|&vi| head.validators.credentials(vi as usize).0[0] == 0x00)
        .expect("fixture premise: a validator with BLS credentials");
    let (genesis_validators_root, capella_fork_version, genesis_fork_version) = (
        head.imm.genesis_validators_root,
        head.imm.capella_fork_version,
        head.imm.genesis_fork_version,
    );
    let sign = |key: usize, object_root: B256, domain_type, version| {
        let domain = bls::compute_domain(domain_type, version, &genesis_validators_root);
        let signing_root = bls::compute_signing_root(&object_root, &domain);
        fixture_secret_key(key).sign(&signing_root, bls::DST, &[]).to_bytes()
    };
    let exit = |vi: u64| {
        let mut buf = [0u8; SIGNED_VOLUNTARY_EXIT_SIZE];
        buf[8..16].copy_from_slice(&vi.to_le_bytes());
        let root = ssz_hash::hash_tree_root_voluntary_exit(0, vi);
        buf[16..].copy_from_slice(&sign(
            vi as usize,
            root,
            bls::DOMAIN_VOLUNTARY_EXIT,
            capella_fork_version,
        ));
        buf
    };
    let mut change = [0u8; SIGNED_BLS_CHANGE_SIZE];
    // Mock genesis commits validator `i` to withdrawal key `8191 - i`.
    let withdrawal_key = 32 * 256 - 1 - changer as usize;
    let from_pubkey = fixture_secret_key(withdrawal_key).sk_to_pk().to_bytes();
    change[0..8].copy_from_slice(&changer.to_le_bytes());
    change[8..56].copy_from_slice(&from_pubkey);
    change[56..76].copy_from_slice(&[0x42; 20]);
    let root = ssz_hash::hash_tree_root_bls_change(changer, &from_pubkey, &[0x42; 20]);
    change[76..].copy_from_slice(&sign(
        withdrawal_key,
        root,
        bls::DOMAIN_BLS_TO_EXECUTION_CHANGE,
        genesis_fork_version,
    ));

    let kept_exit = exit(exiter);
    assert_eq!(tile.handle_voluntary_exit(&kept_exit), Feedback::Accept);
    assert_eq!(tile.handle_voluntary_exit(&exit(slashed_exiter)), Feedback::Accept);
    assert_eq!(tile.handle_bls_to_execution_change(&change), Feedback::Accept);
    let mut equivocation = [0u8; PROPOSER_SLASHING_SIZE];
    for header in [0, 208] {
        equivocation[header..header + 8].copy_from_slice(&slot.to_le_bytes());
        equivocation[header + 8..header + 16].copy_from_slice(&slashed_exiter.to_le_bytes());
    }
    equivocation[208 + 80] = 1;
    let head = tile.states.read_view(tile.canonical_state_id());
    tile.operation_pools.slashing_pool().insert_proposer_slashing(
        &equivocation,
        &head,
        &mut tile.events_producer,
    );

    let (block, _) =
        produce_fixture_block(&mut tile, &mut boundary, &mut spine, &mut adapter, &block_ssz);

    let header = tile.events_producer.read_buffer(block.header).unwrap();
    let body = &header[12 + 84..];
    let field = |from: u32, to: u32| &body[from as usize..to as usize];
    let proposer_slashings = field(
        BeaconBlockBodyFuluView::proposer_slashings_offset(body),
        BeaconBlockBodyFuluView::attester_slashings_offset(body),
    );
    let exits = field(
        BeaconBlockBodyFuluView::voluntary_exits_offset(body),
        BeaconBlockBodyFuluView::execution_payload_offset(body),
    );
    // The header buffer stops at the payload and carries the changes after it.
    let bls_changes = &header[block.payload_at as usize..];
    assert_eq!(proposer_slashings, equivocation);
    assert_eq!(exits, kept_exit, "the slashed validator's exit is left out");
    assert_eq!(bls_changes, change);

    let post_state = *tile.block_production.state_ids_mut().next().unwrap();
    let validators = tile.states.read_view(post_state).validators;
    assert_ne!(validators.exit_epoch(exiter as usize), u64::MAX);
    assert_eq!(validators.credentials(changer as usize).0[0], 0x01);
}

/// Fulu applies no parent payload before the body, so an exit the block
/// rejects is not retried alone: the block is rebuilt without any operation.
#[cfg(feature = "ef_tests")]
#[test]
fn fulu_block_rejecting_an_exit_drops_every_operation() {
    use silver_common::ssz_view::{
        BeaconBlockBodyFuluView, PROPOSER_SLASHING_SIZE, SIGNED_VOLUNTARY_EXIT_SIZE,
    };

    let (pre_ssz, block_ssz, _) = sanity_fixture("one_blob");
    let state = BeaconState::from_checkpoint(&pre_ssz, &SpecConfig::mainnet(), &[]).unwrap();
    let slot = SignedBeaconBlockView::slot(&block_ssz);
    let (mut tile, mut boundary, _gossip, _spine, _adapter) =
        tile_for_production(slot, state, SpecConfig::mainnet());
    let (_, payload) = publish_block_bytes(&mut boundary, &fixture_payload_frame(&block_ssz));

    // Two signed headers of validator 1 for one slot, differing in body.
    let offender = 1;
    let view = tile.states.read_view(tile.canonical_state_id());
    let domain = bls::compute_domain(
        bls::DOMAIN_BEACON_PROPOSER,
        view.epoch.fork_version_at(slot / SLOTS_PER_EPOCH),
        &view.imm.genesis_validators_root,
    );
    let mut slashing = [0u8; PROPOSER_SLASHING_SIZE];
    for (i, body_root) in [[1u8; 32], [2u8; 32]].into_iter().enumerate() {
        let header =
            BeaconBlockHeader { slot, proposer_index: offender, body_root, ..Default::default() };
        let root = hash_tree_root_block_header(&header);
        let signing_root = bls::compute_signing_root(&root, &domain);
        let signature = fixture_secret_key(offender as usize).sign(&signing_root, bls::DST, &[]);
        let signed = &mut slashing[i * 208..(i + 1) * 208];
        signed[0..8].copy_from_slice(&slot.to_le_bytes());
        signed[8..16].copy_from_slice(&offender.to_le_bytes());
        signed[80..112].copy_from_slice(&body_root);
        signed[112..].copy_from_slice(&signature.to_bytes());
    }
    let exit = [0; SIGNED_VOLUNTARY_EXIT_SIZE];
    let operations = BodyOperations {
        proposer_slashings: &slashing,
        voluntary_exits: &exit,
        ..BodyOperations::NONE
    };

    let proposal = fixture_proposal(&tile, &block_ssz);
    let block =
        build_on_local(&mut tile, &proposal, payload, operations).expect("built without the exit");

    let header = tile.events_producer.read_buffer(block.header).unwrap();
    let body = &header[12 + 84..];
    let slashings = BeaconBlockBodyFuluView::proposer_slashings_offset(body)..
        BeaconBlockBodyFuluView::attester_slashings_offset(body);
    assert!(slashings.is_empty(), "the valid slashing goes too");
    assert_eq!(
        BeaconBlockBodyFuluView::voluntary_exits_offset(body),
        BeaconBlockBodyFuluView::execution_payload_offset(body),
        "the exit is left out"
    );
}

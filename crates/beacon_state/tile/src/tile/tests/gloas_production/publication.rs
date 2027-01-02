use silver_common::{
    BroadcastValidation, LocalGossipFailure, ProposedPayload, routes,
    ssz_view::SignedExecutionPayloadEnvelopeView, typed,
};

use super::*;
use crate::{error::EnvelopeError, tile::gossip::MIN_TRANSACTION_GAS};

impl ProductionRig {
    fn self_build_for_publication(blobs: u8) -> (Self, Vec<u8>, Vec<u8>) {
        let (mut rig, signed_block, signed, frame) = Self::self_build_unimported(blobs);
        rig.import_block(&signed_block);
        (rig, signed, frame)
    }

    /// The signed block and its signed envelope, the block not yet imported.
    fn self_build_unimported(blobs: u8) -> (Self, Vec<u8>, Vec<u8>, Vec<u8>) {
        let mut rig = Self::new("empty_block_transition");
        rig.tile.sync_target = SyncUpdate::Following;
        let attrs = rig.start(1);
        let frame = rig.payload(attrs, 1, false, blobs);
        rig.respond(attrs.id, &frame);
        let built = rig.one_block(1);
        let block = rig.tile.events_producer.read_buffer(built.header).unwrap().to_vec();
        let root =
            *ExecutionPayloadEnvelopeView::beacon_block_root(&built.envelope_header.unwrap());
        let proposer = u64::from_le_bytes(block[8..16].try_into().unwrap()) as usize;
        let view = rig.tile.state.read_view(rig.tile.canonical_state_id());
        let domain = bls::compute_domain(
            bls::DOMAIN_BEACON_PROPOSER,
            rig.tile.spec.fork_version_at(rig.proposal.slot / SLOTS_PER_EPOCH),
            &view.imm.genesis_validators_root,
        );
        let signature = fixture_secret_key(proposer)
            .sign(&bls::compute_signing_root(&root, &domain), bls::DST, &[])
            .to_bytes();
        let mut signed_block = 100u32.to_le_bytes().to_vec();
        signed_block.extend_from_slice(&signature);
        signed_block.extend_from_slice(&block);
        let payload = PayloadFrame::parse(&frame).unwrap();
        let mut signed = vec![0; 100];
        signed[..4].copy_from_slice(&100u32.to_le_bytes());
        signed.extend_from_slice(&built.envelope_header.unwrap());
        signed.extend_from_slice(payload.execution_payload);
        signed.extend_from_slice(payload.execution_requests);
        rig.sign_envelope_as(&mut signed, proposer);
        rig.sink.consume(|_: BeaconStateEvent, _| {});
        rig.sink.consume(|_: BeaconApiRequest, _| {});
        rig.sink.consume(|_: BeaconApiResponse, _| {});
        engine_requests(&mut rig.sink);
        (rig, signed_block, signed, frame)
    }

    fn import_block(&mut self, signed_block: &[u8]) {
        let (_, read) = publish_block_bytes(&mut self.gossip, signed_block);
        let acquired = self.tile.reader.acquire_in::<routes::PersistCaches>(read);
        let feedback = self.tile.apply_block(
            signed_block,
            &acquired,
            BlockSource::Gossip,
            false,
            &mut self.adapter.producers,
            |_, _| {},
        );
        assert!(matches!(feedback, Feedback::BlockImported(_)), "{feedback:?}");
        self.sink.consume(|_: BeaconStateEvent, _| {});
        self.sink.consume(|_: BeaconApiRequest, _| {});
        self.sink.consume(|_: BeaconApiResponse, _| {});
        engine_requests(&mut self.sink);
    }

    /// Signs with validator `signer`'s fixture key at the proposal's slot,
    /// without reading the envelope's block, which may be unknown.
    fn sign_envelope_as(&self, signed: &mut [u8], signer: usize) {
        let envelope = SignedExecutionPayloadEnvelopeView::message(signed);
        let view = self.tile.state.read_view(self.tile.canonical_state_id());
        let domain = bls::compute_domain(
            bls::DOMAIN_BEACON_BUILDER,
            self.tile.spec.fork_version_at(self.proposal.slot / SLOTS_PER_EPOCH),
            &view.imm.genesis_validators_root,
        );
        let signing_root = bls::compute_signing_root(
            &ExecutionPayloadEnvelopeView::hash_tree_root(envelope),
            &domain,
        );
        let signature = fixture_secret_key(signer).sign(&signing_root, bls::DST, &[]).to_bytes();
        signed[4..100].copy_from_slice(&signature);
    }

    fn sign_envelope(&self, signed: &mut [u8]) {
        let envelope = SignedExecutionPayloadEnvelopeView::message(signed);
        let root = ExecutionPayloadEnvelopeView::beacon_block_root(envelope);
        let node = self.tile.fork_choice.node(self.tile.fork_choice.find_node_idx(root).unwrap());
        let view = self.tile.state.read_view(node.state_id);
        let domain = bls::compute_domain(
            bls::DOMAIN_BEACON_BUILDER,
            view.epoch.fork_version_at(view.slot.current_epoch()),
            &view.imm.genesis_validators_root,
        );
        let signing_root = bls::compute_signing_root(
            &ExecutionPayloadEnvelopeView::hash_tree_root(envelope),
            &domain,
        );
        let signature =
            fixture_secret_key(view.slot.state().latest_block_header.proposer_index as usize)
                .sign(&signing_root, bls::DST, &[])
                .to_bytes();
        signed[4..100].copy_from_slice(&signature);
    }

    fn submit_envelope(
        &mut self,
        bytes: &[u8],
        included: bool,
        validation: BroadcastValidation,
    ) -> Vec<ProposedPayload> {
        let (_, read) = publish_block_bytes(&mut self.boundary, bytes);
        self.tile.publish_payload_envelope(
            42,
            read,
            included,
            validation,
            &mut self.adapter.producers,
        );
        let mut proposals = Vec::new();
        self.sink.consume(|event: BeaconStateEvent, _| {
            if let BeaconStateEvent::ProposedPayload(proposal) = event {
                proposals.push(proposal);
            }
        });
        proposals
    }

    fn publication_result(&mut self) -> Vec<Result<(), LocalGossipFailure>> {
        let mut results = Vec::new();
        self.sink.consume(|response: BeaconApiResponse, _| {
            if let BeaconApiResponse::LocalGossipResponse { request_id: 42, response, .. } =
                response
            {
                results.push(response);
            }
        });
        results
    }
}

fn contents(signed: &[u8], frame: &[u8]) -> Vec<u8> {
    let frame = PayloadFrame::parse(frame).unwrap();
    let proofs_at = 12 + signed.len();
    let blobs_at = proofs_at + frame.cell_proofs.len();
    let mut contents = [12, proofs_at, blobs_at].map(|n| (n as u32).to_le_bytes()).concat();
    contents.extend_from_slice(signed);
    contents.extend_from_slice(frame.cell_proofs);
    contents.extend_from_slice(frame.blobs);
    contents
}

#[test]
fn cached_payload_reaches_columns_only_after_signature_and_block_validation() {
    let (mut rig, signed, _) = ProductionRig::self_build_for_publication(1);
    let mut bad_signature = signed.clone();
    bad_signature[4..100].fill(0);
    assert!(rig.submit_envelope(&bad_signature, false, BroadcastValidation::Consensus).is_empty());
    assert_eq!(rig.publication_result(), [Err(LocalGossipFailure::Invalid)]);
    let proposals = rig.submit_envelope(&signed, false, BroadcastValidation::Consensus);
    let [proposal] = proposals[..] else { panic!("one verified payload") };
    assert!(proposal.payload.is_some());
    assert_eq!(rig.tile.events_producer.read_buffer(proposal.ssz).unwrap(), signed);
    assert_eq!(rig.tile.events_producer.read_buffer(proposal.commitments).unwrap(), [0x33; 48]);
    assert!(rig.publication_result().is_empty(), "KZG and broadcast are pending");
    assert!(engine_requests(&mut rig.sink).is_empty(), "columns precede EL submission");
}

#[test]
fn stateless_publication_works_without_the_local_payload_cache() {
    let (mut rig, signed, frame) = ProductionRig::self_build_for_publication(1);
    rig.tile.block_production = BlockProduction::new(Duration::from_millis(500));
    assert!(rig.submit_envelope(&signed, false, BroadcastValidation::Consensus).is_empty());
    assert_eq!(rig.publication_result(), [Err(LocalGossipFailure::Unverifiable)]);
    let proposals =
        rig.submit_envelope(&contents(&signed, &frame), true, BroadcastValidation::Consensus);
    let [proposal] = proposals[..] else { panic!("one stateless payload") };
    assert!(proposal.payload.is_none());
    assert!(rig.publication_result().is_empty());
}

#[test]
fn stateful_publication_requires_the_exact_cached_payload() {
    let (mut rig, mut signed, _) = ProductionRig::self_build_for_publication(1);
    signed[180 + 32] ^= 1;
    rig.sign_envelope(&mut signed);
    assert!(rig.submit_envelope(&signed, false, BroadcastValidation::Consensus).is_empty());
    assert_eq!(rig.publication_result(), [Err(LocalGossipFailure::Invalid)]);
}

#[test]
fn blobless_envelope_reaches_engine_and_storage_through_gossip() {
    let (mut rig, signed, _) = ProductionRig::self_build_for_publication(0);
    assert!(rig.submit_envelope(&signed, false, BroadcastValidation::Consensus).is_empty());
    assert!(rig.publication_result().is_empty());
    let mut requests = Vec::new();
    rig.sink.consume(|request: BeaconApiRequest, _| requests.push(request));
    let [
        BeaconApiRequest::LocalGossip {
            request_id: 42,
            topic: GossipTopic::ExecutionPayload,
            ssz,
            validation: BroadcastValidation::Gossip,
        },
    ] = requests[..]
    else {
        panic!("release signed envelope")
    };
    assert_eq!(rig.tile.events_producer.read_buffer(ssz).unwrap(), signed);
    let (_, read) = publish_block_bytes(&mut rig.gossip, &signed);
    let acquired = rig.tile.reader.acquire_in::<routes::EnvelopeCaches>(read);
    let feedback = rig.tile.handle_execution_payload_envelope(
        acquired,
        &signed,
        BlockSource::Gossip,
        &mut rig.adapter.producers,
    );
    assert_eq!(feedback, Feedback::Accept);
    assert!(matches!(engine_requests(&mut rig.sink).as_slice(), [EngineReq::NewPayloadEnvelope(
        _
    )]));
    let root = *ExecutionPayloadEnvelopeView::beacon_block_root(
        SignedExecutionPayloadEnvelopeView::message(&signed),
    );
    rig.new_payload_verdict(root, PayloadValidationStatus::Valid);
    assert_eq!(rig.available_envelopes(), [signed]);
}

#[test]
fn stateless_publication_rejects_a_blob_count_different_from_the_bid() {
    let (mut rig, signed, _) = ProductionRig::self_build_for_publication(1);
    let end = 12 + signed.len();
    let mut body = [12, end, end].map(|n| (n as u32).to_le_bytes()).concat();
    body.extend_from_slice(&signed);
    assert!(rig.submit_envelope(&body, true, BroadcastValidation::Consensus).is_empty());
    assert_eq!(rig.publication_result(), [Err(LocalGossipFailure::Invalid)]);
}

#[test]
fn withdrawal_mismatch_is_never_broadcast() {
    let (mut rig, signed, frame) = ProductionRig::self_build_for_publication(0);
    let message = SignedExecutionPayloadEnvelopeView::message(&signed);
    let payload = ExecutionPayloadEnvelopeView::payload(message);
    let mut modified = payload.to_vec();
    modified.extend_from_slice(&[0x11; 44]);
    let end = modified.len() as u32;
    modified[528..532].copy_from_slice(&end.to_le_bytes());
    let mut signed = signed[..180].to_vec();
    signed[104..108].copy_from_slice(&(80 + end).to_le_bytes());
    signed.extend_from_slice(&modified);
    signed.extend_from_slice(&EMPTY_EXECUTION_REQUESTS);
    rig.sign_envelope(&mut signed);
    let body = contents(&signed, &frame);
    assert!(rig.submit_envelope(&body, true, BroadcastValidation::Consensus).is_empty());
    assert_eq!(rig.publication_result(), [Err(LocalGossipFailure::Invalid)]);
    assert!(rig.submit_envelope(&body, true, BroadcastValidation::Gossip).is_empty());
    assert_eq!(rig.publication_result(), [Err(LocalGossipFailure::Invalid)]);
}

#[test]
fn equivocation_check_refuses_a_second_block_from_the_same_proposer() {
    let (mut rig, signed, frame) = ProductionRig::self_build_for_publication(0);
    let root = ExecutionPayloadEnvelopeView::beacon_block_root(
        SignedExecutionPayloadEnvelopeView::message(&signed),
    );
    let idx = rig.tile.fork_choice.find_node_idx(root).unwrap();
    let mut other = rig.tile.fork_choice.node(idx).clone();
    other.block_root = [0x9a; 32];
    rig.tile.fork_choice.nodes.push(other);
    assert!(
        rig.submit_envelope(
            &contents(&signed, &frame),
            true,
            BroadcastValidation::ConsensusAndEquivocation
        )
        .is_empty()
    );
    assert_eq!(rig.publication_result(), [Err(LocalGossipFailure::ConflictingProposal)]);
}

#[test]
fn envelope_for_an_unknown_block_is_never_released() {
    let (mut rig, mut signed, _) = ProductionRig::self_build_for_publication(0);
    signed[116..148].fill(0xff);
    assert!(rig.submit_envelope(&signed, false, BroadcastValidation::Consensus).is_empty());
    assert_eq!(rig.publication_result(), [Err(LocalGossipFailure::Unverifiable)]);
    rig.sink.consume(|_: BeaconApiRequest, _| panic!("unknown block cannot release a payload"));
}

impl ProductionRig {
    fn gossip_envelope(&mut self, signed: &[u8]) -> Feedback {
        self.receive_envelope(signed, BlockSource::Gossip)
    }

    fn rpc_envelope(&mut self, signed: &[u8]) -> Feedback {
        self.receive_envelope(signed, BlockSource::Rpc)
    }

    fn receive_envelope(&mut self, signed: &[u8], source: BlockSource) -> Feedback {
        let (_, read) = publish_block_bytes(&mut self.gossip, signed);
        let acquired = self.tile.reader.acquire_in::<routes::EnvelopeCaches>(read);
        self.tile.handle_execution_payload_envelope(
            acquired,
            signed,
            source,
            &mut self.adapter.producers,
        )
    }

    /// The same envelope with a body the committed block hash does not cover.
    fn forge_body(&self, signed: &[u8]) -> Vec<u8> {
        let mut forged = signed.to_vec();
        let fee_recipient = 180 + 32;
        forged[fee_recipient] ^= 1;
        self.sign_envelope(&mut forged);
        forged
    }

    fn available_envelopes(&mut self) -> Vec<Vec<u8>> {
        let mut available = Vec::new();
        self.sink.consume(|event: BeaconStateEvent, _| {
            if let BeaconStateEvent::EnvelopeAvailable { ssz, .. } = event {
                available.push(ssz);
            }
        });
        let mut engine = typed::Reader::<routes::Engine>::new(*self.tile.reader.table());
        engine.open().unwrap();
        available.into_iter().map(|ssz| engine.acquire(ssz).buffer().unwrap().0.to_vec()).collect()
    }

    fn sync_needs(&mut self) -> Vec<SyncNeed> {
        let mut needs = Vec::new();
        self.sink.consume(|need: SyncNeed, _| needs.push(need));
        needs
    }

    fn new_payload_verdict(&mut self, block_root: B256, status: PayloadValidationStatus) {
        self.engine_verdict(EngineNewPayloadResp { block_root, status, latest_valid_hash: None });
    }

    /// The EL hashed the body correctly and its execution failed.
    fn execution_failure(&mut self, block_root: B256, latest_valid_hash: B256) {
        self.engine_verdict(EngineNewPayloadResp {
            block_root,
            status: PayloadValidationStatus::Invalid,
            latest_valid_hash: Some(latest_valid_hash),
        });
    }

    fn engine_verdict(&mut self, verdict: EngineNewPayloadResp) {
        self.tile
            .handle_engine_response(EngineResp::NewPayload(verdict), &mut self.adapter.producers);
    }
}

/// Spec #5770: gossip recomputes the block hash, so a signer's second body
/// under the committed hash is rejected before the EL sees it.
#[test]
fn gossip_rejects_a_body_that_does_not_hash_to_its_block_hash() {
    let (mut rig, signed, _) = ProductionRig::self_build_for_publication(0);
    let forged = rig.forge_body(&signed);

    assert!(matches!(rig.gossip_envelope(&forged), Feedback::Reject { .. }));
    assert!(engine_requests(&mut rig.sink).is_empty());
    assert_eq!(rig.gossip_envelope(&signed), Feedback::Accept);
}

/// RPC copies skip the block-hash check, so a signer's second body under the
/// committed hash can reach the EL. The EL's rejection of it must not shut
/// out the real payload, whatever latest valid hash it names: some ELs
/// execute before they check the block hash.
#[test]
fn envelope_the_el_rejects_does_not_shut_out_the_real_one() {
    for latest_valid_hash in [None, Some([0x11; 32])] {
        let (mut rig, signed, _) = ProductionRig::self_build_for_publication(0);
        let root = *ExecutionPayloadEnvelopeView::beacon_block_root(
            SignedExecutionPayloadEnvelopeView::message(&signed),
        );
        let forged = rig.forge_body(&signed);

        assert_eq!(rig.rpc_envelope(&forged), Feedback::Accept);
        engine_requests(&mut rig.sink);
        rig.engine_verdict(EngineNewPayloadResp {
            block_root: root,
            status: PayloadValidationStatus::Invalid,
            latest_valid_hash,
        });
        assert!(!rig.tile.fork_choice.is_payload_invalid(&root), "{latest_valid_hash:?}");

        assert_eq!(rig.gossip_envelope(&signed), Feedback::Accept);
        assert!(matches!(engine_requests(&mut rig.sink)[..], [EngineReq::NewPayloadEnvelope(_)]));

        rig.new_payload_verdict(root, PayloadValidationStatus::Valid);
        let idx = rig.tile.fork_choice.find_node_idx(&root).unwrap();
        assert_eq!(rig.tile.fork_choice.node(idx).execution_status, ExecutionStatus::Valid);
    }
}

/// Under Gloas the payload arrives after its block, so the block's import
/// cannot tell the EL its payload is the head.
#[test]
fn head_change_updates_el_forkchoice_once() {
    let (mut rig, signed, _) = ProductionRig::self_build_for_publication(0);
    let root = *ExecutionPayloadEnvelopeView::beacon_block_root(
        SignedExecutionPayloadEnvelopeView::message(&signed),
    );

    assert_eq!(rig.gossip_envelope(&signed), Feedback::Accept);
    engine_requests(&mut rig.sink);
    rig.new_payload_verdict(root, PayloadValidationStatus::Valid);
    rig.tile.announce_head_change(&mut rig.adapter.producers);

    let [EngineReq::Fcu(fcu)] = engine_requests(&mut rig.sink)[..] else {
        panic!("expected one forkchoiceUpdated");
    };
    assert_eq!(fcu.block_root, root);

    rig.tile.recompute_head(|_| {});
    rig.tile.announce_head_change(&mut rig.adapter.producers);
    assert!(engine_requests(&mut rig.sink).is_empty(), "unchanged head resent");
}

/// Storage, sync and the API learn of an envelope only once the EL has not
/// rejected it, so a forged body is never persisted or served.
#[test]
fn envelope_becomes_available_only_after_a_verdict_other_than_invalid() {
    let (mut rig, signed, _) = ProductionRig::self_build_for_publication(0);
    let root = *ExecutionPayloadEnvelopeView::beacon_block_root(
        SignedExecutionPayloadEnvelopeView::message(&signed),
    );
    let forged = rig.forge_body(&signed);

    rig.rpc_envelope(&forged);
    assert!(rig.available_envelopes().is_empty(), "verdict pending");
    rig.new_payload_verdict(root, PayloadValidationStatus::Invalid);
    assert!(rig.available_envelopes().is_empty());

    rig.gossip_envelope(&signed);
    assert_eq!(rig.gossip_envelope(&signed), Feedback::AlreadySeen);
    assert!(rig.available_envelopes().is_empty(), "verdict pending");
    rig.new_payload_verdict(root, PayloadValidationStatus::Syncing);
    assert_eq!(rig.available_envelopes(), [signed]);
}

/// A node booted from a checkpoint whose epoch start slot was empty holds the
/// finalized block below that slot, its payload unverified. Ignoring the
/// envelope there left every FULL child parked for good.
#[test]
fn finalized_block_below_its_epoch_start_accepts_its_envelope() {
    let (mut rig, signed, _) = ProductionRig::self_build_for_publication(1);
    let root = *ExecutionPayloadEnvelopeView::beacon_block_root(
        SignedExecutionPayloadEnvelopeView::message(&signed),
    );
    let idx = rig.tile.fork_choice.find_node_idx(&root).unwrap();
    let node = rig.tile.fork_choice.node(idx);
    let (slot, state_id) = (node.slot, node.state_id);
    let epoch = slot / SLOTS_PER_EPOCH + 1;
    let boundary = epoch * SLOTS_PER_EPOCH;

    rig.tile.fork_choice.set_finalized_checkpoint(Checkpoint { epoch, root: [0xF1; 32] });
    assert_eq!(rig.gossip_envelope(&signed), Feedback::Ignore, "settled below finality");

    let mut checkpoint = rig.tile.epoch_start_state(state_id, boundary);
    rig.tile.state.write().finalize(checkpoint, [&mut checkpoint]);
    let mut bytes = Vec::new();
    rig.tile.state.state().encode_ssz(&mut bytes).unwrap();
    let spec = (*rig.tile.spec).clone();
    drop(rig);

    let state = BeaconState::from_checkpoint(&bytes, &spec, &[]).unwrap();
    let (mut tile, mut gossip, _rpc, mut spine, mut adapter) =
        tile_with_producers_on(boundary, state, spec);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    engine_requests(&mut sink);
    sink.consume(|_: BeaconStateEvent, _| {});
    tile.sync_target = SyncUpdate::Following;
    assert_eq!(tile.fork_choice.finalized_checkpoint(), Checkpoint { epoch, root });
    assert_eq!(tile.head_state_slot(), boundary);
    let (_, read) = publish_block_bytes(&mut gossip, &signed);
    let acquired = tile.reader.acquire_in::<routes::EnvelopeCaches>(read);
    assert_eq!(
        tile.handle_execution_payload_envelope(
            acquired,
            &signed,
            BlockSource::Gossip,
            &mut adapter.producers,
        ),
        Feedback::Accept,
    );
    assert!(matches!(engine_requests(&mut sink)[..], [EngineReq::NewPayloadEnvelope(_)]));
    let verdict = EngineNewPayloadResp {
        block_root: root,
        status: PayloadValidationStatus::Valid,
        latest_valid_hash: None,
    };
    tile.handle_engine_response(EngineResp::NewPayload(verdict), &mut adapter.producers);
    assert!(tile.fork_choice.is_payload_verified(&root), "FULL children can apply");
    let mut available = Vec::new();
    sink.consume(|event: BeaconStateEvent, _| {
        if let BeaconStateEvent::EnvelopeAvailable { slot, block_root, .. } = event {
            available.push((slot, block_root));
        }
    });
    assert_eq!(available, [(slot, root)]);
}

/// The sync engine re-asks for anything left uncovered past its settle
/// window, so coverage cannot wait on the EL.
#[test]
fn envelope_covers_its_slot_for_sync_before_its_verdict() {
    let (mut rig, signed, _) = ProductionRig::self_build_for_publication(0);
    let root = *ExecutionPayloadEnvelopeView::beacon_block_root(
        SignedExecutionPayloadEnvelopeView::message(&signed),
    );
    let arrived = SyncNeed::Arrived { root, slot: rig.proposal.slot, kind: DataKind::Envelope };
    rig.sync_needs();

    assert_eq!(rig.gossip_envelope(&signed), Feedback::Accept);
    assert_eq!(rig.sync_needs(), [arrived]);

    assert_eq!(rig.gossip_envelope(&signed), Feedback::AlreadySeen);
    assert_eq!(rig.sync_needs(), [arrived], "a range-fetched copy covers it too");
}

#[test]
fn invalid_verdict_asks_sync_for_the_envelope_again() {
    let (mut rig, signed, _) = ProductionRig::self_build_for_publication(0);
    let root = *ExecutionPayloadEnvelopeView::beacon_block_root(
        SignedExecutionPayloadEnvelopeView::message(&signed),
    );
    let forged = rig.forge_body(&signed);
    rig.rpc_envelope(&forged);
    rig.sync_needs();

    rig.new_payload_verdict(root, PayloadValidationStatus::Invalid);
    assert_eq!(rig.sync_needs(), [SyncNeed::missing_envelope(root, rig.proposal.slot)]);
}

/// Resent once per slot, syncing or not.
#[test]
fn unanswered_envelope_is_sent_to_the_el_again_at_the_next_slot() {
    let syncing = SyncUpdate::SyncingHead { head_root: [0; 32], head_slot: 64 };
    for sync_target in [SyncUpdate::Following, syncing] {
        let (mut rig, signed, root) = ProductionRig::gossiped_envelope_without_blobs();
        rig.tile.sync_target = sync_target;
        rig.sync_needs();
        engine_requests(&mut rig.sink);

        rig.new_payload_verdict(root, PayloadValidationStatus::Unanswered);
        assert!(!rig.tile.fork_choice.is_payload_verified(&root));
        assert!(rig.available_envelopes().is_empty());
        assert!(engine_requests(&mut rig.sink).is_empty(), "not before the next slot");
        assert_eq!(rig.gossip_envelope(&signed), Feedback::AlreadySeen);
        assert!(!rig.sync_needs().contains(&SyncNeed::missing_envelope(root, rig.proposal.slot)));

        let new_payloads = |rig: &mut ProductionRig| {
            let requests = engine_requests(&mut rig.sink);
            requests.iter().filter(|r| matches!(r, EngineReq::NewPayloadEnvelope(_))).count()
        };
        rig.next_slot();
        assert_eq!(new_payloads(&mut rig), 1, "syncing: {}", sync_target.is_syncing());
        rig.next_slot();
        assert_eq!(new_payloads(&mut rig), 0, "sent once per verdict");

        rig.new_payload_verdict(root, PayloadValidationStatus::Valid);
        assert!(rig.tile.fork_choice.is_payload_verified(&root));
        assert_eq!(rig.available_envelopes(), [signed]);
    }
}

#[test]
fn refused_envelope_is_never_sent_to_the_el_again() {
    let (mut rig, signed, root) = ProductionRig::gossiped_envelope_without_blobs();
    rig.sync_needs();
    engine_requests(&mut rig.sink);

    rig.new_payload_verdict(root, PayloadValidationStatus::Refused);
    assert!(!rig.tile.fork_choice.is_payload_verified(&root));
    assert!(rig.available_envelopes().is_empty());
    assert_eq!(rig.gossip_envelope(&signed), Feedback::Ignore);
    assert!(!rig.sync_needs().contains(&SyncNeed::missing_envelope(root, rig.proposal.slot)));

    rig.lap_the_ring();
    rig.next_slot();
    assert_eq!(rig.gossip_envelope(&signed), Feedback::Ignore);
    assert!(engine_requests(&mut rig.sink).is_empty());
}

#[test]
fn unanswered_envelope_lapped_in_its_ring_is_fetched_again() {
    let (mut rig, _, root) = ProductionRig::gossiped_envelope_without_blobs();
    rig.new_payload_verdict(root, PayloadValidationStatus::Unanswered);
    rig.sync_needs();
    engine_requests(&mut rig.sink);

    rig.lap_the_ring();
    rig.next_slot();
    assert!(engine_requests(&mut rig.sink).is_empty());
    assert!(rig.sync_needs().contains(&SyncNeed::missing_envelope(root, rig.proposal.slot)));
    assert!(!rig.tile.pending_envelopes.awaits_verdict(&root));
}

/// Peers can keep serving a rejected envelope back, and each copy would
/// otherwise cost an EL call.
#[test]
fn copy_of_a_rejected_envelope_never_reaches_the_el_again() {
    let (mut rig, signed, _) = ProductionRig::self_build_for_publication(0);
    let root = *ExecutionPayloadEnvelopeView::beacon_block_root(
        SignedExecutionPayloadEnvelopeView::message(&signed),
    );
    let forged = rig.forge_body(&signed);
    rig.rpc_envelope(&forged);
    engine_requests(&mut rig.sink);
    rig.new_payload_verdict(root, PayloadValidationStatus::Invalid);

    assert_eq!(rig.gossip_envelope(&forged), Feedback::Ignore);
    assert!(engine_requests(&mut rig.sink).is_empty());

    assert_eq!(rig.gossip_envelope(&signed), Feedback::Accept, "the real one still gets through");
}

/// The body hashes to the bid's block hash, which admits no other body, so
/// the verdict is the payload's whatever latest valid hash the EL names, and
/// nothing is fetched again.
#[test]
fn payload_that_fails_execution_is_not_fetched_again() {
    for latest_valid_hash in [None, Some([0x11; 32])] {
        let (mut rig, signed, _) = ProductionRig::self_build_for_publication(0);
        let root = *ExecutionPayloadEnvelopeView::beacon_block_root(
            SignedExecutionPayloadEnvelopeView::message(&signed),
        );
        rig.gossip_envelope(&signed);
        rig.sync_needs();
        engine_requests(&mut rig.sink);

        rig.engine_verdict(EngineNewPayloadResp {
            block_root: root,
            status: PayloadValidationStatus::Invalid,
            latest_valid_hash,
        });
        assert!(rig.tile.fork_choice.is_payload_invalid(&root), "{latest_valid_hash:?}");
        let refetch = SyncNeed::missing_envelope(root, rig.proposal.slot);
        assert!(!rig.sync_needs().contains(&refetch));

        let forged = rig.forge_body(&signed);
        assert_eq!(rig.gossip_envelope(&forged), Feedback::AlreadySeen);
        assert!(engine_requests(&mut rig.sink).is_empty());
        assert!(rig.available_envelopes().is_empty(), "nothing to persist for an invalid payload");
        assert!(
            rig.tile.fork_choice.is_payload_verified(&root),
            "a vote for the payload is judged against its verdict, not sent to fetch it"
        );
    }
}

#[test]
fn payload_counts_as_verified_only_once_the_el_accepts_it() {
    for verdict in [PayloadValidationStatus::Valid, PayloadValidationStatus::Syncing] {
        let (mut rig, signed, _) = ProductionRig::self_build_for_publication(0);
        let root = *ExecutionPayloadEnvelopeView::beacon_block_root(
            SignedExecutionPayloadEnvelopeView::message(&signed),
        );
        let idx = rig.tile.fork_choice.find_node_idx(&root).unwrap();

        assert_eq!(rig.gossip_envelope(&signed), Feedback::Accept);
        assert!(!rig.tile.fork_choice.is_payload_verified(&root), "{verdict:?}: EL pending");
        assert_eq!(rig.tile.fork_choice.payload_resolution(idx), PayloadResolution::Empty);
        assert_eq!(rig.gossip_envelope(&signed), Feedback::AlreadySeen);
        let refetch = SyncNeed::missing_envelope(root, rig.proposal.slot);
        assert!(!rig.sync_needs().contains(&refetch), "{verdict:?}: in hand, not fetched");

        rig.new_payload_verdict(root, verdict);
        assert!(rig.tile.fork_choice.is_payload_verified(&root), "{verdict:?}");
    }
}

const BUILDER_INDEX: std::ops::Range<usize> = 108..116;
const BLOCK_ROOT: std::ops::Range<usize> = 116..148;
const PARENT_ROOT: std::ops::Range<usize> = 148..180;
const PAYLOAD_BLOCK_HASH: usize = 180 + 472;
const PAYLOAD_SLOT_NUMBER: usize = 180 + 532;

struct UnseenBlockRig {
    rig: ProductionRig,
    signed_block: Vec<u8>,
    signed: Vec<u8>,
    root: B256,
    proposer: usize,
}

impl UnseenBlockRig {
    fn new() -> Self {
        let (rig, signed_block, signed, _) = ProductionRig::self_build_unimported(0);
        let root = *ExecutionPayloadEnvelopeView::beacon_block_root(
            SignedExecutionPayloadEnvelopeView::message(&signed),
        );
        let proposer = u64::from_le_bytes(signed_block[108..116].try_into().unwrap()) as usize;
        Self { rig, signed_block, signed, root, proposer }
    }

    fn resigned(&self, edit: impl FnOnce(&mut [u8])) -> Vec<u8> {
        let mut envelope = self.signed.clone();
        edit(&mut envelope);
        self.rig.sign_envelope_as(&mut envelope, self.proposer);
        envelope
    }

    fn signed_by_another_key(&self) -> Vec<u8> {
        let mut envelope = self.signed.clone();
        self.rig.sign_envelope_as(&mut envelope, self.proposer + 1);
        envelope
    }

    /// Signed by the proposer, with a block hash its bid does not commit to.
    fn signer_forgery(&self) -> Vec<u8> {
        self.resigned(|envelope| envelope[PAYLOAD_BLOCK_HASH] ^= 1)
    }

    fn import_block(&mut self) {
        let block = self.signed_block.clone();
        self.rig.import_block(&block);
    }

    fn holds(&self, root: &B256) -> bool {
        self.rig.tile.pending_envelopes.holds(root)
    }
}

#[test]
fn envelope_for_an_unseen_block_with_a_bad_signature_is_rejected_unparked() {
    let mut u = UnseenBlockRig::new();
    let forged = u.signed_by_another_key();

    assert!(matches!(u.rig.gossip_envelope(&forged), Feedback::Reject { .. }));
    assert!(!u.holds(&u.root));
}

/// A forgery either side of the real envelope, then the block imports.
#[test]
fn keyless_forgery_cannot_displace_the_parked_envelope() {
    let mut u = UnseenBlockRig::new();
    let (signed, root) = (u.signed.clone(), u.root);
    let forged = u.signed_by_another_key();

    assert!(matches!(u.rig.gossip_envelope(&forged), Feedback::Reject { .. }));
    assert_eq!(u.rig.gossip_envelope(&signed), Feedback::Ignore);
    assert!(u.holds(&root));
    assert_eq!(u.rig.gossip_envelope(&forged), Feedback::Ignore, "held root costs no BLS");

    u.import_block();
    assert!(u.rig.tile.pending_envelopes.awaits_verdict(&root), "the real one reached the EL");
    u.rig.new_payload_verdict(root, PayloadValidationStatus::Valid);
    assert!(u.rig.tile.fork_choice.is_payload_verified(&root));
}

/// The signer's own forgery parks first and shuts out the real envelope, so
/// its rejection at import must ask for the payload again.
#[test]
fn signer_forgery_parked_first_is_refetched_at_import() {
    let mut u = UnseenBlockRig::new();
    let (signed, root) = (u.signed.clone(), u.root);
    let forged = u.signer_forgery();

    assert_eq!(u.rig.gossip_envelope(&forged), Feedback::Ignore);
    assert_eq!(u.rig.gossip_envelope(&signed), Feedback::Ignore);
    u.rig.sync_needs();

    u.import_block();
    assert!(!u.holds(&root));
    let slot = u.rig.proposal.slot;
    assert!(u.rig.sync_needs().contains(&SyncNeed::missing_envelope(root, slot)));

    assert_eq!(u.rig.gossip_envelope(&signed), Feedback::Accept, "the refetched copy applies");
}

#[test]
fn signer_parks_one_envelope_per_slot() {
    let mut u = UnseenBlockRig::new();
    let (signed, root) = (u.signed.clone(), u.root);
    let other_root = [0x77; 32];
    let spam = u.resigned(|envelope| envelope[BLOCK_ROOT].copy_from_slice(&other_root));

    assert_eq!(u.rig.gossip_envelope(&spam), Feedback::Ignore);
    assert_eq!(u.rig.gossip_envelope(&signed), Feedback::Ignore);
    assert!(u.holds(&other_root));
    assert!(!u.holds(&root));
}

#[test]
fn envelope_outside_the_block_wait_is_not_parked() {
    let mut u = UnseenBlockRig::new();
    let (signed, root, slot) = (u.signed.clone(), u.root, u.rig.proposal.slot);

    let past_disparity = MAXIMUM_GOSSIP_CLOCK_DISPARITY.as_millis() as u64 + 1;
    u.rig.tile.ticker.set_since_genesis_ms((slot + BLOCK_WAIT_SLOTS) * 12_000 + past_disparity);
    assert_eq!(u.rig.gossip_envelope(&signed), Feedback::Ignore);
    assert!(!u.holds(&root), "too late");

    u.rig.tile.ticker.set_current_slot(slot - 1);
    assert_eq!(u.rig.gossip_envelope(&signed), Feedback::Ignore);
    assert!(!u.holds(&root), "too early");

    u.rig.tile.ticker.set_current_slot(slot + BLOCK_WAIT_SLOTS - 1);
    assert_eq!(u.rig.gossip_envelope(&signed), Feedback::Ignore);
    assert!(u.holds(&root), "last slot of the wait");
}

#[test]
fn parked_envelope_is_dropped_once_its_block_wait_ends() {
    let mut u = UnseenBlockRig::new();
    let (signed, root, slot) = (u.signed.clone(), u.root, u.rig.proposal.slot);
    u.rig.gossip_envelope(&signed);

    u.rig.tile.pending_envelopes.drop_signed_before(slot);
    assert!(u.holds(&root));
    u.rig.tile.pending_envelopes.drop_signed_before(slot + 1);
    assert!(!u.holds(&root));
}

/// Sync fetches envelopes long after their slot and before their blocks
/// import, so they park whatever the wall clock says.
#[test]
fn synced_envelope_parks_past_the_block_wait_and_applies_at_import() {
    let mut u = UnseenBlockRig::new();
    let (signed, root, slot) = (u.signed.clone(), u.root, u.rig.proposal.slot);
    u.rig.tile.ticker.set_current_slot(slot + 100);

    assert_eq!(u.rig.rpc_envelope(&signed), Feedback::Ignore);
    assert!(u.holds(&root));
    u.rig.sync_needs();

    u.import_block();
    assert!(u.rig.tile.pending_envelopes.awaits_verdict(&root), "it reached the EL");
    assert!(!u.rig.sync_needs().contains(&SyncNeed::missing_envelope(root, slot)));
}

/// Sync stops owing a stored envelope. It forgets that on a reorg or retarget
/// and fetches the envelope again, so the second copy reports it again.
#[test]
fn synced_envelope_reports_it_waits_for_its_block() {
    let mut u = UnseenBlockRig::new();
    let (signed, root, slot) = (u.signed.clone(), u.root, u.rig.proposal.slot);
    u.rig.sync_needs();

    u.rig.rpc_envelope(&signed);
    assert_eq!(u.rig.sync_needs(), [SyncNeed::envelope_waiting(root, slot)]);
    u.rig.rpc_envelope(&signed);
    assert_eq!(u.rig.sync_needs(), [SyncNeed::envelope_waiting(root, slot)]);
}

/// A lapped envelope is not held, so it is asked for again, and a copy parks
/// in its place.
#[test]
fn copy_of_a_lapped_synced_envelope_parks_in_its_place() {
    let mut u = UnseenBlockRig::new();
    let (signed, root, slot) = (u.signed.clone(), u.root, u.rig.proposal.slot);
    u.rig.rpc_envelope(&signed);
    u.rig.lap_the_ring();
    assert!(!u.holds(&root));
    u.rig.sync_needs();

    u.rig.rpc_envelope(&signed);
    assert!(u.holds(&root));
    assert_eq!(u.rig.sync_needs(), [SyncNeed::envelope_waiting(root, slot)]);
}

#[test]
fn synced_forgery_is_refetched_at_import() {
    let mut u = UnseenBlockRig::new();
    let (root, slot) = (u.root, u.rig.proposal.slot);
    let forged = u.signed_by_another_key();

    assert_eq!(u.rig.rpc_envelope(&forged), Feedback::Ignore, "checked at import");
    assert!(u.holds(&root));
    u.rig.sync_needs();

    u.import_block();
    assert!(!u.holds(&root));
    assert!(u.rig.sync_needs().contains(&SyncNeed::missing_envelope(root, slot)));
}

#[test]
fn refetch_after_a_forged_slot_names_the_blocks_slot() {
    let mut u = UnseenBlockRig::new();
    let (root, slot) = (u.root, u.rig.proposal.slot);
    let forged = u.resigned(|envelope| envelope[PAYLOAD_SLOT_NUMBER] ^= 1);

    assert_eq!(u.rig.rpc_envelope(&forged), Feedback::Ignore, "checked at import");
    assert!(u.holds(&root));
    u.rig.sync_needs();

    u.import_block();
    assert!(!u.holds(&root));
    let refetches = u
        .rig
        .sync_needs()
        .into_iter()
        .filter(|need| matches!(need, SyncNeed::Missing { kind: DataKind::Envelope, .. }));
    assert_eq!(refetches.collect::<Vec<_>>(), [SyncNeed::missing_envelope(root, slot)]);
}

#[test]
fn synced_envelope_is_dropped_once_its_slot_finalizes() {
    let mut u = UnseenBlockRig::new();
    let (signed, root, slot) = (u.signed.clone(), u.root, u.rig.proposal.slot);
    u.rig.rpc_envelope(&signed);

    u.rig.tile.pending_envelopes.drop_signed_before(slot + 1);
    u.rig.tile.pending_envelopes.drop_synced_through(slot - 1);
    assert!(u.holds(&root));
    u.rig.tile.pending_envelopes.drop_synced_through(slot);
    assert!(!u.holds(&root));
}

/// A signer the parent's state cannot name may still be valid in the block's
/// own state, so it is not the sender's fault.
#[test]
fn envelope_with_an_unknown_signer_is_ignored_not_rejected() {
    let mut u = UnseenBlockRig::new();
    let unknown_builder =
        u.resigned(|envelope| envelope[BUILDER_INDEX].copy_from_slice(&1_000_000u64.to_le_bytes()));
    let unknown_parent = u.resigned(|envelope| envelope[PARENT_ROOT].fill(0x55));

    assert_eq!(u.rig.gossip_envelope(&unknown_builder), Feedback::Ignore);
    assert_eq!(u.rig.gossip_envelope(&unknown_parent), Feedback::Ignore);
    assert!(!u.holds(&u.root));
}

/// `count` one-byte transactions replace the payload's own; the signature is
/// left stale.
fn with_transactions(signed: &[u8], count: usize) -> Vec<u8> {
    const MESSAGE: usize = 100;
    const PAYLOAD: usize = MESSAGE + 80;
    let read = |buf: &[u8], at: usize| u32::from_le_bytes(buf[at..at + 4].try_into().unwrap());
    let (txs_off, wd_off) = (read(signed, PAYLOAD + 504), read(signed, PAYLOAD + 508));

    let mut txs: Vec<u8> =
        (0..count).flat_map(|i| ((4 * count + i) as u32).to_le_bytes()).collect();
    txs.resize(5 * count, 0xaa);
    let grown = txs.len() as u32 - (wd_off - txs_off);

    let mut out = signed[..PAYLOAD + txs_off as usize].to_vec();
    out.extend_from_slice(&txs);
    out.extend_from_slice(&signed[PAYLOAD + wd_off as usize..]);
    for at in [MESSAGE + 4, PAYLOAD + 508, PAYLOAD + 528] {
        let shifted = read(&out, at) + grown;
        out[at..at + 4].copy_from_slice(&shifted.to_le_bytes());
    }
    out
}

#[test]
fn transaction_bound_is_checked_before_the_signature() {
    let mut u = UnseenBlockRig::new();
    u.import_block();
    let mut forged = with_transactions(&u.signed, 1);
    u.rig.sign_envelope_as(&mut forged, u.proposer + 1);

    let idx = u.rig.tile.fork_choice.find_node_idx(&u.root).unwrap();
    let rv = u.rig.tile.state.read_view(u.rig.tile.fork_choice.node(idx).state_id);
    let verified = stf::verify_execution_payload_envelope(&rv, &u.rig.tile.spec, &forged, 0);
    assert!(matches!(verified, Err(EnvelopeError::TooManyTransactions { count: 1, max: 0 })));
}

#[test]
fn envelope_for_an_unseen_block_over_the_transaction_bound_is_rejected_unparked() {
    let mut u = UnseenBlockRig::new();
    let parent = *ExecutionPayloadEnvelopeView::parent_beacon_block_root(
        SignedExecutionPayloadEnvelopeView::message(&u.signed),
    );
    let parent_idx = u.rig.tile.fork_choice.find_node_idx(&parent).unwrap();
    let rv = u.rig.tile.state.read_view(u.rig.tile.fork_choice.node(parent_idx).state_id);
    let parent_gas_limit = rv.slot.state().latest_execution_payload_bid.gas_limit;
    let max = (stf::max_gas_limit_after(parent_gas_limit) / MIN_TRANSACTION_GAS) as usize;

    let mut crowded = with_transactions(&u.signed, max + 1);
    u.rig.sign_envelope_as(&mut crowded, u.proposer);
    assert!(matches!(u.rig.gossip_envelope(&crowded), Feedback::Reject { .. }));
    assert!(!u.holds(&u.root));

    let mut full = with_transactions(&u.signed, max);
    u.rig.sign_envelope_as(&mut full, u.proposer);
    assert_eq!(u.rig.gossip_envelope(&full), Feedback::Ignore);
    assert!(u.holds(&u.root));
}

/// A rejected copy over RPC must not tell sync the payload is covered.
#[test]
fn rejected_envelope_does_not_cover_its_slot() {
    let mut u = UnseenBlockRig::new();
    u.import_block();
    let forged = u.signer_forgery();
    u.rig.sync_needs();

    assert!(matches!(u.rig.gossip_envelope(&forged), Feedback::Reject { .. }));
    assert!(u.rig.sync_needs().is_empty());
}

impl ProductionRig {
    /// A self-built block with one blob, its envelope accepted over gossip.
    fn gossiped_envelope() -> (Self, Vec<u8>, B256) {
        let (mut rig, signed, _) = Self::self_build_for_publication(1);
        let message = SignedExecutionPayloadEnvelopeView::message(&signed);
        let root = *ExecutionPayloadEnvelopeView::beacon_block_root(message);
        assert_eq!(rig.gossip_envelope(&signed), Feedback::Accept);
        (rig, signed, root)
    }

    fn gossiped_envelope_without_blobs() -> (Self, Vec<u8>, B256) {
        let (mut rig, signed, _) = Self::self_build_for_publication(0);
        let message = SignedExecutionPayloadEnvelopeView::message(&signed);
        let root = *ExecutionPayloadEnvelopeView::beacon_block_root(message);
        assert_eq!(rig.gossip_envelope(&signed), Feedback::Accept);
        (rig, signed, root)
    }

    fn next_slot(&mut self) {
        let slot = self.tile.ticker.current_slot() + 1;
        self.tile.ticker.set_current_slot(slot);
        self.tile.loop_body(&mut self.adapter);
    }

    fn columns_available(&mut self, root: B256) {
        let slot = self.proposal.slot;
        self.tile.handle_data_columns_available(root, slot, &mut self.adapter.producers);
    }

    fn lap_the_ring(&mut self) {
        const JUNK_BYTES: usize = 1 << 12;
        for _ in 0..2 * TEST_RING_BYTES / JUNK_BYTES {
            let (_, read) = publish_block_bytes(&mut self.gossip, &[0; JUNK_BYTES]);
            drop(self.tile.reader.dynamic().acquire(read));
            self.tile.reader.free();
        }
    }
}

/// The EL does not need the columns, so it checks the payload while they
/// arrive; the payload is verified only once both are in.
#[test]
fn verified_envelope_reaches_the_el_before_its_columns_arrive() {
    let (mut rig, _, root) = ProductionRig::gossiped_envelope();
    assert!(matches!(engine_requests(&mut rig.sink)[..], [EngineReq::NewPayloadEnvelope(_)]));

    rig.new_payload_verdict(root, PayloadValidationStatus::Valid);
    assert!(rig.tile.pending_envelopes.holds(&root), "waits on columns");
    assert!(!rig.tile.fork_choice.is_payload_verified(&root));

    rig.columns_available(root);
    assert!(!rig.tile.pending_envelopes.holds(&root));
    assert!(rig.tile.fork_choice.is_payload_verified(&root));
}

#[test]
fn columns_available_before_the_verdict_skip_the_column_wait() {
    let (mut rig, _, root) = ProductionRig::gossiped_envelope();
    rig.columns_available(root);
    assert!(rig.tile.pending_envelopes.awaits_verdict(&root), "the columns end no wait yet");

    rig.new_payload_verdict(root, PayloadValidationStatus::Valid);
    assert!(!rig.tile.pending_envelopes.holds(&root));
    assert!(rig.tile.fork_choice.is_payload_verified(&root));
}

/// A rising data availability floor is no event, so the sync update that
/// raises it releases every envelope waiting on columns at or below it.
#[test]
fn envelope_waiting_on_columns_is_released_once_the_floor_passes_it() {
    let (mut rig, signed, root) = ProductionRig::gossiped_envelope();
    rig.new_payload_verdict(root, PayloadValidationStatus::Valid);
    rig.tile.on_attach(&mut rig.adapter);
    rig.tile.consume_shared(&mut rig.adapter);
    let target_epoch = rig.proposal.slot.div_ceil(SLOTS_PER_EPOCH);
    rig.sink.produce(SyncUpdate::SyncingFinalized { target_epoch, target_root: [7; 32] });
    rig.tile.consume_shared(&mut rig.adapter);

    assert!(rig.tile.fork_choice.is_payload_verified(&root));
    assert_eq!(rig.available_envelopes(), [signed]);
}

/// Above a finalized target the columns are still fetched, so the envelope
/// keeps waiting for them.
#[test]
fn envelope_above_a_finalized_target_keeps_waiting_on_columns() {
    let (mut rig, _, root) = ProductionRig::gossiped_envelope();
    rig.new_payload_verdict(root, PayloadValidationStatus::Valid);
    rig.tile.on_attach(&mut rig.adapter);
    rig.tile.consume_shared(&mut rig.adapter);
    let target_epoch = (rig.proposal.slot - 1) / SLOTS_PER_EPOCH;
    rig.sink.produce(SyncUpdate::SyncingFinalized { target_epoch, target_root: [7; 32] });
    rig.tile.consume_shared(&mut rig.adapter);

    assert!(!rig.tile.fork_choice.is_payload_verified(&root));
    assert!(rig.available_envelopes().is_empty());

    rig.columns_available(root);
    assert!(rig.tile.fork_choice.is_payload_verified(&root));
}

/// The ring laps the envelope while the EL checks it; the verdict asks for
/// the envelope again instead of verifying a payload nobody can read.
#[test]
fn envelope_lapped_in_its_ring_is_fetched_at_its_verdict() {
    let (mut rig, _, root) = ProductionRig::gossiped_envelope();
    rig.sync_needs();
    rig.lap_the_ring();
    rig.new_payload_verdict(root, PayloadValidationStatus::Valid);

    assert!(!rig.tile.fork_choice.is_payload_verified(&root));
    let slot = rig.proposal.slot;
    assert_eq!(rig.sync_needs(), [SyncNeed::missing_envelope(root, slot)]);
}

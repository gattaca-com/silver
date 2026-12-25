use std::mem;

use flux::spine::SpineProducers;
use flux_profiler::timed;
use silver_beacon_state_data::{B256, BeaconBlockHeader, SLOTS_PER_EPOCH, Slot, StateId};
use silver_common::{
    BeaconApiResponse, BuilderBid, BuilderBidsRequest, BuilderBidsResponse, EngineGetPayloadResp,
    EnginePreparePayloadResp, EngineReq, PayloadFrame, ProduceBlockFailure, ProducedBlock,
    ProducedEnvelope, SidecarBidRequest, SidecarBidResponse, ssz_hash::HashedBody,
    ssz_hash_gloas::ExecutionRequestsView, ssz_view::SYNC_AGGREGATE_SIZE,
};
use silver_slashing::Selection;
use silver_ssz::block_body::EMPTY_SYNC_AGGREGATE;

use super::{BeaconStateTile, Producers};
use crate::{
    components::{
        block_production::{
            BidCommitment, BlockDraft, BodyOperations, CompleteProposal, PayloadBasis,
            PayloadSource, Proposal, ProposalParent, SealedBlock,
        },
        payload_execution_requests::requests_layout_at,
        proposer_settings::PayloadPurpose,
    },
    shared::block::BidBranch,
    stf::{self, get_expected_withdrawals},
};

mod attestation_rewards;

use attestation_rewards::AttestationRewards;

pub(super) struct PackedOperations {
    slashings: Selection,
    attestations: Vec<u8>,
    voluntary_exits: Vec<u8>,
    sync_aggregate: [u8; SYNC_AGGREGATE_SIZE],
    bls_to_execution_changes: Vec<u8>,
    payload_attestations: Vec<u8>,
}

impl Default for PackedOperations {
    fn default() -> Self {
        Self {
            slashings: Selection::default(),
            attestations: Vec::new(),
            voluntary_exits: Vec::new(),
            sync_aggregate: EMPTY_SYNC_AGGREGATE,
            bls_to_execution_changes: Vec::new(),
            payload_attestations: Vec::new(),
        }
    }
}

impl PackedOperations {
    fn operations(&self) -> BodyOperations<'_> {
        BodyOperations {
            proposer_slashings: self.slashings.proposer_slashings(),
            attester_slashings: self.slashings.attester_slashings(),
            attestations: &self.attestations,
            voluntary_exits: &self.voluntary_exits,
            sync_aggregate: &self.sync_aggregate,
            bls_to_execution_changes: &self.bls_to_execution_changes,
            payload_attestations: &self.payload_attestations,
        }
    }
}

impl BeaconStateTile {
    pub(super) fn local_payload_envelope(
        &self,
        slot: Slot,
        block_root: &B256,
    ) -> Option<ProducedEnvelope> {
        if slot != self.ticker.current_slot() {
            return None;
        }
        let (head, _) = self.execution_branch(slot, self.head_block_root()).ok()?;
        self.block_production.envelope(block_root, &head)
    }

    fn cached_block(&mut self, proposal: &Proposal) -> Option<ProducedBlock> {
        let head = self.execution_branch(proposal.slot, self.head_block_root()).ok();
        self.block_production.built_for(proposal, head, &self.events_producer)
    }

    pub(super) fn proposer_on_head(&self, slot: Slot) -> Option<u64> {
        let head = self.states.read_view(self.states.last_applied());
        let head_epoch_start = head.slot.state().slot / SLOTS_PER_EPOCH * SLOTS_PER_EPOCH;
        let proposer = head.epoch.proposer_at(slot.checked_sub(head_epoch_start)? as usize);
        if proposer.is_none() {
            silver_log::error!(slot, "proposer lookahead does not reach the slot");
        }
        proposer
    }

    /// Starts the EL building a payload for `slot` on the head, when a
    /// registered validator proposes it and none is built or being built.
    #[timed]
    pub(super) fn prepare_payload(
        &mut self,
        slot: Slot,
        purpose: PayloadPurpose,
        producers: &mut Producers,
    ) -> Result<(), ProduceBlockFailure> {
        let basis = self.payload_basis(slot, purpose)?;
        self.prepare_payload_on(basis, producers)
    }

    pub(super) fn prepare_payload_on(
        &mut self,
        basis: PayloadBasis,
        producers: &mut Producers,
    ) -> Result<(), ProduceBlockFailure> {
        if self.block_production.is_preparing(&basis) {
            return Ok(());
        }
        let inputs = self.payload_inputs(&basis)?;
        let request = self.block_production.prepare(&basis, &inputs);
        self.answer_complete(producers);
        producers.produce(EngineReq::PreparePayload(request));
        silver_log::info!(
            slot = basis.slot,
            proposer = basis.proposer,
            "payload preparation requested"
        );
        self.publish_payload_attributes(&basis, &inputs, producers);
        Ok(())
    }

    pub(super) fn refresh_payload_preparation(&mut self, producers: &mut Producers) {
        let Some((slot, _)) = self.block_production.asked_payload() else {
            return;
        };
        if slot >= self.ticker.current_slot() {
            let _ = self.prepare_payload(slot, PayloadPurpose::Refresh, producers);
        }
    }

    #[timed]
    pub(super) fn produce_block(
        &mut self,
        request_id: u64,
        proposal: Proposal,
        producers: &mut Producers,
    ) {
        let answer = self.start_proposal(request_id, proposal, producers).transpose();
        self.answer_complete(producers);
        if let Some(block) = answer {
            producers.produce(BeaconApiResponse::ProducedBlock { request_id, block });
        }
    }

    /// `None` once the request waits for its answers.
    fn start_proposal(
        &mut self,
        request_id: u64,
        proposal: Proposal,
        producers: &mut Producers,
    ) -> Result<Option<ProducedBlock>, ProduceBlockFailure> {
        self.check_slot_proposable(proposal.slot)?;
        if let Some(block) = self.cached_block(&proposal) {
            return Ok(Some(block));
        }
        let local = self.start_local_payload(&proposal, producers);

        // Checked after the EL is asked, so it builds in the meantime.
        let (parent, proposer) = self.verified_parent(&proposal)?;
        if self.spec.gloas_active_at_slot(proposal.slot) {
            let (branch, _) = self.execution_branch(proposal.slot, proposal.parent_root)?;
            if self.block_production.await_bids(request_id, proposal, local) {
                self.answer_complete(producers);
                let view = self.states.read_view(parent);
                producers.produce(BuilderBidsRequest {
                    request_id,
                    slot: proposal.slot,
                    parent_hash: branch.parent_hash,
                    parent_root: proposal.parent_root,
                    proposer_pubkey: *view.validators.pubkey(proposer as usize),
                });
            }
            return Ok(None);
        }
        let states = &mut self.states;
        let bid_request =
            self.block_production.await_payload(request_id, proposal, local, || {
                // Never committed, as in `prepare_payload`.
                let fork = states.draft(parent);
                let parent_header = &fork.view.slot.state().latest_execution_payload_header;
                SidecarBidRequest {
                    slot: proposal.slot,
                    parent_hash: parent_header.block_hash,
                    prev_randao: fork.view.randao_mixes.at_epoch(proposal.slot / SLOTS_PER_EPOCH),
                    withdrawals_root: get_expected_withdrawals(&fork.view).root(),
                    block_number: parent_header.block_number + 1,
                    parent_gas_limit: parent_header.gas_limit,
                    proposer_pubkey: *fork.view.validators.pubkey(proposer as usize),
                }
            })?;
        if let Some(request) = bid_request {
            self.answer_complete(producers);
            producers.produce(request);
        }
        Ok(None)
    }

    pub(super) fn start_local_payload(
        &mut self,
        proposal: &Proposal,
        producers: &mut Producers,
    ) -> Result<(), ProduceBlockFailure> {
        let Proposal { slot, parent_root, .. } = *proposal;
        let gloas = self.spec.gloas_active_at_slot(slot);
        if gloas && parent_root != self.head_block_root() {
            return Err(ProduceBlockFailure::PayloadUnavailable);
        }
        if gloas || self.block_production.asked_payload() != Some((slot, parent_root)) {
            self.prepare_payload(slot, PayloadPurpose::Request, producers)?;
        }
        if let Some(request) = self.block_production.fetch_prepared(proposal) {
            producers.produce(EngineReq::GetPayload(request));
        }
        Ok(())
    }

    /// Resolved on every use: a finalization while the EL builds re-bases
    /// the parent's `StateId`. The head is preferred as it is already rolled
    /// to the current slot.
    #[timed]
    pub(super) fn proposal_parent(
        &mut self,
        proposal: &Proposal,
    ) -> Result<(StateId, u64), ProduceBlockFailure> {
        let from = if self.head_block_root() == proposal.parent_root {
            self.states.last_applied()
        } else {
            let parent = self.fork_choice.block(&proposal.parent_root).ok_or_else(|| {
                silver_log::warn!(slot = proposal.slot, "proposal parent left fork choice");
                ProduceBlockFailure::Internal
            })?;
            parent.state_id
        };
        let parent = self.epoch_start_state(from, proposal.slot);
        let proposer = self
            .states
            .read_view(parent)
            .epoch
            .proposer_at((proposal.slot % SLOTS_PER_EPOCH) as usize)
            .ok_or(ProduceBlockFailure::Internal)?;
        Ok((parent, proposer))
    }

    #[timed]
    fn randao_reveal_verifies(
        &mut self,
        parent: StateId,
        proposer: u64,
        proposal: &Proposal,
    ) -> bool {
        let view = self.states.read_view(parent);
        let signing_root = stf::randao_signing_root(view.imm, &view.epoch, proposal.slot);
        let pubkey = view.validators.pubkey_decompressed(proposer as usize);
        self.sig_batch.clear();
        self.sig_batch.push_one(pubkey, &proposal.randao_reveal, signing_root);
        self.sig_batch.verify_all()
    }

    #[timed]
    pub(super) fn on_payload_prepared(
        &mut self,
        response: EnginePreparePayloadResp,
        producers: &mut Producers,
    ) {
        if let Some(request) = self.block_production.on_payload_prepared(response) {
            producers.produce(EngineReq::GetPayload(request));
        }
        self.answer_complete(producers);
    }

    #[timed]
    pub(super) fn on_payload(&mut self, response: EngineGetPayloadResp, producers: &mut Producers) {
        self.block_production.on_payload(response, &mut self.reader);
        self.answer_complete(producers);
    }

    pub(super) fn on_sidecar_bid(&mut self, answer: SidecarBidResponse, producers: &mut Producers) {
        self.block_production.on_sidecar_bid(answer, &mut self.reader);
        self.answer_complete(producers);
    }

    pub(super) fn on_builder_bids(
        &mut self,
        response: BuilderBidsResponse,
        producers: &mut Producers,
    ) {
        self.block_production.on_builder_bids(response, &mut self.reader);
        self.answer_complete(producers);
    }

    pub(super) fn expire_payload_waits(&mut self, producers: &mut Producers) {
        self.block_production.expire_waits();
        self.answer_complete(producers);
    }

    pub(super) fn answer_complete(&mut self, producers: &mut Producers) {
        while let Some((request_id, complete)) = self.block_production.next_complete() {
            let block = complete.and_then(|complete| {
                if self.spec.gloas_active_at_slot(complete.proposal.slot) {
                    self.build_on_best_bid(&complete)
                } else {
                    self.build_on_payload(complete)
                }
            });
            producers.produce(BeaconApiResponse::ProducedBlock { request_id, block });
        }
    }

    /// The bid when it wins and passes the state transition, else the local
    /// payload. A bid the transition refuses is dropped.
    fn build_on_payload(
        &mut self,
        complete: CompleteProposal,
    ) -> Result<ProducedBlock, ProduceBlockFailure> {
        let CompleteProposal { proposal, local, bids, .. } = complete;
        let frame = local.as_ref().ok().and_then(|pin| PayloadFrame::parse(pin.buffer().ok()?.0));
        let signed_bid = bids.as_ref().and_then(|pin| pin.buffer().ok()).map(|(bytes, _)| bytes);
        let on_bid = signed_bid
            .filter(|signed_bid| proposal.prefers_sidecar_bid(signed_bid, frame.as_ref()))
            .map(|signed_bid| self.build_packed(&proposal, &PayloadSource::Sidecar(signed_bid)));
        let refused = match on_bid {
            Some(Ok(block)) => return Ok(block),
            Some(Err(failure)) => Some(failure),
            None => None,
        };
        if refused == Some(ProduceBlockFailure::Invalid) {
            silver_log::warn!(slot = proposal.slot, "sidecar bid fails the block; dropped");
            self.block_production.drop_sidecar_bid();
        }
        let payload = local.map_err(|failure| refused.unwrap_or(failure))?;
        if let Some(block) = self.cached_block(&proposal) {
            return Ok(block);
        }
        let epoch = proposal.slot / SLOTS_PER_EPOCH;
        let max_blobs = self.spec.blob_params_at(epoch).max_blobs_per_block;
        let payload = PayloadSource::local(&payload, proposal.slot, max_blobs)?;
        self.build_packed(&proposal, &payload)
    }

    #[timed]
    fn build_on_best_bid(
        &mut self,
        complete: &CompleteProposal,
    ) -> Result<ProducedBlock, ProduceBlockFailure> {
        let proposal = &complete.proposal;
        let slot = proposal.slot;
        self.check_slot_proposable(slot)?;
        if proposal.parent_root != self.head_block_root() {
            return Err(ProduceBlockFailure::PayloadUnavailable);
        }
        let (parent_state, _) = self.verified_parent(proposal)?;
        let parent = self.gloas_parent(proposal, parent_state)?;

        let builder_bids = complete.bids.as_ref().and_then(|pin| pin.buffer().ok());
        let builder = BuilderBid::iter(builder_bids.map_or(&[], |(frame, _)| frame))
            .filter_map(|offer| {
                BidCommitment::offered(&offer, &parent, |bid, signature| {
                    self.check_bid_on_parent(bid, signature, |builder, _| {
                        offer.accepts(&builder.pubkey)
                    })
                })
            })
            .reduce(BidCommitment::heavier);
        let pooled = self.builder_bids.best(&parent.branch).and_then(|(bid, signature)| {
            BidCommitment::pooled(bid, signature, &proposal.bid_policy, &parent)
        });
        let external = pooled.into_iter().chain(builder).reduce(BidCommitment::heavier);
        if external.is_none() {
            silver_log::info!(slot, full = parent.full, "no admitted bid on the branch");
        }
        let local = complete.local_on(&parent).and_then(|payload| {
            BidCommitment::local(payload, &parent)
                .inspect_err(|failure| silver_log::warn!(slot, ?failure, "local payload refused"))
                .ok()
        });
        for commitment in BidCommitment::ranked(local, external) {
            match self.build_packed(proposal, &PayloadSource::Bid(&commitment)) {
                Ok(block) => return Ok(block),
                Err(error) => {
                    silver_log::warn!(slot, ?error, "candidate failed block construction");
                }
            }
        }
        silver_log::info!(slot, "no bid or local payload built; returning empty");
        let empty = BidCommitment::empty(&parent);
        self.build_packed(proposal, &PayloadSource::Bid(&empty))
    }

    #[timed]
    fn pack_operations(
        &mut self,
        proposal: &Proposal,
        parent: StateId,
        builds_on_full_parent: bool,
        packed: &mut PackedOperations,
    ) {
        let (pre_state, shuffling) =
            self.states.block_shuffling(parent, proposal.slot / SLOTS_PER_EPOCH);
        self.operation_pools.select(
            &self.spec,
            &pre_state,
            &mut packed.slashings,
            &mut packed.voluntary_exits,
            &mut packed.bls_to_execution_changes,
        );
        let gloas = self.spec.gloas_active_at_slot(proposal.slot);
        match shuffling {
            Some(shuffling) => {
                let rewards = AttestationRewards::new(
                    &pre_state,
                    shuffling,
                    proposal.parent_root,
                    proposal.slot,
                    builds_on_full_parent,
                );
                self.vote_pools.attestations.pack(
                    |data, committee_index, weights| rewards.weigh(data, committee_index, weights),
                    &mut packed.attestations,
                );
            }
            None => {
                silver_log::warn!(
                    slot = proposal.slot,
                    "no shuffling for the proposal; packed no attestations"
                );
                packed.attestations.clear();
            }
        }
        self.vote_pools.sync_contributions.write_sync_aggregate(
            proposal.slot - 1,
            proposal.parent_root,
            &mut packed.sync_aggregate,
        );
        packed.payload_attestations.clear();
        if gloas {
            self.vote_pools.payload_attestations.select(
                &proposal.parent_root,
                proposal.slot,
                &mut packed.payload_attestations,
            );
        }
    }

    fn check_slot_proposable(&self, slot: Slot) -> Result<(), ProduceBlockFailure> {
        if slot <= self.last_applied_block_slot() || slot > self.ticker.current_slot() + 1 {
            return Err(ProduceBlockFailure::SlotNotProposable);
        }
        Ok(())
    }

    fn verified_parent(
        &mut self,
        proposal: &Proposal,
    ) -> Result<(StateId, u64), ProduceBlockFailure> {
        let (parent, proposer) = self.proposal_parent(proposal)?;
        if !self.randao_reveal_verifies(parent, proposer, proposal) {
            return Err(ProduceBlockFailure::InvalidRandaoReveal);
        }
        Ok((parent, proposer))
    }

    pub(super) fn build_packed(
        &mut self,
        proposal: &Proposal,
        payload: &PayloadSource<'_>,
    ) -> Result<ProducedBlock, ProduceBlockFailure> {
        if let Some(block) = self.cached_block(proposal) {
            return Ok(block);
        }
        let parent = self.proposal_parent(proposal)?;
        let mut packed = mem::take(&mut self.packed_operations);
        self.pack_operations(proposal, parent.0, payload.builds_on_full_parent(), &mut packed);
        let block = self.build_with_fallbacks(proposal, payload, parent, packed.operations());
        self.packed_operations = packed;
        block
    }

    /// On Gloas, retries without exits first: the parent payload's withdrawal
    /// requests apply before the body and can fail an exit the pool checked
    /// on the parent state. Then retries without any packed operation.
    pub(super) fn build_with_fallbacks(
        &mut self,
        proposal: &Proposal,
        payload: &PayloadSource<'_>,
        parent: (StateId, u64),
        operations: BodyOperations<'_>,
    ) -> Result<ProducedBlock, ProduceBlockFailure> {
        let slot = proposal.slot;
        let without_exits = BodyOperations { voluntary_exits: &[], ..operations };
        let retry_without_exits =
            self.spec.gloas_active_at_slot(slot) && without_exits != operations;
        let last_tried = if retry_without_exits { without_exits } else { operations };
        let mut build = |operations| self.build_block(proposal, payload, parent, operations);
        build(operations)
            .or_else(|failure| match failure {
                ProduceBlockFailure::Invalid if retry_without_exits => {
                    silver_log::warn!(slot, "packed exits fail the block; built without them");
                    build(without_exits)
                }
                failure => Err(failure),
            })
            .or_else(|failure| match failure {
                ProduceBlockFailure::Invalid if last_tried != BodyOperations::NONE => {
                    silver_log::warn!(slot, "packed operations fail the block; built without them");
                    build(BodyOperations::NONE)
                }
                failure => Err(failure),
            })
    }

    #[timed]
    fn build_block(
        &mut self,
        proposal: &Proposal,
        payload: &PayloadSource<'_>,
        (parent, proposer_index): (StateId, u64),
        operations: BodyOperations<'_>,
    ) -> Result<ProducedBlock, ProduceBlockFailure> {
        let slot = proposal.slot;
        let eth1_data = self.states.slot_state(parent).eth1_data.to_ssz();
        let fork = self.spec.body_fork_at_slot(slot);
        let draft = BlockDraft::new(proposal, payload, &eth1_data, operations, fork);
        let mut encoded = Vec::new();
        let offsets = draft.encode(&mut encoded)?;
        let body = HashedBody::of(&offsets);
        let mut header = BeaconBlockHeader {
            slot,
            proposer_index,
            parent_root: proposal.parent_root,
            state_root: [0; 32],
            body_root: body.root,
        };
        let (block_root, post_state) =
            self.states.seal(&self.spec, &mut header, parent, offsets, body.fork)?;
        let view = self.states.read_view(post_state.id);
        let sealed = SealedBlock { header, body, block_root, post_state };
        self.block_production.keep(&draft, &encoded, sealed, &view, &mut self.events_producer)
    }

    /// The branch fork choice builds a block for `slot` on, and whether it
    /// builds on the parent's payload.
    pub(super) fn execution_branch(
        &self,
        slot: Slot,
        parent_root: B256,
    ) -> Result<(BidBranch, bool), ProduceBlockFailure> {
        let parent = self.fork_choice.block(&parent_root).ok_or_else(|| {
            silver_log::warn!(slot, "proposal parent left fork choice");
            ProduceBlockFailure::Internal
        })?;
        let full = self.fork_choice.should_build_on_full(parent, slot);
        let parent_hash = if full {
            parent.payload.bid_block_hash
        } else {
            self.states.slot_state(parent.state_id).latest_block_hash
        };
        Ok((BidBranch { slot, parent_root, parent_hash }, full))
    }

    /// The requests keep the proposal's own fork's layout, which the first Heze
    /// block's Gloas parent did not use.
    fn gloas_parent(
        &self,
        proposal: &Proposal,
        parent: StateId,
    ) -> Result<ProposalParent, ProduceBlockFailure> {
        let Proposal { slot, parent_root, .. } = *proposal;
        let (branch, full) = self.execution_branch(slot, parent_root)?;
        let requests_layout = requests_layout_at(&self.spec, slot);
        let requests = if full {
            let requests = self.payload_execution_requests.get(&parent_root, requests_layout);
            ExecutionRequestsView::to_layout(requests, requests_layout)
        } else {
            requests_layout.empty().into()
        };
        let view = self.states.read_view(parent);
        Ok(ProposalParent {
            branch,
            full,
            own_payload: view.slot.state().latest_execution_payload_bid.block_hash,
            requests,
            requests_layout,
            prev_randao: view.randao_mixes.at_epoch(slot / SLOTS_PER_EPOCH),
            timestamp: view.imm.genesis_time + slot * self.spec.seconds_per_slot(),
        })
    }
}

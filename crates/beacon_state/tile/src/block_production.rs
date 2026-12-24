use std::time::{Duration, Instant};

use flux_profiler::timed;
use silver_beacon_state_data::{B256, BeaconBlockHeader, Slot, StateId, StateView};
use silver_common::{
    BeaconStateEvent, BidPolicy, BuilderBidsResponse, EngineGetPayloadReq, EngineGetPayloadResp,
    EnginePreparePayloadReq, EnginePreparePayloadResp, PayloadFrame, PreparedPayloadAttributes,
    ProduceBlockFailure, ProducedBlock, ProducedEnvelope, SidecarBidRequest, SidecarBidResponse,
    TCacheProducer, TCacheRead, TProducer, routes,
    ssz_hash::{BlockFork, HashedBody},
    ssz_view::{BuilderBidFuluView, SignedBuilderBidFuluView},
    typed, wei_saturating,
};

use crate::block::{AppliedBlock, BidBranch};

mod bid_commitment;
mod bid_weight;
mod block_draft;
mod local_payloads;
mod payload_basis;
mod submitted_body;

pub use bid_commitment::{BidCommitment, ProposalParent};
pub use block_draft::{BlockDraft, BodyOperations, PayloadSource};
use local_payloads::LocalPayloads;
pub use payload_basis::{PayloadBasis, PayloadContext, PayloadInputs};
use submitted_body::SubmittedBody;

type Reader = typed::Reader<routes::BeaconState>;
type BoundaryPin = typed::Pin<routes::BoundaryProcessing, routes::BeaconState>;

/// Requests with equal proposals are served one block.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Proposal {
    pub slot: Slot,
    pub parent_root: B256,
    pub randao_reveal: [u8; 96],
    pub graffiti: [u8; 32],
    pub bid_policy: BidPolicy,
    pub builder_config_hash: Option<B256>,
}

impl Proposal {
    fn builds_on(&self, slot: Slot, parent_root: B256) -> bool {
        self.slot == slot && self.parent_root == parent_root
    }

    /// Whether to commit to a sidecar's `signed_bid` rather than to `local`.
    pub fn prefers_sidecar_bid(&self, signed_bid: &[u8], local: Option<&PayloadFrame<'_>>) -> bool {
        let bid = SignedBuilderBidFuluView::message(signed_bid);
        let bid_wei = wei_saturating(BuilderBidFuluView::value(bid));
        let bid_gwei = u64::try_from(bid_wei / 1_000_000_000).unwrap_or(u64::MAX);
        let boost = self.bid_policy.builder_boost_factor;
        let wins = self.bid_policy.admits(bid_gwei) &&
            local.is_none_or(|local| {
                !local.should_override_builder &&
                    bid_wei.saturating_mul(boost.into()) / 100 >
                        wei_saturating(&local.block_value)
            });
        silver_log::info!(
            slot = self.slot,
            bid_wei,
            local_wei = local.map(|local| wei_saturating(&local.block_value)),
            should_override_builder = local.is_some_and(|local| local.should_override_builder),
            boost,
            wins,
            "sidecar bid against the local payload"
        );
        wins
    }
}

#[derive(Clone, Copy)]
enum PayloadStage {
    Preparing,
    Prepared { payload_id: [u8; 8] },
    Fetching { payload_id: [u8; 8] },
}

/// `engine_id` tags the EL's requests, so a stale answer finds nothing.
struct AskedPayload {
    engine_id: u64,
    context: PayloadContext,
    stage: PayloadStage,
}

impl AskedPayload {
    fn fetch(&mut self, payload_id: [u8; 8]) -> EngineGetPayloadReq {
        self.stage = PayloadStage::Fetching { payload_id };
        EngineGetPayloadReq { id: self.engine_id, payload_id, fork: self.context.fork }
    }
}

enum BidReply {
    NotAsked,
    Awaiting,
    Answered(Option<BoundaryPin>),
}

impl BidReply {
    fn is_awaited(&self) -> bool {
        matches!(self, Self::Awaiting)
    }

    fn answer(&mut self, bids: Option<TCacheRead>, reader: &mut Reader) {
        *self =
            Self::Answered(bids.map(|bids| reader.acquire_in::<routes::BoundaryProcessing>(bids)));
    }

    /// `None` while awaited.
    fn settled(&self) -> Option<Option<BoundaryPin>> {
        match self {
            Self::NotAsked => Some(None),
            Self::Awaiting => None,
            Self::Answered(bids) => Some(bids.clone()),
        }
    }
}

/// The one block being built, for `slot` on `parent_root`: the EL's payload
/// and the sidecar's bid.
struct BlockBuild {
    slot: Slot,
    parent_root: B256,
    /// `None` when not asked of the EL, or refused by it.
    asked: Option<AskedPayload>,
    local: Option<Result<BoundaryPin, ProduceBlockFailure>>,
    payload_deadline: Option<Instant>,
    parent_hash: B256,
    bid: BidReply,
}

impl BlockBuild {
    fn builds_on(&self, slot: Slot, parent_root: B256) -> bool {
        self.slot == slot && self.parent_root == parent_root
    }

    fn fail_payload(&mut self) {
        self.asked = None;
        self.local = Some(Err(ProduceBlockFailure::PayloadUnavailable));
    }
}

/// `bids` are the builders' answer to this Gloas request alone.
struct Request {
    id: u64,
    proposal: Proposal,
    bids: BidReply,
    deadline: Instant,
}

/// A proposal whose answers are in.
pub struct CompleteProposal {
    pub proposal: Proposal,
    pub local: Result<BoundaryPin, ProduceBlockFailure>,
    /// The sidecar's bid before Gloas, the builders' bids since.
    pub bids: Option<BoundaryPin>,
    context: Option<PayloadContext>,
}

impl CompleteProposal {
    /// The local payload, when the EL built it on `parent`.
    pub fn local_on(&self, parent: &ProposalParent) -> Option<&BoundaryPin> {
        let context = self.context?;
        self.local.as_ref().ok().filter(|_| {
            context.head_block_hash == parent.branch.parent_hash &&
                context.full_parent == parent.full
        })
    }
}

/// A block with its state root filled in, and the post-state that gave it.
pub struct SealedBlock {
    pub header: BeaconBlockHeader,
    pub body: HashedBody,
    pub block_root: B256,
    pub post_state: AppliedBlock,
}

/// The committed post-state lets import skip the signed block's state
/// transition.
struct BuiltBlock {
    proposal: Proposal,
    block: ProducedBlock,
    payload: Option<BoundaryPin>,
    body: HashedBody,
    block_root: B256,
    post_state: Option<AppliedBlock>,
    /// Gloas: what the block builds on, and whether on the parent's payload.
    branch: Option<(BidBranch, bool)>,
}

/// Our own block: the open requests, what the EL was asked to prepare, and
/// the block built last. A payload basis is announced once while the API has
/// `payload_attributes` subscribers.
pub struct BlockProduction {
    building: Option<BlockBuild>,
    requests: Vec<Request>,
    built: Option<BuiltBlock>,
    submitted: SubmittedBody,
    local_payloads: LocalPayloads,
    next_engine_id: u64,
    payload_timeout: Duration,
    attributes_wanted: bool,
    announced: Option<PayloadBasis>,
    /// Kept for the basis they were computed on, so a slot both prepared and
    /// announced is swept once.
    inputs: Option<(PayloadBasis, PayloadInputs)>,
}

impl BlockProduction {
    pub fn new(payload_timeout: Duration) -> Self {
        Self {
            building: None,
            requests: Vec::new(),
            built: None,
            submitted: SubmittedBody::default(),
            local_payloads: LocalPayloads::default(),
            next_engine_id: 0,
            payload_timeout,
            attributes_wanted: false,
            announced: None,
            inputs: None,
        }
    }

    fn building_on(&mut self, slot: Slot, parent_root: B256) -> Option<&mut BlockBuild> {
        self.building.as_mut().filter(|build| build.builds_on(slot, parent_root))
    }

    /// The build for `slot` on `parent_root`, replacing another one. Requests
    /// still waiting on the replaced build fail: its parent has been
    /// overtaken.
    fn build(&mut self, slot: Slot, parent_root: B256) -> &mut BlockBuild {
        self.building.take_if(|build| !build.builds_on(slot, parent_root));
        self.building.get_or_insert_with(|| BlockBuild {
            slot,
            parent_root,
            asked: None,
            local: None,
            payload_deadline: None,
            parent_hash: [0; 32],
            bid: BidReply::NotAsked,
        })
    }

    /// Slot and parent.
    pub fn asked_payload(&self) -> Option<(Slot, B256)> {
        let build = self.building.as_ref().filter(|build| build.asked.is_some())?;
        Some((build.slot, build.parent_root))
    }

    /// Whether the EL was asked for `basis`. A payload of the same slot and
    /// parent on another basis is dropped.
    pub fn is_preparing(&mut self, basis: &PayloadBasis) -> bool {
        let Some(build) = self.building_on(basis.slot, basis.head_root) else {
            return false;
        };
        if build.asked.as_ref().is_some_and(|asked| asked.context == basis.context) {
            return true;
        }
        build.asked = None;
        build.local = None;
        false
    }

    pub fn known_inputs(&self, basis: &PayloadBasis) -> Option<PayloadInputs> {
        let (computed_for, inputs) = self.inputs.as_ref()?;
        computed_for.shares_inputs_with(basis).then_some(*inputs)
    }

    pub fn prepare(
        &mut self,
        basis: &PayloadBasis,
        inputs: &PayloadInputs,
    ) -> EnginePreparePayloadReq {
        let PayloadBasis { slot, head_root, context, .. } = *basis;
        let id = self.next_engine_id;
        self.next_engine_id += 1;
        let waiting =
            self.requests.iter().any(|request| request.proposal.builds_on(slot, head_root));
        self.built.take_if(|built| {
            built.proposal.builds_on(slot, head_root) && context.fork.since_gloas()
        });
        let build = self.build(slot, head_root);
        build.asked = Some(AskedPayload { engine_id: id, context, stage: PayloadStage::Preparing });
        build.local = None;
        if !waiting {
            build.payload_deadline = None;
        }
        self.local_payloads.retain_branch(slot, head_root, context.head_block_hash);
        EnginePreparePayloadReq {
            id,
            head_block_hash: context.head_block_hash,
            safe_block_hash: basis.safe_block_hash,
            finalized_block_hash: basis.finalized_block_hash,
            attrs_timestamp: basis.timestamp,
            attrs_prev_randao: inputs.prev_randao,
            attrs_fee_recipient: context.fee_recipient,
            attrs_parent_beacon_block_root: head_root,
            attrs_withdrawals: inputs.withdrawals,
            is_gloas: context.fork.since_gloas(),
            attrs_slot_number: slot,
            attrs_target_gas_limit: context.target_gas_limit,
        }
    }

    /// Before Gloas a payload already fetched is fetched again, for the EL's
    /// latest build.
    pub fn fetch_prepared(&mut self, proposal: &Proposal) -> Option<EngineGetPayloadReq> {
        let build = self.building_on(proposal.slot, proposal.parent_root)?;
        let asked = build.asked.as_mut()?;
        match asked.stage {
            PayloadStage::Prepared { payload_id }
                if build.local.is_none() || !asked.context.fork.since_gloas() =>
            {
                Some(asked.fetch(payload_id))
            }
            _ => None,
        }
    }

    /// Before Gloas: waits for the payload `local` says is coming, and for the
    /// sidecar's bid unless the request weights it at zero. The build's
    /// requests share both. Returns the bid's request when it is still to be
    /// sent.
    pub fn await_payload(
        &mut self,
        id: u64,
        proposal: Proposal,
        local: Result<(), ProduceBlockFailure>,
        bid_request: impl FnOnce() -> SidecarBidRequest,
    ) -> Result<Option<SidecarBidRequest>, ProduceBlockFailure> {
        let deadline = Instant::now() + self.payload_timeout;
        let build = self.build(proposal.slot, proposal.parent_root);
        let bid_counts = proposal.bid_policy.builder_boost_factor != 0;
        let to_ask = bid_counts && matches!(build.bid, BidReply::NotAsked);
        let bid_request = to_ask.then(bid_request).inspect(|request| {
            build.parent_hash = request.parent_hash;
            build.bid = BidReply::Awaiting;
        });
        match local {
            Ok(()) => {
                build.local = None;
                build.payload_deadline = Some(deadline);
            }
            Err(failure) if bid_counts => build.local = Some(Err(failure)),
            Err(failure) => return Err(failure),
        }
        self.requests.push(Request { id, proposal, bids: BidReply::NotAsked, deadline });
        Ok(bid_request)
    }

    /// Since Gloas: waits for the payload `local` says is coming, and for the
    /// builders' bids if the request names builders. Returns whether it does.
    pub fn await_bids(
        &mut self,
        id: u64,
        proposal: Proposal,
        local: Result<(), ProduceBlockFailure>,
    ) -> bool {
        let deadline = Instant::now() + self.payload_timeout;
        let build = self.build(proposal.slot, proposal.parent_root);
        match local {
            Ok(()) => {
                build.payload_deadline.get_or_insert(deadline);
            }
            Err(failure) => build.local = Some(Err(failure)),
        }
        let asks = proposal.builder_config_hash.is_some();
        let bids = if asks { BidReply::Awaiting } else { BidReply::NotAsked };
        self.requests.push(Request { id, proposal, bids, deadline });
        asks
    }

    pub fn on_payload_prepared(
        &mut self,
        response: EnginePreparePayloadResp,
    ) -> Option<EngineGetPayloadReq> {
        let build = self.building.as_mut()?;
        let asked = build.asked.as_mut().filter(|asked| {
            asked.engine_id == response.id && matches!(asked.stage, PayloadStage::Preparing)
        })?;
        match response.payload_id {
            // Refused: the next request prepares again.
            None => build.fail_payload(),
            Some(payload_id) if self.requests.is_empty() => {
                asked.stage = PayloadStage::Prepared { payload_id };
            }
            Some(payload_id) => return Some(asked.fetch(payload_id)),
        }
        None
    }

    /// The payload goes back to prepared, so a later request fetches the
    /// EL's latest build.
    pub fn on_payload(&mut self, response: EngineGetPayloadResp, reader: &mut Reader) {
        let Some(build) = self.building.as_mut() else { return };
        let Some(asked) = build.asked.as_mut().filter(|asked| asked.engine_id == response.id)
        else {
            return;
        };
        let PayloadStage::Fetching { payload_id } = asked.stage else {
            return;
        };
        asked.stage = PayloadStage::Prepared { payload_id };
        build.local = Some(
            response
                .data
                .map(|data| reader.acquire_in::<routes::BoundaryProcessing>(data))
                .ok_or(ProduceBlockFailure::PayloadUnavailable),
        );
    }

    pub fn on_sidecar_bid(&mut self, answer: SidecarBidResponse, reader: &mut Reader) {
        let awaiting = self.building.as_mut().filter(|build| {
            build.slot == answer.slot &&
                build.parent_hash == answer.parent_hash &&
                build.bid.is_awaited()
        });
        if let Some(build) = awaiting {
            build.bid.answer(answer.signed_bid, reader);
        }
    }

    pub fn on_builder_bids(&mut self, response: BuilderBidsResponse, reader: &mut Reader) {
        let awaiting = self
            .requests
            .iter_mut()
            .find(|request| request.id == response.request_id && request.bids.is_awaited());
        if let Some(request) = awaiting {
            request.bids.answer(response.bids, reader);
        }
    }

    /// Goes on without the EL's payload, and without the builders' bids, once
    /// they are later than the timeout.
    pub fn expire_waits(&mut self) {
        let now = Instant::now();
        if let Some(build) = self.building.as_mut().filter(|build| {
            build.local.is_none() && build.payload_deadline.is_some_and(|deadline| deadline <= now)
        }) {
            silver_log::warn!(slot = build.slot, "the EL's payload is late; built without it");
            build.fail_payload();
        }
        for request in &mut self.requests {
            if request.deadline <= now && request.bids.is_awaited() {
                silver_log::warn!(
                    slot = request.proposal.slot,
                    "builder bids are late; used available candidates"
                );
                request.bids = BidReply::Answered(None);
            }
        }
    }

    /// The first request that waits for nothing more, by its id. It fails when
    /// its build was replaced.
    pub fn next_complete(
        &mut self,
    ) -> Option<(u64, Result<CompleteProposal, ProduceBlockFailure>)> {
        let mut requests = self.requests.iter().enumerate();
        let (at, complete) =
            requests.find_map(|(at, request)| Some((at, self.completed(request)?)))?;
        Some((self.requests.remove(at).id, complete))
    }

    /// `None` while `request` waits.
    fn completed(
        &self,
        request: &Request,
    ) -> Option<Result<CompleteProposal, ProduceBlockFailure>> {
        let proposal = request.proposal;
        let building = self.building.as_ref();
        let Some(build) =
            building.filter(|build| build.builds_on(proposal.slot, proposal.parent_root))
        else {
            return Some(Err(ProduceBlockFailure::PayloadUnavailable));
        };
        let local = build.local.as_ref()?;
        let bids = build.bid.settled()?.or(request.bids.settled()?);
        let context = build.asked.as_ref().map(|asked| asked.context);
        Some(Ok(CompleteProposal { proposal, local: local.clone(), bids, context }))
    }

    /// The sidecar's bid fails the block: no other request is built on it.
    pub fn drop_sidecar_bid(&mut self) {
        if let Some(build) = &mut self.building {
            build.bid = BidReply::Answered(None);
        }
    }

    /// The block built for an equal proposal. Dropped once `head`, the branch
    /// the head is built on, is another one, or its bytes are overwritten.
    pub fn built_for(
        &mut self,
        proposal: &Proposal,
        head: Option<(BidBranch, bool)>,
        producer: &TProducer,
    ) -> Option<ProducedBlock> {
        let built = self.built.as_ref().filter(|built| built.proposal == *proposal)?;
        let block = built.block;
        if (built.branch.is_some() && built.branch != head) ||
            producer.read_buffer(block.header).is_err()
        {
            self.built = None;
            return None;
        }
        let has_payload = block.envelope_header.is_none() ||
            self.local_payloads.holds(proposal.slot, &built.block_root);
        has_payload.then_some(block)
    }

    /// Writes the block and keeps it. A local payload behind a bid is kept
    /// first, to be revealed later.
    pub fn keep(
        &mut self,
        draft: &BlockDraft<'_>,
        encoded_body: &[u8],
        sealed: SealedBlock,
        post_state: &StateView<'_>,
        producer: &mut TProducer,
    ) -> Result<ProducedBlock, ProduceBlockFailure> {
        let SealedBlock { header, body, block_root, post_state: applied } = sealed;
        let (payload, value, builder_entry, branch) = match draft.payload {
            PayloadSource::Local { pin, frame } => (Some(*pin), frame.block_value, None, None),
            PayloadSource::Sidecar(signed_bid) => {
                let bid = SignedBuilderBidFuluView::message(signed_bid);
                (None, *BuilderBidFuluView::value(bid), None, None)
            }
            PayloadSource::Bid(bid, parent) => {
                let branch = Some((parent.branch, parent.full));
                (bid.local.as_ref(), bid.value, bid.builder_entry, branch)
            }
        };
        let envelope_header = match (branch, payload) {
            (Some((branch, _)), Some(payload)) => {
                Some(self.local_payloads.keep(branch, block_root, payload, post_state)?)
            }
            _ => None,
        };
        let (written, payload_at) = draft.write(&header, encoded_body, producer)?;
        draft.payload.log_assembled(header.slot);
        let block = ProducedBlock {
            header: written,
            payload_at,
            payload: payload.map(|pin| pin.to_read().into_untyped()),
            envelope_header,
            execution_payload_value: value,
            consensus_block_value: wei_from_gwei(applied.votes.proposer_reward.into()),
            builder_entry,
            body_root: body.root,
        };
        debug_assert_eq!(
            block.splices_payload(),
            matches!(body.fork, BlockFork::Fulu { .. }),
            "only a full Fulu block splices its payload into the contents"
        );
        self.built = Some(BuiltBlock {
            proposal: *draft.proposal,
            block,
            payload: payload.cloned(),
            body,
            block_root,
            post_state: Some(applied),
            branch,
        });
        Ok(block)
    }

    /// Our envelope for `block_root`, while that block is the head or can
    /// still follow it. `head` is the branch a block on the head extends.
    pub fn envelope(&self, block_root: &B256, head: &BidBranch) -> Option<ProducedEnvelope> {
        self.local_payloads.envelope(block_root, head)
    }

    /// `body`'s `(body_root, fork)` when this node built it or the API hashed
    /// it. Comparing the bytes is cheaper than hashing the payload again.
    #[timed]
    pub fn body_hash(
        &mut self,
        slot: Slot,
        body: &[u8],
        producer: &TProducer,
    ) -> Option<HashedBody> {
        if let Some(built) = self.built.as_ref().filter(|built| built.proposal.slot == slot) &&
            let Ok(header) = producer.read_buffer(built.block.header) &&
            let Ok(payload) = built.payload.as_ref().map(BoundaryPin::buffer).transpose() &&
            built.block.has_body(header, payload.map(|(payload, _)| payload), body)
        {
            return Some(built.body);
        }
        self.submitted.take(slot, body)
    }

    pub fn hold_submitted_body(&mut self, submission: BoundaryPin, hashed: HashedBody) {
        self.submitted.hold(submission, hashed);
    }

    pub fn take_produced_state(&mut self, block_root: &B256) -> Option<AppliedBlock> {
        self.built.as_mut().filter(|built| built.block_root == *block_root)?.post_state.take()
    }

    pub fn state_ids_mut(&mut self) -> impl Iterator<Item = &mut StateId> {
        self.built
            .iter_mut()
            .flat_map(|built| built.post_state.iter_mut())
            .map(|post_state| &mut post_state.id)
    }

    pub fn drop_outdated(&mut self, parent_known: impl Fn(&B256) -> bool) {
        self.built.take_if(|built| !parent_known(&built.proposal.parent_root));
    }

    pub fn prune_before(&mut self, slot: Slot) {
        self.building.take_if(|build| build.slot < slot);
        if let Some(built) = self.built.as_mut().filter(|built| built.proposal.slot < slot) {
            built.payload = None;
        }
        self.local_payloads.prune_before(slot);
        self.submitted.prune_before(slot);
    }

    pub fn want_attributes(&mut self, wanted: bool) {
        self.attributes_wanted = wanted;
        self.announced = None;
    }

    pub fn wants_attributes(&self) -> bool {
        self.attributes_wanted
    }

    /// Follows the next slot still to be produced. The slot stays announced
    /// through its own start, where fork choice re-decides its parent payload.
    pub fn slot_to_announce(&self, current: Slot, unproduced: Slot) -> Slot {
        match self.announced {
            Some(announced) if announced.slot >= current => announced.slot.max(unproduced),
            _ => unproduced,
        }
    }

    pub fn is_announced(&self, basis: &PayloadBasis) -> bool {
        self.announced.as_ref() == Some(basis)
    }

    /// Publishes each basis once, and only to subscribers.
    pub fn announce(
        &mut self,
        basis: &PayloadBasis,
        inputs: &PayloadInputs,
        producer: &mut TProducer,
    ) -> Option<BeaconStateEvent> {
        self.inputs = Some((*basis, *inputs));
        if !self.attributes_wanted || self.is_announced(basis) {
            return None;
        }
        let withdrawals = if inputs.withdrawals.is_empty() {
            None
        } else {
            Some(inputs.post_withdrawals(basis.slot, producer)?)
        };
        self.announced = Some(*basis);
        Some(BeaconStateEvent::PayloadAttributes(PreparedPayloadAttributes {
            proposal_slot: basis.slot,
            proposer_index: basis.proposer,
            parent_block_root: basis.head_root,
            parent_block_hash: basis.context.head_block_hash,
            parent_block_number: basis.parent_block_number,
            timestamp: basis.timestamp,
            prev_randao: inputs.prev_randao,
            fee_recipient: basis.context.fee_recipient,
            target_gas_limit: basis.context.target_gas_limit,
            withdrawals,
        }))
    }
}

fn wei_from_gwei(gwei: u128) -> [u8; 32] {
    let mut wei = [0; 32];
    wei[..16].copy_from_slice(&(gwei * 1_000_000_000).to_le_bytes());
    wei
}

#[cfg(test)]
mod tests {
    use super::*;

    impl BlockProduction {
        pub fn payload_id(&mut self, slot: Slot, parent_root: B256) -> Option<[u8; 8]> {
            match self.building_on(slot, parent_root)?.asked.as_ref()?.stage {
                PayloadStage::Prepared { payload_id } | PayloadStage::Fetching { payload_id } => {
                    Some(payload_id)
                }
                PayloadStage::Preparing => None,
            }
        }

        pub fn awaits_local_payload(&mut self, slot: Slot, parent_root: B256) -> bool {
            self.building_on(slot, parent_root).is_some_and(|build| build.local.is_none())
        }
    }
}

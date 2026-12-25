use std::{borrow::Cow, cmp::Reverse};

use silver_beacon_state_data::{
    B256, BUILDER_INDEX_SELF_BUILD, ExecutionPayloadBid, bls::G2_POINT_AT_INFINITY,
};
use silver_common::{
    BidPolicy, BuilderBid, PayloadFrame, ProduceBlockFailure,
    ssz_hash_gloas::{ExecutionRequestsView, RequestsLayout},
    ssz_view::{ExecutionPayloadView, SignedExecutionPayloadBidView},
};

use super::{BoundaryPin, bid_weight::BidWeight, wei_from_gwei};
use crate::{
    shared::{block::BidBranch, feedback::Feedback},
    stf::decode_bid,
};

/// What a Gloas proposal builds on.
pub struct ProposalParent {
    pub branch: BidBranch,
    /// Whether it builds on the parent's own payload.
    pub full: bool,
    /// Block hash of the parent's own payload.
    pub own_payload: B256,
    /// The own payload's requests when building on it, else empty.
    pub requests: Box<[u8]>,
    pub requests_layout: RequestsLayout,
    pub prev_randao: B256,
    /// Of the proposal's slot.
    pub timestamp: u64,
}

/// A bid checked on `parent`, which its block is then built on.
pub struct BidCommitment<'a> {
    pub(super) parent: &'a ProposalParent,
    /// SSZ `SignedExecutionPayloadBid`.
    pub(super) signed_bid: Cow<'a, [u8]>,
    /// Little-endian wei, including unweighted execution payments.
    pub(super) value: [u8; 32],
    weight: BidWeight,
    pub(super) local: Option<BoundaryPin>,
    pub(super) builds_on_full_parent: bool,
    pub(super) builder_entry: Option<u32>,
}

impl<'a> BidCommitment<'a> {
    /// The p2p pool's `bid`, weighted by the request's policy.
    pub fn pooled(
        bid: &ExecutionPayloadBid,
        signature: &[u8; 96],
        policy: &BidPolicy,
        parent: &'a ProposalParent,
    ) -> Option<Self> {
        let BidPolicy { min_bid, builder_boost_factor: boost } = *policy;
        if bid.value < min_bid {
            silver_log::info!(
                slot = bid.slot,
                value = bid.value,
                min_bid,
                boost,
                "best p2p bid is not admitted"
            );
            return None;
        }
        let mut signed_bid = Vec::new();
        bid.write_signed_ssz(signature, &mut signed_bid);
        let value = u128::from(bid.value);
        let weight = BidWeight::external(value, boost);
        Some(Self::external(signed_bid.into(), value, weight, None, parent))
    }

    /// `offer` when it is on the proposal's branch, its entry admits it and it
    /// passes `check`, the checks of a gossiped bid. Weighted by its entry's
    /// terms.
    pub fn offered(
        offer: &BuilderBid<'a>,
        parent: &'a ProposalParent,
        check: impl FnOnce(&ExecutionPayloadBid, &[u8; 96]) -> Result<bool, Feedback>,
    ) -> Option<Self> {
        let BuilderBid { entry, terms, signed_bid, .. } = *offer;
        let slot = parent.branch.slot;
        let Ok(bid) = decode_bid(signed_bid) else {
            silver_log::warn!(slot, entry, "builder bid is misframed");
            return None;
        };
        if BidBranch::from(&bid) != parent.branch {
            silver_log::warn!(slot, entry, "builder bid is for another branch");
            return None;
        }
        let counted = terms.counted(bid.value, bid.execution_payment);
        if counted < u128::from(terms.min_bid) {
            silver_log::info!(
                slot,
                entry,
                counted,
                min_bid = terms.min_bid,
                boost = terms.builder_boost_factor,
                "builder bid is not admitted"
            );
            return None;
        }
        if let Err(feedback) = check(&bid, SignedExecutionPayloadBidView::signature(signed_bid)) {
            let reason = match feedback {
                Feedback::Reject { reason, .. } => reason,
                _ => "ignored",
            };
            silver_log::warn!(slot, entry, reason, "builder bid refused");
            return None;
        }
        let weight = BidWeight::external(counted, terms.builder_boost_factor);
        silver_log::info!(
            slot,
            entry,
            value = bid.value,
            execution_payment = bid.execution_payment,
            ?weight,
            "builder bid verified"
        );
        let value = u128::from(bid.value) + u128::from(bid.execution_payment);
        Some(Self::external(signed_bid.into(), value, weight, Some(entry), parent))
    }

    fn external(
        signed_bid: Cow<'a, [u8]>,
        gwei: u128,
        weight: BidWeight,
        builder_entry: Option<u32>,
        parent: &'a ProposalParent,
    ) -> Self {
        Self {
            parent,
            signed_bid,
            value: wei_from_gwei(gwei),
            weight,
            local: None,
            builds_on_full_parent: parent.branch.parent_hash == parent.own_payload,
            builder_entry,
        }
    }

    /// A self-built bid on the EL's `payload`.
    pub fn local(
        payload: &BoundaryPin,
        parent: &'a ProposalParent,
    ) -> Result<Self, ProduceBlockFailure> {
        let (bytes, _) = payload.buffer().map_err(|_| ProduceBlockFailure::Internal)?;
        let frame = PayloadFrame::parse(bytes).ok_or(ProduceBlockFailure::Invalid)?;
        let (execution, requests) = (frame.execution_payload, frame.execution_requests);
        if !ExecutionPayloadView::check_canonical_gloas(execution) ||
            RequestsLayout::of(requests) != Some(parent.requests_layout) ||
            !ExecutionRequestsView::check_canonical(requests) ||
            ExecutionRequestsView::check_counts(requests).is_err() ||
            ExecutionPayloadView::slot_number(execution) != parent.branch.slot ||
            *ExecutionPayloadView::parent_hash(execution) != parent.branch.parent_hash ||
            ExecutionPayloadView::timestamp(execution) != parent.timestamp
        {
            return Err(ProduceBlockFailure::Invalid);
        }
        let bid = ExecutionPayloadBid {
            block_hash: *ExecutionPayloadView::block_hash(execution),
            prev_randao: *ExecutionPayloadView::prev_randao(execution),
            fee_recipient: *ExecutionPayloadView::fee_recipient(execution),
            gas_limit: ExecutionPayloadView::gas_limit(execution),
            blob_kzg_commitments: frame
                .commitments
                .chunks_exact(48)
                .map(|commitment| commitment.try_into().expect("48 bytes"))
                .collect(),
            execution_requests_root: ExecutionRequestsView::hash_tree_root(requests),
            ..Default::default()
        };
        let weight = if frame.should_override_builder {
            BidWeight::MAX
        } else {
            BidWeight::local(&frame.block_value)
        };
        let local = Some(payload.clone());
        Ok(Self { value: frame.block_value, weight, local, ..Self::self_built(bid, parent) })
    }

    /// A self-built bid whose payload is never revealed, so the slot's
    /// payload is empty. Its `block_hash` is zero, which no parent has.
    pub fn empty(parent: &'a ProposalParent) -> Self {
        let bid = ExecutionPayloadBid {
            prev_randao: parent.prev_randao,
            execution_requests_root: parent.requests_layout.empty_root(),
            ..Default::default()
        };
        Self::self_built(bid, parent)
    }

    fn self_built(payload: ExecutionPayloadBid, parent: &'a ProposalParent) -> Self {
        let bid = ExecutionPayloadBid {
            parent_block_hash: parent.branch.parent_hash,
            parent_block_root: parent.branch.parent_root,
            builder_index: BUILDER_INDEX_SELF_BUILD,
            slot: parent.branch.slot,
            ..payload
        };
        let mut signed_bid = Vec::new();
        bid.write_signed_ssz(&G2_POINT_AT_INFINITY, &mut signed_bid);
        Self {
            parent,
            signed_bid: signed_bid.into(),
            value: [0; 32],
            weight: BidWeight::local(&[0; 32]),
            local: None,
            builds_on_full_parent: parent.full,
            builder_entry: None,
        }
    }

    /// The first of equal bids wins.
    pub fn heavier(self, later: Self) -> Self {
        if later.weight > self.weight { later } else { self }
    }

    /// In the order to try them. The local payload wins a tie.
    pub fn ranked(local: Option<Self>, external: Option<Self>) -> impl Iterator<Item = Self> {
        let mut ranked = [local, external];
        ranked.sort_by_key(|bid| Reverse(bid.as_ref().map(|bid| bid.weight)));
        ranked.into_iter().flatten()
    }
}

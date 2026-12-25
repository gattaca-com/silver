use flux_profiler::timed;
use silver_beacon_state_data::{Builder, ExecutionPayloadBid, SLOTS_PER_EPOCH};
use silver_common::ssz_view::{
    ProposerPreferencesView as Prefs, SIGNED_PROPOSER_PREFERENCES_SIZE,
    SignedProposerPreferencesView,
};
use silver_ssz::ssz_view::SignedExecutionPayloadBidView;

use super::{BeaconStateTile, Feedback};
use crate::{
    components::{
        builder_bids::{BidParent, BuilderBids},
        fork_choice::{
            ForkChoiceNode, compute_shuffling_dependent_slot,
            compute_shuffling_lookahead_start_slot,
        },
    },
    stf::decode_bid,
};

impl BeaconStateTile {
    #[timed]
    pub(super) fn handle_execution_payload_bid(&mut self, signed_bid: &[u8]) -> Feedback {
        let Ok(bid) = decode_bid(signed_bid) else {
            return Feedback::reject("bid malformed");
        };
        let signature = SignedExecutionPayloadBidView::signature(signed_bid);
        if let Err(feedback) = self.builder_bids.admit(&bid, &self.ticker) {
            return feedback;
        }
        let proposing = self
            .fork_choice
            .shuffling_dependent_root(&bid.parent_block_root, bid.slot / SLOTS_PER_EPOCH)
            .is_some_and(|root| self.proposer_settings.is_local(bid.slot, &root));
        // Our own proposal still weighs a higher bid past the limit, else a
        // builder could show us only its low bids.
        match self.check_bid_on_parent(&bid, signature, |_, has_room| has_room || proposing) {
            Ok(has_room) => self.builder_bids.record(bid, *signature, has_room),
            Err(feedback) => feedback,
        }
    }

    /// What a bid must pass however it arrived: its parent, its builder's
    /// standing, then `accepts_builder` given whether the builder is within its
    /// bid limit, then its signature. Returns that limit.
    pub(super) fn check_bid_on_parent(
        &mut self,
        bid: &ExecutionPayloadBid,
        signature: &[u8; 96],
        accepts_builder: impl Fn(&Builder, bool) -> bool,
    ) -> Result<bool, Feedback> {
        BuilderBids::check_contents(bid, &self.spec)?;

        let Some(parent) = self.fork_choice.block(&bid.parent_block_root) else {
            return Err(Feedback::Ignore);
        };
        let parent_state = parent.state_id;
        let view = self.states.read_view(parent_state);
        let bid_parent =
            BidParent { slot: parent.slot, payload: parent.payload.bid_block_hash, state: &view };
        let full = bid_parent.check(bid, || self.bid_suits_proposer_and_head(bid, parent))?;

        // The spec checks the builder on `process_slots(parent, bid.slot)`.
        // Only epoch processing moves what those checks read (finalization,
        // pending payments); `process_slot` touches none of it. So the
        // epoch-start state of the bid's epoch is exact, and it is the cached
        // one the slot tick reuses rather than a fork-choice advance.
        let at_bid = self.epoch_start_state(parent_state, bid.slot);
        let view = self.states.read_view(at_bid);
        let requests = &self.payload_execution_requests;
        let full_parent = full.then_some(&bid.parent_block_root);
        let exits = full_parent.into_iter().flat_map(|root| requests.builder_exits(root));
        self.builder_bids.check_builder(bid, signature, &view, exits, accepts_builder)
    }

    /// The payload the bid builds on must be verified, for its gas limit to
    /// bound the bid's.
    fn bid_suits_proposer_and_head(
        &self,
        bid: &ExecutionPayloadBid,
        parent: &ForkChoiceNode,
    ) -> bool {
        let dependent_root = self
            .fork_choice
            .shuffling_dependent_root(&bid.parent_block_root, bid.slot / SLOTS_PER_EPOCH);
        let parent_gas_limit = || {
            let owner = self.fork_choice.payload_owner(parent, &bid.parent_block_hash)?;
            owner.payload.verified.then(|| self.payload_gas_limit(owner))
        };
        dependent_root
            .is_some_and(|root| self.proposer_settings.accepts_bid(bid, &root, parent_gas_limit)) &&
            self.is_bid_compatible_with_head(bid)
    }

    /// Spec `is_bid_compatible_with_head`.
    fn is_bid_compatible_with_head(&self, bid: &ExecutionPayloadBid) -> bool {
        let head = self.fork_choice.head();
        let head_state = self.states.read_view(head.state_id);
        let head_slot = head_state.slot.state();
        // Pre-Gloas the head block carries its payload, which the header holds.
        let head_parent_hash = if head.payload.is_gloas {
            head_slot.latest_execution_payload_bid.parent_block_hash
        } else {
            head_slot.latest_execution_payload_header.parent_hash
        };

        let builds_on_parent_payload = bid.parent_block_hash == head_parent_hash;
        let header = &head_slot.latest_block_header;
        if bid.parent_block_root == header.parent_root && builds_on_parent_payload {
            // A proposer only builds on the head's parent to re-org the head.
            return head.slot + 1 == bid.slot &&
                (!head.timely ||
                    self.equivocates(head.slot, header.proposer_index, &head.block_root));
        }
        if bid.parent_block_root != head.block_root {
            return false;
        }
        if self.fork_choice.should_build_on_full(head, bid.slot) {
            bid.parent_block_hash == head.payload.bid_block_hash
        } else {
            builds_on_parent_payload
        }
    }

    #[timed]
    pub(super) fn handle_proposer_preferences(&mut self, data: &[u8], local: bool) -> Feedback {
        let Ok(signed) = <&[u8; SIGNED_PROPOSER_PREFERENCES_SIZE]>::try_from(data) else {
            return Feedback::reject("proposer preferences size");
        };
        let prefs = SignedProposerPreferencesView::message(signed);
        let proposal_epoch = Prefs::proposal_slot(prefs) / SLOTS_PER_EPOCH;
        let lookahead_start = compute_shuffling_lookahead_start_slot(proposal_epoch);
        if let Err(feedback) = self.proposer_settings.admit_preferences(
            signed,
            local,
            lookahead_start,
            &self.ticker,
            &self.spec,
        ) {
            return feedback;
        }

        let Some(block) = self.fork_choice.block(Prefs::dependent_root(prefs)) else {
            return Feedback::Ignore;
        };
        let dependent_slot = compute_shuffling_dependent_slot(proposal_epoch);
        if block.slot > dependent_slot {
            return Feedback::reject("proposer preferences dependent root too late");
        }
        if !self.fork_choice.is_valid_dependent_root(block, dependent_slot) {
            return Feedback::Ignore;
        }

        let at_lookahead = self.epoch_start_state(block.state_id, lookahead_start);
        let view = self.states.read_view(at_lookahead);
        self.proposer_settings.record_preferences(signed, local, &view, lookahead_start, &self.spec)
    }
}

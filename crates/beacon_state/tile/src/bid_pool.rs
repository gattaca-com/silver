use std::collections::hash_map::Entry;

use rustc_hash::FxHashMap;
use silver_beacon_state_data::{
    B256, BidBuilderError, Builder, BuilderRegistry, ExecutionPayloadBid, MIN_SEED_LOOKAHEAD,
    SLOTS_PER_EPOCH, Slot, SpecConfig, StateView,
};
use silver_common::{
    ssz_view::{BUILDER_EXIT_REQUEST_SIZE, BuilderExitRequestView},
    ticker::{MAXIMUM_GOSSIP_CLOCK_DISPARITY, SlotTicker},
};

use crate::{feedback::Feedback, stf::verify_execution_payload_bid_signature};

/// The branch a bid extends: a parent beacon block and, through its full or
/// empty payload, a parent execution payload. Bids compete within a branch.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct BidBranch {
    pub slot: Slot,
    pub parent_root: B256,
    pub parent_hash: B256,
}

impl From<&ExecutionPayloadBid> for BidBranch {
    fn from(bid: &ExecutionPayloadBid) -> Self {
        Self {
            slot: bid.slot,
            parent_root: bid.parent_block_root,
            parent_hash: bid.parent_block_hash,
        }
    }
}

/// The block a bid names as its parent.
pub struct BidParent<'a> {
    pub slot: Slot,
    /// Block hash of the parent's own payload.
    pub payload: B256,
    pub state: &'a StateView<'a>,
}

impl BidParent<'_> {
    /// Returns whether `bid` builds on the parent's own payload, and not on the
    /// one the parent itself built on. `suits` is asked only about those two.
    pub fn check(
        &self,
        bid: &ExecutionPayloadBid,
        suits: impl FnOnce() -> bool,
    ) -> Result<bool, Feedback> {
        if bid.slot <= self.slot {
            return Err(Feedback::reject("bid slot not after parent"));
        }
        let state = self.state.slot.state();
        let epoch = state.slot / SLOTS_PER_EPOCH;
        let full = bid.parent_block_hash == self.payload;
        if bid.slot / SLOTS_PER_EPOCH > epoch + MIN_SEED_LOOKAHEAD ||
            !(full || bid.parent_block_hash == state.latest_block_hash) ||
            !suits()
        {
            return Err(Feedback::Ignore);
        }
        if bid.prev_randao != self.state.randao_mixes.at_epoch(epoch) {
            return Err(Feedback::reject("bid prev_randao mismatch"));
        }
        Ok(full)
    }
}

struct BidPoolEntry {
    bid: ExecutionPayloadBid,
    signature: [u8; 96],
}

/// Highest-payout verified bid per branch, and how many bids each builder
/// has had verified on each branch.
#[derive(Default)]
pub struct BidPool {
    slot: Slot,
    best: FxHashMap<BidBranch, BidPoolEntry>,
    counts: FxHashMap<(BidBranch, u64), u64>,
}

impl BidPool {
    /// What the proposer is paid: in-protocol `value` plus an out-of-protocol
    /// `execution_payment`. Widened so peer-supplied fields cannot overflow.
    pub fn payout(bid: &ExecutionPayloadBid) -> u128 {
        bid.value as u128 + bid.execution_payment as u128
    }

    pub fn admit(&self, bid: &ExecutionPayloadBid, clock: &SlotTicker) -> Result<(), Feedback> {
        let is_current =
            |slot| clock.is_current_slot_with_disparity(slot, MAXIMUM_GOSSIP_CLOCK_DISPARITY);
        if !self.is_candidate(bid) ||
            !(is_current(bid.slot) || (bid.slot > 0 && is_current(bid.slot - 1))) ||
            clock.is_before_payload_attestation_due(bid.slot.saturating_sub(1))
        {
            return Err(Feedback::Ignore);
        }
        // In-protocol bids pay only through `value`; the pool also ranks
        // out-of-protocol bids, so gossip refuses them here.
        if bid.execution_payment != 0 {
            return Err(Feedback::reject("bid has execution payment"));
        }
        Ok(())
    }

    fn is_candidate(&self, bid: &ExecutionPayloadBid) -> bool {
        self.best
            .get(&BidBranch::from(bid))
            .is_none_or(|best| Self::payout(bid) > Self::payout(&best.bid))
    }

    pub fn check_contents(bid: &ExecutionPayloadBid, spec: &SpecConfig) -> Result<(), Feedback> {
        if bid.block_hash == bid.parent_block_hash {
            return Err(Feedback::reject("bid block hash equals parent"));
        }
        let blob_params = spec.blob_params_at(bid.slot / SLOTS_PER_EPOCH);
        if bid.blob_kzg_commitments.len() > blob_params.max_blobs_per_block as usize {
            return Err(Feedback::reject("bid too many blob commitments"));
        }
        Ok(())
    }

    /// The builder's standing on `state`, then `accepts_builder` given whether
    /// the builder is within its bid limit, then the signature. Returns whether
    /// it is within. `parent_exits` apply only in the bid's own block, so
    /// `state` still shows their builders active.
    pub fn check_builder<'a>(
        &self,
        bid: &ExecutionPayloadBid,
        signature: &[u8; 96],
        state: &StateView<'_>,
        mut parent_exits: impl Iterator<Item = &'a [u8; BUILDER_EXIT_REQUEST_SIZE]>,
        accepts_builder: impl Fn(&Builder, bool) -> bool,
    ) -> Result<bool, Feedback> {
        let finalized_epoch = state.epoch.state().finalized_checkpoint.epoch;
        let registry = BuilderRegistry::of_reader(state);
        let builder = match registry.check_bid(finalized_epoch, bid.builder_index, bid.value) {
            Ok(builder) => builder,
            Err(e @ BidBuilderError::InsufficientBalance { .. }) => {
                silver_log::debug!(?e, "execution payload bid ignored");
                return Err(Feedback::Ignore);
            }
            Err(e) => {
                silver_log::debug!(?e, "invalid execution payload bid");
                return Err(Feedback::reject("bid invalid"));
            }
        };
        let exiting = parent_exits.any(|request| {
            *BuilderExitRequestView::pubkey(request) == builder.pubkey &&
                *BuilderExitRequestView::source_address(request) == builder.execution_address
        });
        if exiting {
            return Err(Feedback::Ignore);
        }
        let has_room = self.count(bid) < registry.bid_limit(bid.builder_index);
        if !accepts_builder(builder, has_room) {
            return Err(Feedback::Ignore);
        }

        // Last of the checks: a pairing costs more than all of them together.
        if let Err(e) = verify_execution_payload_bid_signature(
            state.imm,
            &state.epoch,
            &state.builders,
            bid,
            signature,
        ) {
            silver_log::debug!(?e, "execution payload bid signature rejected");
            return Err(Feedback::reject("bid bad signature"));
        }
        Ok(has_room)
    }

    /// Verified bids from `bid`'s builder on `bid`'s branch.
    fn count(&self, bid: &ExecutionPayloadBid) -> u64 {
        self.counts.get(&(BidBranch::from(bid), bid.builder_index)).copied().unwrap_or(0)
    }

    /// `bid` passed validation and its signature verified.
    pub fn record(
        &mut self,
        bid: ExecutionPayloadBid,
        signature: [u8; 96],
        has_room: bool,
    ) -> Feedback {
        self.add(bid, signature);
        if has_room { Feedback::Accept } else { Feedback::Ignore }
    }

    fn add(&mut self, bid: ExecutionPayloadBid, signature: [u8; 96]) {
        let branch = BidBranch::from(&bid);
        *self.counts.entry((branch, bid.builder_index)).or_default() += 1;
        match self.best.entry(branch) {
            Entry::Occupied(mut best) => {
                if Self::payout(&bid) > Self::payout(&best.get().bid) {
                    best.insert(BidPoolEntry { bid, signature });
                }
            }
            Entry::Vacant(slot) => {
                slot.insert(BidPoolEntry { bid, signature });
            }
        }
    }

    /// Left in place: a retried request commits to the same bid.
    pub fn best(&self, branch: &BidBranch) -> Option<(&ExecutionPayloadBid, &[u8; 96])> {
        self.best.get(branch).map(|BidPoolEntry { bid, signature }| (bid, signature))
    }

    /// Next-slot bids arrive during the current slot, so they are kept.
    pub fn on_slot(&mut self, slot: Slot) {
        if slot > self.slot {
            self.slot = slot;
            self.best.retain(|branch, _| branch.slot >= slot);
            self.counts.retain(|(branch, _), _| branch.slot >= slot);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bid(slot: Slot, parent: u8, hash: u8, builder: u64, value: u64) -> ExecutionPayloadBid {
        ExecutionPayloadBid {
            slot,
            parent_block_root: [parent; 32],
            parent_block_hash: [hash; 32],
            builder_index: builder,
            value,
            ..Default::default()
        }
    }

    fn branch(slot: Slot, parent: u8, hash: u8) -> BidBranch {
        BidBranch::from(&bid(slot, parent, hash, 0, 0))
    }

    #[test]
    fn builder_is_counted_per_branch() {
        let mut pool = BidPool::default();
        pool.add(bid(5, 1, 1, 7, 10), [0; 96]);
        assert!(pool.is_candidate(&bid(5, 1, 1, 7, 20)), "a builder may raise its own bid");
        pool.add(bid(5, 1, 1, 7, 20), [0; 96]);
        assert_eq!(pool.count(&bid(5, 1, 1, 7, 0)), 2);
        assert_eq!(pool.count(&bid(5, 1, 2, 7, 0)), 0, "the parent's other payload");
        assert_eq!(pool.count(&bid(5, 2, 1, 7, 0)), 0, "another parent");
        assert_eq!(pool.count(&bid(5, 1, 1, 8, 0)), 0, "another builder");
    }

    #[test]
    fn only_a_strictly_higher_payout_competes() {
        let mut pool = BidPool::default();
        pool.add(bid(5, 1, 1, 7, 10), [0; 96]);
        assert!(!pool.is_candidate(&bid(5, 1, 1, 8, 10)), "a tie is not higher");
        assert!(pool.is_candidate(&bid(5, 1, 1, 8, 11)));
        pool.add(bid(5, 1, 1, 8, 11), [1; 96]);
        let (best, signature) = pool.best(&branch(5, 1, 1)).unwrap();
        assert_eq!((best.builder_index, *signature), (8, [1; 96]));
    }

    #[test]
    fn execution_payment_counts_without_overflow() {
        let mut pool = BidPool::default();
        pool.add(bid(5, 1, 1, 7, 10), [0; 96]);
        let mut paid = bid(5, 1, 1, 8, 5);
        paid.execution_payment = 6;
        assert!(pool.is_candidate(&paid), "5 + 6 beats 10");

        let mut extreme = bid(5, 1, 1, 9, u64::MAX);
        extreme.execution_payment = u64::MAX;
        assert!(pool.is_candidate(&extreme));
        pool.add(extreme, [2; 96]);
        assert_eq!(pool.best(&branch(5, 1, 1)).unwrap().0.builder_index, 9);
    }

    #[test]
    fn new_slot_keeps_next_slot_bids() {
        let mut pool = BidPool::default();
        pool.add(bid(5, 1, 1, 7, 10), [0; 96]);
        pool.add(bid(6, 1, 1, 7, 10), [0; 96]);
        pool.on_slot(6);
        assert!(pool.best(&branch(5, 1, 1)).is_none());
        assert_eq!(pool.count(&bid(6, 1, 1, 7, 0)), 1, "slot 6's counts survive");
        assert_eq!(pool.count(&bid(5, 1, 1, 7, 0)), 0);
        assert!(pool.best(&branch(6, 1, 1)).is_some());
    }
}

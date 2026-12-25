use silver_beacon_state_data::Slot;
use silver_common::{
    block_contents::SignedBlockContents, ssz_hash::HashedBody, ssz_view::SignedBeaconBlockView,
};

use super::BoundaryPin;

/// The body the API last hashed for a block it publishes, held until the
/// block comes back through gossip. Comparing a body costs a memcmp; hashing
/// it costs about a millisecond.
#[derive(Default)]
pub(super) struct SubmittedBody(Option<HeldSubmission>);

struct HeldSubmission {
    slot: Slot,
    submission: BoundaryPin,
    hashed: HashedBody,
}

impl SubmittedBody {
    pub(super) fn hold(&mut self, submission: BoundaryPin, hashed: HashedBody) {
        let Some(slot) = signed_block(&submission).map(SignedBeaconBlockView::slot) else {
            return;
        };
        self.0 = Some(HeldSubmission { slot, submission, hashed });
    }

    /// A match is released, as a block is imported once.
    pub(super) fn take(&mut self, slot: Slot, body: &[u8]) -> Option<HashedBody> {
        let held = self.0.take_if(|held| {
            held.slot == slot &&
                signed_block(&held.submission)
                    .is_some_and(|block| SignedBeaconBlockView::body(block) == body)
        })?;
        Some(held.hashed)
    }

    pub(super) fn prune_before(&mut self, slot: Slot) {
        self.0.take_if(|held| held.slot < slot);
    }
}

/// A Gloas block is submitted bare, a Fulu block as `SignedBlockContents`.
fn signed_block(submission: &BoundaryPin) -> Option<&[u8]> {
    let (bytes, _) = submission.buffer().ok()?;
    if SignedBeaconBlockView::check_size(bytes) {
        Some(bytes)
    } else {
        SignedBlockContents::signed_block(bytes)
    }
}

#[cfg(test)]
mod tests {
    use silver_common::{
        TCache, TCacheId, TCacheProducer, TReadMode,
        ssz_hash::BlockFork,
        test_util::{SynthBid, SynthBlock},
        typed::Read,
    };

    use super::*;

    fn hashed(tag: u8) -> HashedBody {
        HashedBody { root: [tag; 32], fork: BlockFork::Gloas }
    }

    #[test]
    fn submitted_body_is_named_once_for_its_slot_and_bytes() {
        let block = SynthBlock::gloas(7, SynthBid::new(&[])).into_bytes();
        let mut cache = TCache::producer(TCacheId::BoundaryProcessing, 1 << 20);
        let mut reader =
            silver_common::test_util::reader(cache.cache_ref(), "test", TReadMode::Sliding)
                .unwrap();
        let submission = cache.write_with(block.len(), |out| out.copy_from_slice(&block)).unwrap();
        cache.loop_start();

        let mut submitted = SubmittedBody::default();
        submitted.hold(reader.acquire(Read::produced(submission)), hashed(1));
        let body = SignedBeaconBlockView::body(&block);
        assert_eq!(submitted.take(8, body), None, "another slot is hashed");
        assert_eq!(submitted.take(7, &body[1..]), None, "another body is hashed");
        assert_eq!(submitted.take(7, body), Some(hashed(1)));
        assert_eq!(submitted.take(7, body), None, "a block imports once");

        submitted.hold(reader.acquire(Read::produced(submission)), hashed(2));
        submitted.hold(reader.acquire(Read::produced(submission)), hashed(3));
        submitted.prune_before(7);
        assert_eq!(submitted.take(7, body), Some(hashed(3)), "the last submission is held");

        submitted.hold(reader.acquire(Read::produced(submission)), hashed(4));
        submitted.prune_before(8);
        assert_eq!(submitted.take(7, body), None, "a past slot's body is dropped");
    }
}

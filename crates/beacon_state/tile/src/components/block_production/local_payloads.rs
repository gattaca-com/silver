use silver_beacon_state_data::{B256, Slot, StateView};
use silver_common::{
    PayloadFrame, ProduceBlockFailure, ProducedEnvelope, ssz_view::EXECUTION_PAYLOAD_ENVELOPE_MIN,
};

use super::BoundaryPin;
use crate::{shared::block::BidBranch, stf::payload_withdrawals_match_expected};

const MAX_CACHED_ENVELOPES: usize = 64;

#[derive(Default)]
pub(super) struct LocalPayloads(Vec<CachedPayload>);

struct CachedPayload {
    branch: BidBranch,
    block_root: B256,
    header: [u8; EXECUTION_PAYLOAD_ENVELOPE_MIN],
    payload: BoundaryPin,
}

impl LocalPayloads {
    /// Returns the fixed part of the payload's envelope.
    pub(super) fn keep(
        &mut self,
        branch: BidBranch,
        block_root: B256,
        payload: &BoundaryPin,
        post_state: &StateView<'_>,
    ) -> Result<[u8; EXECUTION_PAYLOAD_ENVELOPE_MIN], ProduceBlockFailure> {
        let (bytes, _) = payload.buffer().map_err(|_| ProduceBlockFailure::Internal)?;
        let frame = PayloadFrame::parse(bytes).ok_or(ProduceBlockFailure::Invalid)?;
        if !payload_withdrawals_match_expected(post_state, frame.execution_payload) {
            silver_log::warn!(
                slot = branch.slot,
                "local payload withdrawals differ from the proposed state"
            );
            return Err(ProduceBlockFailure::Invalid);
        }
        let header = frame.self_build_envelope_header(block_root, branch.parent_root);
        if self.0.iter().all(|entry| entry.block_root != block_root) {
            if self.0.len() == MAX_CACHED_ENVELOPES {
                self.0.remove(0);
            }
            self.0.push(CachedPayload { branch, block_root, header, payload: payload.clone() });
        }
        Ok(header)
    }

    fn find(&self, slot: Slot, block_root: &B256) -> Option<&CachedPayload> {
        self.0
            .iter()
            .find(|entry| entry.branch.slot == slot && entry.block_root == *block_root)
            .filter(|entry| entry.payload.buffer().is_ok())
    }

    pub(super) fn holds(&self, slot: Slot, block_root: &B256) -> bool {
        self.find(slot, block_root).is_some()
    }

    pub(super) fn envelope(&self, block_root: &B256, head: &BidBranch) -> Option<ProducedEnvelope> {
        let CachedPayload { branch, header, payload, .. } = self.find(head.slot, block_root)?;
        (head.parent_root == *block_root || head == branch).then(|| ProducedEnvelope {
            header: *header,
            payload: payload.to_read().into_untyped(),
        })
    }

    pub(super) fn retain_branch(&mut self, slot: Slot, parent_root: B256, parent_hash: B256) {
        let kept = BidBranch { slot, parent_root, parent_hash };
        self.0.retain(|entry| entry.branch.slot != slot || entry.branch == kept);
    }

    pub(super) fn prune_before(&mut self, slot: Slot) {
        self.0.retain(|entry| entry.branch.slot >= slot);
    }
}

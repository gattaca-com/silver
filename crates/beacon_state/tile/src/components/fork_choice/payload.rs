use flux_profiler::timed;
use silver_beacon_state_data::B256;
#[cfg(any(test, feature = "ef_tests"))]
use silver_beacon_state_data::PTC_SIZE;
use silver_log::{info, warn};

use super::{ForkChoice, ForkChoiceNode, NULL};
use crate::shared::{
    block::{ExecutionStatus, PayloadStatus},
    payload_votes::PayloadVotes,
};

impl ForkChoice {
    #[timed]
    pub fn on_payload_valid(&mut self, block_root: &B256) {
        let Some(idx) = self.find_node_idx(block_root) else {
            return;
        };
        self.head_moved = true;
        self.validate_payload_chain(idx);
    }

    /// Invalid is final: an invalid payload's weight has already left its
    /// ancestors, and reviving it would subtract that weight again.
    fn validate_payload_chain(&mut self, idx: usize) {
        let mut next = Some(idx);
        while let Some(idx) = next {
            let node = &mut self.nodes[idx];
            match node.execution_status {
                ExecutionStatus::Valid => break,
                ExecutionStatus::Invalid => {
                    warn!(
                        block_root = ?node.block_root,
                        "EL reported VALID for a payload it reported INVALID; keeping it invalid"
                    );
                    break;
                }
                ExecutionStatus::Optimistic => node.execution_status = ExecutionStatus::Valid,
            }
            next = self.payload_parent(idx);
        }
    }

    /// The nearest ancestor whose payload this node builds on. An EMPTY edge
    /// skips its parent's payload, so the search continues from the parent.
    pub(super) fn payload_parent(&self, idx: usize) -> Option<usize> {
        let mut child = &self.nodes[idx];
        while child.parent_ix != NULL {
            if child.payload.parent_status == PayloadStatus::Full {
                return Some(child.parent_ix);
            }
            child = &self.nodes[child.parent_ix];
        }
        None
    }

    #[timed]
    pub fn on_payload_invalid(&mut self, block_root: &B256, latest_valid_hash: Option<B256>) {
        let Some(invalid_idx) = self.find_node_idx(block_root) else {
            return;
        };
        // Two branches can carry the same payload, so only an ancestor counts.
        let lvh_idx = latest_valid_hash.and_then(|hash| self.payload_ancestor(invalid_idx, &hash));

        info!(?block_root, ?latest_valid_hash, "payload invalid, marking branch");
        self.invalidate_payload_chain(invalid_idx, lvh_idx);
    }

    /// The invalid payload's block is not imported, so only the latest valid
    /// hash can condemn payloads here: the parent's and those above it, up to
    /// but not including the hash's owner.
    #[timed]
    pub fn on_unimported_payload_invalid(&mut self, parent_root: &B256, latest_valid_hash: B256) {
        let Some(parent_idx) = self.find_node_idx(parent_root) else {
            return;
        };
        let Some(lvh_idx) = self.payload_ancestor(parent_idx, &latest_valid_hash) else {
            return;
        };

        info!(?parent_root, ?latest_valid_hash, "unimported payload invalid, marking ancestors");
        self.invalidate_payload_chain(parent_idx, Some(lvh_idx));
    }

    fn invalidate_payload_chain(&mut self, invalid_idx: usize, lvh_idx: Option<usize>) {
        self.head_moved = true;

        let mut next = Some(invalid_idx);
        while let Some(idx) = next {
            if Some(idx) == lvh_idx {
                self.validate_payload_chain(idx);
                break;
            }
            if self.nodes[idx].execution_status == ExecutionStatus::Valid {
                break;
            }
            self.invalidate_payload(idx);
            // Unknown ancestor: only `invalid_idx` is provably bad.
            if lvh_idx.is_none() {
                break;
            }
            next = self.payload_parent(idx);
        }

        // A payload built on an invalid one is invalid. Parents always precede
        // children in `nodes`, so one forward pass suffices.
        for i in 0..self.nodes.len() {
            self.inherit_invalid_payload(i);
        }
    }

    pub(super) fn inherit_invalid_payload(&mut self, idx: usize) {
        if self
            .payload_parent(idx)
            .is_some_and(|p| self.nodes[p].execution_status == ExecutionStatus::Invalid)
        {
            self.invalidate_payload(idx);
        }
    }

    /// A Gloas block outlives its payload as EMPTY; a pre-Gloas block does not.
    fn invalidate_payload(&mut self, idx: usize) {
        let n = &mut self.nodes[idx];
        n.execution_status = ExecutionStatus::Invalid;
        n.full.best_child = NULL;
        n.full.best_desc = NULL;
        if !n.payload.is_gloas {
            n.empty.best_child = NULL;
            n.empty.best_desc = NULL;
        }
    }

    fn payload_ancestor(&self, idx: usize, block_hash: &B256) -> Option<usize> {
        let mut next = Some(idx);
        while let Some(idx) = next {
            if self.nodes[idx].payload.bid_block_hash == *block_hash {
                return Some(idx);
            }
            next = self.payload_parent(idx);
        }
        None
    }

    pub fn mark_payload_verified(&mut self, block_root: &B256) {
        if let Some(idx) = self.find_node_idx(block_root) {
            self.nodes[idx].payload.verified = true;
            self.retry_block_votes(block_root);
            self.head_moved = true;
        }
    }

    /// The block at or above `block` that committed to `block_hash`.
    pub fn payload_owner<'a>(
        &'a self,
        mut block: &'a ForkChoiceNode,
        block_hash: &B256,
    ) -> Option<&'a ForkChoiceNode> {
        while block.payload.bid_block_hash != *block_hash {
            block = self.parent(block)?;
        }
        Some(block)
    }

    /// The block whose payload `block` builds on, once that payload is held.
    pub fn verified_payload_parent(&self, block: &ForkChoiceNode) -> Option<&ForkChoiceNode> {
        self.payload_parent(block.ix).map(|ix| &self.nodes[ix]).filter(|p| p.payload.verified)
    }

    pub fn is_payload_invalid(&self, block_root: &B256) -> bool {
        self.block(block_root)
            .is_some_and(|block| block.execution_status == ExecutionStatus::Invalid)
    }

    pub fn is_payload_verified(&self, block_root: &B256) -> bool {
        self.block(block_root).is_some_and(|block| block.payload.verified)
    }

    #[cfg(test)]
    pub fn record_ptc_vote(&mut self, block_root: &B256, ptc_idx: usize, present: bool, da: bool) {
        let Some(idx) = self.find_node_idx(block_root) else {
            return;
        };
        if ptc_idx >= PTC_SIZE {
            return;
        }
        self.nodes[idx].ptc.record(ptc_idx, present, da);
        self.head_moved = true;
    }

    pub fn record_ptc_votes(&mut self, votes: &PayloadVotes) {
        let Some(idx) = self.find_node_idx(&votes.block_root) else {
            return;
        };
        self.nodes[idx].ptc.record_mask(&votes.positions, votes.present, votes.da);
        self.head_moved = true;
    }

    #[cfg(any(test, feature = "ef_tests"))]
    pub fn ptc_timeliness_votes(&self, block_root: &B256) -> [Option<bool>; PTC_SIZE] {
        match self.find_node_idx(block_root) {
            Some(idx) => self.nodes[idx].ptc.timeliness(),
            None => [None; PTC_SIZE],
        }
    }

    #[cfg(any(test, feature = "ef_tests"))]
    pub fn ptc_data_availability_votes(&self, block_root: &B256) -> [Option<bool>; PTC_SIZE] {
        match self.find_node_idx(block_root) {
            Some(idx) => self.nodes[idx].ptc.availability(),
            None => [None; PTC_SIZE],
        }
    }
}

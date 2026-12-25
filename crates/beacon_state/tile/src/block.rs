use silver_beacon_state_data::{
    B256, BeaconBlockHeader, Checkpoint, ExecutionPayloadBid, Slot, StateId,
};
use silver_common::{BlockSource, PayloadResolution, routes::BlockPin, ssz_hash::BlockFork};

use crate::{fork_choice::PayloadStatus, stf::BlockVotes};

pub struct ParsedBlock {
    pub header: BeaconBlockHeader,
    pub block_root: B256,
    pub has_data_columns: bool,
    pub parent_state_id: StateId,
    pub fork: BlockFork,
    pub parent_payload_status: PayloadStatus,
}

pub struct AppliedBlock {
    pub id: StateId,
    pub justified: Checkpoint,
    pub unrealized: (Checkpoint, Checkpoint),
    pub execution_block_hash: B256,
    pub bid_block_hash: B256,
    pub votes: BlockVotes,
}

/// A block whose post-state is committed but which waits for its data columns
/// before entering fork choice. The pin keeps its bytes until import.
pub struct StagedBlock {
    pub parsed: ParsedBlock,
    pub applied: AppliedBlock,
    pub ssz: BlockPin,
    pub source: BlockSource,
    pub el_valid: bool,
}

impl StagedBlock {
    #[cfg(test)]
    pub fn with_state_id(
        parsed: ParsedBlock,
        id: StateId,
        ssz: BlockPin,
        source: BlockSource,
        votes: BlockVotes,
    ) -> Self {
        let applied = AppliedBlock {
            id,
            justified: Checkpoint::default(),
            unrealized: Default::default(),
            execution_block_hash: [0u8; 32],
            bid_block_hash: [0u8; 32],
            votes,
        };
        Self { parsed, applied, ssz, source, el_valid: false }
    }
}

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

/// Head changes that require a Status even without an import or slot tick.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HeadObservation {
    pub root: B256,
    pub optimistic: bool,
    pub payload: PayloadResolution,
}

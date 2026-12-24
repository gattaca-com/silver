use silver_beacon_state_data::{B256, BeaconBlockHeader, Checkpoint, StateId};
use silver_common::ssz_hash::BlockFork;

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

use silver_beacon_state_data::{
    B256, BeaconBlockHeader, Checkpoint, ForkWriter, SLOTS_PER_EPOCH, StateId,
};
use silver_common::{BlockSource, routes::BlockPin, ssz_hash::BlockFork};

use crate::{fork_choice::PayloadStatus, stf};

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
    pub votes: stf::BlockVotes,
}

impl AppliedBlock {
    /// Snapshots what the import reads off the live fork, then commits it.
    pub fn commit(
        fork: ForkWriter<'_>,
        header: &BeaconBlockHeader,
        block_fork: BlockFork,
        votes: stf::BlockVotes,
    ) -> Self {
        let es = fork.epoch_view().state();
        let justified = es.current_justified_checkpoint;
        // Spec `compute_pulled_up_tip`: the j/f this post-state would realize at
        // its epoch boundary, read-only on the live view.
        let unrealized = stf::unrealized_checkpoints(&fork.view, es, header.slot / SLOTS_PER_EPOCH);
        let slot_state = fork.view.slot.state();
        let execution_block_hash = if block_fork.since_gloas() {
            slot_state.latest_block_hash
        } else {
            slot_state.latest_execution_payload_header.block_hash
        };
        let bid_block_hash = slot_state.latest_execution_payload_bid.block_hash;

        Self {
            id: fork.commit(),
            justified,
            unrealized,
            execution_block_hash,
            bid_block_hash,
            votes,
        }
    }

    pub fn state_id_mut(&mut self) -> &mut StateId {
        &mut self.id
    }

    /// Gwei.
    pub fn proposer_reward(&self) -> u64 {
        self.votes.proposer_reward
    }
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
    pub fn state_id_mut(&mut self) -> &mut StateId {
        &mut self.applied.id
    }

    #[cfg(test)]
    pub fn with_state_id(
        parsed: ParsedBlock,
        id: StateId,
        ssz: BlockPin,
        source: BlockSource,
        votes: stf::BlockVotes,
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

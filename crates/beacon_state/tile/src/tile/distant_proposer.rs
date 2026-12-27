use flux::spine::SpineProducers;
use silver_beacon_state_data::{B256, BeaconBlockHeader, SLOTS_PER_EPOCH, Slot, StateId};
use silver_common::{
    BeaconStateEvent, BlockSource, BlockStage, Pending, Unblocked, routes::BlockPin,
    ssz_view::SignedBeaconBlockView,
};

use super::{
    BeaconStateTile, Feedback, Producers,
    block::{ParsedBlock, lookahead_proposer},
    epoch_boundary_precompute::EpochTransitionJob,
    pending_blocks::{BlockArrival, BlockMeta, ProposerSlot},
};
use crate::{error::PrecheckError, fork_choice::ForkChoice};

/// A block held while its parent's state advances, one piece per turn, to
/// where it names the block's proposer.
struct DistantCheck {
    block: Pending<BlockMeta, BlockPin>,
    job: EpochTransitionJob,
}

/// One remote source's checks: one at a time, and none before `next_slot`,
/// whatever its keys and peers.
#[derive(Default)]
struct Lane {
    next_slot: Slot,
    running: Option<DistantCheck>,
}

#[derive(Default)]
pub(super) struct DistantChecks {
    rpc: Lane,
    gossip: Lane,
}

impl DistantChecks {
    fn lanes(&self) -> [&Lane; 2] {
        [&self.rpc, &self.gossip]
    }

    fn lanes_mut(&mut self) -> [&mut Lane; 2] {
        [&mut self.rpc, &mut self.gossip]
    }

    fn lane_mut(&mut self, source: BlockSource) -> &mut Lane {
        match source {
            BlockSource::Rpc => &mut self.rpc,
            BlockSource::Gossip | BlockSource::LocalGossip => &mut self.gossip,
        }
    }

    /// Charges `source` for crossing `epochs` boundaries, if it may.
    fn admit(
        &mut self,
        source: BlockSource,
        block_root: &B256,
        wall_slot: Slot,
        epochs: u64,
    ) -> bool {
        const EPOCHS_PER_EXTRA_SLOT: u64 = 8;
        let is_running = |lane: &&Lane| {
            lane.running.as_ref().is_some_and(|check| check.block.meta.root == *block_root)
        };
        if self.lanes().iter().any(is_running) {
            return false;
        }
        let lane = self.lane_mut(source);
        if lane.running.is_some() || wall_slot < lane.next_slot {
            return false;
        }
        lane.next_slot = wall_slot + 1 + epochs / EPOCHS_PER_EXTRA_SLOT;
        true
    }

    /// Blocks we asked for go first.
    fn take_next(&mut self) -> Option<DistantCheck> {
        self.lanes_mut().into_iter().find_map(|lane| lane.running.take())
    }

    pub(super) fn drop_outdated(&mut self, fork_choice: &ForkChoice) {
        for lane in self.lanes_mut() {
            lane.running.take_if(|check| check.job.is_outdated(fork_choice));
        }
    }

    pub(super) fn state_ids_mut(&mut self) -> impl Iterator<Item = &mut StateId> {
        self.lanes_mut()
            .into_iter()
            .filter_map(|lane| lane.running.as_mut())
            .flat_map(|check| check.job.state_ids_mut())
    }
}

impl BeaconStateTile {
    /// The parent's lookahead ends with the epoch after it. Further out the
    /// proposer takes a state advanced from the parent, which costs one epoch
    /// transition or more. A remote block waits for it, off the import path;
    /// a sync batch imports in one turn, and our own blocks do not wait.
    pub(super) fn check_distant_proposer(
        &mut self,
        parsed: &ParsedBlock,
        source: Option<BlockSource>,
    ) -> Result<(), PrecheckError> {
        let BeaconBlockHeader { slot, parent_root, proposer_index: got, .. } = parsed.header;
        let block_root = parsed.block_root;
        let parent = self.state.read_view(parsed.parent_state_id);
        if lookahead_proposer(&parent, slot).is_some() {
            return Ok(());
        }
        let epoch = slot / SLOTS_PER_EPOCH;
        let epochs = epoch - parent.slot.current_epoch();

        let expected = if let Some(known) = self.advanced_proposer(parent_root, slot) {
            known
        } else {
            let paced = source.filter(|source| match source {
                BlockSource::Gossip => true,
                BlockSource::Rpc => !self.sync_target.is_syncing(),
                BlockSource::LocalGossip => false,
            });
            if let Some(source) = paced {
                let wall_slot = self.ticker.current_slot();
                let admitted = !self.sync_target.is_syncing() &&
                    self.distant_checks.admit(source, &block_root, wall_slot, epochs);
                return Err(if admitted {
                    PrecheckError::AwaitingProposer { block_root }
                } else {
                    PrecheckError::UnconfirmedProposer { proposer_index: got, block_root }
                });
            }
            let mut job = EpochTransitionJob::new(parent_root, epoch, parsed.parent_state_id);
            loop {
                if let Some(expected) = self.distant_piece(&mut job, slot, got) {
                    break expected;
                }
            }
        };

        if got != expected {
            return Err(PrecheckError::ProposerLookaheadMismatch { expected, got, block_root });
        }
        Ok(())
    }

    /// The proposer at `slot` on `parent_root`, if a state already advanced
    /// from that block covers it.
    fn advanced_proposer(&self, parent_root: B256, slot: Slot) -> Option<u64> {
        let head = Some(self.last_applied)
            .filter(|&head| self.slot_state_at(head).latest_block_root == parent_root);
        let epoch_start = self.precomputed_epochs.find(parent_root, slot / SLOTS_PER_EPOCH);
        [head, epoch_start]
            .into_iter()
            .flatten()
            .find_map(|id| lookahead_proposer(&self.state.read_view(id), slot))
    }

    /// The proposer at `slot`, once the last piece is done. It is known one
    /// epoch early, so a wrong claim ends there and leaves no state. A right
    /// one leaves the epoch start state its import builds on.
    fn distant_piece(
        &mut self,
        job: &mut EpochTransitionJob,
        slot: Slot,
        claimed: u64,
    ) -> Option<u64> {
        let more = job.run_piece(&mut self.state, &self.spec, &mut self.stf_scratch);
        let expected = lookahead_proposer(&self.state.read_view(job.state()), slot)?;
        if claimed != expected {
            job.discard(&mut self.state);
        } else if more {
            return None;
        } else {
            job.store_in(&mut self.precomputed_epochs);
        }
        Some(expected)
    }

    pub(super) fn start_distant_check(
        &mut self,
        block_root: B256,
        block: Pending<BlockArrival, BlockPin>,
        data: &[u8],
        producers: &mut Producers,
    ) {
        let slot = SignedBeaconBlockView::slot(data);
        let parent_root = *SignedBeaconBlockView::parent_root(data);
        let proposer_index = SignedBeaconBlockView::proposer_index(data);
        let parent_idx = self
            .fork_choice
            .find_node_idx(&parent_root)
            .expect("an admitted block's parent is in fork choice");
        let from = self.fork_choice.node(parent_idx).state_id;

        let source = block.meta.source();
        let proposer_slot = ProposerSlot { slot, proposer_index, scheduled: false };
        let block = self.pending_block(block_root, proposer_slot, block);
        let job = EpochTransitionJob::new(parent_root, slot / SLOTS_PER_EPOCH, from);
        self.distant_checks.lane_mut(source).running = Some(DistantCheck { block, job });
        self.emit_block_received(data, block_root, BlockStage::AwaitParent, source, producers);
    }

    /// `false` when idle.
    pub(super) fn distant_check_step(&mut self, producers: &mut Producers) -> bool {
        let Some(DistantCheck { block, mut job }) = self.distant_checks.take_next() else {
            return false;
        };
        let BlockMeta { slot, proposer_index, .. } = block.meta;
        if self.advanced_proposer(job.root(), slot).is_some() {
            job.discard(&mut self.state);
            self.replay_pending_block(true, Unblocked::Ready(block), producers);
            return true;
        }
        match self.distant_piece(&mut job, slot, proposer_index) {
            None => {
                let lane = self.distant_checks.lane_mut(block.meta.arrival.source());
                lane.running = Some(DistantCheck { block, job });
            }
            Some(expected) if expected == proposer_index => {
                self.replay_pending_block(true, Unblocked::Ready(block), producers)
            }
            Some(expected) => self.reject_distant_block(block, expected, producers),
        }
        true
    }

    fn reject_distant_block(
        &mut self,
        block: Pending<BlockMeta, BlockPin>,
        expected: u64,
        producers: &mut Producers,
    ) {
        let Pending { read, meta } = block;
        let (got, block_root) = (meta.proposer_index, meta.root);
        let err = PrecheckError::ProposerLookaheadMismatch { expected, got, block_root };
        silver_log::warn!(head_slot = self.head_state_slot(), "{err}");
        let source = meta.arrival.source();
        producers.produce(BeaconStateEvent::BlockRejected { block_root, source });

        let Feedback::Reject { reason, .. } = err.feedback() else {
            unreachable!("a wrong proposer rejects its block")
        };
        match meta.arrival {
            BlockArrival::Gossip(m) => {
                if let Ok((data, _)) = read.buffer() {
                    self.reject_gossip(&m, data, reason, producers);
                }
            }
            BlockArrival::Rpc(sender) => Self::reject_rpc_block(sender, producers),
        }
    }
}

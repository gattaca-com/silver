use flux::spine::SpineProducers;
use silver_beacon_state_data::{B256, SLOTS_PER_EPOCH, Slot};
use silver_common::{
    BeaconStateEvent, BlockSource, BlockStage, P2pStreamId, PeerEvent, Pending, RpcOffence,
    RpcSeverity, SyncNeed, Unblocked, hex32,
    metrics::timed,
    routes::BlockPin,
    ssz_view::{ExecutionPayloadBidView, SignedBeaconBlockView},
};

use super::{
    BeaconStateTile, Feedback, Producers,
    pending_blocks::{BlockArrival, BlockBlocker, BlockMeta, Evicted, ProposerSlot},
};

impl BeaconStateTile {
    #[timed]
    pub(super) fn clear_finalized_held(&mut self, finalized_slot: u64) {
        silver_log::debug!(
            orphan_parents = self.pending_blocks.orphan_parents(),
            finalized_slot,
            "clear held blocks at finalization"
        );
        self.pending_blocks.clear_outdated(finalized_slot);

        self.pending_envelopes.drop_synced_through(finalized_slot);
    }

    pub(super) fn met(&self, blocker: BlockBlocker) -> bool {
        match blocker {
            BlockBlocker::ParentImported(root) => self.fork_choice.find_node_idx(&root).is_some(),
            BlockBlocker::ParentPayloadVerified(root) => {
                self.fork_choice.is_payload_verified(&root)
            }
        }
    }

    pub(super) fn buffer_orphan(
        &mut self,
        parent_root: B256,
        block_root: B256,
        block: Pending<BlockArrival, BlockPin>,
        proposer_slot: ProposerSlot,
        producers: &mut Producers,
    ) -> bool {
        let block_slot = proposer_slot.slot;
        if !self.within_pending_window(block_slot) {
            silver_log::debug!(
                block_slot,
                wall_slot = self.ticker.current_slot(),
                "orphan outside the pending window; dropped"
            );
            return false;
        }

        let head_slot = self.head_state_slot();
        if block_slot.saturating_sub(head_slot) > self.pending_bounds.max_chain_len as u64 {
            silver_log::warn!(
                block_slot,
                head_slot,
                limit = self.pending_bounds.max_chain_len,
                "orphan too far ahead"
            );
            return false;
        }

        self.park_child(
            BlockBlocker::ParentImported(parent_root),
            block_root,
            block,
            proposer_slot,
            producers,
        )
    }

    /// True iff `block_slot` is inside the pending admission window:
    /// above the finalized boundary and at most `future_tolerance` slots ahead
    /// of the wall clock.
    pub(super) fn within_pending_window(&self, block_slot: Slot) -> bool {
        let finalized_slot = self.head_finalized_checkpoint().epoch * SLOTS_PER_EPOCH;
        block_slot > finalized_slot &&
            block_slot <= self.ticker.current_slot() + self.pending_bounds.future_tolerance
    }

    /// Following only: while syncing, parents arrive by range, not by root,
    /// and an orphan may legitimately wait for the range to reach it.
    pub(super) fn expire_orphans(&mut self, wall_slot: Slot, producers: &mut Producers) {
        if !self.pending_blocks.any_expired(wall_slot) {
            return;
        }
        // A parent can itself be an orphan expiring in this pass, so each wait
        // is judged by what survives it.
        for (blocker, children) in self.pending_blocks.waits() {
            let expired = children.iter().find(|child| child.meta.expired(wall_slot));
            let kept =
                children.iter().filter(|c| !c.meta.expired(wall_slot)).map(|c| c.meta.slot).max();
            let parent_held = match blocker {
                BlockBlocker::ParentImported(parent) => {
                    self.pending_blocks.holds_past(&parent, wall_slot)
                }
                BlockBlocker::ParentPayloadVerified(_) => self.holds_dependency(blocker),
            };
            match (expired, kept) {
                (Some(first), None) => {
                    if !parent_held {
                        // Downgrade in place so the last retry keeps its backoff.
                        producers.produce(SyncNeed::Lookup {
                            root: blocker.parent(),
                            slot: first.meta.slot,
                            kind: blocker.kind(),
                            columns: 0,
                        });
                    }
                    producers.produce(blocker.dependency(None));
                }
                (_, Some(slot))
                    if !parent_held && (expired.is_some() || self.holds_dependency(blocker)) =>
                {
                    producers.produce(blocker.dependency(Some(slot)));
                }
                _ => {}
            }
        }
        self.pending_blocks.expire(wall_slot);
    }

    pub(super) fn request_dependency(&self, blocker: BlockBlocker, producers: &mut Producers) {
        if let Some(slot) = self.pending_blocks.waiting_slot(blocker) &&
            !self.holds_dependency(blocker)
        {
            producers.produce(blocker.dependency(Some(slot)));
        }
    }

    fn holds_dependency(&self, blocker: BlockBlocker) -> bool {
        match blocker {
            BlockBlocker::ParentImported(parent) => self.pending_blocks.holds(&parent),
            BlockBlocker::ParentPayloadVerified(parent) => self.pending_envelopes.holds(&parent),
        }
    }

    fn park_child(
        &mut self,
        blocker: BlockBlocker,
        root: B256,
        block: Pending<BlockArrival, BlockPin>,
        proposer_slot: ProposerSlot,
        producers: &mut Producers,
    ) -> bool {
        debug_assert!(!self.met(blocker));
        let Pending { read, meta: arrival } = block;
        let parked_at = self.ticker.current_slot();
        let pending =
            Pending { read, meta: BlockMeta::new(root, proposer_slot, arrival, parked_at) };
        let mut evicted = Evicted::default();
        if !self.pending_blocks.park(blocker, pending, &mut evicted) {
            return false;
        }
        // Release the place used by this block before starting the next fetch.
        producers.produce(SyncNeed::block_arrived(root, proposer_slot.slot));
        if let Some(root) = evicted.parent {
            producers.produce(SyncNeed::Dependency { root, kind: blocker.kind(), slot: None });
        }
        self.request_dependency(blocker, producers);
        for root in evicted.roots.into_iter().flatten() {
            self.request_dependency(BlockBlocker::ParentImported(root), producers);
        }
        true
    }

    pub(super) fn buffer_awaiting_payload(
        &mut self,
        parent_root: B256,
        block_root: B256,
        block: Pending<BlockArrival, BlockPin>,
        proposer_slot: ProposerSlot,
        producers: &mut Producers,
    ) -> bool {
        self.park_child(
            BlockBlocker::ParentPayloadVerified(parent_root),
            block_root,
            block,
            proposer_slot,
            producers,
        )
    }

    pub(super) fn replay_blocked(&mut self, blocker: BlockBlocker, producers: &mut Producers) {
        let mut children = self.pending_blocks.unblock(blocker);
        for child in &mut children {
            self.replay_pending_block(blocker, child, producers);
        }
        self.pending_blocks.recycle(blocker, children);
    }

    /// An orphan held on a missing parent passes validation for the first time
    /// here, so it is relayed now; chained orphans apply recursively. Its
    /// signature was checked against the head's registry and lookahead, not
    /// the parent's. A block that waited on its parent's payload was parsed,
    /// and checked against the same parent state, at the park.
    fn replay_pending_block(
        &mut self,
        blocker: BlockBlocker,
        child: Unblocked<BlockMeta, BlockPin>,
        producers: &mut Producers,
    ) {
        let pre_verified = matches!(blocker, BlockBlocker::ParentPayloadVerified(_));
        let meta = match child {
            Unblocked::Ready(Pending { read, meta }) => {
                let replayed = match meta.arrival {
                    BlockArrival::Gossip(g) => {
                        let relay = self.retry_relay(&g);
                        self.handle_pinned_gossip(read, g, relay.as_ref(), pre_verified, producers)
                    }
                    BlockArrival::Rpc(stream_id) => {
                        self.handle_rpc_block(stream_id, read, pre_verified, producers)
                    }
                };
                if let Some(feedback) = replayed {
                    // A dropped block may still be wanted by its children. A
                    // rejected one, or a child of an invalid payload, never imports.
                    if !matches!(feedback, Feedback::Reject { .. }) &&
                        !self.fork_choice.is_payload_invalid(&blocker.parent())
                    {
                        self.request_dependency(BlockBlocker::ParentImported(meta.root), producers);
                    }
                    return;
                }
                meta
            }
            Unblocked::Lost(meta) => meta,
        };
        silver_log::warn!(
            block = hex32(&meta.root),
            slot = meta.slot,
            "parked block lapped in the tcache before its dependency arrived; re-requesting"
        );
        producers.produce(SyncNeed::missing_block(meta.root, meta.slot));
    }

    pub(super) fn park_block(
        &mut self,
        feedback: Feedback,
        block: Pending<BlockArrival, BlockPin>,
        data: &[u8],
        producers: &mut Producers,
    ) {
        let (Feedback::RequestParent { parent_root, block_root, scheduled } |
        Feedback::AwaitParentPayload { parent_root, block_root, scheduled }) = feedback
        else {
            debug_assert!(false, "park_block: unexpected feedback {feedback:?}");
            return;
        };
        let slot = SignedBeaconBlockView::slot(data);
        let proposer_index = SignedBeaconBlockView::proposer_index(data);
        if matches!(block.meta, BlockArrival::Gossip(_)) &&
            self.pending_blocks.holds_other_proposal(slot, proposer_index, &block_root)
        {
            silver_log::debug!(
                block = hex32(&block_root),
                slot,
                proposer_index,
                "gossip orphan equivocates a held block; dropping orphan"
            );
            return;
        }

        let block_source = block.meta.source();
        let proposer_slot = ProposerSlot { slot, proposer_index, scheduled };
        let parked = if matches!(feedback, Feedback::RequestParent { .. }) {
            self.buffer_orphan(parent_root, block_root, block, proposer_slot, producers)
        } else {
            self.buffer_awaiting_payload(parent_root, block_root, block, proposer_slot, producers)
        };

        if parked {
            self.emit_block_received(
                data,
                block_root,
                BlockStage::AwaitParent,
                block_source,
                producers,
            );
        }
    }

    pub(super) fn emit_block_received(
        &self,
        data: &[u8],
        block_root: B256,
        stage: BlockStage,
        source: BlockSource,
        producers: &mut Producers,
    ) {
        let slot = SignedBeaconBlockView::slot(data);
        // park_child already announced the receipt before requesting its parent.
        if stage != BlockStage::AwaitParent {
            producers.produce(SyncNeed::block_arrived(block_root, slot));
        }
        let parent_root = *SignedBeaconBlockView::parent_root(data);
        let parent =
            self.fork_choice.find_node_idx(&parent_root).map(|idx| self.fork_choice.node(idx));
        let fork = self.spec.body_fork_at_slot(slot);
        let parent_empty = parent.is_some_and(|parent| {
            fork.since_gloas() &&
                SignedBeaconBlockView::gloas_bid(data, fork).is_some_and(|bid| {
                    *ExecutionPayloadBidView::parent_block_hash(bid) !=
                        parent.payload.bid_block_hash
                })
        });
        producers.produce(BeaconStateEvent::BlockReceived {
            slot,
            block_root,
            stage,
            source,
            parent_root,
            parent_slot: parent.map(|parent| parent.slot),
            parent_empty,
        });
    }

    /// `None` when the ring lapped `acquired` before it could be handled.
    pub(super) fn handle_rpc_block(
        &mut self,
        sender: P2pStreamId,
        acquired: BlockPin,
        pre_verified: bool,
        producers: &mut Producers,
    ) -> Option<Feedback> {
        let (data, _) = acquired.buffer().ok()?;

        if !SignedBeaconBlockView::check_size(data) {
            producers.produce(PeerEvent::RpcMisbehaviour {
                p2p_peer: sender.peer(),
                severity: RpcSeverity::LowTolerance,
                offence: RpcOffence::OversizedBlock,
            });
            return Some(Feedback::reject("block size mismatch"));
        }

        let feedback =
            self.apply_block(data, &acquired, BlockSource::Rpc, pre_verified, producers, |_, _| {});
        match feedback {
            Feedback::Reject { .. } => producers.produce(PeerEvent::RpcMisbehaviour {
                p2p_peer: sender.peer(),
                severity: RpcSeverity::Fatal,
                offence: RpcOffence::InvalidBlock,
            }),
            Feedback::BlockImported(_) |
            Feedback::AwaitData(_) |
            Feedback::BlockKnown(_) |
            Feedback::Ignore |
            Feedback::Slashable(_) |
            Feedback::AlreadySeen |
            Feedback::TooOld |
            Feedback::Future => {}
            _ => self.park_block(
                feedback,
                Pending { read: acquired.clone(), meta: BlockArrival::Rpc(sender) },
                data,
                producers,
            ),
        }
        Some(feedback)
    }
}

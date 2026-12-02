use flux::spine::SpineProducers;
use silver_beacon_state_data::{B256, SLOTS_PER_EPOCH, Slot};
use silver_common::{
    BeaconStateEvent, BlockSource, BlockStage, P2pStreamId, PeerEvent, RpcOffence, RpcSeverity,
    SyncNeed, TCacheRead, hex32,
    metrics::timed,
    ssz_view::{ExecutionPayloadBidView, SignedBeaconBlockView},
};

use super::{
    BeaconStateTile, Feedback, Producers,
    pending_blocks::{BlockSourceMsg, Orphan},
};

impl BeaconStateTile {
    #[timed]
    pub(super) fn clear_finalized_held(&mut self, finalized_slot: u64) {
        silver_log::debug!(
            orphan_parents = self.pending_blocks.orphans.parents(),
            finalized_slot,
            "clear held blocks at finalization"
        );
        self.pending_blocks.clear_outdated(finalized_slot);

        self.pending_envelopes.drop_synced_through(finalized_slot);
        self.pending_envelopes.drop_evicted();
    }

    pub(super) fn replay_orphans(&mut self, parent_root: B256, producers: &mut Producers) {
        for child in self.pending_blocks.orphans.take(&parent_root) {
            // First successful validation of an orphan held on a missing
            // parent: relay it now. Recursively applies chained orphans.
            // Not pre-verified: the signature was checked against the head's
            // registry and lookahead, not the parent's.
            self.replay_pending_block(child, true, false, producers);
        }
    }

    pub(super) fn buffer_orphan(
        &mut self,
        parent_root: B256,
        block_root: B256,
        msg: BlockSourceMsg,
        block_slot: Slot,
        producers: &mut Producers,
    ) -> bool {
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

        let parked_at = self.ticker.current_slot();
        let orphan = Orphan { block_root, slot: block_slot, msg, parked_at };
        if !self.pending_blocks.orphans.park(parent_root, orphan) {
            return false;
        }
        if !self.pending_blocks.holds(&parent_root) {
            producers.produce(SyncNeed::missing_block(parent_root, block_slot));
        }
        true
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
        self.pending_blocks.orphans.expire(wall_slot, |parent, slot| {
            producers.produce(SyncNeed::missing_block(*parent, slot));
        });
        let envelopes = &self.pending_envelopes;
        self.pending_blocks.payload_orphans.expire(wall_slot, |parent, slot| {
            envelopes.request(*parent, slot, producers);
        });
    }

    pub(super) fn buffer_awaiting_payload(
        &mut self,
        parent_root: B256,
        block_root: B256,
        block_slot: Slot,
        msg: BlockSourceMsg,
        producers: &mut Producers,
    ) -> bool {
        let parked_at = self.ticker.current_slot();
        let orphan = Orphan { block_root, slot: block_slot, msg, parked_at };
        if !self.pending_blocks.payload_orphans.park(parent_root, orphan) {
            return false;
        }
        self.pending_envelopes.request(parent_root, block_slot, producers);
        true
    }

    pub(super) fn drain_awaiting_payload(
        &mut self,
        verified_root: B256,
        producers: &mut Producers,
    ) {
        for child in self.pending_blocks.payload_orphans.take(&verified_root) {
            let do_relay = !child.msg.relayed_once_parsed();
            // Pre-verified: the parking check read the same parent state.
            self.replay_pending_block(child, do_relay, true, producers);
        }
    }

    fn replay_pending_block(
        &mut self,
        orphan: Orphan,
        do_relay: bool,
        pre_verified: bool,
        producers: &mut Producers,
    ) {
        let Orphan { block_root, slot, msg, .. } = orphan;
        let replayed = match msg {
            BlockSourceMsg::Gossip(g, pin) => {
                self.handle_gossip(pin.to_read(), g, do_relay, pre_verified, producers)
            }
            BlockSourceMsg::Rpc(stream_id, pin) => {
                self.handle_rpc_block(stream_id, pin.to_read(), pre_verified, producers)
            }
        };
        if !replayed {
            silver_log::warn!(
                block = hex32(&block_root),
                slot,
                "parked block lapped in the tcache before its dependency arrived; re-requesting"
            );
            producers.produce(SyncNeed::missing_block(block_root, slot));
        }
    }

    pub(super) fn park_block(
        &mut self,
        feedback: Feedback,
        msg: BlockSourceMsg,
        data: &[u8],
        producers: &mut Producers,
    ) {
        let block_source = msg.source();
        let admitted = match feedback {
            Feedback::RequestParent { parent_root, block_root } => {
                let block_slot = SignedBeaconBlockView::slot(data);
                self.buffer_orphan(parent_root, block_root, msg, block_slot, producers)
                    .then_some(block_root)
            }
            Feedback::AwaitParentPayload { parent_root, block_root } => self
                .buffer_awaiting_payload(
                    parent_root,
                    block_root,
                    SignedBeaconBlockView::slot(data),
                    msg,
                    producers,
                )
                .then_some(block_root),
            _ => {
                debug_assert!(false, "park_block: unexpected feedback {feedback:?}");
                None
            }
        };

        if let Some(block_root) = admitted {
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
        let parent_root = *SignedBeaconBlockView::parent_root(data);
        let slot = SignedBeaconBlockView::slot(data);
        let parent =
            self.fork_choice.find_node_idx(&parent_root).map(|idx| self.fork_choice.node(idx));
        let parent_empty = parent.is_some_and(|parent| {
            self.spec.is_gloas_at_slot(slot) &&
                SignedBeaconBlockView::check_gloas_size(data) &&
                *ExecutionPayloadBidView::parent_block_hash(SignedBeaconBlockView::gloas_bid(
                    data,
                )) != parent.payload.bid_block_hash
        });
        producers.produce(BeaconStateEvent::BlockReceived {
            slot,
            block_root,
            stage,
            source,
            parent_slot: parent.map(|parent| parent.slot),
            parent_empty,
        });
    }

    /// False when the ring lapped `read` before it could be handled.
    pub(super) fn handle_rpc_block(
        &mut self,
        sender: P2pStreamId,
        read: TCacheRead,
        pre_verified: bool,
        producers: &mut Producers,
    ) -> bool {
        let acquired = self.reader.acquire(read);
        let Some((data, _)) = acquired.buffer().ok() else {
            return false;
        };

        if !SignedBeaconBlockView::check_size(data) {
            producers.produce(PeerEvent::RpcMisbehaviour {
                p2p_peer: sender.peer(),
                severity: RpcSeverity::LowTolerance,
                offence: RpcOffence::OversizedBlock,
            });
            return true;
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
                BlockSourceMsg::Rpc(sender, acquired.clone()),
                data,
                producers,
            ),
        }
        true
    }
}

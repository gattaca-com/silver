use std::collections::VecDeque;

use silver_beacon_state_data::{B256, Slot};
use silver_common::{PeerConnectionId, ssz_view::MAX_COMMITTEES_PER_SLOT};

use super::gossip::ParkedGossip;

pub(super) const MAX_BLOCKS: usize = 16;
/// Room for twice the target number of aggregators voting for the same block.
pub(super) const MAX_PER_BLOCK: usize = 2 * 16 * MAX_COMMITTEES_PER_SLOT;

enum Reports {
    One(PeerConnectionId),
    Two([PeerConnectionId; 2]),
    Corroborated,
}

struct PendingBlock {
    root: B256,
    first_seen: Slot,
    /// Several roots can arrive in the same slot. Reusing a vacancy must
    /// preserve their original order within each eviction priority.
    order: u64,
    reports: Reports,
    // Unverified gossip must never pin the SSZ cache while we await a block.
    messages: VecDeque<ParkedGossip>,
}

impl PendingBlock {
    fn push(&mut self, gossip: ParkedGossip) -> bool {
        let peer = gossip.message.stream_id.peer();
        if self.messages.len() == MAX_PER_BLOCK {
            self.messages.pop_front();
        }
        self.messages.push_back(gossip);

        match self.reports {
            Reports::One(first) if first != peer => {
                self.reports = Reports::Two([first, peer]);
            }
            Reports::Two(peers) if !peers.contains(&peer) => {
                self.reports = Reports::Corroborated;
                return true;
            }
            _ => {}
        }
        false
    }

    fn eviction_key(&self) -> (bool, u64) {
        (matches!(self.reports, Reports::Corroborated), self.order)
    }
}

pub(super) struct PendingAggregates {
    blocks: Box<[Option<PendingBlock>; MAX_BLOCKS]>,
    next_order: u64,
}

impl PendingAggregates {
    pub(super) fn new() -> Self {
        Self { blocks: Box::default(), next_order: 0 }
    }

    /// True once, on the third distinct P2P sender for this resident root.
    pub(super) fn insert(&mut self, root: B256, slot: Slot, gossip: ParkedGossip) -> bool {
        if let Some(block) = self.blocks.iter_mut().flatten().find(|block| block.root == root) {
            return block.push(gossip);
        }

        // None sorts first, then the oldest uncorroborated root, then the
        // oldest corroborated root. Reuse the evicted message ring on churn.
        let entry = self
            .blocks
            .iter_mut()
            .min_by_key(|entry| entry.as_ref().map(PendingBlock::eviction_key))
            .unwrap();
        let reports = Reports::One(gossip.message.stream_id.peer());
        let mut messages = entry.take().map(|block| block.messages).unwrap_or_default();
        messages.clear();
        messages.push_back(gossip);
        *entry = Some(PendingBlock {
            root,
            first_seen: slot,
            order: self.next_order,
            reports,
            messages,
        });
        self.next_order += 1;
        false
    }

    pub(super) fn take(&mut self, root: &B256) -> Option<VecDeque<ParkedGossip>> {
        self.blocks
            .iter_mut()
            .find_map(|entry| entry.take_if(|block| block.root == *root))
            .map(|block| block.messages)
    }

    /// Age by arrival, never by a slot claimed in an unverified message. A
    /// report just before a boundary still gets one whole slot to resolve.
    pub(super) fn on_slot(&mut self, slot: Slot) {
        for entry in self.blocks.iter_mut() {
            if entry.as_ref().is_some_and(|block| block.first_seen < slot.saturating_sub(1)) {
                *entry = None;
            }
        }
    }
}

use std::collections::VecDeque;

use silver_beacon_state_data::{B256, Slot};
use silver_common::{NewGossipMsg, PeerConnectionId, ssz_view::MAX_COMMITTEES_PER_SLOT};

pub const MAX_BLOCKS: usize = 16;
/// Room for twice the target number of aggregators voting for the same block.
pub const MAX_PER_BLOCK: usize = 2 * 16 * MAX_COMMITTEES_PER_SLOT;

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
    // Unverified gossip must never pin either cache while we await a block.
    messages: VecDeque<NewGossipMsg>,
}

impl PendingBlock {
    fn push(&mut self, message: NewGossipMsg) -> bool {
        if self.messages.len() == MAX_PER_BLOCK {
            self.messages.pop_front();
        }
        self.messages.push_back(message);

        let peer = message.stream_id.peer();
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

pub struct PendingAggregates {
    blocks: Box<[Option<PendingBlock>; MAX_BLOCKS]>,
    next_order: u64,
}

impl PendingAggregates {
    pub fn new() -> Self {
        Self { blocks: Box::default(), next_order: 0 }
    }

    /// True once, on the third distinct P2P sender for this resident root.
    pub fn insert(&mut self, root: B256, slot: Slot, message: NewGossipMsg) -> bool {
        if let Some(block) = self.blocks.iter_mut().flatten().find(|block| block.root == root) {
            return block.push(message);
        }

        // None sorts first, then the oldest uncorroborated root, then the
        // oldest corroborated root. Reuse the evicted message ring on churn.
        let entry = self
            .blocks
            .iter_mut()
            .min_by_key(|entry| entry.as_ref().map(PendingBlock::eviction_key))
            .unwrap();
        let mut messages = entry.take().map(|block| block.messages).unwrap_or_default();
        messages.clear();
        messages.push_back(message);
        *entry = Some(PendingBlock {
            root,
            first_seen: slot,
            order: self.next_order,
            reports: Reports::One(message.stream_id.peer()),
            messages,
        });
        self.next_order += 1;
        false
    }

    pub fn take(&mut self, root: &B256) -> Option<VecDeque<NewGossipMsg>> {
        self.blocks
            .iter_mut()
            .find_map(|entry| entry.take_if(|block| block.root == *root))
            .map(|block| block.messages)
    }

    /// Age by arrival, never by a slot claimed in an unverified message. A
    /// report just before a boundary still gets one whole slot to resolve.
    pub fn on_slot(&mut self, slot: Slot) {
        for entry in self.blocks.iter_mut() {
            if entry.as_ref().is_some_and(|block| block.first_seen < slot.saturating_sub(1)) {
                *entry = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use silver_common::GossipTopic;

    use super::*;
    use crate::test_gossip::*;

    const TOPIC: GossipTopic = GossipTopic::BeaconAggregateAndProof;

    #[test]
    fn use_vacancies_then_evict_the_oldest_uncorroborated_root() {
        let mut gossip = GossipProducer::new();
        let mut pending = PendingAggregates::new();
        let msg = gossip_msg(&mut gossip, b"aggregate", TOPIC);
        let root = |i| root_with(i as u64, 0xaa);
        for i in 0..MAX_BLOCKS {
            assert!(!pending.insert(root(i), 10, msg));
        }
        assert!(!pending.insert(root(0), 10, from_peer(msg, 1, 0)));
        assert!(!pending.insert(root(1), 10, from_peer(msg, 1, 0)));
        pending.take(&root(2)).unwrap();
        pending.insert(root(MAX_BLOCKS), 10, msg);
        assert!(pending.insert(root(0), 10, from_peer(msg, 2, 0)), "reused the vacancy");
        pending.insert(root(MAX_BLOCKS + 1), 10, msg);
        assert!(pending.take(&root(1)).is_none());
        assert!(!pending.insert(root(1), 10, from_peer(msg, 2, 0)), "old reports were evicted");
        assert!(pending.take(&root(3)).is_none(), "age follows arrival order, not array index");
        assert_eq!(pending.take(&root(0)).unwrap().len(), 3);
        assert_eq!(pending.take(&root(1)).unwrap().len(), 1);
        assert!(pending.take(&root(MAX_BLOCKS)).is_some());
    }

    #[test]
    fn when_every_root_is_corroborated_evict_the_first_to_arrive() {
        let mut gossip = GossipProducer::new();
        let mut pending = PendingAggregates::new();
        let msg = gossip_msg(&mut gossip, b"aggregate", TOPIC);
        let root = |i| root_with(i as u64, 0xaa);
        for i in 0..MAX_BLOCKS {
            pending.insert(root(i), 10, msg);
        }
        for i in (0..MAX_BLOCKS).rev() {
            assert!(!pending.insert(root(i), 10, from_peer(msg, 1, 0)));
            assert!(pending.insert(root(i), 10, from_peer(msg, 2, 0)));
        }
        pending.insert(root(MAX_BLOCKS), 11, msg);
        assert!(pending.take(&root(0)).is_none());
        assert_eq!(pending.take(&root(MAX_BLOCKS)).unwrap().len(), 1);
        for i in 1..MAX_BLOCKS {
            assert_eq!(pending.take(&root(i)).unwrap().len(), 3);
        }
    }

    #[test]
    fn per_block_bound_and_slot_expiry_are_independent_of_later_reports() {
        let mut gossip = GossipProducer::new();
        let mut pending = PendingAggregates::new();
        let msg = gossip_msg(&mut gossip, b"aggregate", TOPIC);
        let old = [0xaa; 32];
        let new = [0xbb; 32];
        pending.insert(old, 10, msg);
        pending.on_slot(11);
        pending.insert(old, 11, from_peer(msg, 1, 0));
        assert!(pending.insert(old, 11, from_peer(msg, 2, 0)));
        for i in 0..=MAX_PER_BLOCK {
            pending.insert(new, 11, from_peer(msg, i, 0));
        }
        pending.on_slot(12);
        assert!(pending.take(&old).is_none());
        let remaining = pending.take(&new).unwrap();
        assert_eq!(remaining.len(), MAX_PER_BLOCK);
        assert_eq!(remaining.front().unwrap().stream_id.peer().index(), 1);
    }
}

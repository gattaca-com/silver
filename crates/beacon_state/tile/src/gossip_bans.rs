use std::collections::hash_map::Entry;

use rustc_hash::FxHashMap;
use silver_beacon_state_data::Slot;
use silver_common::{GossipTopic, LOCAL_GOSSIP_STREAM_ID, NewGossipMsg, PeerConnectionId};

/// Network messages on a topic arrive in ControlProcessing sequence order.
/// Keep the first rejected sequence so a cheap failure late in a batch
/// cannot retroactively disqualify an earlier signature awaiting verification.
#[derive(Default)]
pub struct GossipBans {
    slot: Slot,
    rejected: FxHashMap<(GossipTopic, PeerConnectionId), u64>,
}

impl GossipBans {
    pub fn advance(&mut self, slot: Slot) {
        if self.slot != slot {
            self.slot = slot;
            self.rejected.clear();
        }
    }

    pub fn contains(&self, msg: &NewGossipMsg) -> bool {
        msg.stream_id != LOCAL_GOSSIP_STREAM_ID &&
            self.rejected.contains_key(&(msg.topic, msg.gossip_peer))
    }

    pub fn blocked_in_batch(&self, msg: &NewGossipMsg) -> bool {
        msg.stream_id != LOCAL_GOSSIP_STREAM_ID &&
            self.rejected
                .get(&(msg.topic, msg.gossip_peer))
                .is_some_and(|&first| msg.ssz.seq() >= first)
    }

    /// Whether this is the peer's first rejection on the topic in `slot`.
    pub fn reject(&mut self, msg: &NewGossipMsg, slot: Slot) -> bool {
        self.advance(slot);
        match self.rejected.entry((msg.topic, msg.gossip_peer)) {
            Entry::Vacant(entry) => {
                entry.insert(msg.ssz.seq());
                true
            }
            Entry::Occupied(mut entry) => {
                *entry.get_mut() = (*entry.get()).min(msg.ssz.seq());
                false
            }
        }
    }
}

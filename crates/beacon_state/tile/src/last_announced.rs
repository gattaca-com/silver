use std::mem;

use silver_beacon_state_data::{B256, Slot};
use silver_common::{
    BeaconStateEvent, EngineFcuReq, HeadChange, PayloadResolution, SyncUpdate, hex32,
};

use crate::BeaconStateCounters;

/// Head changes that require a Status even without an import or slot tick.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HeadObservation {
    pub root: B256,
    pub optimistic: bool,
    pub payload: PayloadResolution,
}

#[derive(Default)]
pub struct LastAnnounced {
    /// Kept separate from the reorg marker: an early Status must not hide a
    /// reorg that the end-of-loop check has yet to report.
    emitted_head: Option<HeadObservation>,
    sent_fcu: Option<[B256; 3]>,
    last_seen_head: (Slot, B256),
    replay_sync_gaps: bool,
    /// The block to go on from, and the slot to stop at.
    remaining_sync_gaps: Option<(B256, Slot)>,
}

impl LastAnnounced {
    pub fn new(head_slot: Slot, head_root: B256) -> Self {
        Self { last_seen_head: (head_slot, head_root), ..Self::default() }
    }

    pub fn any_status(&self) -> bool {
        self.emitted_head.is_some()
    }

    pub fn needs_status(&self, head: &HeadObservation) -> bool {
        self.emitted_head.as_ref() != Some(head)
    }

    /// A Status without the head's roots reports no change.
    pub fn record_status(&mut self, head: HeadObservation, has_roots: bool) -> HeadChange {
        match self.emitted_head.replace(head).filter(|_| has_roots) {
            Some(prev) if prev.root != head.root || prev.optimistic != head.optimistic => {
                HeadChange::Head
            }
            Some(prev) if prev.payload != head.payload => HeadChange::Payload,
            _ => HeadChange::None,
        }
    }

    /// Whether to send `fcu`: always after an import, else when a hash changed.
    pub fn record_fcu(&mut self, fcu: &EngineFcuReq, imported: bool) -> bool {
        let hashes = Some([fcu.head_block_hash, fcu.safe_block_hash, fcu.finalized_block_hash]);
        mem::replace(&mut self.sent_fcu, hashes) != hashes || imported
    }

    pub fn on_sync_target(&mut self, from: SyncUpdate, to: SyncUpdate) {
        // Wait until the batch has finished pruning fork choice before
        // starting a walk that can continue into the next pass.
        self.replay_sync_gaps = to.is_syncing() && (self.replay_sync_gaps || to != from);
    }

    pub fn replays_sync_gaps(&self) -> bool {
        self.replay_sync_gaps
    }

    /// Returns the reorg, if any. `lca_slot` is `None` when the head extends
    /// the given one.
    pub fn record_head(
        &mut self,
        slot: Slot,
        root: B256,
        lca_slot: impl FnOnce(B256) -> Option<Slot>,
    ) -> Option<BeaconStateEvent> {
        let replay = mem::take(&mut self.replay_sync_gaps);
        let (seen_slot, seen_root) = mem::replace(&mut self.last_seen_head, (slot, root));
        if root == seen_root && !replay {
            return None;
        }

        let lca_slot = lca_slot(seen_root).inspect(|lca_slot| {
            BeaconStateCounters::Reorgs.inc();
            silver_log::info!(
                from = hex32(&seen_root),
                to = hex32(&root),
                lca_slot,
                "fork-choice reorg"
            );
        });
        // Control's tail can still be near finality after a retarget.
        let floor = if replay { 0 } else { lca_slot.unwrap_or(seen_slot) };
        self.remaining_sync_gaps = Some((root, floor));
        lca_slot.map(|lca_slot| BeaconStateEvent::Reorg { lca_slot })
    }

    pub fn has_sync_gaps(&self) -> bool {
        self.remaining_sync_gaps.is_some()
    }

    /// `walk` reports the gaps from a block down to a slot, and returns where
    /// it stopped.
    pub fn resume_sync_gaps(&mut self, walk: impl FnOnce(&B256, Slot) -> Option<(B256, Slot)>) {
        self.remaining_sync_gaps =
            self.remaining_sync_gaps.and_then(|(from, floor)| walk(&from, floor));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_status_sent_first_does_not_hide_the_reorg() {
        let (old, new) = ([1; 32], [2; 32]);
        let mut last = LastAnnounced::new(10, old);
        let head =
            HeadObservation { root: new, optimistic: false, payload: PayloadResolution::Full };
        last.record_status(head, true);
        assert!(!last.needs_status(&head));

        let reorg = last.record_head(12, new, |seen| (seen == old).then_some(8));
        assert!(matches!(reorg, Some(BeaconStateEvent::Reorg { lca_slot: 8 })));
        let mut walked = None;
        last.resume_sync_gaps(|from, floor| {
            walked = Some((*from, floor));
            None
        });
        assert_eq!(walked, Some((new, 8)));
        assert!(!last.has_sync_gaps());
        assert!(last.record_head(12, new, |_| None).is_none());
    }
}

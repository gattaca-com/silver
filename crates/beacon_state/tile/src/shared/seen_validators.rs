use silver_beacon_state_data::{Epoch, SLOTS_PER_EPOCH, Slot};
use silver_common::ticker::{MAXIMUM_GOSSIP_CLOCK_DISPARITY, SlotTicker};

use crate::shared::feedback::Feedback;

/// Around an epoch boundary, clock disparity keeps the previous epoch open
/// while the next one is already open.
const WINDOW_EPOCHS: usize = 3;

/// Bitsets are indexed by epoch modulo `WINDOW_EPOCHS`, so each epoch in the
/// window keeps the same bitset, and rotation clears only the expired one.
pub struct SeenValidators {
    epochs: [Epoch; WINDOW_EPOCHS],
    bits: [Vec<u64>; WINDOW_EPOCHS],
}

impl SeenValidators {
    pub fn new(validator_capacity: usize) -> Self {
        let words = validator_capacity.div_ceil(64);
        Self { epochs: [Epoch::MAX; WINDOW_EPOCHS], bits: std::array::from_fn(|_| vec![0; words]) }
    }

    pub fn rotate_to(&mut self, wall_epoch: Epoch) {
        for epoch in wall_epoch.saturating_sub(WINDOW_EPOCHS as u64 - 1)..=wall_epoch {
            let index = (epoch % WINDOW_EPOCHS as u64) as usize;
            if self.epochs[index] != epoch {
                self.epochs[index] = epoch;
                self.bits[index].fill(0);
            }
        }
    }

    /// For a set kept per slot instead of per epoch: admits a validator's first
    /// message for the current slot.
    pub fn admit_at_slot(
        &mut self,
        clock: &SlotTicker,
        slot: Slot,
        validator: u64,
    ) -> Result<(), Feedback> {
        if !clock.is_current_slot_with_disparity(slot, MAXIMUM_GOSSIP_CLOCK_DISPARITY) {
            return Err(Feedback::outside_window(clock, slot));
        }
        self.rotate_to(clock.latest_slot_with_disparity(MAXIMUM_GOSSIP_CLOCK_DISPARITY));
        if self.contains(slot, validator as usize) {
            return Err(Feedback::AlreadySeen);
        }
        Ok(())
    }

    /// Rotates to the newest epoch a vote can legitimately carry right now, so
    /// an early next-epoch vote has a bitset.
    pub fn admit_at_epoch(
        &mut self,
        clock: &SlotTicker,
        target_epoch: Epoch,
        validator: u64,
    ) -> Result<(), Feedback> {
        let newest_slot = clock.latest_slot_with_disparity(MAXIMUM_GOSSIP_CLOCK_DISPARITY);
        self.rotate_to(newest_slot / SLOTS_PER_EPOCH);
        if self.contains(target_epoch, validator as usize) {
            return Err(Feedback::AlreadySeen);
        }
        Ok(())
    }

    pub fn contains(&self, target_epoch: Epoch, validator: usize) -> bool {
        let index = (target_epoch % WINDOW_EPOCHS as u64) as usize;
        self.epochs[index] == target_epoch &&
            self.bits[index]
                .get(validator / 64)
                .is_some_and(|w| w & (1 << (validator % 64)) != 0)
    }

    pub fn mark(&mut self, target_epoch: Epoch, validator: usize) {
        let index = (target_epoch % WINDOW_EPOCHS as u64) as usize;
        if self.epochs[index] != target_epoch {
            return;
        }
        let bits = &mut self.bits[index];
        if validator / 64 >= bits.len() {
            bits.resize(validator / 64 + 1, 0);
        }
        bits[validator / 64] |= 1 << (validator % 64);
    }
}

pub struct SeenIndices {
    bits: Vec<u64>,
}

impl SeenIndices {
    pub fn new(validator_capacity: usize) -> Self {
        Self { bits: vec![0; validator_capacity.div_ceil(64)] }
    }

    pub fn contains(&self, validator: usize) -> bool {
        self.bits.get(validator / 64).is_some_and(|w| w & (1 << (validator % 64)) != 0)
    }

    pub fn mark(&mut self, validator: usize) {
        if validator / 64 >= self.bits.len() {
            self.bits.resize(validator / 64 + 1, 0);
        }
        self.bits[validator / 64] |= 1 << (validator % 64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seen_indices_never_expire_and_grow() {
        let mut seen = SeenIndices::new(0);
        assert!(!seen.contains(70));
        seen.mark(70);
        assert!(seen.contains(70));
        assert!(!seen.contains(6));
        assert!(!seen.contains(10_000));
    }

    #[test]
    fn fresh_cache_contains_nothing() {
        let seen = SeenValidators::new(128);
        assert!(!seen.contains(0, 0));
        assert!(!seen.contains(1, 127));
    }

    #[test]
    fn mark_then_contains_within_window() {
        let mut seen = SeenValidators::new(128);
        seen.rotate_to(1);
        seen.mark(0, 7);
        seen.mark(1, 7);
        assert!(seen.contains(0, 7));
        assert!(seen.contains(1, 7));
        assert!(!seen.contains(0, 8));
        // Re-marking is a no-op, not a toggle.
        seen.mark(0, 7);
        assert!(seen.contains(0, 7));
    }

    #[test]
    fn rotation_clears_only_the_expired_epoch() {
        let mut seen = SeenValidators::new(128);
        seen.rotate_to(2);
        for epoch in 0..=2 {
            seen.mark(epoch, 3);
        }

        // Epochs 1 and 2 stay in the window; 3 takes over 0's bitset.
        seen.rotate_to(3);
        assert!(!seen.contains(0, 3));
        assert!(seen.contains(1, 3));
        assert!(seen.contains(2, 3));
        assert!(!seen.contains(3, 3));
        seen.mark(3, 3);
        assert!(seen.contains(3, 3));
    }

    #[test]
    fn out_of_window_epochs_read_empty() {
        let mut seen = SeenValidators::new(128);
        seen.rotate_to(5);
        seen.mark(5, 9);
        seen.mark(4, 9);
        // Claimed epochs sharing a live bitset must not read its bits.
        assert!(!seen.contains(8, 9));
        assert!(!seen.contains(7, 9));
        assert!(!seen.contains(2, 9));
    }

    #[test]
    fn rotation_within_an_epoch_keeps_marks() {
        let mut seen = SeenValidators::new(128);
        seen.rotate_to(4);
        seen.mark(4, 11);
        seen.rotate_to(4);
        assert!(seen.contains(4, 11));
    }

    #[test]
    fn marks_grow_past_construction_capacity() {
        let mut seen = SeenValidators::new(0);
        seen.rotate_to(0);
        assert!(!seen.contains(0, 200));
        seen.mark(0, 200);
        assert!(seen.contains(0, 200));
        assert!(!seen.contains(0, 5000));
    }
}

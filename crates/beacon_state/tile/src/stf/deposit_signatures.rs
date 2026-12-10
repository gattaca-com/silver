use rustc_hash::FxHashMap;
use silver_beacon_state_data::{
    B256, Epoch, PendingDeposit, QueueView, SLOTS_PER_EPOCH, StateView,
};

use super::epoch::is_valid_deposit_signature;

/// `DOMAIN_DEPOSIT` signature verdicts on pending deposits, keyed by the
/// queue's cached leaf. The spec asks clients to verify these before the Gloas
/// fork: onboarding a long queue inline stalled the tile for 34 s on hsf-1.
#[derive(Default)]
pub struct DepositSignatures {
    verdicts: FxHashMap<B256, bool>,
    cursor: usize,
    head_root: B256,
    misses: usize,
}

impl DepositSignatures {
    /// About 10 MB. Deposits past it are verified inline at the fork.
    const CAPACITY: usize = 1 << 18;
    /// 2^18 verifications at 0.64 ms take 168 s, well inside 8 epochs.
    const WINDOW_EPOCHS: Epoch = 8;
    const SCAN_PER_SLICE: usize = 1024;
    const VERIFY_PER_SLICE: usize = 1;

    pub fn is_valid(
        &mut self,
        genesis_fork_version: [u8; 4],
        deposit: &PendingDeposit,
        leaf: B256,
    ) -> bool {
        if let Some(&valid) = self.verdicts.get(&leaf) {
            return valid;
        }
        self.misses += 1;
        let valid = verify(genesis_fork_version, deposit);
        if self.verdicts.len() < Self::CAPACITY {
            self.verdicts.insert(leaf, valid);
        }
        valid
    }

    pub fn misses(&self) -> usize {
        self.misses
    }

    /// One slice of work while the head is in the window before the Gloas
    /// fork. Returns whether work remains. A block on another pre-fork parent
    /// runs the upgrade again, so the verdicts live until finality passes the
    /// fork epoch.
    pub fn verify_before_gloas(&mut self, gloas_fork_epoch: Epoch, head: &StateView) -> bool {
        if head.since_gloas() {
            let finalized_epoch = head.epoch.state().finalized_checkpoint.epoch;
            if finalized_epoch > gloas_fork_epoch && self.verdicts.capacity() > 0 {
                *self = Self::default();
            }
            return false;
        }
        let head_slot = head.slot.state();
        if gloas_fork_epoch.saturating_sub(head_slot.slot / SLOTS_PER_EPOCH) > Self::WINDOW_EPOCHS {
            return false;
        }
        self.verify_next(
            head.imm.genesis_fork_version,
            head_slot.latest_block_root,
            head.pending.deposits,
        )
    }

    /// A new head rescans from the front, so new deposits, reorgs and a
    /// fresh boot share one path; known entries cost a lookup.
    pub(super) fn verify_next(
        &mut self,
        genesis_fork_version: [u8; 4],
        head_root: B256,
        queue: QueueView<'_, PendingDeposit>,
    ) -> bool {
        if self.head_root != head_root {
            self.head_root = head_root;
            self.cursor = 0;
        }
        if self.verdicts.capacity() == 0 {
            self.verdicts.reserve(Self::CAPACITY);
        }

        let end = queue.len().min(self.cursor + Self::SCAN_PER_SLICE);
        let mut verified = 0;
        while self.cursor < end &&
            verified < Self::VERIFY_PER_SLICE &&
            self.verdicts.len() < Self::CAPACITY
        {
            let ix = self.cursor;
            self.cursor += 1;
            let deposit = queue.get(ix);
            if !deposit.withdrawal_credentials.has_builder_credential() {
                continue;
            }
            let leaf = queue.leaf(ix);
            if self.verdicts.contains_key(&leaf) {
                continue;
            }
            self.verdicts.insert(leaf, verify(genesis_fork_version, deposit));
            verified += 1;
        }
        self.cursor < queue.len() && self.verdicts.len() < Self::CAPACITY
    }
}

fn verify(genesis_fork_version: [u8; 4], deposit: &PendingDeposit) -> bool {
    is_valid_deposit_signature(
        genesis_fork_version,
        &deposit.pubkey,
        &deposit.withdrawal_credentials,
        deposit.amount,
        &deposit.signature,
    )
}

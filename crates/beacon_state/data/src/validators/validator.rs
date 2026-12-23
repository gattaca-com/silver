use std::io::{self, Write};

use crate::{
    Withdrawals,
    decompose::common::u64_le,
    merkle::{hash_fixed_bytes, merkleize, uint64_chunk},
    types::{B256, BLSPubkey, Epoch, FAR_FUTURE_EPOCH},
};

#[derive(Clone, Copy)]
pub struct Validator {
    pub pubkey: BLSPubkey,
    pub withdrawal_credentials: Withdrawals,
    pub effective_balance: u64,
    pub slashed: bool,
    pub activation_eligibility_epoch: Epoch,
    pub activation_epoch: Epoch,
    pub exit_epoch: Epoch,
    pub withdrawable_epoch: Epoch,
}

impl Default for Validator {
    fn default() -> Self {
        Self {
            pubkey: [0; 48],
            withdrawal_credentials: Withdrawals::default(),
            effective_balance: 0,
            slashed: false,
            activation_eligibility_epoch: FAR_FUTURE_EPOCH,
            activation_epoch: FAR_FUTURE_EPOCH,
            exit_epoch: FAR_FUTURE_EPOCH,
            withdrawable_epoch: FAR_FUTURE_EPOCH,
        }
    }
}

impl Validator {
    pub(crate) const SSZ_SIZE: usize = 48 + 32 + 8 + 1 + 4 * 8;

    pub(super) fn from_ssz(s: &[u8]) -> Self {
        Self {
            pubkey: s[..48].try_into().unwrap(),
            withdrawal_credentials: Withdrawals(s[48..80].try_into().unwrap()),
            effective_balance: u64_le(s, 80),
            slashed: s[88] != 0,
            activation_eligibility_epoch: u64_le(s, 89),
            activation_epoch: u64_le(s, 97),
            exit_epoch: u64_le(s, 105),
            withdrawable_epoch: u64_le(s, 113),
        }
    }

    pub(super) fn write_ssz<W: Write>(&self, w: &mut W) -> io::Result<()> {
        w.write_all(&self.pubkey)?;
        w.write_all(&self.withdrawal_credentials.0)?;
        w.write_all(&self.effective_balance.to_le_bytes())?;
        w.write_all(&[self.slashed as u8])?;
        w.write_all(&self.activation_eligibility_epoch.to_le_bytes())?;
        w.write_all(&self.activation_epoch.to_le_bytes())?;
        w.write_all(&self.exit_epoch.to_le_bytes())?;
        w.write_all(&self.withdrawable_epoch.to_le_bytes())
    }

    #[inline]
    pub(super) fn hash_tree_root(&self) -> B256 {
        merkleize(&self.field_roots(hash_fixed_bytes(&self.pubkey)))
    }

    /// Takes the pubkey's root, which a batch computes for many at once.
    #[inline]
    pub(super) fn field_roots(&self, pubkey_root: B256) -> [B256; 8] {
        [
            pubkey_root,
            self.withdrawal_credentials.0,
            uint64_chunk(self.effective_balance),
            uint64_chunk(self.slashed.into()),
            uint64_chunk(self.activation_eligibility_epoch),
            uint64_chunk(self.activation_epoch),
            uint64_chunk(self.exit_epoch),
            uint64_chunk(self.withdrawable_epoch),
        ]
    }
}

use std::{
    io::{self, Write},
    ops::Range,
};

use blst::{blst_p1_affine, min_pk::PublicKey};
use flux_profiler::timed;
use parking_lot::RwLock;
use rustc_hash::FxHashMap;
use silver_crypto_simd::bls::uncompress_in_g1;
use silver_state_memory::RetainedVec;

use super::{pubkeys_file::PubkeysFile, validator::Validator};
use crate::{
    Withdrawals,
    merkle::merkleize_each,
    slot_state::{EpochBalances, EpochBalancesRow},
    types::{B256, BLSPubkey, Epoch, FAR_FUTURE_EPOCH, validator_capacity},
};

pub type PubkeyIndex = FxHashMap<BLSPubkey, u32>;

#[derive(Debug, thiserror::Error)]
pub enum ValidatorsDecodeError {
    #[error("validators bytes {len} not a multiple of {}", Validator::SSZ_SIZE)]
    LenNotMultiple { len: usize },
    #[error("validator {idx} pubkey failed BLS decompression")]
    InvalidPubkey { idx: usize },
    #[error("the pubkeys file does not match the validators")]
    PubkeysMismatch,
}

/// A multiple of the decoder's eight lanes, so only the final batch can have
/// a scalar tail.
pub(super) const DECODE_CHUNK: usize = 64;

#[inline]
pub(super) fn slashed_bit(slashed: &[u8], i: usize) -> bool {
    slashed[i / 8] & (1u8 << (i % 8)) != 0
}

#[derive(Default)]
pub struct FinalizedValidators {
    pub(super) val_pubkey: RetainedVec<BLSPubkey>,
    pub(super) val_pubkey_decompressed: RetainedVec<PublicKey>,
    pub(super) val_withdrawal_credentials: RetainedVec<Withdrawals>,
    pub(super) effective_balance: RetainedVec<u64>,
    /// Bitset: validator `i` is slashed iff
    /// `slashed[i / 8] & (1 << (i % 8)) != 0`. Length = `capacity / 8`.
    pub(super) slashed: RetainedVec<u8>,
    pub(super) activation_eligibility_epoch: RetainedVec<Epoch>,
    pub(super) activation_epoch: RetainedVec<Epoch>,
    pub(super) exit_epoch: RetainedVec<Epoch>,
    pub(super) withdrawable_epoch: RetainedVec<Epoch>,
    pub(super) index: RwLock<PubkeyIndex>,
}

impl FinalizedValidators {
    /// `count` spec-default validators, for the caller to fill in.
    fn with_count(count: usize) -> Self {
        let mut this = Self::default();
        this.extend_to(count);
        this
    }

    fn fill(&mut self, i: usize, validator: &Validator) {
        self.val_pubkey[i] = validator.pubkey;
        self.val_withdrawal_credentials[i] = validator.withdrawal_credentials;
        self.effective_balance[i] = validator.effective_balance;
        self.slashed[i / 8] |= u8::from(validator.slashed) << (i % 8);
        self.activation_eligibility_epoch[i] = validator.activation_eligibility_epoch;
        self.activation_epoch[i] = validator.activation_epoch;
        self.exit_epoch[i] = validator.exit_epoch;
        self.withdrawable_epoch[i] = validator.withdrawable_epoch;
    }

    fn build_index(&mut self) {
        self.index
            .get_mut()
            .extend(self.val_pubkey.iter().zip(0..).map(|(&pubkey, i)| (pubkey, i)));
    }

    /// Appends spec-default validators up to `count`. Each column's length is
    /// the validator count, so a racing reader's slice never covers slots its
    /// block has not filled.
    pub(super) fn extend_to(&mut self, count: usize) {
        let mut capacity = self.capacity();
        if count >= capacity {
            capacity = validator_capacity(count);
            silver_log::info!(validators = count, capacity, "finalized validator columns grow");
        }
        fn extend<T: Copy>(column: &mut RetainedVec<T>, capacity: usize, count: usize, new: T) {
            if capacity > column.capacity() {
                column.grow_to(capacity);
            }
            column.resize(count, new);
        }
        extend(&mut self.val_pubkey, capacity, count, [0; 48]);
        extend(&mut self.val_pubkey_decompressed, capacity, count, PublicKey::default());
        extend(&mut self.val_withdrawal_credentials, capacity, count, Withdrawals::default());
        extend(&mut self.effective_balance, capacity, count, 0);
        extend(&mut self.slashed, capacity.div_ceil(8), count.div_ceil(8), 0);
        extend(&mut self.activation_eligibility_epoch, capacity, count, FAR_FUTURE_EPOCH);
        extend(&mut self.activation_epoch, capacity, count, FAR_FUTURE_EPOCH);
        extend(&mut self.exit_epoch, capacity, count, FAR_FUTURE_EPOCH);
        extend(&mut self.withdrawable_epoch, capacity, count, FAR_FUTURE_EPOCH);
    }

    /// Decodes [`Validator`]s. The keys in `pubkeys` must match their
    /// records; without them, the records' own keys are decompressed.
    #[timed]
    pub fn try_new(
        ssz: &[u8],
        pubkeys: Option<PubkeysFile<'_>>,
    ) -> Result<Self, ValidatorsDecodeError> {
        let records = ssz.chunks_exact(Validator::SSZ_SIZE);
        if !records.remainder().is_empty() {
            return Err(ValidatorsDecodeError::LenNotMultiple { len: ssz.len() });
        }

        let mut this = Self::with_count(records.len());
        for (i, record) in records.enumerate() {
            this.fill(i, &Validator::from_ssz(record));
        }
        match pubkeys {
            Some(file) => this.read_pubkeys(file)?,
            None => this.decompress_pubkeys()?,
        }
        this.build_index();
        Ok(this)
    }

    fn read_pubkeys(&mut self, file: PubkeysFile<'_>) -> Result<(), ValidatorsDecodeError> {
        if file.count() != self.validator_count() {
            return Err(ValidatorsDecodeError::PubkeysMismatch);
        }
        let keys = self.val_pubkey_decompressed.iter_mut().zip(&self.val_pubkey[..]);
        for ((key, compressed), read) in keys.zip(file.keys()) {
            *key = read
                .filter(|read| read.compress() == *compressed)
                .ok_or(ValidatorsDecodeError::PubkeysMismatch)?;
        }
        Ok(())
    }

    fn decompress_pubkeys(&mut self) -> Result<(), ValidatorsDecodeError> {
        let mut points = [const { None }; DECODE_CHUNK];
        let batches = self.val_pubkey.chunks(DECODE_CHUNK);
        let mut keys = self.val_pubkey_decompressed.iter_mut().enumerate();
        for compressed in batches {
            let points = &mut points[..compressed.len()];
            uncompress_in_g1(compressed, points);
            for (point, (idx, key)) in points.iter().zip(&mut keys) {
                // Decoding checks G1 membership; `KeyValidate` also rejects
                // infinity, represented by blst as the all-zero point.
                *key = match point {
                    Some(point) if *point.as_blst() != blst_p1_affine::default() => {
                        PublicKey::from(point.into_blst())
                    }
                    _ => return Err(ValidatorsDecodeError::InvalidPubkey { idx }),
                };
            }
        }
        Ok(())
    }

    fn get(&self, i: usize) -> Validator {
        Validator {
            pubkey: self.val_pubkey[i],
            withdrawal_credentials: self.val_withdrawal_credentials[i],
            effective_balance: self.effective_balance[i],
            slashed: self.is_slashed(i),
            activation_eligibility_epoch: self.activation_eligibility_epoch[i],
            activation_epoch: self.activation_epoch[i],
            exit_epoch: self.exit_epoch[i],
            withdrawable_epoch: self.withdrawable_epoch[i],
        }
    }

    /// The SSZ of validators `[start, end)`.
    pub(crate) fn write_ssz_range<W: Write>(
        &self,
        start: usize,
        end: usize,
        w: &mut W,
    ) -> io::Result<()> {
        (start..end).try_for_each(|i| self.get(i).write_ssz(w))
    }

    pub(crate) fn decompressed_pubkeys(&self) -> &[PublicKey] {
        &self.val_pubkey_decompressed
    }

    pub fn validator_count(&self) -> usize {
        self.val_pubkey.len()
    }

    pub fn effective_balance(&self, i: usize) -> Option<u64> {
        self.effective_balance.get(i).copied()
    }

    #[inline]
    pub fn capacity(&self) -> usize {
        self.val_pubkey.capacity()
    }

    /// `slashed` is a bitset (validator `i` at bit `i % 8` of byte `i / 8`), so
    /// it keeps a reader rather than callers open-coding the mask. Every other
    /// column is read directly through its `pub(super)` field.
    #[inline]
    pub(super) fn is_slashed(&self, i: usize) -> bool {
        slashed_bit(&self.slashed, i)
    }

    pub(crate) fn effective_balances(&self) -> impl Iterator<Item = u64> + '_ {
        self.effective_balance.iter().copied()
    }

    pub(crate) fn sweep_epoch_balances(
        &self,
        prev_participation: &[u8],
        curr_participation: &[u8],
        current_epoch: Epoch,
    ) -> EpochBalances {
        let n = self.validator_count();
        debug_assert_eq!(prev_participation.len(), n);
        debug_assert_eq!(curr_participation.len(), n);
        EpochBalances::sweep(
            current_epoch,
            (0..n).map(|i| EpochBalancesRow {
                activation_epoch: self.activation_epoch[i],
                exit_epoch: self.exit_epoch[i],
                slashed: self.is_slashed(i),
                effective_balance: self.effective_balance[i],
                previous_participation: prev_participation[i],
                current_participation: curr_participation[i],
            }),
        )
    }

    #[inline]
    pub fn find_by_pubkey(&self, pubkey: &BLSPubkey) -> Option<usize> {
        self.index.read().get(pubkey).map(|&idx| idx as usize)
    }

    /// Number of entries in the pubkey → idx index. Should equal
    /// `validator_count` post-`decompose` / `promote_into_base`.
    #[inline]
    pub fn index_len(&self) -> usize {
        self.index.read().len()
    }

    pub(super) fn leaf_hashes(&self, range: Range<usize>) -> Vec<B256> {
        let pubkey_chunks = range.clone().flat_map(|i| {
            let mut tail = [0u8; 32];
            tail[..16].copy_from_slice(&self.val_pubkey[i][32..]);
            [self.val_pubkey[i][..32].try_into().unwrap(), tail]
        });
        let pubkey_roots = merkleize_each(pubkey_chunks.collect(), 2);
        let fields = range
            .zip(pubkey_roots)
            .flat_map(|(i, pubkey_root)| self.get(i).field_roots(pubkey_root));
        merkleize_each(fields.collect(), 8)
    }

    /// For tests: accepts pubkeys that are not valid BLS points, which
    /// [`Self::try_new`] rejects.
    pub(crate) fn with_validators(validators: &[Validator]) -> Self {
        let mut this = Self::with_count(validators.len());
        for (i, validator) in validators.iter().enumerate() {
            this.fill(i, validator);
            this.val_pubkey_decompressed[i] =
                PublicKey::from_bytes(&validator.pubkey).unwrap_or_default();
        }
        this.build_index();
        this
    }
}

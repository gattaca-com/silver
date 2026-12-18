use std::{
    hash::Hash,
    io::{self, Write},
};

use silver_ssz::ssz_view::{
    BUILDER_PQ_DATA_SIZE, VALIDATOR_PQ_DATA_SIZE, ValidatorPqData, XMSS_PUBKEY_SIZE,
};

use crate::{
    merkle::{hash_fixed_bytes, merkleize, uint64_chunk},
    ssz::{SszRecord, u64_le},
    types::{B256, BLSPubkey},
};

pub type XmssPubkey = [u8; XMSS_PUBKEY_SIZE];

/// One element of an EIP-8483 registration list. `Key` names the registrant,
/// who holds at most one live registration.
pub trait PqRegistration: SszRecord + Copy + PartialEq + Send + Sync + 'static {
    type Key: Copy + Eq + Hash;

    fn key(&self) -> Self::Key;
    /// Unique across the list's live registrations. `None` claims no key.
    fn xmss_pubkey(&self) -> Option<&XmssPubkey>;
    fn leaf(&self) -> B256;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatorPqRegistration {
    pub validator_index: u64,
    /// The leanXMSS public key, plus RANDAO bytes. Zero in a consolidation.
    pub pq_data: ValidatorPqData,
    /// `validator_index` itself, else the validator this one consolidates into.
    pub target_index: u64,
    pub sweep_threshold: u16,
    /// The slot of the latest write.
    pub slot: u64,
}

impl SszRecord for ValidatorPqRegistration {
    const FIELD: &'static str = "validator_pq_registrations";
    const SSZ_LIMIT: usize = usize::MAX;
    const SSZ_SIZE: usize = 8 + VALIDATOR_PQ_DATA_SIZE + 8 + 2 + 8;

    fn read_ssz(src: &[u8]) -> Self {
        const RANDAO: usize = 8 + XMSS_PUBKEY_SIZE;
        const TARGET: usize = 8 + VALIDATOR_PQ_DATA_SIZE;
        Self {
            validator_index: u64_le(src, 0),
            pq_data: ValidatorPqData {
                xmss_pubkey: src[8..RANDAO].try_into().unwrap(),
                randao: src[RANDAO..TARGET].try_into().unwrap(),
            },
            target_index: u64_le(src, TARGET),
            sweep_threshold: u16::from_le_bytes([src[TARGET + 8], src[TARGET + 9]]),
            slot: u64_le(src, TARGET + 10),
        }
    }

    fn write_ssz<W: Write>(&self, w: &mut W) -> io::Result<()> {
        w.write_all(&self.validator_index.to_le_bytes())?;
        w.write_all(&self.pq_data.xmss_pubkey)?;
        w.write_all(&self.pq_data.randao)?;
        w.write_all(&self.target_index.to_le_bytes())?;
        w.write_all(&self.sweep_threshold.to_le_bytes())?;
        w.write_all(&self.slot.to_le_bytes())
    }
}

impl PqRegistration for ValidatorPqRegistration {
    type Key = u64;

    #[inline]
    fn key(&self) -> u64 {
        self.validator_index
    }

    #[inline]
    fn xmss_pubkey(&self) -> Option<&XmssPubkey> {
        (self.target_index == self.validator_index).then_some(&self.pq_data.xmss_pubkey)
    }

    #[inline]
    fn leaf(&self) -> B256 {
        merkleize(&[
            uint64_chunk(self.validator_index),
            hash_fixed_bytes(&self.pq_data.to_bytes()),
            uint64_chunk(self.target_index),
            uint64_chunk(self.sweep_threshold.into()),
            uint64_chunk(self.slot),
        ])
    }
}

/// Keyed by public key: a builder index is reused once its builder withdrew.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuilderPqRegistration {
    pub builder_pubkey: BLSPubkey,
    pub pq_data: [u8; BUILDER_PQ_DATA_SIZE],
    /// The slot of the latest write.
    pub slot: u64,
}

impl SszRecord for BuilderPqRegistration {
    const FIELD: &'static str = "builder_pq_registrations";
    const SSZ_LIMIT: usize = usize::MAX;
    const SSZ_SIZE: usize = 48 + BUILDER_PQ_DATA_SIZE + 8;

    fn read_ssz(src: &[u8]) -> Self {
        Self {
            builder_pubkey: src[..48].try_into().unwrap(),
            pq_data: src[48..Self::SSZ_SIZE - 8].try_into().unwrap(),
            slot: u64_le(src, Self::SSZ_SIZE - 8),
        }
    }

    fn write_ssz<W: Write>(&self, w: &mut W) -> io::Result<()> {
        w.write_all(&self.builder_pubkey)?;
        w.write_all(&self.pq_data)?;
        w.write_all(&self.slot.to_le_bytes())
    }
}

impl PqRegistration for BuilderPqRegistration {
    type Key = BLSPubkey;

    #[inline]
    fn key(&self) -> BLSPubkey {
        self.builder_pubkey
    }

    #[inline]
    fn xmss_pubkey(&self) -> Option<&XmssPubkey> {
        Some(&self.pq_data)
    }

    #[inline]
    fn leaf(&self) -> B256 {
        merkleize(&[
            hash_fixed_bytes(&self.builder_pubkey),
            hash_fixed_bytes(&self.pq_data),
            uint64_chunk(self.slot),
        ])
    }
}

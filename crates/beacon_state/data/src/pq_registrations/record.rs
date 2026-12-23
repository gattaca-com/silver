use std::{
    hash::Hash,
    io::{self, Write},
};

use silver_ssz::ssz_view::{BUILDER_PQ_DATA_SIZE, VALIDATOR_PQ_DATA_SIZE, XMSS_PUBKEY_SIZE};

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
    /// Unique across the list's live registrations.
    fn xmss_pubkey(&self) -> &XmssPubkey;
    fn leaf(&self) -> B256;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatorPqRegistration {
    pub validator_index: u64,
    /// The leanXMSS public key, plus VRF reserved bytes.
    pub pq_data: [u8; VALIDATOR_PQ_DATA_SIZE],
}

impl SszRecord for ValidatorPqRegistration {
    const FIELD: &'static str = "validator_pq_registrations";
    const SSZ_LIMIT: usize = usize::MAX;
    const SSZ_SIZE: usize = 8 + VALIDATOR_PQ_DATA_SIZE;

    fn read_ssz(src: &[u8]) -> Self {
        Self {
            validator_index: u64_le(src, 0),
            pq_data: src[8..Self::SSZ_SIZE].try_into().unwrap(),
        }
    }

    fn write_ssz<W: Write>(&self, w: &mut W) -> io::Result<()> {
        w.write_all(&self.validator_index.to_le_bytes())?;
        w.write_all(&self.pq_data)
    }
}

impl PqRegistration for ValidatorPqRegistration {
    type Key = u64;

    #[inline]
    fn key(&self) -> u64 {
        self.validator_index
    }

    #[inline]
    fn xmss_pubkey(&self) -> &XmssPubkey {
        self.pq_data.first_chunk().expect("an XMSS public key prefix")
    }

    #[inline]
    fn leaf(&self) -> B256 {
        merkleize(&[uint64_chunk(self.validator_index), hash_fixed_bytes(&self.pq_data)])
    }
}

/// Keyed by public key: a builder index is reused once its builder withdrew.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuilderPqRegistration {
    pub builder_pubkey: BLSPubkey,
    pub pq_data: [u8; BUILDER_PQ_DATA_SIZE],
}

impl SszRecord for BuilderPqRegistration {
    const FIELD: &'static str = "builder_pq_registrations";
    const SSZ_LIMIT: usize = usize::MAX;
    const SSZ_SIZE: usize = 48 + BUILDER_PQ_DATA_SIZE;

    fn read_ssz(src: &[u8]) -> Self {
        Self {
            builder_pubkey: src[..48].try_into().unwrap(),
            pq_data: src[48..Self::SSZ_SIZE].try_into().unwrap(),
        }
    }

    fn write_ssz<W: Write>(&self, w: &mut W) -> io::Result<()> {
        w.write_all(&self.builder_pubkey)?;
        w.write_all(&self.pq_data)
    }
}

impl PqRegistration for BuilderPqRegistration {
    type Key = BLSPubkey;

    #[inline]
    fn key(&self) -> BLSPubkey {
        self.builder_pubkey
    }

    #[inline]
    fn xmss_pubkey(&self) -> &XmssPubkey {
        &self.pq_data
    }

    #[inline]
    fn leaf(&self) -> B256 {
        merkleize(&[hash_fixed_bytes(&self.builder_pubkey), hash_fixed_bytes(&self.pq_data)])
    }
}

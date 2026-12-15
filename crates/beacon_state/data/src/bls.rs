use std::slice;

pub use blst::min_pk::{AggregateSignature, PublicKey, Signature};
use blst::{BLST_ERROR, min_pk::AggregatePublicKey};
use flux_profiler::timed;
use silver_crypto_simd::bls::{G1Point, G2Point, PairingProduct, uncompress_in_g2};
pub use silver_ssz::ssz_hash::{compute_domain, compute_signing_root, domain_from_fork_data};
use silver_ssz::ssz_view::{
    SIGNED_BEACON_BLOCK_MIN, SINGLE_ATT_SIZE, SignedBeaconBlockView, SingleAttestationView,
};

pub use crate::DOMAIN_BEACON_BUILDER;
use crate::{B256, BLSPubkey, BeaconBlockHeader, SYNC_COMMITTEE_SIZE, hash_tree_root_block_header};

mod aggregator;
mod sig_batch;
mod signature_sum;
#[cfg(any(test, feature = "test-util"))]
pub mod test_keys;
#[cfg(test)]
mod tests;

pub use aggregator::PubkeyAggregator;
use aggregator::pk_affine;
pub use sig_batch::SigBatch;
pub use signature_sum::SignatureSum;

/// The empty sum, which `AggregateSignature` has no constructor for.
pub const EMPTY_AGGREGATE: AggregateSignature = unsafe { std::mem::zeroed() };

pub const DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

/// G2 point at infinity (compressed). Spec: a sync_aggregate over an empty
/// participant set verifies iff the signature is this value.
pub const G2_POINT_AT_INFINITY: [u8; 96] = {
    let mut s = [0u8; 96];
    s[0] = 0xc0;
    s
};

/// `None` when `sum` is the point at infinity: its signers' keys sum to
/// zero, and `FastAggregateVerify` refuses their aggregate key.
pub fn verifiable_signature_bytes(sum: &AggregateSignature) -> Option<[u8; 96]> {
    let bytes = sum.to_signature().to_bytes();
    (bytes != G2_POINT_AT_INFINITY).then_some(bytes)
}

pub const DOMAIN_BEACON_PROPOSER: u32 = 0x0000_0000;
pub const DOMAIN_BEACON_ATTESTER: u32 = 0x0000_0001;
pub const DOMAIN_RANDAO: u32 = 0x0000_0002;
pub const DOMAIN_DEPOSIT: u32 = 0x0000_0003;
pub const DOMAIN_VOLUNTARY_EXIT: u32 = 0x0000_0004;
pub const DOMAIN_SELECTION_PROOF: u32 = 0x0000_0005;
pub const DOMAIN_AGGREGATE_AND_PROOF: u32 = 0x0000_0006;
pub const DOMAIN_SYNC_COMMITTEE: u32 = 0x0000_0007;
pub const DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF: u32 = 0x0000_0008;
pub const DOMAIN_CONTRIBUTION_AND_PROOF: u32 = 0x0000_0009;
pub const DOMAIN_BLS_TO_EXECUTION_CHANGE: u32 = 0x0000_000a;
// Gloas
pub const DOMAIN_PTC_ATTESTER: u32 = 0x0000_000c;
pub const DOMAIN_PROPOSER_PREFERENCES: u32 = 0x0000_000d;
pub const DOMAIN_BUILDER_DEPOSIT: u32 = 0x0000_000e;

#[inline]
pub fn fork_version_at_epoch(
    fork_epoch: u64,
    previous_version: [u8; 4],
    current_version: [u8; 4],
    epoch: u64,
) -> [u8; 4] {
    if epoch < fork_epoch { previous_version } else { current_version }
}

/// Single-key BLS verify over an arbitrary 32-byte message. Caller passes
/// a decompressed pubkey (from `vid.val_pubkey_decompressed`) — pubkeys are
/// admission-validated, so we skip `pk_validate` and only group-check the
/// signature. For one-shot paths where only the compressed bytes are
/// available (e.g. `verify_deposit_signature`), use `verify_one_compressed`.
pub fn verify_one(pk: &PublicKey, sig: &[u8; 96], message: &B256) -> bool {
    let Ok(sig) = Signature::from_bytes(sig) else { return false };
    verify_one_parsed(pk, &sig, message)
}

#[timed]
pub fn verify_one_parsed(pk: &PublicKey, sig: &Signature, message: &B256) -> bool {
    sig.verify(true, message, DST, &[], pk, false) == BLST_ERROR::BLST_SUCCESS
}

/// Same as `verify_one` but decompresses the pubkey inline. Used at
/// admission time (deposit pop) before the cache exists.
pub fn verify_one_compressed(pubkey: &BLSPubkey, sig: &[u8; 96], message: &B256) -> bool {
    let Ok(pk) = PublicKey::key_validate(pubkey) else { return false };
    verify_one(&pk, sig, message)
}

pub fn aggregate_pubkeys(pubkeys: &[BLSPubkey; SYNC_COMMITTEE_SIZE]) -> BLSPubkey {
    let mut iter = pubkeys.iter();
    let Some(first_bytes) = iter.next() else { return [0u8; 48] };
    let Ok(first_pk) = PublicKey::from_bytes(first_bytes) else { return [0u8; 48] };
    let mut agg = AggregatePublicKey::from_public_key(&first_pk);
    for pk_bytes in iter {
        let Ok(pk) = PublicKey::from_bytes(pk_bytes) else { return [0u8; 48] };
        if agg.add_public_key(&pk, true).is_err() {
            return [0u8; 48];
        }
    }
    agg.to_public_key().to_bytes()
}

pub fn verify_block_signature(
    block_ssz: &[u8],
    proposer_pubkey: &PublicKey,
    body_root: &B256,
    domain: &B256,
) -> bool {
    if block_ssz.len() < SIGNED_BEACON_BLOCK_MIN {
        return false;
    }

    let sig = SignedBeaconBlockView::signature(block_ssz);
    let signing_root = compute_signing_root(&block_root(block_ssz, body_root), domain);

    verify_one(proposer_pubkey, sig, &signing_root)
}

pub fn block_root(block_ssz: &[u8], body_root: &B256) -> B256 {
    hash_tree_root_block_header(&BeaconBlockHeader {
        slot: SignedBeaconBlockView::slot(block_ssz),
        proposer_index: SignedBeaconBlockView::proposer_index(block_ssz),
        parent_root: *SignedBeaconBlockView::parent_root(block_ssz),
        state_root: *SignedBeaconBlockView::state_root(block_ssz),
        body_root: *body_root,
    })
}

/// Verify a deposit proof-of-possession. Pubkey comes from the deposit
/// data (not yet a registered validator) so we decompress inline.
pub fn verify_deposit_signature(pubkey: &BLSPubkey, sig: &[u8; 96], signing_root: &B256) -> bool {
    verify_one_compressed(pubkey, sig, signing_root)
}

/// A signature known to be in G2, so batch verify and downstream
/// aggregation need no re-check. `parse` and `SignatureChecker::check_all`
/// are the only constructors.
#[derive(Clone, Copy)]
pub struct CheckedSignature(G2Point);

impl CheckedSignature {
    pub fn parse(bytes: &[u8; 96]) -> Option<Self> {
        let mut point = [None];
        uncompress_in_g2(slice::from_ref(bytes), &mut point);
        point[0].map(Self)
    }

    pub fn into_sig(self) -> Signature {
        self.0.into_blst().into()
    }
}

/// The contiguous buffers `uncompress_in_g2` reads and writes, kept across
/// batches.
pub struct SignatureChecker {
    inputs: Vec<[u8; 96]>,
    points: Vec<Option<G2Point>>,
}

impl SignatureChecker {
    pub fn with_capacity(capacity: usize) -> Self {
        Self { inputs: Vec::with_capacity(capacity), points: Vec::with_capacity(capacity) }
    }

    /// One decompression and subgroup check over every signature, emitted in
    /// input order.
    pub fn check_all<'a>(
        &mut self,
        sigs: impl IntoIterator<Item = &'a [u8; 96]>,
        mut emit: impl FnMut(Option<CheckedSignature>),
    ) {
        self.decode(sigs);
        for point in self.points.drain(..) {
            emit(point.map(CheckedSignature));
        }
    }

    /// [`Self::check_all`] over `items`, handing each the result for its own
    /// signature.
    pub fn check_each<T>(
        &mut self,
        items: &mut [T],
        signature: impl Fn(&T) -> &[u8; 96],
        mut emit: impl FnMut(&mut T, Option<CheckedSignature>),
    ) {
        self.decode(items.iter().map(signature));
        for (item, point) in items.iter_mut().zip(self.points.drain(..)) {
            emit(item, point.map(CheckedSignature));
        }
    }

    fn decode<'a>(&mut self, sigs: impl IntoIterator<Item = &'a [u8; 96]>) {
        self.inputs.clear();
        self.inputs.extend(sigs.into_iter().copied());
        self.points.clear();
        self.points.resize(self.inputs.len(), None);
        uncompress_in_g2(&self.inputs, &mut self.points);
    }
}

#[timed]
pub fn verify_one_checked(pk: &PublicKey, sig: &CheckedSignature, message: &B256) -> bool {
    verify_hashed(pk, sig, &G2Point::hash_to_curve(message, DST))
}

fn verify_hashed(pk: &PublicKey, sig: &CheckedSignature, hashed: &G2Point) -> bool {
    let pk = trusted_key(pk);
    if pk.is_infinity() {
        return false;
    }
    PairingProduct::two_pairs_are_one((&pk, hashed), (&G1Point::negative_generator(), &sig.0))
}

/// Keys are validated when they enter the registry, and weighted sums of
/// them stay in G1.
fn trusted_key(pk: &PublicKey) -> G1Point {
    G1Point::from_trusted(*pk_affine(pk))
}

/// Signature is subgroup-checked by the verify, so downstream aggregation
/// may add it without a second group check.
pub struct VerifiedSingleAttestation {
    pub data_root: B256,
    pub signature: Signature,
}

/// Verify a single-attester `SingleAttestation` (gossip subnet form) against
/// caller-derived roots (they repeat across a slot's attestations, so the
/// caller memoizes them). The body-included aggregate path goes through
/// `stf::validate_attestations` + `SigBatch`.
#[timed]
pub fn verify_single_attestation(
    att: &[u8; SINGLE_ATT_SIZE],
    attester_pubkey: &PublicKey,
    data_root: B256,
    signing_root: &B256,
) -> Option<VerifiedSingleAttestation> {
    let signature = Signature::from_bytes(SingleAttestationView::signature(att)).ok()?;

    verify_one_parsed(attester_pubkey, &signature, signing_root)
        .then_some(VerifiedSingleAttestation { data_root, signature })
}

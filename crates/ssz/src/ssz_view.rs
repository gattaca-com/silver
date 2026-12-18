// Zero-copy SSZ field extraction for Fulu p2p wire types.

use silver_preset::{MAX_ATTESTER_SLASHING_SIZE, MAX_SIGNED_AGGREGATE_AND_PROOF_SIZE, PTC_SIZE};
pub use silver_preset::{
    MAX_COMMITTEES_PER_SLOT, MAX_WITHDRAWALS_PER_PAYLOAD, SYNC_COMMITTEE_SIZE,
};

use crate::{
    body_offsets::{BodyFork, BodyOffsets},
    merkle::variable_containers,
    ssz_hash_gloas::ExecutionRequestsView,
};

pub enum SszView {
    SingleAttestation(SingleAttestationView),
    ProposerSlashing(ProposerSlashingView),
    SignedVoluntaryExit(SignedVoluntaryExitView),
    SyncCommittee(SyncCommitteeView),
    SignedSyncCommitteeProof(SignedSyncCommitteeProofView),
    SignedBlsToExecutionChange(SignedBlsToExecutionChangeView),
    SignedBeaconBlock(SignedBeaconBlockView),
    SignedAggregateAndProof(SignedAggregateAndProofView),
    AttesterSlashing(AttesterSlashingView),
    DataColumnSidecar(DataColumnSidecarFuluView),
    LightClientHeader(LightClientHeaderView),
    LightClientFinalityUpdate(LightClientFinalityUpdateView),
    LightClientOptimisticUpdate(LightClientOptimisticUpdateView),
    Status(StatusView),
    Metadata(MetadataView),
    BeaconBlocksByRangeRequest(BeaconBlocksByRangeRequestView),
    Ping(PingView),
    Goodbye(GoodbyeView),
    BeaconBlocksByRootRequest(BeaconBlocksByRootRequestView),
    DataColumnSidecarsByRangeRequest(DataColumnSidecarsByRangeRequestView),
    DataColumnsByRootIdentifier(DataColumnsByRootIdentifierView),

    // [New in Gloas]
    SignedExecutionPayloadBid(SignedExecutionPayloadBidView),
    SignedExecutionPayloadEnvelope(SignedExecutionPayloadEnvelopeView),
    PayloadAttestationMessage(PayloadAttestationMessageView),
    SignedProposerPreferences(SignedProposerPreferencesView),
    DataColumnSidecarGloas(DataColumnSidecarGloasView),
    ExecutionPayloadEnvelopesByRangeRequest(ExecutionPayloadEnvelopesByRangeRequestView),
    ExecutionPayloadEnvelopesByRootRequest(ExecutionPayloadEnvelopesByRootRequestView),
    None,
}

pub mod partial_column;

#[inline(always)]
fn u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(buf[off..off + 8].try_into().unwrap())
}

#[inline(always)]
fn u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

#[inline(always)]
fn fixed<const N: usize>(buf: &[u8], off: usize) -> &[u8; N] {
    buf[off..off + N].try_into().unwrap()
}

// -- Canonical-encoding checks -----------------------------------------
//
// SSZ has exactly one encoding per value, and strict decoders (the other
// clients) reject anything else. Hashing does not: a gap after an offset table
// or a padded list hashes like the honest bytes, so a message can keep a valid
// signature while every strict peer rejects it and penalises whoever relayed
// it. These helpers pin what the hash leaves loose.

/// `List[T, max]` of fixed-size elements: whole elements, at most `max`.
#[inline]
pub(crate) fn fixed_list_ok(data: &[u8], elem: usize, max: usize) -> bool {
    data.len().is_multiple_of(elem) && data.len() / elem <= max
}

/// `List[T, max]` of variable-size elements: the first offset is the table's
/// own length, offsets never decrease, the last element ends at the end of
/// `data`, and every element passes `elem_ok`.
pub(crate) fn variable_list_ok(data: &[u8], max: usize, elem_ok: impl Fn(&[u8]) -> bool) -> bool {
    if data.is_empty() {
        return true;
    }
    if data.len() < 4 {
        return false;
    }
    let table_len = u32_le(data, 0) as usize;
    if table_len == 0 || !table_len.is_multiple_of(4) || table_len > data.len() {
        return false;
    }
    let count = table_len / 4;
    if count > max {
        return false;
    }
    let mut start = table_len;
    for i in 1..=count {
        let end = if i < count { u32_le(data, i * 4) as usize } else { data.len() };
        if end < start || end > data.len() || !elem_ok(&data[start..end]) {
            return false;
        }
        start = end;
    }
    true
}

/// A container's variable-field offsets, read at `positions` in field order:
/// the first equals the fixed part's length, they never decrease, and none
/// points past `buf`.
pub(crate) fn offsets_ok(buf: &[u8], positions: &[usize], fixed_len: usize) -> bool {
    let mut prev = fixed_len;
    for (i, &pos) in positions.iter().enumerate() {
        let off = u32_le(buf, pos) as usize;
        if (i == 0 && off != fixed_len) || off < prev || off > buf.len() {
            return false;
        }
        prev = off;
    }
    true
}

// -- Spec size bounds (Fulu) ------------------------------------------
//
// Global cap on any uncompressed gossip/RPC payload. Per-type SSZ bounds
// below are the tighter, type-specific caps derived from list limits;
// the enforced cap is `min(MAX_PAYLOAD_SIZE, <type_max>)`.

pub const MAX_PAYLOAD_SIZE: usize = 10 * 1024 * 1024;

// List/bit-length limits referenced by the views below.
pub const MAX_VALIDATORS_PER_COMMITTEE: usize = 2048;
pub const MAX_ATTESTING_INDICES: usize = MAX_VALIDATORS_PER_COMMITTEE * MAX_COMMITTEES_PER_SLOT;
pub const MAX_BLOB_COMMITMENTS_PER_BLOCK: usize = 4096;
pub const NUMBER_OF_COLUMNS: usize = 128;
pub const MAX_REQUEST_BLOCKS_DENEB: usize = 128;
pub const MAX_REQUEST_PAYLOADS: usize = 128;

// Element sizes used in list-length bounds.
pub const BYTES_PER_CELL: usize = 2048; // 64 field elems * 32B
pub const BYTES_PER_KZG_COMMITMENT: usize = 48;
pub const BYTES_PER_KZG_PROOF: usize = 48;
pub const BYTES_PER_BLOB: usize = 4096 * 32;

// Block-body list limits (beacon-chain.md).
pub const MAX_PROPOSER_SLASHINGS: usize = 16;
pub const MAX_ATTESTER_SLASHINGS_ELECTRA: usize = 1;
pub const MAX_ATTESTATIONS_ELECTRA: usize = 8;
pub const MAX_DEPOSITS: usize = 16;
pub const MAX_VOLUNTARY_EXITS: usize = 16;
pub const MAX_BLS_TO_EXECUTION_CHANGES: usize = 16;
pub const MAX_PAYLOAD_ATTESTATIONS: usize = 4;
pub const MAX_EXTRA_DATA_BYTES: usize = 32;
pub const MAX_TRANSACTIONS_PER_PAYLOAD: usize = 1 << 20;
pub const MAX_BYTES_PER_TRANSACTION: usize = 1 << 30;
pub const MAX_DEPOSIT_REQUESTS_PER_PAYLOAD: usize = 8192;
pub const MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD: usize = 16;
pub const MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD: usize = 2;
pub const MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD: usize = 64;
pub const MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD: usize = 16;
pub const MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD: usize = 1 << 10;
pub const MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD: usize = 1 << 10;
pub const DEPOSIT_CONTRACT_TREE_DEPTH: usize = 32;

// -- SingleAttestation (beacon_attestation_{subnet_id}) ---------------
//
// All fixed, exactly 240B.
//   [0..8)     committee_index
//   [8..16)    attester_index
//   [16..144)  AttestationData (128B)
//     [16..24)   slot
//     [24..32)   index (always 0 post-Electra)
//     [32..64)   beacon_block_root
//     [64..72)   source.epoch
//     [72..104)  source.root
//     [104..112) target.epoch
//     [112..144) target.root
//   [144..240) signature

pub const SINGLE_ATT_SIZE: usize = 240;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct SingleAttestationView;

impl SingleAttestationView {
    #[inline]
    pub fn committee_index(buf: &[u8; SINGLE_ATT_SIZE]) -> u64 {
        u64_le(buf, 0)
    }
    #[inline]
    pub fn attester_index(buf: &[u8; SINGLE_ATT_SIZE]) -> u64 {
        u64_le(buf, 8)
    }
    #[inline]
    pub fn slot(buf: &[u8; SINGLE_ATT_SIZE]) -> u64 {
        u64_le(buf, 16)
    }
    #[inline]
    pub fn data_index(buf: &[u8; SINGLE_ATT_SIZE]) -> u64 {
        u64_le(buf, 24)
    }
    #[inline]
    pub fn beacon_block_root(buf: &[u8; SINGLE_ATT_SIZE]) -> &[u8; 32] {
        fixed(buf, 32)
    }
    #[inline]
    pub fn source_epoch(buf: &[u8; SINGLE_ATT_SIZE]) -> u64 {
        u64_le(buf, 64)
    }
    #[inline]
    pub fn source_root(buf: &[u8; SINGLE_ATT_SIZE]) -> &[u8; 32] {
        fixed(buf, 72)
    }
    #[inline]
    pub fn target_epoch(buf: &[u8; SINGLE_ATT_SIZE]) -> u64 {
        u64_le(buf, 104)
    }
    #[inline]
    pub fn target_root(buf: &[u8; SINGLE_ATT_SIZE]) -> &[u8; 32] {
        fixed(buf, 112)
    }
    #[inline]
    pub fn signature(buf: &[u8; SINGLE_ATT_SIZE]) -> &[u8; 96] {
        fixed(buf, 144)
    }
    #[inline]
    pub fn data(buf: &[u8; SINGLE_ATT_SIZE]) -> AttestationDataView<'_> {
        AttestationDataView(fixed(buf, 16))
    }
}

// -- IndexedAttestation (inside AttesterSlashing) ---------------------
//
// Variable (trailing `attesting_indices`). Fixed prefix 228B.
//
// IndexedAttestation: { attesting_indices: List[u64, MAX_ATTESTING_INDICES],
//                       data: AttestationData(128), signature(96) }
//
//   [0..4)     offset to attesting_indices (== 228)
//   [4..132)   data (AttestationData 128B)
//     [4..12)    slot
//     [12..20)   index
//     [20..52)   beacon_block_root
//     [52..60)   source.epoch
//     [60..92)   source.root
//     [92..100)  target.epoch
//     [100..132) target.root
//   [132..228) signature
//   [228..)    attesting_indices (8 * n)

pub const INDEXED_ATTESTATION_FIXED: usize = 228;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct IndexedAttestationView;

impl IndexedAttestationView {
    #[inline]
    pub fn data(buf: &[u8]) -> AttestationDataView<'_> {
        AttestationDataView(fixed(buf, 4))
    }
    #[inline]
    pub fn signature(buf: &[u8]) -> &[u8; 96] {
        fixed(buf, 132)
    }
    #[inline]
    pub fn target_epoch(buf: &[u8]) -> u64 {
        u64_le(buf, 92)
    }
    /// Raw attesting_indices bytes (length-prefix already consumed by the
    /// container offset; trailing slice is `n * u64`).
    #[inline]
    pub fn attesting_indices(buf: &[u8]) -> &[u8] {
        &buf[INDEXED_ATTESTATION_FIXED..]
    }
}

// -- Attestation (block-body attestations list element, Fulu) -----
//
// Variable (trailing `aggregation_bits` Bitlist). Fixed prefix 236B on
// mainnet.
//
// Attestation: { aggregation_bits: Bitlist[MAX_VALIDATORS_PER_COMMITTEE *
//                  MAX_COMMITTEES_PER_SLOT],
//                data: AttestationData(128), signature(96),
//                committee_bits: Bitvector[MAX_COMMITTEES_PER_SLOT] }
//
//   [0..4)     offset to aggregation_bits (== ATTESTATION_FIXED)
//   [4..132)   data (AttestationData 128B)
//   [132..228) signature
//   [228..)    committee_bits (COMMITTEE_BITS_SIZE)
//   [ATTESTATION_FIXED..) aggregation_bits (Bitlist)

pub const COMMITTEE_BITS_SIZE: usize = MAX_COMMITTEES_PER_SLOT.div_ceil(8);
pub const ATTESTATION_FIXED: usize = 228 + COMMITTEE_BITS_SIZE;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct AttestationView;

impl AttestationView {
    #[inline]
    pub fn data(buf: &[u8]) -> AttestationDataView<'_> {
        AttestationDataView(fixed(buf, 4))
    }
    #[inline]
    pub fn signature(buf: &[u8]) -> &[u8; 96] {
        fixed(buf, 132)
    }
    #[inline]
    pub fn committee_bits(buf: &[u8]) -> &[u8; COMMITTEE_BITS_SIZE] {
        fixed(buf, 228)
    }
    #[inline]
    pub fn aggregation_bits(buf: &[u8]) -> &[u8] {
        &buf[ATTESTATION_FIXED..]
    }

    pub fn check_canonical(buf: &[u8]) -> bool {
        if buf.len() <= ATTESTATION_FIXED ||
            u32_le(buf, 0) as usize != ATTESTATION_FIXED ||
            !bitvector_ok(Self::committee_bits(buf), MAX_COMMITTEES_PER_SLOT)
        {
            return false;
        }
        let bits = &buf[ATTESTATION_FIXED..];
        let last = bits[bits.len() - 1];
        last != 0 &&
            (bits.len() - 1) * 8 + 7 - last.leading_zeros() as usize <= MAX_ATTESTING_INDICES
    }
}

/// `Bitvector[len]`: the padding bits of the last byte are zero.
#[inline]
pub(crate) fn bitvector_ok(bits: &[u8], len: usize) -> bool {
    len.is_multiple_of(8) || bits[len / 8] >> (len % 8) == 0
}

/// A `Bitvector` of at most 64 bits, as a little-endian word.
#[inline]
pub fn bitvector_word<const N: usize>(bits: &[u8; N]) -> u64 {
    const { assert!(N <= 8) };
    let mut word = [0; 8];
    word[..N].copy_from_slice(bits);
    u64::from_le_bytes(word)
}
// -- ProposerSlashing (proposer_slashing) ----------------------------
//
// All fixed, exactly 416B. Two SignedBeaconBlockHeaders (208B each).
// BeaconBlockHeader = slot(8) + proposer_index(8) + parent_root(32)
//                   + state_root(32) + body_root(32) = 112B
// SignedBeaconBlockHeader = header(112) + signature(96) = 208B
//
//   [0..112)   h1 header
//   [112..208) h1 signature
//   [208..320) h2 header
//   [320..416) h2 signature

pub const PROPOSER_SLASHING_SIZE: usize = 416;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct ProposerSlashingView;

impl ProposerSlashingView {
    #[inline]
    pub fn h1_slot(buf: &[u8; PROPOSER_SLASHING_SIZE]) -> u64 {
        u64_le(buf, 0)
    }
    #[inline]
    pub fn h1_proposer_index(buf: &[u8; PROPOSER_SLASHING_SIZE]) -> u64 {
        u64_le(buf, 8)
    }
    #[inline]
    pub fn h1_parent_root(buf: &[u8; PROPOSER_SLASHING_SIZE]) -> &[u8; 32] {
        fixed(buf, 16)
    }
    #[inline]
    pub fn h1_state_root(buf: &[u8; PROPOSER_SLASHING_SIZE]) -> &[u8; 32] {
        fixed(buf, 48)
    }
    #[inline]
    pub fn h1_body_root(buf: &[u8; PROPOSER_SLASHING_SIZE]) -> &[u8; 32] {
        fixed(buf, 80)
    }
    #[inline]
    pub fn h1_signature(buf: &[u8; PROPOSER_SLASHING_SIZE]) -> &[u8; 96] {
        fixed(buf, 112)
    }
    #[inline]
    pub fn h2_slot(buf: &[u8; PROPOSER_SLASHING_SIZE]) -> u64 {
        u64_le(buf, 208)
    }
    #[inline]
    pub fn h2_proposer_index(buf: &[u8; PROPOSER_SLASHING_SIZE]) -> u64 {
        u64_le(buf, 216)
    }
    #[inline]
    pub fn h2_parent_root(buf: &[u8; PROPOSER_SLASHING_SIZE]) -> &[u8; 32] {
        fixed(buf, 224)
    }
    #[inline]
    pub fn h2_state_root(buf: &[u8; PROPOSER_SLASHING_SIZE]) -> &[u8; 32] {
        fixed(buf, 256)
    }
    #[inline]
    pub fn h2_body_root(buf: &[u8; PROPOSER_SLASHING_SIZE]) -> &[u8; 32] {
        fixed(buf, 288)
    }
    #[inline]
    pub fn h2_signature(buf: &[u8; PROPOSER_SLASHING_SIZE]) -> &[u8; 96] {
        fixed(buf, 320)
    }
}

// -- SignedVoluntaryExit (voluntary_exit) ----------------------------
//
// All fixed, exactly 112B.
//   [0..8)    epoch
//   [8..16)   validator_index
//   [16..112) signature

pub const SIGNED_VOLUNTARY_EXIT_SIZE: usize = 112;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct SignedVoluntaryExitView;

impl SignedVoluntaryExitView {
    #[inline]
    pub fn epoch(buf: &[u8; SIGNED_VOLUNTARY_EXIT_SIZE]) -> u64 {
        u64_le(buf, 0)
    }
    #[inline]
    pub fn validator_index(buf: &[u8; SIGNED_VOLUNTARY_EXIT_SIZE]) -> u64 {
        u64_le(buf, 8)
    }
    #[inline]
    pub fn signature(buf: &[u8; SIGNED_VOLUNTARY_EXIT_SIZE]) -> &[u8; 96] {
        fixed(buf, 16)
    }
}

// -- SyncCommitteeMessage (sync_committee_{subnet_id}) ---------------
//
// All fixed, exactly 144B.
//   [0..8)    slot
//   [8..40)   beacon_block_root
//   [40..48)  validator_index
//   [48..144) signature

pub const SYNC_COMMITTEE_MSG_SIZE: usize = 144;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct SyncCommitteeView;

impl SyncCommitteeView {
    #[inline]
    pub fn slot(buf: &[u8; SYNC_COMMITTEE_MSG_SIZE]) -> u64 {
        u64_le(buf, 0)
    }
    #[inline]
    pub fn beacon_block_root(buf: &[u8; SYNC_COMMITTEE_MSG_SIZE]) -> &[u8; 32] {
        fixed(buf, 8)
    }
    #[inline]
    pub fn validator_index(buf: &[u8; SYNC_COMMITTEE_MSG_SIZE]) -> u64 {
        u64_le(buf, 40)
    }
    #[inline]
    pub fn signature(buf: &[u8; SYNC_COMMITTEE_MSG_SIZE]) -> &[u8; 96] {
        fixed(buf, 48)
    }
}

// -- SyncCommitteeContribution --------------------------------------
//
// All fixed, exactly 160B on mainnet.
//   [0..8)     slot
//   [8..40)    beacon_block_root
//   [40..48)   subcommittee_index
//   [48..64)   aggregation_bits (Bitvector[SYNC_SUBCOMMITTEE_SIZE])
//   [64..160)  signature

pub const SYNC_COMMITTEE_SUBNETS: usize = 4;
pub const SYNC_SUBCOMMITTEE_SIZE: usize = SYNC_COMMITTEE_SIZE / SYNC_COMMITTEE_SUBNETS;
const _: () = assert!(SYNC_SUBCOMMITTEE_SIZE.is_multiple_of(8));
pub const SYNC_SUBCOMMITTEE_BITS_SIZE: usize = SYNC_SUBCOMMITTEE_SIZE / 8;
pub const SYNC_COMMITTEE_CONTRIBUTION_SIZE: usize = 48 + SYNC_SUBCOMMITTEE_BITS_SIZE + 96;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct SyncCommitteeContributionView;

impl SyncCommitteeContributionView {
    #[inline]
    pub fn slot(buf: &[u8; SYNC_COMMITTEE_CONTRIBUTION_SIZE]) -> u64 {
        u64_le(buf, 0)
    }
    #[inline]
    pub fn beacon_block_root(buf: &[u8; SYNC_COMMITTEE_CONTRIBUTION_SIZE]) -> &[u8; 32] {
        fixed(buf, 8)
    }
    #[inline]
    pub fn subcommittee_index(buf: &[u8; SYNC_COMMITTEE_CONTRIBUTION_SIZE]) -> u64 {
        u64_le(buf, 40)
    }
    #[inline]
    pub fn aggregation_bits(
        buf: &[u8; SYNC_COMMITTEE_CONTRIBUTION_SIZE],
    ) -> &[u8; SYNC_SUBCOMMITTEE_BITS_SIZE] {
        fixed(buf, 48)
    }
    #[inline]
    pub fn signature(buf: &[u8; SYNC_COMMITTEE_CONTRIBUTION_SIZE]) -> &[u8; 96] {
        fixed(buf, 48 + SYNC_SUBCOMMITTEE_BITS_SIZE)
    }
}

// -- SignedContributionAndProof (sync_committee_contribution_and_proof)
//
// All fixed, exactly 360B on mainnet.
// Outer: { message: ContributionAndProof(264B), signature(96B) }
// ContributionAndProof: { aggregator_index(8), contribution(160B),
// selection_proof(96) } SyncCommitteeContribution: { slot(8),
// beacon_block_root(32), subcommittee_index(8),
//   aggregation_bits(Bitvector[128]=16B), signature(96) } = 160B
//
//   [0..8)     aggregator_index
//   [8..16)    contribution.slot
//   [16..48)   contribution.beacon_block_root
//   [48..56)   contribution.subcommittee_index
//   [56..72)   contribution.aggregation_bits (16B)
//   [72..168)  contribution.signature
//   [168..264) selection_proof
//   [264..360) signature (outer)

const SELECTION_PROOF_AT: usize = 8 + SYNC_COMMITTEE_CONTRIBUTION_SIZE;
pub const SIGNED_CONTRIBUTION_AND_PROOF_SIZE: usize = SELECTION_PROOF_AT + 96 + 96;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct SignedSyncCommitteeProofView;

impl SignedSyncCommitteeProofView {
    #[inline]
    pub fn aggregator_index(buf: &[u8; SIGNED_CONTRIBUTION_AND_PROOF_SIZE]) -> u64 {
        u64_le(buf, 0)
    }
    #[inline]
    pub fn contribution(
        buf: &[u8; SIGNED_CONTRIBUTION_AND_PROOF_SIZE],
    ) -> &[u8; SYNC_COMMITTEE_CONTRIBUTION_SIZE] {
        fixed(buf, 8)
    }
    #[inline]
    pub fn slot(buf: &[u8; SIGNED_CONTRIBUTION_AND_PROOF_SIZE]) -> u64 {
        SyncCommitteeContributionView::slot(Self::contribution(buf))
    }
    #[inline]
    pub fn beacon_block_root(buf: &[u8; SIGNED_CONTRIBUTION_AND_PROOF_SIZE]) -> &[u8; 32] {
        SyncCommitteeContributionView::beacon_block_root(Self::contribution(buf))
    }
    #[inline]
    pub fn subcommittee_index(buf: &[u8; SIGNED_CONTRIBUTION_AND_PROOF_SIZE]) -> u64 {
        SyncCommitteeContributionView::subcommittee_index(Self::contribution(buf))
    }
    #[inline]
    pub fn aggregation_bits(
        buf: &[u8; SIGNED_CONTRIBUTION_AND_PROOF_SIZE],
    ) -> &[u8; SYNC_SUBCOMMITTEE_BITS_SIZE] {
        SyncCommitteeContributionView::aggregation_bits(Self::contribution(buf))
    }
    #[inline]
    pub fn contribution_signature(buf: &[u8; SIGNED_CONTRIBUTION_AND_PROOF_SIZE]) -> &[u8; 96] {
        SyncCommitteeContributionView::signature(Self::contribution(buf))
    }
    #[inline]
    pub fn selection_proof(buf: &[u8; SIGNED_CONTRIBUTION_AND_PROOF_SIZE]) -> &[u8; 96] {
        fixed(buf, SELECTION_PROOF_AT)
    }
    #[inline]
    pub fn signature(buf: &[u8; SIGNED_CONTRIBUTION_AND_PROOF_SIZE]) -> &[u8; 96] {
        fixed(buf, SELECTION_PROOF_AT + 96)
    }
}

// -- SignedBLSToExecutionChange (bls_to_execution_change) ------------
//
// All fixed, exactly 172B.
//   [0..8)    validator_index
//   [8..56)   from_bls_pubkey (48B)
//   [56..76)  to_execution_address (20B)
//   [76..172) signature

pub const SIGNED_BLS_CHANGE_SIZE: usize = 172;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct SignedBlsToExecutionChangeView;

impl SignedBlsToExecutionChangeView {
    #[inline]
    pub fn validator_index(buf: &[u8; SIGNED_BLS_CHANGE_SIZE]) -> u64 {
        u64_le(buf, 0)
    }
    #[inline]
    pub fn from_bls_pubkey(buf: &[u8; SIGNED_BLS_CHANGE_SIZE]) -> &[u8; 48] {
        fixed(buf, 8)
    }
    #[inline]
    pub fn to_execution_address(buf: &[u8; SIGNED_BLS_CHANGE_SIZE]) -> &[u8; 20] {
        fixed(buf, 56)
    }
    #[inline]
    pub fn signature(buf: &[u8; SIGNED_BLS_CHANGE_SIZE]) -> &[u8; 96] {
        fixed(buf, 76)
    }
}

// -- SignedBeaconBlock (beacon_block) ---------------------------------
//
// Variable (body is deeply nested). Header fields at compile-time offsets.
//
// SignedBeaconBlock: { message: BeaconBlock(var), signature(96) }
//   Fixed part: offset(4) + sig(96) = 100B
// BeaconBlock: { slot(8), proposer_index(8), parent_root(32), state_root(32),
// body(var) }   Fixed part: 8+8+32+32+offset(4) = 84B
//
//   [0..4)     offset to message (== 100)
//   [4..100)   signature
//   [100..108) slot
//   [108..116) proposer_index
//   [116..148) parent_root
//   [148..180) state_root
//   [180..184) offset to body (relative to 100)
//   [184..)    body data

pub const SIGNED_BEACON_BLOCK_MIN: usize = 184;
/// `slot`, `proposer_index`, `parent_root`, `state_root` and the body offset.
pub const BEACON_BLOCK_FIXED: usize = 8 + 8 + 32 + 32 + 4;

// Raw SSZ type bound. Dominated by transactions list
// (MAX_TRANSACTIONS_PER_PAYLOAD * MAX_BYTES_PER_TRANSACTION ≈ 2^50 B), so
// vastly exceeds MAX_PAYLOAD_SIZE — the global cap is the practical limit
// (p2p-interface.md §"Why is there a limit on message sizes at all?").
//
// Body breakdown:
//   fixed part:    randao_reveal(96) + eth1_data(72) + graffiti(32)
//                  + sync_aggregate(160) + 9*offset(4) = 396
//   proposer_slashings:       16 * 416
//   attester_slashings:       4 + ATTESTER_SLASHING_MAX
//   attestations:             8*4 + 8 * (ATTESTATION_FIXED +
// Bitlist[MAX_ATTESTING_INDICES])   deposits:                 16 * 1240
// (proof 1056 + DepositData 184)   voluntary_exits:          16 * 112
//   execution_payload:        528 + 32 + (4 + MAX_BYTES_PER_TRANSACTION)
//                             * MAX_TRANSACTIONS_PER_PAYLOAD + 16 * 44
//   bls_to_execution_changes: 16 * 172
//   blob_kzg_commitments:     4096 * 48
//   execution_requests:       12 + 8192*192 + 16*76 + 2*116
pub const SIGNED_BEACON_BLOCK_MAX: usize = SIGNED_BEACON_BLOCK_MIN +
    BEACON_BLOCK_BODY_FIXED +
    MAX_PROPOSER_SLASHINGS * PROPOSER_SLASHING_SIZE +
    4 +
    ATTESTER_SLASHING_MAX +
    MAX_ATTESTATIONS_ELECTRA * 4 +
    MAX_ATTESTATIONS_ELECTRA * (ATTESTATION_FIXED + MAX_ATTESTING_INDICES / 8 + 1) +
    MAX_DEPOSITS * 1240 +
    MAX_VOLUNTARY_EXITS * SIGNED_VOLUNTARY_EXIT_SIZE +
    528 +
    MAX_EXTRA_DATA_BYTES +
    (4 + MAX_BYTES_PER_TRANSACTION) * MAX_TRANSACTIONS_PER_PAYLOAD +
    MAX_WITHDRAWALS_PER_PAYLOAD * 44 +
    MAX_BLS_TO_EXECUTION_CHANGES * SIGNED_BLS_CHANGE_SIZE +
    MAX_BLOB_COMMITMENTS_PER_BLOCK * BYTES_PER_KZG_COMMITMENT +
    12 +
    MAX_DEPOSIT_REQUESTS_PER_PAYLOAD * 192 +
    MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD * 76 +
    MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD * 116;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct SignedBeaconBlockView;

impl SignedBeaconBlockView {
    #[inline]
    pub fn signature(buf: &[u8]) -> &[u8; 96] {
        fixed(buf, 4)
    }
    #[inline]
    pub fn slot(buf: &[u8]) -> u64 {
        u64_le(buf, 100)
    }
    #[inline]
    pub fn proposer_index(buf: &[u8]) -> u64 {
        u64_le(buf, 108)
    }
    #[inline]
    pub fn parent_root(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 116)
    }
    #[inline]
    pub fn state_root(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 148)
    }
    /// Raw serialized BeaconBlockBody bytes.
    #[inline]
    pub fn body(buf: &[u8]) -> &[u8] {
        &buf[184..]
    }
    /// Validates `buf` is large enough for every accessor above to read
    /// without panicking, and that the two offsets those accessors hardcode
    /// carry their canonical values.
    #[inline]
    pub fn check_size(buf: &[u8]) -> bool {
        buf.len() >= SIGNED_BEACON_BLOCK_MIN &&
            buf.len() <= SIGNED_BEACON_BLOCK_MAX &&
            u32_le(buf, 0) as usize == 100 &&
            u32_le(buf, 180) as usize == 84
    }

    #[inline]
    pub fn has_data_columns_fulu(buf: &[u8]) -> bool {
        let beacon_block_body = Self::body(buf);
        if beacon_block_body.len() < BEACON_BLOCK_BODY_FIXED {
            return false;
        }
        let kzg_commitments_offset =
            BeaconBlockBodyFuluView::blob_kzg_commitments_offset(beacon_block_body);
        let execution_requests_offset =
            BeaconBlockBodyFuluView::execution_requests_offset(beacon_block_body);

        (kzg_commitments_offset as usize) < beacon_block_body.len() &&
            kzg_commitments_offset < execution_requests_offset
    }

    /// The bid message, when the body bounds it and every accessor of its
    /// view is in bounds.
    pub fn gloas_bid(buf: &[u8], fork: BodyFork) -> Option<&[u8]> {
        debug_assert!(fork.since_gloas());
        if !Self::check_size(buf) {
            return None;
        }
        BodyOffsets::new(Self::body(buf), fork).ok()?.bid()
    }

    /// An empty list means the block has no columns. Unreadable lists return
    /// None.
    pub fn blob_kzg_commitments(buf: &[u8], fork: BodyFork) -> Option<&[u8]> {
        if !Self::check_size(buf) {
            return None;
        }
        BodyOffsets::new(Self::body(buf), fork).ok()?.blob_commitments()
    }
}

// -- BeaconBlockBody --------------------------------------------------
//
// Variable. 13 fields, fixed part 396B on mainnet; trailing variable region
// holds the 9 offset-pointed lists / containers. Positions past
// `sync_aggregate` shift with the preset's `SYNC_COMMITTEE_SIZE`.
//
//   [0..96)    randao_reveal
//   [96..168)  eth1_data (72B)
//   [168..200) graffiti (32B)
//   [200..204) offset: proposer_slashings
//   [204..208) offset: attester_slashings
//   [208..212) offset: attestations
//   [212..216) offset: deposits
//   [216..220) offset: voluntary_exits
//   [220..380) sync_aggregate (160B)
//   [380..384) offset: execution_payload
//   [384..388) offset: bls_to_execution_changes
//   [388..392) offset: blob_kzg_commitments
//   [392..396) offset: execution_requests
//   [396..)    variable region

const BODY_SYNC_AGGREGATE_AT: usize = 220;
const BODY_AFTER_SYNC_AGGREGATE: usize = BODY_SYNC_AGGREGATE_AT + SYNC_AGGREGATE_SIZE;
pub const BEACON_BLOCK_BODY_FIXED: usize = BODY_AFTER_SYNC_AGGREGATE + 4 * 4;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct BeaconBlockBodyFuluView;

impl BeaconBlockBodyFuluView {
    #[inline]
    pub fn randao_reveal(buf: &[u8]) -> &[u8; 96] {
        fixed(buf, 0)
    }
    #[inline]
    pub fn eth1_data(buf: &[u8]) -> &[u8; 72] {
        fixed(buf, 96)
    }
    #[inline]
    pub fn graffiti(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 168)
    }
    #[inline]
    pub fn proposer_slashings_offset(buf: &[u8]) -> u32 {
        u32_le(buf, 200)
    }
    #[inline]
    pub fn attester_slashings_offset(buf: &[u8]) -> u32 {
        u32_le(buf, 204)
    }
    #[inline]
    pub fn attestations_offset(buf: &[u8]) -> u32 {
        u32_le(buf, 208)
    }
    #[inline]
    pub fn deposits_offset(buf: &[u8]) -> u32 {
        u32_le(buf, 212)
    }
    #[inline]
    pub fn voluntary_exits_offset(buf: &[u8]) -> u32 {
        u32_le(buf, 216)
    }
    #[inline]
    pub fn sync_aggregate(buf: &[u8]) -> &[u8; SYNC_AGGREGATE_SIZE] {
        fixed(buf, BODY_SYNC_AGGREGATE_AT)
    }
    #[inline]
    pub fn execution_payload_offset(buf: &[u8]) -> u32 {
        u32_le(buf, BODY_AFTER_SYNC_AGGREGATE)
    }
    #[inline]
    pub fn bls_to_execution_changes_offset(buf: &[u8]) -> u32 {
        u32_le(buf, BODY_AFTER_SYNC_AGGREGATE + 4)
    }
    #[inline]
    pub fn blob_kzg_commitments_offset(buf: &[u8]) -> u32 {
        u32_le(buf, BODY_AFTER_SYNC_AGGREGATE + 8)
    }
    #[inline]
    pub fn execution_requests_offset(buf: &[u8]) -> u32 {
        u32_le(buf, BODY_AFTER_SYNC_AGGREGATE + 12)
    }
    #[inline]
    pub fn blob_kzg_commitments(buf: &[u8]) -> Option<&[u8]> {
        if buf.len() < BEACON_BLOCK_BODY_FIXED {
            return None;
        }
        let start = Self::blob_kzg_commitments_offset(buf) as usize;
        let end = Self::execution_requests_offset(buf) as usize;
        buf.get(start..end)
    }

    pub const VARIABLE_OFFSETS: [usize; 9] = [
        200,
        204,
        208,
        212,
        216,
        BODY_AFTER_SYNC_AGGREGATE,
        BODY_AFTER_SYNC_AGGREGATE + 4,
        BODY_AFTER_SYNC_AGGREGATE + 8,
        BODY_AFTER_SYNC_AGGREGATE + 12,
    ];

    pub fn check_canonical(body: &[u8]) -> bool {
        if body.len() < BEACON_BLOCK_BODY_FIXED ||
            !offsets_ok(body, &Self::VARIABLE_OFFSETS, BEACON_BLOCK_BODY_FIXED)
        {
            return false;
        }
        let field = |i: usize| variable_field(body, &Self::VARIABLE_OFFSETS, i);
        fixed_list_ok(field(0), PROPOSER_SLASHING_SIZE, MAX_PROPOSER_SLASHINGS) &&
            variable_list_ok(
                field(1),
                MAX_ATTESTER_SLASHINGS_ELECTRA,
                AttesterSlashingView::check_size,
            ) &&
            variable_list_ok(
                field(2),
                MAX_ATTESTATIONS_ELECTRA,
                AttestationView::check_canonical,
            ) &&
            fixed_list_ok(field(3), DEPOSIT_SIZE, MAX_DEPOSITS) &&
            fixed_list_ok(field(4), SIGNED_VOLUNTARY_EXIT_SIZE, MAX_VOLUNTARY_EXITS) &&
            ExecutionPayloadView::check_canonical(field(5)) &&
            fixed_list_ok(field(6), SIGNED_BLS_CHANGE_SIZE, MAX_BLS_TO_EXECUTION_CHANGES) &&
            fixed_list_ok(field(7), BYTES_PER_KZG_COMMITMENT, MAX_BLOB_COMMITMENTS_PER_BLOCK) &&
            ExecutionRequestsFuluView::check_canonical(field(8))
    }
}

/// Field `i` of a container whose offset table `offsets_ok` has already
/// accepted; the last field runs to the end of `buf`.
#[inline]
pub(crate) fn variable_field<'a>(buf: &'a [u8], positions: &[usize], i: usize) -> &'a [u8] {
    let start = u32_le(buf, positions[i]) as usize;
    let end = positions.get(i + 1).map_or(buf.len(), |&p| u32_le(buf, p) as usize);
    &buf[start..end]
}

// -- SignedAggregateAndProof (beacon_aggregate_and_proof) -------------
//
// Variable (inner Attestation has Bitlist aggregation_bits).
// Each nesting level has exactly one variable field appended at the end,
// so all fixed fields are at compile-time offsets.
//
// SignedAggregateAndProof: { message: AggregateAndProof(var), signature(96) }
//   Fixed part: offset(4) + sig(96) = 100B
// AggregateAndProof: { aggregator_index(8), aggregate: Attestation(var),
// selection_proof(96) }   Fixed part: 8 + offset(4) + 96 = 108B
// Attestation: { aggregation_bits(var), data(128), signature(96),
// committee_bits } Fixed part: ATTESTATION_FIXED (236B on mainnet)
//
//   [0..4)     offset to message (== 100)
//   [4..100)   signature (outer)
//   [100..108) aggregator_index
//   [108..112) offset to aggregate (rel. to 100, == 108)
//   [112..208) selection_proof
//   [208..212) offset to aggregation_bits (rel. to 208, == ATTESTATION_FIXED)
//   [212..340) aggregate.data (AttestationData 128B)
//     [212..220) slot
//     [220..228) index (always 0 post-Electra)
//     [228..260) beacon_block_root
//     [260..268) source.epoch
//     [268..300) source.root
//     [300..308) target.epoch
//     [308..340) target.root
//   [340..436) aggregate.signature
//   [436..)    committee_bits (COMMITTEE_BITS_SIZE)
//   [SIGNED_AGG_PROOF_MIN..) aggregation_bits (variable)

pub const SIGNED_AGG_PROOF_MIN: usize = 436 + COMMITTEE_BITS_SIZE;

// aggregation_bits: Bitlist[MAX_ATTESTING_INDICES], ceil((N+1)/8) bytes.
pub const SIGNED_AGG_PROOF_MAX: usize = SIGNED_AGG_PROOF_MIN + MAX_ATTESTING_INDICES / 8 + 1;
const _: () = assert!(SIGNED_AGG_PROOF_MAX == MAX_SIGNED_AGGREGATE_AND_PROOF_SIZE);

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct SignedAggregateAndProofView;

impl SignedAggregateAndProofView {
    #[inline]
    pub fn signature(buf: &[u8]) -> &[u8; 96] {
        fixed(buf, 4)
    }
    #[inline]
    pub fn aggregator_index(buf: &[u8]) -> u64 {
        u64_le(buf, 100)
    }
    #[inline]
    pub fn selection_proof(buf: &[u8]) -> &[u8; 96] {
        fixed(buf, 112)
    }
    #[inline]
    pub fn agg_slot(buf: &[u8]) -> u64 {
        u64_le(buf, 212)
    }
    #[inline]
    pub fn agg_data_index(buf: &[u8]) -> u64 {
        u64_le(buf, 220)
    }
    #[inline]
    pub fn agg_beacon_block_root(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 228)
    }
    #[inline]
    pub fn agg_source_epoch(buf: &[u8]) -> u64 {
        u64_le(buf, 260)
    }
    #[inline]
    pub fn agg_source_root(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 268)
    }
    #[inline]
    pub fn agg_target_epoch(buf: &[u8]) -> u64 {
        u64_le(buf, 300)
    }
    #[inline]
    pub fn agg_target_root(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 308)
    }
    #[inline]
    pub fn agg_signature(buf: &[u8]) -> &[u8; 96] {
        fixed(buf, 340)
    }
    #[inline]
    pub fn agg_committee_bits(buf: &[u8]) -> &[u8; COMMITTEE_BITS_SIZE] {
        fixed(buf, 436)
    }
    #[inline]
    pub fn agg_data(buf: &[u8]) -> AttestationDataView<'_> {
        AttestationDataView(fixed(buf, 212))
    }
    #[inline]
    pub fn agg_aggregation_bits(buf: &[u8]) -> &[u8] {
        &buf[SIGNED_AGG_PROOF_MIN..]
    }
    /// Inner Attestation SSZ slice (variable, runs to end-of-buf). Used as
    /// input to the AggregateAndProof container hash tree root.
    #[inline]
    pub fn aggregate(buf: &[u8]) -> &[u8] {
        &buf[208..]
    }
    /// Bounds the length and pins the three nested offsets the accessors
    /// hardcode. None of them reaches the attestation data root, so an
    /// honestly signed aggregate stays verifiable with any of them rewritten.
    #[inline]
    pub fn check_size(buf: &[u8]) -> bool {
        buf.len() >= SIGNED_AGG_PROOF_MIN &&
            buf.len() <= SIGNED_AGG_PROOF_MAX &&
            u32_le(buf, 0) as usize == 100 &&
            u32_le(buf, 108) as usize == 108 &&
            AttestationView::check_canonical(&buf[208..])
    }
}

// -- AttesterSlashing (attester_slashing) -----------------------------
//
// Variable. Two Fulu IndexedAttestations, each variable.
// IndexedAttestation: { attesting_indices: List[ValidatorIndex](var),
// data(128), sig(96) }   Fixed part: offset(4) + 128 + 96 = 228B
//
// AttesterSlashing fixed part: offset_1(4) + offset_2(4) = 8B
//   [0..4)  offset to att_1 (== 8)
//   [4..8)  offset to att_2
//
// att_1 at byte 8 (compile-time):
//   +0..4    offset to attesting_indices (== 228)
//   +4..132  data (128B): slot, index, beacon_block_root, source, target
//   +132..228 signature
//   +228..    attesting_indices data
//
// att_2 at att2_off (one hop via [4..8)): same relative layout.

pub const ATTESTER_SLASHING_MIN: usize = 8 + 228 + 228; // 464

// Two IndexedAttestations; each: 228B fixed + MAX_ATTESTING_INDICES * 8B.
pub const ATTESTER_SLASHING_MAX: usize = 8 + 2 * (228 + MAX_ATTESTING_INDICES * 8);
const _: () = assert!(ATTESTER_SLASHING_MAX == MAX_ATTESTER_SLASHING_SIZE);

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct AttesterSlashingView;

impl AttesterSlashingView {
    // -- attestation_1 (compile-time offsets, starts at byte 8) --

    #[inline]
    pub fn att1_slot(buf: &[u8]) -> u64 {
        u64_le(buf, 12)
    }
    #[inline]
    pub fn att1_data_index(buf: &[u8]) -> u64 {
        u64_le(buf, 20)
    }
    #[inline]
    pub fn att1_beacon_block_root(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 28)
    }
    #[inline]
    pub fn att1_source_epoch(buf: &[u8]) -> u64 {
        u64_le(buf, 60)
    }
    #[inline]
    pub fn att1_source_root(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 68)
    }
    #[inline]
    pub fn att1_target_epoch(buf: &[u8]) -> u64 {
        u64_le(buf, 100)
    }
    #[inline]
    pub fn att1_target_root(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 108)
    }
    #[inline]
    pub fn att1_signature(buf: &[u8]) -> &[u8; 96] {
        fixed(buf, 140)
    }
    #[inline]
    pub fn att1_data(buf: &[u8]) -> AttestationDataView<'_> {
        AttestationDataView(fixed(buf, 12))
    }
    #[inline]
    pub fn att1_attesting_indices(buf: &[u8]) -> &[u8] {
        let att2 = u32_le(buf, 4) as usize;
        &buf[236..att2]
    }

    // -- attestation_2 (one hop via offset at [4..8)) --

    #[inline]
    fn att2_off(buf: &[u8]) -> usize {
        u32_le(buf, 4) as usize
    }

    #[inline]
    pub fn att2_slot(buf: &[u8]) -> u64 {
        u64_le(buf, Self::att2_off(buf) + 4)
    }
    #[inline]
    pub fn att2_data_index(buf: &[u8]) -> u64 {
        u64_le(buf, Self::att2_off(buf) + 12)
    }
    #[inline]
    pub fn att2_beacon_block_root(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, Self::att2_off(buf) + 20)
    }
    #[inline]
    pub fn att2_source_epoch(buf: &[u8]) -> u64 {
        u64_le(buf, Self::att2_off(buf) + 52)
    }
    #[inline]
    pub fn att2_source_root(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, Self::att2_off(buf) + 60)
    }
    #[inline]
    pub fn att2_target_epoch(buf: &[u8]) -> u64 {
        u64_le(buf, Self::att2_off(buf) + 92)
    }
    #[inline]
    pub fn att2_target_root(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, Self::att2_off(buf) + 100)
    }
    #[inline]
    pub fn att2_signature(buf: &[u8]) -> &[u8; 96] {
        fixed(buf, Self::att2_off(buf) + 132)
    }
    #[inline]
    pub fn att2_data(buf: &[u8]) -> AttestationDataView<'_> {
        AttestationDataView(fixed(buf, Self::att2_off(buf) + 4))
    }
    #[inline]
    pub fn att2_attesting_indices(buf: &[u8]) -> &[u8] {
        let off = Self::att2_off(buf);
        &buf[off + 228..]
    }
    /// Validates:
    ///   - `buf.len()` within [MIN, MAX];
    ///   - the outer att_1 offset and both inner `attesting_indices` offsets
    ///     carry their canonical values (8, 228, 228);
    ///   - `att2_off` at least 236 (att_1 fixed ends there) so
    ///     `&buf[236..att2_off]` is a valid slice;
    ///   - `att2_off + 228 <= buf.len()` so att_2's fixed reads and the
    ///     `&buf[att2_off+228..]` tail are in-bounds;
    ///   - both `attesting_indices` regions hold whole `u64` elements, which
    ///     the `chunks_exact(8)` readers downstream would otherwise truncate
    ///     past silently;
    ///   - each `attesting_indices` list holds at most `MAX_ATTESTING_INDICES`
    ///     elements.
    #[inline]
    pub fn check_size(buf: &[u8]) -> bool {
        if buf.len() < ATTESTER_SLASHING_MIN || buf.len() > ATTESTER_SLASHING_MAX {
            return false;
        }
        if u32_le(buf, 0) as usize != 8 || u32_le(buf, 8) as usize != 228 {
            return false;
        }
        let off2 = u32_le(buf, 4) as usize;
        if off2 < 236 || off2.saturating_add(228) > buf.len() {
            return false;
        }
        let att1_indices = off2 - 236;
        let att2_indices = buf.len() - off2 - 228;
        att1_indices.is_multiple_of(8) &&
            att2_indices.is_multiple_of(8) &&
            att1_indices / 8 <= MAX_ATTESTING_INDICES &&
            att2_indices / 8 <= MAX_ATTESTING_INDICES &&
            u32_le(buf, off2) as usize == 228
    }
}

// -- DataColumnSidecar (data_column_sidecar_{subnet_id}) -------------
//
// Variable. Three Lists in the middle, fixed fields on both sides.
//
// DataColumnSidecar: {
//   index(8), column: List[Cell](var), kzg_commitments:
// List[KZGCommitment](var),   kzg_proofs: List[KZGProof](var),
// signed_block_header(208), inclusion_proof(128) }
//
// Fixed part: 8 + 4 + 4 + 4 + 208 + 128 = 356B
//   [0..8)     index (ColumnIndex)
//   [8..12)    offset to column
//   [12..16)   offset to kzg_commitments
//   [16..20)   offset to kzg_proofs
//   [20..228)  signed_block_header (208B)
//     [20..28)   slot
//     [28..36)   proposer_index
//     [36..68)   parent_root
//     [68..100)  state_root
//     [100..132) body_root
//     [132..228) block_signature
//   [228..356) kzg_commitments_inclusion_proof (Vector[Bytes32, 4] = 128B)
//   [356..)    variable data: column | kzg_commitments | kzg_proofs

pub const DATA_COLUMN_SIDECAR_MIN: usize = 356;

// column + kzg_commitments + kzg_proofs, each List[_,
// MAX_BLOB_COMMITMENTS_PER_BLOCK].
pub const DATA_COLUMN_SIDECAR_MAX: usize = DATA_COLUMN_SIDECAR_MIN +
    MAX_BLOB_COMMITMENTS_PER_BLOCK * BYTES_PER_CELL +
    MAX_BLOB_COMMITMENTS_PER_BLOCK * BYTES_PER_KZG_COMMITMENT +
    MAX_BLOB_COMMITMENTS_PER_BLOCK * BYTES_PER_KZG_PROOF;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct DataColumnSidecarFuluView;

impl DataColumnSidecarFuluView {
    // -- fixed fields (compile-time offsets) --

    #[inline]
    pub fn index(buf: &[u8]) -> u64 {
        u64_le(buf, 0)
    }
    #[inline]
    pub fn block_header(buf: &[u8]) -> &[u8; 112] {
        fixed(buf, 20)
    }
    #[inline]
    pub fn slot(buf: &[u8]) -> u64 {
        u64_le(buf, 20)
    }
    #[inline]
    pub fn proposer_index(buf: &[u8]) -> u64 {
        u64_le(buf, 28)
    }
    #[inline]
    pub fn parent_root(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 36)
    }
    #[inline]
    pub fn state_root(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 68)
    }
    #[inline]
    pub fn body_root(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 100)
    }
    #[inline]
    pub fn block_signature(buf: &[u8]) -> &[u8; 96] {
        fixed(buf, 132)
    }
    #[inline]
    pub fn inclusion_proof(buf: &[u8]) -> &[u8; 128] {
        fixed(buf, 228)
    }

    // -- variable fields (hop via offset pointers at [8..20)) --

    #[inline]
    pub fn column(buf: &[u8]) -> &[u8] {
        let start = u32_le(buf, 8) as usize;
        let end = u32_le(buf, 12) as usize;
        &buf[start..end]
    }
    #[inline]
    pub fn kzg_commitments(buf: &[u8]) -> &[u8] {
        let start = u32_le(buf, 12) as usize;
        let end = u32_le(buf, 16) as usize;
        &buf[start..end]
    }
    #[inline]
    pub fn kzg_proofs(buf: &[u8]) -> &[u8] {
        let start = u32_le(buf, 16) as usize;
        &buf[start..]
    }
    /// Validates fixed part fits, then hops through the three offset
    /// fields at [8..20) and checks the classic SSZ offset invariants:
    /// first >= fixed-part size, monotonically non-decreasing, last
    /// <= buf.len(). That makes every variable-field slice in-bounds.
    #[inline]
    pub fn check_size(buf: &[u8]) -> bool {
        if buf.len() < DATA_COLUMN_SIDECAR_MIN || buf.len() > DATA_COLUMN_SIDECAR_MAX {
            return false;
        }
        let col_off = u32_le(buf, 8) as usize;
        let com_off = u32_le(buf, 12) as usize;
        let proof_off = u32_le(buf, 16) as usize;
        col_off == DATA_COLUMN_SIDECAR_MIN &&
            col_off <= com_off &&
            com_off <= proof_off &&
            proof_off <= buf.len()
    }
}

// -- LightClientHeader (inner container for LC updates) --------------
//
// Variable (inner ExecutionPayloadHeader has variable extra_data).
//
// Fixed part: beacon(112) + offset(4) + execution_branch(128) = 244B
//   [0..112)   beacon (BeaconBlockHeader)
//     [0..8)     slot
//     [8..16)    proposer_index
//     [16..48)   parent_root
//     [48..80)   state_root
//     [80..112)  body_root
//   [112..116) offset to execution (== 244)
//   [116..244) execution_branch
//                (Vector[Bytes32, EXECUTION_BRANCH_DEPTH=4] = 128B)
//   [244..)    execution (ExecutionPayloadHeader, variable)

pub const EXECUTION_BRANCH_DEPTH: usize = 4;
pub const EXECUTION_BRANCH_SIZE: usize = EXECUTION_BRANCH_DEPTH * 32;
// ExecutionPayloadHeader fixed part: parent_hash(32) + fee_recipient(20)
// + state_root(32) + receipts_root(32) + logs_bloom(256) + prev_randao(32)
// + block_number(8) + gas_limit(8) + gas_used(8) + timestamp(8)
// + extra_data_offset(4) + base_fee_per_gas(32) + block_hash(32)
// + transactions_root(32) + withdrawals_root(32) + blob_gas_used(8)
// + excess_blob_gas(8) = 584B.
pub const EXECUTION_PAYLOAD_HEADER_FIXED: usize = 584;
pub const LC_HEADER_FIXED: usize = 112 + 4 + EXECUTION_BRANCH_SIZE;
pub const LIGHT_CLIENT_HEADER_MIN: usize = LC_HEADER_FIXED + EXECUTION_PAYLOAD_HEADER_FIXED;
pub const LIGHT_CLIENT_HEADER_MAX: usize = LIGHT_CLIENT_HEADER_MIN + MAX_EXTRA_DATA_BYTES;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct LightClientHeaderView;

impl LightClientHeaderView {
    #[inline]
    pub fn slot(buf: &[u8]) -> u64 {
        u64_le(buf, 0)
    }
    #[inline]
    pub fn proposer_index(buf: &[u8]) -> u64 {
        u64_le(buf, 8)
    }
    #[inline]
    pub fn parent_root(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 16)
    }
    #[inline]
    pub fn state_root(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 48)
    }
    #[inline]
    pub fn body_root(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 80)
    }
    #[inline]
    pub fn execution_branch(buf: &[u8]) -> &[u8; EXECUTION_BRANCH_SIZE] {
        fixed(buf, 116)
    }
    /// Raw ExecutionPayloadHeader bytes.
    #[inline]
    pub fn execution(buf: &[u8]) -> &[u8] {
        &buf[LC_HEADER_FIXED..]
    }
    /// Accessors read compile-time fixed offsets plus `&buf[244..]`;
    /// a length bound suffices.
    #[inline]
    pub fn check_size(buf: &[u8]) -> bool {
        buf.len() >= LIGHT_CLIENT_HEADER_MIN && buf.len() <= LIGHT_CLIENT_HEADER_MAX
    }
}

// -- LightClientFinalityUpdate (light_client_finality_update) --------
//
// Variable. Two nested LightClientHeaders, each variable.
//
// Fixed part: offset(4) + offset(4) + finality_branch(224)
//             + sync_aggregate(160) + signature_slot(8) = 400B
//   [0..4)     offset to attested_header (== 400)
//   [4..8)     offset to finalized_header (>= 400 + LCH_MIN)
//   [8..232)   finality_branch
//                (Vector[Bytes32, FINALITY_BRANCH_DEPTH=7] = 224B)
//   [232..392) sync_aggregate (SYNC_AGGREGATE_SIZE)
//     [232..296) sync_committee_bits (SYNC_COMMITTEE_BITS_SIZE)
//     [296..392) sync_committee_signature (96B)
//   [392..400) signature_slot
// Positions past `sync_committee_bits` are mainnet's; they shift with the
// preset's `SYNC_COMMITTEE_SIZE`.
//   [400..fin_off)  attested_header
//   [fin_off..)     finalized_header

pub const FINALITY_BRANCH_DEPTH: usize = 7;
pub const FINALITY_BRANCH_SIZE: usize = FINALITY_BRANCH_DEPTH * 32;
pub const LC_FINALITY_UPDATE_FIXED: usize = 4 + 4 + FINALITY_BRANCH_SIZE + SYNC_AGGREGATE_SIZE + 8;
pub const LIGHT_CLIENT_FINALITY_UPDATE_MIN: usize =
    LC_FINALITY_UPDATE_FIXED + 2 * LIGHT_CLIENT_HEADER_MIN;
pub const LIGHT_CLIENT_FINALITY_UPDATE_MAX: usize =
    LC_FINALITY_UPDATE_FIXED + 2 * LIGHT_CLIENT_HEADER_MAX;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct LightClientFinalityUpdateView;

impl LightClientFinalityUpdateView {
    #[inline]
    pub fn finality_branch(buf: &[u8]) -> &[u8; FINALITY_BRANCH_SIZE] {
        fixed(buf, 8)
    }
    #[inline]
    pub fn sync_committee_bits(buf: &[u8]) -> &[u8; SYNC_COMMITTEE_BITS_SIZE] {
        fixed(buf, 232)
    }
    #[inline]
    pub fn sync_committee_signature(buf: &[u8]) -> &[u8; 96] {
        fixed(buf, 232 + SYNC_COMMITTEE_BITS_SIZE)
    }
    #[inline]
    pub fn signature_slot(buf: &[u8]) -> u64 {
        u64_le(buf, 232 + SYNC_AGGREGATE_SIZE)
    }
    #[inline]
    fn finalized_off(buf: &[u8]) -> usize {
        u32_le(buf, 4) as usize
    }
    /// Raw LightClientHeader bytes for `attested_header` — feed to
    /// `LightClientHeaderView`.
    #[inline]
    pub fn attested_header(buf: &[u8]) -> &[u8] {
        &buf[LC_FINALITY_UPDATE_FIXED..Self::finalized_off(buf)]
    }
    /// Raw LightClientHeader bytes for `finalized_header`.
    #[inline]
    pub fn finalized_header(buf: &[u8]) -> &[u8] {
        &buf[Self::finalized_off(buf)..]
    }
    /// Validates:
    ///   - `buf.len()` within [MIN, MAX];
    ///   - `finalized_off` leaves attested_header with an LCH-valid length
    ///     (i.e. `LC_FINALITY_UPDATE_FIXED + LCH_MIN <= fin_off <=
    ///     LC_FINALITY_UPDATE_FIXED + LCH_MAX`);
    ///   - `finalized_header` slice (`buf[fin_off..]`) has an LCH-valid length.
    #[inline]
    pub fn check_size(buf: &[u8]) -> bool {
        if buf.len() < LIGHT_CLIENT_FINALITY_UPDATE_MIN ||
            buf.len() > LIGHT_CLIENT_FINALITY_UPDATE_MAX
        {
            return false;
        }
        let fin_off = Self::finalized_off(buf);
        let att_range = LC_FINALITY_UPDATE_FIXED + LIGHT_CLIENT_HEADER_MIN..=
            LC_FINALITY_UPDATE_FIXED + LIGHT_CLIENT_HEADER_MAX;
        if !att_range.contains(&fin_off) {
            return false;
        }
        let rem = buf.len() - fin_off;
        (LIGHT_CLIENT_HEADER_MIN..=LIGHT_CLIENT_HEADER_MAX).contains(&rem)
    }
}

// -- LightClientOptimisticUpdate (light_client_optimistic_update) ----
//
// Variable. One nested LightClientHeader.
//
// Fixed part: offset(4) + sync_aggregate(160) + signature_slot(8) = 172B
//   [0..4)    offset to attested_header (== 172)
//   [4..164)  sync_aggregate
//     [4..68)   sync_committee_bits
//     [68..164) sync_committee_signature
//   [164..172) signature_slot
//   [172..)   attested_header

pub const LC_OPTIMISTIC_UPDATE_FIXED: usize = 4 + SYNC_AGGREGATE_SIZE + 8;
pub const LIGHT_CLIENT_OPTIMISTIC_UPDATE_MIN: usize =
    LC_OPTIMISTIC_UPDATE_FIXED + LIGHT_CLIENT_HEADER_MIN;
pub const LIGHT_CLIENT_OPTIMISTIC_UPDATE_MAX: usize =
    LC_OPTIMISTIC_UPDATE_FIXED + LIGHT_CLIENT_HEADER_MAX;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct LightClientOptimisticUpdateView;

impl LightClientOptimisticUpdateView {
    #[inline]
    pub fn sync_committee_bits(buf: &[u8]) -> &[u8; SYNC_COMMITTEE_BITS_SIZE] {
        fixed(buf, 4)
    }
    #[inline]
    pub fn sync_committee_signature(buf: &[u8]) -> &[u8; 96] {
        fixed(buf, 4 + SYNC_COMMITTEE_BITS_SIZE)
    }
    #[inline]
    pub fn signature_slot(buf: &[u8]) -> u64 {
        u64_le(buf, 4 + SYNC_AGGREGATE_SIZE)
    }
    /// Raw LightClientHeader bytes for `attested_header` — feed to
    /// `LightClientHeaderView`.
    #[inline]
    pub fn attested_header(buf: &[u8]) -> &[u8] {
        &buf[LC_OPTIMISTIC_UPDATE_FIXED..]
    }
    /// Accessors read compile-time fixed offsets plus `&buf[172..]`;
    /// a length bound suffices.
    #[inline]
    pub fn check_size(buf: &[u8]) -> bool {
        buf.len() >= LIGHT_CLIENT_OPTIMISTIC_UPDATE_MIN &&
            buf.len() <= LIGHT_CLIENT_OPTIMISTIC_UPDATE_MAX
    }
}

// -- Status (req/status/{1,2}, req & resp) ----------------------------
//
// All fixed. v1 is 84B; v2 (new in Fulu) appends `earliest_available_slot`
// for 92B total. ForkDigest = [u8; 4], Root = [u8; 32], Epoch/Slot = u64.
//   [0..4)    fork_digest
//   [4..36)   finalized_root
//   [36..44)  finalized_epoch
//   [44..76)  head_root
//   [76..84)  head_slot
//   [84..92)  earliest_available_slot (v2 only)

pub const STATUS_V1_SIZE: usize = 84;
pub const STATUS_V2_SIZE: usize = 92;

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct StatusView;

impl StatusView {
    #[inline]
    pub fn fork_digest(buf: &[u8]) -> &[u8; 4] {
        fixed(buf, 0)
    }
    #[inline]
    pub fn finalized_root(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 4)
    }
    #[inline]
    pub fn finalized_epoch(buf: &[u8]) -> u64 {
        u64_le(buf, 36)
    }
    #[inline]
    pub fn head_root(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 44)
    }
    #[inline]
    pub fn head_slot(buf: &[u8]) -> u64 {
        u64_le(buf, 76)
    }
    /// v2-only; `None` for v1 buffers.
    #[inline]
    pub fn earliest_available_slot(buf: &[u8]) -> Option<u64> {
        (buf.len() >= STATUS_V2_SIZE).then(|| u64_le(buf, 84))
    }
    /// A Status buffer is valid at exactly v1 or v2 size.
    #[inline]
    pub fn check_size(buf: &[u8]) -> bool {
        buf.len() == STATUS_V1_SIZE || buf.len() == STATUS_V2_SIZE
    }

    #[inline]
    pub fn as_v1(buf: &[u8]) -> &[u8] {
        &buf[..STATUS_V1_SIZE]
    }
}

// -- MetaData (req/metadata/3, resp only) -----------------------------
//
// All fixed, exactly 25B.
//   [0..8)    seq_number
//   [8..16)   attnets (Bitvector[64] = 8B)
//   [16..17)  syncnets (Bitvector[4] = 1B)
//   [17..25)  custody_group_count (new in Fulu)

pub const METADATA_SIZE: usize = 25;

#[derive(Clone, Copy, Debug)]
pub struct MetadataView;

impl MetadataView {
    #[inline]
    pub fn seq_number(buf: &[u8; METADATA_SIZE]) -> u64 {
        u64_le(buf, 0)
    }
    #[inline]
    pub fn attnets(buf: &[u8; METADATA_SIZE]) -> &[u8; 8] {
        fixed(buf, 8)
    }
    #[inline]
    pub fn syncnets(buf: &[u8; METADATA_SIZE]) -> u8 {
        buf[16]
    }
    #[inline]
    pub fn custody_group_count(buf: &[u8; METADATA_SIZE]) -> u64 {
        u64_le(buf, 17)
    }
}

// -- BeaconBlocksByRangeRequest (req/beacon_blocks_by_range/2, req) ---
//
// All fixed, exactly 24B.
//   [0..8)   start_slot
//   [8..16)  count
//   [16..24) step (deprecated, must be 1)

pub const BLOCKS_BY_RANGE_REQ_SIZE: usize = 24;

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct BeaconBlocksByRangeRequestView;

impl BeaconBlocksByRangeRequestView {
    #[inline]
    pub fn start_slot(buf: &[u8; BLOCKS_BY_RANGE_REQ_SIZE]) -> u64 {
        u64_le(buf, 0)
    }
    #[inline]
    pub fn count(buf: &[u8; BLOCKS_BY_RANGE_REQ_SIZE]) -> u64 {
        u64_le(buf, 8)
    }
    #[inline]
    pub fn step(buf: &[u8; BLOCKS_BY_RANGE_REQ_SIZE]) -> u64 {
        u64_le(buf, 16)
    }
}

// -- Ping (req/ping/1, req & resp) -----------------------------------

pub const PING_SIZE: usize = 8;

#[derive(Clone, Copy, Debug)]
pub struct PingView;

impl PingView {
    #[inline]
    pub fn seq_number(buf: &[u8; PING_SIZE]) -> u64 {
        u64_le(buf, 0)
    }
}

// -- Goodbye (req/goodbye/1, req & resp) -----------------------------

pub const GOODBYE_SIZE: usize = 8;

#[derive(Clone, Copy, Debug)]
pub struct GoodbyeView;

impl GoodbyeView {
    #[inline]
    pub fn reason(buf: &[u8; GOODBYE_SIZE]) -> u64 {
        u64_le(buf, 0)
    }
}

// -- BeaconBlocksByRootRequest (req/beacon_blocks_by_root/2, req) ----
//
// Variable. SSZ List[Root, MAX_REQUEST_BLOCKS] with fixed-size elements
// is encoded as the concatenation of 32B roots (no offsets).
//   [i*32..(i+1)*32)  root_i

// Deneb+ caps at MAX_REQUEST_BLOCKS_DENEB.
pub const BLOCKS_BY_ROOT_REQ_MAX: usize = 32 * MAX_REQUEST_BLOCKS_DENEB;

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct BeaconBlocksByRootRequestView;

impl BeaconBlocksByRootRequestView {
    #[inline]
    pub fn count(buf: &[u8]) -> usize {
        buf.len() / 32
    }
    #[inline]
    pub fn root(buf: &[u8], i: usize) -> &[u8; 32] {
        fixed(buf, i * 32)
    }
    /// List of fixed-size (32B) roots: length must be a multiple of 32
    /// and bounded by the Deneb+ request cap. `root(buf, i)` is then safe
    /// for all `i < count(buf)`.
    #[inline]
    pub fn check_size(buf: &[u8]) -> bool {
        buf.len() <= BLOCKS_BY_ROOT_REQ_MAX && buf.len().is_multiple_of(32)
    }
}

// -- DataColumnSidecarsByRangeRequest (req/data_column_sidecars_by_range/1)
//
// Variable (columns is a List[ColumnIndex, NUMBER_OF_COLUMNS]).
// Fixed part: start_slot(8) + count(8) + offset(4) = 20B
//   [0..8)   start_slot
//   [8..16)  count
//   [16..20) offset to columns (== 20)
//   [20..)   columns data (each ColumnIndex = u64, 8B)

pub const DC_BY_RANGE_REQ_MIN: usize = 20;

// Data columns by root, requesting a single column.
pub const DC_BY_ROOT_SINGLE_SIZE: usize = 48;

// columns: List[ColumnIndex, NUMBER_OF_COLUMNS], ColumnIndex = u64.
pub const DC_BY_RANGE_REQ_MAX: usize = DC_BY_RANGE_REQ_MIN + NUMBER_OF_COLUMNS * 8;

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct DataColumnSidecarsByRangeRequestView;

impl DataColumnSidecarsByRangeRequestView {
    #[inline]
    pub fn start_slot(buf: &[u8]) -> u64 {
        u64_le(buf, 0)
    }
    #[inline]
    pub fn count(buf: &[u8]) -> u64 {
        u64_le(buf, 8)
    }
    /// Raw bytes of the columns list. Each element is a u64 LE ColumnIndex
    /// (8B).
    #[inline]
    pub fn columns(buf: &[u8]) -> &[u8] {
        &buf[20..]
    }
    /// Fixed part must fit and the columns list tail must be a whole
    /// number of 8B ColumnIndex elements.
    #[inline]
    pub fn check_size(buf: &[u8]) -> bool {
        if buf.len() < DC_BY_RANGE_REQ_MIN || buf.len() > DC_BY_RANGE_REQ_MAX {
            return false;
        }
        (buf.len() - DC_BY_RANGE_REQ_MIN).is_multiple_of(8)
    }
}

// -- DataColumnsByRootIdentifier (used in req/data_column_sidecars_by_root/1)
//
// Variable (columns is a List[ColumnIndex, NUMBER_OF_COLUMNS]).
// Fixed part: block_root(32) + offset(4) = 36B
//   [0..32)  block_root
//   [32..36) offset to columns (== 36)
//   [36..)   columns data (each ColumnIndex = u64, 8B)

pub const DC_BY_ROOT_ID_MIN: usize = 36;

// columns: List[ColumnIndex, NUMBER_OF_COLUMNS], ColumnIndex = u64.
pub const DC_BY_ROOT_ID_MAX: usize = DC_BY_ROOT_ID_MIN + NUMBER_OF_COLUMNS * 8;

// -- DataColumnSidecarsByRootRequest (req/data_column_sidecars_by_root/1)
//
// SSZ List[DataColumnsByRootIdentifier, MAX_REQUEST_BLOCKS]: variable-size
// elements, so a leading offset table (u32 LE per element) precedes the
// element payloads. `offsets[0] / 4` is the element count.

pub const DC_BY_ROOT_REQ_MAX: usize =
    MAX_REQUEST_BLOCKS_DENEB * (size_of::<u32>() + DC_BY_ROOT_ID_MAX);

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct DataColumnsByRootRequestView;

impl DataColumnsByRootRequestView {
    #[inline]
    fn offset(buf: &[u8], i: usize) -> usize {
        u32::from_le_bytes(buf[i * 4..i * 4 + 4].try_into().unwrap()) as usize
    }

    #[inline]
    pub fn count(buf: &[u8]) -> usize {
        Self::offset(buf, 0) / 4
    }

    /// Element `i`'s bytes — a bare `DataColumnsByRootIdentifier`. Safe for
    /// all `i < count(buf)` after `check_size`.
    #[inline]
    pub fn identifier(buf: &[u8], i: usize) -> &[u8] {
        let start = Self::offset(buf, i);
        let end = if i + 1 < Self::count(buf) { Self::offset(buf, i + 1) } else { buf.len() };
        &buf[start..end]
    }

    /// Offset table well-formed (first offset = 4·count, monotonic, in
    /// bounds) and every element a valid identifier.
    pub fn check_size(buf: &[u8]) -> bool {
        if buf.len() < 4 {
            return false;
        }
        let table_end = Self::offset(buf, 0);
        if table_end < 4 || !table_end.is_multiple_of(4) || table_end > buf.len() {
            return false;
        }
        let count = table_end / 4;
        if count > MAX_REQUEST_BLOCKS_DENEB {
            return false;
        }
        let mut prev = table_end;
        for i in 0..count {
            let start = if i == 0 { table_end } else { Self::offset(buf, i) };
            let end = if i + 1 < count { Self::offset(buf, i + 1) } else { buf.len() };
            if start != prev || end < start || end > buf.len() {
                return false;
            }
            if !DataColumnsByRootIdentifierView::check_size(&buf[start..end]) {
                return false;
            }
            prev = end;
        }
        true
    }
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct DataColumnsByRootIdentifierView;

impl DataColumnsByRootIdentifierView {
    #[inline]
    pub fn block_root(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 0)
    }
    /// Raw bytes of the columns list. Each element is a u64 LE ColumnIndex
    /// (8B).
    #[inline]
    pub fn columns(buf: &[u8]) -> &[u8] {
        &buf[36..]
    }
    /// Fixed part must fit and the columns list tail must be a whole
    /// number of 8B ColumnIndex elements.
    #[inline]
    pub fn check_size(buf: &[u8]) -> bool {
        if buf.len() < DC_BY_ROOT_ID_MIN || buf.len() > DC_BY_ROOT_ID_MAX {
            return false;
        }
        (buf.len() - DC_BY_ROOT_ID_MIN).is_multiple_of(8)
    }
}

// -- PayloadAttestationData -------------------------------------------
//
// All fixed, 42B.
//   [0..32)  beacon_block_root
//   [32..40) slot
//   [40]     payload_present (bool)
//   [41]     blob_data_available (bool)

pub const PAYLOAD_ATTESTATION_DATA_SIZE: usize = 42;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct PayloadAttestationDataView;

impl PayloadAttestationDataView {
    #[inline]
    pub fn beacon_block_root(buf: &[u8; PAYLOAD_ATTESTATION_DATA_SIZE]) -> &[u8; 32] {
        fixed(buf, 0)
    }
    #[inline]
    pub fn slot(buf: &[u8; PAYLOAD_ATTESTATION_DATA_SIZE]) -> u64 {
        u64_le(buf, 32)
    }
    #[inline]
    pub fn payload_present(buf: &[u8; PAYLOAD_ATTESTATION_DATA_SIZE]) -> bool {
        buf[40] != 0
    }
    #[inline]
    pub fn blob_data_available(buf: &[u8; PAYLOAD_ATTESTATION_DATA_SIZE]) -> bool {
        buf[41] != 0
    }
    #[inline]
    pub fn check_canonical(buf: &[u8; PAYLOAD_ATTESTATION_DATA_SIZE]) -> bool {
        buf[40] <= 1 && buf[41] <= 1
    }
}

// -- PayloadAttestation (beacon block body payload_attestations element) --
//
// All fixed, 202B on mainnet.
//   [0..64)    aggregation_bits (Bitvector[PTC_SIZE])
//   [64..106)  data (PayloadAttestationData 42B)
//   [106..202) signature

pub const PTC_AGGREGATION_BITS_SIZE: usize = PTC_SIZE.div_ceil(8);
pub const PAYLOAD_ATTESTATION_SIZE: usize =
    PTC_AGGREGATION_BITS_SIZE + PAYLOAD_ATTESTATION_DATA_SIZE + 96;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct PayloadAttestationView;

impl PayloadAttestationView {
    #[inline]
    pub fn aggregation_bits(
        buf: &[u8; PAYLOAD_ATTESTATION_SIZE],
    ) -> &[u8; PTC_AGGREGATION_BITS_SIZE] {
        fixed(buf, 0)
    }
    #[inline]
    pub fn data(buf: &[u8; PAYLOAD_ATTESTATION_SIZE]) -> &[u8; PAYLOAD_ATTESTATION_DATA_SIZE] {
        fixed(buf, PTC_AGGREGATION_BITS_SIZE)
    }
    #[inline]
    pub fn signature(buf: &[u8; PAYLOAD_ATTESTATION_SIZE]) -> &[u8; 96] {
        fixed(buf, PTC_AGGREGATION_BITS_SIZE + PAYLOAD_ATTESTATION_DATA_SIZE)
    }
    #[inline]
    pub fn check_canonical(buf: &[u8; PAYLOAD_ATTESTATION_SIZE]) -> bool {
        PayloadAttestationDataView::check_canonical(Self::data(buf))
    }
}

// -- PayloadAttestationMessage (payload_attestation_message) ----------
//
// All fixed, 146B.
//   [0..8)    validator_index
//   [8..50)   data (PayloadAttestationData 42B)
//   [50..146) signature

pub const PAYLOAD_ATTESTATION_MESSAGE_SIZE: usize = 146;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct PayloadAttestationMessageView;

impl PayloadAttestationMessageView {
    #[inline]
    pub fn validator_index(buf: &[u8; PAYLOAD_ATTESTATION_MESSAGE_SIZE]) -> u64 {
        u64_le(buf, 0)
    }
    #[inline]
    pub fn data(
        buf: &[u8; PAYLOAD_ATTESTATION_MESSAGE_SIZE],
    ) -> &[u8; PAYLOAD_ATTESTATION_DATA_SIZE] {
        fixed(buf, 8)
    }
    #[inline]
    pub fn signature(buf: &[u8; PAYLOAD_ATTESTATION_MESSAGE_SIZE]) -> &[u8; 96] {
        fixed(buf, 50)
    }
}

// -- ExecutionPayloadBid ----------------------------------------------
//
// Variable (blob_kzg_commitments: List[KZGCommitment,
// MAX_BLOB_COMMITMENTS_PER_BLOCK]). Fixed part 224B.
//   [0..32)    parent_block_hash
//   [32..64)   parent_block_root
//   [64..96)   block_hash
//   [96..128)  prev_randao
//   [128..148) fee_recipient (20)
//   [148..156) gas_limit
//   [156..164) builder_index
//   [164..172) slot
//   [172..180) value
//   [180..188) execution_payment
//   [188..192) offset: blob_kzg_commitments (== 224)
//   [192..224) execution_requests_root
//   [224..)    blob_kzg_commitments (48B each)

pub const EXECUTION_PAYLOAD_BID_MIN: usize = 224;
pub const EXECUTION_PAYLOAD_BID_MAX: usize =
    EXECUTION_PAYLOAD_BID_MIN + MAX_BLOB_COMMITMENTS_PER_BLOCK * BYTES_PER_KZG_COMMITMENT;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct ExecutionPayloadBidView;

impl ExecutionPayloadBidView {
    #[inline]
    pub fn parent_block_hash(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 0)
    }
    #[inline]
    pub fn parent_block_root(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 32)
    }
    #[inline]
    pub fn block_hash(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 64)
    }
    #[inline]
    pub fn prev_randao(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 96)
    }
    #[inline]
    pub fn fee_recipient(buf: &[u8]) -> &[u8; 20] {
        fixed(buf, 128)
    }
    #[inline]
    pub fn gas_limit(buf: &[u8]) -> u64 {
        u64_le(buf, 148)
    }
    #[inline]
    pub fn builder_index(buf: &[u8]) -> u64 {
        u64_le(buf, 156)
    }
    #[inline]
    pub fn slot(buf: &[u8]) -> u64 {
        u64_le(buf, 164)
    }
    #[inline]
    pub fn value(buf: &[u8]) -> u64 {
        u64_le(buf, 172)
    }
    #[inline]
    pub fn execution_payment(buf: &[u8]) -> u64 {
        u64_le(buf, 180)
    }
    #[inline]
    pub fn execution_requests_root(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 192)
    }
    #[inline]
    pub fn blob_kzg_commitments(buf: &[u8]) -> &[u8] {
        &buf[u32_le(buf, 188) as usize..]
    }
    #[inline]
    pub fn check_size(buf: &[u8]) -> bool {
        if buf.len() < EXECUTION_PAYLOAD_BID_MIN || buf.len() > EXECUTION_PAYLOAD_BID_MAX {
            return false;
        }
        let off = u32_le(buf, 188) as usize;
        off == EXECUTION_PAYLOAD_BID_MIN && off <= buf.len()
    }
}

// -- SignedExecutionPayloadBid (execution_payload_bid) ----------------
//
// Variable. { message: ExecutionPayloadBid(var), signature(96) }.
// Fixed part 100B: offset(4) + signature(96); message body at [100..).

pub const SIGNED_EXECUTION_PAYLOAD_BID_MIN: usize = 100 + EXECUTION_PAYLOAD_BID_MIN;
pub const SIGNED_EXECUTION_PAYLOAD_BID_MAX: usize = 100 + EXECUTION_PAYLOAD_BID_MAX;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct SignedExecutionPayloadBidView;

impl SignedExecutionPayloadBidView {
    #[inline]
    pub fn signature(buf: &[u8]) -> &[u8; 96] {
        fixed(buf, 4)
    }
    /// Raw serialized `ExecutionPayloadBid` bytes.
    #[inline]
    pub fn message(buf: &[u8]) -> &[u8] {
        &buf[100..]
    }
    #[inline]
    pub fn check_size(buf: &[u8]) -> bool {
        buf.len() >= SIGNED_EXECUTION_PAYLOAD_BID_MIN &&
            buf.len() <= SIGNED_EXECUTION_PAYLOAD_BID_MAX &&
            u32_le(buf, 0) as usize == 100
    }
}

// -- ExecutionPayloadEnvelope -----------------------------------------
//
// Variable. { payload: ExecutionPayload(var), execution_requests:
// ExecutionRequests(var), builder_index(8), beacon_block_root(32),
// parent_beacon_block_root(32) }. Fixed part 80B.
//   [0..4)   offset: payload (== 80)
//   [4..8)   offset: execution_requests
//   [8..16)  builder_index
//   [16..48) beacon_block_root
//   [48..80) parent_beacon_block_root

pub const EXECUTION_PAYLOAD_ENVELOPE_MIN: usize = 80;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct ExecutionPayloadEnvelopeView;

impl ExecutionPayloadEnvelopeView {
    #[inline]
    pub fn builder_index(buf: &[u8]) -> u64 {
        u64_le(buf, 8)
    }
    #[inline]
    pub fn beacon_block_root(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 16)
    }
    #[inline]
    pub fn parent_beacon_block_root(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 48)
    }
    #[inline]
    pub fn payload(buf: &[u8]) -> &[u8] {
        &buf[u32_le(buf, 0) as usize..u32_le(buf, 4) as usize]
    }
    #[inline]
    pub fn execution_requests(buf: &[u8]) -> &[u8] {
        &buf[u32_le(buf, 4) as usize..]
    }
    #[inline]
    pub fn check_size(buf: &[u8]) -> bool {
        if buf.len() < EXECUTION_PAYLOAD_ENVELOPE_MIN || buf.len() > MAX_PAYLOAD_SIZE {
            return false;
        }
        let payload_off = u32_le(buf, 0) as usize;
        let requests_off = u32_le(buf, 4) as usize;
        payload_off == EXECUTION_PAYLOAD_ENVELOPE_MIN &&
            payload_off <= requests_off &&
            requests_off <= buf.len()
    }
}

// -- SignedExecutionPayloadEnvelope (execution_payload) ---------------
//
// Variable. { message: ExecutionPayloadEnvelope(var), signature(96) }.
// Fixed part 100B: offset(4) + signature(96); message body at [100..).

pub const SIGNED_EXECUTION_PAYLOAD_ENVELOPE_MIN: usize = 100 + EXECUTION_PAYLOAD_ENVELOPE_MIN;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct SignedExecutionPayloadEnvelopeView;

impl SignedExecutionPayloadEnvelopeView {
    pub fn check_canonical(buf: &[u8]) -> bool {
        if !Self::check_size(buf) {
            return false;
        }
        let message = Self::message(buf);
        ExecutionPayloadEnvelopeView::check_size(message) &&
            ExecutionPayloadView::check_canonical_gloas(ExecutionPayloadEnvelopeView::payload(
                message,
            )) &&
            ExecutionRequestsView::check_canonical(
                ExecutionPayloadEnvelopeView::execution_requests(message),
            )
    }

    #[inline]
    pub fn signature(buf: &[u8]) -> &[u8; 96] {
        fixed(buf, 4)
    }
    /// Raw serialized `ExecutionPayloadEnvelope` bytes.
    #[inline]
    pub fn message(buf: &[u8]) -> &[u8] {
        &buf[100..]
    }
    #[inline]
    pub fn check_size(buf: &[u8]) -> bool {
        buf.len() >= SIGNED_EXECUTION_PAYLOAD_ENVELOPE_MIN &&
            buf.len() <= MAX_PAYLOAD_SIZE &&
            u32_le(buf, 0) as usize == 100
    }
}

// -- ProposerPreferences ----------------------------------------------
//
// All fixed, 76B.
//   [0..32)  dependent_root
//   [32..40) proposal_slot
//   [40..48) validator_index
//   [48..68) fee_recipient (20)
//   [68..76) target_gas_limit

pub const PROPOSER_PREFERENCES_SIZE: usize = 76;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct ProposerPreferencesView;

impl ProposerPreferencesView {
    #[inline]
    pub fn dependent_root(buf: &[u8; PROPOSER_PREFERENCES_SIZE]) -> &[u8; 32] {
        fixed(buf, 0)
    }
    #[inline]
    pub fn proposal_slot(buf: &[u8; PROPOSER_PREFERENCES_SIZE]) -> u64 {
        u64_le(buf, 32)
    }
    #[inline]
    pub fn validator_index(buf: &[u8; PROPOSER_PREFERENCES_SIZE]) -> u64 {
        u64_le(buf, 40)
    }
    #[inline]
    pub fn fee_recipient(buf: &[u8; PROPOSER_PREFERENCES_SIZE]) -> &[u8; 20] {
        fixed(buf, 48)
    }
    #[inline]
    pub fn target_gas_limit(buf: &[u8; PROPOSER_PREFERENCES_SIZE]) -> u64 {
        u64_le(buf, 68)
    }
}

// -- SignedProposerPreferences (proposer_preferences) -----------------
//
// All fixed, 172B: message(76) + signature(96).

pub const SIGNED_PROPOSER_PREFERENCES_SIZE: usize = 172;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct SignedProposerPreferencesView;

impl SignedProposerPreferencesView {
    #[inline]
    pub fn message(
        buf: &[u8; SIGNED_PROPOSER_PREFERENCES_SIZE],
    ) -> &[u8; PROPOSER_PREFERENCES_SIZE] {
        fixed(buf, 0)
    }
    #[inline]
    pub fn signature(buf: &[u8; SIGNED_PROPOSER_PREFERENCES_SIZE]) -> &[u8; 96] {
        fixed(buf, 76)
    }
}

// -- ExecutionPayloadEnvelopesByRange v1 request ----------------------
//
// All fixed, 16B: start_slot(8) + count(8).

pub const EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE_REQ_SIZE: usize = 16;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct ExecutionPayloadEnvelopesByRangeRequestView;

impl ExecutionPayloadEnvelopesByRangeRequestView {
    #[inline]
    pub fn start_slot(buf: &[u8; EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE_REQ_SIZE]) -> u64 {
        u64_le(buf, 0)
    }
    #[inline]
    pub fn count(buf: &[u8; EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE_REQ_SIZE]) -> u64 {
        u64_le(buf, 8)
    }
}

// -- ExecutionPayloadEnvelopesByRoot v1 request -----------------------
//
// List[Root, MAX_REQUEST_PAYLOADS] — contiguous 32B roots.

pub const EXECUTION_PAYLOAD_ENVELOPES_BY_ROOT_REQ_MAX: usize = 32 * MAX_REQUEST_PAYLOADS;

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct ExecutionPayloadEnvelopesByRootRequestView;

impl ExecutionPayloadEnvelopesByRootRequestView {
    #[inline]
    pub fn count(buf: &[u8]) -> usize {
        buf.len() / 32
    }
    #[inline]
    pub fn root(buf: &[u8], i: usize) -> &[u8; 32] {
        fixed(buf, i * 32)
    }
    #[inline]
    pub fn check_size(buf: &[u8]) -> bool {
        buf.len() <= EXECUTION_PAYLOAD_ENVELOPES_BY_ROOT_REQ_MAX && buf.len().is_multiple_of(32)
    }
}

// -- DataColumnSidecar (Gloas) ----------------------------------------
//
// [Modified in Gloas] `signed_block_header`, `kzg_commitments`, and
// `kzg_commitments_inclusion_proof` removed; `slot` + `beacon_block_root`
// added. Variable, fixed part 56B.
//   [0..8)    index (ColumnIndex)
//   [8..12)   offset: column
//   [12..16)  offset: kzg_proofs
//   [16..24)  slot
//   [24..56)  beacon_block_root
//   [56..)    column | kzg_proofs

pub const DATA_COLUMN_SIDECAR_GLOAS_MIN: usize = 56;
pub const DATA_COLUMN_SIDECAR_GLOAS_MAX: usize = DATA_COLUMN_SIDECAR_GLOAS_MIN +
    MAX_BLOB_COMMITMENTS_PER_BLOCK * BYTES_PER_CELL +
    MAX_BLOB_COMMITMENTS_PER_BLOCK * BYTES_PER_KZG_PROOF;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SidecarLayout {
    Fulu,
    Gloas,
}

impl SidecarLayout {
    #[inline]
    pub fn of(buf: &[u8]) -> Option<Self> {
        if buf.len() < DATA_COLUMN_SIDECAR_GLOAS_MIN {
            return None;
        }
        match u32_le(buf, 8) as usize {
            DATA_COLUMN_SIDECAR_MIN if buf.len() >= DATA_COLUMN_SIDECAR_MIN => Some(Self::Fulu),
            DATA_COLUMN_SIDECAR_GLOAS_MIN => Some(Self::Gloas),
            _ => None,
        }
    }

    #[inline]
    pub fn is_gloas(self) -> bool {
        matches!(self, Self::Gloas)
    }
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct DataColumnSidecarGloasView;

impl DataColumnSidecarGloasView {
    #[inline]
    pub fn index(buf: &[u8]) -> u64 {
        u64_le(buf, 0)
    }
    #[inline]
    pub fn slot(buf: &[u8]) -> u64 {
        u64_le(buf, 16)
    }
    #[inline]
    pub fn beacon_block_root(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 24)
    }
    #[inline]
    pub fn column(buf: &[u8]) -> &[u8] {
        &buf[u32_le(buf, 8) as usize..u32_le(buf, 12) as usize]
    }
    #[inline]
    pub fn kzg_proofs(buf: &[u8]) -> &[u8] {
        &buf[u32_le(buf, 12) as usize..]
    }
    #[inline]
    pub fn check_size(buf: &[u8]) -> bool {
        if buf.len() < DATA_COLUMN_SIDECAR_GLOAS_MIN || buf.len() > DATA_COLUMN_SIDECAR_GLOAS_MAX {
            return false;
        }
        let col_off = u32_le(buf, 8) as usize;
        let proof_off = u32_le(buf, 12) as usize;
        col_off == DATA_COLUMN_SIDECAR_GLOAS_MIN && col_off <= proof_off && proof_off <= buf.len()
    }
}

// -- BeaconBlockBody (Gloas) ------------------------------------------
//
// [Modified in Gloas] `execution_payload`, `blob_kzg_commitments`, and
// `execution_requests` removed; `signed_execution_payload_bid`,
// `payload_attestations`, and `parent_execution_requests` added. Fixed part
// `BEACON_BLOCK_BODY_FIXED` (the four post-`sync_aggregate` offset slots are
// unchanged in position).
//   [0..96)    randao_reveal
//   [96..168)  eth1_data (72B)
//   [168..200) graffiti
//   [200..204) offset: proposer_slashings
//   [204..208) offset: attester_slashings
//   [208..212) offset: attestations
//   [212..216) offset: deposits
//   [216..220) offset: voluntary_exits
//   [220..380) sync_aggregate (160B)
//   [380..384) offset: bls_to_execution_changes
//   [384..388) offset: signed_execution_payload_bid
//   [388..392) offset: payload_attestations
//   [392..396) offset: parent_execution_requests

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct BeaconBlockBodyGloasView;

impl BeaconBlockBodyGloasView {
    #[inline]
    pub fn randao_reveal(buf: &[u8]) -> &[u8; 96] {
        fixed(buf, 0)
    }
    #[inline]
    pub fn eth1_data(buf: &[u8]) -> &[u8; 72] {
        fixed(buf, 96)
    }
    #[inline]
    pub fn graffiti(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 168)
    }
    #[inline]
    pub fn proposer_slashings_offset(buf: &[u8]) -> u32 {
        u32_le(buf, 200)
    }
    #[inline]
    pub fn attester_slashings_offset(buf: &[u8]) -> u32 {
        u32_le(buf, 204)
    }
    #[inline]
    pub fn attestations_offset(buf: &[u8]) -> u32 {
        u32_le(buf, 208)
    }
    #[inline]
    pub fn deposits_offset(buf: &[u8]) -> u32 {
        u32_le(buf, 212)
    }
    #[inline]
    pub fn voluntary_exits_offset(buf: &[u8]) -> u32 {
        u32_le(buf, 216)
    }
    #[inline]
    pub fn sync_aggregate(buf: &[u8]) -> &[u8; SYNC_AGGREGATE_SIZE] {
        fixed(buf, BODY_SYNC_AGGREGATE_AT)
    }
    #[inline]
    pub fn bls_to_execution_changes_offset(buf: &[u8]) -> u32 {
        u32_le(buf, BODY_AFTER_SYNC_AGGREGATE)
    }
    #[inline]
    pub fn signed_execution_payload_bid_offset(buf: &[u8]) -> u32 {
        u32_le(buf, BODY_AFTER_SYNC_AGGREGATE + 4)
    }
    #[inline]
    pub fn payload_attestations_offset(buf: &[u8]) -> u32 {
        u32_le(buf, BODY_AFTER_SYNC_AGGREGATE + 8)
    }
    #[inline]
    pub fn parent_execution_requests_offset(buf: &[u8]) -> u32 {
        u32_le(buf, BODY_AFTER_SYNC_AGGREGATE + 12)
    }
}

// -- BeaconBlockBody (Heze) -------------------------------------------
//
// [Modified in Heze:EIP8015] `eth1_data` and `deposits` removed.
//   [0..96)    randao_reveal
//   [96..128)  graffiti
//   [128..132) offset: proposer_slashings
//   [132..136) offset: attester_slashings
//   [136..140) offset: attestations
//   [140..144) offset: voluntary_exits
//   [144..304) sync_aggregate (160B)
//   [304..308) offset: bls_to_execution_changes
//   [308..312) offset: signed_execution_payload_bid
//   [312..316) offset: payload_attestations
//   [316..320) offset: parent_execution_requests

const HEZE_BODY_SYNC_AGGREGATE_AT: usize = 144;
const HEZE_BODY_AFTER_SYNC_AGGREGATE: usize = HEZE_BODY_SYNC_AGGREGATE_AT + SYNC_AGGREGATE_SIZE;
pub const BEACON_BLOCK_BODY_HEZE_FIXED: usize = HEZE_BODY_AFTER_SYNC_AGGREGATE + 4 * 4;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct BeaconBlockBodyHezeView;

impl BeaconBlockBodyHezeView {
    #[inline]
    pub fn graffiti(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 96)
    }
    #[inline]
    pub fn sync_aggregate(buf: &[u8]) -> &[u8; SYNC_AGGREGATE_SIZE] {
        fixed(buf, HEZE_BODY_SYNC_AGGREGATE_AT)
    }

    /// Serialization order: proposer_slashings, attester_slashings,
    /// attestations, voluntary_exits, bls_to_execution_changes,
    /// signed_execution_payload_bid, payload_attestations,
    /// parent_execution_requests.
    pub const VARIABLE_OFFSETS: [usize; 8] = [
        128,
        132,
        136,
        140,
        HEZE_BODY_AFTER_SYNC_AGGREGATE,
        HEZE_BODY_AFTER_SYNC_AGGREGATE + 4,
        HEZE_BODY_AFTER_SYNC_AGGREGATE + 8,
        HEZE_BODY_AFTER_SYNC_AGGREGATE + 12,
    ];
}

// -- AttestationData (inner 128B; reused inside Attestation,
// IndexedAttestation, SingleAttestation, AggregateAndProof)
// -------------------------------
//
//   [0..8)    slot
//   [8..16)   index (always 0 post-Electra)
//   [16..48)  beacon_block_root
//   [48..56)  source.epoch
//   [56..88)  source.root
//   [88..96)  target.epoch
//   [96..128) target.root

pub const ATTESTATION_DATA_SIZE: usize = 128;

#[derive(Clone, Copy)]
pub struct AttestationDataView<'a>(&'a [u8; ATTESTATION_DATA_SIZE]);

impl<'a> AttestationDataView<'a> {
    #[inline]
    pub fn new(buf: &'a [u8; ATTESTATION_DATA_SIZE]) -> Self {
        Self(buf)
    }
    #[inline]
    pub fn as_bytes(self) -> &'a [u8; ATTESTATION_DATA_SIZE] {
        self.0
    }
    #[inline]
    pub fn slot(self) -> u64 {
        u64_le(self.0, 0)
    }
    #[inline]
    pub fn index(self) -> u64 {
        u64_le(self.0, 8)
    }
    #[inline]
    pub fn beacon_block_root(self) -> &'a [u8; 32] {
        fixed(self.0, 16)
    }
    #[inline]
    pub fn source_epoch(self) -> u64 {
        u64_le(self.0, 48)
    }
    #[inline]
    pub fn source_root(self) -> &'a [u8; 32] {
        fixed(self.0, 56)
    }
    #[inline]
    pub fn target_epoch(self) -> u64 {
        u64_le(self.0, 88)
    }
    #[inline]
    pub fn target_root(self) -> &'a [u8; 32] {
        fixed(self.0, 96)
    }
}

// -- BeaconBlockHeader (112B; nested inside SignedBeaconBlockHeader,
// ProposerSlashing, LightClientHeader, DataColumnSidecar) -

pub const BEACON_BLOCK_HEADER_SIZE: usize = 112;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct BeaconBlockHeaderView;

impl BeaconBlockHeaderView {
    #[inline]
    pub fn slot(buf: &[u8; BEACON_BLOCK_HEADER_SIZE]) -> u64 {
        u64_le(buf, 0)
    }
    #[inline]
    pub fn proposer_index(buf: &[u8; BEACON_BLOCK_HEADER_SIZE]) -> u64 {
        u64_le(buf, 8)
    }
    #[inline]
    pub fn parent_root(buf: &[u8; BEACON_BLOCK_HEADER_SIZE]) -> &[u8; 32] {
        fixed(buf, 16)
    }
    #[inline]
    pub fn state_root(buf: &[u8; BEACON_BLOCK_HEADER_SIZE]) -> &[u8; 32] {
        fixed(buf, 48)
    }
    #[inline]
    pub fn body_root(buf: &[u8; BEACON_BLOCK_HEADER_SIZE]) -> &[u8; 32] {
        fixed(buf, 80)
    }
}

// -- Eth1Data (72B; in BeaconBlockBody and BeaconState) ---------------
//   [0..32)   deposit_root
//   [32..40)  deposit_count
//   [40..72)  block_hash

pub const ETH1_DATA_SIZE: usize = 72;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct Eth1DataView;

impl Eth1DataView {
    #[inline]
    pub fn deposit_root(buf: &[u8; ETH1_DATA_SIZE]) -> &[u8; 32] {
        fixed(buf, 0)
    }
    #[inline]
    pub fn deposit_count(buf: &[u8; ETH1_DATA_SIZE]) -> u64 {
        u64_le(buf, 32)
    }
    #[inline]
    pub fn block_hash(buf: &[u8; ETH1_DATA_SIZE]) -> &[u8; 32] {
        fixed(buf, 40)
    }
}

// -- Withdrawal (44B; ExecutionPayload.withdrawals element) -----------
//   [0..8)    index
//   [8..16)   validator_index
//   [16..36)  address
//   [36..44)  amount

pub const WITHDRAWAL_SIZE: usize = 44;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct WithdrawalView;

impl WithdrawalView {
    #[inline]
    pub fn index(buf: &[u8; WITHDRAWAL_SIZE]) -> u64 {
        u64_le(buf, 0)
    }
    #[inline]
    pub fn validator_index(buf: &[u8; WITHDRAWAL_SIZE]) -> u64 {
        u64_le(buf, 8)
    }
    #[inline]
    pub fn address(buf: &[u8; WITHDRAWAL_SIZE]) -> &[u8; 20] {
        fixed(buf, 16)
    }
    #[inline]
    pub fn amount(buf: &[u8; WITHDRAWAL_SIZE]) -> u64 {
        u64_le(buf, 36)
    }
}

// -- SyncAggregate (160B on mainnet; in BeaconBlockBody) --------------
//   [0..64)   sync_committee_bits (Bitvector[SYNC_COMMITTEE_SIZE])
//   [64..160) sync_committee_signature

pub const SYNC_COMMITTEE_BITS_SIZE: usize = SYNC_COMMITTEE_SIZE / 8;
const _: () = assert!(SYNC_COMMITTEE_SIZE.is_multiple_of(8));
pub const SYNC_AGGREGATE_SIZE: usize = SYNC_COMMITTEE_BITS_SIZE + 96;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct SyncAggregateView;

impl SyncAggregateView {
    #[inline]
    pub fn sync_committee_bits(buf: &[u8; SYNC_AGGREGATE_SIZE]) -> &[u8; SYNC_COMMITTEE_BITS_SIZE] {
        fixed(buf, 0)
    }
    #[inline]
    pub fn sync_committee_signature(buf: &[u8; SYNC_AGGREGATE_SIZE]) -> &[u8; 96] {
        fixed(buf, SYNC_COMMITTEE_BITS_SIZE)
    }
}

// -- DepositData (184B; signed by depositor, hashed for deposit root) -
//   [0..48)    pubkey
//   [48..80)   withdrawal_credentials
//   [80..88)   amount
//   [88..184)  signature

pub const DEPOSIT_DATA_SIZE: usize = 184;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct DepositDataView;

impl DepositDataView {
    #[inline]
    pub fn pubkey(buf: &[u8; DEPOSIT_DATA_SIZE]) -> &[u8; 48] {
        fixed(buf, 0)
    }
    #[inline]
    pub fn withdrawal_credentials(buf: &[u8; DEPOSIT_DATA_SIZE]) -> &[u8; 32] {
        fixed(buf, 48)
    }
    #[inline]
    pub fn amount(buf: &[u8; DEPOSIT_DATA_SIZE]) -> u64 {
        u64_le(buf, 80)
    }
    #[inline]
    pub fn signature(buf: &[u8; DEPOSIT_DATA_SIZE]) -> &[u8; 96] {
        fixed(buf, 88)
    }
}

// -- Deposit (1240B; BeaconBlockBody.deposits element) ----------------
// proof: Vector[Bytes32, DEPOSIT_CONTRACT_TREE_DEPTH+1] = 33 * 32 = 1056B
// data : DepositData (184B)
//   [0..1056)    proof
//   [1056..1240) data

pub const DEPOSIT_SIZE: usize = 1240;
pub const DEPOSIT_PROOF_SIZE: usize = 1056;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct DepositView;

impl DepositView {
    #[inline]
    pub fn proof(buf: &[u8; DEPOSIT_SIZE]) -> &[u8; DEPOSIT_PROOF_SIZE] {
        fixed(buf, 0)
    }
    #[inline]
    pub fn data(buf: &[u8; DEPOSIT_SIZE]) -> &[u8; DEPOSIT_DATA_SIZE] {
        fixed(buf, DEPOSIT_PROOF_SIZE)
    }
}

// -- ExecutionRequests (Fulu) -----------------------------------------
//
// Variable. Three bounded Lists of fixed-size elements, so the fixed part
// is the 12B offset table:
//   [0..4)   offset: deposits (== 12)
//   [4..8)   offset: withdrawals
//   [8..12)  offset: consolidations

pub const EXECUTION_REQUESTS_FULU_FIXED: usize = 12;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct ExecutionRequestsFuluView;

impl ExecutionRequestsFuluView {
    pub fn check_canonical(buf: &[u8]) -> bool {
        const OFFSETS: [usize; 3] = [0, 4, 8];
        buf.len() >= EXECUTION_REQUESTS_FULU_FIXED &&
            offsets_ok(buf, &OFFSETS, EXECUTION_REQUESTS_FULU_FIXED) &&
            fixed_list_ok(
                variable_field(buf, &OFFSETS, 0),
                DEPOSIT_REQUEST_SIZE,
                MAX_DEPOSIT_REQUESTS_PER_PAYLOAD,
            ) &&
            fixed_list_ok(
                variable_field(buf, &OFFSETS, 1),
                WITHDRAWAL_REQUEST_SIZE,
                MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD,
            ) &&
            fixed_list_ok(
                variable_field(buf, &OFFSETS, 2),
                CONSOLIDATION_REQUEST_SIZE,
                MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD,
            )
    }
}

// -- DepositRequest (192B; ExecutionRequests.deposits element) --------
//   [0..48)    pubkey
//   [48..80)   withdrawal_credentials
//   [80..88)   amount
//   [88..184)  signature
//   [184..192) index

pub const DEPOSIT_REQUEST_SIZE: usize = 192;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct DepositRequestView;

impl DepositRequestView {
    #[inline]
    pub fn pubkey(buf: &[u8; DEPOSIT_REQUEST_SIZE]) -> &[u8; 48] {
        fixed(buf, 0)
    }
    #[inline]
    pub fn withdrawal_credentials(buf: &[u8; DEPOSIT_REQUEST_SIZE]) -> &[u8; 32] {
        fixed(buf, 48)
    }
    #[inline]
    pub fn amount(buf: &[u8; DEPOSIT_REQUEST_SIZE]) -> u64 {
        u64_le(buf, 80)
    }
    #[inline]
    pub fn signature(buf: &[u8; DEPOSIT_REQUEST_SIZE]) -> &[u8; 96] {
        fixed(buf, 88)
    }
    #[inline]
    pub fn index(buf: &[u8; DEPOSIT_REQUEST_SIZE]) -> u64 {
        u64_le(buf, 184)
    }
}

// -- WithdrawalRequest (76B; ExecutionRequests.withdrawals element) ---
//   [0..20)    source_address
//   [20..68)   validator_pubkey
//   [68..76)   amount

pub const WITHDRAWAL_REQUEST_SIZE: usize = 76;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct WithdrawalRequestView;

impl WithdrawalRequestView {
    #[inline]
    pub fn source_address(buf: &[u8; WITHDRAWAL_REQUEST_SIZE]) -> &[u8; 20] {
        fixed(buf, 0)
    }
    #[inline]
    pub fn validator_pubkey(buf: &[u8; WITHDRAWAL_REQUEST_SIZE]) -> &[u8; 48] {
        fixed(buf, 20)
    }
    #[inline]
    pub fn amount(buf: &[u8; WITHDRAWAL_REQUEST_SIZE]) -> u64 {
        u64_le(buf, 68)
    }
}

// -- ConsolidationRequest (116B; ExecutionRequests.consolidations element)
//   [0..20)    source_address
//   [20..68)   source_pubkey
//   [68..116)  target_pubkey

pub const CONSOLIDATION_REQUEST_SIZE: usize = 116;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct ConsolidationRequestView;

impl ConsolidationRequestView {
    #[inline]
    pub fn source_address(buf: &[u8; CONSOLIDATION_REQUEST_SIZE]) -> &[u8; 20] {
        fixed(buf, 0)
    }
    #[inline]
    pub fn source_pubkey(buf: &[u8; CONSOLIDATION_REQUEST_SIZE]) -> &[u8; 48] {
        fixed(buf, 20)
    }
    #[inline]
    pub fn target_pubkey(buf: &[u8; CONSOLIDATION_REQUEST_SIZE]) -> &[u8; 48] {
        fixed(buf, 68)
    }
}

// -- BuilderDepositRequest (Gloas ExecutionRequests element) ----------
//
// All fixed, 184B.
//   [0..48)    pubkey
//   [48..80)   withdrawal_credentials
//   [80..88)   amount
//   [88..184)  signature

pub const BUILDER_DEPOSIT_REQUEST_SIZE: usize = 184;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct BuilderDepositRequestView;

impl BuilderDepositRequestView {
    #[inline]
    pub fn pubkey(buf: &[u8; BUILDER_DEPOSIT_REQUEST_SIZE]) -> &[u8; 48] {
        fixed(buf, 0)
    }
    #[inline]
    pub fn withdrawal_credentials(buf: &[u8; BUILDER_DEPOSIT_REQUEST_SIZE]) -> &[u8; 32] {
        fixed(buf, 48)
    }
    #[inline]
    pub fn amount(buf: &[u8; BUILDER_DEPOSIT_REQUEST_SIZE]) -> u64 {
        u64_le(buf, 80)
    }
    #[inline]
    pub fn signature(buf: &[u8; BUILDER_DEPOSIT_REQUEST_SIZE]) -> &[u8; 96] {
        fixed(buf, 88)
    }
}

// -- BuilderExitRequest (Gloas ExecutionRequests element) -------------
//
// All fixed, 68B.
//   [0..20)   source_address
//   [20..68)  pubkey

pub const BUILDER_EXIT_REQUEST_SIZE: usize = 68;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct BuilderExitRequestView;

impl BuilderExitRequestView {
    #[inline]
    pub fn source_address(buf: &[u8; BUILDER_EXIT_REQUEST_SIZE]) -> &[u8; 20] {
        fixed(buf, 0)
    }
    #[inline]
    pub fn pubkey(buf: &[u8; BUILDER_EXIT_REQUEST_SIZE]) -> &[u8; 48] {
        fixed(buf, 20)
    }
}

// -- ValidatorPQRegistrationRequest (Heze ExecutionRequests element) --
//
// All fixed, 150B.
//   [0..20)    source_address
//   [20..68)   validator_pubkey
//   [68..148)  pq_data: leanXMSS pubkey (40) ++ 40 RANDAO bytes
//   [148..150) sweep_threshold

pub const XMSS_PUBKEY_SIZE: usize = 40;
pub const PQ_RANDAO_SIZE: usize = 40;
pub const VALIDATOR_PQ_DATA_SIZE: usize = XMSS_PUBKEY_SIZE + PQ_RANDAO_SIZE;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatorPqData {
    pub xmss_pubkey: [u8; XMSS_PUBKEY_SIZE],
    pub randao: [u8; PQ_RANDAO_SIZE],
}

impl ValidatorPqData {
    pub const ZERO: Self = Self { xmss_pubkey: [0; XMSS_PUBKEY_SIZE], randao: [0; PQ_RANDAO_SIZE] };

    /// The SSZ `Bytes80`.
    pub fn to_bytes(&self) -> [u8; VALIDATOR_PQ_DATA_SIZE] {
        let mut bytes = [0; VALIDATOR_PQ_DATA_SIZE];
        let (xmss_pubkey, randao) = bytes.split_at_mut(XMSS_PUBKEY_SIZE);
        xmss_pubkey.copy_from_slice(&self.xmss_pubkey);
        randao.copy_from_slice(&self.randao);
        bytes
    }
}
pub const VALIDATOR_PQ_REGISTRATION_REQUEST_SIZE: usize = 20 + 48 + VALIDATOR_PQ_DATA_SIZE + 2;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct ValidatorPqRegistrationRequestView;

impl ValidatorPqRegistrationRequestView {
    #[inline]
    pub fn source_address(buf: &[u8; VALIDATOR_PQ_REGISTRATION_REQUEST_SIZE]) -> &[u8; 20] {
        fixed(buf, 0)
    }
    #[inline]
    pub fn validator_pubkey(buf: &[u8; VALIDATOR_PQ_REGISTRATION_REQUEST_SIZE]) -> &[u8; 48] {
        fixed(buf, 20)
    }
    #[inline]
    pub fn pq_data(buf: &[u8; VALIDATOR_PQ_REGISTRATION_REQUEST_SIZE]) -> ValidatorPqData {
        ValidatorPqData { xmss_pubkey: *fixed(buf, 68), randao: *fixed(buf, 68 + XMSS_PUBKEY_SIZE) }
    }
    /// A `pq_data` of 32 zero bytes and a BLS public key consolidates into
    /// the validator holding that key.
    #[inline]
    pub fn consolidation_target(
        buf: &[u8; VALIDATOR_PQ_REGISTRATION_REQUEST_SIZE],
    ) -> Option<&[u8; 48]> {
        (*fixed::<32>(buf, 68) == [0; 32]).then(|| fixed(buf, 68 + 32))
    }
    #[inline]
    pub fn sweep_threshold(buf: &[u8; VALIDATOR_PQ_REGISTRATION_REQUEST_SIZE]) -> u16 {
        u16::from_le_bytes(*fixed(buf, 68 + VALIDATOR_PQ_DATA_SIZE))
    }
}

// -- BuilderPQRegistrationRequest (Heze ExecutionRequests element) ----
//
// All fixed, 108B.
//   [0..20)    source_address
//   [20..68)   builder_pubkey
//   [68..108)  pq_data: leanXMSS pubkey

pub const BUILDER_PQ_DATA_SIZE: usize = XMSS_PUBKEY_SIZE;
pub const BUILDER_PQ_REGISTRATION_REQUEST_SIZE: usize = 20 + 48 + BUILDER_PQ_DATA_SIZE;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct BuilderPqRegistrationRequestView;

impl BuilderPqRegistrationRequestView {
    #[inline]
    pub fn source_address(buf: &[u8; BUILDER_PQ_REGISTRATION_REQUEST_SIZE]) -> &[u8; 20] {
        fixed(buf, 0)
    }
    #[inline]
    pub fn builder_pubkey(buf: &[u8; BUILDER_PQ_REGISTRATION_REQUEST_SIZE]) -> &[u8; 48] {
        fixed(buf, 20)
    }
    #[inline]
    pub fn pq_data(
        buf: &[u8; BUILDER_PQ_REGISTRATION_REQUEST_SIZE],
    ) -> &[u8; BUILDER_PQ_DATA_SIZE] {
        fixed(buf, 68)
    }
}

// -- ExecutionPayload (variable; in BeaconBlockBody.execution_payload) -
//
// Fixed part 528B; trailing variable region holds extra_data, transactions,
// withdrawals (each pointed to by a u32 offset in the fixed part).
//   [0..32)    parent_hash
//   [32..52)   fee_recipient
//   [52..84)   state_root
//   [84..116)  receipts_root
//   [116..372) logs_bloom (256B)
//   [372..404) prev_randao
//   [404..412) block_number
//   [412..420) gas_limit
//   [420..428) gas_used
//   [428..436) timestamp
//   [436..440) offset to extra_data
//   [440..472) base_fee_per_gas (Bytes32 LE)
//   [472..504) block_hash
//   [504..508) offset to transactions
//   [508..512) offset to withdrawals
//   [512..520) blob_gas_used
//   [520..528) excess_blob_gas
//   [528..)    extra_data | transactions | withdrawals
//
// Gloas appends to the fixed part (EIP-7928 / EIP-7843):
//   [528..532) offset to block_access_list
//   [532..540) slot_number
//   [540..)    extra_data | transactions | withdrawals | block_access_list

pub const EXECUTION_PAYLOAD_FIXED: usize = 528;
pub const EXECUTION_PAYLOAD_FIXED_GLOAS: usize = 540;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct ExecutionPayloadView;

impl ExecutionPayloadView {
    #[inline]
    pub fn parent_hash(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 0)
    }
    #[inline]
    pub fn fee_recipient(buf: &[u8]) -> &[u8; 20] {
        fixed(buf, 32)
    }
    #[inline]
    pub fn state_root(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 52)
    }
    #[inline]
    pub fn receipts_root(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 84)
    }
    #[inline]
    pub fn logs_bloom(buf: &[u8]) -> &[u8; 256] {
        fixed(buf, 116)
    }
    #[inline]
    pub fn prev_randao(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 372)
    }
    #[inline]
    pub fn block_number(buf: &[u8]) -> u64 {
        u64_le(buf, 404)
    }
    #[inline]
    pub fn gas_limit(buf: &[u8]) -> u64 {
        u64_le(buf, 412)
    }
    #[inline]
    pub fn gas_used(buf: &[u8]) -> u64 {
        u64_le(buf, 420)
    }
    #[inline]
    pub fn timestamp(buf: &[u8]) -> u64 {
        u64_le(buf, 428)
    }
    #[inline]
    pub fn extra_data_offset(buf: &[u8]) -> u32 {
        u32_le(buf, 436)
    }
    #[inline]
    pub fn base_fee_per_gas(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 440)
    }
    #[inline]
    pub fn block_hash(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 472)
    }
    #[inline]
    pub fn transactions_offset(buf: &[u8]) -> u32 {
        u32_le(buf, 504)
    }
    #[inline]
    pub fn withdrawals_offset(buf: &[u8]) -> u32 {
        u32_le(buf, 508)
    }

    /// Empty when the offset table is out of order or out of bounds.
    pub fn extra_data(buf: &[u8]) -> &[u8] {
        Self::bounded(buf, Self::extra_data_offset(buf), Self::transactions_offset(buf))
    }

    pub fn transactions(buf: &[u8]) -> &[u8] {
        Self::bounded(buf, Self::transactions_offset(buf), Self::withdrawals_offset(buf))
    }

    pub fn transaction_count(buf: &[u8]) -> usize {
        variable_containers(Self::transactions(buf)).count()
    }

    pub fn withdrawals(buf: &[u8]) -> &[u8] {
        Self::bounded(buf, Self::withdrawals_offset(buf), buf.len() as u32)
    }

    fn bounded(buf: &[u8], start: u32, end: u32) -> &[u8] {
        let (start, end) = (start as usize, end as usize);
        if start <= end && end <= buf.len() { &buf[start..end] } else { &[] }
    }

    pub fn check_canonical(buf: &[u8]) -> bool {
        const OFFSETS: [usize; 3] = [436, 504, 508];
        if buf.len() < EXECUTION_PAYLOAD_FIXED ||
            !offsets_ok(buf, &OFFSETS, EXECUTION_PAYLOAD_FIXED)
        {
            return false;
        }
        variable_field(buf, &OFFSETS, 0).len() <= MAX_EXTRA_DATA_BYTES &&
            variable_list_ok(
                variable_field(buf, &OFFSETS, 1),
                MAX_TRANSACTIONS_PER_PAYLOAD,
                |tx| tx.len() <= MAX_BYTES_PER_TRANSACTION,
            ) &&
            fixed_list_ok(
                variable_field(buf, &OFFSETS, 2),
                WITHDRAWAL_SIZE,
                MAX_WITHDRAWALS_PER_PAYLOAD,
            )
    }
    #[inline]
    pub fn block_access_list_offset(buf: &[u8]) -> u32 {
        u32_le(buf, 528)
    }
    pub fn check_canonical_gloas(buf: &[u8]) -> bool {
        const OFFSETS: [usize; 4] = [436, 504, 508, 528];
        buf.len() >= EXECUTION_PAYLOAD_FIXED_GLOAS &&
            offsets_ok(buf, &OFFSETS, EXECUTION_PAYLOAD_FIXED_GLOAS) &&
            variable_field(buf, &OFFSETS, 0).len() <= MAX_EXTRA_DATA_BYTES &&
            variable_list_ok(variable_field(buf, &OFFSETS, 1), usize::MAX, |tx| !tx.is_empty()) &&
            fixed_list_ok(
                variable_field(buf, &OFFSETS, 2),
                WITHDRAWAL_SIZE,
                MAX_WITHDRAWALS_PER_PAYLOAD,
            )
    }
    #[inline]
    pub fn slot_number(buf: &[u8]) -> u64 {
        u64_le(buf, 532)
    }
    #[inline]
    pub fn blob_gas_used(buf: &[u8]) -> u64 {
        u64_le(buf, 512)
    }
    #[inline]
    pub fn excess_blob_gas(buf: &[u8]) -> u64 {
        u64_le(buf, 520)
    }
}

// -- ExecutionPayloadHeader (Electra / Fulu) ----------------------------
//
// Fixed part `EXECUTION_PAYLOAD_HEADER_FIXED`; extra_data follows it.
// `ExecutionPayload`'s layout up to [504), then:
//   [504..536) transactions_root
//   [536..568) withdrawals_root
//   [568..576) blob_gas_used
//   [576..584) excess_blob_gas

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct ExecutionPayloadHeaderFuluView;

impl ExecutionPayloadHeaderFuluView {
    #[inline]
    pub fn parent_hash(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 0)
    }
    #[inline]
    pub fn fee_recipient(buf: &[u8]) -> &[u8; 20] {
        fixed(buf, 32)
    }
    #[inline]
    pub fn prev_randao(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 372)
    }
    #[inline]
    pub fn block_number(buf: &[u8]) -> u64 {
        u64_le(buf, 404)
    }
    #[inline]
    pub fn gas_limit(buf: &[u8]) -> u64 {
        u64_le(buf, 412)
    }
    #[inline]
    pub fn timestamp(buf: &[u8]) -> u64 {
        u64_le(buf, 428)
    }
    #[inline]
    pub fn block_hash(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 472)
    }
    #[inline]
    pub fn transactions_root(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 504)
    }
    #[inline]
    pub fn withdrawals_root(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 536)
    }
    #[inline]
    pub fn extra_data(buf: &[u8]) -> &[u8] {
        &buf[EXECUTION_PAYLOAD_HEADER_FIXED..]
    }

    pub fn check_canonical(buf: &[u8]) -> bool {
        buf.len() >= EXECUTION_PAYLOAD_HEADER_FIXED &&
            buf.len() <= EXECUTION_PAYLOAD_HEADER_FIXED + MAX_EXTRA_DATA_BYTES &&
            offsets_ok(buf, &[436], EXECUTION_PAYLOAD_HEADER_FIXED)
    }
}

// -- BuilderBid (builder-specs, Electra / Fulu) -------------------------
//
// Fixed part 92B:
//   [0..4)    offset: header
//   [4..8)    offset: blob_kzg_commitments
//   [8..12)   offset: execution_requests
//   [12..44)  value (uint256)
//   [44..92)  pubkey

pub const BUILDER_BID_FULU_FIXED: usize = 92;

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct BuilderBidFuluView;

impl BuilderBidFuluView {
    const OFFSETS: [usize; 3] = [0, 4, 8];

    #[inline]
    pub fn header(buf: &[u8]) -> &[u8] {
        variable_field(buf, &Self::OFFSETS, 0)
    }
    #[inline]
    pub fn blob_kzg_commitments(buf: &[u8]) -> &[u8] {
        variable_field(buf, &Self::OFFSETS, 1)
    }
    #[inline]
    pub fn execution_requests(buf: &[u8]) -> &[u8] {
        variable_field(buf, &Self::OFFSETS, 2)
    }
    #[inline]
    pub fn value(buf: &[u8]) -> &[u8; 32] {
        fixed(buf, 12)
    }
    #[inline]
    pub fn pubkey(buf: &[u8]) -> &[u8; 48] {
        fixed(buf, 44)
    }

    pub fn check_canonical(buf: &[u8]) -> bool {
        buf.len() >= BUILDER_BID_FULU_FIXED &&
            offsets_ok(buf, &Self::OFFSETS, BUILDER_BID_FULU_FIXED) &&
            ExecutionPayloadHeaderFuluView::check_canonical(Self::header(buf)) &&
            fixed_list_ok(
                Self::blob_kzg_commitments(buf),
                BYTES_PER_KZG_COMMITMENT,
                MAX_BLOB_COMMITMENTS_PER_BLOCK,
            ) &&
            ExecutionRequestsFuluView::check_canonical(Self::execution_requests(buf))
    }
}

// -- SignedBuilderBid -------------------------------------------------
//
// Variable. { message: BuilderBid(var), signature(96) }.
// Fixed part 100B: offset(4) + signature(96); message body at [100..).

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
#[repr(C)]
pub struct SignedBuilderBidFuluView;

impl SignedBuilderBidFuluView {
    #[inline]
    pub fn signature(buf: &[u8]) -> &[u8; 96] {
        fixed(buf, 4)
    }
    #[inline]
    pub fn message(buf: &[u8]) -> &[u8] {
        &buf[100..]
    }

    pub fn check_canonical(buf: &[u8]) -> bool {
        buf.len() >= 100 &&
            u32_le(buf, 0) as usize == 100 &&
            BuilderBidFuluView::check_canonical(Self::message(buf))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gloas_payload_with_transactions(transactions: &[&[u8]]) -> Vec<u8> {
        let table_len = 4 * transactions.len();
        let mut list = Vec::new();
        let mut offset = table_len;
        for tx in transactions {
            list.extend_from_slice(&(offset as u32).to_le_bytes());
            offset += tx.len();
        }
        for tx in transactions {
            list.extend_from_slice(tx);
        }

        let mut buf = vec![0u8; EXECUTION_PAYLOAD_FIXED_GLOAS];
        let transactions_end = (EXECUTION_PAYLOAD_FIXED_GLOAS + list.len()) as u32;
        buf[436..440].copy_from_slice(&(EXECUTION_PAYLOAD_FIXED_GLOAS as u32).to_le_bytes());
        buf[504..508].copy_from_slice(&(EXECUTION_PAYLOAD_FIXED_GLOAS as u32).to_le_bytes());
        buf[508..512].copy_from_slice(&transactions_end.to_le_bytes());
        buf[528..532].copy_from_slice(&transactions_end.to_le_bytes());
        buf.extend_from_slice(&list);
        buf
    }

    #[test]
    fn gloas_payload_rejects_an_empty_transaction() {
        assert!(ExecutionPayloadView::check_canonical_gloas(&gloas_payload_with_transactions(&[])));
        assert!(ExecutionPayloadView::check_canonical_gloas(&gloas_payload_with_transactions(&[
            &[0x02, 0x01],
            &[0x01]
        ])));
        assert!(!ExecutionPayloadView::check_canonical_gloas(&gloas_payload_with_transactions(&[
            &[0x02, 0x01],
            &[]
        ])));
    }

    fn attester_slashing(att1_indices: usize, att2_indices: usize) -> Vec<u8> {
        let off2 = 236 + att1_indices * 8;
        let mut buf = vec![0u8; off2 + 228 + att2_indices * 8];
        buf[0..4].copy_from_slice(&8u32.to_le_bytes());
        buf[4..8].copy_from_slice(&(off2 as u32).to_le_bytes());
        buf[8..12].copy_from_slice(&228u32.to_le_bytes());
        buf[off2..off2 + 4].copy_from_slice(&228u32.to_le_bytes());
        buf
    }

    #[test]
    fn attester_slashing_caps_each_indexed_attestation() {
        let max = MAX_ATTESTING_INDICES;
        assert!(AttesterSlashingView::check_size(&attester_slashing(max, max)));
        assert!(!AttesterSlashingView::check_size(&attester_slashing(max + 1, 0)));
        assert!(!AttesterSlashingView::check_size(&attester_slashing(0, max + 1)));
    }

    #[test]
    fn payload_attestation_rejects_non_canonical_bools() {
        let mut pa = [0u8; PAYLOAD_ATTESTATION_SIZE];
        let present = PTC_AGGREGATION_BITS_SIZE + 40;
        let blob_data_available = present + 1;
        pa[present] = 1;
        pa[blob_data_available] = 1;
        assert!(PayloadAttestationView::check_canonical(&pa));
        pa[present] = 2;
        assert!(!PayloadAttestationView::check_canonical(&pa));
        pa[present] = 0;
        pa[blob_data_available] = 2;
        assert!(!PayloadAttestationView::check_canonical(&pa));
    }
}

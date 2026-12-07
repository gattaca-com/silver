use flux::type_hash_derive::TypeHash;
use flux_profiler::timed;

use super::{
    PayloadRoots, hash_attestation, hash_attester_slashing, hash_execution_payload_header_fulu,
    hash_execution_payload_with_roots, hash_execution_requests_fulu,
};
use crate::{
    body_offsets::{BodyFork, BodyOffsets},
    merkle::{
        B256, FixedContainer, MerkleStack, ZERO_HASH, hash_concat, hash_fixed_bytes, hash_list,
        hash_variable_list, merkleize, uint64_chunk,
    },
    progressive::ProgressiveContainer,
    ssz_hash_gloas::gloas_body_field_roots,
    ssz_view::{
        BeaconBlockBodyGloasView, BeaconBlockBodyHezeView, DepositView,
        ExecutionPayloadHeaderFuluView, ProposerSlashingView, SYNC_COMMITTEE_BITS_SIZE,
        SignedBlsToExecutionChangeView, SignedVoluntaryExitView,
    },
};

#[timed]
pub fn hash_eth1_data_bytes(data: &[u8]) -> B256 {
    let deposit_root: B256 = data[0..32].try_into().unwrap();
    let deposit_count = u64::from_le_bytes(data[32..40].try_into().unwrap());
    let block_hash: B256 = data[40..72].try_into().unwrap();
    let chunks = [deposit_root, uint64_chunk(deposit_count), block_hash];
    merkleize(&chunks)
}

#[timed]
pub fn hash_sync_aggregate(data: &[u8]) -> B256 {
    let (bits, signature) = data.split_at(SYNC_COMMITTEE_BITS_SIZE);
    let bits_hash = hash_fixed_bytes(bits);
    let sig_hash = hash_fixed_bytes(signature);
    hash_concat(&bits_hash, &sig_hash)
}

pub fn hash_tree_root_body(body: &[u8], is_gloas: bool) -> B256 {
    if is_gloas {
        BeaconBlockBodyGloasView::hash_tree_root(body)
    } else {
        hash_tree_root_body_fulu(body)
    }
}

/// Compute hash_tree_root of a fulu BeaconBlockBody from raw SSZ bytes.
/// 13 fields → 16 leaves. Zero when a fixed prefix is missing.
pub fn hash_tree_root_body_fulu(body: &[u8]) -> B256 {
    BodyOffsets::new(body, BodyFork::Fulu)
        .map_or(ZERO_HASH, |offsets| hash_tree_root_body_fulu_with_roots(&offsets).0)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
pub enum BlockFork {
    Fulu { payload_roots: PayloadRoots },
    FuluBlinded,
    Gloas,
    Heze,
}

impl BlockFork {
    pub fn since_gloas(self) -> bool {
        matches!(self, Self::Gloas | Self::Heze)
    }

    pub fn body_fork(self) -> BodyFork {
        match self {
            Self::Fulu { .. } => BodyFork::Fulu,
            Self::FuluBlinded => BodyFork::FuluBlinded,
            Self::Gloas => BodyFork::Gloas,
            Self::Heze => BodyFork::Heze,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
pub struct HashedBody {
    pub root: B256,
    pub fork: BlockFork,
}

impl HashedBody {
    pub fn of(offsets: &BodyOffsets<'_>) -> Self {
        match offsets.fork() {
            BodyFork::Heze => Self {
                root: BeaconBlockBodyHezeView::progressive_root(&gloas_body_field_roots(offsets)),
                fork: BlockFork::Heze,
            },
            BodyFork::Gloas => Self {
                root: BeaconBlockBodyGloasView::progressive_root(&gloas_body_field_roots(offsets)),
                fork: BlockFork::Gloas,
            },
            BodyFork::Fulu => {
                let (root, payload_roots) = hash_tree_root_body_fulu_with_roots(offsets);
                Self { root, fork: BlockFork::Fulu { payload_roots } }
            }
            BodyFork::FuluBlinded => Self {
                root: hash_tree_root_body_fulu_with_roots(offsets).0,
                fork: BlockFork::FuluBlinded,
            },
        }
    }
}

#[timed]
pub fn hash_tree_root_body_fulu_with_roots(offsets: &BodyOffsets<'_>) -> (B256, PayloadRoots) {
    let roots = field_roots(offsets);
    (merkleize(&roots.fields), roots.payload)
}

/// Generate the `kzg_commitments_inclusion_proof` carried by a
/// `DataColumnSidecar`: the 4-node Merkle branch proving the block's
/// `blob_kzg_commitments` list root (field 11 of the 13-field → 16-leaf
/// `BeaconBlockBody` tree) sits under `body_root`. Generates the inclusion
/// branch the data-column-sidecar verifier checks.
///
/// All-zero bytes when a fixed prefix is missing (mirrors
/// `hash_tree_root_body_fulu`'s fallback).
#[timed]
pub fn kzg_commitments_inclusion_proof(body: &[u8]) -> [u8; 128] {
    body_root_and_commitments_proof(body).1
}

/// Both from one pass over the field roots, which hash the whole payload.
#[timed]
pub fn body_root_and_commitments_proof(body: &[u8]) -> (B256, [u8; 128]) {
    let Ok(offsets) = BodyOffsets::new(body, BodyFork::Fulu) else {
        return (ZERO_HASH, [0u8; 128]);
    };
    let roots = field_roots(&offsets);

    // The 16 leaves of the body tree (13 fields + 3 zero-padding).
    let mut layer = [ZERO_HASH; 16];
    layer[..13].copy_from_slice(&roots.fields);

    // Walk up the 4 levels, recording the sibling on leaf 11's path.
    let mut proof = [0u8; 128];
    let mut idx = 11usize;
    let mut width = 16usize;
    for level in 0..4 {
        proof[level * 32..level * 32 + 32].copy_from_slice(&layer[idx ^ 1]);
        let half = width / 2;
        for i in 0..half {
            layer[i] = hash_concat(&layer[2 * i], &layer[2 * i + 1]);
        }
        idx >>= 1;
        width = half;
    }
    (layer[0], proof)
}

/// The 13 field roots of a fulu `BeaconBlockBody`, in field order (`None` below
/// the fixed prefix size). Shared by `hash_tree_root_body_fulu` (merkleized to
/// `body_root`) and `kzg_commitments_inclusion_proof` (Merkle branch from field
/// 11), so the layout is defined once.
struct BodyFieldRoots {
    fields: [B256; 13],
    payload: PayloadRoots,
}

fn field_roots(body_offsets: &BodyOffsets<'_>) -> BodyFieldRoots {
    debug_assert_ne!(body_offsets.fork(), BodyFork::Gloas);
    let fixed = body_offsets.fixed();

    let randao = hash_fixed_bytes(&fixed[0..96]);
    let eth1 = hash_eth1_data_bytes(&fixed[96..168]);
    let graffiti: B256 = fixed[168..200].try_into().unwrap();
    let sync_agg = hash_sync_aggregate(body_offsets.sync_aggregate());

    fn or_empty(field: Option<&[u8]>) -> &[u8] {
        field.unwrap_or(&[])
    }
    let proposer_slashings = ProposerSlashingView::hash_list(
        MerkleStack::new(16),
        or_empty(body_offsets.proposer_slashings()),
    );
    let attester_slashings = hash_variable_list(
        MerkleStack::new(1),
        or_empty(body_offsets.attester_slashings()),
        hash_attester_slashing,
    );
    let attestations = hash_variable_list(
        MerkleStack::new(8),
        or_empty(body_offsets.attestations()),
        hash_attestation,
    );
    let deposits = DepositView::hash_list(MerkleStack::new(16), or_empty(body_offsets.deposits()));
    let voluntary_exits = SignedVoluntaryExitView::hash_list(
        MerkleStack::new(16),
        or_empty(body_offsets.voluntary_exits()),
    );
    let (execution_payload, payload) = match body_offsets.fork() {
        BodyFork::FuluBlinded => {
            let header = body_offsets.payload_header();
            let roots = PayloadRoots {
                transactions: *ExecutionPayloadHeaderFuluView::transactions_root(header),
                withdrawals: *ExecutionPayloadHeaderFuluView::withdrawals_root(header),
            };
            (hash_execution_payload_header_fulu(header), roots)
        }
        _ => hash_execution_payload_with_roots(body_offsets.payload()),
    };
    let bls_changes = SignedBlsToExecutionChangeView::hash_list(
        MerkleStack::new(16),
        or_empty(body_offsets.bls_changes()),
    );
    let blob_commitments = hash_list(
        MerkleStack::new(4096),
        body_offsets.blob_commitments_fulu().chunks_exact(48).map(hash_fixed_bytes),
    );
    let execution_requests = hash_execution_requests_fulu(body_offsets.execution_requests());

    let fields = [
        randao,
        eth1,
        graffiti,
        proposer_slashings,
        attester_slashings,
        attestations,
        deposits,
        voluntary_exits,
        sync_agg,
        execution_payload,
        bls_changes,
        blob_commitments,
        execution_requests,
    ];
    BodyFieldRoots { fields, payload }
}

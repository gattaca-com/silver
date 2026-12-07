use flux_profiler::timed;

use crate::{
    body_offsets::{BodyFork, BodyOffsets},
    merkle::{B256, FixedContainer, ZERO_HASH, hash_fixed_bytes, hash_variable_list},
    progressive::{
        ProgressiveContainer, ProgressiveHasher, packed_active_fields,
        packed_active_fields_with_gaps,
    },
    ssz_hash::{hash_eth1_data_bytes, hash_sync_aggregate},
    ssz_hash_gloas::ExecutionRequestsView,
    ssz_view::{
        AttestationView, AttesterSlashingView, BYTES_PER_KZG_COMMITMENT, BeaconBlockBodyGloasView,
        BeaconBlockBodyHezeView, DEPOSIT_SIZE, DepositView, ExecutionPayloadBidView,
        MAX_BLOB_COMMITMENTS_PER_BLOCK, PAYLOAD_ATTESTATION_SIZE, PROPOSER_SLASHING_SIZE,
        PayloadAttestationView, ProposerSlashingView, SIGNED_BLS_CHANGE_SIZE,
        SIGNED_EXECUTION_PAYLOAD_BID_MIN, SIGNED_VOLUNTARY_EXIT_SIZE,
        SignedBlsToExecutionChangeView, SignedExecutionPayloadBidView, SignedVoluntaryExitView,
        fixed_list_ok, variable_list_ok,
    },
};

impl ProgressiveContainer for BeaconBlockBodyGloasView {
    const ACTIVE_FIELDS: B256 = packed_active_fields(13);
}

impl BeaconBlockBodyGloasView {
    pub fn check_canonical(body: &[u8]) -> bool {
        gloas_body_canonical(body, BodyFork::Gloas)
    }

    #[timed]
    pub fn hash_tree_root(body: &[u8]) -> B256 {
        BodyOffsets::new(body, BodyFork::Gloas)
            .map_or(ZERO_HASH, |offsets| gloas_body_root(&offsets))
    }
}

impl ProgressiveContainer for BeaconBlockBodyHezeView {
    const ACTIVE_FIELDS: B256 = packed_active_fields_with_gaps(13, &[1, 6]);
}

impl BeaconBlockBodyHezeView {
    pub fn check_canonical(body: &[u8]) -> bool {
        gloas_body_canonical(body, BodyFork::Heze)
    }

    #[timed]
    pub fn hash_tree_root(body: &[u8]) -> B256 {
        BodyOffsets::new(body, BodyFork::Heze)
            .map_or(ZERO_HASH, |offsets| gloas_body_root(&offsets))
    }
}

/// A Gloas or Heze body; Heze has no `deposits`.
fn gloas_body_canonical(body: &[u8], fork: BodyFork) -> bool {
    const UNCAPPED: usize = usize::MAX;
    let Ok(offsets) = BodyOffsets::new(body, fork) else {
        return false;
    };
    let bid = or_empty(offsets.signed_bid());
    let payload_attestations = or_empty(offsets.payload_attestations());
    offsets.offsets_canonical() &&
        fixed_list_ok(or_empty(offsets.proposer_slashings()), PROPOSER_SLASHING_SIZE, UNCAPPED) &&
        variable_list_ok(
            or_empty(offsets.attester_slashings()),
            UNCAPPED,
            AttesterSlashingView::check_size,
        ) &&
        variable_list_ok(
            or_empty(offsets.attestations()),
            UNCAPPED,
            AttestationView::check_canonical,
        ) &&
        fixed_list_ok(or_empty(offsets.deposits()), DEPOSIT_SIZE, UNCAPPED) &&
        fixed_list_ok(or_empty(offsets.voluntary_exits()), SIGNED_VOLUNTARY_EXIT_SIZE, UNCAPPED) &&
        fixed_list_ok(or_empty(offsets.bls_changes()), SIGNED_BLS_CHANGE_SIZE, UNCAPPED) &&
        SignedExecutionPayloadBidView::check_size(bid) &&
        ExecutionPayloadBidView::check_size(SignedExecutionPayloadBidView::message(bid)) &&
        fixed_list_ok(
            &bid[SIGNED_EXECUTION_PAYLOAD_BID_MIN..],
            BYTES_PER_KZG_COMMITMENT,
            MAX_BLOB_COMMITMENTS_PER_BLOCK,
        ) &&
        fixed_list_ok(payload_attestations, PAYLOAD_ATTESTATION_SIZE, UNCAPPED) &&
        payload_attestations
            .as_chunks::<PAYLOAD_ATTESTATION_SIZE>()
            .0
            .iter()
            .all(PayloadAttestationView::check_canonical) &&
        ExecutionRequestsView::check_canonical(offsets.parent_execution_requests())
}

pub(crate) fn gloas_body_root(offsets: &BodyOffsets<'_>) -> B256 {
    let roots = gloas_body_field_roots(offsets);
    match offsets.fork() {
        BodyFork::Heze => BeaconBlockBodyHezeView::progressive_root(&roots),
        _ => BeaconBlockBodyGloasView::progressive_root(&roots),
    }
}

/// Field roots of a Gloas or Heze body. Heze's removed `eth1_data` and
/// `deposits` are inactive zero fields.
fn gloas_body_field_roots(offsets: &BodyOffsets<'_>) -> [B256; 13] {
    debug_assert!(offsets.fork().since_gloas());
    let heze = offsets.fork() == BodyFork::Heze;

    let eth1 = offsets.eth1_data().map_or(ZERO_HASH, |eth1| hash_eth1_data_bytes(eth1));
    let deposits = if heze {
        ZERO_HASH
    } else {
        DepositView::hash_list(ProgressiveHasher::new(), or_empty(offsets.deposits()))
    };
    let proposer_slashings = ProposerSlashingView::hash_list(
        ProgressiveHasher::new(),
        or_empty(offsets.proposer_slashings()),
    );
    let attester_slashings = hash_variable_list(
        ProgressiveHasher::new(),
        or_empty(offsets.attester_slashings()),
        AttesterSlashingView::hash_tree_root_gloas,
    );
    let attestations = hash_variable_list(
        ProgressiveHasher::new(),
        or_empty(offsets.attestations()),
        AttestationView::hash_tree_root_gloas,
    );
    let voluntary_exits = SignedVoluntaryExitView::hash_list(
        ProgressiveHasher::new(),
        or_empty(offsets.voluntary_exits()),
    );
    let bls_changes = SignedBlsToExecutionChangeView::hash_list(
        ProgressiveHasher::new(),
        or_empty(offsets.bls_changes()),
    );
    let signed_bid = SignedExecutionPayloadBidView::hash_tree_root(or_empty(offsets.signed_bid()));
    let payload_attestations = PayloadAttestationView::hash_list(
        ProgressiveHasher::new(),
        or_empty(offsets.payload_attestations()),
    );
    let parent_requests =
        ExecutionRequestsView::hash_tree_root(offsets.parent_execution_requests());

    [
        hash_fixed_bytes(offsets.randao_reveal()),
        eth1,
        *offsets.graffiti(),
        proposer_slashings,
        attester_slashings,
        attestations,
        deposits,
        voluntary_exits,
        hash_sync_aggregate(offsets.sync_aggregate()),
        bls_changes,
        signed_bid,
        payload_attestations,
        parent_requests,
    ]
}

#[inline]
fn or_empty(field: Option<&[u8]>) -> &[u8] {
    field.unwrap_or(&[])
}

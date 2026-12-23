#![cfg(feature = "ef_tests")]

use std::fs;

mod ef_common;

use ef_common::{preset_tests_dir, snappy_decode};
use silver_beacon_state::ssz_hash;
use silver_beacon_state_data::{
    BuilderPqRegistration, PqRegistration, SszRecord, ValidatorPqRegistration,
    hash_tree_root_block_header,
};
use silver_common::{
    merkle::FixedContainer,
    ssz_hash::{HashedBody, hash_tree_root_body},
    ssz_hash_gloas::ExecutionRequestsView,
    ssz_view::{
        AttestationView, AttesterSlashingView, BEACON_BLOCK_BODY_FIXED, BeaconBlockBodyFuluView,
        BeaconBlockBodyGloasView, BuilderPqRegistrationRequestView, ExecutionPayloadBidView,
        ExecutionPayloadEnvelopeView, ExecutionPayloadView, IndexedAttestationView,
        PayloadAttestationView, ProposerPreferencesView, SignedExecutionPayloadBidView,
        SignedExecutionPayloadEnvelopeView, SignedProposerPreferencesView,
        ValidatorPqRegistrationRequestView,
    },
};
use silver_ssz::{
    block_body::{BeaconBlockBodyFulu, BeaconBlockBodyGloas},
    body_offsets::{BodyFork, BodyOffsets},
};

fn run_ssz_static(fork: &str, type_name: &str, hash_fn: impl Fn(&[u8]) -> [u8; 32]) {
    let base = preset_tests_dir().join(fork).join("ssz_static").join(type_name);
    let suites = fs::read_dir(&base)
        .unwrap_or_else(|e| panic!("{fork}/{type_name}: no ssz_static vectors at {base:?}: {e}"));

    let mut pass = 0;
    let mut fail = 0;
    for suite in suites.flatten() {
        if !suite.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let Ok(cases) = fs::read_dir(suite.path()) else { continue };
        for case in cases.flatten() {
            if !case.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            let dir = case.path();
            let roots_path = dir.join("roots.yaml");
            let ssz_path = dir.join("serialized.ssz_snappy");
            if !roots_path.exists() || !ssz_path.exists() {
                continue;
            }

            let ssz = snappy_decode(&ssz_path);
            let our_root = hash_fn(&ssz);

            let roots_yaml = fs::read_to_string(&roots_path).unwrap();
            let expected = parse_root(&roots_yaml);

            if our_root == expected {
                pass += 1;
            } else {
                fail += 1;
                let name = format!(
                    "{}/{}",
                    suite.file_name().to_string_lossy(),
                    case.file_name().to_string_lossy()
                );
                eprintln!(
                    "{fork}/{type_name}/{name}: got {} expected {}",
                    hex(&our_root),
                    hex(&expected)
                );
            }
        }
    }
    eprintln!("{fork}/{type_name}: {pass} passed, {fail} failed");
    assert_eq!(fail, 0, "{fork}/{type_name}: {fail} test(s) failed");
    assert!(pass > 0, "{fork}/{type_name}: vector dir exists but no cases ran");
}

fn parse_root(yaml: &str) -> [u8; 32] {
    for line in yaml.lines() {
        if let Some(val) = line.strip_prefix("root:") {
            let hex_str = val.trim().trim_matches('\'').strip_prefix("0x").unwrap_or("");
            let mut out = [0u8; 32];
            for i in 0..32 {
                out[i] = u8::from_str_radix(&hex_str[i * 2..i * 2 + 2], 16).unwrap();
            }
            return out;
        }
    }
    [0u8; 32]
}

fn hex(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn fulu_beacon_block_body() {
    run_ssz_static("fulu", "BeaconBlockBody", move |ssz| ssz_hash::hash_tree_root_body_fulu(ssz));
}

/// Rebuilt from its fields, every body is byte-identical and keeps its root.
#[test]
fn fulu_beacon_block_body_encodes_from_its_fields() {
    run_ssz_static("fulu", "BeaconBlockBody", |ssz| {
        let encoded = encoded(&reencode_fulu_body(ssz));
        assert_eq!(encoded, ssz);
        ssz_hash::hash_tree_root_body_fulu(&encoded)
    });
}

/// Hashed from its fixed part and its fields, apart, every body keeps its root.
#[test]
fn fulu_beacon_block_body_hashes_from_its_parts() {
    run_ssz_static("fulu", "BeaconBlockBody", |ssz| {
        let body = reencode_fulu_body(ssz);
        let mut fixed = [0; BEACON_BLOCK_BODY_FIXED];
        let parts = body.write_fixed(&mut fixed).unwrap();
        ssz_hash::hash_tree_root_body_fulu_with_roots(&parts).0
    });
}

/// Rebuilt from its fields, every body is byte-identical and keeps its root.
#[test]
fn gloas_beacon_block_body_encodes_from_its_fields() {
    run_ssz_static("gloas", "BeaconBlockBody", |ssz| {
        let body = reencode_gloas_body(ssz);
        let mut encoded = vec![0; body.ssz_len()];
        body.encode(&mut encoded);
        assert_eq!(encoded, ssz);
        hash_tree_root_body(&encoded, BodyFork::Gloas)
    });
}

/// Encoded, parsed and hashed as block production does, every body keeps its
/// root.
#[test]
fn gloas_beacon_block_body_hashes_as_production_does() {
    run_ssz_static("gloas", "BeaconBlockBody", |ssz| {
        let body = reencode_gloas_body(ssz);
        let mut encoded = vec![0; body.ssz_len()];
        body.encode(&mut encoded);
        let offsets = BodyOffsets::validated(&encoded, BodyFork::Gloas).unwrap();
        HashedBody::of(&offsets).root
    });
}

/// The Gloas fixed part keeps Fulu's offset positions.
fn reencode_gloas_body(ssz: &[u8]) -> BeaconBlockBodyGloas<'_> {
    let starts = BeaconBlockBodyFuluView::VARIABLE_OFFSETS
        .map(|at| u32::from_le_bytes(ssz[at..at + 4].try_into().unwrap()) as usize);
    let field = |i: usize| &ssz[starts[i]..starts.get(i + 1).copied().unwrap_or(ssz.len())];
    BeaconBlockBodyGloas {
        randao_reveal: BeaconBlockBodyGloasView::randao_reveal(ssz),
        eth1_data: Some(BeaconBlockBodyGloasView::eth1_data(ssz)),
        graffiti: BeaconBlockBodyGloasView::graffiti(ssz),
        proposer_slashings: field(0),
        attester_slashings: field(1),
        attestations: field(2),
        deposits: field(3),
        voluntary_exits: field(4),
        sync_aggregate: BeaconBlockBodyGloasView::sync_aggregate(ssz),
        bls_to_execution_changes: field(5),
        signed_execution_payload_bid: field(6),
        payload_attestations: field(7),
        parent_execution_requests: field(8),
    }
}

fn reencode_fulu_body(ssz: &[u8]) -> BeaconBlockBodyFulu<'_> {
    let starts = BeaconBlockBodyFuluView::VARIABLE_OFFSETS
        .map(|at| u32::from_le_bytes(ssz[at..at + 4].try_into().unwrap()) as usize);
    let field = |i: usize| &ssz[starts[i]..starts.get(i + 1).copied().unwrap_or(ssz.len())];
    BeaconBlockBodyFulu {
        randao_reveal: BeaconBlockBodyFuluView::randao_reveal(ssz),
        eth1_data: BeaconBlockBodyFuluView::eth1_data(ssz),
        graffiti: BeaconBlockBodyFuluView::graffiti(ssz),
        proposer_slashings: field(0),
        attester_slashings: field(1),
        attestations: field(2),
        deposits: field(3),
        voluntary_exits: field(4),
        sync_aggregate: BeaconBlockBodyFuluView::sync_aggregate(ssz),
        execution_payload: field(5),
        bls_to_execution_changes: field(6),
        blob_kzg_commitments: field(7),
        execution_requests: field(8),
    }
}

fn encoded(body: &BeaconBlockBodyFulu<'_>) -> Vec<u8> {
    let mut out = vec![0; body.ssz_len()];
    body.encode(&mut out);
    out
}

#[test]
fn fulu_attestation() {
    run_ssz_static("fulu", "Attestation", move |ssz| ssz_hash::hash_attestation(ssz));
}

#[test]
fn fulu_indexed_attestation() {
    run_ssz_static("fulu", "IndexedAttestation", move |ssz| {
        ssz_hash::hash_indexed_attestation(ssz)
    });
}

#[test]
fn fulu_attester_slashing() {
    run_ssz_static("fulu", "AttesterSlashing", move |ssz| ssz_hash::hash_attester_slashing(ssz));
}

#[test]
fn gloas_beacon_block_body() {
    run_ssz_static("gloas", "BeaconBlockBody", move |ssz| {
        hash_tree_root_body(ssz, BodyFork::Gloas)
    });
}

#[test]
fn heze_beacon_block_body() {
    run_ssz_static("heze", "BeaconBlockBody", move |ssz| hash_tree_root_body(ssz, BodyFork::Heze));
}

#[test]
fn gloas_attestation() {
    attestation("gloas");
}

#[test]
fn heze_attestation() {
    attestation("heze");
}

fn attestation(fork: &str) {
    run_ssz_static(fork, "Attestation", move |ssz| AttestationView::hash_tree_root_gloas(ssz));
}

#[test]
fn gloas_indexed_attestation() {
    indexed_attestation("gloas");
}

#[test]
fn heze_indexed_attestation() {
    indexed_attestation("heze");
}

fn indexed_attestation(fork: &str) {
    run_ssz_static(fork, "IndexedAttestation", move |ssz| {
        IndexedAttestationView::hash_tree_root_gloas(ssz)
    });
}

#[test]
fn gloas_attester_slashing() {
    attester_slashing("gloas");
}

#[test]
fn heze_attester_slashing() {
    attester_slashing("heze");
}

fn attester_slashing(fork: &str) {
    run_ssz_static(fork, "AttesterSlashing", move |ssz| {
        AttesterSlashingView::hash_tree_root_gloas(ssz)
    });
}

#[test]
fn gloas_execution_payload_bid() {
    execution_payload_bid("gloas");
}

#[test]
fn heze_execution_payload_bid() {
    execution_payload_bid("heze");
}

fn execution_payload_bid(fork: &str) {
    run_ssz_static(fork, "ExecutionPayloadBid", move |ssz| {
        ExecutionPayloadBidView::hash_tree_root(ssz)
    });
}

#[test]
fn gloas_proposer_preferences() {
    proposer_preferences("gloas");
}

#[test]
fn heze_proposer_preferences() {
    proposer_preferences("heze");
}

fn proposer_preferences(fork: &str) {
    run_ssz_static(fork, "ProposerPreferences", move |ssz| {
        ProposerPreferencesView::hash_tree_root(ssz.try_into().unwrap())
    });
}

#[test]
fn gloas_signed_proposer_preferences() {
    signed_proposer_preferences("gloas");
}

#[test]
fn heze_signed_proposer_preferences() {
    signed_proposer_preferences("heze");
}

fn signed_proposer_preferences(fork: &str) {
    run_ssz_static(fork, "SignedProposerPreferences", move |ssz| {
        SignedProposerPreferencesView::hash_tree_root(ssz.try_into().unwrap())
    });
}

#[test]
fn gloas_signed_execution_payload_bid() {
    signed_execution_payload_bid("gloas");
}

#[test]
fn heze_signed_execution_payload_bid() {
    signed_execution_payload_bid("heze");
}

fn signed_execution_payload_bid(fork: &str) {
    run_ssz_static(fork, "SignedExecutionPayloadBid", move |ssz| {
        SignedExecutionPayloadBidView::hash_tree_root(ssz)
    });
}

#[test]
fn gloas_execution_payload() {
    execution_payload("gloas");
}

#[test]
fn heze_execution_payload() {
    execution_payload("heze");
}

fn execution_payload(fork: &str) {
    run_ssz_static(fork, "ExecutionPayload", move |ssz| {
        ExecutionPayloadView::hash_tree_root_gloas(ssz)
    });
}

#[test]
fn gloas_execution_payload_envelope() {
    execution_payload_envelope("gloas");
}

#[test]
fn heze_execution_payload_envelope() {
    execution_payload_envelope("heze");
}

fn execution_payload_envelope(fork: &str) {
    run_ssz_static(fork, "ExecutionPayloadEnvelope", move |ssz| {
        ExecutionPayloadEnvelopeView::hash_tree_root(ssz)
    });
}

#[test]
fn gloas_signed_execution_payload_envelope() {
    signed_execution_payload_envelope("gloas");
}

#[test]
fn heze_signed_execution_payload_envelope() {
    signed_execution_payload_envelope("heze");
}

fn signed_execution_payload_envelope(fork: &str) {
    run_ssz_static(fork, "SignedExecutionPayloadEnvelope", move |ssz| {
        SignedExecutionPayloadEnvelopeView::hash_tree_root(ssz)
    });
}

#[test]
fn gloas_payload_attestation() {
    payload_attestation("gloas");
}

#[test]
fn heze_payload_attestation() {
    payload_attestation("heze");
}

fn payload_attestation(fork: &str) {
    run_ssz_static(fork, "PayloadAttestation", move |ssz| {
        PayloadAttestationView::hash_tree_root(ssz)
    });
}

#[test]
fn gloas_execution_requests() {
    execution_requests("gloas");
}

#[test]
fn heze_execution_requests() {
    execution_requests("heze");
}

fn execution_requests(fork: &str) {
    run_ssz_static(fork, "ExecutionRequests", move |ssz| {
        ExecutionRequestsView::hash_tree_root(ssz)
    });
}

#[test]
fn fulu_beacon_block_header() {
    run_ssz_static("fulu", "BeaconBlockHeader", move |ssz| {
        let h = silver_beacon_state_data::BeaconBlockHeader {
            slot: u64::from_le_bytes(ssz[0..8].try_into().unwrap()),
            proposer_index: u64::from_le_bytes(ssz[8..16].try_into().unwrap()),
            parent_root: ssz[16..48].try_into().unwrap(),
            state_root: ssz[48..80].try_into().unwrap(),
            body_root: ssz[80..112].try_into().unwrap(),
        };
        hash_tree_root_block_header(&h)
    });
}

/// Rebuilt from its fields by the production encoder, every body is
/// byte-identical.
#[test]
fn heze_beacon_block_body_encodes_from_its_fields() {
    run_ssz_static("heze", "BeaconBlockBody", |ssz| {
        let offsets = BodyOffsets::new(ssz, BodyFork::Heze).unwrap();
        let body = BeaconBlockBodyGloas {
            randao_reveal: offsets.randao_reveal(),
            eth1_data: None,
            graffiti: offsets.graffiti(),
            proposer_slashings: offsets.proposer_slashings().unwrap(),
            attester_slashings: offsets.attester_slashings().unwrap(),
            attestations: offsets.attestations().unwrap(),
            deposits: &[],
            voluntary_exits: offsets.voluntary_exits().unwrap(),
            sync_aggregate: offsets.sync_aggregate(),
            bls_to_execution_changes: offsets.bls_changes().unwrap(),
            signed_execution_payload_bid: offsets.signed_bid().unwrap(),
            payload_attestations: offsets.payload_attestations().unwrap(),
            parent_execution_requests: offsets.parent_execution_requests(),
        };
        let mut encoded = vec![0; body.ssz_len()];
        body.encode(&mut encoded);
        assert_eq!(encoded, ssz);
        HashedBody::of(&offsets).root
    });
}

#[test]
fn heze_validator_pq_registration_request() {
    run_ssz_static("heze", "ValidatorPQRegistrationRequest", |ssz| {
        ValidatorPqRegistrationRequestView::hash_tree_root(ssz)
    });
}

#[test]
fn heze_builder_pq_registration_request() {
    run_ssz_static("heze", "BuilderPQRegistrationRequest", |ssz| {
        BuilderPqRegistrationRequestView::hash_tree_root(ssz)
    });
}

#[test]
fn heze_validator_pq_registration() {
    run_ssz_static("heze", "ValidatorPQRegistration", |ssz| {
        ValidatorPqRegistration::read_ssz(ssz).leaf()
    });
}

#[test]
fn heze_builder_pq_registration() {
    run_ssz_static("heze", "BuilderPQRegistration", |ssz| {
        BuilderPqRegistration::read_ssz(ssz).leaf()
    });
}

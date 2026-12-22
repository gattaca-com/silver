//! Envelope verification minus the EL call — the engine verdict arrives
//! asynchronously, not inline.

use flux_profiler::timed;
use silver_beacon_state_data::{
    BUILDER_INDEX_SELF_BUILD, SLOTS_PER_EPOCH, SpecConfig, StateReadView, Version,
    bls::{self, DOMAIN_BEACON_BUILDER},
};
use silver_common::{
    ssz_hash_gloas::{ExecutionRequestsView, RequestsLayout},
    ssz_view::{
        EXECUTION_PAYLOAD_FIXED_GLOAS, ExecutionPayloadEnvelopeView, ExecutionPayloadView,
        MAX_WITHDRAWALS_PER_PAYLOAD, SignedExecutionPayloadEnvelopeView, WITHDRAWAL_SIZE,
        WithdrawalView,
    },
};

use crate::error::EnvelopeError as E;

pub fn verify_execution_payload_envelope(
    rv: &StateReadView,
    cfg: &SpecConfig,
    signed: &[u8],
    max_transactions: u64,
) -> Result<(), E> {
    if !SignedExecutionPayloadEnvelopeView::check_canonical(signed) {
        return Err(E::Malformed);
    }
    let envelope = SignedExecutionPayloadEnvelopeView::message(signed);
    let payload = ExecutionPayloadEnvelopeView::payload(envelope);
    check_transaction_count(payload, max_transactions)?;
    let (wd_off, bal_off) = withdrawal_bounds(payload)?;

    let state = rv.slot.state();

    // beacon_block_root == the block this state belongs to: the caller found
    // `rv` by looking the root up in fork choice.
    if *ExecutionPayloadEnvelopeView::parent_beacon_block_root(envelope) !=
        state.latest_block_header.parent_root
    {
        return Err(E::PayloadMismatch { field: "parent_beacon_block_root" });
    }

    let bid = &state.latest_execution_payload_bid;
    let builder_index = ExecutionPayloadEnvelopeView::builder_index(envelope);
    if builder_index != bid.builder_index {
        return Err(E::BidMismatch { field: "builder_index" });
    }
    if *ExecutionPayloadView::prev_randao(payload) != bid.prev_randao {
        return Err(E::BidMismatch { field: "prev_randao" });
    }
    if ExecutionPayloadView::gas_limit(payload) != bid.gas_limit {
        return Err(E::BidMismatch { field: "gas_limit" });
    }
    if *ExecutionPayloadView::block_hash(payload) != bid.block_hash {
        return Err(E::BidMismatch { field: "block_hash" });
    }
    let requests = ExecutionPayloadEnvelopeView::execution_requests(envelope);
    let layout = RequestsLayout::for_fork(rv.since_heze());
    if RequestsLayout::of(requests) != Some(layout) {
        return Err(E::Malformed);
    }
    if ExecutionRequestsView::hash_tree_root(requests) != bid.execution_requests_root {
        return Err(E::BidMismatch { field: "execution_requests_root" });
    }
    ExecutionRequestsView::check_counts(requests)?;

    // A checkpoint can advance through empty slots beyond its latest block.
    let block_slot = state.latest_block_header.slot;
    if ExecutionPayloadView::slot_number(payload) != block_slot {
        return Err(E::PayloadMismatch { field: "slot_number" });
    }
    if *ExecutionPayloadView::parent_hash(payload) != state.latest_block_hash {
        return Err(E::PayloadMismatch { field: "parent_hash" });
    }
    let expected_timestamp = rv.imm.genesis_time + block_slot * cfg.seconds_per_slot();
    if ExecutionPayloadView::timestamp(payload) != expected_timestamp {
        return Err(E::PayloadMismatch { field: "timestamp" });
    }

    let count = (bal_off - wd_off) / WITHDRAWAL_SIZE;
    if count > MAX_WITHDRAWALS_PER_PAYLOAD {
        return Err(E::TooManyWithdrawals { count, max: MAX_WITHDRAWALS_PER_PAYLOAD });
    }
    if !payload_withdrawals_match_expected(rv, payload) {
        return Err(E::PayloadMismatch { field: "withdrawals" });
    }

    let fork_version = rv.epoch.fork_version_at(block_slot / SLOTS_PER_EPOCH);
    verify_envelope_signature(
        rv,
        signed,
        fork_version,
        Some(state.latest_block_header.proposer_index),
    )
}

/// Only for an envelope `verify_execution_payload_envelope` accepted, which
/// bounds and roots its requests.
pub fn envelope_execution_requests(signed: &[u8]) -> &[u8] {
    let envelope = SignedExecutionPayloadEnvelopeView::message(signed);
    ExecutionPayloadEnvelopeView::execution_requests(envelope)
}

pub(crate) fn payload_withdrawals_match_expected(rv: &StateReadView, payload: &[u8]) -> bool {
    let Ok((wd_off, bal_off)) = withdrawal_bounds(payload) else { return false };
    let withdrawals = &payload[wd_off..bal_off];
    let expected = &rv.slot.state().payload_expected_withdrawals;
    withdrawals.len() == expected.len() * WITHDRAWAL_SIZE &&
        withdrawals.chunks_exact(WITHDRAWAL_SIZE).zip(expected.iter()).all(|(w, e)| {
            let w: &[u8; WITHDRAWAL_SIZE] = w.try_into().unwrap();
            WithdrawalView::index(w) == e.index &&
                WithdrawalView::validator_index(w) == e.validator_index &&
                *WithdrawalView::address(w) == e.address &&
                WithdrawalView::amount(w) == e.amount
        })
}

/// Runs before `verify_envelope_signature`, whose hash costs grow with the
/// transaction count.
pub fn check_transaction_count(payload: &[u8], max: u64) -> Result<(), E> {
    let count = ExecutionPayloadView::transaction_count(payload) as u64;
    if count > max {
        return Err(E::TooManyTransactions { count, max });
    }
    Ok(())
}

fn withdrawal_bounds(payload: &[u8]) -> Result<(usize, usize), E> {
    if payload.len() < EXECUTION_PAYLOAD_FIXED_GLOAS {
        return Err(E::Malformed);
    }
    let wd_off = ExecutionPayloadView::withdrawals_offset(payload) as usize;
    let bal_off = ExecutionPayloadView::block_access_list_offset(payload) as usize;
    if wd_off < EXECUTION_PAYLOAD_FIXED_GLOAS || bal_off < wd_off || payload.len() < bal_off {
        return Err(E::Malformed);
    }
    Ok((wd_off, bal_off))
}

/// An envelope checked before its block is known reads `rv` from the block's
/// parent, so the caller names the self-build proposer from its lookahead.
#[timed]
pub fn verify_envelope_signature(
    rv: &StateReadView,
    signed: &[u8],
    fork_version: Version,
    proposer_index: Option<u64>,
) -> Result<(), E> {
    let envelope = SignedExecutionPayloadEnvelopeView::message(signed);
    let builder_index = ExecutionPayloadEnvelopeView::builder_index(envelope);
    let message_root = ExecutionPayloadEnvelopeView::hash_tree_root(envelope);
    let domain =
        bls::compute_domain(DOMAIN_BEACON_BUILDER, fork_version, &rv.imm.genesis_validators_root);
    let signing_root = bls::compute_signing_root(&message_root, &domain);
    let sig = SignedExecutionPayloadEnvelopeView::signature(signed);

    let valid = if builder_index == BUILDER_INDEX_SELF_BUILD {
        let proposer = proposer_index
            .map(|index| index as usize)
            .filter(|&index| index < rv.validators.count())
            .ok_or(E::BuilderOutOfRange { index: builder_index })?;
        bls::verify_one(rv.validators.pubkey_decompressed(proposer), sig, &signing_root)
    } else {
        let builder = rv
            .builders
            .get(builder_index as usize)
            .ok_or(E::BuilderOutOfRange { index: builder_index })?;
        bls::verify_one_compressed(&builder.pubkey, sig, &signing_root)
    };
    if !valid {
        return Err(E::BadSignature);
    }
    Ok(())
}

use silver_beacon_state_data::{
    BodyOffsets, BuilderPendingWithdrawal, EpochView, SLOTS_PER_EPOCH, Slot, SpecConfig,
    StateWriterView,
};
use silver_common::{
    ssz_hash_gloas::{ExecutionRequestsView, RequestsLayout},
    ssz_view::ExecutionPayloadBidView,
};

use super::{
    builders::{
        BUILDER_DEPOSIT_SSZ, BUILDER_EXIT_SSZ, process_builder_deposit_request,
        process_builder_exit_request, settle_builder_payment,
    },
    pq_registrations::{
        process_builder_pq_registration_requests, process_validator_pq_registration_requests,
    },
};
use crate::{
    error::ParentExecutionPayloadError as E,
    stf::{process_consolidation_requests, process_deposit_requests, process_withdrawal_requests},
};

const SPE: usize = SLOTS_PER_EPOCH as usize;

/// Validate and apply the parent block's execution payload. The
/// child's bid declares the parent FULL (matching `parent_block_hash`) or
/// EMPTY; FULL applies the parent's deferred execution requests and settles its
/// builder payment, EMPTY must carry no requests.
pub fn process_parent_execution_payload(
    view: &mut StateWriterView,
    epoch: &EpochView,
    cfg: &SpecConfig,
    body: &BodyOffsets<'_>,
    parent_slot: Slot,
) -> Result<(), E> {
    let bid = body.bid().ok_or(E::Malformed)?;
    let requests = body.parent_execution_requests();
    let bid_parent_block_hash = *ExecutionPayloadBidView::parent_block_hash(bid);
    let parent_bid = &view.slot.state().latest_execution_payload_bid;

    let layout =
        if epoch.since_heze(view.imm) { RequestsLayout::Heze } else { RequestsLayout::Gloas };
    if RequestsLayout::of(requests) != Some(layout) ||
        !ExecutionRequestsView::check_canonical(requests)
    {
        return Err(E::Malformed);
    }

    if bid_parent_block_hash != parent_bid.block_hash {
        // Parent was EMPTY: no execution requests may be carried.
        if requests != layout.empty() {
            return Err(E::EmptyParentHasRequests);
        }
        return Ok(());
    }

    // Parent was FULL: the carried requests must match the parent bid's
    // commitment. A bid from before Heze committed to the Gloas container,
    // which the upgrade cannot recompute.
    let committed_as = if parent_bid.slot / SLOTS_PER_EPOCH < cfg.heze_fork_epoch {
        let [.., validator_pq_registrations, builder_pq_registrations] =
            ExecutionRequestsView::sections(requests);
        if !validator_pq_registrations.is_empty() || !builder_pq_registrations.is_empty() {
            return Err(E::PqRegistrationsBeforeHeze);
        }
        RequestsLayout::Gloas
    } else {
        layout
    };
    let expected = parent_bid.execution_requests_root;
    let got = ExecutionRequestsView::hash_tree_root_as(requests, committed_as);
    if got != expected {
        return Err(E::RequestsRootMismatch { expected, got });
    }
    ExecutionRequestsView::check_counts(requests)?;
    apply_parent_execution_payload(view, epoch, cfg, requests, parent_slot);
    Ok(())
}

pub(crate) fn apply_parent_execution_payload(
    view: &mut StateWriterView,
    epoch: &EpochView,
    cfg: &SpecConfig,
    requests: &[u8],
    parent_slot: Slot,
) {
    let (parent_value, parent_fee_recipient, parent_builder_index, parent_block_hash) = {
        let pb = &view.slot.state().latest_execution_payload_bid;
        (pb.value, pb.fee_recipient, pb.builder_index, pb.block_hash)
    };
    let current_epoch = view.slot.state().slot / SLOTS_PER_EPOCH;
    let parent_epoch = parent_slot / SLOTS_PER_EPOCH;
    let finalized_epoch = epoch.state().finalized_checkpoint.epoch;

    // Settled before the requests, so a builder exit sees the payment still
    // pending. The window entry is used, or a direct withdrawal once it aged out.
    if parent_epoch == current_epoch {
        settle_builder_payment(view, SPE + (parent_slot % SLOTS_PER_EPOCH) as usize);
    } else if current_epoch > 0 && parent_epoch == current_epoch - 1 {
        settle_builder_payment(view, (parent_slot % SLOTS_PER_EPOCH) as usize);
    } else if parent_value > 0 {
        view.pending.builder_withdrawals.push(BuilderPendingWithdrawal {
            fee_recipient: parent_fee_recipient,
            amount: parent_value,
            builder_index: parent_builder_index,
        });
    }

    // The parent's deferred execution requests apply at this (child) slot.
    let [
        deposits,
        withdrawals,
        consolidations,
        builder_deposits,
        builder_exits,
        validator_pq_registrations,
        builder_pq_registrations,
    ] = ExecutionRequestsView::sections(requests);
    process_deposit_requests(view, deposits);
    process_withdrawal_requests(view, cfg, withdrawals);
    process_consolidation_requests(view, cfg, consolidations);
    for i in 0..builder_deposits.len() / BUILDER_DEPOSIT_SSZ {
        process_builder_deposit_request(
            view,
            cfg,
            &builder_deposits[i * BUILDER_DEPOSIT_SSZ..][..BUILDER_DEPOSIT_SSZ],
        );
    }
    for i in 0..builder_exits.len() / BUILDER_EXIT_SSZ {
        process_builder_exit_request(
            view,
            cfg,
            finalized_epoch,
            &builder_exits[i * BUILDER_EXIT_SSZ..][..BUILDER_EXIT_SSZ],
        );
    }
    process_validator_pq_registration_requests(view, validator_pq_registrations);
    process_builder_pq_registration_requests(view, builder_pq_registrations);

    let slot = view.slot.state_mut();
    slot.set_payload_available(parent_slot, true);
    slot.latest_block_hash = parent_block_hash;
}

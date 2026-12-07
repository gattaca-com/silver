use silver_beacon_state_data::{
    BodyOffsets, BuilderPendingWithdrawal, EpochView, SLOTS_PER_EPOCH, Slot, SpecConfig,
    StateWriterView,
};
use silver_common::{
    ssz_hash_gloas::{EMPTY_EXECUTION_REQUESTS_ROOT, ExecutionRequestsView},
    ssz_view::{ExecutionPayloadBidView, SignedExecutionPayloadBidView},
};

use super::builders::{
    BUILDER_DEPOSIT_SSZ, BUILDER_EXIT_SSZ, process_builder_deposit_request,
    process_builder_exit_request, settle_builder_payment,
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
    let signed_bid = body.signed_bid().filter(|bid| bid.len() >= 132).ok_or(E::Malformed)?;
    let requests = body.parent_execution_requests();
    let bid_parent_block_hash: [u8; 32] = *ExecutionPayloadBidView::parent_block_hash(
        SignedExecutionPayloadBidView::message(signed_bid),
    );
    let parent_bid_block_hash = view.slot.state().latest_execution_payload_bid.block_hash;

    if bid_parent_block_hash != parent_bid_block_hash {
        // Parent was EMPTY: no execution requests may be carried.
        if ExecutionRequestsView::hash_tree_root(requests) != *EMPTY_EXECUTION_REQUESTS_ROOT {
            return Err(E::EmptyParentHasRequests);
        }
        return Ok(());
    }

    // Parent was FULL: the carried requests must match the parent bid's commitment.
    let expected = view.slot.state().latest_execution_payload_bid.execution_requests_root;
    let got = ExecutionRequestsView::hash_tree_root(requests);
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
    let [deposits, withdrawals, consolidations, builder_deposits, builder_exits] =
        ExecutionRequestsView::sections(requests);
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

    let slot = view.slot.state_mut();
    slot.set_payload_available(parent_slot, true);
    slot.latest_block_hash = parent_block_hash;
}

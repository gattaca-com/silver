use silver_beacon_state_data::{
    BUILDER_INDEX_SELF_BUILD, Builder, EpochWriteView, Eth1Data, ExecutionPayloadBid,
    FAR_FUTURE_EPOCH, Fork, MIN_SEED_LOOKAHEAD, PAYLOAD_BUILDER_VERSION, PendingDeposit,
    SLOTS_PER_EPOCH, StateWriterView,
    gloas::{
        EXECUTION_PAYLOAD_AVAILABILITY_BYTES, PTC_WINDOW_LEN, PtcCommittee, zeroed_ptc_window,
    },
};
use silver_common::ssz_hash_gloas::EMPTY_EXECUTION_REQUESTS_ROOT;

use super::{epoch::is_valid_deposit_signature, gloas::fill_epoch_ptc};

/// Initialise the Gloas-only state on a fork view that has just advanced to the
/// first slot of `GLOAS_FORK_EPOCH`.
pub fn upgrade_to_gloas(view: &mut StateWriterView, epoch: &mut EpochWriteView) {
    let current_epoch = view.slot.state().slot / SLOTS_PER_EPOCH;
    let previous_version = epoch.reader().fork().current_version;
    epoch.state_mut().fork = Fork {
        previous_version,
        current_version: view.imm.gloas_fork_version,
        epoch: current_epoch,
    };

    // The placeholder bid is a self-build over the last Fulu payload, so the
    // first Gloas bid's parent checks and `parent_slot` resolve against it.
    let placeholder_bid = {
        let s = view.slot.state();
        let eph = &s.latest_execution_payload_header;
        ExecutionPayloadBid {
            parent_block_hash: eph.parent_hash,
            parent_block_root: s.latest_block_header.parent_root,
            block_hash: eph.block_hash,
            prev_randao: eph.prev_randao,
            fee_recipient: [0; 20],
            gas_limit: eph.gas_limit,
            builder_index: BUILDER_INDEX_SELF_BUILD,
            slot: s.latest_block_header.slot,
            value: 0,
            execution_payment: 0,
            blob_kzg_commitments: Default::default(),
            execution_requests_root: *EMPTY_EXECUTION_REQUESTS_ROOT,
        }
    };
    {
        let s = view.slot.state_mut();
        s.latest_block_hash = placeholder_bid.block_hash;
        s.execution_payload_availability = [0xFF; EXECUTION_PAYLOAD_AVAILABILITY_BYTES];
        // The previous slot's `process_slot` ran under Fulu rules, so it
        // never cleared this slot's bit.
        let slot = s.slot;
        s.set_payload_available(slot, false);
        s.latest_execution_payload_bid.clone_from(&placeholder_bid);
        // The remaining Gloas slot fields (`next_withdrawal_builder_index`,
        // `builder_pending_payments`, `builder_pending_withdrawals`,
        // `payload_expected_withdrawals`) match the spec's empty/zero init,
        // which is the inherited slot state's default.
    }

    let window = build_ptc_window(view);
    epoch.set_ptc_window(window);

    onboard_builders_from_pending_deposits(view);

    view.adopt_gloas();
}

/// Clears what EIP-8015 removes, so an upgraded state matches one decoded from
/// Heze SSZ.
pub fn upgrade_to_heze(view: &mut StateWriterView, epoch: &mut EpochWriteView) {
    let previous_version = epoch.reader().fork().current_version;
    epoch.state_mut().fork = Fork {
        previous_version,
        current_version: view.imm.heze_fork_version,
        epoch: view.slot.state().slot / SLOTS_PER_EPOCH,
    };

    let slot = view.slot.state_mut();
    slot.eth1_data = Eth1Data::default();
    slot.eth1_deposit_index = 0;
    slot.deposit_requests_start_index = 0;
    view.eth1.clear();
}

/// `initialize_ptc_window`: the empty previous epoch followed by the PTCs for
/// the current and lookahead epochs.
fn build_ptc_window(view: &StateWriterView) -> Box<[PtcCommittee; PTC_WINDOW_LEN]> {
    let mut window = zeroed_ptc_window();
    let randao = view.randao_mixes.reader();
    let validators = view.validators.reader();
    let current_epoch = view.slot.state().slot / SLOTS_PER_EPOCH;

    // window[0..SLOTS_PER_EPOCH] is the empty previous epoch (left zero); the
    // current + lookahead epochs follow.
    let mut active = Vec::new();
    for e in 0..=MIN_SEED_LOOKAHEAD {
        let out = SLOTS_PER_EPOCH as usize * (1 + e as usize);
        fill_epoch_ptc(
            &mut window[out..out + SLOTS_PER_EPOCH as usize],
            &validators,
            &randao,
            current_epoch + e,
            &mut active,
        );
    }
    window
}

/// `onboard_builders_from_pending_deposits`: the one-time deposit path that
/// seeds the builder registry at the fork. Only builder-credential deposits
/// fund builders; every other deposit stays queued, even for a builder pubkey.
/// The registry starts empty, so new builders are appended in queue order.
fn onboard_builders_from_pending_deposits(view: &mut StateWriterView) {
    let count = view.pending.deposits.reader().len();
    let snapshot: Vec<PendingDeposit> =
        (0..count).map(|i| *view.pending.deposits.reader().get(i)).collect();
    view.pending.deposits.drain(count);

    for d in snapshot {
        if !d.withdrawal_credentials.has_builder_credential() {
            view.pending.deposits.push(d);
            continue;
        }
        let existing = view.builders.reader().find_by_pubkey(&d.pubkey);
        if let Some(bi) = existing {
            view.builders.add_balance(bi, d.amount);
            continue;
        }
        if !is_valid_deposit_signature(
            view.imm.genesis_fork_version,
            &d.pubkey,
            &d.withdrawal_credentials,
            d.amount,
            &d.signature,
        ) {
            // No builder can take it, but a validator top-up must survive.
            if view.validators.find_by_pubkey(&d.pubkey).is_some() ||
                pending_deposit_has_valid_sig(view, &d.pubkey)
            {
                view.pending.deposits.push(d);
            }
            continue;
        }
        view.builders.push(Builder {
            pubkey: d.pubkey,
            version: PAYLOAD_BUILDER_VERSION,
            execution_address: *d.withdrawal_credentials.execution_address(),
            balance: d.amount,
            deposit_epoch: d.slot / SLOTS_PER_EPOCH,
            withdrawable_epoch: FAR_FUTURE_EPOCH,
        });
    }
}

/// `is_pending_validator`: a kept deposit for `pubkey` with a valid signature
/// is already queued.
fn pending_deposit_has_valid_sig(view: &StateWriterView, pubkey: &[u8; 48]) -> bool {
    let q = view.pending.deposits.reader();
    (0..q.len()).any(|i| {
        let pd = q.get(i);
        pd.pubkey == *pubkey &&
            is_valid_deposit_signature(
                view.imm.genesis_fork_version,
                &pd.pubkey,
                &pd.withdrawal_credentials,
                pd.amount,
                &pd.signature,
            )
    })
}

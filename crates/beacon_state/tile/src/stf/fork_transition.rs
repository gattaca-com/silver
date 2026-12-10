use rustc_hash::FxHashMap;
use silver_beacon_state_data::{
    BUILDER_INDEX_SELF_BUILD, Builder, EpochWriteView, Eth1Data, ExecutionPayloadBid,
    FAR_FUTURE_EPOCH, Fork, MIN_SEED_LOOKAHEAD, PAYLOAD_BUILDER_VERSION, SLOTS_PER_EPOCH,
    StateWriterView,
    gloas::{
        EXECUTION_PAYLOAD_AVAILABILITY_BYTES, PTC_WINDOW_LEN, PtcCommittee, zeroed_ptc_window,
    },
};
use silver_common::ssz_hash_gloas::EMPTY_EXECUTION_REQUESTS_ROOT;

use super::{deposit_signatures::DepositSignatures, gloas::fill_epoch_ptc};

/// Initialise the Gloas-only state on a fork view that has just advanced to the
/// first slot of `GLOAS_FORK_EPOCH`.
pub fn upgrade_to_gloas(
    view: &mut StateWriterView,
    epoch: &mut EpochWriteView,
    signatures: &mut DepositSignatures,
) {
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

    onboard_builders_from_pending_deposits(view, signatures);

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
/// Kept deposits go onto the tail and the original prefix is drained last, so
/// the queue is read in place.
fn onboard_builders_from_pending_deposits(
    view: &mut StateWriterView,
    signatures: &mut DepositSignatures,
) {
    let genesis_fork_version = view.imm.genesis_fork_version;
    let misses_before = signatures.misses();
    let count = view.pending.deposits.reader().len();

    // `BuildersView::find_by_pubkey` scans, which is quadratic over a long queue.
    debug_assert!(view.builders.reader().is_empty());
    let mut onboarded = FxHashMap::default();
    let mut builder_deposits = 0;
    for i in 0..count {
        let (d, leaf) = {
            let q = view.pending.deposits.reader();
            (*q.get(i), q.leaf(i))
        };
        if !d.withdrawal_credentials.has_builder_credential() {
            view.pending.deposits.push(d);
            continue;
        }
        builder_deposits += 1;
        if let Some(&bi) = onboarded.get(&d.pubkey) {
            view.builders.add_balance(bi, d.amount);
            continue;
        }
        if !signatures.is_valid(genesis_fork_version, &d, leaf) {
            // No builder can take it, but a validator top-up must survive.
            if view.validators.find_by_pubkey(&d.pubkey).is_some() ||
                kept_deposit_has_valid_sig(view, signatures, count, &d.pubkey)
            {
                view.pending.deposits.push(d);
            }
            continue;
        }
        onboarded.insert(d.pubkey, view.builders.reader().len());
        view.builders.push(Builder {
            pubkey: d.pubkey,
            version: PAYLOAD_BUILDER_VERSION,
            execution_address: *d.withdrawal_credentials.execution_address(),
            balance: d.amount,
            deposit_epoch: d.slot / SLOTS_PER_EPOCH,
            withdrawable_epoch: FAR_FUTURE_EPOCH,
        });
    }
    view.pending.deposits.drain(count);

    silver_log::info!(
        builder_deposits,
        verified_inline = signatures.misses() - misses_before,
        "builders onboarded from pending deposits"
    );
}

/// `is_pending_validator` over the deposits kept so far, which follow the
/// first `original_count` entries.
fn kept_deposit_has_valid_sig(
    view: &StateWriterView,
    signatures: &mut DepositSignatures,
    original_count: usize,
    pubkey: &[u8; 48],
) -> bool {
    let q = view.pending.deposits.reader();
    (original_count..q.len()).any(|i| {
        let pd = q.get(i);
        pd.pubkey == *pubkey && signatures.is_valid(view.imm.genesis_fork_version, pd, q.leaf(i))
    })
}

#[cfg(test)]
mod tests {
    use blst::min_pk::SecretKey;
    use silver_beacon_state_data::{
        B256, EpochStateFinalized, PendingDeposit, Withdrawals,
        bls::{self, DST},
    };

    use super::*;
    use crate::{merkle, test_state::TestState};

    const AMOUNT: u64 = 32_000_000_000;

    fn credentials(prefix: u8) -> Withdrawals {
        let mut wc = [0u8; 32];
        wc[0] = prefix;
        wc[12..].copy_from_slice(&[0x11; 20]);
        Withdrawals(wc)
    }

    /// Signs over `AMOUNT`, so any other `amount` makes the signature invalid.
    fn deposit(seed: u8, prefix: u8, amount: u64, genesis_fork_version: [u8; 4]) -> PendingDeposit {
        let sk = SecretKey::key_gen(&[seed; 32], &[]).unwrap();
        let pubkey = sk.sk_to_pk().to_bytes();
        let withdrawal_credentials = credentials(prefix);
        let mut pk_chunk = [0u8; 64];
        pk_chunk[..48].copy_from_slice(&pubkey);
        let mut amount_chunk = [0u8; 32];
        amount_chunk[..8].copy_from_slice(&AMOUNT.to_le_bytes());
        let message_root =
            merkle::merkleize(&[merkle::sha256(&pk_chunk), withdrawal_credentials.0, amount_chunk]);
        let domain = bls::compute_domain(bls::DOMAIN_DEPOSIT, genesis_fork_version, &[0; 32]);
        let signing_root = merkle::merkleize(&[message_root, domain]);
        let signature = sk.sign(&signing_root, DST, &[]).to_bytes();
        PendingDeposit { pubkey, withdrawal_credentials, amount, signature, slot: 64 }
    }

    struct Onboarded {
        builders: Vec<Builder>,
        pending_root: B256,
        misses: usize,
    }

    /// Queues `deposits`, runs `warm` slices, then onboards.
    fn onboard(deposits: impl Fn([u8; 4]) -> Vec<PendingDeposit>, warm_slices: usize) -> Onboarded {
        let mut st = TestState::new(EpochStateFinalized::default(), &[]);
        let (mut view, _, _) = st.view();
        let genesis_fork_version = view.imm.genesis_fork_version;
        for d in deposits(genesis_fork_version) {
            view.pending.deposits.push(d);
        }

        let mut signatures = DepositSignatures::default();
        for _ in 0..warm_slices {
            signatures.verify_next(genesis_fork_version, [1; 32], view.pending.deposits.reader());
        }
        let warm_misses = signatures.misses();
        onboard_builders_from_pending_deposits(&mut view, &mut signatures);

        Onboarded {
            builders: view.builders.reader().iter().collect(),
            pending_root: view.pending.deposits.reader().hash_root(),
            misses: signatures.misses() - warm_misses,
        }
    }

    fn mixed_queue(genesis_fork_version: [u8; 4]) -> Vec<PendingDeposit> {
        let builder = Withdrawals::BUILDER_PREFIX;
        vec![
            deposit(1, builder, AMOUNT, genesis_fork_version),
            deposit(2, 0x01, AMOUNT, genesis_fork_version),
            deposit(3, builder, AMOUNT + 1, genesis_fork_version),
            deposit(4, builder, AMOUNT, genesis_fork_version),
            deposit(1, builder, AMOUNT, genesis_fork_version),
            deposit(5, builder, AMOUNT, genesis_fork_version),
        ]
    }

    #[test]
    fn cache_warmth_does_not_change_the_onboarded_state() {
        let cold = onboard(mixed_queue, 0);
        let half = onboard(mixed_queue, 2);
        let warm = onboard(mixed_queue, 16);

        assert_eq!(cold.builders.len(), 3);
        for other in [&half, &warm] {
            assert!(other.builders == cold.builders);
            assert_eq!(other.pending_root, cold.pending_root);
        }
        assert_eq!(cold.misses, 4);
        assert_eq!(half.misses, 2);
        assert_eq!(warm.misses, 0);
    }

    #[test]
    fn invalid_builder_deposits_check_each_kept_deposit_once() {
        let (m, k) = (3, 4);
        let queue = |genesis_fork_version| {
            let kept = (0..k).map(|i| deposit(7, 0x01, AMOUNT + 1 + i, genesis_fork_version));
            let invalid = (0..m).map(|i| {
                deposit(7, Withdrawals::BUILDER_PREFIX, AMOUNT + 1 + i, genesis_fork_version)
            });
            kept.chain(invalid).collect()
        };
        let onboarded = onboard(queue, 0);

        assert!(onboarded.builders.is_empty());
        assert_eq!(onboarded.misses as u64, m + k);
    }
}

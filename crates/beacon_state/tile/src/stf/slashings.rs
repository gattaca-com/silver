use core::cmp::{Ordering, max};

use flux_profiler::timed;
use silver_beacon_state_data::{
    B256, BeaconBlockHeader, BuilderPendingPayment, EPOCHS_PER_SLASHINGS_VECTOR, EpochBalancesRow,
    EpochView, Immutable, SLOTS_PER_EPOCH, SlotStateWriteView, SpecConfig, StateReadView,
    StateWriterView, ValidatorsView,
    bls::{self, SigBatch},
    hash_tree_root_block_header,
};
use silver_common::ssz_view::{
    ATTESTATION_DATA_SIZE, AttestationDataView, BEACON_BLOCK_HEADER_SIZE, BeaconBlockHeaderView,
    PROPOSER_SLASHING_SIZE, ProposerSlashingView,
};
use silver_ssz::ssz_view::{IndexedAttestationView, MAX_ATTESTING_INDICES};

use crate::{
    error::{AttesterSlashingError, ProposerSlashingError, Result},
    ssz_hash,
    stf::{for_each_ssz_list_item, get_beacon_proposer_index, initiate_validator_exit},
    validate,
};

const WHISTLEBLOWER_REWARD_QUOTIENT: u64 = 4096;

/// Parse + validate an AttesterSlashing's two inner IndexedAttestation
/// offsets.
fn attester_slashing_inner_offsets(
    slashing: &[u8],
) -> std::result::Result<(usize, usize), AttesterSlashingError> {
    if slashing.len() < 8 {
        return Err(AttesterSlashingError::TooShort { len: slashing.len(), min: 8 });
    }
    let off1 = u32::from_le_bytes(slashing[0..4].try_into().unwrap()) as usize;
    let off2 = u32::from_le_bytes(slashing[4..8].try_into().unwrap()) as usize;
    if off1 + 132 > slashing.len() || off2 + 132 > slashing.len() || off2 < off1 + 132 {
        return Err(AttesterSlashingError::BadInnerOffsets {
            off1,
            off2,
            slashing_len: slashing.len(),
        });
    }
    Ok((off1, off2))
}

/// Pass 1 — push both header sigs per slashing entry.
pub fn collect_sigs_proposer_slashings(
    imm: &Immutable,
    epoch: &EpochView,
    validators: &ValidatorsView,
    data: &[u8],
    sig_batch: &mut SigBatch,
) -> Result<(), ProposerSlashingError> {
    let (fork_epoch, prev_ver, cur_ver) = epoch.fork_descriptor();
    let count = data.len() / PROPOSER_SLASHING_SIZE;
    let n = validators.count();
    for i in 0..count {
        let s: &[u8; PROPOSER_SLASHING_SIZE] =
            data[i * PROPOSER_SLASHING_SIZE..(i + 1) * PROPOSER_SLASHING_SIZE].try_into().unwrap();
        let vi = ProposerSlashingView::h1_proposer_index(s);
        if vi >= n as u64 {
            return Err(ProposerSlashingError::ValidatorOutOfRange { vi: vi as usize, count: n });
        }
        let vi = vi as u32;
        let h1_slot = ProposerSlashingView::h1_slot(s);
        let fv =
            bls::fork_version_at_epoch(fork_epoch, prev_ver, cur_ver, h1_slot / SLOTS_PER_EPOCH);
        let domain =
            bls::compute_domain(bls::DOMAIN_BEACON_PROPOSER, fv, &imm.genesis_validators_root);
        let sr1 = signing_root_for_block_header(&s[0..208], &domain);
        let sr2 = signing_root_for_block_header(&s[208..416], &domain);
        let sig1 = ProposerSlashingView::h1_signature(s);
        let sig2 = ProposerSlashingView::h2_signature(s);
        let pk = validators.pubkey_decompressed(vi as usize);
        sig_batch.push_one(pk, sig1, sr1);
        sig_batch.push_one(pk, sig2, sr2);
    }
    Ok(())
}

/// Requires verified BLS signatures. Rechecks slashability after earlier
/// entries, so a second slashing of the same validator rejects the block.
pub fn process_proposer_slashings(
    view: &mut StateWriterView,
    epoch: EpochView,
    cfg: &SpecConfig,
    data: &[u8],
) -> Result<u64, ProposerSlashingError> {
    let is_gloas = epoch.since_gloas(view.imm);
    let count = data.len() / PROPOSER_SLASHING_SIZE;
    let n = view.validators.count();
    let proposer_index = get_beacon_proposer_index(&view.slot, epoch);
    let current_epoch = view.slot.state().slot / SLOTS_PER_EPOCH;
    let mut proposer_reward = 0;
    for i in 0..count {
        let s: &[u8; PROPOSER_SLASHING_SIZE] =
            data[i * PROPOSER_SLASHING_SIZE..(i + 1) * PROPOSER_SLASHING_SIZE].try_into().unwrap();
        validate::validate_proposer_slashing(s)?;
        let vi = ProposerSlashingView::h1_proposer_index(s);
        if vi >= n as u64 {
            return Err(ProposerSlashingError::ValidatorOutOfRange { vi: vi as usize, count: n });
        }
        let vi = vi as u32;
        if !view.validators.reader().is_slashable(vi as usize, current_epoch) {
            return Err(ProposerSlashingError::NotSlashable {
                vi: vi as usize,
                pubkey: *view.validators.pubkey(vi as usize),
                epoch: current_epoch,
            });
        }
        proposer_reward += slash_validator(cfg, view, is_gloas, vi, proposer_index);
    }
    Ok(proposer_reward)
}

fn clear_builder_payments_of(slot: &mut SlotStateWriteView, proposer_index: u32) {
    let proposer_index = proposer_index as u64;
    for ring in 0..slot.state().builder_pending_payments.len() {
        if slot.state().builder_pending_payments[ring].proposer_index == proposer_index {
            slot.state_mut().builder_pending_payments[ring] = BuilderPendingPayment::default();
        }
    }
}

/// Compute signing root for a `BeaconBlockHeader` (208-byte SSZ): slot,
/// proposer_index, parent_root, state_root, body_root.
#[timed]
pub(crate) fn signing_root_for_block_header(header: &[u8], domain: &B256) -> B256 {
    let hb: &[u8; BEACON_BLOCK_HEADER_SIZE] =
        header[..BEACON_BLOCK_HEADER_SIZE].try_into().unwrap();
    let h = BeaconBlockHeader {
        slot: BeaconBlockHeaderView::slot(hb),
        proposer_index: BeaconBlockHeaderView::proposer_index(hb),
        parent_root: *BeaconBlockHeaderView::parent_root(hb),
        state_root: *BeaconBlockHeaderView::state_root(hb),
        body_root: *BeaconBlockHeaderView::body_root(hb),
    };
    let object_root = hash_tree_root_block_header(&h);
    bls::compute_signing_root(&object_root, domain)
}

/// Pass 1 — push both IndexedAttestation aggregate sigs per slashing entry.
#[timed]
pub fn collect_sigs_attester_slashings(
    imm: &Immutable,
    epoch: &EpochView,
    validators: &ValidatorsView,
    data: &[u8],
    active_scratch: &mut Vec<u32>,
    sig_batch: &mut SigBatch,
) -> Result<(), AttesterSlashingError> {
    let (fork_epoch, prev_ver, cur_ver) = epoch.fork_descriptor();
    for_each_ssz_list_item(
        data,
        |start, end| AttesterSlashingError::BadOffsets { start, end, parent_len: data.len() },
        |slashing| {
            let (off1, off2) = attester_slashing_inner_offsets(slashing)?;
            let i1 = attesting_indices_bytes(slashing, off1, off2);
            let i2 = attesting_indices_bytes(slashing, off2, slashing.len());

            for (ia_off, ia_end, indices) in [(off1, off2, i1), (off2, slashing.len(), i2)] {
                let ia = &slashing[ia_off..ia_end];
                let target_epoch = IndexedAttestationView::target_epoch(ia);
                let fv = bls::fork_version_at_epoch(fork_epoch, prev_ver, cur_ver, target_epoch);
                active_scratch.clear();
                let n_idx = indices.len() / 8;
                let count = validators.count();
                for k in 0..n_idx {
                    let vi = u64::from_le_bytes(indices[k * 8..k * 8 + 8].try_into().unwrap());
                    if vi as usize >= count {
                        return Err(AttesterSlashingError::ValidatorOutOfRange {
                            vi: vi as usize,
                            count,
                        });
                    }
                    active_scratch.push(vi as u32);
                }
                let data = IndexedAttestationView::data(ia);
                let sig: &[u8; 96] = IndexedAttestationView::signature(ia);
                let object_root = ssz_hash::hash_attestation_data(data.as_bytes());
                let domain = bls::compute_domain(
                    bls::DOMAIN_BEACON_ATTESTER,
                    fv,
                    &imm.genesis_validators_root,
                );
                let signing_root = bls::compute_signing_root(&object_root, &domain);
                sig_batch.push_aggregate(
                    active_scratch.iter().map(|&vi| validators.pubkey_decompressed(vi as usize)),
                    sig,
                    signing_root,
                );
            }
            Ok(())
        },
    )
}

/// Walk two ascending index sequences in lockstep, invoking `f(vi)` for each
/// value present in both. O(n+m). Returning `true` from `f` short-circuits —
/// used by the gossip path on first slashable match; the block path always
/// returns `false` and traverses the full intersection.
pub(crate) fn for_each_sorted_intersection(
    i1: impl IntoIterator<Item = u64>,
    i2: impl IntoIterator<Item = u64>,
    mut f: impl FnMut(usize) -> bool,
) {
    let (mut i1, mut i2) = (i1.into_iter(), i2.into_iter());
    let (mut x, mut y) = (i1.next(), i2.next());
    while let (Some(a), Some(b)) = (x, y) {
        match a.cmp(&b) {
            Ordering::Less => x = i1.next(),
            Ordering::Greater => y = i2.next(),
            Ordering::Equal => {
                if f(a as usize) {
                    return;
                }
                x = i1.next();
                y = i2.next();
            }
        }
    }
}

fn index_values(indices: &[u8]) -> impl Iterator<Item = u64> + '_ {
    indices.chunks_exact(8).map(|vi| u64::from_le_bytes(vi.try_into().unwrap()))
}

/// Pass 2 — validate data + state, slash the intersection. BLS verified.
pub fn process_attester_slashings(
    view: &mut StateWriterView,
    epoch: EpochView,
    cfg: &SpecConfig,
    data: &[u8],
    slashed_sink: &mut Vec<u32>,
) -> Result<u64, AttesterSlashingError> {
    if data.is_empty() {
        return Ok(0);
    }
    let is_gloas = epoch.since_gloas(view.imm);
    let proposer_index = get_beacon_proposer_index(&view.slot, epoch);
    let n = view.validators.count();
    let current_epoch = view.slot.state().slot / SLOTS_PER_EPOCH;

    let mut proposer_reward = 0;
    for_each_ssz_list_item(
        data,
        |start, end| AttesterSlashingError::BadOffsets { start, end, parent_len: data.len() },
        |slashing| {
            let (off1, off2) = attester_slashing_inner_offsets(slashing)?;
            let d1 = &slashing[off1 + 4..off1 + 132];
            let d2 = &slashing[off2 + 4..off2 + 132];
            if !is_slashable_attestation_data(d1, d2) {
                return Err(AttesterSlashingError::NotSlashableData);
            }
            let i1 = attesting_indices_bytes(slashing, off1, off2);
            let i2 = attesting_indices_bytes(slashing, off2, slashing.len());
            if !indices_sorted_unique(i1) || !indices_sorted_unique(i2) {
                return Err(AttesterSlashingError::IndicesNotSorted);
            }

            for indices in [i1, i2] {
                if let Some(last) = indices.chunks_exact(8).next_back() {
                    let vi = u64::from_le_bytes(last.try_into().unwrap());
                    if vi >= n as u64 {
                        return Err(AttesterSlashingError::ValidatorOutOfRange {
                            vi: vi as usize,
                            count: n,
                        });
                    }
                }
            }

            // Spec requires ≥1 currently-slashable validator in the
            // intersection; a no-op slashing makes the block invalid.
            let start = slashed_sink.len();
            let validators = view.validators.reader();
            for_each_sorted_intersection(index_values(i1), index_values(i2), |vi| {
                if validators.is_slashable(vi, current_epoch) {
                    slashed_sink.push(vi as u32);
                }
                false
            });
            if slashed_sink.len() == start {
                return Err(AttesterSlashingError::NoSlashedIntersection);
            }
            for &vi in &slashed_sink[start..] {
                proposer_reward += slash_validator(cfg, view, is_gloas, vi, proposer_index);
            }
            Ok(())
        },
    )?;
    Ok(proposer_reward)
}

/// Gossip's dedup, ahead of any validity check: does the intersection of the
/// two attestations' indices name a validator `seen` has not? Out-of-range
/// indices count, as in the spec, so a bad index is a REJECT later rather than
/// an IGNORE here. Unsorted lists are read as sets, as in the spec, through
/// sorted copies in `sort_buf`; no valid slashing needs them.
/// `None` when the slashing does not parse.
pub fn attester_slashing_names_unseen(
    slashing: &[u8],
    seen: impl Fn(usize) -> bool,
    sort_buf: &mut Vec<u64>,
) -> Option<bool> {
    let (off1, off2) = attester_slashing_inner_offsets(slashing).ok()?;
    let i1 = attesting_indices_bytes(slashing, off1, off2);
    let i2 = attesting_indices_bytes(slashing, off2, slashing.len());
    let mut unseen = false;
    let mut check = |vi| {
        unseen = !seen(vi);
        unseen
    };
    if indices_sorted_unique(i1) && indices_sorted_unique(i2) {
        for_each_sorted_intersection(index_values(i1), index_values(i2), check);
    } else {
        sort_buf.clear();
        sort_buf.extend(index_values(i1));
        sort_buf.sort_unstable();
        let n1 = sort_buf.len();
        sort_buf.extend(index_values(i2));
        sort_buf[n1..].sort_unstable();
        let (s1, s2) = sort_buf.split_at(n1);
        for_each_sorted_intersection(s1.iter().copied(), s2.iter().copied(), &mut check);
    }
    Some(unseen)
}

/// Gossip-side `AttesterSlashing` validator (single slashing, not the
/// block-body list form).
/// On success, `equivocating_out` is filled with the in-range intersection of
/// the two attestations' indices (the validators to mark equivocating in fork
/// choice). Its contents are meaningless when this returns `false`.
#[timed]
pub fn validate_attester_slashing_for_gossip(
    view: &StateReadView,
    slashing: &[u8],
    equivocating_out: &mut Vec<u32>,
    sig_batch: &mut SigBatch,
) -> bool {
    let (fork_epoch, prev_ver, cur_ver) = view.epoch.fork_descriptor();
    let Ok((off1, off2)) = attester_slashing_inner_offsets(slashing) else {
        return false;
    };
    let d1 = &slashing[off1 + 4..off1 + 132];
    let d2 = &slashing[off2 + 4..off2 + 132];
    if !is_slashable_attestation_data(d1, d2) {
        return false;
    }
    let i1 = attesting_indices_bytes(slashing, off1, off2);
    let i2 = attesting_indices_bytes(slashing, off2, slashing.len());
    if i1.len() / 8 > MAX_ATTESTING_INDICES || i2.len() / 8 > MAX_ATTESTING_INDICES {
        return false;
    }
    if !indices_sorted_unique(i1) || !indices_sorted_unique(i2) {
        return false;
    }

    let current_epoch = view.slot.current_epoch();
    let count = view.validators.count();
    let validators = view.validators;
    equivocating_out.clear();
    let mut any_slashable = false;
    for_each_sorted_intersection(index_values(i1), index_values(i2), |vi| {
        let vi32 = vi as u32;
        if vi < count {
            equivocating_out.push(vi32);
            if validators.is_slashable(vi, current_epoch) {
                any_slashable = true;
            }
        }
        false
    });
    if !any_slashable {
        return false;
    }

    sig_batch.clear();
    for (ia_off, ia_end, indices) in [(off1, off2, i1), (off2, slashing.len(), i2)] {
        let ia = &slashing[ia_off..ia_end];
        let target_epoch = IndexedAttestationView::target_epoch(ia);
        let fv = bls::fork_version_at_epoch(fork_epoch, prev_ver, cur_ver, target_epoch);
        let n_idx = indices.len() / 8;
        for k in 0..n_idx {
            let vi = u64::from_le_bytes(indices[k * 8..k * 8 + 8].try_into().unwrap()) as usize;
            if vi >= count {
                return false;
            }
        }
        let data = IndexedAttestationView::data(ia);
        let sig: &[u8; 96] = IndexedAttestationView::signature(ia);
        let object_root = ssz_hash::hash_attestation_data(data.as_bytes());
        let domain =
            bls::compute_domain(bls::DOMAIN_BEACON_ATTESTER, fv, &view.imm.genesis_validators_root);
        let signing_root = bls::compute_signing_root(&object_root, &domain);
        sig_batch.push_aggregate(
            (0..n_idx).map(|k| {
                let vi = u64::from_le_bytes(indices[k * 8..k * 8 + 8].try_into().unwrap()) as u32;
                view.validators.pubkey_decompressed(vi as usize)
            }),
            sig,
            signing_root,
        );
    }
    sig_batch.verify_all()
}

/// View an IndexedAttestation's attesting_indices SSZ bytes (skips the 228
/// byte fixed part: indices_offset(4) + data(128) + sig(96)).
#[inline]
pub(crate) fn attesting_indices_bytes(data: &[u8], start: usize, end: usize) -> &[u8] {
    if start + 228 > end || end > data.len() {
        return &[];
    }
    let slice = &data[start + 228..end];
    let whole = slice.len() - slice.len() % 8;
    &slice[..whole]
}

/// Returns the proposer's reward.
fn slash_validator(
    cfg: &SpecConfig,
    view: &mut StateWriterView,
    is_gloas: bool,
    vi: u32,
    proposer_index: u32,
) -> u64 {
    let current_epoch = view.slot.state().slot / SLOTS_PER_EPOCH;
    let effective_balance = view.validators.effective_balance(vi as usize);

    // The justification target sums count only unslashed attesters — drop the
    // contributions this validator already earned.
    let validators = view.validators.reader();
    let row = EpochBalancesRow {
        activation_epoch: validators.activation_epoch(vi as usize),
        exit_epoch: validators.exit_epoch(vi as usize),
        slashed: validators.is_slashed(vi as usize),
        effective_balance,
        previous_participation: view.previous_participation.get(vi as usize),
        current_participation: view.current_participation.get(vi as usize),
    };
    view.slot.epoch_balances_mut().remove_slashed(row, current_epoch);

    initiate_validator_exit(cfg, view, vi, current_epoch);
    view.validators.set_slashed(vi, true);
    let prev_wd = view.validators.withdrawable_epoch(vi as usize);
    let new_wd = max(prev_wd, current_epoch + EPOCHS_PER_SLASHINGS_VECTOR as u64);
    view.validators.set_withdrawable_epoch(vi, new_wd);

    // Spec: `state.slashings[current_epoch % SV] += effective_balance`.
    let bucket = (current_epoch % EPOCHS_PER_SLASHINGS_VECTOR as u64) as u32;
    let total = view.slashings.get(bucket as usize).saturating_add(effective_balance);
    view.slashings.set(bucket, total);

    let penalty = effective_balance / cfg.min_slashing_penalty_quotient;
    let bal_vi = view.balances.get(vi as usize);
    view.balances.set(vi, bal_vi.saturating_sub(penalty));

    // Spec: increase_balance(proposer, proposer_reward); increase_balance(
    // whistleblower, whistleblower_reward - proposer_reward). With no
    // explicit whistleblower (block-included slashings), whistleblower_index
    // defaults to proposer_index, so the proposer receives the full
    // whistleblower_reward.
    let whistleblower_reward = effective_balance / WHISTLEBLOWER_REWARD_QUOTIENT;
    let bal_pi = view.balances.get(proposer_index as usize);
    view.balances.set(proposer_index, bal_pi.saturating_add(whistleblower_reward));

    if is_gloas {
        clear_builder_payments_of(&mut view.slot, vi);
    }
    whistleblower_reward
}

pub(crate) fn is_slashable_attestation_data(d1: &[u8], d2: &[u8]) -> bool {
    if d1.len() < ATTESTATION_DATA_SIZE || d2.len() < ATTESTATION_DATA_SIZE {
        return false;
    }
    let d1f = AttestationDataView::new(d1[..ATTESTATION_DATA_SIZE].try_into().unwrap());
    let d2f = AttestationDataView::new(d2[..ATTESTATION_DATA_SIZE].try_into().unwrap());
    let s1 = d1f.source_epoch();
    let t1 = d1f.target_epoch();
    let s2 = d2f.source_epoch();
    let t2 = d2f.target_epoch();

    // Double vote: distinct data, same target epoch.
    if d1 != d2 && t1 == t2 {
        return true;
    }
    // Surround vote: data_1 surrounds data_2.
    s1 < s2 && t2 < t1
}

/// Spec: SSZ List[uint64] invariant — strictly ascending.
pub(crate) fn indices_sorted_unique(indices: &[u8]) -> bool {
    let n = indices.len() / 8;
    if n < 2 {
        return true;
    }
    let read = |i: usize| u64::from_le_bytes(indices[i * 8..i * 8 + 8].try_into().unwrap());
    let mut prev = read(0);
    for i in 1..n {
        let curr = read(i);
        if curr <= prev {
            return false;
        }
        prev = curr;
    }
    true
}

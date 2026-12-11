use core::cmp::min;

use flux_profiler::timed;
pub(crate) use silver_beacon_state_data::EFFECTIVE_BALANCE_INCREMENT;
use silver_beacon_state_data::{
    self as common, BLSPubkey, Checkpoint, EPOCHS_PER_SLASHINGS_VECTOR,
    EPOCHS_PER_SYNC_COMMITTEE_PERIOD, Epoch, EpochBalances, EpochView, EpochWriteView,
    Eth1WriteView, HistoricalSummary, LongtailGroup, LongtailId, LongtailWriteView,
    MIN_SEED_LOOKAHEAD, PARTICIPATION_FLAGS, PARTICIPATION_WEIGHTS, PROPOSER_LOOKAHEAD_SIZE,
    SLOTS_PER_EPOCH, SLOTS_PER_HISTORICAL_ROOT, SYNC_COMMITTEE_SIZE, SlotStateWriteView,
    SpecConfig, StateWriterView, SyncCommittees, TIMELY_TARGET_FLAG, ValidatorsView, bls,
};
use silver_preset::EPOCHS_PER_ETH1_VOTING_PERIOD;

use crate::{
    merkle,
    shuffling::{self, DOMAIN_BEACON_PROPOSER},
    stf::{
        common::StfScratch,
        process_builder_pending_payments, process_ptc_window,
        validator::{
            ActiveStatus, get_balance_churn_limit, initiate_validator_exit, is_active,
            sweep_epoch_balances,
        },
    },
};

pub(crate) const WEIGHT_DENOMINATOR: u64 = 64;
pub(crate) const PROPOSER_WEIGHT: u64 = 8;

// Balance constants (gwei).
const MIN_ACTIVATION_BALANCE: u64 = 32 * EFFECTIVE_BALANCE_INCREMENT;
const HYSTERESIS_QUOTIENT: u64 = 4;
const HYSTERESIS_DOWNWARD_MULTIPLIER: u64 = 1;
const HYSTERESIS_UPWARD_MULTIPLIER: u64 = 5;

// Rewards.
pub(crate) const BASE_REWARD_FACTOR: u64 = 64;

// Registry.
pub const MAX_PENDING_DEPOSITS_PER_EPOCH: usize = 16;

// Historical summaries emitted every this many epochs.
pub const HISTORICAL_SUMMARY_PERIOD: u64 = SLOTS_PER_HISTORICAL_ROOT as u64 / SLOTS_PER_EPOCH;

/// Run all epoch processing sub-functions in Fulu spec order. `epoch` is the
/// fork's private boundary writer, rolled and HELD by `process_slots` at the
/// advance's first boundary (one ring entry per advance, however many
/// boundaries it crosses). The longtail writer rolls here iff a rotation gate
/// fires and commits at the end, storing its id in `longtail_idx` — so a
/// second boundary in the same advance derives from the first's committed
/// entry (publish-last like the slot tiers).
#[timed]
pub fn process_epoch(
    cfg: &SpecConfig,
    view: &mut StateWriterView,
    epoch: &mut EpochWriteView,
    longtail: &mut LongtailGroup,
    longtail_idx: &mut Option<LongtailId>,
    scratch: &mut StfScratch,
) {
    let current_epoch = view.slot.state().slot / SLOTS_PER_EPOCH;
    let is_gloas = epoch.reader().since_gloas(view.imm);

    // Longtail boundary roll: once iff either rotation gate fires, derived
    // from the inherited entry (fresh off the base when no ancestor rotated).
    let next_epoch = current_epoch + 1;
    let rotates_summary = next_epoch.is_multiple_of(HISTORICAL_SUMMARY_PERIOD);
    let rotates_sync_committee = next_epoch.is_multiple_of(EPOCHS_PER_SYNC_COMMITTEE_PERIOD);
    let needs_longtail = rotates_sync_committee || rotates_summary;
    let mut longtail_w = needs_longtail.then(|| longtail.roll_inheriting(*longtail_idx));

    process_justification_and_finalization(view, epoch, current_epoch);
    let (flag_increments, registry_updates) =
        sweep_validators(cfg, view, &epoch.reader(), current_epoch);
    if current_epoch > 0 {
        apply_rewards_and_penalties(cfg, view, &epoch.reader(), current_epoch, flag_increments);
    }
    registry_updates.apply(cfg, view, current_epoch);
    process_slashings(cfg, view, current_epoch);
    if !epoch.reader().since_heze(view.imm) {
        process_eth1_data_reset(&mut view.eth1, current_epoch);
    }
    process_pending_deposits(cfg, view, epoch, &mut scratch.postponed);
    process_pending_consolidations(view);
    if is_gloas {
        process_builder_pending_payments(view, current_epoch);
    }
    process_effective_balance_updates(view, &mut scratch.replace_u64);
    epoch.set_increments(view.validators.iter_effective_balances());
    process_slashings_reset(view);
    process_randao_mixes_reset(view, current_epoch);
    if rotates_summary {
        let lt = longtail_w.as_mut().expect("longtail rolled at boundary");
        process_historical_summaries_update(view, lt);
    }
    process_participation_flag_updates(view);
    if rotates_sync_committee {
        let lt = longtail_w.as_mut().expect("longtail rolled at boundary");
        process_sync_committee_updates(
            view,
            lt,
            current_epoch,
            &mut scratch.active,
            &mut scratch.eff,
        );
    }
    process_proposer_lookahead(view, epoch, current_epoch, &mut scratch.active, &mut scratch.eff);
    if is_gloas {
        process_ptc_window(view, epoch, current_epoch);
    }

    // Last: until this runs, `total_active_balance` still answers for
    // `current_epoch`, which is what every pass above asks for.
    reseed_epoch_balances(view, next_epoch);

    // Commit the boundary-rolled longtail entry: its id surfaces only here,
    // after the rotation leaves are done mutating it.
    if let Some(w) = longtail_w {
        *longtail_idx = Some(w.commit());
    }
}

#[timed]
pub fn process_justification_and_finalization(
    view: &mut StateWriterView,
    epoch: &mut EpochWriteView,
    current_epoch: Epoch,
) {
    if current_epoch <= 1 {
        return;
    }
    let (prev_root, curr_root) = justification_target_roots(view, current_epoch);
    let es = epoch.state_mut();
    let (prev_just, curr_just, finalized, bits) = justification_transition(
        es.previous_justified_checkpoint,
        es.current_justified_checkpoint,
        es.finalized_checkpoint,
        es.justification_bits,
        prev_root,
        curr_root,
        current_epoch,
    );
    es.previous_justified_checkpoint = prev_just;
    es.current_justified_checkpoint = curr_just;
    es.finalized_checkpoint = finalized;
    es.justification_bits = bits;
}

/// Spec `compute_pulled_up_tip`: run justification + finalization on a block's
/// post-state read-only (without advancing a slot), returning its *unrealized*
/// `(justified, finalized)` checkpoints.
#[timed]
pub(crate) fn unrealized_checkpoints(
    view: &StateWriterView,
    es: &common::EpochState,
    current_epoch: Epoch,
) -> (Checkpoint, Checkpoint) {
    if current_epoch <= 1 {
        return (es.current_justified_checkpoint, es.finalized_checkpoint);
    }
    let (prev_root, curr_root) = justification_target_roots(view, current_epoch);
    let (_, curr_just, finalized, _) = justification_transition(
        es.previous_justified_checkpoint,
        es.current_justified_checkpoint,
        es.finalized_checkpoint,
        es.justification_bits,
        prev_root,
        curr_root,
        current_epoch,
    );
    (curr_just, finalized)
}

/// Target-vote supermajority roots for the previous / current epoch (spec 2/3
/// threshold). `None` when the threshold isn't met.
fn justification_target_roots(
    view: &StateWriterView,
    current_epoch: Epoch,
) -> (Option<common::B256>, Option<common::B256>) {
    let previous_epoch = current_epoch - 1;
    let balances = view.slot.epoch_balances();
    debug_assert_eq!(balances, sweep_epoch_balances(view, current_epoch));

    let prev_root = (balances.previous_target * 3 >= balances.total_active * 2)
        .then(|| view.block_roots.at_slot(previous_epoch * SLOTS_PER_EPOCH));
    let curr_root = (balances.current_target * 3 >= balances.total_active * 2)
        .then(|| view.block_roots.at_slot(current_epoch * SLOTS_PER_EPOCH));
    (prev_root, curr_root)
}

/// Pure justification + finalization bit logic. Given the pre-transition
/// checkpoints/bits and the supermajority roots, returns the post-transition
/// `(previous_justified, current_justified, finalized, justification_bits)`.
/// `finalized` is returned unchanged unless one of the four spec rules fires.
fn justification_transition(
    old_prev_justified: Checkpoint,
    old_curr_justified: Checkpoint,
    old_finalized: Checkpoint,
    old_bits: u8,
    prev_root: Option<common::B256>,
    curr_root: Option<common::B256>,
    current_epoch: Epoch,
) -> (Checkpoint, Checkpoint, Checkpoint, u8) {
    let previous_epoch = current_epoch - 1;
    let new_prev_justified = old_curr_justified;
    let mut new_curr_justified = old_curr_justified;
    let mut bits = (old_bits << 1) & 0x0F;

    if let Some(root) = prev_root {
        new_curr_justified = Checkpoint { epoch: previous_epoch, root };
        bits |= 0x02;
    }
    if let Some(root) = curr_root {
        new_curr_justified = Checkpoint { epoch: current_epoch, root };
        bits |= 0x01;
    }

    let mut finalized = old_finalized;
    if bits & 0x0E == 0x0E && old_prev_justified.epoch + 3 == current_epoch {
        finalized = old_prev_justified;
    }
    if bits & 0x06 == 0x06 && old_prev_justified.epoch + 2 == current_epoch {
        finalized = old_prev_justified;
    }
    if bits & 0x07 == 0x07 && old_curr_justified.epoch + 2 == current_epoch {
        finalized = old_curr_justified;
    }
    if bits & 0x03 == 0x03 && old_curr_justified.epoch + 1 == current_epoch {
        finalized = old_curr_justified;
    }
    (new_prev_justified, new_curr_justified, finalized, bits)
}

#[timed]
pub fn process_inactivity_updates(
    cfg: &SpecConfig,
    view: &mut StateWriterView,
    epoch: &EpochView,
    current_epoch: Epoch,
) {
    if current_epoch == 0 {
        return;
    }
    let inactivity = InactivityRule::new(cfg, epoch, current_epoch);
    let validators = view.validators.reader();
    let n = validators.count();
    let mut act = validators.iter_activation_epochs();
    let mut exit = validators.iter_exit_epochs();
    let mut withdr = validators.iter_withdrawable_epochs();
    let mut slashed_col = validators.iter_slashed();
    let mut prev_p = view.previous_participation.iter();
    for i in 0..n {
        let status = ActiveStatus {
            activation_epoch: act.next().unwrap(),
            exit_epoch: exit.next().unwrap(),
            slashed: slashed_col.next().unwrap(),
        };
        let delta = inactivity.delta(status, withdr.next().unwrap(), prev_p.next().unwrap());
        if delta != 0 {
            view.inactivity.add_at(i as u32, delta);
        }
    }
}

#[timed]
pub fn process_rewards_and_penalties(
    cfg: &SpecConfig,
    view: &mut StateWriterView,
    epoch: &EpochView,
    current_epoch: Epoch,
) {
    if current_epoch == 0 {
        return;
    }
    let flag_increments = flag_attesting_increments(view, current_epoch - 1);
    apply_rewards_and_penalties(cfg, view, epoch, current_epoch, flag_increments);
}

#[timed]
pub fn process_registry_updates(
    cfg: &SpecConfig,
    view: &mut StateWriterView,
    epoch: &EpochView,
    current_epoch: Epoch,
) {
    let rule = RegistryRule::new(cfg, epoch, current_epoch);
    let mut updates = RegistryUpdates::default();
    {
        let validators = view.validators.reader();
        let n = validators.count();
        let mut eff = validators.iter_effective_balances();
        let mut elig_col = validators.iter_activation_eligibility_epochs();
        let mut act_col = validators.iter_activation_epochs();
        let mut exit_col = validators.iter_exit_epochs();
        for vi in 0..n as u32 {
            let effective_balance = eff.next().unwrap();
            let elig = elig_col.next().unwrap();
            let act = act_col.next().unwrap();
            let exit = exit_col.next().unwrap();
            updates.classify(&rule, vi, effective_balance, elig, act, exit);
        }
    }
    updates.apply(cfg, view, current_epoch);
}

/// One sweep over what the inactivity, reward-flag and registry passes read,
/// in place of one each: the validator columns dominate their cost. Applies
/// the inactivity updates; the flag totals feed the rewards and the registry
/// updates apply in their spec position. Neither inactivity nor rewards write
/// a column the registry reads, so classifying early decides the same.
#[timed]
fn sweep_validators(
    cfg: &SpecConfig,
    view: &mut StateWriterView,
    epoch: &EpochView,
    current_epoch: Epoch,
) -> (FlagIncrements, RegistryUpdates) {
    let inactivity = (current_epoch > 0).then(|| InactivityRule::new(cfg, epoch, current_epoch));
    let previous_epoch = current_epoch.saturating_sub(1);
    let registry = RegistryRule::new(cfg, epoch, current_epoch);
    let mut flags = FlagIncrements::default();
    let mut updates = RegistryUpdates::default();

    let validators = view.validators.reader();
    let n = validators.count();
    let mut act = validators.iter_activation_epochs();
    let mut exit = validators.iter_exit_epochs();
    let mut withdr = validators.iter_withdrawable_epochs();
    let mut slashed_col = validators.iter_slashed();
    let mut eff = validators.iter_effective_balances();
    let mut elig_col = validators.iter_activation_eligibility_epochs();
    let mut prev_p = view.previous_participation.iter();
    for i in 0..n {
        let status = ActiveStatus {
            activation_epoch: act.next().unwrap(),
            exit_epoch: exit.next().unwrap(),
            slashed: slashed_col.next().unwrap(),
        };
        let withdrawable_epoch = withdr.next().unwrap();
        let effective_balance = eff.next().unwrap();
        let elig = elig_col.next().unwrap();
        let previous_participation = prev_p.next().unwrap();

        if let Some(inactivity) = &inactivity {
            let delta = inactivity.delta(status, withdrawable_epoch, previous_participation);
            if delta != 0 {
                view.inactivity.add_at(i as u32, delta);
            }
        }
        flags.add(status, previous_epoch, effective_balance, previous_participation);
        updates.classify(
            &registry,
            i as u32,
            effective_balance,
            elig,
            status.activation_epoch,
            status.exit_epoch,
        );
    }
    (flags, updates)
}

struct InactivityRule {
    current_epoch: Epoch,
    is_leak: bool,
    bias: i64,
    recovery: i64,
}

impl InactivityRule {
    fn new(cfg: &SpecConfig, epoch: &EpochView, current_epoch: Epoch) -> Self {
        Self {
            current_epoch,
            is_leak: is_inactivity_leak(cfg, epoch, current_epoch),
            bias: cfg.inactivity_score_bias as i64,
            recovery: cfg.inactivity_score_recovery_rate as i64,
        }
    }

    /// The spec's `saturating_sub(1)` / `s - min(recovery, s)` are saturating
    /// subtractions flooring at 0 — which `add_at`'s `saturating_add_signed`
    /// reproduces — so the delta depends only on participation/leak, not the
    /// current score. Zero for an ineligible validator.
    #[inline]
    fn delta(
        &self,
        status: ActiveStatus,
        withdrawable_epoch: Epoch,
        previous_participation: u8,
    ) -> i64 {
        if !status.eligible(withdrawable_epoch, self.current_epoch) {
            return 0;
        }
        let target_ok = previous_participation & TIMELY_TARGET_FLAG != 0 && !status.slashed;
        let mut delta = if target_ok { -1 } else { self.bias };
        if !self.is_leak {
            delta -= self.recovery;
        }
        delta
    }
}

/// Per-flag sum of effective-balance increments over previous-epoch active,
/// unslashed validators that set each timely flag.
#[derive(Default)]
struct FlagIncrements([u64; 3]);

impl FlagIncrements {
    #[inline]
    fn add(
        &mut self,
        status: ActiveStatus,
        previous_epoch: Epoch,
        effective_balance: u64,
        previous_participation: u8,
    ) {
        if !status.active_at(previous_epoch) || status.slashed {
            return;
        }
        let incs = effective_balance / EFFECTIVE_BALANCE_INCREMENT;
        for (fi, &flag) in PARTICIPATION_FLAGS.iter().enumerate() {
            if previous_participation & flag != 0 {
                self.0[fi] += incs;
            }
        }
    }
}

#[timed]
fn apply_rewards_and_penalties(
    cfg: &SpecConfig,
    view: &mut StateWriterView,
    epoch: &EpochView,
    current_epoch: Epoch,
    flag_increments: FlagIncrements,
) {
    let FlagIncrements(flag_increments) = flag_increments;
    let total_active = view.slot.total_active_balance(current_epoch);
    let sqrt_total = integer_sqrt(total_active);
    let base_reward_per_increment = EFFECTIVE_BALANCE_INCREMENT * BASE_REWARD_FACTOR / sqrt_total;
    let is_leak = is_inactivity_leak(cfg, epoch, current_epoch);
    let active_increments = total_active / EFFECTIVE_BALANCE_INCREMENT;

    let validators = view.validators.reader();
    let n = validators.count();
    let mut act = validators.iter_activation_epochs();
    let mut exit = validators.iter_exit_epochs();
    let mut slashed_col = validators.iter_slashed();
    let mut withdr = validators.iter_withdrawable_epochs();
    let mut eff = validators.iter_effective_balances();
    let mut prev_p = view.previous_participation.iter();
    let mut inact = view.inactivity.iter();
    for i in 0..n {
        let status = ActiveStatus {
            activation_epoch: act.next().unwrap(),
            exit_epoch: exit.next().unwrap(),
            slashed: slashed_col.next().unwrap(),
        };
        let withdrawable_epoch = withdr.next().unwrap();
        let effective_balance = eff.next().unwrap();
        let previous_participation = prev_p.next().unwrap();
        let inactivity_score = inact.next().unwrap();
        if !status.eligible(withdrawable_epoch, current_epoch) {
            continue;
        }
        let base_reward =
            (effective_balance / EFFECTIVE_BALANCE_INCREMENT) * base_reward_per_increment;
        let is_unslashed = !status.slashed;
        let mut reward: u64 = 0;
        let mut penalty: u64 = 0;
        for (fi, &flag) in PARTICIPATION_FLAGS.iter().enumerate() {
            let weight = PARTICIPATION_WEIGHTS[fi];
            let participating = is_unslashed && previous_participation & flag != 0;
            if participating && !is_leak {
                let num = base_reward * weight * flag_increments[fi];
                reward += num / (active_increments * WEIGHT_DENOMINATOR);
            } else if !participating && fi != 2 {
                penalty += base_reward * weight / WEIGHT_DENOMINATOR;
            }
        }
        let target_ok = is_unslashed && previous_participation & TIMELY_TARGET_FLAG != 0;
        if !target_ok {
            let pen_num = effective_balance * inactivity_score;
            penalty += pen_num / (cfg.inactivity_score_bias * cfg.inactivity_penalty_quotient);
        }
        if reward != penalty {
            view.balances.add_at(i as u32, reward as i64 - penalty as i64);
        }
    }
}

fn flag_attesting_increments(view: &StateWriterView, previous_epoch: Epoch) -> FlagIncrements {
    let mut flags = FlagIncrements::default();
    let validators = view.validators.reader();
    let n = validators.count();
    let mut act = validators.iter_activation_epochs();
    let mut exit = validators.iter_exit_epochs();
    let mut slashed_col = validators.iter_slashed();
    let mut eff = validators.iter_effective_balances();
    let mut prev_p = view.previous_participation.iter();
    for _ in 0..n {
        let status = ActiveStatus {
            activation_epoch: act.next().unwrap(),
            exit_epoch: exit.next().unwrap(),
            slashed: slashed_col.next().unwrap(),
        };
        flags.add(status, previous_epoch, eff.next().unwrap(), prev_p.next().unwrap());
    }
    flags
}

struct RegistryRule {
    current_epoch: Epoch,
    finalized_epoch: Epoch,
    activation_epoch_new: Epoch,
    ejection_balance: u64,
}

impl RegistryRule {
    fn new(cfg: &SpecConfig, epoch: &EpochView, current_epoch: Epoch) -> Self {
        Self {
            current_epoch,
            finalized_epoch: epoch.state().finalized_checkpoint.epoch,
            activation_epoch_new: current_epoch + 1 + cfg.max_seed_lookahead,
            ejection_balance: cfg.ejection_balance,
        }
    }
}

#[derive(Default)]
struct RegistryUpdates {
    eligible: Vec<(u32, Epoch)>,
    ejections: Vec<u32>,
    activations: Vec<(u32, Epoch)>,
}

impl RegistryUpdates {
    #[inline]
    fn classify(
        &mut self,
        rule: &RegistryRule,
        vi: u32,
        effective_balance: u64,
        elig: Epoch,
        act: Epoch,
        exit: Epoch,
    ) {
        let in_queue = elig == u64::MAX && effective_balance >= MIN_ACTIVATION_BALANCE;
        let active_now = act <= rule.current_epoch && rule.current_epoch < exit;
        if in_queue {
            self.eligible.push((vi, rule.current_epoch + 1));
        } else if active_now && effective_balance <= rule.ejection_balance {
            self.ejections.push(vi);
        } else if elig <= rule.finalized_epoch && act == u64::MAX {
            self.activations.push((vi, rule.activation_epoch_new));
        }
    }

    fn apply(self, cfg: &SpecConfig, view: &mut StateWriterView, current_epoch: Epoch) {
        for (vi, v) in self.eligible {
            view.validators.set_activation_eligibility_epoch(vi, v);
        }
        for vi in self.ejections {
            initiate_validator_exit(cfg, view, vi, current_epoch);
        }
        for (vi, v) in self.activations {
            view.validators.set_activation_epoch(vi, v);
        }
    }
}

#[timed]
pub fn process_slashings(cfg: &SpecConfig, view: &mut StateWriterView, current_epoch: Epoch) {
    let total_balance = view.slot.total_active_balance(current_epoch);

    // Spec: `sum(state.slashings)` over the whole vector. The column is indexed
    // by `epoch % SV` with every bucket live, so there is no spec-position
    // remapping and no current-bucket overlay to reproduce.
    let sum_slashings = view.slashings.iter().fold(0u64, |acc, bucket| acc.saturating_add(bucket));

    let adjusted =
        sum_slashings.saturating_mul(cfg.proportional_slashing_multiplier).min(total_balance);
    let target_withdrawable = current_epoch + EPOCHS_PER_SLASHINGS_VECTOR as u64 / 2;
    let total_increments = total_balance / EFFECTIVE_BALANCE_INCREMENT;
    let penalty_per_increment = if total_increments > 0 { adjusted / total_increments } else { 0 };

    let n = view.validators.count();
    let mut slashed_col = view.validators.reader().iter_slashed();
    for i in 0..n {
        if !slashed_col.next().unwrap() {
            continue;
        }
        if view.validators.withdrawable_epoch(i) != target_withdrawable {
            continue;
        }
        let effective_balance = view.validators.effective_balance(i);
        let penalty = penalty_per_increment * (effective_balance / EFFECTIVE_BALANCE_INCREMENT);
        view.balances.add_at(i as u32, -(penalty as i64));
    }
}

#[timed]
pub fn process_slashings_reset(view: &mut StateWriterView) {
    // Spec: `state.slashings[(current_epoch + 1) % SV] = 0`. `process_epoch`
    // runs before `advance_slot`, so the current epoch is still the completing
    // one and the bucket to clear is the next.
    let next_epoch = view.slot.state().slot / SLOTS_PER_EPOCH + 1;
    view.slashings.set((next_epoch % EPOCHS_PER_SLASHINGS_VECTOR as u64) as u32, 0);
}

/// Also re-weights `current_target`: a changed target-flagged attester
/// re-contributes at its new effective balance.
#[timed]
pub fn process_effective_balance_updates(
    view: &mut StateWriterView,
    scratch: &mut Vec<(u32, u64)>,
) {
    let hys_down =
        EFFECTIVE_BALANCE_INCREMENT * HYSTERESIS_DOWNWARD_MULTIPLIER / HYSTERESIS_QUOTIENT;
    let hys_up = EFFECTIVE_BALANCE_INCREMENT * HYSTERESIS_UPWARD_MULTIPLIER / HYSTERESIS_QUOTIENT;
    let current_epoch = view.slot.state().slot / SLOTS_PER_EPOCH;
    let mut current_target_delta = 0i64;
    scratch.clear();
    {
        let validators = view.validators.reader();
        let n = validators.count();
        let mut eff = validators.iter_effective_balances();
        let mut bal = view.balances.iter();
        let mut creds = validators.iter_credentials();
        for i in 0..n {
            let effective_balance = eff.next().unwrap();
            let b = bal.next().unwrap();
            let max_eff = creds.next().unwrap().max_effective_balance();
            let new = if b + hys_down < effective_balance || effective_balance + hys_up < b {
                (b - b % EFFECTIVE_BALANCE_INCREMENT).min(max_eff)
            } else {
                effective_balance
            };
            if new != effective_balance {
                scratch.push((i as u32, new));
                if view.current_participation.get(i) & TIMELY_TARGET_FLAG != 0 &&
                    !validators.is_slashed(i) &&
                    is_active(&validators, i as u32, current_epoch)
                {
                    current_target_delta += new as i64 - effective_balance as i64;
                }
            }
        }
    }
    view.validators.set_effective_balance_many(scratch);
    let target = &mut view.slot.epoch_balances_mut().current_target;
    *target = target.checked_add_signed(current_target_delta).expect("current_target underflow");
}

#[timed]
pub fn process_participation_flag_updates(view: &mut StateWriterView) {
    view.previous_participation.copy_from(&mut view.current_participation);
    view.current_participation.clear_to_zero();
}

/// The cache's epoch advances with the boundary: the target sums rotate with
/// their columns, and only the active-balance total refolds — its changes ride
/// activation/exit epochs set in past epochs, which no boundary pass revisits.
fn reseed_epoch_balances(view: &mut StateWriterView, next_epoch: Epoch) {
    let (active_validators, balance) =
        view.validators.reader().active_count_and_balance_at(next_epoch);
    let reseeded = EpochBalances {
        active_validators,
        total_active: balance.max(EFFECTIVE_BALANCE_INCREMENT),
        previous_target: view.slot.epoch_balances().current_target,
        current_target: 0,
    };
    debug_assert_eq!(reseeded, sweep_epoch_balances(view, next_epoch));
    *view.slot.epoch_balances_mut() = reseeded;
}

pub fn process_eth1_data_reset(eth1: &mut Eth1WriteView, current_epoch: Epoch) {
    let next_epoch = current_epoch + 1;
    if next_epoch.is_multiple_of(EPOCHS_PER_ETH1_VOTING_PERIOD) {
        eth1.clear();
    }
}

#[timed]
pub fn process_pending_deposits(
    cfg: &SpecConfig,
    view: &mut StateWriterView,
    epoch: &mut EpochWriteView,
    postponed: &mut Vec<common::PendingDeposit>,
) {
    let current_epoch = view.slot.state().slot / SLOTS_PER_EPOCH;
    let next_epoch = current_epoch + 1;
    let dep_balance_to_consume = epoch.state_mut().deposit_balance_to_consume;
    let available =
        dep_balance_to_consume + get_deposit_churn_limit(cfg, &view.slot, current_epoch);
    let finalized_slot = epoch.state_mut().finalized_checkpoint.epoch * SLOTS_PER_EPOCH;
    let heze = epoch.reader().since_heze(view.imm);

    postponed.clear();
    let mut processed_amount: u64 = 0;
    let mut next_deposit_index: usize = 0;
    let mut churn_limit_reached = false;

    let pending_len = view.pending.deposits.reader().len();
    for di in 0..pending_len {
        let deposit = *view.pending.deposits.reader().get(di);

        if deposit.slot > finalized_slot {
            break;
        }
        if next_deposit_index >= MAX_PENDING_DEPOSITS_PER_EPOCH {
            break;
        }

        let vi = view.validators.find_by_pubkey(&deposit.pubkey);
        let is_exited = vi.is_some_and(|v| view.validators.exit_epoch(v as usize) != u64::MAX);
        let is_withdrawn =
            vi.is_some_and(|v| view.validators.withdrawable_epoch(v as usize) < next_epoch);

        if is_withdrawn {
            apply_pending_deposit(view, &deposit, heze);
        } else if is_exited {
            postponed.push(deposit);
        } else {
            if processed_amount + deposit.amount > available {
                churn_limit_reached = true;
                break;
            }
            processed_amount += deposit.amount;
            apply_pending_deposit(view, &deposit, heze);
        }
        next_deposit_index += 1;
    }

    view.pending.deposits.drain(next_deposit_index);
    view.pending.deposits.append(postponed);

    epoch.state_mut().deposit_balance_to_consume =
        if churn_limit_reached { available - processed_amount } else { 0 };
}

#[timed]
fn apply_pending_deposit(view: &mut StateWriterView, deposit: &common::PendingDeposit, heze: bool) {
    if let Some(v) = view.validators.find_by_pubkey(&deposit.pubkey) {
        let balance = view.balances.get(v as usize);
        view.balances.set(v, balance.saturating_add(deposit.amount));
        return;
    }
    if heze && deposit.withdrawal_credentials.has_bls_credential() {
        return;
    }
    if !is_valid_deposit_signature(
        view.imm.genesis_fork_version,
        &deposit.pubkey,
        &deposit.withdrawal_credentials,
        deposit.amount,
        &deposit.signature,
    ) {
        return;
    }
    let pk_decompressed = blst::min_pk::PublicKey::from_bytes(&deposit.pubkey).unwrap_or_default();
    let idx =
        view.append_validator(deposit.pubkey, pk_decompressed, deposit.withdrawal_credentials);
    let initial_eff = min(
        deposit.amount - deposit.amount % EFFECTIVE_BALANCE_INCREMENT,
        deposit.withdrawal_credentials.max_effective_balance(),
    );
    view.validators.set_effective_balance(idx, initial_eff);
    view.balances.set(idx, deposit.amount);
}

#[timed]
pub fn is_valid_deposit_signature(
    genesis_fork_version: [u8; 4],
    pubkey: &[u8; 48],
    withdrawal_credentials: &common::Withdrawals,
    amount: u64,
    signature: &[u8; 96],
) -> bool {
    let domain = bls::compute_domain(bls::DOMAIN_DEPOSIT, genesis_fork_version, &[0u8; 32]);
    verify_deposit_signature(pubkey, withdrawal_credentials, amount, signature, &domain)
}

/// EIP-8282
pub(crate) fn is_valid_builder_deposit_signature(
    genesis_fork_version: [u8; 4],
    pubkey: &[u8; 48],
    withdrawal_credentials: &common::Withdrawals,
    amount: u64,
    signature: &[u8; 96],
) -> bool {
    let domain = bls::compute_domain(bls::DOMAIN_BUILDER_DEPOSIT, genesis_fork_version, &[0u8; 32]);
    verify_deposit_signature(pubkey, withdrawal_credentials, amount, signature, &domain)
}

fn verify_deposit_signature(
    pubkey: &[u8; 48],
    withdrawal_credentials: &common::Withdrawals,
    amount: u64,
    signature: &[u8; 96],
    domain: &[u8; 32],
) -> bool {
    let mut pk_chunk = [0u8; 64];
    pk_chunk[..48].copy_from_slice(pubkey);
    let pubkey_root = merkle::sha256(&pk_chunk);
    let mut amount_chunk = [0u8; 32];
    amount_chunk[..8].copy_from_slice(&amount.to_le_bytes());
    let deposit_msg_root =
        merkle::merkleize(&[pubkey_root, withdrawal_credentials.0, amount_chunk]);
    let signing_root = merkle::merkleize(&[deposit_msg_root, *domain]);
    bls::verify_deposit_signature(pubkey, signature, &signing_root)
}

#[timed]
pub fn process_pending_consolidations(view: &mut StateWriterView) {
    let current_epoch = view.slot.state().slot / SLOTS_PER_EPOCH;
    let next_epoch = current_epoch + 1;
    let mut next_pending: usize = 0;

    let pending_len = view.pending.consolidations.reader().len();
    for ci in 0..pending_len {
        let pc = *view.pending.consolidations.reader().get(ci);
        let src = pc.source_index as u32;
        if view.validators.is_slashed(src as usize) {
            next_pending += 1;
            continue;
        }
        if view.validators.withdrawable_epoch(src as usize) > next_epoch {
            break;
        }
        let tgt = pc.target_index as u32;
        let src_bal = view.balances.get(src as usize);
        let src_eff = view.validators.effective_balance(src as usize);
        let moved = min(src_bal, src_eff);
        view.balances.set(src, src_bal.saturating_sub(moved));
        let tgt_bal = view.balances.get(tgt as usize);
        view.balances.set(tgt, tgt_bal.saturating_add(moved));
        next_pending += 1;
    }
    view.pending.consolidations.drain(next_pending);
}

/// Gated by the hub: runs only when `current_epoch + 1` is a
/// `HISTORICAL_SUMMARY_PERIOD` multiple (which is what rolled `longtail`).
#[timed]
pub fn process_historical_summaries_update(
    view: &mut StateWriterView,
    longtail: &mut LongtailWriteView,
) {
    longtail.push_historical_summary(HistoricalSummary {
        block_summary_root: view.block_roots.hash_root(),
        state_summary_root: view.state_roots.hash_root(),
    });
}

#[timed]
pub fn process_randao_mixes_reset(view: &mut StateWriterView, current_epoch: Epoch) {
    view.randao_mixes.copy_to_next_epoch(current_epoch);
}

/// A member's deposit was finalized before it activated, so the finalized
/// index resolves it unless the finalized base lags the chain.
fn sync_committee_indices(
    validators: &ValidatorsView,
    pubkeys: &[BLSPubkey; SYNC_COMMITTEE_SIZE],
) -> [u32; SYNC_COMMITTEE_SIZE] {
    std::array::from_fn(|seat| {
        validators
            .find_by_finalized_pubkey(&pubkeys[seat])
            .unwrap_or_else(|| unfinalized_sync_committee_member(validators, &pubkeys[seat], seat))
    })
}

/// Kept out of line: inlining this rare fallback shifted the codegen of
/// unrelated hot loops (`Seed::shuffle` ran ~17% slower).
#[cold]
#[inline(never)]
fn unfinalized_sync_committee_member(
    validators: &ValidatorsView,
    pubkey: &BLSPubkey,
    seat: usize,
) -> u32 {
    let found = validators.find_by_pubkey(pubkey);
    silver_log::warn!(seat, ?found, "sync committee member not in finalized base");
    found.unwrap_or(SyncCommittees::unresolved())
}

/// Gated by the hub: runs only when `current_epoch + 1` is an
/// `EPOCHS_PER_SYNC_COMMITTEE_PERIOD` multiple (which is what rolled
/// `longtail`).
#[timed]
pub fn process_sync_committee_updates(
    view: &mut StateWriterView,
    longtail: &mut LongtailWriteView,
    current_epoch: Epoch,
    active_scratch: &mut Vec<u32>,
    eff_scratch: &mut Vec<u64>,
) {
    // Read seed/active-indices/effective-balances into locals FIRST,
    // then take &mut longtail.
    let sync_epoch = current_epoch + 1;
    let seed = shuffling::Seed::from_randao(
        &view.randao_mixes.reader(),
        sync_epoch,
        shuffling::DOMAIN_SYNC_COMMITTEE,
    );
    view.validators.reader().active_indices_into(sync_epoch, active_scratch);
    if active_scratch.is_empty() {
        return;
    }
    eff_scratch.clear();
    eff_scratch.extend(view.validators.iter_effective_balances());

    // The committee `next` holds now becomes current at the rotation below.
    let mut new_committee = *longtail.reader().sync_committees().next();

    // Indices for the promoted current committee, before the sampler
    // overwrites its pubkeys.
    let indices = sync_committee_indices(&view.validators.reader(), &new_committee.pubkeys);

    let mut sampler = seed.sampler(active_scratch.len());
    let mut selected = 0usize;
    while selected < SYNC_COMMITTEE_SIZE {
        let (candidate, accepted) = sampler.next(active_scratch, eff_scratch);
        if accepted {
            new_committee.pubkeys[selected] = *view.validators.pubkey(candidate);
            selected += 1;
        }
    }
    new_committee.aggregate_pubkey = bls::aggregate_pubkeys(&new_committee.pubkeys);

    longtail.rotate_sync_committees(&new_committee, indices);
}

#[timed]
pub fn process_proposer_lookahead(
    view: &mut StateWriterView,
    epoch: &mut EpochWriteView,
    current_epoch: Epoch,
    active_scratch: &mut Vec<u32>,
    eff_scratch: &mut Vec<u64>,
) {
    let slots_per_epoch = SLOTS_PER_EPOCH as usize;
    let last_epoch_start = PROPOSER_LOOKAHEAD_SIZE - slots_per_epoch;
    let target_epoch = current_epoch + MIN_SEED_LOOKAHEAD + 1;

    // Read seed/active-indices into locals FIRST, then take &mut epoch.
    let seed = shuffling::Seed::from_randao(
        &view.randao_mixes.reader(),
        target_epoch,
        DOMAIN_BEACON_PROPOSER,
    );
    view.validators.reader().active_indices_into(target_epoch, active_scratch);
    if epoch.reader().since_gloas(view.imm) {
        retain_unslashed(active_scratch, &view.validators.reader());
    }
    eff_scratch.clear();
    eff_scratch.extend(view.validators.iter_effective_balances());

    let es = epoch.state_mut();
    es.proposer_lookahead.copy_within(slots_per_epoch.., 0);
    for i in 0..slots_per_epoch {
        let slot = target_epoch * SLOTS_PER_EPOCH + i as u64;
        let proposer = seed.proposer_index(active_scratch, eff_scratch, slot);
        es.proposer_lookahead[last_epoch_start + i] = proposer as u64;
    }
}

/// EIP-8045: restrict a candidate index set to unslashed validators.
fn retain_unslashed(indices: &mut Vec<u32>, validators: &ValidatorsView) {
    indices.retain(|&i| !validators.is_slashed(i as usize));
}

#[inline]
#[timed]
fn get_deposit_churn_limit(
    cfg: &SpecConfig,
    slot: &SlotStateWriteView,
    current_epoch: Epoch,
) -> u64 {
    let cap = if cfg.gloas_active_at(current_epoch) {
        cfg.max_per_epoch_activation_churn_limit_gloas
    } else {
        cfg.max_per_epoch_activation_exit_churn_limit
    };
    min(cap, get_balance_churn_limit(cfg, slot, current_epoch))
}

/// Inactivity-leak predicate: the chain hasn't finalized for more than
/// `min_epochs_to_inactivity_penalty` epochs before the previous one.
fn is_inactivity_leak(cfg: &SpecConfig, epoch: &EpochView, current_epoch: Epoch) -> bool {
    let previous_epoch = current_epoch.saturating_sub(1);
    let finalized = epoch.state().finalized_checkpoint.epoch;
    previous_epoch.saturating_sub(finalized) > cfg.min_epochs_to_inactivity_penalty
}

pub fn integer_sqrt(n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    let mut x = n;
    let mut y = x.div_ceil(2);
    while y < x {
        x = y;
        y = (x + n / x) / 2;
    }
    x
}

#[cfg(test)]
mod tests {
    use blst::{
        BLST_ERROR, blst_fp_from_uint64, blst_p1, blst_p1_add_or_double_affine, blst_p1_affine,
        blst_p1_affine_in_g1, blst_p1_affine_on_curve, blst_p1_from_affine, blst_p1_to_affine,
        min_pk::{PublicKey, SecretKey},
    };
    use silver_beacon_state_data::{B256, HEZE_FORK_VERSION, PendingDeposit, ValSeed, Withdrawals};

    use super::*;

    const MAX_EFFECTIVE_BALANCE: u64 = 32 * EFFECTIVE_BALANCE_INCREMENT;

    use silver_beacon_state_data::{EpochGroup, EpochId, EpochState, EpochStateFinalized};

    fn checkpoint(epoch: Epoch, tag: u8) -> Checkpoint {
        let mut root = [0u8; 32];
        root[0] = tag;
        Checkpoint { epoch, root }
    }

    /// A member appended in a fork but not yet in the finalized base still
    /// resolves; only an unknown pubkey stays unresolved.
    #[test]
    fn sync_committee_indices_resolve_members_past_the_finalized_base() {
        use silver_beacon_state_data::{FinalizedValidators, HashFormat, ValidatorsGroup};

        let mut group = ValidatorsGroup::new(
            FinalizedValidators::try_new(&[], None).unwrap(),
            HashFormat::Fixed,
        );
        let id = {
            let mut w = group.roll_fresh();
            w.append([1; 48], PublicKey::default(), Withdrawals::default());
            w.append([2; 48], PublicKey::default(), Withdrawals::default());
            w.commit()
        };
        let mut pubkeys = [[2; 48]; SYNC_COMMITTEE_SIZE];
        pubkeys[0] = [1; 48];
        pubkeys[1] = [9; 48];

        let indices = sync_committee_indices(&group.view(id), &pubkeys);
        assert_eq!(indices[0], 0);
        assert_eq!(indices[1], SyncCommittees::unresolved());
        assert_eq!(indices[2], 1);
    }

    /// Pure justification/finalization bit logic. The mutating epoch path and
    /// the read-only `unrealized_checkpoints` share this helper, so these cases
    /// guard both against drift.
    #[test]
    fn justification_transition_rules() {
        let r = |t: u8| {
            let mut x = [0u8; 32];
            x[0] = t;
            x
        };

        // No supermajority: previous <- current, current unchanged, bits shift
        // left, finalized untouched.
        let (p, c, f, b) = justification_transition(
            checkpoint(3, 2),
            checkpoint(4, 1),
            checkpoint(2, 3),
            0b0001,
            None,
            None,
            5,
        );
        assert_eq!(p, checkpoint(4, 1));
        assert_eq!(c, checkpoint(4, 1));
        assert_eq!(f, checkpoint(2, 3));
        assert_eq!(b, 0b0010);

        // Current epoch justifies: current <- {current_epoch, root}, bit 0 set.
        let (_, c, _, b) = justification_transition(
            checkpoint(3, 2),
            checkpoint(3, 1),
            checkpoint(2, 3),
            0b0000,
            None,
            Some(r(9)),
            5,
        );
        assert_eq!(c, Checkpoint { epoch: 5, root: r(9) });
        assert_eq!(b & 0x01, 0x01);

        // Previous epoch justifies: current <- {previous_epoch, root}, bit 1 set.
        let (_, c, _, b) = justification_transition(
            checkpoint(3, 2),
            checkpoint(3, 1),
            checkpoint(2, 3),
            0b0000,
            Some(r(8)),
            None,
            5,
        );
        assert_eq!(c, Checkpoint { epoch: 4, root: r(8) });
        assert_eq!(b & 0x02, 0x02);

        // Finalize rule 0x03: bits {0,1}, current_justified one epoch back.
        let (_, _, f, _) = justification_transition(
            checkpoint(3, 2),
            checkpoint(4, 1),
            checkpoint(2, 3),
            0b0001,
            None,
            Some(r(9)),
            5,
        );
        assert_eq!(f, checkpoint(4, 1));

        // Finalize rule 0x07: bits {0,1,2}, current_justified two epochs back.
        let (_, _, f, _) = justification_transition(
            checkpoint(2, 2),
            checkpoint(3, 1),
            checkpoint(1, 3),
            0b0011,
            None,
            Some(r(9)),
            5,
        );
        assert_eq!(f, checkpoint(3, 1));

        // Finalize rule 0x06: bits {1,2}, previous_justified two epochs back.
        let (_, _, f, _) = justification_transition(
            checkpoint(3, 2),
            checkpoint(4, 1),
            checkpoint(1, 3),
            0b0011,
            Some(r(8)),
            None,
            5,
        );
        assert_eq!(f, checkpoint(3, 2));

        // Finalize rule 0x0E: bits {1,2,3}, previous_justified three back.
        let (_, _, f, _) = justification_transition(
            checkpoint(2, 2),
            checkpoint(4, 1),
            checkpoint(1, 3),
            0b0111,
            Some(r(8)),
            None,
            5,
        );
        assert_eq!(f, checkpoint(2, 2));
    }

    /// Build the deposit signing root for a (pubkey, wc, amount) triple.
    fn deposit_signing_root(
        genesis_fork_version: [u8; 4],
        pubkey: &[u8; 48],
        wc: &Withdrawals,
        amount: u64,
    ) -> B256 {
        let mut pk_chunk = [0u8; 64];
        pk_chunk[..48].copy_from_slice(pubkey);
        let pubkey_root = merkle::sha256(&pk_chunk);
        let mut amt = [0u8; 32];
        amt[..8].copy_from_slice(&amount.to_le_bytes());
        let msg_root = merkle::merkleize(&[pubkey_root, wc.0, amt]);

        let domain = bls::compute_domain(bls::DOMAIN_DEPOSIT, genesis_fork_version, &[0u8; 32]);
        merkle::merkleize(&[msg_root, domain])
    }

    /// Epoch-tier base anchored at `current_epoch` with `finalized_checkpoint`
    /// pinned there and a generous `deposit_balance_to_consume` so the churn
    /// gate never masks the signature-handling assertions. The epoch tier rides
    /// its own group; `TestState::new` builds the group from this base and
    /// derives the anchor slot from it.
    fn fresh(current_epoch: u64) -> EpochStateFinalized {
        EpochStateFinalized::from_state(EpochState {
            finalized_checkpoint: checkpoint(current_epoch, 0x01),
            deposit_balance_to_consume: u64::MAX / 2,
            ..Default::default()
        })
    }

    /// Roll the boundary epoch writer off the inherited `epoch_idx` and run
    /// `leaf` over it — the harness analog of `process_epoch`'s boundary roll
    /// (no longtail: these cases never touch it). Returns the committed id.
    fn at_boundary(
        view: &mut StateWriterView<'_>,
        epoch: &mut EpochGroup,
        epoch_idx: Option<EpochId>,
        leaf: impl FnOnce(&mut StateWriterView, &mut EpochWriteView),
    ) -> EpochId {
        let mut epoch_w = match epoch_idx {
            Some(pe) => epoch.roll_from(pe),
            None => epoch.roll_fresh(),
        };
        leaf(view, &mut epoch_w);
        epoch_w.commit()
    }

    use crate::test_state::TestState;

    /// Fixed secret key reused across the valid-signature tests.
    fn test_keypair() -> (SecretKey, [u8; 48]) {
        let sk_bytes: [u8; 32] = [
            0x26, 0x3d, 0xbd, 0x79, 0x2f, 0x5b, 0x1b, 0xe4, 0x7e, 0xd8, 0x5f, 0x89, 0x38, 0xc0,
            0xf2, 0x95, 0x86, 0xaf, 0x0d, 0x3a, 0xc7, 0xb9, 0x77, 0xf2, 0x1c, 0x27, 0x8f, 0xe1,
            0x46, 0x20, 0x40, 0xe3,
        ];
        let sk = SecretKey::from_bytes(&sk_bytes).unwrap();
        let pk = sk.sk_to_pk().to_bytes();
        (sk, pk)
    }

    #[test]
    fn pending_deposit_valid_sig_adds_validator() {
        let mut st = TestState::new(fresh(10), &[]);
        let sid = st.state_id;
        let (mut view, epoch, _) = st.view();

        let (sk, pk) = test_keypair();
        let wc = Withdrawals([0xAAu8; 32]);
        let amount = 32_000_000_000u64;
        let signing_root = deposit_signing_root([0; 4], &pk, &wc, amount);
        let dst = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
        let sig = sk.sign(&signing_root, dst, &[]).to_bytes();

        view.pending.deposits.push(PendingDeposit {
            pubkey: pk,
            withdrawal_credentials: wc,
            amount,
            signature: sig,
            slot: 0, // genesis deposit
        });

        at_boundary(&mut view, epoch, sid.epoch_idx, |v, e| {
            process_pending_deposits(&SpecConfig::mainnet(), v, e, &mut Vec::new());
        });

        assert_eq!(view.validators.count(), 1);
        assert_eq!(*view.validators.pubkey(0), pk);
        assert_eq!(view.balances.get(0), amount);
        assert_eq!(view.pending.deposits.reader().len(), 0);
    }

    fn signed_deposit(withdrawal_credentials: Withdrawals) -> PendingDeposit {
        let (sk, pubkey) = test_keypair();
        let amount = 32_000_000_000u64;
        let signing_root = deposit_signing_root([0; 4], &pubkey, &withdrawal_credentials, amount);
        let dst = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
        let signature = sk.sign(&signing_root, dst, &[]).to_bytes();
        PendingDeposit { pubkey, withdrawal_credentials, amount, signature, slot: 0 }
    }

    fn fresh_heze(current_epoch: u64) -> EpochStateFinalized {
        let mut state = *fresh(current_epoch).state();
        state.fork.current_version = HEZE_FORK_VERSION;
        EpochStateFinalized::from_state(state)
    }

    #[test]
    fn heze_drops_a_new_bls_validator_without_refund() {
        let mut st = TestState::new(fresh_heze(10), &[]);
        let sid = st.state_id;
        let (mut view, epoch, _) = st.view();
        view.pending.deposits.push(signed_deposit(Withdrawals::ZERO));

        at_boundary(&mut view, epoch, sid.epoch_idx, |v, e| {
            process_pending_deposits(&SpecConfig::mainnet(), v, e, &mut Vec::new());
        });

        assert_eq!(view.validators.count(), 0);
        assert_eq!(view.pending.deposits.reader().len(), 0);
    }

    #[test]
    fn heze_tops_up_an_existing_bls_validator() {
        let (_, pubkey) = test_keypair();
        let seed = ValSeed {
            pubkey,
            withdrawal_credentials: Withdrawals::ZERO,
            balance: 32_000_000_000,
            effective_balance: 32_000_000_000,
            ..Default::default()
        };
        let mut st = TestState::new(fresh_heze(10), &[seed]);
        let sid = st.state_id;
        let (mut view, epoch, _) = st.view();
        view.pending.deposits.push(signed_deposit(Withdrawals::ZERO));

        at_boundary(&mut view, epoch, sid.epoch_idx, |v, e| {
            process_pending_deposits(&SpecConfig::mainnet(), v, e, &mut Vec::new());
        });

        assert_eq!(view.validators.count(), 1);
        assert_eq!(view.balances.get(0), 64_000_000_000);
    }

    /// Devnets have a non-zero `GENESIS_FORK_VERSION`, and the deposit domain
    /// is computed from it, not from mainnet's zero version.
    #[test]
    fn pending_deposit_signed_under_genesis_fork_version_adds_validator() {
        let genesis_fork_version = [0x10, 0x73, 0x31, 0x83];
        let mut st = TestState::new(fresh(10), &[]);
        st.bs.immutable.genesis_fork_version = genesis_fork_version;
        let sid = st.state_id;
        let (mut view, epoch, _) = st.view();

        let (sk, pk) = test_keypair();
        let wc = Withdrawals([0xAAu8; 32]);
        let amount = 32_000_000_000u64;
        let dst = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
        for version in [[0; 4], genesis_fork_version] {
            let signing_root = deposit_signing_root(version, &pk, &wc, amount);
            view.pending.deposits.push(PendingDeposit {
                pubkey: pk,
                withdrawal_credentials: wc,
                amount,
                signature: sk.sign(&signing_root, dst, &[]).to_bytes(),
                slot: 0,
            });
        }

        at_boundary(&mut view, epoch, sid.epoch_idx, |v, e| {
            process_pending_deposits(&SpecConfig::mainnet(), v, e, &mut Vec::new());
        });

        assert_eq!(view.validators.count(), 1, "only the genesis-version signature is valid");
        assert_eq!(view.balances.get(0), amount);
    }

    /// EF's `slashings_reset` vector has a zero current bucket, so it cannot
    /// catch a reset that clears the wrong one.
    #[test]
    fn slashings_reset_clears_only_the_next_bucket() {
        let current_epoch = 5u64;
        let epoch_base = EpochStateFinalized::from_state(EpochState {
            finalized_checkpoint: checkpoint(current_epoch, 0x01),
            deposit_balance_to_consume: u64::MAX / 2,
            ..Default::default()
        });

        let mut st = TestState::new(epoch_base, &[]);
        let (mut view, _, _) = st.view();

        let cur = (current_epoch % EPOCHS_PER_SLASHINGS_VECTOR as u64) as u32;
        let next = ((current_epoch + 1) % EPOCHS_PER_SLASHINGS_VECTOR as u64) as u32;
        view.slashings.set(cur, 100);
        view.slashings.set(next, 77);

        process_slashings_reset(&mut view);

        // Spec: only the next epoch's bucket is cleared; the completing epoch's
        // total stays put for `process_slashings` in the epochs that follow.
        assert_eq!(view.slashings.get(cur as usize), 100, "completing epoch's total must survive");
        assert_eq!(view.slashings.get(next as usize), 0, "next epoch's bucket must be cleared");
    }

    #[test]
    fn pending_deposit_invalid_sig_rejected() {
        let mut st = TestState::new(fresh(10), &[]);
        let sid = st.state_id;
        let (mut view, epoch, _) = st.view();

        // Zeroed (invalid) signature; pubkey also bogus, but the sig check
        // rejects first.
        view.pending.deposits.push(PendingDeposit {
            pubkey: [0x01u8; 48],
            withdrawal_credentials: Withdrawals::ZERO,
            amount: 32_000_000_000,
            signature: [0u8; 96],
            slot: 0,
        });

        at_boundary(&mut view, epoch, sid.epoch_idx, |v, e| {
            process_pending_deposits(&SpecConfig::mainnet(), v, e, &mut Vec::new());
        });

        // Deposit consumed from queue but validator NOT added.
        assert_eq!(view.validators.count(), 0);
        assert_eq!(view.pending.deposits.reader().len(), 0);
    }

    #[test]
    fn pending_deposit_non_subgroup_key_rejected() {
        let (sk, _) = test_keypair();
        let raw = sk.sk_to_pk().into();
        let mut torsion = blst_p1_affine::default();
        let mut point = blst_p1::default();
        let mut sum = blst_p1::default();
        let mut affine = blst_p1_affine::default();
        // (0, 2) has order three; adding it preserves the unchecked pairing verdict.
        unsafe {
            blst_fp_from_uint64(&mut torsion.y, [2, 0, 0, 0, 0, 0].as_ptr());
            assert!(blst_p1_affine_on_curve(&torsion));
            assert!(!blst_p1_affine_in_g1(&torsion));
            blst_p1_from_affine(&mut point, &raw);
            blst_p1_add_or_double_affine(&mut sum, &point, &torsion);
            blst_p1_to_affine(&mut affine, &sum);
        }
        let pubkey = PublicKey::from(affine).to_bytes();
        let decoded = PublicKey::from_bytes(&pubkey).unwrap();
        assert_eq!(decoded.validate(), Err(BLST_ERROR::BLST_POINT_NOT_IN_GROUP));
        let withdrawal_credentials = Withdrawals([0xAA; 32]);
        let amount = 32_000_000_000;
        let signing_root = deposit_signing_root([0; 4], &pubkey, &withdrawal_credentials, amount);
        let signature = sk.sign(&signing_root, bls::DST, &[]);
        assert_eq!(
            signature.verify(true, &signing_root, bls::DST, &[], &decoded, false),
            BLST_ERROR::BLST_SUCCESS,
            "the subgroup check must be responsible for rejection"
        );

        let mut st = TestState::new(fresh(10), &[]);
        let sid = st.state_id;
        let (mut view, epoch, _) = st.view();
        view.pending.deposits.push(PendingDeposit {
            pubkey,
            withdrawal_credentials,
            amount,
            signature: signature.to_bytes(),
            slot: 0,
        });
        at_boundary(&mut view, epoch, sid.epoch_idx, |v, e| {
            process_pending_deposits(&SpecConfig::mainnet(), v, e, &mut Vec::new());
        });
        assert_eq!(view.validators.count(), 0);
        assert_eq!(view.pending.deposits.reader().len(), 0);
    }

    #[test]
    fn pending_deposit_existing_validator_no_sig_check() {
        let (_sk, pk) = test_keypair();
        // Pre-existing active validator at max effective balance.
        let seeds = [ValSeed {
            pubkey: pk,
            withdrawal_credentials: Withdrawals::ZERO,
            effective_balance: MAX_EFFECTIVE_BALANCE,
            balance: MAX_EFFECTIVE_BALANCE,
            activation_epoch: 0,
            exit_epoch: u64::MAX,
        }];
        // Existing validator's base balance must live in the balances base.
        let mut st = TestState::new(fresh(10), &seeds);
        let sid = st.state_id;
        let (mut view, epoch, _) = st.view();

        // Top-up to existing validator — signature is ignored per spec.
        let top_up = 1_000_000_000u64;
        view.pending.deposits.push(PendingDeposit {
            pubkey: pk,
            withdrawal_credentials: Withdrawals::ZERO,
            amount: top_up,
            signature: [0u8; 96], // invalid sig, doesn't matter
            slot: 0,
        });

        at_boundary(&mut view, epoch, sid.epoch_idx, |v, e| {
            process_pending_deposits(&SpecConfig::mainnet(), v, e, &mut Vec::new());
        });

        assert_eq!(view.validators.count(), 1);
        assert_eq!(view.balances.get(0), MAX_EFFECTIVE_BALANCE + top_up);
        assert_eq!(view.pending.deposits.reader().len(), 0);
    }
}

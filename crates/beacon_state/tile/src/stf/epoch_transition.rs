use flux_profiler::timed;
use silver_beacon_state_data::{
    EPOCHS_PER_SYNC_COMMITTEE_PERIOD, Epoch, EpochView, EpochWriteView, ForkWriter, LongtailGroup,
    LongtailId, SLOTS_PER_EPOCH, SpecConfig, StateWriterView,
};

use crate::stf::{
    block::{maybe_upgrade_fork, process_slot, process_slots},
    common::StfScratch,
    epoch::{
        FlagIncrements, HISTORICAL_SUMMARY_PERIOD, RegistryUpdates, apply_rewards_and_penalties,
        process_effective_balance_updates, process_eth1_data_reset,
        process_historical_summaries_update, process_justification_and_finalization,
        process_participation_flag_updates, process_pending_consolidations,
        process_pending_deposits, process_proposer_lookahead, process_randao_mixes_reset,
        process_slashings, process_slashings_reset, process_sync_committee_updates,
        reseed_epoch_balances, sweep_validators,
    },
    process_builder_pending_payments, process_ptc_window,
};

#[derive(Clone, Copy)]
enum Stage {
    Sweep { next_validator: usize },
    Rewards { next_validator: usize },
    Registry,
    Rotation,
}

/// Spec `process_epoch` in resumable pieces, in spec order. The state between
/// two pieces is no spec state: only the next piece may build on it.
///
/// What a piece hands to a later one lives here, so the pieces may run on
/// successive forks, each rolled from the commit of the one before.
pub struct EpochTransition {
    stage: Stage,
    validators_per_piece: usize,
    flag_increments: FlagIncrements,
    registry_updates: RegistryUpdates,
}

impl EpochTransition {
    /// The sweep and the rewards take `validators_per_piece` validators a
    /// piece: each commit then rehashes only that range's balance pages.
    pub fn new(validators_per_piece: usize) -> Self {
        assert!(validators_per_piece > 0);
        Self {
            stage: Stage::Sweep { next_validator: 0 },
            validators_per_piece,
            flag_increments: FlagIncrements::default(),
            registry_updates: RegistryUpdates::default(),
        }
    }

    fn in_one_piece() -> Self {
        Self::new(usize::MAX)
    }

    /// The other pieces only read the epoch tier, so their fork needs no
    /// entry of its own.
    fn writes_epoch_tier(&self) -> bool {
        !matches!(self.stage, Stage::Sweep { next_validator: 1.. } | Stage::Rewards { .. })
    }

    /// `false` once the last piece ran. The longtail tier rolls inside the
    /// rotation piece iff a rotation gate fires, and `longtail_idx` names its
    /// entry from then on.
    fn step(
        &mut self,
        cfg: &SpecConfig,
        view: &mut StateWriterView,
        epoch: &mut EpochWriteView,
        longtail: &mut LongtailGroup,
        longtail_idx: &mut Option<LongtailId>,
        scratch: &mut StfScratch,
    ) -> bool {
        let current_epoch = view.slot.state().slot / SLOTS_PER_EPOCH;
        match self.stage {
            Stage::Sweep { next_validator: 0 } => {
                process_justification_and_finalization(view, epoch, current_epoch);
                self.validator_range_piece(cfg, view, &epoch.reader(), current_epoch);
            }
            Stage::Sweep { .. } | Stage::Rewards { .. } => {
                self.validator_range_piece(cfg, view, &epoch.reader(), current_epoch);
            }
            Stage::Registry => {
                self.apply_registry_and_balances(cfg, view, epoch, current_epoch, scratch);
                self.stage = Stage::Rotation;
            }
            Stage::Rotation => {
                rotate(view, epoch, longtail, longtail_idx, current_epoch, scratch);
                if epoch.reader().since_gloas(view.imm) {
                    process_ptc_window(view, epoch, current_epoch);
                }
                // Last: until this runs, `total_active_balance` still answers
                // for `current_epoch`, which is what every pass above asks for.
                reseed_epoch_balances(view, current_epoch + 1);
                return false;
            }
        }
        true
    }

    /// The validator count is fixed until the registry piece appends deposits.
    fn validator_range_piece(
        &mut self,
        cfg: &SpecConfig,
        view: &mut StateWriterView,
        epoch: &EpochView,
        current_epoch: Epoch,
    ) {
        let count = view.validators.count();
        let (Stage::Sweep { next_validator } | Stage::Rewards { next_validator }) = self.stage
        else {
            unreachable!("validator ranges belong to the sweep and the rewards");
        };
        let range =
            next_validator..next_validator.saturating_add(self.validators_per_piece).min(count);
        let range_end = range.end;
        let has_rewards = current_epoch > 0;

        self.stage = match self.stage {
            Stage::Sweep { .. } => {
                let Self { flag_increments, registry_updates, .. } = self;
                sweep_validators(
                    cfg,
                    view,
                    epoch,
                    current_epoch,
                    range,
                    flag_increments,
                    registry_updates,
                );
                match (range_end < count, has_rewards) {
                    (true, _) => Stage::Sweep { next_validator: range_end },
                    (false, true) => Stage::Rewards { next_validator: 0 },
                    (false, false) => Stage::Registry,
                }
            }
            _ => {
                apply_rewards_and_penalties(
                    cfg,
                    view,
                    epoch,
                    current_epoch,
                    &self.flag_increments,
                    range,
                );
                if range_end < count {
                    Stage::Rewards { next_validator: range_end }
                } else {
                    Stage::Registry
                }
            }
        };
    }

    fn apply_registry_and_balances(
        &mut self,
        cfg: &SpecConfig,
        view: &mut StateWriterView,
        epoch: &mut EpochWriteView,
        current_epoch: Epoch,
        scratch: &mut StfScratch,
    ) {
        std::mem::take(&mut self.registry_updates).apply(cfg, view, current_epoch);
        process_slashings(cfg, view, current_epoch);
        if !epoch.reader().since_heze(view.imm) {
            process_eth1_data_reset(&mut view.eth1, current_epoch);
        }
        process_pending_deposits(cfg, view, epoch, &mut scratch.postponed);
        process_pending_consolidations(view);
        if epoch.reader().since_gloas(view.imm) {
            process_builder_pending_payments(view, current_epoch);
        }
        process_effective_balance_updates(view, &mut scratch.replace_u64);
        epoch.set_increments(view.validators.iter_effective_balances());
        process_slashings_reset(view);
        process_randao_mixes_reset(view, current_epoch);
    }

    /// One piece on `fork`: a child of the state to advance for the first
    /// piece, of the previous piece's commit after. `false` once `fork` is at
    /// the next epoch's first slot.
    #[timed]
    pub fn run_piece(
        &mut self,
        cfg: &SpecConfig,
        fork: &mut ForkWriter,
        scratch: &mut StfScratch,
    ) -> bool {
        if matches!(self.stage, Stage::Sweep { next_validator: 0 }) {
            advance_to_epoch_last_slot(cfg, fork, scratch);
        }
        let ForkWriter { view, epoch, longtail, epoch_idx, longtail_idx } = fork;
        if !self.writes_epoch_tier() {
            let current_epoch = view.slot.state().slot / SLOTS_PER_EPOCH;
            self.validator_range_piece(cfg, view, &epoch.view_opt(*epoch_idx), current_epoch);
            return true;
        }

        let mut epoch_w = epoch.roll_inheriting(*epoch_idx);
        let more = self.step(cfg, view, &mut epoch_w, longtail, longtail_idx, scratch);
        if !more {
            view.slot.advance_slot();
            maybe_upgrade_fork(cfg, view, &mut epoch_w, &mut scratch.deposit_signatures);
        }
        *epoch_idx = Some(epoch_w.commit());
        more
    }
}

/// Leaves the last slot's own `process_slot` done: what `process_slots` runs
/// right before `process_epoch`.
fn advance_to_epoch_last_slot(cfg: &SpecConfig, fork: &mut ForkWriter, scratch: &mut StfScratch) {
    let slot = fork.view.slot.state().slot;
    let last_slot = slot - slot % SLOTS_PER_EPOCH + SLOTS_PER_EPOCH - 1;
    process_slots(cfg, fork, last_slot, scratch);

    let ForkWriter { view, epoch, longtail, epoch_idx, longtail_idx } = fork;
    process_slot(view, &epoch.view_opt(*epoch_idx), longtail, *longtail_idx);
}

fn rotate(
    view: &mut StateWriterView,
    epoch: &mut EpochWriteView,
    longtail: &mut LongtailGroup,
    longtail_idx: &mut Option<LongtailId>,
    current_epoch: Epoch,
    scratch: &mut StfScratch,
) {
    let next_epoch = current_epoch + 1;
    let rotates_summary = next_epoch.is_multiple_of(HISTORICAL_SUMMARY_PERIOD);
    let rotates_sync_committee = next_epoch.is_multiple_of(EPOCHS_PER_SYNC_COMMITTEE_PERIOD);
    // Derived from the inherited entry: fresh off the base when no ancestor
    // rotated.
    let mut longtail_w = (rotates_summary || rotates_sync_committee)
        .then(|| longtail.roll_inheriting(*longtail_idx));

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

    if let Some(w) = longtail_w {
        *longtail_idx = Some(w.commit());
    }
}

/// Every epoch processing sub-function in Fulu spec order, on `epoch`: the
/// fork's boundary writer, rolled and held by `process_slots`.
#[timed]
pub fn process_epoch(
    cfg: &SpecConfig,
    view: &mut StateWriterView,
    epoch: &mut EpochWriteView,
    longtail: &mut LongtailGroup,
    longtail_idx: &mut Option<LongtailId>,
    scratch: &mut StfScratch,
) {
    let mut transition = EpochTransition::in_one_piece();
    while transition.step(cfg, view, epoch, longtail, longtail_idx, scratch) {}
}

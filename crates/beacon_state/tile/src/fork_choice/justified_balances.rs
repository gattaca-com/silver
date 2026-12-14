use flux_profiler::timed;
use silver_beacon_state_data::{Checkpoint, ValidatorsView};

use crate::stf::EFFECTIVE_BALANCE_INCREMENT;

/// Per-validator effective balance of the justified state, zero for validators
/// inactive or slashed at the checkpoint epoch: the weight each LMD vote
/// carries.
///
/// The next checkpoint's snapshot is built ahead of time (`precompute`) from
/// the checkpoint block's post-state, which exists an epoch before the
/// checkpoint is justified. `install` then swaps it in and hands the weight
/// fold the index list of balances that moved, so a checkpoint move costs a
/// sparse pass instead of a sweep over every vote.
#[derive(Default)]
pub struct JustifiedBalances {
    current: Snapshot,
    /// Balances the node weights currently carry.
    applied: Vec<u64>,
    /// Diffed against `current`; every `install` unsets its `checkpoint`, so a
    /// live candidate's `unapplied` always refers to the live `current`.
    candidate: Snapshot,
}

/// Balances of one checkpoint state; `checkpoint` is `None` until built.
#[derive(Default)]
struct Snapshot {
    checkpoint: Option<Checkpoint>,
    balances: Vec<u64>,
    total_weight: u64,
    /// Indices whose balance differs from the applied one; empty once the
    /// weights carry this snapshot.
    unapplied: Vec<u32>,
}

impl JustifiedBalances {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            current: Snapshot::with_capacity(capacity),
            applied: Vec::with_capacity(capacity),
            candidate: Snapshot::with_capacity(capacity),
        }
    }

    pub fn stale(&self, justified: Checkpoint) -> bool {
        self.current.checkpoint != Some(justified)
    }

    pub fn total_weight(&self) -> u64 {
        self.current.total_weight
    }

    /// `(applied, current, unapplied)`: move each unapplied index's weight
    /// from its applied balance to its current one.
    pub fn pending_weight_update(&self) -> (&[u64], &[u64], &[u32]) {
        (&self.applied, &self.current.balances, &self.current.unapplied)
    }

    pub fn mark_applied(&mut self) {
        self.current.unapplied.clear();
    }

    pub fn wants_candidate(&self, cp: Checkpoint) -> bool {
        let current_epoch = self.current.checkpoint.map_or(0, |c| c.epoch);
        cp.epoch > current_epoch && self.candidate.checkpoint != Some(cp)
    }

    #[timed]
    pub fn precompute(&mut self, cp: Checkpoint, validators: ValidatorsView<'_>) {
        self.candidate.rebuild(cp, validators, &self.current.balances);
    }

    /// A second install before the weights catch up diffs against the same
    /// `applied`. The candidate was diffed against `current`, so it only
    /// serves once `current` is applied.
    #[timed]
    pub fn install(&mut self, cp: Checkpoint, validators: ValidatorsView<'_>) {
        let current_applied = self.current.unapplied.is_empty();
        let from_candidate = self.candidate.checkpoint.take() == Some(cp) && current_applied;
        silver_log::debug!(
            epoch = cp.epoch,
            from_candidate,
            current_applied,
            "justified balances installed"
        );

        if current_applied {
            std::mem::swap(&mut self.applied, &mut self.current.balances);
        }
        if from_candidate {
            std::mem::swap(&mut self.current, &mut self.candidate);
            self.current.checkpoint = Some(cp);
            self.candidate.checkpoint = None;
        } else {
            self.current.rebuild(cp, validators, &self.applied);
        }
    }
}

impl Snapshot {
    fn with_capacity(capacity: usize) -> Self {
        Self { balances: Vec::with_capacity(capacity), ..Default::default() }
    }

    fn rebuild(&mut self, cp: Checkpoint, validators: ValidatorsView<'_>, applied: &[u64]) {
        self.balances.clear();
        self.balances.resize(validators.count(), 0);
        let mut act = validators.iter_activation_epochs();
        let mut exit = validators.iter_exit_epochs();
        let mut eff = validators.iter_effective_balances();
        let mut slashed = validators.iter_slashed();
        let mut total_weight = 0u64;
        for weight in &mut self.balances {
            // Safety: validators fields all have the same size
            let a = act.next().unwrap();
            let x = exit.next().unwrap();
            let b = eff.next().unwrap();
            let s = slashed.next().unwrap();
            let active = (a <= cp.epoch) & (cp.epoch < x);
            *weight = b * (active & !s) as u64;
            total_weight += *weight;
        }

        self.diff_against(applied);
        self.total_weight = total_weight.max(EFFECTIVE_BALANCE_INCREMENT);
        self.checkpoint = Some(cp);
    }

    /// A validator missing from one side counts as zero there. Before the
    /// first snapshot no vote carries weight, so `unapplied` stays empty.
    fn diff_against(&mut self, applied: &[u64]) {
        self.unapplied.clear();
        if applied.is_empty() {
            return;
        }
        let new = &self.balances;
        let shared = applied.len().min(new.len());
        for (i, (a, n)) in applied[..shared].iter().zip(&new[..shared]).enumerate() {
            if a != n {
                self.unapplied.push(i as u32);
            }
        }
        let longer = if applied.len() > new.len() { applied } else { new.as_slice() };
        for (i, b) in longer.iter().enumerate().skip(shared) {
            if *b != 0 {
                self.unapplied.push(i as u32);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use silver_beacon_state_data::{
        BeaconState, BeaconStateOwner, Checkpoint, EpochStateFinalized, StateId, ValSeed,
    };

    use super::*;

    /// Validator `i` carries `(i + 1) * scale` increments and activates at
    /// epoch `i % 4`, so each checkpoint epoch weighs a different set.
    fn state(scale: u64) -> (BeaconStateOwner, StateId) {
        let seeds = (0..64u64)
            .map(|i| ValSeed {
                effective_balance: (i + 1) * scale * EFFECTIVE_BALANCE_INCREMENT,
                activation_epoch: i % 4,
                exit_epoch: u64::MAX,
                ..Default::default()
            })
            .collect::<Vec<_>>();
        let mut owner =
            BeaconStateOwner::new(BeaconState::for_test(EpochStateFinalized::default(), &seeds, 0));
        let id = owner.roll_fresh();
        (owner, id)
    }

    /// Precomputing must leave the same weights to apply as building inline. An
    /// `install` handed another state's validators still serves the candidate,
    /// so the candidate is what produced the result.
    #[test]
    fn install_from_candidate_matches_install_without() {
        let (owner, id) = state(1);
        let (other, other_id) = state(2);
        let validators = owner.read_view(id).validators;
        let [first, second] = [1, 3].map(|epoch| Checkpoint { epoch, root: [epoch as u8; 32] });

        let mut inline = JustifiedBalances::default();
        inline.install(first, validators);
        inline.mark_applied();
        inline.install(second, validators);

        let mut precomputed = JustifiedBalances::default();
        precomputed.install(first, validators);
        precomputed.mark_applied();
        assert!(precomputed.wants_candidate(second));
        precomputed.precompute(second, validators);
        assert!(!precomputed.wants_candidate(second), "candidate built once");
        precomputed.install(second, other.read_view(other_id).validators);

        assert_eq!(precomputed.pending_weight_update(), inline.pending_weight_update());
        assert_eq!(precomputed.total_weight(), inline.total_weight());
        assert!(!precomputed.stale(second));
        assert!(!inline.pending_weight_update().2.is_empty(), "the move changes some weights");
    }
}

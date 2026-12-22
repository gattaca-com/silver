use blst::min_pk::PublicKey;
use common::{RANDAO_RING_SSZ, ROOT_RING_SSZ, SLASHINGS_SSZ, split_records};
use flux_profiler::timed;

use crate::{
    BalancesGroup, BeaconState, BlockRootsGroup, BuildersGroup, CurrentParticipationGroup,
    EpochGroup, EpochStateFinalized, Eth1Group, Eth1Votes, FinalizedBuilders, FinalizedValidators,
    ForkName, InactivityScoresGroup, LongtailGroup, LongtailState, PendingGroup,
    PqRegistrationsGroup, PreviousParticipationGroup, QueueItem, RandaoMixesGroup, SlashingsGroup,
    SlotStateFinalized, SlotStateGroup, SpecConfig, StateRootsGroup, ValidatorsGroup,
    decode_checkpoint_pubkeys,
    gloas::BuilderPendingWithdrawal,
    types::{
        HashFormat, Immutable, PendingConsolidation, PendingDeposit, PendingPartialWithdrawal,
        SLOTS_PER_EPOCH,
    },
};

pub(crate) mod common;
mod fulu;
mod gloas;
mod heze;
mod indices;
mod layout;
pub(crate) mod position;
pub(crate) mod sections;

pub use common::DecomposeError;
pub(crate) use common::u64_le;
pub(crate) use layout::StateLayout;
pub(crate) use sections::{Section, Sections};

impl BeaconState {
    pub fn from_checkpoint(
        ssz: &[u8],
        cfg: &SpecConfig,
        pubkey_sidecar: &[u8],
    ) -> Result<Self, DecomposeError> {
        if !pubkey_sidecar.is_empty() {
            if let Ok(pubkeys) = decode_checkpoint_pubkeys(pubkey_sidecar) &&
                let Ok(state) = Self::decompose(ssz, cfg, Some(&pubkeys))
            {
                state.check_indices()?;
                return Ok(state);
            }
            silver_log::warn!("checkpoint pubkey sidecar unusable; decompressing from SSZ");
        }
        let state = Self::decompose(ssz, cfg, None)?;
        state.check_indices()?;
        Ok(state)
    }

    #[timed]
    pub fn decompose(
        ssz: &[u8],
        cfg: &SpecConfig,
        pubkeys: Option<&[PublicKey]>,
    ) -> Result<Self, DecomposeError> {
        // `fork.current_version` sits at position::FORK + 4 (after `previous_version`).
        let version = ssz.get(position::FORK + 4..position::FORK + 8);
        let fork = if version == Some(cfg.heze_fork_version.as_slice()) {
            ForkName::Heze
        } else if version == Some(cfg.gloas_fork_version.as_slice()) {
            ForkName::Gloas
        } else {
            ForkName::Fulu
        };
        Self::decompose_as(fork, ssz, cfg, pubkeys)
    }

    /// Decodes the SSZ as `fork`'s, whatever version it names: EF vectors
    /// mutate that field.
    #[doc(hidden)]
    pub fn decompose_as(
        fork: ForkName,
        ssz: &[u8],
        cfg: &SpecConfig,
        pubkeys: Option<&[PublicKey]>,
    ) -> Result<Self, DecomposeError> {
        let sections = Sections::read(ssz, StateLayout::of(fork))?;
        let slot = SlotStateFinalized::from_ssz(&sections)?;
        let epoch = EpochStateFinalized::from_ssz(&sections);
        let builders = FinalizedBuilders::from_ssz(sections.body(Section::Builders))?;
        let pq_registrations = PqRegistrationsGroup::from_ssz(
            sections.body(Section::ValidatorPqRegistrations),
            sections.body(Section::BuilderPqRegistrations),
        )?;

        let immutable = Immutable::from_ssz(&sections, cfg)?;
        let is_gloas = immutable.fork_name(epoch.state().fork.current_version).since_gloas();
        let format = if is_gloas { HashFormat::Progressive } else { HashFormat::Fixed };

        let eth1 = Eth1Group::new(Eth1Votes::from_ssz(&sections)?);

        let val_bytes = sections.body(Section::Validators);
        let validators =
            ValidatorsGroup::new(FinalizedValidators::try_new(val_bytes, pubkeys)?, format);

        // Per-validator columns size to the validators' capacity/count; each
        // constructor length-checks against the count (construction =
        // validation).
        let (cap, n) =
            (validators.finalized().capacity(), validators.finalized().validator_count());
        let balances = BalancesGroup::new(cap, n, sections.body(Section::Balances), format)?;

        let prev_participation_bytes = sections.body(Section::PreviousParticipation);
        let previous_participation =
            PreviousParticipationGroup::new(cap, n, prev_participation_bytes, format)?;
        let curr_participation_bytes = sections.body(Section::CurrentParticipation);
        let current_participation =
            CurrentParticipationGroup::new(cap, n, curr_participation_bytes, format)?;

        let inactivity =
            InactivityScoresGroup::new(cap, n, sections.body(Section::InactivityScores), format)?;

        // Longtail's sync-committee → validator-index resolution reads the
        // registry.
        let longtail =
            LongtailGroup::new(LongtailState::from_ssz(&sections, validators.finalized())?);

        let mut pending = decode_pending(&sections)?;
        if is_gloas {
            pending.mark_gloas_base();
        }

        let current_epoch = slot.state().slot / SLOTS_PER_EPOCH;
        let epoch_balances = validators.finalized().sweep_epoch_balances(
            prev_participation_bytes,
            curr_participation_bytes,
            current_epoch,
        );
        let slot = slot.with_epoch_balances(epoch_balances);

        let epoch = epoch.with_increments(validators.finalized().effective_balances());
        let state = Self {
            immutable,
            validators,
            balances,
            eth1,
            pending,
            previous_participation,
            current_participation,
            inactivity,
            slashings: SlashingsGroup::vector(&sections.at(position::SLASHINGS)[..SLASHINGS_SSZ])?,
            block_roots: BlockRootsGroup::vector(
                &sections.at(position::BLOCK_ROOTS)[..ROOT_RING_SSZ],
            )?,
            state_roots: StateRootsGroup::vector(
                &sections.at(position::STATE_ROOTS)[..ROOT_RING_SSZ],
            )?,
            randao_mixes: RandaoMixesGroup::vector(
                &sections.at(position::RANDAO_MIXES)[..RANDAO_RING_SSZ],
            )?,
            slot_states: SlotStateGroup::new(slot),
            epoch: EpochGroup::new(epoch),
            longtail,
            builders: BuildersGroup::new(builders),
            pq_registrations,
        };
        debug_assert_eq!(state.is_finalized_post_gloas(), is_gloas);
        Ok(state)
    }
}

/// The queues' own readers take whole records within the list's limit.
fn decode_pending(sections: &Sections<'_>) -> Result<PendingGroup, DecomposeError> {
    fn checked<'a, Q: QueueItem>(
        field: &'static str,
        body: &'a [u8],
    ) -> Result<&'a [u8], DecomposeError> {
        split_records(field, body, Q::SSZ_SIZE, Q::SSZ_LIMIT).map(|_| body)
    }

    Ok(PendingGroup::from_ssz(
        checked::<PendingDeposit>("pending_deposits", sections.body(Section::PendingDeposits))?,
        checked::<PendingPartialWithdrawal>(
            "pending_partial_withdrawals",
            sections.body(Section::PendingPartialWithdrawals),
        )?,
        checked::<PendingConsolidation>(
            "pending_consolidations",
            sections.body(Section::PendingConsolidations),
        )?,
        checked::<BuilderPendingWithdrawal>(
            "builder_pending_withdrawals",
            sections.body(Section::BuilderPendingWithdrawals),
        )?,
    ))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{common::u64_le, fulu, position};
    use crate::{BeaconState, SpecConfig, types::SLOTS_PER_EPOCH};

    // EF fixture: a known-valid Fulu pre-state from sanity/blocks tests.
    // Path is relative to `crates/beacon_state/data/`; gracefully skipped when the
    // consensus-spec-tests checkout is missing.
    const EF_PRE_STATE: &str = concat!(
        "../tile/consensus-spec-tests/tests/mainnet/fulu/sanity/blocks/",
        "pyspec_tests/attestation/pre.ssz_snappy",
    );

    #[test]
    fn decompose_ef_sanity_pre_state() {
        let path: PathBuf = [env!("CARGO_MANIFEST_DIR"), EF_PRE_STATE].iter().collect();
        let Ok(compressed) = std::fs::read(&path) else {
            eprintln!("skipping: {} not found", path.display());
            return;
        };
        let ssz = snap::raw::Decoder::new().decompress_vec(&compressed).expect("snappy decode");
        assert!(ssz.len() >= fulu::FIXED_PART);

        let cfg = SpecConfig::mainnet();
        let bs = BeaconState::decompose(&ssz, &cfg, None).expect("decompose");
        let imm = &bs.immutable;
        let epoch = bs.epoch.finalized();
        let longtail = bs.longtail.finalized();
        let validators = bs.validators.finalized();

        // Re-read the raw slot from the SSZ fixed part to cross-check.
        let raw_slot = u64_le(&ssz, position::SLOT);
        let slot_view = bs.slot_states.finalized_view();
        assert_eq!(slot_view.slot_number(), raw_slot);
        let cur_epoch = raw_slot / SLOTS_PER_EPOCH;

        // Validator columnar arrays should be populated and consistent.
        let n = validators.validator_count();
        assert!(n > 0, "no validators decoded");
        assert_eq!(validators.index_len(), n);

        // Spec invariant: finalized ≤ previous_justified ≤ current_justified
        //                          ≤ current_epoch.
        let est = &epoch.state;
        assert!(est.finalized_checkpoint.epoch <= est.previous_justified_checkpoint.epoch);
        assert!(est.previous_justified_checkpoint.epoch <= est.current_justified_checkpoint.epoch);
        assert!(est.current_justified_checkpoint.epoch <= cur_epoch);

        // Sync-committee indices either resolve to a real validator or are
        // sentinel u32::MAX (committee pubkey not in the registry).
        let committees = longtail.sync_committees();
        for (i, idx) in committees.indices().iter().enumerate() {
            if *idx != u32::MAX {
                assert!((*idx as usize) < n);
                let pk = &committees.current().pubkeys[i];
                assert_eq!(validators.find_by_pubkey(pk).map(|i| i as u32), Some(*idx));
            }
        }

        // Decompose is deterministic.
        let bs2 = BeaconState::decompose(&ssz, &cfg, None).expect("decompose 2");
        let imm2 = &bs2.immutable;
        assert_eq!(bs2.slot_states.finalized_view().slot_number(), slot_view.slot_number());
        assert_eq!(bs2.validators.finalized().validator_count(), n);
        assert_eq!(imm2.genesis_validators_root, imm.genesis_validators_root);
        assert_eq!(imm2.historical_roots_hash, imm.historical_roots_hash);
    }
}

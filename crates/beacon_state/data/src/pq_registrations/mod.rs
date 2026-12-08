//! EIP-8483 post-quantum registrations: the two Heze `BeaconState` lists the
//! PQ fork later reads its keys from. Both stay empty until Heze.
//!
//! Sizing: the validator list tends to the registered validator count, at
//! `8 + 64` bytes a slot plus a 32-byte leaf and two map entries in the base.
//! A fork carries only what changed since finalization, at most
//! `MAX_*_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD` appends a block.

mod delta;
mod finalized;
mod group;
mod record;
#[cfg(test)]
mod tests;

pub use delta::{PqRegistryView, PqRegistryWriteView};
pub(crate) use finalized::Registry;
use flux_profiler::timed;
use group::RegistryGroup;
pub use record::{BuilderPqRegistration, PqRegistration, ValidatorPqRegistration, XmssPubkey};

use crate::{DecomposeError, ring::Id};

type ValidatorsRegistry = RegistryGroup<ValidatorPqRegistration>;
type BuildersRegistry = RegistryGroup<BuilderPqRegistration>;

/// The two lists roll in lockstep, so a fork carries one id for both.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct PqRegistrationsId {
    validators: Id<ValidatorsRegistry>,
    builders: Id<BuildersRegistry>,
}

pub struct PqRegistrationsGroup {
    pub(crate) validators: ValidatorsRegistry,
    pub(crate) builders: BuildersRegistry,
}

impl Default for PqRegistrationsGroup {
    fn default() -> Self {
        Self {
            validators: RegistryGroup::new(Registry::default()),
            builders: RegistryGroup::new(Registry::default()),
        }
    }
}

impl PqRegistrationsGroup {
    pub fn from_ssz(validators: &[u8], builders: &[u8]) -> Result<Self, DecomposeError> {
        Ok(Self {
            validators: RegistryGroup::new(Registry::from_ssz(validators)?),
            builders: RegistryGroup::new(Registry::from_ssz(builders)?),
        })
    }

    #[inline]
    pub fn view(&self, id: PqRegistrationsId) -> PqRegistrationsView<'_> {
        PqRegistrationsView {
            validators: self.validators.view(id.validators),
            builders: self.builders.view(id.builders),
        }
    }

    #[inline]
    pub fn roll_fresh(&mut self) -> PqRegistrationsWriteView<'_> {
        PqRegistrationsWriteView {
            validators: self.validators.roll_fresh(),
            builders: self.builders.roll_fresh(),
        }
    }

    #[inline]
    pub fn roll_from(&mut self, parent: PqRegistrationsId) -> PqRegistrationsWriteView<'_> {
        PqRegistrationsWriteView {
            validators: self.validators.roll_from(parent.validators),
            builders: self.builders.roll_from(parent.builders),
        }
    }

    #[timed]
    pub fn finalize(
        &mut self,
        winner: PqRegistrationsId,
        survivors: &[PqRegistrationsId],
    ) -> Vec<PqRegistrationsId> {
        let validator_ids = survivors.iter().map(|s| s.validators).collect::<Vec<_>>();
        let builder_ids = survivors.iter().map(|s| s.builders).collect::<Vec<_>>();
        let validators = self.validators.finalize(winner.validators, &validator_ids);
        let builders = self.builders.finalize(winner.builders, &builder_ids);
        validators
            .into_iter()
            .zip(builders)
            .map(|(validators, builders)| PqRegistrationsId { validators, builders })
            .collect()
    }
}

#[derive(Clone, Copy)]
pub struct PqRegistrationsView<'a> {
    pub validators: PqRegistryView<'a, ValidatorPqRegistration>,
    pub builders: PqRegistryView<'a, BuilderPqRegistration>,
}

pub struct PqRegistrationsWriteView<'a> {
    pub validators: PqRegistryWriteView<'a, ValidatorPqRegistration>,
    pub builders: PqRegistryWriteView<'a, BuilderPqRegistration>,
}

impl PqRegistrationsWriteView<'_> {
    #[inline]
    pub fn commit(self) -> PqRegistrationsId {
        PqRegistrationsId { validators: self.validators.commit(), builders: self.builders.commit() }
    }

    #[inline]
    pub fn reader(&self) -> PqRegistrationsView<'_> {
        PqRegistrationsView {
            validators: self.validators.reader(),
            builders: self.builders.reader(),
        }
    }

    #[inline]
    pub fn hashed_reader(&mut self) -> PqRegistrationsView<'_> {
        PqRegistrationsView {
            validators: self.validators.hashed_reader(),
            builders: self.builders.hashed_reader(),
        }
    }
}

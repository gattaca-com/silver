#![allow(clippy::result_large_err)]

mod components;
pub mod counters;
pub mod error;
mod shared;
pub mod shuffling;
pub mod ssz_hash;
pub mod ssz_hash_gloas;
pub mod stf;
pub mod tile;
mod validate;
mod weak_subjectivity;

#[cfg(test)]
pub(crate) mod test_gossip;
#[cfg(test)]
pub(crate) mod test_signing;
#[cfg(test)]
pub(crate) mod test_state;

// Fork-choice store types, exposed only for the EF vector harnesses' read
// access via `BeaconStateTile::ef_fork_choice`.
#[cfg(feature = "ef_tests")]
pub use components::fork_choice::{ForkChoice, ForkChoiceNode};
pub use counters::BeaconStateCounters;
pub use error::{Error, PrecheckError, Result};
#[cfg(feature = "ef_tests")]
pub use shared::block::ExecutionStatus;
pub use shared::{attestation_root_memo, feedback::Feedback};
pub use silver_common::{merkle, ticker::SlotTicker};
pub use tile::{BeaconStateTile, ValidatorCustody};

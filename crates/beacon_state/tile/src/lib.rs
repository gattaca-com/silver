#![allow(clippy::result_large_err)]

mod block;
pub mod counters;
pub mod error;
mod fork_choice;
pub mod shuffling;
mod shuffling_cache;
pub mod ssz_hash;
pub mod ssz_hash_gloas;
mod state_store;
pub mod stf;
pub mod tile;
mod validate;
mod weak_subjectivity;

#[cfg(test)]
pub(crate) mod test_signing;
#[cfg(test)]
pub(crate) mod test_state;

pub use counters::BeaconStateCounters;
pub use error::{Error, PrecheckError, Result};
// Fork-choice store types, exposed only for the EF vector harnesses' read
// access via `BeaconStateTile::ef_fork_choice`.
#[cfg(feature = "ef_tests")]
pub use fork_choice::{ExecutionStatus, ForkChoice, ForkChoiceNode};
pub use silver_common::{merkle, ticker::SlotTicker};
pub use tile::{BeaconStateTile, Feedback, ValidatorCustody};

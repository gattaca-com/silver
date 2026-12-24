#![allow(clippy::result_large_err)]

mod attestation_pool;
pub mod attestation_root_memo;
mod bid_pool;
mod block;
pub mod counters;
mod envelope_arrivals;
pub mod error;
mod feedback;
mod fork_choice;
mod gossip_bans;
mod last_announced;
mod operations;
mod payload_attestation_pool;
mod payload_execution_requests;
mod payload_votes;
mod pending_blocks;
mod pending_envelopes;
mod proposer_preparations;
mod seen_aggregates;
mod seen_proposer_preferences;
mod seen_validators;
pub mod shuffling;
mod shuffling_cache;
pub mod ssz_hash;
pub mod ssz_hash_gloas;
mod state_store;
pub mod stf;
mod sync_contribution_pool;
pub mod tile;
mod unverified;
mod validate;
mod validator_custody;
mod weak_subjectivity;

#[cfg(test)]
pub(crate) mod test_signing;
#[cfg(test)]
pub(crate) mod test_state;

pub use counters::BeaconStateCounters;
pub use error::{Error, PrecheckError, Result};
pub use feedback::Feedback;
// Fork-choice store types, exposed only for the EF vector harnesses' read
// access via `BeaconStateTile::ef_fork_choice`.
#[cfg(feature = "ef_tests")]
pub use fork_choice::{ExecutionStatus, ForkChoice, ForkChoiceNode};
pub use silver_common::{merkle, ticker::SlotTicker};
pub use tile::{BeaconStateTile, ValidatorCustody};

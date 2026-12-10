//! Gloas EIP-7688 progressive hashers over raw SSZ bytes. Layouts are unchanged
//! from fulu ([`crate::ssz_hash`]); only the trees differ — progressive, no
//! limits. One file per container: each type owns its `hash_tree_root` next to
//! its [`ProgressiveContainer`](crate::progressive::ProgressiveContainer)
//! `ACTIVE_FIELDS`. Heze's `BeaconBlockBody` is the first mask with gaps.

mod attestation;
mod block_body;
mod execution_payload;
mod execution_payload_bid;
mod execution_requests;
mod payload_attestation;
mod proposer_preferences;

pub(crate) use block_body::{gloas_body_canonical, gloas_body_root};
pub use execution_requests::{
    EMPTY_EXECUTION_REQUESTS, EMPTY_EXECUTION_REQUESTS_HEZE, EMPTY_EXECUTION_REQUESTS_ROOT,
    ExecutionRequestsView, MAX_REQUEST_LISTS, RequestCountOutOfBounds, RequestsLayout,
};

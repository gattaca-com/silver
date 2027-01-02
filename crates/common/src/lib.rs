extern crate self as silver_common;

use std::time::Duration;

pub use crate::{
    error::Error,
    gossip::*,
    id::{Keypair, PeerConnectionId, PeerId, decode_protobuf_pubkey, encode_secp256k1_protobuf},
    identity::{
        AGENT_VERSION, Eth2Addr, Identify, PROTOCOL_VERSION, encode_observed_addr,
        parse_eth2_multiaddr,
    },
    request::{
        AvoidedPeers, DataKind, Origin, RequestId, Scope, SyncRequest,
        data_columns_by_range_tokens, data_columns_by_root_tokens,
    },
    spine::{
        AcquiredRead as TRead, Consumer as TConsumer, Error as TCacheError, Producer as TProducer,
        ReadMode as TReadMode, Reservation as TReservation, *,
    },
    util::{create_self_signed_certificate, decode_varint, encode_varint, hex32, wei_saturating},
    waiting::{Pending, Released, Unblocked, Waiting},
    wheel::Wheel,
    wither::{CountingWitherFilter, WitherFilter},
};

mod block_root;
mod builder_bid;
pub mod cell_store;
mod client_version;
pub mod column_util;
mod custody;
mod enr;
mod error;
mod execution_block_header;
mod payload_frame;
mod persisted_custody;
mod request;
pub mod rpc_rate_limit;
mod tape_scratch;
pub use silver_metrics::{self as metrics, declare_counters, profiler};
#[path = "generated/protobuf.identify.rs"]
#[allow(clippy::all, dead_code, non_snake_case)]
#[rustfmt::skip]
mod generated;
mod gossip;
mod id;
mod identity;
pub mod json_fields;
mod node_chain;
mod ordered_trie;
mod rlp;
mod spine;
pub use block_root::{block_root, block_root_fulu, body_root};
pub use builder_bid::{BuilderBid, BuilderTerms};
pub use client_version::ClientVersion;
pub use custody::{Custody, CustodyChange};
pub use execution_block_header::{
    ExecutionBlockHeader, envelope_block_hash, envelope_block_hash_matches,
};
pub use node_chain::NodeChain;
pub use payload_frame::PayloadFrame;
pub use persisted_custody::{PersistedCustody, RaisedCustody};
pub use silver_beacon_state_data::{
    EPOCHS_PER_SYNC_COMMITTEE_PERIOD, FAR_FUTURE_EPOCH, ForkName, SLOTS_PER_EPOCH,
};
pub use silver_ssz::{
    block_body, block_contents, body_offsets, envelope_contents, merkle, progressive, ssz_hash,
    ssz_hash_gloas, ssz_view,
};
pub use tape_scratch::{FrameOut, TapeError, TapeScratch};
#[cfg(any(test, feature = "test-util"))]
pub mod test_util;
pub mod ticker;
pub mod tracing;
mod util;
mod waiting;
mod wheel;
mod wither;

pub use enr::{
    BALANCE_PER_ADDITIONAL_CUSTODY_GROUP, EPOCHS_PER_SUBNET_SUBSCRIPTION, Enr,
    NUMBER_OF_CUSTODY_GROUPS, NodeId, SAMPLES_PER_SLOT, SUBNETS_PER_NODE,
    VALIDATOR_CUSTODY_REQUIREMENT, attnet_subnets,
};
pub use flux::timing::{IngestionTime, Nanos};
pub use generated::{Identify as ProtoIdentify, IdentifyView as ProtoIdentifyView};

pub const APP_NAME: &str = "silver";

/// Caps a parked tile's idle wait, so a timer the tile does not report as a
/// deadline still fires within this.
pub const TILE_IDLE_WAIT: Duration = Duration::from_millis(10);

pub const MAX_CLUSTER_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_CONGESTION_DELAY_ROUNDS: u32 = 3;
pub const DEFAULT_CONGESTION_DELAY_SCALE: bool = true;

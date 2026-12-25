mod aggregates;
mod block;
mod block_production;
#[cfg(feature = "ef_tests")]
mod block_relay;
mod envelopes;
mod finalize;
mod fork_choice;
#[cfg(feature = "ef_tests")]
mod gloas_production;
mod gossip;
mod orphan_pool;
#[cfg(feature = "ef_tests")]
mod payload_attributes;
mod rig;
mod run_loop;
mod slashing_detection;
mod slot;
mod status;
mod sync;
mod unknown_aggregates;
mod votes;

#[cfg(feature = "ef_tests")]
use std::{fs, path::PathBuf};

use rig::*;
use silver_beacon_state_data::{
    BLSPubkey, BeaconBlockHeader, BeaconState, BodyFork, BodyOffsets, EpochState,
    EpochStateFinalized, Immutable, PROPOSER_LOOKAHEAD_SIZE, PendingDeposit, SLOTS_PER_EPOCH,
    SLOTS_PER_HISTORICAL_ROOT, SYNC_COMMITTEE_SIZE, ShufflingId, StateId, Validator, Withdrawals,
    hash_tree_root_block_header,
};
#[cfg(feature = "ef_tests")]
use silver_common::ProducedBlock;
use silver_common::{
    BidPolicy, BlockSource, BlockStage, DataKind, EngineGetPayloadResp, EngineNewPayloadResp,
    EnginePreparePayloadResp, EngineReq, GossipTopic, HeadChange, HeadRoots,
    LOCAL_GOSSIP_STREAM_ID, LocalGossipFailure, MessageId, Origin, P2pStreamId, PayloadResolution,
    PeerConnectionId, PeerEvent, ProduceBlockFailure, ProposerPreparation, RequestId, RpcResponse,
    RpcResponseInbound, StreamProtocol, SyncNeed, TCache, TCacheId, TCacheRead, block_root_fulu,
    ssz_hash::{BlockFork, HashedBody},
    ssz_view::{
        ATTESTATION_DATA_SIZE, AttestationView, BEACON_BLOCK_BODY_FIXED, BYTES_PER_KZG_COMMITMENT,
        EXECUTION_PAYLOAD_FIXED, PROPOSER_SLASHING_SIZE, SIGNED_BEACON_BLOCK_MIN,
        SIGNED_BLS_CHANGE_SIZE, SIGNED_VOLUNTARY_EXIT_SIZE, SINGLE_ATT_SIZE,
        SignedAggregateAndProofView, SignedBeaconBlockView, SingleAttestationView, StatusView,
    },
    test_util::{ShmemDir, TestReader, empty_signed_envelope},
};

use super::*;
use crate::{
    components::{
        fork_choice::{AnchorPayload, BlockImport, PayloadAxis},
        pending_blocks::{BlockBlocker, ProposerSlot},
        pending_envelopes::{EnvelopeArrival, EnvelopeBlocker, EnvelopeMeta},
        proposer_settings::PayloadPurpose,
    },
    error::RejectReason,
    merkle,
    shared::block::{ExecutionStatus, ParsedBlock, PayloadStatus, StagedBlock},
    stf::{self, BlockVotes, VoteTarget},
    test_gossip::*,
    test_signing,
};

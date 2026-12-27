use silver_beacon_state_data::{B256, BLSPubkey, BidBuilderError, BlockBodyError, Slot};
use silver_common::ssz_hash_gloas::RequestCountOutOfBounds;
use silver_slashing::Offence;
use thiserror::Error;

use crate::tile::Feedback;

/// Why a root is remembered as rejected. The gossip verdict on a re-delivery
/// depends on which: a failed transition is REJECTed; an EL-invalid payload
/// sits on a consensus-valid block, so it is IGNOREd.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RejectReason {
    FailedTransition,
    InvalidPayload,
}

#[derive(Clone, Copy, Debug, Error)]
pub enum PrecheckError {
    #[error("block size precheck failed: expected {expected_min}..={expected_max} got {got}")]
    SizeMismatch { expected_min: usize, expected_max: usize, got: usize },
    #[error(
        "block parent precheck failed: parent_root=0x{} last_applied_slot={last_applied_slot} \
         block_slot={block_slot}",
        b256_hex(parent_root)
    )]
    ParentMissing {
        parent_root: B256,
        block_root: B256,
        last_applied_slot: Slot,
        block_slot: Slot,
        scheduled: bool,
    },
    #[error(
        "block parent rejected: parent_root=0x{} block_root=0x{} reason={reason:?} \
         payload_processed={payload_processed}",
        b256_hex(parent_root),
        b256_hex(block_root)
    )]
    ParentRejected {
        parent_root: B256,
        block_root: B256,
        reason: RejectReason,
        payload_processed: bool,
    },
    #[error("past block: block_slot={block_slot} finalized_slot={finalized_slot}")]
    PreFinalized { block_slot: Slot, finalized_slot: Slot },
    #[error("block body is not canonical SSZ: block_slot={block_slot} body_len={body_len}")]
    NonCanonicalBody { block_slot: Slot, body_len: usize },
    #[error("block body over its limits: block_slot={block_slot}: {kind}")]
    BodyOverLimits { block_slot: Slot, kind: BlockBodyError },
    #[error("block past-slot precheck failed: block_slot={block_slot} parent_slot={parent_slot}")]
    PastSlot { block_slot: Slot, parent_slot: Slot },
    #[error("block already imported: block_root=0x{}", b256_hex(block_root))]
    BlockKnown { block_root: B256 },
    #[error("block awaiting data availability: block_root=0x{}", b256_hex(block_root))]
    AwaitingData { block_root: B256 },
    #[error("block already rejected: block_root=0x{} reason={reason:?}", b256_hex(block_root))]
    Rejected { block_root: B256, reason: RejectReason },
    #[error("block ticker slot precheck failed: block_slot={block_slot} wall_slot={wall_slot}")]
    FutureSlot { block_slot: Slot, wall_slot: Slot },
    #[error(
        "block proposer lookahead precheck failed: expected={expected} got={got} \
         block_root=0x{}",
        b256_hex(block_root)
    )]
    ProposerLookaheadMismatch { expected: u64, got: u64, block_root: B256 },
    #[error(
        "block proposer index precheck failed: got={got} validator_count={validator_count} \
         block_root=0x{}",
        b256_hex(block_root)
    )]
    ProposerIndexTooBig { got: u64, validator_count: usize, block_root: B256 },
    #[error(
        "block extends parent's unverified FULL payload: parent_root=0x{} block_root=0x{}",
        b256_hex(parent_root),
        b256_hex(block_root)
    )]
    UnverifiedParentPayload { parent_root: B256, block_root: B256, scheduled: bool },
    #[error(
        "block execution payload timestamp precheck failed: expected={expected} got={got} \
         block_root=0x{}",
        b256_hex(block_root)
    )]
    PayloadTimestamp { expected: u64, got: u64, block_root: B256 },
    #[error(
        "block blob commitment count precheck failed: got={got} max={max} \
         block_root=0x{}",
        b256_hex(block_root)
    )]
    TooManyCommitments { got: usize, max: usize, block_root: B256 },
    #[error("invalid block signature: block_root=0x{}", b256_hex(block_root))]
    InvalidSignature { block_root: B256 },
    #[error(
        "block's proposer not confirmed: proposer_index={proposer_index} \
         block_root=0x{}",
        b256_hex(block_root)
    )]
    UnconfirmedProposer { proposer_index: u64, block_root: B256 },
    #[error("block waits for its proposer's epoch: block_root=0x{}", b256_hex(block_root))]
    AwaitingProposer { block_root: B256 },
    #[error(
        "bid parent_block_root is not the block's parent: block_root=0x{}",
        b256_hex(block_root)
    )]
    BidParentRootMismatch { block_root: B256 },
    #[error(
        "bid parent_block_hash is not the parent's execution head: block_root=0x{}",
        b256_hex(block_root)
    )]
    BidNotOnExecutionHead { block_root: B256 },
    #[error("block carries attester slashings: block_root=0x{}", b256_hex(block_root))]
    AttesterSlashingsDisabled { block_root: B256 },
    #[error("another block holds the slot: slot={slot} proposer_index={proposer_index}")]
    SecondProposal { slot: Slot, proposer_index: u64 },
    #[error("local block conflicts with a public one: slot={slot} proposer_index={proposer_index}")]
    SlashableProposal { slot: Slot, proposer_index: u64 },
}

impl PrecheckError {
    pub fn feedback(self) -> Feedback {
        match self {
            Self::SizeMismatch { .. } => Feedback::reject("block size mismatch"),
            Self::NonCanonicalBody { .. } => Feedback::reject("block body not canonical"),
            Self::BodyOverLimits { .. } => Feedback::reject("block body over limits"),
            Self::ParentMissing { parent_root, block_root, scheduled, .. } => {
                Feedback::RequestParent { parent_root, block_root, scheduled }
            }
            Self::FutureSlot { .. } => Feedback::Future,
            Self::PreFinalized { .. } |
            Self::UnconfirmedProposer { .. } |
            Self::AwaitingData { .. } |
            Self::SecondProposal { .. } |
            Self::Rejected { reason: RejectReason::InvalidPayload, .. } |
            Self::ParentRejected { payload_processed: true, .. } => Feedback::Ignore,
            Self::PastSlot { .. } => Feedback::reject("block slot not after parent"),
            Self::BlockKnown { block_root } => Feedback::BlockKnown(block_root),
            Self::SlashableProposal { .. } => Feedback::Slashable(Offence::DoubleProposal),
            Self::AwaitingProposer { block_root } => Feedback::AwaitProposer(block_root),
            Self::UnverifiedParentPayload { parent_root, block_root, scheduled } => {
                Feedback::AwaitParentPayload { parent_root, block_root, scheduled }
            }
            Self::Rejected { block_root, reason: RejectReason::FailedTransition } => {
                Feedback::reject_block(block_root, "block already rejected")
            }
            Self::ParentRejected { block_root, payload_processed: false, .. } => {
                Feedback::reject_block(block_root, "block parent rejected")
            }
            Self::BidParentRootMismatch { block_root } => {
                Feedback::reject_block(block_root, "bid parent root mismatch")
            }
            Self::BidNotOnExecutionHead { block_root } => {
                Feedback::reject_block(block_root, "bid not on execution head")
            }
            Self::AttesterSlashingsDisabled { block_root } => {
                Feedback::reject_block(block_root, "block carries attester slashings")
            }
            Self::ProposerLookaheadMismatch { block_root, .. } => {
                Feedback::reject_block(block_root, "proposer lookahead mismatch")
            }
            Self::ProposerIndexTooBig { block_root, .. } => {
                Feedback::reject_block(block_root, "proposer index too big")
            }
            Self::PayloadTimestamp { block_root, .. } => {
                Feedback::reject_block(block_root, "payload timestamp mismatch")
            }
            Self::TooManyCommitments { block_root, .. } => {
                Feedback::reject_block(block_root, "too many blob commitments")
            }
            Self::InvalidSignature { block_root } => {
                Feedback::reject_block(block_root, "invalid block signature")
            }
        }
    }
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid block (block_state_root=0x{}): {kind}", b256_hex(state_root))]
    InvalidBlock { state_root: B256, kind: BlockError },

    #[error("block BLS signature invalid")]
    InvalidBlockSig,
    #[error("BLS sig batch verification failed")]
    SigBatchFailed,

    #[error("invalid attestation: {0}")]
    InvalidAttestation(#[from] AttestationError),
    #[error("invalid attester slashing: {0}")]
    InvalidAttesterSlashing(#[from] AttesterSlashingError),
    #[error("invalid proposer slashing: {0}")]
    InvalidProposerSlashing(#[from] ProposerSlashingError),
    #[error("invalid voluntary exit: {0}")]
    InvalidVoluntaryExit(#[from] VoluntaryExitError),
    #[error("invalid bls_to_execution_change: {0}")]
    InvalidBlsToExecutionChange(#[from] BlsToExecutionChangeError),
    #[error("invalid sync aggregate: {0}")]
    InvalidSyncAggregate(#[from] SyncAggregateError),
    #[error("invalid withdrawals: {0}")]
    InvalidWithdrawals(#[from] WithdrawalsError),
    #[error("invalid execution payload: {0}")]
    InvalidExecutionPayload(#[from] ExecutionPayloadError),
    #[error("invalid execution payload bid: {0}")]
    InvalidExecutionPayloadBid(#[from] ExecutionPayloadBidError),
    #[error("invalid parent execution payload: {0}")]
    InvalidParentExecutionPayload(#[from] ParentExecutionPayloadError),
    #[error("invalid payload attestation: {0}")]
    InvalidPayloadAttestation(#[from] PayloadAttestationError),
    #[error("execution request skipped: {reason}")]
    SkipExecutionRequest { reason: &'static str },
}

impl Error {
    #[inline]
    pub fn is_fatal(&self) -> bool {
        !matches!(self, Self::SkipExecutionRequest { .. })
    }

    /// state_root is the block's claimed post-state_root — unique per block,
    /// already in hand from the caller, no merkleize required.
    #[inline]
    pub fn invalid_block(state_root: B256, kind: BlockError) -> Self {
        Self::InvalidBlock { state_root, kind }
    }
}

#[derive(Debug, Error)]
pub enum ExecutionPayloadBidError {
    #[error("malformed SignedExecutionPayloadBid SSZ (len {len})")]
    Malformed { len: usize },
    #[error("self-build bid value must be zero, got {value}")]
    SelfBuildNonZeroValue { value: u64 },
    #[error("self-build bid signature must be the infinity point")]
    SelfBuildSignature,
    #[error(transparent)]
    Builder(#[from] BidBuilderError),
    #[error("builder {index} pubkey is not a valid BLS point")]
    BadBuilderPubkey { index: u64 },
    #[error("builder {index} bid signature is invalid")]
    BadSignature { index: u64 },
    #[error("self-build bid has no builder signature to verify")]
    SelfBuildUnsigned,
    #[error("{got} blob commitments exceeds max {max}")]
    TooManyBlobCommitments { got: usize, max: usize },
    #[error("bid slot {bid} != state slot {state}")]
    SlotMismatch { bid: u64, state: u64 },
    #[error("bid at genesis slot")]
    GenesisSlot,
    #[error("bid parent_block_hash does not match latest_block_hash")]
    ParentBlockHashMismatch,
    #[error("bid block_hash equals its parent_block_hash")]
    BlockHashIsParent,
    #[error("bid parent_block_root does not match block root at slot-1")]
    ParentBlockRootMismatch,
    #[error("bid prev_randao does not match the current randao mix")]
    PrevRandaoMismatch,
}

#[derive(Debug, Error)]
pub enum PayloadAttestationError {
    #[error("malformed PayloadAttestation SSZ (len {len})")]
    Malformed { len: usize },
    #[error("payload attestation beacon_block_root != parent block root")]
    BadBeaconBlockRoot,
    #[error("payload attestation slot {slot} is not state slot {state} - 1")]
    BadSlot { slot: u64, state: u64 },
    #[error("payload attestation has no attesting indices")]
    NoAttestingIndices,
}

#[derive(Debug, Error)]
pub enum EnvelopeError {
    #[error("malformed envelope payload")]
    Malformed,
    #[error("envelope disagrees with the committed bid: {field}")]
    BidMismatch { field: &'static str },
    #[error("envelope payload {field} disagrees with the state")]
    PayloadMismatch { field: &'static str },
    #[error("builder index {index} out of range")]
    BuilderOutOfRange { index: u64 },
    #[error("invalid builder signature")]
    BadSignature,
    #[error("{kind} request count {count} exceeds max {max}")]
    TooManyRequests { kind: &'static str, count: usize, max: usize },
    #[error("{count} withdrawals exceeds max {max}")]
    TooManyWithdrawals { count: usize, max: usize },
    #[error("{count} transactions exceeds max {max}")]
    TooManyTransactions { count: u64, max: u64 },
}

impl From<RequestCountOutOfBounds> for EnvelopeError {
    fn from(e: RequestCountOutOfBounds) -> Self {
        Self::TooManyRequests { kind: e.kind, count: e.count, max: e.max }
    }
}

#[derive(Debug, Error)]
pub enum ParentExecutionPayloadError {
    #[error("malformed parent_execution_requests / block body offsets")]
    Malformed,
    #[error("parent declared EMPTY but carries non-empty execution requests")]
    EmptyParentHasRequests,
    #[error(
        "parent_execution_requests root mismatch: expected=0x{} got=0x{}",
        b256_hex(expected),
        b256_hex(got)
    )]
    RequestsRootMismatch { expected: B256, got: B256 },
    #[error("{kind} request count {count} over the per-payload limit {max}")]
    TooManyRequests { kind: &'static str, count: usize, max: usize },
    #[error("parent payload from before heze carries pq registration requests")]
    PqRegistrationsBeforeHeze,
}

impl From<RequestCountOutOfBounds> for ParentExecutionPayloadError {
    fn from(e: RequestCountOutOfBounds) -> Self {
        Self::TooManyRequests { kind: e.kind, count: e.count, max: e.max }
    }
}

pub type Result<T, E = Error> = core::result::Result<T, E>;

#[derive(Debug, Error)]
pub enum BlockError {
    #[error("block too short: len={len} min={min}")]
    TooShort { len: usize, min: usize },
    #[error("block slot {slot} not after latest header slot {latest}")]
    SlotNotAfterHeader { slot: u64, latest: u64 },
    #[error("block slot != state slot: block={block} state={state}")]
    SlotStateMismatch { block: u64, state: u64 },
    #[error("proposer lookahead mismatch: got={got} expected={expected}")]
    ProposerLookaheadMismatch { got: u64, expected: u64 },
    #[error("proposer_index {idx} >= validator_count {count}")]
    ProposerOutOfRange { idx: u64, count: usize },
    #[error("proposer slashed: index={idx} pubkey=0x{}", pubkey_hex(pubkey))]
    ProposerSlashed { idx: u64, pubkey: BLSPubkey },
    #[error("parent root mismatch: expected=0x{} got=0x{}", b256_hex(expected), b256_hex(got))]
    ParentRootMismatch { expected: B256, got: B256 },
    #[error("post-state root mismatch: expected=0x{} got=0x{}", b256_hex(expected), b256_hex(got))]
    PostStateRootMismatch { expected: B256, got: B256 },
    #[error(transparent)]
    Body(#[from] BlockBodyError),
}

#[derive(Debug, Error)]
pub enum AttestationError {
    #[error("attestation too short: len={len} min={min}")]
    TooShort { len: usize, min: usize },
    #[error("Gloas attestation payload-vote index invalid: {index}")]
    InvalidPayloadIndex { index: u64 },
    #[error("att_slot {att_slot} not before state slot {state_slot}")]
    SlotNotPast { att_slot: u64, state_slot: u64 },
    #[error("target_epoch mismatch: expected={att} got={target}")]
    TargetEpochMismatch { target: u64, att: u64 },
    #[error("target_epoch {target} not in [prev={prev}, curr={curr}]")]
    TargetEpochOutOfWindow { target: u64, prev: u64, curr: u64 },
    #[error("attestation index {idx} != 0")]
    IndexNonZero { idx: u64 },
    #[error("attestations list bad offsets: start={start} end={end} parent_len={parent_len}")]
    BadOffsets { start: usize, end: usize, parent_len: usize },
    #[error("gloas attestation processed without the block's parent slot")]
    MissingParentSlot,
    #[error("empty shuffling or zero committees_per_slot")]
    EmptyShuffling,
    #[error("committee_bits == 0")]
    EmptyCommitteeBits,
    #[error("committee_bits {bits:#x} overflow committees_per_slot {committees_per_slot}")]
    CommitteeBitsOverflow { committees_per_slot: usize, bits: u64 },
    #[error("validator index {vi} >= validator_count {count}")]
    ValidatorOutOfRange { vi: usize, count: usize },
    #[error(
        "source mismatch: expected (epoch={expected_epoch}, root=0x{}) got (epoch={got_epoch}, root=0x{})",
        b256_hex(expected_root),
        b256_hex(got_root)
    )]
    SourceMismatch { expected_epoch: u64, expected_root: B256, got_epoch: u64, got_root: B256 },
    #[error("committee with no participating bits")]
    EmptyCommittee,
    #[error("bitlist length mismatch: expected={expected} got={got}")]
    BitlistLenMismatch { expected: usize, got: usize },
}

#[derive(Debug, Error)]
pub enum ProposerSlashingError {
    #[error("proposer slashing too short: len={len} min={min}")]
    TooShort { len: usize, min: usize },
    #[error("h1 proposer_index {h1} != h2 proposer_index {h2}")]
    ProposerIndexMismatch { h1: u64, h2: u64 },
    #[error("h1 slot {h1} != h2 slot {h2}")]
    SlotMismatch { h1: u64, h2: u64 },
    #[error("h1 and h2 are the same signed header (not slashable)")]
    SameHeader,
    #[error("validator index {vi} >= validator_count {count}")]
    ValidatorOutOfRange { vi: usize, count: usize },
    #[error("validator {vi} (pubkey=0x{}) not slashable in epoch {epoch}", pubkey_hex(pubkey))]
    NotSlashable { vi: usize, pubkey: BLSPubkey, epoch: u64 },
}

#[derive(Debug, Error)]
pub enum AttesterSlashingError {
    #[error("attester slashing list bad offsets: start={start} end={end} parent_len={parent_len}")]
    BadOffsets { start: usize, end: usize, parent_len: usize },
    #[error("attester slashing entry too short: len={len} min={min}")]
    TooShort { len: usize, min: usize },
    #[error(
        "bad inner IndexedAttestation offsets: off1={off1} off2={off2} slashing_len={slashing_len}"
    )]
    BadInnerOffsets { off1: usize, off2: usize, slashing_len: usize },
    #[error("validator index {vi} >= validator_count {count}")]
    ValidatorOutOfRange { vi: usize, count: usize },
    #[error("attestation data pair is not slashable")]
    NotSlashableData,
    #[error("attesting_indices not strictly ascending")]
    IndicesNotSorted,
    #[error("no slashable validator in attesting-indices intersection")]
    NoSlashedIntersection,
}

#[derive(Debug, Error)]
pub enum VoluntaryExitError {
    #[error("validator index {vi} >= validator_count {count}")]
    ValidatorOutOfRange { vi: usize, count: usize },
    #[error("validator {vi} (pubkey=0x{}) not active in epoch {epoch}", pubkey_hex(pubkey))]
    NotActive { vi: usize, pubkey: BLSPubkey, epoch: u64 },
    #[error("validator {vi} (pubkey=0x{}) already exiting", pubkey_hex(pubkey))]
    AlreadyExiting { vi: usize, pubkey: BLSPubkey },
    #[error("exit_epoch {exit} > current_epoch {current}")]
    ExitEpochInFuture { current: u64, exit: u64 },
    #[error(
        "shard committee period not elapsed for validator {vi} (pubkey=0x{})",
        pubkey_hex(pubkey)
    )]
    TooEarly { vi: usize, pubkey: BLSPubkey },
    #[error("validator {vi} (pubkey=0x{}) has pending balance to withdraw", pubkey_hex(pubkey))]
    HasPendingBalance { vi: usize, pubkey: BLSPubkey },
}

#[derive(Debug, Error)]
pub enum BlsToExecutionChangeError {
    #[error("validator index {vi} >= validator_count {count}")]
    ValidatorOutOfRange { vi: usize, count: usize },
    #[error(
        "validator {vi} (pubkey=0x{}) credentials prefix is not BLS_WITHDRAWAL (got {prefix:#x})",
        pubkey_hex(pubkey)
    )]
    BadCredentialPrefix { vi: usize, pubkey: BLSPubkey, prefix: u8 },
    #[error(
        "from_pubkey hash mismatch: from_pubkey=0x{} expected=0x{} got=0x{}",
        pubkey_hex(from_pubkey),
        b256_hex(expected),
        b256_hex(got)
    )]
    PubkeyHashMismatch { from_pubkey: BLSPubkey, expected: B256, got: B256 },
    #[error("from_pubkey failed to decompress: 0x{}", pubkey_hex(from_pubkey))]
    BadPubkey { from_pubkey: BLSPubkey },
}

#[derive(Debug, Error)]
pub enum SyncAggregateError {
    #[error("proposer index {idx} >= validator_count {count}")]
    ProposerOutOfRange { idx: u64, count: usize },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WithdrawalRecord {
    pub index: u64,
    pub validator_index: u64,
    pub address: [u8; 20],
    pub amount: u64,
}

impl core::fmt::Display for WithdrawalRecord {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "idx={} vi={} addr=0x{} amount={}",
            self.index,
            self.validator_index,
            bytes_hex(&self.address),
            self.amount,
        )
    }
}

#[derive(Debug, Error)]
pub enum WithdrawalsError {
    #[error("withdrawals_offset {withdrawals_off} > payload_len {payload_len}")]
    BadOffsets { withdrawals_off: usize, payload_len: usize },
    #[error("withdrawals payload count {count} > max {max}")]
    TooMany { count: usize, max: usize },
    #[error(
        "withdrawal mismatch at payload index {payload_index}: expected ({expected}) got ({got})"
    )]
    Mismatch { payload_index: usize, expected: WithdrawalRecord, got: WithdrawalRecord },
    #[error("withdrawal count mismatch: expected={expected} got={actual}")]
    CountMismatch { expected: usize, actual: usize },
}

#[derive(Debug, Error)]
pub enum ExecutionPayloadError {
    #[error("parent_hash mismatch: expected=0x{} got=0x{}", b256_hex(expected), b256_hex(got))]
    ParentHashMismatch { expected: B256, got: B256 },
    #[error("timestamp mismatch: expected={expected} got={got}")]
    TimestampMismatch { expected: u64, got: u64 },
    #[error("prev_randao mismatch: expected=0x{} got=0x{}", b256_hex(expected), b256_hex(got))]
    RandaoMismatch { expected: B256, got: B256 },
    #[error("{got} blob commitments, over the schedule's {max}")]
    TooManyBlobCommitments { got: usize, max: usize },
}

fn b256_hex(b: &B256) -> String {
    bytes_hex(b)
}

fn pubkey_hex(p: &BLSPubkey) -> String {
    bytes_hex(p)
}

fn bytes_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

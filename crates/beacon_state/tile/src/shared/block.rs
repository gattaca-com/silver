use silver_beacon_state_data::{
    B256, BeaconBlockHeader, BodyOffsets, Checkpoint, ExecutionPayloadBid, SLOTS_PER_EPOCH, Slot,
    SpecConfig, StateId, StateView, bls, hash_tree_root_block_header,
};
use silver_common::{
    BlockSource, PayloadResolution,
    routes::BlockPin,
    ssz_hash::{BlockFork, HashedBody},
    ssz_view::{
        BYTES_PER_KZG_COMMITMENT, ExecutionPayloadBidView, ExecutionPayloadView,
        SIGNED_BEACON_BLOCK_MAX, SIGNED_BEACON_BLOCK_MIN, SignedBeaconBlockView,
    },
    ticker::{MAXIMUM_GOSSIP_CLOCK_DISPARITY, SlotTicker},
};

use crate::{
    components::fork_choice::ForkChoiceNode,
    error::{PrecheckError, RejectReason},
    stf::BlockVotes,
};

/// A decoded and hashed block that has yet to pass the rules for a
/// [`ParsedBlock`].
pub struct UncheckedBlock<'a> {
    pub header: BeaconBlockHeader,
    pub block_root: B256,
    fork: BlockFork,
    body: BodyOffsets<'a>,
    signature: &'a [u8; 96],
}

impl<'a> UncheckedBlock<'a> {
    pub fn check_size(data: &[u8]) -> Result<(), PrecheckError> {
        if SignedBeaconBlockView::check_size(data) {
            return Ok(());
        }
        Err(PrecheckError::SizeMismatch {
            expected_min: SIGNED_BEACON_BLOCK_MIN,
            expected_max: SIGNED_BEACON_BLOCK_MAX,
            got: data.len(),
        })
    }

    pub fn decode_body(
        data: &'a [u8],
        spec: &SpecConfig,
    ) -> Result<BodyOffsets<'a>, PrecheckError> {
        Self::check_size(data)?;
        let block_slot = SignedBeaconBlockView::slot(data);
        let body = SignedBeaconBlockView::body(data);
        let body_fork = spec.body_fork_at_slot(block_slot);
        if !body_fork.check_canonical(body) {
            return Err(PrecheckError::NonCanonicalBody { block_slot, body_len: body.len() });
        }

        BodyOffsets::validated(body, body_fork)
            .map_err(|kind| PrecheckError::BodyOverLimits { block_slot, kind })
    }

    pub fn new(data: &'a [u8], body: BodyOffsets<'a>, built: Option<HashedBody>) -> Self {
        let hashed = built.unwrap_or_else(|| HashedBody::of(&body));
        let header = BeaconBlockHeader {
            slot: SignedBeaconBlockView::slot(data),
            proposer_index: SignedBeaconBlockView::proposer_index(data),
            parent_root: *SignedBeaconBlockView::parent_root(data),
            state_root: *SignedBeaconBlockView::state_root(data),
            body_root: hashed.root,
        };
        Self {
            block_root: hash_tree_root_block_header(&header),
            header,
            fork: hashed.fork,
            body,
            signature: SignedBeaconBlockView::signature(data),
        }
    }

    pub fn check_slot(
        &self,
        finalized_slot: Slot,
        clock: &SlotTicker,
        spec: &SpecConfig,
    ) -> Result<(), PrecheckError> {
        let block_slot = self.header.slot;
        // EIP-8560 binds importing a block; its transition still allows them.
        if spec.attester_slashings_disabled_at(block_slot / SLOTS_PER_EPOCH) &&
            self.body.attester_slashings().is_some_and(|section| !section.is_empty())
        {
            return Err(PrecheckError::AttesterSlashingsDisabled { block_root: self.block_root });
        }
        if block_slot <= finalized_slot {
            return Err(PrecheckError::PreFinalized { block_slot, finalized_slot });
        }
        if block_slot > clock.latest_slot_with_disparity(MAXIMUM_GOSSIP_CLOCK_DISPARITY) {
            let wall_slot = clock.current_slot();
            return Err(PrecheckError::FutureSlot { block_slot, wall_slot });
        }
        Ok(())
    }

    /// `state` is the post-state of `parent`, and `expected_proposer` the one
    /// it names for the block's slot.
    pub fn check_on_parent(
        &self,
        parent: &ForkChoiceNode,
        state: &StateView<'_>,
        expected_proposer: Option<u64>,
        pre_verified: bool,
        spec: &SpecConfig,
    ) -> Result<ParsedBlock, PrecheckError> {
        let BeaconBlockHeader { slot: block_slot, parent_root, proposer_index, .. } = self.header;
        let block_root = self.block_root;
        let is_gloas = self.body.fork().since_gloas();
        let parent_payload_status = if is_gloas {
            self.check_gloas_bid(parent, state, expected_proposer, spec)?
        } else {
            PayloadStatus::Full
        };
        if parent_payload_status == PayloadStatus::Full &&
            parent.execution_status == ExecutionStatus::Invalid
        {
            return Err(PrecheckError::ParentRejected {
                parent_root,
                block_root,
                reason: RejectReason::InvalidPayload,
                payload_processed: true,
            });
        }

        // A block must strictly extend its parent's slot.
        let parent_slot = state.slot.slot_number();
        if block_slot <= parent_slot {
            return Err(PrecheckError::PastSlot { block_slot, parent_slot });
        }

        let parsed = ParsedBlock {
            header: self.header,
            block_root,
            has_data_columns: self.body.has_blob_commitments(),
            parent_state_id: parent.state_id,
            fork: self.fork,
            parent_payload_status,
        };
        if let Some(expected) = expected_proposer {
            parsed.check_proposer(expected)?;
        }
        let validator_count = state.validators.count();
        if proposer_index as usize >= validator_count {
            return Err(PrecheckError::ProposerIndexTooBig {
                got: proposer_index,
                validator_count,
                block_root,
            });
        }

        if !is_gloas {
            self.check_fulu_payload(state, spec)?;
        }
        if !pre_verified && !self.signed_by_proposer(state, spec) {
            return Err(PrecheckError::InvalidSignature { block_root });
        }
        Ok(parsed)
    }

    /// The Gloas gossip rules on the bid: blob count, parent root, and, for a
    /// block declaring its parent EMPTY, that it builds on the parent's
    /// execution head. Returns the parent payload status the bid declares.
    fn check_gloas_bid(
        &self,
        parent: &ForkChoiceNode,
        state: &StateView<'_>,
        expected_proposer: Option<u64>,
        spec: &SpecConfig,
    ) -> Result<PayloadStatus, PrecheckError> {
        let BeaconBlockHeader { parent_root, proposer_index, .. } = self.header;
        let block_root = self.block_root;
        let bid = self.body.bid().ok_or(PrecheckError::NonCanonicalBody {
            block_slot: 0,
            body_len: self.body.ssz_len(),
        })?;
        self.check_blob_count(ExecutionPayloadBidView::blob_kzg_commitments(bid), spec)?;
        if *ExecutionPayloadBidView::parent_block_root(bid) != parent_root {
            return Err(PrecheckError::BidParentRootMismatch { block_root });
        }

        let parent_block_hash = *ExecutionPayloadBidView::parent_block_hash(bid);
        if parent_block_hash != parent.payload.bid_block_hash {
            if parent_block_hash != state.slot.state().latest_block_hash {
                return Err(PrecheckError::BidNotOnExecutionHead { block_root });
            }
            return Ok(PayloadStatus::Empty);
        }
        if !parent.payload.verified {
            if expected_proposer.is_some_and(|expected| expected != proposer_index) {
                return Err(PrecheckError::UnconfirmedProposer { proposer_index, block_root });
            }
            let scheduled = self.check_parking_proposer(state, expected_proposer, spec)?;
            return Err(PrecheckError::UnverifiedParentPayload {
                parent_root,
                block_root,
                scheduled,
            });
        }
        Ok(PayloadStatus::Full)
    }

    /// The Fulu gossip rules require the execution timestamp and the active
    /// blob limit before propagation. The STF re-checks both, but that runs
    /// after the relay has already gone out.
    fn check_fulu_payload(
        &self,
        state: &StateView<'_>,
        spec: &SpecConfig,
    ) -> Result<(), PrecheckError> {
        let expected = state.imm.genesis_time + self.header.slot * spec.seconds_per_slot();
        let got = ExecutionPayloadView::timestamp(self.body.payload().bytes());
        if got != expected {
            let block_root = self.block_root;
            return Err(PrecheckError::PayloadTimestamp { expected, got, block_root });
        }
        self.check_blob_count(self.body.blob_commitments_fulu(), spec)
    }

    fn check_blob_count(&self, commitments: &[u8], spec: &SpecConfig) -> Result<(), PrecheckError> {
        let max =
            spec.blob_params_at(self.header.slot / SLOTS_PER_EPOCH).max_blobs_per_block as usize;
        let got = commitments.len() / BYTES_PER_KZG_COMMITMENT;
        if got > max {
            let block_root = self.block_root;
            return Err(PrecheckError::TooManyCommitments { got, max, block_root });
        }
        Ok(())
    }

    /// A parked block pins its bytes, and parks before the proposer checks.
    /// Without the parent the head state stands in for the registry, which is
    /// the same up to recent deposits. Its lookahead is not: a block on another
    /// branch has the seed of that branch, so refusing a mismatch there would
    /// drop the very block that leads to the other head. Returns whether
    /// `state` schedules the proposer.
    pub fn check_parking_proposer(
        &self,
        state: &StateView<'_>,
        expected_proposer: Option<u64>,
        spec: &SpecConfig,
    ) -> Result<bool, PrecheckError> {
        let (proposer_index, block_root) = (self.header.proposer_index, self.block_root);
        if proposer_index as usize >= state.validators.count() {
            return Err(PrecheckError::UnconfirmedProposer { proposer_index, block_root });
        }
        if !self.signed_by_proposer(state, spec) {
            return Err(PrecheckError::InvalidSignature { block_root });
        }
        Ok(expected_proposer == Some(proposer_index))
    }

    /// The proposer's index must exist in `state`.
    fn signed_by_proposer(&self, state: &StateView<'_>, spec: &SpecConfig) -> bool {
        let domain = bls::compute_domain(
            bls::DOMAIN_BEACON_PROPOSER,
            spec.fork_version_at(self.header.slot / SLOTS_PER_EPOCH),
            &state.imm.genesis_validators_root,
        );
        let signing_root = bls::compute_signing_root(&self.block_root, &domain);
        let proposer = state.validators.pubkey_decompressed(self.header.proposer_index as usize);
        bls::verify_one(proposer, self.signature, &signing_root)
    }
}

pub struct ParsedBlock {
    pub header: BeaconBlockHeader,
    pub block_root: B256,
    pub has_data_columns: bool,
    pub parent_state_id: StateId,
    pub fork: BlockFork,
    pub parent_payload_status: PayloadStatus,
}

impl ParsedBlock {
    pub fn check_proposer(&self, expected: u64) -> Result<(), PrecheckError> {
        let (got, block_root) = (self.header.proposer_index, self.block_root);
        if got != expected {
            return Err(PrecheckError::ProposerLookaheadMismatch { expected, got, block_root });
        }
        Ok(())
    }
}

pub struct AppliedBlock {
    pub id: StateId,
    pub justified: Checkpoint,
    pub unrealized: (Checkpoint, Checkpoint),
    pub execution_block_hash: B256,
    pub bid_block_hash: B256,
    pub votes: BlockVotes,
}

/// A block whose post-state is committed but which waits for its data columns
/// before entering fork choice. The pin keeps its bytes until import.
pub struct StagedBlock {
    pub parsed: ParsedBlock,
    pub applied: AppliedBlock,
    pub ssz: BlockPin,
    pub source: BlockSource,
    pub el_valid: bool,
}

impl StagedBlock {
    #[cfg(test)]
    pub fn with_state_id(
        parsed: ParsedBlock,
        id: StateId,
        ssz: BlockPin,
        source: BlockSource,
        votes: BlockVotes,
    ) -> Self {
        let applied = AppliedBlock {
            id,
            justified: Checkpoint::default(),
            unrealized: Default::default(),
            execution_block_hash: [0u8; 32],
            bid_block_hash: [0u8; 32],
            votes,
        };
        Self { parsed, applied, ssz, source, el_valid: false }
    }
}

/// The branch a bid extends: a parent beacon block and, through its full or
/// empty payload, a parent execution payload. Bids compete within a branch.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct BidBranch {
    pub slot: Slot,
    pub parent_root: B256,
    pub parent_hash: B256,
}

impl From<&ExecutionPayloadBid> for BidBranch {
    fn from(bid: &ExecutionPayloadBid) -> Self {
        Self {
            slot: bid.slot,
            parent_root: bid.parent_block_root,
            parent_hash: bid.parent_block_hash,
        }
    }
}

/// Head changes that require a Status even without an import or slot tick.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HeadObservation {
    pub root: B256,
    pub optimistic: bool,
    pub payload: PayloadResolution,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecutionStatus {
    Optimistic,
    Valid,
    Invalid,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PayloadStatus {
    Pending,
    Empty,
    Full,
}

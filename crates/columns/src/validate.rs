use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use flux_profiler::timed;
use fxhash::FxHashMap;
use silver_beacon_state_data::{BeaconStateReader, Checkpoint, SLOTS_PER_EPOCH, SpecConfig};
use silver_common::{
    GossipDomain, IngestionTime, MessageId, P2pStreamId, PeerConnectionId, TRead, ValidatedColumn,
    column_util as util,
    routes::{Cells, Columns, ControlProcessing, ControlSlot, RpcColumns},
    ssz_view::{
        BYTES_PER_CELL, BYTES_PER_KZG_COMMITMENT, BYTES_PER_KZG_PROOF,
        DATA_COLUMN_SIDECAR_GLOAS_MIN, DataColumnSidecarFuluView, DataColumnSidecarGloasView,
        NUMBER_OF_COLUMNS, SidecarLayout, StatusView,
    },
    ticker::{MAXIMUM_GOSSIP_CLOCK_DISPARITY, SlotTicker},
    typed::Pin,
};

use crate::{BlockRoot, availability::ColumnTracker, sync::SyncStatus};

mod fulu_header;
mod partial;
use fulu_header::{FuluHeader, ProposerCheck, SignatureError};
pub(crate) use partial::HeaderOutcome;

/// The same pin moves through the pending queue and the KZG batch.
/// Only the cell reader owns strict pins.
pub(crate) enum Sidecar {
    Gossip(Pin<ControlProcessing, Columns>),
    Rpc(Pin<RpcColumns, Columns>),
    Retained(Pin<ControlSlot, Cells>),
}

impl AsRef<TRead> for Sidecar {
    fn as_ref(&self) -> &TRead {
        match self {
            Self::Gossip(pin) => pin.as_ref(),
            Self::Rpc(pin) => pin.as_ref(),
            Self::Retained(pin) => pin.as_ref(),
        }
    }
}

impl Sidecar {
    pub(crate) fn descriptor(&self) -> silver_common::TCacheRead {
        match self {
            Self::Gossip(pin) => pin.to_read().into_untyped(),
            Self::Rpc(pin) => pin.to_read().into_untyped(),
            Self::Retained(pin) => pin.to_read().into_untyped(),
        }
    }

    pub(crate) fn to_read(&self) -> ValidatedColumn {
        match self {
            Self::Gossip(pin) => ValidatedColumn::Gossip(pin.to_read()),
            Self::Rpc(pin) => ValidatedColumn::Rpc(pin.to_read()),
            Self::Retained(pin) => ValidatedColumn::Retained(pin.to_read()),
        }
    }
}

/// A sidecar with the provenance its validation needs. Carrying `recv_ts` is
/// what lets a column buffered before its block still report its own receive
/// time rather than the drain's.
pub(crate) struct PendingColumn {
    pub(crate) sidecar: Sidecar,
    pub(crate) source: ColumnSource,
}

/// Kept even when no relay bytes were available or validation was deferred.
#[derive(Clone, Copy)]
pub(crate) struct GossipSource {
    pub(crate) subnet: u64,
    pub(crate) peer: PeerConnectionId,
    pub(crate) hash: MessageId,
}

#[derive(Clone, Copy)]
pub(crate) struct ColumnSource {
    pub(crate) stream_id: P2pStreamId,
    pub(crate) domain: Option<GossipDomain>,
    pub(crate) gossip: Option<GossipSource>,
    pub(crate) recv_ts: IngestionTime,
}

impl ColumnSource {
    pub(crate) fn rpc(stream_id: P2pStreamId) -> Self {
        Self { stream_id, domain: None, gossip: None, recv_ts: IngestionTime::now() }
    }
}

pub(crate) enum ColumnOutcome {
    Skip,
    AlreadyHeld {
        block_root: BlockRoot,
        slot: u64,
    },
    Reject {
        block_root: BlockRoot,
        slot: u64,
        column: Option<u64>,
    },
    Buffer {
        block_root: BlockRoot,
        column_index: u64,
        slot: u64,
    },
    AwaitParent {
        parent_root: BlockRoot,
        block_root: BlockRoot,
        column_index: u64,
        slot: u64,
    },
    /// `relay_eligible` is false when a check the gossip rules require could
    /// not be completed — the sidecar is still imported, but it must not enter
    /// the mesh on our authority.
    Record {
        block_root: BlockRoot,
        column_index: u64,
        slot: u64,
        relay_eligible: bool,
    },
}

#[derive(Debug, PartialEq, Eq)]
enum ParentCheck {
    Seen { parent_slot: Option<u64> },
    Unseen,
    NotExtending { parent_slot: u64 },
}

impl ParentCheck {
    /// Fulu requires a sidecar to be proposed strictly after its parent block.
    fn extending(slot: u64, parent_slot: u64) -> Self {
        if slot > parent_slot {
            Self::Seen { parent_slot: Some(parent_slot) }
        } else {
            Self::NotExtending { parent_slot }
        }
    }
}

/// Whether the sidecar's block fails the Fulu requirement that the
/// finalized checkpoint be an ancestor of it.
///
/// A validated parent at or above the finalized slot already descends
/// from the finalized checkpoint, so it passes; a parent below the
/// finalized slot must be the finalized root itself. The head parent
/// (no recorded slot) descends from finality by construction. This
/// mirrors the partial-header path.
fn block_breaks_finalized_ancestry(
    parent_slot: Option<u64>,
    finalized_slot: u64,
    parent_is_finalized_root: bool,
) -> bool {
    parent_slot.is_some_and(|parent_slot| parent_slot < finalized_slot) && !parent_is_finalized_root
}

struct GloasBlockCommitments {
    slot: u64,
    commitments: Box<[u8]>,
}

/// Per-sidecar validation, i.e. everything except the KZG cell proofs —
/// those are deferred to the end-of-pass batch, so `Record` means "passed
/// every check but KZG". Owns the caches only validation consults.
pub(crate) struct ColumnValidator {
    beacon_state: BeaconStateReader,
    spec: Arc<SpecConfig>,
    ticker: SlotTicker,
    // Gloas sidecars carry no commitments, so column KZG verifies against these.
    gloas_commitments: FxHashMap<BlockRoot, GloasBlockCommitments>,
    // Blocks past validation (imported, or staged on their columns) and the
    // slot each sits at — parent-seen and parent-slot checks beyond the head
    // fork.
    validated_block_roots: FxHashMap<BlockRoot, u64>,
    finalized: Checkpoint,
    partial_parents: partial::PartialParents,
    max_gloas_sidecar_size: usize,
}

impl ColumnValidator {
    pub fn new(
        beacon_state: BeaconStateReader,
        spec: Arc<SpecConfig>,
        epoch_duration: Duration,
        ticker: SlotTicker,
    ) -> Self {
        Self {
            beacon_state,
            ticker,
            gloas_commitments: FxHashMap::default(),
            validated_block_roots: FxHashMap::default(),
            finalized: Checkpoint::default(),
            partial_parents: partial::PartialParents::new(epoch_duration * 2),
            max_gloas_sidecar_size: max_gloas_sidecar_size(&spec),
            spec,
        }
    }

    /// EIP-7892 `blob_schedule` entry active at `slot`'s epoch.
    fn max_blobs_at(&self, slot: u64) -> usize {
        self.spec.blob_params_at(slot / SLOTS_PER_EPOCH).max_blobs_per_block as usize
    }

    pub fn current_slot(&self) -> u64 {
        self.ticker.current_slot()
    }

    pub fn note_validated(&mut self, block_root: BlockRoot, slot: u64) {
        if self.retains(slot, &block_root) {
            self.validated_block_roots.entry(block_root).or_insert(slot);
        }
    }

    /// A block the beacon state dropped no longer vouches for its children.
    pub fn note_rejected(&mut self, block_root: &BlockRoot) {
        self.validated_block_roots.remove(block_root);
        self.gloas_commitments.remove(block_root);
        self.partial_parents.remember(*block_root);
    }

    pub fn is_validated(&self, block_root: &BlockRoot) -> bool {
        self.validated_block_roots.contains_key(block_root)
    }

    pub(crate) fn validated_slot(&self, block_root: &BlockRoot) -> Option<u64> {
        self.validated_block_roots.get(block_root).copied()
    }

    pub fn gloas_commitments(&self, block_root: &BlockRoot) -> Option<&[u8]> {
        if !self.validated_block_roots.contains_key(block_root) {
            return None;
        }
        self.gloas_commitments.get(block_root).map(|c| c.commitments.as_ref())
    }

    pub fn domain_at(&self, slot: u64) -> Option<GossipDomain> {
        self.beacon_state.read(|v| {
            GossipDomain::new(
                self.spec.fork_digest_at(slot / SLOTS_PER_EPOCH, &v.imm.genesis_validators_root),
                self.spec.fork_at_slot(slot),
            )
        })
    }

    pub fn cache_gloas_commitments(
        &mut self,
        block_root: BlockRoot,
        slot: u64,
        commitments: &[u8],
    ) {
        if !commitments.is_empty() &&
            self.retains(slot, &block_root) &&
            commitments.len() / BYTES_PER_KZG_COMMITMENT <= self.max_blobs_at(slot)
        {
            self.gloas_commitments.entry(block_root).or_insert_with(|| GloasBlockCommitments {
                slot,
                commitments: commitments.to_vec().into_boxed_slice(),
            });
        }
    }

    pub fn block_in_future(&self, slot: u64) -> bool {
        slot > self.ticker.latest_slot_with_disparity(MAXIMUM_GOSSIP_CLOCK_DISPARITY)
    }

    /// Spec `is_future_slot` for a synced node; during sync every sidecar is
    /// behind the wall clock and the gate must stay out of the way.
    fn is_future(&self, slot: u64, sync_state: &SyncStatus) -> bool {
        sync_state.is_synced() && self.ticker.is_future_slot(slot, MAXIMUM_GOSSIP_CLOCK_DISPARITY)
    }

    #[cfg(any(test, feature = "ef_tests"))]
    pub(crate) fn ef_tick(&mut self, since_genesis_ms: u64) {
        self.ticker.set_since_genesis_ms(since_genesis_ms);
    }

    pub fn rotate(&mut self, now: Instant) {
        self.partial_parents.prune(now);
    }

    fn retains(&self, slot: u64, root: &BlockRoot) -> bool {
        slot >= self.finalized_slot() || root == &self.finalized.root
    }

    fn finalized_slot(&self) -> u64 {
        self.finalized.epoch * SLOTS_PER_EPOCH
    }

    /// The finalized root can predate the epoch boundary after skipped slots.
    pub fn prune_finalized(&mut self, status: &[u8; 92]) {
        let epoch = StatusView::finalized_epoch(status);
        if epoch <= self.finalized.epoch {
            return;
        }
        self.finalized = Checkpoint { epoch, root: *StatusView::finalized_root(status) };
        let (slot, root) = (self.finalized_slot(), self.finalized.root);
        self.gloas_commitments.retain(|r, b| b.slot >= slot || r == &root);
        self.validated_block_roots.retain(|r, s| *s >= slot || r == &root);
    }

    pub fn validate(
        &mut self,
        column: &PendingColumn,
        buffer: &[u8],
        sync_state: &SyncStatus,
        tracker: &mut ColumnTracker,
        verify_held: bool,
    ) -> Option<(ColumnOutcome, bool)> {
        match SidecarLayout::of(buffer)? {
            SidecarLayout::Gloas => {
                Some((self.validate_gloas(column, buffer, sync_state, tracker, verify_held), true))
            }
            SidecarLayout::Fulu => {
                Some((self.validate_fulu(column, buffer, sync_state, tracker, verify_held), false))
            }
        }
    }

    #[timed]
    pub fn validate_fulu(
        &mut self,
        column: &PendingColumn,
        buffer: &[u8],
        sync_state: &SyncStatus,
        tracker: &mut ColumnTracker,
        verify_held: bool,
    ) -> ColumnOutcome {
        let ColumnSource { stream_id, gossip, recv_ts, .. } = column.source;
        let gossip_subnet = gossip.map(|g| g.subnet);
        let parent_root = DataColumnSidecarFuluView::parent_root(buffer);
        let slot = DataColumnSidecarFuluView::slot(buffer);

        if slot <= sync_state.data_availability_floor() {
            return ColumnOutcome::Skip;
        }

        if gossip_subnet.is_some() {
            let elapsed_ms = recv_ts.internal().elapsed().as_millis_u64();
            silver_log::debug!(
                slot,
                parent_root = hex::encode(parent_root),
                ?gossip_subnet,
                elapsed_ms,
                "data column recv"
            );
        }

        if self.is_future(slot, sync_state) {
            silver_log::debug!(
                ?stream_id,
                slot,
                wall_slot = self.ticker.current_slot(),
                "future sidecar"
            );
            return ColumnOutcome::Skip;
        }

        let header = FuluHeader::new(
            DataColumnSidecarFuluView::block_header(buffer),
            DataColumnSidecarFuluView::block_signature(buffer),
        );
        let block_root = header.root;
        let column_index = DataColumnSidecarFuluView::index(buffer);
        if column_index >= NUMBER_OF_COLUMNS as u64 {
            silver_log::warn!(?stream_id, column_index, "sidecar column index out of range");
            return ColumnOutcome::Reject { block_root, slot, column: None };
        }

        if let Some(subnet) = gossip_subnet &&
            subnet != column_index
        {
            return ColumnOutcome::Reject { block_root, slot, column: Some(column_index) };
        }

        if self.spec.gloas_active_at_slot(slot) {
            silver_log::warn!(?stream_id, slot, "Fulu sidecar at or after Gloas activation");
            return ColumnOutcome::Reject { block_root, slot, column: Some(column_index) };
        }

        if !verify_held && tracker.holds(&block_root, column_index) {
            return ColumnOutcome::AlreadyHeld { block_root, slot };
        }

        if !util::verify_data_column_sidecar_fulu(buffer, self.max_blobs_at(slot)) {
            silver_log::warn!(?stream_id, "badly formed data column sidecar");
            return ColumnOutcome::Reject { block_root, slot, column: Some(column_index) };
        }

        if !header.verify_commitments(
            DataColumnSidecarFuluView::kzg_commitments(buffer),
            DataColumnSidecarFuluView::inclusion_proof(buffer),
        ) {
            silver_log::warn!(?stream_id, "failed to verify sidecar inclusion proof");
            return ColumnOutcome::Reject { block_root, slot, column: Some(column_index) };
        }

        // State-driven validations: pull every input in one seqlock pass.
        // BLS verify runs OUTSIDE the closure (slow; would hold the
        // notional read lock too long otherwise).
        let validated_parent_slot = self.validated_block_roots.get(parent_root).copied();
        let checks = self.beacon_state.read(|v| {
            let snapshot_parent_slot = || header.snapshot_parent_slot(&v);
            let parent = match validated_parent_slot {
                Some(parent_slot) => ParentCheck::extending(slot, parent_slot),
                None if parent_root == sync_state.head_root() => {
                    ParentCheck::Seen { parent_slot: None }
                }
                None => match snapshot_parent_slot() {
                    Some(parent_slot) => ParentCheck::extending(slot, parent_slot),
                    None => ParentCheck::Unseen,
                },
            };
            let mut state = header.read_state(&v);
            // An unseen parent keeps the mismatch: the snapshot's lookahead is
            // its only stand-in.
            if parent != ParentCheck::Unseen {
                state.confine_proposer_to_shared_history(slot, snapshot_parent_slot);
            }
            (state, parent)
        });
        // No snapshot yet (pre-bootstrap): nothing can be validated.
        let Some((state, parent)) = checks else {
            silver_log::warn!(?stream_id, "sidecar before first beacon state snapshot");
            return ColumnOutcome::Skip;
        };

        if slot <= state.finalized_slot() {
            silver_log::warn!(?stream_id, "sidecar slot at or below finalized — ignoring");
            return ColumnOutcome::Skip;
        }
        let fork_version = self.spec.fork_version_at(slot / SLOTS_PER_EPOCH);
        match parent {
            ParentCheck::Seen { parent_slot } => {
                // Fulu rejects a sidecar whose block is not a
                // descendant of the finalized checkpoint.
                if block_breaks_finalized_ancestry(
                    parent_slot,
                    state.finalized_slot(),
                    parent_root == &state.finalized.root,
                ) {
                    silver_log::warn!(
                        ?stream_id,
                        "sidecar's block does not descend from the finalized checkpoint"
                    );
                    return ColumnOutcome::Reject { block_root, slot, column: Some(column_index) };
                }
            }
            ParentCheck::Unseen => {
                silver_log::warn!(
                    ?stream_id,
                    slot,
                    parent_root = hex::encode(parent_root),
                    "sidecar parent_root not yet validated — ignoring (not penalized)"
                );
                // The stand-in lookahead can only ignore, never reject.
                if state.proposer == ProposerCheck::Mismatch {
                    return ColumnOutcome::Skip;
                }
                return match header.verify_signature(&state, fork_version, tracker) {
                    Ok(()) => ColumnOutcome::AwaitParent {
                        parent_root: *parent_root,
                        block_root,
                        column_index,
                        slot,
                    },
                    Err(SignatureError::UnknownProposer) => ColumnOutcome::Skip,
                    Err(SignatureError::InvalidSignature) => {
                        silver_log::warn!(?stream_id, "sidecar proposer signature invalid");
                        ColumnOutcome::Reject { block_root, slot, column: Some(column_index) }
                    }
                };
            }
            ParentCheck::NotExtending { parent_slot } => {
                silver_log::warn!(
                    ?stream_id,
                    slot,
                    parent_slot,
                    "sidecar does not extend its parent"
                );
                return ColumnOutcome::Reject { block_root, slot, column: Some(column_index) };
            }
        }
        let relay_eligible = match state.proposer {
            ProposerCheck::Matches => true,
            ProposerCheck::Mismatch => {
                silver_log::warn!(?stream_id, "sidecar proposer_index mismatch");
                return ColumnOutcome::Reject { block_root, slot, column: Some(column_index) };
            }
            // Spec answer is IGNORE.
            ProposerCheck::Unresolvable => {
                silver_log::debug!(?stream_id, slot, "sidecar proposer unresolvable — not relayed");
                false
            }
        };

        match header.verify_signature(&state, fork_version, tracker) {
            Ok(()) => {}
            Err(SignatureError::UnknownProposer) => {
                silver_log::warn!(?stream_id, "sidecar proposer_index out of range");
                return ColumnOutcome::Reject { block_root, slot, column: Some(column_index) };
            }
            Err(SignatureError::InvalidSignature) => {
                silver_log::warn!(?stream_id, "sidecar proposer signature invalid");
                return ColumnOutcome::Reject { block_root, slot, column: Some(column_index) };
            }
        }

        ColumnOutcome::Record { block_root, column_index, slot, relay_eligible }
    }

    #[timed]
    pub fn validate_gloas(
        &self,
        column: &PendingColumn,
        buffer: &[u8],
        sync_state: &SyncStatus,
        tracker: &ColumnTracker,
        verify_held: bool,
    ) -> ColumnOutcome {
        let ColumnSource { stream_id, gossip, .. } = column.source;
        let gossip_subnet = gossip.map(|g| g.subnet);
        let slot = DataColumnSidecarGloasView::slot(buffer);
        let block_root = *DataColumnSidecarGloasView::beacon_block_root(buffer);

        if buffer.len() > self.max_gloas_sidecar_size {
            silver_log::warn!(
                ?stream_id,
                len = buffer.len(),
                "gloas data column sidecar too large"
            );
            return ColumnOutcome::Reject { block_root, slot, column: None };
        }

        if self.is_future(slot, sync_state) {
            silver_log::debug!(
                ?stream_id,
                slot,
                wall_slot = self.ticker.current_slot(),
                "future sidecar"
            );
            return ColumnOutcome::Skip;
        }
        if slot <= sync_state.data_availability_floor() {
            return ColumnOutcome::Skip;
        }

        let column_index = DataColumnSidecarGloasView::index(buffer);
        if column_index >= NUMBER_OF_COLUMNS as u64 {
            silver_log::warn!(?stream_id, column_index, "sidecar column index out of range");
            return ColumnOutcome::Reject { block_root, slot, column: None };
        }

        if let Some(subnet) = gossip_subnet &&
            subnet != column_index
        {
            return ColumnOutcome::Reject { block_root, slot, column: Some(column_index) };
        }

        if !verify_held && tracker.holds(&block_root, column_index) {
            return ColumnOutcome::AlreadyHeld { block_root, slot };
        }

        let Some(block) = self
            .gloas_commitments
            .get(&block_root)
            .filter(|_| self.validated_block_roots.contains_key(&block_root))
        else {
            return ColumnOutcome::Buffer { block_root, column_index, slot };
        };
        if block.slot != slot {
            silver_log::warn!(
                ?stream_id,
                slot,
                block_slot = block.slot,
                "sidecar slot is not its block's"
            );
            return ColumnOutcome::Reject { block_root, slot, column: Some(column_index) };
        }

        if !util::verify_data_column_sidecar_gloas(
            buffer,
            &block.commitments,
            self.max_blobs_at(slot),
        ) {
            silver_log::warn!(?stream_id, "badly formed gloas data column sidecar");
            return ColumnOutcome::Reject { block_root, slot, column: Some(column_index) };
        }

        ColumnOutcome::Record { block_root, column_index, slot, relay_eligible: true }
    }
}

fn max_gloas_sidecar_size(spec: &SpecConfig) -> usize {
    let max_blobs = spec.max_scheduled_blobs_per_block() as usize;
    DATA_COLUMN_SIDECAR_GLOAS_MIN + max_blobs * (BYTES_PER_CELL + BYTES_PER_KZG_PROOF)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn max_gloas_sidecar_size_follows_blob_schedule() {
        assert_eq!(max_gloas_sidecar_size(&SpecConfig::mainnet()), 56 + 21 * (2048 + 48));
    }

    #[test]
    fn rejects_sidecar_whose_block_forks_below_finalized_checkpoint() {
        let finalized_slot = 320; // epoch 10

        // A parent below the finalized slot that is not the
        // finalized root: the block conflicts with finality.
        assert!(block_breaks_finalized_ancestry(Some(319), finalized_slot, false));

        // The same parent, but it is the finalized root: accepted.
        assert!(!block_breaks_finalized_ancestry(Some(319), finalized_slot, true));

        // A parent at or above the finalized slot already
        // descends from finality.
        assert!(!block_breaks_finalized_ancestry(Some(320), finalized_slot, false));
        assert!(!block_breaks_finalized_ancestry(Some(1_000), finalized_slot, false));

        // The head parent (no recorded slot) descends from
        // finality by construction.
        assert!(!block_breaks_finalized_ancestry(None, finalized_slot, false));
    }
}

use std::time::{Duration, Instant};

use fxhash::FxHashMap;
use silver_beacon_state_data::StateReadView;
use silver_common::{
    ForkName, GossipDomain, SLOTS_PER_EPOCH,
    cell_store::{CommitmentContext, ContextData},
    ssz_view::{BYTES_PER_KZG_COMMITMENT, partial_column::PartialDataColumnHeaderView},
};

use super::{
    ColumnValidator,
    fulu_header::{FuluHeader, ProposerCheck},
};
use crate::{
    BlockRoot, availability::ColumnTracker, sync::SyncStatus, validate::fulu_header::HeaderState,
};

/// Rejected parents, until they expire.
pub(super) struct PartialParents {
    expiries: FxHashMap<BlockRoot, Instant>,
    next_prune: Instant,
    retention: Duration,
}

impl PartialParents {
    pub(super) fn new(retention: Duration) -> Self {
        Self {
            expiries: FxHashMap::with_capacity_and_hasher(256, Default::default()),
            next_prune: Instant::now(),
            retention,
        }
    }

    pub(super) fn remember(&mut self, root: BlockRoot) {
        if self.expiries.len() < 256 || self.expiries.contains_key(&root) {
            self.expiries.insert(root, Instant::now() + self.retention);
        }
    }

    pub(super) fn prune(&mut self, now: Instant) {
        if now >= self.next_prune {
            self.expiries.retain(|_, expires| now < *expires);
            self.next_prune = now + Duration::from_secs(1);
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HeaderOutcome {
    Valid(CommitmentContext),
    Ignore,
    Reject,
    AwaitParent { root: BlockRoot, slot: u64 },
}

impl ColumnValidator {
    pub(crate) fn validate_partial_header(
        &self,
        root: BlockRoot,
        domain: GossipDomain,
        bytes: &[u8],
        sync: &SyncStatus,
        tracker: &mut ColumnTracker,
    ) -> HeaderOutcome {
        if domain.format() != ForkName::Fulu || !PartialDataColumnHeaderView::check_size(bytes) {
            return HeaderOutcome::Reject;
        }
        let Some(data) = ContextData::from_encoded(bytes, ForkName::Fulu) else {
            return HeaderOutcome::Reject;
        };
        self.validate_fulu_context(root, domain, data, sync, tracker)
    }

    pub(crate) fn validate_fulu_context(
        &self,
        root: BlockRoot,
        domain: GossipDomain,
        data: ContextData<'_>,
        sync: &SyncStatus,
        tracker: &mut ColumnTracker,
    ) -> HeaderOutcome {
        let ContextData::Fulu { signed_header, inclusion_proof, commitments } = data else {
            return HeaderOutcome::Reject;
        };
        if domain.format() != ForkName::Fulu ||
            !commitments.len().is_multiple_of(BYTES_PER_KZG_COMMITMENT)
        {
            return HeaderOutcome::Reject;
        }
        let (Ok(header), Ok(signature)) =
            (signed_header[..112].try_into(), signed_header[112..].try_into())
        else {
            return HeaderOutcome::Reject;
        };
        let header = FuluHeader::new(header, signature);
        let slot = header.slot;
        let parent = header.parent_root;
        if root != header.root ||
            commitments.is_empty() ||
            commitments.len() / BYTES_PER_KZG_COMMITMENT > self.max_blobs_at(slot)
        {
            return HeaderOutcome::Reject;
        }
        if slot <= sync.data_availability_floor() || self.is_future(slot, sync) {
            return HeaderOutcome::Ignore;
        }
        if self.partial_parents.expiries.contains_key(parent) {
            return HeaderOutcome::Reject;
        }

        let Some((state, parent_slot, expected_domain)) =
            self.beacon_state.read(|view| self.state_validate(slot, &header, view))
        else {
            return HeaderOutcome::Ignore
        };

        if slot <= state.finalized_slot() || state.proposer == ProposerCheck::Unresolvable {
            return HeaderOutcome::Ignore;
        }
        if domain != expected_domain ||
            state.pubkey.is_none() ||
            state.proposer == ProposerCheck::Mismatch
        {
            return HeaderOutcome::Reject;
        }
        // The published snapshot vouches for its own ancestry and proposer lookahead,
        // not another fork's. Wait rather than rejecting an unresolved parent fork.
        let Some(parent_slot) = parent_slot else {
            if self.validated_block_roots.contains_key(parent) {
                return HeaderOutcome::Ignore;
            }
            return HeaderOutcome::AwaitParent { root: *parent, slot: slot.saturating_sub(1) };
        };

        if parent_slot >= slot ||
            parent_slot < state.finalized_slot() && parent != &state.finalized.root
        {
            return HeaderOutcome::Reject;
        }

        if header
            .verify_signature(&state, self.spec.fork_version_at(slot / SLOTS_PER_EPOCH), tracker)
            .is_err() ||
            !header.verify_commitments(commitments, inclusion_proof)
        {
            return HeaderOutcome::Reject;
        }

        HeaderOutcome::Valid(CommitmentContext {
            block_root: root,
            slot,
            format: ForkName::Fulu,
            blob_count: commitments.len() / BYTES_PER_KZG_COMMITMENT,
        })
    }

    fn state_validate(
        &self,
        slot: u64,
        header: &FuluHeader<'_>,
        view: StateReadView<'_>,
    ) -> (HeaderState, Option<u64>, GossipDomain) {
        let mut state = header.read_state(&view);
        let parent_slot = header.snapshot_parent_slot(&view);
        state.confine_proposer_to_shared_history(slot, || parent_slot);
        let domain = GossipDomain::new(
            self.spec.fork_digest_at(slot / SLOTS_PER_EPOCH, &view.imm.genesis_validators_root),
            self.spec.fork_at_slot(slot),
        );
        (state, parent_slot, domain)
    }
}

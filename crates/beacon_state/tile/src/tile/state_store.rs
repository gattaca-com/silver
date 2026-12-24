use std::iter;

use flux_profiler::timed;
use silver_beacon_state_data::{
    B256, BeaconBlockHeader, BeaconStateOwner, BeaconStateReader, BodyOffsets, Epoch, ForkWriter,
    SLOTS_PER_EPOCH, ShufflingId, Slot, SlotState, SpecConfig, StateId, StateView, Version, bls,
    hash_tree_root_block_header,
};
use silver_common::{
    BeaconStateEvent, ProduceBlockFailure, TProducer, ssz_hash::BlockFork,
    ssz_view::SignedBeaconBlockView,
};

use super::{
    block::{AppliedBlock, ParsedBlock},
    epoch_boundary_precompute::{EpochBoundaryPrecompute, EpochTransitionJob},
    fork_data_roots::ForkDataRoots,
    precomputed_epochs::PrecomputedEpochs,
    shuffling_cache::{ShufflingCache, ShufflingRequest},
};
use crate::{
    Error,
    error::BlockError,
    stf::{self, BlockInput, BlockVotes, EpochShuffling, ShufflingRef, StfScratch},
    weak_subjectivity::{weak_subjectivity_period_fulu, weak_subjectivity_period_gloas},
};

/// The block states in memory, and what it takes to compute another one.
pub(super) struct StateStore {
    /// Finalized base and per-fork rings.
    owner: BeaconStateOwner,
    shuffling_cache: Box<ShufflingCache>,
    precomputed_epochs: PrecomputedEpochs,
    boundary_precompute: EpochBoundaryPrecompute,
    epoch_transition_job: Option<EpochTransitionJob>,
    stf_scratch: StfScratch,
    fork_data_roots: ForkDataRoots,
}

pub(super) struct Committees<'a> {
    pub(super) view: StateView<'a>,
    pub(super) shuffling: EpochShuffling<'a>,
}

impl StateStore {
    pub(super) fn new(owner: BeaconStateOwner) -> Self {
        let validator_capacity = owner.state().validators.finalized().capacity();
        Self {
            owner,
            shuffling_cache: ShufflingCache::with_capacity(validator_capacity),
            precomputed_epochs: PrecomputedEpochs::default(),
            boundary_precompute: EpochBoundaryPrecompute::Idle,
            epoch_transition_job: None,
            stf_scratch: StfScratch::new(validator_capacity),
            fork_data_roots: ForkDataRoots::default(),
        }
    }

    pub(super) fn reader(&self) -> BeaconStateReader {
        self.owner.reader()
    }

    pub(super) fn publish(&mut self, id: StateId) {
        self.owner.publish_state_id(id);
    }

    pub(super) fn read_view(&self, id: StateId) -> StateView<'_> {
        self.owner.read_view(id)
    }

    pub(super) fn slot_state(&self, id: StateId) -> &SlotState {
        self.owner.state().slot_states.view(id.slot_idx).state()
    }

    /// A child of `id` to compute on. Dropped uncommitted, it leaves no state:
    /// the ring slots it rolls are freed with the tail.
    pub(super) fn draft(&mut self, id: StateId) -> ForkWriter<'_> {
        self.owner.apply_block_view(id)
    }

    pub(super) fn state_at(&mut self, spec: &SpecConfig, from: StateId, slot: Slot) -> StateId {
        let from = self.epoch_start(spec, from, slot);
        if self.slot_state(from).slot == slot {
            return from;
        }
        self.advance(spec, from, slot)
    }

    /// `from` advanced to the first slot of `slot`'s epoch when `slot` is in a
    /// later one, else `from`.
    #[timed]
    pub(super) fn epoch_start(&mut self, spec: &SpecConfig, from: StateId, slot: Slot) -> StateId {
        let epoch = slot / SLOTS_PER_EPOCH;
        let from_state = self.slot_state(from);
        if epoch <= from_state.slot / SLOTS_PER_EPOCH {
            return from;
        }
        let root = from_state.latest_block_root;
        if let Some(start) = self.precomputed_epochs.find(root, epoch) {
            return start;
        }

        let start = match self.epoch_transition_job.take_if(|job| job.is_for(root, epoch)) {
            Some(job) => job.finish(&mut self.owner, spec, &mut self.stf_scratch),
            None => self.advance(spec, from, epoch * SLOTS_PER_EPOCH),
        };
        self.precomputed_epochs.insert(root, epoch, start);
        start
    }

    /// Always a child fork: `process_epoch` shifts `proposer_lookahead` in the
    /// shared epoch entry, and sibling blocks still build on `from`.
    pub(super) fn advance(&mut self, spec: &SpecConfig, from: StateId, to: Slot) -> StateId {
        let mut fork = self.owner.apply_block_view(from);
        stf::process_slots(spec, &mut fork, to, &mut self.stf_scratch);
        fork.commit()
    }

    pub(super) fn request_boundary_precompute(&mut self, epoch: Epoch) {
        self.boundary_precompute.request(epoch);
    }

    /// `false` when idle. `at_once` leaves no epoch transition half done.
    pub(super) fn boundary_precompute_step(
        &mut self,
        spec: &SpecConfig,
        head: StateId,
        at_once: bool,
    ) -> bool {
        self.boundary_precompute = match self.boundary_precompute {
            EpochBoundaryPrecompute::Idle => return false,
            EpochBoundaryPrecompute::Transition { epoch } => {
                if self.epoch_start_piece(spec, head, epoch, at_once) {
                    EpochBoundaryPrecompute::Transition { epoch }
                } else {
                    EpochBoundaryPrecompute::Shuffle { epoch }
                }
            }
            EpochBoundaryPrecompute::Shuffle { epoch } => {
                let start = self.epoch_start(spec, head, epoch * SLOTS_PER_EPOCH);
                let view = self.owner.read_view(start);
                match ShufflingRequest::pair(&view, epoch + 1) {
                    None => EpochBoundaryPrecompute::Idle,
                    Some(requests) => {
                        let ids = requests.map(|request| request.id());
                        // `all` stops at the first shuffle not yet cached.
                        let cache = &mut self.shuffling_cache;
                        if requests.into_iter().all(|r| cache.precompute_shuffling(r, &ids)) {
                            let [next, current] = ids;
                            EpochBoundaryPrecompute::Aggregate { id: current, then: Some(next) }
                        } else {
                            EpochBoundaryPrecompute::Shuffle { epoch }
                        }
                    }
                }
            }
            EpochBoundaryPrecompute::Aggregate { id, then } => {
                let view = self.owner.read_view(head);
                match (self.shuffling_cache.precompute_committee_aggs(&view, id), then) {
                    (false, _) => EpochBoundaryPrecompute::Aggregate { id, then },
                    (true, Some(id)) => EpochBoundaryPrecompute::Aggregate { id, then: None },
                    (true, None) => EpochBoundaryPrecompute::Idle,
                }
            }
        };
        true
    }

    /// One piece of `from`'s advance to `epoch`. `false` once its epoch start
    /// state is in `precomputed_epochs`, or was never needed.
    pub(super) fn epoch_start_piece(
        &mut self,
        spec: &SpecConfig,
        from: StateId,
        epoch: Epoch,
        at_once: bool,
    ) -> bool {
        let from_state = self.slot_state(from);
        let from_epoch = from_state.slot / SLOTS_PER_EPOCH;
        let root = from_state.latest_block_root;
        if epoch <= from_epoch || self.precomputed_epochs.find(root, epoch).is_some() {
            return false;
        }
        // A job crosses one boundary.
        if at_once || from_epoch + 1 != epoch {
            self.epoch_start(spec, from, epoch * SLOTS_PER_EPOCH);
            return false;
        }

        let job = match &mut self.epoch_transition_job {
            Some(job) if job.is_for(root, epoch) => job,
            stale => stale.insert(EpochTransitionJob::new(root, epoch, from)),
        };
        if job.run_piece(&mut self.owner, spec, &mut self.stf_scratch) {
            return true;
        }
        let start = job.state_id();
        self.epoch_transition_job = None;
        self.precomputed_epochs.insert(root, epoch, start);
        false
    }

    /// Runs the block's state transition on a child of its parent state, and
    /// commits it.
    #[timed]
    pub(super) fn apply(
        &mut self,
        spec: &SpecConfig,
        parsed: &ParsedBlock,
        data: &[u8],
        sig_batch: &mut bls::SigBatch,
    ) -> crate::Result<AppliedBlock> {
        let block_epoch = parsed.header.slot / SLOTS_PER_EPOCH;

        // The parent's epoch-start state when the block crossed a boundary;
        // `apply_block` bridges the rest.
        let parent = self.epoch_start(spec, parsed.parent_state_id, parsed.header.slot);

        // Per-block attester shuffling against the pre-block state (active set
        // + seed for an epoch are fixed at its prior boundary). Done before
        // the held-writer view takes the `&mut self.owner` borrow. Reuse the
        // branch-aware cache so consecutive same-epoch blocks skip the
        // O(rounds·n) shuffle.
        let sref = {
            let view = self.owner.read_view(parent);
            self.shuffling_cache.for_block(&view, block_epoch).ok_or_else(|| {
                silver_log::error!(
                    block_epoch,
                    state_epoch = view.slot.current_epoch(),
                    "block shuffling unavailable from the parent state"
                );
                Error::invalid_block(parsed.header.state_root, BlockError::SlotStateMismatch {
                    block: parsed.header.slot,
                    state: view.slot.slot_number(),
                })
            })?
        };

        let body =
            BodyOffsets::validated(SignedBeaconBlockView::body(data), parsed.fork.body_fork())
                .map_err(|e| Error::invalid_block(parsed.header.state_root, e.into()))?;
        let mut fork = self.owner.apply_block_view(parent);
        let mut votes = self.stf_scratch.votes.take();
        let input = BlockInput {
            header: &parsed.header,
            block_root: parsed.block_root,
            body,
            fork: parsed.fork,
            shuffling: &sref,
        };
        let transition =
            stf::apply_block(spec, &mut fork, &input, &mut self.stf_scratch, sig_batch, &mut votes);
        if let Err(e) = transition {
            self.stf_scratch.votes.recycle(votes);
            return Err(e);
        }

        Ok(AppliedBlock::commit(fork, &parsed.header, parsed.fork, votes))
    }

    /// Fills `state_root`, and commits the post-state.
    #[timed]
    pub(super) fn seal(
        &mut self,
        spec: &SpecConfig,
        header: &mut BeaconBlockHeader,
        parent: StateId,
        body: BodyOffsets<'_>,
        block_fork: BlockFork,
    ) -> Result<(B256, AppliedBlock), ProduceBlockFailure> {
        let slot = header.slot;
        let epoch = slot / SLOTS_PER_EPOCH;
        let shuffling = {
            let view = self.owner.read_view(parent);
            self.shuffling_cache.for_block(&view, epoch).ok_or_else(|| {
                silver_log::error!(
                    epoch,
                    state_epoch = view.slot.current_epoch(),
                    "production shuffling unavailable from the parent state"
                );
                ProduceBlockFailure::Internal
            })?
        };
        let mut fork = self.owner.apply_block_view(parent);
        let mut votes = self.stf_scratch.votes.take();
        let input = BlockInput {
            header: &*header,
            block_root: [0; 32],
            body,
            fork: block_fork,
            shuffling: &shuffling,
        };
        let state_root = stf::post_state_root_unchecked(
            spec,
            &mut fork,
            &input,
            &mut self.stf_scratch,
            &mut votes,
        );
        header.state_root = match state_root {
            Ok(state_root) => state_root,
            Err(e) => {
                self.stf_scratch.votes.recycle(votes);
                silver_log::warn!(?e, slot, "assembled block fails the state transition");
                return Err(ProduceBlockFailure::Invalid);
            }
        };

        // The root commits to the state root, so the transition ran without it.
        let block_root = hash_tree_root_block_header(header);
        fork.view.slot.state_mut().latest_block_root = block_root;
        Ok((block_root, AppliedBlock::commit(fork, header, block_fork, votes)))
    }

    pub(super) fn recycle(&mut self, votes: BlockVotes) {
        self.stf_scratch.votes.recycle(votes);
    }

    pub(super) fn verify_deposits_before_gloas(
        &mut self,
        spec: &SpecConfig,
        head: StateId,
    ) -> bool {
        let head = self.owner.read_view(head);
        self.stf_scratch.deposit_signatures.verify_before_gloas(spec.gloas_fork_epoch, &head)
    }

    pub(super) fn weak_subjectivity_period(&mut self, spec: &SpecConfig, id: StateId) -> Epoch {
        let view = self.owner.read_view(id);
        let active = &mut self.stf_scratch.active;
        if view.since_gloas() {
            weak_subjectivity_period_gloas(spec, &view, active)
        } else {
            weak_subjectivity_period_fulu(spec, &view, active)
        }
    }

    /// Drops the epoch starts of blocks that are gone, or that finality passed.
    pub(super) fn drop_outdated(&mut self, finalized_epoch: Epoch, known: impl Fn(&B256) -> bool) {
        self.precomputed_epochs.drop_outdated(finalized_epoch, &known);
        self.epoch_transition_job.take_if(|job| job.is_outdated(finalized_epoch, &known));
    }

    /// Makes `winner` the finalized base, and publishes `head`. Every other
    /// state is freed, except those `head` and `held` name: their ids are
    /// replaced.
    pub(super) fn rebase<'a>(
        &mut self,
        winner: StateId,
        head: &mut StateId,
        held: impl Iterator<Item = &'a mut StateId>,
    ) {
        // The head's rebased bundle must publish in the same seqlock window as
        // the tier rewrites.
        let mut guard = self.owner.write();
        guard.finalize(
            winner,
            held.map(|id| &mut *id)
                .chain(iter::once(&mut *head))
                .chain(self.precomputed_epochs.state_ids_mut())
                .chain(self.epoch_transition_job.as_mut().map(EpochTransitionJob::state_id_mut)),
        );
        guard.set_state_id(*head);
    }

    /// Shuffles unless `shuffling`, which state `id` must decide, is cached.
    pub(super) fn committees(&mut self, id: StateId, shuffling: ShufflingId) -> Committees<'_> {
        let view = self.owner.read_view(id);
        let shuffling = self.shuffling_cache.get(ShufflingRequest::of(&view, shuffling));
        Committees { view, shuffling }
    }

    pub(super) fn cached_shuffling(&self, id: ShufflingId) -> Option<EpochShuffling<'_>> {
        self.shuffling_cache.find(id)
    }

    /// `None` unless the state is in the block's epoch and holds both decision
    /// roots.
    pub(super) fn block_shuffling(
        &mut self,
        id: StateId,
        epoch: Epoch,
    ) -> Option<(StateView<'_>, ShufflingRef<'_>)> {
        let view = self.owner.read_view(id);
        let shuffling = self.shuffling_cache.for_block(&view, epoch)?;
        Some((view, shuffling))
    }

    /// Keeps the shufflings around `head`'s epoch in the cache.
    pub(super) fn protect_shufflings(&mut self, head: StateId) {
        self.shuffling_cache.protect_head(&self.owner.read_view(head));
    }

    /// Warms an epoch and its predecessor, including their committee
    /// aggregates.
    pub(super) fn precompute_shufflings(&mut self, id: StateId, epoch: Epoch) {
        self.shuffling_cache.precompute(&self.owner.read_view(id), epoch);
    }

    pub(super) fn post_shufflings(
        &mut self,
        head: StateId,
        producer: &mut TProducer,
        emit: impl FnMut(BeaconStateEvent),
    ) {
        self.shuffling_cache.post_fresh(&self.owner.read_view(head), producer, emit);
    }

    /// The state, and the fork data root its own fork gives `epoch`.
    pub(super) fn view_with_fork_data_root(
        &mut self,
        id: StateId,
        epoch: Epoch,
    ) -> (StateView<'_>, B256) {
        let view = self.owner.read_view(id);
        let genesis_validators_root = &self.owner.state().immutable.genesis_validators_root;
        let version = view.epoch.fork_version_at(epoch);
        (view, self.fork_data_roots.root(version, genesis_validators_root))
    }

    pub(super) fn fork_data_root(&mut self, version: Version) -> B256 {
        let genesis_validators_root = &self.owner.state().immutable.genesis_validators_root;
        self.fork_data_roots.root(version, genesis_validators_root)
    }
}

/// For tests, which set up states that no block leads to.
#[cfg(any(test, feature = "ef_tests"))]
impl StateStore {
    pub(super) fn owner(&mut self) -> &mut BeaconStateOwner {
        &mut self.owner
    }
}

#[cfg(test)]
impl StateStore {
    pub(super) fn precomputed_epoch_count(&mut self) -> usize {
        self.precomputed_epochs.state_ids_mut().count()
    }

    pub(super) fn is_mid_transition(&self) -> bool {
        self.epoch_transition_job.is_some()
    }

    pub(super) fn deposit_signatures(&mut self) -> &mut stf::DepositSignatures {
        &mut self.stf_scratch.deposit_signatures
    }
}

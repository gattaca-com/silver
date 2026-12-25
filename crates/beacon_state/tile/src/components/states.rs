use std::{cell::RefCell, iter};

use flux_profiler::timed;
use silver_beacon_state_data::{
    B256, BeaconBlockHeader, BeaconStateOwner, BeaconStateReader, BodyOffsets, Epoch, EpochState,
    ForkWriter, SLOTS_PER_EPOCH, ShufflingId, Slot, SlotState, SpecConfig, StateId, StateView,
    ValidatorsView, Version, bls, hash_tree_root_block_header,
};
use silver_common::{
    BeaconStateEvent, ProduceBlockFailure, TProducer, ssz_hash::BlockFork,
    ssz_view::SignedBeaconBlockView,
};

use crate::{
    Error,
    error::BlockError,
    shared::block::{AppliedBlock, ParsedBlock},
    shuffling::Committees,
    ssz_hash::hash_tree_root_fork_data,
    stf::{
        self, BlockInput, BlockVotes, EpochShuffling, EpochTransition, ShufflingRef, StfScratch,
    },
    weak_subjectivity::{weak_subjectivity_period_fulu, weak_subjectivity_period_gloas},
};

mod shuffling_cache;

use shuffling_cache::{ShufflingCache, ShufflingRequest};

/// The block states in memory, and what it takes to compute another one.
pub struct StateStore {
    /// Finalized base and per-fork rings.
    owner: BeaconStateOwner,
    precomputed_epochs: PrecomputedEpochs,
    boundary_precompute: EpochBoundaryPrecompute,
    epoch_transition_job: Option<EpochTransitionJob>,
    stf_scratch: StfScratch,
    fork_data_roots: RefCell<ForkDataRoots>,
    shufflings: Box<ShufflingCache>,
    /// The head block's post-state, rolled through the empty slots after it.
    last_applied: StateId,
}

/// `last_applied` moved, and readers still see the state before it.
#[must_use = "post its shufflings, then publish it"]
pub struct UnsentHead(());

impl StateStore {
    pub fn new(owner: BeaconStateOwner, last_applied: StateId) -> Self {
        let validator_capacity = owner.state().validators.finalized().capacity();
        Self {
            owner,
            precomputed_epochs: PrecomputedEpochs::default(),
            boundary_precompute: EpochBoundaryPrecompute::Idle,
            epoch_transition_job: None,
            stf_scratch: StfScratch::new(validator_capacity),
            fork_data_roots: RefCell::default(),
            shufflings: ShufflingCache::with_capacity(validator_capacity),
            last_applied,
        }
    }

    pub fn reader(&self) -> BeaconStateReader {
        self.owner.reader()
    }

    pub fn last_applied(&self) -> StateId {
        self.last_applied
    }

    pub fn adopt(&mut self, id: StateId) -> UnsentHead {
        self.last_applied = id;
        UnsentHead(())
    }

    /// A block that lost fork choice, or a reorg by weight alone, leaves
    /// `last_applied` off `head`; move it there, advanced as far as it was.
    #[must_use]
    pub fn follow(&mut self, spec: &SpecConfig, head: StateId) -> Option<UnsentHead> {
        let (state, last) = (self.slot_state(head), self.slot_state(self.last_applied));
        if state.latest_block_root == last.latest_block_root {
            self.protect_head_shufflings();
            return None;
        }
        let slot = state.slot.max(last.slot);
        self.last_applied = self.state_at(spec, head, slot);
        Some(UnsentHead(()))
    }

    #[must_use]
    pub fn roll_to(&mut self, spec: &SpecConfig, slot: Slot) -> Option<UnsentHead> {
        if slot <= self.slot_state(self.last_applied).slot {
            return None;
        }
        self.last_applied = self.state_at(spec, self.last_applied, slot);
        self.protect_head_shufflings();
        Some(UnsentHead(()))
    }

    pub fn post_shufflings(
        &mut self,
        producer: &mut TProducer,
        emit: impl FnMut(BeaconStateEvent),
    ) {
        self.shufflings.post_fresh(&self.owner.read_view(self.last_applied), producer, emit);
    }

    /// Duties are served off the published state, so its shufflings go first.
    pub fn publish(&mut self, _posted: UnsentHead) {
        self.owner.publish_state_id(self.last_applied);
        self.protect_head_shufflings();
    }

    fn protect_head_shufflings(&mut self) {
        self.shufflings.protect_head(&self.owner.read_view(self.last_applied));
    }

    pub fn precompute_shufflings(&mut self, epoch: Epoch) {
        self.shufflings.precompute(&self.owner.read_view(self.last_applied), epoch);
    }

    /// Shuffles unless `shuffling`, which `state` must decide, is cached.
    pub fn committees(&mut self, state: StateId, shuffling: ShufflingId) -> Committees<'_> {
        self.shufflings.committees(self.owner.read_view(state), shuffling)
    }

    pub fn cached_shuffling(&self, id: ShufflingId) -> Option<EpochShuffling<'_>> {
        self.shufflings.find(id)
    }

    /// `None` unless `state` is in `epoch` and holds both decision roots.
    pub fn block_shuffling(
        &mut self,
        state: StateId,
        epoch: Epoch,
    ) -> (StateView<'_>, Option<ShufflingRef<'_>>) {
        let view = self.owner.read_view(state);
        let shuffling = self.shufflings.for_block(&view, epoch);
        (view, shuffling)
    }

    /// `epoch`'s shuffling on `state`'s branch, which must decide it, beside
    /// the validators of `weighed`.
    pub fn shuffling_and_validators(
        &mut self,
        state: StateId,
        epoch: Epoch,
        weighed: StateId,
    ) -> (EpochShuffling<'_>, ValidatorsView<'_>) {
        let view = self.owner.read_view(state);
        let request = ShufflingRequest::new(&view, epoch)
            .expect("shuffling decision is in the block's state history");
        (self.shufflings.get(request), self.owner.read_view(weighed).validators)
    }

    pub fn read_view(&self, id: StateId) -> StateView<'_> {
        self.owner.read_view(id)
    }

    pub fn slot_state(&self, id: StateId) -> &SlotState {
        self.owner.state().slot_states.view(id.slot_idx).state()
    }

    pub fn epoch_state(&self, id: StateId) -> &EpochState {
        self.owner.state().epoch.view_opt(id.epoch_idx).state()
    }

    /// Fulu proposer selection via `proposer_lookahead`, fixed at the state's
    /// prior epoch boundary. `None` outside its current and next epoch.
    pub fn expected_proposer(&self, id: StateId, slot: Slot) -> Option<u64> {
        let state = self.owner.state();
        let state_epoch = state.slot_states.view(id.slot_idx).slot_number() / SLOTS_PER_EPOCH;
        let lookahead_idx = slot.checked_sub(state_epoch * SLOTS_PER_EPOCH)?;
        state.epoch.view_opt(id.epoch_idx).proposer_at(lookahead_idx as usize)
    }

    /// `from`'s lookahead ends with the epoch after its own, so a later
    /// `slot` has its proposer read from its own epoch start state. `None`
    /// when `from` names it.
    pub fn distant_proposer(
        &mut self,
        spec: &SpecConfig,
        from: StateId,
        slot: Slot,
    ) -> Option<u64> {
        if self.expected_proposer(from, slot).is_some() {
            return None;
        }
        let start = self.epoch_start(spec, from, slot);
        debug_assert_eq!(self.slot_state(start).slot, slot - slot % SLOTS_PER_EPOCH);
        let epoch = self.owner.state().epoch.view_opt(start.epoch_idx);
        Some(epoch.state().proposer_lookahead[(slot % SLOTS_PER_EPOCH) as usize])
    }

    pub fn validator_count(&self, id: StateId) -> usize {
        self.owner.state().validators.view(id.validators_idx).count()
    }

    /// A child of `id` to compute on. Dropped uncommitted, it leaves no state:
    /// the ring slots it rolls are freed with the tail.
    pub fn draft(&mut self, id: StateId) -> ForkWriter<'_> {
        self.owner.apply_block_view(id)
    }

    pub fn state_at(&mut self, spec: &SpecConfig, from: StateId, slot: Slot) -> StateId {
        let from = self.epoch_start(spec, from, slot);
        if self.slot_state(from).slot == slot {
            return from;
        }
        self.advance(spec, from, slot)
    }

    /// `from` advanced to the first slot of `slot`'s epoch when `slot` is in a
    /// later one, else `from`.
    #[timed]
    pub fn epoch_start(&mut self, spec: &SpecConfig, from: StateId, slot: Slot) -> StateId {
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
    pub fn advance(&mut self, spec: &SpecConfig, from: StateId, to: Slot) -> StateId {
        let mut fork = self.owner.apply_block_view(from);
        stf::process_slots(spec, &mut fork, to, &mut self.stf_scratch);
        fork.commit()
    }

    pub fn request_boundary_precompute(&mut self, epoch: Epoch) {
        use EpochBoundaryPrecompute::{Shuffle, Transition};
        // Unfinished work for a later epoch is needed first.
        if !matches!(self.boundary_precompute, Transition { epoch: e } | Shuffle { epoch: e } if e > epoch)
        {
            self.boundary_precompute = Transition { epoch };
        }
    }

    /// `false` when idle. `at_once` leaves no epoch transition half done.
    pub fn boundary_precompute_step(&mut self, spec: &SpecConfig, at_once: bool) -> bool {
        self.boundary_precompute = match self.boundary_precompute {
            EpochBoundaryPrecompute::Idle => return false,
            EpochBoundaryPrecompute::Transition { epoch } => {
                if self.epoch_start_piece(spec, self.last_applied, epoch, at_once) {
                    EpochBoundaryPrecompute::Transition { epoch }
                } else {
                    EpochBoundaryPrecompute::Shuffle { epoch }
                }
            }
            EpochBoundaryPrecompute::Shuffle { epoch } => {
                let start = self.epoch_start(spec, self.last_applied, epoch * SLOTS_PER_EPOCH);
                let view = self.owner.read_view(start);
                match ShufflingRequest::pair(&view, epoch + 1) {
                    None => EpochBoundaryPrecompute::Idle,
                    Some(requests) => {
                        let ids = requests.map(|request| request.id());
                        // `all` stops at the first shuffle not yet cached.
                        if requests
                            .into_iter()
                            .all(|r| self.shufflings.precompute_shuffling(r, &ids))
                        {
                            let [next, current] = ids;
                            EpochBoundaryPrecompute::Aggregate { id: current, then: Some(next) }
                        } else {
                            EpochBoundaryPrecompute::Shuffle { epoch }
                        }
                    }
                }
            }
            EpochBoundaryPrecompute::Aggregate { id, then } => {
                let view = self.owner.read_view(self.last_applied);
                match (self.shufflings.precompute_committee_aggs(&view, id), then) {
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
    pub fn epoch_start_piece(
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
        let start = job.state;
        self.epoch_transition_job = None;
        self.precomputed_epochs.insert(root, epoch, start);
        false
    }

    /// Runs the block's state transition on a child of its parent state, and
    /// commits it.
    #[timed]
    pub fn apply(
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
            self.shufflings.for_block(&view, block_epoch).ok_or_else(|| {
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

        Ok(Self::commit(fork, &parsed.header, parsed.fork, votes))
    }

    /// Fills `state_root`, and commits the post-state.
    #[timed]
    pub fn seal(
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
            self.shufflings.for_block(&view, epoch).ok_or_else(|| {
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
        Ok((block_root, Self::commit(fork, header, block_fork, votes)))
    }

    /// Snapshots what the import reads off the live fork, then commits it.
    fn commit(
        fork: ForkWriter<'_>,
        header: &BeaconBlockHeader,
        block_fork: BlockFork,
        votes: BlockVotes,
    ) -> AppliedBlock {
        let es = fork.epoch_view().state();
        let justified = es.current_justified_checkpoint;
        // Spec `compute_pulled_up_tip`: the j/f this post-state would realize at
        // its epoch boundary, read-only on the live view.
        let unrealized = stf::unrealized_checkpoints(&fork.view, es, header.slot / SLOTS_PER_EPOCH);
        let slot_state = fork.view.slot.state();
        let execution_block_hash = if block_fork.since_gloas() {
            slot_state.latest_block_hash
        } else {
            slot_state.latest_execution_payload_header.block_hash
        };
        let bid_block_hash = slot_state.latest_execution_payload_bid.block_hash;

        AppliedBlock {
            id: fork.commit(),
            justified,
            unrealized,
            execution_block_hash,
            bid_block_hash,
            votes,
        }
    }

    pub fn recycle(&mut self, votes: BlockVotes) {
        self.stf_scratch.votes.recycle(votes);
    }

    pub fn verify_deposits_before_gloas(&mut self, spec: &SpecConfig, head: StateId) -> bool {
        let head = self.owner.read_view(head);
        self.stf_scratch.deposit_signatures.verify_before_gloas(spec.gloas_fork_epoch, &head)
    }

    pub fn weak_subjectivity_period(&mut self, spec: &SpecConfig, id: StateId) -> Epoch {
        let view = self.owner.read_view(id);
        let active = &mut self.stf_scratch.active;
        if view.since_gloas() {
            weak_subjectivity_period_gloas(spec, &view, active)
        } else {
            weak_subjectivity_period_fulu(spec, &view, active)
        }
    }

    /// Drops the epoch starts of blocks that are gone, or that finality passed.
    pub fn drop_outdated(&mut self, finalized_epoch: Epoch, known: impl Fn(&B256) -> bool) {
        self.precomputed_epochs.drop_outdated(finalized_epoch, &known);
        self.epoch_transition_job.take_if(|job| job.epoch <= finalized_epoch || !known(&job.root));
    }

    /// Makes `winner` the finalized base, and publishes `last_applied`. Every
    /// other state is freed, except those it and `held` name: their ids are
    /// replaced.
    pub fn rebase<'a>(&mut self, winner: StateId, held: impl Iterator<Item = &'a mut StateId>) {
        // The head's rebased bundle must publish in the same seqlock window as
        // the tier rewrites.
        let mut guard = self.owner.write();
        guard.finalize(
            winner,
            held.map(|id| &mut *id)
                .chain(iter::once(&mut self.last_applied))
                .chain(self.precomputed_epochs.state_ids_mut())
                .chain(self.epoch_transition_job.as_mut().map(|job| &mut job.state)),
        );
        guard.set_state_id(self.last_applied);
    }

    pub fn fork_data_root(&self, version: Version) -> B256 {
        let genesis_validators_root = &self.owner.state().immutable.genesis_validators_root;
        self.fork_data_roots.borrow_mut().root(version, genesis_validators_root)
    }

    /// For tests, which set up states that no block leads to.
    #[cfg(any(test, feature = "ef_tests"))]
    pub fn owner(&mut self) -> &mut BeaconStateOwner {
        &mut self.owner
    }
}

// Steady state holds the head's next epoch plus reorg/precompute transients.
const MAX_PRECOMPUTED_EPOCHS: usize = 8;

struct Entry {
    root: B256,
    epoch: Epoch,
    state: StateId,
}

/// A block's post-state at a later epoch's first slot, shared by the tick,
/// the block path and the precompute. The spec's `store.checkpoint_states`.
#[derive(Default)]
struct PrecomputedEpochs([Option<Entry>; MAX_PRECOMPUTED_EPOCHS]);

impl PrecomputedEpochs {
    fn find(&self, root: B256, epoch: Epoch) -> Option<StateId> {
        self.0.iter().flatten().find(|e| e.root == root && e.epoch == epoch).map(|e| e.state)
    }

    /// Fills an empty slot, else replaces the lowest-epoch entry.
    fn insert(&mut self, root: B256, epoch: Epoch, state: StateId) {
        debug_assert!(self.find(root, epoch).is_none());
        let slot = self.0.iter_mut().min_by_key(|entry| entry.as_ref().map(|e| e.epoch));
        *slot.expect("the table has slots") = Some(Entry { root, epoch, state });
    }

    /// Entries off pruned blocks, or at or before the finalized epoch, can no
    /// longer be asked for.
    fn drop_outdated(&mut self, finalized_epoch: Epoch, known: impl Fn(&B256) -> bool) {
        for slot in &mut self.0 {
            slot.take_if(|e| e.epoch <= finalized_epoch || !known(&e.root));
        }
    }

    fn state_ids_mut(&mut self) -> impl Iterator<Item = &mut StateId> {
        self.0.iter_mut().flatten().map(|e| &mut e.state)
    }
}

/// Warms epoch `epoch + 1`'s shuffling and committee aggregates off the head
/// advanced to `epoch`, one step per turn. On a mainnet state a transition
/// piece takes up to ~14 ms, and a shuffle or aggregate step ~5 ms. A stack
/// runs its other tiles between two steps.
#[derive(Clone, Copy)]
enum EpochBoundaryPrecompute {
    Idle,
    Transition { epoch: Epoch },
    Shuffle { epoch: Epoch },
    Aggregate { id: ShufflingId, then: Option<ShufflingId> },
}

/// ~2.2 M mainnet validators make five ranges of ~5 ms each.
const VALIDATORS_PER_PIECE: usize = 1 << 19;

/// An epoch transition under way, one piece per turn. `state` is the latest
/// piece's commit: an ordinary fork that is no spec state until the last
/// piece, so it stays here, unpublished and off `precomputed_epochs`.
struct EpochTransitionJob {
    root: B256,
    epoch: Epoch,
    state: StateId,
    transition: EpochTransition,
}

impl EpochTransitionJob {
    /// Advances `from`, a state of epoch `epoch - 1` whose latest block is
    /// `root`.
    fn new(root: B256, epoch: Epoch, from: StateId) -> Self {
        Self { root, epoch, state: from, transition: EpochTransition::new(VALIDATORS_PER_PIECE) }
    }

    fn is_for(&self, root: B256, epoch: Epoch) -> bool {
        self.root == root && self.epoch == epoch
    }

    /// `false` once `state` is the epoch start state.
    fn run_piece(
        &mut self,
        state: &mut BeaconStateOwner,
        spec: &SpecConfig,
        scratch: &mut StfScratch,
    ) -> bool {
        let mut fork = state.apply_block_view(self.state);
        let more = self.transition.run_piece(spec, &mut fork, scratch);
        self.state = fork.commit();
        more
    }

    /// The remaining pieces in one turn, for a consumer that cannot wait.
    fn finish(
        mut self,
        state: &mut BeaconStateOwner,
        spec: &SpecConfig,
        scratch: &mut StfScratch,
    ) -> StateId {
        while self.run_piece(state, spec, scratch) {}
        self.state
    }
}

/// A chain sees a handful of fork versions over its whole life; past the cap
/// the root is simply recomputed (one compression).
const MAX_ENTRIES: usize = 8;

/// Lazy (fork version -> fork-data root) table. Keyed by the version itself,
/// so an entry can never go stale — no refresh choreography at fork
/// transitions.
struct ForkDataRoots {
    genesis_validators_root: B256,
    entries: Vec<(Version, B256)>,
}

impl Default for ForkDataRoots {
    fn default() -> Self {
        Self { genesis_validators_root: B256::default(), entries: Vec::with_capacity(MAX_ENTRIES) }
    }
}

impl ForkDataRoots {
    fn root(&mut self, version: Version, genesis_validators_root: &B256) -> B256 {
        if self.genesis_validators_root != *genesis_validators_root {
            self.entries.clear();
            self.genesis_validators_root = *genesis_validators_root;
        }
        if let Some((_, root)) = self.entries.iter().find(|(v, _)| *v == version) {
            return *root;
        }

        let root = hash_tree_root_fork_data(version, genesis_validators_root);
        if self.entries.len() < MAX_ENTRIES {
            self.entries.push((version, root));
        }
        root
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl StateStore {
        pub fn precomputed_epoch_count(&mut self) -> usize {
            self.precomputed_epochs.state_ids_mut().count()
        }

        pub fn is_mid_transition(&self) -> bool {
            self.epoch_transition_job.is_some()
        }

        pub fn deposit_signatures(&mut self) -> &mut stf::DepositSignatures {
            &mut self.stf_scratch.deposit_signatures
        }

        pub fn last_applied_mut(&mut self) -> &mut StateId {
            &mut self.last_applied
        }

        pub fn shufflings(&mut self, state: StateId) -> (StateView<'_>, &mut ShufflingCache) {
            (self.owner.read_view(state), &mut self.shufflings)
        }

        pub fn shuffling(
            &mut self,
            state: StateId,
            epoch: Epoch,
        ) -> (StateView<'_>, EpochShuffling<'_>) {
            let view = self.owner.read_view(state);
            let request = ShufflingRequest::new(&view, epoch).expect("shuffling");
            let shuffling = self.shufflings.get(request);
            (view, shuffling)
        }
    }

    const GVR: B256 = [0x11; 32];

    #[test]
    fn miss_then_hit_agree_with_direct() {
        let mut roots = ForkDataRoots::default();
        let version = [1, 2, 3, 4];
        let expected = hash_tree_root_fork_data(version, &GVR);
        assert_eq!(roots.root(version, &GVR), expected);
        assert_eq!(roots.entries.len(), 1);
        assert_eq!(roots.root(version, &GVR), expected);
        assert_eq!(roots.entries.len(), 1);
    }

    #[test]
    fn genesis_validators_root_change_resets() {
        let mut roots = ForkDataRoots::default();
        let version = [1, 2, 3, 4];
        let stale = roots.root(version, &GVR);

        let other_gvr = [0x22; 32];
        let fresh = roots.root(version, &other_gvr);
        assert_ne!(fresh, stale);
        assert_eq!(fresh, hash_tree_root_fork_data(version, &other_gvr));
        assert_eq!(roots.entries.len(), 1);
    }

    #[test]
    fn cap_overflow_still_computes() {
        let mut roots = ForkDataRoots::default();
        for i in 0..MAX_ENTRIES as u8 {
            roots.root([i, 0, 0, 0], &GVR);
        }
        assert_eq!(roots.entries.len(), MAX_ENTRIES);

        let overflow = [9, 9, 9, 9];
        assert_eq!(roots.root(overflow, &GVR), hash_tree_root_fork_data(overflow, &GVR));
        assert_eq!(roots.entries.len(), MAX_ENTRIES);
        assert_eq!(roots.root(overflow, &GVR), hash_tree_root_fork_data(overflow, &GVR));
    }
}

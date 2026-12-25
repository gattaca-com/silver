use std::mem;

use flux_profiler::timed;
use silver_beacon_state_data::{
    B256, ParsedAggregateAndProof, SLOTS_PER_EPOCH, ShufflingId, StateId,
    bls::{self, Signature},
};
use silver_common::{
    LOCAL_GOSSIP_STREAM_ID, NewGossipMsg, SyncNeed,
    routes::PersistCaches,
    ssz_view::{SignedAggregateAndProofView, SignedSyncCommitteeProofView},
};

use super::{BeaconStateTile, Feedback, Producers, gossip::BatchedVote};
use crate::{
    components::vote_pools::attestations::{
        AdmittedAggregate, AttestationPool, AttestedBlock, Recorded,
    },
    counters::BeaconStateCounters,
    merkle, ssz_hash,
};

/// Three signatures each, so a full batch stays within `SigBatch`'s
/// preallocation.
pub(super) const AGGREGATE_BATCH_CAP: usize = 256;

pub(super) struct AggregateBatch {
    // Pinned until the flush, like `SingleVoteBatch::deferred`.
    pub deferred: Vec<BatchedVote>,
    /// Index into `deferred` and aggregate signature of each aggregate whose
    /// signatures joined the tile's `sig_batch`.
    pending: Vec<(usize, Signature)>,
}

impl AggregateBatch {
    pub fn new() -> Self {
        Self {
            deferred: Vec::with_capacity(AGGREGATE_BATCH_CAP),
            pending: Vec::with_capacity(AGGREGATE_BATCH_CAP),
        }
    }
}

/// An aggregate for a known block, and where its committees are read.
struct CheckedAggregate {
    admitted: AdmittedAggregate,
    attested: AttestedBlock,
    state_id: StateId,
    shuffling_id: ShufflingId,
}

impl BeaconStateTile {
    #[timed]
    pub(super) fn handle_sync_contribution(&mut self, data: &[u8]) -> Feedback {
        self.apply_sync_contribution(data).err().unwrap_or(Feedback::Accept)
    }

    fn apply_sync_contribution(&mut self, data: &[u8]) -> Result<(), Feedback> {
        let contribution = data.try_into().map_err(|_| Feedback::reject("contribution size"))?;
        self.vote_pools.sync_contributions.admit_contribution(contribution, &self.ticker)?;
        let epoch = SignedSyncCommitteeProofView::slot(contribution) / SLOTS_PER_EPOCH;
        let fork_data_root = self.states.fork_data_root(self.spec.fork_version_at(epoch));
        let view = self.states.read_view(self.canonical_state_id());
        self.vote_pools.sync_contributions.verify_contribution(
            contribution,
            &view,
            &fork_data_root,
            &mut self.sig_batch,
        )
    }

    #[timed]
    pub(super) fn handle_aggregate_and_proof(&mut self, data: &[u8], local: bool) -> Feedback {
        let Some(parsed) = ParsedAggregateAndProof::try_from(data) else {
            return Feedback::reject("aggregate malformed");
        };
        let checked = match self.check_aggregate(&parsed, None) {
            Ok(checked) => checked,
            Err(feedback) => return feedback,
        };
        self.sig_batch.clear();
        let signature = match self.push_aggregate_sigs(&parsed, &checked) {
            Ok(signature) if self.sig_batch.verify_all() => signature,
            Ok(_) => return Feedback::reject("aggregate bad signature"),
            Err(feedback) => return feedback,
        };
        self.commit_aggregate(&parsed, &checked, &signature, local)
    }

    /// Pushes the selection proof, the outer signature and the aggregate
    /// signature, and returns the aggregate signature for the pool.
    fn push_aggregate_sigs(
        &mut self,
        parsed: &ParsedAggregateAndProof<'_>,
        checked: &CheckedAggregate,
    ) -> Result<Signature, Feedback> {
        let fork_version = self.spec.fork_version_at(parsed.agg_data.target_epoch());
        let fork_data_root = self.states.fork_data_root(fork_version);
        let committees = self.states.committees(checked.state_id, checked.shuffling_id);
        let attested =
            self.vote_pools.attestations.check_aggregate(parsed, checked.admitted, &committees)?;
        let view = &committees.view;
        let data_root = checked.admitted.data_root;
        let domain = |ty| bls::domain_from_fork_data(ty, &fork_data_root);

        // (1) selection_proof — signer = aggregator, msg = htr(uint64(slot)).
        let slot_root = merkle::uint64_chunk(parsed.agg_slot);
        let sr_sp = bls::compute_signing_root(&slot_root, &domain(bls::DOMAIN_SELECTION_PROOF));

        // (2) outer AggregateAndProof signature.
        let agg_proof_root = ssz_hash::hash_tree_root_aggregate_and_proof(
            parsed.aggregator_index as u64,
            parsed.aggregate_bytes,
            data_root,
            parsed.selection_proof,
            view.imm.fork_name(fork_version).since_gloas(),
        );
        let sr_aap =
            bls::compute_signing_root(&agg_proof_root, &domain(bls::DOMAIN_AGGREGATE_AND_PROOF));

        // (3) inner aggregate signature over AttestationData.
        let sr_att = bls::compute_signing_root(&data_root, &domain(bls::DOMAIN_BEACON_ATTESTER));

        let aggregator_pk = view.validators.pubkey_decompressed(parsed.aggregator_index);
        let sig_batch = &mut self.sig_batch;
        sig_batch.push_one(aggregator_pk, parsed.selection_proof, sr_sp);
        sig_batch.push_one(aggregator_pk, parsed.outer_sig, sr_aap);
        attested.push_aggregate_sig(&view.validators, parsed.agg_sig, sr_att, sig_batch);
        sig_batch.last_signature().ok_or(Feedback::reject("aggregate bad signature"))
    }

    pub(super) fn defer_aggregate(&mut self, aggregate: NewGossipMsg, producers: &mut Producers) {
        let pin = self.reader.acquire_in::<PersistCaches>(aggregate.ssz);
        let relay = self.pin_relay(&aggregate);
        self.batch_aggregate(BatchedVote { vote: aggregate, pin, relay }, producers);
    }

    pub(super) fn retry_pending_aggregates(&mut self, root: &B256, producers: &mut Producers) {
        let Some(messages) = self.vote_pools.pending_aggregates.take(root) else { return };
        for vote in messages {
            if self.gossip_bans.contains(&vote) {
                continue;
            }
            let Some(pin) = self.reader.reacquire_in::<PersistCaches>(vote.ssz) else { continue };
            let Ok((data, _)) = pin.buffer() else { continue };
            // The bytes passed the SSZ and time checks on receipt. A slot
            // that expired while we waited must not cost the peer.
            let slot = SignedAggregateAndProofView::agg_slot(data);
            if !AttestationPool::slot_is_open(&self.ticker, slot) {
                continue;
            }
            let relay = self.retry_relay(&vote);
            self.batch_aggregate(BatchedVote { vote, pin, relay }, producers);
        }
        self.flush_aggregates(producers);
    }

    fn batch_aggregate(&mut self, aggregate: BatchedVote, producers: &mut Producers) {
        self.aggregate_batch.deferred.push(aggregate);
        if self.aggregate_batch.deferred.len() >= AGGREGATE_BATCH_CAP {
            self.flush_aggregates(producers);
        }
    }

    pub(super) fn flush_aggregates(&mut self, producers: &mut Producers) {
        if !self.aggregate_batch.deferred.is_empty() {
            self.verify_and_commit_aggregates(producers);
        }
    }

    /// One multi-pairing for every deferred aggregate's three signatures: the
    /// selection proofs of a slot share a signing root, and so do aggregates of
    /// the same data. A failed batch falls back to per-aggregate verification.
    /// Each aggregate is checked again right before its commit, so an earlier
    /// one in the batch can still make it a duplicate, as without the batch.
    #[timed]
    fn verify_and_commit_aggregates(&mut self, producers: &mut Producers) {
        let mut batch = mem::take(&mut self.aggregate_batch.deferred);
        let mut pending = mem::take(&mut self.aggregate_batch.pending);
        self.push_batched_aggregates(&batch, &mut pending, producers);

        let batch_ok = self.sig_batch.verify_all();
        if !batch_ok && !pending.is_empty() {
            BeaconStateCounters::AggregateBatchFallback.inc();
        }
        let mut accepted = false;
        for (index, signature) in pending.drain(..) {
            let BatchedVote { vote, pin, .. } = &batch[index];
            if self.gossip_bans.blocked_in_batch(vote) {
                continue;
            }
            let data = pin.buffer().map(|(d, _)| d).expect("read in the first pass");
            let local = vote.stream_id == LOCAL_GOSSIP_STREAM_ID;
            let feedback = if batch_ok {
                self.commit_verified_aggregate(data, &signature, local)
            } else {
                self.handle_aggregate_and_proof(data, local)
            };
            accepted |= feedback == Feedback::Accept;
            self.gossip_verdict(&batch[index], feedback, producers);
        }
        if accepted {
            self.publish_status(producers);
        }

        batch.clear();
        self.aggregate_batch.deferred = batch;
        self.aggregate_batch.pending = pending;
    }

    /// Settles every aggregate that fails a gossip rule, and pushes the
    /// signatures of the rest into `sig_batch`.
    fn push_batched_aggregates(
        &mut self,
        batch: &[BatchedVote],
        pending: &mut Vec<(usize, Signature)>,
        producers: &mut Producers,
    ) {
        self.sig_batch.clear();
        for (index, BatchedVote { vote, pin, .. }) in batch.iter().enumerate() {
            if self.gossip_bans.blocked_in_batch(vote) {
                continue;
            }
            let Some(data) = pin.buffer().ok().map(|(d, _)| d) else {
                Self::local_verdict(vote, Feedback::Ignore, producers);
                continue;
            };
            let Some(parsed) = ParsedAggregateAndProof::try_from(data) else {
                self.reject_gossip(vote, data, "aggregate malformed", producers);
                continue;
            };
            let checked = match self.check_aggregate(&parsed, Some(vote)) {
                Ok(checked) => checked,
                Err(feedback) => {
                    self.gossip_verdict(&batch[index], feedback, producers);
                    continue;
                }
            };
            match self.push_aggregate_sigs(&parsed, &checked) {
                Ok(signature) => pending.push((index, signature)),
                Err(feedback) => self.gossip_verdict(&batch[index], feedback, producers),
            }
        }
    }

    fn commit_verified_aggregate(
        &mut self,
        data: &[u8],
        signature: &Signature,
        local: bool,
    ) -> Feedback {
        let parsed = ParsedAggregateAndProof::try_from(data).expect("parsed in the first pass");
        match self.check_aggregate(&parsed, None) {
            Ok(checked) => self.commit_aggregate(&parsed, &checked, signature, local),
            Err(feedback) => feedback,
        }
    }

    /// The gossip rules that need no committee.
    fn check_aggregate(
        &mut self,
        parsed: &ParsedAggregateAndProof<'_>,
        incoming: Option<&NewGossipMsg>,
    ) -> Result<CheckedAggregate, Feedback> {
        let admitted =
            self.vote_pools.attestations.admit_aggregate(parsed, &self.ticker, &self.spec)?;

        let state_id = self.epoch_start_state(self.canonical_state_id(), parsed.agg_slot);
        let view = self.states.read_view(state_id);
        if parsed.aggregator_index >= view.validators.count() {
            return Err(Feedback::reject("aggregator index out of range"));
        }

        let Some(shuffling_id) = ShufflingId::from_state(&view, parsed.att_epoch) else {
            return Err(Feedback::Ignore);
        };
        let attested = self.check_attested_block(parsed.agg_data, shuffling_id)?;
        if attested == AttestedBlock::Unknown {
            let root = *parsed.agg_data.beacon_block_root();
            let pending = &mut self.vote_pools.pending_aggregates;
            if let Some(message) = incoming &&
                message.stream_id != LOCAL_GOSSIP_STREAM_ID &&
                pending.insert(root, self.ticker.current_slot(), *message) &&
                !self.pending_blocks.holds(&root)
            {
                return Err(Feedback::Request(SyncNeed::missing_block(root, parsed.agg_slot)));
            }
            return Err(Feedback::Ignore);
        }
        Ok(CheckedAggregate { admitted, attested, state_id, shuffling_id })
    }

    fn commit_aggregate(
        &mut self,
        parsed: &ParsedAggregateAndProof<'_>,
        checked: &CheckedAggregate,
        signature: &Signature,
        local: bool,
    ) -> Feedback {
        let CheckedAggregate { admitted, attested, state_id, shuffling_id } = *checked;
        let committees = self.states.committees(state_id, shuffling_id);
        let pool = &mut self.vote_pools.attestations;
        let recorded =
            match pool.record_aggregate(parsed, admitted, attested, &committees, signature) {
                Ok(recorded) => recorded,
                Err(feedback) => return feedback,
            };
        if !local {
            let committee =
                committees.shuffling.committee(parsed.agg_slot, admitted.committee_index);
            self.slashing_detection.record_aggregate(parsed.aggregate_bytes, committee);
        }
        match recorded {
            Recorded::Counted(target, attesters) => {
                let n = committees.view.validators.count();
                let slot = self.ticker.current_slot();
                self.fork_choice.record_or_defer_votes(target, attesters, n, slot);
            }
            Recorded::Uncounted => {}
            Recorded::Buffered { new_data } => {
                let block_root = parsed.agg_data.beacon_block_root();
                return self.buffered_vote_feedback(new_data, attested, block_root, parsed.agg_slot);
            }
        }
        Feedback::Accept
    }
}

use flux::spine::SpineProducers;
use flux_profiler::timed;
use silver_beacon_state_data::{
    B256, BodyFork, BodyOffsets, PtcCommittee, SLOTS_PER_EPOCH, ShufflingId, Slot, StateView,
    bls::{self, CheckedSignature, SignatureChecker},
};
use silver_common::{
    GossipTopic, LOCAL_GOSSIP_STREAM_ID, NewGossipMsg, SyncNeed,
    routes::PersistCaches,
    ssz_view::{
        AttestationDataView, PAYLOAD_ATTESTATION_SIZE,
        PayloadAttestationDataView as PayloadAttestationData,
        PayloadAttestationMessageView as PayloadAttestationMessage,
        PayloadAttestationView as PayloadAttestation, SignedBeaconBlockView, SingleAttestationView,
        SyncCommitteeView,
    },
};

use super::{BeaconStateTile, Feedback, Producers, gossip::BatchedVote};
use crate::{
    components::{
        fork_choice::{VoteSource, VoteStatus},
        vote_pools::{
            Vote,
            attestations::{AttestedBlock, PreparedAttestation, Recorded},
            payload_attestations::PtcVote,
            sync_contributions::SyncVote,
        },
    },
    counters::BeaconStateCounters,
    error::RejectReason,
    shared::{payload_votes::PayloadVotes, unverified::Unverified},
    stf,
};

pub(super) const VOTE_BATCH_CAP: usize = 1024;

pub(super) struct SingleVoteBatch {
    // Pinned: the tail moves as later reads in the same pass arrive.
    pub deferred: Vec<BatchedVote>,
    prepared: Vec<(BatchedVote, Unverified<Vote>)>,
    checker: SignatureChecker,
    checked: Vec<Option<CheckedSignature>>,
    pub pending: Vec<(BatchedVote, Unverified<Vote>, CheckedSignature)>,
}

impl SingleVoteBatch {
    pub fn new() -> Self {
        Self {
            deferred: Vec::with_capacity(VOTE_BATCH_CAP),
            prepared: Vec::with_capacity(VOTE_BATCH_CAP),
            checker: SignatureChecker::with_capacity(VOTE_BATCH_CAP),
            checked: Vec::with_capacity(VOTE_BATCH_CAP),
            pending: Vec::with_capacity(VOTE_BATCH_CAP),
        }
    }

    /// Pairs only the first candidate for each dedup key, but retains later
    /// candidates. If that representative makes the batch fail, fallback
    /// verification can still find a later valid candidate for the same key. An
    /// API-verified representative is never paired, and may be refused, so it
    /// vouches for no later candidate. A sync message on several subnets
    /// carries one signature, paired once.
    fn pair(
        &mut self,
        batched: BatchedVote,
        p: Unverified<Vote>,
        sig: CheckedSignature,
        sig_batch: &mut bls::SigBatch,
    ) {
        let key = p.vote.dedup_key();
        let paired = self
            .pending
            .iter()
            .any(|(m, q, _)| !m.vote.is_api_verified() && q.vote.dedup_key() == key) ||
            matches!(p.vote, Vote::SyncMessage(_)) &&
                sig_batch.contains(&p.pubkey, sig, &p.signing_root);
        if !paired && !batched.vote.is_api_verified() {
            sig_batch.push_parsed(&p.pubkey, sig, p.signing_root);
        }
        self.pending.push((batched, p, sig));
    }
}

impl BeaconStateTile {
    #[timed]
    pub(super) fn handle_attestation(&mut self, data: &[u8], subnet: u64) -> Feedback {
        let prepared = match self.prepare_attestation(data, subnet) {
            Ok(prepared) => prepared,
            Err(feedback) => return feedback,
        };
        let Some(signature) = CheckedSignature::parse(&prepared.signature) else {
            return Feedback::reject("attestation signature malformed");
        };
        if !bls::verify_one_checked(&prepared.pubkey, &signature, &prepared.signing_root) {
            return Feedback::reject("attestation bad signature");
        }
        self.commit_attestation(&prepared.vote, &signature)
    }

    /// Everything up to (but excluding) the signature check and the pairing:
    /// structural checks, dedup, committee membership, roots. The pairing runs
    /// either singly (`handle_attestation`) or batched
    /// (`flush_attestations`).
    fn prepare_attestation(
        &mut self,
        data: &[u8],
        subnet: u64,
    ) -> Result<Unverified<PreparedAttestation>, Feedback> {
        // Exact size: trailing bytes parse fine here (fixed-size prefix) but
        // strict-SSZ peers reject the relayed message — their P4 lands on us,
        // not the originator.
        let buf = data.try_into().map_err(|_| Feedback::reject("attestation size"))?;
        self.vote_pools.attestations.admit(buf, &self.ticker, &self.spec)?;

        let data = SingleAttestationView::data(buf);
        let canon_id = self.epoch_start_state(self.canonical_state_id(), data.slot());
        // Validate committee membership against the canonical head.
        let view = self.states.read_view(canon_id);
        let Some(shuffling_id) = ShufflingId::from_state(&view, data.slot() / SLOTS_PER_EPOCH)
        else {
            return Err(Feedback::Ignore);
        };
        let attested = self.check_attested_block(data, shuffling_id)?;
        let fork_version = self.spec.fork_version_at(data.target_epoch());
        let fork_data_root = self.states.fork_data_root(fork_version);
        let committees = self.states.committees(canon_id, shuffling_id);
        self.vote_pools.attestations.prepare(buf, subnet, attested, &committees, &fork_data_root)
    }

    /// A vote waiting for its block or payload is buffered until it arrives.
    fn commit_attestation(
        &mut self,
        p: &PreparedAttestation,
        signature: &CheckedSignature,
    ) -> Feedback {
        match self.vote_pools.attestations.record(p, signature) {
            Recorded::Counted(target, attesters) => {
                let n = self.head_validator_count();
                let slot = self.ticker.current_slot();
                self.fork_choice.record_or_defer_votes(target, attesters, n, slot);
            }
            Recorded::Uncounted => {}
            Recorded::Buffered { new_data } => {
                let slot = p.target.attestation_slot;
                return self.buffered_vote_feedback(
                    new_data,
                    p.attested,
                    &p.target.block_root,
                    slot,
                );
            }
        }
        Feedback::Accept
    }

    pub(super) fn commit_vote(&mut self, vote: &Vote, signature: &CheckedSignature) -> Feedback {
        match vote {
            Vote::Attestation(p) => return self.commit_attestation(p, signature),
            Vote::SyncMessage(vote) => {
                self.vote_pools.sync_contributions.record_message(vote, signature)
            }
            Vote::Ptc(vote) => self.commit_ptc(vote, signature),
        }
        Feedback::Accept
    }

    /// Only the first vote buffered for its data asks for what it waits on.
    pub(super) fn buffered_vote_feedback(
        &self,
        new_data: bool,
        attested: AttestedBlock,
        block_root: &B256,
        att_slot: Slot,
    ) -> Feedback {
        match self.awaited_need(attested, block_root, att_slot) {
            Some(need) if new_data => Feedback::Request(need),
            _ => Feedback::Ignore,
        }
    }

    /// What a vote waiting on `attested` needs fetched; `None` once it is
    /// held or verified here.
    fn awaited_need(
        &self,
        attested: AttestedBlock,
        block_root: &B256,
        att_slot: Slot,
    ) -> Option<SyncNeed> {
        match attested {
            AttestedBlock::Ready | AttestedBlock::NewerThanVote => None,
            AttestedBlock::Unknown => (!self.pending_blocks.holds(block_root))
                .then(|| SyncNeed::missing_block(*block_root, att_slot)),
            AttestedBlock::AwaitingPayload => (!self.fork_choice.is_payload_verified(block_root) &&
                !self.pending_envelopes.holds(block_root))
            .then(|| SyncNeed::missing_envelope(*block_root, att_slot)),
        }
    }

    /// Buffered votes whose block is known take the checks that needed it,
    /// then count as if they had just arrived. Those whose payload is not yet
    /// valid stay buffered.
    pub(super) fn promote_unknown_root_votes(&mut self, producers: &mut Producers) {
        let mut from = 0;
        while let Some((id, data, shuffling_id)) =
            self.vote_pools.attestations.next_buffered(from, |root| self.fork_choice.contains(root))
        {
            from = id + 1;
            let attested = self.check_attested_block(data, shuffling_id).ok();
            if let Some(attested) = attested.filter(|attested| !attested.is_ready()) {
                let need = self.awaited_need(attested, data.beacon_block_root(), data.slot());
                if let Some(need) = need {
                    producers.produce(need);
                }
                continue;
            }
            let ready = attested.zip(self.states.cached_shuffling(shuffling_id));
            let n = self.head_validator_count();
            if let Recorded::Counted(target, attesters) =
                self.vote_pools.attestations.settle_buffered(id, ready)
            {
                let slot = self.ticker.current_slot();
                self.fork_choice.record_or_defer_votes(target, attesters, n, slot);
            }
        }
    }

    pub(super) fn defer_vote(&mut self, vote: NewGossipMsg, producers: &mut Producers) {
        let pin = self.reader.acquire_in::<PersistCaches>(vote.ssz);
        let relay = self.pin_relay(&vote);
        self.vote_batch.deferred.push(BatchedVote { vote, pin, relay });
        if self.vote_batch.deferred.len() >= VOTE_BATCH_CAP {
            self.flush_votes(producers);
        }
    }

    pub(super) fn flush_votes(&mut self, producers: &mut Producers) {
        if !self.vote_batch.deferred.is_empty() {
            self.verify_and_commit_votes(producers);
        }
    }

    /// Apply the deferred votes (attestations, sync committee messages, PTC
    /// attestations): sequential cheap validation in arrival order, then one
    /// multi-pairing verify for the survivors. A failed batch falls back to
    /// per-message verification so only the culprits are rejected.
    #[timed]
    fn verify_and_commit_votes(&mut self, producers: &mut Producers) {
        BeaconStateCounters::VoteBatchSize.set(self.vote_batch.deferred.len() as u64);

        self.prepare_votes(producers);

        let batch_ok = self.sig_batch.verify_all();
        if !batch_ok && !self.vote_batch.pending.is_empty() {
            BeaconStateCounters::VoteBatchFallback.inc();
        }

        let mut accepted = false;
        let mut committed_ptc = false;
        self.vote_batch.pending.reverse();
        while let Some((batched, p, sig)) = self.vote_batch.pending.pop() {
            let m = batched.vote;
            if self.gossip_bans.blocked_in_batch(&m) {
                continue;
            }
            if let Vote::Attestation(p) = &p.vote &&
                let Some(offence) = self.local_conflict(&m, &p.buf)
            {
                Self::local_verdict(&m, Feedback::Slashable(offence), producers);
                continue;
            }
            // Deduplicate only against votes whose signatures have already
            // verified and been committed. An invalid earlier arrival with
            // the same key must not suppress a later valid vote.
            if self.vote_pools.has_seen(&p.vote) {
                Self::local_verdict(&m, Feedback::AlreadySeen, producers);
                continue;
            }
            let valid = m.is_api_verified() ||
                batch_ok ||
                self.sig_batch.verify_one(&p.pubkey, &sig, &p.signing_root);
            if !valid {
                self.gossip_verdict(&batched, Feedback::reject("vote bad signature"), producers);
                continue;
            }
            committed_ptc |= matches!(p.vote, Vote::Ptc(_));
            let feedback = self.commit_vote(&p.vote, &sig);
            if let Vote::Attestation(p) = &p.vote &&
                m.stream_id != LOCAL_GOSSIP_STREAM_ID
            {
                self.slashing_detection.record_vote(&p.buf);
            }
            accepted |= feedback == Feedback::Accept;
            self.gossip_verdict(&batched, feedback, producers);
        }

        // PTC votes all dirty the same fork-choice structure; fold the whole
        // flush in one head recomputation rather than once per message.
        if committed_ptc {
            self.recompute_head(|event| producers.produce(event));
        }

        if accepted {
            self.publish_status(producers);
        }
    }

    /// Prepares every vote, decompresses and subgroup-checks all their
    /// signatures in one batch, then pairs the survivors into `sig_batch`.
    #[timed]
    fn prepare_votes(&mut self, producers: &mut Producers) {
        self.sig_batch.clear();
        debug_assert!(
            self.vote_batch.prepared.is_empty() &&
                self.vote_batch.checked.is_empty() &&
                self.vote_batch.pending.is_empty()
        );

        let mut batch = std::mem::take(&mut self.vote_batch.deferred);
        for batched in batch.drain(..) {
            let BatchedVote { vote, ref pin, .. } = batched;
            if self.gossip_bans.blocked_in_batch(&vote) {
                continue;
            }
            let Some(data) = pin.buffer().ok().map(|(d, _)| d) else {
                Self::local_verdict(&vote, Feedback::Ignore, producers);
                continue;
            };
            let prepared = match vote.topic {
                GossipTopic::BeaconAttestation(subnet) => {
                    self.prepare_attestation(data, subnet).map(|p| p.map(Vote::Attestation))
                }
                GossipTopic::SyncCommittee(subnet) => {
                    self.prepare_sync_message(data, subnet).map(|p| p.map(Vote::SyncMessage))
                }
                GossipTopic::PayloadAttestationMessage => {
                    self.prepare_ptc(data).map(|p| p.map(Vote::Ptc))
                }
                _ => continue,
            };
            match prepared {
                Ok(p) => self.vote_batch.prepared.push((batched, p)),
                Err(Feedback::AlreadySeen) => {
                    let conflict = match (vote.topic, data.try_into()) {
                        (GossipTopic::BeaconAttestation(_), Ok(single)) => {
                            self.local_conflict(&vote, single)
                        }
                        _ => None,
                    };
                    let feedback = conflict.map_or(Feedback::AlreadySeen, Feedback::Slashable);
                    Self::local_verdict(&vote, feedback, producers)
                }
                Err(feedback) => {
                    debug_assert!(
                        !matches!(feedback, Feedback::Accept | Feedback::Request(_)),
                        "a vote is accepted only after its signature"
                    );
                    self.gossip_verdict(&batched, feedback, producers)
                }
            }
        }
        self.vote_batch.deferred = batch;

        let mut prepared = std::mem::take(&mut self.vote_batch.prepared);
        let mut checked = std::mem::take(&mut self.vote_batch.checked);
        self.vote_batch
            .checker
            .check_all(prepared.iter().map(|(_, p)| &p.signature), |s| checked.push(s));
        for ((batched, p), sig) in prepared.drain(..).zip(checked.drain(..)) {
            if self.gossip_bans.blocked_in_batch(&batched.vote) {
                continue;
            }
            let Some(sig) = sig else {
                let malformed = Feedback::reject(p.vote.signature_malformed());
                self.gossip_verdict(&batched, malformed, producers);
                continue;
            };
            self.vote_batch.pair(batched, p, sig, &mut self.sig_batch);
        }
        self.vote_batch.prepared = prepared;
        self.vote_batch.checked = checked;
    }

    pub(super) fn prepare_sync_message(
        &mut self,
        data: &[u8],
        subnet: u64,
    ) -> Result<Unverified<SyncVote>, Feedback> {
        let message = data.try_into().map_err(|_| Feedback::reject("sync message size"))?;
        self.vote_pools.sync_contributions.admit_message(message, subnet, &self.ticker)?;
        let epoch = SyncCommitteeView::slot(message) / SLOTS_PER_EPOCH;
        let fork_data_root = self.states.fork_data_root(self.spec.fork_version_at(epoch));
        let view = self.states.read_view(self.canonical_state_id());
        SyncVote::prepare(message, subnet, &view, &fork_data_root)
    }

    /// The vote's checks that need its block, its committees read from
    /// `shuffling`.
    pub(super) fn check_attested_block(
        &self,
        data: AttestationDataView<'_>,
        shuffling: ShufflingId,
    ) -> Result<AttestedBlock, Feedback> {
        let vote = stf::BlockVote::from(data);
        match self.fork_choice.check_vote(&vote, shuffling, VoteSource::Gossip) {
            VoteStatus::Eligible => Ok(AttestedBlock::Ready),
            VoteStatus::NewerThanVote => Ok(AttestedBlock::NewerThanVote),
            VoteStatus::AwaitingPayload => Ok(AttestedBlock::AwaitingPayload),
            VoteStatus::UnknownBlock => {
                match self.pending_blocks.rejected_reason(data.beacon_block_root()) {
                    Some(RejectReason::FailedTransition) => {
                        return Err(Feedback::reject("attested block failed validation"));
                    }
                    Some(RejectReason::InvalidPayload) => return Err(Feedback::Ignore),
                    None => {}
                }
                BeaconStateCounters::AttestationUnknownRoot.inc();
                Ok(AttestedBlock::Unknown)
            }
            VoteStatus::Unverifiable => Err(Feedback::Ignore),
            VoteStatus::BadEpoch => Err(Feedback::reject("attestation target epoch mismatch")),
            VoteStatus::WrongTarget => Err(Feedback::reject("attestation target root mismatch")),
            VoteStatus::SameSlotPayload => {
                Err(Feedback::reject("payload present for same-slot block"))
            }
            VoteStatus::InvalidPayload => Err(Feedback::reject("attested payload invalid")),
        }
    }

    fn payload_committee(&self, root: &B256, slot: Slot) -> Option<(StateView<'_>, &PtcCommittee)> {
        let block = self.fork_choice.block(root).filter(|block| block.slot == slot)?;
        let view = self.states.read_view(block.state_id);
        let committee =
            stf::get_ptc(&view.epoch, self.spec.gloas_fork_epoch, view.slot.current_epoch(), slot)?;
        Some((view, committee))
    }

    pub(super) fn prepare_ptc(&mut self, ssz: &[u8]) -> Result<Unverified<PtcVote>, Feedback> {
        let message = ssz.try_into().map_err(|_| Feedback::reject("ptc message size"))?;
        self.vote_pools.payload_attestations.admit(message, &self.ticker)?;
        let data = PayloadAttestationMessage::data(message);
        let root = PayloadAttestationData::beacon_block_root(data);
        let slot = PayloadAttestationData::slot(data);
        let Some((view, committee)) = self.payload_committee(root, slot) else {
            if self.pending_blocks.failed_transition(root) {
                return Err(Feedback::reject("ptc block failed validation"));
            }
            return Err(Feedback::Ignore);
        };
        let fork_version = view.epoch.fork_version_at(slot / SLOTS_PER_EPOCH);
        let fork_data_root = self.states.fork_data_root(fork_version);
        PtcVote::prepare(message, &view, committee, &fork_data_root)
    }

    pub(super) fn commit_ptc(&mut self, vote: &PtcVote, signature: &CheckedSignature) {
        self.fork_choice.record_ptc_votes(&vote.votes);
        self.vote_pools.payload_attestations.record(vote, signature);
    }

    pub(super) fn notify_ptc_from_block(&mut self, block_data: &[u8], body_fork: BodyFork) {
        let body = SignedBeaconBlockView::body(block_data);
        let Some(section) =
            BodyOffsets::new(body, body_fork).ok().and_then(|body| body.payload_attestations())
        else {
            return;
        };

        for pa in section.as_chunks::<PAYLOAD_ATTESTATION_SIZE>().0 {
            let data = PayloadAttestation::data(pa);
            let root = PayloadAttestationData::beacon_block_root(data);
            let slot = PayloadAttestationData::slot(data);
            let Some((_, committee)) = self.payload_committee(root, slot) else {
                continue;
            };
            let votes = PayloadVotes::from_aggregate(pa, committee);
            self.fork_choice.record_ptc_votes(&votes);
        }
    }
}

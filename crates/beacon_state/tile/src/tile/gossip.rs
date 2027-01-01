use std::{
    cell::Cell,
    fmt::{self, Display},
    mem,
};

use flux::spine::SpineProducers;
use silver_beacon_state_data::{
    B256, BidBuilderError, Builder, BuilderRegistry, Epoch, ExecutionPayloadBid,
    MIN_SEED_LOOKAHEAD, ParsedAggregateAndProof, SLOTS_PER_EPOCH, SYNC_SUBCOMMITTEE_MASK_WORDS,
    SYNC_SUBCOMMITTEE_SIZE, ShufflingId, Slot, SlotStateView, StateId, SyncSubcommittee,
    bls::{self, CheckedSignature, PublicKey, Signature, VerifiedSingleAttestation},
};
use silver_common::{
    BeaconStateEvent, BlockSource, BroadcastValidation, EngineNewPayloadEnvelopeReq,
    EngineNewPayloadResp, EngineReq, GossipTopic, LOCAL_GOSSIP_STREAM_ID, LocalGossipFailure,
    MAX_BLOBS_PER_BLOCK, NewGossipMsg, PayloadValidationStatus, PeerConnectionId, PeerEvent,
    Pending, SyncNeed, TCacheRead, compute_subnet_for_attestation, envelope_block_hash_matches,
    hex32,
    metrics::timed,
    routes::{BeaconState, BlockPin, ControlGossip, EnvelopePin, PayloadCaches, PersistCaches},
    ssz_view::{
        AttestationDataView, AttesterSlashingView, BuilderExitRequestView,
        ExecutionPayloadEnvelopeView as Envelope, ExecutionPayloadView,
        PAYLOAD_ATTESTATION_MESSAGE_SIZE, PROPOSER_SLASHING_SIZE, PayloadAttestationDataView,
        PayloadAttestationMessageView, ProposerPreferencesView as Prefs, ProposerSlashingView,
        SIGNED_BLS_CHANGE_SIZE, SIGNED_CONTRIBUTION_AND_PROOF_SIZE,
        SIGNED_PROPOSER_PREFERENCES_SIZE, SIGNED_VOLUNTARY_EXIT_SIZE, SINGLE_ATT_SIZE,
        SYNC_COMMITTEE_MSG_SIZE, SignedAggregateAndProofView, SignedBeaconBlockView,
        SignedBlsToExecutionChangeView, SignedExecutionPayloadEnvelopeView as SignedPayload,
        SignedProposerPreferencesView, SignedSyncCommitteeProofView, SignedVoluntaryExitView,
        SingleAttestationView, SyncCommitteeView,
    },
    typed::Pin,
};
use silver_slashing::Offence;
use silver_ssz::ssz_view::SignedExecutionPayloadBidView;

use super::{
    BeaconStateTile, Feedback, MAXIMUM_GOSSIP_CLOCK_DISPARITY, Producers,
    attestation_pool::{InsertOutcome, Participants},
    block::lookahead_proposer,
    pending_blocks::{BlockArrival, BlockBlocker},
    pending_envelopes::{BLOCK_WAIT_SLOTS, EnvelopeArrival, EnvelopeBlocker, EnvelopeMeta},
    seen_aggregates::Coverage,
    seen_proposer_preferences::ProposerPreferences,
    shuffling_cache::ShufflingRequest,
};
use crate::{
    counters::BeaconStateCounters,
    error::{EnvelopeError, RejectReason, VoluntaryExitError},
    fork_choice::{
        PTC_MASK_WORDS, PayloadAxis, VoteSource, VoteStatus, compute_shuffling_dependent_slot,
        compute_shuffling_lookahead_start_slot,
    },
    merkle, ssz_hash,
    stf::{
        self, decode_bid, is_gas_limit_target_compatible, max_gas_limit_after,
        verify_execution_payload_bid_signature,
    },
    validate,
};

/// Network messages on a topic arrive in ControlProcessing sequence order.
/// Keep the first rejected sequence so a cheap failure late in a batch
/// cannot retroactively disqualify an earlier signature awaiting verification.
#[derive(Default)]
pub(super) struct GossipBans {
    slot: u64,
    rejected: rustc_hash::FxHashMap<(GossipTopic, PeerConnectionId), u64>,
}

impl GossipBans {
    pub(super) fn advance(&mut self, slot: u64) {
        if self.slot != slot {
            self.slot = slot;
            self.rejected.clear();
        }
    }

    pub(super) fn contains(&self, msg: &NewGossipMsg) -> bool {
        msg.stream_id != LOCAL_GOSSIP_STREAM_ID &&
            self.rejected.contains_key(&(msg.topic, msg.gossip_peer))
    }

    fn blocked_in_batch(&self, msg: &NewGossipMsg) -> bool {
        msg.stream_id != LOCAL_GOSSIP_STREAM_ID &&
            self.rejected
                .get(&(msg.topic, msg.gossip_peer))
                .is_some_and(|&first| msg.ssz.seq() >= first)
    }

    fn reject(&mut self, msg: &NewGossipMsg) -> bool {
        match self.rejected.entry((msg.topic, msg.gossip_peer)) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(msg.ssz.seq());
                true
            }
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                *entry.get_mut() = (*entry.get()).min(msg.ssz.seq());
                false
            }
        }
    }
}

pub(super) const VOTE_BATCH_CAP: usize = 1024;
/// Three signatures each, so a full batch stays within `SigBatch`'s
/// preallocation.
pub(super) const AGGREGATE_BATCH_CAP: usize = 256;

/// Spec config: a lower bound on any transaction's gas, so a gas limit
/// bounds a payload's transaction count.
pub(super) const MIN_TRANSACTION_GAS: u64 = 4096;

pub(super) struct PreparedAttestation {
    buf: [u8; SINGLE_ATT_SIZE],
    committee_position: usize,
    committee_len: usize,
    pubkey: PublicKey,
    signing_root: B256,
    data_root: B256,
    attester: u32,
    target: stf::VoteTarget,
    attested: AttestedBlock,
    /// The head shuffling the committee position was read from.
    shuffling: ShufflingId,
}

impl PreparedAttestation {
    fn signature(&self) -> &[u8; 96] {
        SingleAttestationView::signature(&self.buf)
    }
}

pub(super) struct PreparedSyncMessage {
    slot: Slot,
    subnet: u64,
    validator: u64,
    block_root: B256,
    positions: [u64; SYNC_SUBCOMMITTEE_MASK_WORDS],
    pubkey: PublicKey,
    signing_root: B256,
    signature: [u8; 96],
}

pub(crate) struct PreparedPtc {
    pub block_root: B256,
    pub slot: Slot,
    pub validator: u64,
    pub ptc_positions: [u64; PTC_MASK_WORDS],
    pub present: bool,
    pub da: bool,
    pub pubkey: PublicKey,
    pub signing_root: B256,
    pub signature: [u8; 96],
}

#[allow(clippy::large_enum_variant)]
pub(super) enum PreparedVote {
    Attestation(PreparedAttestation),
    SyncMessage(PreparedSyncMessage),
    Ptc(PreparedPtc),
}

impl PreparedVote {
    fn pubkey_and_root(&self) -> (&PublicKey, &B256) {
        match self {
            Self::Attestation(p) => (&p.pubkey, &p.signing_root),
            Self::SyncMessage(p) => (&p.pubkey, &p.signing_root),
            Self::Ptc(p) => (&p.pubkey, &p.signing_root),
        }
    }

    fn signature(&self) -> &[u8; 96] {
        match self {
            Self::Attestation(p) => p.signature(),
            Self::SyncMessage(p) => &p.signature,
            Self::Ptc(p) => &p.signature,
        }
    }

    fn signature_malformed(&self) -> &'static str {
        match self {
            Self::Attestation(_) => "attestation signature malformed",
            Self::SyncMessage(_) => "sync message signature malformed",
            Self::Ptc(_) => "ptc signature malformed",
        }
    }

    /// Only attestations keep their bytes past preparation.
    fn message(&self) -> &[u8] {
        match self {
            Self::Attestation(p) => &p.buf,
            Self::SyncMessage(_) | Self::Ptc(_) => &[],
        }
    }

    fn is_seen(&self, tile: &BeaconStateTile) -> bool {
        match self {
            Self::Attestation(p) => {
                tile.seen_attesters.contains(p.target.target_epoch, p.attester as usize)
            }
            Self::SyncMessage(p) => {
                tile.seen_sync_msgs[p.subnet as usize].contains(p.slot, p.validator as usize)
            }
            Self::Ptc(p) => tile.seen_ptc.contains(p.slot, p.validator as usize),
        }
    }

    fn dedup_key(&self) -> (u8, u64, u64, u64) {
        match self {
            Self::Attestation(p) => (0, p.attester as u64, p.target.target_epoch, 0),
            Self::SyncMessage(p) => (1, p.validator, p.slot, p.subnet),
            Self::Ptc(p) => (2, p.validator, p.slot, 0),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum AttestedBlock {
    Ready {
        payload_present: bool,
    },
    /// Gossiped & pooled but kept out of fork choice.
    NewerThanVote,
    /// Imported, but the payload the vote names is not yet valid.
    AwaitingPayload,
    Unknown,
}

enum Promotion {
    Promoted,
    Waiting,
    Dropped,
}

impl AttestedBlock {
    fn is_ready(self) -> bool {
        matches!(self, Self::Ready { .. } | Self::NewerThanVote)
    }

    /// A failed committee check. An unknown block is checked against the head's
    /// committees, which it may not share.
    fn committee_reject(self, reason: &'static str) -> Feedback {
        match self {
            Self::Unknown => Feedback::Ignore,
            Self::Ready { .. } | Self::NewerThanVote | Self::AwaitingPayload => {
                Feedback::reject(reason)
            }
        }
    }
}

struct VoteCommittees {
    state_id: StateId,
    shuffling_id: ShufflingId,
    attested: AttestedBlock,
}

#[derive(Clone, Copy)]
struct CheckedAggregate {
    committee_index: usize,
    data_root: B256,
    coverage: Coverage,
    state_id: StateId,
    shuffling_id: ShufflingId,
    attested: AttestedBlock,
    validator_count: usize,
    committee_len: usize,
}

pub(super) enum EnvelopeCheck {
    Ready { block_root: B256, state_id: StateId },
    AwaitBlock(B256),
    Ignore,
    Reject,
}

pub(super) type RelayPin = Pin<ControlGossip, BeaconState>;

// Both descriptors leave the independently scheduled validation queues on
// peer_events. Control reads the frame and Beacon API reads the SSZ.
#[derive(Clone, Copy)]
pub(super) struct Relay<'a> {
    ssz: &'a BlockPin,
    protobuf: &'a RelayPin,
}

pub(super) struct BatchedVote {
    pub vote: NewGossipMsg,
    pub pin: Pin<PersistCaches, BeaconState>,
    relay: Option<RelayPin>,
}

impl BatchedVote {
    fn relay(&self) -> Option<Relay<'_>> {
        Some(Relay { ssz: &self.pin, protobuf: self.relay.as_ref()? })
    }
}

impl BeaconStateTile {
    #[timed]
    pub(super) fn handle_attestation(&mut self, data: &[u8], subnet: u64) -> Feedback {
        let prepared = match self.prepare_attestation(data, subnet) {
            Ok(prepared) => prepared,
            Err(feedback) => return feedback,
        };
        let Some(signature) = CheckedSignature::parse(prepared.signature()) else {
            return Feedback::reject("attestation signature malformed");
        };
        if !bls::verify_one_checked(&prepared.pubkey, &signature, &prepared.signing_root) {
            return Feedback::reject("attestation bad signature");
        }
        self.commit_attestation(&prepared, &signature)
    }

    /// Everything up to (but excluding) the signature check and the pairing:
    /// structural checks, dedup, committee membership, roots. The pairing runs
    /// either singly (`handle_attestation`) or batched
    /// (`flush_attestations`).
    fn prepare_attestation(
        &mut self,
        data: &[u8],
        subnet: u64,
    ) -> Result<PreparedAttestation, Feedback> {
        // Exact size: trailing bytes parse fine here (fixed-size prefix) but
        // strict-SSZ peers reject the relayed message — their P4 lands on us,
        // not the originator.
        if data.len() != SINGLE_ATT_SIZE {
            return Err(Feedback::reject("attestation size"));
        }
        let buf: &[u8; SINGLE_ATT_SIZE] = data[..SINGLE_ATT_SIZE].try_into().unwrap();
        let attester_index = SingleAttestationView::attester_index(buf) as usize;
        let block_root = *SingleAttestationView::beacon_block_root(buf);
        let target_epoch = SingleAttestationView::target_epoch(buf);
        let att_slot = SingleAttestationView::slot(buf);
        let committee_index = SingleAttestationView::committee_index(buf) as usize;

        if !self.attestation_slot_is_open(att_slot) {
            return Err(self.slot_window_miss(att_slot));
        }

        self.seen_attesters.rotate_to(self.seen_window_epoch());
        if self.seen_attesters.contains(target_epoch, attester_index) {
            return Err(Feedback::AlreadySeen);
        }

        // Pre-Gloas single attestations encode the committee in
        // `committee_index`, so `AttestationData.index` must be 0. Gloas widens
        // it to a payload-status bit (`index == 1` ⇒ payload present).
        let data_index = SingleAttestationView::data_index(buf);
        let is_gloas = self.spec.gloas_active_at(target_epoch);
        if !validate::attestation_index_ok(is_gloas, data_index) {
            return Err(Feedback::reject("attestation data index"));
        }

        let VoteCommittees { state_id, shuffling_id, attested } =
            self.vote_committees(SingleAttestationView::data(buf))?;
        let view = self.state.read_view(state_id);
        let shuffling = self.shuffling_cache.get(ShufflingRequest::with_id(&view, shuffling_id));
        if committee_index >= shuffling.committees_per_slot {
            return Err(attested.committee_reject("attestation committee index out of range"));
        }
        if subnet !=
            compute_subnet_for_attestation(
                shuffling.committees_per_slot as u64,
                att_slot,
                committee_index as u64,
            )
        {
            return Err(attested.committee_reject("attestation wrong subnet"));
        }
        let committee = shuffling.committee(att_slot, committee_index);
        let Some(committee_position) = committee.iter().position(|&v| v == attester_index as u32)
        else {
            return Err(attested.committee_reject("attester not in committee"));
        };
        let committee_len = committee.len();
        if attester_index >= view.validators.count() {
            return Err(Feedback::reject("attester index out of range"));
        }
        let fork_version = self.spec.fork_version_at(target_epoch);
        let domain = bls::domain_from_fork_data(
            bls::DOMAIN_BEACON_ATTESTER,
            &self.fork_data_roots.root(fork_version, &view.imm.genesis_validators_root),
        );
        let (data_root, signing_root) =
            self.attestation_root_memo.roots(SingleAttestationView::data(buf).as_bytes(), &domain);

        Ok(PreparedAttestation {
            buf: *buf,
            committee_position,
            committee_len,
            pubkey: *view.validators.pubkey_decompressed(attester_index),
            signing_root,
            data_root,
            attester: attester_index as u32,
            target: stf::VoteTarget {
                block_root,
                target_epoch,
                attestation_slot: att_slot,
                payload_present: attested == AttestedBlock::Ready { payload_present: true },
            },
            attested,
            shuffling: shuffling_id,
        })
    }

    /// A vote waiting for its block or payload is buffered until it arrives.
    fn commit_attestation(
        &mut self,
        p: &PreparedAttestation,
        signature: &CheckedSignature,
    ) -> Feedback {
        self.seen_attesters.mark(p.target.target_epoch, p.attester as usize);
        if !p.attested.is_ready() {
            let new_data = self.unknown_root_votes.insert(
                SingleAttestationView::data(&p.buf),
                SingleAttestationView::committee_index(&p.buf),
                p.data_root,
                p.committee_len,
                Participants::Single(p.committee_position),
                p.shuffling,
                &signature.into_sig(),
            );
            return self.buffered_vote_feedback(
                new_data,
                p.attested,
                &p.target.block_root,
                p.target.attestation_slot,
            );
        }

        let verified =
            VerifiedSingleAttestation { data_root: p.data_root, signature: signature.into_sig() };
        let outcome = self.attestation_pool.insert_verified(
            &p.buf,
            p.committee_position,
            p.committee_len,
            &verified,
        );
        debug_assert!(outcome != InsertOutcome::Invalid);
        if outcome == InsertOutcome::Full {
            BeaconStateCounters::AttestationPoolFull.inc();
            silver_log::debug!(
                slot = p.target.attestation_slot,
                committee = SingleAttestationView::committee_index(&p.buf),
                "attestation pool full"
            );
        }
        if p.attested == AttestedBlock::NewerThanVote {
            return Feedback::Accept;
        }

        let n = self.head_validator_count();
        let slot = self.ticker.current_slot();
        self.fork_choice.record_or_defer_votes(
            p.target,
            std::slice::from_ref(&p.attester),
            n,
            slot,
        );
        Feedback::Accept
    }

    fn commit_vote(&mut self, p: &PreparedVote, signature: &CheckedSignature) -> Feedback {
        match p {
            PreparedVote::Attestation(p) => self.commit_attestation(p, signature),
            PreparedVote::SyncMessage(p) => {
                self.commit_sync_message(p, signature);
                Feedback::Accept
            }
            PreparedVote::Ptc(p) => {
                self.commit_ptc(p, signature);
                Feedback::Accept
            }
        }
    }

    /// Only the first vote buffered for its data asks for what it waits on.
    fn buffered_vote_feedback(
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
            AttestedBlock::Ready { .. } | AttestedBlock::NewerThanVote => None,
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
        while let Some(id) = self.unknown_root_votes.next_with_known_block(from, |block_root| {
            self.fork_choice.find_node_idx(block_root).is_some()
        }) {
            from = id + 1;
            let counter = match self.promote_buffered_candidate(id, producers) {
                Promotion::Waiting => continue,
                Promotion::Promoted => BeaconStateCounters::UnknownRootVotesPromoted,
                Promotion::Dropped => BeaconStateCounters::UnknownRootVotesDropped,
            };
            counter.add(self.unknown_root_votes.vote_count(id));
            self.unknown_root_votes.close(id);
        }
    }

    fn promote_buffered_candidate(&mut self, id: usize, producers: &mut Producers) -> Promotion {
        let data = self.unknown_root_votes.data(id);
        let shuffling_id = self.unknown_root_votes.shuffling(id);
        let att_slot = data.slot();
        let block_root = *data.beacon_block_root();
        let vote = data.into();
        let status = self.fork_choice.check_vote(&vote, shuffling_id, VoteSource::Gossip);
        let payload_present = match self.attested_block(&vote, status) {
            Ok(AttestedBlock::Ready { payload_present }) => Some(payload_present),
            Ok(AttestedBlock::NewerThanVote) => None,
            Ok(attested) => {
                if let Some(need) = self.awaited_need(attested, &block_root, att_slot) {
                    producers.produce(need);
                }
                return Promotion::Waiting;
            }
            Err(_) => return Promotion::Dropped,
        };

        let Some(shuffling) = self.shuffling_cache.find(shuffling_id) else {
            return Promotion::Dropped;
        };
        let validator_count = self.head_validator_count();

        if !self.unknown_root_votes.promote_into(id, &mut self.attestation_pool) {
            BeaconStateCounters::AttestationPoolFull.inc();
        }
        let Some(payload_present) = payload_present else {
            return Promotion::Promoted;
        };

        let target = stf::VoteTarget {
            block_root,
            target_epoch: data.target_epoch(),
            attestation_slot: att_slot,
            payload_present,
        };
        let current_slot = self.ticker.current_slot();
        for (index, positions) in self.unknown_root_votes.committees(id) {
            let members = shuffling.committee(att_slot, index);
            let attesters = &mut self.stf_scratch.active;
            attesters.clear();
            attesters.extend(positions.map(|position| members[position]));
            self.fork_choice.record_or_defer_votes(
                target,
                attesters,
                validator_count,
                current_slot,
            );
        }
        Promotion::Promoted
    }

    pub(super) fn defer_vote(&mut self, vote: NewGossipMsg, producers: &mut Producers) {
        let pin = self.reader.acquire_in::<PersistCaches>(vote.ssz);
        let relay = self.pin_relay(&vote);
        self.votes.batch.push(BatchedVote { vote, pin, relay });
        if self.votes.batch.len() >= VOTE_BATCH_CAP {
            self.flush_votes(producers);
        }
    }

    pub(super) fn flush_votes(&mut self, producers: &mut Producers) {
        if !self.votes.batch.is_empty() {
            self.verify_and_commit_votes(producers);
        }
    }

    /// Apply the deferred votes (attestations, sync committee messages, PTC
    /// attestations): sequential cheap validation in arrival order, then one
    /// multi-pairing verify for the survivors. A failed batch falls back to
    /// per-message verification so only the culprits are rejected.
    #[timed]
    fn verify_and_commit_votes(&mut self, producers: &mut Producers) {
        debug_assert!(!self.votes.batch.is_empty());
        BeaconStateCounters::VoteBatchSize.set(self.votes.batch.len() as u64);

        self.prepare_votes(producers);

        let batch_ok = self.sig_batch.verify_all();
        if !batch_ok && !self.votes.pending.is_empty() {
            BeaconStateCounters::VoteBatchFallback.inc();
        }

        let mut accepted = false;
        let mut committed_ptc = false;
        self.votes.pending.reverse();
        while let Some((batched, p, sig)) = self.votes.pending.pop() {
            let m = batched.vote;
            if self.gossip_bans.blocked_in_batch(&m) {
                continue;
            }
            if let PreparedVote::Attestation(p) = &p &&
                let Some(offence) = self.local_conflict(&m, &p.buf)
            {
                Self::local_verdict(&m, Feedback::Slashable(offence), producers);
                continue;
            }
            // Deduplicate only against votes whose signatures have already
            // verified and been committed. An invalid earlier arrival with
            // the same key must not suppress a later valid vote.
            if p.is_seen(self) {
                Self::local_verdict(&m, Feedback::AlreadySeen, producers);
                continue;
            }
            let (pk, root) = p.pubkey_and_root();
            let valid =
                m.is_api_verified() || batch_ok || self.sig_batch.verify_one(pk, &sig, root);
            if !valid {
                self.reject_gossip(&m, p.message(), "vote bad signature", producers);
                continue;
            }
            committed_ptc |= matches!(p, PreparedVote::Ptc(_));
            let feedback = self.commit_vote(&p, &sig);
            if let PreparedVote::Attestation(p) = &p &&
                m.stream_id != LOCAL_GOSSIP_STREAM_ID
            {
                self.detection.record_vote(&p.buf);
            }
            match feedback {
                Feedback::Accept => {
                    Self::relay_gossip(&m, batched.relay(), None, producers);
                    accepted = true;
                }
                feedback => {
                    if let Feedback::Request(need) = feedback {
                        producers.produce(need);
                    }
                    Self::local_verdict(&m, feedback, producers);
                }
            }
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
            self.votes.prepared.is_empty() &&
                self.votes.checked.is_empty() &&
                self.votes.pending.is_empty()
        );

        let mut batch = std::mem::take(&mut self.votes.batch);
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
                    self.prepare_attestation(data, subnet).map(PreparedVote::Attestation)
                }
                GossipTopic::SyncCommittee(subnet) => {
                    self.prepare_sync_message(data, subnet).map(PreparedVote::SyncMessage)
                }
                GossipTopic::PayloadAttestationMessage => {
                    self.prepare_ptc(data).map(PreparedVote::Ptc)
                }
                _ => continue,
            };
            match prepared {
                Ok(p) => self.votes.prepared.push((batched, p)),
                Err(Feedback::Reject { reason, .. }) => {
                    self.reject_gossip(&vote, data, reason, producers)
                }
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
                Err(feedback) => Self::local_verdict(&vote, feedback, producers),
            }
        }
        self.votes.batch = batch;

        let mut prepared = std::mem::take(&mut self.votes.prepared);
        let mut checked = std::mem::take(&mut self.votes.checked);
        self.votes
            .checker
            .check_all(prepared.iter().map(|(_, p)| p.signature()), |s| checked.push(s));
        for ((batched, p), sig) in prepared.drain(..).zip(checked.drain(..)) {
            let BatchedVote { vote, ref pin, .. } = batched;
            if self.gossip_bans.blocked_in_batch(&vote) {
                continue;
            }
            let Some(sig) = sig else {
                let data = pin.buffer().ok().map_or(&[][..], |(d, _)| d);
                self.reject_gossip(&vote, data, p.signature_malformed(), producers);
                continue;
            };
            // Pair only the first candidate for each dedup key, but retain
            // later candidates. If that representative makes the batch fail,
            // fallback verification can still find a later valid candidate
            // for the same key. An API-verified representative is never
            // paired, and may be refused, so it vouches for no later
            // candidate. A sync message on several subnets carries one
            // signature, paired once.
            let key = p.dedup_key();
            let (pk, root) = p.pubkey_and_root();
            let paired = self
                .votes
                .pending
                .iter()
                .any(|(m, q, _)| !m.vote.is_api_verified() && q.dedup_key() == key) ||
                matches!(p, PreparedVote::SyncMessage(_)) &&
                    self.sig_batch.contains(pk, sig, root);
            if !paired && !vote.is_api_verified() {
                self.sig_batch.push_parsed(pk, sig, *root);
            }
            self.votes.pending.push((batched, p, sig));
        }
        self.votes.prepared = prepared;
        self.votes.checked = checked;
    }

    pub(super) fn prepare_sync_message(
        &mut self,
        data: &[u8],
        subnet: u64,
    ) -> Result<PreparedSyncMessage, Feedback> {
        if data.len() != SYNC_COMMITTEE_MSG_SIZE {
            return Err(Feedback::reject("sync message size"));
        }
        let buf: &[u8; SYNC_COMMITTEE_MSG_SIZE] =
            data[..SYNC_COMMITTEE_MSG_SIZE].try_into().unwrap();
        let slot = SyncCommitteeView::slot(buf);
        let validator = SyncCommitteeView::validator_index(buf);

        if subnet >= silver_common::SYNC_COMMITTEE_SUBNETS as u64 {
            return Err(Feedback::reject("sync message subnet out of range"));
        }
        if !self.ticker.is_current_slot_with_disparity(slot, MAXIMUM_GOSSIP_CLOCK_DISPARITY) {
            return Err(self.slot_window_miss(slot));
        }

        let seen = &mut self.seen_sync_msgs[subnet as usize];
        seen.rotate_to(self.ticker.latest_slot_with_disparity(MAXIMUM_GOSSIP_CLOCK_DISPARITY));
        if seen.contains(slot, validator as usize) {
            return Err(Feedback::AlreadySeen);
        }

        let canon_id = self.canonical_state_id();
        let view = self.state.read_view(canon_id);
        if validator as usize >= view.validators.count() {
            return Err(Feedback::reject("sync message validator out of range"));
        }

        let committee = SyncSubcommittee::of(&view, slot, subnet as usize);
        let positions = committee.positions(validator as usize, &view.validators);
        if positions.iter().all(|&word| word == 0) {
            return Err(Feedback::reject("sync message validator not in subcommittee"));
        }

        let block_root = *SyncCommitteeView::beacon_block_root(buf);
        let fork_version = self.spec.fork_version_at(slot / SLOTS_PER_EPOCH);
        let domain = bls::domain_from_fork_data(
            bls::DOMAIN_SYNC_COMMITTEE,
            &self.fork_data_roots.root(fork_version, &view.imm.genesis_validators_root),
        );
        let signing_root = bls::compute_signing_root(&block_root, &domain);
        let signature = *SyncCommitteeView::signature(buf);

        Ok(PreparedSyncMessage {
            slot,
            subnet,
            validator,
            block_root,
            positions,
            pubkey: *view.validators.pubkey_decompressed(validator as usize),
            signing_root,
            signature,
        })
    }

    fn commit_sync_message(&mut self, p: &PreparedSyncMessage, signature: &CheckedSignature) {
        let outcome = self.sync_contribution_pool.insert_verified(
            p.slot,
            p.subnet,
            p.block_root,
            &p.positions,
            &signature.into_sig(),
        );
        debug_assert!(outcome != InsertOutcome::Invalid);
        if outcome == InsertOutcome::Full {
            BeaconStateCounters::SyncContributionPoolFull.inc();
            silver_log::debug!(
                slot = p.slot,
                subcommittee = p.subnet,
                block = hex32(&p.block_root),
                "sync contribution pool full"
            );
        }
        self.seen_sync_msgs[p.subnet as usize].mark(p.slot, p.validator as usize);
    }

    #[timed]
    pub(super) fn handle_sync_contribution(&mut self, data: &[u8]) -> Feedback {
        if data.len() != SIGNED_CONTRIBUTION_AND_PROOF_SIZE {
            return Feedback::reject("contribution size");
        }
        let buf: &[u8; SIGNED_CONTRIBUTION_AND_PROOF_SIZE] =
            data[..SIGNED_CONTRIBUTION_AND_PROOF_SIZE].try_into().unwrap();
        let slot = SignedSyncCommitteeProofView::slot(buf);
        let subcommittee = SignedSyncCommitteeProofView::subcommittee_index(buf);
        let aggregator = SignedSyncCommitteeProofView::aggregator_index(buf);
        let block_root = *SignedSyncCommitteeProofView::beacon_block_root(buf);
        let bits = SignedSyncCommitteeProofView::aggregation_bits(buf);

        if subcommittee >= silver_common::SYNC_COMMITTEE_SUBNETS as u64 {
            return Feedback::reject("contribution subcommittee out of range");
        }
        if !self.ticker.is_current_slot_with_disparity(slot, MAXIMUM_GOSSIP_CLOCK_DISPARITY) {
            return self.slot_window_miss(slot);
        }

        let seen = &mut self.seen_contribution_aggregators[subcommittee as usize];
        seen.rotate_to(self.ticker.latest_slot_with_disparity(MAXIMUM_GOSSIP_CLOCK_DISPARITY));
        if seen.contains(slot, aggregator as usize) {
            return Feedback::AlreadySeen;
        }
        let coverage = self.seen_aggregates.coverage(slot, subcommittee, block_root, bits);
        if coverage == Coverage::BySuperset {
            return Feedback::AlreadySeen;
        }

        if !is_sync_aggregator(SignedSyncCommitteeProofView::selection_proof(buf)) {
            return Feedback::reject("contribution aggregator not selected");
        }

        let canon_id = self.canonical_state_id();
        let view = self.state.read_view(canon_id);
        let count = view.validators.count();
        if aggregator as usize >= count {
            return Feedback::reject("contribution aggregator out of range");
        }
        let committee = SyncSubcommittee::of(&view, slot, subcommittee as usize);
        if !committee.contains(aggregator as usize, &view.validators) {
            return Feedback::reject("contribution aggregator not in subcommittee");
        }

        let fv = self.spec.fork_version_at(slot / SLOTS_PER_EPOCH);
        let fork_data_root = self.fork_data_roots.root(fv, &view.imm.genesis_validators_root);
        let domain = |ty| bls::domain_from_fork_data(ty, &fork_data_root);

        let sr_sp = bls::compute_signing_root(
            &ssz_hash::hash_tree_root_sync_selection_data(slot, subcommittee),
            &domain(bls::DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF),
        );
        let contribution_root = ssz_hash::hash_tree_root_sync_contribution(
            slot,
            &block_root,
            subcommittee,
            bits,
            SignedSyncCommitteeProofView::contribution_signature(buf),
        );
        let cap_root = ssz_hash::hash_tree_root_contribution_and_proof(
            aggregator,
            &contribution_root,
            SignedSyncCommitteeProofView::selection_proof(buf),
        );
        let sr_outer =
            bls::compute_signing_root(&cap_root, &domain(bls::DOMAIN_CONTRIBUTION_AND_PROOF));
        let sr_agg = bls::compute_signing_root(&block_root, &domain(bls::DOMAIN_SYNC_COMMITTEE));

        let mut participants = 0usize;
        let mut unknown = false;
        self.sig_batch.clear();
        let aggregator_pk = view.validators.pubkey_decompressed(aggregator as usize);
        self.sig_batch.push_one(
            aggregator_pk,
            SignedSyncCommitteeProofView::selection_proof(buf),
            sr_sp,
        );
        self.sig_batch.push_one(
            aggregator_pk,
            SignedSyncCommitteeProofView::signature(buf),
            sr_outer,
        );
        self.sig_batch.push_aggregate(
            (0..SYNC_SUBCOMMITTEE_SIZE).filter_map(|i| {
                if bits[i / 8] & (1 << (i % 8)) == 0 {
                    return None;
                }
                participants += 1;
                let Some(vi) = committee.validator_at(i, &view.validators) else {
                    unknown = true;
                    return None;
                };
                Some(view.validators.pubkey_decompressed(vi))
            }),
            SignedSyncCommitteeProofView::contribution_signature(buf),
            sr_agg,
        );
        if unknown || participants == 0 || !self.sig_batch.verify_all() {
            return Feedback::reject("contribution bad signature");
        }

        self.seen_aggregates.record(slot, subcommittee, block_root, bits);
        self.seen_contribution_aggregators[subcommittee as usize].mark(slot, aggregator as usize);
        let outcome = self.sync_contribution_pool.insert_received(
            slot,
            subcommittee,
            block_root,
            bits,
            SignedSyncCommitteeProofView::contribution_signature(buf),
        );
        if outcome == InsertOutcome::Full {
            BeaconStateCounters::SyncContributionPoolFull.inc();
            silver_log::debug!(
                slot,
                subcommittee,
                block = hex32(&block_root),
                "sync contribution pool full"
            );
        }
        Feedback::Accept
    }

    #[timed]
    fn handle_execution_payload_bid(&mut self, signed_bid: &[u8]) -> Feedback {
        let Ok(bid) = decode_bid(signed_bid) else {
            return Feedback::reject("bid malformed");
        };
        let signature = SignedExecutionPayloadBidView::signature(signed_bid);

        if !self.payload_bids_pool.is_candidate(&bid) {
            return Feedback::Ignore;
        }
        let is_current =
            |slot| self.ticker.is_current_slot_with_disparity(slot, MAXIMUM_GOSSIP_CLOCK_DISPARITY);
        let current_or_next = is_current(bid.slot) || (bid.slot > 0 && is_current(bid.slot - 1));
        if !current_or_next {
            return Feedback::Ignore;
        }
        if self.ticker.is_before_payload_attestation_due(bid.slot.saturating_sub(1)) {
            return Feedback::Ignore;
        }
        // In-protocol bids pay only through `value`; the pool also ranks
        // out-of-protocol bids, so this belongs to gossip, not the pool.
        if bid.execution_payment != 0 {
            return Feedback::reject("bid has execution payment");
        }
        let count = self.payload_bids_pool.count(&bid);
        let proposing = self.proposes_at(&bid);
        let over_limit = Cell::new(false);
        // Our own proposal still weighs a higher bid past the limit, else a
        // builder could show us only its low bids.
        let within_limit = |_: &Builder, bid_limit| {
            over_limit.set(count >= bid_limit);
            !over_limit.get() || proposing
        };
        if let Err(feedback) = self.check_bid_on_parent(&bid, signature, within_limit) {
            return feedback;
        }
        self.payload_bids_pool.add(bid, *signature);
        if over_limit.get() { Feedback::Ignore } else { Feedback::Accept }
    }

    fn proposes_at(&self, bid: &ExecutionPayloadBid) -> bool {
        self.fork_choice
            .shuffling_dependent_root(&bid.parent_block_root, bid.slot / SLOTS_PER_EPOCH)
            .is_some_and(|root| self.seen_proposer_preferences.is_local(bid.slot, &root))
    }

    /// What a bid must pass however it arrived: its parent, its builder's
    /// standing, then `accepts_builder` given the builder's bid limit, then its
    /// signature.
    pub(super) fn check_bid_on_parent(
        &mut self,
        bid: &ExecutionPayloadBid,
        signature: &[u8; 96],
        accepts_builder: impl Fn(&Builder, u64) -> bool,
    ) -> Result<(), Feedback> {
        if bid.block_hash == bid.parent_block_hash {
            return Err(Feedback::reject("bid block hash equals parent"));
        }
        let bid_epoch = bid.slot / SLOTS_PER_EPOCH;
        let max_blobs = self.spec.blob_params_at(bid_epoch).max_blobs_per_block as usize;
        if bid.blob_kzg_commitments.len() > max_blobs {
            return Err(Feedback::reject("bid too many blob commitments"));
        }

        let Some(idx) = self.fork_choice.find_node_idx(&bid.parent_block_root) else {
            return Err(Feedback::Ignore);
        };
        let node = self.fork_choice.node(idx);
        if bid.slot <= node.slot {
            return Err(Feedback::reject("bid slot not after parent"));
        }
        let (parent_state, parent_payload) = (node.state_id, node.payload);
        let full = self.check_bid_against_parent_payload(
            bid,
            parent_state,
            &parent_payload,
            bid_epoch,
            idx,
        )?;

        // The spec checks the builder on `process_slots(parent, bid.slot)`.
        // Only epoch processing moves what those checks read (finalization,
        // pending payments); `process_slot` touches none of it. So the
        // epoch-start state of the bid's epoch is exact, and it is the cached
        // one the slot tick reuses rather than a fork-choice advance.
        let at_bid = self.epoch_start_state(parent_state, bid.slot);
        let view = self.state.read_view(at_bid);

        let finalized_epoch = view.epoch.state().finalized_checkpoint.epoch;
        let registry = BuilderRegistry::of_reader(&view);
        let builder = match registry.check_bid(finalized_epoch, bid.builder_index, bid.value) {
            Ok(builder) => builder,
            Err(e @ BidBuilderError::InsufficientBalance { .. }) => {
                silver_log::debug!(?e, "execution payload bid ignored");
                return Err(Feedback::Ignore);
            }
            Err(e) => {
                silver_log::debug!(?e, "invalid execution payload bid");
                return Err(Feedback::reject("bid invalid"));
            }
        };
        // The parent payload's exits apply only in the bid's own block, so the
        // state above still shows the builder active.
        if full {
            let mut exits = self.payload_execution_requests.builder_exits(&bid.parent_block_root);
            if exits.any(|request| {
                *BuilderExitRequestView::pubkey(request) == builder.pubkey &&
                    *BuilderExitRequestView::source_address(request) == builder.execution_address
            }) {
                return Err(Feedback::Ignore);
            }
        }
        if !accepts_builder(builder, registry.bid_limit(bid.builder_index)) {
            return Err(Feedback::Ignore);
        }

        // Last of the checks: a pairing costs more than all of them together.
        if let Err(e) = verify_execution_payload_bid_signature(
            view.imm,
            &view.epoch,
            &view.builders,
            bid,
            signature,
        ) {
            silver_log::debug!(?e, "execution payload bid signature rejected");
            return Err(Feedback::reject("bid bad signature"));
        }

        Ok(())
    }

    /// Retunrs whetehr the parent payload was full or not.
    fn check_bid_against_parent_payload(
        &self,
        bid: &ExecutionPayloadBid,
        parent_state: StateId,
        parent_payload: &PayloadAxis,
        bid_epoch: u64,
        idx: usize,
    ) -> Result<bool, Feedback> {
        let parent = self.state.read_view(parent_state);
        let parent_epoch = parent.slot.state().slot / SLOTS_PER_EPOCH;
        if bid_epoch > parent_epoch + MIN_SEED_LOOKAHEAD {
            return Err(Feedback::Ignore);
        }

        let Some(dependent_root) =
            self.fork_choice.shuffling_dependent_root(&bid.parent_block_root, bid_epoch)
        else {
            return Err(Feedback::Ignore);
        };
        let Some(prefs) = self.seen_proposer_preferences.get(bid.slot, &dependent_root) else {
            return Err(Feedback::Ignore);
        };
        if bid.fee_recipient != prefs.fee_recipient {
            return Err(Feedback::Ignore);
        }

        // Full: the bid builds on the parent's own payload. Empty: on the
        // payload the parent itself built on, committed by an ancestor.
        let full = bid.parent_block_hash == parent_payload.bid_block_hash;
        if !full && bid.parent_block_hash != parent.slot.state().latest_block_hash {
            return Err(Feedback::Ignore);
        }
        let Some(owner_idx) = self.fork_choice.payload_owner(idx, &bid.parent_block_hash) else {
            return Err(Feedback::Ignore);
        };
        if !self.fork_choice.node(owner_idx).payload.verified {
            return Err(Feedback::Ignore);
        }
        let parent_gas_limit = self.payload_gas_limit(owner_idx);
        if !is_gas_limit_target_compatible(parent_gas_limit, bid.gas_limit, prefs.target_gas_limit)
        {
            return Err(Feedback::Ignore);
        }

        if !self.is_bid_compatible_with_head(bid) {
            return Err(Feedback::Ignore);
        }

        if bid.prev_randao != parent.randao_mixes.at_epoch(parent_epoch) {
            return Err(Feedback::reject("bid prev_randao mismatch"));
        }
        Ok(full)
    }

    fn payload_gas_limit(&self, owner_idx: usize) -> u64 {
        let owner = self.fork_choice.node(owner_idx);
        let owner_slot = self.state.read_view(owner.state_id).slot.state();
        // Envelope verification pins a payload's gas limit to its block's
        // committed bid; pre-Gloas the block carries the payload itself.
        if owner.payload.is_gloas {
            owner_slot.latest_execution_payload_bid.gas_limit
        } else {
            owner_slot.latest_execution_payload_header.gas_limit
        }
    }

    /// Spec `get_max_payload_gas_limit`. A parent payload not yet held bounds
    /// nothing, so the block's own bid does.
    fn max_payload_gas_limit(&self, idx: usize, bid_gas_limit: u64) -> u64 {
        let parent_payload = self
            .fork_choice
            .payload_parent(idx)
            .filter(|&owner_idx| self.fork_choice.node(owner_idx).payload.verified);
        parent_payload.map_or(bid_gas_limit, |owner_idx| {
            max_gas_limit_after(self.payload_gas_limit(owner_idx))
        })
    }

    /// Spec `is_bid_compatible_with_head`.
    fn is_bid_compatible_with_head(&self, bid: &ExecutionPayloadBid) -> bool {
        let Some(head_idx) = self.fork_choice.find_node_idx(&self.fork_choice.find_head()) else {
            return false;
        };
        let head = self.fork_choice.node(head_idx);
        let head_state = self.state.read_view(head.state_id);
        let head_slot = head_state.slot.state();
        // Pre-Gloas the head block carries its payload, which the header holds.
        let head_parent_hash = if head.payload.is_gloas {
            head_slot.latest_execution_payload_bid.parent_block_hash
        } else {
            head_slot.latest_execution_payload_header.parent_hash
        };

        let builds_on_parent_payload = bid.parent_block_hash == head_parent_hash;
        let header = &head_slot.latest_block_header;
        if bid.parent_block_root == header.parent_root && builds_on_parent_payload {
            // A proposer only builds on the head's parent to re-org the head.
            return head.slot + 1 == bid.slot &&
                (!head.timely ||
                    self.equivocates(head.slot, header.proposer_index, &head.block_root));
        }
        if bid.parent_block_root != head.block_root {
            return false;
        }
        if self.fork_choice.should_build_on_full(head_idx, bid.slot) {
            bid.parent_block_hash == head.payload.bid_block_hash
        } else {
            builds_on_parent_payload
        }
    }

    #[timed]
    fn handle_proposer_preferences(&mut self, data: &[u8], local: bool) -> Feedback {
        let Ok(signed) = <&[u8; SIGNED_PROPOSER_PREFERENCES_SIZE]>::try_from(data) else {
            return Feedback::reject("proposer preferences size");
        };
        let prefs = SignedProposerPreferencesView::message(signed);
        let proposal_slot = Prefs::proposal_slot(prefs);
        let dependent_root = *Prefs::dependent_root(prefs);

        let seen = self.seen_proposer_preferences.contains(proposal_slot, &dependent_root);
        // Local duplicates still need authentication before enabling payload
        // preparation.
        if seen && !local {
            return Feedback::AlreadySeen;
        }
        let proposal_epoch = proposal_slot / SLOTS_PER_EPOCH;
        if !self.spec.gloas_active_at(proposal_epoch) {
            return Feedback::Ignore;
        }
        if self.ticker.is_past_slot(proposal_slot, MAXIMUM_GOSSIP_CLOCK_DISPARITY) {
            return Feedback::Ignore;
        }
        let lookahead_start = compute_shuffling_lookahead_start_slot(proposal_epoch);
        if self.ticker.is_future_slot(lookahead_start, MAXIMUM_GOSSIP_CLOCK_DISPARITY) {
            return Feedback::Ignore;
        }

        let Some(idx) = self.fork_choice.find_node_idx(&dependent_root) else {
            return Feedback::Ignore;
        };
        let dependent_slot = compute_shuffling_dependent_slot(proposal_epoch);
        if self.fork_choice.node(idx).slot > dependent_slot {
            return Feedback::reject("proposer preferences dependent root too late");
        }
        if !self.fork_choice.is_valid_dependent_root(idx, dependent_slot) {
            return Feedback::Ignore;
        }

        let at_lookahead =
            self.epoch_start_state(self.fork_choice.node(idx).state_id, lookahead_start);
        let view = self.state.read_view(at_lookahead);
        let validator_index = Prefs::validator_index(prefs);
        let lookahead_idx = (proposal_slot - lookahead_start) as usize;
        if view.epoch.proposer_at(lookahead_idx) != Some(validator_index) {
            return Feedback::reject("proposer preferences wrong proposer");
        }

        let domain = bls::compute_domain(
            bls::DOMAIN_PROPOSER_PREFERENCES,
            self.spec.fork_version_at(proposal_slot / SLOTS_PER_EPOCH),
            &view.imm.genesis_validators_root,
        );
        let signing_root = bls::compute_signing_root(&Prefs::hash_tree_root(prefs), &domain);
        let pubkey = view.validators.pubkey_decompressed(validator_index as usize);
        if !bls::verify_one(pubkey, SignedProposerPreferencesView::signature(signed), &signing_root)
        {
            return Feedback::reject("proposer preferences bad signature");
        }

        let target_gas_limit = Prefs::target_gas_limit(prefs);
        let became_local = self.seen_proposer_preferences.insert(
            proposal_slot,
            dependent_root,
            ProposerPreferences { fee_recipient: *Prefs::fee_recipient(prefs), target_gas_limit },
            local,
        );
        if became_local &&
            let Some(recommended) = self.spec.scheduled_gas_limit(proposal_epoch) &&
            target_gas_limit > recommended
        {
            silver_log::warn!(
                slot = proposal_slot,
                epoch = proposal_epoch,
                configured = target_gas_limit,
                recommended,
                "honouring a gas limit preference above the recommended maximum"
            );
        }
        if seen { Feedback::AlreadySeen } else { Feedback::Accept }
    }

    /// EF `fork_choice` vector path only: production gossip reaches the same
    /// work through `handle_attestation` / `handle_aggregate_and_proof`, which
    /// have already resolved the committee by the time votes are recorded.
    #[cfg(feature = "ef_tests")]
    pub(super) fn apply_attestation(&mut self, att: &[u8]) -> Feedback {
        use silver_common::ssz_view::AttestationView;

        let data = AttestationView::data(att);
        if !validate::attestation_index_ok(
            self.spec.gloas_active_at(data.target_epoch()),
            data.index(),
        ) {
            return Feedback::reject("attestation data index");
        }
        let canon_id = self.epoch_start_state(self.canonical_state_id(), data.slot());
        let att_epoch = data.slot() / SLOTS_PER_EPOCH;
        {
            let view = self.state.read_view(canon_id);
            let n = view.validators.count();
            let Some(request) = ShufflingRequest::new(&view, att_epoch) else {
                return Feedback::Ignore;
            };
            if self.fork_choice.check_vote(&data.into(), request.id(), VoteSource::Block) !=
                VoteStatus::Eligible
            {
                return Feedback::Ignore;
            }
            let shuffling = self.shuffling_cache.get(request);
            if stf::AttestedCommittees::new(att, &shuffling)
                .and_then(|c| c.attesters_into(n, &mut self.stf_scratch.active))
                .is_err()
            {
                return Feedback::reject("attestation committees invalid");
            }
            if self.stf_scratch.active.is_empty() {
                return Feedback::reject("attestation has no attesters");
            }
        }

        let n = self.state.read_view(canon_id).validators.count();
        self.record_attester_votes(data, n);
        Feedback::Accept
    }

    fn record_attester_votes(&mut self, data: AttestationDataView<'_>, validator_count: usize) {
        self.fork_choice.record_or_defer_votes(
            stf::BlockVote::from(data).target,
            &self.stf_scratch.active,
            validator_count,
            self.ticker.current_slot(),
        );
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
        let Some(signature) = self.verify_aggregate_sigs(&parsed, &checked) else {
            return checked.attested.committee_reject("aggregate bad signature");
        };
        self.commit_aggregate(&parsed, &checked, &signature, local)
    }

    fn verify_aggregate_sigs(
        &mut self,
        parsed: &ParsedAggregateAndProof<'_>,
        checked: &CheckedAggregate,
    ) -> Option<Signature> {
        self.sig_batch.clear();
        self.push_aggregate_sigs(parsed, checked).filter(|_| self.sig_batch.verify_all())
    }

    /// Pushes the selection proof, the outer signature and the aggregate
    /// signature, and returns the aggregate signature for the pool.
    fn push_aggregate_sigs(
        &mut self,
        parsed: &ParsedAggregateAndProof<'_>,
        checked: &CheckedAggregate,
    ) -> Option<Signature> {
        let Self { state, shuffling_cache, spec, fork_data_roots, sig_batch, .. } = self;
        let view = state.read_view(checked.state_id);
        let shuffling =
            shuffling_cache.find(checked.shuffling_id).expect("resolved by check_aggregate");
        let committees = stf::AttestedCommittees::new(parsed.aggregate_bytes, &shuffling)
            .expect("checked by check_aggregate");
        let data_root = checked.data_root;
        let fork_version = spec.fork_version_at(parsed.agg_data.target_epoch());
        let fork_data_root = fork_data_roots.root(fork_version, &view.imm.genesis_validators_root);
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
        sig_batch.push_one(aggregator_pk, parsed.selection_proof, sr_sp);
        sig_batch.push_one(aggregator_pk, parsed.outer_sig, sr_aap);
        committees.push_aggregate_sig(&view.validators, parsed.agg_sig, sr_att, sig_batch);
        sig_batch.last_signature()
    }

    pub(super) fn defer_aggregate(&mut self, aggregate: NewGossipMsg, producers: &mut Producers) {
        let pin = self.reader.acquire_in::<PersistCaches>(aggregate.ssz);
        let relay = self.pin_relay(&aggregate);
        self.batch_aggregate(BatchedVote { vote: aggregate, pin, relay }, producers);
    }

    pub(super) fn retry_pending_aggregates(&mut self, root: &B256, producers: &mut Producers) {
        let Some(messages) = self.pending_aggregates.take(root) else { return };
        for vote in messages {
            if self.gossip_bans.contains(&vote) {
                continue;
            }
            let Some(pin) = self.reader.reacquire_in::<PersistCaches>(vote.ssz) else { continue };
            let Ok((data, _)) = pin.buffer() else { continue };
            // The bytes passed the SSZ and time checks on receipt. A slot
            // that expired while we waited must not cost the peer.
            if !self.attestation_slot_is_open(SignedAggregateAndProofView::agg_slot(data)) {
                continue;
            }
            let relay = self.retry_relay(&vote);
            self.batch_aggregate(BatchedVote { vote, pin, relay }, producers);
        }
        self.flush_aggregates(producers);
    }

    fn batch_aggregate(&mut self, aggregate: BatchedVote, producers: &mut Producers) {
        self.aggregates.batch.push(aggregate);
        if self.aggregates.batch.len() >= AGGREGATE_BATCH_CAP {
            self.flush_aggregates(producers);
        }
    }

    pub(super) fn flush_aggregates(&mut self, producers: &mut Producers) {
        if !self.aggregates.batch.is_empty() {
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
        let mut batch = mem::take(&mut self.aggregates.batch);
        let mut pending = mem::take(&mut self.aggregates.pending);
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
            self.gossip_verdict(&batch[index], data, feedback, producers);
        }
        if accepted {
            self.publish_status(producers);
        }

        batch.clear();
        self.aggregates.batch = batch;
        self.aggregates.pending = pending;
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
                    self.gossip_verdict(&batch[index], data, feedback, producers);
                    continue;
                }
            };
            match self.push_aggregate_sigs(&parsed, &checked) {
                Some(signature) => pending.push((index, signature)),
                None => {
                    let feedback = checked.attested.committee_reject("aggregate bad signature");
                    self.gossip_verdict(&batch[index], data, feedback, producers);
                }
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

    fn gossip_verdict(
        &mut self,
        batched: &BatchedVote,
        data: &[u8],
        feedback: Feedback,
        producers: &mut Producers,
    ) {
        let m = &batched.vote;
        match feedback {
            Feedback::Reject { reason, .. } => self.reject_gossip(m, data, reason, producers),
            Feedback::Accept => Self::relay_gossip(m, batched.relay(), None, producers),
            Feedback::Request(need) => {
                producers.produce(need);
                Self::local_verdict(m, feedback, producers);
            }
            feedback => Self::local_verdict(m, feedback, producers),
        }
    }

    /// Every gossip rule but the signatures. Leaves the aggregate's attesters
    /// in `stf_scratch.active`.
    fn check_aggregate(
        &mut self,
        parsed: &ParsedAggregateAndProof<'_>,
        incoming: Option<&NewGossipMsg>,
    ) -> Result<CheckedAggregate, Feedback> {
        // Gossip-rule checks (no state access). Pre-Gloas requires index 0;
        // Gloas widens it to the payload-status bit (`index < 2`).
        let is_gloas = self.spec.gloas_active_at(parsed.att_epoch);
        let index_ok = validate::attestation_index_ok(is_gloas, parsed.agg_data_index);
        if !index_ok || parsed.agg_data.target_epoch() != parsed.att_epoch {
            return Err(Feedback::reject("aggregate data index"));
        }
        if !self.attestation_slot_is_open(parsed.agg_slot) {
            return Err(self.slot_window_miss(parsed.agg_slot));
        }

        self.seen_aggregators.rotate_to(self.seen_window_epoch());
        if self.seen_aggregators.contains(parsed.att_epoch, parsed.aggregator_index) {
            return Err(Feedback::AlreadySeen);
        }

        if parsed.committee_bits.count_ones() != 1 {
            return Err(Feedback::reject("aggregate committee bits"));
        }
        let committee_index = parsed.committee_bits.trailing_zeros() as usize;

        let data_root = self.attestation_root_memo.data_root(parsed.agg_data.as_bytes());
        let coverage = self.seen_aggregates.coverage(
            parsed.agg_slot,
            committee_index as u64,
            data_root,
            parsed.aggregation_bits,
        );
        if coverage == Coverage::BySuperset {
            return Err(Feedback::AlreadySeen);
        }

        let VoteCommittees { state_id, shuffling_id, attested } =
            self.vote_committees(parsed.agg_data)?;
        let view = self.state.read_view(state_id);
        let validator_count = view.validators.count();
        if parsed.aggregator_index >= validator_count {
            return Err(Feedback::reject("aggregator index out of range"));
        }

        if attested == AttestedBlock::Unknown {
            let root = *parsed.agg_data.beacon_block_root();
            if let Some(message) = incoming &&
                message.stream_id != LOCAL_GOSSIP_STREAM_ID &&
                self.pending_aggregates.insert(root, self.ticker.current_slot(), *message) &&
                !self.pending_blocks.holds(&root)
            {
                return Err(Feedback::Request(SyncNeed::missing_block(root, parsed.agg_slot)));
            }
            return Err(Feedback::Ignore);
        }
        let shuffling = self.shuffling_cache.get(ShufflingRequest::with_id(&view, shuffling_id));
        if committee_index >= shuffling.committees_per_slot {
            return Err(attested.committee_reject("aggregate committee index out of range"));
        }
        let committee = shuffling.committee(parsed.agg_slot, committee_index);
        if !committee.contains(&(parsed.aggregator_index as u32)) {
            return Err(attested.committee_reject("aggregator not in committee"));
        }
        let committee_len = committee.len();
        if merkle::bitlist_len(parsed.aggregation_bits) != committee_len {
            return Err(attested.committee_reject("aggregation bits length is not committee size"));
        }

        let Ok(committees) = stf::AttestedCommittees::new(parsed.aggregate_bytes, &shuffling)
        else {
            return Err(attested.committee_reject("aggregate committees invalid"));
        };
        if committees.attesters_into(validator_count, &mut self.stf_scratch.active).is_err() ||
            self.stf_scratch.active.is_empty()
        {
            return Err(attested.committee_reject("aggregate has no attesters"));
        }

        if !is_aggregator(committee_len, parsed.selection_proof) {
            return Err(attested.committee_reject("aggregator not selected"));
        }
        Ok(CheckedAggregate {
            committee_index,
            data_root,
            coverage,
            state_id,
            shuffling_id,
            attested,
            validator_count,
            committee_len,
        })
    }

    fn commit_aggregate(
        &mut self,
        parsed: &ParsedAggregateAndProof<'_>,
        checked: &CheckedAggregate,
        signature: &Signature,
        local: bool,
    ) -> Feedback {
        let CheckedAggregate { committee_index, data_root, coverage, committee_len, .. } = *checked;
        if !local {
            let shuffling = self
                .shuffling_cache
                .find(checked.shuffling_id)
                .expect("resolved by check_aggregate");
            let committee = shuffling.committee(parsed.agg_slot, committee_index);
            self.detection.record_aggregate(parsed.aggregate_bytes, committee);
        }
        self.seen_aggregates.record(
            parsed.agg_slot,
            committee_index as u64,
            data_root,
            parsed.aggregation_bits,
        );
        self.seen_aggregators.mark(parsed.att_epoch, parsed.aggregator_index);
        if !checked.attested.is_ready() {
            let new_data = self.unknown_root_votes.insert(
                parsed.agg_data,
                committee_index as u64,
                data_root,
                committee_len,
                Participants::Aggregate(parsed.aggregation_bits),
                checked.shuffling_id,
                signature,
            );
            return self.buffered_vote_feedback(
                new_data,
                checked.attested,
                parsed.agg_data.beacon_block_root(),
                parsed.agg_slot,
            );
        }
        let outcome = self.attestation_pool.insert_verified_aggregate(
            parsed.agg_data,
            committee_index as u64,
            data_root,
            committee_len,
            parsed.aggregation_bits,
            signature,
        );
        if outcome == InsertOutcome::Full {
            BeaconStateCounters::AttestationPoolFull.inc();
            silver_log::debug!(
                slot = parsed.agg_slot,
                committee = committee_index,
                "attestation pool full"
            );
        }

        // A union-covered aggregate's votes are all already folded; it still
        // relays — union coverage must never gate forwarding.
        if coverage != Coverage::ByUnion && checked.attested != AttestedBlock::NewerThanVote {
            self.record_attester_votes(parsed.agg_data, checked.validator_count);
        }
        Feedback::Accept
    }

    pub(super) fn validate_execution_payload_envelope(&self, ssz: &[u8]) -> EnvelopeCheck {
        if !SignedPayload::check_size(ssz) || !Envelope::check_size(SignedPayload::message(ssz)) {
            return EnvelopeCheck::Reject;
        }
        let block_root = *Envelope::beacon_block_root(SignedPayload::message(ssz));
        let Some(idx) = self.fork_choice.find_node_idx(&block_root) else {
            return EnvelopeCheck::AwaitBlock(block_root);
        };
        let node = self.fork_choice.node(idx);
        let finalized = self.fork_choice.finalized_checkpoint();
        if node.slot < finalized.epoch * SLOTS_PER_EPOCH && block_root != finalized.root {
            return EnvelopeCheck::Ignore;
        }
        let state_id = node.state_id;
        let rv = self.state.read_view(state_id);
        let bid_gas_limit = rv.slot.state().latest_execution_payload_bid.gas_limit;
        let max_transactions = self.max_payload_gas_limit(idx, bid_gas_limit) / MIN_TRANSACTION_GAS;
        if let Err(e) =
            stf::verify_execution_payload_envelope(&rv, &self.spec, ssz, max_transactions)
        {
            silver_log::info!(error = %e, "execution_payload_envelope rejected");
            return EnvelopeCheck::Reject;
        }
        EnvelopeCheck::Ready { block_root, state_id }
    }

    /// `signed` passed `verify_execution_payload_envelope`.
    pub(super) fn mark_envelope_verified(&mut self, block_root: B256, signed: &[u8]) {
        self.fork_choice.mark_payload_verified(&block_root);
        self.payload_execution_requests
            .insert(block_root, stf::envelope_execution_requests(signed));
    }

    pub(super) fn on_new_payload_verdict(
        &mut self,
        r: EngineNewPayloadResp,
        producers: &mut Producers,
    ) {
        let awaited = self.pending_envelopes.awaits_verdict(&r.block_root);
        let verdict = EnvelopeBlocker::Verdict(r.block_root);
        let envelope = self.pending_envelopes.unblock(verdict, producers);
        // Gossip hashed its copy on arrival.
        let committed = |envelope: &Pending<EnvelopeMeta, EnvelopePin>| {
            envelope.meta.arrival == EnvelopeArrival::Network(BlockSource::Gossip) ||
                envelope.read.buffer().is_ok_and(|(ssz, _)| envelope_block_hash_matches(ssz))
        };
        match r.status {
            // A lapped copy cannot be hashed, and `unblock` has already asked
            // for it again.
            PayloadValidationStatus::Invalid
                if awaited && !envelope.as_ref().is_some_and(committed) =>
            {
                if let Some(envelope) = &envelope {
                    self.refetch_forged_envelope(r.block_root, envelope, producers);
                }
                return;
            }
            PayloadValidationStatus::Refused => {
                if let Some(envelope) = &envelope {
                    self.remember_el_rejected_envelope(r.block_root, envelope);
                }
                return;
            }
            PayloadValidationStatus::Unanswered => {
                if let Some(envelope) = envelope {
                    self.pending_envelopes.park_unanswered(r.block_root, envelope, producers);
                }
                return;
            }
            _ => {}
        }

        self.on_payload_verdict(&r.block_root, r.latest_valid_hash, r.status, |event| {
            producers.produce(event)
        });
        match envelope {
            Some(envelope) => self.on_envelope_verdict(r.block_root, envelope, r.status, producers),
            None if r.status == PayloadValidationStatus::Valid => {
                self.promote_unknown_root_votes(producers)
            }
            None => {}
        }
    }

    /// A body that does not hash to the bid's block hash is not the committed
    /// payload, so its rejection says nothing about it: another envelope may
    /// carry it.
    fn refetch_forged_envelope(
        &mut self,
        block_root: B256,
        envelope: &Pending<EnvelopeMeta, EnvelopePin>,
        producers: &mut Producers,
    ) {
        self.remember_el_rejected_envelope(block_root, envelope);
        self.pending_envelopes.request(block_root, envelope.meta.slot, producers);
    }

    fn remember_el_rejected_envelope(
        &mut self,
        block_root: B256,
        envelope: &Pending<EnvelopeMeta, EnvelopePin>,
    ) {
        if let Ok((ssz, _)) = envelope.read.buffer() {
            self.el_rejected_envelopes.insert(*SignedPayload::signature(ssz), block_root);
        }
    }

    /// A payload with blobs is available only once its columns are; an invalid
    /// one is judged at once.
    pub(super) fn on_envelope_verdict(
        &mut self,
        block_root: B256,
        envelope: Pending<EnvelopeMeta, EnvelopePin>,
        status: PayloadValidationStatus,
        producers: &mut Producers,
    ) {
        let columns = EnvelopeBlocker::ColumnsAvailable(block_root);
        let valid = status != PayloadValidationStatus::Invalid;
        // The trusted bootstrap block lies below the column fetch floor.
        if valid &&
            block_root != self.bootstrap_root &&
            self.bid_has_blobs(&block_root) &&
            !self.envelope_met(columns)
        {
            let slot = envelope.meta.slot;
            if !self.pending_envelopes.park(columns, envelope) {
                self.pending_envelopes.request(block_root, slot, producers);
            }
        } else if valid {
            self.release_el_verified_envelope(block_root, envelope, producers);
        } else {
            self.settle_judged_payload(block_root, producers);
        }
    }

    /// A rising floor is no event: every envelope waiting on columns at or
    /// below it is available.
    pub(super) fn release_envelopes_awaiting_columns(
        &mut self,
        data_availability_floor: Slot,
        producers: &mut Producers,
    ) {
        let roots = self.pending_envelopes.awaiting_columns_through(data_availability_floor);
        for &root in &roots {
            let columns = EnvelopeBlocker::ColumnsAvailable(root);
            if let Some(envelope) = self.pending_envelopes.unblock(columns, producers) {
                self.release_el_verified_envelope(root, envelope, producers);
            }
        }
        self.pending_envelopes.recycle_roots(roots);
    }

    pub(super) fn release_available_envelope(
        &mut self,
        block_root: B256,
        producers: &mut Producers,
    ) {
        let columns = EnvelopeBlocker::ColumnsAvailable(block_root);
        debug_assert!(self.envelope_met(columns));
        if let Some(envelope) = self.pending_envelopes.unblock(columns, producers) {
            self.release_el_verified_envelope(block_root, envelope, producers);
        }
    }

    pub(super) fn envelope_met(&self, blocker: EnvelopeBlocker) -> bool {
        match blocker {
            EnvelopeBlocker::BlockImported(root) => self.fork_choice.find_node_idx(&root).is_some(),
            EnvelopeBlocker::Verdict(root) => self.fork_choice.is_payload_verified(&root),
            EnvelopeBlocker::ColumnsAvailable(root) => {
                self.pending_blocks.is_available(&root) ||
                    self.fork_choice
                        .find_node_idx(&root)
                        .is_some_and(|idx| !self.da_required(self.fork_choice.node(idx).slot))
            }
        }
    }

    fn bid_has_blobs(&self, block_root: &B256) -> bool {
        let Some(idx) = self.fork_choice.find_node_idx(block_root) else { return false };
        let view = self.state.read_view(self.fork_choice.node(idx).state_id);
        !view.slot.state().latest_execution_payload_bid.blob_kzg_commitments.is_empty()
    }

    fn release_el_verified_envelope(
        &mut self,
        block_root: B256,
        envelope: Pending<EnvelopeMeta, EnvelopePin>,
        producers: &mut Producers,
    ) {
        let Pending { read, meta } = envelope;
        let source = meta.arrival.source();
        Self::emit_envelope_available(&read, source, meta.slot, block_root, true, producers);
        self.settle_judged_payload(block_root, producers);
    }

    /// The spec stores a payload only once the EL has verified it, SYNCING and
    /// ACCEPTED optimistically, so it counts as verified from here on. One that
    /// failed execution is verified too: it is judged, so its copies and votes
    /// meet that verdict instead of fetching it again.
    fn settle_judged_payload(&mut self, block_root: B256, producers: &mut Producers) {
        self.fork_choice.mark_payload_verified(&block_root);
        debug_assert!(self.met(BlockBlocker::ParentPayloadVerified(block_root)));
        self.replay_blocked(BlockBlocker::ParentPayloadVerified(block_root), producers);
        self.recompute_head(|event| producers.produce(event));
        self.promote_unknown_root_votes(producers);
    }

    fn emit_envelope_available(
        acquired: &EnvelopePin,
        source: BlockSource,
        slot: u64,
        block_root: B256,
        newly_verified: bool,
        producers: &mut Producers,
    ) {
        producers.produce(BeaconStateEvent::EnvelopeAvailable {
            ssz: acquired
                .try_to_read::<PayloadCaches>()
                .expect("disk envelopes are never published"),
            source,
            slot,
            block_root,
            newly_verified,
        });
    }

    #[timed]
    pub(super) fn handle_execution_payload_envelope(
        &mut self,
        acquired: EnvelopePin,
        ssz: &[u8],
        source: BlockSource,
        producers: &mut Producers,
    ) -> Feedback {
        // BLS signatures are deterministic: a rejected one either repeats the
        // rejected envelope or fails verification.
        if SignedPayload::check_size(ssz) &&
            self.el_rejected_envelopes.contains_key(SignedPayload::signature(ssz))
        {
            return Feedback::Ignore;
        }
        let (block_root, state_id) = match self.validate_execution_payload_envelope(ssz) {
            EnvelopeCheck::Ready { block_root, state_id } => (block_root, state_id),
            EnvelopeCheck::AwaitBlock(block_root) => {
                debug_assert!(!self.envelope_met(EnvelopeBlocker::BlockImported(block_root)));
                return match source {
                    BlockSource::Rpc => {
                        self.park_synced_envelope(block_root, acquired, ssz, producers)
                    }
                    BlockSource::Gossip | BlockSource::LocalGossip => {
                        self.park_signed_envelope(block_root, acquired, ssz, source)
                    }
                };
            }
            EnvelopeCheck::Ignore => return Feedback::Ignore,
            EnvelopeCheck::Reject => return Feedback::reject("envelope invalid"),
        };
        if source == BlockSource::Gossip &&
            !self.envelope_seen(&block_root) &&
            !envelope_block_hash_matches(ssz)
        {
            silver_log::info!(
                block = hex32(&block_root),
                "execution_payload_envelope rejected: block hash not computed correctly"
            );
            return Feedback::reject("envelope block hash");
        }
        self.submit_verified_envelope(acquired, ssz, block_root, state_id, source, producers)
    }

    /// `ssz` passed `verify_execution_payload_envelope` against `state_id`, the
    /// state of `block_root`.
    fn submit_verified_envelope(
        &mut self,
        acquired: EnvelopePin,
        ssz: &[u8],
        block_root: B256,
        state_id: StateId,
        source: BlockSource,
        producers: &mut Producers,
    ) -> Feedback {
        let rv = self.state.read_view(state_id);
        let slot = rv.slot.state().latest_block_header.slot;
        self.envelope_arrivals.record(block_root, slot, self.ticker.millis_since_genesis());

        if self.envelope_seen(&block_root) {
            let verified = self.fork_choice.is_payload_verified(&block_root);
            producers.produce(SyncNeed::envelope_arrived(block_root, slot));
            // The copy awaiting its verdict is announced once judged, and an
            // invalid payload is never announced.
            if verified && !self.fork_choice.is_payload_invalid(&block_root) {
                Self::emit_envelope_available(
                    &acquired, source, slot, block_root, false, producers,
                );
            }
            return Feedback::AlreadySeen;
        }

        let meta = EnvelopeMeta::new(slot, EnvelopeArrival::Network(source));
        let pending = Pending { read: acquired, meta };
        let Some(request) = new_payload_envelope_req(block_root, &rv.slot, &pending) else {
            return Feedback::reject("envelope bid versioned hashes");
        };

        // Parked first: a verdict nothing waits for would judge the block.
        let verdict = EnvelopeBlocker::Verdict(block_root);
        debug_assert!(!self.envelope_met(verdict));
        if !self.pending_envelopes.park(verdict, pending) {
            self.pending_envelopes.request(block_root, slot, producers);
            return Feedback::Ignore;
        }

        self.payload_execution_requests.insert(block_root, stf::envelope_execution_requests(ssz));
        producers.produce(SyncNeed::envelope_arrived(block_root, slot));
        producers.produce(EngineReq::NewPayloadEnvelope(request));

        Feedback::Accept
    }

    /// The EL answered nothing about these payloads; each is sent again once
    /// per slot.
    pub(super) fn resend_unanswered_envelopes(
        &mut self,
        wall_slot: Slot,
        producers: &mut Producers,
    ) {
        let (fork_choice, state) = (&self.fork_choice, &self.state);
        self.pending_envelopes.resend_unanswered(wall_slot, producers, |block_root, envelope| {
            let idx = fork_choice.find_node_idx(&block_root)?;
            let rv = state.read_view(fork_choice.node(idx).state_id);
            new_payload_envelope_req(block_root, &rv.slot, envelope)
        });
    }

    fn envelope_seen(&self, block_root: &B256) -> bool {
        self.fork_choice.is_payload_verified(block_root) ||
            self.pending_envelopes.checked(block_root)
    }

    /// The spec only ignores an envelope for an unseen block. Checking its
    /// signature first keeps a peer without the signer's key from displacing
    /// the real envelope, or from filling the buffer.
    fn park_signed_envelope(
        &mut self,
        block_root: B256,
        acquired: EnvelopePin,
        ssz: &[u8],
        source: BlockSource,
    ) -> Feedback {
        if !SignedPayload::check_canonical(ssz) {
            return Feedback::reject("envelope malformed");
        }
        if self.pending_blocks.failed_transition(&block_root) {
            return Feedback::reject("envelope block failed validation");
        }
        let envelope = SignedPayload::message(ssz);
        let slot = ExecutionPayloadView::slot_number(Envelope::payload(envelope));
        let builder_index = Envelope::builder_index(envelope);
        let awaits_block = self.ticker.is_within_slot_range(
            slot,
            BLOCK_WAIT_SLOTS - 1,
            MAXIMUM_GOSSIP_CLOCK_DISPARITY,
        );
        if !awaits_block || !self.pending_envelopes.admits_signed(&block_root, slot, builder_index)
        {
            return Feedback::Ignore;
        }

        // The block's own state is unknown; its parent's has the same signer
        // keys unless the parent's payload itself registered this builder.
        let Some(parent_idx) =
            self.fork_choice.find_node_idx(Envelope::parent_beacon_block_root(envelope))
        else {
            return Feedback::Ignore;
        };
        let rv = self.state.read_view(self.fork_choice.node(parent_idx).state_id);
        let fork_version = self.spec.fork_version_at(slot / SLOTS_PER_EPOCH);
        // Whether the block builds on its parent's payload is unknown. Either
        // payload's gas limit is within 1/1024 of the parent's, and real
        // transactions cost at least 21000 gas, far above MIN_TRANSACTION_GAS.
        let max_transactions =
            max_gas_limit_after(self.payload_gas_limit(parent_idx)) / MIN_TRANSACTION_GAS;
        let checked = stf::check_transaction_count(Envelope::payload(envelope), max_transactions)
            .and_then(|()| {
                stf::verify_envelope_signature(
                    &rv,
                    ssz,
                    fork_version,
                    lookahead_proposer(&rv, slot),
                )
            });
        match checked {
            Ok(()) => {}
            Err(EnvelopeError::BuilderOutOfRange { .. }) => return Feedback::Ignore,
            Err(e) => {
                silver_log::info!(
                    error = %e,
                    block = hex32(&block_root),
                    "envelope for an unseen block rejected"
                );
                return Feedback::reject("envelope signature");
            }
        }

        let meta = EnvelopeMeta::new(slot, EnvelopeArrival::Network(source));
        let pending = Pending { read: acquired, meta };
        self.pending_envelopes.park(EnvelopeBlocker::BlockImported(block_root), pending);
        Feedback::Ignore
    }

    /// Every check runs when its block imports, and a copy that fails it is
    /// refetched by root. The first copy parked stays.
    fn park_synced_envelope(
        &mut self,
        block_root: B256,
        acquired: EnvelopePin,
        ssz: &[u8],
        producers: &mut Producers,
    ) -> Feedback {
        if !SignedPayload::check_canonical(ssz) {
            return Feedback::reject("envelope malformed");
        }
        // Sync forgets what it was told on a reorg or retarget and fetches
        // again, so a copy of a parked envelope reports it again.
        let arrival = EnvelopeArrival::Network(BlockSource::Rpc);
        let waiting = self
            .pending_envelopes
            .awaiting_block(&block_root)
            .or_else(|| self.park_unchecked_envelope(block_root, acquired, ssz, arrival));
        if let Some(slot) = waiting {
            producers.produce(SyncNeed::envelope_waiting(block_root, slot));
        }
        Feedback::Ignore
    }

    /// The first copy parked stays. The slot of a newly parked one.
    pub(super) fn park_unchecked_envelope(
        &mut self,
        block_root: B256,
        acquired: EnvelopePin,
        ssz: &[u8],
        arrival: EnvelopeArrival,
    ) -> Option<Slot> {
        if self.pending_envelopes.holds(&block_root) {
            return None;
        }
        let envelope = SignedPayload::message(ssz);
        let slot = ExecutionPayloadView::slot_number(Envelope::payload(envelope));
        let pending = Pending { read: acquired, meta: EnvelopeMeta::new(slot, arrival) };
        self.pending_envelopes
            .park(EnvelopeBlocker::BlockImported(block_root), pending)
            .then_some(slot)
    }

    pub(super) fn drain_pending_envelope(&mut self, block_root: B256, producers: &mut Producers) {
        let imported = EnvelopeBlocker::BlockImported(block_root);
        debug_assert!(self.envelope_met(imported));
        let Some(Pending { read, meta }) = self.pending_envelopes.unblock(imported, producers)
        else {
            return;
        };
        let Ok((ssz, _)) = read.buffer() else { return };
        let slot = meta.slot;

        // Its block's state checks the signer again: the block can change the
        // builder registry the parking check read.
        let feedback = match meta.arrival {
            EnvelopeArrival::Disk => {
                return self.apply_disk_envelope(read.clone(), |event| producers.produce(event));
            }
            EnvelopeArrival::Network(source) => {
                self.handle_execution_payload_envelope(read.clone(), ssz, source, producers)
            }
        };
        // Its signer can still have signed a body the bid does not commit to,
        // and the honest copy was not parked beside it.
        if matches!(feedback, Feedback::Reject { .. }) {
            silver_log::info!(
                block = hex32(&block_root),
                slot,
                "parked envelope rejected; refetching"
            );
            self.pending_envelopes.request(block_root, slot, producers);
        }
    }

    /// Finds the vote's committees and runs the checks that need its block. The
    /// head's state serves every block that shares its shuffling, and an
    /// unknown one.
    fn vote_committees(
        &mut self,
        data: AttestationDataView<'_>,
    ) -> Result<VoteCommittees, Feedback> {
        let vote = stf::BlockVote::from(data);
        let epoch = data.slot() / SLOTS_PER_EPOCH;
        let mut state_id = self.epoch_start_state(self.canonical_state_id(), data.slot());
        let mut shuffling_id = self.shuffling_id(state_id, epoch)?;
        let mut status = self.fork_choice.check_vote(&vote, shuffling_id, VoteSource::Gossip);

        if status == VoteStatus::Unverifiable {
            let Some(idx) = self.fork_choice.find_node_idx(data.beacon_block_root()) else {
                return Err(Feedback::Ignore);
            };
            let attested = self.fork_choice.node(idx).state_id;
            // The signature is still unchecked, so it must not buy more than one
            // epoch transition.
            if self.slot_state_at(attested).slot / SLOTS_PER_EPOCH + 1 < epoch {
                return Err(Feedback::Ignore);
            }
            state_id = self.epoch_start_state(attested, data.slot());
            shuffling_id = self.shuffling_id(state_id, epoch)?;
            status = self.fork_choice.check_vote(&vote, shuffling_id, VoteSource::Gossip);
        }

        let attested = self.attested_block(&vote, status)?;
        Ok(VoteCommittees { state_id, shuffling_id, attested })
    }

    fn shuffling_id(&self, state_id: StateId, epoch: Epoch) -> Result<ShufflingId, Feedback> {
        ShufflingId::from_state(&self.state.read_view(state_id), epoch).ok_or(Feedback::Ignore)
    }

    fn attested_block(
        &self,
        vote: &stf::BlockVote,
        status: VoteStatus,
    ) -> Result<AttestedBlock, Feedback> {
        match status {
            VoteStatus::Eligible => {
                Ok(AttestedBlock::Ready { payload_present: vote.target.payload_present })
            }
            VoteStatus::NewerThanVote => Ok(AttestedBlock::NewerThanVote),
            VoteStatus::AwaitingPayload => Ok(AttestedBlock::AwaitingPayload),
            VoteStatus::UnknownBlock => {
                match self.pending_blocks.rejected_reason(&vote.target.block_root) {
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

    /// Spec `is_future_slot` and Deneb's `is_current_or_previous_epoch`
    /// (EIP-7045 widened the window from 32 slots to the whole previous
    /// epoch), both with clock disparity.
    pub(super) fn slot_window_miss(&self, slot: Slot) -> Feedback {
        if self.ticker.is_future_slot(slot, MAXIMUM_GOSSIP_CLOCK_DISPARITY) {
            Feedback::Future
        } else {
            Feedback::TooOld
        }
    }

    fn attestation_slot_is_open(&self, slot: Slot) -> bool {
        let epoch_open = |epoch: Epoch| {
            self.ticker.is_within_slot_range(
                epoch * SLOTS_PER_EPOCH,
                SLOTS_PER_EPOCH - 1,
                MAXIMUM_GOSSIP_CLOCK_DISPARITY,
            )
        };
        let epoch = slot / SLOTS_PER_EPOCH;
        !self.ticker.is_future_slot(slot, MAXIMUM_GOSSIP_CLOCK_DISPARITY) &&
            (epoch_open(epoch) || epoch_open(epoch + 1))
    }

    /// The epoch the per-epoch seen-caches rotate to: the newest one a vote can
    /// legitimately carry right now, so an early next-epoch vote has a bitset.
    fn seen_window_epoch(&self) -> Epoch {
        self.ticker.latest_slot_with_disparity(MAXIMUM_GOSSIP_CLOCK_DISPARITY) / SLOTS_PER_EPOCH
    }

    #[timed]
    pub(super) fn handle_voluntary_exit(&mut self, data: &[u8]) -> Feedback {
        if data.len() != SIGNED_VOLUNTARY_EXIT_SIZE {
            return Feedback::reject("exit size");
        }
        let buf: &[u8; SIGNED_VOLUNTARY_EXIT_SIZE] =
            data[..SIGNED_VOLUNTARY_EXIT_SIZE].try_into().unwrap();
        let exit_epoch = SignedVoluntaryExitView::epoch(buf);
        let vi = SignedVoluntaryExitView::validator_index(buf);

        if self.seen_exits.contains(vi as usize) {
            return Feedback::AlreadySeen;
        }
        let exit_start = exit_epoch.saturating_mul(SLOTS_PER_EPOCH);
        if self.ticker.is_future_slot(exit_start, MAXIMUM_GOSSIP_CLOCK_DISPARITY) {
            return Feedback::Ignore;
        }
        let canon_id = self.canonical_state_id();
        let view = self.state.read_view(canon_id);
        let current_epoch = view.slot.current_epoch();
        match validate::validate_exit_eligibility(&self.spec, &view.validators, vi, current_epoch) {
            Ok(()) => {}
            Err(VoluntaryExitError::AlreadyExiting { .. }) => return Feedback::Ignore,
            Err(e) => {
                silver_log::debug!(error = %e, "voluntary_exit gossip rejected");
                return Feedback::reject("exit invalid");
            }
        }

        if stf::get_pending_balance_to_withdraw(&view.pending, vi as u32) != 0 {
            return Feedback::Ignore;
        }

        let object_root = ssz_hash::hash_tree_root_voluntary_exit(exit_epoch, vi);
        let imm = view.imm;
        let domain = bls::compute_domain(
            bls::DOMAIN_VOLUNTARY_EXIT,
            imm.capella_fork_version,
            &imm.genesis_validators_root,
        );
        let signing_root = bls::compute_signing_root(&object_root, &domain);
        let sig = SignedVoluntaryExitView::signature(buf);
        if !bls::verify_one(view.validators.pubkey_decompressed(vi as usize), sig, &signing_root) {
            return Feedback::reject("exit bad signature");
        }
        self.seen_exits.mark(vi as usize);
        self.exit_pool.insert(buf);
        Feedback::Accept
    }

    pub(super) fn handle_proposer_slashing(&mut self, data: &[u8]) -> Feedback {
        if data.len() != PROPOSER_SLASHING_SIZE {
            return Feedback::reject("proposer slashing size");
        }
        let buf: &[u8; PROPOSER_SLASHING_SIZE] = data[..PROPOSER_SLASHING_SIZE].try_into().unwrap();
        let proposer_index = ProposerSlashingView::h1_proposer_index(buf) as usize;
        if self.seen_proposer_slashings.contains(proposer_index) {
            return Feedback::AlreadySeen;
        }
        if let Err(e) = validate::validate_proposer_slashing(buf) {
            silver_log::debug!(error = %e, "proposer_slashing gossip rejected");
            return Feedback::reject("proposer slashing invalid");
        }
        let canon_id = self.canonical_state_id();
        let view = self.state.read_view(canon_id);
        let current_epoch = view.slot.current_epoch();
        if proposer_index >= view.validators.count() {
            return Feedback::reject("proposer slashing index out of range");
        }
        if !view.validators.is_slashable(proposer_index, current_epoch) {
            return Feedback::reject("proposer not slashable");
        }

        let h1_epoch = ProposerSlashingView::h1_slot(buf) / SLOTS_PER_EPOCH;
        let fv = view.epoch.fork_version_at(h1_epoch);
        let domain =
            bls::compute_domain(bls::DOMAIN_BEACON_PROPOSER, fv, &view.imm.genesis_validators_root);
        let sr1 = stf::signing_root_for_block_header(&buf[0..208], &domain);
        let sr2 = stf::signing_root_for_block_header(&buf[208..416], &domain);
        let sig1 = ProposerSlashingView::h1_signature(buf);
        let sig2 = ProposerSlashingView::h2_signature(buf);
        let pubkey = view.validators.pubkey_decompressed(proposer_index);

        self.sig_batch.clear();
        self.sig_batch.push_one(pubkey, sig1, sr1);
        self.sig_batch.push_one(pubkey, sig2, sr2);
        if !self.sig_batch.verify_all() {
            return Feedback::reject("proposer slashing bad signature");
        }
        self.seen_proposer_slashings.mark(proposer_index);
        let admission =
            self.slashing_pool.insert_proposer_slashing(buf, &view, &mut self.events_producer);
        silver_log::info!(proposer_index, ?admission, "proposer slashing pooled");
        Feedback::Accept
    }

    pub(super) fn attester_slashings_disabled(&self) -> bool {
        self.spec.attester_slashings_disabled_at(self.seen_window_epoch())
    }

    pub(super) fn handle_attester_slashing(&mut self, data: &[u8]) -> Feedback {
        if self.attester_slashings_disabled() {
            return Feedback::Ignore;
        }
        if !AttesterSlashingView::check_size(data) {
            return Feedback::reject("attester slashing size");
        }
        let canon_id = self.canonical_state_id();
        let slashed = &mut self.stf_scratch.active;
        let feedback = {
            let view = self.state.read_view(canon_id);
            // Spec order: no validator left to slash is an IGNORE before any
            // validity REJECT.
            let seen = |vi| self.seen_attester_slashed.contains(vi);
            match stf::attester_slashing_names_unseen(
                data,
                seen,
                &mut self.attester_slashing_sort_buf,
            ) {
                None => Feedback::reject("attester slashing invalid"),
                Some(false) => Feedback::Ignore,
                Some(true) => {
                    let valid = stf::validate_attester_slashing_for_gossip(
                        &view,
                        data,
                        slashed,
                        &mut self.sig_batch,
                    );
                    if valid {
                        Feedback::Accept
                    } else {
                        Feedback::reject("attester slashing bad signature")
                    }
                }
            }
        };
        // Mark the equivocators (spec `on_attester_slashing`) so fork choice
        // excludes them. Idempotent; removes any live LMD weight next recompute.
        if feedback == Feedback::Accept {
            for &idx in slashed.iter() {
                self.fork_choice.mark_equivocating(idx as usize);
                self.seen_attester_slashed.mark(idx as usize);
            }
            let view = self.state.read_view(canon_id);
            let admission = self.slashing_pool.insert_attester_slashing(
                data,
                slashed,
                &view,
                &mut self.events_producer,
            );
            silver_log::info!(offenders = slashed.len(), ?admission, "attester slashing pooled");
        }
        feedback
    }

    #[timed]
    pub(super) fn handle_bls_to_execution_change(&mut self, data: &[u8]) -> Feedback {
        if data.len() != SIGNED_BLS_CHANGE_SIZE {
            return Feedback::reject("bls change size");
        }
        let buf: &[u8; SIGNED_BLS_CHANGE_SIZE] = data[..SIGNED_BLS_CHANGE_SIZE].try_into().unwrap();

        let canon_id = self.canonical_state_id();
        let view = self.state.read_view(canon_id);

        let vi_u = SignedBlsToExecutionChangeView::validator_index(buf);
        let vi = vi_u as usize;
        if self.seen_bls_changes.contains(vi) {
            return Feedback::AlreadySeen;
        }
        if vi >= view.validators.count() {
            return Feedback::reject("bls change validator out of range");
        }
        let from_pubkey = SignedBlsToExecutionChangeView::from_bls_pubkey(buf);
        let to_address = SignedBlsToExecutionChangeView::to_execution_address(buf);
        if let Err(e) =
            validate::validate_bls_to_execution_change(&view.validators, vi_u, from_pubkey)
        {
            silver_log::debug!(error = %e, "bls_to_execution_change gossip rejected");
            return Feedback::reject("bls change invalid");
        }

        let object_root = ssz_hash::hash_tree_root_bls_change(vi_u, from_pubkey, to_address);
        let imm = view.imm;
        let domain = bls::compute_domain(
            bls::DOMAIN_BLS_TO_EXECUTION_CHANGE,
            imm.genesis_fork_version,
            &imm.genesis_validators_root,
        );
        let signing_root = bls::compute_signing_root(&object_root, &domain);
        let sig = SignedBlsToExecutionChangeView::signature(buf);
        // Signer is the message's `from_bls_pubkey`, not a cached key.
        if !bls::verify_one_compressed(from_pubkey, sig, &signing_root) {
            return Feedback::reject("bls change bad signature");
        }
        self.seen_bls_changes.mark(vi);
        self.bls_change_pool.insert(buf);
        Feedback::Accept
    }

    pub(super) fn discard_gossip(&mut self, m: &NewGossipMsg) {
        self.reader.discard(m.ssz);
        if let Some(frame) = m.protobuf {
            self.reader.discard(frame);
        }
    }

    fn pin_relay(&mut self, m: &NewGossipMsg) -> Option<RelayPin> {
        self.reader.acquire_if_live_in(m.protobuf?)
    }

    /// Orphans and unknown-root aggregates keep the descriptor, not an
    /// unbounded pin on the relay ring. Never replay the original stamp.
    pub(super) fn retry_relay(&mut self, m: &NewGossipMsg) -> Option<RelayPin> {
        self.reader.reacquire_in(m.protobuf?)
    }

    /// False when the ring lapped `read` before it could be handled.
    pub(super) fn handle_gossip(
        &mut self,
        read: TCacheRead,
        m: NewGossipMsg,
        pre_verified: bool,
        producers: &mut Producers,
    ) -> bool {
        if matches!(m.topic, GossipTopic::DataColumnSidecar(_)) {
            self.discard_gossip(&m);
            return true;
        }
        let acquired = self.reader.acquire_in::<PersistCaches>(read);
        let relay = self.pin_relay(&m);
        self.handle_pinned_gossip(acquired, m, relay.as_ref(), pre_verified, producers)
    }

    pub(super) fn handle_pinned_gossip(
        &mut self,
        acquired: BlockPin,
        m: NewGossipMsg,
        relay: Option<&RelayPin>,
        pre_verified: bool,
        producers: &mut Producers,
    ) -> bool {
        let Some(data) = acquired.buffer().ok().map(|(d, _)| d) else { return false };
        let pre_verified = pre_verified || m.is_api_verified();
        let relay = relay.map(|protobuf| Relay { ssz: &acquired, protobuf });

        let source = if m.stream_id == LOCAL_GOSSIP_STREAM_ID {
            BlockSource::LocalGossip
        } else {
            BlockSource::Gossip
        };
        let feedback = match m.topic {
            GossipTopic::BeaconBlock if self.sync_target.is_syncing() => {
                match self.admit_block(data, source, pre_verified) {
                    Ok(parsed) => Self::relay_gossip(&m, relay, Some(parsed.block_root), producers),
                    Err(err) => match self.block_gossip_verdict(&m, err.feedback()) {
                        Feedback::Reject { reason, .. } => {
                            self.reject_gossip(&m, data, reason, producers)
                        }
                        feedback => Self::local_verdict(&m, feedback, producers),
                    },
                }
                return true;
            }
            GossipTopic::BeaconBlock => {
                let relay_once_parsed = m.validation == BroadcastValidation::Gossip;
                let mut relayed = false;
                let feedback = self.apply_block(
                    data,
                    &acquired,
                    source,
                    pre_verified,
                    producers,
                    |block_root, p| {
                        if relay_once_parsed {
                            Self::relay_gossip(&m, relay, Some(block_root), p);
                            relayed = true;
                        }
                    },
                );
                if !relayed && m.stream_id == LOCAL_GOSSIP_STREAM_ID {
                    self.relay_once_applied(&m, relay, data, feedback, producers);
                }
                self.block_gossip_verdict(&m, feedback)
            }
            GossipTopic::BeaconAttestation(subnet) => self.handle_attestation(data, subnet),
            GossipTopic::BeaconAggregateAndProof => {
                self.handle_aggregate_and_proof(data, m.stream_id == LOCAL_GOSSIP_STREAM_ID)
            }
            GossipTopic::VoluntaryExit => self.handle_voluntary_exit(data),
            GossipTopic::ProposerSlashing => self.handle_proposer_slashing(data),
            GossipTopic::AttesterSlashing => self.handle_attester_slashing(data),
            GossipTopic::BlsToExecutionChange => self.handle_bls_to_execution_change(data),
            GossipTopic::ExecutionPayload => match acquired.clone().try_narrow::<PayloadCaches>() {
                Ok(payload) => self.handle_execution_payload_envelope(
                    payload.into(),
                    data,
                    BlockSource::Gossip,
                    producers,
                ),
                Err(_) => Feedback::Ignore,
            },
            GossipTopic::SyncCommitteeContributionAndProof => self.handle_sync_contribution(data),
            GossipTopic::ExecutionPayloadBid => self.handle_execution_payload_bid(data),
            GossipTopic::ProposerPreferences => {
                self.handle_proposer_preferences(data, m.stream_id == LOCAL_GOSSIP_STREAM_ID)
            }
            _ => return true,
        };
        match feedback {
            Feedback::Reject { reason, .. } => self.reject_gossip(&m, data, reason, producers),
            Feedback::Accept => {
                Self::relay_gossip(&m, relay, None, producers);
                self.publish_status(producers);
            }
            Feedback::RequestParent { .. } | Feedback::AwaitParentPayload { .. } => self
                .park_block(
                    feedback,
                    Pending { read: acquired.clone(), meta: BlockArrival::Gossip(m) },
                    data,
                    producers,
                ),
            Feedback::Request(need) => {
                producers.produce(need);
                Self::local_verdict(&m, feedback, producers);
            }
            Feedback::Ignore |
            Feedback::Slashable(_) |
            Feedback::AlreadySeen |
            Feedback::TooOld |
            Feedback::Future => Self::local_verdict(&m, feedback, producers),
            Feedback::BlockKnown(_) => Self::local_verdict(&m, feedback, producers),
            Feedback::BlockImported(_) | Feedback::AwaitData(_) => {}
        }
        true
    }

    /// A local block the parse did not relay, held by a `consensus` level or
    /// staged before it arrived, is relayed once its transition has passed; a
    /// block waiting on its columns has passed it.
    pub(super) fn relay_once_applied(
        &self,
        m: &NewGossipMsg,
        relay: Option<Relay<'_>>,
        data: &[u8],
        feedback: Feedback,
        producers: &mut Producers,
    ) {
        let (Feedback::BlockImported(block_root) | Feedback::AwaitData(block_root)) = feedback
        else {
            return;
        };
        let slot = SignedBeaconBlockView::slot(data);
        let proposer_index = SignedBeaconBlockView::proposer_index(data);
        if m.validation == BroadcastValidation::ConsensusAndEquivocation &&
            self.equivocates(slot, proposer_index, &block_root)
        {
            let result = Err(LocalGossipFailure::ConflictingProposal);
            let hash = m.msg_hash;
            producers.produce(BeaconStateEvent::LocalGossipVerdict {
                hash,
                result,
                block_root: None,
            });
            return;
        }
        Self::relay_gossip(m, relay, Some(block_root), producers);
    }

    /// Another imported or held block from the same proposer for the same slot.
    pub(super) fn equivocates(&self, slot: Slot, proposer_index: u64, block_root: &B256) -> bool {
        if self.pending_blocks.holds_other_proposal(slot, proposer_index, block_root) {
            return true;
        }
        self.fork_choice.nodes.iter().any(|node| {
            node.slot == slot &&
                node.block_root != *block_root &&
                self.state
                    .read_view(node.state_id)
                    .slot
                    .state()
                    .latest_block_header
                    .proposer_index ==
                    proposer_index
        })
    }

    fn relay_gossip(
        m: &NewGossipMsg,
        relay: Option<Relay<'_>>,
        block_root: Option<B256>,
        producers: &mut Producers,
    ) {
        if let Some(Relay { ssz, protobuf }) = relay &&
            ssz.is_live() &&
            protobuf.is_live()
        {
            producers.produce(PeerEvent::SendGossip {
                originator_stream_id: m.stream_id,
                topic: m.topic,
                domain: m.domain,
                ssz_cache: m.ssz_cache,
                msg_hash: m.msg_hash,
                recv_ts: m.recv_ts,
                protobuf: protobuf.to_read().into_untyped(),
                ssz: ssz.to_read().into_untyped(),
            });
        }
        if m.stream_id == LOCAL_GOSSIP_STREAM_ID {
            let hash = m.msg_hash;
            producers.produce(BeaconStateEvent::LocalGossipVerdict {
                hash,
                result: Ok(()),
                block_root,
            });
        }
    }

    /// Gossip validation never runs a block's own transition, so failing it
    /// is no fault of the peer that delivered the block.
    fn block_gossip_verdict(&self, m: &NewGossipMsg, feedback: Feedback) -> Feedback {
        match feedback {
            Feedback::Reject { block_root: Some(block_root), .. }
                if m.stream_id != LOCAL_GOSSIP_STREAM_ID &&
                    self.pending_blocks.rejected_reason(&block_root) ==
                        Some(RejectReason::FailedTransition) =>
            {
                Feedback::Ignore
            }
            feedback => feedback,
        }
    }

    fn reject_gossip(
        &mut self,
        m: &NewGossipMsg,
        data: &[u8],
        reason: &'static str,
        producers: &mut Producers,
    ) {
        if m.stream_id == LOCAL_GOSSIP_STREAM_ID {
            return Self::local_verdict(m, Feedback::reject(reason), producers);
        }
        let slot = self.ticker.current_slot();
        self.gossip_bans.advance(slot);
        if !self.gossip_bans.reject(m) {
            return;
        }
        silver_log::warn!(
            p2p_peer = ?m.stream_id.peer(),
            topic = ?m.topic,
            reason,
            message = %GossipFields { topic: m.topic, data },
            head_slot = self.head_state_slot(),
            wall_slot = self.ticker.current_slot(),
            time_into_slot = ?self.ticker.slot_time_elapsed(),
            justified_epoch = self.fork_choice.justified_checkpoint.epoch,
            finalized_epoch = self.fork_choice.finalized_checkpoint().epoch,
            "gossip rejected"
        );
        producers.produce(PeerEvent::P2pGossipInvalidMsg {
            rejection: Some(silver_common::GossipRejection { peer: m.gossip_peer, slot }),
            p2p_peer: m.stream_id.peer(),
            topic: m.topic,
            hash: m.msg_hash,
        });
    }

    /// Network gossip ignores are deliberately silent, except a slot window
    /// miss: it costs the sender, as nothing else bounds such messages. A
    /// local API request needs a terminal verdict so Control can complete it.
    pub(super) fn local_verdict(m: &NewGossipMsg, feedback: Feedback, producers: &mut Producers) {
        if m.stream_id != LOCAL_GOSSIP_STREAM_ID {
            if matches!(feedback, Feedback::TooOld | Feedback::Future) {
                producers.produce(PeerEvent::P2pGossipOutOfRange {
                    p2p_peer: m.stream_id.peer(),
                    topic: m.topic,
                });
            }
            return;
        }
        let result = match feedback {
            Feedback::Accept => Ok(()),
            Feedback::Reject { .. } => Err(LocalGossipFailure::Invalid),
            // Already on the network is published, as fallback validator
            // clients that submit to several nodes rely on.
            Feedback::AlreadySeen | Feedback::BlockKnown(_) => Ok(()),
            Feedback::Slashable(offence) => Err(match offence {
                Offence::DoubleProposal => LocalGossipFailure::ConflictingProposal,
                Offence::DoubleVote => LocalGossipFailure::ConflictingAttestation,
                Offence::SurroundVote => LocalGossipFailure::SurroundVote,
            }),
            Feedback::TooOld => Err(LocalGossipFailure::TooOld),
            Feedback::Future => Err(LocalGossipFailure::Future),
            _ => Err(LocalGossipFailure::Unverifiable),
        };
        let block_root = match feedback {
            Feedback::BlockKnown(block_root) => Some(block_root),
            _ => None,
        };
        producers.produce(BeaconStateEvent::LocalGossipVerdict {
            hash: m.msg_hash,
            result,
            block_root,
        });
    }
}

pub(super) fn is_aggregator(committee_len: usize, selection_proof: &[u8; 96]) -> bool {
    const TARGET_AGGREGATORS_PER_COMMITTEE: u64 = 16;
    let modulo = (committee_len as u64 / TARGET_AGGREGATORS_PER_COMMITTEE).max(1);
    let h = merkle::sha256(selection_proof);
    u64::from_le_bytes(h[0..8].try_into().unwrap()) % modulo == 0
}

pub(super) fn is_sync_aggregator(selection_proof: &[u8; 96]) -> bool {
    const TARGET_AGGREGATORS_PER_SYNC_SUBCOMMITTEE: u64 = 16;
    let modulo = (SYNC_SUBCOMMITTEE_SIZE as u64 / TARGET_AGGREGATORS_PER_SYNC_SUBCOMMITTEE).max(1);
    let h = merkle::sha256(selection_proof);
    u64::from_le_bytes(h[0..8].try_into().unwrap()) % modulo == 0
}

/// EF `gossip_validation` entry points for the batched vote topics: one
/// message at a time, verified alone and committed, as the batch path does for
/// each survivor.
#[cfg(feature = "ef_tests")]
impl BeaconStateTile {
    pub fn ef_gossip_proposer_preferences(&mut self, ssz: &[u8]) -> Feedback {
        self.handle_proposer_preferences(ssz, false)
    }

    pub fn ef_gossip_execution_payload_bid(&mut self, ssz: &[u8]) -> Feedback {
        self.handle_execution_payload_bid(ssz)
    }

    pub fn ef_gossip_sync_committee_message(&mut self, ssz: &[u8], subnet: u64) -> Feedback {
        let prepared = match self.prepare_sync_message(ssz, subnet) {
            Ok(p) => PreparedVote::SyncMessage(p),
            Err(feedback) => return feedback,
        };
        self.ef_verify_and_commit(prepared)
    }

    pub fn ef_gossip_payload_attestation(&mut self, ssz: &[u8]) -> Feedback {
        let prepared = match self.prepare_ptc(ssz) {
            Ok(p) => PreparedVote::Ptc(p),
            Err(feedback) => return feedback,
        };
        self.ef_verify_and_commit(prepared)
    }

    fn ef_verify_and_commit(&mut self, prepared: PreparedVote) -> Feedback {
        let Some(sig) = CheckedSignature::parse(prepared.signature()) else {
            return Feedback::reject(prepared.signature_malformed());
        };
        let (pk, root) = prepared.pubkey_and_root();
        if !bls::verify_one_checked(pk, &sig, root) {
            return Feedback::reject("vote bad signature");
        }
        let feedback = self.commit_vote(&prepared, &sig);
        self.recompute_head(|_| {});
        feedback
    }
}

/// A rejected message's identifying fields, decoded only when logged.
struct GossipFields<'a> {
    topic: GossipTopic,
    data: &'a [u8],
}

impl Display for GossipFields<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let data = self.data;
        match self.topic {
            GossipTopic::BeaconAttestation(_) if data.len() == SINGLE_ATT_SIZE => {
                let buf = data[..SINGLE_ATT_SIZE].try_into().unwrap();
                let d = SingleAttestationView::data(buf);
                write!(
                    f,
                    "slot={} committee={} attester={} index={} block_root={} source_epoch={} \
                     target={}/{}",
                    d.slot(),
                    SingleAttestationView::committee_index(buf),
                    SingleAttestationView::attester_index(buf),
                    d.index(),
                    hex32(d.beacon_block_root()),
                    d.source_epoch(),
                    d.target_epoch(),
                    hex32(d.target_root()),
                )
            }
            GossipTopic::BeaconAggregateAndProof => match ParsedAggregateAndProof::try_from(data) {
                Some(p) => write!(
                    f,
                    "slot={} aggregator={} committee_bits={:#x} index={} block_root={} \
                     source_epoch={} target={}/{}",
                    p.agg_slot,
                    p.aggregator_index,
                    p.committee_bits,
                    p.agg_data_index,
                    hex32(p.agg_data.beacon_block_root()),
                    p.agg_data.source_epoch(),
                    p.agg_data.target_epoch(),
                    hex32(p.agg_data.target_root()),
                ),
                None => write!(f, "len={}", data.len()),
            },
            GossipTopic::SyncCommittee(_) if data.len() == SYNC_COMMITTEE_MSG_SIZE => {
                let buf = data[..SYNC_COMMITTEE_MSG_SIZE].try_into().unwrap();
                write!(
                    f,
                    "slot={} validator={} block_root={}",
                    SyncCommitteeView::slot(buf),
                    SyncCommitteeView::validator_index(buf),
                    hex32(SyncCommitteeView::beacon_block_root(buf)),
                )
            }
            GossipTopic::PayloadAttestationMessage
                if data.len() == PAYLOAD_ATTESTATION_MESSAGE_SIZE =>
            {
                let buf = data[..PAYLOAD_ATTESTATION_MESSAGE_SIZE].try_into().unwrap();
                let d = PayloadAttestationMessageView::data(buf);
                write!(
                    f,
                    "slot={} validator={} block_root={} present={} blob_data_available={}",
                    PayloadAttestationDataView::slot(d),
                    PayloadAttestationMessageView::validator_index(buf),
                    hex32(PayloadAttestationDataView::beacon_block_root(d)),
                    PayloadAttestationDataView::payload_present(d),
                    PayloadAttestationDataView::blob_data_available(d),
                )
            }
            _ => write!(f, "len={}", data.len()),
        }
    }
}

/// Versioned hashes come from the committed bid's KZG commitments — the
/// envelope does not carry them. None when they overflow the request.
fn new_payload_envelope_req(
    block_root: B256,
    slot_state: &SlotStateView,
    envelope: &Pending<EnvelopeMeta, EnvelopePin>,
) -> Option<EngineNewPayloadEnvelopeReq> {
    let mut versioned_hashes = [[0u8; 32]; MAX_BLOBS_PER_BLOCK];
    let hash_count = slot_state.bid_versioned_hashes_len(&mut versioned_hashes)? as u8;
    let data =
        envelope.read.try_to_read::<PayloadCaches>().expect("disk envelopes bypass the engine");
    Some(EngineNewPayloadEnvelopeReq {
        data,
        block_root,
        block_source: envelope.meta.arrival.source(),
        hash_count,
        versioned_hashes,
    })
}

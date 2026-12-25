use std::slice;

use silver_beacon_state_data::{
    B256, Epoch, ParsedAggregateAndProof, SLOTS_PER_EPOCH, ShufflingId, Slot, SpecConfig,
    bls::{
        self, CheckedSignature, Signature, SignatureSum, VerifiedSingleAttestation,
        verifiable_signature_bytes,
    },
};
use silver_common::{
    compute_subnet_for_attestation,
    metrics::timed,
    ssz_view::{
        ATTESTATION_FIXED, AttestationDataView, COMMITTEE_BITS_SIZE, MAX_ATTESTATIONS_ELECTRA,
        MAX_ATTESTING_INDICES, MAX_COMMITTEES_PER_SLOT, SINGLE_ATT_SIZE, SingleAttestationView,
    },
    ticker::{MAXIMUM_GOSSIP_CLOCK_DISPARITY, SlotTicker},
};

use crate::{
    counters::BeaconStateCounters,
    merkle,
    shared::{
        attestation_root_memo::AttestationRootMemo,
        feedback::Feedback,
        seen_aggregates::{Coverage, SeenAggregates},
        seen_validators::SeenValidators,
        unverified::Unverified,
    },
    shuffling::Committees,
    stf::{AttestedCommittees, BlockVote, EpochShuffling, VoteTarget},
    validate,
};

mod committee_attestations;
mod committee_bits;
mod committee_store;
mod selection;
mod unknown_root_votes;
mod vote_candidates;

use committee_bits::{CommitteeBits, MAX_COMMITTEE_MEMBERS, Participants};
use committee_store::{CommitteeId, CommitteeStore};
use selection::{CommitteeAttestation, Selection};
use unknown_root_votes::UnknownRootVotes;
use vote_candidates::{MAX_CANDIDATES, RETAINED_SLOTS, VoteCandidate, VoteCandidates};

const MAX_COMMITTEE_CANDIDATES: usize = MAX_CANDIDATES * MAX_COMMITTEES_PER_SLOT;
/// The 16 aggregators each committee expects across the 65-slot window,
/// with twofold headroom.
const MAX_POOLED_AGGREGATES: usize = 1 << 17;
/// Singles stay in the slab only for the current and previous slot: on all 64
/// subnets, ~500 per committee a slot is ~64k, with twofold headroom.
const MAX_POOLED_SINGLES: usize = 1 << 17;
/// The longest SSZ list `pack` writes: every attestation over every
/// committee of a slot at full size, with its offset.
const MAX_PACKED_LEN: usize = MAX_ATTESTATIONS_ELECTRA *
    (size_of::<u32>() +
        ATTESTATION_FIXED +
        MAX_COMMITTEES_PER_SLOT * MAX_COMMITTEE_MEMBERS / 8 +
        1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InsertOutcome {
    Inserted,
    Duplicate,
    Stale,
    Full,
    Invalid,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AttestedBlock {
    Ready,
    /// Gossiped & pooled but kept out of fork choice.
    NewerThanVote,
    /// Imported, but the payload the vote names is not yet valid.
    AwaitingPayload,
    Unknown,
}

impl AttestedBlock {
    pub fn is_ready(self) -> bool {
        matches!(self, Self::Ready | Self::NewerThanVote)
    }

    /// A failed committee check. Committees come from the head's shuffling,
    /// which an unknown block may not share.
    fn committee_reject(self, reason: &'static str) -> Feedback {
        if self == Self::Unknown { Feedback::Ignore } else { Feedback::reject(reason) }
    }
}

pub struct PreparedAttestation {
    pub buf: [u8; SINGLE_ATT_SIZE],
    committee_position: usize,
    committee_len: usize,
    data_root: B256,
    attester: u32,
    pub target: VoteTarget,
    pub attested: AttestedBlock,
    /// The head shuffling the committee position was read from.
    shuffling: ShufflingId,
}

impl PreparedAttestation {
    /// `(attester, target epoch)`.
    pub fn dedup_key(&self) -> (u64, Epoch) {
        (self.attester as u64, self.target.target_epoch)
    }
}

#[derive(Clone, Copy)]
pub struct AdmittedAggregate {
    pub committee_index: usize,
    pub data_root: B256,
    coverage: Coverage,
}

pub enum Recorded<'a> {
    /// The attesters whose votes fork choice counts.
    Counted(VoteTarget, &'a [u32]),
    Uncounted,
    /// Held until its block or payload arrives.
    Buffered {
        new_data: bool,
    },
}

/// Checks, pools and packs attestations. Those whose block or payload is not
/// here yet are held until it is.
pub struct AttestationPool {
    seen_attesters: SeenValidators,
    seen_aggregators: SeenValidators,
    seen_aggregates: SeenAggregates,
    root_memo: AttestationRootMemo,
    unknown_root_votes: UnknownRootVotes,
    /// Those of the last aggregate or buffered candidate.
    attesters: Vec<u32>,
    candidates: VoteCandidates<RETAINED_SLOTS>,
    store: CommitteeStore,
    selection: Selection,
    /// Committees of slots below hold their singles collapsed.
    collapse_floor: Slot,
}

impl AttestationPool {
    pub fn new(validator_capacity: usize) -> Self {
        Self {
            seen_attesters: SeenValidators::new(validator_capacity),
            seen_aggregators: SeenValidators::new(validator_capacity),
            seen_aggregates: SeenAggregates::new(),
            root_memo: AttestationRootMemo::default(),
            unknown_root_votes: UnknownRootVotes::new(),
            attesters: Vec::with_capacity(MAX_ATTESTING_INDICES),
            candidates: VoteCandidates::new(),
            store: CommitteeStore::new(
                MAX_COMMITTEE_CANDIDATES,
                MAX_POOLED_AGGREGATES,
                MAX_POOLED_SINGLES,
            ),
            selection: Selection::new(
                MAX_CANDIDATES,
                MAX_COMMITTEE_CANDIDATES,
                MAX_ATTESTATIONS_ELECTRA,
            ),
            collapse_floor: 0,
        }
    }

    /// Spec `is_future_slot` and Deneb's `is_current_or_previous_epoch`
    /// (EIP-7045 widened the window from 32 slots to the whole previous
    /// epoch), both with clock disparity.
    pub fn slot_is_open(clock: &SlotTicker, slot: Slot) -> bool {
        let epoch_open = |epoch: Epoch| {
            clock.is_within_slot_range(
                epoch * SLOTS_PER_EPOCH,
                SLOTS_PER_EPOCH - 1,
                MAXIMUM_GOSSIP_CLOCK_DISPARITY,
            )
        };
        let epoch = slot / SLOTS_PER_EPOCH;
        !clock.is_future_slot(slot, MAXIMUM_GOSSIP_CLOCK_DISPARITY) &&
            (epoch_open(epoch) || epoch_open(epoch + 1))
    }

    pub fn admit(
        &mut self,
        buf: &[u8; SINGLE_ATT_SIZE],
        clock: &SlotTicker,
        spec: &SpecConfig,
    ) -> Result<(), Feedback> {
        let data = SingleAttestationView::data(buf);
        if !Self::slot_is_open(clock, data.slot()) {
            return Err(Feedback::outside_window(clock, data.slot()));
        }
        let attester_index = SingleAttestationView::attester_index(buf);
        self.seen_attesters.admit_at_epoch(clock, data.target_epoch(), attester_index)?;

        // Pre-Gloas single attestations encode the committee in
        // `committee_index`, so `AttestationData.index` must be 0. Gloas widens
        // it to a payload-status bit (`index == 1` ⇒ payload present).
        let is_gloas = spec.gloas_active_at(data.target_epoch());
        if !validate::attestation_index_ok(is_gloas, data.index()) {
            return Err(Feedback::reject("attestation data index"));
        }
        Ok(())
    }

    pub fn prepare(
        &mut self,
        buf: &[u8; SINGLE_ATT_SIZE],
        subnet: u64,
        attested: AttestedBlock,
        committees: &Committees<'_>,
        fork_data_root: &B256,
    ) -> Result<Unverified<PreparedAttestation>, Feedback> {
        let Committees { view, shuffling, shuffling_id } = committees;
        let data = SingleAttestationView::data(buf);
        let attester_index = SingleAttestationView::attester_index(buf) as usize;
        let committee_index = SingleAttestationView::committee_index(buf);
        let committees_per_slot = shuffling.committees_per_slot as u64;
        if committee_index >= committees_per_slot {
            return Err(attested.committee_reject("attestation committee index out of range"));
        }
        if subnet !=
            compute_subnet_for_attestation(committees_per_slot, data.slot(), committee_index)
        {
            return Err(attested.committee_reject("attestation wrong subnet"));
        }
        let committee = shuffling.committee(data.slot(), committee_index as usize);
        let Some(committee_position) = committee.iter().position(|&v| v == attester_index as u32)
        else {
            return Err(attested.committee_reject("attester not in committee"));
        };
        if attester_index >= view.validators.count() {
            return Err(Feedback::reject("attester index out of range"));
        }
        let domain = bls::domain_from_fork_data(bls::DOMAIN_BEACON_ATTESTER, fork_data_root);
        let (data_root, signing_root) = self.root_memo.roots(data.as_bytes(), &domain);

        Ok(Unverified {
            vote: PreparedAttestation {
                buf: *buf,
                committee_position,
                committee_len: committee.len(),
                data_root,
                attester: attester_index as u32,
                target: BlockVote::from(data).target,
                attested,
                shuffling: *shuffling_id,
            },
            pubkey: *view.validators.pubkey_decompressed(attester_index),
            signing_root,
            signature: *SingleAttestationView::signature(buf),
        })
    }

    pub fn has_seen(&self, p: &PreparedAttestation) -> bool {
        self.seen_attesters.contains(p.target.target_epoch, p.attester as usize)
    }

    pub fn record<'a>(
        &mut self,
        p: &'a PreparedAttestation,
        signature: &CheckedSignature,
    ) -> Recorded<'a> {
        let committee_index = SingleAttestationView::committee_index(&p.buf);
        self.seen_attesters.mark(p.target.target_epoch, p.attester as usize);
        if !p.attested.is_ready() {
            let new_data = self.unknown_root_votes.insert(
                SingleAttestationView::data(&p.buf),
                committee_index,
                p.data_root,
                p.committee_len,
                Participants::Single(p.committee_position),
                p.shuffling,
                &signature.into_sig(),
            );
            return Recorded::Buffered { new_data };
        }

        let verified =
            VerifiedSingleAttestation { data_root: p.data_root, signature: signature.into_sig() };
        let outcome =
            self.insert_verified(&p.buf, p.committee_position, p.committee_len, &verified);
        debug_assert!(outcome != InsertOutcome::Invalid);
        outcome.report_full(p.target.attestation_slot, committee_index);
        if p.attested == AttestedBlock::NewerThanVote {
            return Recorded::Uncounted;
        }
        Recorded::Counted(p.target, slice::from_ref(&p.attester))
    }

    pub fn admit_aggregate(
        &mut self,
        parsed: &ParsedAggregateAndProof<'_>,
        clock: &SlotTicker,
        spec: &SpecConfig,
    ) -> Result<AdmittedAggregate, Feedback> {
        // Pre-Gloas requires index 0; Gloas widens it to the payload-status bit
        // (`index < 2`).
        let is_gloas = spec.gloas_active_at(parsed.att_epoch);
        let index_ok = validate::attestation_index_ok(is_gloas, parsed.agg_data_index);
        if !index_ok || parsed.agg_data.target_epoch() != parsed.att_epoch {
            return Err(Feedback::reject("aggregate data index"));
        }
        if !Self::slot_is_open(clock, parsed.agg_slot) {
            return Err(Feedback::outside_window(clock, parsed.agg_slot));
        }
        let aggregator_index = parsed.aggregator_index as u64;
        self.seen_aggregators.admit_at_epoch(clock, parsed.att_epoch, aggregator_index)?;

        if parsed.committee_bits.count_ones() != 1 {
            return Err(Feedback::reject("aggregate committee bits"));
        }
        let committee_index = parsed.committee_bits.trailing_zeros() as usize;

        let data_root = self.root_memo.data_root(parsed.agg_data.as_bytes());
        let coverage = self.seen_aggregates.coverage(
            parsed.agg_slot,
            committee_index as u64,
            data_root,
            parsed.aggregation_bits,
        );
        if coverage == Coverage::BySuperset {
            return Err(Feedback::AlreadySeen);
        }
        Ok(AdmittedAggregate { committee_index, data_root, coverage })
    }

    /// The aggregate's block is known, so a failed committee check rejects.
    pub fn check_aggregate<'a>(
        &mut self,
        parsed: &ParsedAggregateAndProof<'a>,
        admitted: AdmittedAggregate,
        committees: &'a Committees<'a>,
    ) -> Result<AttestedCommittees<'a>, Feedback> {
        let Committees { view, shuffling, .. } = committees;
        if admitted.committee_index >= shuffling.committees_per_slot {
            return Err(Feedback::reject("aggregate committee index out of range"));
        }
        let committee = shuffling.committee(parsed.agg_slot, admitted.committee_index);
        if !committee.contains(&(parsed.aggregator_index as u32)) {
            return Err(Feedback::reject("aggregator not in committee"));
        }
        if merkle::bitlist_len(parsed.aggregation_bits) != committee.len() {
            return Err(Feedback::reject("aggregation bits length is not committee size"));
        }

        let Ok(attested) = AttestedCommittees::new(parsed.aggregate_bytes, shuffling) else {
            return Err(Feedback::reject("aggregate committees invalid"));
        };
        if attested.attesters_into(view.validators.count(), &mut self.attesters).is_err() ||
            self.attesters.is_empty()
        {
            return Err(Feedback::reject("aggregate has no attesters"));
        }

        if !is_aggregator(committee.len(), parsed.selection_proof) {
            return Err(Feedback::reject("aggregator not selected"));
        }
        Ok(attested)
    }

    pub fn record_aggregate(
        &mut self,
        parsed: &ParsedAggregateAndProof<'_>,
        admitted: AdmittedAggregate,
        attested: AttestedBlock,
        committees: &Committees<'_>,
        signature: &Signature,
    ) -> Result<Recorded<'_>, Feedback> {
        self.check_aggregate(parsed, admitted, committees)?;
        let AdmittedAggregate { committee_index, data_root, coverage } = admitted;
        let committee_len = committees.shuffling.committee(parsed.agg_slot, committee_index).len();
        let committee_index = committee_index as u64;
        let (data, bits) = (parsed.agg_data, parsed.aggregation_bits);

        self.seen_aggregates.record(parsed.agg_slot, committee_index, data_root, bits);
        self.seen_aggregators.mark(parsed.att_epoch, parsed.aggregator_index);
        if !attested.is_ready() {
            let new_data = self.unknown_root_votes.insert(
                data,
                committee_index,
                data_root,
                committee_len,
                Participants::Aggregate(bits),
                committees.shuffling_id,
                signature,
            );
            return Ok(Recorded::Buffered { new_data });
        }
        self.insert_verified_aggregate(
            data,
            committee_index,
            data_root,
            committee_len,
            bits,
            signature,
        )
        .report_full(parsed.agg_slot, committee_index);

        // A union-covered aggregate's votes are all already folded; it still
        // relays — union coverage must never gate forwarding.
        if coverage == Coverage::ByUnion || attested == AttestedBlock::NewerThanVote {
            return Ok(Recorded::Uncounted);
        }
        Ok(Recorded::Counted(BlockVote::from(data).target, &self.attesters))
    }

    /// The first buffered candidate from id `from` whose block `is_known`
    /// accepts, with the shuffling its attesters were found in.
    pub fn next_buffered(
        &self,
        from: usize,
        is_known: impl Fn(&B256) -> bool,
    ) -> Option<(usize, AttestationDataView<'_>, ShufflingId)> {
        self.unknown_root_votes.next_with_known_block(from, is_known)
    }

    /// Records candidate `id`'s votes as if they had just arrived, or drops
    /// them without a `ready` block.
    pub fn settle_buffered(
        &mut self,
        id: usize,
        ready: Option<(AttestedBlock, EpochShuffling<'_>)>,
    ) -> Recorded<'_> {
        let Self { candidates, store, unknown_root_votes, attesters, .. } = self;
        let Some((attested, shuffling)) = ready else {
            BeaconStateCounters::UnknownRootVotesDropped.add(unknown_root_votes.close(id));
            return Recorded::Uncounted;
        };
        if !unknown_root_votes.promote_into(id, candidates, store, self.collapse_floor) {
            BeaconStateCounters::AttestationPoolFull.inc();
        }
        let target = unknown_root_votes.attesters_into(id, &shuffling, attesters);
        BeaconStateCounters::UnknownRootVotesPromoted.add(unknown_root_votes.close(id));
        if attested == AttestedBlock::NewerThanVote {
            return Recorded::Uncounted;
        }
        Recorded::Counted(target, attesters)
    }

    pub fn on_slot(&mut self, slot: Slot) {
        let floor = slot.saturating_sub(1);
        self.prune_before((slot / SLOTS_PER_EPOCH).saturating_sub(1) * SLOTS_PER_EPOCH);
        // Block `slot` packs slot `slot - 1` member by member; older singles
        // only as their committee's sum.
        self.collapse_before(floor);
        self.unknown_root_votes.on_slot(slot);
        self.seen_aggregates.prune_before(floor);
        self.root_memo.prune_before(floor);
    }

    #[timed]
    fn insert_verified(
        &mut self,
        att: &[u8; SINGLE_ATT_SIZE],
        committee_position: usize,
        committee_len: usize,
        verified: &VerifiedSingleAttestation,
    ) -> InsertOutcome {
        let participants =
            match CommitteeBits::new(Participants::Single(committee_position), committee_len) {
                Ok(participants) => participants,
                Err(outcome) => return outcome,
            };
        self.insert(
            SingleAttestationView::data(att),
            SingleAttestationView::committee_index(att),
            verified.data_root,
            committee_len,
            participants,
            &verified.signature,
        )
    }

    #[timed]
    fn insert_verified_aggregate(
        &mut self,
        data: AttestationDataView,
        committee_index: u64,
        data_root: B256,
        committee_len: usize,
        aggregation_bits: &[u8],
        signature: &Signature,
    ) -> InsertOutcome {
        let participants =
            match CommitteeBits::new(Participants::Aggregate(aggregation_bits), committee_len) {
                Ok(participants) => participants,
                Err(outcome) => return outcome,
            };
        if let Some((outside, without_single)) =
            self.against_singles(data.slot(), committee_index, data_root, &participants)
        {
            BeaconStateCounters::SinglesOutsideAggregate.add(u64::from(outside));
            BeaconStateCounters::AggregateVotesWithoutSingle.add(u64::from(without_single));
        }
        self.insert(data, committee_index, data_root, committee_len, participants, signature)
    }

    /// Our singles the aggregate lacks, and its votes we hold no single for;
    /// `None` unless we hold a single of its committee.
    fn against_singles(
        &self,
        slot: Slot,
        committee_index: u64,
        data_root: B256,
        participants: &CommitteeBits,
    ) -> Option<(u32, u32)> {
        let index = committee_index as usize;
        let id = self.candidates.find(slot, data_root)?;
        if !self.candidates[id].is_open(index) {
            return None;
        }
        let singles = self.store.singles(CommitteeId::new(id, index));
        (!singles.is_empty()).then(|| {
            (singles.difference(participants).count(), participants.difference(singles).count())
        })
    }

    fn insert(
        &mut self,
        data: AttestationDataView,
        committee_index: u64,
        data_root: B256,
        committee_len: usize,
        participants: CommitteeBits,
        signature: &Signature,
    ) -> InsertOutcome {
        debug_assert!(signature.subgroup_check());
        debug_assert!(committee_index < MAX_COMMITTEES_PER_SLOT as u64);
        let collapsed = data.slot() < self.collapse_floor;
        match self.candidates.committee(
            &mut self.store,
            data,
            data_root,
            committee_index as usize,
            committee_len,
            collapsed,
        ) {
            Ok(committee) => self.store.insert(committee, participants, signature),
            Err(outcome) => outcome,
        }
    }

    /// Fills `out` with the SSZ list of up to `MAX_ATTESTATIONS_ELECTRA`
    /// attestations that pay the proposer most; `out` grows once, to
    /// [`MAX_PACKED_LEN`], and is reused after. `weigh` fills each committee
    /// member's reward for the flags its vote candidate still earns, zero
    /// where the block may not include it.
    #[timed]
    pub fn pack(
        &mut self,
        mut weigh: impl FnMut(AttestationDataView, u64, &mut [u64]),
        out: &mut Vec<u8>,
    ) {
        let Self { candidates, store, selection, .. } = self;
        selection.clear();
        let mut weights = [0u64; MAX_COMMITTEE_MEMBERS];
        // Newest first, as the selection breaks ties by push order.
        for id in candidates.retained_ids() {
            let candidate = &candidates[id];
            selection.push_candidate(id as u32);
            for index in candidate.committees() {
                let weights = &mut weights[..store.committee_len(CommitteeId::new(id, index))];
                weigh(candidate.data(), index as u64, weights);
                selection.push_committee(store, index as u32, weights);
            }
        }
        selection.select(MAX_ATTESTATIONS_ELECTRA, store, |id, index, weights| {
            weigh(candidates[id as usize].data(), index as u64, weights)
        });

        let attestations = selection.attestations().map(|(id, committees)| PooledAggregate {
            id: id as usize,
            candidate: &candidates[id as usize],
            store,
            committees,
        });
        write_ssz_list(attestations, out);
    }

    #[timed]
    pub fn aggregate(
        &self,
        slot: Slot,
        committee_index: u64,
        data_root: B256,
    ) -> Option<PooledAggregate<'_, [CommitteeAttestation; 1]>> {
        let id = self.candidates.find(slot, data_root)?;
        let index = committee_index as usize;
        if index >= MAX_COMMITTEES_PER_SLOT || !self.candidates[id].is_open(index) {
            return None;
        }

        let committee =
            CommitteeAttestation::best_aggregate(&self.store, CommitteeId::new(id, index))?;
        Some(PooledAggregate {
            id,
            candidate: &self.candidates[id],
            store: &self.store,
            committees: [committee],
        })
    }

    #[cfg(test)]
    pub fn aggregate_ssz(
        &self,
        slot: Slot,
        committee_index: u64,
        data_root: B256,
    ) -> Option<Vec<u8>> {
        let aggregate = self.aggregate(slot, committee_index, data_root)?;
        let mut out = vec![0u8; aggregate.ssz_len()];
        aggregate.write_ssz(&mut out).then_some(out)
    }

    #[timed]
    fn prune_before(&mut self, floor: Slot) {
        self.candidates.prune_before(floor, |committee| self.store.close(committee));
    }

    /// Collapses the singles of slots below `floor` into their committees'
    /// sums: blocks still include them, but no longer member by member.
    #[timed]
    fn collapse_before(&mut self, floor: Slot) {
        let Self { candidates, store, collapse_floor, .. } = self;
        let retained = floor.saturating_sub(RETAINED_SLOTS as Slot);
        for slot in (*collapse_floor).max(retained)..floor {
            for committee in candidates.committees_of(slot) {
                store.collapse(committee);
            }
        }
        *collapse_floor = (*collapse_floor).max(floor);
    }
}

impl InsertOutcome {
    fn report_full(self, slot: Slot, committee: u64) {
        if self == Self::Full {
            BeaconStateCounters::AttestationPoolFull.inc();
            silver_log::debug!(slot, committee, "attestation pool full");
        }
    }
}

pub fn is_aggregator(committee_len: usize, selection_proof: &[u8; 96]) -> bool {
    const TARGET_AGGREGATORS_PER_COMMITTEE: u64 = 16;
    let modulo = (committee_len as u64 / TARGET_AGGREGATORS_PER_COMMITTEE).max(1);
    let h = merkle::sha256(selection_proof);
    u64::from_le_bytes(h[0..8].try_into().unwrap()) % modulo == 0
}

/// One on-chain `Attestation` over committees of one vote candidate.
pub struct PooledAggregate<'a, P> {
    id: usize,
    candidate: &'a VoteCandidate,
    store: &'a CommitteeStore,
    /// Ascending by committee index.
    committees: P,
}

impl<P: AsRef<[CommitteeAttestation]>> PooledAggregate<'_, P> {
    fn committee_id(&self, committee: &CommitteeAttestation) -> CommitteeId {
        CommitteeId::new(self.id, committee.committee as usize)
    }

    pub fn ssz_len(&self) -> usize {
        let committee_members: usize = self
            .committees
            .as_ref()
            .iter()
            .map(|committee| self.store.committee_len(self.committee_id(committee)))
            .sum();
        ATTESTATION_FIXED + committee_members / 8 + 1
    }

    /// `out` is exactly [`Self::ssz_len`] bytes and need not be zeroed.
    /// Returns `false`, with `out` holding no attestation, when the
    /// signature is not verifiable.
    #[timed]
    #[must_use]
    pub fn write_ssz(&self, out: &mut [u8]) -> bool {
        debug_assert_eq!(out.len(), self.ssz_len());
        let (fixed, bits) = out.split_at_mut(ATTESTATION_FIXED);
        bits.fill(0);
        let mut signature = SignatureSum::default();
        let mut committee_bits = 0u64;
        let mut committee_members = 0;
        for committee in self.committees.as_ref() {
            let id = self.committee_id(committee);
            debug_assert!(committee_bits >> committee.committee == 0, "ascending committees");
            self.store.write_attestation(id, *committee, bits, committee_members, &mut signature);
            committee_bits |= 1 << committee.committee;
            committee_members += self.store.committee_len(id);
        }
        bits[committee_members / 8] |= 1 << (committee_members % 8);
        let Some(signature) = verifiable_signature_bytes(&signature.finish()) else {
            return false;
        };

        fixed[0..4].copy_from_slice(&(ATTESTATION_FIXED as u32).to_le_bytes());
        fixed[4..132].copy_from_slice(self.candidate.data().as_bytes());
        fixed[132..228].copy_from_slice(&signature);
        fixed[228..].copy_from_slice(&committee_bits.to_le_bytes()[..COMMITTEE_BITS_SIZE]);
        true
    }
}

/// Writes `attestations` as an SSZ list: their offsets, then each in turn.
/// One whose signature is not verifiable is left out.
fn write_ssz_list<'a, P: AsRef<[CommitteeAttestation]>>(
    attestations: impl ExactSizeIterator<Item = PooledAggregate<'a, P>>,
    out: &mut Vec<u8>,
) {
    let offset_len = size_of::<u32>();
    let offsets_len = attestations.len() * offset_len;
    out.clear();
    out.reserve(MAX_PACKED_LEN);
    out.resize(offsets_len, 0);
    let mut written = 0;
    for attestation in attestations {
        let start = out.len();
        out.resize(start + attestation.ssz_len(), 0);
        if !attestation.write_ssz(&mut out[start..]) {
            silver_log::warn!(
                slot = attestation.candidate.data().slot(),
                "attestation signers' keys sum to zero; left out"
            );
            out.truncate(start);
            continue;
        }
        out[written * offset_len..][..offset_len].copy_from_slice(&(start as u32).to_le_bytes());
        written += 1;
    }

    let unused = offsets_len - written * offset_len;
    if unused > 0 {
        out.drain(written * offset_len..offsets_len);
        for offset in out[..written * offset_len].as_chunks_mut().0 {
            *offset = (u32::from_le_bytes(*offset) - unused as u32).to_le_bytes();
        }
    }
}

#[cfg(test)]
mod tests {
    use blst::{BLST_ERROR, min_pk::AggregateSignature};
    use silver_beacon_state_data::{Immutable, bls};
    use silver_common::ssz_view::{AttestationView, bitvector_word};

    use super::{
        vote_candidates::{MAX_SLOT_CANDIDATES, RETAINED_SLOTS},
        *,
    };
    use crate::{merkle, ssz_hash, test_signing};

    impl AttestationPool {
        pub fn pool_single(
            &mut self,
            buf: &[u8; SINGLE_ATT_SIZE],
            committee_position: usize,
            committee_len: usize,
            verified: &VerifiedSingleAttestation,
        ) {
            self.insert_verified(buf, committee_position, committee_len, verified);
        }

        pub fn has_seen_attester(&self, target_epoch: Epoch, validator: usize) -> bool {
            self.seen_attesters.contains(target_epoch, validator)
        }

        pub fn has_seen_aggregator(&self, target_epoch: Epoch, validator: usize) -> bool {
            self.seen_aggregators.contains(target_epoch, validator)
        }

        pub fn root_memo(&mut self) -> &mut AttestationRootMemo {
            &mut self.root_memo
        }
    }

    const SLOT: u64 = 3;

    fn verified_single(sk_idx: usize) -> ([u8; SINGLE_ATT_SIZE], VerifiedSingleAttestation) {
        single_with(sk_idx, |_| {})
    }

    fn single_with(
        sk_idx: usize,
        mutate: impl FnOnce(&mut [u8; SINGLE_ATT_SIZE]),
    ) -> ([u8; SINGLE_ATT_SIZE], VerifiedSingleAttestation) {
        let imm = Immutable::default();
        let mut buf = test_signing::sign_single_attestation(
            sk_idx,
            sk_idx as u64,
            0,
            SLOT,
            [0xAB; 32],
            0,
            [0xAB; 32],
            &imm,
        );
        mutate(&mut buf);
        test_signing::resign_single_attestation(sk_idx, &mut buf, &imm);
        let verified = VerifiedSingleAttestation {
            data_root: ssz_hash::hash_attestation_data(
                SingleAttestationView::data(&buf).as_bytes(),
            ),
            signature: Signature::from_bytes(SingleAttestationView::signature(&buf)).unwrap(),
        };
        (buf, verified)
    }

    /// The message the attesters signed: same domain derivation the seeded
    /// tile resolves (zero fork version, zero gvr).
    fn signing_root(buf: &[u8; SINGLE_ATT_SIZE]) -> B256 {
        let data_root =
            ssz_hash::hash_attestation_data(SingleAttestationView::data(buf).as_bytes());
        let domain = bls::compute_domain(bls::DOMAIN_BEACON_ATTESTER, [0; 4], &[0u8; 32]);
        bls::compute_signing_root(&data_root, &domain)
    }

    #[test]
    fn two_singles_aggregate_to_two_bits_and_verifying_signature() {
        let mut pool = AttestationPool::new(0);
        let (a, va) = verified_single(0);
        let (b, vb) = verified_single(1);
        assert_eq!(pool.insert_verified(&a, 1, 4, &va), InsertOutcome::Inserted);
        assert_eq!(pool.insert_verified(&b, 3, 4, &vb), InsertOutcome::Inserted);

        let out = pool.aggregate_ssz(SLOT, 0, va.data_root).unwrap();

        assert_eq!(&out[0..4], &(ATTESTATION_FIXED as u32).to_le_bytes());
        assert_eq!(
            AttestationView::data(&out).as_bytes(),
            SingleAttestationView::data(&a).as_bytes()
        );
        assert_eq!(bitvector_word(AttestationView::committee_bits(&out)), 1);
        // committee members 1 and 3 set, terminator at bit 4.
        assert_eq!(AttestationView::aggregation_bits(&out), &[0b0001_1010]);

        let sig = Signature::from_bytes(AttestationView::signature(&out)).unwrap();
        let msg = signing_root(&a);
        let pks = [&test_signing::pubkey_pk(0), &test_signing::pubkey_pk(1)];
        assert_eq!(sig.fast_aggregate_verify(true, &msg, bls::DST, &pks), BLST_ERROR::BLST_SUCCESS);
        // No longer either single signer's signature.
        assert_ne!(
            sig.fast_aggregate_verify(true, &msg, bls::DST, &pks[..1]),
            BLST_ERROR::BLST_SUCCESS
        );
    }

    #[test]
    fn insertion_order_does_not_change_serialized_aggregate() {
        let (a, va) = verified_single(0);
        let (b, vb) = verified_single(1);

        let mut fwd = AttestationPool::new(0);
        assert_eq!(fwd.insert_verified(&a, 0, 5, &va), InsertOutcome::Inserted);
        assert_eq!(fwd.insert_verified(&b, 4, 5, &vb), InsertOutcome::Inserted);

        let mut rev = AttestationPool::new(0);
        assert_eq!(rev.insert_verified(&b, 4, 5, &vb), InsertOutcome::Inserted);
        assert_eq!(rev.insert_verified(&a, 0, 5, &va), InsertOutcome::Inserted);

        assert_eq!(
            fwd.aggregate_ssz(SLOT, 0, va.data_root).unwrap(),
            rev.aggregate_ssz(SLOT, 0, va.data_root).unwrap()
        );
    }

    #[test]
    fn same_member_twice_is_duplicate_and_leaves_signature_unchanged() {
        let mut pool = AttestationPool::new(0);
        let (a, va) = verified_single(0);
        let (b, vb) = verified_single(1);
        assert_eq!(pool.insert_verified(&a, 1, 4, &va), InsertOutcome::Inserted);
        assert_eq!(pool.insert_verified(&b, 2, 4, &vb), InsertOutcome::Inserted);
        let before = pool.aggregate_ssz(SLOT, 0, va.data_root).unwrap();

        assert_eq!(pool.insert_verified(&a, 1, 4, &va), InsertOutcome::Duplicate);
        assert_eq!(pool.aggregate_ssz(SLOT, 0, va.data_root).unwrap(), before);
    }

    #[test]
    fn equal_data_different_committee_index_stays_separate() {
        let mut pool = AttestationPool::new(0);
        let (a, va) = verified_single(0);
        // committee_index lives outside AttestationData → same data_root.
        let (b, vb) = single_with(1, |buf| buf[0..8].copy_from_slice(&1u64.to_le_bytes()));
        assert_eq!(va.data_root, vb.data_root);

        assert_eq!(pool.insert_verified(&a, 0, 4, &va), InsertOutcome::Inserted);
        assert_eq!(pool.insert_verified(&b, 0, 4, &vb), InsertOutcome::Inserted);

        let out_a = pool.aggregate_ssz(SLOT, 0, va.data_root).unwrap();
        let out_b = pool.aggregate_ssz(SLOT, 1, vb.data_root).unwrap();
        assert_eq!(AttestationView::aggregation_bits(&out_a), &[0b0001_0001]);
        assert_eq!(AttestationView::aggregation_bits(&out_b), &[0b0001_0001]);
        assert_eq!(bitvector_word(AttestationView::committee_bits(&out_b)), 2);
    }

    #[test]
    fn different_attestation_data_stays_separate() {
        let mutators: [fn(&mut [u8; SINGLE_ATT_SIZE]); 4] = [
            |buf| buf[32] ^= 1,  // beacon_block_root
            |buf| buf[64] = 1,   // source.epoch
            |buf| buf[112] ^= 1, // target.root
            |buf| buf[24] = 1,   // Gloas payload-status index
        ];
        for mutate in mutators {
            let mut pool = AttestationPool::new(0);
            let (a, va) = verified_single(0);
            let (b, vb) = single_with(1, mutate);
            assert_ne!(va.data_root, vb.data_root);

            assert_eq!(pool.insert_verified(&a, 0, 4, &va), InsertOutcome::Inserted);
            assert_eq!(pool.insert_verified(&b, 1, 4, &vb), InsertOutcome::Inserted);

            let out_a = pool.aggregate_ssz(SLOT, 0, va.data_root).unwrap();
            let out_b = pool.aggregate_ssz(SLOT, 0, vb.data_root).unwrap();
            assert_eq!(AttestationView::aggregation_bits(&out_a), &[0b0001_0001]);
            assert_eq!(AttestationView::aggregation_bits(&out_b), &[0b0001_0010]);
        }
    }

    #[test]
    fn out_of_range_position_and_len_mismatch_error_without_mutation() {
        let mut pool = AttestationPool::new(0);
        let (a, va) = verified_single(0);
        let (b, vb) = verified_single(1);
        assert_eq!(pool.insert_verified(&a, 0, 4, &va), InsertOutcome::Inserted);
        let before = pool.aggregate_ssz(SLOT, 0, va.data_root).unwrap();

        assert_eq!(pool.insert_verified(&b, 4, 4, &vb), InsertOutcome::Invalid);
        assert_eq!(pool.insert_verified(&b, 1, 5, &vb), InsertOutcome::Invalid);
        assert_eq!(pool.aggregate_ssz(SLOT, 0, va.data_root).unwrap(), before);

        let mut fresh = AttestationPool::new(0);
        assert_eq!(fresh.insert_verified(&b, 9, 4, &vb), InsertOutcome::Invalid);
        assert_eq!(fresh.aggregate_ssz(SLOT, 0, vb.data_root), None);
    }

    #[test]
    fn bitlist_terminator_crosses_byte_boundaries() {
        let cases: [(usize, usize, &[u8]); 6] = [
            (7, 6, &[0b1100_0000]), // ceil(8/8)=1 byte; term bit 7
            (7, 0, &[0b1000_0001]),
            (8, 7, &[0b1000_0000, 0b0000_0001]), // term overflows to byte1 bit0
            (8, 0, &[0b0000_0001, 0b0000_0001]),
            (9, 8, &[0b0000_0000, 0b0000_0011]), // participant+term share byte1
            (9, 0, &[0b0000_0001, 0b0000_0010]),
        ];
        for (len, pos, expect) in cases {
            let mut pool = AttestationPool::new(0);
            let (a, va) = verified_single(0);
            assert_eq!(pool.insert_verified(&a, pos, len, &va), InsertOutcome::Inserted);

            let out = pool.aggregate_ssz(SLOT, 0, va.data_root).unwrap();
            let bits = AttestationView::aggregation_bits(&out);
            assert_eq!(bits, expect);
            assert_eq!(out.len(), ATTESTATION_FIXED + expect.len());
            // Closes the loop with the production bitlist reader — the
            // terminator can never read as an attester.
            assert_eq!(merkle::bitlist_len(bits), len);
        }
    }

    fn bitlist(members: &[usize], committee_len: usize) -> Vec<u8> {
        let mut bits = vec![0u8; committee_len / 8 + 1];
        for &member in members.iter().chain([&committee_len]) {
            bits[member / 8] |= 1 << (member % 8);
        }
        bits
    }

    /// The aggregate of `signers`' singles, at the committee members given.
    fn insert_aggregate(
        pool: &mut AttestationPool,
        signers: &[(usize, usize)],
        committee_len: usize,
    ) -> InsertOutcome {
        let singles: Vec<_> = signers.iter().map(|&(sk_idx, _)| verified_single(sk_idx)).collect();
        let signatures: Vec<_> = singles.iter().map(|(_, verified)| &verified.signature).collect();
        let signature = AggregateSignature::aggregate(&signatures, false).unwrap().to_signature();
        let members: Vec<_> = signers.iter().map(|&(_, member)| member).collect();
        let (single, verified) = &singles[0];
        pool.insert_verified_aggregate(
            SingleAttestationView::data(single),
            0,
            verified.data_root,
            committee_len,
            &bitlist(&members, committee_len),
            &signature,
        )
    }

    fn assert_signed_by(attestation: &[u8], sk_indices: &[usize]) {
        let (single, _) = verified_single(0);
        let sig = Signature::from_bytes(AttestationView::signature(attestation)).unwrap();
        let pks: Vec<_> = sk_indices.iter().map(|&i| test_signing::pubkey_pk(i)).collect();
        let pks: Vec<_> = pks.iter().collect();
        assert_eq!(
            sig.fast_aggregate_verify(true, &signing_root(&single), bls::DST, &pks),
            BLST_ERROR::BLST_SUCCESS
        );
    }

    /// The signers of a one-committee attestation, by committee member,
    /// where each test signer's key index is its committee member index.
    fn signers(attestation: &[u8], committee_len: usize) -> Vec<usize> {
        let bits = AttestationView::aggregation_bits(attestation);
        (0..committee_len).filter(|&member| bits[member / 8] & (1 << (member % 8)) != 0).collect()
    }

    #[test]
    fn aggregates_overlapping_the_singles_pack_in_later_attestations() {
        let mut pool = AttestationPool::new(0);
        assert_eq!(insert_aggregate(&mut pool, &[(1, 1)], 5), InsertOutcome::Inserted);
        for aggregate in [[(0, 0), (1, 1)], [(1, 1), (2, 2)], [(1, 1), (3, 3)]] {
            assert_eq!(insert_aggregate(&mut pool, &aggregate, 5), InsertOutcome::Inserted);
        }

        let attestations = packed(&mut pool, weigh_all_alike);

        assert_eq!(attestations.len(), 3);
        let mut covered: Vec<_> = attestations.iter().flat_map(|a| signers(a, 5)).collect();
        covered.sort_unstable();
        covered.dedup();
        assert_eq!(covered, [0, 1, 2, 3]);
        for attestation in &attestations {
            assert_signed_by(attestation, &signers(attestation, 5));
        }
    }

    #[test]
    fn singles_and_a_disjoint_aggregate_share_one_attestation() {
        let mut pool = AttestationPool::new(0);
        let data_root = verified_single(0).1.data_root;
        for sk_idx in 0..6 {
            assert_eq!(
                insert_aggregate(&mut pool, &[(sk_idx, sk_idx)], 8),
                InsertOutcome::Inserted
            );
        }
        assert_eq!(insert_aggregate(&mut pool, &[(6, 6), (7, 7)], 8), InsertOutcome::Inserted);

        let combined = pool.aggregate_ssz(SLOT, 0, data_root).unwrap();

        assert_eq!(AttestationView::aggregation_bits(&combined), &[0b1111_1111, 0b0000_0001]);
        assert_signed_by(&combined, &[0, 1, 2, 3, 4, 5, 6, 7]);
    }

    #[test]
    fn covered_aggregates_are_duplicates_and_a_covering_one_replaces_them() {
        let mut pool = AttestationPool::new(0);
        let data_root = verified_single(0).1.data_root;
        assert_eq!(insert_aggregate(&mut pool, &[(0, 0)], 4), InsertOutcome::Inserted);
        assert_eq!(insert_aggregate(&mut pool, &[(0, 0), (1, 1)], 4), InsertOutcome::Inserted);
        assert_eq!(insert_aggregate(&mut pool, &[(0, 0), (1, 1)], 4), InsertOutcome::Duplicate);
        assert_eq!(insert_aggregate(&mut pool, &[(1, 1)], 4), InsertOutcome::Inserted);
        assert_eq!(insert_aggregate(&mut pool, &[(0, 0), (1, 1)], 4), InsertOutcome::Duplicate);

        let covering = [(1, 1), (2, 2), (3, 3)];
        assert_eq!(insert_aggregate(&mut pool, &covering, 4), InsertOutcome::Inserted);
        let committee = CommitteeId::new(pool.candidates.find(SLOT, data_root).unwrap(), 0);
        assert_eq!(pool.store.aggregate_count(committee), 1);

        let best = pool.aggregate_ssz(SLOT, 0, data_root).unwrap();
        assert_eq!(AttestationView::aggregation_bits(&best), &[0b0001_1111]);
        assert_signed_by(&best, &[0, 1, 2, 3]);
    }

    /// Singles `singles` beside the aggregate of committee members 0 to 3,
    /// in a committee of 8.
    fn singles_beside_an_aggregate(singles: &[usize]) -> Vec<u8> {
        let mut pool = AttestationPool::new(0);
        let data_root = verified_single(0).1.data_root;
        for &member in singles {
            assert_eq!(
                insert_aggregate(&mut pool, &[(member, member)], 8),
                InsertOutcome::Inserted
            );
        }
        let aggregate = [(0, 0), (1, 1), (2, 2), (3, 3)];
        assert_eq!(insert_aggregate(&mut pool, &aggregate, 8), InsertOutcome::Inserted);
        pool.aggregate_ssz(SLOT, 0, data_root).unwrap()
    }

    #[test]
    fn singles_the_aggregate_misses_are_added_one_by_one() {
        let attestation = singles_beside_an_aggregate(&[0, 5]);

        assert_eq!(AttestationView::aggregation_bits(&attestation), &[0b0010_1111, 0b0000_0001]);
        assert_signed_by(&attestation, &[0, 1, 2, 3, 5]);
    }

    #[test]
    fn singles_the_aggregate_holds_are_subtracted_from_their_sum() {
        let attestation = singles_beside_an_aggregate(&[0, 4, 5, 6, 7]);

        assert_eq!(AttestationView::aggregation_bits(&attestation), &[0b1111_1111, 0b0000_0001]);
        assert_signed_by(&attestation, &[0, 1, 2, 3, 4, 5, 6, 7]);
    }

    /// Singles at `members` of a committee of 8, collapsed.
    fn collapsed_singles(members: &[usize]) -> (AttestationPool, B256) {
        let mut pool = AttestationPool::new(0);
        for &member in members {
            assert_eq!(
                insert_aggregate(&mut pool, &[(member, member)], 8),
                InsertOutcome::Inserted
            );
        }
        pool.collapse_before(SLOT + 1);
        assert_eq!(pool.store.pooled_singles(), 0, "the slab holds no collapsed single");
        (pool, verified_single(0).1.data_root)
    }

    /// Collapsed singles cannot be split around an overlapping aggregate:
    /// the heavier of the two is packed.
    #[test]
    fn collapsed_singles_pack_whole_or_not_beside_an_overlapping_aggregate() {
        let (mut pool, data_root) = collapsed_singles(&[0, 4, 5, 6, 7]);
        let aggregate = [(0, 0), (1, 1), (2, 2), (3, 3)];
        assert_eq!(insert_aggregate(&mut pool, &aggregate, 8), InsertOutcome::Inserted);

        let best = pool.aggregate_ssz(SLOT, 0, data_root).unwrap();
        assert_eq!(AttestationView::aggregation_bits(&best), &[0b1111_0001, 0b0000_0001]);
        assert_signed_by(&best, &[0, 4, 5, 6, 7]);

        let (mut pool, data_root) = collapsed_singles(&[0, 4]);
        assert_eq!(insert_aggregate(&mut pool, &aggregate, 8), InsertOutcome::Inserted);
        let best = pool.aggregate_ssz(SLOT, 0, data_root).unwrap();
        assert_eq!(AttestationView::aggregation_bits(&best), &[0b0000_1111, 0b0000_0001]);
        assert_signed_by(&best, &[0, 1, 2, 3]);
    }

    #[test]
    fn collapsed_singles_share_an_attestation_with_a_disjoint_aggregate() {
        let (mut pool, data_root) = collapsed_singles(&[0, 4, 5]);
        assert_eq!(insert_aggregate(&mut pool, &[(6, 6), (7, 7)], 8), InsertOutcome::Inserted);

        let combined = pool.aggregate_ssz(SLOT, 0, data_root).unwrap();
        assert_eq!(AttestationView::aggregation_bits(&combined), &[0b1111_0001, 0b0000_0001]);
        assert_signed_by(&combined, &[0, 4, 5, 6, 7]);
    }

    /// A late single joins its collapsed committee's sum, and a committee
    /// first seen below the collapse floor starts collapsed.
    #[test]
    fn late_singles_below_the_collapse_floor_join_the_sum() {
        let (mut pool, data_root) = collapsed_singles(&[0, 1]);
        assert_eq!(insert_aggregate(&mut pool, &[(2, 2)], 8), InsertOutcome::Inserted);
        let (other, verified) =
            single_with(3, |buf| buf[0..8].copy_from_slice(&1u64.to_le_bytes()));
        assert_eq!(pool.insert_verified(&other, 3, 8, &verified), InsertOutcome::Inserted);
        assert_eq!(pool.store.pooled_singles(), 0);

        let late = pool.aggregate_ssz(SLOT, 0, data_root).unwrap();
        assert_eq!(AttestationView::aggregation_bits(&late), &[0b0000_0111, 0b0000_0001]);
        assert_signed_by(&late, &[0, 1, 2]);
        let first_seen = pool.aggregate_ssz(SLOT, 1, data_root).unwrap();
        assert_eq!(AttestationView::aggregation_bits(&first_seen), &[0b0000_1000, 0b0000_0001]);
    }

    #[test]
    fn aggregates_are_compared_with_the_singles_held() {
        let mut pool = AttestationPool::new(0);
        let data_root = verified_single(0).1.data_root;
        let bits = |members: &[usize]| CommitteeBits::from_participants(&bitlist(members, 8), 8);
        assert_eq!(pool.against_singles(SLOT, 0, data_root, &bits(&[0, 1])), None, "no committee");
        assert_eq!(insert_aggregate(&mut pool, &[(0, 0), (1, 1)], 8), InsertOutcome::Inserted);
        assert_eq!(pool.against_singles(SLOT, 0, data_root, &bits(&[0, 1])), None, "no singles");

        for member in [1, 4, 5] {
            assert_eq!(
                insert_aggregate(&mut pool, &[(member, member)], 8),
                InsertOutcome::Inserted
            );
        }
        let aggregate = bits(&[1, 2, 3]);
        assert_eq!(pool.against_singles(SLOT, 0, data_root, &aggregate), Some((2, 2)));
    }

    #[test]
    fn aggregate_bits_not_sized_to_the_committee_are_invalid() {
        let mut pool = AttestationPool::new(0);
        let (single, verified) = verified_single(0);
        let mut insert = |bits: &[u8], committee_len| {
            pool.insert_verified_aggregate(
                SingleAttestationView::data(&single),
                0,
                verified.data_root,
                committee_len,
                bits,
                &verified.signature,
            )
        };
        assert_eq!(insert(&bitlist(&[0], 5), 4), InsertOutcome::Invalid);
        assert_eq!(insert(&[0b0001_0001, 0], 4), InsertOutcome::Invalid);
        assert_eq!(insert(&bitlist(&[0], 4), 4), InsertOutcome::Inserted);
        assert_eq!(insert(&bitlist(&[1], 5), 5), InsertOutcome::Invalid);
    }

    /// The attestations `pack` writes, split out of their SSZ list.
    fn packed(
        pool: &mut AttestationPool,
        weigh: impl FnMut(AttestationDataView, u64, &mut [u64]),
    ) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        pool.pack(weigh, &mut out);
        if out.is_empty() {
            return Vec::new();
        }
        let first = u32::from_le_bytes(out[..4].try_into().unwrap()) as usize;
        let mut offsets: Vec<_> = out[..first]
            .as_chunks()
            .0
            .iter()
            .map(|offset| u32::from_le_bytes(*offset) as usize)
            .collect();
        offsets.push(out.len());
        offsets.windows(2).map(|w| out[w[0]..w[1]].to_vec()).collect()
    }

    fn weigh_all_alike(_: AttestationDataView, _: u64, weights: &mut [u64]) {
        weights.fill(1);
    }

    fn at_slot(slot: Slot, sk_idx: usize) -> ([u8; SINGLE_ATT_SIZE], VerifiedSingleAttestation) {
        single_with(sk_idx, |buf| buf[16..24].copy_from_slice(&slot.to_le_bytes()))
    }

    #[test]
    fn pack_joins_the_committees_of_one_data() {
        let mut pool = AttestationPool::new(0);
        let (a, va) = verified_single(0);
        let (b, vb) = single_with(1, |buf| buf[0..8].copy_from_slice(&1u64.to_le_bytes()));
        assert_eq!(pool.insert_verified(&a, 4, 5, &va), InsertOutcome::Inserted);
        assert_eq!(pool.insert_verified(&b, 0, 4, &vb), InsertOutcome::Inserted);

        let [attestation] = &packed(&mut pool, weigh_all_alike)[..] else {
            panic!("one attestation")
        };

        assert_eq!(
            AttestationView::data(attestation).as_bytes(),
            SingleAttestationView::data(&a).as_bytes()
        );
        assert_eq!(bitvector_word(AttestationView::committee_bits(attestation)), 0b11);
        // Committee 0's bit 4, committee 1's bit 0 at 5, terminator at 9.
        assert_eq!(AttestationView::aggregation_bits(attestation), &[0b0011_0000, 0b0000_0010]);
        assert_signed_by(attestation, &[0, 1]);
    }

    #[test]
    fn singles_of_inverse_keys_never_pack_as_an_infinite_signature() {
        let mut pool = AttestationPool::new(0);
        let (a, va) = verified_single(0);
        let inverse = VerifiedSingleAttestation {
            data_root: va.data_root,
            signature: test_signing::negated(&va.signature),
        };
        assert_eq!(pool.insert_verified(&a, 0, 4, &va), InsertOutcome::Inserted);
        assert_eq!(pool.insert_verified(&a, 1, 4, &inverse), InsertOutcome::Inserted);

        let attestations = packed(&mut pool, weigh_all_alike);

        for attestation in &attestations {
            assert_ne!(AttestationView::signature(attestation), &bls::G2_POINT_AT_INFINITY);
        }
    }

    #[test]
    fn pack_leaves_out_only_the_attestation_of_inverse_keys() {
        let mut pool = AttestationPool::new(0);
        let (a, va) = verified_single(0);
        let inverse = VerifiedSingleAttestation {
            data_root: va.data_root,
            signature: test_signing::negated(&va.signature),
        };
        let (b, vb) = at_slot(SLOT - 1, 1);
        assert_eq!(pool.insert_verified(&a, 0, 4, &va), InsertOutcome::Inserted);
        assert_eq!(pool.insert_verified(&a, 1, 4, &inverse), InsertOutcome::Inserted);
        assert_eq!(pool.insert_verified(&b, 2, 4, &vb), InsertOutcome::Inserted);

        let [attestation] = &packed(&mut pool, weigh_all_alike)[..] else {
            panic!("one attestation")
        };

        assert_eq!(
            AttestationView::data(attestation).as_bytes(),
            SingleAttestationView::data(&b).as_bytes()
        );
        let signature = Signature::from_bytes(AttestationView::signature(attestation)).unwrap();
        assert_eq!(
            signature.verify(
                true,
                &signing_root(&b),
                bls::DST,
                &[],
                &test_signing::pubkey_pk(1),
                false
            ),
            BLST_ERROR::BLST_SUCCESS
        );
        assert_eq!(pool.aggregate_ssz(SLOT, 0, va.data_root), None);
    }

    #[test]
    fn pack_chooses_by_reward_then_newest_and_skips_what_pays_nothing() {
        let mut pool = AttestationPool::new(0);
        let slots = SLOT..SLOT + MAX_ATTESTATIONS_ELECTRA as u64 + 3;
        for slot in slots.clone() {
            let (att, verified) = at_slot(slot, 0);
            assert_eq!(pool.insert_verified(&att, 0, 4, &verified), InsertOutcome::Inserted);
        }
        let (inadmissible, unpaid, valuable) = (slots.end - 1, slots.end - 2, SLOT);

        let attestations = packed(&mut pool, |data, _, weights| {
            weights.fill(match data.slot() {
                slot if slot == valuable => 9,
                slot if slot == unpaid || slot == inadmissible => 0,
                _ => 1,
            });
        });

        let slots: Vec<_> = attestations.iter().map(|a| AttestationView::data(a).slot()).collect();
        let mut expected = vec![valuable];
        expected.extend((0..MAX_ATTESTATIONS_ELECTRA as u64 - 1).map(|i| unpaid - 1 - i));
        assert_eq!(slots, expected);
    }

    #[test]
    fn conflicting_aggregates_pack_as_separate_attestations_of_one_data() {
        let mut pool = AttestationPool::new(0);
        assert_eq!(insert_aggregate(&mut pool, &[(0, 0), (1, 1)], 4), InsertOutcome::Inserted);
        assert_eq!(
            insert_aggregate(&mut pool, &[(1, 1), (2, 2), (3, 3)], 4),
            InsertOutcome::Inserted
        );

        let [larger, rest] = &packed(&mut pool, weigh_all_alike)[..] else {
            panic!("two attestations")
        };

        assert_eq!(AttestationView::aggregation_bits(larger), &[0b0001_1110]);
        assert_signed_by(larger, &[1, 2, 3]);
        assert_eq!(AttestationView::aggregation_bits(rest), &[0b0001_0011]);
        assert_signed_by(rest, &[0, 1]);
    }

    #[test]
    fn full_slot_admits_votes_again_once_pruned() {
        let mut pool = AttestationPool::new(0);
        let vote = |slot: Slot, head: u8| {
            single_with(0, |buf| {
                buf[16..24].copy_from_slice(&slot.to_le_bytes());
                buf[48] = head;
            })
        };
        for head in 0..MAX_SLOT_CANDIDATES as u8 {
            let (att, verified) = vote(SLOT, head);
            assert_eq!(pool.insert_verified(&att, 0, 4, &verified), InsertOutcome::Inserted);
        }
        let (extra, verified) = vote(SLOT, MAX_SLOT_CANDIDATES as u8);
        assert_eq!(pool.insert_verified(&extra, 0, 4, &verified), InsertOutcome::Full);
        let beyond = SLOT + RETAINED_SLOTS as Slot;
        let (late, late_verified) = vote(beyond, 0);
        assert_eq!(pool.insert_verified(&late, 0, 4, &late_verified), InsertOutcome::Full);

        pool.prune_before(SLOT + 1);

        assert_eq!(pool.insert_verified(&late, 0, 4, &late_verified), InsertOutcome::Inserted);
        assert!(pool.aggregate_ssz(beyond, 0, late_verified.data_root).is_some());
        let (stale, verified) = vote(SLOT, 0);
        assert_eq!(pool.aggregate_ssz(SLOT, 0, verified.data_root), None);
        assert_eq!(pool.insert_verified(&stale, 0, 4, &verified), InsertOutcome::Stale);
    }

    #[test]
    fn prune_before_removes_expired_slots() {
        let mut pool = AttestationPool::new(0);
        let (a, va) = verified_single(0);
        let (b, vb) = single_with(1, |buf| buf[16..24].copy_from_slice(&4u64.to_le_bytes()));
        assert_eq!(pool.insert_verified(&a, 0, 4, &va), InsertOutcome::Inserted);
        assert_eq!(pool.insert_verified(&b, 1, 4, &vb), InsertOutcome::Inserted);

        pool.prune_before(4);

        assert_eq!(pool.aggregate_ssz(SLOT, 0, va.data_root), None);
        assert!(pool.aggregate_ssz(4, 0, vb.data_root).is_some());
        // The floor also gates inserts between prunes.
        assert_eq!(pool.insert_verified(&a, 0, 4, &va), InsertOutcome::Stale);
    }
}

use silver_beacon_state_data::{B256, ShufflingId, Slot, bls::Signature};
use silver_common::ssz_view::{AttestationDataView, MAX_COMMITTEES_PER_SLOT};

use super::{
    InsertOutcome,
    committee_bits::{CommitteeBits, Participants},
    committee_store::{CommitteeId, CommitteeStore},
    vote_candidates::{MAX_SLOT_CANDIDATES, RETAINED_SLOTS, VoteCandidates},
};
use crate::{
    counters::BeaconStateCounters,
    stf::{BlockVote, EpochShuffling, VoteTarget},
};

const BUFFERED_SLOTS: usize = 3;
const MAX_BUFFERED_CANDIDATES: usize = BUFFERED_SLOTS * MAX_SLOT_CANDIDATES;
/// Sixteen aggregators for each of a candidate's 64 committees, twice over.
const MAX_BUFFERED_AGGREGATES: usize = 2 * 16 * MAX_COMMITTEES_PER_SLOT;

/// Signature-verified votes waiting for their block or its payload, buffered
/// collapsed: a committee keeps its singles only as their sum. The checks that
/// need the block run when it arrives, before the votes reach the pool.
pub(super) struct UnknownRootVotes {
    candidates: VoteCandidates<BUFFERED_SLOTS>,
    store: CommitteeStore,
    /// The shuffling the committee positions were read from; one block may
    /// sit under another shuffling than the head did.
    shufflings: [ShufflingId; MAX_BUFFERED_CANDIDATES],
}

impl UnknownRootVotes {
    pub(super) fn new() -> Self {
        Self {
            candidates: VoteCandidates::new(),
            store: CommitteeStore::new(
                MAX_BUFFERED_CANDIDATES * MAX_COMMITTEES_PER_SLOT,
                MAX_BUFFERED_AGGREGATES,
                0,
            ),
            shufflings: [ShufflingId::default(); MAX_BUFFERED_CANDIDATES],
        }
    }

    /// Returns whether no candidate held the vote's data before.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn insert(
        &mut self,
        data: AttestationDataView,
        committee_index: u64,
        data_root: B256,
        committee_len: usize,
        participants: Participants,
        shuffling: ShufflingId,
        signature: &Signature,
    ) -> bool {
        let existing = self.candidates.find(data.slot(), data_root);
        let outcome = match (existing, CommitteeBits::new(participants, committee_len)) {
            (Some(id), _) if self.shufflings[id] != shuffling => InsertOutcome::Invalid,
            (_, Err(outcome)) => outcome,
            (_, Ok(bits)) => match self.candidates.committee(
                &mut self.store,
                data,
                data_root,
                committee_index as usize,
                committee_len,
                true,
            ) {
                Ok(committee) => {
                    self.shufflings[committee.candidate()] = shuffling;
                    self.store.insert(committee, bits, signature)
                }
                Err(outcome) => outcome,
            },
        };
        if !matches!(outcome, InsertOutcome::Inserted | InsertOutcome::Duplicate) {
            BeaconStateCounters::UnknownRootVotesDropped.add(participants.count());
        }
        existing.is_none()
    }

    /// The first candidate from id `from` that holds votes for a block
    /// `is_known` accepts, with the shuffling its attesters were found in.
    pub(super) fn next_with_known_block(
        &self,
        from: usize,
        is_known: impl Fn(&B256) -> bool,
    ) -> Option<(usize, AttestationDataView<'_>, ShufflingId)> {
        let id = (from..MAX_BUFFERED_CANDIDATES).find(|&id| {
            let candidate = &self.candidates[id];
            candidate.committees().next().is_some() &&
                is_known(candidate.data().beacon_block_root())
        })?;
        Some((id, self.candidates[id].data(), self.shufflings[id]))
    }

    /// Fills `out` with candidate `id`'s attesters.
    pub(super) fn attesters_into(
        &self,
        id: usize,
        shuffling: &EpochShuffling<'_>,
        out: &mut Vec<u32>,
    ) -> VoteTarget {
        let candidate = &self.candidates[id];
        let target = BlockVote::from(candidate.data()).target;
        out.clear();
        for index in candidate.committees() {
            let members = shuffling.committee(target.attestation_slot, index);
            let positions = self.store.attesters(CommitteeId::new(id, index)).members();
            out.extend(positions.map(|position| members[position]));
        }
        target
    }

    /// Hands candidate `id`'s committees to the pool: the singles as their sum,
    /// each aggregate as itself.
    pub(super) fn promote_into(
        &self,
        id: usize,
        pooled: &mut VoteCandidates<RETAINED_SLOTS>,
        store: &mut CommitteeStore,
        collapse_floor: Slot,
    ) -> bool {
        let candidate = &self.candidates[id];
        let (data, data_root) = (candidate.data(), *candidate.data_root());
        let mut full = false;
        for index in candidate.committees() {
            let buffered = CommitteeId::new(id, index);
            if self.store.attesters(buffered).is_empty() {
                continue;
            }
            let singles = self.store.singles(buffered);
            let collapsed = !singles.is_empty() || data.slot() < collapse_floor;
            let committee_len = self.store.committee_len(buffered);
            match pooled.committee(store, data, data_root, index, committee_len, collapsed) {
                Ok(committee) => {
                    if !singles.is_empty() {
                        store.collapse(committee);
                        let sum = self.store.singles_sum(buffered);
                        full |=
                            store.add_singles_sum(committee, singles, sum) == InsertOutcome::Full;
                    }
                    for (bits, signature) in self.store.aggregate_entries(buffered) {
                        full |= store.insert(committee, *bits, signature) == InsertOutcome::Full;
                    }
                }
                Err(outcome) => full |= outcome == InsertOutcome::Full,
            }
        }
        !full
    }

    /// Returns how many votes candidate `id` held.
    pub(super) fn close(&mut self, id: usize) -> u64 {
        let store = &mut self.store;
        let mut votes = 0;
        self.candidates.close(id, |committee| {
            votes += u64::from(store.attesters(committee).count());
            store.close(committee);
        });
        votes
    }

    pub(super) fn on_slot(&mut self, slot: Slot) {
        let store = &mut self.store;
        let mut expired = 0;
        self.candidates.prune_before(slot.saturating_sub(1), |committee| {
            expired += u64::from(store.attesters(committee).count());
            store.close(committee);
        });
        BeaconStateCounters::UnknownRootVotesDropped.add(expired);
    }
}

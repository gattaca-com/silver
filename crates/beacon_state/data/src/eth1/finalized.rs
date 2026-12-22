use std::io::{self, Write};

use flux::utils::ArrayVec;

use super::delta::Eth1VotesDelta;
use crate::{
    DecomposeError,
    decompose::{
        Section, Sections,
        common::{ETH1_DATA_SSZ_SIZE, split_records},
    },
    merkle::MerkleStack,
    types::{Eth1Data, MAX_ETH1_VOTES},
};

/// Finalized eth1 vote list. Inline fixed-capacity storage: the spec bound is
/// structural, and the buffer never moves, so the checkpoint encoder's
/// cross-thread read can't dangle — torn bytes are discarded by its version
/// re-check.
///
/// `hasher` accumulates the votes' element roots in order, so a fork's delta
/// starts from it instead of re-folding the whole list.
pub struct Eth1Votes {
    votes: ArrayVec<Eth1Data, MAX_ETH1_VOTES>,
    hasher: MerkleStack,
}

impl Default for Eth1Votes {
    fn default() -> Self {
        Self { votes: ArrayVec::new(), hasher: MerkleStack::new(MAX_ETH1_VOTES) }
    }
}

impl Eth1Votes {
    #[inline]
    pub fn len(&self) -> usize {
        self.votes.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.votes.is_empty()
    }

    #[inline]
    pub(super) fn as_slice(&self) -> &[Eth1Data] {
        self.votes.as_slice()
    }

    #[inline]
    pub(super) fn hasher(&self) -> MerkleStack {
        self.hasher
    }

    /// Seed one vote — checkpoint decompose only.
    #[inline]
    pub(crate) fn push(&mut self, vote: Eth1Data) {
        self.hasher.push(vote.leaf());
        self.votes.push(vote);
    }

    /// SSZ-encode the vote list — checkpoint section body.
    pub(crate) fn write_ssz<W: Write>(&self, w: &mut W) -> io::Result<()> {
        for e in self.votes.iter() {
            w.write_all(&e.to_ssz())?;
        }
        Ok(())
    }

    /// Fold a fork's delta in: apply its voting-period clear, append its
    /// votes, and adopt its hasher — a delta folds exactly the effective vote
    /// sequence that promoting makes this list's, so nothing is re-hashed.
    pub(super) fn promote(&mut self, delta: &Eth1VotesDelta) {
        delta.promote_into(&mut self.votes);
        self.hasher = delta.hasher();
    }
}

impl Eth1Votes {
    pub(crate) fn from_ssz(sections: &Sections<'_>) -> Result<Self, DecomposeError> {
        let body = sections.body(Section::Eth1Votes);
        let mut votes = Self::default();
        split_records("eth1_data_votes", body, ETH1_DATA_SSZ_SIZE, MAX_ETH1_VOTES)?
            .for_each(|vote| votes.push(Eth1Data::from_ssz(vote)));
        Ok(votes)
    }
}

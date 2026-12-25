pub mod attestations;
pub mod payload_attestations;
pub mod pending_aggregates;
pub mod sync_contributions;

use attestations::{AttestationPool, PreparedAttestation};
use payload_attestations::{PayloadAttestationPool, PtcVote};
use pending_aggregates::PendingAggregates;
use silver_beacon_state_data::Slot;
use sync_contributions::{SyncContributionPool, SyncVote};

/// The pools share no state, so the tile asks each one directly. Only a step
/// over several of them is a method here.
pub struct VotePools {
    pub attestations: AttestationPool,
    pub pending_aggregates: PendingAggregates,
    pub sync_contributions: SyncContributionPool,
    pub payload_attestations: PayloadAttestationPool,
}

impl VotePools {
    pub fn new(validator_capacity: usize) -> Self {
        Self {
            attestations: AttestationPool::new(validator_capacity),
            pending_aggregates: PendingAggregates::new(),
            sync_contributions: SyncContributionPool::new(validator_capacity),
            payload_attestations: PayloadAttestationPool::new(validator_capacity),
        }
    }

    pub fn on_slot(&mut self, slot: Slot) {
        self.attestations.on_slot(slot);
        self.pending_aggregates.on_slot(slot);
        self.sync_contributions.on_slot(slot);
        self.payload_attestations.on_slot(slot);
    }

    pub fn has_seen(&self, vote: &Vote) -> bool {
        match vote {
            Vote::Attestation(p) => self.attestations.has_seen(p),
            Vote::SyncMessage(vote) => self.sync_contributions.has_seen(vote),
            Vote::Ptc(vote) => self.payload_attestations.has_seen(vote),
        }
    }
}

#[allow(clippy::large_enum_variant)]
pub enum Vote {
    Attestation(PreparedAttestation),
    SyncMessage(SyncVote),
    Ptc(PtcVote),
}

impl Vote {
    pub fn signature_malformed(&self) -> &'static str {
        match self {
            Self::Attestation(_) => "attestation signature malformed",
            Self::SyncMessage(_) => "sync message signature malformed",
            Self::Ptc(_) => "ptc signature malformed",
        }
    }

    pub fn dedup_key(&self) -> (u8, u64, u64, u64) {
        match self {
            Self::Attestation(p) => {
                let (attester, target_epoch) = p.dedup_key();
                (0, attester, target_epoch, 0)
            }
            Self::SyncMessage(vote) => {
                let (validator, slot, subnet) = vote.dedup_key();
                (1, validator, slot, subnet)
            }
            Self::Ptc(vote) => {
                let (validator, slot) = vote.dedup_key();
                (2, validator, slot, 0)
            }
        }
    }
}

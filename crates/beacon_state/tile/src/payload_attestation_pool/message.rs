use silver_beacon_state_data::{B256, PtcCommittee, Slot, StateView, bls};
use silver_common::ssz_view::{
    PayloadAttestationDataView as PayloadAttestationData,
    PayloadAttestationMessageView as PayloadAttestationMessage,
};
use silver_ssz::ssz_view::PAYLOAD_ATTESTATION_MESSAGE_SIZE;

use crate::{
    feedback::Feedback,
    ptc_votes::{PtcVotes, seats},
    stf,
    unverified::Unverified,
};

pub struct PtcVote {
    pub(super) votes: PtcVotes,
    pub(super) slot: Slot,
    pub(super) validator: u64,
}

impl PtcVote {
    pub fn prepare(
        message: &[u8; PAYLOAD_ATTESTATION_MESSAGE_SIZE],
        view: &StateView<'_>,
        committee: &PtcCommittee,
        fork_data_root: &B256,
    ) -> Result<Unverified<Self>, Feedback> {
        let validator = PayloadAttestationMessage::validator_index(message);
        let positions = seats(committee, |member| member == validator);
        if positions.iter().all(|&word| word == 0) {
            return Err(Feedback::reject("ptc validator not in committee"));
        }
        if validator as usize >= view.validators.count() {
            return Err(Feedback::reject("ptc validator out of range"));
        }
        let data = PayloadAttestationMessage::data(message);
        let domain = bls::domain_from_fork_data(bls::DOMAIN_PTC_ATTESTER, fork_data_root);
        Ok(Unverified {
            vote: Self {
                votes: PtcVotes {
                    block_root: *PayloadAttestationData::beacon_block_root(data),
                    positions,
                    present: PayloadAttestationData::payload_present(data),
                    da: PayloadAttestationData::blob_data_available(data),
                },
                slot: PayloadAttestationData::slot(data),
                validator,
            },
            pubkey: *view.validators.pubkey_decompressed(validator as usize),
            signing_root: bls::compute_signing_root(
                &stf::hash_payload_attestation_data(data),
                &domain,
            ),
            signature: *PayloadAttestationMessage::signature(message),
        })
    }

    /// `(validator, slot)`.
    pub fn dedup_key(&self) -> (u64, Slot) {
        (self.validator, self.slot)
    }

    pub fn votes(&self) -> &PtcVotes {
        &self.votes
    }
}

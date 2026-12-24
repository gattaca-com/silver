use silver_beacon_state_data::{
    B256, Epoch, PTC_SIZE, PtcCommittee, SLOTS_PER_EPOCH, Slot, StateView,
    bls::{self, PublicKey},
};
use silver_common::ssz_view::{
    PAYLOAD_ATTESTATION_SIZE, PayloadAttestationDataView as PayloadAttestationData,
    PayloadAttestationMessageView as PayloadAttestationMessage,
    PayloadAttestationView as PayloadAttestation,
};
use silver_ssz::ssz_view::PAYLOAD_ATTESTATION_MESSAGE_SIZE;

use super::encode_data;
use crate::{feedback::Feedback, fork_choice::PTC_MASK_WORDS, stf};

/// Payload timeliness votes for one block. The committee samples with
/// replacement, and a signer votes in all their seats.
pub struct PtcVotes {
    pub block_root: B256,
    pub positions: [u64; PTC_MASK_WORDS],
    pub present: bool,
    pub da: bool,
}

impl PtcVotes {
    /// The votes of a block's aggregate, whose signature may cover only one of
    /// a signer's seats.
    pub fn from_aggregate(pa: &[u8; PAYLOAD_ATTESTATION_SIZE], committee: &PtcCommittee) -> Self {
        let bits = PayloadAttestation::aggregation_bits(pa);
        let mut signers = [0; PTC_SIZE];
        let mut count = 0;
        for (position, &member) in committee.iter().enumerate() {
            if bits[position / 8] & (1 << (position % 8)) != 0 {
                signers[count] = member;
                count += 1;
            }
        }
        let signers = &mut signers[..count];
        signers.sort_unstable();

        let data = PayloadAttestation::data(pa);
        Self {
            block_root: *PayloadAttestationData::beacon_block_root(data),
            positions: seats(committee, |member| signers.binary_search(&member).is_ok()),
            present: PayloadAttestationData::payload_present(data),
            da: PayloadAttestationData::blob_data_available(data),
        }
    }
}

fn seats(committee: &PtcCommittee, signed: impl Fn(u64) -> bool) -> [u64; PTC_MASK_WORDS] {
    let mut positions = [0; PTC_MASK_WORDS];
    for (position, &member) in committee.iter().enumerate() {
        if signed(member) {
            positions[position / 64] |= 1 << (position % 64);
        }
    }
    positions
}

/// Admitted by the pool, not yet checked against a state.
pub struct PtcMessage {
    block_root: B256,
    pub(super) slot: Slot,
    pub(super) validator: u64,
    present: bool,
    da: bool,
    signature: [u8; 96],
}

/// Valid but for its signature.
pub struct PreparedPtc {
    pub(super) votes: PtcVotes,
    pub(super) slot: Slot,
    pub(super) validator: u64,
    pubkey: PublicKey,
    signing_root: B256,
    signature: [u8; 96],
}

impl PtcMessage {
    pub(super) fn parse(ssz: &[u8]) -> Result<Self, Feedback> {
        let buf: &[u8; PAYLOAD_ATTESTATION_MESSAGE_SIZE] =
            ssz.try_into().map_err(|_| Feedback::reject("ptc message size"))?;
        let data = PayloadAttestationMessage::data(buf);
        if !PayloadAttestationData::check_canonical(data) {
            return Err(Feedback::reject("ptc non-canonical bool"));
        }
        Ok(Self {
            block_root: *PayloadAttestationData::beacon_block_root(data),
            slot: PayloadAttestationData::slot(data),
            validator: PayloadAttestationMessage::validator_index(buf),
            present: PayloadAttestationData::payload_present(data),
            da: PayloadAttestationData::blob_data_available(data),
            signature: *PayloadAttestationMessage::signature(buf),
        })
    }

    pub fn block_root(&self) -> &B256 {
        &self.block_root
    }

    pub fn slot(&self) -> Slot {
        self.slot
    }

    pub fn epoch(&self) -> Epoch {
        self.slot / SLOTS_PER_EPOCH
    }

    pub fn prepare(
        self,
        view: &StateView<'_>,
        committee: &PtcCommittee,
        fork_data_root: &B256,
    ) -> Result<PreparedPtc, Feedback> {
        let Self { block_root, slot, validator, present, da, signature } = self;
        let positions = seats(committee, |member| member == validator);
        if positions.iter().all(|&word| word == 0) {
            return Err(Feedback::reject("ptc validator not in committee"));
        }
        if validator as usize >= view.validators.count() {
            return Err(Feedback::reject("ptc validator out of range"));
        }
        let domain = bls::domain_from_fork_data(bls::DOMAIN_PTC_ATTESTER, fork_data_root);
        let data = encode_data(&block_root, slot, present, da);
        Ok(PreparedPtc {
            votes: PtcVotes { block_root, positions, present, da },
            slot,
            validator,
            pubkey: *view.validators.pubkey_decompressed(validator as usize),
            signing_root: bls::compute_signing_root(
                &stf::hash_payload_attestation_data(&data),
                &domain,
            ),
            signature,
        })
    }
}

impl PreparedPtc {
    pub fn pubkey_and_root(&self) -> (&PublicKey, &B256) {
        (&self.pubkey, &self.signing_root)
    }

    pub fn signature(&self) -> &[u8; 96] {
        &self.signature
    }

    /// `(validator, slot)`.
    pub fn dedup_key(&self) -> (u64, Slot) {
        (self.validator, self.slot)
    }

    pub fn votes(&self) -> &PtcVotes {
        &self.votes
    }
}

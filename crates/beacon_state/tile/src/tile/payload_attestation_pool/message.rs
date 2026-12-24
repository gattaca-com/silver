use silver_beacon_state_data::{
    B256, PTC_SIZE, PtcCommittee, Slot, StateView,
    bls::{self, PublicKey},
};
use silver_common::ssz_view::{
    PayloadAttestationDataView as PayloadAttestationData,
    PayloadAttestationMessageView as PayloadAttestationMessage,
};
use silver_ssz::ssz_view::PAYLOAD_ATTESTATION_MESSAGE_SIZE;

use super::encode_data;
use crate::{fork_choice::PTC_MASK_WORDS, stf, tile::Feedback};

pub(in crate::tile) struct PayloadCommittee<'a>(pub(in crate::tile) &'a PtcCommittee);

impl PayloadCommittee<'_> {
    fn positions(&self, signed: impl Fn(u64) -> bool) -> [u64; PTC_MASK_WORDS] {
        let mut positions = [0; PTC_MASK_WORDS];
        for (position, &member) in self.0.iter().enumerate() {
            if signed(member) {
                positions[position / 64] |= 1 << (position % 64);
            }
        }
        positions
    }

    // The PTC samples with replacement. Each signer votes in all their
    // seats, even when the aggregate signature covered only one of them.
    pub(in crate::tile) fn aggregate_positions(&self, bits: &[u8]) -> [u64; PTC_MASK_WORDS] {
        let mut signers = [0; PTC_SIZE];
        let mut count = 0;
        for (position, &member) in self.0.iter().enumerate() {
            if bits[position / 8] & (1 << (position % 8)) != 0 {
                signers[count] = member;
                count += 1;
            }
        }
        let signers = &mut signers[..count];
        signers.sort_unstable();
        self.positions(|member| signers.binary_search(&member).is_ok())
    }
}

/// A `PayloadAttestationMessage`: one member's payload timeliness vote.
pub(in crate::tile) struct PtcMessage {
    pub(in crate::tile) block_root: B256,
    pub(in crate::tile) slot: Slot,
    pub(in crate::tile) validator: u64,
    pub(in crate::tile) present: bool,
    pub(in crate::tile) da: bool,
    pub(in crate::tile) signature: [u8; 96],
}

pub(in crate::tile) struct PtcMember {
    /// Every seat the validator holds in the committee.
    pub(in crate::tile) positions: [u64; PTC_MASK_WORDS],
    pub(in crate::tile) pubkey: PublicKey,
}

pub(in crate::tile) struct PreparedPtc {
    pub(in crate::tile) message: PtcMessage,
    pub(in crate::tile) member: PtcMember,
    pub(in crate::tile) signing_root: B256,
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

    pub(in crate::tile) fn member(
        &self,
        view: &StateView<'_>,
        committee: &PayloadCommittee<'_>,
    ) -> Result<PtcMember, Feedback> {
        let positions = committee.positions(|member| member == self.validator);
        if positions.iter().all(|&word| word == 0) {
            return Err(Feedback::reject("ptc validator not in committee"));
        }
        let validator = self.validator as usize;
        if validator >= view.validators.count() {
            return Err(Feedback::reject("ptc validator out of range"));
        }
        Ok(PtcMember { positions, pubkey: *view.validators.pubkey_decompressed(validator) })
    }

    pub(in crate::tile) fn signing_root(&self, fork_data_root: &B256) -> B256 {
        let domain = bls::domain_from_fork_data(bls::DOMAIN_PTC_ATTESTER, fork_data_root);
        let data = encode_data(&self.block_root, self.slot, self.present, self.da);
        bls::compute_signing_root(&stf::hash_payload_attestation_data(&data), &domain)
    }
}

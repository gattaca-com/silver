use silver_beacon_state_data::{B256, PTC_SIZE, PtcCommittee};
use silver_common::ssz_view::{
    PAYLOAD_ATTESTATION_SIZE, PayloadAttestationDataView as PayloadAttestationData,
    PayloadAttestationView as PayloadAttestation,
};

pub const PTC_MASK_WORDS: usize = PTC_SIZE.div_ceil(64);

/// Payload timeliness votes for one block. The committee samples with
/// replacement, and a signer votes in all their seats.
pub struct PayloadVotes {
    pub block_root: B256,
    pub positions: [u64; PTC_MASK_WORDS],
    pub present: bool,
    pub da: bool,
}

impl PayloadVotes {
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

pub fn seats(committee: &PtcCommittee, signed: impl Fn(u64) -> bool) -> [u64; PTC_MASK_WORDS] {
    let mut positions = [0; PTC_MASK_WORDS];
    for (position, &member) in committee.iter().enumerate() {
        if signed(member) {
            positions[position / 64] |= 1 << (position % 64);
        }
    }
    positions
}

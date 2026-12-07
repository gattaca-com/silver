use crate::{
    body_offsets::{BlockBodyError, BodyFork, BodyOffsets},
    ssz_view::{
        BEACON_BLOCK_BODY_FIXED, BEACON_BLOCK_BODY_HEZE_FIXED, SYNC_AGGREGATE_SIZE,
        SYNC_COMMITTEE_BITS_SIZE,
    },
};

/// Zero participation bits and the G2 point at infinity.
pub const EMPTY_SYNC_AGGREGATE: [u8; SYNC_AGGREGATE_SIZE] = {
    let mut aggregate = [0; SYNC_AGGREGATE_SIZE];
    aggregate[SYNC_COMMITTEE_BITS_SIZE] = 0xc0;
    aggregate
};

pub struct BeaconBlockBodyFulu<'a> {
    pub randao_reveal: &'a [u8; 96],
    pub eth1_data: &'a [u8; 72],
    pub graffiti: &'a [u8; 32],
    pub proposer_slashings: &'a [u8],
    pub attester_slashings: &'a [u8],
    pub attestations: &'a [u8],
    pub deposits: &'a [u8],
    pub voluntary_exits: &'a [u8],
    pub sync_aggregate: &'a [u8; SYNC_AGGREGATE_SIZE],
    pub execution_payload: &'a [u8],
    pub bls_to_execution_changes: &'a [u8],
    pub blob_kzg_commitments: &'a [u8],
    pub execution_requests: &'a [u8],
}

impl<'a> BeaconBlockBodyFulu<'a> {
    pub fn variable_fields(&self) -> [&'a [u8]; 9] {
        [
            self.proposer_slashings,
            self.attester_slashings,
            self.attestations,
            self.deposits,
            self.voluntary_exits,
            self.execution_payload,
            self.bls_to_execution_changes,
            self.blob_kzg_commitments,
            self.execution_requests,
        ]
    }

    pub fn ssz_len(&self) -> usize {
        BEACON_BLOCK_BODY_FIXED +
            self.variable_fields().iter().map(|field| field.len()).sum::<usize>()
    }

    /// `out` is exactly [`Self::ssz_len`] bytes.
    pub fn encode(&self, out: &mut [u8]) {
        debug_assert_eq!(out.len(), self.ssz_len());
        let (fixed, mut rest) = out.split_at_mut(BEACON_BLOCK_BODY_FIXED);
        self.encode_fixed(fixed);
        for field in self.variable_fields() {
            let (at, tail) = rest.split_at_mut(field.len());
            at.copy_from_slice(field);
            rest = tail;
        }
    }

    pub fn write_fixed(&self, fixed: &'a mut [u8]) -> Result<BodyOffsets<'a>, BlockBodyError> {
        self.encode_fixed(fixed);
        BodyOffsets::from_parts(fixed, self.variable_fields(), BodyFork::Fulu)
    }

    /// `execution_payload` holds an `ExecutionPayloadHeader`.
    pub fn write_fixed_blinded(
        &self,
        fixed: &'a mut [u8],
    ) -> Result<BodyOffsets<'a>, BlockBodyError> {
        self.encode_fixed(fixed);
        BodyOffsets::from_parts(fixed, self.variable_fields(), BodyFork::FuluBlinded)
    }

    fn encode_fixed(&self, fixed: &mut [u8]) {
        let fields = self.variable_fields();
        encode_fixed(
            fixed,
            self.randao_reveal,
            Some(self.eth1_data),
            self.graffiti,
            self.sync_aggregate,
            &fields,
        );
    }
}

/// [Modified in Gloas] The payload, its commitments and its requests leave the
/// body; the builder's bid, the PTC's attestations and the parent payload's
/// requests take their place. The fixed part keeps Fulu's layout.
pub struct BeaconBlockBodyGloas<'a> {
    pub randao_reveal: &'a [u8; 96],
    /// `None` encodes the Heze layout (EIP-8015), which also drops `deposits`.
    pub eth1_data: Option<&'a [u8; 72]>,
    pub graffiti: &'a [u8; 32],
    pub proposer_slashings: &'a [u8],
    pub attester_slashings: &'a [u8],
    pub attestations: &'a [u8],
    pub deposits: &'a [u8],
    pub voluntary_exits: &'a [u8],
    pub sync_aggregate: &'a [u8; SYNC_AGGREGATE_SIZE],
    pub bls_to_execution_changes: &'a [u8],
    pub signed_execution_payload_bid: &'a [u8],
    pub payload_attestations: &'a [u8],
    pub parent_execution_requests: &'a [u8],
}

impl<'a> BeaconBlockBodyGloas<'a> {
    pub fn variable_fields(&self) -> [&'a [u8]; 9] {
        [
            self.proposer_slashings,
            self.attester_slashings,
            self.attestations,
            self.deposits,
            self.voluntary_exits,
            self.bls_to_execution_changes,
            self.signed_execution_payload_bid,
            self.payload_attestations,
            self.parent_execution_requests,
        ]
    }

    fn heze_fields(&self) -> [&'a [u8]; 8] {
        debug_assert!(self.deposits.is_empty(), "Heze has no deposits");
        [
            self.proposer_slashings,
            self.attester_slashings,
            self.attestations,
            self.voluntary_exits,
            self.bls_to_execution_changes,
            self.signed_execution_payload_bid,
            self.payload_attestations,
            self.parent_execution_requests,
        ]
    }

    fn fixed_len(&self) -> usize {
        if self.eth1_data.is_some() {
            BEACON_BLOCK_BODY_FIXED
        } else {
            BEACON_BLOCK_BODY_HEZE_FIXED
        }
    }

    pub fn ssz_len(&self) -> usize {
        self.fixed_len() + self.variable_fields().iter().map(|field| field.len()).sum::<usize>()
    }

    /// `out` is exactly [`Self::ssz_len`] bytes.
    pub fn encode(&self, out: &mut [u8]) {
        debug_assert_eq!(out.len(), self.ssz_len());
        let (fixed, mut rest) = out.split_at_mut(self.fixed_len());
        let (gloas, heze);
        let fields: &[&[u8]] = match self.eth1_data {
            Some(_) => {
                gloas = self.variable_fields();
                &gloas
            }
            None => {
                heze = self.heze_fields();
                &heze
            }
        };
        encode_fixed(
            fixed,
            self.randao_reveal,
            self.eth1_data,
            self.graffiti,
            self.sync_aggregate,
            fields,
        );
        for field in fields {
            let (at, tail) = rest.split_at_mut(field.len());
            at.copy_from_slice(field);
            rest = tail;
        }
    }
}

/// Every fork's fixed part: the leading fields, the offsets before the sync
/// aggregate, the sync aggregate, then four offsets.
fn encode_fixed(
    fixed: &mut [u8],
    randao_reveal: &[u8; 96],
    eth1_data: Option<&[u8; 72]>,
    graffiti: &[u8; 32],
    sync_aggregate: &[u8; SYNC_AGGREGATE_SIZE],
    fields: &[&[u8]],
) {
    let mut offsets = [0u32; 9];
    let mut at = fixed.len();
    for (offset, field) in offsets.iter_mut().zip(fields) {
        *offset = at as u32;
        at += field.len();
    }

    let mut cursor = 0;
    let mut put = |bytes: &[u8]| {
        fixed[cursor..cursor + bytes.len()].copy_from_slice(bytes);
        cursor += bytes.len();
    };
    let (before_sync, after_sync) = offsets[..fields.len()].split_at(fields.len() - 4);
    put(randao_reveal);
    if let Some(eth1_data) = eth1_data {
        put(eth1_data);
    }
    put(graffiti);
    for offset in before_sync {
        put(&offset.to_le_bytes());
    }
    put(sync_aggregate);
    for offset in after_sync {
        put(&offset.to_le_bytes());
    }
    debug_assert_eq!(cursor, fixed.len());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        body_offsets::Payload,
        ssz_hash::{PayloadRoots, hash_tree_root_body_fulu_with_roots},
        ssz_view::{
            BeaconBlockBodyFuluView, EXECUTION_PAYLOAD_FIXED, EXECUTION_PAYLOAD_HEADER_FIXED,
        },
    };

    /// Extra data, transactions and withdrawals all empty.
    fn empty_payload() -> [u8; EXECUTION_PAYLOAD_FIXED] {
        let mut payload = [0; EXECUTION_PAYLOAD_FIXED];
        for at in [436, 504, 508] {
            payload[at..at + 4].copy_from_slice(&(EXECUTION_PAYLOAD_FIXED as u32).to_le_bytes());
        }
        payload
    }

    #[test]
    fn empty_operations_body_passes_the_canonical_check() {
        let payload = empty_payload();
        let body = BeaconBlockBodyFulu {
            randao_reveal: &[1; 96],
            eth1_data: &[2; 72],
            graffiti: &[3; 32],
            proposer_slashings: &[],
            attester_slashings: &[],
            attestations: &[],
            deposits: &[],
            voluntary_exits: &[],
            sync_aggregate: &EMPTY_SYNC_AGGREGATE,
            execution_payload: &payload,
            bls_to_execution_changes: &[],
            blob_kzg_commitments: &[4; 48],
            execution_requests: &12u32.to_le_bytes().repeat(3),
        };
        let mut out = vec![0; body.ssz_len()];
        body.encode(&mut out);

        assert_eq!(BeaconBlockBodyFuluView::graffiti(&out), &[3; 32]);
        assert_eq!(BeaconBlockBodyFuluView::sync_aggregate(&out), &EMPTY_SYNC_AGGREGATE);
        assert!(BeaconBlockBodyFuluView::check_canonical(&out));
    }

    /// Extra data `[7; 5]`, one transaction `[1, 2, 3]`, one withdrawal.
    fn payload() -> Vec<u8> {
        let mut payload: Vec<u8> = (0..EXECUTION_PAYLOAD_FIXED).map(|i| i as u8).collect();
        let extra_at = EXECUTION_PAYLOAD_FIXED as u32;
        for (at, offset) in [(436, extra_at), (504, extra_at + 5), (508, extra_at + 5 + 7)] {
            payload[at..at + 4].copy_from_slice(&offset.to_le_bytes());
        }
        payload.extend_from_slice(&[7; 5]);
        payload.extend_from_slice(&[4, 0, 0, 0, 1, 2, 3]);
        payload.extend_from_slice(&[9; 44]);
        payload
    }

    fn header_of(payload: &[u8]) -> Vec<u8> {
        let roots = PayloadRoots::of(Payload::new(payload).unwrap());
        let mut header = payload[..504].to_vec();
        header[436..440].copy_from_slice(&(EXECUTION_PAYLOAD_HEADER_FIXED as u32).to_le_bytes());
        header.extend_from_slice(&roots.transactions);
        header.extend_from_slice(&roots.withdrawals);
        header.extend_from_slice(&payload[512..528]);
        header.extend_from_slice(&[7; 5]);
        header
    }

    fn body(execution_payload: &[u8]) -> BeaconBlockBodyFulu<'_> {
        BeaconBlockBodyFulu {
            randao_reveal: &[1; 96],
            eth1_data: &[2; 72],
            graffiti: &[3; 32],
            proposer_slashings: &[],
            attester_slashings: &[],
            attestations: &[],
            deposits: &[],
            voluntary_exits: &[],
            sync_aggregate: &EMPTY_SYNC_AGGREGATE,
            execution_payload,
            bls_to_execution_changes: &[],
            blob_kzg_commitments: &[4; 48],
            execution_requests: &[12, 0, 0, 0, 12, 0, 0, 0, 12, 0, 0, 0],
        }
    }

    #[test]
    fn blinded_body_hashes_like_its_full_body() {
        let payload = payload();
        let header = header_of(&payload);
        let mut full_fixed = [0; BEACON_BLOCK_BODY_FIXED];
        let mut blinded_fixed = [0; BEACON_BLOCK_BODY_FIXED];
        let full = body(&payload).write_fixed(&mut full_fixed).unwrap();
        let blinded = body(&header).write_fixed_blinded(&mut blinded_fixed).unwrap();
        blinded.validate().unwrap();

        let (full_root, full_roots) = hash_tree_root_body_fulu_with_roots(&full);
        let (blinded_root, blinded_roots) = hash_tree_root_body_fulu_with_roots(&blinded);
        assert_eq!(blinded_root, full_root);
        assert_eq!(blinded_roots, full_roots);
        assert_eq!(blinded.payload_header(), &header[..]);
    }

    #[test]
    fn blinded_body_refuses_a_header_shorter_than_its_fixed_part() {
        let mut fixed = [0; BEACON_BLOCK_BODY_FIXED];
        let short = [0; EXECUTION_PAYLOAD_HEADER_FIXED - 1];
        assert!(matches!(
            body(&short).write_fixed_blinded(&mut fixed),
            Err(BlockBodyError::PayloadHeaderTooShort { .. })
        ));
    }

    #[test]
    fn gloas_encoder_writes_the_heze_layout_without_eth1_data() {
        let exit = [0x11; 112];
        let bid = [0x22; 40];
        let requests = [0x33; 12];
        let mut body = BeaconBlockBodyGloas {
            randao_reveal: &[0xAA; 96],
            eth1_data: Some(&[0xBB; 72]),
            graffiti: &[0xCC; 32],
            proposer_slashings: &[],
            attester_slashings: &[],
            attestations: &[],
            deposits: &[],
            voluntary_exits: &exit,
            sync_aggregate: &EMPTY_SYNC_AGGREGATE,
            bls_to_execution_changes: &[],
            signed_execution_payload_bid: &bid,
            payload_attestations: &[],
            parent_execution_requests: &requests,
        };
        let mut gloas = vec![0; body.ssz_len()];
        body.encode(&mut gloas);
        body.eth1_data = None;
        let mut heze = vec![0; body.ssz_len()];
        body.encode(&mut heze);
        assert_eq!(heze.len() + 72 + 4, gloas.len());

        let gloas = BodyOffsets::new(&gloas, BodyFork::Gloas).unwrap();
        let heze = BodyOffsets::new(&heze, BodyFork::Heze).unwrap();
        assert_eq!(heze.randao_reveal(), gloas.randao_reveal());
        assert_eq!(heze.graffiti(), gloas.graffiti());
        assert_eq!(heze.sync_aggregate(), gloas.sync_aggregate());
        assert_eq!(heze.voluntary_exits(), Some(&exit[..]));
        assert_eq!(heze.signed_bid(), Some(&bid[..]));
        assert_eq!(heze.parent_execution_requests(), &requests[..]);
        assert_eq!((heze.eth1_data(), heze.deposits()), (None, None));
    }
}

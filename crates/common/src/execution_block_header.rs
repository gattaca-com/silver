use flux_profiler::timed;
use sha2::Sha256;
use sha3::{Digest, Keccak256};

use crate::{
    merkle::B256,
    ordered_trie::OrderedTrie,
    rlp::{HEADER_ROOM, RlpList},
    ssz_hash_gloas::{ExecutionRequestsView, MAX_REQUEST_LISTS},
    ssz_view::{
        EXECUTION_PAYLOAD_FIXED_GLOAS, ExecutionPayloadEnvelopeView, ExecutionPayloadView,
        SignedExecutionPayloadEnvelopeView, WITHDRAWAL_SIZE, WithdrawalView,
    },
};

/// `keccak256(rlp([]))`: post-merge blocks have no ommers.
const EMPTY_OMMERS_HASH: B256 = [
    0x1d, 0xcc, 0x4d, 0xe8, 0xde, 0xc7, 0x5d, 0x7a, 0xab, 0x85, 0xb5, 0x67, 0xb6, 0xcc, 0xd4, 0x1a,
    0xd3, 0x12, 0x45, 0x1b, 0x94, 0x8a, 0x74, 0x13, 0xf0, 0xa1, 0x42, 0xfd, 0x40, 0xd4, 0x93, 0x47,
];
/// The logs bloom (259 bytes) and 22 more fields of at most 33 bytes each.
const HEADER_LIST: usize = HEADER_ROOM + 259 + 22 * 33;
/// Three `uint64`s and an address.
const WITHDRAWAL_LIST: usize = HEADER_ROOM + 3 * 9 + 21;

/// Spec #5770: the payload's block hash, recomputed from its body. A builder
/// cannot sign several bodies under one hash.
pub fn envelope_block_hash(signed: &[u8]) -> Option<B256> {
    let envelope = SignedExecutionPayloadEnvelopeView::message(signed);
    let header = ExecutionBlockHeader::gloas(
        ExecutionPayloadEnvelopeView::payload(envelope),
        ExecutionPayloadEnvelopeView::parent_beacon_block_root(envelope),
        ExecutionPayloadEnvelopeView::execution_requests(envelope),
    )?;
    Some(header.hash())
}

pub fn envelope_block_hash_matches(signed: &[u8]) -> bool {
    let envelope = SignedExecutionPayloadEnvelopeView::message(signed);
    let payload = ExecutionPayloadEnvelopeView::payload(envelope);
    envelope_block_hash(signed)
        .is_some_and(|hash| hash == *ExecutionPayloadView::block_hash(payload))
}

/// The execution block header a payload describes, for computing the block
/// hash without the execution client.
pub struct ExecutionBlockHeader<'a> {
    payload: &'a [u8],
    withdrawals: &'a [u8],
    parent_beacon_block_root: &'a B256,
    /// Request lists in request-type order; an empty list is left out.
    requests: [&'a [u8]; MAX_REQUEST_LISTS],
    /// The Gloas fields, absent from earlier headers.
    access_list_and_slot: Option<(&'a [u8], u64)>,
}

impl<'a> ExecutionBlockHeader<'a> {
    /// `None` when the payload's offsets are out of order.
    pub fn gloas(
        payload: &'a [u8],
        parent_beacon_block_root: &'a B256,
        execution_requests: &'a [u8],
    ) -> Option<Self> {
        if payload.len() < EXECUTION_PAYLOAD_FIXED_GLOAS {
            return None;
        }
        let withdrawals_at = ExecutionPayloadView::withdrawals_offset(payload) as usize;
        let access_list_at = ExecutionPayloadView::block_access_list_offset(payload) as usize;
        if withdrawals_at > access_list_at || access_list_at > payload.len() {
            return None;
        }
        Some(Self {
            payload,
            withdrawals: &payload[withdrawals_at..access_list_at],
            parent_beacon_block_root,
            requests: ExecutionRequestsView::sections(execution_requests),
            access_list_and_slot: Some((
                &payload[access_list_at..],
                ExecutionPayloadView::slot_number(payload),
            )),
        })
    }

    /// Spec `compute_execution_block_hash`.
    #[timed]
    pub fn hash(&self) -> B256 {
        let p = self.payload;
        let mut list = RlpList::<HEADER_LIST>::new();
        list.push(ExecutionPayloadView::parent_hash(p));
        list.push(&EMPTY_OMMERS_HASH);
        list.push(ExecutionPayloadView::fee_recipient(p));
        list.push(ExecutionPayloadView::state_root(p));
        list.push(&self.transactions_root());
        list.push(ExecutionPayloadView::receipts_root(p));
        list.push(ExecutionPayloadView::logs_bloom(p));
        list.push_uint(0);
        list.push_uint(ExecutionPayloadView::block_number(p));
        list.push_uint(ExecutionPayloadView::gas_limit(p));
        list.push_uint(ExecutionPayloadView::gas_used(p));
        list.push_uint(ExecutionPayloadView::timestamp(p));
        list.push(ExecutionPayloadView::extra_data(p));
        list.push(ExecutionPayloadView::prev_randao(p));
        list.push(&[0u8; 8]);
        list.push_uint256_le(ExecutionPayloadView::base_fee_per_gas(p));
        list.push(&self.withdrawals_root());
        list.push_uint(ExecutionPayloadView::blob_gas_used(p));
        list.push_uint(ExecutionPayloadView::excess_blob_gas(p));
        list.push(self.parent_beacon_block_root);
        list.push(&self.requests_hash());
        if let Some((access_list, slot)) = self.access_list_and_slot {
            list.push(&Keccak256::digest(access_list));
            list.push_uint(slot);
        }
        Keccak256::digest(list.finish()).into()
    }

    fn transactions_root(&self) -> B256 {
        let transactions = ExecutionPayloadView::transactions(self.payload);
        let count = ExecutionPayloadView::transaction_count(self.payload);
        let offset = |i: usize| {
            if i == count {
                return transactions.len();
            }
            u32::from_le_bytes(transactions[i * 4..i * 4 + 4].try_into().unwrap()) as usize
        };
        OrderedTrie::new(count, |i| transactions.get(offset(i)..offset(i + 1)).unwrap_or_default())
            .root()
    }

    fn withdrawals_root(&self) -> B256 {
        let withdrawals = self.withdrawals;
        let count = withdrawals.len() / WITHDRAWAL_SIZE;
        OrderedTrie::new(count, |i| {
            let withdrawal =
                withdrawals[i * WITHDRAWAL_SIZE..(i + 1) * WITHDRAWAL_SIZE].try_into().unwrap();
            let mut list = RlpList::<WITHDRAWAL_LIST>::new();
            list.push_uint(WithdrawalView::index(withdrawal));
            list.push_uint(WithdrawalView::validator_index(withdrawal));
            list.push(WithdrawalView::address(withdrawal));
            list.push_uint(WithdrawalView::amount(withdrawal));
            list.finish();
            list
        })
        .root()
    }

    /// EIP-7685: the sha256 of each non-empty `type ‖ list`, hashed together.
    fn requests_hash(&self) -> B256 {
        let mut hasher = Sha256::new();
        for (request_type, list) in self.requests.iter().enumerate() {
            if !list.is_empty() {
                hasher.update(
                    Sha256::new().chain_update([request_type as u8]).chain_update(list).finalize(),
                );
            }
        }
        hasher.finalize().into()
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, path::Path};

    use super::{ExecutionBlockHeader, MAX_REQUEST_LISTS};
    use crate::ssz_view::{BeaconBlockBodyFuluView, ExecutionPayloadView, SignedBeaconBlockView};

    fn fulu_requests(requests: &[u8]) -> [&[u8]; MAX_REQUEST_LISTS] {
        let offset = |at: usize| u32::from_le_bytes(requests[at..at + 4].try_into().unwrap());
        let bounds = [offset(0), offset(4), offset(8), requests.len() as u32].map(|o| o as usize);
        [
            &requests[bounds[0]..bounds[1]],
            &requests[bounds[1]..bounds[2]],
            &requests[bounds[2]..bounds[3]],
            &[],
            &[],
            &[],
            &[],
        ]
    }

    #[test]
    #[ignore = "reads the git-lfs mainnet fixtures; run with `-- --ignored`"]
    fn mainnet_fulu_blocks_hash_to_their_block_hash() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../e2e/data/perf");
        let mut checked = 0;
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy();
            if !name.starts_with("next_block_") {
                continue;
            }
            let block = fs::read(&path).unwrap();
            let body = SignedBeaconBlockView::body(&block);
            let payload_at = BeaconBlockBodyFuluView::execution_payload_offset(body) as usize;
            let payload_end = BeaconBlockBodyFuluView::bls_to_execution_changes_offset(body);
            let requests_at = BeaconBlockBodyFuluView::execution_requests_offset(body) as usize;
            let payload = &body[payload_at..payload_end as usize];
            let header = ExecutionBlockHeader {
                payload,
                withdrawals: ExecutionPayloadView::withdrawals(payload),
                parent_beacon_block_root: SignedBeaconBlockView::parent_root(&block),
                requests: fulu_requests(&body[requests_at..]),
                access_list_and_slot: None,
            };
            assert_eq!(&header.hash(), ExecutionPayloadView::block_hash(payload), "{name}");
            checked += 1;
        }
        assert!(checked > 100, "only {checked} blocks under {}", dir.display());
    }
}

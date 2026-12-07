use silver_common::{
    merkle::{B256, merkleize, uint64_chunk},
    ssz_hash::hash_tree_root_body_fulu,
    ssz_view::{BeaconBlockBodyGloasView, SignedBeaconBlockView},
};

/// SSZ `body_root` of a `BeaconBlockBody` given its raw SSZ bytes.
/// Returns `[0u8; 32]` if `body.len()` is below the post-Electra fixed
/// prefix size — mirrors the spec-compliant fallback in
/// `silver_common::ssz_hash::hash_tree_root_body_fulu`.
pub fn body_root(body: &[u8]) -> B256 {
    hash_tree_root_body_fulu(body)
}

pub fn body_root_at(body: &[u8], is_gloas: bool) -> B256 {
    if is_gloas { BeaconBlockBodyGloasView::hash_tree_root(body) } else { body_root(body) }
}

/// SSZ `block_root` of a `BeaconBlockHeader` derived from a
/// `SignedBeaconBlock` buffer. Identical to `hash_tree_root` of the inner
/// `BeaconBlock`: both merkleize the same five leaves once the body is
/// replaced by `body_root`. This is the value used as
/// `DataColumnsByRootIdentifier.block_root` in DA RPC requests.
pub fn block_root_fulu(signed_block: &[u8]) -> B256 {
    block_root_from_body(
        signed_block,
        hash_tree_root_body_fulu(SignedBeaconBlockView::body(signed_block)),
    )
}

pub fn block_root_gloas(signed_block: &[u8]) -> B256 {
    block_root_from_body(
        signed_block,
        BeaconBlockBodyGloasView::hash_tree_root(SignedBeaconBlockView::body(signed_block)),
    )
}

pub fn block_root(signed_block: &[u8], is_gloas: bool) -> B256 {
    if is_gloas { block_root_gloas(signed_block) } else { block_root_fulu(signed_block) }
}

fn block_root_from_body(signed_block: &[u8], body_root: B256) -> B256 {
    merkleize(&[
        uint64_chunk(SignedBeaconBlockView::slot(signed_block)),
        uint64_chunk(SignedBeaconBlockView::proposer_index(signed_block)),
        *SignedBeaconBlockView::parent_root(signed_block),
        *SignedBeaconBlockView::state_root(signed_block),
        body_root,
    ])
}

#[cfg(test)]
mod tests {
    use silver_common::{
        ssz_hash::{BlockFork, HashedBody},
        ssz_view::{
            BEACON_BLOCK_BODY_FIXED, BeaconBlockBodyFuluView, BeaconBlockBodyHezeView,
            ETH1_DATA_SIZE,
        },
    };
    use silver_ssz::body_offsets::{BodyFork, BodyOffsets};

    use super::*;
    use crate::test_util::{SynthBid, SynthBlock};

    #[test]
    fn body_root_too_short_returns_zero_hash() {
        // Less than the 396-byte fixed prefix → zero root.
        assert_eq!(body_root(&[0u8; 100]), [0u8; 32]);
    }

    #[test]
    fn body_root_is_deterministic() {
        let body = [0u8; 396];
        assert_eq!(body_root(&body), body_root(&body));
    }

    /// The Gloas body without `eth1_data` and the `deposits` offset.
    fn heze_from_gloas(gloas: &[u8]) -> Vec<u8> {
        const REMOVED: u32 = (ETH1_DATA_SIZE + 4) as u32;
        let [ps, atts, att, deposits, exits, bls, bid, ptc, requests] =
            BeaconBlockBodyFuluView::VARIABLE_OFFSETS;
        let shifted = |at: usize| {
            (u32::from_le_bytes(gloas[at..at + 4].try_into().unwrap()) - REMOVED).to_le_bytes()
        };

        let mut heze = gloas[..96].to_vec();
        heze.extend_from_slice(&gloas[96 + ETH1_DATA_SIZE..ps]);
        for at in [ps, atts, att, exits] {
            heze.extend_from_slice(&shifted(at));
        }
        heze.extend_from_slice(&gloas[deposits + 8..bls]);
        for at in [bls, bid, ptc, requests] {
            heze.extend_from_slice(&shifted(at));
        }
        heze.extend_from_slice(&gloas[BEACON_BLOCK_BODY_FIXED..]);
        heze
    }

    #[test]
    fn heze_body_parses_as_gloas_without_the_eth1_fields() {
        let block = SynthBlock::gloas(7, SynthBid::new(&[0xAB; 48]));
        let gloas_bytes = SignedBeaconBlockView::body(block.bytes());
        let heze_bytes = heze_from_gloas(gloas_bytes);
        let gloas = BodyOffsets::validated(gloas_bytes, BodyFork::Gloas).unwrap();
        let heze = BodyOffsets::validated(&heze_bytes, BodyFork::Heze).unwrap();
        assert!(BeaconBlockBodyHezeView::check_canonical(&heze_bytes));

        assert_eq!(heze.randao_reveal(), gloas.randao_reveal());
        assert_eq!(heze.graffiti(), gloas.graffiti());
        assert_eq!(heze.sync_aggregate(), gloas.sync_aggregate());
        assert_eq!(heze.proposer_slashings(), gloas.proposer_slashings());
        assert_eq!(heze.attester_slashings(), gloas.attester_slashings());
        assert_eq!(heze.attestations(), gloas.attestations());
        assert_eq!(heze.voluntary_exits(), gloas.voluntary_exits());
        assert_eq!(heze.bls_changes(), gloas.bls_changes());
        assert_eq!(heze.signed_bid(), gloas.signed_bid());
        assert_eq!(heze.payload_attestations(), gloas.payload_attestations());
        assert_eq!(heze.parent_execution_requests(), gloas.parent_execution_requests());
        assert_eq!((heze.eth1_data(), heze.deposits()), (None, None));

        let heze_root = HashedBody::of(&heze);
        assert_eq!(heze_root.fork, BlockFork::Heze);
        assert_eq!(heze_root.root, BeaconBlockBodyHezeView::hash_tree_root(&heze_bytes));
        assert_ne!(heze_root.root, BeaconBlockBodyGloasView::hash_tree_root(gloas_bytes));
    }
}

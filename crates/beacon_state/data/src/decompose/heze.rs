use blst::min_pk::PublicKey;

use super::{
    common::{DecomposeError, F7_OFF, F8, F11_OFF, StateLayout},
    gloas::{self, G_DEPOSIT_BALANCE_TO_CONSUME, G_DEPOSIT_REQUESTS_START_INDEX},
};
use crate::{BeaconState, SpecConfig};

/// EIP-8015 drops `eth1_data`, `eth1_data_votes` and `eth1_deposit_index`,
/// which sit between `historical_roots` and `validators`, and
/// `deposit_requests_start_index`. Every later field moves down.
const ETH1_FIELDS: usize = F11_OFF - F8;
const DEPOSIT_REQUESTS_START_INDEX: usize =
    G_DEPOSIT_BALANCE_TO_CONSUME - G_DEPOSIT_REQUESTS_START_INDEX;

/// Heze fixed-part position of the Gloas field at `gloas_pos`.
pub(super) const fn position(gloas_pos: usize) -> usize {
    assert!(gloas_pos <= F8 || gloas_pos >= F11_OFF, "eth1 fields have no Heze position");
    let mut pos = gloas_pos;
    if gloas_pos > F7_OFF {
        pos -= ETH1_FIELDS;
    }
    if gloas_pos > G_DEPOSIT_REQUESTS_START_INDEX {
        assert!(gloas_pos >= G_DEPOSIT_BALANCE_TO_CONSUME, "removed in Heze");
        pos -= DEPOSIT_REQUESTS_START_INDEX;
    }
    pos
}

pub(super) fn decompose(
    ssz: &[u8],
    cfg: &SpecConfig,
    pubkeys: Option<&[PublicKey]>,
) -> Result<BeaconState, DecomposeError> {
    gloas::decompose_with_layout(ssz, cfg, pubkeys, StateLayout::Heze)
}

use silver_beacon_state_data::{
    B256, SYNC_SUBCOMMITTEE_MASK_WORDS, SYNC_SUBCOMMITTEE_SIZE, Slot, StateView, SyncSubcommittee,
    bls::{self, SigBatch},
};
use silver_common::{
    SYNC_COMMITTEE_SUBNETS,
    ssz_view::{
        SIGNED_CONTRIBUTION_AND_PROOF_SIZE, SYNC_COMMITTEE_MSG_SIZE,
        SignedSyncCommitteeProofView as Contribution, SyncCommitteeView,
    },
};

use crate::{feedback::Feedback, merkle, ssz_hash, unverified::Unverified};

pub struct SyncVote {
    pub(super) slot: Slot,
    pub(super) subnet: u64,
    pub(super) validator: u64,
    pub(super) block_root: B256,
    /// Every seat the validator holds in the subcommittee.
    pub(super) positions: [u64; SYNC_SUBCOMMITTEE_MASK_WORDS],
}

impl SyncVote {
    pub fn prepare(
        message: &[u8; SYNC_COMMITTEE_MSG_SIZE],
        subnet: u64,
        view: &StateView<'_>,
        fork_data_root: &B256,
    ) -> Result<Unverified<Self>, Feedback> {
        debug_assert!(subnet < SYNC_COMMITTEE_SUBNETS as u64);
        let slot = SyncCommitteeView::slot(message);
        let validator = SyncCommitteeView::validator_index(message);
        if validator as usize >= view.validators.count() {
            return Err(Feedback::reject("sync message validator out of range"));
        }
        let committee = SyncSubcommittee::of(view, slot, subnet as usize);
        let positions = committee.positions(validator as usize, &view.validators);
        if positions.iter().all(|&word| word == 0) {
            return Err(Feedback::reject("sync message validator not in subcommittee"));
        }
        let block_root = *SyncCommitteeView::beacon_block_root(message);
        let domain = bls::domain_from_fork_data(bls::DOMAIN_SYNC_COMMITTEE, fork_data_root);
        Ok(Unverified {
            vote: Self { slot, subnet, validator, block_root, positions },
            pubkey: *view.validators.pubkey_decompressed(validator as usize),
            signing_root: bls::compute_signing_root(&block_root, &domain),
            signature: *SyncCommitteeView::signature(message),
        })
    }

    /// `(validator, slot, subnet)`.
    pub fn dedup_key(&self) -> (u64, Slot, u64) {
        (self.validator, self.slot, self.subnet)
    }
}

/// Pushes the selection proof, the outer signature and the contribution's
/// own. A contribution must name someone, and only committee members.
pub(super) fn push_signatures(
    contribution: &[u8; SIGNED_CONTRIBUTION_AND_PROOF_SIZE],
    view: &StateView<'_>,
    fork_data_root: &B256,
    sig_batch: &mut SigBatch,
) -> Result<(), Feedback> {
    let slot = Contribution::slot(contribution);
    let subcommittee = Contribution::subcommittee_index(contribution);
    let aggregator = Contribution::aggregator_index(contribution);
    let block_root = Contribution::beacon_block_root(contribution);
    let bits = Contribution::aggregation_bits(contribution);
    let selection_proof = Contribution::selection_proof(contribution);
    let signature = Contribution::contribution_signature(contribution);

    if aggregator as usize >= view.validators.count() {
        return Err(Feedback::reject("contribution aggregator out of range"));
    }
    let committee = SyncSubcommittee::of(view, slot, subcommittee as usize);
    if !committee.contains(aggregator as usize, &view.validators) {
        return Err(Feedback::reject("contribution aggregator not in subcommittee"));
    }

    let domain = |ty| bls::domain_from_fork_data(ty, fork_data_root);
    let sr_sp = bls::compute_signing_root(
        &ssz_hash::hash_tree_root_sync_selection_data(slot, subcommittee),
        &domain(bls::DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF),
    );
    let contribution_root =
        ssz_hash::hash_tree_root_sync_contribution(slot, block_root, subcommittee, bits, signature);
    let cap_root = ssz_hash::hash_tree_root_contribution_and_proof(
        aggregator,
        &contribution_root,
        selection_proof,
    );
    let sr_outer =
        bls::compute_signing_root(&cap_root, &domain(bls::DOMAIN_CONTRIBUTION_AND_PROOF));
    let sr_agg = bls::compute_signing_root(block_root, &domain(bls::DOMAIN_SYNC_COMMITTEE));

    let mut participants = 0usize;
    let mut unknown = false;
    let aggregator_pk = view.validators.pubkey_decompressed(aggregator as usize);
    sig_batch.push_one(aggregator_pk, selection_proof, sr_sp);
    sig_batch.push_one(aggregator_pk, Contribution::signature(contribution), sr_outer);
    sig_batch.push_aggregate(
        (0..SYNC_SUBCOMMITTEE_SIZE).filter_map(|i| {
            if bits[i / 8] & (1 << (i % 8)) == 0 {
                return None;
            }
            participants += 1;
            let Some(vi) = committee.validator_at(i, &view.validators) else {
                unknown = true;
                return None;
            };
            Some(view.validators.pubkey_decompressed(vi))
        }),
        signature,
        sr_agg,
    );
    if unknown || participants == 0 {
        return Err(Feedback::reject("contribution bad signature"));
    }
    Ok(())
}

pub fn is_sync_aggregator(selection_proof: &[u8; 96]) -> bool {
    const TARGET_AGGREGATORS_PER_SYNC_SUBCOMMITTEE: u64 = 16;
    let modulo = (SYNC_SUBCOMMITTEE_SIZE as u64 / TARGET_AGGREGATORS_PER_SYNC_SUBCOMMITTEE).max(1);
    let h = merkle::sha256(selection_proof);
    u64::from_le_bytes(h[0..8].try_into().unwrap()) % modulo == 0
}

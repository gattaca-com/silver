use silver_beacon_state_data::{
    B256, Epoch, SLOTS_PER_EPOCH, SYNC_SUBCOMMITTEE_MASK_WORDS, SYNC_SUBCOMMITTEE_SIZE, Slot,
    StateView, SyncSubcommittee,
    bls::{self, PublicKey, SigBatch},
};
use silver_common::{
    SYNC_COMMITTEE_SUBNETS,
    ssz_view::{
        SIGNED_CONTRIBUTION_AND_PROOF_SIZE, SYNC_COMMITTEE_MSG_SIZE, SYNC_SUBCOMMITTEE_BITS_SIZE,
        SignedSyncCommitteeProofView, SyncCommitteeView,
    },
};

use crate::{feedback::Feedback, merkle, ssz_hash};

/// Admitted by the pool, not yet checked against a state.
pub struct SyncMessage {
    pub(super) slot: Slot,
    pub(super) subnet: u64,
    pub(super) validator: u64,
    pub(super) block_root: B256,
    signature: [u8; 96],
}

/// Valid but for its signature.
pub struct PreparedSyncMessage {
    pub(super) message: SyncMessage,
    /// Every seat the validator holds in the subcommittee.
    pub(super) positions: [u64; SYNC_SUBCOMMITTEE_MASK_WORDS],
    pubkey: PublicKey,
    signing_root: B256,
}

impl SyncMessage {
    pub(super) fn parse(data: &[u8], subnet: u64) -> Result<Self, Feedback> {
        let buf: &[u8; SYNC_COMMITTEE_MSG_SIZE] =
            data.try_into().map_err(|_| Feedback::reject("sync message size"))?;
        if subnet >= SYNC_COMMITTEE_SUBNETS as u64 {
            return Err(Feedback::reject("sync message subnet out of range"));
        }
        Ok(Self {
            slot: SyncCommitteeView::slot(buf),
            subnet,
            validator: SyncCommitteeView::validator_index(buf),
            block_root: *SyncCommitteeView::beacon_block_root(buf),
            signature: *SyncCommitteeView::signature(buf),
        })
    }

    pub fn epoch(&self) -> Epoch {
        self.slot / SLOTS_PER_EPOCH
    }

    pub fn prepare(
        self,
        view: &StateView<'_>,
        fork_data_root: &B256,
    ) -> Result<PreparedSyncMessage, Feedback> {
        let validator = self.validator as usize;
        if validator >= view.validators.count() {
            return Err(Feedback::reject("sync message validator out of range"));
        }
        let committee = SyncSubcommittee::of(view, self.slot, self.subnet as usize);
        let positions = committee.positions(validator, &view.validators);
        if positions.iter().all(|&word| word == 0) {
            return Err(Feedback::reject("sync message validator not in subcommittee"));
        }
        let domain = bls::domain_from_fork_data(bls::DOMAIN_SYNC_COMMITTEE, fork_data_root);
        Ok(PreparedSyncMessage {
            positions,
            pubkey: *view.validators.pubkey_decompressed(validator),
            signing_root: bls::compute_signing_root(&self.block_root, &domain),
            message: self,
        })
    }
}

impl PreparedSyncMessage {
    pub fn pubkey_and_root(&self) -> (&PublicKey, &B256) {
        (&self.pubkey, &self.signing_root)
    }

    pub fn signature(&self) -> &[u8; 96] {
        &self.message.signature
    }

    /// `(validator, slot, subnet)`.
    pub fn dedup_key(&self) -> (u64, Slot, u64) {
        (self.message.validator, self.message.slot, self.message.subnet)
    }
}

/// A `SignedContributionAndProof`.
pub struct SyncContribution<'a> {
    buf: &'a [u8; SIGNED_CONTRIBUTION_AND_PROOF_SIZE],
    pub(super) slot: Slot,
    pub(super) subcommittee: u64,
    pub(super) aggregator: u64,
    pub(super) block_root: B256,
}

impl<'a> SyncContribution<'a> {
    pub(super) fn parse(data: &'a [u8]) -> Result<Self, Feedback> {
        let buf = data.try_into().map_err(|_| Feedback::reject("contribution size"))?;
        let subcommittee = SignedSyncCommitteeProofView::subcommittee_index(buf);
        if subcommittee >= SYNC_COMMITTEE_SUBNETS as u64 {
            return Err(Feedback::reject("contribution subcommittee out of range"));
        }
        Ok(Self {
            buf,
            slot: SignedSyncCommitteeProofView::slot(buf),
            subcommittee,
            aggregator: SignedSyncCommitteeProofView::aggregator_index(buf),
            block_root: *SignedSyncCommitteeProofView::beacon_block_root(buf),
        })
    }

    pub fn epoch(&self) -> Epoch {
        self.slot / SLOTS_PER_EPOCH
    }

    pub(super) fn bits(&self) -> &'a [u8; SYNC_SUBCOMMITTEE_BITS_SIZE] {
        SignedSyncCommitteeProofView::aggregation_bits(self.buf)
    }

    pub(super) fn signature(&self) -> &'a [u8; 96] {
        SignedSyncCommitteeProofView::contribution_signature(self.buf)
    }

    fn selection_proof(&self) -> &'a [u8; 96] {
        SignedSyncCommitteeProofView::selection_proof(self.buf)
    }

    pub(super) fn is_from_aggregator(&self) -> bool {
        is_sync_aggregator(self.selection_proof())
    }

    /// Pushes the selection proof, the outer signature and the contribution's
    /// own. A contribution must name someone, and only committee members.
    pub fn push_signatures(
        &self,
        view: &StateView<'_>,
        fork_data_root: &B256,
        sig_batch: &mut SigBatch,
    ) -> Result<(), Feedback> {
        let aggregator = self.aggregator as usize;
        if aggregator >= view.validators.count() {
            return Err(Feedback::reject("contribution aggregator out of range"));
        }
        let committee = SyncSubcommittee::of(view, self.slot, self.subcommittee as usize);
        if !committee.contains(aggregator, &view.validators) {
            return Err(Feedback::reject("contribution aggregator not in subcommittee"));
        }

        let domain = |ty| bls::domain_from_fork_data(ty, fork_data_root);
        let sr_sp = bls::compute_signing_root(
            &ssz_hash::hash_tree_root_sync_selection_data(self.slot, self.subcommittee),
            &domain(bls::DOMAIN_SYNC_COMMITTEE_SELECTION_PROOF),
        );
        let contribution_root = ssz_hash::hash_tree_root_sync_contribution(
            self.slot,
            &self.block_root,
            self.subcommittee,
            self.bits(),
            self.signature(),
        );
        let cap_root = ssz_hash::hash_tree_root_contribution_and_proof(
            self.aggregator,
            &contribution_root,
            self.selection_proof(),
        );
        let sr_outer =
            bls::compute_signing_root(&cap_root, &domain(bls::DOMAIN_CONTRIBUTION_AND_PROOF));
        let sr_agg =
            bls::compute_signing_root(&self.block_root, &domain(bls::DOMAIN_SYNC_COMMITTEE));

        let mut participants = 0usize;
        let mut unknown = false;
        let aggregator_pk = view.validators.pubkey_decompressed(aggregator);
        sig_batch.push_one(aggregator_pk, self.selection_proof(), sr_sp);
        sig_batch.push_one(
            aggregator_pk,
            SignedSyncCommitteeProofView::signature(self.buf),
            sr_outer,
        );
        let bits = self.bits();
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
            self.signature(),
            sr_agg,
        );
        if unknown || participants == 0 {
            return Err(Feedback::reject("contribution bad signature"));
        }
        Ok(())
    }
}

pub fn is_sync_aggregator(selection_proof: &[u8; 96]) -> bool {
    const TARGET_AGGREGATORS_PER_SYNC_SUBCOMMITTEE: u64 = 16;
    let modulo = (SYNC_SUBCOMMITTEE_SIZE as u64 / TARGET_AGGREGATORS_PER_SYNC_SUBCOMMITTEE).max(1);
    let h = merkle::sha256(selection_proof);
    u64::from_le_bytes(h[0..8].try_into().unwrap()) % modulo == 0
}

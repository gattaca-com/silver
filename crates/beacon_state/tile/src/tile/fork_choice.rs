use std::mem;

use flux::spine::SpineProducers;
use flux_profiler::timed;
use silver_beacon_state_data::{
    B256, BodyFork, BodyOffsets, Checkpoint, PTC_SIZE, PtcCommittee, SLOTS_PER_EPOCH, Slot,
    StateId, StateView,
    bls::{self, CheckedSignature},
};
use silver_common::{
    BeaconStateEvent, PayloadValidationStatus, SYNC_FETCH_CEILING, hex32,
    ssz_view::{
        PAYLOAD_ATTESTATION_SIZE, PayloadAttestationDataView as PayloadAttestationData,
        PayloadAttestationMessageView as PayloadAttestationMessage,
        PayloadAttestationView as PayloadAttestation, SignedBeaconBlockView,
    },
};
use silver_ssz::ssz_view::PAYLOAD_ATTESTATION_MESSAGE_SIZE;

use super::{
    BeaconStateTile, MAXIMUM_GOSSIP_CLOCK_DISPARITY, Producers, SelectedHead,
    shuffling_cache::ShufflingRequest,
};
use crate::{
    fork_choice::PTC_MASK_WORDS,
    stf,
    tile::{Feedback, gossip::PreparedPtc},
};

struct PayloadCommittee<'a>(&'a PtcCommittee);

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
    fn aggregate_positions(&self, bits: &[u8]) -> [u64; PTC_MASK_WORDS] {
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

impl BeaconStateTile {
    #[timed]
    pub(super) fn refresh_justified_balances(&mut self) {
        let jc = self.fork_choice.justified_checkpoint;
        if !self.fork_choice.justified.stale(jc) {
            return;
        }

        let sid = self.justified_state();
        let validators = self.state.read_view(sid).validators;
        self.fork_choice.justified.install(jc, validators);
    }

    /// Justified is lifted only to resident roots; fall back to the head if
    /// somehow absent (boot before the anchor node is wired).
    fn justified_state(&mut self) -> StateId {
        self.checkpoint_state(self.fork_choice.justified_checkpoint).unwrap_or(self.last_applied)
    }

    /// `false` when none is pending.
    pub(super) fn justified_balances_step(&mut self) -> bool {
        if !mem::take(&mut self.justified_balances_pending) {
            return false;
        }
        self.precompute_justified_balances();
        true
    }

    /// The checkpoint the head's epoch would justify is fixed by the head's
    /// first block; build its balance snapshot now, off the block frame.
    #[timed]
    pub(super) fn precompute_justified_balances(&mut self) {
        let epoch = self.last_applied_block_slot() / SLOTS_PER_EPOCH;
        let Some(idx) = self.fork_choice.find_node_idx(&self.head_block_root()) else {
            return;
        };
        let Some(root) = self.fork_choice.checkpoint_block_of(idx, epoch * SLOTS_PER_EPOCH) else {
            return;
        };
        let cp = Checkpoint { epoch, root };
        if !self.fork_choice.justified.wants_candidate(cp) {
            return;
        }
        let Some(sid) = self.checkpoint_state(cp) else {
            return;
        };
        let validators = self.state.read_view(sid).validators;
        self.fork_choice.justified.precompute(cp, validators);
    }

    /// The spec's checkpoint state. With the boundary slot skipped, the root's
    /// post-state predates the epoch transition that sets effective balances.
    fn checkpoint_state(&mut self, cp: Checkpoint) -> Option<StateId> {
        let idx = self.fork_choice.find_node_idx(&cp.root)?;
        let block_state = self.fork_choice.node(idx).state_id;
        Some(self.epoch_start_state(block_state, cp.epoch * SLOTS_PER_EPOCH))
    }

    #[timed]
    pub(super) fn recompute_head(&mut self, emit: impl FnMut(BeaconStateEvent)) {
        self.fork_choice.on_tick(self.ticker.current_slot());
        // Lift first: an epoch-boundary block's post-state may advance the
        // justified checkpoint, and `lift_checkpoints` reads the head post-state
        // (`last_applied`). Lifting before the refresh lets
        // `refresh_justified_balances` rebuild the snapshot for the *new*
        // checkpoint and fold weight against the new balances in this same pass.
        self.lift_checkpoints();
        self.refresh_justified_balances();
        self.weigh_boost_parent_equivocators();
        self.fork_choice.recompute_head();
        self.follow_head(emit);
        self.shuffling_cache.protect_head(&self.state.read_view(self.last_applied));
    }

    /// Runs on every recompute: a slashing can add equivocators mid-slot.
    fn weigh_boost_parent_equivocators(&mut self) {
        let Some(parent) = self.fork_choice.equivocated_boost_parent() else { return };
        let justified = self.justified_state();
        let node = self.fork_choice.node(parent);
        let slot = node.slot;
        let view = self.state.read_view(node.state_id);
        let request = ShufflingRequest::new(&view, slot / SLOTS_PER_EPOCH)
            .expect("shuffling decision is in the block's state history");
        let shuffling = self.shuffling_cache.get(request);
        let committees = (0..shuffling.committees_per_slot)
            .flat_map(|index| shuffling.committee(slot, index).iter().copied());
        let validators = self.state.read_view(justified).validators;
        self.fork_choice.weigh_boost_parent_equivocators(committees, validators);
    }

    /// A block that lost fork choice, or a reorg by weight alone, leaves
    /// `last_applied` off the head; move it to the head's state, advanced as
    /// far as `last_applied` was.
    fn follow_head(&mut self, emit: impl FnMut(BeaconStateEvent)) {
        let head = self.canonical_state_id();
        let head_slot = self.slot_state_at(head).slot;
        if self.slot_state_at(head).latest_block_root == self.head_block_root() {
            return;
        }
        self.last_applied = self.state_at(head, head_slot.max(self.head_state_slot()));
        self.publish_head_state(emit);
    }

    pub(super) fn publish_chain_change(
        &mut self,
        selected: SelectedHead,
        producers: &mut Producers,
    ) {
        let head = selected.observation.root;
        let replay = std::mem::take(&mut self.replay_sync_gaps);
        if head == self.last_seen_head_root && !replay {
            return;
        }

        let floor = if let Some(lca_slot) =
            self.fork_choice.lca_slot(self.last_seen_head_root, head)
        {
            crate::BeaconStateCounters::Reorgs.inc();
            silver_log::info!(
                from = hex32(&self.last_seen_head_root),
                to = hex32(&head),
                lca_slot,
                "fork-choice reorg"
            );
            producers.produce(BeaconStateEvent::Reorg { lca_slot });
            lca_slot
        } else {
            let old = self.fork_choice.find_node_idx(&self.last_seen_head_root).expect("ancestor");
            self.fork_choice.node(old).slot
        };

        // Control's tail can still be near finality after a retarget.
        let floor = if replay { 0 } else { floor };
        self.remaining_sync_gaps = self.publish_sync_gaps(selected.idx, floor, producers);
        self.last_seen_head_root = head;
    }

    /// Bound the walk by parent links. One link can skip more than a whole
    /// window.
    pub(super) fn publish_sync_gaps(
        &self,
        mut idx: usize,
        floor: Slot,
        producers: &mut Producers,
    ) -> Option<(usize, Slot)> {
        let mut gaps = [0; SYNC_FETCH_CEILING as usize];
        let mut count = 0;
        for _ in 0..SYNC_FETCH_CEILING {
            let child = self.fork_choice.node(idx);
            if child.slot <= floor {
                break;
            }
            let Some(parent) = self.fork_choice.parent(idx) else { break };
            if child.slot.saturating_sub(parent.slot) > 1 {
                gaps[count] = idx;
                count += 1;
            }
            idx = child.parent_ix;
        }

        for &child_idx in gaps[..count].iter().rev() {
            let child = self.fork_choice.node(child_idx);
            producers.produce(BeaconStateEvent::SyncGap {
                parent_slot: self.fork_choice.node(child.parent_ix).slot,
                child_slot: child.slot,
                child_root: child.block_root,
            });
        }
        (self.fork_choice.node(idx).slot > floor && self.fork_choice.parent(idx).is_some())
            .then_some((idx, floor))
    }

    /// Monotonically lift fork-choice justified/finalized from the head post-
    /// state, but only to roots present in our node list — during sync the
    /// post-state often names checkpoints from blocks we never imported.
    pub(super) fn lift_checkpoints(&mut self) {
        let (j, f) = self.head_checkpoints();
        self.fork_choice.update_checkpoints(j, f);
    }

    /// Slot-start hook: fold the previous slot's deferred votes, then advance
    /// the store time and refold the head.
    #[timed]
    pub(super) fn fork_choice_tick(&mut self, emit: impl FnMut(BeaconStateEvent)) {
        let n = self.head_validator_count();
        self.fork_choice.drain_pending_votes(n, self.ticker.current_slot());
        self.recompute_head(emit);
    }

    /// Index bundle of fork-choice's canonical tip. For gossip-object
    /// validation per spec ("the head state").
    pub(super) fn canonical_state_id(&self) -> StateId {
        let head_root = self.fork_choice.find_head();
        let idx = self
            .fork_choice
            .find_node_idx(&head_root)
            .expect("find_head returns a node-resident root");
        self.fork_choice.node(idx).state_id
    }

    /// EL payload verdict, from either newPayload or an FCU response.
    pub(super) fn on_payload_verdict(
        &mut self,
        block_root: &B256,
        latest_valid_hash: Option<B256>,
        status: PayloadValidationStatus,
        emit: impl FnMut(BeaconStateEvent),
    ) {
        match status {
            PayloadValidationStatus::Valid => {
                self.fork_choice.on_payload_valid(block_root);
            }
            PayloadValidationStatus::Invalid => {
                self.fork_choice.on_payload_invalid(block_root, latest_valid_hash);
                self.recompute_head(emit);
            }
            // Optimistic: EL still syncing; verdict arrives on a later FCU.
            PayloadValidationStatus::Syncing | PayloadValidationStatus::Accepted => {}
            PayloadValidationStatus::Unanswered | PayloadValidationStatus::Refused => {
                unreachable!("fork choice only takes an EL answer that judged the payload")
            }
        }
    }

    fn payload_committee(
        &self,
        root: &B256,
        slot: Slot,
    ) -> Option<(StateView<'_>, PayloadCommittee<'_>)> {
        let idx = self.fork_choice.find_node_idx(root)?;
        let node = self.fork_choice.node(idx);
        if node.slot != slot {
            return None;
        }
        let view = self.state.read_view(node.state_id);
        let committee =
            stf::get_ptc(&view.epoch, self.spec.gloas_fork_epoch, view.slot.current_epoch(), slot)?;
        Some((view, PayloadCommittee(committee)))
    }

    pub(super) fn prepare_ptc(&mut self, ssz: &[u8]) -> Result<PreparedPtc, Feedback> {
        if ssz.len() != PAYLOAD_ATTESTATION_MESSAGE_SIZE {
            return Err(Feedback::reject("ptc message size"));
        }
        let buf: &[u8; PAYLOAD_ATTESTATION_MESSAGE_SIZE] =
            ssz[..PAYLOAD_ATTESTATION_MESSAGE_SIZE].try_into().unwrap();

        let validator_index = PayloadAttestationMessage::validator_index(buf);
        let data = PayloadAttestationMessage::data(buf);
        if !PayloadAttestationData::check_canonical(data) {
            return Err(Feedback::reject("ptc non-canonical bool"));
        }
        let block_root = *PayloadAttestationData::beacon_block_root(data);
        let slot = PayloadAttestationData::slot(data);
        let present = PayloadAttestationData::payload_present(data);
        let da = PayloadAttestationData::blob_data_available(data);

        if !self.ticker.is_current_slot_with_disparity(slot, MAXIMUM_GOSSIP_CLOCK_DISPARITY) {
            return Err(self.slot_window_miss(slot));
        }
        self.seen_ptc
            .rotate_to(self.ticker.latest_slot_with_disparity(MAXIMUM_GOSSIP_CLOCK_DISPARITY));
        if self.seen_ptc.contains(slot, validator_index as usize) {
            return Err(Feedback::AlreadySeen);
        }

        let Some((rv, committee)) = self.payload_committee(&block_root, slot) else {
            if self.pending_blocks.failed_transition(&block_root) {
                return Err(Feedback::reject("ptc block failed validation"));
            }
            return Err(Feedback::Ignore);
        };
        let ptc_positions = committee.positions(|member| member == validator_index);
        if ptc_positions.iter().all(|&word| word == 0) {
            return Err(Feedback::reject("ptc validator not in committee"));
        };
        if validator_index as usize >= rv.validators.count() {
            return Err(Feedback::reject("ptc validator out of range"));
        }

        let pubkey = *rv.validators.pubkey_decompressed(validator_index as usize);
        let genesis_validators_root = rv.imm.genesis_validators_root;
        let fork_version = rv.epoch.fork_version_at(slot / SLOTS_PER_EPOCH);
        let domain = bls::domain_from_fork_data(
            bls::DOMAIN_PTC_ATTESTER,
            &self.fork_data_roots.root(fork_version, &genesis_validators_root),
        );
        let signing_root =
            bls::compute_signing_root(&stf::hash_payload_attestation_data(data), &domain);
        let signature = *PayloadAttestationMessage::signature(buf);

        Ok(PreparedPtc {
            block_root,
            slot,
            validator: validator_index,
            ptc_positions,
            present,
            da,
            pubkey,
            signing_root,
            signature,
        })
    }

    pub(super) fn commit_ptc(&mut self, p: &PreparedPtc, signature: &CheckedSignature) {
        // Gossip's clock disparity also admits the slot that just ended. Its
        // votes came too late to count towards the head.
        if p.slot >= self.ticker.current_slot() {
            self.fork_choice.record_ptc_votes(&p.block_root, &p.ptc_positions, p.present, p.da);
        }
        self.seen_ptc.mark(p.slot, p.validator as usize);
        self.payload_attestation_pool.insert(
            &p.block_root,
            p.slot,
            p.present,
            p.da,
            &p.ptc_positions,
            &signature.into_sig(),
        );
    }

    pub(super) fn notify_ptc_from_block(&mut self, block_data: &[u8], body_fork: BodyFork) {
        let body = SignedBeaconBlockView::body(block_data);
        let Some(section) =
            BodyOffsets::new(body, body_fork).ok().and_then(|body| body.payload_attestations())
        else {
            return;
        };

        for pa in section.as_chunks::<PAYLOAD_ATTESTATION_SIZE>().0 {
            let data = PayloadAttestation::data(pa);
            let root = PayloadAttestationData::beacon_block_root(data);
            let slot = PayloadAttestationData::slot(data);
            let Some((_, committee)) = self.payload_committee(root, slot) else {
                continue;
            };
            let positions = committee.aggregate_positions(PayloadAttestation::aggregation_bits(pa));
            self.fork_choice.record_ptc_votes(
                root,
                &positions,
                PayloadAttestationData::payload_present(data),
                PayloadAttestationData::blob_data_available(data),
            );
        }
    }
}

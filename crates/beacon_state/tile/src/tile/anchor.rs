use silver_beacon_state_data::{
    B256, BeaconBlockHeader, BeaconStateOwner, Checkpoint, SLOTS_PER_EPOCH, StateId,
    hash_tree_root_block_header,
};
use silver_common::hex32;

use super::BeaconStateTile;
use crate::{
    components::{
        fork_choice::{AnchorPayload, ForkChoice},
        last_announced::LastAnnounced,
    },
    ssz_hash,
};

impl BeaconStateTile {
    /// Anchor block root. Compute on a local header copy so the state's
    /// `latest_block_header.state_root` stays `[0;32]` — the first
    /// post-bootstrap `process_slot` hashes that canonical state and a
    /// patched value would shift the result.
    pub(super) fn roll_anchor(
        owner: &mut BeaconStateOwner,
        expected_root: Option<B256>,
    ) -> (StateId, BeaconBlockHeader) {
        let mut writer = owner.fresh_fork_writer();
        let rv = writer.read();
        let mut header = rv.slot.state().latest_block_header;
        if header.state_root == [0u8; 32] {
            header.state_root = ssz_hash::hash_tree_root_state(&rv);
        }
        let real_root = hash_tree_root_block_header(&header);
        if let Some(expected) = expected_root {
            assert_eq!(
                real_root,
                expected,
                "checkpoint state anchors to 0x{}, expected 0x{}",
                hex32(&real_root),
                hex32(&expected)
            );
        }
        writer.view.slot.state_mut().latest_block_root = real_root;
        (writer.commit(), header)
    }

    /// Seed fork choice from the freshly-anchored real state and publish the
    /// `anchor` — the second half of `new` for a non-stub state. (Caches are
    /// already sized for the real validator count in `new`.)
    pub(super) fn seed_anchor(
        &mut self,
        anchor: StateId,
        header: BeaconBlockHeader,
        validators_capacity: usize,
    ) {
        let slot = self.states.slot_state(anchor).slot;

        let (block_root, anchor_payload) = {
            let rv = self.states.read_view(anchor);
            let slot_state = rv.slot.state();
            let anchor_payload = if rv.since_gloas() {
                AnchorPayload::Gloas {
                    latest_block_hash: slot_state.latest_block_hash,
                    bid_block_hash: slot_state.latest_execution_payload_bid.block_hash,
                }
            } else {
                AnchorPayload::PreGloas(slot_state.latest_execution_payload_header.block_hash)
            };
            (slot_state.latest_block_root, anchor_payload)
        };

        let trusted = Checkpoint { epoch: slot.div_ceil(SLOTS_PER_EPOCH), root: block_root };
        self.bootstrap_root = block_root;
        self.last_announced = LastAnnounced::new(header.slot, block_root);

        // A checkpoint state can be ahead of its latest block. Peers need
        // the block's slot in Status.
        self.fork_choice = ForkChoice::init(
            trusted,
            trusted,
            header.slot,
            block_root,
            header.state_root,
            anchor_payload,
            anchor,
            validators_capacity,
            self.spec.gloas_fork_epoch,
        );

        let unsent = self.states.adopt(anchor);
        self.states.publish(unsent);

        self.assert_within_weak_subjectivity();

        // Warm {E-1, E, E+1} shufflings and aggregates before the first
        // message, so no block or attestation pays a shuffle inline.
        let anchor_epoch = slot / SLOTS_PER_EPOCH;
        self.states.precompute_shufflings(anchor_epoch + 1);
        self.states.precompute_shufflings(anchor_epoch);
        let validators = self.states.read_view(anchor).validators;
        self.fork_choice.precompute_justified_balances(trusted, validators);
    }

    pub fn assert_within_weak_subjectivity(&mut self) {
        if !self.verify_weak_subjectivity {
            return;
        }

        let ws_period =
            self.states.weak_subjectivity_period(&self.spec, self.states.last_applied());
        let checkpoint_epoch = self.head_state_slot() / SLOTS_PER_EPOCH;
        let current_epoch = self.ticker.current_slot() / SLOTS_PER_EPOCH;
        assert!(
            current_epoch <= checkpoint_epoch + ws_period,
            "checkpoint epoch {checkpoint_epoch} is outside the weak-subjectivity period \
             ({ws_period} epochs); wall epoch {current_epoch} — refusing stale anchor \
             (override with `disable_weak_subjectivity_check = true` in the config)",
        );
    }
}

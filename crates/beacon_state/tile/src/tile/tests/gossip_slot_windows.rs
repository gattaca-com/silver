use silver_common::ssz_view::{
    EXECUTION_PAYLOAD_BID_MIN, ProposerPreferencesView, SIGNED_EXECUTION_PAYLOAD_BID_MIN,
    SIGNED_PROPOSER_PREFERENCES_SIZE,
};

use super::*;
use crate::fork_choice::compute_shuffling_lookahead_start_slot;

const SLOT_MS: u64 = 12_000;
const DISPARITY_MS: u64 = MAXIMUM_GOSSIP_CLOCK_DISPARITY.as_millis() as u64;
const EXIT_ELIGIBLE_EPOCH: Epoch = 256;

#[derive(Debug, PartialEq)]
enum PeerOutcome {
    Relayed,
    OutOfRange,
    Rejected,
    Silent,
}

struct SlotWindowRig {
    tile: BeaconStateTile,
    gossip: GossipProducer,
    adapter: SpineAdapter<SilverSpine>,
    _spine: TestSpine,
}

impl SlotWindowRig {
    fn new(start_slot: Slot, spec: SpecConfig) -> Self {
        let (mut tile, gossip, _rpc, spine, adapter) =
            tile_with_producers_on(start_slot, BeaconState::empty_test(0), spec);
        seed_tile_with_keys(&mut tile, 4, start_slot);
        Self { tile, gossip, adapter, _spine: spine }
    }

    fn gloas() -> Self {
        Self::new(0, SpecConfig { gloas_fork_epoch: 0, ..SpecConfig::mainnet() })
    }

    fn exits() -> Self {
        Self::new(EXIT_ELIGIBLE_EPOCH * SLOTS_PER_EPOCH, SpecConfig::mainnet())
    }

    fn deliver(&mut self, topic: GossipTopic, bytes: &[u8], since_genesis_ms: u64) -> PeerOutcome {
        self.tile.ticker.set_since_genesis_ms(since_genesis_ms);
        self.adapter.consume(|_: PeerEvent, _| {});
        let msg = gossip_msg(&mut self.gossip, bytes, topic);
        self.tile.on_gossip(msg, &mut self.adapter.producers);

        let mut outcome = PeerOutcome::Silent;
        self.adapter.consume(|event: PeerEvent, _| {
            let next = match event {
                PeerEvent::SendGossip { .. } => PeerOutcome::Relayed,
                PeerEvent::P2pGossipOutOfRange { .. } => PeerOutcome::OutOfRange,
                PeerEvent::P2pGossipInvalidMsg { .. } => PeerOutcome::Rejected,
                _ => return,
            };
            assert_eq!(outcome, PeerOutcome::Silent, "a second outcome: {next:?}");
            outcome = next;
        });
        outcome
    }

    fn publish(
        &mut self,
        topic: GossipTopic,
        bytes: &[u8],
        since_genesis_ms: u64,
    ) -> LocalGossipResult {
        self.tile.ticker.set_since_genesis_ms(since_genesis_ms);
        self.adapter.consume(|_: BeaconStateEvent, _| {});
        let msg = NewGossipMsg {
            stream_id: LOCAL_GOSSIP_STREAM_ID,
            ..gossip_msg(&mut self.gossip, bytes, topic)
        };
        self.tile.on_gossip(msg, &mut self.adapter.producers);

        let mut verdict = None;
        self.adapter.consume(|event: BeaconStateEvent, _| {
            if let BeaconStateEvent::LocalGossipVerdict { result, .. } = event {
                verdict = Some(result);
            }
        });
        verdict.expect("a local message gets a verdict")
    }

    fn assert_out_of_range(
        &mut self,
        topic: GossipTopic,
        bytes: &[u8],
        since_genesis_ms: u64,
        local_failure: LocalGossipFailure,
    ) {
        assert_eq!(self.deliver(topic, bytes, since_genesis_ms), PeerOutcome::OutOfRange);
        assert_eq!(self.publish(topic, bytes, since_genesis_ms), Err(local_failure));
    }

    fn signed_preferences(
        &mut self,
        proposal_slot: Slot,
    ) -> [u8; SIGNED_PROPOSER_PREFERENCES_SIZE] {
        let epoch = proposal_slot / SLOTS_PER_EPOCH;
        let lookahead_start = compute_shuffling_lookahead_start_slot(epoch);
        let state = self.tile.epoch_start_state(self.tile.last_applied, lookahead_start);
        let view = self.tile.state.read_view(state);
        let proposer = view.epoch.proposer_at((proposal_slot - lookahead_start) as usize).unwrap();

        let mut bytes = [0u8; SIGNED_PROPOSER_PREFERENCES_SIZE];
        bytes[..32].copy_from_slice(&ANCHOR_ROOT);
        bytes[32..40].copy_from_slice(&proposal_slot.to_le_bytes());
        bytes[40..48].copy_from_slice(&proposer.to_le_bytes());
        let domain = bls::compute_domain(
            bls::DOMAIN_PROPOSER_PREFERENCES,
            self.tile.spec.fork_version_at(epoch),
            &view.imm.genesis_validators_root,
        );
        let root = ProposerPreferencesView::hash_tree_root(bytes[..76].try_into().unwrap());
        let signing_root = bls::compute_signing_root(&root, &domain);
        let key = proposer as usize % test_signing::PRIVKEY_HEX.len();
        bytes[76..].copy_from_slice(&test_signing::sign(key, &signing_root));
        bytes
    }

    fn signed_exit(&self, exit_epoch: Epoch) -> [u8; SIGNED_VOLUNTARY_EXIT_SIZE] {
        test_signing::sign_voluntary_exit(0, exit_epoch, 0, &seed_immutable(&self.tile))
    }

    fn replace_head_state(&mut self, edited: StateId) {
        let head = self.tile.canonical_state_id();
        for id in self.tile.fork_choice.live_state_ids_mut().filter(|id| **id == head) {
            *id = edited;
        }
    }
}

fn bid_on_an_unknown_parent(slot: Slot) -> Vec<u8> {
    let mut signed = vec![0u8; SIGNED_EXECUTION_PAYLOAD_BID_MIN];
    put_u32(&mut signed, 0, 100);
    let bid = &mut signed[100..];
    bid[32..64].fill(0xAA);
    bid[64..96].fill(0xBB);
    bid[164..172].copy_from_slice(&slot.to_le_bytes());
    put_u32(bid, 188, EXECUTION_PAYLOAD_BID_MIN);
    signed
}

#[test]
fn preferences_outside_their_slot_window_are_out_of_range() {
    let topic = GossipTopic::ProposerPreferences;
    let mut rig = SlotWindowRig::gloas();

    let closing = rig.signed_preferences(1);
    let closes_ms = SLOT_MS + DISPARITY_MS;
    rig.assert_out_of_range(topic, &closing, closes_ms + 1, LocalGossipFailure::TooOld);
    assert_eq!(rig.deliver(topic, &closing, closes_ms), PeerOutcome::Relayed);

    let opening = rig.signed_preferences(2 * SLOTS_PER_EPOCH);
    let opens_ms = SLOTS_PER_EPOCH * SLOT_MS - DISPARITY_MS;
    rig.assert_out_of_range(topic, &opening, opens_ms - 1, LocalGossipFailure::Future);
    assert_eq!(rig.deliver(topic, &opening, opens_ms), PeerOutcome::Relayed);
}

#[test]
fn exit_for_a_future_epoch_is_out_of_range() {
    let topic = GossipTopic::VoluntaryExit;
    let mut rig = SlotWindowRig::exits();
    let exit_epoch = EXIT_ELIGIBLE_EPOCH + 1;
    let exit = rig.signed_exit(exit_epoch);

    let opens_ms = exit_epoch * SLOTS_PER_EPOCH * SLOT_MS - DISPARITY_MS;
    rig.assert_out_of_range(topic, &exit, opens_ms - 1, LocalGossipFailure::Future);
    assert_eq!(rig.deliver(topic, &exit, opens_ms), PeerOutcome::Relayed);
}

#[test]
fn bid_for_neither_the_current_nor_the_next_slot_is_out_of_range() {
    let topic = GossipTopic::ExecutionPayloadBid;
    let mut rig = SlotWindowRig::gloas();
    let slot = 10;
    let bid = bid_on_an_unknown_parent(slot);

    let opens_ms = (slot - 1) * SLOT_MS - DISPARITY_MS;
    let closes_ms = (slot + 1) * SLOT_MS + DISPARITY_MS;
    rig.assert_out_of_range(topic, &bid, opens_ms - 1, LocalGossipFailure::Future);
    rig.assert_out_of_range(topic, &bid, closes_ms + 1, LocalGossipFailure::TooOld);

    let before_attestations_are_due = opens_ms;
    for since_genesis_ms in [before_attestations_are_due, slot * SLOT_MS, closes_ms] {
        assert_eq!(rig.deliver(topic, &bid, since_genesis_ms), PeerOutcome::Silent);
    }
}

#[test]
fn preferences_before_the_gloas_fork_are_ignored() {
    let spec = SpecConfig { gloas_fork_epoch: 1, ..SpecConfig::mainnet() };
    let mut rig = SlotWindowRig::new(0, spec);
    let preferences = rig.signed_preferences(1);

    let outcome = rig.deliver(GossipTopic::ProposerPreferences, &preferences, 3 * SLOT_MS);
    assert_eq!(outcome, PeerOutcome::Silent);
}

#[test]
fn exit_the_state_cannot_take_yet_is_ignored() {
    let now_ms = EXIT_ELIGIBLE_EPOCH * SLOTS_PER_EPOCH * SLOT_MS;

    let mut exiting = SlotWindowRig::exits();
    let head = exiting.tile.canonical_state_id();
    let validators_idx = {
        let mut state = exiting.tile.state.write();
        let mut validators = state.validators.roll_from(head.validators_idx);
        validators.set_exit_epoch(0, EXIT_ELIGIBLE_EPOCH + 5);
        validators.commit()
    };
    exiting.replace_head_state(StateId { validators_idx, ..head });

    let mut withdrawing = SlotWindowRig::exits();
    let head = withdrawing.tile.canonical_state_id();
    let pending_idx = {
        let mut state = withdrawing.tile.state.write();
        let mut pending = state.pending.roll_from(head.pending_idx);
        pending.partial_withdrawals.push(PendingPartialWithdrawal {
            index: 0,
            amount: 1,
            withdrawable_epoch: u64::MAX,
        });
        pending.commit()
    };
    withdrawing.replace_head_state(StateId { pending_idx, ..head });

    for mut rig in [exiting, withdrawing] {
        let exit = rig.signed_exit(0);
        assert_eq!(rig.deliver(GossipTopic::VoluntaryExit, &exit, now_ms), PeerOutcome::Silent);
    }
}

#[test]
fn envelope_outside_the_block_wait_is_ignored() {
    let mut rig = SlotWindowRig::gloas();
    let slot = 10;
    let envelope = empty_signed_envelope(slot, [0xE5; 32]);

    for wall_slot in [slot - 2, slot + 10] {
        let outcome = rig.deliver(GossipTopic::ExecutionPayload, &envelope, wall_slot * SLOT_MS);
        assert_eq!(outcome, PeerOutcome::Silent, "wall slot {wall_slot}");
    }
}

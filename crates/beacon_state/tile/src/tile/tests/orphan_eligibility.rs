use silver_beacon_state_data::{FAR_FUTURE_EPOCH, ValidatorsWriteView};

use super::*;

const VALIDATORS: usize = 4;
const PROPOSER: u64 = 1;

struct Rig {
    tile: BeaconStateTile,
    gossip: GossipProducer,
    adapter: SpineAdapter<SilverSpine>,
    sink: SpineAdapter<SilverSpine>,
    _rpc: TProducer,
    _spine: TestSpine,
}

impl Rig {
    /// Following, with `PROPOSER` as `edit` leaves it in the finalized state,
    /// which is at slot 10 and whose lookahead names validator zero.
    fn finalized_with(wall_slot: Slot, edit: impl FnOnce(&mut Validator)) -> Self {
        let (mut tile, gossip, rpc, mut spine, mut adapter) = tile_with_producers(wall_slot);
        let (epoch_base, mut seeds) = build_seed_finalized(VALIDATORS, true);
        edit(&mut seeds[PROPOSER as usize]);
        arm_tile(&mut tile, epoch_base, &seeds, 10);
        let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
        sink.consume(|_: SyncNeed, _| {});
        adapter.consume(|_: PeerEvent, _| {});
        Self { tile, gossip, adapter, sink, _rpc: rpc, _spine: spine }
    }

    fn edit_head_registry(&mut self, edit: impl FnOnce(&mut ValidatorsWriteView<'_>)) {
        let mut state = self.tile.state.write();
        let mut registry = state.validators.roll_from(self.tile.last_applied.validators_idx);
        edit(&mut registry);
        self.tile.last_applied.validators_idx = registry.commit();
    }

    fn append_to_head_registry(&mut self, key: usize) -> u64 {
        let pubkey = test_signing::pubkey_pk(key);
        self.edit_head_registry(|registry| {
            registry.append(pubkey.to_bytes(), pubkey, Withdrawals::default());
        });
        VALIDATORS as u64
    }

    /// Whether a gossiped block on an unknown parent parks and asks for it.
    fn parks(&mut self, slot: Slot, proposer: u64) -> bool {
        self.deliver(empty_block_at(slot, proposer, root_with(slot, proposer as u8)))
    }

    fn deliver(&mut self, block: Vec<u8>) -> bool {
        let msg = gossip_msg(&mut self.gossip, &block, GossipTopic::BeaconBlock);
        assert!(self.tile.handle_gossip(msg.ssz, msg, false, &mut self.adapter.producers));
        let parked = self.tile.pending_blocks.holds(&block_root_fulu(&block));
        assert_eq!(!missing_blocks(&mut self.sink).is_empty(), parked);
        parked
    }

    fn penalties(&mut self) -> usize {
        let mut penalties = 0;
        self.adapter.consume(|event: PeerEvent, _| {
            penalties += usize::from(matches!(event, PeerEvent::P2pGossipInvalidMsg { .. }));
        });
        penalties
    }
}

#[test]
fn an_orphan_whose_proposer_cannot_propose_does_not_park() {
    let cases: [(&str, fn(&mut Validator)); 4] = [
        ("exited", |v| v.exit_epoch = 1),
        ("slashed", |v| v.slashed = true),
        ("activates later", |v| v.activation_epoch = 3),
        ("activation unassigned", |v| v.activation_epoch = FAR_FUTURE_EPOCH),
    ];
    for (case, edit) in cases {
        let mut rig = Rig::finalized_with(64, edit);
        for slot in [40, 64] {
            assert!(!rig.parks(slot, PROPOSER), "{case}, slot {slot}");
            assert!(rig.parks(slot, 0), "{case}, slot {slot}: an active proposer parks");
        }
        assert_eq!(rig.penalties(), 0, "{case}: honest peers may relay it");
    }
}

#[test]
fn an_orphan_parks_from_the_first_epoch_its_proposer_can_be_active() {
    let earliest_activation = 1 + SpecConfig::mainnet().max_seed_lookahead;
    let first_slot = earliest_activation * SLOTS_PER_EPOCH;
    let mut rig = Rig::finalized_with(first_slot, |v| v.activation_epoch = FAR_FUTURE_EPOCH);
    rig.tile.on_slot_start(first_slot, |_| {});
    let appended = rig.append_to_head_registry(VALIDATORS % test_signing::PRIVKEY_HEX.len());

    for proposer in [PROPOSER, appended] {
        assert!(!rig.parks(first_slot - 1, proposer), "proposer {proposer}");
        assert!(rig.parks(first_slot, proposer), "proposer {proposer}");
    }
}

#[test]
fn the_heads_own_exits_and_schedule_do_not_bind_an_orphan() {
    let mut rig = Rig::finalized_with(64, |_| {});
    rig.tile.on_slot_start(63, |_| {});
    rig.edit_head_registry(|registry| {
        registry.set_exit_epoch(1, 1);
        registry.set_slashed(2, true);
    });

    assert!(rig.parks(40, 1), "exited on the head's branch only");
    assert!(rig.parks(41, 2), "slashed on the head's branch only");
    assert!(rig.parks(64, 3), "not the proposer of the head's schedule");
    assert!(rig.parks(11, 0), "late");
}

/// Past the finalized registry the head's branch and the block's may have
/// given the index to different validators.
#[test]
fn an_unverifiable_key_past_the_finalized_registry_is_ignored() {
    let mut rig = Rig::finalized_with(64, |_| {});
    let appended = rig.append_to_head_registry(VALIDATORS + 1);
    assert!(!rig.parks(40, appended));
    assert_eq!(rig.penalties(), 0);

    let mut forged = empty_block_at(41, PROPOSER, root_with(41, 0));
    forged[108..116].copy_from_slice(&0u64.to_le_bytes());
    assert!(!rig.deliver(forged));
    assert_eq!(rig.penalties(), 1, "a finalized key is the same on every branch");
}

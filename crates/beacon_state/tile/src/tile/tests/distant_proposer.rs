use silver_beacon_state_data::ForkName;

use super::*;

const VALIDATORS: usize = 4;
const PARENT_SLOT: Slot = 10;

struct Rig {
    tile: BeaconStateTile,
    gossip: GossipProducer,
    adapter: SpineAdapter<SilverSpine>,
    _rpc: TProducer,
    _spine: TestSpine,
}

fn seeded_tile() -> BeaconStateTile {
    let mut tile = make_tile();
    seed_tile_with_keys(&mut tile, VALIDATORS, PARENT_SLOT);
    tile
}

/// Branches off the seeded state share its schedule: it depends on the seed
/// and the registry only.
fn scheduled_proposer(slot: Slot) -> u64 {
    let mut tile = seeded_tile();
    let epoch_start = tile.epoch_start_state(tile.last_applied, slot);
    lookahead_proposer(&tile.state.read_view(epoch_start), slot).unwrap()
}

fn signed_block(slot: Slot, proposer: u64, parent_root: B256) -> Vec<u8> {
    let stamp = slot * SpecConfig::mainnet().seconds_per_slot();
    let mut block = fulu_block_with_payload(slot, stamp, 0);
    block[108..116].copy_from_slice(&proposer.to_le_bytes());
    block[116..148].copy_from_slice(&parent_root);
    sign_block(&mut block);
    block
}

fn misproposed_block(slot: Slot, parent_root: B256) -> Vec<u8> {
    signed_block(slot, (scheduled_proposer(slot) + 1) % VALIDATORS as u64, parent_root)
}

fn is_mismatch(feedback: Feedback) -> bool {
    matches!(feedback, Feedback::Reject { reason: "proposer lookahead mismatch", .. })
}

impl Rig {
    fn new(wall_slot: Slot) -> Self {
        let (mut tile, gossip, rpc, spine, adapter) = tile_with_producers(wall_slot);
        seed_tile_with_keys(&mut tile, VALIDATORS, PARENT_SLOT);
        Self { tile, gossip, adapter, _rpc: rpc, _spine: spine }
    }

    /// A block in fork choice, off the head, from which nothing was advanced.
    fn cold_parent(&mut self, tag: u8) -> B256 {
        let root = root_with(tag.into(), tag);
        let anchor = self.tile.fork_choice.node(0).state_id;
        let mut state = self.tile.state.write();
        let mut slot_state = state.slot_states.roll_from(anchor.slot_idx);
        slot_state.state_mut().latest_block_root = root;
        let slot_idx = slot_state.commit();
        drop(state);
        self.tile.fork_choice.on_block(anchor_child(root, StateId { slot_idx, ..anchor }));
        root
    }

    fn deliver(&mut self, source: BlockSource, block: &[u8]) -> Feedback {
        self.deliver_watching_relay(source, block).0
    }

    fn deliver_watching_relay(&mut self, source: BlockSource, block: &[u8]) -> (Feedback, bool) {
        let (data, read) = publish_block_bytes(&mut self.gossip, block);
        let pin = self.tile.reader.acquire_in::<routes::PersistCaches>(read);
        let producers = &mut self.adapter.producers;
        let mut relayed = false;
        let feedback =
            self.tile.apply_block(&data, &pin, source, false, producers, |_, _| relayed = true);
        (feedback, relayed)
    }
}

#[test]
fn a_rejected_distant_block_leaves_no_state() {
    let slot = 3 * SLOTS_PER_EPOCH;
    let mut rig = Rig::new(slot);
    let head = rig.tile.last_applied;
    let cached = 10..18;
    for epoch in cached.clone() {
        rig.tile.epoch_start_state(head, epoch * SLOTS_PER_EPOCH);
    }

    let feedback = rig.deliver(BlockSource::Gossip, &misproposed_block(slot, ANCHOR_ROOT));

    assert!(is_mismatch(feedback), "{feedback:?}");
    assert!(rig.tile.precomputed_epochs.find(ANCHOR_ROOT, 3).is_none());
    for epoch in cached.clone() {
        assert!(rig.tile.precomputed_epochs.find(ANCHOR_ROOT, epoch).is_some(), "epoch {epoch}");
    }

    let mut untouched = seeded_tile();
    for epoch in cached {
        untouched.epoch_start_state(head, epoch * SLOTS_PER_EPOCH);
    }
    let next_epoch_entry =
        |tile: &mut BeaconStateTile| tile.epoch_start_state(head, 18 * SLOTS_PER_EPOCH).epoch_idx;
    assert_eq!(next_epoch_entry(&mut rig.tile), next_epoch_entry(&mut untouched));
}

#[test]
fn distant_checks_wait_longer_after_more_epochs() {
    for (epochs, wait) in [(3, 1), (8, 2)] {
        let slot = epochs * SLOTS_PER_EPOCH;
        let mut rig = Rig::new(slot + 1);
        let (first, second) = (rig.cold_parent(0xA0), rig.cold_parent(0xB0));

        let feedback = rig.deliver(BlockSource::Gossip, &misproposed_block(slot, first));
        assert!(is_mismatch(feedback), "{epochs} epochs: {feedback:?}");

        let refused = misproposed_block(slot + 1, second);
        for waited in 0..wait {
            rig.tile.ticker.set_since_genesis_ms((slot + 1 + waited) * 12_000);
            let feedback = rig.deliver(BlockSource::Gossip, &refused);
            assert!(matches!(feedback, Feedback::Ignore), "{epochs} epochs: {feedback:?}");
        }
        rig.tile.ticker.set_since_genesis_ms((slot + 1 + wait) * 12_000);
        let feedback = rig.deliver(BlockSource::Gossip, &refused);
        assert!(is_mismatch(feedback), "{epochs} epochs: {feedback:?}");
    }
}

#[test]
fn gossip_and_rpc_pace_distant_checks_apart() {
    let slot = 3 * SLOTS_PER_EPOCH;
    let mut rig = Rig::new(slot + 3);
    for (i, source) in [BlockSource::Gossip, BlockSource::Rpc].into_iter().enumerate() {
        let i = i as u64;
        let (first, second) = (rig.cold_parent(0xA0 + i as u8), rig.cold_parent(0xB0 + i as u8));
        let feedback = rig.deliver(source, &misproposed_block(slot + i, first));
        assert!(is_mismatch(feedback), "{source:?}: {feedback:?}");
        let feedback = rig.deliver(source, &misproposed_block(slot + 2 + i, second));
        assert!(matches!(feedback, Feedback::Ignore), "{source:?}: {feedback:?}");
    }
}

#[test]
fn a_known_schedule_needs_no_distant_check() {
    let slot = 3 * SLOTS_PER_EPOCH;
    let mut rig = Rig::new(slot + 2);
    rig.tile.on_slot_start(slot + 1, |_| {});
    let other = rig.cold_parent(0xA0);
    assert!(is_mismatch(rig.deliver(BlockSource::Gossip, &misproposed_block(slot, other))));

    let first_after_gap = signed_block(slot + 1, scheduled_proposer(slot + 1), ANCHOR_ROOT);
    let (feedback, relayed) = rig.deliver_watching_relay(BlockSource::Gossip, &first_after_gap);
    assert!(relayed, "{feedback:?}");
}

#[test]
fn replay_range_sync_and_local_blocks_are_not_paced() {
    let slot = 3 * SLOTS_PER_EPOCH;
    let syncing = SyncUpdate::SyncingHead { head_slot: 400, head_root: [9; 32] };
    type Deliver = fn(&mut Rig, &[u8]) -> Feedback;
    let sources: [(&str, SyncUpdate, Deliver); 3] = [
        ("replay", SyncUpdate::Following, |rig, block| rig.tile.try_apply_block(block, |_| {})),
        ("range sync", syncing, |rig, block| rig.deliver(BlockSource::Rpc, block)),
        ("local", SyncUpdate::Following, |rig, block| rig.deliver(BlockSource::LocalGossip, block)),
    ];
    for (name, target, deliver) in sources {
        let mut rig = Rig::new(slot + 1);
        rig.tile.sync_target = target;
        for i in 0..2 {
            let parent = rig.cold_parent(0xA0 + i as u8);
            let feedback = deliver(&mut rig, &misproposed_block(slot + i, parent));
            assert!(is_mismatch(feedback), "{name}, block {i}: {feedback:?}");
        }
    }
}

#[test]
fn a_correct_distant_block_is_relayed_and_keeps_its_epoch_start_state() {
    let slot = 3 * SLOTS_PER_EPOCH + 5;
    let mut rig = Rig::new(slot);
    let parent = rig.cold_parent(0xA0);
    let parent_state =
        rig.tile.fork_choice.node(rig.tile.fork_choice.find_node_idx(&parent).unwrap()).state_id;
    let block = signed_block(slot, scheduled_proposer(slot), parent);

    let (feedback, relayed) = rig.deliver_watching_relay(BlockSource::Gossip, &block);

    assert!(relayed, "{feedback:?}");
    let kept = rig.tile.precomputed_epochs.find(parent, 3).expect("the state at the epoch start");
    let one_shot = BeaconStateTile::process_slots_advance(
        &mut rig.tile.state,
        &rig.tile.spec,
        &mut rig.tile.stf_scratch,
        parent_state,
        3 * SLOTS_PER_EPOCH,
    );
    let root = |id| ssz_hash::hash_tree_root_state(&rig.tile.state.read_view(id));
    assert_eq!(root(kept), root(one_shot));
}

/// Whether the last boundary before the block's epoch, the one before it, or
/// both upgrade the fork.
#[test]
fn a_fork_upgrade_does_not_change_the_distant_proposer() {
    let slots = 3 * SLOTS_PER_EPOCH..4 * SLOTS_PER_EPOCH;
    let cases =
        [(2, u64::MAX, ForkName::Gloas), (3, u64::MAX, ForkName::Gloas), (2, 3, ForkName::Heze)];
    for (gloas_fork_epoch, heze_fork_epoch, upgraded) in cases {
        let spec = SpecConfig { gloas_fork_epoch, heze_fork_epoch, ..SpecConfig::mainnet() };
        let mut rig = Rig::new(slots.end);
        rig.tile.spec = Arc::new(spec);
        let head = rig.tile.last_applied;
        let epoch_start = rig.tile.epoch_start_state(head, slots.start);
        let view = rig.tile.state.read_view(epoch_start);
        assert_eq!(view.epoch.fork_name(view.imm), upgraded);
        let schedule: Vec<_> =
            slots.clone().map(|slot| (slot, lookahead_proposer(&view, slot).unwrap())).collect();
        assert!(schedule.iter().any(|&(_, proposer)| proposer != schedule[0].1));

        for (slot, proposer_index) in schedule {
            let parent_root = rig.cold_parent(slot as u8);
            let parent_idx = rig.tile.fork_choice.find_node_idx(&parent_root).unwrap();
            let parsed = ParsedBlock {
                header: BeaconBlockHeader {
                    slot,
                    proposer_index,
                    parent_root,
                    state_root: [0; 32],
                    body_root: [0; 32],
                },
                block_root: root_with(slot, 0xBB),
                has_data_columns: false,
                parent_state_id: rig.tile.fork_choice.node(parent_idx).state_id,
                fork: BlockFork::Fulu { payload_roots: Default::default() },
                parent_payload_status: PayloadStatus::Full,
            };
            let verdict = rig.tile.check_distant_proposer(&parsed, None);
            assert!(verdict.is_ok(), "{upgraded:?}, slot {slot}: {verdict:?}");
        }
    }
}

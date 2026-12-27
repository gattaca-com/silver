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
        let (mut tile, gossip, rpc, spine, mut adapter) = tile_with_producers(wall_slot);
        seed_tile_with_keys(&mut tile, VALIDATORS, PARENT_SLOT);
        adapter.consume(|_: PeerEvent, _| {});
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

    fn state_of(&self, block_root: &B256) -> StateId {
        let idx = self.tile.fork_choice.find_node_idx(block_root).unwrap();
        self.tile.fork_choice.node(idx).state_id
    }

    fn apply(&mut self, source: BlockSource, block: &[u8]) -> Feedback {
        let (data, read) = publish_block_bytes(&mut self.gossip, block);
        let pin = self.tile.reader.acquire_in::<routes::PersistCaches>(read);
        self.tile.apply_block(&data, &pin, source, false, &mut self.adapter.producers, |_, _| {})
    }

    fn receive(&mut self, source: BlockSource, block: &[u8]) {
        let producers = &mut self.adapter.producers;
        let handled = if source == BlockSource::Rpc {
            let (_, read) = publish_block_bytes(&mut self.gossip, block);
            let pin = self.tile.reader.acquire_in::<routes::PersistCaches>(read);
            self.tile.handle_rpc_block(TEST_STREAM_ID, pin, false, producers)
        } else {
            let msg = gossip_msg(&mut self.gossip, block, GossipTopic::BeaconBlock);
            self.tile.handle_gossip(msg.ssz, msg, false, producers)
        };
        assert!(handled);
    }

    fn step(&mut self) -> bool {
        self.tile.distant_check_step(&mut self.adapter.producers)
    }

    fn outcome(&mut self) -> Outcome {
        let mut outcome = Outcome::Ignored;
        self.adapter.consume(|event: PeerEvent, _| match event {
            PeerEvent::SendGossip { .. } => outcome = Outcome::Relayed,
            PeerEvent::P2pGossipInvalidMsg { .. } | PeerEvent::RpcMisbehaviour { .. } => {
                outcome = Outcome::Rejected
            }
            _ => {}
        });
        outcome
    }

    fn deliver(&mut self, source: BlockSource, block: &[u8]) -> Outcome {
        self.receive(source, block);
        while self.step() {}
        self.outcome()
    }

    fn root_of(&self, id: StateId) -> B256 {
        ssz_hash::hash_tree_root_state(&self.tile.state.read_view(id))
    }

    fn one_shot(&mut self, from: StateId, epoch: Epoch) -> StateId {
        let BeaconStateTile { state, spec, stf_scratch, .. } = &mut self.tile;
        BeaconStateTile::process_slots_advance(
            state,
            spec,
            stf_scratch,
            from,
            epoch * SLOTS_PER_EPOCH,
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Outcome {
    Relayed,
    Rejected,
    Ignored,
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

    let outcome = rig.deliver(BlockSource::Gossip, &misproposed_block(slot, ANCHOR_ROOT));

    assert_eq!(outcome, Outcome::Rejected);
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

        let outcome = rig.deliver(BlockSource::Gossip, &misproposed_block(slot, first));
        assert_eq!(outcome, Outcome::Rejected, "{epochs} epochs");

        let refused = misproposed_block(slot + 1, second);
        for waited in 0..wait {
            rig.tile.ticker.set_since_genesis_ms((slot + 1 + waited) * 12_000);
            let outcome = rig.deliver(BlockSource::Gossip, &refused);
            assert_eq!(outcome, Outcome::Ignored, "{epochs} epochs");
        }
        rig.tile.ticker.set_since_genesis_ms((slot + 1 + wait) * 12_000);
        let outcome = rig.deliver(BlockSource::Gossip, &refused);
        assert_eq!(outcome, Outcome::Rejected, "{epochs} epochs");
    }
}

#[test]
fn gossip_and_rpc_pace_distant_checks_apart() {
    let slot = 3 * SLOTS_PER_EPOCH;
    let mut rig = Rig::new(slot + 3);
    for (i, source) in [BlockSource::Gossip, BlockSource::Rpc].into_iter().enumerate() {
        let i = i as u64;
        let (first, second) = (rig.cold_parent(0xA0 + i as u8), rig.cold_parent(0xB0 + i as u8));
        let outcome = rig.deliver(source, &misproposed_block(slot + i, first));
        assert_eq!(outcome, Outcome::Rejected, "{source:?}");
        let outcome = rig.deliver(source, &misproposed_block(slot + 2 + i, second));
        assert_eq!(outcome, Outcome::Ignored, "{source:?}");
    }
}

#[test]
fn a_block_ignored_while_syncing_does_not_delay_the_next_check() {
    let slot = 3 * SLOTS_PER_EPOCH;
    let mut rig = Rig::new(slot);
    let parent = rig.cold_parent(0xA0);
    let block = misproposed_block(slot, parent);

    rig.tile.sync_target = SyncUpdate::SyncingHead { head_slot: 400, head_root: [9; 32] };
    assert_eq!(rig.deliver(BlockSource::Gossip, &block), Outcome::Ignored);

    rig.tile.sync_target = SyncUpdate::Following;
    assert_eq!(rig.deliver(BlockSource::Gossip, &block), Outcome::Rejected);
}

#[test]
fn a_known_schedule_needs_no_distant_check() {
    let slot = 3 * SLOTS_PER_EPOCH;
    let mut rig = Rig::new(slot + 2);
    rig.tile.on_slot_start(slot + 1, |_| {});
    let other = rig.cold_parent(0xA0);
    let outcome = rig.deliver(BlockSource::Gossip, &misproposed_block(slot, other));
    assert_eq!(outcome, Outcome::Rejected);

    let first_after_gap = signed_block(slot + 1, scheduled_proposer(slot + 1), ANCHOR_ROOT);
    rig.receive(BlockSource::Gossip, &first_after_gap);
    assert_eq!(rig.outcome(), Outcome::Relayed);
}

#[test]
fn replay_range_sync_and_local_blocks_are_not_paced() {
    let slot = 3 * SLOTS_PER_EPOCH;
    let syncing = SyncUpdate::SyncingHead { head_slot: 400, head_root: [9; 32] };
    type Deliver = fn(&mut Rig, &[u8]) -> Feedback;
    let sources: [(&str, SyncUpdate, Deliver); 3] = [
        ("replay", SyncUpdate::Following, |rig, block| rig.tile.try_apply_block(block, |_| {})),
        ("range sync", syncing, |rig, block| rig.apply(BlockSource::Rpc, block)),
        ("local", SyncUpdate::Following, |rig, block| rig.apply(BlockSource::LocalGossip, block)),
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
    let parent_state = rig.state_of(&parent);
    let block = signed_block(slot, scheduled_proposer(slot), parent);

    assert_eq!(rig.deliver(BlockSource::Gossip, &block), Outcome::Relayed);

    let kept = rig.tile.precomputed_epochs.find(parent, 3).expect("the state at the epoch start");
    let one_shot = rig.one_shot(parent_state, 3);
    assert_eq!(rig.root_of(kept), rig.root_of(one_shot));
}

/// Other forks commit between two pieces, as a block import does.
#[test]
fn a_distant_advance_shares_the_tile_with_other_work() {
    const EPOCHS: Epoch = 20;
    let slot = EPOCHS * SLOTS_PER_EPOCH;
    let mut rig = Rig::new(slot);
    let (parent, other) = (rig.cold_parent(0xA0), rig.cold_parent(0xB0));
    let (parent_state, other_state) = (rig.state_of(&parent), rig.state_of(&other));

    rig.receive(BlockSource::Rpc, &signed_block(slot, scheduled_proposer(slot), parent));
    assert_eq!(rig.outcome(), Outcome::Ignored);

    let mut advances = Vec::new();
    let mut pieces = 0;
    while rig.tile.precomputed_epochs.find(parent, EPOCHS).is_none() {
        assert!(rig.step(), "stopped after {pieces} pieces");
        pieces += 1;
        if pieces % 7 == 0 {
            advances.push(rig.one_shot(other_state, 2));
        }
    }
    assert!(pieces >= 3 * EPOCHS, "{pieces} pieces");
    assert!(!rig.step());

    let kept = rig.tile.precomputed_epochs.find(parent, EPOCHS).unwrap();
    let one_shot = rig.one_shot(parent_state, EPOCHS);
    assert_eq!(rig.root_of(kept), rig.root_of(one_shot));
    let other_one_shot = rig.one_shot(other_state, 2);
    for advance in advances {
        assert_eq!(rig.root_of(advance), rig.root_of(other_one_shot));
    }
}

#[test]
fn a_long_advance_keeps_one_state() {
    let entries_after = |epochs: Epoch| {
        let slot = epochs * SLOTS_PER_EPOCH;
        let mut rig = Rig::new(slot);
        let outcome = rig.deliver(BlockSource::Gossip, &misproposed_block(slot, ANCHOR_ROOT));
        assert_eq!(outcome, Outcome::Rejected);
        let head = rig.tile.last_applied;
        rig.one_shot(head, 1)
    };
    assert_eq!(entries_after(3), entries_after(40));
}

#[test]
fn a_block_under_check_is_not_checked_again() {
    let slot = 3 * SLOTS_PER_EPOCH;
    let mut rig = Rig::new(slot);
    let parent = rig.cold_parent(0xA0);
    let block = signed_block(slot, scheduled_proposer(slot), parent);
    rig.receive(BlockSource::Gossip, &block);

    let one_check = rig.tile.distant_checks.state_ids_mut().count();
    rig.receive(BlockSource::Rpc, &block);

    assert_eq!(rig.tile.distant_checks.state_ids_mut().count(), one_check);
    while rig.step() {}
    assert_eq!(rig.outcome(), Outcome::Relayed);
}

/// Another source's block on the same parent and epoch finds the answer there.
#[test]
fn a_check_answered_elsewhere_ends() {
    let slot = 3 * SLOTS_PER_EPOCH;
    let mut rig = Rig::new(slot + 1);
    let parent = rig.cold_parent(0xA0);
    rig.receive(BlockSource::Gossip, &misproposed_block(slot, parent));
    assert!(rig.step());
    let from = rig.state_of(&parent);
    rig.tile.epoch_start_state(from, slot);

    assert!(rig.step());

    assert!(!rig.step());
    assert_eq!(rig.outcome(), Outcome::Rejected);
}

#[test]
fn a_distant_check_survives_finalization() {
    let slot = 3 * SLOTS_PER_EPOCH;
    let mut rig = Rig::new(slot);
    let parent = rig.cold_parent(0xA0);
    rig.receive(BlockSource::Rpc, &signed_block(slot, scheduled_proposer(slot), parent));
    for _ in 0..3 {
        assert!(rig.step());
    }

    let ids = rig.tile.fork_choice.live_state_ids_mut().map(|id| *id).collect::<Vec<_>>();
    let winner = ids[0];
    let mut state = rig.tile.state.write();
    state.finalize(
        winner,
        rig.tile
            .fork_choice
            .live_state_ids_mut()
            .chain(std::iter::once(&mut rig.tile.last_applied))
            .chain(rig.tile.distant_checks.state_ids_mut()),
    );
    drop(state);

    while rig.step() {}
    let kept = rig.tile.precomputed_epochs.find(parent, 3).unwrap();
    let from = rig.state_of(&parent);
    let one_shot = rig.one_shot(from, 3);
    assert_eq!(rig.root_of(kept), rig.root_of(one_shot));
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

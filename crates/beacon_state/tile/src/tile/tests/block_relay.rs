use silver_common::{BroadcastValidation, LOCAL_GOSSIP_STREAM_ID, LocalGossipFailure, TReadMode};

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Receipt {
    slot: Slot,
    block_root: B256,
    stage: BlockStage,
    source: BlockSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Relayed {
    slot: Slot,
    block_root: B256,
}

fn fulu_relayed(bytes: &[u8]) -> Relayed {
    Relayed { slot: SignedBeaconBlockView::slot(bytes), block_root: block_root_fulu(bytes) }
}

impl GossipPublications {
    fn relays(&self) -> Vec<Relayed> {
        let blocks = self.relayed.iter().filter(|(topic, _)| *topic == GossipTopic::BeaconBlock);
        blocks.map(|(_, bytes)| fulu_relayed(bytes)).collect()
    }

    fn relayed_slashings(&self) -> Vec<&[u8]> {
        let is_slashing =
            |topic| matches!(topic, GossipTopic::ProposerSlashing | GossipTopic::AttesterSlashing);
        let slashings = self.relayed.iter().filter(|(topic, _)| is_slashing(*topic));
        slashings.map(|(_, bytes)| bytes.as_slice()).collect()
    }

    fn receipts(&self) -> Vec<Receipt> {
        self.events
            .iter()
            .filter_map(|event| match *event {
                BeaconStateEvent::BlockReceived { slot, block_root, stage, source, .. } => {
                    Some(Receipt { slot, block_root, stage, source })
                }
                _ => None,
            })
            .collect()
    }

    fn rejected(&self, block: &[u8]) -> Vec<BlockSource> {
        let root = block_root_fulu(block);
        self.events
            .iter()
            .filter_map(|event| match *event {
                BeaconStateEvent::BlockRejected { block_root, source } if block_root == root => {
                    Some(source)
                }
                _ => None,
            })
            .collect()
    }
}

fn fulu_from_genesis() -> SpecConfig {
    SpecConfig { fulu_fork_epoch: 0, ..SpecConfig::mainnet() }
}

fn sanity_file(name: &str, file: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("consensus-spec-tests/tests")
        .join(silver_preset::PRESET_BASE)
        .join("fulu/sanity/blocks/pyspec_tests")
        .join(name)
        .join(file);
    let raw = fs::read(&path)
        .unwrap_or_else(|e| panic!("{}: {e} (run `just ef-tests-download`)", path.display()));
    snap::Decoder::new().decompress_vec(&raw).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn sanity_fixture(name: &str) -> (Vec<u8>, Vec<u8>) {
    (sanity_file(name, "pre.ssz_snappy"), sanity_file(name, "blocks_0.ssz_snappy"))
}

struct BlockPublications {
    tile: BeaconStateTile,
    handoff: TestReader,
    gossip: GossipProducer,
    rpc: TProducer,
    replay: TProducer,
    adapter: SpineAdapter<SilverSpine>,
    sink: SpineAdapter<SilverSpine>,
    _spine: TestSpine,
}

impl BlockPublications {
    fn new(pre_ssz: &[u8], block_ssz: &[u8], target: SyncUpdate) -> Self {
        Self::at_wall_slot(pre_ssz, SignedBeaconBlockView::slot(block_ssz) + 1, target)
    }

    fn at_wall_slot(pre_ssz: &[u8], wall_slot: Slot, target: SyncUpdate) -> Self {
        let state = BeaconState::from_checkpoint(pre_ssz, &fulu_from_genesis(), &[])
            .unwrap_or_else(|e| panic!("decompose checkpoint: {e}"));
        let (mut tile, gossip, rpc, replay) =
            make_tile_with_producers(wall_slot, state, fulu_from_genesis());
        tile.sync_target = target;
        let handoff = TestReader::single(
            tile.events_producer.cache_ref(),
            "block_publications_handoff",
            TReadMode::Sliding,
        )
        .unwrap();
        let (mut spine, adapter) = spine_adapter(&tile);
        let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
        sink.consume(|_: BeaconStateEvent, _| {});
        sink.consume(|_: PeerEvent, _| {});
        Self { tile, handoff, gossip, rpc, replay, adapter, sink, _spine: spine }
    }

    fn on_gossip(&mut self, block_ssz: &[u8]) {
        let m = gossip_msg(&mut self.gossip, block_ssz, GossipTopic::BeaconBlock);
        self.tile.on_gossip(m, &mut self.adapter.producers);
    }

    fn on_gossip_from(&mut self, peer: usize, block_ssz: &[u8]) {
        let mut m = gossip_msg(&mut self.gossip, block_ssz, GossipTopic::BeaconBlock);
        m.gossip_peer = PeerConnectionId::new(peer, 1);
        m.stream_id = P2pStreamId::new(m.gossip_peer, 1, StreamProtocol::GossipSub, true);
        self.tile.on_gossip(m, &mut self.adapter.producers);
    }

    fn on_rpc_block(&mut self, block_ssz: &[u8]) {
        let (_, read) = publish_block_bytes(&mut self.rpc, block_ssz);
        self.tile.on_rpc_inbound(live_block_response(read), &mut self.adapter.producers);
    }

    fn on_replay(&mut self, block_ssz: &[u8]) {
        let (_, read) = publish_block_bytes(&mut self.replay, block_ssz);
        self.tile.on_replay(ReplayBlock::Block { ssz: read }, &mut self.adapter.producers);
    }

    fn on_local_gossip(&mut self, topic: GossipTopic, ssz: &[u8]) {
        let m = NewGossipMsg {
            stream_id: LOCAL_GOSSIP_STREAM_ID,
            ..gossip_msg(&mut self.gossip, ssz, topic)
        };
        self.tile.on_gossip(m, &mut self.adapter.producers);
    }

    fn on_block(&mut self, path: Path, block_ssz: &[u8]) {
        match path {
            Path::Gossip => self.on_gossip(block_ssz),
            Path::Rpc => self.on_rpc_block(block_ssz),
            Path::Replay => self.on_replay(block_ssz),
            Path::Local => self.on_local_gossip(GossipTopic::BeaconBlock, block_ssz),
        }
    }

    /// Publishes what the tile loop would after this step.
    fn drain(&mut self) -> GossipPublications {
        self.tile.publish_slashings(&mut self.adapter.producers);
        GossipPublications::drain(&mut self.sink, self.tile.reader.dynamic(), &mut self.handoff)
    }

    fn signed_by(&self, mut block: Vec<u8>, signer: u64) -> Vec<u8> {
        let epoch = SignedBeaconBlockView::slot(&block) / SLOTS_PER_EPOCH;
        let genesis_validators_root = self.tile.state.state().immutable.genesis_validators_root;
        let domain = bls::compute_domain(
            bls::DOMAIN_BEACON_PROPOSER,
            self.tile.spec.fork_version_at(epoch),
            &genesis_validators_root,
        );
        let signing_root = bls::compute_signing_root(&block_root_fulu(&block), &domain);
        let key = fixture_secret_key(signer as usize);
        block[4..100].copy_from_slice(&key.sign(&signing_root, bls::DST, &[]).to_bytes());
        block
    }

    fn equivocation_of(&self, block: &[u8]) -> Vec<u8> {
        self.signed_by(sibling_of(block), SignedBeaconBlockView::proposer_index(block))
    }
}

#[derive(Debug, Clone, Copy)]
enum Path {
    Gossip,
    Rpc,
    Replay,
    Local,
}

const SYNC_MODES: [SyncUpdate; 2] =
    [SyncUpdate::Following, SyncUpdate::SyncingHead { head_slot: 400, head_root: [9; 32] }];

/// Changing graffiti invalidates the signature and, even after re-signing,
/// the state root. This lets tests distinguish relay from successful import.
fn sibling_of(block: &[u8]) -> Vec<u8> {
    nth_sibling_of(block, 0)
}

fn nth_sibling_of(block: &[u8], n: usize) -> Vec<u8> {
    let mut sibling = block.to_vec();
    sibling[BODY + 96 + 72 + n] ^= 1; // graffiti, after randao_reveal and eth1_data
    sibling
}

fn stages_of(receipts: &[Receipt]) -> Vec<BlockStage> {
    receipts.iter().map(|r| r.stage).collect()
}

#[test]
fn a_gossip_relay_names_the_block_in_either_sync_mode() {
    let (pre_ssz, block_ssz) = sanity_fixture("attestation");
    let expected = fulu_relayed(&block_ssz);
    for target in
        [SyncUpdate::Following, SyncUpdate::SyncingHead { head_slot: 400, head_root: [9; 32] }]
    {
        let mut rig = BlockPublications::new(&pre_ssz, &block_ssz, target);
        rig.on_gossip(&block_ssz);

        let published = rig.drain();
        assert_eq!(published.relays(), [expected], "{target:?}");
        if target.is_following() {
            assert!(published.receipts().contains(&Receipt {
                slot: expected.slot,
                block_root: expected.block_root,
                stage: BlockStage::Applied,
                source: BlockSource::Gossip,
            }));
        }
    }
}

#[test]
fn an_rpc_block_is_imported_without_a_gossip_notification() {
    let (pre_ssz, block_ssz) = sanity_fixture("attestation");
    let expected = fulu_relayed(&block_ssz);
    for target in
        [SyncUpdate::Following, SyncUpdate::SyncingHead { head_slot: 400, head_root: [9; 32] }]
    {
        let mut rig = BlockPublications::new(&pre_ssz, &block_ssz, target);
        rig.on_rpc_block(&block_ssz);

        let published = rig.drain();
        assert!(published.relays().is_empty(), "{target:?}: RPC never requests relay");
        assert!(
            published
                .receipts()
                .iter()
                .any(|r| { r.block_root == expected.block_root && r.stage == BlockStage::Applied }),
            "{target:?}: the RPC block was imported"
        );
    }
}

#[test]
fn stalled_after_syncing_imports_gossip() {
    let (pre_ssz, block_ssz) = sanity_fixture("attestation");
    let expected = fulu_relayed(&block_ssz);
    let mut rig = BlockPublications::new(&pre_ssz, &block_ssz, SyncUpdate::SyncingHead {
        head_slot: 400,
        head_root: [9; 32],
    });
    rig.tile.on_sync_update(SyncUpdate::Stalled, &mut rig.adapter.producers);
    rig.on_gossip(&block_ssz);

    assert!(rig.drain().receipts().contains(&Receipt {
        slot: expected.slot,
        block_root: expected.block_root,
        stage: BlockStage::Applied,
        source: BlockSource::Gossip,
    }));
}

#[test]
fn a_blob_block_is_relayed_once_across_staging_and_import() {
    let (pre_ssz, block_ssz) = sanity_fixture("one_blob");
    let mut rig = BlockPublications::new(&pre_ssz, &block_ssz, SyncUpdate::Following);
    let expected = fulu_relayed(&block_ssz);

    rig.on_gossip(&block_ssz);
    let published = rig.drain();
    assert_eq!(published.relays(), [expected]);
    assert_eq!(stages_of(&published.receipts()), [BlockStage::AwaitData]);

    rig.on_gossip(&block_ssz);
    let repeated = rig.drain();
    assert!(repeated.relays().is_empty());

    rig.tile.handle_data_columns_available(
        expected.block_root,
        expected.slot,
        &mut rig.adapter.producers,
    );
    let imported = rig.drain();
    assert_eq!(stages_of(&imported.receipts()), [BlockStage::Applied]);
    assert!(imported.relays().is_empty(), "DA completion does not relay the block again");
}

/// 400 ms before `block_ssz`'s slot, inside the gossip clock disparity.
fn rig_before_slot(pre_ssz: &[u8], block_ssz: &[u8]) -> BlockPublications {
    let slot = SignedBeaconBlockView::slot(block_ssz);
    let mut rig = BlockPublications::at_wall_slot(pre_ssz, slot - 1, SyncUpdate::Following);
    let slot_ms = rig.tile.ticker.slot_duration().as_millis() as u64;
    rig.tile.ticker.set_since_genesis_ms(slot * slot_ms - 400);
    rig.tile.loop_body(&mut rig.adapter);
    rig.drain();
    rig
}

#[test]
fn early_block_is_relayed_at_once_and_boosted_when_its_slot_starts() {
    let (pre_ssz, block_ssz) = sanity_fixture("attestation");
    let expected = fulu_relayed(&block_ssz);
    for target in SYNC_MODES {
        let mut rig = rig_before_slot(&pre_ssz, &block_ssz);
        rig.on_gossip(&block_ssz);
        rig.tile.sync_target = target;
        rig.tile.loop_body(&mut rig.adapter);
        let early = rig.drain();
        assert_eq!(early.relays(), [expected]);
        assert_eq!(stages_of(&early.receipts()), [BlockStage::AwaitSlot]);
        assert!(rig.tile.fork_choice.find_node_idx(&expected.block_root).is_none());

        rig.on_rpc_block(&block_ssz);
        assert_eq!(stages_of(&rig.drain().receipts()), [BlockStage::AwaitSlot], "a repeat");

        rig.tile.ticker.set_current_slot(expected.slot);
        rig.tile.loop_body(&mut rig.adapter);
        let started = rig.drain();
        assert!(started.relays().is_empty(), "relayed on arrival");
        assert_eq!(stages_of(&started.receipts()), [BlockStage::Applied]);
        let idx = rig.tile.fork_choice.find_node_idx(&expected.block_root).expect("imported");
        assert!(rig.tile.fork_choice.node(idx).timely);
        assert_eq!(rig.tile.fork_choice.proposer_boost_root, expected.block_root);
        assert_eq!(rig.tile.fork_choice_head(), expected.block_root);
    }
}

#[test]
fn early_block_the_el_rejects_before_its_slot_is_never_imported() {
    let (pre_ssz, block_ssz) = sanity_fixture("attestation");
    let Relayed { slot, block_root } = fulu_relayed(&block_ssz);
    for target in SYNC_MODES {
        let mut rig = rig_before_slot(&pre_ssz, &block_ssz);
        rig.on_gossip(&block_ssz);
        rig.drain();
        rig.tile.sync_target = target;

        rig.sink.produce(EngineResp::NewPayload(EngineNewPayloadResp {
            block_root,
            status: PayloadValidationStatus::Invalid,
            latest_valid_hash: None,
        }));
        rig.tile.ticker.set_current_slot(slot);
        rig.tile.loop_body(&mut rig.adapter);

        let started = rig.drain();
        assert!(started.receipts().is_empty(), "{target:?}");
        assert_eq!(started.rejected(&block_ssz), [BlockSource::Gossip], "{target:?}");
    }
}

#[test]
fn early_blob_block_waits_for_both_its_columns_and_its_slot() {
    let (pre_ssz, block_ssz) = sanity_fixture("one_blob");
    let Relayed { slot, block_root } = fulu_relayed(&block_ssz);
    for columns_first in [true, false] {
        let mut rig = rig_before_slot(&pre_ssz, &block_ssz);
        rig.on_gossip(&block_ssz);
        assert_eq!(stages_of(&rig.drain().receipts()), [BlockStage::AwaitData]);

        let start_slot = |rig: &mut BlockPublications| {
            rig.tile.ticker.set_current_slot(slot);
            rig.tile.loop_body(&mut rig.adapter);
        };
        let deliver_columns = |rig: &mut BlockPublications| {
            rig.tile.handle_data_columns_available(block_root, slot, &mut rig.adapter.producers);
        };
        let steps: [&dyn Fn(&mut BlockPublications); 2] = if columns_first {
            [&deliver_columns, &start_slot]
        } else {
            [&start_slot, &deliver_columns]
        };

        steps[0](&mut rig);
        assert!(rig.drain().receipts().is_empty(), "columns_first={columns_first}");
        assert!(rig.tile.pending_blocks.is_staged(&block_root));

        steps[1](&mut rig);
        assert_eq!(stages_of(&rig.drain().receipts()), [BlockStage::Applied]);
        assert_eq!(rig.tile.fork_choice.proposer_boost_root, block_root);
    }
}

/// A missing parent fails precheck before signature verification. The parent's
/// import retries the child through the block handler.
#[test]
fn parked_blocks_keep_their_source_and_relay_when_admitted() {
    let (pre_ssz, first) = sanity_fixture("attestation");
    let second = sanity_file("attestation", "blocks_1.ssz_snappy");
    for source in [BlockSource::Gossip, BlockSource::LocalGossip] {
        let mut rig = BlockPublications::new(&pre_ssz, &second, SyncUpdate::Following);
        let submit = |rig: &mut BlockPublications, block: &[u8]| match source {
            BlockSource::LocalGossip => drop(rig.on_local(block, BroadcastValidation::Gossip)),
            _ => rig.on_gossip(block),
        };

        submit(&mut rig, &second);
        let parked = rig.drain();
        assert_eq!(stages_of(&parked.receipts()), [BlockStage::AwaitParent]);
        assert!(parked.relays().is_empty(), "the missing parent prevents validation");
        let child = parked.receipts()[0].block_root;

        submit(&mut rig, &first);
        let released = rig.drain();
        assert_eq!(released.relays(), [fulu_relayed(&first), fulu_relayed(&second)]);
        let of_child =
            released.receipts().into_iter().filter(|r| r.block_root == child).collect::<Vec<_>>();
        assert_eq!(stages_of(&of_child), [BlockStage::Applied]);
        assert!(parked.receipts().iter().chain(&of_child).all(|r| r.source == source));
    }
}

#[test]
fn parked_block_imports_after_its_relay_copy_expires() {
    let (pre_ssz, first) = sanity_fixture("attestation");
    let second = sanity_file("attestation", "blocks_1.ssz_snappy");
    let mut rig = BlockPublications::new(&pre_ssz, &second, SyncUpdate::Following);
    rig.on_gossip(&second);
    let parked = rig.drain();
    let child = parked.receipts()[0].block_root;
    for _ in 0..20 {
        let read = tcache_write(&mut rig.gossip.frames, &[0; 1 << 16]);
        rig.tile.reader.discard(read);
        rig.tile.reader.free();
    }
    rig.on_gossip(&first);
    let released = rig.drain();
    assert_eq!(released.relays(), [fulu_relayed(&first)]);
    assert!(
        released.receipts().iter().any(|r| r.block_root == child && r.stage == BlockStage::Applied)
    );
}

#[test]
fn a_relay_request_does_not_imply_successful_import() {
    let pre_ssz = sanity_file("invalid_incorrect_state_root", "pre.ssz_snappy");
    let block_ssz = sanity_file("invalid_incorrect_state_root", "blocks_0.ssz_snappy");
    let mut rig = BlockPublications::new(&pre_ssz, &block_ssz, SyncUpdate::Following);

    rig.on_gossip(&block_ssz);
    let published = rig.drain();
    let expected = fulu_relayed(&block_ssz);
    assert_eq!(published.relays(), [expected]);
    assert!(published.receipts().is_empty());
    assert!(
        published.events.iter().any(|event| matches!(event,
            BeaconStateEvent::BlockRejected { block_root, source: BlockSource::Gossip }
                if *block_root == expected.block_root
        )),
        "state transition rejected the relayed block"
    );
}

/// Gossip validation never runs a block's own transition, so neither the
/// relayed copy nor a repeat of it is charged to the delivering peer.
#[test]
fn transition_failures_charge_no_peer() {
    for name in ["invalid_incorrect_state_root", "invalid_old_style_deposit_rejected"] {
        let (pre_ssz, block_ssz) = sanity_fixture(name);
        let mut rig = BlockPublications::new(&pre_ssz, &block_ssz, SyncUpdate::Following);

        rig.on_gossip(&block_ssz);
        let first = rig.drain();
        assert_eq!(first.relays(), [fulu_relayed(&block_ssz)], "{name}");
        assert_eq!(first.rejected(&block_ssz), [BlockSource::Gossip], "{name}");
        assert_eq!(first.invalid_msgs, 0, "{name}");

        rig.on_gossip(&block_ssz);
        let repeat = rig.drain();
        assert!(repeat.relays().is_empty(), "{name}");
        assert_eq!(repeat.invalid_msgs, 0, "{name}");
    }
}

#[test]
fn a_block_with_a_bad_signature_reports_nothing() {
    let (pre_ssz, block_ssz) = sanity_fixture("attestation");
    let mut forged = block_ssz.clone();
    forged[4] ^= 0xFF; // the proposer signature occupies [4..100)

    for target in
        [SyncUpdate::Following, SyncUpdate::SyncingHead { head_slot: 400, head_root: [9; 32] }]
    {
        let mut rig = BlockPublications::new(&pre_ssz, &block_ssz, target);
        rig.on_gossip(&forged);
        let published = rig.drain();
        assert!(published.receipts().is_empty(), "{target:?}");
        assert!(published.relays().is_empty(), "{target:?}: a bad signature cannot be relayed");
    }
}

/// The API checked a local block's signature, so a forgery is caught there,
/// not here.
#[test]
fn local_block_skips_its_signature_check() {
    let (pre_ssz, block_ssz) = sanity_fixture("attestation");
    let mut forged = block_ssz.clone();
    forged[4] ^= 0xFF;

    let mut rig = BlockPublications::new(&pre_ssz, &block_ssz, SyncUpdate::Following);
    rig.on_gossip(&forged);
    assert!(rig.drain().relays().is_empty(), "from the network, the forgery is caught");

    let mut rig = BlockPublications::new(&pre_ssz, &block_ssz, SyncUpdate::Following);
    rig.on_local(&forged, BroadcastValidation::Gossip);
    let published = rig.drain();
    assert_eq!(published.relays(), [fulu_relayed(&block_ssz)]);
    assert_eq!(published.verdicts(), [Ok(())]);
}

#[test]
fn a_replayed_block_reports_no_gossip() {
    let (pre_ssz, block_ssz) = sanity_fixture("attestation");
    let mut rig = BlockPublications::new(&pre_ssz, &block_ssz, SyncUpdate::Following);

    rig.on_replay(&block_ssz);

    assert_eq!(
        rig.tile.head_state_slot(),
        SignedBeaconBlockView::slot(&block_ssz),
        "replay imported the block"
    );
    let published = rig.drain();
    assert!(published.receipts().is_empty(), "replay emits no block receipts");
    assert!(published.relays().is_empty(), "replay requests no gossip relay");
}

impl BlockPublications {
    fn on_local(&mut self, block_ssz: &[u8], validation: BroadcastValidation) -> NewGossipMsg {
        let m = NewGossipMsg {
            stream_id: LOCAL_GOSSIP_STREAM_ID,
            validation,
            ..gossip_msg(&mut self.gossip, block_ssz, GossipTopic::BeaconBlock)
        };
        self.tile.on_gossip(m, &mut self.adapter.producers);
        m
    }
}

#[test]
fn consensus_validation_relays_a_local_block_once_its_transition_passes() {
    let (pre_ssz, block_ssz) = sanity_fixture("attestation");
    for validation in
        [BroadcastValidation::Consensus, BroadcastValidation::ConsensusAndEquivocation]
    {
        let mut rig = BlockPublications::new(&pre_ssz, &block_ssz, SyncUpdate::Following);
        rig.on_local(&block_ssz, validation);
        let published = rig.drain();
        assert_eq!(published.relays(), [fulu_relayed(&block_ssz)], "{validation:?}");
        assert_eq!(published.verdicts(), [Ok(())], "{validation:?}");
        assert_eq!(stages_of(&published.receipts()), [BlockStage::Applied], "{validation:?}");
    }
}

#[test]
fn consensus_validation_never_relays_a_block_its_transition_rejects() {
    let pre_ssz = sanity_file("invalid_incorrect_state_root", "pre.ssz_snappy");
    let block_ssz = sanity_file("invalid_incorrect_state_root", "blocks_0.ssz_snappy");
    let mut rig = BlockPublications::new(&pre_ssz, &block_ssz, SyncUpdate::Following);

    rig.on_local(&block_ssz, BroadcastValidation::Consensus);
    let published = rig.drain();
    assert!(published.relays().is_empty(), "gossip validation alone no longer relays it");
    assert_eq!(published.verdicts(), [Err(LocalGossipFailure::Invalid)]);
}

/// The relay answers the publisher; the rejection reaches it as an event.
#[test]
fn a_gossip_validated_block_that_fails_import_is_relayed_then_rejected() {
    let pre_ssz = sanity_file("invalid_incorrect_state_root", "pre.ssz_snappy");
    let block_ssz = sanity_file("invalid_incorrect_state_root", "blocks_0.ssz_snappy");
    let mut rig = BlockPublications::new(&pre_ssz, &block_ssz, SyncUpdate::Following);

    rig.on_local(&block_ssz, BroadcastValidation::Gossip);
    let published = rig.drain();
    assert_eq!(published.relays(), [fulu_relayed(&block_ssz)]);
    assert_eq!(published.verdicts()[0], Ok(()));
    assert!(published.events.iter().any(|event| matches!(
        event,
        BeaconStateEvent::BlockRejected { block_root, .. }
            if *block_root == fulu_relayed(&block_ssz).block_root
    )));
}

#[test]
fn a_block_already_known_is_published() {
    let (pre_ssz, block_ssz) = sanity_fixture("attestation");
    let mut rig = BlockPublications::new(&pre_ssz, &block_ssz, SyncUpdate::Following);
    rig.on_gossip(&block_ssz);
    rig.drain();

    rig.on_local(&block_ssz, BroadcastValidation::ConsensusAndEquivocation);
    let published = rig.drain();
    assert_eq!(published.verdicts(), [Ok(())]);
    assert_eq!(stages_of(&published.receipts()), [BlockStage::AlreadyKnown]);
}

/// Columns travel ahead of the block, so a block waiting on them has passed
/// its transition and is relayed then.
#[test]
fn consensus_validation_relays_a_blob_block_before_its_columns_arrive() {
    let (pre_ssz, block_ssz) = sanity_fixture("one_blob");
    let mut rig = BlockPublications::new(&pre_ssz, &block_ssz, SyncUpdate::Following);

    rig.on_local(&block_ssz, BroadcastValidation::Consensus);
    let published = rig.drain();
    assert_eq!(published.relays(), [fulu_relayed(&block_ssz)]);
    assert_eq!(published.verdicts(), [Ok(())]);
    assert_eq!(stages_of(&published.receipts()), [BlockStage::AwaitData]);
}

#[test]
fn equivocation_check_refuses_another_root_from_the_same_proposer_and_slot() {
    let (pre_ssz, block_ssz) = sanity_fixture("attestation");
    let mut rig = BlockPublications::new(&pre_ssz, &block_ssz, SyncUpdate::Following);
    rig.on_gossip(&block_ssz);
    rig.drain();
    let imported = fulu_relayed(&block_ssz);
    let proposer = SignedBeaconBlockView::proposer_index(&block_ssz);
    assert!(!rig.tile.equivocates(imported.slot, proposer, &imported.block_root));
    assert!(!rig.tile.equivocates(imported.slot, proposer + 1, &[7; 32]));
    assert!(rig.tile.equivocates(imported.slot, proposer, &[7; 32]));

    let m = NewGossipMsg {
        stream_id: LOCAL_GOSSIP_STREAM_ID,
        validation: BroadcastValidation::ConsensusAndEquivocation,
        ..gossip_msg(&mut rig.gossip, &block_ssz, GossipTopic::BeaconBlock)
    };
    let applied = Feedback::BlockImported([7; 32]);
    rig.tile.relay_once_applied(&m, None, &block_ssz, applied, &mut rig.adapter.producers);
    let published = rig.drain();
    assert!(published.relays().is_empty());
    assert_eq!(published.verdicts(), [Err(LocalGossipFailure::ConflictingProposal)]);

    let m = NewGossipMsg { validation: BroadcastValidation::Consensus, ..m };
    rig.tile.relay_once_applied(&m, None, &block_ssz, applied, &mut rig.adapter.producers);
    assert_eq!(rig.drain().verdicts(), [Ok(())], "plain consensus does not check equivocation");
}

/// A relay publishing to several nodes reaches some after gossip did; a
/// block still waiting on its columns is relayed and answered then.
#[test]
fn block_staged_from_gossip_is_published_with_its_root() {
    let (pre_ssz, block_ssz) = sanity_fixture("one_blob");
    let block_root = fulu_relayed(&block_ssz).block_root;
    for validation in [BroadcastValidation::Gossip, BroadcastValidation::Consensus] {
        let mut rig = BlockPublications::new(&pre_ssz, &block_ssz, SyncUpdate::Following);
        rig.on_gossip(&block_ssz);
        assert_eq!(stages_of(&rig.drain().receipts()), [BlockStage::AwaitData]);

        rig.on_local(&block_ssz, validation);
        let published = rig.drain();
        assert_eq!(published.relays(), [fulu_relayed(&block_ssz)], "{validation:?}");
        let verdicts: Vec<_> = published
            .events
            .iter()
            .filter_map(|event| match *event {
                BeaconStateEvent::LocalGossipVerdict { result, block_root, .. } => {
                    Some((result, block_root))
                }
                _ => None,
            })
            .collect();
        assert_eq!(verdicts, [(Ok(()), Some(block_root))], "{validation:?}");
    }
}

#[test]
fn local_block_rejected_while_syncing_gets_a_verdict() {
    let (pre_ssz, block_ssz) = sanity_fixture("attestation");
    let syncing = SyncUpdate::SyncingHead { head_slot: 400, head_root: [9; 32] };
    let mut rig = BlockPublications::new(&pre_ssz, &block_ssz, syncing);
    rig.on_local(&block_ssz[..block_ssz.len() - 1], BroadcastValidation::Gossip);
    assert_eq!(rig.drain().verdicts(), [Err(LocalGossipFailure::Invalid)]);
}

#[test]
fn verified_sources_reserve_and_public_pairs_round_trip() {
    let (pre_ssz, block_ssz) = sanity_fixture("attestation");
    let proposer = SignedBeaconBlockView::proposer_index(&block_ssz);
    for (target, first) in
        SYNC_MODES.into_iter().flat_map(|t| [Path::Gossip, Path::Rpc, Path::Replay].map(|p| (t, p)))
    {
        let mut rig = BlockPublications::new(&pre_ssz, &block_ssz, target);
        let equivocation = rig.equivocation_of(&block_ssz);
        let third = rig.signed_by(nth_sibling_of(&block_ssz, 1), proposer);
        if matches!(first, Path::Gossip | Path::Rpc) {
            if matches!(first, Path::Gossip) {
                rig.on_gossip_from(1, &sibling_of(&block_ssz));
            } else {
                rig.on_rpc_block(&sibling_of(&block_ssz));
            }
            let invalid = rig.drain();
            assert!(invalid.receipts().is_empty() && invalid.relays().is_empty());
        }
        rig.on_block(first, &block_ssz);
        let accepted = rig.drain();
        let relays = usize::from(matches!(first, Path::Gossip));
        assert_eq!(accepted.relays().len(), relays);
        if relays > 0 {
            assert_eq!(accepted.relays(), [fulu_relayed(&block_ssz)]);
        }
        if matches!(first, Path::Rpc | Path::Replay) || target.is_following() {
            assert_eq!(rig.tile.head_state_slot(), SignedBeaconBlockView::slot(&block_ssz));
        }
        rig.on_gossip_from(2, &sibling_of(&block_ssz));
        assert_eq!(rig.drain().invalid_msgs, 1);
        rig.on_gossip(&equivocation);
        rig.on_gossip(&third);

        let published = rig.drain();
        assert!(published.relays().is_empty(), "{target:?}: conflicts are not relayed");
        assert!(published.receipts().is_empty(), "{target:?}");
        assert!(published.rejected(&equivocation).is_empty(), "{target:?}: no STF ran");
        assert_eq!(published.invalid_msgs, 0, "{target:?}");
        let [(GossipTopic::ProposerSlashing, slashing)] = &published.originated[..] else {
            panic!("{target:?}: one proposer slashing: {:?}", published.originated);
        };
        assert!(rig.drain().originated.is_empty(), "{target:?}: proven once");

        rig.on_local_gossip(GossipTopic::ProposerSlashing, slashing);
        assert_eq!(
            rig.drain().relayed_slashings(),
            [slashing.as_slice()],
            "{target:?}: it verifies"
        );
        let pooled_slashing: [u8; PROPOSER_SLASHING_SIZE] = slashing[..].try_into().unwrap();
        assert_eq!(pooled(&rig.tile).0, [pooled_slashing], "{target:?}");

        rig.on_rpc_block(&block_ssz);
        rig.on_gossip(&nth_sibling_of(&block_ssz, 2));
        let later = rig.drain();
        assert_eq!(later.invalid_msgs, 0, "{target:?}: a closed key ignores unverified blocks");
        assert!(later.relays().is_empty() && later.originated.is_empty(), "{target:?}");
    }
}

#[test]
fn closed_gossip_keys_skip_hashing_but_reject_malformed_blocks() {
    let (pre, block) = sanity_fixture("attestation");
    let proposer = SignedBeaconBlockView::proposer_index(&block);
    let mut witness = BlockPublications::new(&pre, &block, SyncUpdate::Following);
    let conflict = witness.equivocation_of(&block);
    witness.on_gossip(&block);
    witness.on_gossip(&conflict);
    let proof = witness.drain().originated.remove(0).1;
    for target in SYNC_MODES {
        for cause in ["free", "open", "local", "reported", "covered", "slashed"] {
            let mut rig = BlockPublications::new(&pre, &block, target);
            if cause != "free" {
                rig.on_block(if cause == "local" { Path::Local } else { Path::Gossip }, &block);
            }
            match cause {
                "reported" => rig.on_gossip(&conflict),
                "covered" => rig.on_local_gossip(GossipTopic::ProposerSlashing, &proof),
                "slashed" => slash_head(&mut rig.tile, proposer as u32),
                _ => {}
            }
            rig.drain();
            let closed = !matches!(cause, "free" | "open");
            let mut malformed = block.clone();
            malformed[BODY + 200..BODY + 204].fill(0xff);
            rig.on_gossip_from(1, &malformed);
            let result = rig.drain();
            assert_eq!(result.invalid_msgs, 1, "{cause}: {target:?}: malformed at any key");
            assert!(result.relays().is_empty() && result.originated.is_empty());
            if closed {
                rig.on_gossip(&block);
                assert!(
                    rig.drain().receipts().is_empty(),
                    "closed repeats ignore before BlockKnown"
                );
            }
            rig.on_gossip(&[]);
            assert_eq!(rig.drain().invalid_msgs, 1);
            let rejected = |feedback| matches!(feedback, Feedback::Reject { .. });
            assert!(rejected(rig.tile.try_apply_block(&[], |_| {})));
            assert!(rejected(rig.tile.ef_gossip_block(&[])));
        }
    }
}

#[test]
fn block_beyond_the_lookahead_takes_the_place() {
    let (pre_ssz, block_ssz) = sanity_fixture("attestation");
    let slot = (SignedBeaconBlockView::slot(&block_ssz) / SLOTS_PER_EPOCH + 2) * SLOTS_PER_EPOCH;
    let mut rig = BlockPublications::at_wall_slot(&pre_ssz, slot + 1, SyncUpdate::Following);

    let mut unrelayable = empty_block_at(slot, 0, *SignedBeaconBlockView::parent_root(&block_ssz));
    let payload = BODY + BEACON_BLOCK_BODY_FIXED;
    let genesis_time = rig.tile.state.state().immutable.genesis_time;
    let timestamp = genesis_time + slot * rig.tile.spec.seconds_per_slot();
    unrelayable[payload + 428..payload + 436].copy_from_slice(&timestamp.to_le_bytes());
    let unrelayable = rig.signed_by(unrelayable, 0);
    let equivocation = rig.equivocation_of(&unrelayable);

    rig.on_gossip(&unrelayable);
    rig.on_gossip_from(1, &equivocation);

    let published = rig.drain();
    assert!(published.relays().is_empty());
    assert_eq!(published.invalid_msgs, 1, "the wrong proposer is refused before the STF");
    assert!(
        published.rejected(&unrelayable).is_empty() && published.rejected(&equivocation).is_empty(),
        "no STF ran"
    );
    assert!(matches!(&published.originated[..], [(GossipTopic::ProposerSlashing, _)]));
}

#[test]
fn conflicting_rpc_block_is_processed_and_reported() {
    let (pre_ssz, block_ssz) = sanity_fixture("attestation");
    for target in SYNC_MODES {
        for gossiped_first in [false, true] {
            let mut rig = BlockPublications::new(&pre_ssz, &block_ssz, target);
            let equivocation = rig.equivocation_of(&block_ssz);
            rig.on_gossip(&block_ssz);
            if gossiped_first {
                rig.on_gossip(&equivocation);
            }
            let mut originated = rig.drain().originated;

            rig.on_rpc_block(&equivocation);

            let published = rig.drain();
            let case = format!("{target:?}, gossiped first: {gossiped_first}");
            assert_eq!(published.rejected(&equivocation), [BlockSource::Rpc], "{case}: STF ran");
            originated.extend(published.originated);
            assert!(matches!(&originated[..], [(GossipTopic::ProposerSlashing, _)]), "{case}");
        }
    }
}

/// The API verifies local block signatures, so a local conflict is refused
/// without a signature check.
#[test]
fn local_double_proposal_is_refused() {
    let (pre_ssz, block_ssz) = sanity_fixture("attestation");
    for target in SYNC_MODES {
        for first in [Path::Gossip, Path::Rpc, Path::Local] {
            let mut rig = BlockPublications::new(&pre_ssz, &block_ssz, target);
            let second = rig.equivocation_of(&block_ssz);
            rig.on_block(first, &block_ssz);
            rig.drain();

            rig.on_local_gossip(GossipTopic::BeaconBlock, &second);

            let published = rig.drain();
            let case = format!("{target:?}, first by {first:?}");
            assert_eq!(published.verdicts(), [Err(LocalGossipFailure::ConflictingProposal)]);
            assert!(published.relays().is_empty(), "{case}: not published");
            assert!(published.receipts().is_empty(), "{case}: not applied");
            assert!(published.originated.is_empty(), "{case}: not reported");
        }
    }
}

/// Our own proposal stays out of proofs once relayed, and once the network
/// returns a copy. A conflict at its key is still not relayed.
#[test]
fn local_proposals_never_become_evidence() {
    let (pre, block) = sanity_fixture("attestation");
    for target in SYNC_MODES {
        for copy in [None, Some(Path::Gossip), Some(Path::Rpc), Some(Path::Replay)] {
            let case = format!("{target:?}, copy by {copy:?}");
            let mut rig = BlockPublications::new(&pre, &block, target);
            let conflict = rig.equivocation_of(&block);
            rig.on_block(Path::Local, &block);
            assert_eq!(rig.drain().relays().len(), 1, "{case}");
            if let Some(path) = copy {
                rig.on_block(path, &block);
                rig.drain();
            }

            rig.on_gossip(&conflict);

            let result = rig.drain();
            assert!(result.relays().is_empty(), "{case}: the conflict is not relayed");
            assert_eq!(result.invalid_msgs, 0, "{case}");
            assert!(result.originated.is_empty(), "{case}: not evidence");
        }
    }
}

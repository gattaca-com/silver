use std::{io::Write, sync::Arc, time::Duration};

use silver_chain_spec::SpecConfig;
use silver_common::{
    BeaconApiResponse, BroadcastValidation, ColumnOrigin, ForkName, GossipBlock, GossipKind,
    GossipMsgOut, GossipTraffic, GossipTrafficBytes, HeadChange, IpBytes, Keypair,
    LOCAL_GOSSIP_STREAM_ID, MessageId, Nanos, P2pStreamId, PayloadResolution, PeerConnectionId,
    PeerId, RpcOffence, RpcRequest, RpcRequestInbound, RpcSeverity, SlashingKind, SszCache,
    StreamProtocol, TCache, TCacheId, TCacheProducer, TCacheRead, TCacheTable, TProducer,
    TReadMode, TileId, routes,
    ssz_view::{
        PAYLOAD_ATTESTATION_MESSAGE_SIZE, PROPOSER_SLASHING_SIZE, SIGNED_PROPOSER_PREFERENCES_SIZE,
    },
    test_util::{ShmemDir, TestReader, empty_signed_envelope},
    typed,
};
use silver_config::ScoreParams;
use silver_peer::SyncingConfig;

fn test_domain() -> silver_common::GossipDomain {
    silver_common::GossipDomain::new([0; 4], silver_common::ForkName::Fulu)
}

use super::*;

mod partial;

struct GossipPublications {
    controller: Controller,
    adapter: SpineAdapter<SilverSpine>,
    observer: SpineAdapter<SilverSpine>,
    incoming: TProducer,
    rpc: TProducer,
    state: TProducer,
    rpc_columns: TProducer,
    forwarder: typed::Reader<routes::Columns>,
    boundary: TProducer,
    payload: TCacheRead,
    outbound: TestReader,
    _spine: Box<SilverSpine>,
    _dir: ShmemDir,
}

const PEER_1: PeerConnectionId = PeerConnectionId::new(1, 1);
const PEER_2: PeerConnectionId = PeerConnectionId::new(2, 1);

struct Observer;
impl Tile<SilverSpine> for Observer {
    fn loop_body(&mut self, _: &mut SpineAdapter<SilverSpine>) {}
}

impl GossipPublications {
    fn new(topic: GossipTopic, bytes: &[u8]) -> Self {
        Self::with_peers(topic, bytes, Default::default())
    }

    fn with_peers(topic: GossipTopic, bytes: &[u8], scores: ScoreParams) -> Self {
        let mut capture = Self::attach_with_scores(topic, bytes, Some(test_domain()), scores);
        capture.crank();
        for peer in 1..=2u8 {
            capture.observer.produce(PeerEvent::P2pNewConnection {
                p2p_peer_id: PeerConnectionId::new(peer as usize, 1),
                peer_id_full: Keypair::from_secret(&[peer; 32]).unwrap().peer_id(),
                ip: IpBytes::V4([10, 0, 0, peer]),
                port: 4000 + peer as u16,
                local_dial: false,
            });
            capture.observer.produce(PeerEvent::P2pGossipTopicSubscribe {
                p2p_peer: PeerConnectionId::new(peer as usize, 1),
                topic,
                digest: [0; 4],
            });
        }
        capture.crank();
        capture.sent();
        capture
    }

    /// Wired to the spine but not yet run: no consumer has read anything.
    fn attach(topic: GossipTopic, bytes: &[u8]) -> Self {
        Self::attach_on(topic, bytes, Some(test_domain()))
    }

    fn attach_on(topic: GossipTopic, bytes: &[u8], domain: Option<GossipDomain>) -> Self {
        Self::attach_with_scores(topic, bytes, domain, Default::default())
    }

    fn attach_with_scores(
        topic: GossipTopic,
        bytes: &[u8],
        domain: Option<GossipDomain>,
        scores: ScoreParams,
    ) -> Self {
        let incoming = TCache::producer(TCacheId::NetworkIngress, 1 << 16);
        let cluster_in = TCache::producer(TCacheId::ClusterInbound, 1 << 16);
        let rpc = TCache::producer(TCacheId::NetworkProcessing, 1 << 16);
        let mut protobuf = TCache::producer(TCacheId::ControlGossip, 1 << 16);
        let payload = write_bytes(&mut protobuf, bytes);
        let mut outbound =
            TestReader::single(protobuf.cache_ref(), "publication_observer", TReadMode::Sliding)
                .unwrap();
        let boundary = TCache::producer(TCacheId::BoundaryProcessing, 1 << 12);
        let proposed = TCache::producer(TCacheId::ProposedColumns, 1 << 12);
        let state = TCache::producer(TCacheId::BeaconStateHandoff, 1 << 16);
        // Plays the network: the handler's mcache pins forward to it.
        outbound.declare(TCacheId::ControlGossip, &[TileId::Control]);
        let rpc_columns = TCache::producer(TCacheId::RpcColumns, 1 << 16);
        let tcaches = TCacheTable::from_iter(
            [&incoming, &cluster_in, &rpc, &protobuf, &boundary, &proposed, &state, &rpc_columns]
                .map(|p| p.cache_ref()),
        );
        let mut controller = Controller::new(
            PeerManager::new(
                PeerId::default(),
                vec![],
                vec![topic],
                scores,
                SyncingConfig::default(),
                [0; 4],
                [0; METADATA_SIZE],
                0,
            ),
            GossipHandler::new(
                tcaches,
                TCache::producer(TCacheId::ControlProcessing, 1 << 16),
                protobuf,
                domain,
                Duration::from_secs(12),
                128,
            )
            .unwrap(),
            TCache::producer(TCacheId::ControlRpc, 1 << 16),
            tcaches,
            TCache::producer(TCacheId::ClusterOutbound, 1 << 16),
            None,
            SyncEngine::new(SyncingConfig::default(), false, 0, Arc::new(SpecConfig::mainnet())),
            Arc::new(SpecConfig::mainnet()),
            0,
            0,
        )
        .unwrap();
        controller.open_tcaches().unwrap();
        let dir = ShmemDir::new().unwrap();
        let mut spine = Box::new(SilverSpine::new_with_base_dir(dir.path(), None));
        let mut observer = SpineAdapter::connect_tile(&Observer, &mut *spine);
        let adapter = SpineAdapter::connect_tile(&controller, &mut *spine);
        observer.consume(|_: P2pSend, _| {});
        Self {
            controller,
            adapter,
            observer,
            incoming,
            rpc,
            state,
            forwarder: silver_common::test_util::column_forwarder(&[&rpc_columns]),
            rpc_columns,
            boundary,
            payload,
            outbound,
            _spine: spine,
            _dir: dir,
        }
    }

    fn crank(&mut self) {
        self.controller.loop_body(&mut self.adapter);
    }

    fn persist_column(&mut self, origin: ColumnOrigin, bytes: &[u8]) {
        let (ssz, domain) =
            match origin {
                ColumnOrigin::Rpc => {
                    let read = write_bytes(&mut self.rpc_columns, bytes);
                    (
                        silver_common::ValidatedColumn::Rpc(
                            self.forwarder.acquire(typed::Read::produced(read)).to_read(),
                        ),
                        Some(test_domain()),
                    )
                }
                ColumnOrigin::El | ColumnOrigin::Assembly => {
                    let config =
                        CellStoreConfig::new(self.controller.spec.clone(), 1 << 5, Duration::ZERO)
                            .unwrap();
                    let producer = TCache::producer(TCacheId::ControlSlot, config.cache_capacity());
                    let ingress = self.controller.cell_ingress.insert(
                        CellIngress::new(config, 1 << 5, producer, 9, Instant::now()).unwrap(),
                    );
                    (
                        silver_common::ValidatedColumn::Assembled(typed::Read::produced(
                            write_bytes(ingress.producer_mut(), bytes),
                        )),
                        (origin != ColumnOrigin::El).then_some(test_domain()),
                    )
                }
                ColumnOrigin::Gossip => unreachable!(),
            };
        self.observer.produce(DataColumnsEvent::Persist {
            ssz: silver_common::PersistColumn::Validated(ssz),
            origin,
            domain,
            block_root: [0x51; 32],
            column_index: 5,
            slot: 9,
        });
    }

    fn sent(&mut self) -> Vec<(PeerConnectionId, Vec<u8>)> {
        let mut frames = Vec::new();
        self.observer.consume(|event: P2pSend, _| {
            if let P2pSend::Gossip(GossipMsgOut { peer_id, tcache, .. }) = event {
                let read = self.outbound.acquire(tcache);
                frames.push((peer_id, read.buffer().unwrap().0.to_vec()));
            }
        });
        frames
    }

    fn iwant(&mut self, peer: PeerConnectionId, hash: MessageId) {
        let stream = P2pStreamId::new(peer, 0, StreamProtocol::GossipSub, true);
        let mut bytes = stream.as_ref().to_vec();
        // RPC.control → ControlMessage.iwant → ControlIWant.message_ids, each
        // length-delimited.
        bytes.extend_from_slice(&[0x1a, 24, 0x12, 22, 0x0a, 20]);
        bytes.extend_from_slice(&hash.id);
        let tcache = write_bytes(&mut self.incoming, &bytes);
        self.observer.produce(GossipMsgIn { p2p_id: stream, tcache });
        self.crank();
    }
}

fn write_bytes(producer: &mut TProducer, bytes: &[u8]) -> TCacheRead {
    let mut reservation = producer.reserve(bytes.len(), false).unwrap();
    reservation.write_all(bytes).unwrap();
    reservation.flush().unwrap();
    reservation.read()
}

#[test]
fn first_connection_receives_the_full_subscription_frame() {
    let topic = GossipTopic::BeaconBlock;
    let mut capture = GossipPublications::attach(topic, &[]);
    capture.adapter.subscribe_broadcast::<PeerEvent>();
    capture.observer.subscribe_broadcast::<P2pSend>();
    capture.observer.produce(PeerEvent::P2pNewConnection {
        p2p_peer_id: PEER_1,
        peer_id_full: Keypair::from_secret(&[1; 32]).unwrap().peer_id(),
        ip: IpBytes::V4([10, 0, 0, 1]),
        port: 4001,
        local_dial: false,
    });
    capture.crank();
    let wire = topic.to_wire("00000000");
    assert!(capture.sent().iter().any(|(peer, bytes)| {
        *peer == PEER_1 && bytes.windows(wire.len()).any(|part| part == wire.as_bytes())
    }));
}

#[test]
fn blocks_publish_inline_with_peer_limits_and_rejection_feedback() {
    let topic = GossipTopic::BeaconBlock;
    let mut sender = GossipPublications::attach(topic, &[]);
    let mut capture = GossipPublications::new(topic, &[]);
    capture.controller.gossip_handler.set_slot(10);
    GossipKind::BeaconBlock.subscribe(&mut capture.observer);
    let stream = P2pStreamId::new(PEER_1, 0, StreamProtocol::GossipSub, true);
    let mut build = |i| {
        let bytes = vec![i; topic.min_uncompressed_size()];
        let built = sender
            .controller
            .gossip_handler
            .publish_in_domain(topic, test_domain(), &bytes)
            .unwrap();
        let frame = sender.outbound.acquire(built.protobuf);
        let encoded = frame.buffer().unwrap().0;
        let (_, offset) = silver_common::decode_varint(encoded, 0).unwrap();
        let mut packet = stream.as_ref().to_vec();
        packet.extend_from_slice(&encoded[offset..]);
        (built.msg_id, packet)
    };
    let send = |capture: &mut GossipPublications, packet: &[u8]| {
        let tcache = write_bytes(&mut capture.incoming, packet);
        capture.observer.produce(GossipMsgIn { p2p_id: stream, tcache });
    };
    let hashes = [1, 2, 3].map(|i| {
        let (hash, packet) = build(i);
        send(&mut capture, &packet);
        hash
    });
    let (fourth, packet) = build(4);
    capture.crank();
    // Recompute cached scores after the admission and validation penalties.
    let now = Instant::now();
    let rescore = |capture: &mut GossipPublications| {
        let manager = &mut capture.controller.peer_manager;
        manager.tick(now, now);
        manager.sweep(now, &mut |_| {});
        manager.score(PEER_1)
    };
    let before = rescore(&mut capture).unwrap();
    send(&mut capture, &packet);
    send(&mut capture, &packet);
    capture.crank();
    // Allow for a small amount of time-in-mesh credit.
    assert!((rescore(&mut capture).unwrap() - (before - 1.0)).abs() < 0.01);
    let mut published = Vec::new();
    capture.observer.consume(|GossipBlock(m), _| published.push(m.msg_hash));
    assert_eq!(published, hashes);

    // A rejected block bans this sender immediately, even with new
    // publications waiting on the independent ingress queue.
    capture.controller.gossip_handler.set_slot(11);
    let rejected = PeerEvent::P2pGossipInvalidMsg {
        p2p_peer: PEER_1,
        topic,
        hash: hashes[0],
        rejection: Some(silver_common::GossipRejection { peer: PEER_1, slot: 11 }),
    };
    capture.observer.produce(rejected);
    send(&mut capture, &packet);
    capture.crank();
    capture.observer.consume(|_: GossipBlock, _| panic!("publication from banned peer"));
    // An invalid block can cross the disconnect threshold.
    assert!(rescore(&mut capture).is_none_or(|score| score < before - 1.0));

    // Neither kind of admission drop may seed the dedup cache, and a
    // delayed rejection from slot 11 must not block slot 12.
    capture.controller.gossip_handler.set_slot(12);
    capture.observer.produce(rejected);
    send(&mut capture, &packet);
    capture.crank();
    assert!(capture.observer.consume_one(|GossipBlock(m), _| assert_eq!(m.msg_hash, fourth)));
}

#[test]
fn local_gloas_messages_reach_beacon_state_and_wait_for_its_verdict() {
    for (topic, size) in [
        (GossipTopic::ProposerPreferences, SIGNED_PROPOSER_PREFERENCES_SIZE),
        (GossipTopic::PayloadAttestationMessage, PAYLOAD_ATTESTATION_MESSAGE_SIZE),
    ] {
        for (len, expected) in [
            (size, Ok(())),
            (size, Err(LocalGossipFailure::Invalid)),
            (size - 1, Err(LocalGossipFailure::Internal)),
            (size + 1, Err(LocalGossipFailure::Internal)),
        ] {
            let mut capture = GossipPublications::attach(topic, &[]);
            capture.crank();
            capture
                .controller
                .gossip_handler
                .set_domains(GossipDomain::new([0; 4], ForkName::Gloas), None);
            topic.kind().unwrap().subscribe(&mut capture.observer);
            capture.observer.consume(|_: BeaconApiResponse, _| {});
            let ssz = write_bytes(&mut capture.boundary, &vec![0; len]);
            capture.observer.produce(BeaconApiRequest::LocalGossip {
                request_id: 7,
                topic,
                ssz,
                validation: BroadcastValidation::Gossip,
            });
            capture.crank();
            let mut messages = Vec::new();
            topic.kind().unwrap().consume(&mut capture.observer, 8, |msg, _| messages.push(msg));
            if len == size {
                let [msg] = messages[..] else { panic!("one local gossip message") };
                assert_eq!(msg.topic, topic);
                assert_eq!(msg.stream_id, LOCAL_GOSSIP_STREAM_ID);
                assert_eq!(msg.ssz, ssz);
                capture.observer.consume(|_: BeaconApiResponse, _| panic!("validation is pending"));
                capture.observer.produce(BeaconStateEvent::LocalGossipVerdict {
                    hash: msg.msg_hash,
                    result: expected,
                    block_root: None,
                });
                capture.crank();
            } else {
                assert!(messages.is_empty());
            }
            let mut responses = Vec::new();
            capture.observer.consume(|response: BeaconApiResponse, _| {
                if let BeaconApiResponse::LocalGossipResponse { request_id, response, .. } =
                    response
                {
                    responses.push((request_id, response));
                }
            });
            assert_eq!(responses, [(7, expected)], "{topic:?}, len={len}");
        }
    }
}

/// A published payload counts toward its topic, IHAVE, IWANT and IDONTWANT
/// entries toward their own slots, and the rest of the frame toward control,
/// whether or not any of it then decodes. All but the topic are shared with
/// concurrently running tests, so only their lower bounds are checked.
#[test]
fn received_gossip_bytes_split_by_topic_control_kinds_and_control() {
    let mut capture = GossipPublications::new(GossipTopic::BeaconBlock, &[]);
    let topic = GossipTopic::SyncCommittee(3);
    let data = [0x5a; 40];
    let wire = topic.to_wire("00000000");
    let id = [0x77; 20];
    let field = |tag: u8, body: &[u8]| [&[tag, body.len() as u8][..], body].concat();
    // RPC.publish → Message { data = 2, topic = 4 }.
    let message = [field(0x12, &data), field(0x22, wire.as_bytes())].concat();
    // ControlMessage { ihave = 1 { topic_id = 1, message_ids = 2 }, iwant = 2 {
    // message_ids = 1 }, idontwant = 5 { message_ids = 1 } }.
    let ihave = field(0x0a, &[field(0x0a, wire.as_bytes()), field(0x12, &id)].concat());
    let iwant = field(0x12, &field(0x0a, &id));
    let idontwant = field(0x2a, &field(0x0a, &id));
    let control = [ihave.clone(), iwant.clone(), idontwant.clone()].concat();
    let rpc = [field(0x12, &message), field(0x1a, &control)].concat();

    let read = |traffic| GossipTrafficBytes::Recv.get(traffic);
    let slots = [
        GossipTraffic::of(topic),
        GossipTraffic::IHAVE,
        GossipTraffic::IWANT,
        GossipTraffic::IDONTWANT,
        GossipTraffic::CONTROL,
    ];
    let before = slots.map(read);
    let stream = P2pStreamId::new(PEER_1, 0, StreamProtocol::GossipSub, true);
    let mut frame = stream.as_ref().to_vec();
    frame.extend_from_slice(&rpc);
    let tcache = write_bytes(&mut capture.incoming, &frame);
    capture.observer.produce(GossipMsgIn { p2p_id: stream, tcache });
    capture.crank();

    let [payload, ihave_bytes, iwant_bytes, idontwant_bytes, control_bytes] =
        [0, 1, 2, 3, 4].map(|i| read(slots[i]) - before[i]);
    assert_eq!(payload, data.len() as u64);
    assert!(ihave_bytes >= ihave.len() as u64, "{ihave_bytes}");
    assert!(iwant_bytes >= iwant.len() as u64, "{iwant_bytes}");
    assert!(idontwant_bytes >= idontwant.len() as u64, "{idontwant_bytes}");
    let rest = rpc.len() - data.len() - control.len();
    assert!(control_bytes >= rest as u64, "{control_bytes}");
}

/// Beacon state publishes its first status as soon as its thread runs, which
/// can be before the controller's first loop. The subscription made at attach
/// still delivers it; a consumer that first reads in its loop starts past it.
#[test]
fn status_published_before_the_first_loop_is_received() {
    let mut capture = GossipPublications::attach(GossipTopic::BeaconBlock, &[]);
    capture.controller.on_attach(&mut capture.adapter);

    capture.observer.produce(BeaconStateEvent::Status {
        ssz: [0; STATUS_V2_SIZE],
        latest_block_slot: 0,
        sync_ancestor: None,
        wall_slot: 0,
        head_optimistic: false,
        enr_fork_id: [0; 16],
        head_roots: None,
        head_payload: PayloadResolution::Full,
        head_ptc: Default::default(),
        build_on_full: true,
        head_change: HeadChange::None,
        epoch_transition: false,
    });
    capture.crank();

    assert!(capture.controller.peer_manager.status().is_some());
}

fn status_request(peer: PeerConnectionId, head_slot: u64) -> RpcInbound {
    let mut status = [0; STATUS_V2_SIZE];
    status[44..76].fill(9);
    status[76..84].copy_from_slice(&head_slot.to_le_bytes());
    RpcInbound::Request(RpcRequestInbound {
        stream_id: P2pStreamId::new(peer, 0, StreamProtocol::StatusV2, true),
        request: RpcRequest::StatusV2(status),
    })
}

/// Peer events are drained before RPCs, so a Status can be read after the
/// disconnect that followed it.
#[test]
fn a_status_read_after_its_disconnect_leaves_no_claim() {
    let mut capture = GossipPublications::new(GossipTopic::BeaconBlock, &[]);
    capture.controller.sync_engine.on_local_status(&[0; STATUS_V2_SIZE], None, 100);

    capture.observer.produce(status_request(PEER_1, 100));
    capture.observer.produce(PeerEvent::P2pDisconnect {
        p2p_peer: PEER_1,
        peer_id: Keypair::from_secret(&[1; 32]).unwrap().peer_id(),
    });
    capture.crank();
    assert_eq!(capture.controller.sync_engine.current_target(), None);

    capture.observer.produce(status_request(PEER_2, 100));
    capture.crank();
    let target = SyncUpdate::SyncingHead { head_slot: 100, head_root: [9; 32] };
    assert_eq!(capture.controller.sync_engine.current_target(), Some(target));
}

#[test]
fn a_status_read_before_its_connection_is_asked_for_again() {
    let mut capture = GossipPublications::attach(GossipTopic::BeaconBlock, &[]);
    capture.crank();
    capture.controller.set_status([0; STATUS_V2_SIZE]);
    capture.controller.sync_engine.on_local_status(&[0; STATUS_V2_SIZE], None, 100);

    capture.observer.produce(status_request(PEER_1, 100));
    capture.crank();
    assert_eq!(capture.controller.sync_engine.current_target(), None);

    capture.observer.produce(PeerEvent::P2pNewConnection {
        p2p_peer_id: PEER_1,
        peer_id_full: Keypair::from_secret(&[1; 32]).unwrap().peer_id(),
        ip: IpBytes::V4([10, 0, 0, 1]),
        port: 4001,
        local_dial: false,
    });
    capture.controller.last_status -= Duration::from_secs(31);
    capture.crank();
    let mut asked = false;
    capture.observer.consume(|event: P2pSend, _| {
        asked |= matches!(
            event,
            P2pSend::Rpc(RpcOutbound::Request(RpcRequestOutbound {
                peer: PEER_1,
                request: RpcRequest::StatusV2(_),
                ..
            }))
        );
    });
    assert!(asked);
}

#[test]
fn attestation_subnet_rotation_updates_live_topics_metadata_and_enr_during_catchup() {
    use silver_common::{NodeId, PeerStatus, ssz_view::MetadataView};

    let node = NodeId::new(&[7; 32]);
    let mut capture = GossipPublications::new(GossipTopic::BeaconAttestation(15), b"attestation");
    capture.observer.consume(|_: PeerControl, _| {});
    let configured = 1 << 15;
    capture.controller.set_attestation_subnet_assignment(node, 2, configured);
    let mut ticker = SlotTicker::new(0, &capture.controller.spec, Duration::from_secs(3));
    ticker.set_current_slot(247 * SLOTS_PER_EPOCH);
    capture.controller.set_gossip_clock(ticker, &[0; 32]);
    let mut previous = None;
    for epoch in [247, 248, 249] {
        // Start following, then fall behind before the assignment rotates at 249.
        let wall_slot = epoch * SLOTS_PER_EPOCH;
        let engine = &mut capture.controller.sync_engine;
        let mut local = [0; STATUS_V2_SIZE];
        local[44..76].fill(247);
        local[76..84].copy_from_slice(&(247 * SLOTS_PER_EPOCH).to_le_bytes());
        engine.on_local_status(&local, None, wall_slot);
        let mut status = [0; STATUS_V2_SIZE];
        status[44..76].fill(epoch as u8);
        status[76..84].copy_from_slice(&wall_slot.to_le_bytes());
        engine.on_peer_event(
            PeerEvent::P2pPeerStatus { p2p_peer: PEER_1, status_ssz: PeerStatus::V2(status) },
            None,
        );
        capture.controller.gossip_schedule.as_mut().unwrap().ticker.set_current_slot(wall_slot);
        capture.crank();
        let target = capture.controller.sync_engine.current_target().unwrap();
        assert_eq!(target.is_syncing(), epoch != 247);
        let expected =
            (u64::from_le_bytes(node.attestation_subnets(epoch, 2)) | configured).to_le_bytes();
        if epoch == 249 {
            assert_ne!(previous, Some(expected));
        }
        let metadata = capture.controller.peer_manager.metadata();
        assert_eq!(*MetadataView::attnets(metadata), expected);
        for subnet in 0..64 {
            assert_eq!(
                capture.controller.peer_manager.has_topic(GossipTopic::BeaconAttestation(subnet)),
                u64::from_le_bytes(expected) & (1 << subnet) != 0,
                "epoch {epoch}, subnet {subnet}"
            );
        }
        let mut updates = Vec::new();
        capture.observer.consume(|event: PeerControl, _| {
            if let PeerControl::UpdateEnrAttnets { attnets } = event {
                updates.push(attnets);
            }
        });
        if previous == Some(expected) {
            assert!(updates.is_empty());
        } else {
            assert_eq!(updates, [expected]);
        }
        previous = Some(expected);
    }
}

#[test]
fn gossip_cutover_uses_clock_despite_delayed_status_and_keeps_old_routing_until_retirement() {
    let topic = GossipTopic::DataColumnSidecar(5);
    let bytes = b"validated gossip frame";
    let mut capture = GossipPublications::new(topic, bytes);
    capture.observer.consume(|_: PeerControl, _| {});
    let mut spec = SpecConfig::mainnet();
    spec.fulu_fork_epoch = 0;
    spec.gloas_fork_epoch = 10;
    spec.blob_schedule.clear();
    let old = GossipDomain::new(spec.fork_digest_at(9, &[0; 32]), ForkName::Fulu);
    let new = GossipDomain::new(spec.fork_digest_at(10, &[0; 32]), ForkName::Gloas);
    capture.controller.spec = Arc::new(spec);
    let mut ticker = SlotTicker::new(0, &capture.controller.spec, Duration::from_secs(3));
    ticker.set_current_slot(9 * SLOTS_PER_EPOCH);
    capture.controller.set_gossip_clock(ticker, &[0; 32]);
    capture.crank();
    assert_eq!(capture.controller.gossip_handler.current_domain(), Some(old));
    let mut subscriptions = Vec::new();
    capture.observer.consume(|event: PeerControl, _| {
        if let PeerControl::P2pGossipSubscribe { topic, digest, .. } = event {
            subscriptions.push((topic, digest));
        }
    });
    assert_eq!(
        subscriptions
            .iter()
            .filter(|(subscribed, digest)| *subscribed == topic && *digest == old.digest())
            .count(),
        2
    );
    assert_eq!(
        subscriptions
            .iter()
            .filter(|(subscribed, digest)| *subscribed == topic && *digest == new.digest())
            .count(),
        2
    );
    for gloas_topic in [
        GossipTopic::ExecutionPayloadBid,
        GossipTopic::ExecutionPayload,
        GossipTopic::PayloadAttestationMessage,
        GossipTopic::ProposerPreferences,
    ] {
        assert_eq!(
            subscriptions
                .iter()
                .filter(|(subscribed, digest)| *subscribed == gloas_topic && *digest == old.digest())
                .count(),
            0
        );
        assert_eq!(
            subscriptions
                .iter()
                .filter(|(subscribed, digest)| *subscribed == gloas_topic && *digest == new.digest())
                .count(),
            2
        );
    }
    for peer in [PEER_1, PEER_2] {
        for domain in [old, new] {
            capture.observer.produce(PeerEvent::P2pGossipTopicSubscribe {
                p2p_peer: peer,
                topic,
                digest: domain.digest(),
            });
        }
    }
    capture.crank();
    capture.sent();

    capture
        .controller
        .gossip_schedule
        .as_mut()
        .unwrap()
        .ticker
        .set_current_slot(10 * SLOTS_PER_EPOCH);
    let mut old_status = [0; STATUS_V2_SIZE];
    old_status[..4].copy_from_slice(&old.digest());
    capture.observer.produce(BeaconStateEvent::Status {
        ssz: old_status,
        latest_block_slot: 0,
        sync_ancestor: None,
        wall_slot: 9 * SLOTS_PER_EPOCH,
        head_optimistic: false,
        enr_fork_id: [0; 16],
        head_roots: None,
        head_payload: PayloadResolution::Full,
        head_ptc: Default::default(),
        build_on_full: true,
        head_change: HeadChange::None,
        epoch_transition: false,
    });
    capture.crank();
    assert_eq!(capture.controller.gossip_handler.current_domain(), Some(new));
    assert_eq!(capture.controller.peer_manager.our_fork_digest(), Some(new.digest()));
    assert_eq!(
        StatusView::fork_digest(capture.controller.peer_manager.status().unwrap()),
        &new.digest()
    );
    let mut cutover_enr = false;
    capture.observer.consume(|event: PeerControl, _| {
        if let PeerControl::UpdateEnrForkId { epoch: 10, enr_fork_id } = event {
            assert_eq!(&enr_fork_id[..4], &new.digest());
            cutover_enr = true;
        }
    });
    assert!(cutover_enr);
    capture.sent();

    let ssz = write_bytes(&mut capture.rpc, b"validated sidecar");
    for (index, domain) in [old, new].into_iter().enumerate() {
        capture.observer.produce(PeerEvent::SendGossip {
            originator_stream_id: P2pStreamId::new(PEER_1, 0, StreamProtocol::GossipSub, true),
            topic,
            domain,
            ssz_cache: SszCache::Gossip,
            msg_hash: MessageId { id: [0xCD + index as u8; 20] },
            recv_ts: Nanos::now(),
            protobuf: capture.payload,
            ssz,
        });
        capture.crank();
        assert_eq!(capture.sent(), [(PEER_2, bytes.to_vec())]);
    }

    capture
        .controller
        .gossip_schedule
        .as_mut()
        .unwrap()
        .ticker
        .set_current_slot(12 * SLOTS_PER_EPOCH);
    capture.crank();
    let mut retired = Vec::new();
    capture.observer.consume(|event: PeerControl, _| {
        if let PeerControl::P2pGossipUnsubscribe { digest, .. } = event {
            retired.push(digest);
        }
    });
    assert_eq!(retired, [old.digest(); 2]);
    assert_eq!(capture.controller.gossip_handler.current_domain(), Some(new));
}

#[test]
fn relay_requests_preserve_routing_and_iwant_service() {
    // Distinct payloads expose confusion between the encoded and decompressed
    // handles.
    let bytes = b"relay payload";
    let hash = MessageId { id: [0xCD; 20] };
    for topic in [GossipTopic::BeaconBlock, GossipTopic::DataColumnSidecar(5)] {
        let mut capture = GossipPublications::new(topic, bytes);
        let ssz = write_bytes(&mut capture.rpc, b"decompressed object");
        let mut validator = TestReader::new(*capture.outbound.table());
        let tile =
            if topic == GossipTopic::BeaconBlock { TileId::BeaconState } else { TileId::Columns };
        validator.open_forwarder(tile, TCacheId::ControlGossip, TReadMode::Sliding).unwrap();
        let approved = validator.acquire(capture.payload).to_read();
        capture.observer.produce(PeerEvent::SendGossip {
            originator_stream_id: P2pStreamId::new(PEER_1, 0, StreamProtocol::GossipSub, true),
            topic,
            domain: test_domain(),
            ssz_cache: silver_common::SszCache::Gossip,
            msg_hash: hash,
            recv_ts: Nanos::now(),
            protobuf: approved,
            ssz,
        });
        capture.crank();
        assert_eq!(capture.sent(), [(PEER_2, bytes.to_vec())], "the sender is excluded");

        capture.iwant(PEER_1, hash);
        assert_eq!(
            capture.sent(),
            [(PEER_1, bytes.to_vec())],
            "the relay request populated the message cache"
        );
    }
}

#[test]
fn column_publication_encodes_and_routes_without_another_spine_request() {
    for origin in [ColumnOrigin::Rpc, ColumnOrigin::El, ColumnOrigin::Assembly] {
        assert_column_publication(origin);
    }
}

fn assert_column_publication(origin: ColumnOrigin) {
    let topic = GossipTopic::DataColumnSidecar(5);
    // Transport decoding checks payload size; consensus validation is outside this
    // fixture.
    let bytes = vec![0x42; topic.min_uncompressed_size()];
    let mut capture = GossipPublications::new(topic, &[]);
    capture.observer.consume(|_: PeerEvent, _| {});
    capture.controller.peer_manager.set_sync_target(SyncUpdate::Following);
    if origin != ColumnOrigin::El {
        // These columns were validated before the fork domain changed.
        capture
            .controller
            .gossip_handler
            .set_domains(GossipDomain::new([1; 4], ForkName::Gloas), None);
    }
    capture.persist_column(origin, &bytes);
    capture.crank();
    let sent = capture.sent();
    let frames_to = |peer: PeerConnectionId| {
        let mut frames: Vec<_> =
            sent.iter().filter(|(to, _)| *to == peer).map(|(_, frame)| frame.clone()).collect();
        frames.sort();
        frames
    };
    assert_eq!(frames_to(PEER_1), frames_to(PEER_2), "a local origin excludes no mesh peer");
    assert_eq!(frames_to(PEER_2).len(), 1, "the message alone: {sent:?}");

    // Decode what peer 2 received as peer 2 would.
    let decoded = TCache::producer(TCacheId::ControlProcessing, 1 << 16);
    let mut decoded_reader =
        TestReader::single(decoded.cache_ref(), "publication_decoded", TReadMode::Sliding).unwrap();
    let protobuf = TCache::producer(TCacheId::ControlGossip, 1 << 16);
    let mut receiver = GossipHandler::new(
        TCacheTable::from_iter([capture.incoming.cache_ref(), protobuf.cache_ref()]),
        decoded,
        protobuf,
        Some(test_domain()),
        Duration::from_secs(12),
        128,
    )
    .unwrap();
    receiver.set_subscriptions([(topic, test_domain().digest())]);
    receiver.open_tcaches().unwrap();
    let mut receiver_adapter = SpineAdapter::connect_tile(&Observer, &mut capture._spine);
    receiver.spin(&mut receiver_adapter, None::<&mut TProducer>, &mut |_, _, _, _| {});
    let stream = P2pStreamId::new(PEER_2, 0, StreamProtocol::GossipSub, true);
    let mut message = None;
    let mut encoded = Vec::new();
    for frame in frames_to(PEER_2) {
        let (len, offset) = silver_common::decode_varint(&frame, 0).unwrap();
        assert_eq!(frame[offset..].len(), len as usize);
        let mut packet = stream.as_ref().to_vec();
        packet.extend_from_slice(&frame[offset..]);
        let tcache = write_bytes(&mut capture.incoming, &packet);
        capture.observer.produce(GossipMsgIn { p2p_id: stream, tcache });
        receiver.spin(&mut receiver_adapter, None::<&mut TProducer>, &mut |action, _, _, _| {
            let SpinEvent::Event(event) = action else { return };
            match event {
                GossipHandlerEvent::NewGossip(received) => {
                    encoded = frame.clone();
                    message = Some(*received);
                }
                // The first RPC on a peer stream reports its (absent) extension
                // state; a decoded message also notifies the peer manager.
                GossipHandlerEvent::PeerEvent(
                    PeerEvent::P2pGossipExtensions { .. } | PeerEvent::NewGossip { .. },
                ) => {}
                _ => panic!("unexpected event from the receiver"),
            }
        });
    }
    let message = message.expect("publication must decode as a gossip message");
    assert_eq!(message.topic, topic);
    assert_eq!(decoded_reader.acquire(message.ssz).buffer().unwrap().0, bytes);

    capture.iwant(PEER_1, message.msg_hash);
    assert_eq!(capture.sent(), [(PEER_1, encoded)], "the publication populated the message cache");
    capture.observer.consume(|event: PeerEvent, _| {
        if let PeerEvent::SendGossip { .. } = event {
            panic!("column conversion must stay local");
        }
    });
}

#[test]
fn a_syncing_node_republishes_no_columns() {
    for origin in [ColumnOrigin::Rpc, ColumnOrigin::El, ColumnOrigin::Assembly] {
        assert_no_syncing_publication(origin);
    }
}

fn assert_no_syncing_publication(origin: ColumnOrigin) {
    let topic = GossipTopic::DataColumnSidecar(5);
    let bytes = vec![0x42; topic.min_uncompressed_size()];
    let mut capture = GossipPublications::new(topic, &[]);
    capture
        .controller
        .peer_manager
        .set_sync_target(SyncUpdate::SyncingHead { head_root: [0x33; 32], head_slot: 900 });
    capture.persist_column(origin, &bytes);
    capture.crank();
    assert!(capture.sent().is_empty(), "peers ahead of us already hold the column");
}

#[test]
fn originated_message_is_copied_into_gossip_and_waits_for_validation() {
    let kind = SlashingKind::Proposer;
    let mut capture = GossipPublications::new(kind.topic(), b"unrelated frame");
    kind.topic().kind().unwrap().subscribe(&mut capture.observer);
    let ssz = write_bytes(&mut capture.state, &[0x5a; PROPOSER_SLASHING_SIZE]);

    capture.observer.produce(BeaconStateEvent::PublishSlashing { kind, ssz });
    capture.crank();

    let mut messages = Vec::new();
    kind.topic()
        .kind()
        .unwrap()
        .consume(&mut capture.observer, 8, |message, _| messages.push(message));
    let [message] = messages[..] else { panic!("one message enters validation") };
    assert_eq!(message.stream_id, LOCAL_GOSSIP_STREAM_ID);
    assert_eq!(message.topic, GossipTopic::ProposerSlashing);
    assert_eq!(message.ssz.id(), TCacheId::ControlProcessing);
    assert!(capture.sent().is_empty(), "nothing is published before validation");
}

#[test]
fn originated_message_is_retried_until_gossip_is_ready() {
    let kind = SlashingKind::Proposer;
    let mut capture = GossipPublications::attach_on(kind.topic(), &[], None);
    capture.crank();
    kind.topic().kind().unwrap().subscribe(&mut capture.observer);
    let ssz = write_bytes(&mut capture.state, &[0x5a; PROPOSER_SLASHING_SIZE]);

    capture.observer.produce(BeaconStateEvent::PublishSlashing { kind, ssz });
    let mut injected = 0;
    for ready in [false, true, true] {
        if ready {
            capture.controller.gossip_handler.set_domains(test_domain(), None);
        }
        capture.crank();
        kind.topic().kind().unwrap().consume(&mut capture.observer, 8, |_, _| injected += 1);
    }

    assert_eq!(injected, 1, "injected once gossip is ready, then forgotten");
}

#[test]
fn local_execution_envelope_is_copied_into_gossip_and_waits_for_validation() {
    let topic = GossipTopic::ExecutionPayload;
    let mut capture = GossipPublications::attach(topic, &[]);
    capture.crank();
    capture.controller.gossip_handler.set_domains(GossipDomain::new([0; 4], ForkName::Gloas), None);
    topic.kind().unwrap().subscribe(&mut capture.observer);
    capture.observer.consume(|_: BeaconApiResponse, _| {});
    let bytes = empty_signed_envelope(1, [3; 32]);
    let ssz = write_bytes(&mut capture.boundary, &bytes);
    capture.observer.produce(BeaconApiRequest::LocalGossip {
        request_id: 7,
        topic,
        ssz,
        validation: BroadcastValidation::Gossip,
    });
    capture.crank();
    let mut messages = Vec::new();
    topic.kind().unwrap().consume(&mut capture.observer, 8, |message, _| messages.push(message));
    let [message] = messages[..] else { panic!("one envelope") };
    assert_eq!(message.topic, topic);
    assert_eq!(message.stream_id, LOCAL_GOSSIP_STREAM_ID);
    assert_eq!(message.ssz.id(), TCacheId::ControlProcessing);
    assert_ne!(message.ssz, ssz);
    capture.observer.consume(|_: BeaconApiResponse, _| panic!("validation is pending"));
    capture.observer.produce(BeaconStateEvent::LocalGossipVerdict {
        hash: message.msg_hash,
        result: Ok(()),
        block_root: None,
    });
    capture.crank();
    let mut completed = false;
    capture.observer.consume(|response: BeaconApiResponse, _| {
        if let BeaconApiResponse::LocalGossipResponse { request_id: 7, response: Ok(()), .. } =
            response
        {
            completed = true;
        }
    });
    assert!(completed);
}

#[test]
fn publish_spam_is_dropped_and_reported_once() {
    let mut capture = GossipPublications::new(GossipTopic::BeaconAttestation(0), &[]);
    let mut incoming = TCache::producer(TCacheId::NetworkIngress, 1 << 20);
    let decoded = TCache::producer(TCacheId::ControlProcessing, 1 << 16);
    let protobuf = TCache::producer(TCacheId::ControlGossip, 1 << 16);
    let mut receiver = GossipHandler::new(
        TCacheTable::from_iter([incoming.cache_ref(), protobuf.cache_ref()]),
        decoded,
        protobuf,
        Some(test_domain()),
        Duration::from_secs(12),
        128,
    )
    .unwrap();
    receiver.open_tcaches().unwrap();
    let mut receiver_adapter = SpineAdapter::connect_tile(&Observer, &mut capture._spine);
    receiver.spin(&mut receiver_adapter, None::<&mut TProducer>, &mut |_, _, _, _| {});

    // Empty publish entries: one field each, so a frame stays in the field
    // budget. Four frames fit a slot's 64 Ki entries; the fifth does not.
    let stream = P2pStreamId::new(PEER_2, 0, StreamProtocol::GossipSub, true);
    let mut packet = stream.as_ref().to_vec();
    packet.extend_from_slice(&[0x12, 0x00].repeat(16_000));
    let mut spam = Vec::new();
    for _ in 0..6 {
        let tcache = write_bytes(&mut incoming, &packet);
        capture.observer.produce(GossipMsgIn { p2p_id: stream, tcache });
        let mut reported = 0;
        receiver.spin(&mut receiver_adapter, None::<&mut TProducer>, &mut |action, _, _, _| {
            let SpinEvent::Event(event) = action else { return };
            if let GossipHandlerEvent::PeerEvent(PeerEvent::RpcMisbehaviour {
                p2p_peer,
                severity: RpcSeverity::Fatal,
                offence: RpcOffence::GossipPublishSpam,
            }) = event
            {
                assert_eq!(*p2p_peer, PEER_2);
                reported += 1;
            }
        });
        spam.push(reported);
    }
    assert_eq!(spam, [0, 0, 0, 0, 1, 0], "reported once, when the budget runs out");
}

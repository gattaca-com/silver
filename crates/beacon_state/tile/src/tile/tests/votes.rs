use silver_beacon_state_data::EPOCHS_PER_SYNC_COMMITTEE_PERIOD;
use silver_ssz::ssz_view::{SYNC_SUBCOMMITTEE_BITS_SIZE, SyncCommitteeContributionView};

use super::*;
use crate::stf::BlockVote;

#[test]
fn attestation_too_short_ignored() {
    let mut tile = make_tile();
    seed_tile(&mut tile, 4, 10);
    let anchor = tile.head_block_root();
    let buf = [0u8; 100];
    tile.handle_attestation(&buf, 0);
    assert_eq!(voted_weight(&mut tile, anchor), 0);
}

#[test]
fn block_import_preserves_the_previous_vote_until_the_voted_block_arrives() {
    let slot = SLOTS_PER_EPOCH + 3;
    let (mut tile, mut gossip, _rpc, _spine, mut adapter) = tile_with_producers(slot + 1);
    seed_tile(&mut tile, 1, 0);
    let parent_root = anchor_at_header_root(&mut tile);
    let parent = tile.states.last_applied();

    // Stage the transition result, then let the tile import each sibling
    // and recompute the head when its columns arrive.
    let mut import = |tile: &mut BeaconStateTile, block_root, slot, votes| {
        let mut id = tile.states.state_at(&tile.spec, parent, slot);
        {
            let mut state = tile.states.owner().write();
            let mut writer = state.slot_states.roll_from(id.slot_idx);
            writer.state_mut().latest_block_root = block_root;
            id.slot_idx = writer.commit();
        }
        let parsed = ParsedBlock {
            header: BeaconBlockHeader { slot, parent_root, ..Default::default() },
            block_root,
            has_data_columns: true,
            parent_state_id: parent,
            fork: BlockFork::Fulu { payload_roots: Default::default() },
            parent_payload_status: PayloadStatus::Full,
        };
        let ssz = gossip_pending(tile, &mut gossip, slot).read;
        let staged = StagedBlock::with_state_id(parsed, id, ssz, BlockSource::Gossip, votes);
        tile.pending_blocks.stage(staged);
        tile.handle_data_columns_available(block_root, slot, &mut adapter.producers);
    };

    let vote_for = |block_root, attestation_slot| {
        let target = VoteTarget {
            block_root,
            target_epoch: attestation_slot / SLOTS_PER_EPOCH,
            attestation_slot,
            payload_present: false,
        };
        let mut votes = BlockVotes::default();
        votes.votes.push(BlockVote { target, target_root: parent_root }, &[0]);
        votes
    };

    let prior = [0x11; 32];
    let late = [0x22; 32];
    import(&mut tile, prior, 1, BlockVotes::default());
    import(&mut tile, [0x33; 32], 3, vote_for(prior, 2));
    assert_eq!(node_weight(&tile, prior), MAX_EFFECTIVE_BALANCE);

    import(&mut tile, [0x44; 32], slot, vote_for(late, slot - 1));
    assert_eq!(node_weight(&tile, prior), MAX_EFFECTIVE_BALANCE);

    import(&mut tile, late, slot - 2, BlockVotes::default());
    assert_eq!(node_weight(&tile, prior), 0);
    assert_eq!(node_weight(&tile, late), MAX_EFFECTIVE_BALANCE);
    assert_eq!(node_weight(&tile, parent_root), MAX_EFFECTIVE_BALANCE);
}

#[test]
fn attestation_weighs_its_block() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let (slot, ci, _, _) = find_committee_for_vi0(&tile);
    let subnet = expected_subnet(&tile, slot, ci);
    let imm = seed_immutable(&tile);
    // Vote for the (known) anchor block; target is the anchor's checkpoint
    // block, so the spec target/ancestor checks accept.
    let bbr = tile.head_block_root();
    let buf = test_signing::sign_single_attestation(
        0,
        0,
        ci as u64,
        slot,
        bbr,
        slot / SLOTS_PER_EPOCH,
        bbr,
        &imm,
    );
    assert_eq!(tile.handle_attestation(&buf, subnet), Feedback::Accept);
    assert_eq!(voted_weight(&mut tile, bbr), MAX_EFFECTIVE_BALANCE);
}

fn import_test_block(
    tile: &mut BeaconStateTile,
    block_root: B256,
    slot: Slot,
    parent_root: B256,
    state_id: StateId,
) {
    let cp = tile.fork_choice.justified_checkpoint();
    tile.fork_choice.on_block(BlockImport {
        slot,
        block_root,
        state_root: state_root_of(block_root),
        parent_root,
        execution_block_hash: [0u8; 32],
        justified: cp,
        unrealized_justified: cp,
        unrealized_finalized: cp,
        state_id,
        bid_block_hash: [0u8; 32],
        parent_payload_status: PayloadStatus::Full,
        payload_verified: true,
        is_gloas: false,
        timely: true,
        ptc_timely: true,
        proposer_index: 0,
    });
}

/// The head's committees cannot vouch for a branch that left the head before
/// the shuffling's decision slot.
#[test]
fn attestations_from_another_decision_branch_are_ignored() {
    const HEAD: B256 = [0xCC; 32];
    const SIDE: B256 = [0xBB; 32];
    let epoch = 2;
    let first_slot = epoch * SLOTS_PER_EPOCH;
    for aggregate in [false, true] {
        for (voted, expected) in [(HEAD, Feedback::Accept), (SIDE, Feedback::Ignore)] {
            let mut tile = make_tile_at_wall_slot(first_slot + SLOTS_PER_EPOCH - 1);
            seed_tile_with_keys(&mut tile, 128, 0);
            let anchor_root = anchor_at_header_root(&mut tile);
            let anchor = tile.states.last_applied();
            let advanced = tile.epoch_start_state(anchor, first_slot);
            let head_state = {
                let mut g = tile.states.owner().write();
                let mut sw = g.slot_states.roll_from(advanced.slot_idx);
                sw.state_mut().latest_block_root = HEAD;
                StateId { slot_idx: sw.commit(), ..advanced }
            };
            import_test_block(&mut tile, HEAD, first_slot, anchor_root, head_state);
            import_test_block(&mut tile, SIDE, 20, anchor_root, anchor);
            assert_eq!(tile.fork_choice.find_head(), HEAD);

            let view = tile.states.read_view(head_state);
            assert_eq!(
                ShufflingId::from_state(&view, epoch).unwrap().dependent_root,
                anchor_root,
                "the head inherits the anchor's decision",
            );
            let mut indices = Vec::new();
            let shuffling = stf::EpochShuffling::from_state(&view, epoch, &mut indices);
            let (slot, ci, position, size) = (first_slot..first_slot + SLOTS_PER_EPOCH)
                .find_map(|slot| {
                    (0..shuffling.committees_per_slot).find_map(|ci| {
                        let committee = shuffling.committee(slot, ci);
                        committee
                            .iter()
                            .position(|&vi| vi == 0)
                            .map(|position| (slot, ci, position, committee.len()))
                    })
                })
                .unwrap();
            let subnet =
                (shuffling.committees_per_slot as u64 * (slot % SLOTS_PER_EPOCH) + ci as u64) % 64;
            let imm = seed_immutable(&tile);
            let result = if aggregate {
                let bytes = test_signing::sign_aggregate_and_proof(
                    0, 0, slot, epoch, voted, voted, ci, position, size, &imm,
                );
                tile.handle_aggregate_and_proof(&bytes, false)
            } else {
                let bytes = test_signing::sign_single_attestation(
                    0, 0, ci as u64, slot, voted, epoch, voted, &imm,
                );
                tile.handle_attestation(&bytes, subnet)
            };
            assert_eq!(result, expected, "aggregate={aggregate}");
        }
    }
}

#[test]
fn gossip_verification_resolves_shufflings_after_multiple_empty_epochs() {
    let epoch = 3;
    let first_slot = epoch * SLOTS_PER_EPOCH;
    for aggregate in [false, true] {
        let mut tile = make_tile_at_wall_slot(first_slot + SLOTS_PER_EPOCH - 1);
        seed_tile_with_keys(&mut tile, 128, 0);
        anchor_at_header_root(&mut tile);
        let canonical = tile.canonical_state_id();
        let advanced = tile.epoch_start_state(canonical, first_slot);
        let view = tile.states.read_view(advanced);
        let mut indices = Vec::new();
        let shuffling = stf::EpochShuffling::from_state(&view, epoch, &mut indices);
        let (slot, ci, position, size) = (first_slot..first_slot + SLOTS_PER_EPOCH)
            .find_map(|slot| {
                (0..shuffling.committees_per_slot).find_map(|ci| {
                    let committee = shuffling.committee(slot, ci);
                    committee
                        .iter()
                        .position(|&vi| vi == 0)
                        .map(|position| (slot, ci, position, committee.len()))
                })
            })
            .unwrap();
        let subnet =
            (shuffling.committees_per_slot as u64 * (slot % SLOTS_PER_EPOCH) + ci as u64) % 64;
        let imm = seed_immutable(&tile);
        let root = tile.head_block_root();
        assert_eq!(tile.states.slot_state(tile.canonical_state_id()).slot, 0);
        let result = if aggregate {
            let bytes = test_signing::sign_aggregate_and_proof(
                0, 0, slot, epoch, root, root, ci, position, size, &imm,
            );
            tile.handle_aggregate_and_proof(&bytes, false)
        } else {
            let bytes = test_signing::sign_single_attestation(
                0, 0, ci as u64, slot, root, epoch, root, &imm,
            );
            tile.handle_attestation(&bytes, subnet)
        };
        assert_eq!(result, Feedback::Accept, "aggregate={aggregate}");
        assert_eq!(tile.canonical_state_id(), canonical, "verification does not replace the head");
    }
}

#[test]
fn attestation_batch_flush_applies_all() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    adapter.consume(|_: PeerEvent, _| {});
    let bbr = tile.head_block_root();

    let mut expected_topics = Vec::new();
    for vi in [0u32, 1] {
        let (buf, subnet) = batched_att(&tile, vi as usize, vi);
        expected_topics.push(GossipTopic::BeaconAttestation(subnet));
        let m = gossip_att_msg(&mut gp, &buf, subnet);
        tile.defer_vote(m, &mut adapter.producers);
    }
    assert_eq!(voted_weight(&mut tile, bbr), 0, "vote before flush");

    tile.flush_votes(&mut adapter.producers);
    assert_eq!(voted_weight(&mut tile, bbr), 2 * MAX_EFFECTIVE_BALANCE);
    assert!(tile.vote_batch.deferred.is_empty());
    assert!(tile.vote_batch.pending.is_empty());
    assert_eq!(non_block_relays(&mut adapter), expected_topics);
}

/// A forged signature (valid G2 point, wrong key) fails the batch verify;
/// the fallback must reject only the forgery.
#[test]
fn attestation_batch_fallback_rejects_only_forged() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let bbr = tile.head_block_root();

    let (good, good_subnet) = batched_att(&tile, 0, 0);
    let (forged, forged_subnet) = batched_att(&tile, 2, 1);
    let m = gossip_att_msg(&mut gp, &good, good_subnet);
    tile.defer_vote(m, &mut adapter.producers);
    let m = gossip_att_msg(&mut gp, &forged, forged_subnet);
    tile.defer_vote(m, &mut adapter.producers);

    tile.flush_votes(&mut adapter.producers);
    assert_eq!(voted_weight(&mut tile, bbr), MAX_EFFECTIVE_BALANCE, "forged vote dropped");
}

/// The API checked a local attestation's signature, so it stays out of the
/// batch; a forgery from the network beside it is still dropped.
#[test]
fn local_attestation_skips_the_batch_verify() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let bbr = tile.head_block_root();

    let (unchecked, local_subnet) = batched_att(&tile, 2, 0);
    let (forged, forged_subnet) = batched_att(&tile, 2, 1);
    let local = NewGossipMsg {
        stream_id: LOCAL_GOSSIP_STREAM_ID,
        ..gossip_att_msg(&mut gp, &unchecked, local_subnet)
    };
    tile.defer_vote(local, &mut adapter.producers);
    tile.defer_vote(gossip_att_msg(&mut gp, &forged, forged_subnet), &mut adapter.producers);

    tile.flush_votes(&mut adapter.producers);
    assert_eq!(voted_weight(&mut tile, bbr), MAX_EFFECTIVE_BALANCE, "only the local vote counts");
}

#[test]
fn rejection_blocks_later_votes_from_the_same_peer_and_subnet_until_the_next_slot() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    adapter.consume(|_: PeerEvent, _| {});
    let bbr = tile.head_block_root();
    let (forged, subnet) = batched_att(&tile, 1, 0);
    let (valid, _) = batched_att(&tile, 0, 0);
    let bad = gossip_att_msg(&mut gp, &forged, subnet);
    let good = gossip_att_msg(&mut gp, &valid, subnet);
    tile.on_gossip(bad, &mut adapter.producers);
    tile.on_gossip(good, &mut adapter.producers);
    tile.flush_votes(&mut adapter.producers);
    assert_eq!(voted_weight(&mut tile, bbr), 0);
    let mut rejections = 0;
    adapter.consume(|event: PeerEvent, _| {
        if let PeerEvent::P2pGossipInvalidMsg { rejection: Some(rejection), .. } = event {
            assert_eq!(rejection.peer, bad.gossip_peer);
            assert_eq!(rejection.slot, tile.ticker.current_slot());
            rejections += 1;
        }
    });
    assert_eq!(rejections, 1);
    tile.on_gossip(good, &mut adapter.producers);
    assert!(tile.vote_batch.deferred.is_empty());
    let other = NewGossipMsg { topic: GossipTopic::BeaconAttestation(subnet ^ 1), ..good };
    assert!(!tile.gossip_bans.contains(&other));
    let local = NewGossipMsg { stream_id: LOCAL_GOSSIP_STREAM_ID, ..good };
    assert!(!tile.gossip_bans.contains(&local));
    tile.ticker.set_current_slot(tile.ticker.current_slot() + 1);
    tile.loop_body(&mut adapter);
    assert!(!tile.gossip_bans.contains(&good));
}

#[test]
fn a_late_cheap_rejection_does_not_cancel_an_earlier_valid_vote() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let bbr = tile.head_block_root();
    let (valid, subnet) = batched_att(&tile, 0, 0);
    tile.on_gossip(gossip_att_msg(&mut gp, &valid, subnet), &mut adapter.producers);
    let bad = gossip_msg(&mut gp, &[1], GossipTopic::BeaconAttestation(subnet));
    tile.on_gossip(bad, &mut adapter.producers);
    tile.flush_votes(&mut adapter.producers);
    assert!(tile.gossip_bans.contains(&bad));
    assert_eq!(voted_weight(&mut tile, bbr), MAX_EFFECTIVE_BALANCE);
}

#[test]
fn invalid_vote_does_not_deduplicate_later_valid_vote() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let bbr = tile.head_block_root();

    // Both messages have the same gossip dedup key. The first is a valid BLS
    // point signed by the wrong key; only the second may establish "seen".
    let (forged, subnet) = batched_att(&tile, 1, 0);
    let (valid, valid_subnet) = batched_att(&tile, 0, 0);
    assert_eq!(subnet, valid_subnet);
    tile.defer_vote(gossip_att_msg(&mut gp, &forged, subnet), &mut adapter.producers);
    let mut other = gossip_att_msg(&mut gp, &valid, subnet);
    other.gossip_peer = PeerConnectionId::new(18, 1);
    other.stream_id = P2pStreamId::new(other.gossip_peer, 1, StreamProtocol::GossipSub, true);
    tile.defer_vote(other, &mut adapter.producers);

    tile.flush_votes(&mut adapter.producers);
    assert_eq!(voted_weight(&mut tile, bbr), MAX_EFFECTIVE_BALANCE);
}

/// In the last 500 ms of an epoch the vote window spans three epochs. A
/// second vote from the same attester for the oldest one is a duplicate.
#[test]
fn boundary_vote_for_previous_epoch_is_deduplicated() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    adapter.consume(|_: PeerEvent, _| {});
    let bbr = tile.head_block_root();

    let (valid, subnet) = batched_att(&tile, 0, 0);
    let mut forged = valid;
    // Another beacon block root under the same signature and key.
    forged[16 + 16] ^= 1;
    let target_epoch = SingleAttestationView::target_epoch(&valid);
    let slot_ms = tile.ticker.slot_duration().as_millis() as u64;
    let next_epoch_start = (target_epoch + 2) * SLOTS_PER_EPOCH * slot_ms;
    tile.ticker.set_since_genesis_ms(next_epoch_start - 200);

    tile.defer_vote(gossip_att_msg(&mut gp, &valid, subnet), &mut adapter.producers);
    let mut other = gossip_att_msg(&mut gp, &forged, subnet);
    other.gossip_peer = PeerConnectionId::new(18, 1);
    other.stream_id = P2pStreamId::new(other.gossip_peer, 1, StreamProtocol::GossipSub, true);
    tile.defer_vote(other, &mut adapter.producers);

    tile.flush_votes(&mut adapter.producers);
    assert!(tile.vote_pools.attestations.has_seen_attester(target_epoch, 0));
    assert_eq!(voted_weight(&mut tile, bbr), MAX_EFFECTIVE_BALANCE);
    assert_eq!(non_block_relays(&mut adapter), [GossipTopic::BeaconAttestation(subnet)]);
    assert!(!tile.gossip_bans.contains(&other), "a duplicate is ignored, not rejected");
}

#[test]
fn malformed_signature_does_not_deduplicate_later_valid_vote() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let bbr = tile.head_block_root();

    let (valid, subnet) = batched_att(&tile, 0, 0);
    let mut malformed = valid;
    let signature_start = SINGLE_ATT_SIZE - 96;
    assert_eq!(&malformed[signature_start..], SingleAttestationView::signature(&valid));
    // Without the compression flag, no G2 decoder accepts the bytes.
    malformed[signature_start] &= 0x7f;
    tile.defer_vote(gossip_att_msg(&mut gp, &malformed, subnet), &mut adapter.producers);
    let mut other = gossip_att_msg(&mut gp, &valid, subnet);
    other.gossip_peer = PeerConnectionId::new(18, 1);
    other.stream_id = P2pStreamId::new(other.gossip_peer, 1, StreamProtocol::GossipSub, true);
    tile.defer_vote(other, &mut adapter.producers);

    tile.flush_votes(&mut adapter.producers);
    assert_eq!(voted_weight(&mut tile, bbr), MAX_EFFECTIVE_BALANCE);
}

#[test]
fn ignored_local_attestation_emits_a_terminal_verdict() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    // Prime both cursors before producing into their queues.
    adapter.consume(|_: PeerEvent, _| {});
    adapter.consume(|_: BeaconStateEvent, _| {});

    // An unknown block is an ordinary gossip IGNORE, rather than a peer
    // penalty, but a local request still needs a terminal result.
    let (mut unknown_root, subnet) = batched_att(&tile, 0, 0);
    unknown_root[32..64].fill(0xAA);
    test_signing::resign_single_attestation(0, &mut unknown_root, &seed_immutable(&tile));
    let mut message = gossip_att_msg(&mut gp, &unknown_root, subnet);
    message.stream_id = LOCAL_GOSSIP_STREAM_ID;
    message.msg_hash = MessageId { id: [0x55; 20] };
    tile.defer_vote(message, &mut adapter.producers);
    tile.flush_votes(&mut adapter.producers);

    // A second vote from an attester already committed for the epoch is
    // already on the network, which a local request is told apart from a
    // failure.
    let (valid, subnet) = batched_att(&tile, 0, 0);
    let message = gossip_att_msg(&mut gp, &valid, subnet);
    tile.defer_vote(message, &mut adapter.producers);
    tile.flush_votes(&mut adapter.producers);
    let mut message = gossip_att_msg(&mut gp, &valid, subnet);
    message.stream_id = LOCAL_GOSSIP_STREAM_ID;
    message.msg_hash = MessageId { id: [0x66; 20] };
    tile.defer_vote(message, &mut adapter.producers);
    tile.flush_votes(&mut adapter.producers);

    let mut verdicts = Vec::new();
    adapter.consume(|event: BeaconStateEvent, _| {
        if let BeaconStateEvent::LocalGossipVerdict { hash, result, .. } = event {
            verdicts.push((hash, result));
        }
    });
    let mut invalid = 0;
    adapter.consume(|event: PeerEvent, _| {
        if let PeerEvent::P2pGossipInvalidMsg { .. } = event {
            invalid += 1;
        }
    });
    assert_eq!(verdicts, [
        (MessageId { id: [0x55; 20] }, Err(LocalGossipFailure::Unverifiable)),
        (MessageId { id: [0x66; 20] }, Ok(())),
    ]);
    assert_eq!(invalid, 0, "a local message never counts against a peer");
}

#[test]
fn accepted_local_attestation_is_relayed_and_emits_success() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    adapter.consume(|_: PeerEvent, _| {});
    adapter.consume(|_: BeaconStateEvent, _| {});

    let (valid, subnet) = batched_att(&tile, 0, 0);
    let mut message = gossip_att_msg(&mut gp, &valid, subnet);
    message.stream_id = LOCAL_GOSSIP_STREAM_ID;
    message.msg_hash = MessageId { id: [0x77; 20] };
    tile.defer_vote(message, &mut adapter.producers);
    tile.flush_votes(&mut adapter.producers);

    let mut verdicts = Vec::new();
    adapter.consume(|event: BeaconStateEvent, _| {
        if let BeaconStateEvent::LocalGossipVerdict { hash, result, .. } = event {
            verdicts.push((hash, result));
        }
    });
    let mut relayed = 0;
    adapter.consume(|event: PeerEvent, _| {
        if let PeerEvent::SendGossip { .. } = event {
            relayed += 1;
        }
    });
    assert_eq!(verdicts, [(MessageId { id: [0x77; 20] }, Ok(()))]);
    assert_eq!(relayed, 1);
}

/// A verdict that lands before the columns leaves the payload unverified, so
/// a vote on it stays buffered until the columns release the envelope.
#[test]
fn column_release_promotes_votes_on_the_payload() {
    let spec = SpecConfig { gloas_fork_epoch: 0, ..SpecConfig::mainnet() };
    let (mut tile, mut gp, mut rp, _spine, mut adapter) =
        tile_with_producers_on(31, BeaconState::empty_test(0), spec);
    seed_tile_with_keys(&mut tile, 128, 0);
    let unseen = [0x42; 32];
    tile.fork_choice.on_block(BlockImport {
        bid_block_hash: unseen,
        payload_verified: false,
        is_gloas: true,
        ..anchor_child(unseen, tile.states.last_applied())
    });
    let (mut payload_present, subnet) = batched_att(&tile, 0, 0);
    payload_present[24] = 1;
    payload_present[32..64].copy_from_slice(&unseen);
    let fork_version =
        tile.spec.fork_version_at(SingleAttestationView::target_epoch(&payload_present));
    let genesis_validators_root = seed_immutable(&tile).genesis_validators_root;
    let domain =
        bls::compute_domain(bls::DOMAIN_BEACON_ATTESTER, fork_version, &genesis_validators_root);
    let data_root =
        ssz_hash::hash_attestation_data(SingleAttestationView::data(&payload_present).as_bytes());
    payload_present[144..240]
        .copy_from_slice(&test_signing::sign(0, &bls::compute_signing_root(&data_root, &domain)));
    let slot = SingleAttestationView::slot(&payload_present);
    tile.vote_pools.attestations.on_slot(slot);
    tile.defer_vote(gossip_att_msg(&mut gp, &payload_present, subnet), &mut adapter.producers);
    tile.flush_votes(&mut adapter.producers);
    let buffered = |tile: &BeaconStateTile| {
        tile.vote_pools.attestations.next_buffered(0, |root| *root == unseen).is_some()
    };

    let read = tile.reader.acquire_in::<routes::EnvelopeCaches>(rpc_envelope(&mut rp, unseen));
    let meta = EnvelopeMeta::new(slot, EnvelopeArrival::Network(BlockSource::Gossip));
    let columns = EnvelopeBlocker::ColumnsAvailable(unseen);
    assert!(tile.pending_envelopes.park(columns, silver_common::Pending { read, meta }));
    tile.on_payload_verdict(&unseen, None, PayloadValidationStatus::Valid, |_| {});
    tile.promote_unknown_root_votes(&mut adapter.producers);
    assert!(buffered(&tile), "the verdict alone leaves the payload unverified");

    tile.handle_data_columns_available(unseen, slot, &mut adapter.producers);
    assert!(tile.fork_choice.is_payload_verified(&unseen));
    assert!(!buffered(&tile), "the column release promotes the vote");
}

/// A vote naming a payload not yet seen asks for the envelope, and a local
/// one still gets its terminal verdict.
#[test]
fn vote_on_an_unseen_payload_requests_the_envelope() {
    let spec = SpecConfig { gloas_fork_epoch: 0, ..SpecConfig::mainnet() };
    let (mut tile, mut gp, _rp, _spine, mut adapter) =
        tile_with_producers_on(31, BeaconState::empty_test(0), spec);
    seed_tile_with_keys(&mut tile, 128, 0);
    adapter.consume(|_: SyncNeed, _| {});
    adapter.consume(|_: BeaconStateEvent, _| {});

    let unseen = [0x42; 32];
    tile.fork_choice.on_block(BlockImport {
        bid_block_hash: unseen,
        payload_verified: false,
        is_gloas: true,
        ..anchor_child(unseen, tile.states.last_applied())
    });

    let (mut payload_present, subnet) = batched_att(&tile, 0, 0);
    payload_present[24] = 1;
    payload_present[32..64].copy_from_slice(&unseen);
    let fork_version =
        tile.spec.fork_version_at(SingleAttestationView::target_epoch(&payload_present));
    let domain = bls::compute_domain(
        bls::DOMAIN_BEACON_ATTESTER,
        fork_version,
        &seed_immutable(&tile).genesis_validators_root,
    );
    let data_root =
        ssz_hash::hash_attestation_data(SingleAttestationView::data(&payload_present).as_bytes());
    payload_present[144..240]
        .copy_from_slice(&test_signing::sign(0, &bls::compute_signing_root(&data_root, &domain)));
    let mut message = gossip_att_msg(&mut gp, &payload_present, subnet);
    message.stream_id = LOCAL_GOSSIP_STREAM_ID;
    message.msg_hash = MessageId { id: [0x88; 20] };
    tile.defer_vote(message, &mut adapter.producers);
    tile.flush_votes(&mut adapter.producers);

    let mut requested = Vec::new();
    adapter.consume(|need: SyncNeed, _| {
        if let SyncNeed::Missing { root, slot, kind: DataKind::Envelope, .. } = need {
            requested.push((root, slot));
        }
    });
    let att_slot = SingleAttestationView::slot(&payload_present);
    assert_eq!(requested, [(unseen, att_slot)]);
    let mut verdicts = Vec::new();
    adapter.consume(|event: BeaconStateEvent, _| {
        if let BeaconStateEvent::LocalGossipVerdict { hash, result, .. } = event {
            verdicts.push((hash, result));
        }
    });
    assert_eq!(verdicts, [(MessageId { id: [0x88; 20] }, Err(LocalGossipFailure::Unverifiable))]);
}

/// Validators sign for a fork from its first slot, while the canonical head
/// can still be a pre-fork state; the domain must follow the fork schedule.
#[test]
fn sync_message_at_fork_boundary_verifies_against_the_scheduled_fork() {
    let spec = SpecConfig { gloas_fork_epoch: 1, ..SpecConfig::mainnet() };
    let fork_slot = SLOTS_PER_EPOCH;
    let fork_version = spec.fork_version_at(1);
    let (mut tile, mut gp, _rp, _spine, mut adapter) =
        tile_with_producers_on(fork_slot, BeaconState::empty_test(0), spec);
    seed_tile_with_keys(&mut tile, 128, 0);
    let imm = seed_immutable(&tile);
    adapter.consume(|_: PeerEvent, _| {});
    let bbr = tile.head_block_root();
    assert_ne!(
        tile.states.read_view(tile.canonical_state_id()).epoch.fork_version_at(1),
        fork_version,
        "the head state has not upgraded yet"
    );

    let mut msg = test_signing::sign_sync_committee_message(0, 0, fork_slot, bbr, &imm);
    let domain =
        bls::compute_domain(bls::DOMAIN_SYNC_COMMITTEE, fork_version, &imm.genesis_validators_root);
    msg[48..144].copy_from_slice(&test_signing::sign(0, &bls::compute_signing_root(&bbr, &domain)));
    let m = gossip_msg(&mut gp, &msg, GossipTopic::SyncCommittee(1));
    tile.defer_vote(m, &mut adapter.producers);
    tile.flush_votes(&mut adapter.producers);

    assert!(
        tile.vote_pools.sync_contributions.has_seen_message(1, fork_slot, 0),
        "accepted under the new fork"
    );
    assert_eq!(non_block_relays(&mut adapter), [GossipTopic::SyncCommittee(1)]);
}

#[test]
fn sync_message_batch_applies_and_marks_seen() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let imm = seed_immutable(&tile);
    adapter.consume(|_: PeerEvent, _| {});
    let bbr = tile.head_block_root();
    let wall = tile.ticker.current_slot();

    let msg = test_signing::sign_sync_committee_message(0, 0, wall, bbr, &imm);
    let m = gossip_msg(&mut gp, &msg, GossipTopic::SyncCommittee(1));
    tile.defer_vote(m, &mut adapter.producers);
    assert!(
        !tile.vote_pools.sync_contributions.has_seen_message(1, wall, 0),
        "not applied before flush"
    );
    assert_eq!(tile.vote_pools.sync_contributions.contribution_ssz(wall, 1, bbr), None);

    tile.flush_votes(&mut adapter.producers);
    assert!(tile.vote_pools.sync_contributions.has_seen_message(1, wall, 0));
    let contribution = tile
        .vote_pools
        .sync_contributions
        .contribution_ssz(wall, 1, bbr)
        .expect("pooled contribution");
    // The test state's default current committee repeats validator 0 in every
    // position of each subcommittee.
    assert_eq!(
        SyncCommitteeContributionView::aggregation_bits(&contribution),
        &[0xff; SYNC_SUBCOMMITTEE_BITS_SIZE]
    );
    assert!(tile.vote_batch.deferred.is_empty() && tile.vote_batch.pending.is_empty());
    assert_eq!(non_block_relays(&mut adapter), [GossipTopic::SyncCommittee(1)]);
}

#[test]
fn sync_message_uses_gossip_clock_disparity() {
    let wall = 31;
    let mut tile = make_tile_at_wall_slot(wall);
    seed_tile_with_keys(&mut tile, 128, 0);
    let imm = seed_immutable(&tile);
    let bbr = tile.head_block_root();

    // During the final 500 ms, the next slot is already admissible.
    tile.ticker.set_since_genesis_ms(wall * 12_000 + 11_750);
    let next = test_signing::sign_sync_committee_message(0, 0, wall + 1, bbr, &imm);
    assert!(tile.prepare_sync_message(&next, 0).is_ok());

    // Outside that window it is still from the future.
    tile.ticker.set_since_genesis_ms(wall * 12_000 + 10_000);
    assert!(matches!(tile.prepare_sync_message(&next, 0), Err(Feedback::Future)));
}

#[test]
fn sync_message_uses_next_committee_at_period_handoff() {
    let period_slots = EPOCHS_PER_SYNC_COMMITTEE_PERIOD * SLOTS_PER_EPOCH;
    let handoff_slot = period_slots - 1;
    assert!(!silver_beacon_state_data::uses_next_sync_committee(
        handoff_slot - 1,
        handoff_slot - 1
    ));
    assert!(silver_beacon_state_data::uses_next_sync_committee(handoff_slot - 1, handoff_slot));

    // The test state's cached current committee contains validator 0, while
    // its default next-committee pubkeys do not. The same current member is
    // therefore accepted one slot before handoff and rejected at handoff.
    let imm = Immutable::default();
    let mut current = make_tile_at_wall_slot(handoff_slot - 1);
    seed_tile_with_keys(&mut current, 128, handoff_slot - 1);
    let msg = test_signing::sign_sync_committee_message(
        0,
        0,
        handoff_slot - 1,
        current.head_block_root(),
        &imm,
    );
    assert!(current.prepare_sync_message(&msg, 0).is_ok());

    let mut handoff = make_tile_at_wall_slot(handoff_slot);
    seed_tile_with_keys(&mut handoff, 128, handoff_slot);
    let msg = test_signing::sign_sync_committee_message(
        0,
        0,
        handoff_slot,
        handoff.head_block_root(),
        &imm,
    );
    assert!(matches!(
        handoff.prepare_sync_message(&msg, 0),
        Err(Feedback::Reject { block_root: None, .. })
    ));
}

#[test]
fn sync_message_committee_follows_message_slot_not_head() {
    let period_slots = EPOCHS_PER_SYNC_COMMITTEE_PERIOD * SLOTS_PER_EPOCH;
    let handoff_slot = period_slots - 1;
    let imm = Immutable::default();

    // The handoff block is missing, so the head stays a slot behind. A message
    // for the handoff slot is still checked against the next committee, which
    // does not hold validator 0.
    let mut stale = make_tile_at_wall_slot(handoff_slot);
    seed_tile_with_keys(&mut stale, 128, handoff_slot - 1);
    let msg = test_signing::sign_sync_committee_message(
        0,
        0,
        handoff_slot,
        stale.head_block_root(),
        &imm,
    );
    assert!(matches!(
        stale.prepare_sync_message(&msg, 0),
        Err(Feedback::Reject { block_root: None, .. })
    ));

    // The head reached the handoff slot, but a late message for the slot
    // before it is still signed by the current committee.
    let mut late = make_tile_at_wall_slot(handoff_slot);
    seed_tile_with_keys(&mut late, 128, handoff_slot);
    late.ticker.set_since_genesis_ms(handoff_slot * 12_000 + 250);
    let msg = test_signing::sign_sync_committee_message(
        0,
        0,
        handoff_slot - 1,
        late.head_block_root(),
        &imm,
    );
    assert!(late.prepare_sync_message(&msg, 0).is_ok());
}

#[test]
fn sync_message_from_non_member_is_rejected() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let imm = seed_immutable(&tile);
    let wall = tile.ticker.current_slot();

    let msg = test_signing::sign_sync_committee_message(2, 5, wall, tile.head_block_root(), &imm);
    let m = gossip_msg(&mut gp, &msg, GossipTopic::SyncCommittee(0));
    tile.defer_vote(m, &mut adapter.producers);
    tile.flush_votes(&mut adapter.producers);
    assert!(!tile.vote_pools.sync_contributions.has_seen_message(0, wall, 5));
}

#[test]
fn sync_message_forged_signature_rejected_by_fallback() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let imm = seed_immutable(&tile);
    let bbr = tile.head_block_root();
    let wall = tile.ticker.current_slot();

    let good = test_signing::sign_sync_committee_message(0, 0, wall, bbr, &imm);
    let forged = test_signing::sign_sync_committee_message(1, 0, wall, bbr, &imm);
    let m = gossip_msg(&mut gp, &good, GossipTopic::SyncCommittee(0));
    tile.defer_vote(m, &mut adapter.producers);
    let m = gossip_msg(&mut gp, &forged, GossipTopic::SyncCommittee(2));
    tile.defer_vote(m, &mut adapter.producers);

    tile.flush_votes(&mut adapter.producers);
    assert!(
        tile.vote_pools.sync_contributions.has_seen_message(0, wall, 0),
        "honest message applied"
    );
    assert!(!tile.vote_pools.sync_contributions.has_seen_message(2, wall, 0), "forgery rejected");
    assert!(tile.vote_pools.sync_contributions.contribution_ssz(wall, 0, bbr).is_some());
    assert_eq!(tile.vote_pools.sync_contributions.contribution_ssz(wall, 2, bbr), None);
}

#[test]
fn sync_message_on_several_subnets_applies_on_each() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let imm = seed_immutable(&tile);
    let bbr = tile.head_block_root();
    let wall = tile.ticker.current_slot();

    let msg = test_signing::sign_sync_committee_message(0, 0, wall, bbr, &imm);
    for subnet in [0, 2] {
        let m = gossip_msg(&mut gp, &msg, GossipTopic::SyncCommittee(subnet));
        tile.defer_vote(m, &mut adapter.producers);
    }

    tile.flush_votes(&mut adapter.producers);
    for subnet in [0, 2] {
        assert!(tile.vote_pools.sync_contributions.has_seen_message(subnet, wall, 0), "{subnet}");
        assert!(
            tile.vote_pools.sync_contributions.contribution_ssz(wall, subnet as u64, bbr).is_some()
        );
    }
}

#[test]
fn mixed_vote_batch_applies_all_kinds() {
    let (mut tile, mut gp, _rp, _spine, mut adapter) = tile_with_producers(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let imm = seed_immutable(&tile);
    let bbr = tile.head_block_root();
    let wall = tile.ticker.current_slot();

    let (att, subnet) = batched_att(&tile, 0, 0);
    let m = gossip_att_msg(&mut gp, &att, subnet);
    tile.defer_vote(m, &mut adapter.producers);
    let msg = test_signing::sign_sync_committee_message(0, 0, wall, bbr, &imm);
    let m = gossip_msg(&mut gp, &msg, GossipTopic::SyncCommittee(3));
    tile.defer_vote(m, &mut adapter.producers);

    tile.flush_votes(&mut adapter.producers);
    assert_eq!(voted_weight(&mut tile, bbr), MAX_EFFECTIVE_BALANCE);
    assert!(tile.vote_pools.sync_contributions.has_seen_message(3, wall, 0));
}

#[test]
fn ptc_rejects_non_canonical_bool_bytes() {
    let slot = 31;
    let mut tile = make_tile_at_wall_slot(slot);
    seed_tile_with_keys(&mut tile, 128, slot);
    let msg = test_signing::sign_payload_attestation_message(
        0,
        0,
        slot,
        tile.head_block_root(),
        2,
        1,
        &seed_immutable(&tile),
    );

    assert!(matches!(tile.prepare_ptc(&msg), Err(Feedback::Reject { block_root: None, .. })));
}

#[test]
fn ptc_requires_referenced_block_at_message_slot() {
    let message_slot = 31;
    let mut tile = make_tile_at_wall_slot(message_slot);
    seed_tile_with_keys(&mut tile, 128, message_slot - 1);
    let msg = test_signing::sign_payload_attestation_message(
        0,
        0,
        message_slot,
        tile.head_block_root(),
        1,
        1,
        &seed_immutable(&tile),
    );

    assert!(matches!(tile.prepare_ptc(&msg), Err(Feedback::Ignore)));
}

#[test]
fn ptc_vote_records_every_matching_committee_position() {
    let slot = 31;
    let spec = SpecConfig { gloas_fork_epoch: 0, ..SpecConfig::mainnet() };
    let (mut tile, mut gp, _rp, _spine, mut adapter) =
        tile_with_producers_on(slot, BeaconState::empty_test(0), spec);
    seed_tile_with_keys(&mut tile, 128, slot);
    adapter.consume(|_: PeerEvent, _| {});
    let root = tile.head_block_root();
    let msg = test_signing::sign_payload_attestation_message(
        0,
        0,
        slot,
        root,
        1,
        1,
        &seed_immutable(&tile),
    );

    let prepared = tile.prepare_ptc(&msg).expect("valid PTC message");
    assert_eq!(
        prepared.vote.votes.positions.iter().map(|word| word.count_ones()).sum::<u32>(),
        512,
        "the test PTC repeats validator 0 in every position",
    );
    drop(prepared);

    let gossip = gossip_msg(&mut gp, &msg, GossipTopic::PayloadAttestationMessage);
    tile.defer_vote(gossip, &mut adapter.producers);
    tile.flush_votes(&mut adapter.producers);
    assert!(tile.vote_pools.payload_attestations.has_seen_vote(slot, 0));
    assert!(tile.fork_choice.ptc_timeliness_votes(&root).iter().all(|vote| *vote == Some(true)));
    assert!(
        tile.fork_choice.ptc_data_availability_votes(&root).iter().all(|vote| *vote == Some(true))
    );
    assert_eq!(non_block_relays(&mut adapter), [GossipTopic::PayloadAttestationMessage]);
}

#[test]
fn block_ptc_checks_the_parent_slot_and_expands_signers_in_body_order() {
    use silver_beacon_state_data::gloas::zeroed_ptc_window;
    use silver_ssz::{
        block_body::{BeaconBlockBodyGloas, EMPTY_SYNC_AGGREGATE},
        ssz_view::{PAYLOAD_ATTESTATION_SIZE, PTC_AGGREGATION_BITS_SIZE},
    };

    let slot = 30;
    let spec = SpecConfig { gloas_fork_epoch: 0, ..SpecConfig::mainnet() };
    let (mut tile, ..) = tile_with_producers_on(slot, BeaconState::empty_test(0), spec);
    seed_tile_with_keys(&mut tile, 4, slot);
    let root = tile.head_block_root();
    let mut window = zeroed_ptc_window();
    let members = &mut window[(SLOTS_PER_EPOCH + slot) as usize];
    for i in [0, 65] {
        members[i] = 1;
        members[i + 1] = 2;
    }
    tile.fork_choice.live_state_ids_mut().next().unwrap().epoch_idx = Some({
        let mut state = tile.states.owner().write();
        let mut epoch = state.epoch.roll_fresh();
        epoch.set_ptc_window(window);
        epoch.commit()
    });

    let block = |vote_slot: Slot| {
        let aggregate = |bits, present, da| {
            let mut pa = [0; PAYLOAD_ATTESTATION_SIZE];
            pa[0] = bits;
            let data = &mut pa[PTC_AGGREGATION_BITS_SIZE..];
            data[..32].copy_from_slice(&root);
            data[32..40].copy_from_slice(&vote_slot.to_le_bytes());
            data[40] = present;
            data[41] = da;
            pa
        };
        let attestations = [aggregate(0b11, 1, 0), aggregate(0b01, 0, 1)];
        let body = BeaconBlockBodyGloas {
            randao_reveal: &[0; 96],
            eth1_data: Some(&[0; 72]),
            graffiti: &[0; 32],
            proposer_slashings: &[],
            attester_slashings: &[],
            attestations: &[],
            deposits: &[],
            voluntary_exits: &[],
            sync_aggregate: &EMPTY_SYNC_AGGREGATE,
            bls_to_execution_changes: &[],
            signed_execution_payload_bid: &[],
            payload_attestations: attestations.as_flattened(),
            parent_execution_requests: &[],
        };
        let mut signed = vec![0; BODY + body.ssz_len()];
        body.encode(&mut signed[BODY..]);
        signed
    };

    tile.notify_ptc_from_block(&block(slot + 1), BodyFork::Gloas);
    assert!(tile.fork_choice.ptc_timeliness_votes(&root).iter().all(Option::is_none));
    assert!(tile.fork_choice.ptc_data_availability_votes(&root).iter().all(Option::is_none));

    tile.notify_ptc_from_block(&block(slot), BodyFork::Gloas);
    let present = tile.fork_choice.ptc_timeliness_votes(&root);
    let da = tile.fork_choice.ptc_data_availability_votes(&root);
    for i in 0..present.len() {
        let expected = match i {
            0 | 65 => Some(false),
            1 | 66 => Some(true),
            _ => None,
        };
        assert_eq!(present[i], expected);
        assert_eq!(da[i], expected.map(|v| !v));
    }
    assert!(!tile.vote_pools.payload_attestations.has_seen_vote(slot, 1));
}

/// The vote is buffered; the block it names is fetched by root.
#[test]
fn single_att_unknown_block_requests_it() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let (slot, ci, _, _) = find_committee_for_vi0(&tile);
    let subnet = expected_subnet(&tile, slot, ci);
    let imm = seed_immutable(&tile);
    let unknown = [0xAAu8; 32];
    let buf = test_signing::sign_single_attestation(
        0,
        0,
        ci as u64,
        slot,
        unknown,
        slot / SLOTS_PER_EPOCH,
        unknown,
        &imm,
    );
    assert_eq!(
        tile.handle_attestation(&buf, subnet),
        Feedback::Request(SyncNeed::missing_block(unknown, slot))
    );
}

/// Later votes for the same data join the first one's buffer candidate
/// without asking for the block again.
#[test]
fn unknown_block_requested_once_per_vote_data() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let (slot, ci, _, _) = find_committee_for_vi0(&tile);
    tile.vote_pools.attestations.on_slot(slot);
    let peer = (1..128)
        .find(|&vi| {
            let (peer_slot, peer_ci, _, _) = find_committee_for(&tile, vi);
            peer_slot == slot && peer_ci == ci
        })
        .expect("vi0's committee has another member");
    let subnet = expected_subnet(&tile, slot, ci);
    let unknown = [0xAA; 32];
    let imm = seed_immutable(&tile);
    let [first, second] = [0, peer].map(|vi| {
        test_signing::sign_single_attestation(
            vi as usize % test_signing::PRIVKEY_HEX.len(),
            vi as u64,
            ci as u64,
            slot,
            unknown,
            slot / SLOTS_PER_EPOCH,
            unknown,
            &imm,
        )
    });

    assert_eq!(
        tile.handle_attestation(&first, subnet),
        Feedback::Request(SyncNeed::missing_block(unknown, slot))
    );
    assert_eq!(tile.handle_attestation(&second, subnet), Feedback::Ignore);
}

/// The head's committees may not be the unknown block's, so a mismatch
/// against them is no proof of a bad vote.
#[test]
fn single_att_unknown_block_wrong_subnet_ignored() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let (slot, ci, _, _) = find_committee_for_vi0(&tile);
    let subnet = expected_subnet(&tile, slot, ci);
    let unknown = [0xAAu8; 32];
    let buf = test_signing::sign_single_attestation(
        0,
        0,
        ci as u64,
        slot,
        unknown,
        slot / SLOTS_PER_EPOCH,
        unknown,
        &seed_immutable(&tile),
    );
    assert_eq!(tile.handle_attestation(&buf, (subnet + 1) % 64), Feedback::Ignore);
}

/// Spec `validate_on_attestation`: a known-block vote whose target does not
/// match the block's target-epoch ancestor is rejected.
#[test]
fn single_att_mismatched_target_rejected() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let (slot, ci, _, _) = find_committee_for_vi0(&tile);
    let subnet = expected_subnet(&tile, slot, ci);
    let imm = seed_immutable(&tile);
    let bbr = tile.head_block_root(); // known anchor
    let wrong_target = [0x77u8; 32];
    let buf = test_signing::sign_single_attestation(
        0,
        0,
        ci as u64,
        slot,
        bbr,
        slot / SLOTS_PER_EPOCH,
        wrong_target,
        &imm,
    );
    assert!(matches!(tile.handle_attestation(&buf, subnet), Feedback::Reject {
        block_root: None,
        ..
    }));
}

/// Fulu: a single attestation with a non-zero `AttestationData.index` is
/// rejected (the committee belongs in `committee_index`). Checked before
/// signature verification, so a zero-signed buffer suffices.
#[test]
fn single_att_nonzero_data_index_rejected() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let (slot, ci, _, _) = find_committee_for_vi0(&tile);
    let subnet = expected_subnet(&tile, slot, ci);
    let imm = seed_immutable(&tile);
    let bbr = tile.head_block_root();
    let mut buf = test_signing::sign_single_attestation(
        0,
        0,
        ci as u64,
        slot,
        bbr,
        slot / SLOTS_PER_EPOCH,
        bbr,
        &imm,
    );
    // AttestationData.index @ buf[24..32]; non-zero is illegal post-Electra.
    buf[24] = 1;
    assert!(matches!(tile.handle_attestation(&buf, subnet), Feedback::Reject {
        block_root: None,
        ..
    }));
}

/// Spec `validate_on_attestation`: a current-slot vote is held until the
/// next slot. It is accepted but not folded until `drain_pending_votes`.
#[test]
fn current_slot_vote_deferred_until_drain() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let (slot, ci, _, _) = find_committee_for_vi0(&tile);
    let subnet = expected_subnet(&tile, slot, ci);
    // Make the committee slot the current slot → the vote must defer.
    tile.ticker.set_current_slot(slot);
    let imm = seed_immutable(&tile);
    let bbr = tile.head_block_root();
    let buf = test_signing::sign_single_attestation(
        0,
        0,
        ci as u64,
        slot,
        bbr,
        slot / SLOTS_PER_EPOCH,
        bbr,
        &imm,
    );
    assert_eq!(tile.handle_attestation(&buf, subnet), Feedback::Accept);
    // Deferred: carries no weight yet, and a drain within the same slot
    // keeps it deferred.
    assert_eq!(voted_weight(&mut tile, bbr), 0);
    let n = tile.head_validator_count();
    tile.fork_choice.drain_pending_votes(n, tile.ticker.current_slot());
    assert_eq!(voted_weight(&mut tile, bbr), 0);
    tile.fork_choice.drain_pending_votes(n, tile.ticker.current_slot() + 1);
    assert_eq!(voted_weight(&mut tile, bbr), MAX_EFFECTIVE_BALANCE);
}

/// Spec [REJECT]: an attestation must arrive on the subnet its committee
/// maps to.
#[test]
fn single_att_wrong_subnet_rejected() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let (slot, ci, _, _) = find_committee_for_vi0(&tile);
    let subnet = expected_subnet(&tile, slot, ci);
    let imm = seed_immutable(&tile);
    let bbr = tile.head_block_root();
    let buf = test_signing::sign_single_attestation(
        0,
        0,
        ci as u64,
        slot,
        bbr,
        slot / SLOTS_PER_EPOCH,
        bbr,
        &imm,
    );
    assert!(matches!(tile.handle_attestation(&buf, (subnet + 1) % 64), Feedback::Reject {
        block_root: None,
        ..
    }));
    // The reject must not have marked the attester seen.
    assert_eq!(tile.handle_attestation(&buf, subnet), Feedback::Accept);
}

/// Spec [IGNORE]: at most one attestation per (attester, target epoch) —
/// byte-identical or not — and the ignored resend never reaches the pool.
#[test]
fn single_att_repeat_attester_epoch_ignored() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let (slot, ci, _, _) = find_committee_for_vi0(&tile);
    let subnet = expected_subnet(&tile, slot, ci);
    let imm = seed_immutable(&tile);
    let bbr = tile.head_block_root();
    let mut buf = test_signing::sign_single_attestation(
        0,
        0,
        ci as u64,
        slot,
        bbr,
        slot / SLOTS_PER_EPOCH,
        bbr,
        &imm,
    );
    assert_eq!(tile.handle_attestation(&buf, subnet), Feedback::Accept);
    let data_root = ssz_hash::hash_attestation_data(SingleAttestationView::data(&buf).as_bytes());
    let first = tile.vote_pools.attestations.aggregate_ssz(slot, ci as u64, data_root).unwrap();

    assert_eq!(tile.handle_attestation(&buf, subnet), Feedback::AlreadySeen);
    assert_eq!(
        tile.vote_pools.attestations.aggregate_ssz(slot, ci as u64, data_root).unwrap(),
        first
    );

    // Same attester+epoch, different source epoch (the one AttestationData
    // field the handler doesn't validate): first-seen keys on the pair,
    // not the content, so the variant must not open a new pool entry.
    buf[64..72].copy_from_slice(&1u64.to_le_bytes());
    test_signing::resign_single_attestation(0, &mut buf, &imm);
    assert_eq!(tile.handle_attestation(&buf, subnet), Feedback::AlreadySeen);
    let new_root = ssz_hash::hash_attestation_data(SingleAttestationView::data(&buf).as_bytes());
    assert_eq!(tile.vote_pools.attestations.aggregate_ssz(slot, ci as u64, new_root), None);
}

/// A rejected attestation must not mark the attester seen, or a forged
/// message would censor the validator's honest vote for the epoch.
#[test]
fn single_att_failed_validation_does_not_mark_seen() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let (slot, ci, _, _) = find_committee_for_vi0(&tile);
    let subnet = expected_subnet(&tile, slot, ci);
    let imm = seed_immutable(&tile);
    let bbr = tile.head_block_root();
    // Signed with sk 1; validator 0's registry key is pubkey_pk(0).
    let bad = test_signing::sign_single_attestation(
        1,
        0,
        ci as u64,
        slot,
        bbr,
        slot / SLOTS_PER_EPOCH,
        bbr,
        &imm,
    );
    assert!(matches!(tile.handle_attestation(&bad, subnet), Feedback::Reject {
        block_root: None,
        ..
    }));

    let honest = test_signing::sign_single_attestation(
        0,
        0,
        ci as u64,
        slot,
        bbr,
        slot / SLOTS_PER_EPOCH,
        bbr,
        &imm,
    );
    assert_eq!(tile.handle_attestation(&honest, subnet), Feedback::Accept);
}

/// An accepted single attestation lands in the pool: participant bit at
/// the attester's committee position, bitlist sized to the real committee,
/// data bytes carried over verbatim.
#[test]
fn single_att_accept_inserts_into_pool() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let (slot, ci, pos, csize) = find_committee_for_vi0(&tile);
    let subnet = expected_subnet(&tile, slot, ci);
    let imm = seed_immutable(&tile);
    let bbr = tile.head_block_root();
    let buf = test_signing::sign_single_attestation(
        0,
        0,
        ci as u64,
        slot,
        bbr,
        slot / SLOTS_PER_EPOCH,
        bbr,
        &imm,
    );
    assert_eq!(tile.handle_attestation(&buf, subnet), Feedback::Accept);

    let data_root = ssz_hash::hash_attestation_data(SingleAttestationView::data(&buf).as_bytes());
    let out = tile
        .vote_pools
        .attestations
        .aggregate_ssz(slot, ci as u64, data_root)
        .expect("pooled aggregate");
    let bits = AttestationView::aggregation_bits(&out);
    assert!(bits[pos / 8] & (1 << (pos % 8)) != 0);
    assert_eq!(merkle::bitlist_len(bits), csize);
    assert_eq!(
        AttestationView::data(&out).as_bytes(),
        SingleAttestationView::data(&buf).as_bytes()
    );
}

/// Spec `beacon_attestation_{subnet_id}` and `beacon_aggregate_and_proof`:
/// a vote for a block that failed validation is a REJECT, not an unknown root.
#[test]
fn vote_for_transition_failed_block_is_rejected() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let (slot, ci, _, _) = find_committee_for_vi0(&tile);
    let subnet = expected_subnet(&tile, slot, ci);
    let failed = [0xAA; 32];
    tile.pending_blocks.reject(failed, slot, RejectReason::FailedTransition, None);
    let single = test_signing::sign_single_attestation(
        0,
        0,
        ci as u64,
        slot,
        failed,
        slot / SLOTS_PER_EPOCH,
        tile.head_block_root(),
        &seed_immutable(&tile),
    );
    let aggregate = build_agg_for_vi0_voting(&tile, failed);

    assert!(matches!(tile.handle_attestation(&single, subnet), Feedback::Reject {
        block_root: None,
        ..
    }));
    assert!(matches!(tile.handle_aggregate_and_proof(&aggregate, false), Feedback::Reject {
        block_root: None,
        ..
    }));
}

/// The vote is held, not pooled or counted, until its block imports; then it
/// lands in both.
#[test]
fn unknown_root_vote_reaches_pool_and_fork_choice_once_its_block_imports() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let (slot, ci, _, _) = find_committee_for_vi0(&tile);
    tile.vote_pools.attestations.on_slot(slot);
    let subnet = expected_subnet(&tile, slot, ci);
    let late = [0x42; 32];
    let vote = test_signing::sign_single_attestation(
        0,
        0,
        ci as u64,
        slot,
        late,
        slot / SLOTS_PER_EPOCH,
        tile.head_block_root(),
        &seed_immutable(&tile),
    );
    let data_root = ssz_hash::hash_attestation_data(SingleAttestationView::data(&vote).as_bytes());

    assert_eq!(
        tile.handle_attestation(&vote, subnet),
        Feedback::Request(SyncNeed::missing_block(late, slot))
    );
    assert_eq!(tile.vote_pools.attestations.aggregate_ssz(slot, ci as u64, data_root), None);

    tile.fork_choice
        .on_block(BlockImport { slot, ..anchor_child(late, tile.states.last_applied()) });
    let (_spine, mut adapter) = spine_adapter(&tile);
    tile.promote_unknown_root_votes(&mut adapter.producers);

    assert!(tile.vote_pools.attestations.aggregate_ssz(slot, ci as u64, data_root).is_some());
    assert_eq!(voted_weight(&mut tile, late), MAX_EFFECTIVE_BALANCE);
    assert!(tile.vote_pools.attestations.next_buffered(0, |_| true).is_none(), "promoted once");
}

/// `handle_attestation` derives the attester domain from the state's
/// `genesis_validators_root` (through the tile's `ForkDataRoots`). Every
/// other signing test runs with gvr = 0 (`seed_immutable`), so this is the
/// only pin on that wiring: a wrong or stale gvr rejects the attestation.
#[test]
fn single_att_accept_with_nonzero_genesis_validators_root() {
    const GVR: B256 = [0x77; 32];
    let mut tile = make_tile_at_wall_slot(31);
    let (epoch_base, seeds) = build_seed_finalized(128, true);
    let mut bs = BeaconState::for_test(epoch_base, &seeds, 0);
    bs.immutable.genesis_validators_root = GVR;
    arm_tile_state(&mut tile, bs, &seeds, 0);

    let (slot, ci, _, _) = find_committee_for_vi0(&tile);
    let subnet = expected_subnet(&tile, slot, ci);
    let bbr = tile.head_block_root();

    // Signed against the wrong gvr (= the zero one every other test uses),
    // the attestation must not verify. Runs first: a Reject leaves the
    // attester unseen.
    let bad = test_signing::sign_single_attestation(
        0,
        0,
        ci as u64,
        slot,
        bbr,
        slot / SLOTS_PER_EPOCH,
        bbr,
        &Immutable::default(),
    );
    assert!(matches!(tile.handle_attestation(&bad, subnet), Feedback::Reject {
        block_root: None,
        ..
    }));

    let mut imm = Immutable::default();
    imm.genesis_validators_root = GVR;
    let good = test_signing::sign_single_attestation(
        0,
        0,
        ci as u64,
        slot,
        bbr,
        slot / SLOTS_PER_EPOCH,
        bbr,
        &imm,
    );
    assert_eq!(tile.handle_attestation(&good, subnet), Feedback::Accept);
}

/// The root memo is keyed on AttestationData alone, so the single and
/// aggregate paths deduplicate into one entry when they carry the same vote.
#[test]
fn att_root_memo_dedups_across_single_and_aggregate_paths() {
    let mut tile = make_tile_at_wall_slot(31);
    seed_tile_with_keys(&mut tile, 128, 0);
    let (slot, ci, _, _) = find_committee_for_vi0(&tile);
    let subnet = expected_subnet(&tile, slot, ci);
    let imm = seed_immutable(&tile);
    let bbr = tile.head_block_root();
    let single = test_signing::sign_single_attestation(
        0,
        0,
        ci as u64,
        slot,
        bbr,
        slot / SLOTS_PER_EPOCH,
        bbr,
        &imm,
    );
    assert_eq!(tile.handle_attestation(&single, subnet), Feedback::Accept);
    assert_eq!(tile.vote_pools.attestations.root_memo().len(), 1);

    let agg = build_agg_for_vi0(&tile);
    assert_eq!(tile.handle_aggregate_and_proof(&agg, false), Feedback::Accept);
    assert_eq!(tile.vote_pools.attestations.root_memo().len(), 1);
}

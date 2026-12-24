use buffa::Message as _;
use raft::eraftpb::MessageType;
use silver_common::{MAX_CLUSTER_MESSAGE_BYTES, SLOTS_PER_EPOCH};

use super::*;
use crate::cluster::{
    AttestationKey, persistence::MAX_RECORD_BYTES, test_address, wire::to_wire_entry,
};

fn config(node_id: u64, voters: Vec<u64>) -> SlashingProtectionConfig {
    SlashingProtectionConfig::new(
        node_id,
        voters,
        test_address(node_id),
        ClusterStorageConfig::Create("unused-test-journal".into()),
    )
    .unwrap()
}

fn command(slot: u64, root: u8) -> AttestationLockCommand {
    AttestationLockCommand {
        key: AttestationKey { attester_index: 7, slot },
        source: 0,
        target: slot / SLOTS_PER_EPOCH,
        data_hash: [root; 32],
    }
}

fn memory(now: Instant, voters: Vec<u64>) -> SlashingProtectionCluster {
    let mut cluster = SlashingProtectionCluster::in_memory(config(1, voters), now).unwrap();
    cluster.set_startup_wall_slot(9);
    cluster
}

fn leader(now: Instant) -> SlashingProtectionCluster {
    let mut cluster = memory(now, vec![1]);
    cluster.campaign().unwrap();
    cluster.spin(now, 10, |_| {}).unwrap();
    assert!(cluster.is_leader());
    cluster
}

fn events(cluster: &mut SlashingProtectionCluster, now: Instant) -> Vec<ClusterEvent> {
    let mut events = Vec::new();
    cluster.spin(now, 10, |event| events.push(event)).unwrap();
    events
}

#[test]
fn vote_responses_wait_for_persistence_and_steps_remain_legal_while_waiting() {
    let now = Instant::now();
    let mut cluster = memory(now, vec![1, 2, 3]);
    cluster.persistence.paused = true;
    cluster
        .step(
            Message {
                msg_type: MessageType::MsgRequestVote,
                from: 2,
                to: 1,
                term: 1,
                ..Message::default()
            },
            now,
            10,
        )
        .unwrap();
    assert!(events(&mut cluster, now).is_empty());
    assert!(cluster.persistence.is_pending());

    cluster
        .step(
            Message {
                msg_type: MessageType::MsgHeartbeat,
                from: 3,
                to: 1,
                term: 2,
                ..Message::default()
            },
            now,
            10,
        )
        .unwrap();
    assert!(events(&mut cluster, now).is_empty());
    assert_eq!(cluster.node.raft.term, 2);

    cluster.persistence.paused = false;
    let messages = events(&mut cluster, now);
    assert!(messages.iter().any(|event| matches!(event,
        ClusterEvent::SendRaftMessage(message) if message.msg_type == MessageType::MsgRequestVoteResponse && message.to == 2
    )));
    assert!(messages.iter().any(|event| matches!(event,
        ClusterEvent::SendRaftMessage(message) if message.msg_type == MessageType::MsgHeartbeatResponse && message.to == 3
    )));
}

#[test]
fn pending_disk_io_does_not_stop_proposal_timeouts_and_late_commits_are_reported() {
    let now = Instant::now();
    let mut cluster = leader(now);
    cluster.persistence.paused = true;
    let first = cluster.propose_attestation(command(10, 1), 10, now).unwrap();
    assert!(events(&mut cluster, now).is_empty());
    assert_eq!(cluster.state.locks.len(), 0);
    let mut other = command(10, 2);
    other.key.attester_index = 8;
    let second = cluster.propose_attestation(other, 10, now).unwrap();
    let later = now + cluster.config.proposal_timeout;
    let expired = events(&mut cluster, later);
    assert!(matches!(&expired[..], [
        ClusterEvent::ProposalTimedOut(a), ClusterEvent::ProposalTimedOut(b)
    ] if *a == first && *b == second));
    assert_eq!(cluster.state.locks.len(), 0);

    cluster.persistence.paused = false;
    let late = events(&mut cluster, later);
    assert!(matches!(&late[..], [
        ClusterEvent::AttestationCommitted(a), ClusterEvent::AttestationCommitted(b)
    ] if a.proposal_id == first && b.proposal_id == second
        && a.result == LockResult::Accepted && b.result == LockResult::Accepted));
    assert_eq!(cluster.state.locks.len(), 2);
    assert_eq!(cluster.state.locks.apply(&command(10, 3)), LockResult::Conflicting);
}

#[test]
fn persistence_failure_stops_votes_proposals_and_committed_decisions() {
    let now = Instant::now();
    let mut cluster = leader(now);
    cluster.persistence.paused = true;
    cluster.propose_attestation(command(10, 1), 10, now).unwrap();
    assert!(events(&mut cluster, now).is_empty());
    cluster.fail_persistence();
    assert!(matches!(
        cluster.spin(now, 10, |_| panic!("released failed write")),
        Err(ClusterError::Storage(_))
    ));
    assert!(cluster.is_failed());
    assert!(!cluster.is_ready());
    assert!(!cluster.is_leader());
    assert_eq!(cluster.pending_proposals(), 0);
    assert!(matches!(cluster.campaign(), Err(ClusterError::Failed)));
    assert!(matches!(cluster.step(Message::default(), now, 10), Err(ClusterError::Failed)));
    assert!(matches!(
        cluster.propose_attestation(command(10, 2), 10, now),
        Err(ProposeError::Failed)
    ));
    assert!(events(&mut cluster, now).is_empty());
    assert_eq!(cluster.state.locks.len(), 0);
}

#[test]
fn previous_incarnation_cannot_complete_a_new_request_with_the_same_sequence() {
    let now = Instant::now();
    let mut old = leader(now);
    let previous = old.propose_attestation(command(10, 1), 10, now).unwrap();
    let mut cluster = leader(now);
    let current = cluster.propose_attestation(command(10, 2), 10, now).unwrap();
    assert_eq!(previous.sequence, current.sequence);
    assert_ne!(previous.incarnation, current.incarnation);
    cluster
        .apply_entries(
            [Entry {
                data: ReplicatedCommand::Lock(command(10, 1)).encode().into(),
                context: previous.encode().into(),
                ..Entry::default()
            }],
            now,
            10,
            &mut |_| panic!("previous incarnation completed new request"),
        )
        .unwrap();
    assert_eq!(cluster.pending_proposals(), 1);
    assert!(events(&mut cluster, now).iter().any(|event| matches!(event,
        ClusterEvent::AttestationCommitted(decision) if decision.proposal_id == current && decision.result == LockResult::Conflicting
    )));
    assert_eq!(cluster.pending_proposals(), 0);
}

#[test]
fn proposal_contexts_round_trip_and_legacy_contexts_cannot_match_new_requests() {
    let now = Instant::now();
    let mut cluster = leader(now);
    let proposal = cluster.propose_attestation(command(10, 1), 10, now).unwrap();
    let encoded = proposal.encode();
    assert_eq!(ProposalId::decode(&encoded).unwrap(), proposal);
    let legacy = ProposalId::decode(&encoded[..16]).unwrap();
    assert_eq!(legacy.incarnation, [0; 16]);
    assert_ne!(legacy, proposal);
    for len in [0, 15, 17, 31] {
        assert!(ProposalId::decode(&encoded[..len]).is_err());
    }
}

/// A leader's own proposals wait in raft-rs while its journal write is
/// pending. The uncommitted limit keeps them within one record.
#[test]
fn a_stalled_leader_keeps_its_proposals_within_one_record() {
    let now = Instant::now();
    let mut cluster = leader(now);
    cluster.persistence.paused = true;
    cluster.propose_attestation(command(10, 1), 10, now).unwrap();
    cluster.spin(now, 10, |_| {}).unwrap();
    assert!(cluster.persistence.is_pending());

    let mut dropped = false;
    while !dropped {
        for _ in 0..1024 {
            cluster.propose_attestation(command(10, 1), 10, now).unwrap();
        }
        cluster
            .spin(now, 10, |event| dropped |= matches!(event, ClusterEvent::ProposalTimedOut(_)))
            .unwrap();
    }

    let unstable = &cluster.node.raft.raft_log.unstable.entries;
    let record_len: usize =
        unstable.iter().map(|entry| 4 + to_wire_entry(entry.clone()).compute_size() as usize).sum();
    assert!(record_len + MAX_CLUSTER_MESSAGE_BYTES <= MAX_RECORD_BYTES);
}

#[cfg(target_os = "linux")]
mod disk {
    use std::{path::Path, thread};

    use super::*;

    fn stored_config(
        path: &Path,
        create: bool,
        node: u64,
        voters: Vec<u64>,
    ) -> SlashingProtectionConfig {
        let mut config = config(node, voters);
        config.storage = if create {
            ClusterStorageConfig::Create(path.into())
        } else {
            ClusterStorageConfig::Open(path.into())
        };
        config
    }

    fn quiet(cluster: &SlashingProtectionCluster) -> bool {
        cluster.is_ready() && !cluster.persistence.is_pending() && !cluster.node.has_ready()
    }

    fn drain(
        cluster: &mut SlashingProtectionCluster,
        now: Instant,
        slot: u64,
    ) -> Vec<ClusterEvent> {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut events = Vec::new();
        loop {
            cluster.spin(now, slot, |event| events.push(event)).unwrap();
            if quiet(cluster) {
                return events;
            }
            assert!(Instant::now() < deadline, "journal did not become idle");
            thread::yield_now();
        }
    }

    #[test]
    fn recovery_gates_participation_and_restores_epoch_locks_and_retention_floor() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("raft.wal");
        let now = Instant::now();
        let mut cluster =
            SlashingProtectionCluster::new(stored_config(&path, true, 1, vec![1]), now).unwrap();
        cluster.set_startup_wall_slot(99);
        cluster.campaign().unwrap();
        drain(&mut cluster, now, 100);
        let old_id = cluster.propose_attestation(command(100, 1), 100, now).unwrap();
        assert!(drain(&mut cluster, now, 100).iter().any(|event| matches!(event,
            ClusterEvent::AttestationCommitted(decision) if decision.result == LockResult::Accepted
        )));
        let node = &cluster.node;
        let hard_state = node.store().memory.rl().hard_state().clone();
        assert_eq!(hard_state.commit, node.raft.raft_log.applied);
        drop(cluster);

        let mut cluster =
            SlashingProtectionCluster::new(stored_config(&path, false, 1, vec![1]), now).unwrap();
        cluster.set_startup_wall_slot(104);
        assert!(drain(&mut cluster, now, 105).is_empty());
        assert_eq!(cluster.state.locks.len(), 1);
        assert_eq!(cluster.state.locks.minimum_slot(), 68);
        assert_eq!(cluster.node.raft.hard_state(), hard_state);
        assert_eq!(cluster.node.raft.raft_log.applied, hard_state.commit);
        cluster.campaign().unwrap();
        drain(&mut cluster, now, 105);
        let new_id = cluster.propose_attestation(command(105, 2), 105, now).unwrap();
        assert_ne!(old_id, new_id);
        assert!(drain(&mut cluster, now, 105).iter().any(|event| matches!(event,
            ClusterEvent::AttestationCommitted(decision) if decision.proposal_id == new_id && decision.result == LockResult::Conflicting
        )));
    }

    #[test]
    fn recovered_uncommitted_suffix_is_not_applied_and_can_be_replaced() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("raft.wal");
        let now = Instant::now();
        let mut cluster =
            SlashingProtectionCluster::new(stored_config(&path, true, 1, vec![1, 2, 3]), now)
                .unwrap();
        drain(&mut cluster, now, 10);
        let context = ProposalId { origin_node_id: 2, sequence: 1, incarnation: [1; 16] }.encode();
        cluster
            .step(
                Message {
                    msg_type: MessageType::MsgAppend,
                    from: 2,
                    to: 1,
                    term: 1,
                    entries: vec![Entry {
                        index: 1,
                        term: 1,
                        context: context.clone().into(),
                        data: ReplicatedCommand::Lock(command(10, 1)).encode().into(),
                        ..Entry::default()
                    }]
                    .into(),
                    ..Message::default()
                },
                now,
                10,
            )
            .unwrap();
        drain(&mut cluster, now, 10);
        assert_eq!(cluster.state.locks.len(), 0);
        drop(cluster);

        let mut cluster =
            SlashingProtectionCluster::new(stored_config(&path, false, 1, vec![1, 2, 3]), now)
                .unwrap();
        assert!(drain(&mut cluster, now, 10).is_empty());
        assert_eq!(cluster.state.locks.len(), 0);
        assert_eq!(cluster.node.raft.raft_log.last_index(), 1);
        cluster
            .step(
                Message {
                    msg_type: MessageType::MsgAppend,
                    from: 2,
                    to: 1,
                    term: 2,
                    commit: 1,
                    entries: vec![Entry {
                        index: 1,
                        term: 2,
                        context: context.into(),
                        data: ReplicatedCommand::Lock(command(10, 2)).encode().into(),
                        ..Entry::default()
                    }]
                    .into(),
                    ..Message::default()
                },
                now,
                10,
            )
            .unwrap();
        drain(&mut cluster, now, 10);
        assert_eq!(cluster.state.locks.len(), 1);
        assert_eq!(cluster.state.locks.apply(&command(10, 2)), LockResult::AlreadyAcceptedSame);
        assert_eq!(cluster.state.locks.apply(&command(10, 1)), LockResult::Conflicting);
        drop(cluster);

        let mut cluster =
            SlashingProtectionCluster::new(stored_config(&path, false, 1, vec![1, 2, 3]), now)
                .unwrap();
        assert!(drain(&mut cluster, now, 10).is_empty());
        assert_eq!(cluster.state.locks.len(), 1);
        assert_eq!(cluster.state.locks.apply(&command(10, 2)), LockResult::AlreadyAcceptedSame);
    }

    /// A leader can append without ever committing. The uncommitted suffix
    /// goes into every checkpoint, so past one record there is none to cut.
    #[test]
    fn an_uncommitted_suffix_past_one_record_skips_compaction() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("raft.wal");
        let now = Instant::now();
        let voters = vec![1, 2, 3];
        let mut cluster =
            SlashingProtectionCluster::new(stored_config(&path, true, 1, voters.clone()), now)
                .unwrap();
        drain(&mut cluster, now, SLOTS_PER_EPOCH);

        let append = |index: u64, context_len| Message {
            msg_type: MessageType::MsgAppend,
            from: 2,
            to: 1,
            term: 1,
            index: index - 1,
            log_term: u64::from(index > 1),
            commit: 1,
            entries: vec![Entry {
                index,
                term: 1,
                data: ReplicatedCommand::AdvanceMinimumSlot(0).encode().into(),
                context: vec![0; context_len].into(),
                ..Entry::default()
            }]
            .into(),
            ..Message::default()
        };
        cluster.step(append(1, 0), now, SLOTS_PER_EPOCH).unwrap();
        drain(&mut cluster, now, SLOTS_PER_EPOCH);
        let last_index = 1 + MAX_RECORD_BYTES as u64 / (8 * 1024 * 1024);
        for index in 2..=last_index {
            cluster.step(append(index, 8 * 1024 * 1024), now, SLOTS_PER_EPOCH).unwrap();
            drain(&mut cluster, now, SLOTS_PER_EPOCH);
        }
        assert_eq!(cluster.node.raft.raft_log.persisted, last_index);
        drop(cluster);

        let mut cluster =
            SlashingProtectionCluster::new(stored_config(&path, false, 1, voters), now).unwrap();
        drain(&mut cluster, now, SLOTS_PER_EPOCH);
        assert_eq!(cluster.node.raft.raft_log.persisted, last_index);

        cluster
            .step(Message { commit: last_index, ..append(last_index + 1, 0) }, now, SLOTS_PER_EPOCH)
            .unwrap();
        drain(&mut cluster, now, SLOTS_PER_EPOCH);
        assert_eq!(cluster.node.store().snapshot_index(), last_index, "retried once committed");
    }

    #[test]
    fn missing_journal_fails_startup_without_bootstrapping_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing.wal");
        let config = stored_config(&path, false, 1, vec![1]);
        let started = SlashingProtectionCluster::new(config, Instant::now());
        assert!(matches!(started, Err(ClusterError::Storage(_))));
        assert!(!path.exists());
    }

    #[test]
    fn three_durable_nodes_commit_a_follower_proposal_and_recover_the_same_lock() {
        let dir = tempfile::tempdir().unwrap();
        let now = Instant::now();
        let voters = vec![1, 2, 3];
        let paths: Vec<_> = voters.iter().map(|id| dir.path().join(format!("{id}.wal"))).collect();
        let mut nodes: Vec<_> = voters
            .iter()
            .zip(&paths)
            .map(|(id, path)| {
                let mut node = SlashingProtectionCluster::new(
                    stored_config(path, true, *id, voters.clone()),
                    now,
                )
                .unwrap();
                node.set_startup_wall_slot(9);
                drain(&mut node, now, 10);
                node
            })
            .collect();
        let mut messages = Vec::new();
        let mut decisions = Vec::new();
        let mut pump = |nodes: &mut [SlashingProtectionCluster]| {
            for node in nodes.iter_mut() {
                node.spin(now, 10, |event| match event {
                    ClusterEvent::SendRaftMessage(message) => messages.push(message),
                    ClusterEvent::AttestationCommitted(decision) => decisions.push(decision),
                    ClusterEvent::BlockCommitted(decision) => {
                        panic!("unexpected block decision {decision:?}")
                    }
                    ClusterEvent::ProposalTimedOut(_) => panic!("unexpected timeout"),
                    ClusterEvent::ReachMember(_) | ClusterEvent::ForgetMember(_) => {}
                })
                .unwrap();
            }
            for message in messages.drain(..) {
                nodes
                    .iter_mut()
                    .find(|node| node.node_id() == message.to)
                    .unwrap()
                    .step(message, now, 10)
                    .unwrap();
            }
        };
        nodes[0].campaign().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !nodes[0].is_leader() || !nodes.iter().all(quiet) {
            pump(&mut nodes);
            assert!(Instant::now() < deadline);
            thread::yield_now();
        }
        let proposal = nodes[1].propose_attestation(command(10, 4), 10, now).unwrap();
        while !nodes.iter().all(|node| quiet(node) && node.state.locks.len() == 1) {
            pump(&mut nodes);
            assert!(Instant::now() < deadline);
            thread::yield_now();
        }
        assert_eq!(decisions.len(), 1);
        assert_eq!(decisions[0].proposal_id, proposal);
        assert!(decisions[0].may_validate());
        drop(nodes);
        for (id, path) in voters.iter().zip(&paths) {
            let mut node = SlashingProtectionCluster::new(
                stored_config(path, false, *id, voters.clone()),
                now,
            )
            .unwrap();
            let events = drain(&mut node, now, 10);
            assert!(events.iter().all(|event| matches!(event, ClusterEvent::ReachMember(_))));
            assert_eq!(node.state.locks.len(), 1);
            assert_eq!(node.state.locks.apply(&command(10, 5)), LockResult::Conflicting);
        }
    }
}

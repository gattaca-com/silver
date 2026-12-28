use bytes::BytesMut;
use raft::{
    Storage,
    eraftpb::{ConfState, HardState, MessageType, Snapshot},
};
use silver_common::SLOTS_PER_EPOCH;

use super::*;
use crate::cluster::{
    AttestationKey, SlashingLockStore,
    log_entries::LogError,
    member_message_check::MAX_TERM_STEP,
    membership::{ClusterMembership, member_ids},
    raft_storage::validate_snapshot,
    test_address,
};

fn config(id: u64) -> SlashingProtectionConfig {
    let mut config = SlashingProtectionConfig::new(
        id,
        [1, 2, 3],
        test_address(id),
        ClusterStorageConfig::Create("unused-test-journal".into()),
    )
    .unwrap();
    config.snapshot_interval = 4;
    config
}

fn command(validator: u64, root: u8) -> AttestationLockCommand {
    let slot = 100;
    AttestationLockCommand {
        key: AttestationKey { attester_index: validator, slot },
        source: 0,
        target: slot / SLOTS_PER_EPOCH,
        data_hash: [root; 32],
    }
}

fn snapshot(index: u64) -> Snapshot {
    snapshot_of(index, 68, three_voters())
}

fn snapshot_of(index: u64, minimum_slot: u64, members: ConfState) -> Snapshot {
    let mut locks = SlashingLockStore::default();
    locks.advance_minimum_slot(minimum_slot);
    locks.apply(&command(7, 1));
    snapshot_with(index, locks, members)
}

fn snapshot_with(index: u64, locks: SlashingLockStore, members: ConfState) -> Snapshot {
    let mut data = BytesMut::new();
    let member_ids: Vec<_> = member_ids(&members).collect();
    ReplicatedState { locks, membership: ClusterMembership::new(&member_ids) }
        .encode_snapshot(&mut data)
        .unwrap();
    let mut snapshot = Snapshot { data: data.freeze(), ..Snapshot::default() };
    let metadata = snapshot.mut_metadata();
    metadata.index = index;
    metadata.term = 2;
    metadata.set_conf_state(members);
    snapshot
}

fn snapshot_message(snapshot: Snapshot) -> Message {
    let mut message = from_leader(MessageType::MsgSnapshot);
    message.set_snapshot(snapshot);
    message
}

fn three_voters() -> ConfState {
    ConfState { voters: vec![1, 2, 3], ..ConfState::default() }
}

fn synced_node() -> (SlashingProtectionCluster, Instant) {
    let now = Instant::now();
    let mut node = SlashingProtectionCluster::in_memory(config(1), now).unwrap();
    node.set_startup_wall_slot(99);
    (node, now)
}

/// Applied `snapshot(10)`, so it follows node 2 at term 2.
fn restored_node() -> (SlashingProtectionCluster, Instant) {
    let (mut node, now) = synced_node();
    node.step(snapshot_message(snapshot(10)), now, 100).unwrap();
    node.spin(now, 100, |_| {}).unwrap();
    (node, now)
}

fn from_leader(msg_type: MessageType) -> Message {
    Message { msg_type, from: 2, to: 1, term: 2, ..Message::default() }
}

#[track_caller]
fn assert_refused(
    node: &mut SlashingProtectionCluster,
    message: Message,
    expected: MemberMessageError,
) {
    let result = node.step(message, Instant::now(), 100);
    assert!(
        matches!(result, Err(ClusterError::MemberMessage(error)) if error == expected),
        "expected {expected:?}, got {result:?}"
    );
}

fn quiet(node: &SlashingProtectionCluster) -> bool {
    node.is_ready() && !node.persistence.is_pending() && !node.node.has_ready()
}

#[test]
fn snapshot_installation_and_acknowledgement_wait_for_durability() {
    let (mut node, now) = synced_node();
    node.persistence.paused = true;
    node.step(snapshot_message(snapshot(10)), now, 100).unwrap();
    node.spin(now, 100, |_| panic!("snapshot acknowledged before sync")).unwrap();
    assert_eq!(node.state.locks.len(), 0);
    assert_eq!(node.node.raft.raft_log.applied, 0);
    node.persistence.paused = false;
    let mut messages = Vec::new();
    node.spin(now, 100, |event| messages.push(event)).unwrap();
    assert!(messages.iter().any(|event| matches!(event, ClusterEvent::SendRaftMessage(message)
        if message.msg_type == MessageType::MsgAppendResponse && message.index == 10)));
    assert_eq!(node.node.raft.raft_log.applied, 10);
    assert_eq!(node.state.locks.minimum_slot(), 68);
    assert_eq!(node.state.locks.apply(&command(7, 2)), LockResult::Conflicting);
    assert!(
        node.admission.validate(99, 100).is_err(),
        "snapshot must not replace startup admission"
    );
}

#[test]
fn snapshot_below_the_commit_index_is_not_decoded() {
    let (mut node, now) = restored_node();

    let mut stale = snapshot(9);
    stale.data = vec![0; 20].into();
    node.step(snapshot_message(stale), now, 100).unwrap();
    node.spin(now, 100, |_| {}).unwrap();
    assert!(!node.is_failed());
    assert_eq!(node.state.locks.len(), 1);
}

#[test]
fn snapshot_with_a_floor_past_the_clock_is_refused() {
    let (mut node, now) = synced_node();
    let members = three_voters();
    for minimum_slot in [102, u64::MAX] {
        let ahead = snapshot_of(10, minimum_slot, members.clone());
        assert!(matches!(
            node.step(snapshot_message(ahead), now, 100),
            Err(ClusterError::MemberMessage(MemberMessageError::SnapshotAheadOfClock { .. }))
        ));
    }
    node.step(snapshot_message(snapshot_of(10, 101, members)), now, 100).unwrap();
    node.spin(now, 100, |_| {}).unwrap();
    assert_eq!(node.state.locks.minimum_slot(), 101);
}

/// Each would refuse honest votes as too old, or fill the block locks, until
/// the clock reaches it. The journal keeps it across a restart.
#[test]
fn snapshot_with_locks_past_the_clock_is_refused() {
    let (mut node, now) = synced_node();
    let members = three_voters();
    let epoch_lock = |slot| {
        let mut locks = SlashingLockStore::default();
        let key = AttestationKey { attester_index: 7, slot };
        let target = slot / SLOTS_PER_EPOCH;
        locks.apply(&AttestationLockCommand { key, target, ..command(7, 1) });
        locks
    };
    let block_lock = |slot| {
        let mut locks = SlashingLockStore::default();
        locks.apply_block(&BlockLockCommand {
            key: BlockKey { proposer_index: 7, slot },
            root: [1; 32],
        });
        locks
    };
    for locks in [epoch_lock(4 * SLOTS_PER_EPOCH), epoch_lock(u64::MAX), block_lock(102)] {
        let ahead = snapshot_with(10, locks, members.clone());
        assert!(matches!(
            node.step(snapshot_message(ahead), now, 100),
            Err(ClusterError::MemberMessage(MemberMessageError::SnapshotAheadOfClock { .. }))
        ));
    }
    node.step(snapshot_message(snapshot_with(10, block_lock(101), members)), now, 100).unwrap();
    node.spin(now, 100, |_| {}).unwrap();
    assert!(!node.is_failed());
}

#[test]
fn senders_are_checked_against_their_role() {
    let (mut node, now) = synced_node();
    let members = ConfState { voters: vec![1, 2, 3], learners: vec![4], ..ConfState::default() };
    node.step(snapshot_message(snapshot_of(10, 68, members)), now, 100).unwrap();
    node.spin(now, 100, |_| {}).unwrap();
    assert_eq!(node.node.raft.leader_id, 2);

    let message = |msg_type, from| Message { msg_type, from, to: 1, term: 3, ..Message::default() };
    let refused = [
        (message(MessageType::MsgHeartbeat, 9), MemberMessageError::NotAMember { from: 9 }),
        (message(MessageType::MsgRequestVote, 4), MemberMessageError::NotAVoter { from: 4 }),
        (message(MessageType::MsgRequestPreVote, 4), MemberMessageError::NotAVoter { from: 4 }),
        (message(MessageType::MsgTimeoutNow, 3), MemberMessageError::NotTheLeader {
            from: 3,
            leader_id: 2,
        }),
    ];
    for (message, expected) in refused {
        assert_refused(&mut node, message, expected);
    }
    assert_eq!(node.node.raft.term, 2, "no refused message moved the term");
    node.step(message(MessageType::MsgAppendResponse, 4), now, 100).unwrap();
}

/// raft-rs panics on a follower when an append claims a committed index with
/// another term, or a heartbeat commits past its log.
#[test]
fn forged_append_and_heartbeat_are_refused_on_a_follower() {
    let (mut node, now) = restored_node();
    assert_eq!(node.node.raft.raft_log.committed, 10);

    let append = Message {
        index: 10,
        log_term: 2,
        entries: vec![Entry { index: 5, term: 9, ..Entry::default() }].into(),
        ..from_leader(MessageType::MsgAppend)
    };
    let index_gap = MemberMessageError::Log(LogError::IndexGap { expected: 11, actual: 5 });
    assert_refused(&mut node, append, index_gap);
    let heartbeat = Message { commit: 1_000, ..from_leader(MessageType::MsgHeartbeat) };
    assert_refused(&mut node, heartbeat, MemberMessageError::CommitPastLog {
        commit: 1_000,
        last_index: 10,
    });
    node.spin(now, 100, |_| {}).unwrap();
    assert!(!node.is_failed());
}

/// raft-rs panics on each of these, or drops its term to 0, which the journal
/// then refuses.
#[test]
fn messages_raft_mistakes_for_local_ones_are_refused() {
    let (mut node, now) = restored_node();

    let message = |msg_type, term| Message { term, ..from_leader(msg_type) };
    let append = |entries: Vec<Entry>| Message {
        index: 1_000,
        commit: 1_000,
        entries: entries.into(),
        ..from_leader(MessageType::MsgAppend)
    };
    let unexpected_term = |msg_type, term| MemberMessageError::UnexpectedTerm { msg_type, term };
    let missing_log_term = MemberMessageError::MissingLogTerm { index: 1_000 };
    let refused = [
        (message(MessageType::MsgPropose, 2), unexpected_term(MessageType::MsgPropose, 2)),
        (message(MessageType::MsgHeartbeat, 0), unexpected_term(MessageType::MsgHeartbeat, 0)),
        (message(MessageType::MsgRequestVote, 0), unexpected_term(MessageType::MsgRequestVote, 0)),
        (append(Vec::new()), missing_log_term),
        (append(vec![Entry { index: 1_001, term: 2, ..Entry::default() }]), missing_log_term),
    ];
    for (message, expected) in refused {
        assert_refused(&mut node, message, expected);
    }
    node.spin(now, 100, |_| {}).unwrap();
    assert!(!node.is_failed());
    assert_eq!(node.node.raft.term, 2);
}

/// raft-rs persists a message's entries and snapshot under the message's
/// term, and the journal refuses a term above it. Refused at ingress instead,
/// the node keeps running.
#[test]
fn log_terms_outside_the_message_bounds_are_refused() {
    let (mut node, now) = restored_node();

    let append = |term| Message {
        index: 10,
        log_term: 2,
        entries: vec![Entry { index: 11, term, ..Entry::default() }].into(),
        ..from_leader(MessageType::MsgAppend)
    };
    for (term, floor) in [(3, 2), (1, 2)] {
        let expected = LogError::Term { index: 11, term, floor, ceiling: 2 };
        assert_refused(&mut node, append(term), MemberMessageError::Log(expected));
    }

    let mut ahead = snapshot(20);
    ahead.mut_metadata().term = 3;
    let expected = LogError::SnapshotMetadata { index: 20, term: 3, ceiling: 2 };
    assert_refused(&mut node, snapshot_message(ahead), MemberMessageError::Log(expected));
    node.spin(now, 100, |_| {}).unwrap();
    assert!(!node.is_failed());
    assert_eq!(node.node.raft.term, 2);
}

/// raft-rs restores a snapshot at its commit index when the terms differ, and
/// storage then refuses it as out of date.
#[test]
fn snapshot_with_another_term_at_the_commit_index_is_refused() {
    let (mut node, now) = restored_node();

    let mut conflicting = snapshot(10);
    conflicting.mut_metadata().term = 1;
    assert_refused(
        &mut node,
        snapshot_message(conflicting),
        MemberMessageError::SnapshotConflict { index: 10, term: 1 },
    );
    node.step(snapshot_message(snapshot(10)), now, 100).unwrap();
    node.spin(now, 100, |_| {}).unwrap();
    assert!(!node.is_failed());
}

/// raft-rs panics if it campaigns after it handed a snapshot over and before
/// that snapshot applies: it looks for the entries the snapshot replaced.
#[test]
fn a_node_restoring_a_snapshot_does_not_campaign() {
    let (mut node, now) = synced_node();
    node.persistence.paused = true;
    node.step(snapshot_message(snapshot(10)), now, 100).unwrap();
    node.spin(now, 100, |_| {}).unwrap();
    assert!(node.persistence.is_pending());

    node.step(from_leader(MessageType::MsgTimeoutNow), now, 100).unwrap();
    let mut later = now;
    for _ in 0..10 {
        later += Duration::from_secs(10);
        node.spin(later, 100, |_| {}).unwrap();
    }
    assert_eq!(node.node.raft.state, StateRole::Follower);

    node.persistence.paused = false;
    node.spin(later, 100, |_| {}).unwrap();
    assert_eq!(node.node.raft.raft_log.applied, 10);
    while node.node.raft.state == StateRole::Follower {
        later += Duration::from_secs(10);
        node.spin(later, 100, |_| {}).unwrap();
    }
    assert!(!node.is_failed());
}

#[test]
fn a_term_far_past_the_local_term_is_refused() {
    let (mut node, now) = restored_node();

    let response = |term| Message {
        msg_type: MessageType::MsgAppendResponse,
        from: 3,
        to: 1,
        term,
        ..Message::default()
    };
    let limit = 2 + MAX_TERM_STEP;
    let expected = MemberMessageError::TermTooFar { term: limit + 1, local_term: 2 };
    assert_refused(&mut node, response(limit + 1), expected);
    assert_eq!(node.node.raft.term, 2);
    node.step(response(limit), now, 100).unwrap();
    assert_eq!(node.node.raft.term, limit);
}

#[test]
fn snapshot_below_the_local_floor_is_refused_before_raft() {
    let (mut node, now) = restored_node();

    let regressed = snapshot_message(snapshot_of(20, 60, three_voters()));
    assert_refused(&mut node, regressed, MemberMessageError::SnapshotFloorRegressed {
        minimum_slot: 60,
        local_minimum_slot: 68,
    });
    node.spin(now, 100, |_| {}).unwrap();
    assert!(!node.is_failed());
}

/// Appends taken while a journal write is pending persist as one record, so
/// past its budget they wait for the leader to resend them.
#[test]
fn appends_past_one_journal_record_wait_for_the_pending_write() {
    let (mut node, now) = restored_node();

    let append = |index: u64, context_len| Message {
        index: index - 1,
        log_term: 2,
        entries: vec![Entry {
            index,
            term: 2,
            data: ReplicatedCommand::AdvanceMinimumSlot(68).encode().into(),
            context: vec![0; context_len].into(),
            ..Entry::default()
        }]
        .into(),
        ..from_leader(MessageType::MsgAppend)
    };
    node.persistence.paused = true;
    node.step(append(11, 0), now, 100).unwrap();
    node.spin(now, 100, |_| {}).unwrap();
    assert!(node.persistence.is_pending());
    node.step(append(12, 0), now, 100).unwrap();

    node.step(append(13, MAX_RECORD_ENTRY_BYTES), now, 100).unwrap();
    assert_eq!(node.node.raft.raft_log.last_index(), 12, "deferred");

    node.persistence.paused = false;
    node.spin(now, 100, |_| {}).unwrap();
    node.step(append(13, MAX_RECORD_ENTRY_BYTES), now, 100).unwrap();
    assert_eq!(node.node.raft.raft_log.last_index(), 13);
    assert!(!node.is_failed());
}

/// A committed floor waiting on the journal is applied before the snapshot is
/// restored, so the snapshot is checked against it at ingress.
#[test]
fn snapshot_below_a_committed_but_unapplied_floor_is_refused() {
    let (mut node, now) = restored_node();

    let advance = Message {
        index: 10,
        log_term: 2,
        commit: 11,
        entries: vec![Entry {
            index: 11,
            term: 2,
            data: ReplicatedCommand::AdvanceMinimumSlot(69).encode().into(),
            ..Entry::default()
        }]
        .into(),
        ..from_leader(MessageType::MsgAppend)
    };
    node.persistence.paused = true;
    node.step(advance, now, 100).unwrap();
    node.spin(now, 100, |_| {}).unwrap();
    node.persistence.paused = false;
    node.poll_persistence(now, 100, &mut |_| {}).unwrap();
    node.persistence.paused = true;
    node.process_ready(now, &mut |_| {}).unwrap();
    assert_eq!(node.state.locks.minimum_slot(), 68);
    assert_eq!(node.persistence.pending_ready().and_then(PersistedReady::minimum_slot), Some(69));

    let regressed = snapshot_message(snapshot_of(20, 68, three_voters()));
    assert_refused(&mut node, regressed, MemberMessageError::SnapshotFloorRegressed {
        minimum_slot: 68,
        local_minimum_slot: 69,
    });
    node.persistence.paused = false;
    node.spin(now, 100, |_| {}).unwrap();
    assert!(!node.is_failed());
    assert_eq!(node.state.locks.minimum_slot(), 69);
}

/// A member's bad snapshot is refused before raft-rs restores it, so the node
/// keeps participating instead of failing on apply.
#[test]
fn invalid_snapshot_payload_or_membership_is_refused() {
    for bad_membership in [false, true] {
        let now = Instant::now();
        let mut node = SlashingProtectionCluster::in_memory(config(1), now).unwrap();
        let mut snapshot = snapshot(10);
        if bad_membership {
            snapshot.mut_metadata().mut_conf_state().learners = vec![1];
        } else {
            snapshot.data = vec![0; 20].into();
        }
        assert_refused(&mut node, snapshot_message(snapshot), MemberMessageError::Snapshot);
        node.spin(now, 100, |_| panic!("released invalid snapshot")).unwrap();
        assert!(!node.is_failed());
    }
}

#[test]
fn snapshot_membership_is_checked_for_shape_alone() {
    let with_membership = |edit: fn(&mut ConfState)| {
        let mut snapshot = snapshot(10);
        edit(snapshot.mut_metadata().mut_conf_state());
        validate_snapshot(&snapshot).is_ok()
    };
    assert!(with_membership(|membership| membership.voters = vec![4, 5, 6]));
    assert!(with_membership(|membership| membership.learners = vec![4]));
    assert!(with_membership(|membership| {
        membership.voters_outgoing = vec![1, 2, 4];
        membership.learners_next = vec![4];
        membership.auto_leave = true;
    }));

    assert!(!with_membership(|membership| membership.voters.clear()));
    assert!(!with_membership(|membership| membership.voters = vec![1, 1, 2]));
    assert!(!with_membership(|membership| membership.voters = vec![0, 1, 2]));
    assert!(!with_membership(|membership| membership.voters = (1..=8).collect()));
    assert!(!with_membership(|membership| membership.learners = vec![2]));
    assert!(!with_membership(|membership| membership.learners_next = vec![4]));
    assert!(!with_membership(|membership| membership.auto_leave = true));
}

#[test]
fn snapshot_buffers_reclaim_an_allocation_once_its_snapshot_is_dropped() {
    let mut buffers = SnapshotBuffers::default();
    let mut write = |byte| {
        buffers
            .write(1024, |data| {
                data.extend_from_slice(&[byte; 1024]);
                Ok(())
            })
            .unwrap()
    };
    let first = write(1);
    let first_allocation = first.as_ptr();
    let second = write(2);
    drop(first);

    let third = write(3);
    assert_eq!(third.as_ptr(), first_allocation);
    let fourth = write(4);
    assert_ne!(fourth.as_ptr(), second.as_ptr(), "a held snapshot is never overwritten");
    assert_eq!(
        (&second[..], &third[..], &fourth[..]),
        (&[2; 1024][..], &[3; 1024][..], &[4; 1024][..])
    );
}

/// raft-rs refuses a snapshot whose membership lacks it, so a learner added
/// after this one waits for the next.
#[test]
fn storage_serves_a_snapshot_only_to_its_members() {
    let mut storage = RaftStorage::new(&[1, 2, 3]);
    storage.install_snapshot(snapshot(10)).unwrap();
    assert!(storage.snapshot(0, 2).is_ok());
    assert!(storage.snapshot(0, 4).is_err());
}

#[test]
fn storage_serves_captured_state_not_a_snapshot_at_an_unapplied_commit() {
    let mut storage = RaftStorage::new(&[1, 2, 3]);
    storage.install_snapshot(snapshot(10)).unwrap();
    storage.memory.wl().append(&[Entry { index: 11, term: 2, ..Entry::default() }]).unwrap();
    storage.memory.wl().set_hardstate(HardState { term: 2, commit: 11, ..HardState::default() });
    assert_eq!(storage.snapshot(0, 3).unwrap(), snapshot(10));
    assert!(storage.snapshot(11, 3).is_err());
    assert_eq!(storage.term(10).unwrap(), 2);
    assert_eq!(storage.first_index().unwrap(), 11);
    assert_eq!(storage.last_index().unwrap(), 11);
}

struct Network {
    nodes: Vec<SlashingProtectionCluster>,
    now: Instant,
    isolated: Option<u64>,
    drop_snapshot: bool,
    drop_snapshot_ack: bool,
    snapshots: usize,
    decisions: Vec<AttestationDecision>,
}

impl Network {
    fn new(nodes: Vec<SlashingProtectionCluster>, now: Instant) -> Self {
        Self {
            nodes,
            now,
            isolated: None,
            drop_snapshot: false,
            drop_snapshot_ack: false,
            snapshots: 0,
            decisions: Vec::new(),
        }
    }

    fn settle(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let mut messages = Vec::new();
            for node in &mut self.nodes {
                node.spin(self.now, 100, |event| match event {
                    ClusterEvent::SendRaftMessage(message) => messages.push(message),
                    ClusterEvent::AttestationCommitted(decision) => self.decisions.push(decision),
                    ClusterEvent::BlockCommitted(decision) => {
                        panic!("unexpected block decision {decision:?}")
                    }
                    ClusterEvent::ProposalTimedOut(_) => panic!("proposal timed out"),
                    ClusterEvent::ReachMember(_) | ClusterEvent::ForgetMember(_) => {}
                })
                .unwrap();
            }
            for message in messages {
                if self.isolated.is_some_and(|id| message.from == id || message.to == id) {
                    continue;
                }
                if message.msg_type == MessageType::MsgSnapshot {
                    self.snapshots += 1;
                    if self.drop_snapshot {
                        self.drop_snapshot = false;
                        continue;
                    }
                }
                if self.drop_snapshot_ack &&
                    self.snapshots != 0 &&
                    message.from == 3 &&
                    message.msg_type == MessageType::MsgAppendResponse
                {
                    self.drop_snapshot_ack = false;
                    continue;
                }
                self.nodes
                    .iter_mut()
                    .find(|node| node.node_id() == message.to)
                    .unwrap()
                    .step(message, self.now, 100)
                    .unwrap();
            }
            if self.nodes.iter().all(quiet) {
                return;
            }
            assert!(Instant::now() < deadline, "Raft cluster did not become idle");
            std::thread::yield_now();
        }
    }

    fn populate_with_one_follower_offline(&mut self) {
        self.settle();
        for node in &mut self.nodes {
            node.set_startup_wall_slot(99);
        }
        self.isolated = Some(3);
        self.nodes[0].campaign().unwrap();
        self.settle();
        assert!(self.nodes[0].is_leader());
        for validator in 0..24 {
            self.nodes[0].propose_attestation(command(validator, 1), 100, self.now).unwrap();
            self.settle();
        }
        assert_eq!(self.decisions.len(), 24);
        assert!(self.decisions.iter().all(AttestationDecision::may_validate));
        assert!(self.nodes[0].node.store().first_index().unwrap() > 1);
        assert_eq!(self.nodes[2].state.locks.len(), 0);
    }

    fn reconnect(&mut self) {
        self.isolated = None;
        for _ in 0..70 {
            self.now += Duration::from_millis(100);
            self.settle();
            if self.nodes[2].state.locks.len() == 24 {
                return;
            }
        }
        panic!("lagging follower did not install snapshot");
    }
}

#[test]
fn a_lost_snapshot_is_retried_and_a_lagging_follower_catches_up() {
    let now = Instant::now();
    let nodes =
        (1..=3).map(|id| SlashingProtectionCluster::in_memory(config(id), now).unwrap()).collect();
    let mut network = Network::new(nodes, now);
    network.populate_with_one_follower_offline();
    network.drop_snapshot = true;
    network.reconnect();
    assert!(network.snapshots >= 2);
    for node in &mut network.nodes {
        assert_eq!(node.state.locks.apply(&command(7, 2)), LockResult::Conflicting);
    }
    let request = network.nodes[2].propose_attestation(command(50, 1), 100, network.now).unwrap();
    network.settle();
    assert!(
        network
            .decisions
            .iter()
            .any(|decision| decision.proposal_id == request && decision.may_validate())
    );
}

/// A send failure to the peer fails its snapshot transfer at once, so the
/// retry does not wait out the transfer timeout.
#[test]
fn _unreachable_peer_fails_its_snapshot_transfer_at_once() {
    let now = Instant::now();
    let nodes =
        (1..=3).map(|id| SlashingProtectionCluster::in_memory(config(id), now).unwrap()).collect();
    let mut network = Network::new(nodes, now);
    network.populate_with_one_follower_offline();
    network.drop_snapshot = true;
    network.isolated = None;
    while network.snapshots == 0 {
        network.now += Duration::from_millis(100);
        network.settle();
    }
    assert!(network.nodes[0].snapshot_transfers.is_pending(3));

    network.nodes[0].report_unreachable(3);
    assert!(!network.nodes[0].snapshot_transfers.is_pending(3));
    let started = network.now;
    while network.nodes[2].state.locks.len() < 24 {
        network.now += Duration::from_millis(100);
        network.settle();
        assert!(network.now - started < Duration::from_secs(2), "waited for the timeout");
    }
}

#[test]
fn a_lost_snapshot_ack_does_not_stall_replication() {
    let now = Instant::now();
    let nodes =
        (1..=3).map(|id| SlashingProtectionCluster::in_memory(config(id), now).unwrap()).collect();
    let mut network = Network::new(nodes, now);
    network.populate_with_one_follower_offline();
    network.drop_snapshot_ack = true;
    network.reconnect();
    assert!(!network.drop_snapshot_ack);
    for _ in 0..60 {
        network.now += Duration::from_millis(100);
        network.settle();
    }
    assert!(network.snapshots >= 2);
    network.nodes[0].propose_attestation(command(50, 1), 100, network.now).unwrap();
    network.settle();
    assert_eq!(network.nodes[2].state.locks.len(), 25);
}

#[test]
fn compacting_again_at_the_same_applied_index_preserves_the_suffix() {
    let mut storage = RaftStorage::new(&[1, 2, 3]);
    storage.install_snapshot(snapshot(10)).unwrap();
    let entry = Entry { index: 11, term: 2, ..Entry::default() };
    storage.memory.wl().append(&[entry.clone()]).unwrap();
    storage.compact(snapshot(10)).unwrap();
    assert_eq!(storage.suffix(10).unwrap(), [entry]);
    assert_eq!(storage.snapshot(0, 3).unwrap(), snapshot(10));
}

#[cfg(target_os = "linux")]
#[test]
fn durable_snapshot_catch_up_survives_a_full_cluster_restart() {
    let directory = tempfile::tempdir().unwrap();
    let now = Instant::now();
    let nodes = (1..=3)
        .map(|id| {
            let mut config = config(id);
            config.storage =
                ClusterStorageConfig::Create(directory.path().join(format!("{id}.wal")));
            SlashingProtectionCluster::new(config, now).unwrap()
        })
        .collect();
    let mut network = Network::new(nodes, now);
    network.populate_with_one_follower_offline();
    network.reconnect();
    assert!(network.snapshots > 0);
    drop(network);
    let nodes = (1..=3)
        .map(|id| {
            let mut config = config(id);
            config.storage = ClusterStorageConfig::Open(directory.path().join(format!("{id}.wal")));
            SlashingProtectionCluster::new(config, now).unwrap()
        })
        .collect();
    let mut network = Network::new(nodes, now);
    network.settle();
    assert!(network.decisions.is_empty());
    for node in &mut network.nodes {
        assert_eq!(node.state.locks.len(), 24);
        assert_eq!(node.state.locks.minimum_slot(), 68);
        assert_eq!(node.state.locks.apply(&command(7, 2)), LockResult::Conflicting);
        assert!(node.node.store().snapshot_index() > 0);
    }
}

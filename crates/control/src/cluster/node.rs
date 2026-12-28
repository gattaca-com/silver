use std::{
    error::Error,
    fmt, io, mem,
    time::{Duration, Instant},
};

use raft::{
    Config, RawNode, StateRole,
    eraftpb::{ConfChangeType, ConfChangeV2, Entry, Message, MessageType, Snapshot},
    util::entry_approximate_size,
};
use silver_common::{
    ClusterAdminCommand, ClusterAdminResult, ClusterDuty, ClusterMemberRow, ClusterMembers,
    ClusterOutcome, ClusterPeerStats, MAX_CLUSTER_MESSAGE_BYTES, MemberAddress, MembershipError,
    MembershipOperation,
};

use super::{
    address_announcement::AddressAnnouncement,
    admission::{AdmissionError, SlashingAdmission},
    command::{
        AttestationLockCommand, BlockKey, BlockLockCommand, DecodedEntry, EntryError,
        ReplicatedCommand,
    },
    lock_store::{LockResult, MAX_SNAPSHOT_BYTES},
    member_message_check::{LeaderBoycott, MemberMessageCheck, MemberMessageError},
    membership::{ClusterMembership, Member},
    membership_operation::conf_change,
    metrics::{ClusterCounters, ClusterMetrics, ResolvedProposal},
    peers::ClusterPeers,
    pending::{PendingProposal, PendingProposals},
    persistence::{
        ClusterStorageConfig, MAX_RECORD_ENTRY_BYTES, PersistedReady, Persistence,
        PersistenceEvent, RecoveredStorage,
    },
    raft_storage::{RaftStorage, SnapshotBuffers},
    replicated_state::ReplicatedState,
    snapshot_transfers::SnapshotTransfers,
    voters::Voters,
};

const DEFAULT_TICK_INTERVAL: Duration = Duration::from_millis(100);
const DEFAULT_HEARTBEAT_TICKS: usize = 2;
const DEFAULT_ELECTION_TICKS: usize = 20;
// Block import stalls the Control loop; a 3-node kurtosis cluster saw
// follower-origin commits take up to 145 ms then.
const DEFAULT_PROPOSAL_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_ELAPSED_TICKS_PER_SPIN: usize = 32;
const PROPOSAL_CONTEXT_LEN: usize = 32;
const MAX_APPEND_BYTES: u64 = 1024 * 1024;
/// A leader without quorum otherwise keeps accepting proposals. This holds
/// over an epoch of locks for every validator the lock store can hold.
const MAX_UNCOMMITTED_BYTES: u64 = MAX_CLUSTER_MESSAGE_BYTES as u64;
// Below the 128-message cluster stream queue, which overwrites its oldest
// message when full.
const MAX_INFLIGHT_APPENDS: usize = 64;

#[derive(Debug, Clone)]
pub struct SlashingProtectionConfig {
    pub node_id: u64,
    pub voters: Voters,
    pub advertised: MemberAddress,
    pub configured_members: Vec<Member>,
    pub storage: ClusterStorageConfig,
    pub tick_interval: Duration,
    pub heartbeat_ticks: usize,
    pub election_ticks: usize,
    /// Maximum time between accepting a local proposal and observing its
    /// commit on this node.
    pub proposal_timeout: Duration,
    pub snapshot_interval: u64,
}

impl SlashingProtectionConfig {
    pub fn new(
        node_id: u64,
        voters: impl IntoIterator<Item = u64>,
        advertised: MemberAddress,
        storage: ClusterStorageConfig,
    ) -> Result<Self, ClusterError> {
        let voters = Voters::new(node_id, voters).map_err(ClusterError::InvalidConfig)?;
        Ok(Self {
            node_id,
            voters,
            advertised,
            configured_members: Vec::new(),
            storage,
            tick_interval: DEFAULT_TICK_INTERVAL,
            heartbeat_ticks: DEFAULT_HEARTBEAT_TICKS,
            election_ticks: DEFAULT_ELECTION_TICKS,
            proposal_timeout: DEFAULT_PROPOSAL_TIMEOUT,
            snapshot_interval: 4096,
        })
    }

    fn validate(&self) -> Result<(), ClusterError> {
        if self.tick_interval.is_zero() {
            return Err(ClusterError::InvalidConfig("Raft tick interval must be non-zero"));
        }
        if self.proposal_timeout.is_zero() {
            return Err(ClusterError::InvalidConfig("Raft proposal timeout must be non-zero"));
        }
        if self.snapshot_interval == 0 {
            return Err(ClusterError::InvalidConfig("Raft snapshot interval must be non-zero"));
        }
        self.raft_config().validate().map_err(ClusterError::Raft)
    }

    /// The other members, each at its replicated address or else its
    /// configured one. A joining node knows no members yet, so its peers are
    /// the configured ones.
    fn peers<'a>(
        &'a self,
        membership: &'a ClusterMembership,
    ) -> impl Iterator<Item = (u64, Option<MemberAddress>)> + Clone + 'a {
        let configured = self.configured_members.iter().map(|member| member.node_id);
        let members = membership.member_ids().filter(|&node_id| node_id != self.node_id);
        members
            .chain(configured.filter(|_| membership.is_empty()))
            .map(|node_id| (node_id, self.member_address(membership, node_id)))
    }

    /// The replicated address, else the configured one: bootstrap members
    /// have no replicated address.
    fn member_address(
        &self,
        membership: &ClusterMembership,
        node_id: u64,
    ) -> Option<MemberAddress> {
        let configured = self.configured_members.iter().find(|member| member.node_id == node_id);
        let own = (node_id == self.node_id).then_some(self.advertised);
        membership.address(node_id).or(configured.map(|member| member.address)).or(own)
    }

    fn raft_config(&self) -> Config {
        Config {
            id: self.node_id,
            heartbeat_tick: self.heartbeat_ticks,
            election_tick: self.election_ticks,
            check_quorum: true,
            pre_vote: true,
            max_size_per_msg: MAX_APPEND_BYTES,
            max_inflight_msgs: MAX_INFLIGHT_APPENDS,
            max_uncommitted_size: MAX_UNCOMMITTED_BYTES,
            batch_append: true,
            ..Config::default()
        }
    }
}

/// Globally unique identifier for a proposal submitted through one cluster
/// node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProposalId {
    pub origin_node_id: u64,
    pub sequence: u64,
    pub incarnation: [u8; 16],
}

impl ProposalId {
    fn encode(self) -> Vec<u8> {
        let mut encoded = Vec::with_capacity(PROPOSAL_CONTEXT_LEN);
        encoded.extend_from_slice(&self.origin_node_id.to_le_bytes());
        encoded.extend_from_slice(&self.sequence.to_le_bytes());
        encoded.extend_from_slice(&self.incarnation);
        encoded
    }

    fn random_incarnation() -> [u8; 16] {
        let mut incarnation: [u8; 16] = rand::random();
        incarnation[0] |= 1; // Zero is reserved for legacy proposal contexts.
        incarnation
    }

    pub(super) fn decode(encoded: &[u8]) -> Result<Self, usize> {
        if encoded.len() != PROPOSAL_CONTEXT_LEN && encoded.len() != 16 {
            return Err(encoded.len());
        }

        Ok(Self {
            origin_node_id: u64::from_le_bytes(encoded[..8].try_into().map_err(|_| encoded.len())?),
            sequence: u64::from_le_bytes(encoded[8..16].try_into().map_err(|_| encoded.len())?),
            // Old contexts can still apply, but cannot match this process's requests.
            incarnation: if encoded.len() == 16 {
                [0; 16]
            } else {
                encoded[16..].try_into().map_err(|_| encoded.len())?
            },
        })
    }
}

/// A locally-submitted attestation command after it has committed and been
/// applied. This permits the candidate to enter Beacon State validation; it
/// does not assert that the signed attestation is valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttestationDecision {
    pub proposal_id: ProposalId,
    pub command: AttestationLockCommand,
    pub result: LockResult,
    /// Rechecked when the entry commits, since it may have spent an epoch
    /// waiting for quorum after passing proposal-time admission.
    pub admission: Result<(), AdmissionError>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockDecision {
    pub proposal_id: ProposalId,
    pub key: BlockKey,
    pub result: LockResult,
    pub admission: Result<(), AdmissionError>,
}

impl AttestationDecision {
    #[cfg(test)]
    pub(crate) fn may_validate(&self) -> bool {
        self.admission.is_ok() &&
            matches!(self.result, LockResult::Accepted | LockResult::AlreadyAcceptedSame)
    }
}

/// Work produced by one nonblocking [`SlashingProtectionCluster::spin`]
/// invocation.
#[derive(Debug)]
pub enum ClusterEvent {
    SendRaftMessage(Message),
    AttestationCommitted(AttestationDecision),
    BlockCommitted(BlockDecision),
    /// The proposal may still commit, and then reports its decision late.
    ProposalTimedOut(ProposalId),
    ReachMember(Member),
    ForgetMember(Member),
}

#[derive(Debug)]
pub enum ProposeError {
    Admission(AdmissionError),
    /// A joining node before its first snapshot holds no locks.
    NotMember,
    Removed,
    Failed,
    SequenceExhausted,
    DeadlineOverflow,
}

impl fmt::Display for ProposeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Admission(error) => error.fmt(f),
            Self::NotMember => f.write_str("this node has not joined the cluster yet"),
            Self::Removed => f.write_str("this node was removed from the cluster"),
            Self::Failed => f.write_str("Raft processing has stopped after a failure"),
            Self::SequenceExhausted => f.write_str("Raft proposal sequence exhausted"),
            Self::DeadlineOverflow => f.write_str("Raft proposal deadline overflowed"),
        }
    }
}

impl Error for ProposeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Admission(error) => Some(error),
            Self::NotMember |
            Self::Removed |
            Self::Failed |
            Self::SequenceExhausted |
            Self::DeadlineOverflow => None,
        }
    }
}

#[derive(Debug)]
pub enum ClusterError {
    InvalidConfig(&'static str),
    Raft(raft::Error),
    BadEntry { index: u64, term: u64, cause: EntryError },
    MemberMessage(MemberMessageError),
    Snapshot(io::Error),
    Storage(io::Error),
    Failed,
}

/// What stopped Raft processing, exported as the `FailureKind` gauge so an
/// operator can tell a disk to fix from a binary to replace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum FailureKind {
    /// Journal I/O. A restart on a healthy disk recovers.
    Storage = 1,
    /// A committed entry this binary cannot apply. A restart replays it, so
    /// only a binary that can apply it recovers.
    BadEntry = 2,
    Snapshot = 3,
    Raft = 4,
    Other = 5,
}

impl ClusterError {
    pub fn failure_kind(&self) -> FailureKind {
        match self {
            Self::Storage(_) => FailureKind::Storage,
            Self::BadEntry { .. } => FailureKind::BadEntry,
            Self::Snapshot(_) => FailureKind::Snapshot,
            Self::Raft(_) => FailureKind::Raft,
            Self::InvalidConfig(_) | Self::MemberMessage(_) | Self::Failed => FailureKind::Other,
        }
    }
}

impl fmt::Display for ClusterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfig(message) => {
                write!(f, "invalid slashing protection config: {message}")
            }
            Self::Raft(error) => error.fmt(f),
            Self::Storage(error) => write!(f, "Raft storage failed: {error}"),
            Self::Failed => f.write_str("Raft processing has stopped after a failure"),
            Self::BadEntry { index, term, cause } => {
                write!(f, "committed Raft entry {index} (term {term}) cannot be applied: {cause}")
            }
            Self::Snapshot(error) => {
                write!(f, "invalid slashing protection Raft snapshot: {error}")
            }
            Self::MemberMessage(error) => write!(f, "refused member Raft message: {error:?}"),
        }
    }
}

impl Error for ClusterError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Raft(error) => Some(error),
            Self::Storage(error) => Some(error),
            Self::Snapshot(error) => Some(error),
            Self::InvalidConfig(_) |
            Self::Failed |
            Self::BadEntry { .. } |
            Self::MemberMessage(_) => None,
        }
    }
}

impl From<raft::Error> for ClusterError {
    fn from(error: raft::Error) -> Self {
        Self::Raft(error)
    }
}

/// Single-threaded driver for the slashing protection Raft group.
///
/// `spin` is a pump: callers invoke it once per Control tile loop. It executes
/// only work that is ready at that point and always returns without waiting.
pub struct SlashingProtectionCluster {
    node: RawNode<RaftStorage>,
    config: SlashingProtectionConfig,
    persistence: Persistence,
    failed: bool,
    state: ReplicatedState,
    admission: SlashingAdmission,
    incarnation: [u8; 16],
    next_proposal_sequence: u64,
    next_tick: Instant,
    pending_proposals: PendingProposals,
    resolved: Vec<ResolvedProposal>,
    persistence_started: Option<Instant>,
    /// Applied index before which a skipped compaction is not retried, so the
    /// skip is not logged and counted every loop.
    compaction_retry_at: u64,
    /// Set when a learner is added: it can only start from a snapshot whose
    /// membership includes it.
    compaction_requested: bool,
    snapshot_buffers: SnapshotBuffers,
    leader_boycott: LeaderBoycott,
    /// Set whenever the members or their addresses may have changed, so the
    /// peers follow once per spin.
    membership_changed: bool,
    announcement: AddressAnnouncement,
    unsubmitted_entries: Vec<Entry>,
    pending_minimum_slot: Option<u64>,
    snapshot_transfers: SnapshotTransfers,
    metrics: ClusterMetrics,
    peers: ClusterPeers,
}

impl SlashingProtectionCluster {
    /// Replays the journal before returning, with local admission disabled:
    /// local requests also require a synced startup floor.
    pub fn new(config: SlashingProtectionConfig, now: Instant) -> Result<Self, ClusterError> {
        config.validate()?;
        let (persistence, recovered) =
            Persistence::recover(&config).map_err(ClusterError::Storage)?;
        Self::from_recovered(config, persistence, recovered, now)
    }

    #[cfg(test)]
    pub(crate) fn in_memory(
        config: SlashingProtectionConfig,
        now: Instant,
    ) -> Result<Self, ClusterError> {
        config.validate()?;
        let recovered = RecoveredStorage::empty(config.voters);
        Self::from_recovered(config, Persistence::memory(), recovered, now)
    }

    fn from_recovered(
        config: SlashingProtectionConfig,
        persistence: Persistence,
        recovered: RecoveredStorage,
        now: Instant,
    ) -> Result<Self, ClusterError> {
        let state = ReplicatedState::recovered(&recovered).map_err(ClusterError::Snapshot)?;
        let storage = RaftStorage::recovered(&recovered)?;
        let commit = recovered.hard_state.commit;
        let mut raft_config = config.raft_config();
        raft_config.applied = commit;

        let mut cluster = Self {
            node: RawNode::with_default_logger(&raft_config, storage)?,
            next_tick: now.checked_add(config.tick_interval).unwrap_or(now),
            config,
            persistence,
            failed: false,
            state,
            admission: SlashingAdmission::new(),
            incarnation: ProposalId::random_incarnation(),
            next_proposal_sequence: 1,
            pending_proposals: PendingProposals::default(),
            resolved: Vec::new(),
            persistence_started: None,
            compaction_retry_at: 0,
            compaction_requested: false,
            snapshot_buffers: SnapshotBuffers::default(),
            leader_boycott: LeaderBoycott::default(),
            membership_changed: true,
            announcement: AddressAnnouncement::new(now),
            unsubmitted_entries: Vec::new(),
            pending_minimum_slot: None,
            snapshot_transfers: SnapshotTransfers::default(),
            metrics: ClusterMetrics::new(),
            peers: ClusterPeers::default(),
        };

        let committed = recovered.entries.into_iter().take_while(|entry| entry.index <= commit);
        cluster.apply_entries(committed, now, 0, &mut |_| {})?;
        silver_log::info!(
            node_id = cluster.config.node_id,
            commit,
            "attestation Raft storage recovered"
        );
        Ok(cluster)
    }

    #[cfg(test)]
    pub(crate) fn fail_persistence(&mut self) {
        self.persistence.fail = true;
    }

    pub fn is_ready(&self) -> bool {
        !self.failed && !self.is_removed()
    }

    /// Derived from replicated state, so it survives a restart. A joining
    /// node knows no members before its first snapshot, so it is not removed.
    pub fn is_removed(&self) -> bool {
        let membership = &self.state.membership;
        !membership.is_empty() && !membership.is_member(self.config.node_id)
    }

    pub fn is_failed(&self) -> bool {
        self.failed
    }

    pub fn node_id(&self) -> u64 {
        self.config.node_id
    }

    /// Enable local admission using the first wall slot at which
    /// this node is synced. The resulting floor is immutable.
    pub fn set_startup_wall_slot(&mut self, startup_wall_slot: u64) -> bool {
        self.admission.set_startup_wall_slot(startup_wall_slot)
    }

    pub fn leader_id(&self) -> Option<u64> {
        let leader_id = self.node.raft.leader_id;
        (!self.failed && leader_id != 0).then_some(leader_id)
    }

    pub fn is_leader(&self) -> bool {
        !self.failed && self.node.raft.state == StateRole::Leader
    }

    #[cfg(test)]
    fn pending_proposals(&self) -> usize {
        self.pending_proposals.len()
    }

    #[cfg(test)]
    pub(crate) fn minimum_slot(&self) -> u64 {
        self.state.locks.minimum_slot()
    }

    /// Explicitly start an election, primarily for controlled startup and
    /// tests.
    pub fn campaign(&mut self) -> Result<(), ClusterError> {
        if self.failed {
            return Err(ClusterError::Failed);
        }
        self.node.campaign().map_err(ClusterError::Raft)
    }

    /// Deliver one decoded message received from another member of this Raft
    /// group.
    pub fn step(
        &mut self,
        message: Message,
        now: Instant,
        wall_slot: u64,
    ) -> Result<(), ClusterError> {
        if self.failed {
            return Err(ClusterError::Failed);
        }
        if self.ignores(&message, wall_slot) {
            return Ok(());
        }
        if self.defers_append(&message) {
            ClusterCounters::AppendsDeferred.inc();
            return Ok(());
        }
        self.check_member_message(&message, wall_slot)?;
        self.peers.heard(&message, now);
        match self.node.step(message) {
            // A response from a member removed since it was sent.
            Err(raft::Error::StepPeerNotFound) => Ok(()),
            result => result.map_err(ClusterError::Raft),
        }
    }

    fn ignores(&self, message: &Message, wall_slot: u64) -> bool {
        self.is_removed() ||
            self.leader_boycott.covers(message, wall_slot) ||
            self.drops_append_before_snapshot(message) ||
            (message.get_msg_type() == MessageType::MsgTimeoutNow && !self.can_campaign())
    }

    /// raft-rs panics if it campaigns before a restored snapshot applies: it
    /// reads the unapplied entries, which the snapshot replaced.
    fn can_campaign(&self) -> bool {
        !self.persistence.is_restoring_snapshot()
    }

    /// Entries not yet written wait in raft-rs, then persist as one journal
    /// record. The first append is always taken, as one message fits a record
    /// alone.
    fn defers_append(&self, message: &Message) -> bool {
        let unstable = &self.node.raft.raft_log.unstable;
        if message.get_msg_type() != MessageType::MsgAppend ||
            message.entries.is_empty() ||
            unstable.entries.is_empty()
        {
            return false;
        }
        let incoming: usize = message.entries.iter().map(entry_approximate_size).sum();
        unstable.entries_size + incoming > MAX_RECORD_ENTRY_BYTES
    }

    fn check_member_message(
        &mut self,
        message: &Message,
        wall_slot: u64,
    ) -> Result<(), ClusterError> {
        let check = MemberMessageCheck {
            raft: &self.node.raft,
            state: &self.state,
            pending: self.persistence.pending_ready(),
            wall_slot,
        };
        let Err(error) = check.check(message) else {
            return Ok(());
        };
        if let MemberMessageError::LeaderAheadOfClock { slot, .. } = error {
            self.leader_boycott.start(message, slot, wall_slot);
        }
        Err(ClusterError::MemberMessage(error))
    }

    /// A joining node knows no membership until its snapshot. Entries from
    /// the start of the log would leave it without the initial voters. A
    /// later append is rejected, which moves the leader to the log start and
    /// so to a snapshot once the log is compacted there.
    fn drops_append_before_snapshot(&self, message: &Message) -> bool {
        message.get_msg_type() == MessageType::MsgAppend &&
            message.index == 0 &&
            self.state.membership.is_empty()
    }

    pub fn peer_stats(&self, now: Instant) -> impl Iterator<Item = ClusterPeerStats> {
        (!self.failed).then(|| self.peers.stats(&self.node, now)).into_iter().flatten()
    }

    pub(crate) fn drain_resolved(&mut self) -> impl Iterator<Item = ResolvedProposal> + '_ {
        self.resolved.drain(..)
    }

    pub fn report_unreachable(&mut self, node_id: u64) {
        if !self.failed {
            self.node.report_unreachable(node_id);
            self.snapshot_transfers.unreachable(&mut self.node, node_id);
        }
    }

    /// Submit a locally-originated signed attestation for ordering before
    /// Beacon State validation.
    ///
    /// Success means only that Raft accepted the proposal. Publication must
    /// wait for the matching `AttestationCommitted` event from `spin`.
    /// Successive calls must supply nondecreasing `now` values from the tile's
    /// monotonic clock.
    pub fn propose_attestation(
        &mut self,
        command: AttestationLockCommand,
        wall_slot: u64,
        now: Instant,
    ) -> Result<ProposalId, ProposeError> {
        let slot = command.key.slot;
        self.propose(
            slot,
            ClusterDuty::Attestation,
            ReplicatedCommand::Lock(command),
            wall_slot,
            now,
        )
    }

    pub fn propose_block(
        &mut self,
        command: BlockLockCommand,
        wall_slot: u64,
        now: Instant,
    ) -> Result<ProposalId, ProposeError> {
        let slot = command.key.slot;
        self.propose(
            slot,
            ClusterDuty::Block,
            ReplicatedCommand::BlockLock(command),
            wall_slot,
            now,
        )
    }

    fn propose(
        &mut self,
        slot: u64,
        duty: ClusterDuty,
        command: ReplicatedCommand,
        wall_slot: u64,
        now: Instant,
    ) -> Result<ProposalId, ProposeError> {
        self.check_admits(slot, wall_slot)?;
        let proposal_id = self.next_proposal_id()?;
        let deadline =
            now.checked_add(self.config.proposal_timeout).ok_or(ProposeError::DeadlineOverflow)?;

        self.unsubmitted_entries.push(Entry {
            context: proposal_id.encode().into(),
            data: command.encode().into(),
            ..Entry::default()
        });
        self.pending_proposals.push(PendingProposal::new(
            proposal_id,
            slot,
            duty,
            self.is_leader(),
            now,
            deadline,
        ));
        ClusterCounters::ProposalsSubmitted.inc();

        Ok(proposal_id)
    }

    fn check_admits(&self, slot: u64, wall_slot: u64) -> Result<(), ProposeError> {
        if self.failed {
            return Err(ProposeError::Failed);
        }
        if self.is_removed() {
            return Err(ProposeError::Removed);
        }
        if self.state.membership.is_empty() {
            return Err(ProposeError::NotMember);
        }
        self.admission.validate(slot, wall_slot).map_err(ProposeError::Admission)?;

        let minimum = self.state.locks.minimum_slot();
        if slot < minimum {
            return Err(ProposeError::Admission(AdmissionError::TooOld { slot, minimum }));
        }
        Ok(())
    }

    fn next_proposal_id(&mut self) -> Result<ProposalId, ProposeError> {
        let sequence = self.next_proposal_sequence;
        self.next_proposal_sequence =
            sequence.checked_add(1).ok_or(ProposeError::SequenceExhausted)?;
        Ok(ProposalId {
            origin_node_id: self.config.node_id,
            sequence,
            incarnation: self.incarnation,
        })
    }

    /// Checked here on the leader, then again by every node when the change
    /// applies.
    pub fn propose_membership(
        &mut self,
        operation: MembershipOperation,
    ) -> Result<(), MembershipError> {
        self.check_leading()?;
        if self.state.membership.is_joint() || self.node.raft.has_pending_conf() {
            return Err(MembershipError::ChangePending);
        }
        let (change, added_learner) = conf_change(operation);
        self.state.membership.check(&change, added_learner)?;
        self.check_leader_can_change(&change)?;
        if added_learner.is_some() && self.state.snapshot_len() > MAX_SNAPSHOT_BYTES {
            return Err(MembershipError::SnapshotTooLarge);
        }

        silver_log::info!(?operation, "proposing a cluster membership change");
        let mut context = Vec::new();
        if let Some(member) = added_learner {
            member.encode(&mut context);
        }
        self.node.propose_conf_change(context, change).map_err(|_| MembershipError::ProposalDropped)
    }

    fn check_leader_can_change(&self, change: &ConfChangeV2) -> Result<(), MembershipError> {
        for single in change.get_changes() {
            let node_id = single.node_id;
            match single.get_change_type() {
                ConfChangeType::AddNode if !self.is_caught_up(node_id) => {
                    return Err(MembershipError::NotCaughtUp(node_id));
                }
                ConfChangeType::AddNode => self.check_members_know_learner(change)?,
                ConfChangeType::RemoveNode if node_id == self.config.node_id => {
                    return Err(MembershipError::LeaderTargeted);
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// A member that missed a learner's addition refuses its streams, so it
    /// could never follow that learner once it leads. Members this change
    /// removes are exempt, so a dead voter can still be replaced.
    fn check_members_know_learner(&self, change: &ConfChangeV2) -> Result<(), MembershipError> {
        let removed = |node_id| {
            change.get_changes().iter().any(|single| {
                single.get_change_type() == ConfChangeType::RemoveNode && single.node_id == node_id
            })
        };
        let behind = self.state.membership.member_ids().find(|&node_id| {
            node_id != self.config.node_id && !removed(node_id) && !self.is_caught_up(node_id)
        });
        match behind {
            Some(node_id) => Err(MembershipError::NotCaughtUp(node_id)),
            None => Ok(()),
        }
    }

    pub fn transfer_leader(&mut self, node_id: u64) -> Result<(), MembershipError> {
        self.check_leading()?;
        if node_id == self.config.node_id || !self.state.membership.is_voter(node_id) {
            return Err(MembershipError::NotAVoter(node_id));
        }
        silver_log::info!(node_id, "transferring cluster leadership");
        self.node.transfer_leader(node_id);
        Ok(())
    }

    fn check_leading(&self) -> Result<(), MembershipError> {
        if self.failed {
            return Err(MembershipError::Failed);
        }
        if self.is_removed() {
            return Err(MembershipError::Removed);
        }
        if !self.is_leader() {
            let leader_id = self.leader_id();
            let leader_addr = leader_id
                .and_then(|id| self.config.member_address(&self.state.membership, id))
                .map(|address| address.addr);
            return Err(MembershipError::NotLeader { leader_id, leader_addr });
        }
        Ok(())
    }

    pub fn administer(&mut self, command: ClusterAdminCommand, now: Instant) -> ClusterAdminResult {
        let result = match command {
            ClusterAdminCommand::Change(operation) => self.propose_membership(operation),
            ClusterAdminCommand::TransferLeader { node_id } => self.transfer_leader(node_id),
            ClusterAdminCommand::Members => return ClusterAdminResult::Members(self.members(now)),
        };
        match result {
            Ok(()) => ClusterAdminResult::Proposed,
            Err(error) => ClusterAdminResult::Refused(error),
        }
    }

    fn members(&self, now: Instant) -> ClusterMembers {
        let membership = &self.state.membership;
        let mut members = ClusterMembers {
            node_id: self.config.node_id,
            leader_id: self.leader_id(),
            commit: self.node.raft.raft_log.committed,
            highest_node_id: membership.highest_node_id(),
            members: Default::default(),
            unlisted: 0,
        };
        for (node_id, role) in membership.roles() {
            members.push(ClusterMemberRow {
                node_id,
                role,
                address: self.config.member_address(membership, node_id),
                caught_up: self.is_leader() && self.is_caught_up(node_id),
                peer: self.peer_stats(now).find(|stats| stats.node_id == node_id),
            });
        }
        members.members.sort_unstable_by_key(|row| row.node_id);
        members
    }

    /// The leader's view only, so this decides liveness, never safety.
    fn is_caught_up(&self, node_id: u64) -> bool {
        let raft = &self.node.raft;
        raft.prs().get(node_id).is_some_and(|progress| {
            progress.recent_active && progress.matched >= raft.raft_log.committed
        })
    }

    /// Execute currently-pending Raft work and return immediately.
    ///
    /// The caller invokes this once per tile loop and forwards emitted messages
    /// to their target nodes. No network, disk, timer, or commit is waited on.
    pub fn spin(
        &mut self,
        now: Instant,
        wall_slot: u64,
        mut emit: impl FnMut(ClusterEvent),
    ) -> Result<(), ClusterError> {
        if self.failed {
            return Ok(());
        }
        self.expire_proposals(now, &mut emit);
        let result = if self.is_removed() { Ok(()) } else { self.drive(now, wall_slot, &mut emit) };
        if mem::take(&mut self.membership_changed) {
            self.follow_membership(&mut emit);
        }
        if let Err(error) = &result {
            self.failed = true;
            ClusterCounters::Failed.set(1);
            ClusterCounters::FailureKind.set(error.failure_kind() as u64);
            self.pending_proposals.clear();
            self.pending_minimum_slot = None;
        }
        result
    }

    fn follow_membership(&mut self, emit: &mut impl FnMut(ClusterEvent)) {
        let membership = &self.state.membership;
        self.peers.set(self.config.peers(membership), emit);
        self.leader_boycott.retain(|node_id| membership.is_member(node_id));
        self.announcement.follow(self.config.node_id, self.config.advertised, membership);

        if self.is_removed() {
            ClusterCounters::Removed.set(1);
            silver_log::warn!(
                node_id = self.config.node_id,
                "this node was removed from the cluster and refuses every duty"
            );
        }
    }

    fn drive(
        &mut self,
        now: Instant,
        wall_slot: u64,
        emit: &mut impl FnMut(ClusterEvent),
    ) -> Result<(), ClusterError> {
        self.poll_persistence(now, wall_slot, emit)?;
        self.snapshot_transfers.expire(&mut self.node, now);
        self.submit_entries(now, emit)?;
        if self.tick_elapsed(now) {
            self.sample();
        }
        self.maybe_propose_minimum_slot(wall_slot)?;
        self.maybe_leave_joint()?;
        self.maybe_announce_address(now)?;

        while !self.persistence.is_pending() && self.node.has_ready() {
            self.process_ready(now, emit)?;
            self.poll_persistence(now, wall_slot, emit)?;
        }

        self.maybe_compact(now)
    }

    fn maybe_compact(&mut self, now: Instant) -> Result<(), ClusterError> {
        let applied = self.node.raft.raft_log.applied;
        if !self.is_compaction_due(applied) {
            return Ok(());
        }
        let len = self.state.snapshot_len();
        let entries = self.node.store().suffix(applied)?;
        let entry_bytes: usize = entries.iter().map(entry_approximate_size).sum();
        // Only a store restored from before the caps can outgrow one message.
        // The uncommitted entries outgrow one record only while commits stall.
        // The journal keeps every entry since the last snapshot, so skipping
        // costs disk, not safety.
        let is_oversized = len > MAX_SNAPSHOT_BYTES;
        if is_oversized || entry_bytes > MAX_RECORD_ENTRY_BYTES {
            let retry_after =
                if is_oversized { self.config.snapshot_interval } else { entries.len() as u64 };
            self.compaction_retry_at = applied.saturating_add(retry_after);
            ClusterCounters::CompactionsSkipped.inc();
            silver_log::warn!(len, entry_bytes, applied, "lock snapshot compaction skipped");
            return Ok(());
        }
        let data = self
            .snapshot_buffers
            .write(len, |data| self.state.encode_snapshot(data))
            .map_err(ClusterError::Snapshot)?;
        ClusterCounters::SnapshotBytes.set(data.len() as u64);

        let (snapshot, hard_state) = self.node.store().checkpoint(applied, data)?;
        self.persistence.compact(snapshot, &entries, &hard_state).map_err(ClusterError::Storage)?;
        self.compaction_requested = false;
        self.persistence_started = Some(now);
        Ok(())
    }

    fn is_compaction_due(&self, applied: u64) -> bool {
        let since_snapshot = applied.saturating_sub(self.node.store().snapshot_index());
        let wanted = since_snapshot >= self.config.snapshot_interval ||
            self.persistence.compaction_due() ||
            self.compaction_requested;
        wanted &&
            applied > 0 &&
            applied >= self.compaction_retry_at &&
            !self.persistence.is_pending()
    }

    fn sample(&self) {
        self.metrics.sample_log(&self.node, self.pending_proposals.len());
        self.state.locks.sample();
        ClusterCounters::JournalBytes.set(self.persistence.appended_bytes());
    }

    fn tick_elapsed(&mut self, now: Instant) -> bool {
        let can_campaign = self.can_campaign();
        let mut ticks = 0;
        while now >= self.next_tick && ticks < MAX_ELAPSED_TICKS_PER_SPIN {
            if can_campaign {
                self.node.tick();
            }
            ticks += 1;
            self.next_tick = self.next_tick.checked_add(self.config.tick_interval).unwrap_or(now);
        }

        if now >= self.next_tick {
            // A long-stalled tile does not need to replay an unbounded number of
            // obsolete heartbeat intervals in one invocation.
            self.next_tick = now.checked_add(self.config.tick_interval).unwrap_or(now);
        }
        ticks > 0
    }

    /// One proposal message per spin, so a burst of local requests costs a
    /// follower one forwarded message and the leader one append per peer.
    fn submit_entries(
        &mut self,
        now: Instant,
        emit: &mut impl FnMut(ClusterEvent),
    ) -> Result<(), ClusterError> {
        if self.unsubmitted_entries.is_empty() {
            return Ok(());
        }
        let count = self.unsubmitted_entries.len();
        let mut message = Message::default();
        message.set_msg_type(MessageType::MsgPropose);
        message.from = self.config.node_id;
        message.set_entries(mem::take(&mut self.unsubmitted_entries).into());
        match self.node.step(message) {
            Ok(()) => Ok(()),
            Err(raft::Error::ProposalDropped) => {
                self.time_out_newest_proposals(count, now, emit);
                Ok(())
            }
            Err(error) => Err(ClusterError::Raft(error)),
        }
    }

    fn time_out_newest_proposals(
        &mut self,
        count: usize,
        now: Instant,
        emit: &mut impl FnMut(ClusterEvent),
    ) {
        ClusterCounters::ProposalBatchesDropped.inc();
        silver_log::warn!(
            count,
            leader_id = self.node.raft.leader_id,
            "Raft dropped local proposals"
        );
        let first_dropped = self.next_proposal_sequence - count as u64;
        while let Some(proposal) = self.pending_proposals.pop_from_sequence(first_dropped) {
            self.resolved.push(proposal.resolve(now, ClusterOutcome::TimedOut));
            emit(ClusterEvent::ProposalTimedOut(proposal.id));
        }
    }

    fn maybe_propose_minimum_slot(&mut self, wall_slot: u64) -> Result<(), ClusterError> {
        let desired = SlashingAdmission::age_floor(wall_slot);
        if !self.is_leader() || desired <= self.state.locks.minimum_slot() {
            self.pending_minimum_slot = None;
            return Ok(());
        }
        if self.pending_minimum_slot.is_some() {
            return Ok(());
        }

        let data = ReplicatedCommand::AdvanceMinimumSlot(desired).encode();
        if accepted(self.node.propose(Vec::new(), data), "minimum slot")? {
            self.pending_minimum_slot = Some(desired);
        }
        Ok(())
    }

    /// No joint config outlives a leader with nothing pending. raft-rs leaves
    /// only `auto_leave` configs by itself, and its own TODO in `commit_apply`
    /// says a leader change can make it miss those too.
    fn maybe_leave_joint(&mut self) -> Result<(), ClusterError> {
        if !self.state.membership.is_joint() ||
            !self.is_leader() ||
            self.node.raft.has_pending_conf()
        {
            return Ok(());
        }
        let proposed = self.node.propose_conf_change(Vec::new(), ConfChangeV2::default());
        if accepted(proposed, "joint membership leave")? {
            silver_log::info!("proposed leaving the joint Raft membership");
        }
        Ok(())
    }

    fn maybe_announce_address(&mut self, now: Instant) -> Result<(), ClusterError> {
        if !self.announcement.is_due(now) || self.node.raft.leader_id == 0 {
            return Ok(());
        }
        // Sequence 0 never matches a pending request.
        let context = ProposalId {
            origin_node_id: self.config.node_id,
            sequence: 0,
            incarnation: self.incarnation,
        };
        let data = ReplicatedCommand::AnnounceAddress(self.config.advertised).encode();
        if accepted(self.node.propose(context.encode(), data), "address announcement")? {
            self.announcement.proposed(now, self.config.proposal_timeout);
        }
        Ok(())
    }

    fn process_ready(
        &mut self,
        now: Instant,
        emit: &mut impl FnMut(ClusterEvent),
    ) -> Result<(), ClusterError> {
        self.metrics.observe_role(&self.node);
        let mut ready = self.node.ready();
        self.pending_proposals.appended(
            ready.entries(),
            self.config.node_id,
            self.incarnation,
            now,
        );

        let snapshot = self.restore_snapshot(ready.snapshot())?;
        self.persistence.submit(&mut ready, snapshot).map_err(ClusterError::Storage)?;
        self.persistence_started = Some(now);
        self.node.mut_store().append_ready(&ready)?;

        self.send(ready.take_messages(), now, emit);
        // Release Ready immediately so step/propose/tick remain legal during disk I/O.
        // Durability is acknowledged separately through on_persist_ready.
        self.node.advance_append_async(ready);
        Ok(())
    }

    fn restore_snapshot(
        &self,
        snapshot: &Snapshot,
    ) -> Result<Option<ReplicatedState>, ClusterError> {
        if snapshot.is_empty() {
            return Ok(None);
        }
        let restored =
            ReplicatedState::decode_snapshot(snapshot).map_err(ClusterError::Snapshot)?;
        debug_assert!(restored.locks.minimum_slot() >= self.state.locks.minimum_slot());
        ClusterCounters::SnapshotsRestored.inc();
        Ok(Some(restored))
    }

    fn send(&mut self, messages: Vec<Message>, now: Instant, emit: &mut impl FnMut(ClusterEvent)) {
        for message in messages {
            self.snapshot_transfers.sent(&message, now);
            self.peers.sent(&message, now);
            emit(ClusterEvent::SendRaftMessage(message));
        }
    }

    fn poll_persistence(
        &mut self,
        now: Instant,
        wall_slot: u64,
        emit: &mut impl FnMut(ClusterEvent),
    ) -> Result<(), ClusterError> {
        match self.persistence.poll().map_err(ClusterError::Storage)? {
            Some(PersistenceEvent::Persisted(ready)) => {
                self.complete_ready(ready, now, wall_slot, emit)
            }
            Some(PersistenceEvent::Compacted(snapshot)) => self.complete_compaction(snapshot, now),
            None => Ok(()),
        }
    }

    fn complete_compaction(
        &mut self,
        snapshot: Snapshot,
        now: Instant,
    ) -> Result<(), ClusterError> {
        let index = snapshot.get_metadata().index;
        self.node.mut_store().compact(snapshot)?;
        if let Some(started) = self.persistence_started.take() {
            self.metrics.compacted(now.saturating_duration_since(started));
        }
        silver_log::debug!(
            node_id = self.config.node_id,
            index,
            "attestation Raft journal compacted"
        );
        Ok(())
    }

    fn complete_ready(
        &mut self,
        ready: PersistedReady,
        now: Instant,
        wall_slot: u64,
        emit: &mut impl FnMut(ClusterEvent),
    ) -> Result<(), ClusterError> {
        if let Some(started) = self.persistence_started.take() {
            self.metrics.journal_written(now.saturating_duration_since(started));
        }
        self.pending_proposals.persisted(now);

        self.node.on_persist_ready(ready.number);
        if let Some(snapshot) = ready.snapshot {
            self.state = snapshot;
            self.membership_changed = true;
            self.pending_minimum_slot = None;
        }
        self.send(ready.messages, now, emit);
        self.apply_entries(ready.committed_entries, now, wall_slot, emit)?;
        if let Some(applied) = ready.last_applied_index {
            self.node.advance_apply_to(applied);
        }
        Ok(())
    }

    fn apply_entries(
        &mut self,
        entries: impl IntoIterator<Item = Entry>,
        now: Instant,
        wall_slot: u64,
        emit: &mut impl FnMut(ClusterEvent),
    ) -> Result<(), ClusterError> {
        for entry in entries {
            let decoded = DecodedEntry::decode(&entry).map_err(|cause| ClusterError::BadEntry {
                index: entry.index,
                term: entry.term,
                cause,
            })?;

            match decoded {
                DecodedEntry::Lock(command, proposal_id) => {
                    self.apply_lock(command, proposal_id, now, wall_slot, emit)
                }
                DecodedEntry::BlockLock(command, proposal_id) => {
                    self.apply_block_lock(command, proposal_id, now, wall_slot, emit)
                }
                DecodedEntry::AdvanceMinimumSlot(minimum_slot) => {
                    self.apply_minimum_slot(minimum_slot)
                }
                DecodedEntry::AnnounceAddress(address, proposal_id) => {
                    self.apply_announcement(proposal_id.origin_node_id, address)
                }
                DecodedEntry::Empty => {}
                DecodedEntry::MembershipChange { change, added_learner } => {
                    self.apply_membership_change(&change, added_learner, entry.index)
                }
            }
        }

        Ok(())
    }

    fn apply_lock(
        &mut self,
        command: AttestationLockCommand,
        proposal_id: ProposalId,
        now: Instant,
        wall_slot: u64,
        emit: &mut impl FnMut(ClusterEvent),
    ) {
        let result = self.state.locks.apply(&command);
        if self.resolve_own_commit(proposal_id, result, now) {
            let admission = self.admission.validate(command.key.slot, wall_slot);
            let decision = AttestationDecision { proposal_id, command, result, admission };
            emit(ClusterEvent::AttestationCommitted(decision));
        }
    }

    fn apply_block_lock(
        &mut self,
        command: BlockLockCommand,
        proposal_id: ProposalId,
        now: Instant,
        wall_slot: u64,
        emit: &mut impl FnMut(ClusterEvent),
    ) {
        let result = self.state.locks.apply_block(&command);
        if self.resolve_own_commit(proposal_id, result, now) {
            let key = command.key;
            let admission = self.admission.validate(key.slot, wall_slot);
            emit(ClusterEvent::BlockCommitted(BlockDecision {
                proposal_id,
                key,
                result,
                admission,
            }));
        }
    }

    fn apply_minimum_slot(&mut self, minimum_slot: u64) {
        self.state.locks.advance_minimum_slot(minimum_slot);
        if self.pending_minimum_slot.is_some_and(|pending| pending <= minimum_slot) {
            self.pending_minimum_slot = None;
        }
    }

    fn apply_announcement(&mut self, node_id: u64, address: MemberAddress) {
        if self.state.membership.announce(node_id, address) {
            self.membership_changed = true;
            silver_log::info!(node_id, ?address, "cluster member address recorded");
        } else {
            silver_log::warn!(node_id, ?address, "cluster member address announcement refused");
        }
    }

    /// Every node refuses the same change, and raft-rs refuses one before
    /// altering anything, so a refused change is skipped everywhere.
    fn apply_membership_change(
        &mut self,
        change: &ConfChangeV2,
        added_learner: Option<Member>,
        index: u64,
    ) {
        if let Err(reason) = self.state.membership.check(change, added_learner) {
            silver_log::warn!(index, %reason, ?change, "Raft membership change refused");
            return;
        }
        let roles = match self.node.apply_conf_change(change) {
            Ok(roles) => roles,
            Err(reason) => {
                silver_log::warn!(index, %reason, ?change, "Raft membership change refused");
                return;
            }
        };
        silver_log::info!(index, ?roles, "Raft membership changed");
        self.node.mut_store().memory.wl().set_conf_state(roles.clone());
        self.state.membership.apply_change(change, added_learner, roles);
        self.membership_changed = true;
        self.compaction_requested |= added_learner.is_some();
    }

    /// Whether this process proposed the entry, so its decision is reported.
    /// A proposal that already timed out is still reported: its lock is held,
    /// so the signed message can still be published.
    fn resolve_own_commit(&mut self, id: ProposalId, result: LockResult, now: Instant) -> bool {
        if id.origin_node_id != self.config.node_id || id.incarnation != self.incarnation {
            return false;
        }
        match self.pending_proposals.take(id) {
            Some(pending) => {
                self.metrics.committed(
                    now.saturating_duration_since(pending.submitted),
                    pending.leader_origin,
                );
                self.resolved.push(pending.resolve(now, result.outcome()));
            }
            None => ClusterCounters::ProposalsCommittedLate.inc(),
        }
        true
    }

    fn expire_proposals(&mut self, now: Instant, emit: &mut impl FnMut(ClusterEvent)) {
        while let Some(proposal) = self.pending_proposals.pop_expired(now) {
            ClusterCounters::ProposalsTimedOut.inc();
            self.resolved.push(proposal.resolve(now, ClusterOutcome::TimedOut));
            emit(ClusterEvent::ProposalTimedOut(proposal.id));
        }
    }
}

/// Whether Raft took a proposal this node made for itself. Raft drops one
/// while leadership moves or the log is full, and the next spin proposes it
/// again.
fn accepted(proposed: raft::Result<()>, proposal: &'static str) -> Result<bool, ClusterError> {
    match proposed {
        Ok(()) => Ok(true),
        Err(raft::Error::ProposalDropped) => {
            silver_log::debug!(proposal, "Raft dropped a proposal");
            Ok(false)
        }
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
#[path = "node/persistence_tests.rs"]
mod persistence_tests;

#[cfg(test)]
#[path = "node/snapshot_tests.rs"]
mod snapshot_tests;

#[cfg(test)]
#[path = "node/membership_tests.rs"]
mod membership_tests;

#[cfg(test)]
mod tests {
    use raft::eraftpb::EntryType;
    use silver_common::SLOTS_PER_EPOCH;

    use super::*;
    use crate::cluster::{
        AttestationKey, BlockKey, BlockLockCommand, LockResult, SlashingLockStore, StorageIdentity,
        test_address,
    };

    fn command(slot: u64, root: u8) -> AttestationLockCommand {
        AttestationLockCommand {
            key: AttestationKey { attester_index: 9, slot },
            source: 0,
            target: slot / SLOTS_PER_EPOCH,
            data_hash: [root; 32],
        }
    }

    fn test_config(node_id: u64, voters: Vec<u64>) -> SlashingProtectionConfig {
        let mut config = SlashingProtectionConfig::new(
            node_id,
            voters,
            test_address(node_id),
            ClusterStorageConfig::Create("unused-test-journal".into()),
        )
        .unwrap();
        config.tick_interval = Duration::from_millis(1);
        config.heartbeat_ticks = 1;
        config.election_ticks = 5;
        config
    }

    fn initialized_cluster(
        config: SlashingProtectionConfig,
        startup_wall_slot: u64,
        now: Instant,
    ) -> SlashingProtectionCluster {
        let mut cluster = SlashingProtectionCluster::in_memory(config, now).unwrap();
        assert!(cluster.set_startup_wall_slot(startup_wall_slot));
        cluster
    }

    fn pump(
        clusters: &mut [SlashingProtectionCluster],
        now: Instant,
        wall_slot: u64,
        decisions: &mut Vec<(u64, AttestationDecision)>,
    ) {
        let mut messages = Vec::new();
        for cluster in clusters.iter_mut() {
            let node_id = cluster.node_id();
            cluster
                .spin(now, wall_slot, |event| match event {
                    ClusterEvent::SendRaftMessage(message) => messages.push(message),
                    ClusterEvent::AttestationCommitted(decision) => {
                        decisions.push((node_id, decision));
                    }
                    ClusterEvent::BlockCommitted(decision) => {
                        panic!("unexpected block decision {decision:?}");
                    }
                    ClusterEvent::ProposalTimedOut(proposal_id) => {
                        panic!("unexpected timeout for {proposal_id:?}");
                    }
                    ClusterEvent::ReachMember(_) | ClusterEvent::ForgetMember(_) => {}
                })
                .unwrap();
        }

        for message in messages {
            clusters
                .iter_mut()
                .find(|cluster| cluster.node_id() == message.to)
                .expect("Raft message target is a voter")
                .step(message, now, wall_slot)
                .unwrap();
        }
    }

    fn propose_message(from: u64, entries: Vec<Entry>) -> Message {
        Message {
            msg_type: MessageType::MsgPropose,
            from,
            to: 1,
            entries: entries.into(),
            ..Message::default()
        }
    }

    fn unexpected_message(msg_type: MessageType) -> Message {
        Message { msg_type, from: 2, to: 1, term: 1, ..Message::default() }
    }

    fn forwarded(command: ReplicatedCommand, origin_node_id: u64) -> Entry {
        let id = ProposalId { origin_node_id, sequence: 0, incarnation: [0; 16] };
        Entry { data: command.encode().into(), context: id.encode().into(), ..Entry::default() }
    }

    /// Each proposal either panicked raft-rs on the leader or committed an
    /// entry every node then fails to apply. All are refused at the boundary
    /// and the node keeps serving.
    #[test]
    fn malformed_member_messages_are_refused_before_raft() {
        let now = Instant::now();
        let mut cluster = initialized_cluster(test_config(1, vec![1]), 9, now);
        cluster.campaign().unwrap();
        cluster.spin(now, 10, |_| {}).unwrap();
        assert!(cluster.is_leader());
        let learner = MembershipOperation::Add { node_id: 2, address: test_address(2) };
        cluster.propose_membership(learner).unwrap();
        while !cluster.state.membership.is_member(2) {
            cluster.spin(now, 10, |_| {}).unwrap();
        }
        let lock = ReplicatedCommand::Lock(command(10, 1));
        let mut conf_change = forwarded(lock, 2);
        conf_change.set_entry_type(EntryType::EntryConfChange);
        let mut membership_change = Entry::default();
        membership_change.set_entry_type(EntryType::EntryConfChangeV2);
        let refused = [
            (
                unexpected_message(MessageType::MsgReadIndex),
                MemberMessageError::UnexpectedType(MessageType::MsgReadIndex),
            ),
            (
                unexpected_message(MessageType::MsgReadIndexResp),
                MemberMessageError::UnexpectedType(MessageType::MsgReadIndexResp),
            ),
            (
                unexpected_message(MessageType::MsgTransferLeader),
                MemberMessageError::UnexpectedType(MessageType::MsgTransferLeader),
            ),
            (
                unexpected_message(MessageType::MsgHup),
                MemberMessageError::UnexpectedType(MessageType::MsgHup),
            ),
            (propose_message(2, vec![]), MemberMessageError::EmptyProposal),
            (
                propose_message(2, vec![conf_change]),
                MemberMessageError::Entry(EntryError::UnsupportedType(EntryType::EntryConfChange)),
            ),
            (
                propose_message(2, vec![membership_change]),
                MemberMessageError::ForwardedMembershipChange,
            ),
            (
                propose_message(2, vec![forwarded(
                    ReplicatedCommand::AdvanceMinimumSlot(u64::MAX),
                    2,
                )]),
                MemberMessageError::ForwardedMinimumSlot,
            ),
            (propose_message(2, vec![forwarded(lock, 3)]), MemberMessageError::ProposalOrigin {
                origin: 3,
                from: 2,
            }),
            (
                propose_message(2, vec![forwarded(ReplicatedCommand::Lock(command(12, 1)), 2)]),
                MemberMessageError::ProposalAheadOfClock { slot: 12, wall_slot: 10 },
            ),
        ];
        for (message, expected) in refused {
            let result = cluster.step(message, now, 10);
            assert!(
                matches!(result, Err(ClusterError::MemberMessage(error)) if error == expected),
                "expected {expected:?}, got {result:?}"
            );
        }
        let wall_slot = 10 + SLOTS_PER_EPOCH + 2;
        let result = cluster.step(propose_message(2, vec![forwarded(lock, 2)]), now, wall_slot);
        assert!(matches!(
            result,
            Err(ClusterError::MemberMessage(MemberMessageError::ProposalTooOld {
                slot: 10,
                minimum: 11
            }))
        ));
        cluster.step(propose_message(2, vec![forwarded(lock, 2)]), now, 10).unwrap();
        cluster.spin(now, 10, |_| {}).unwrap();
        assert!(!cluster.is_failed());
    }

    /// Locks past the snapshot limit keep committing; compaction is skipped
    /// and not retried until another snapshot interval has applied.
    #[test]
    fn oversized_lock_state_skips_compaction_without_failing() {
        let now = Instant::now();
        let mut config = test_config(1, vec![1]);
        config.snapshot_interval = 2;
        let mut cluster = initialized_cluster(config, 9, now);
        cluster.campaign().unwrap();
        while cluster.persistence.is_pending() {
            cluster.spin(now, 10, |_| {}).unwrap();
        }
        let snapshot_index = cluster.node.store().snapshot_index();
        cluster.config.snapshot_interval = 1;
        cluster.state.locks = SlashingLockStore::oversized();

        cluster.propose_attestation(command(10, 1), 10, now).unwrap();
        let mut committed = 0;
        cluster
            .spin(now, 10, |event| {
                if let ClusterEvent::AttestationCommitted(decision) = event {
                    assert_eq!(decision.result, LockResult::Accepted);
                    committed += 1;
                }
            })
            .unwrap();

        assert_eq!(committed, 1);
        assert!(!cluster.is_failed());
        let node = cluster.node;
        assert_eq!(node.store().snapshot_index(), snapshot_index, "no snapshot was cut");
        assert_eq!(cluster.compaction_retry_at, node.raft.raft_log.applied + 1);
    }

    /// A follower whose journal write stalls drops appends past one record.
    /// The leader resends them once the write completes.
    #[test]
    fn a_stalled_follower_catches_up_on_appends_it_deferred() {
        let mut now = Instant::now();
        let voters = vec![1, 2, 3];
        let mut clusters: Vec<_> = voters
            .iter()
            .map(|node_id| initialized_cluster(test_config(*node_id, voters.clone()), 9, now))
            .collect();
        clusters[0].campaign().unwrap();
        let mut decisions = Vec::new();
        for _ in 0..10 {
            pump(&mut clusters, now, 40, &mut decisions);
        }
        assert!(clusters[0].is_leader());

        let propose_one_mib = |leader: &mut SlashingProtectionCluster| {
            let data = ReplicatedCommand::AdvanceMinimumSlot(0).encode();
            leader.node.propose(vec![0; 1024 * 1024], data).unwrap();
        };
        clusters[1].persistence.paused = true;
        propose_one_mib(&mut clusters[0]);
        for _ in 0..3 {
            pump(&mut clusters, now, 40, &mut decisions);
        }
        assert!(clusters[1].persistence.is_pending());

        let proposed = 2 * MAX_RECORD_ENTRY_BYTES / (1024 * 1024);
        for _ in 0..proposed {
            propose_one_mib(&mut clusters[0]);
            now += Duration::from_millis(1);
            pump(&mut clusters, now, 40, &mut decisions);
        }
        let leader_last = clusters[0].node.raft.raft_log.last_index();
        let follower = &clusters[1].node.raft.raft_log;
        assert!(follower.last_index() < leader_last, "the follower deferred appends");
        assert!(follower.unstable.entries_size <= MAX_RECORD_ENTRY_BYTES + 1024 * 1024 + 64);

        clusters[1].persistence.paused = false;
        let mut rounds = 0;
        while clusters[1].node.raft.raft_log.persisted < leader_last {
            rounds += 1;
            assert!(rounds < 1_000, "the follower never caught up");
            now += Duration::from_millis(1);
            pump(&mut clusters, now, 40, &mut decisions);
        }
        assert!(clusters.iter().all(|cluster| !cluster.is_failed()));
    }

    #[test]
    fn more_than_seven_voters_are_rejected() {
        let storage = || ClusterStorageConfig::Create("unused-test-journal".into());
        assert!(matches!(
            SlashingProtectionConfig::new(1, 1..=8, test_address(1), storage()),
            Err(ClusterError::InvalidConfig(_))
        ));
        assert!(SlashingProtectionConfig::new(1, 1..=7, test_address(1), storage()).is_ok());
        assert_eq!(StorageIdentity::new(1, 1..=8).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }

    /// A committed entry this binary cannot apply names its position, so the
    /// failure on every replay can be traced to one entry.
    #[test]
    fn unappliable_committed_entry_reports_its_index_and_term() {
        let now = Instant::now();
        let mut cluster = initialized_cluster(test_config(1, vec![1]), 9, now);
        cluster.campaign().unwrap();
        cluster.spin(now, 10, |_| {}).unwrap();
        let node = &mut cluster.node;
        let index = node.raft.raft_log.last_index() + 1;
        let term = node.raft.term;
        node.propose(Vec::new(), vec![9]).unwrap();

        let error = cluster.spin(now, 10, |_| {}).unwrap_err();
        assert!(
            matches!(error, ClusterError::BadEntry {
                index: i,
                term: t,
                cause: EntryError::UnknownTag(9),
            } if i == index && t == term),
            "{error:?}"
        );
        assert_eq!(error.failure_kind(), FailureKind::BadEntry);
        assert!(error.to_string().contains(&format!("entry {index} (term {term})")));
        assert!(cluster.is_failed());
    }

    /// One round of a network where node 1's clock is far ahead, and
    /// `crashed` neither spins nor receives.
    fn skewed_round(clusters: &mut [SlashingProtectionCluster], now: Instant, crashed: u64) {
        let wall_slot = |node_id: u64| if node_id == 1 { 1_000 } else { 10 };
        let mut messages = Vec::new();
        for cluster in clusters.iter_mut().filter(|cluster| cluster.node_id() != crashed) {
            cluster
                .spin(now, wall_slot(cluster.node_id()), |event| {
                    if let ClusterEvent::SendRaftMessage(message) = event {
                        messages.push(message);
                    }
                })
                .unwrap();
        }
        for message in messages.into_iter().filter(|message| message.to != crashed) {
            let target = clusters.iter_mut().find(|c| c.node_id() == message.to).unwrap();
            let wall_slot = wall_slot(target.node_id());
            match target.step(message, now, wall_slot) {
                Ok(()) |
                Err(ClusterError::MemberMessage(MemberMessageError::LeaderAheadOfClock {
                    ..
                })) => {}
                Err(error) => panic!("{error:?}"),
            }
        }
        assert!(clusters.iter().all(|cluster| cluster.minimum_slot() == 0));
    }

    #[test]
    fn followers_replace_a_leader_whose_clock_jumped_forward() {
        let mut now = Instant::now();
        let voters = vec![1, 2, 3, 4, 5];
        let mut clusters: Vec<_> = voters
            .iter()
            .map(|node_id| initialized_cluster(test_config(*node_id, voters.clone()), 9, now))
            .collect();
        clusters[0].campaign().unwrap();
        let mut decisions = Vec::new();
        for _ in 0..10 {
            pump(&mut clusters, now, 10, &mut decisions);
        }
        assert!(clusters[0].is_leader());

        let healthy_leader = |clusters: &[SlashingProtectionCluster], crashed: u64| {
            clusters[1..]
                .iter()
                .find(|cluster| cluster.is_leader() && cluster.node_id() != crashed)
                .map(SlashingProtectionCluster::node_id)
        };
        let mut replacement = None;
        for _ in 0..500 {
            now += Duration::from_millis(1);
            skewed_round(&mut clusters, now, 0);
            replacement = healthy_leader(&clusters, 0).filter(|_| !clusters[0].is_leader());
            if replacement.is_some() {
                break;
            }
        }
        let crashed = replacement.expect("a follower with a correct clock takes over");
        assert!(clusters[1..].iter().all(|cluster| cluster.leader_boycott.boycotts(1, 10)));

        let mut reelected = None;
        for _ in 0..2_000 {
            now += Duration::from_millis(1);
            skewed_round(&mut clusters, now, crashed);
            assert!(!clusters[0].is_leader(), "the skewed node led again");
            reelected = reelected.or(healthy_leader(&clusters, crashed));
        }
        assert!(reelected.is_some(), "another follower with a correct clock takes over");
        assert!(
            !clusters[1].leader_boycott.boycotts(1, 1_000),
            "the boycott ends once the clock catches up"
        );
    }

    #[test]
    fn leadership_transfer_passes_the_member_message_check() {
        let now = Instant::now();
        let voters = vec![1, 2, 3];
        let mut clusters: Vec<_> = voters
            .iter()
            .map(|node_id| initialized_cluster(test_config(*node_id, voters.clone()), 9, now))
            .collect();
        clusters[0].campaign().unwrap();
        let mut decisions = Vec::new();
        for _ in 0..10 {
            pump(&mut clusters, now, 9, &mut decisions);
        }
        assert!(clusters[0].is_leader());

        clusters[0].transfer_leader(2).unwrap();
        for _ in 0..10 {
            pump(&mut clusters, now, 9, &mut decisions);
        }

        assert!(clusters[1].is_leader());
        assert!(clusters.iter().all(|cluster| !cluster.is_failed()));
    }

    /// raft-rs reads the first entry of a read index request once the leader
    /// has committed in its term and has peers.
    #[test]
    fn empty_read_index_is_refused_by_a_leader_with_peers() {
        let now = Instant::now();
        let voters = vec![1, 2, 3];
        let mut clusters: Vec<_> = voters
            .iter()
            .map(|node_id| initialized_cluster(test_config(*node_id, voters.clone()), 9, now))
            .collect();
        clusters[0].campaign().unwrap();
        let mut decisions = Vec::new();
        for _ in 0..10 {
            pump(&mut clusters, now, 9, &mut decisions);
        }
        assert!(clusters[0].is_leader());

        let result = clusters[0].step(unexpected_message(MessageType::MsgReadIndex), now, 9);

        assert!(matches!(
            result,
            Err(ClusterError::MemberMessage(MemberMessageError::UnexpectedType(
                MessageType::MsgReadIndex
            )))
        ));
        assert!(clusters[0].is_leader() && !clusters[0].is_failed());
    }

    /// raft-rs drops proposals while leadership is being transferred; the
    /// floor proposal is retried instead of failing the cluster.
    #[test]
    fn dropped_minimum_slot_proposal_is_retried() {
        let now = Instant::now();
        let voters = vec![1, 2, 3];
        let mut clusters: Vec<_> = voters
            .iter()
            .map(|node_id| initialized_cluster(test_config(*node_id, voters.clone()), 9, now))
            .collect();
        clusters[0].campaign().unwrap();
        let mut decisions = Vec::new();
        for _ in 0..10 {
            pump(&mut clusters, now, 9, &mut decisions);
        }
        assert!(clusters[0].is_leader());

        clusters[0].node.transfer_leader(2);
        clusters[0].spin(now, 9 + 2 * SLOTS_PER_EPOCH, |_| {}).unwrap();

        assert!(!clusters[0].is_failed());
        assert_eq!(clusters[0].pending_minimum_slot, None, "retried on a later spin");
    }

    #[test]
    fn single_node_proposal_completes_only_from_spin() {
        let now = Instant::now();
        let mut cluster = initialized_cluster(test_config(1, vec![1]), 9, now);
        cluster.campaign().unwrap();

        let proposal_id = cluster.propose_attestation(command(10, 1), 10, now).unwrap();
        let mut events = Vec::new();
        cluster.spin(now, 10, |event| events.push(event)).unwrap();

        let decisions: Vec<_> = events
            .into_iter()
            .filter_map(|event| match event {
                ClusterEvent::AttestationCommitted(decision) => Some(decision),
                _ => None,
            })
            .collect();
        assert_eq!(decisions, vec![AttestationDecision {
            proposal_id,
            command: command(10, 1),
            result: LockResult::Accepted,
            admission: Ok(()),
        }]);
    }

    #[test]
    fn proposal_times_out_at_its_deadline_and_its_late_commit_is_reported() {
        let now = Instant::now();
        let mut cluster = initialized_cluster(test_config(1, vec![1]), 9, now);
        cluster.campaign().unwrap();

        let proposal_id = cluster.propose_attestation(command(10, 1), 10, now).unwrap();
        assert_eq!(cluster.pending_proposals(), 1);

        let mut committed = Vec::new();
        let mut timed_out = Vec::new();
        cluster
            .spin(now + DEFAULT_PROPOSAL_TIMEOUT, 10, |event| match event {
                ClusterEvent::AttestationCommitted(decision) => committed.push(decision),
                ClusterEvent::ProposalTimedOut(proposal_id) => {
                    timed_out.push(proposal_id);
                }
                _ => {}
            })
            .unwrap();

        assert_eq!(timed_out, [proposal_id]);
        assert!(matches!(&committed[..], [decision]
            if decision.proposal_id == proposal_id && decision.result == LockResult::Accepted));
        assert_eq!(cluster.pending_proposals(), 0);
        assert_eq!(cluster.state.locks.len(), 1);
        assert_eq!(cluster.state.locks.apply(&command(10, 2)), LockResult::Conflicting);
    }

    #[test]
    fn same_block_is_idempotent_and_different_block_conflicts_through_raft() {
        let now = Instant::now();
        let mut cluster = initialized_cluster(test_config(1, vec![1]), 9, now);
        cluster.campaign().unwrap();

        let mut results = Vec::new();
        for (proposer_index, root) in [(4, 1), (4, 1), (4, 2), (5, 2)] {
            let key = BlockKey { proposer_index, slot: 10 };
            let command = BlockLockCommand { key, root: [root; 32] };
            let proposal_id = cluster.propose_block(command, 10, now).unwrap();
            cluster
                .spin(now, 10, |event| {
                    if let ClusterEvent::BlockCommitted(decision) = event {
                        assert_eq!(decision.proposal_id, proposal_id);
                        assert_eq!(decision.key, key);
                        results.push(decision.result);
                    }
                })
                .unwrap();
        }

        assert_eq!(results, [
            LockResult::Accepted,
            LockResult::AlreadyAcceptedSame,
            LockResult::Conflicting,
            LockResult::Accepted,
        ]);
    }

    #[test]
    fn same_attestation_is_idempotent_and_different_attestation_conflicts_through_raft() {
        let now = Instant::now();
        let mut cluster = initialized_cluster(test_config(1, vec![1]), 9, now);
        cluster.campaign().unwrap();

        let mut results = Vec::new();
        for root in [1, 1, 2] {
            cluster.propose_attestation(command(10, root), 10, now).unwrap();
            cluster
                .spin(now, 10, |event| {
                    if let ClusterEvent::AttestationCommitted(decision) = event {
                        results.push(decision.result);
                    }
                })
                .unwrap();
        }

        assert_eq!(results, [
            LockResult::Accepted,
            LockResult::AlreadyAcceptedSame,
            LockResult::Conflicting,
        ]);
    }

    #[test]
    fn proposal_checks_local_admission_before_raft() {
        let now = Instant::now();
        let mut cluster =
            SlashingProtectionCluster::in_memory(test_config(1, vec![1]), now).unwrap();
        cluster.campaign().unwrap();

        assert!(matches!(
            cluster.propose_attestation(command(101, 1), 101, now),
            Err(ProposeError::Admission(AdmissionError::StartupFloorUnset))
        ));
        assert!(cluster.set_startup_wall_slot(100));
        assert!(!cluster.set_startup_wall_slot(200));
        assert!(matches!(
            cluster.propose_attestation(command(100, 1), 101, now),
            Err(ProposeError::Admission(AdmissionError::BeforeStartupFloor { .. }))
        ));
        assert!(matches!(
            cluster.propose_attestation(command(102, 1), 101, now),
            Err(ProposeError::Admission(AdmissionError::Future { .. }))
        ));
    }

    #[test]
    fn committed_age_floor_protects_against_a_regressed_local_clock() {
        let now = Instant::now();
        let mut cluster = initialized_cluster(test_config(1, vec![1]), 0, now);
        cluster.campaign().unwrap();
        cluster.spin(now, 64, |_| {}).unwrap();

        assert_eq!(cluster.state.locks.minimum_slot(), 64 - SLOTS_PER_EPOCH);
        assert!(matches!(
            cluster.propose_attestation(command(31, 1), 31, now),
            Err(ProposeError::Admission(AdmissionError::TooOld { minimum: 32, .. }))
        ));
    }

    #[test]
    fn proposal_that_expires_before_commit_is_not_validatable() {
        let now = Instant::now();
        let mut cluster = initialized_cluster(test_config(1, vec![1]), 0, now);
        cluster.campaign().unwrap();

        cluster.propose_attestation(command(1, 1), 1, now).unwrap();
        let mut decision = None;
        cluster
            .spin(now, 2 + SLOTS_PER_EPOCH, |event| {
                if let ClusterEvent::AttestationCommitted(committed) = event {
                    decision = Some(committed);
                }
            })
            .unwrap();

        let decision = decision.expect("proposal committed");
        assert_eq!(decision.result, LockResult::Accepted);
        assert!(matches!(decision.admission, Err(AdmissionError::TooOld { .. })));
        assert!(!decision.may_validate());
    }

    #[test]
    fn follower_proposal_is_committed_and_applied_by_three_nodes() {
        let mut now = Instant::now();
        let voters = vec![1, 2, 3];
        let mut clusters: Vec<_> = voters
            .iter()
            .map(|node_id| initialized_cluster(test_config(*node_id, voters.clone()), 9, now))
            .collect();
        let mut decisions = Vec::new();

        clusters[0].campaign().unwrap();
        for _ in 0..20 {
            pump(&mut clusters, now, 10, &mut decisions);
            now += Duration::from_millis(1);
        }
        assert!(clusters[0].is_leader());
        assert_eq!(clusters[1].leader_id(), Some(1));

        let proposal_id = clusters[1].propose_attestation(command(10, 4), 10, now).unwrap();
        for _ in 0..20 {
            pump(&mut clusters, now, 10, &mut decisions);
            now += Duration::from_millis(1);
            if !decisions.is_empty() {
                break;
            }
        }

        assert_eq!(decisions, vec![(2, AttestationDecision {
            proposal_id,
            command: command(10, 4),
            result: LockResult::Accepted,
            admission: Ok(()),
        })]);
        assert!(clusters.iter().all(|cluster| cluster.state.locks.len() == 1));
    }

    #[test]
    fn follower_commit_resolves_with_every_stage_and_leader_measures_raft_rtt() {
        let mut now = Instant::now();
        let voters = vec![1, 2, 3];
        let mut clusters: Vec<_> = voters
            .iter()
            .map(|node_id| initialized_cluster(test_config(*node_id, voters.clone()), 9, now))
            .collect();
        let mut decisions = Vec::new();

        clusters[0].campaign().unwrap();
        for _ in 0..20 {
            pump(&mut clusters, now, 10, &mut decisions);
            now += Duration::from_millis(1);
        }
        clusters[1]
            .propose_block(
                BlockLockCommand { key: BlockKey { proposer_index: 4, slot: 10 }, root: [1; 32] },
                10,
                now,
            )
            .unwrap();
        for _ in 0..20 {
            pump_blocks(&mut clusters, now);
            now += Duration::from_millis(1);
        }

        let resolved: Vec<_> = clusters[1].drain_resolved().collect();
        assert_eq!(resolved.len(), 1);
        let resolved = resolved[0];
        assert_eq!(resolved.slot, 10);
        assert_eq!(resolved.duty, ClusterDuty::Block);
        assert!(!resolved.leader_origin);
        assert_eq!(resolved.outcome, ClusterOutcome::Accepted);
        assert!(resolved.appended.is_some_and(|appended| appended >= resolved.submitted));
        assert!(resolved.persisted >= resolved.appended);
        assert!(resolved.resolved >= resolved.persisted.unwrap());
        assert!(clusters[1].drain_resolved().next().is_none());

        let leader_view: Vec<_> = clusters[0].peer_stats(now).collect();
        assert_eq!(leader_view.len(), 2);
        assert!(leader_view.iter().all(|peer| peer.raft_rtt.is_some() && peer.messages_out > 0));
        assert!(clusters[1].peer_stats(now).all(|peer| peer.raft_rtt.is_none()));
    }

    #[test]
    fn expired_proposal_resolves_as_timed_out() {
        let now = Instant::now();
        let mut cluster = initialized_cluster(test_config(1, vec![1]), 9, now);
        cluster.campaign().unwrap();
        cluster.propose_attestation(command(10, 1), 10, now).unwrap();
        cluster.spin(now + DEFAULT_PROPOSAL_TIMEOUT, 10, |_| {}).unwrap();

        let resolved: Vec<_> = cluster.drain_resolved().collect();
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].outcome, ClusterOutcome::TimedOut);
        assert_eq!(resolved[0].duty, ClusterDuty::Attestation);
    }

    /// As `pump`, for block decisions.
    fn pump_blocks(clusters: &mut [SlashingProtectionCluster], now: Instant) {
        let mut messages = Vec::new();
        for cluster in clusters.iter_mut() {
            cluster
                .spin(now, 10, |event| {
                    if let ClusterEvent::SendRaftMessage(message) = event {
                        messages.push(message);
                    }
                })
                .unwrap();
        }
        for message in messages {
            clusters
                .iter_mut()
                .find(|cluster| cluster.node_id() == message.to)
                .expect("Raft message target is a voter")
                .step(message, now, 10)
                .unwrap();
        }
    }

    #[test]
    fn proposal_burst_sends_few_messages_per_peer() {
        const BURST: u64 = 1000;
        let mut now = Instant::now();
        let voters = vec![1, 2, 3];
        let mut clusters: Vec<_> = voters
            .iter()
            .map(|node_id| initialized_cluster(test_config(*node_id, voters.clone()), 9, now))
            .collect();
        let mut decisions = Vec::new();

        clusters[0].campaign().unwrap();
        for _ in 0..20 {
            pump(&mut clusters, now, 10, &mut decisions);
            now += Duration::from_millis(1);
        }
        assert!(clusters[0].is_leader());

        for (proposer, attester_index) in (0..BURST).map(|i| (i as usize % 3, i)) {
            let mut command = command(10, 4);
            command.key.attester_index = attester_index;
            clusters[proposer].propose_attestation(command, 10, now).unwrap();
        }

        for _ in 0..20 {
            let mut messages = Vec::new();
            for cluster in &mut clusters {
                let node_id = cluster.node_id();
                cluster
                    .spin(now, 10, |event| match event {
                        ClusterEvent::SendRaftMessage(message) => messages.push(message),
                        ClusterEvent::AttestationCommitted(decision) => {
                            decisions.push((node_id, decision));
                        }
                        other => panic!("unexpected event {other:?}"),
                    })
                    .unwrap();
            }
            for from in &voters {
                for to in &voters {
                    let sent = messages.iter().filter(|m| m.from == *from && m.to == *to).count();
                    assert!(sent <= 2, "{from} sent {sent} messages to {to} in one spin");
                }
            }
            for message in messages {
                clusters
                    .iter_mut()
                    .find(|c| c.node_id() == message.to)
                    .unwrap()
                    .step(message, now, 10)
                    .unwrap();
            }
            now += Duration::from_millis(1);
        }

        assert_eq!(decisions.len() as u64, BURST);
        assert!(clusters.iter().all(|cluster| cluster.state.locks.len() as u64 == BURST));
    }
}

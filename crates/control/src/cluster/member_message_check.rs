use flux::utils::ArrayVec;
use raft::{
    Raft,
    eraftpb::{Message, MessageType},
};
use silver_common::MAX_CLUSTER_VOTERS;

use super::{
    admission::SlashingAdmission,
    command::{DecodedEntry, EntryError},
    log_entries::{LogError, check_entries, check_snapshot_metadata},
    metrics::ClusterCounters,
    persistence::PersistedReady,
    raft_storage::RaftStorage,
    replicated_state::ReplicatedState,
};

/// A member can reach the next slot before this node's own Status does.
const CLOCK_SLACK_SLOTS: u64 = 1;

/// raft-rs adopts any higher term a member sends, and fails on overflow when
/// it next campaigns. A fixed ceiling would let one member pin the cluster at
/// it, so the bound moves with the local term. With pre-vote and check-quorum,
/// terms rise only on real elections, and no honest member lags 2^20 of them.
pub(super) const MAX_TERM_STEP: u64 = 1 << 20;

/// Why a member's Raft message was refused before reaching raft-rs. raft-rs
/// panics on several malformed shapes, and a bad committed entry fails every
/// node on each replay, so both are stopped here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberMessageError {
    UnexpectedType(MessageType),
    UnexpectedTerm { msg_type: MessageType, term: u64 },
    TermTooFar { term: u64, local_term: u64 },
    NotAMember { from: u64 },
    NotAVoter { from: u64 },
    NotTheLeader { from: u64, leader_id: u64 },
    EmptyProposal,
    Entry(EntryError),
    ForwardedMembershipChange,
    ProposalOrigin { origin: u64, from: u64 },
    ForwardedMinimumSlot,
    ProposalAheadOfClock { slot: u64, wall_slot: u64 },
    ProposalTooOld { slot: u64, minimum: u64 },
    LeaderAheadOfClock { slot: u64, wall_slot: u64 },
    Log(LogError),
    MissingLogTerm { index: u64 },
    CommitPastLog { commit: u64, last_index: u64 },
    Snapshot,
    SnapshotConflict { index: u64, term: u64 },
    SnapshotAheadOfClock { slot: u64, wall_slot: u64 },
    SnapshotFloorRegressed { minimum_slot: u64, local_minimum_slot: u64 },
}

/// A member that appended an entry ahead of this node's clock. Until this
/// node's clock reaches that entry, its leadership messages go unanswered. It
/// loses its quorum, and its longer log cannot win it the next election.
///
/// Any member can send leadership messages: a joint config replacing one of 7
/// voters has 8 distinct voters, beside at most 7 learners.
#[derive(Default)]
pub(super) struct LeaderBoycott(ArrayVec<BoycottedLeader, { 2 * MAX_CLUSTER_VOTERS + 1 }>);

#[derive(Debug, Clone, Copy)]
struct BoycottedLeader {
    id: u64,
    slot: u64,
}

impl LeaderBoycott {
    pub(super) fn retain(&mut self, is_member: impl Fn(u64) -> bool) {
        let leaders = self.0.as_mut_slice();
        let mut kept = 0;
        for i in 0..leaders.len() {
            if is_member(leaders[i].id) {
                leaders.swap(kept, i);
                kept += 1;
            }
        }
        self.0.truncate(kept);
    }

    pub(super) fn covers(&self, message: &Message, wall_slot: u64) -> bool {
        is_leadership(message.get_msg_type()) &&
            self.0.iter().any(|leader| {
                leader.id == message.from && is_ahead_of_clock(leader.slot, wall_slot)
            })
    }

    pub(super) fn start(&mut self, message: &Message, slot: u64, wall_slot: u64) {
        let (id, term) = (message.from, message.term);
        match self.0.iter_mut().find(|leader| leader.id == id) {
            Some(leader) => leader.slot = leader.slot.max(slot),
            None => {
                if self.0.try_push(BoycottedLeader { id, slot }).is_some() {
                    silver_log::warn!(
                        leader = id,
                        term,
                        slot,
                        "leader boycott full; not boycotted"
                    );
                    return;
                }
            }
        }
        ClusterCounters::LeadersBoycotted.inc();
        silver_log::warn!(
            leader = id,
            term,
            slot,
            wall_slot,
            "boycotting leader until this node's clock reaches its entry"
        );
    }

    #[cfg(test)]
    pub(super) fn boycotts(&self, id: u64, wall_slot: u64) -> bool {
        self.0.iter().any(|leader| leader.id == id && is_ahead_of_clock(leader.slot, wall_slot))
    }
}

/// Messages through which a member leads, or seeks to lead.
fn is_leadership(msg_type: MessageType) -> bool {
    matches!(
        msg_type,
        MessageType::MsgAppend |
            MessageType::MsgHeartbeat |
            MessageType::MsgSnapshot |
            MessageType::MsgRequestVote |
            MessageType::MsgRequestPreVote
    )
}

fn is_ahead_of_clock(slot: u64, wall_slot: u64) -> bool {
    slot > wall_slot.saturating_add(CLOCK_SLACK_SLOTS)
}

pub(super) struct MemberMessageCheck<'a> {
    pub raft: &'a Raft<RaftStorage>,
    pub state: &'a ReplicatedState,
    pub pending: Option<&'a PersistedReady>,
    pub wall_slot: u64,
}

impl MemberMessageCheck<'_> {
    pub(super) fn check(&self, message: &Message) -> Result<(), MemberMessageError> {
        self.check_term(message)?;
        self.check_sender(message)?;
        match message.get_msg_type() {
            MessageType::MsgPropose => self.check_proposal(message),
            MessageType::MsgAppend => self.check_append(message),
            MessageType::MsgHeartbeat => self.check_heartbeat_commit(message.commit),
            MessageType::MsgSnapshot => self.check_snapshot(message),
            MessageType::MsgAppendResponse |
            MessageType::MsgHeartbeatResponse |
            MessageType::MsgRequestVote |
            MessageType::MsgRequestVoteResponse |
            MessageType::MsgRequestPreVote |
            MessageType::MsgRequestPreVoteResponse |
            MessageType::MsgTimeoutNow => Ok(()),
            // Silver uses neither read index nor remote leader transfer, and
            // raft-rs indexes an empty `MsgReadIndex`'s entries.
            msg_type => Err(MemberMessageError::UnexpectedType(msg_type)),
        }
    }

    /// Members send every message but a proposal with a term. raft-rs skips
    /// its term checks for term 0: a heartbeat then resets a candidate's term,
    /// and answering a vote panics. So does forwarding a proposal with a term.
    ///
    /// A joining node starts at term 0, however far the cluster's term is.
    fn check_term(&self, message: &Message) -> Result<(), MemberMessageError> {
        let msg_type = message.get_msg_type();
        if (message.term == 0) != (msg_type == MessageType::MsgPropose) {
            return Err(MemberMessageError::UnexpectedTerm { msg_type, term: message.term });
        }
        if self.state.membership.is_empty() {
            return Ok(());
        }
        let local_term = self.raft.term;
        if message.term > local_term.saturating_add(MAX_TERM_STEP) {
            return Err(MemberMessageError::TermTooFar { term: message.term, local_term });
        }
        Ok(())
    }

    fn check_sender(&self, message: &Message) -> Result<(), MemberMessageError> {
        let from = message.from;
        let membership = &self.state.membership;
        if membership.is_empty() {
            return Ok(());
        }
        if !membership.is_member(from) {
            return Err(MemberMessageError::NotAMember { from });
        }
        match message.get_msg_type() {
            MessageType::MsgRequestVote | MessageType::MsgRequestPreVote
                if !membership.is_voter(from) =>
            {
                Err(MemberMessageError::NotAVoter { from })
            }
            MessageType::MsgTimeoutNow if from != self.raft.leader_id => {
                Err(MemberMessageError::NotTheLeader { from, leader_id: self.raft.leader_id })
            }
            _ => Ok(()),
        }
    }

    /// raft-rs restores only a snapshot past its commit index, so no other is
    /// decoded. The exception is one at the commit index with another term,
    /// which fails the node.
    fn check_snapshot(&self, message: &Message) -> Result<(), MemberMessageError> {
        let snapshot = message.get_snapshot();
        let metadata = snapshot.get_metadata();
        check_snapshot_metadata(metadata, message.term).map_err(MemberMessageError::Log)?;
        let (index, term) = (metadata.index, metadata.term);
        let log = &self.raft.raft_log;
        if index == log.committed && !log.match_term(index, term) {
            return Err(MemberMessageError::SnapshotConflict { index, term });
        }
        if index <= log.committed {
            return Ok(());
        }
        let restored =
            ReplicatedState::decode_snapshot(snapshot).map_err(|_| MemberMessageError::Snapshot)?;
        let slot = restored.locks.latest_slot();
        if is_ahead_of_clock(slot, self.wall_slot) {
            return Err(MemberMessageError::SnapshotAheadOfClock {
                slot,
                wall_slot: self.wall_slot,
            });
        }
        let minimum_slot = restored.locks.minimum_slot();
        let local_minimum_slot = self.local_minimum_slot();
        if minimum_slot < local_minimum_slot {
            return Err(MemberMessageError::SnapshotFloorRegressed {
                minimum_slot,
                local_minimum_slot,
            });
        }
        Ok(())
    }

    /// The floor this node holds once its committed entries are applied.
    fn local_minimum_slot(&self) -> u64 {
        let applied = self.state.locks.minimum_slot();
        self.pending
            .and_then(PersistedReady::minimum_slot)
            .map_or(applied, |slot| slot.max(applied))
    }

    /// Only followers forward proposals, each carrying its own context. The
    /// leader proposes the minimum slot and membership changes itself, and
    /// never forwards them. A forwarded lock passed admission on its origin's
    /// clock, which may trail this node's.
    fn check_proposal(&self, message: &Message) -> Result<(), MemberMessageError> {
        if message.entries.is_empty() {
            return Err(MemberMessageError::EmptyProposal);
        }
        let minimum =
            SlashingAdmission::age_floor(self.wall_slot).saturating_sub(CLOCK_SLACK_SLOTS);
        for entry in &message.entries {
            let decoded = DecodedEntry::decode(entry).map_err(MemberMessageError::Entry)?;
            let (origin, lock_slot) = match decoded {
                DecodedEntry::Lock(command, id) => (id.origin_node_id, Some(command.key.slot)),
                DecodedEntry::BlockLock(command, id) => (id.origin_node_id, Some(command.key.slot)),
                DecodedEntry::AnnounceAddress(_, id) => (id.origin_node_id, None),
                DecodedEntry::Empty => return Err(MemberMessageError::EmptyProposal),
                DecodedEntry::AdvanceMinimumSlot(_) => {
                    return Err(MemberMessageError::ForwardedMinimumSlot);
                }
                DecodedEntry::MembershipChange { .. } => {
                    return Err(MemberMessageError::ForwardedMembershipChange);
                }
            };
            if origin != message.from {
                return Err(MemberMessageError::ProposalOrigin { origin, from: message.from });
            }
            let Some(slot) = lock_slot else {
                continue;
            };
            if slot < minimum {
                return Err(MemberMessageError::ProposalTooOld { slot, minimum });
            }
            if is_ahead_of_clock(slot, self.wall_slot) {
                return Err(MemberMessageError::ProposalAheadOfClock {
                    slot,
                    wall_slot: self.wall_slot,
                });
            }
        }
        Ok(())
    }

    /// raft-rs finds conflicts by each entry's own index, and a conflict at or
    /// below the commit index is fatal. It ignores appends whose `index` is
    /// below the commit index, so contiguous entries start above it. It
    /// persists the entries under the message's term, after the entry at
    /// `index`, so their terms lie between `log_term` and `term`.
    ///
    /// raft-rs reads term 0 for any index outside its log. An append after
    /// such an index would match, then panic.
    fn check_append(&self, message: &Message) -> Result<(), MemberMessageError> {
        if message.log_term == 0 && message.index != 0 {
            return Err(MemberMessageError::MissingLogTerm { index: message.index });
        }
        if message.entries.is_empty() {
            return Ok(());
        }
        let first_index =
            message.index.checked_add(1).ok_or(MemberMessageError::Log(LogError::IndexOverflow))?;
        check_entries(&message.entries, first_index, message.log_term, message.term)
            .map_err(MemberMessageError::Log)?;
        for entry in &message.entries {
            let slot = DecodedEntry::decode(entry)
                .map_err(MemberMessageError::Entry)?
                .earliest_wall_slot();
            if is_ahead_of_clock(slot, self.wall_slot) {
                return Err(MemberMessageError::LeaderAheadOfClock {
                    slot,
                    wall_slot: self.wall_slot,
                });
            }
        }
        Ok(())
    }

    fn check_heartbeat_commit(&self, commit: u64) -> Result<(), MemberMessageError> {
        let last_index = self.raft.raft_log.last_index();
        if commit > last_index {
            return Err(MemberMessageError::CommitPastLog { commit, last_index });
        }
        Ok(())
    }
}

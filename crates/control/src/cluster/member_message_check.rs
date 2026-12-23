use flux::utils::ArrayVec;
use raft::{
    Raft,
    eraftpb::{Message, MessageType},
};
use silver_common::MAX_CLUSTER_VOTERS;

use super::{
    command::{DecodedEntry, EntryError},
    log_entries::{LogEntries, LogError, TermBounds, check_snapshot_metadata},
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
const MAX_TERM_STEP: u64 = 1 << 20;

/// Why a member's Raft message was refused before reaching raft-rs. raft-rs
/// panics on several malformed shapes, and a bad committed entry fails every
/// node on each replay, so both are stopped here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberMessageError {
    UnexpectedType(MessageType),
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
    LeaderAheadOfClock { slot: u64, wall_slot: u64 },
    Log(LogError),
    CommitPastLog { commit: u64, last_index: u64 },
    Snapshot,
    SnapshotAheadOfClock { minimum_slot: u64, wall_slot: u64 },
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

    fn check_term(&self, message: &Message) -> Result<(), MemberMessageError> {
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

    /// raft-rs ignores a snapshot below its commit index, so only a newer one
    /// is decoded.
    fn check_snapshot(&self, message: &Message) -> Result<(), MemberMessageError> {
        let snapshot = message.get_snapshot();
        check_snapshot_metadata(snapshot.get_metadata(), message.term)
            .map_err(MemberMessageError::Log)?;
        if snapshot.get_metadata().index < self.raft.raft_log.committed {
            return Ok(());
        }
        let restored =
            ReplicatedState::decode_snapshot(snapshot).map_err(|_| MemberMessageError::Snapshot)?;
        let minimum_slot = restored.locks.minimum_slot();
        if is_ahead_of_clock(minimum_slot, self.wall_slot) {
            return Err(MemberMessageError::SnapshotAheadOfClock {
                minimum_slot,
                wall_slot: self.wall_slot,
            });
        }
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
    /// never forwards them.
    fn check_proposal(&self, message: &Message) -> Result<(), MemberMessageError> {
        if message.entries.is_empty() {
            return Err(MemberMessageError::EmptyProposal);
        }
        for entry in &message.entries {
            let decoded = DecodedEntry::decode(entry).map_err(MemberMessageError::Entry)?;
            let origin = match &decoded {
                DecodedEntry::Lock(_, id) |
                DecodedEntry::BlockLock(_, id) |
                DecodedEntry::AnnounceAddress(_, id) => id.origin_node_id,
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
            let slot = decoded.earliest_wall_slot();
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
    fn check_append(&self, message: &Message) -> Result<(), MemberMessageError> {
        if message.entries.is_empty() {
            return Ok(());
        }
        let first_index =
            message.index.checked_add(1).ok_or(MemberMessageError::Log(LogError::IndexOverflow))?;
        let bounds = TermBounds { floor: message.log_term, ceiling: message.term };
        LogEntries(&message.entries).check(first_index, bounds).map_err(MemberMessageError::Log)?;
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

use std::{io, path::PathBuf};

use raft::{
    Ready,
    eraftpb::{Entry, HardState, Message, Snapshot},
};
use silver_common::MAX_CLUSTER_MESSAGE_BYTES;

#[cfg(target_os = "linux")]
use super::storage::{ClusterStorage, ClusterStorageEvent, StorageIdentity};
use super::{
    command::DecodedEntry, node::SlashingProtectionConfig, replicated_state::ReplicatedState,
    voters::Voters,
};

/// One Ready or checkpoint persists as one journal record of at most this
/// size.
pub(super) const MAX_RECORD_BYTES: usize = 64 * 1024 * 1024;
/// A record holds a Ready's entries, or a checkpoint's uncommitted ones,
/// beside a snapshot of up to one message. It holds an entry in at most four
/// times raft-rs's approximate size of it.
pub(super) const MAX_RECORD_ENTRY_BYTES: usize = (MAX_RECORD_BYTES - MAX_CLUSTER_MESSAGE_BYTES) / 4;

#[derive(Debug, Clone)]
pub enum ClusterStorageConfig {
    Create(PathBuf),
    Open(PathBuf),
}

#[derive(Debug)]
pub struct RecoveredStorage {
    pub initial_voters: Voters,
    pub hard_state: HardState,
    pub snapshot: Snapshot,
    /// Includes the uncommitted suffix; replay only entries through
    /// `hard_state.commit` into the state machine.
    pub entries: Vec<Entry>,
}

impl RecoveredStorage {
    pub fn empty(initial_voters: Voters) -> Self {
        Self {
            initial_voters,
            hard_state: HardState::default(),
            snapshot: Snapshot::default(),
            entries: Vec::new(),
        }
    }
}

pub(super) struct PersistedReady {
    pub number: u64,
    pub messages: Vec<Message>,
    pub committed_entries: Vec<Entry>,
    pub snapshot: Option<ReplicatedState>,
    pub last_applied_index: Option<u64>,
    wait_for_disk: bool,
}

impl PersistedReady {
    /// The highest retention floor this Ready sets once applied.
    pub fn minimum_slot(&self) -> Option<u64> {
        let restored = self.snapshot.as_ref().map(|state| state.locks.minimum_slot());
        let advanced =
            self.committed_entries.iter().filter_map(|entry| match DecodedEntry::decode(entry) {
                Ok(DecodedEntry::AdvanceMinimumSlot(minimum_slot)) => Some(minimum_slot),
                _ => None,
            });
        restored.into_iter().chain(advanced).max()
    }
}

#[allow(clippy::large_enum_variant)]
pub(super) enum PersistenceEvent {
    Persisted(PersistedReady),
    Compacted(Snapshot),
}

pub(super) struct Persistence {
    #[cfg(target_os = "linux")]
    disk: Option<ClusterStorage>,
    pending: Option<PersistenceEvent>,
    #[cfg(test)]
    pub paused: bool,
    #[cfg(test)]
    pub fail: bool,
}

impl Persistence {
    /// Blocks until the journal is replayed: the node serves nothing before.
    pub fn recover(config: &SlashingProtectionConfig) -> io::Result<(Self, RecoveredStorage)> {
        #[cfg(target_os = "linux")]
        {
            let identity = StorageIdentity::new(config.node_id, config.voters.iter().copied())?;
            let mut disk = match &config.storage {
                ClusterStorageConfig::Create(path) => ClusterStorage::create(path, identity)?,
                ClusterStorageConfig::Open(path) => ClusterStorage::open(path, identity)?,
            };
            let recovered = loop {
                match disk.poll()? {
                    Some(ClusterStorageEvent::Recovered(recovered)) => break recovered,
                    Some(_) => return Err(io::Error::other("unexpected Raft journal completion")),
                    None => std::hint::spin_loop(),
                }
            };
            let persistence = Self {
                disk: Some(disk),
                pending: None,
                #[cfg(test)]
                paused: false,
                #[cfg(test)]
                fail: false,
            };
            Ok((persistence, recovered))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = config;
            Err(io::Error::new(io::ErrorKind::Unsupported, "Raft persistence requires Linux"))
        }
    }

    #[cfg(test)]
    pub fn memory() -> Self {
        Self {
            #[cfg(target_os = "linux")]
            disk: None,
            pending: None,
            paused: false,
            fail: false,
        }
    }

    pub fn is_pending(&self) -> bool {
        self.pending.is_some()
    }

    pub fn pending_ready(&self) -> Option<&PersistedReady> {
        match &self.pending {
            Some(PersistenceEvent::Persisted(ready)) => Some(ready),
            _ => None,
        }
    }

    pub fn is_restoring_snapshot(&self) -> bool {
        self.pending_ready().is_some_and(|ready| ready.snapshot.is_some())
    }

    pub fn compaction_due(&self) -> bool {
        self.appended_bytes() >= 16 * 1024 * 1024
    }

    pub fn appended_bytes(&self) -> u64 {
        #[cfg(target_os = "linux")]
        if let Some(disk) = &self.disk {
            return disk.appended_bytes();
        }
        0
    }

    pub fn compact(
        &mut self,
        snapshot: Snapshot,
        entries: &[Entry],
        hard_state: &HardState,
    ) -> io::Result<()> {
        if self.is_pending() {
            return Err(io::Error::other("Raft persistence already has pending work"));
        }
        #[cfg(target_os = "linux")]
        if let Some(disk) = &mut self.disk {
            disk.checkpoint(None, &snapshot, entries, hard_state)?;
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (entries, hard_state);
        self.pending = Some(PersistenceEvent::Compacted(snapshot));
        Ok(())
    }

    pub fn submit(
        &mut self,
        ready: &mut Ready,
        snapshot: Option<ReplicatedState>,
    ) -> io::Result<()> {
        if self.pending.is_some() {
            return Err(io::Error::other("Raft persistence already has a pending Ready"));
        }
        let wait_for_disk =
            !ready.entries().is_empty() || ready.hs().is_some() || snapshot.is_some();
        #[cfg(target_os = "linux")]
        if wait_for_disk && let Some(disk) = &mut self.disk {
            if snapshot.is_some() {
                disk.checkpoint(
                    Some(ready.number()),
                    ready.snapshot(),
                    ready.entries(),
                    ready
                        .hs()
                        .ok_or_else(|| io::Error::other("Raft snapshot Ready has no hard state"))?,
                )?;
            } else {
                disk.persist(ready.number(), ready.entries(), ready.hs())?;
            }
        }
        let committed_entries = ready.take_committed_entries();
        let snapshot_index = snapshot.as_ref().map(|_| ready.snapshot().get_metadata().index);
        self.pending = Some(PersistenceEvent::Persisted(PersistedReady {
            number: ready.number(),
            messages: ready.take_persisted_messages(),
            last_applied_index: committed_entries
                .last()
                .map(|entry| entry.index)
                .or(snapshot_index),
            committed_entries,
            snapshot,
            wait_for_disk,
        }));
        Ok(())
    }

    pub fn poll(&mut self) -> io::Result<Option<PersistenceEvent>> {
        #[cfg(test)]
        {
            if self.fail {
                return Err(io::Error::other("injected Raft persistence failure"));
            }
            if self.paused {
                return Ok(None);
            }
        }

        if matches!(&self.pending, Some(PersistenceEvent::Persisted(ready)) if !ready.wait_for_disk)
        {
            return Ok(self.pending.take());
        }
        #[cfg(target_os = "linux")]
        if let Some(disk) = &mut self.disk {
            return match disk.poll()? {
                Some(ClusterStorageEvent::Persisted { ready_number }) => {
                    match self.pending.take() {
                        Some(PersistenceEvent::Persisted(ready))
                            if ready.number == ready_number =>
                        {
                            Ok(Some(PersistenceEvent::Persisted(ready)))
                        }
                        _ => Err(io::Error::other("unexpected Raft persistence completion")),
                    }
                }
                Some(ClusterStorageEvent::Compacted { index }) => match self.pending.take() {
                    Some(PersistenceEvent::Compacted(snapshot))
                        if snapshot.get_metadata().index == index =>
                    {
                        Ok(Some(PersistenceEvent::Compacted(snapshot)))
                    }
                    _ => Err(io::Error::other("unexpected Raft compaction completion")),
                },
                Some(ClusterStorageEvent::Recovered(_)) => {
                    Err(io::Error::other("unexpected Raft recovery completion"))
                }
                None => Ok(None),
            };
        }
        Ok(self.pending.take())
    }
}

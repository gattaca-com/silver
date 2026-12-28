use std::{collections::hash_map::Entry, io, mem};

use bytes::{BufMut, BytesMut};
use fxhash::FxHashMap;
use silver_common::{MAX_CLUSTER_MESSAGE_BYTES, SLOTS_PER_EPOCH};

use super::{
    command::{AttestationLockCommand, BlockKey, BlockLockCommand},
    membership::MAX_MEMBERSHIP_SNAPSHOT_LEN,
    metrics::ClusterCounters,
};

/// Admission accepts `[wall - SLOTS_PER_EPOCH, wall]`, which spans at most two
/// epochs.
const LOCK_RING_SIZE: usize = 2;
/// Every snapshot, sent or journaled, fits one cluster message.
pub(super) const MAX_SNAPSHOT_BYTES: usize = MAX_CLUSTER_MESSAGE_BYTES - 1024;
const SNAPSHOT_MAGIC: &[u8; 8] = b"SLVLOCK\x05";
const SNAPSHOT_BLOCK_LEN: usize = 8 + 8 + 32;
const SNAPSHOT_FIXED_LEN: usize = 8 + 8 + 8 + LOCK_RING_SIZE * SNAPSHOT_BUCKET_LEN + 4 + 4;
const SNAPSHOT_BUCKET_LEN: usize = 1 + 8 + 4;
const SNAPSHOT_VOTE_LEN: usize = 8 + 32 + 8;
const SNAPSHOT_EVICTED_LEN: usize = 8 + 8;
// `encode_snapshot` checks the size before any count cast, so every count is
// below this.
const _: () = assert!(MAX_SNAPSHOT_BYTES / SNAPSHOT_EVICTED_LEN <= u32::MAX as usize);

/// Block locks live from the minimum slot, about one epoch behind the wall
/// slot, so this leaves the minimum slot three epochs of lag.
const MAX_BLOCK_LOCKS: usize = 4 * SLOTS_PER_EPOCH as usize;
/// A held validator costs a vote in every ring bucket plus an evicted source.
const VALIDATOR_SNAPSHOT_LEN: usize = LOCK_RING_SIZE * SNAPSHOT_VOTE_LEN + SNAPSHOT_EVICTED_LEN;
/// So many distinct validators fit one snapshot in the worst case. Then every
/// compaction runs, and a new member's snapshot always fits.
const MAX_VALIDATORS: usize = (MAX_SNAPSHOT_BYTES -
    MAX_MEMBERSHIP_SNAPSHOT_LEN -
    SNAPSHOT_FIXED_LEN -
    MAX_BLOCK_LOCKS * SNAPSHOT_BLOCK_LEN) /
    VALIDATOR_SNAPSHOT_LEN;
/// Votes whose source lags the target floor by more are refused. Evicted
/// sources that lag it by as much then never refuse a vote, so they are
/// dropped. That lag is about 18 days without justification.
const MAX_SOURCE_LAG: u64 = 4096;

/// Result of applying a committed attestation or block lock command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockResult {
    /// The first message selected for its validator: the attestation's
    /// target epoch, or the block's slot.
    Accepted,
    /// The same signed message was selected previously; it does not conflict
    /// with the cluster's choice. Processing still requires temporal
    /// admission.
    AlreadyAcceptedSame,
    /// A different signed message was selected previously. This candidate
    /// must not enter validation or gossip publication.
    Conflicting,
    /// Surrounds or is surrounded by a selected attestation.
    Surrounding,
    /// The replicated retention floor or the epoch ring has advanced beyond
    /// this message, or its source lags the target floor by over
    /// `MAX_SOURCE_LAG`.
    TooOld,
    Invalid,
    /// The store holds as many validators, or block locks, as one snapshot
    /// fits, and this would add one more.
    Full,
}

/// Anti-equivocation state shared by standalone and replicated admission.
#[derive(Debug, Default)]
pub(crate) struct SlashingLockStore {
    /// Commands below this slot are rejected even if proposed by a node with a
    /// stale wall clock. Replicated stores advance this through committed
    /// commands.
    minimum_slot: u64,
    minimum_target: u64,
    ring: [EpochBucket; LOCK_RING_SIZE],
    /// Only validators that hold a vote or an evicted source.
    validators: FxHashMap<u64, ValidatorLocks>,
    evicted_sources: usize,
    blocks: FxHashMap<BlockKey, [u8; 32]>,
}

#[derive(Debug, Clone, Copy, Default)]
struct EpochBucket {
    /// The absolute epoch occupying this modulo bucket. The tag prevents a
    /// late older command from clearing locks for a newer colliding epoch.
    epoch: Option<u64>,
    votes: usize,
}

impl EpochBucket {
    fn snapshot_len(&self) -> usize {
        match self.epoch {
            Some(_) => SNAPSHOT_BUCKET_LEN + self.votes * SNAPSHOT_VOTE_LEN,
            None => 1,
        }
    }

    /// Keeps the epoch tag even when its votes expired: it prevents ring reuse
    /// by older commands.
    fn encode_header(&self, bytes: &mut BytesMut) {
        let Some(epoch) = self.epoch else {
            return bytes.put_u8(0);
        };
        bytes.put_u8(1);
        bytes.extend_from_slice(&epoch.to_le_bytes());
        bytes.extend_from_slice(&(self.votes as u32).to_le_bytes());
    }
}

#[derive(Debug, Default)]
struct ValidatorLocks {
    /// One vote per ring bucket.
    votes: [Option<Vote>; LOCK_RING_SIZE],
    /// Maximum source of the evicted votes, or 0, which no vote can surround.
    /// Targets below `minimum_target` are refused, so a new vote surrounds an
    /// evicted vote exactly when its source is lower.
    evicted_source: u64,
}

impl ValidatorLocks {
    fn is_surround_vote(
        &self,
        ring: &[EpochBucket; LOCK_RING_SIZE],
        source: u64,
        target: u64,
    ) -> bool {
        source < self.evicted_source ||
            ring.iter().zip(&self.votes).any(|(bucket, vote)| {
                let (Some(epoch), Some(vote)) = (bucket.epoch, vote) else {
                    return false;
                };
                (source < vote.source && epoch < target) || (vote.source < source && target < epoch)
            })
    }

    fn evict(&mut self, expired: [bool; LOCK_RING_SIZE], source_floor: u64) {
        for (vote, expired) in self.votes.iter_mut().zip(expired) {
            if expired && let Some(vote) = vote.take() {
                self.evicted_source = self.evicted_source.max(vote.source);
            }
        }
        if self.evicted_source <= source_floor {
            self.evicted_source = 0;
        }
    }

    fn is_empty(&self) -> bool {
        self.evicted_source == 0 && self.votes.iter().all(Option::is_none)
    }
}

#[derive(Debug, Clone, Copy)]
struct Vote {
    data_hash: [u8; 32],
    source: u64,
}

impl SlashingLockStore {
    pub(crate) fn apply(&mut self, cmd: &AttestationLockCommand) -> LockResult {
        let target = cmd.key.slot / SLOTS_PER_EPOCH;
        let source = cmd.source;
        // A malformed source could otherwise block the validator permanently.
        if cmd.target != target || source > target {
            return LockResult::Invalid;
        }
        if cmd.key.slot < self.minimum_slot || target < self.minimum_target {
            return LockResult::TooOld;
        }

        let index = target as usize % LOCK_RING_SIZE;
        match self.ring[index].epoch {
            Some(epoch) if epoch > target => return LockResult::TooOld,
            Some(epoch) if epoch < target => {
                self.evict_below(epoch + 1);
                self.ring[index].epoch = Some(target);
            }
            None => self.ring[index].epoch = Some(target),
            Some(_) => {}
        }

        // The rotation above may have raised it, and dropped the evicted
        // sources this vote could surround.
        let source_floor = self.source_floor();
        let validator = cmd.key.attester_index;
        let is_full = self.validators.len() >= MAX_VALIDATORS;
        let held = self.validators.get_mut(&validator);
        if let Some(vote) = held.as_ref().and_then(|locks| locks.votes[index]) {
            return if vote.data_hash == cmd.data_hash {
                LockResult::AlreadyAcceptedSame
            } else {
                LockResult::Conflicting
            };
        }
        if source < source_floor {
            return LockResult::TooOld;
        }
        let vote = Some(Vote { data_hash: cmd.data_hash, source });
        match held {
            Some(locks) if locks.is_surround_vote(&self.ring, source, target) => {
                return LockResult::Surrounding;
            }
            Some(locks) => locks.votes[index] = vote,
            None if is_full => return LockResult::Full,
            None => self.validators.entry(validator).or_default().votes[index] = vote,
        }
        self.ring[index].votes += 1;
        LockResult::Accepted
    }

    fn source_floor(&self) -> u64 {
        self.minimum_target.saturating_sub(MAX_SOURCE_LAG)
    }

    fn evict_below(&mut self, minimum_target: u64) {
        if minimum_target <= self.minimum_target {
            return;
        }

        self.minimum_target = minimum_target;
        let source_floor = self.source_floor();
        let expired =
            self.ring.map(|bucket| bucket.epoch.is_some_and(|epoch| epoch < minimum_target));
        for (bucket, expired) in self.ring.iter_mut().zip(expired) {
            if expired {
                bucket.votes = 0;
            }
        }
        self.evicted_sources = 0;
        self.validators.retain(|_, locks| {
            locks.evict(expired, source_floor);
            self.evicted_sources += usize::from(locks.evicted_source != 0);
            !locks.is_empty()
        });
    }

    pub(crate) fn apply_block(&mut self, cmd: &BlockLockCommand) -> LockResult {
        if cmd.key.slot < self.minimum_slot {
            return LockResult::TooOld;
        }
        let is_full = self.blocks.len() >= MAX_BLOCK_LOCKS;
        match self.blocks.entry(cmd.key) {
            Entry::Vacant(_) if is_full => LockResult::Full,
            Entry::Vacant(entry) => {
                entry.insert(cmd.root);
                LockResult::Accepted
            }
            Entry::Occupied(entry) if entry.get() == &cmd.root => LockResult::AlreadyAcceptedSame,
            Entry::Occupied(_) => LockResult::Conflicting,
        }
    }

    pub(super) fn minimum_slot(&self) -> u64 {
        self.minimum_slot
    }

    /// The latest slot that any floor, epoch tag or block lock implies. Past
    /// the wall clock, they would refuse honest votes as too old.
    pub(super) fn latest_slot(&self) -> u64 {
        let latest_epoch =
            self.ring.iter().filter_map(|bucket| bucket.epoch).fold(self.minimum_target, u64::max);
        self.blocks
            .keys()
            .map(|key| key.slot)
            .fold(self.minimum_slot, u64::max)
            .max(latest_epoch.saturating_mul(SLOTS_PER_EPOCH))
    }

    pub(super) fn snapshot_len(&self) -> usize {
        SNAPSHOT_FIXED_LEN +
            self.len() * SNAPSHOT_VOTE_LEN +
            self.evicted_sources * SNAPSHOT_EVICTED_LEN +
            self.blocks.len() * SNAPSHOT_BLOCK_LEN
    }

    pub(super) fn encode_snapshot(&self, bytes: &mut BytesMut) -> io::Result<()> {
        let len = self.snapshot_len();
        if bytes.len() + len > MAX_SNAPSHOT_BYTES {
            return Err(invalid_snapshot("lock snapshot exceeds transport limit"));
        }
        bytes.reserve(len);
        bytes.extend_from_slice(SNAPSHOT_MAGIC);
        bytes.extend_from_slice(&self.minimum_slot.to_le_bytes());
        bytes.extend_from_slice(&self.minimum_target.to_le_bytes());
        self.encode_validators(bytes);
        bytes.extend_from_slice(&(self.blocks.len() as u32).to_le_bytes());
        for (key, root) in &self.blocks {
            bytes.extend_from_slice(&key.proposer_index.to_le_bytes());
            bytes.extend_from_slice(&key.slot.to_le_bytes());
            bytes.extend_from_slice(root);
        }
        Ok(())
    }

    /// Splits the reserved space into one part per list, so one pass over the
    /// validators fills every list.
    fn encode_validators(&self, bytes: &mut BytesMut) {
        let mut free = bytes.split_off(bytes.len());
        let mut buckets = self.ring.map(|bucket| {
            let rest = free.split_off(bucket.snapshot_len());
            let mut votes = mem::replace(&mut free, rest);
            bucket.encode_header(&mut votes);
            votes
        });
        let mut evicted = free;
        evicted.extend_from_slice(&(self.evicted_sources as u32).to_le_bytes());

        for (validator, locks) in &self.validators {
            for (votes, vote) in buckets.iter_mut().zip(&locks.votes) {
                if let Some(vote) = vote {
                    votes.extend_from_slice(&validator.to_le_bytes());
                    votes.extend_from_slice(&vote.data_hash);
                    votes.extend_from_slice(&vote.source.to_le_bytes());
                }
            }
            if locks.evicted_source != 0 {
                evicted.extend_from_slice(&validator.to_le_bytes());
                evicted.extend_from_slice(&locks.evicted_source.to_le_bytes());
            }
        }

        for votes in buckets {
            bytes.unsplit(votes);
        }
        bytes.unsplit(evicted);
    }

    /// Checks the invariants `apply` keeps, so a snapshot cannot build a
    /// store live commands could not.
    pub(super) fn decode_snapshot(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(invalid_snapshot("lock snapshot exceeds transport limit"));
        }
        let mut cursor = SnapshotCursor(bytes);
        if &cursor.take::<8>()? != SNAPSHOT_MAGIC {
            return Err(invalid_snapshot("unsupported attestation lock snapshot"));
        }
        let mut store = Self {
            minimum_slot: u64::from_le_bytes(cursor.take()?),
            minimum_target: u64::from_le_bytes(cursor.take()?),
            ..Self::default()
        };
        if store.minimum_target < store.minimum_slot / SLOTS_PER_EPOCH {
            return Err(invalid_snapshot("snapshot target floor is below its slot floor"));
        }
        for index in 0..LOCK_RING_SIZE {
            store.decode_bucket(&mut cursor, index)?;
        }
        store.decode_evicted_sources(&mut cursor)?;
        let count = cursor.count(SNAPSHOT_BLOCK_LEN)?;
        store.decode_blocks(&mut cursor, count)?;
        if !cursor.0.is_empty() {
            return Err(invalid_snapshot("trailing attestation snapshot bytes"));
        }
        // A store from before the caps may hold more than they allow. It
        // refuses only new entries until it shrinks below them.
        Ok(store)
    }

    fn decode_bucket(&mut self, cursor: &mut SnapshotCursor, index: usize) -> io::Result<()> {
        match cursor.take::<1>()?[0] {
            0 => return Ok(()),
            1 => {}
            _ => return Err(invalid_snapshot("invalid snapshot epoch tag")),
        }
        let epoch = u64::from_le_bytes(cursor.take()?);
        if epoch as usize % LOCK_RING_SIZE != index {
            return Err(invalid_snapshot("snapshot epoch is in the wrong ring bucket"));
        }
        let votes = cursor.count(SNAPSHOT_VOTE_LEN)?;
        if epoch < self.minimum_target && votes != 0 {
            return Err(invalid_snapshot("snapshot keeps votes below the target floor"));
        }
        self.ring[index] = EpochBucket { epoch: Some(epoch), votes };
        self.reserve_validators(votes);
        for _ in 0..votes {
            let validator = u64::from_le_bytes(cursor.take()?);
            let vote =
                Vote { data_hash: cursor.take()?, source: u64::from_le_bytes(cursor.take()?) };
            if vote.source > epoch {
                return Err(invalid_snapshot("snapshot vote source is after its target"));
            }
            if self.validators.entry(validator).or_default().votes[index].replace(vote).is_some() {
                return Err(invalid_snapshot("duplicate validator in snapshot epoch"));
            }
        }
        Ok(())
    }

    /// Most validators are in every list of a snapshot, so each list reserves
    /// only what the ones before it did not.
    fn reserve_validators(&mut self, count: usize) {
        self.validators.reserve(count.saturating_sub(self.validators.len()));
    }

    /// Snapshots cut before the source floor existed still hold sources at or
    /// below it. They can never refuse a vote, so they are dropped, not
    /// refused.
    fn decode_evicted_sources(&mut self, cursor: &mut SnapshotCursor) -> io::Result<()> {
        let floor = self.source_floor();
        let count = cursor.count(SNAPSHOT_EVICTED_LEN)?;
        self.reserve_validators(count);
        for _ in 0..count {
            let validator = u64::from_le_bytes(cursor.take()?);
            let source = u64::from_le_bytes(cursor.take()?);
            if source <= floor {
                continue;
            }
            if source >= self.minimum_target {
                return Err(invalid_snapshot(
                    "snapshot evicted source is not below the target floor",
                ));
            }
            let locks = self.validators.entry(validator).or_default();
            if mem::replace(&mut locks.evicted_source, source) != 0 {
                return Err(invalid_snapshot("duplicate validator in evicted sources"));
            }
            self.evicted_sources += 1;
        }
        Ok(())
    }

    fn decode_blocks(&mut self, cursor: &mut SnapshotCursor, count: usize) -> io::Result<()> {
        self.blocks.reserve(count);
        for _ in 0..count {
            let proposer_index = u64::from_le_bytes(cursor.take()?);
            let slot = u64::from_le_bytes(cursor.take()?);
            if slot < self.minimum_slot {
                return Err(invalid_snapshot("snapshot block is below the minimum slot"));
            }
            let key = BlockKey { proposer_index, slot };
            if self.blocks.insert(key, cursor.take()?).is_some() {
                return Err(invalid_snapshot("duplicate block in snapshot"));
            }
        }
        Ok(())
    }

    /// Each validator holds one vote at epoch 1, so the store fits a snapshot
    /// only when `votes` is below the snapshot limit.
    #[cfg(test)]
    pub(super) fn with_votes_at_epoch_one(votes: usize) -> Self {
        let mut store = Self::default();
        store.ring[1] = EpochBucket { epoch: Some(1), votes };
        let vote = Some(Vote { data_hash: [0; 32], source: 0 });
        store.validators.extend((0..votes as u64).map(|validator| {
            (validator, ValidatorLocks { votes: [None, vote], ..ValidatorLocks::default() })
        }));
        store
    }

    #[cfg(test)]
    pub(super) fn oversized() -> Self {
        Self::with_votes_at_epoch_one(MAX_SNAPSHOT_BYTES / SNAPSHOT_VOTE_LEN + 1)
    }

    pub(super) fn len(&self) -> usize {
        self.ring.iter().map(|bucket| bucket.votes).sum()
    }

    pub(super) fn sample(&self) {
        ClusterCounters::MinimumSlot.set(self.minimum_slot);
        ClusterCounters::LockedVotes.set(self.len() as u64);
        ClusterCounters::BlockLocks.set(self.blocks.len() as u64);
        ClusterCounters::EvictedSources.set(self.evicted_sources as u64);
        ClusterCounters::HeldValidators.set(self.validators.len() as u64);
    }

    pub(crate) fn advance_minimum_slot(&mut self, minimum_slot: u64) {
        if minimum_slot <= self.minimum_slot {
            return;
        }

        self.minimum_slot = minimum_slot;
        self.evict_below(minimum_slot / SLOTS_PER_EPOCH);
        self.blocks.retain(|key, _| key.slot >= minimum_slot);
    }
}

struct SnapshotCursor<'a>(&'a [u8]);

impl SnapshotCursor<'_> {
    fn take<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        let (bytes, rest) = self
            .0
            .split_at_checked(N)
            .ok_or_else(|| invalid_snapshot("truncated attestation snapshot"))?;
        self.0 = rest;
        bytes.try_into().map_err(|_| invalid_snapshot("invalid attestation snapshot field"))
    }

    /// A record count that cannot exceed the remaining bytes, so it is safe
    /// to reserve for.
    fn count(&mut self, record_len: usize) -> io::Result<usize> {
        let count = u32::from_le_bytes(self.take()?) as usize;
        if count > self.0.len() / record_len {
            return Err(invalid_snapshot("invalid snapshot record count"));
        }
        Ok(count)
    }
}

fn invalid_snapshot(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::AttestationKey;

    impl SlashingLockStore {
        fn encoded(&self) -> io::Result<Vec<u8>> {
            let mut bytes = BytesMut::new();
            self.encode_snapshot(&mut bytes)?;
            Ok(bytes.to_vec())
        }
    }

    fn command(slot: u64, root: u8) -> AttestationLockCommand {
        command_for(slot, 7, root)
    }

    fn command_for(slot: u64, validator: u64, root: u8) -> AttestationLockCommand {
        AttestationLockCommand {
            key: AttestationKey { attester_index: validator, slot },
            source: 0,
            target: slot / SLOTS_PER_EPOCH,
            data_hash: [root; 32],
        }
    }

    fn vote(validator: u64, source: u64, target: u64) -> AttestationLockCommand {
        AttestationLockCommand { source, ..command_for(target * SLOTS_PER_EPOCH, validator, 0) }
    }

    #[test]
    fn surround_votes_against_selected_attestations_are_refused_both_ways() {
        let mut store = SlashingLockStore::default();
        assert_eq!(store.apply(&vote(7, 3, 5)), LockResult::Accepted);

        assert_eq!(store.apply(&vote(7, 4, 4)), LockResult::Surrounding, "surrounded by (3, 5)");
        assert_eq!(store.apply(&vote(7, 2, 6)), LockResult::Surrounding, "surrounds (3, 5)");
        assert_eq!(
            store.apply(&vote(8, 2, 6)),
            LockResult::Accepted,
            "other validators vote freely"
        );
    }

    #[test]
    fn non_surrounding_votes_are_accepted_in_any_order() {
        let mut store = SlashingLockStore::default();
        assert_eq!(store.apply(&vote(7, 3, 5)), LockResult::Accepted);
        assert_eq!(
            store.apply(&vote(7, 2, 4)),
            LockResult::Accepted,
            "earlier target, lower source"
        );

        let mut store = SlashingLockStore::default();
        assert_eq!(store.apply(&vote(7, 3, 5)), LockResult::Accepted);
        assert_eq!(store.apply(&vote(7, 3, 4)), LockResult::Accepted, "same source");
        assert_eq!(store.apply(&vote(7, 3, 6)), LockResult::Accepted, "same source");
    }

    #[test]
    fn surround_of_an_evicted_attestation_is_refused() {
        let mut store = SlashingLockStore::default();
        assert_eq!(store.apply(&vote(7, 3, 5)), LockResult::Accepted);
        assert_eq!(store.apply(&vote(7, 4, 7)), LockResult::Accepted, "reuses epoch 5's bucket");

        assert_eq!(store.apply(&vote(7, 2, 6)), LockResult::Surrounding, "surrounds (3, 5)");
        assert_eq!(store.apply(&vote(8, 2, 6)), LockResult::Accepted);
    }

    #[test]
    fn evicted_sources_keep_the_highest_per_validator() {
        let mut store = SlashingLockStore::default();
        assert_eq!(store.apply(&vote(7, 4, 6)), LockResult::Accepted);
        assert_eq!(store.apply(&vote(7, 3, 5)), LockResult::Accepted);
        store.advance_minimum_slot(7 * SLOTS_PER_EPOCH);

        assert_eq!(store.apply(&vote(7, 3, 7)), LockResult::Surrounding, "surrounds (4, 6)");
        assert_eq!(store.apply(&vote(7, 4, 7)), LockResult::Accepted);

        assert_eq!(store.apply(&vote(8, 3, 7)), LockResult::Accepted);
        store.advance_minimum_slot(8 * SLOTS_PER_EPOCH);
        assert_eq!(store.apply(&vote(8, 4, 8)), LockResult::Accepted);
        store.advance_minimum_slot(9 * SLOTS_PER_EPOCH);
        assert_eq!(store.apply(&vote(8, 3, 9)), LockResult::Surrounding, "surrounds (4, 8)");
    }

    #[test]
    fn eviction_refuses_every_lower_target() {
        let mut store = SlashingLockStore::default();
        assert_eq!(store.apply(&vote(7, 0, 3)), LockResult::Accepted);
        assert_eq!(store.apply(&vote(8, 0, 4)), LockResult::Accepted);
        assert_eq!(store.apply(&vote(9, 0, 6)), LockResult::Accepted, "reuses epoch 4's bucket");

        assert_eq!(
            store.apply(&vote(8, 1, 3)),
            LockResult::TooOld,
            "(0, 4) surrounds it, but only its source is kept"
        );
    }

    #[test]
    fn malformed_votes_are_refused_without_a_lock() {
        let mut store = SlashingLockStore::default();
        let wrong_target = AttestationLockCommand { target: 6, ..vote(7, 3, 5) };

        assert_eq!(store.apply(&vote(7, 6, 5)), LockResult::Invalid, "source after target");
        assert_eq!(store.apply(&wrong_target), LockResult::Invalid);
        assert_eq!(store.apply(&vote(7, 3, 5)), LockResult::Accepted);
    }

    #[test]
    fn snapshot_preserves_vote_sources_and_the_target_floor() {
        let mut store = SlashingLockStore::default();
        store.apply(&vote(7, 0, 3));
        store.apply(&vote(8, 2, 4));
        store.apply(&vote(9, 2, 6));
        let mut restored = SlashingLockStore::decode_snapshot(&store.encoded().unwrap()).unwrap();

        assert_eq!(restored.apply(&vote(7, 1, 3)), LockResult::TooOld);
        assert_eq!(restored.apply(&vote(8, 1, 5)), LockResult::Surrounding, "surrounds (2, 4)");
        assert_eq!(restored.apply(&vote(9, 1, 7)), LockResult::Surrounding, "surrounds (2, 6)");
        assert_eq!(restored.apply(&vote(9, 2, 7)), LockResult::Accepted);
    }

    /// Every validator holds a vote in both buckets and an evicted source.
    fn full_store() -> SlashingLockStore {
        let mut store = SlashingLockStore::default();
        for slot in 0..MAX_BLOCK_LOCKS as u64 {
            assert_eq!(store.apply_block(&block(slot, slot, 1)), LockResult::Accepted);
        }
        for target in 2..=4 {
            for validator in 0..MAX_VALIDATORS as u64 {
                assert_eq!(store.apply(&vote(validator, target - 1, target)), LockResult::Accepted);
            }
        }
        store
    }

    #[test]
    fn a_full_store_fits_one_snapshot_and_refuses_only_new_entries() {
        let mut store = full_store();
        assert_eq!(store.validators.len(), MAX_VALIDATORS);
        assert_eq!(store.evicted_sources, MAX_VALIDATORS);
        assert!(store.snapshot_len() + MAX_MEMBERSHIP_SNAPSHOT_LEN <= MAX_SNAPSHOT_BYTES);
        assert!(store.encoded().is_ok());

        let new = MAX_VALIDATORS as u64;
        assert_eq!(store.apply(&vote(new, 4, 5)), LockResult::Full);
        assert_eq!(store.apply(&vote(0, 4, 5)), LockResult::Accepted, "held validators vote on");
        assert_eq!(store.apply_block(&block(0, 99, 1)), LockResult::Full);
        assert_eq!(store.apply_block(&block(0, 0, 1)), LockResult::AlreadyAcceptedSame);
    }

    #[test]
    fn a_store_past_the_caps_restores_and_refuses_only_new_entries() {
        let store = SlashingLockStore::with_votes_at_epoch_one(MAX_VALIDATORS + 1);
        let mut restored = SlashingLockStore::decode_snapshot(&store.encoded().unwrap()).unwrap();
        assert_eq!(restored.validators.len(), MAX_VALIDATORS + 1);

        let new = MAX_VALIDATORS as u64 + 1;
        assert_eq!(restored.apply(&vote(new, 0, 1)), LockResult::Full);
        assert_eq!(restored.apply(&vote(0, 1, 2)), LockResult::Accepted);
    }

    #[test]
    fn oversized_snapshot_is_an_error_not_a_panic() {
        assert!(SlashingLockStore::oversized().encoded().is_err());
    }

    #[test]
    fn evicted_sources_age_out_and_free_their_place() {
        let mut store = SlashingLockStore::default();
        assert_eq!(store.apply(&vote(7, 3, 4)), LockResult::Accepted);
        store.advance_minimum_slot(5 * SLOTS_PER_EPOCH);
        assert_eq!(store.validators[&7].evicted_source, 3);
        assert_eq!(store.validators.len(), 1);

        let floor_target = 3 + MAX_SOURCE_LAG;
        store.advance_minimum_slot(floor_target * SLOTS_PER_EPOCH);
        assert_eq!(store.source_floor(), 3);
        assert_eq!(store.evicted_sources, 0);
        assert_eq!(store.validators.len(), 0);

        let target = floor_target;
        assert_eq!(store.apply(&vote(7, 2, target)), LockResult::TooOld, "source below floor");
        assert_eq!(store.apply(&vote(7, 3, target)), LockResult::Accepted);
        assert_eq!(store.validators.len(), 1);
    }

    #[test]
    fn a_held_vote_repeats_as_the_same_after_the_floor_passes_its_source() {
        let mut store = SlashingLockStore::default();
        let target = MAX_SOURCE_LAG + 2;
        assert_eq!(store.apply(&vote(7, 1, target)), LockResult::Accepted);
        store.advance_minimum_slot(target * SLOTS_PER_EPOCH);
        assert_eq!(store.source_floor(), 2);

        assert_eq!(store.apply(&vote(7, 1, target)), LockResult::AlreadyAcceptedSame);
        assert_eq!(store.apply(&vote(8, 1, target)), LockResult::TooOld);
    }

    #[test]
    fn a_source_dropped_while_its_validator_votes_on_keeps_it_held() {
        let mut store = SlashingLockStore::default();
        let target = MAX_SOURCE_LAG + 1;
        assert_eq!(store.apply(&vote(7, 0, target)), LockResult::Accepted);
        assert_eq!(store.apply(&vote(7, 1, target + 1)), LockResult::Accepted);
        store.advance_minimum_slot((target + 1) * SLOTS_PER_EPOCH);

        assert_eq!(store.evicted_sources, 0, "source 0 is at the floor");
        assert_eq!(store.validators.len(), 1);
    }

    #[test]
    fn snapshot_drops_sources_at_the_floor_and_recounts_validators() {
        let mut store = SlashingLockStore::default();
        store.apply(&vote(7, 1, 3));
        store.apply(&vote(8, 2, 4));
        store.advance_minimum_slot(5 * SLOTS_PER_EPOCH);
        store.minimum_target = 1 + MAX_SOURCE_LAG;
        store.minimum_slot = store.minimum_target * SLOTS_PER_EPOCH;

        let restored = SlashingLockStore::decode_snapshot(&store.encoded().unwrap()).unwrap();

        assert_eq!(restored.evicted_sources, 1);
        assert_eq!(restored.validators[&8].evicted_source, 2);
        assert_eq!(restored.validators.len(), 1);
    }

    #[test]
    fn latest_slot_covers_floors_epoch_tags_and_blocks() {
        let mut store = SlashingLockStore::default();
        assert_eq!(store.latest_slot(), 0);
        store.advance_minimum_slot(70);
        assert_eq!(store.latest_slot(), 70);
        store.apply(&vote(7, 2, 3));
        assert_eq!(store.latest_slot(), 3 * SLOTS_PER_EPOCH);
        store.apply_block(&block(99, 3, 1));
        assert_eq!(store.latest_slot(), 99);
        store.minimum_target = 5;
        assert_eq!(store.latest_slot(), 5 * SLOTS_PER_EPOCH);
        store.minimum_target = u64::MAX;
        assert_eq!(store.latest_slot(), u64::MAX);
    }

    #[test]
    fn inconsistent_snapshots_are_rejected() {
        let consistent = || {
            let mut store = SlashingLockStore::default();
            store.apply(&vote(7, 2, 4));
            store.apply(&vote(8, 1, 3));
            store.advance_minimum_slot(4 * SLOTS_PER_EPOCH);
            store
        };
        assert!(SlashingLockStore::decode_snapshot(&consistent().encoded().unwrap()).is_ok());

        let mut source_after_target = consistent();
        source_after_target.validators.get_mut(&7).unwrap().votes[0].as_mut().unwrap().source = 5;
        let mut vote_below_floor = consistent();
        vote_below_floor.minimum_target = 5;
        let mut evicted_at_floor = consistent();
        evicted_at_floor.validators.get_mut(&8).unwrap().evicted_source = 4;
        let mut target_below_slot = consistent();
        target_below_slot.minimum_slot = 5 * SLOTS_PER_EPOCH;
        for store in [source_after_target, vote_below_floor, evicted_at_floor, target_below_slot] {
            assert!(SlashingLockStore::decode_snapshot(&store.encoded().unwrap()).is_err());
        }
    }

    #[test]
    fn duplicate_evicted_sources_are_rejected() {
        let mut store = SlashingLockStore::default();
        store.apply(&vote(7, 1, 3));
        store.advance_minimum_slot(4 * SLOTS_PER_EPOCH);
        let mut bytes = store.encoded().unwrap();
        let blocks_at = bytes.len() - 4;
        let record = blocks_at - SNAPSHOT_EVICTED_LEN..blocks_at;
        bytes[record.start - 4..record.start].copy_from_slice(&2u32.to_le_bytes());
        let duplicate = bytes[record.clone()].to_vec();
        bytes.splice(record.end..record.end, duplicate);

        assert!(SlashingLockStore::decode_snapshot(&bytes).is_err());
    }

    #[test]
    fn snapshot_preserves_epoch_locks_floor_and_ring_reuse_protection() {
        let mut store = SlashingLockStore::default();
        store.apply(&command_for(10, 7, 1));
        store.apply(&command_for(40, 8, 2));
        store.advance_minimum_slot(20);
        let mut restored = SlashingLockStore::decode_snapshot(&store.encoded().unwrap()).unwrap();
        assert_eq!(restored.minimum_slot(), 20);
        assert_eq!(restored.apply(&command_for(10, 7, 1)), LockResult::TooOld);
        assert_eq!(restored.apply(&command_for(21, 7, 3)), LockResult::Conflicting);
        assert_eq!(restored.apply(&command_for(40, 8, 2)), LockResult::AlreadyAcceptedSame);

        store.apply(&command_for(100, 9, 4));
        let mut restored = SlashingLockStore::decode_snapshot(&store.encoded().unwrap()).unwrap();
        assert_eq!(restored.apply(&command_for(40, 8, 2)), LockResult::TooOld);
        assert_eq!(restored.apply(&command_for(100, 9, 4)), LockResult::AlreadyAcceptedSame);
        store.advance_minimum_slot(128);
        let restored = SlashingLockStore::decode_snapshot(&store.encoded().unwrap()).unwrap();
        assert_eq!(restored.minimum_slot(), 128);
        assert_eq!(restored.len(), 0, "expired votes should not be serialized");
    }

    #[test]
    fn snapshot_preserves_block_locks() {
        let mut store = SlashingLockStore::default();
        store.apply_block(&block(10, 3, 1));
        store.apply_block(&block(30, 4, 2));
        store.advance_minimum_slot(20);

        let mut restored = SlashingLockStore::decode_snapshot(&store.encoded().unwrap()).unwrap();

        assert_eq!(restored.apply_block(&block(10, 3, 1)), LockResult::TooOld);
        assert_eq!(restored.apply_block(&block(30, 4, 2)), LockResult::AlreadyAcceptedSame);
        assert_eq!(restored.apply_block(&block(30, 4, 5)), LockResult::Conflicting);
    }

    #[test]
    fn malformed_lock_snapshots_are_rejected() {
        let mut store = SlashingLockStore::default();
        store.apply(&command_for(10, 7, 1));
        let bytes = store.encoded().unwrap();
        for len in 0..bytes.len() {
            assert!(SlashingLockStore::decode_snapshot(&bytes[..len]).is_err());
        }
        let mut invalid = bytes.clone();
        invalid.push(0);
        assert!(SlashingLockStore::decode_snapshot(&invalid).is_err());
        let tag = 24;
        let mut invalid = bytes.clone();
        invalid[tag] = 2;
        assert!(SlashingLockStore::decode_snapshot(&invalid).is_err());
        let mut invalid = bytes.clone();
        invalid[tag + 1] = 1;
        assert!(SlashingLockStore::decode_snapshot(&invalid).is_err());
        let count = tag + 1 + 8;
        let record = count + 4..count + 4 + SNAPSHOT_VOTE_LEN;
        let mut duplicate = bytes.clone();
        duplicate[count..count + 4].copy_from_slice(&2u32.to_le_bytes());
        duplicate.splice(record.end..record.end, bytes[record].to_vec());
        assert!(SlashingLockStore::decode_snapshot(&duplicate).is_err());
    }

    #[test]
    fn malformed_block_snapshots_are_rejected() {
        let mut store = SlashingLockStore::default();
        store.apply_block(&block(10, 3, 1));
        let bytes = store.encoded().unwrap();
        let blocks_at = bytes.len() - 4 - SNAPSHOT_BLOCK_LEN;
        for len in 0..bytes.len() {
            assert!(SlashingLockStore::decode_snapshot(&bytes[..len]).is_err());
        }

        let mut duplicate = bytes.clone();
        duplicate[blocks_at..blocks_at + 4].copy_from_slice(&2u32.to_le_bytes());
        duplicate.extend_from_slice(&bytes[blocks_at + 4..]);
        assert!(SlashingLockStore::decode_snapshot(&duplicate).is_err());

        let mut below_floor = bytes;
        below_floor[8..16].copy_from_slice(&11u64.to_le_bytes());
        assert!(SlashingLockStore::decode_snapshot(&below_floor).is_err());
    }

    #[test]
    fn selection_results_distinguish_same_and_conflicting_attestations() {
        let mut store = SlashingLockStore::default();

        assert_eq!(store.apply(&command(12, 1)), LockResult::Accepted);
        assert_eq!(store.apply(&command(12, 1)), LockResult::AlreadyAcceptedSame);
        assert_eq!(store.apply(&command(12, 2)), LockResult::Conflicting);
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn different_slots_in_one_target_epoch_conflict() {
        let mut store = SlashingLockStore::default();

        assert_eq!(store.apply(&command_for(10, 7, 1)), LockResult::Accepted);
        assert_eq!(store.apply(&command_for(11, 7, 2)), LockResult::Conflicting);
        assert_eq!(store.apply(&command_for(11, 8, 2)), LockResult::Accepted);
        assert_eq!(store.apply(&command_for(32, 7, 3)), LockResult::Accepted);
    }

    #[test]
    fn committed_minimum_slot_hides_and_rejects_old_commands() {
        let mut store = SlashingLockStore::default();
        assert_eq!(store.apply(&command(10, 1)), LockResult::Accepted);
        assert_eq!(store.apply(&command(40, 2)), LockResult::Accepted);

        store.advance_minimum_slot(40);

        assert_eq!(store.minimum_slot(), 40);
        assert_eq!(store.len(), 1);
        assert_eq!(store.apply(&command(10, 3)), LockResult::TooOld);
        assert_eq!(store.apply(&command(40, 3)), LockResult::Conflicting);
    }

    fn block(slot: u64, proposer_index: u64, root: u8) -> BlockLockCommand {
        BlockLockCommand { key: BlockKey { proposer_index, slot }, root: [root; 32] }
    }

    #[test]
    fn first_block_for_a_proposer_and_slot_is_the_only_one() {
        let mut store = SlashingLockStore::default();

        assert_eq!(store.apply_block(&block(12, 3, 1)), LockResult::Accepted);
        assert_eq!(store.apply_block(&block(12, 3, 1)), LockResult::AlreadyAcceptedSame);
        assert_eq!(store.apply_block(&block(12, 3, 2)), LockResult::Conflicting);
        assert_eq!(store.apply_block(&block(12, 4, 2)), LockResult::Accepted);
        assert_eq!(store.apply_block(&block(13, 3, 2)), LockResult::Accepted);
    }

    #[test]
    fn committed_minimum_slot_drops_and_rejects_old_blocks() {
        let mut store = SlashingLockStore::default();
        assert_eq!(store.apply_block(&block(10, 3, 1)), LockResult::Accepted);

        store.advance_minimum_slot(11);

        assert!(store.blocks.is_empty());
        assert_eq!(store.apply_block(&block(10, 3, 1)), LockResult::TooOld);
    }

    #[test]
    fn epoch_ring_reuses_a_bucket_without_losing_newer_locks() {
        let mut store = SlashingLockStore::default();
        assert_eq!(store.apply(&command_for(10, 7, 1)), LockResult::Accepted);
        assert_eq!(store.apply(&command_for(10, 8, 2)), LockResult::Accepted);
        assert_eq!(store.apply(&command_for(40, 7, 3)), LockResult::Accepted);
        assert_eq!(store.len(), 3);

        // Epoch 2 reuses epoch 0's modulo bucket and drops only that bucket.
        assert_eq!(store.apply(&command_for(70, 9, 4)), LockResult::Accepted);
        assert_eq!(store.len(), 2);
        assert_eq!(store.apply(&command_for(70, 9, 4)), LockResult::AlreadyAcceptedSame);
        assert_eq!(store.apply(&command_for(70, 9, 5)), LockResult::Conflicting);

        // A late command for the displaced epoch cannot clear epoch 2.
        assert_eq!(store.apply(&command_for(10, 7, 6)), LockResult::TooOld);
        assert_eq!(store.apply(&command_for(70, 9, 4)), LockResult::AlreadyAcceptedSame);

        // The adjacent bucket was not scanned or cleared during rollover.
        assert_eq!(store.apply(&command_for(40, 7, 6)), LockResult::Conflicting);
    }
}

use silver_beacon_state_data::{B256, Epoch, PendingDeposit, Slot};
use silver_ssz::ssz_view::{MAX_ATTESTATIONS_ELECTRA, MAX_ATTESTING_INDICES};

use crate::stf::{DepositSignatures, MAX_PENDING_DEPOSITS_PER_EPOCH};

pub(crate) const MIN_ACTIVATION_BALANCE: u64 = 32_000_000_000;

/// What one attestation votes for; shared by every attester it carries.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct VoteTarget {
    pub block_root: B256,
    pub target_epoch: Epoch,
    // [New in Gloas]
    pub attestation_slot: Slot,
    pub payload_present: bool,
}

/// A block-included vote keeps its FFG target root: fork choice drops the
/// vote when its head block does not descend from that root.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BlockVote {
    pub target: VoteTarget,
    pub target_root: B256,
}

struct VoteGroup<K> {
    key: K,
    len: u32,
}

/// A bounded insert can reclaim older votes and still lack room for the
/// incoming group. Reclaimed votes are counted by attester.
#[derive(Debug, PartialEq, Eq)]
pub enum VoteInsert {
    Duplicate,
    Inserted { reclaimed: usize },
    Full { reclaimed: usize },
}

/// Votes grouped by target: one key per attestation and a flat run of
/// attester indices, instead of a 56-byte copy of the target per attester.
/// Consecutive pushes of the same target merge, so the single attestations of
/// one slot collapse into one group.
pub struct VoteBatch<K = VoteTarget> {
    groups: Vec<VoteGroup<K>>,
    validators: Vec<u32>,
}

impl<K> Default for VoteBatch<K> {
    fn default() -> Self {
        Self { groups: Vec::new(), validators: Vec::new() }
    }
}

impl<K: PartialEq> VoteBatch<K> {
    pub fn with_capacity(validators: usize) -> Self {
        Self {
            groups: Vec::with_capacity(MAX_ATTESTATIONS_ELECTRA),
            validators: Vec::with_capacity(validators),
        }
    }

    pub fn push(&mut self, key: K, validators: &[u32]) {
        self.validators.extend_from_slice(validators);
        let len = validators.len() as u32;
        match self.groups.last_mut() {
            Some(last) if last.key == key => last.len += len,
            _ => self.groups.push(VoteGroup { key, len }),
        }
    }

    /// Keep groups separate so repeated inclusions can be recognised even
    /// when adjacent groups have the same target and different signers.
    pub fn push_unique(
        &mut self,
        key: K,
        validators: &[u32],
        max_groups: usize,
        max_validators: usize,
        keep_on_full: impl Fn(&K) -> bool,
    ) -> VoteInsert {
        if self.iter().any(|(k, v)| *k == key && v == validators) {
            return VoteInsert::Duplicate;
        }
        let fits = |batch: &Self| {
            batch.groups.len() < max_groups &&
                batch.validators.len() + validators.len() <= max_validators
        };
        let mut reclaimed = 0;
        if !fits(self) {
            reclaimed = self.retain(|key, _| keep_on_full(key));
            if !fits(self) {
                return VoteInsert::Full { reclaimed };
            }
        }
        self.validators.extend_from_slice(validators);
        self.groups.push(VoteGroup { key, len: validators.len() as u32 });
        VoteInsert::Inserted { reclaimed }
    }

    pub fn iter(&self) -> impl Iterator<Item = (&K, &[u32])> {
        let mut start = 0;
        self.groups.iter().map(move |g| {
            let end = start + g.len as usize;
            let validators = &self.validators[start..end];
            start = end;
            (&g.key, validators)
        })
    }

    /// Compact the groups in place and return the number of removed attester
    /// indices.
    pub fn retain(&mut self, mut keep: impl FnMut(&K, &[u32]) -> bool) -> usize {
        let (mut read, mut write) = (0, 0);
        self.groups.retain(|g| {
            let end = read + g.len as usize;
            let kept = keep(&g.key, &self.validators[read..end]);
            if kept {
                if read != write {
                    self.validators.copy_within(read..end, write);
                }
                write += g.len as usize;
            }
            read = end;
            kept
        });
        self.validators.truncate(write);
        read - write
    }

    pub fn clear(&mut self) {
        self.groups.clear();
        self.validators.clear();
    }
}

/// The full intersection of each accepted attester slashing loses voting
/// weight, including validators that were already slashed.
#[derive(Default)]
pub struct BlockVotes {
    pub votes: VoteBatch<BlockVote>,
    pub equivocators: Vec<u32>,
    /// Gwei.
    pub proposer_reward: u64,
}

impl BlockVotes {
    pub fn with_max_capacity() -> Self {
        Self {
            votes: VoteBatch::with_capacity(MAX_ATTESTATIONS_ELECTRA * MAX_ATTESTING_INDICES),
            equivocators: Vec::with_capacity(MAX_ATTESTING_INDICES),
            proposer_reward: 0,
        }
    }

    pub fn clear(&mut self) {
        self.votes.clear();
        self.equivocators.clear();
        self.proposer_reward = 0;
    }
}

/// Free list of `BlockVotes` buffers. A block waiting for its data columns
/// keeps its buffer until it imports, so the pool grows to the peak number of
/// waiting blocks and then stops allocating.
#[derive(Default)]
pub struct VotePool(Vec<BlockVotes>);

impl VotePool {
    pub fn take(&mut self) -> BlockVotes {
        self.0.pop().unwrap_or_else(BlockVotes::with_max_capacity)
    }

    pub fn recycle(&mut self, mut votes: BlockVotes) {
        votes.clear();
        self.0.push(votes);
    }
}

/// Reusable scratch buffers threaded together through the state transition
/// (`apply_block` → `process_slots` → `process_epoch`).
pub struct StfScratch {
    /// Active set / committee participants / participating indices — reused
    /// across the epoch-transition and block-body passes.
    pub active: Vec<u32>,
    pub postponed: Vec<PendingDeposit>,
    /// Sparse-edit rebuild buffers + effective-balance column for the
    /// epoch-transition passes.
    pub replace_u64: Vec<(u32, u64)>,
    pub eff: Vec<u64>,
    pub votes: VotePool,
    pub deposit_signatures: DepositSignatures,
}

impl StfScratch {
    pub fn new(validator_cap: usize) -> Self {
        Self {
            active: Vec::with_capacity(validator_cap.max(MAX_ATTESTING_INDICES)),
            postponed: Vec::with_capacity(MAX_PENDING_DEPOSITS_PER_EPOCH),
            replace_u64: Vec::with_capacity(validator_cap),
            eff: Vec::with_capacity(validator_cap),
            votes: VotePool::default(),
            deposit_signatures: DepositSignatures::default(),
        }
    }
}

/// Walk an SSZ variable-size list's offset table, calling `f(item)` per
/// element. Empty or unparseable tables yield zero items; an inverted or
/// out-of-bounds offset pair yields `bad_offsets(start, end)`.
pub(crate) fn for_each_ssz_list_item<E>(
    data: &[u8],
    bad_offsets: impl Fn(usize, usize) -> E,
    mut f: impl FnMut(&[u8]) -> std::result::Result<(), E>,
) -> std::result::Result<(), E> {
    if data.is_empty() {
        return Ok(());
    }
    let first_offset = u32::from_le_bytes(data[..4].try_into().unwrap_or([0; 4])) as usize;
    if first_offset == 0 || !first_offset.is_multiple_of(4) || first_offset > data.len() {
        return Ok(());
    }
    let count = first_offset / 4;
    for i in 0..count {
        let start = u32::from_le_bytes(data[i * 4..(i + 1) * 4].try_into().unwrap()) as usize;
        let end = if i + 1 < count {
            u32::from_le_bytes(data[(i + 1) * 4..(i + 2) * 4].try_into().unwrap()) as usize
        } else {
            data.len()
        };
        if start >= end || end > data.len() {
            return Err(bad_offsets(start, end));
        }
        f(&data[start..end])?;
    }
    Ok(())
}

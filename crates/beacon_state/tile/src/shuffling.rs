use core::ops::Range;

use flux_profiler::timed;
use silver_beacon_state_data::{B256, Epoch, RandaoMixesView};
use silver_common::merkle::sha256;
use silver_preset::SHUFFLE_ROUND_COUNT;

pub const DOMAIN_BEACON_PROPOSER: u32 = 0;
pub const DOMAIN_BEACON_ATTESTER: u32 = 1;
pub const DOMAIN_RANDAO: u32 = 2;
pub const DOMAIN_SYNC_COMMITTEE: u32 = 7;

#[derive(Clone, Copy)]
pub struct Seed(B256);

impl Seed {
    /// `SHA256(domain || epoch || mix)`.
    pub fn new(mix: &B256, e: Epoch, domain: u32) -> Self {
        let mut preimage = [0u8; 4 + 8 + 32];
        preimage[0..4].copy_from_slice(&domain.to_le_bytes());
        preimage[4..12].copy_from_slice(&e.to_le_bytes());
        preimage[12..44].copy_from_slice(mix);

        Self(sha256(&preimage))
    }

    /// [`Self::new`] over the mix the randao column resolves for `e`.
    #[inline]
    pub fn from_randao(randao: &RandaoMixesView, e: Epoch, domain: u32) -> Self {
        Self::new(&randao.seed_mix(e), e, domain)
    }

    /// The per-slot seed the proposer and PTC selections sample against.
    pub fn for_slot(&self, slot: u64) -> Self {
        let mut input = [0u8; 40];
        input[..32].copy_from_slice(&self.0);
        input[32..40].copy_from_slice(&slot.to_le_bytes());
        Self(sha256(&input))
    }

    /// Rejection-sampling stream over `active_indices`, weighted by effective
    /// balance.
    #[inline]
    pub fn sampler(&self, active_count: usize) -> WeightedSampler {
        WeightedSampler {
            pivots: self.pivots(active_count),
            n: active_count,
            i: 0,
            draws: self.draws(),
        }
    }

    /// Spec `compute_proposer_index`. `effective_balances[vi]` must be
    /// indexable for every `vi` in `active_indices` (i.e. the materialised
    /// per-validator column).
    pub fn proposer_index(
        &self,
        active_indices: &[u32],
        effective_balances: &[u64],
        slot: u64,
    ) -> usize {
        if active_indices.is_empty() {
            return 0;
        }
        let mut sampler = self.for_slot(slot).sampler(active_indices.len());
        loop {
            let (candidate, accepted) = sampler.next(active_indices, effective_balances);
            if accepted {
                return candidate;
            }
        }
    }

    /// Cursor over this seed's random draws, 16 to a hash.
    #[inline]
    pub fn draws(&self) -> RandomDraws {
        RandomDraws { seed: *self, block: usize::MAX, hash: [0u8; 32] }
    }

    /// Shuffle a list of indices in place using the swap-or-not algorithm.
    /// Backwards iteration (rounds 89→0) to match the spec's committee
    /// derivation: `result[i] = original[compute_shuffled_index(i)]`.
    pub fn shuffle(&self, indices: &mut [u32]) {
        self.shuffle_rounds(indices, 0..SHUFFLE_ROUND_COUNT as usize);
    }

    /// Runs `shuffle` in pieces when called with consecutive ranges.
    #[timed]
    pub fn shuffle_rounds(&self, indices: &mut [u32], rounds: Range<usize>) {
        let seed = &self.0;
        let n = indices.len();
        if n <= 1 {
            return;
        }

        let mut buf = [0u8; 37]; // seed(32) + round(1) + position/256(4)
        buf[..32].copy_from_slice(seed);

        for r in rounds {
            let round = SHUFFLE_ROUND_COUNT - 1 - r as u8;
            buf[32] = round;

            let pivot_hash = sha256(&buf[..33]);
            let pivot = u64::from_le_bytes(pivot_hash[..8].try_into().unwrap()) as usize % n;

            // First half: pairs (i, pivot - i).
            let mirror1 = (pivot + 1) >> 1;
            buf[33..37].copy_from_slice(&((pivot >> 8) as u32).to_le_bytes());
            let mut source = sha256(&buf);
            let mut byte_v = source[(pivot & 0xff) >> 3];

            for i in 0..mirror1 {
                let j = pivot - i;
                if j & 0xff == 0xff {
                    buf[33..37].copy_from_slice(&((j >> 8) as u32).to_le_bytes());
                    source = sha256(&buf);
                }
                if j & 0x07 == 0x07 {
                    byte_v = source[(j & 0xff) >> 3];
                }
                swap_iff_bit(indices, i, j, byte_v >> (j & 0x07));
            }

            // Second half: pairs (i, end - loop_iter).
            let mirror2 = (pivot + n + 1) >> 1;
            let end = n - 1;
            buf[33..37].copy_from_slice(&((end >> 8) as u32).to_le_bytes());
            source = sha256(&buf);
            byte_v = source[(end & 0xff) >> 3];

            for (loop_iter, i) in ((pivot + 1)..mirror2).enumerate() {
                let j = end - loop_iter;
                if j & 0xff == 0xff {
                    buf[33..37].copy_from_slice(&((j >> 8) as u32).to_le_bytes());
                    source = sha256(&buf);
                }
                if j & 0x07 == 0x07 {
                    byte_v = source[(j & 0xff) >> 3];
                }
                swap_iff_bit(indices, i, j, byte_v >> (j & 0x07));
            }
        }
    }

    /// Pivots for all 90 rounds up front, so `shuffled_index` doesn't rehash
    /// one per call per index.
    fn pivots(&self, list_size: usize) -> [usize; SHUFFLE_ROUND_COUNT as usize] {
        let mut pivots = [0usize; SHUFFLE_ROUND_COUNT as usize];
        let mut input = [0u8; 33];
        input[..32].copy_from_slice(&self.0);
        for round in 0..SHUFFLE_ROUND_COUNT {
            input[32] = round;
            let h = sha256(&input);
            pivots[round as usize] =
                u64::from_le_bytes(h[..8].try_into().unwrap()) as usize % list_size;
        }
        pivots
    }

    fn shuffled_index(
        &self,
        mut index: usize,
        list_size: usize,
        pivots: &[usize; SHUFFLE_ROUND_COUNT as usize],
    ) -> usize {
        let mut hash_input = [0u8; 37];
        hash_input[..32].copy_from_slice(&self.0);

        for round in 0..SHUFFLE_ROUND_COUNT {
            let pivot = pivots[round as usize];
            let flip = (pivot + list_size - index) % list_size;
            let position = core::cmp::max(index, flip);

            hash_input[32] = round;
            hash_input[33..37].copy_from_slice(&((position / 256) as u32).to_le_bytes());
            let source = sha256(&hash_input);

            let byte = source[(position % 256) / 8];
            let bit = (byte >> (position % 8)) & 1;
            if bit == 1 {
                index = flip;
            }
        }
        index
    }
}

/// Swap `indices[i]` and `indices[j]` iff `bit`'s low bit is set, branchlessly:
/// the bit is a coin flip, so a conditional swap mispredicts half the time.
#[inline(always)]
fn swap_iff_bit(indices: &mut [u32], i: usize, j: usize, bit: u8) {
    let mask = ((bit & 1) as u32).wrapping_neg();
    let t = (indices[i] ^ indices[j]) & mask;
    indices[i] ^= t;
    indices[j] ^= t;
}

/// One seed's 16-bit random draws, which the spec packs 16 to a SHA256 block —
/// so a sequential sweep rehashes only every 16th draw. Holds the block it
/// last hashed; every weighted selection walks `i` upward, so that is the
/// whole cache.
pub struct RandomDraws {
    seed: Seed,
    block: usize,
    hash: B256,
}

impl RandomDraws {
    #[inline]
    pub fn at(&mut self, i: u64) -> u64 {
        let block = i as usize / 16;
        if block != self.block {
            (self.block, self.hash) = (block, self.seed.for_slot(block as u64).0);
        }
        let offset = (i as usize % 16) * 2;
        u16::from_le_bytes([self.hash[offset], self.hash[offset + 1]]) as u64
    }

    /// Accept draw `i` with probability `effective_balance /
    /// MAX_EFFECTIVE_BALANCE` — the spec's balance-weighted rejection rule.
    #[inline]
    pub fn accept(&mut self, i: u64, effective_balance: u64) -> bool {
        effective_balance * MAX_RANDOM_16 >= MAX_EFFECTIVE_BALANCE * self.at(i)
    }
}

/// Weighted random sampler shared by proposer and sync committee selection.
/// Shuffles candidate index `i`, draws a 16-bit random value, and accepts
/// with probability proportional to `effective_balance /
/// MAX_EFFECTIVE_BALANCE`.
pub struct WeightedSampler {
    pivots: [usize; SHUFFLE_ROUND_COUNT as usize],
    n: usize,
    i: usize,
    draws: RandomDraws,
}

pub const MAX_EFFECTIVE_BALANCE: u64 = 2_048_000_000_000;
const MAX_RANDOM_16: u64 = 0xFFFF;

impl WeightedSampler {
    pub fn next(&mut self, active_indices: &[u32], effective_balances: &[u64]) -> (usize, bool) {
        let shuffled = self.draws.seed.shuffled_index(self.i % self.n, self.n, &self.pivots);
        let candidate = active_indices[shuffled] as usize;
        let accepted = self.draws.accept(self.i as u64, effective_balances[candidate]);

        self.i += 1;
        (candidate, accepted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shuffle_preserves_elements() {
        let seed = Seed([0xAB; 32]);
        let mut indices: Vec<u32> = (0..100).collect();
        seed.shuffle(&mut indices);

        let mut sorted = indices.clone();
        sorted.sort();
        assert_eq!(sorted, (0..100).collect::<Vec<_>>());
    }

    #[test]
    fn shuffle_in_round_pieces_matches_one_pass() {
        let seed = Seed([0x5A; 32]);
        let mut whole: Vec<u32> = (0..1000).collect();
        seed.shuffle(&mut whole);

        let mut pieces: Vec<u32> = (0..1000).collect();
        let rounds = SHUFFLE_ROUND_COUNT as usize;
        for start in (0..rounds).step_by(7) {
            seed.shuffle_rounds(&mut pieces, start..(start + 7).min(rounds));
        }
        assert_eq!(pieces, whole);
    }

    /// Hardcoded test vector: compute_shuffled_index(i, 10, [0;32]) for
    /// i=0..10. This can be cross-checked against any spec-compliant
    /// implementation.
    #[test]
    fn hardcoded_shuffle_vector() {
        let seed = Seed([0u8; 32]);
        let expected: &[u32] = &[9, 7, 4, 1, 8, 0, 5, 6, 3, 2];
        let n = expected.len();

        // Verify shuffled_index produces the expected mapping.
        let pivots = seed.pivots(n);
        for i in 0..n {
            let s = seed.shuffled_index(i, n, &pivots);
            assert_eq!(s, expected[i] as usize, "shuffled_index({i})");
        }

        // Verify the backwards shuffle matches: result[i] = csi(i).
        let mut list: Vec<u32> = (0..n as u32).collect();
        seed.shuffle(&mut list);
        assert_eq!(&list, expected);
    }

    #[test]
    fn shuffled_index_matches_full_shuffle() {
        let seed = Seed([0x99u8; 32]);
        let n = 64;

        // Backwards shuffle: result[i] = original[shuffled_index(i)].
        // With identity input, result[i] = shuffled_index(i).
        let mut full: Vec<u32> = (0..n as u32).collect();
        seed.shuffle(&mut full);

        let pivots = seed.pivots(n);
        for i in 0..n {
            let shuffled_pos = seed.shuffled_index(i, n, &pivots);
            assert_eq!(
                full[i], shuffled_pos as u32,
                "backwards shuffle: result[{i}] should be compute_shuffled_index({i})"
            );
        }
    }
}

// TEMP: cache cost of running the boundary precompute in pieces. Remove.
#[cfg(test)]
mod tmp_piece_cost {
    use std::{hint::black_box, time::Instant};

    use blst::min_pk::PublicKey;
    use silver_beacon_state_data::bls::PubkeyAggregator;
    use silver_preset::SHUFFLE_ROUND_COUNT;

    use super::Seed;
    use crate::test_signing;

    const N: usize = 1_050_000;
    const COMMITTEES: usize = 2048;

    fn pollute(buf: &mut [u8]) {
        for (i, b) in buf.iter_mut().enumerate().step_by(64) {
            *b = b.wrapping_add(i as u8);
        }
        black_box(&buf);
    }

    fn median(mut v: Vec<f64>) -> f64 {
        v.sort_by(f64::total_cmp);
        v[v.len() / 2]
    }

    #[test]
    #[ignore]
    fn tmp_piece_cost() {
        let mut thrash = vec![0u8; 64 << 20];
        let seed = Seed([7; 32]);
        let rounds = SHUFFLE_ROUND_COUNT as usize;
        for (name, pieces, dirty) in
            [("one pass", 1, false), ("9 pieces", 9, false), ("9 pieces + thrash", 9, true)]
        {
            let mut times = Vec::new();
            for _ in 0..7 {
                let mut v: Vec<u32> = (0..N as u32).collect();
                pollute(&mut thrash);
                let mut total = 0.0;
                let per = rounds / pieces;
                for start in (0..rounds).step_by(per) {
                    if dirty {
                        pollute(&mut thrash);
                    }
                    let t = Instant::now();
                    seed.shuffle_rounds(&mut v, start..(start + per).min(rounds));
                    total += t.elapsed().as_secs_f64() * 1e3;
                }
                black_box(&v);
                times.push(total);
            }
            println!("shuffle {name}: median {:.2} ms", median(times));
        }

        let distinct: Vec<PublicKey> =
            (0..test_signing::PRIVKEY_HEX.len()).map(test_signing::pubkey_pk).collect();
        let pks: Vec<PublicKey> = (0..N).map(|i| distinct[i % distinct.len()]).collect();
        let mut shuffled: Vec<u32> = (0..N as u32).collect();
        seed.shuffle(&mut shuffled);
        let size = N / COMMITTEES;
        let mut aggregator = PubkeyAggregator::default();
        for (name, pieces, dirty) in
            [("one pass", 1, false), ("32 pieces", 32, false), ("32 pieces + thrash", 32, true)]
        {
            let mut times = Vec::new();
            for _ in 0..5 {
                pollute(&mut thrash);
                let mut total = 0.0;
                let per = COMMITTEES / pieces;
                for piece in 0..pieces {
                    if dirty {
                        pollute(&mut thrash);
                    }
                    let t = Instant::now();
                    for c in piece * per..(piece + 1) * per {
                        let committee = &shuffled[c * size..(c + 1) * size];
                        black_box(
                            aggregator
                                .aggregate_or_identity(committee.iter().map(|&i| &pks[i as usize])),
                        );
                    }
                    total += t.elapsed().as_secs_f64() * 1e3;
                }
                times.push(total);
            }
            println!("aggregates {name}: median {:.2} ms", median(times));
        }
    }
}

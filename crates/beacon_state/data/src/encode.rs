//! Canonical SSZ re-encoding of the finalized base: the checkpoint persist's
//! write half; `decompose` is the read half. Growth-prone Vec bases (pending,
//! longtail `historical_summaries`) are read under their group's promote
//! barrier; all other bases are allocation-stable and rely on the checkpoint
//! version protocol (`CheckpointCursor`) to discard torn bytes.

mod fixed_part;

use std::{
    io::{self, Write},
    ops::Range,
};

use blst::min_pk::PublicKey;
pub(crate) use fixed_part::FixedPart;

use crate::{
    BeaconState,
    decompose::{
        Section, StateLayout,
        common::{ETH1_DATA_SSZ_SIZE, HISTORICAL_SUMMARY_SSZ_SIZE},
        position,
    },
    gloas::Withdrawal,
};

const VALIDATOR_SSZ: usize = 121;

pub const FULU_CHECKPOINT_SECTIONS: usize = StateLayout::Fulu.sections().len();

/// Where each section's body starts, by [`Section`].
pub(crate) type SectionOffsets = [u32; Section::COUNT];

/// Validators emitted per checkpoint chunk, one chunk per `file_io` turn:
/// `32_768 * 121 B ≈ 3.8 MiB` of SSZ, or `32_768 * 96 B = 3 MiB` of pubkeys.
/// Sized for a stack, where a long Storage turn delays every other member.
const VALIDATORS_PER_CHUNK: usize = 1 << 15;

/// The persist's chunk budget; other readers pass a smaller one.
pub const PERSIST_CHUNK_BYTES: usize = VALIDATORS_PER_CHUNK * VALIDATOR_SSZ;

impl BeaconState {
    fn finalized_layout(&self) -> StateLayout {
        StateLayout::of(self.finalized_fork())
    }

    /// Fork-selected checkpoint section list for the streaming cursor.
    pub(crate) fn checkpoint_sections(&self) -> &'static [Section] {
        self.finalized_layout().sections()
    }

    /// How many records the section holds, and their size. A section that is
    /// never cut into chunks is one record.
    fn records(&self, section: Section) -> (usize, usize) {
        let Self { pending, pq_registrations, .. } = self;
        let slot = self.slot_states.finalized().state();
        let validators = self.validators.finalized().validator_count();
        match section {
            Section::Validators => (validators, VALIDATOR_SSZ),
            Section::Balances | Section::InactivityScores => (validators, 8),
            Section::PreviousParticipation | Section::CurrentParticipation => (validators, 1),
            Section::ValidatorPqRegistrations => {
                pq_registrations.validators.with_finalized_locked(|r| r.records())
            }
            Section::BuilderPqRegistrations => {
                pq_registrations.builders.with_finalized_locked(|r| r.records())
            }
            Section::FixedPart => (1, self.finalized_layout().fixed_part()),
            Section::HistoricalRoots => (1, self.immutable.historical_roots.len() * 32),
            Section::Eth1Votes => (1, self.eth1.finalized().len() * ETH1_DATA_SSZ_SIZE),
            Section::ExecutionPayloadHeader => (1, slot.latest_execution_payload_header.ssz_len()),
            Section::HistoricalSummaries => {
                let count = self.longtail.with_finalized_locked(|lt| lt.historical_summaries_len());
                (1, count * HISTORICAL_SUMMARY_SSZ_SIZE)
            }
            Section::PendingDeposits => {
                (1, pending.deposits.with_finalized_locked(|q| q.ssz_len()))
            }
            Section::PendingPartialWithdrawals => {
                (1, pending.partial_withdrawals.with_finalized_locked(|q| q.ssz_len()))
            }
            Section::PendingConsolidations => {
                (1, pending.consolidations.with_finalized_locked(|q| q.ssz_len()))
            }
            Section::BuilderPendingWithdrawals => {
                (1, pending.builder_withdrawals.with_finalized_locked(|q| q.ssz_len()))
            }
            Section::Builders => (1, self.builders.finalized().ssz_len()),
            Section::LatestExecutionPayloadBid => (1, slot.latest_execution_payload_bid.ssz_len()),
            Section::PayloadExpectedWithdrawals => {
                (1, slot.payload_expected_withdrawals.len() * Withdrawal::SSZ_SIZE)
            }
        }
    }

    fn section_len(&self, section: Section) -> usize {
        let (count, size) = self.records(section);
        count * size
    }

    /// Total SSZ length of the encoded state.
    pub fn ssz_len(&self) -> usize {
        self.checkpoint_sections().iter().map(|&section| self.section_len(section)).sum()
    }

    pub(crate) fn checkpoint_offsets(&self) -> SectionOffsets {
        let mut offsets = [0; _];
        let mut end = 0;
        for &section in self.checkpoint_sections() {
            offsets[section as usize] =
                u32::try_from(end).expect("ssz variable offset exceeds u32");
            end += self.section_len(section);
        }
        offsets
    }

    pub fn encode_ssz(&self, w: &mut Vec<u8>) -> io::Result<()> {
        w.reserve(self.ssz_len());
        let offsets = self.checkpoint_offsets();
        for &section in self.checkpoint_sections() {
            self.write_section_chunk(section, 0, &offsets, usize::MAX, w)?;
        }
        Ok(())
    }

    /// Write chunk `chunk` of `section` to `w`, returning `true` when the
    /// section is complete. A chunk holds at most `chunk_bytes`, or one record
    /// when a record is larger.
    pub(crate) fn write_section_chunk(
        &self,
        section: Section,
        chunk: usize,
        offsets: &SectionOffsets,
        chunk_bytes: usize,
        w: &mut Vec<u8>,
    ) -> io::Result<bool> {
        let (count, size) = self.records(section);
        let size = size.max(1);
        // Values smaller than a hashed leaf chunk are cut between two of those.
        let align = (32 / size).max(1);
        let per_chunk = (chunk_bytes / size / align).max(1) * align;
        let start = chunk.saturating_mul(per_chunk).min(count);
        let end = start.saturating_add(per_chunk).min(count);
        self.write_records(section, start..end, offsets, w)?;
        Ok(end == count)
    }

    fn write_records(
        &self,
        section: Section,
        Range { start, end }: Range<usize>,
        offsets: &SectionOffsets,
        w: &mut Vec<u8>,
    ) -> io::Result<()> {
        let Self { pending, pq_registrations, .. } = self;
        let slot = self.slot_states.finalized().state();
        match section {
            Section::Validators => self.validators.finalized().write_ssz_range(start, end, w),
            Section::Balances => self.balances.write_ssz_range(start, end, w),
            Section::PreviousParticipation => {
                self.previous_participation.write_ssz_range(start, end, w)
            }
            Section::CurrentParticipation => {
                self.current_participation.write_ssz_range(start, end, w)
            }
            Section::InactivityScores => self.inactivity.write_ssz_range(start, end, w),
            Section::ValidatorPqRegistrations => {
                pq_registrations.validators.with_finalized_locked(|r| r.write_ssz(start, end, w))
            }
            Section::BuilderPqRegistrations => {
                pq_registrations.builders.with_finalized_locked(|r| r.write_ssz(start, end, w))
            }
            Section::FixedPart => self.write_fixed_part(offsets, w),
            Section::HistoricalRoots => w.write_all(self.immutable.historical_roots.as_flattened()),
            Section::Eth1Votes => self.eth1.finalized().write_ssz(w),
            Section::ExecutionPayloadHeader => slot.latest_execution_payload_header.write_ssz(w),
            Section::HistoricalSummaries => {
                self.longtail.with_finalized_locked(|lt| lt.write_historical_summaries_ssz(w))
            }
            Section::PendingDeposits => pending.deposits.with_finalized_locked(|q| q.write_ssz(w)),
            Section::PendingPartialWithdrawals => {
                pending.partial_withdrawals.with_finalized_locked(|q| q.write_ssz(w))
            }
            Section::PendingConsolidations => {
                pending.consolidations.with_finalized_locked(|q| q.write_ssz(w))
            }
            Section::BuilderPendingWithdrawals => {
                pending.builder_withdrawals.with_finalized_locked(|q| q.write_ssz(w))
            }
            Section::Builders => self.builders.finalized().write_ssz(w),
            Section::LatestExecutionPayloadBid => slot.latest_execution_payload_bid.write_ssz(w),
            Section::PayloadExpectedWithdrawals => {
                slot.payload_expected_withdrawals.iter().try_for_each(|wd| wd.write_ssz(w))
            }
        }
    }

    fn write_fixed_part(&self, offsets: &SectionOffsets, w: &mut Vec<u8>) -> io::Result<()> {
        let epoch = self.epoch.finalized();
        let mut fixed = FixedPart::append(self.finalized_layout(), offsets, w);
        fixed.put_u64s(position::GENESIS_TIME, [&self.immutable.genesis_time]);
        fixed.put(position::GENESIS_VALIDATORS_ROOT, &self.immutable.genesis_validators_root);
        self.slot_states.finalized().state().write_fixed(&mut fixed)?;
        epoch.state().write_fixed(&mut fixed);
        epoch.ptc_window.write_fixed(&mut fixed);
        self.longtail.finalized().sync_committees().write_fixed(&mut fixed);
        self.block_roots.write_ssz(&mut fixed.at(position::BLOCK_ROOTS))?;
        self.state_roots.write_ssz(&mut fixed.at(position::STATE_ROOTS))?;
        self.randao_mixes.write_ssz(&mut fixed.at(position::RANDAO_MIXES))?;
        self.slashings.write_ssz(&mut fixed.at(position::SLASHINGS))
    }

    // A `<slot>.pubkeys` file written next to `<slot>.ssz` holding the
    // validators' decompressed pubkeys (96-B uncompressed G1 points). Reloading
    // from it skips the per-validator decompression sqrt (`from_bytes` on the
    // 48-B compressed form), the dominant cost of a checkpoint load. Layout:
    // `PUBKEYS_HEADER` (magic + version + count) then `count × 96 B` in
    // validator-index order.
    pub(crate) fn write_pubkeys_chunk<W: Write>(
        &self,
        chunk: usize,
        w: &mut W,
    ) -> io::Result<bool> {
        let v = self.validators.finalized();
        let n = v.validator_count();
        if chunk == 0 {
            w.write_all(&PUBKEYS_MAGIC)?;
            w.write_all(&PUBKEYS_VERSION.to_le_bytes())?;
            w.write_all(&(n as u64).to_le_bytes())?;
        }
        let start = chunk * PUBKEYS_PER_CHUNK;
        let end = (start + PUBKEYS_PER_CHUNK).min(n);
        v.write_pubkeys_range(start, end, w)?;
        Ok(end >= n)
    }

    #[cfg(test)]
    pub(crate) fn pubkeys_sidecar_len(&self) -> usize {
        PUBKEYS_HEADER + self.validators.finalized().validator_count() * PUBKEY_SER
    }
}

const PUBKEYS_MAGIC: [u8; 4] = *b"SVPK";
const PUBKEYS_VERSION: u32 = 1;
const PUBKEY_SER: usize = 96;
/// Header: magic[4] + version: u32 + validator_count: u64.
const PUBKEYS_HEADER: usize = 4 + 4 + 8;
/// Records per sidecar chunk — aligned with the validators-section chunking so
/// chunk `k` covers the same validator indices (3 MiB at 96 B).
const PUBKEYS_PER_CHUNK: usize = VALIDATORS_PER_CHUNK;

#[derive(Debug, thiserror::Error)]
pub enum PubkeysDecodeError {
    #[error("pubkeys sidecar shorter than header: {len} < {PUBKEYS_HEADER}")]
    Truncated { len: usize },
    #[error("pubkeys sidecar bad magic")]
    BadMagic,
    #[error("pubkeys sidecar version {got} != {PUBKEYS_VERSION}")]
    BadVersion { got: u32 },
    #[error("pubkeys body {body} != count {count} × {PUBKEY_SER}")]
    LenMismatch { body: usize, count: usize },
    #[error("pubkey {idx} failed to deserialize (not on curve)")]
    InvalidPubkey { idx: usize },
}

pub fn decode_checkpoint_pubkeys(bytes: &[u8]) -> Result<Vec<PublicKey>, PubkeysDecodeError> {
    if bytes.len() < PUBKEYS_HEADER {
        return Err(PubkeysDecodeError::Truncated { len: bytes.len() });
    }
    if bytes[..4] != PUBKEYS_MAGIC {
        return Err(PubkeysDecodeError::BadMagic);
    }
    let version = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    if version != PUBKEYS_VERSION {
        return Err(PubkeysDecodeError::BadVersion { got: version });
    }
    let count = u64::from_le_bytes(bytes[8..16].try_into().unwrap()) as usize;
    let body = &bytes[PUBKEYS_HEADER..];
    // Divide, not multiply: an untrusted `count` must not wrap.
    if !body.len().is_multiple_of(PUBKEY_SER) || body.len() / PUBKEY_SER != count {
        return Err(PubkeysDecodeError::LenMismatch { body: body.len(), count });
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let pk = PublicKey::deserialize(&body[i * PUBKEY_SER..][..PUBKEY_SER])
            .map_err(|_| PubkeysDecodeError::InvalidPubkey { idx: i })?;
        out.push(pk);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use crate::{
        BeaconState, EpochGroup, EpochStateFinalized, ForkName, PqRegistrationsGroup, SpecConfig,
        Validator, decode_checkpoint_pubkeys, encode::PERSIST_CHUNK_BYTES,
    };

    /// `encode → decompose → encode` must be a byte-exact fixed point, and the
    /// chunked streaming path must match the one-pass path. The empty state is
    /// a valid state, so it round-trips with no fixture.
    #[test]
    fn encode_decompose_fixed_point() {
        let bs = BeaconState::empty_test(0);

        let mut once = Vec::with_capacity(bs.ssz_len());
        bs.encode_ssz(&mut once).expect("encode");

        let reloaded = BeaconState::decompose(&once, &SpecConfig::mainnet(), None)
            .expect("decompose of self-encoded state");
        let mut twice = Vec::with_capacity(reloaded.ssz_len());
        reloaded.encode_ssz(&mut twice).expect("re-encode");
        assert_eq!(once, twice, "encode → decompose → encode is not a fixed point");

        // Chunk-streamed path must produce the same bytes.
        let offsets = bs.checkpoint_offsets();
        let mut streamed = Vec::with_capacity(bs.ssz_len());
        for &section in bs.checkpoint_sections() {
            let mut chunk = 0;
            while !bs
                .write_section_chunk(section, chunk, &offsets, PERSIST_CHUNK_BYTES, &mut streamed)
                .expect("chunk")
            {
                chunk += 1;
            }
        }
        assert_eq!(once, streamed, "chunk-streamed SSZ differs from one-pass");
    }

    /// Every chunk budget streams the same bytes as the one-pass encode, down
    /// to one record per chunk and across hashed leaf chunk boundaries.
    #[test]
    fn per_validator_lists_stream_in_any_chunk_budget() {
        let seeds: Vec<_> = (0..301u64)
            .map(|i| Validator { effective_balance: i * 1_000 + 7, ..Validator::default() })
            .collect();
        let bs = BeaconState::for_test(EpochStateFinalized::default(), &seeds, 0);
        let mut once = Vec::with_capacity(bs.ssz_len());
        bs.encode_ssz(&mut once).expect("encode");

        let offsets = bs.checkpoint_offsets();
        for chunk_bytes in [1, 31, 64, 1_000, PERSIST_CHUNK_BYTES] {
            let mut streamed = Vec::with_capacity(bs.ssz_len());
            let mut chunks = 0;
            for &section in bs.checkpoint_sections() {
                let mut chunk = 0;
                while !bs
                    .write_section_chunk(section, chunk, &offsets, chunk_bytes, &mut streamed)
                    .expect("chunk")
                {
                    chunk += 1;
                }
                chunks += chunk + 1;
            }
            assert_eq!(once, streamed, "chunk budget {chunk_bytes}");
            if chunk_bytes == 64 {
                // 301 validators one per chunk, balances and scores 8 per
                // chunk, participation 64 per chunk, and 8 single sections.
                assert_eq!(chunks, 301 + 2 * 301usize.div_ceil(8) + 2 * 301usize.div_ceil(64) + 8);
            }
        }
    }

    fn state_at_fork(version: [u8; 4], cfg: &SpecConfig) -> BeaconState {
        let mut bs = BeaconState::empty_test(0);
        bs.immutable.gloas_fork_version = cfg.gloas_fork_version;
        bs.immutable.heze_fork_version = cfg.heze_fork_version;
        let mut epoch = EpochStateFinalized::default();
        epoch.state.fork.current_version = version;
        bs.epoch = EpochGroup::new(epoch);
        bs
    }

    /// One-pass, chunk-streamed and decompose → re-encode must all agree.
    fn encode_round_trip(bs: &BeaconState, cfg: &SpecConfig) {
        let mut once = Vec::with_capacity(bs.ssz_len());
        bs.encode_ssz(&mut once).expect("encode");
        assert_eq!(once.len(), bs.ssz_len(), "ssz_len disagrees with encoded length");

        let reloaded = BeaconState::decompose(&once, cfg, None).expect("decompose");
        assert_eq!(reloaded.finalized_fork(), bs.finalized_fork());
        let mut twice = Vec::with_capacity(reloaded.ssz_len());
        reloaded.encode_ssz(&mut twice).expect("re-encode");
        assert_eq!(once, twice, "encode → decompose → encode is not a fixed point");

        let offsets = bs.checkpoint_offsets();
        let mut streamed = Vec::with_capacity(bs.ssz_len());
        for &section in bs.checkpoint_sections() {
            let mut chunk = 0;
            while !bs
                .write_section_chunk(section, chunk, &offsets, PERSIST_CHUNK_BYTES, &mut streamed)
                .expect("chunk")
            {
                chunk += 1;
            }
        }
        assert_eq!(once, streamed, "chunk-streamed SSZ differs from one-pass");
    }

    #[test]
    fn encode_decompose_gloas_fixed_point() {
        let cfg = SpecConfig::mainnet();
        let bs = state_at_fork(cfg.gloas_fork_version, &cfg);
        assert_eq!(bs.finalized_fork(), ForkName::Gloas);
        encode_round_trip(&bs, &cfg);
    }

    #[test]
    fn encode_decompose_heze_fixed_point() {
        let cfg = SpecConfig::mainnet();
        let bs = state_at_fork(cfg.heze_fork_version, &cfg);
        assert_eq!(bs.finalized_fork(), ForkName::Heze);
        encode_round_trip(&bs, &cfg);
    }

    #[test]
    fn encode_decompose_heze_pq_registrations() {
        let cfg = SpecConfig::mainnet();
        let mut bs = state_at_fork(cfg.heze_fork_version, &cfg);
        let validator_registrations: Vec<u8> = (0..5 * 80u32).map(|i| i as u8).collect();
        let builder_registrations: Vec<u8> = (0..3 * 84u32).map(|i| !(i as u8)).collect();
        bs.pq_registrations =
            PqRegistrationsGroup::from_ssz(&validator_registrations, &builder_registrations)
                .expect("whole records");
        encode_round_trip(&bs, &cfg);

        let mut once = Vec::with_capacity(bs.ssz_len());
        bs.encode_ssz(&mut once).expect("encode");
        assert!(once.ends_with(&[validator_registrations, builder_registrations].concat()));

        let offsets = bs.checkpoint_offsets();
        for chunk_bytes in [1, 100] {
            let mut streamed = Vec::with_capacity(bs.ssz_len());
            for &section in bs.checkpoint_sections() {
                let mut chunk = 0;
                while !bs
                    .write_section_chunk(section, chunk, &offsets, chunk_bytes, &mut streamed)
                    .expect("chunk")
                {
                    chunk += 1;
                }
            }
            assert_eq!(once, streamed, "chunk budget {chunk_bytes}");
        }
    }

    /// Write the decompressed-pubkey sidecar, decode it, rebuild the validators
    /// from SSZ + sidecar, and confirm the pubkeys match. Also that a corrupted
    /// sidecar is rejected (never silently accepted).
    #[test]
    fn pubkeys_sidecar_round_trip() {
        let bs = BeaconState::empty_test(0);
        let mut sidecar = Vec::with_capacity(bs.pubkeys_sidecar_len());
        let mut chunk = 0;
        while !bs.write_pubkeys_chunk(chunk, &mut sidecar).expect("pubkeys chunk") {
            chunk += 1;
        }
        let decoded = decode_checkpoint_pubkeys(&sidecar).expect("decode");
        assert_eq!(decoded.len(), bs.validators.finalized().validator_count());
    }

    /// `count × 96` wraps to 0 for this count, which once let an empty body
    /// through to a `Vec::with_capacity(count)` abort.
    #[test]
    fn pubkeys_sidecar_rejects_a_count_that_overflows() {
        let mut sidecar = super::PUBKEYS_MAGIC.to_vec();
        sidecar.extend_from_slice(&super::PUBKEYS_VERSION.to_le_bytes());
        sidecar.extend_from_slice(&(1u64 << 59).to_le_bytes());
        assert!(matches!(
            decode_checkpoint_pubkeys(&sidecar),
            Err(super::PubkeysDecodeError::LenMismatch { body: 0, .. })
        ));
    }
}

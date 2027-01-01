mod pending;

pub(super) use pending::{Pending, VerifiedColumns, envelope_block_root, sidecar_head};
use silver_beacon_state_data::SpecConfig;
use silver_common::{
    block_root,
    body_offsets::BodyOffsets,
    merkle::B256,
    ssz_view::{ExecutionPayloadBidView, SignedBeaconBlockView},
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct PayloadFacts {
    /// None when the block could not establish whether columns exist.
    pub(super) has_blobs: Option<bool>,
    pub(super) payload_hash: B256,
    pub(super) parent_payload_hash: B256,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Needs {
    pub(super) columns: bool,
    pub(super) envelope: bool,
}

impl PayloadFacts {
    pub(in crate::store) fn at_slot(block: &[u8], slot: u64, spec: &SpecConfig) -> Self {
        if !SignedBeaconBlockView::check_size(block) || SignedBeaconBlockView::slot(block) != slot {
            return Self::default();
        }
        let fork = spec.body_fork_at_slot(slot);
        let Ok(body) = BodyOffsets::new(SignedBeaconBlockView::body(block), fork) else {
            return Self::default();
        };
        let has_blobs = body.blob_commitments().map(|commitments| !commitments.is_empty());
        let mut facts = Self { has_blobs, ..Self::default() };
        if fork.since_gloas() {
            let Some(bid) = body.bid() else {
                silver_log::error!(slot, "block bid out of bounds; taken as missing nothing");
                return facts;
            };
            facts.payload_hash = *ExecutionPayloadBidView::block_hash(bid);
            facts.parent_payload_hash = *ExecutionPayloadBidView::parent_block_hash(bid);
        }
        facts
    }

    pub(in crate::store) fn needs(
        &self,
        is_gloas: bool,
        child_payload_parent: Option<B256>,
    ) -> Needs {
        let revealed =
            !is_gloas || child_payload_parent.is_none_or(|parent| parent == self.payload_hash);
        Needs { columns: self.has_blobs == Some(true) && revealed, envelope: is_gloas && revealed }
    }
}

/// What a block's bytes say about it, kept once the bytes are gone.
#[derive(Clone, Copy, Debug)]
pub(super) struct BlockFacts {
    pub(super) slot: u64,
    pub(super) block_root: B256,
    pub(super) parent_root: B256,
    pub(super) payload: PayloadFacts,
}

impl BlockFacts {
    pub(in crate::store) fn of(buffer: &[u8], spec: &SpecConfig) -> Option<Self> {
        if !SignedBeaconBlockView::check_size(buffer) {
            silver_log::warn!(len = buffer.len(), "backfill block has invalid size");
            return None;
        }
        let slot = SignedBeaconBlockView::slot(buffer);
        let fork = spec.body_fork_at_slot(slot);
        // the root hashes some malformed bodies like a valid one, so linkage alone does
        // not pin the bytes
        if !fork.check_canonical(SignedBeaconBlockView::body(buffer)) {
            silver_log::warn!(slot, "backfill block has non-canonical body");
            return None;
        }
        Some(Self {
            slot,
            block_root: block_root(buffer, fork),
            parent_root: *SignedBeaconBlockView::parent_root(buffer),
            payload: PayloadFacts::at_slot(buffer, slot, spec),
        })
    }

    pub(in crate::store) fn needs(
        &self,
        spec: &SpecConfig,
        child_payload_parent: Option<B256>,
    ) -> Needs {
        self.payload.needs(spec.gloas_active_at_slot(self.slot), child_payload_parent)
    }
}

#[cfg(test)]
pub(in crate::store) mod fixtures {
    use std::{
        io::Write,
        sync::{Arc, LazyLock},
    };

    use silver_beacon_state_data::{SLOTS_PER_EPOCH, SpecConfig};
    use silver_common::{
        TCache, TCacheProducer, TRead, body_root, column_util, envelope_block_hash,
        merkle::B256,
        ssz_hash::kzg_commitments_inclusion_proof,
        ssz_hash_gloas::EMPTY_EXECUTION_REQUESTS,
        ssz_view::{EXECUTION_PAYLOAD_FIXED_GLOAS, NUMBER_OF_COLUMNS},
        test_util::{SynthBid, SynthBlock},
    };

    pub(in crate::store) const GLOAS_FORK_EPOCH: u64 = 1;
    pub(in crate::store) const GLOAS_FORK_SLOT: u64 = GLOAS_FORK_EPOCH * SLOTS_PER_EPOCH;

    pub(in crate::store) const BID_BLOCK_HASH: B256 = [0xB1; 32];
    pub(in crate::store) const BID_PREV_RANDAO: B256 = [0xD1; 32];
    pub(in crate::store) const BID_GAS_LIMIT: u64 = 30_000_000;
    pub(in crate::store) const BID_BUILDER_INDEX: u64 = 77;

    pub(in crate::store) fn spec() -> Arc<SpecConfig> {
        crate::store::test_spec(GLOAS_FORK_EPOCH)
    }

    pub(in crate::store) fn block_bytes(slot: u64, parent_root: B256) -> Vec<u8> {
        SynthBlock::fulu(slot, &[]).parent_root(parent_root).into_bytes()
    }

    pub(in crate::store) fn gloas_bid(commitments: &[u8]) -> SynthBid {
        SynthBid::new(commitments)
            .block_hash(BID_BLOCK_HASH)
            .prev_randao(BID_PREV_RANDAO)
            .gas_limit(BID_GAS_LIMIT)
            .builder_index(BID_BUILDER_INDEX)
    }

    pub(in crate::store) fn gloas_block_bytes(slot: u64, commitments: &[u8]) -> Vec<u8> {
        SynthBlock::gloas(slot, gloas_bid(commitments)).into_bytes()
    }

    /// A gloas block in a chain: its parent is `parent_root`, and its bid
    /// builds on `BID_BLOCK_HASH`, which every gloas block here reveals, so a
    /// child says its parent's payload was revealed.
    pub(in crate::store) fn gloas_chain_block(
        slot: u64,
        parent_root: B256,
        commitments: &[u8],
    ) -> Vec<u8> {
        SynthBlock::gloas(slot, gloas_bid(commitments).parent_block_hash(BID_BLOCK_HASH))
            .parent_root(parent_root)
            .into_bytes()
    }

    pub(in crate::store) fn fulu_blob_block(
        slot: u64,
        parent_root: B256,
        commitments: &[u8],
    ) -> Vec<u8> {
        SynthBlock::fulu(slot, commitments).parent_root(parent_root).into_bytes()
    }

    /// Two zero blobs through c-kzg once: their commitments, and per column
    /// the concatenated cells and proofs. Every blob block in the tests
    /// carries these, so one computation serves them all.
    pub(in crate::store) struct Kzg {
        pub(in crate::store) commitments: Vec<u8>,
        cells: Vec<Vec<u8>>,
        proofs: Vec<Vec<u8>>,
    }

    pub(in crate::store) static KZG: LazyLock<Kzg> = LazyLock::new(|| {
        let settings = c_kzg::ethereum_kzg_settings(0);
        let blob = c_kzg::Blob::new([0u8; 131072]);
        let commitment = settings.blob_to_kzg_commitment(&blob).unwrap().to_bytes().into_inner();
        let (blob_cells, blob_proofs) = settings.compute_cells_and_kzg_proofs(&blob).unwrap();
        let mut commitments = Vec::new();
        let mut cells = vec![Vec::new(); NUMBER_OF_COLUMNS];
        let mut proofs = vec![Vec::new(); NUMBER_OF_COLUMNS];
        for _ in 0..2 {
            commitments.extend_from_slice(&commitment);
            for j in 0..NUMBER_OF_COLUMNS {
                cells[j].extend_from_slice(&blob_cells[j].to_bytes());
                proofs[j].extend_from_slice(&blob_proofs[j].to_bytes().into_inner());
            }
        }
        Kzg { commitments, cells, proofs }
    });

    impl Kzg {
        /// The fulu sidecar of `column` for `block`, whose header is the
        /// block's own so `block_root_from_sidecar` matches.
        pub(in crate::store) fn fulu_sidecar(&self, block: &[u8], column: u64) -> Vec<u8> {
            let body = &block[184..];
            let mut header = [0u8; 208];
            header[..80].copy_from_slice(&block[100..180]);
            header[80..112].copy_from_slice(&body_root(body));
            header[112..].copy_from_slice(&block[4..100]);
            let n = self.commitments.len() / 48;
            let mut out = Vec::new();
            out.extend_from_slice(&column_util::data_column_sidecar_prefix_fulu(
                column,
                n,
                &header,
                &kzg_commitments_inclusion_proof(body),
            ));
            out.extend_from_slice(&self.cells[column as usize]);
            out.extend_from_slice(&self.commitments);
            out.extend_from_slice(&self.proofs[column as usize]);
            out
        }
    }

    /// The signed envelope's 100B prefix, then the envelope's fixed part.
    pub(in crate::store) const ENVELOPE_PAYLOAD_AT: usize = 100 + ENVELOPE_FIXED;
    const ENVELOPE_FIXED: usize = 80;

    /// `SignedExecutionPayloadEnvelope` of an empty payload: payload offset at
    /// [0..4), requests offset at [4..8), builder_index at [8..16),
    /// beacon_block_root at [16..48).
    fn envelope_bytes(block_root: B256, slot: u64, block_hash: B256) -> Vec<u8> {
        let mut payload = vec![0u8; EXECUTION_PAYLOAD_FIXED_GLOAS];
        payload[372..404].copy_from_slice(&BID_PREV_RANDAO);
        payload[412..420].copy_from_slice(&BID_GAS_LIMIT.to_le_bytes());
        payload[472..504].copy_from_slice(&block_hash);
        for offset_at in [436, 504, 508, 528] {
            payload[offset_at..offset_at + 4]
                .copy_from_slice(&(EXECUTION_PAYLOAD_FIXED_GLOAS as u32).to_le_bytes());
        }
        payload[532..540].copy_from_slice(&slot.to_le_bytes());

        let mut envelope = vec![0u8; ENVELOPE_FIXED];
        envelope[0..4].copy_from_slice(&(ENVELOPE_FIXED as u32).to_le_bytes());
        envelope[4..8].copy_from_slice(&((ENVELOPE_FIXED + payload.len()) as u32).to_le_bytes());
        envelope[8..16].copy_from_slice(&BID_BUILDER_INDEX.to_le_bytes());
        envelope[16..48].copy_from_slice(&block_root);
        envelope.extend_from_slice(&payload);
        envelope.extend_from_slice(&EMPTY_EXECUTION_REQUESTS);

        let mut signed = vec![0u8; 100];
        signed[0..4].copy_from_slice(&100u32.to_le_bytes());
        signed.extend_from_slice(&envelope);
        signed
    }

    pub(in crate::store) fn envelope_for(block_root: B256) -> Vec<u8> {
        envelope_bytes(block_root, 0, BID_BLOCK_HASH)
    }

    /// An envelope whose block hash covers its payload, and that hash.
    pub(in crate::store) fn hashed_envelope(block_root: B256, slot: u64) -> (Vec<u8>, B256) {
        let unhashed = envelope_bytes(block_root, slot, [0; 32]);
        let block_hash = envelope_block_hash(&unhashed).unwrap();
        (envelope_bytes(block_root, slot, block_hash), block_hash)
    }

    /// Producer + reader pair turning bytes into acquired `TRead`s. Declared
    /// reader-after-producer so parked reads (which dereference the reader on
    /// release) drop first.
    pub(in crate::store) struct Tc {
        producer: silver_common::TProducer,
        consumer: silver_common::test_util::TestReader,
    }

    impl Tc {
        pub(in crate::store) fn new(name: &'static str, size: usize) -> Self {
            let producer = TCache::producer(silver_common::TCacheId::NetworkProcessing, size);
            let consumer = silver_common::test_util::TestReader::single(
                producer.cache_ref(),
                name,
                silver_common::TReadMode::Sliding,
            )
            .unwrap();
            Self { producer, consumer }
        }

        pub(in crate::store) fn tread(&mut self, bytes: &[u8]) -> TRead {
            let mut res = self.producer.reserve(bytes.len(), true).unwrap();
            res.write_all(bytes).unwrap();
            res.flush().unwrap();
            let handle = res.read();
            self.consumer.acquire(handle)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        fixtures::{BID_BLOCK_HASH, GLOAS_FORK_SLOT, block_bytes, gloas_block_bytes},
        *,
    };

    /// A builder that never revealed its payload left no envelope and no
    /// columns behind. The child's bid builds on the last revealed payload, so
    /// it is what says which. Without a child the payload is taken as revealed.
    #[test]
    fn withheld_payload_needs_neither_envelope_nor_columns() {
        let commitments = [0x11u8; 48];
        let facts = PayloadFacts::at_slot(
            &gloas_block_bytes(GLOAS_FORK_SLOT, &commitments),
            GLOAS_FORK_SLOT,
            &fixtures::spec(),
        );
        assert_eq!(facts.payload_hash, BID_BLOCK_HASH);
        assert_eq!(facts.has_blobs, Some(true));

        let revealed = Needs { columns: true, envelope: true };
        let withheld = Needs { columns: false, envelope: false };
        assert_eq!(facts.needs(true, Some(BID_BLOCK_HASH)), revealed, "the child builds on it");
        assert_eq!(facts.needs(true, Some([0xFF; 32])), withheld, "the child builds past it");
        assert_eq!(facts.needs(true, None), revealed, "no child to ask");

        let fulu = PayloadFacts::at_slot(&block_bytes(1, [0; 32]), 1, &fixtures::spec());
        assert!(!fulu.needs(false, None).envelope, "no envelopes before the fork");
    }
}

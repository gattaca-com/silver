use std::{
    collections::{VecDeque, hash_map::Entry},
    io::Error,
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};

use flux_disk::{DiskConfig, DiskIo};
use flux_profiler::timed;
use fxhash::{FxHashMap, FxHashSet};
use silver_beacon_state_data::{SLOTS_PER_EPOCH, SpecConfig};
use silver_common::{
    BeaconApiResponse, BlockLookup, CustodyChange, Enr, P2pSend, P2pStreamId, PayloadResolution,
    PeerConnectionId, PeerEvent, RpcOutbound, RpcRequestInbound, RpcResponse, RpcResponseOutbound,
    ServedBlock, SyncUpdate, TCacheRead, TRead,
    merkle::B256,
    routes,
    rpc_rate_limit::{RPC_ERR_RATE_LIMITED, RPC_RATE_LIMITED_MSG},
    ssz_view::{
        BeaconBlocksByRangeRequestView, BeaconBlocksByRootRequestView,
        DataColumnSidecarsByRangeRequestView, DataColumnsByRootIdentifierView,
        DataColumnsByRootRequestView, ExecutionPayloadEnvelopesByRangeRequestView,
        ExecutionPayloadEnvelopesByRootRequestView, MAX_REQUEST_BLOCKS_DENEB,
    },
    typed,
};

use crate::{StorageCounters, tile::IoEvent};

mod backfill;
mod block_index;
mod checkpoint;
mod coverage;
mod file_reader;
mod file_writer;
mod finalized;
mod history;
mod io;
mod remover;
mod unfinalized;

use backfill::{BlockFacts, PayloadFacts, VerifiedColumns};
use block_index::Record;
use checkpoint::CheckpointWriter;
pub use checkpoint::latest_local_checkpoint;
use coverage::Block;
use file_reader::FileReader;
use file_writer::FileWriter;
use finalized::Finalized;
use history::History;
use remover::DirectoryRemover;
use unfinalized::{PayloadKey, UnfinalizedBlocks, UnfinalizedColumns, UnfinalizedEnvelopes};

/// `DataColumnSidecarsByRange` is bounded by
/// `count * NUMBER_OF_COLUMNS <= MAX_REQUEST_DATA_COLUMN_SIDECARS`
/// (16384), i.e. `count <= MAX_REQUEST_BLOCKS_DENEB`.
const MAX_REQUEST_BLOCKS: u64 = MAX_REQUEST_BLOCKS_DENEB as u64;

const GENESIS_SLOT: u64 = 0;

/// Cap on concurrent in-flight read requests. Past this, a new request is
/// answered with a rate-limited error — sheds load under a peer flood and
/// bounds the count of unit-bearing `query_queue` entries (each entry's
/// `units` is already capped by the range limits above).
const MAX_INFLIGHT_QUERIES: usize = 256;

/// Per-peer share of `MAX_INFLIGHT_QUERIES`, so one peer cannot hold the whole
/// queue and starve the rest.
const MAX_INFLIGHT_QUERIES_PER_PEER: usize = 8;

/// Slots per on-disk group directory (`slot & !(SLOTS_PER_DIR - 1)`).
/// 128 keeps per-directory file counts (~128 slots × (block + columns))
/// manageable for the startup index scan.
const SLOTS_PER_DIR: u64 = 128;

const PEERS_DIR: &str = "peers";

/// Kernel workers creating files in one directory contend: per stored
/// column, 4 workers cost ~2× the CPU of a sync write, 2 ~1.25×, 1 about the
/// same. Two, so a checkpoint fsync never holds the only one.
const IO_WORKERS: u32 = 2;

const ALL_PAYLOADS: [Payload; 3] = [Payload::Block, Payload::Column, Payload::Envelope];

#[derive(Clone, Copy, Debug)]
pub(super) enum Payload {
    Block,
    Column,
    Envelope,
}

impl Payload {
    fn finalized_dir_name(self) -> &'static str {
        match self {
            Payload::Block => UnfinalizedBlocks::FINALIZED_DIR,
            Payload::Column => UnfinalizedColumns::FINALIZED_DIR,
            Payload::Envelope => UnfinalizedEnvelopes::FINALIZED_DIR,
        }
    }

    fn unfinalized_dir_name(self) -> &'static str {
        match self {
            Payload::Block => UnfinalizedBlocks::UNFINALIZED_DIR,
            Payload::Column => UnfinalizedColumns::UNFINALIZED_DIR,
            Payload::Envelope => UnfinalizedEnvelopes::UNFINALIZED_DIR,
        }
    }

    fn slots_retained(self, spec: &SpecConfig, epoch: u64) -> u64 {
        match self {
            Payload::Block | Payload::Envelope => {
                spec.min_epochs_for_block_requests(epoch) * SLOTS_PER_EPOCH
            }
            Payload::Column => spec.min_epochs_for_data_column_sidecars_requests * SLOTS_PER_EPOCH,
        }
    }

    fn record_written(self) {
        match self {
            Payload::Block => StorageCounters::UnfinalizedBlocksWritten.inc(),
            Payload::Column => StorageCounters::UnfinalizedColumnsWritten.inc(),
            Payload::Envelope => {}
        }
    }

    fn record_promoted(self) {
        match self {
            Payload::Block => StorageCounters::BlocksPromoted.inc(),
            Payload::Column => StorageCounters::ColumnsPromoted.inc(),
            Payload::Envelope => {}
        }
    }

    fn record_pruned(self) {
        match self {
            Payload::Block => StorageCounters::BlocksPruned.inc(),
            Payload::Column => StorageCounters::ColumnsPruned.inc(),
            Payload::Envelope => {}
        }
    }
}

pub(super) struct ReplayEntry {
    pub(super) slot: u64,
    pub(super) block: PathBuf,
    pub(super) columns_on_disk: bool,
    pub(super) envelope: Option<PathBuf>,
}

#[derive(Debug)]
enum PendingWrite {
    Column {
        slot: u64,
        column: u64,
        custody_set_complete: bool,
        ssz: TRead,
    },
    /// New unfinalized payload → `<unfinalized dir>/<key>.ssz`.
    WriteUnfinalized {
        slot: u64,
        key: PayloadKey,
        ssz: TRead,
    },
    /// Backfilled payload envelope → the flat slot store.
    BackfillEnvelope {
        slot: u64,
        ssz: TRead,
    },
    PromoteColumn {
        slot: u64,
        block_root: B256,
        column: u64,
    },
    PromoteEnvelope {
        slot: u64,
        block_root: B256,
    },
    PromoteBlock {
        block: Block,
    },
    /// Orphaned fork below finality: unlink the unfinalized file.
    Prune {
        slot: u64,
        key: PayloadKey,
    },
    TruncateHistory {
        payload: Payload,
        finalized_slot: u64,
    },
    BackfillBlock {
        block: Block,
        ssz: TRead,
    },
    PersistPeer {
        enr: Enr,
    },
    LoadPeers,
    /// Encoded records for `dir`'s index file, appended in one write: a torn
    /// append misaligns every fixed-width record after it when retried.
    IndexBlock {
        dir: PathBuf,
        records: Vec<u8>,
    },
    /// The encoded coverage at `version`, into the staged file.
    Coverage {
        version: u64,
        bytes: Vec<u8>,
    },
    /// The fully written staged file, renamed over the live one.
    CommitCoverage {
        version: u64,
    },
}

impl PendingWrite {
    /// Truncation removes groups that earlier writes may still be filling.
    fn waits_for_earlier_writes(&self) -> bool {
        matches!(self, PendingWrite::TruncateHistory { .. })
    }

    /// The slot whose finalized file this write moves into place.
    fn promoted_slot(&self) -> Option<u64> {
        match self {
            PendingWrite::PromoteBlock { block } => Some(block.facts.slot),
            PendingWrite::PromoteColumn { slot, .. } |
            PendingWrite::PromoteEnvelope { slot, .. } => Some(*slot),
            _ => None,
        }
    }

    /// Finalized history from peers, which can arrive after its slot fell
    /// below retention.
    fn backfilled(&self) -> Option<(Payload, u64)> {
        match self {
            PendingWrite::Column { slot, .. } => Some((Payload::Column, *slot)),
            PendingWrite::BackfillEnvelope { slot, .. } => Some((Payload::Envelope, *slot)),
            PendingWrite::BackfillBlock { block, .. } => Some((Payload::Block, block.facts.slot)),
            _ => None,
        }
    }

    fn lands(&self) -> bool {
        match self {
            PendingWrite::Column { .. } |
            PendingWrite::PromoteColumn { .. } |
            PendingWrite::PromoteEnvelope { .. } |
            PendingWrite::PromoteBlock { .. } |
            PendingWrite::BackfillBlock { .. } |
            PendingWrite::BackfillEnvelope { .. } => true,
            PendingWrite::WriteUnfinalized { .. } |
            PendingWrite::Prune { .. } |
            PendingWrite::TruncateHistory { .. } |
            PendingWrite::PersistPeer { .. } |
            PendingWrite::LoadPeers |
            PendingWrite::IndexBlock { .. } |
            PendingWrite::Coverage { .. } |
            PendingWrite::CommitCoverage { .. } => false,
        }
    }
}

/// The coverage is mid-change while writes that land are queued or in
/// flight, so nothing is published or linked from it until `landing` is
/// zero. A write counts from its push until it lands. Index appends do not
/// land: nothing waits for them.
#[derive(Default)]
struct WriteQueue {
    queue: VecDeque<PendingWrite>,
    landing: usize,
    // Per slot, promotions pushed and not yet landed: its finalized files
    // are not all in place.
    promoting: FxHashMap<u64, u32>,
}

impl WriteQueue {
    fn push_back(&mut self, write: PendingWrite) {
        self.landing += usize::from(write.lands());
        if let Some(slot) = write.promoted_slot() {
            *self.promoting.entry(slot).or_default() += 1;
        }
        self.queue.push_back(write);
    }

    /// Joins a burst of landed blocks into the append already queued last.
    fn push_index_record(&mut self, dir: PathBuf, record: Record) {
        if let Some(PendingWrite::IndexBlock { dir: queued, records }) = self.queue.back_mut() &&
            *queued == dir
        {
            records.extend_from_slice(&record.encode());
            return;
        }
        self.push_back(PendingWrite::IndexBlock { dir, records: record.encode().to_vec() });
    }

    fn insert(&mut self, index: usize, write: PendingWrite) {
        self.queue.insert(index, write);
    }

    fn remove(&mut self, index: usize) -> Option<PendingWrite> {
        self.queue.remove(index)
    }

    fn landed(&mut self, write: &PendingWrite) {
        self.landing -= usize::from(write.lands());
        if let Some(slot) = write.promoted_slot() &&
            let Entry::Occupied(mut pending) = self.promoting.entry(slot)
        {
            *pending.get_mut() -= 1;
            if *pending.get() == 0 {
                pending.remove();
            }
        }
    }

    fn promoting(&self, slot: u64) -> bool {
        self.promoting.contains_key(&slot)
    }

    fn landing(&self) -> usize {
        self.landing
    }

    fn len(&self) -> usize {
        self.queue.len()
    }

    fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
}

/// One file read for a query. The unit's resolution (canonical
/// vs flat store) is decided up-front in `rpc_request`.
#[derive(Clone, Copy, Debug)]
enum QueryUnit {
    Block { slot: u64 },
    UnfinalizedBlock { slot: u64, parent_root: [u8; 32], block_root: [u8; 32] },
    Column { slot: u64, column: u64, check_block_on_miss: bool },
    CheckColumnCommitments { slot: u64 },
    UnfinalizedColumn { slot: u64, block_root: [u8; 32], column: u64 },
    Envelope { slot: u64 },
    UnfinalizedEnvelope { slot: u64, block_root: [u8; 32] },
}

impl QueryUnit {
    fn slot(&self) -> u64 {
        match self {
            QueryUnit::Block { slot } |
            QueryUnit::UnfinalizedBlock { slot, .. } |
            QueryUnit::CheckColumnCommitments { slot } |
            QueryUnit::Column { slot, .. } |
            QueryUnit::UnfinalizedColumn { slot, .. } |
            QueryUnit::Envelope { slot } |
            QueryUnit::UnfinalizedEnvelope { slot, .. } => *slot,
        }
    }

    fn is_envelope(&self) -> bool {
        matches!(self, QueryUnit::Envelope { .. } | QueryUnit::UnfinalizedEnvelope { .. })
    }

    fn is_finalized(&self) -> bool {
        matches!(
            self,
            QueryUnit::Block { .. } |
                QueryUnit::Column { .. } |
                QueryUnit::CheckColumnCommitments { .. } |
                QueryUnit::Envelope { .. }
        )
    }
}

#[derive(Clone, Copy, Debug)]
struct BlockLookupResult {
    file: QueryUnit,
    root: B256,
    canonical: bool,
}

#[derive(Clone, Copy, Debug)]
enum RequestSource {
    Peer(P2pStreamId),
    Api { request_id: u64, root: [u8; 32], canonical: bool },
}

/// An in-flight read request: the requester and the ordered chunks still to
/// serve for it. `file_io` serves one unit per turn then rotates the
/// request to the back of `query_queue` (head-of-line fairness across
/// streams), emitting `Complete` once `units` drains.
#[derive(Debug)]
struct PendingQuery {
    source: RequestSource,
    units: VecDeque<QueryUnit>,
    received_at: Instant,
    first_chunk_at: Option<Instant>,
    units_total: u32,
    units_sent: u32,
    /// Refused at admission: no units, finishes with a rate-limited error.
    rate_limited: bool,
}

impl PendingQuery {
    fn new(source: RequestSource, units: VecDeque<QueryUnit>) -> Self {
        Self {
            source,
            received_at: Instant::now(),
            first_chunk_at: None,
            units_total: units.len() as u32,
            units_sent: 0,
            units,
            rate_limited: false,
        }
    }

    fn rate_limited(source: RequestSource) -> Self {
        Self { rate_limited: true, ..Self::new(source, VecDeque::new()) }
    }

    fn is_from(&self, peer: PeerConnectionId) -> bool {
        matches!(self.source, RequestSource::Peer(stream) if stream.peer() == peer)
    }

    fn deliver(
        &mut self,
        unit: &QueryUnit,
        ssz: TCacheRead,
        fork_digest: [u8; 4],
        emit: &mut impl FnMut(IoEvent),
    ) -> bool {
        match self.source {
            RequestSource::Peer(stream_id) => {
                let ssz = typed::Read::produced(ssz);
                let response = match unit {
                    QueryUnit::CheckColumnCommitments { .. } => unreachable!("internal block read"),
                    QueryUnit::Block { .. } | QueryUnit::UnfinalizedBlock { .. } => {
                        RpcResponse::BeaconBlock { fork_digest, ssz }
                    }
                    QueryUnit::Column { .. } | QueryUnit::UnfinalizedColumn { .. } => {
                        RpcResponse::DataColumnSidecar { fork_digest, ssz }
                    }
                    QueryUnit::Envelope { .. } | QueryUnit::UnfinalizedEnvelope { .. } => {
                        RpcResponse::ExecutionPayloadEnvelope { fork_digest, ssz }
                    }
                };
                emit(IoEvent::P2pSend(P2pSend::Rpc(RpcOutbound::Response(RpcResponseOutbound {
                    stream_id,
                    response,
                }))));
                self.units_sent += 1;
                self.first_chunk_at.get_or_insert_with(Instant::now);
                true
            }
            RequestSource::Api { request_id, root, canonical } => {
                let block = Some(ServedBlock {
                    slot: unit.slot(),
                    root,
                    finalized: matches!(unit, QueryUnit::Block { .. } | QueryUnit::Envelope { .. }),
                    canonical,
                    ssz: Some(ssz),
                });
                emit(IoEvent::ApiResponse(BeaconApiResponse::Block { request_id, block }));
                false
            }
        }
    }

    fn finish(&self, missing: bool, emit: &mut impl FnMut(IoEvent)) {
        match self.source {
            RequestSource::Peer(stream_id) => {
                let response = if self.rate_limited {
                    let mut msg = [0u8; 256];
                    msg[..RPC_RATE_LIMITED_MSG.len()].copy_from_slice(RPC_RATE_LIMITED_MSG);
                    RpcResponse::Error {
                        error: RPC_ERR_RATE_LIMITED,
                        msg,
                        len: RPC_RATE_LIMITED_MSG.len(),
                    }
                } else if missing {
                    let error = "resource unavailable".as_bytes();
                    let mut msg = [0u8; 256];
                    msg[..error.len()].copy_from_slice(error);
                    RpcResponse::Error { error: 3, msg, len: error.len() }
                } else {
                    RpcResponse::Complete
                };
                emit(IoEvent::P2pSend(P2pSend::Rpc(RpcOutbound::Response(RpcResponseOutbound {
                    stream_id,
                    response,
                }))));
                emit(IoEvent::PeerEvent(PeerEvent::RpcServeOutcome {
                    p2p_peer: stream_id.peer(),
                    protocol: stream_id.protocol(),
                    units_total: self.units_total,
                    units_sent: self.units_sent,
                    missing,
                    first_chunk_ms: self
                        .first_chunk_at
                        .map(|t| t.duration_since(self.received_at).as_millis() as u64)
                        .unwrap_or(0),
                    elapsed_ms: self.received_at.elapsed().as_millis() as u64,
                }));
            }
            RequestSource::Api { request_id, .. } => {
                emit(IoEvent::ApiResponse(BeaconApiResponse::Block { request_id, block: None }));
            }
        }
    }
}

fn disk_ring() -> Result<DiskIo, Error> {
    let mut disk = DiskIo::new(DiskConfig::default())?;
    disk.limit_io_workers(IO_WORKERS, 0)?;
    Ok(disk)
}

/// Truncation removes whole slot groups, so the group holding `earliest_slot`
/// stays and everything below it goes.
pub(super) fn first_retained_slot(earliest_slot: u64) -> u64 {
    earliest_slot - earliest_slot % SLOTS_PER_DIR
}

pub(super) fn slot_dir(store_dir: &str, payload: Payload, slot: u64) -> PathBuf {
    let group_dir = slot & !(SLOTS_PER_DIR - 1);
    Path::new(store_dir).join(payload.finalized_dir_name()).join(group_dir.to_string())
}

pub(super) fn block_path(store_dir: &str, slot: u64) -> PathBuf {
    slot_dir(store_dir, Payload::Block, slot).join(format!("{slot}_block.ssz"))
}

pub(super) fn column_path(store_dir: &str, slot: u64, column: u64) -> PathBuf {
    slot_dir(store_dir, Payload::Column, slot).join(format!("{slot}_{column}.ssz"))
}

pub(super) fn envelope_path(store_dir: &str, slot: u64) -> PathBuf {
    slot_dir(store_dir, Payload::Envelope, slot).join(format!("{slot}_envelope.ssz"))
}

#[derive(Clone, Copy, Default)]
pub(super) struct Head {
    pub(super) slot: u64,
    pub(super) wall_slot: Option<u64>,
    pub(super) root: B256,
    pub(super) payload_full: bool,
    pub(super) finalized_slot: u64,
    pub(super) finalized_root: B256,
}

/// Unified blocks and data columns disk store.
pub(super) struct Store {
    spec: Arc<SpecConfig>,
    store_dir: String,
    finalized: Finalized,

    unfinalized: UnfinalizedBlocks,
    unfinalized_columns: UnfinalizedColumns,
    unfinalized_envelopes: UnfinalizedEnvelopes,
    // Latest fork-choice head + finalization watermark from Status.
    head: Head,
    sync_target: SyncUpdate,
    history: History,
    // Slot of the newest finalized-state checkpoint committed to disk.
    last_persisted_finalized_slot: u64,
    // In-flight streamed checkpoint, advanced one chunk or commit stage per
    // `file_io` turn.
    checkpoint: Option<CheckpointWriter>,
    remover: DirectoryRemover,
    // Per payload, the history floor already handed to `remover`.
    history_floors: [Option<u64>; ALL_PAYLOADS.len()],

    write_queue: WriteQueue,
    writer: FileWriter<PendingWrite>,
    coverage_bytes: Vec<u8>,
    coverage_retry_at: Option<Instant>,
    // Group directories known to exist, so each is created once.
    known_dirs: FxHashSet<PathBuf>,
    query_queue: VecDeque<PendingQuery>,
    reader: FileReader<(PendingQuery, QueryUnit)>,
}

impl Store {
    pub(super) fn grow_custody(&mut self, from_slot: u64, columns: u128) {
        self.finalized.grow_custody(from_slot, columns);
    }

    pub(super) fn load(
        store_dir: String,
        spec: Arc<SpecConfig>,
        custody: CustodyChange,
    ) -> Result<Self, Error> {
        // Try to create dirs if they do not exist.
        if !std::fs::exists(&store_dir)? {
            silver_log::info!(store_dir, "create data store");
            std::fs::create_dir_all(&store_dir)?;
        }

        for payload in ALL_PAYLOADS {
            ensure_dir(&store_dir, payload.finalized_dir_name())?;
        }
        ensure_dir(&store_dir, PEERS_DIR)?;
        let finalized = Finalized::load(&store_dir, custody, &spec)?;

        let unfinalized = UnfinalizedBlocks::load(&store_dir, &spec)?;
        let unfinalized_columns = UnfinalizedColumns::load(&store_dir)?;
        let unfinalized_envelopes = UnfinalizedEnvelopes::load(&store_dir)?;

        // Finalized-state checkpoints: drop incomplete dirs, prune to the
        // newest N, and anchor `last_persisted` at the newest committed slot.
        let last_persisted_finalized_slot = checkpoint::init_checkpoints_dir(&store_dir)?;
        let remover = DirectoryRemover::new(&store_dir)?;
        let writer = FileWriter::new(&store_dir)?;

        Ok(Self {
            history: History::new(spec.clone()),
            spec,
            store_dir,
            finalized,
            unfinalized,
            unfinalized_columns,
            unfinalized_envelopes,
            head: Head::default(),
            sync_target: SyncUpdate::default(),
            last_persisted_finalized_slot,
            checkpoint: None,
            remover,
            history_floors: [None; ALL_PAYLOADS.len()],
            write_queue: Default::default(),
            writer,
            coverage_bytes: Vec::new(),
            coverage_retry_at: None,
            known_dirs: FxHashSet::default(),
            query_queue: Default::default(),
            reader: FileReader::new()?,
        })
    }

    pub(super) fn add_data_column(
        &mut self,
        block_root: [u8; 32],
        column_index: u64,
        sidecar_ssz: TRead,
        slot: u64,
        complete: bool,
    ) {
        if slot <= self.head.finalized_slot {
            // Finalized history (backfill): flat store keyed by slot.
            self.write_queue.push_back(PendingWrite::Column {
                slot,
                column: column_index,
                custody_set_complete: complete,
                ssz: sidecar_ssz,
            });
        } else {
            // Unfinalized: keyed by owning block_root, promoted/pruned with
            // the block. The caller (tile) has already validated the sidecar.
            if self.unfinalized_columns.record(block_root, slot, column_index) {
                self.write_queue.push_back(PendingWrite::WriteUnfinalized {
                    slot,
                    key: PayloadKey::Column { block_root, column: column_index },
                    ssz: sidecar_ssz,
                });
            }
        }
    }

    pub(super) fn is_envelope_owed(&self, block_root: &[u8; 32], slot: u64) -> bool {
        slot > self.head.finalized_slot && self.unfinalized_envelopes.slot_of(block_root).is_none()
    }

    pub(super) fn add_envelope(&mut self, block_root: [u8; 32], envelope_ssz: TRead) {
        let slot = match self.unfinalized.get(&block_root) {
            Some((slot, _)) => slot,
            None => match self.finalized.slot_of(&block_root) {
                Some(slot) => slot,
                None => {
                    silver_log::debug!(
                        block_root = hex::encode(block_root),
                        "envelope for unknown block; dropping"
                    );
                    return;
                }
            },
        };
        if slot <= self.head.finalized_slot {
            return;
        }

        if self.unfinalized_envelopes.insert(block_root, slot) {
            self.write_queue.push_back(PendingWrite::WriteUnfinalized {
                slot,
                key: PayloadKey::Envelope { block_root },
                ssz: envelope_ssz,
            });
        }
    }

    #[timed]
    pub(super) fn add_block(
        &mut self,
        block_root: [u8; 32],
        block_ssz: TRead,
        slot: u64,
        parent_root: [u8; 32],
    ) {
        // Guard (not a canonicity decision): at/below finality the chain is
        // settled — finalized blocks already live in the flat store and
        // anything else is an orphan. Dedup repeats. Canonicity is resolved
        // by the head walk at query time and by finalization promotion.
        if slot <= self.head.finalized_slot || self.has_block(&block_root) {
            return;
        }
        let facts = match block_ssz.buffer() {
            Ok((buffer, _)) => PayloadFacts::at_slot(buffer, slot, &self.spec),
            _ => PayloadFacts::default(),
        };
        self.unfinalized.insert(block_root, slot, parent_root, facts);
        self.write_queue.push_back(PendingWrite::WriteUnfinalized {
            slot,
            key: PayloadKey::Block { parent_root, block_root },
            ssz: block_ssz,
        });
    }

    pub(super) fn backfill_block(&mut self, ssz: TRead) {
        self.history.backfill_block(
            ssz,
            self.head,
            &self.finalized,
            &self.unfinalized,
            &mut self.write_queue,
        );
    }

    pub(super) fn backfill_envelope(&mut self, signed: TRead, emit: &mut impl FnMut(IoEvent)) {
        self.history.backfill_envelope(signed, &self.finalized, &mut self.write_queue, emit);
    }

    pub(super) fn backfill_data_column(
        &mut self,
        sidecar: TRead,
        peer: PeerConnectionId,
        now: Instant,
        emit: &mut impl FnMut(IoEvent),
    ) {
        let verified = self.history.backfill_data_column(sidecar, peer, now, &self.finalized, emit);
        if let Some(VerifiedColumns { slot, sidecars }) = verified {
            let last = sidecars.len().saturating_sub(1);
            for (i, parked) in sidecars.into_iter().enumerate() {
                self.write_queue.push_back(PendingWrite::Column {
                    slot,
                    column: parked.column_index,
                    custody_set_complete: i == last,
                    ssz: parked.ssz,
                });
            }
        }
    }

    pub(super) fn sync_update(&mut self, sync_update: SyncUpdate) {
        self.sync_target = sync_update;
    }

    pub(super) fn set_wall_slot(&mut self, slot: u64) {
        self.head.wall_slot = Some(slot);
    }

    /// Update fork-choice head and finalization watermark from a Status. On a
    /// finalization advance, promote the finalized chain (blocks and their
    /// columns) to the flat store and prune orphaned forks.
    pub(super) fn update_head(
        &mut self,
        head_slot: u64,
        head_root: [u8; 32],
        head_payload: PayloadResolution,
        finalized_slot: u64,
        finalized_root: [u8; 32],
    ) {
        self.head.slot = head_slot;
        self.head.root = head_root;
        self.head.payload_full = head_payload == PayloadResolution::Full;
        silver_log::debug!(head_slot, head_root = hex::encode(head_root), "storage head update");

        if finalized_slot <= self.head.finalized_slot {
            return;
        }

        self.head.finalized_slot = finalized_slot;
        self.head.finalized_root = finalized_root;

        // Promote the finalized chain: walk ancestors of `finalized_root`
        // through the tree, moving each block and its columns to the flat
        // store. `remove` strips the promoted chain from `unfinalized`, so the
        // prune pass below sees only orphaned forks.
        //
        // The in-memory maps update here but the on-disk rename runs later in
        // `file_io`. A by-root/by-range query for a just-finalized root that
        // was queued (as an `Unfinalized*` read) before this point reads the
        // now-renamed unfinalized path → Missing → serves nothing for one loop;
        // the requester re-requests and the next pass serves it from the flat
        // store. We deliberately do NOT fall back to the flat slot path on
        // Missing: a pruned orphan's by-root query would then read the
        // canonical block's file and serve the wrong block's data under that
        // root. Missing-skip keeps the fork-correctness guarantee intact.
        let mut root = finalized_root;
        let mut child_payload =
            self.unfinalized.child_payload_parent(head_slot, head_root, &finalized_root);
        while let Some((slot, parent_root, payload)) = self.unfinalized.remove(&root) {
            self.finalized.index(root, slot);
            let facts = BlockFacts { slot, block_root: root, parent_root, payload };
            let needs = facts.needs(&self.spec, child_payload);
            let block = Block::new(facts, needs, finalized_slot, finalized_root);
            self.write_queue.push_back(PendingWrite::PromoteBlock { block });
            self.unfinalized_columns.promote(root, &mut self.write_queue);
            if needs.envelope {
                self.unfinalized_envelopes.promote(root, &mut self.write_queue);
            }
            child_payload = Some(payload.parent_payload_hash);
            root = parent_root;
        }

        self.unfinalized.prune_below(finalized_slot, &mut self.write_queue);
        self.unfinalized_columns.prune_below(finalized_slot, &mut self.write_queue);
        self.unfinalized_envelopes.prune_below(finalized_slot, &mut self.write_queue);

        for payload in ALL_PAYLOADS {
            self.write_queue.push_back(PendingWrite::TruncateHistory { payload, finalized_slot });
        }
    }

    /// BS-accepted block, any fork: every `PersistBlock` lands in
    /// `unfinalized` (or the block index once promoted), so membership here is
    /// "validated", independent of the current head chain.
    pub(super) fn has_block(&self, root: &[u8; 32]) -> bool {
        self.unfinalized.contains(root) || self.finalized.contains(root)
    }

    pub(super) fn store_dir(&self) -> &str {
        &self.store_dir
    }

    pub(super) fn finalized_envelope(&self, slot: u64) -> Option<PathBuf> {
        (slot >= self.spec.gloas_fork_slot())
            .then(|| envelope_path(&self.store_dir, slot))
            .filter(|path| path.exists())
    }

    pub(super) fn replay_entries(&self) -> Vec<ReplayEntry> {
        let checkpoint_slot = self.last_persisted_finalized_slot;
        let mut entries = Vec::with_capacity(self.unfinalized.len());
        for (block_root, slot, parent_root) in self.unfinalized.iter() {
            if slot > checkpoint_slot {
                let block = self.unfinalized_dir(Payload::Block).join(io::unfinalized_name(
                    slot,
                    &parent_root,
                    block_root,
                ));
                let envelope = self.unfinalized_envelopes.slot_of(block_root).map(|slot| {
                    self.unfinalized_dir(Payload::Envelope)
                        .join(io::unfinalized_envelope_name(slot, block_root))
                });

                entries.push(ReplayEntry {
                    slot,
                    block,
                    columns_on_disk: self
                        .unfinalized_columns
                        .has_full_custody(block_root, self.finalized.custody().at(slot)),
                    envelope,
                });
            }
        }
        for slot in self.finalized.slots() {
            if slot > checkpoint_slot {
                let block = block_path(&self.store_dir, slot);

                let envelope = self.finalized_envelope(slot);
                entries.push(ReplayEntry { slot, block, columns_on_disk: true, envelope });
            }
        }
        entries
    }

    pub(super) fn cancel_peer_queries(&mut self, peer: PeerConnectionId) {
        self.query_queue.retain(|query| !query.is_from(peer));
        self.reader.cancel_where(|(query, _)| query.is_from(peer));
    }

    #[timed]
    pub(super) fn rpc_request(
        &mut self,
        rpc_consumer: &mut typed::Reader<routes::Backfill>,
        request: RpcRequestInbound,
    ) {
        let stream_id = request.stream_id;
        // Shed load past the in-flight caps: the refused entry has no units and
        // drains straight to a rate-limited error. A `Complete` would read as
        // "nothing stored" and get us penalised.
        let peer = stream_id.peer();
        // Cancelled reads keep a disk slot until completion and have no query tag.
        let mut total = self.query_queue.len();
        let mut of_peer = self.query_queue.iter().filter(|q| q.is_from(peer)).count();
        for (query, _) in self.reader.tags() {
            total += 1;
            of_peer += usize::from(query.is_from(peer));
        }
        if of_peer >= MAX_INFLIGHT_QUERIES_PER_PEER || total >= MAX_INFLIGHT_QUERIES {
            silver_log::warn!(?stream_id, of_peer, "queries at capacity");
            self.query_queue.push_back(PendingQuery::rate_limited(RequestSource::Peer(stream_id)));
            return;
        }

        // Resolve each requested chunk to a `QueryUnit` up-front (canonical vs
        // flat decided against the head snapshot). `file_io` then serves them
        // one at a time, interleaved fairly with other requests.

        let mut units = VecDeque::new();
        match request.request {
            silver_common::RpcRequest::DataColumnsByRange { ssz, len } => {
                if DataColumnSidecarsByRangeRequestView::check_size(&ssz[..len]) {
                    let start = DataColumnSidecarsByRangeRequestView::start_slot(&ssz[..len]);
                    let count = DataColumnSidecarsByRangeRequestView::count(&ssz[..len])
                        .min(MAX_REQUEST_BLOCKS);
                    let end = start.saturating_add(count);
                    let mut columns: Vec<u64> =
                        DataColumnSidecarsByRangeRequestView::columns(&ssz[..len])
                            .chunks_exact(8)
                            .map(|chunk| u64::from_le_bytes(chunk.try_into().unwrap()))
                            .collect();
                    // Each slot serves its columns in ascending index order, once
                    // each, whatever order and repeats the request lists.
                    columns.sort_unstable();
                    columns.dedup();

                    silver_log::debug!(?stream_id, start, count, "storage query");

                    // `(slot, column)` order per fulu p2p-interface: outer slot,
                    // inner column.
                    self.resolve_canonical_range(start, end, |slot, canonical| {
                        if let Some((_, root)) = canonical &&
                            self.unfinalized.has_blobs(&root) == Some(false)
                        {
                            return;
                        }
                        for &column in &columns {
                            units.push_back(match canonical {
                                Some((_parent_root, block_root)) => {
                                    QueryUnit::UnfinalizedColumn { slot, block_root, column }
                                }
                                None => {
                                    QueryUnit::Column { slot, column, check_block_on_miss: true }
                                }
                            });
                        }
                    });
                }
            }
            silver_common::RpcRequest::DataColumnsByRoot(read) => {
                with_root_request(
                    rpc_consumer,
                    read,
                    DataColumnsByRootRequestView::check_size,
                    |buf| {
                        let ids = DataColumnsByRootRequestView::count(buf);
                        silver_log::info!(?stream_id, ids, len = buf.len(), "storage query");

                        for i in 0..ids {
                            let id = DataColumnsByRootRequestView::identifier(buf, i);
                            let root = DataColumnsByRootIdentifierView::block_root(id);
                            let request_columns = DataColumnsByRootIdentifierView::columns(id)
                                .chunks_exact(8)
                                .map(|chunk| u64::from_le_bytes(chunk.try_into().unwrap()));

                            // Serve a specific block's columns regardless of
                            // canonicity: unfinalized (by block_root) first,
                            // else the finalized flat store.
                            if let Some(slot) = self.unfinalized_columns.slot_of(root) {
                                for column in request_columns {
                                    units.push_back(QueryUnit::UnfinalizedColumn {
                                        slot,
                                        block_root: *root,
                                        column,
                                    });
                                }
                            } else if let Some(slot) = self.finalized.slot_of(root) {
                                for column in request_columns {
                                    units.push_back(QueryUnit::Column {
                                        slot,
                                        column,
                                        check_block_on_miss: false,
                                    });
                                }
                            }
                        }
                    },
                );
            }
            silver_common::RpcRequest::BlocksByRange(req_bytes) => {
                let start = BeaconBlocksByRangeRequestView::start_slot(&req_bytes);
                let count =
                    BeaconBlocksByRangeRequestView::count(&req_bytes).min(MAX_REQUEST_BLOCKS);
                let end = start.saturating_add(count);

                silver_log::info!(?stream_id, start, count, "storage query");

                self.resolve_canonical_range(start, end, |slot, canonical| {
                    units.push_back(match canonical {
                        Some((parent_root, block_root)) => {
                            QueryUnit::UnfinalizedBlock { slot, parent_root, block_root }
                        }
                        None => QueryUnit::Block { slot },
                    });
                });
            }
            silver_common::RpcRequest::BlockByRoot(read) => {
                with_root_request(
                    rpc_consumer,
                    read,
                    BeaconBlocksByRootRequestView::check_size,
                    |buf| {
                        let count = BeaconBlocksByRootRequestView::count(buf);

                        silver_log::info!(?stream_id, count, len = buf.len(), "storage query");

                        for i in 0..count {
                            let root = BeaconBlocksByRootRequestView::root(buf, i);
                            match self.block_file(root) {
                                Some(unit) => units.push_back(unit),
                                None => silver_log::warn!(
                                    block_root = hex::encode(root),
                                    "BlockByRoot - root not found"
                                ),
                            }
                        }
                    },
                );
            }
            silver_common::RpcRequest::ExecutionPayloadEnvelopesByRange(ssz) => {
                let start = ExecutionPayloadEnvelopesByRangeRequestView::start_slot(&ssz);
                let count = ExecutionPayloadEnvelopesByRangeRequestView::count(&ssz)
                    .min(MAX_REQUEST_BLOCKS);
                let end = start.saturating_add(count);
                let canonical =
                    self.unfinalized.canonical_payloads_in_range(&self.head, start, end);
                for slot in start..end {
                    units.push_back(match canonical.get(&slot) {
                        Some(&block_root) => QueryUnit::UnfinalizedEnvelope { slot, block_root },
                        None if slot <= self.head.finalized_slot => QueryUnit::Envelope { slot },
                        None => continue,
                    });
                }
            }
            silver_common::RpcRequest::ExecutionPayloadEnvelopesByRoot(read) => {
                with_root_request(
                    rpc_consumer,
                    read,
                    ExecutionPayloadEnvelopesByRootRequestView::check_size,
                    |buf| {
                        let count = ExecutionPayloadEnvelopesByRootRequestView::count(buf);
                        for i in 0..count {
                            let root = ExecutionPayloadEnvelopesByRootRequestView::root(buf, i);
                            units.extend(self.envelope_file(root));
                        }
                    },
                );
            }
            // Unhandled request kind: no response (matches prior behaviour).
            _ => return,
        }
        self.query_queue.push_back(PendingQuery::new(RequestSource::Peer(stream_id), units));
    }

    pub(super) fn queue_block_request(&mut self, request_id: u64, lookup: BlockLookup) {
        let located = self.lookup(lookup);
        let (root, canonical) = located.map_or(([0u8; 32], false), |l| (l.root, l.canonical));
        let source = RequestSource::Api { request_id, root, canonical };
        let units = located.map(|l| l.file).into_iter().collect();
        self.query_queue.push_back(PendingQuery::new(source, units));
    }

    pub(super) fn queue_envelope_request(&mut self, request_id: u64, lookup: BlockLookup) {
        let located = self.lookup(lookup);
        let (root, canonical) = located.map_or(([0u8; 32], false), |l| (l.root, l.canonical));
        let source = RequestSource::Api { request_id, root, canonical };
        let units = located.and_then(|l| self.envelope_file(&l.root)).into_iter().collect();
        self.query_queue.push_back(PendingQuery::new(source, units));
    }

    /// A block's envelope regardless of canonicity: unfinalized by block root
    /// first, else the finalized flat store.
    fn envelope_file(&self, block_root: &[u8; 32]) -> Option<QueryUnit> {
        if let Some(slot) = self.unfinalized_envelopes.slot_of(block_root) {
            return Some(QueryUnit::UnfinalizedEnvelope { slot, block_root: *block_root });
        }
        self.finalized.slot_of(block_root).map(|slot| QueryUnit::Envelope { slot })
    }

    pub(super) fn block_facts(&self, lookup: BlockLookup) -> Option<ServedBlock> {
        let BlockLookupResult { file, root, canonical } = self.lookup(lookup)?;
        Some(ServedBlock {
            slot: file.slot(),
            root,
            finalized: matches!(file, QueryUnit::Block { .. }),
            canonical,
            ssz: None,
        })
    }

    fn lookup(&self, lookup: BlockLookup) -> Option<BlockLookupResult> {
        match lookup {
            BlockLookup::Root(root) => {
                let file = self.block_file(&root)?;
                let canonical = match file {
                    QueryUnit::UnfinalizedBlock { slot, block_root, .. } => {
                        self.on_head_chain(slot, &block_root)
                    }
                    _ => true,
                };
                Some(BlockLookupResult { file, root, canonical })
            }
            BlockLookup::Slot(slot) if slot <= self.head.finalized_slot => {
                let root = self.finalized.root_at(slot)?;
                Some(BlockLookupResult { file: QueryUnit::Block { slot }, root, canonical: true })
            }
            BlockLookup::Slot(slot) => {
                let (parent_root, block_root) = *self
                    .unfinalized
                    .canonical_chain_in_range(self.head.root, self.head.slot, slot, slot + 1)
                    .get(&slot)?;
                let file = QueryUnit::UnfinalizedBlock { slot, parent_root, block_root };
                Some(BlockLookupResult { file, root: block_root, canonical: true })
            }
        }
    }

    fn on_head_chain(&self, slot: u64, root: &[u8; 32]) -> bool {
        self.unfinalized
            .canonical_chain_in_range(self.head.root, self.head.slot, slot, slot + 1)
            .get(&slot)
            .is_some_and(|(_, canonical)| canonical == root)
    }

    /// Any block held by root regardless of canonicity: the unfinalized fork
    /// tree first, then the finalized flat store.
    fn block_file(&self, root: &[u8; 32]) -> Option<QueryUnit> {
        if let Some((slot, parent_root)) = self.unfinalized.get(root) {
            return Some(QueryUnit::UnfinalizedBlock { slot, parent_root, block_root: *root });
        }
        self.finalized.slot_of(root).map(|slot| QueryUnit::Block { slot })
    }

    fn resolve_canonical_range(
        &self,
        start: u64,
        end: u64,
        mut push: impl FnMut(u64, Option<([u8; 32], [u8; 32])>),
    ) {
        let canonical =
            self.unfinalized.canonical_chain_in_range(self.head.root, self.head.slot, start, end);
        for slot in start..end {
            match canonical.get(&slot) {
                Some(&roots) => push(slot, Some(roots)),
                None if slot == GENESIS_SLOT => {}
                None if slot <= self.head.finalized_slot && !self.finalized.skipped(slot) => {
                    push(slot, None)
                }
                // Skipped, or above the head.
                None => {}
            }
        }
    }

    pub(super) fn persist_peer(&mut self, enr: Enr) {
        self.write_queue.push_back(PendingWrite::PersistPeer { enr });
    }

    pub(super) fn load_peers(&mut self) {
        self.write_queue.push_back(PendingWrite::LoadPeers);
    }

    #[cfg(test)]
    fn finalized_slot_dir(&self, payload: Payload, slot: u64) -> PathBuf {
        slot_dir(&self.store_dir, payload, slot)
    }

    fn unfinalized_dir(&self, payload: Payload) -> PathBuf {
        Path::new(&self.store_dir).join(payload.unfinalized_dir_name())
    }

    fn peers_dir(&self) -> PathBuf {
        Path::new(&self.store_dir).join(PEERS_DIR)
    }
}

/// Join `name` under `store_dir` and ensure the directory exists.
fn ensure_dir(store_dir: &str, name: &str) -> Result<PathBuf, Error> {
    let dir = Path::new(store_dir).join(name);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn with_root_request(
    rpc_consumer: &mut typed::Reader<routes::Backfill>,
    read: typed::Read<routes::NetworkProcessing>,
    check_size: fn(&[u8]) -> bool,
    resolve: impl FnOnce(&[u8]),
) {
    let read = rpc_consumer.acquire(read);
    if let Ok((buf, _)) = read.buffer() &&
        check_size(buf)
    {
        resolve(buf);
    } else {
        // Fall through with no units: the caller still enqueues the query,
        // so the peer gets an immediate bare `Complete`, not a hung stream.
        silver_log::warn!("root request buffer not resolved!");
    }
}

#[cfg(test)]
fn test_spec(gloas_fork_epoch: u64) -> Arc<SpecConfig> {
    Arc::new(SpecConfig { gloas_fork_epoch, ..SpecConfig::mainnet() })
}

#[cfg(test)]
mod tests;

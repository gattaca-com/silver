use std::{
    iter,
    sync::Arc,
    time::{Duration, Instant},
};

use flux::{
    spine::{SpineAdapter, SpineProducers},
    tile::Tile,
};
use flux_profiler::timed;
use silver_beacon_state_data::{B256, BeaconStateReader, SLOTS_PER_EPOCH, SpecConfig};
#[cfg(feature = "ef_tests")]
use silver_common::TCacheRead;
use silver_common::{
    BeaconStateEvent, BlockStage, ColumnOrigin, DataColumnsEvent, DataKind, EngineResp, ForkName,
    GossipKind, GossipTopic, LockedProposal, Nanos, NewGossipMsg, Origin, P2pStreamId, PeerEvent,
    Pending, RequestId, RpcInbound, RpcOffence, RpcResponse, RpcSeverity, SilverSpine,
    SilverSpineProducers, SszCache, StreamProtocol, SyncNeed, SyncUpdate, TCacheError,
    TCacheProducer, TCacheTable, TProducer, Unblocked, block_root,
    cell_store::{
        CellStoreConfig, CellStoreEvent, CellValidationOutcome, CommitmentContext, ContextData,
        RetentionEvent, StoreError,
    },
    column_util::{self as util, KzgScratch},
    routes,
    ssz_view::{BYTES_PER_KZG_COMMITMENT, SignedBeaconBlockView, StatusView},
    ticker::SlotTicker,
    typed,
};

use crate::{
    BlockRoot, DataColumnCounters,
    availability::ColumnTracker,
    batch::{self, GossipSidecarFrame, KzgBatch, PendingKzg},
    el_blobs::ElBlobFetcher,
    sync::SyncStatus,
    validate::{
        ColumnOutcome, ColumnSource, ColumnValidator, GossipSource, PendingColumn, Sidecar,
    },
};

pub(crate) mod cell_handler;
mod pending_columns;
mod proposal;

use cell_handler::CellHandler;
use pending_columns::PendingColumns;
use proposal::ProposedBlocks;

/// Only `Batched` sidecars can end up forwarded / republished on gossip
/// (their relay fires at flush if KZG passes): `Parked` and `Ignored` cover
/// spec-IGNORE cases (dup, post-wall, parent pending, buffered) whose sidecars
/// must not be relayed and whose senders are not culpable. A parked one counts
/// as received.
enum ColumnDisposition {
    Batched,
    Parked,
    Ignored,
    Rejected { block_root: BlockRoot, slot: u64, column: Option<u64> },
}

type BlockPin = typed::Pin<routes::PersistCaches, routes::Columns>;

pub struct DataColumnsTile {
    spec: Arc<SpecConfig>,

    validator: ColumnValidator,
    ban_slot: u64,
    banned: fxhash::FxHashSet<(u64, silver_common::PeerConnectionId)>,
    // Sidecars past every per-sidecar check, KZG-verified together at the
    // end of the pass.
    kzg_batch: KzgBatch,

    tracker: ColumnTracker,
    pending_columns: PendingColumns,

    sync_state: SyncStatus,

    el_fetcher: ElBlobFetcher,

    kzg_scratch: KzgScratch,

    cells: Option<CellHandler>,

    proposed: ProposedBlocks,

    // Last: acquired reads held by pending columns point into them. Persisted
    // reads are long-lived, so they track their own tails.
    reader: typed::Reader<routes::Columns>,
    persist_reader: typed::Reader<routes::ColumnBlocks>,
}

impl DataColumnsTile {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tcaches: TCacheTable,
        beacon_state: BeaconStateReader,
        custody_group_columns: u128,
        spec: Arc<SpecConfig>,
        ticker: SlotTicker,
        proposed_columns: TProducer,
    ) -> Self {
        let epoch_duration =
            Duration::from_millis(spec.slot_duration_ms()) * SLOTS_PER_EPOCH as u32;
        Self {
            ban_slot: ticker.current_slot(),
            banned: Default::default(),
            validator: ColumnValidator::new(beacon_state, spec.clone(), epoch_duration, ticker),
            spec,
            kzg_batch: KzgBatch::new(),
            tracker: ColumnTracker::new(custody_group_columns, epoch_duration),
            pending_columns: PendingColumns::new(epoch_duration),
            sync_state: SyncStatus::default(),
            el_fetcher: ElBlobFetcher::new(epoch_duration),
            kzg_scratch: KzgScratch::default(),
            cells: None,
            proposed: ProposedBlocks::new(proposed_columns),
            reader: typed::Reader::new(tcaches),
            persist_reader: typed::Reader::new(tcaches),
        }
    }

    pub fn with_data_columns_cache(
        mut self,
        config: CellStoreConfig,
        custody: u128,
        slot: u64,
        slot_start: Instant,
    ) -> Result<Self, StoreError> {
        self.cells =
            Some(CellHandler::new(config, custody, *self.reader.table(), slot, slot_start)?);
        Ok(self)
    }

    fn grow_custody(&mut self, from_slot: u64, columns: u128) {
        self.tracker.grow_custody(from_slot, columns);
        if let Some(cells) = &mut self.cells {
            cells.grow_custody(from_slot, columns);
        }
    }

    pub fn open_tcaches(&mut self) -> Result<(), TCacheError> {
        self.reader.open()?;
        let blocks = GossipKind::BeaconBlock.queue_bit();
        let sidecars = GossipKind::DataColumnSidecar.queue_bit();
        self.reader.split_queues::<routes::ControlProcessing>(None, blocks | sidecars);
        self.reader.split_queues::<routes::ControlGossip>(None, sidecars);
        self.reader.split_queues::<routes::BoundaryProcessing>(
            Some(silver_common::TileId::Control),
            blocks,
        );
        self.persist_reader.open()?;
        if let Some(cells) = &mut self.cells {
            cells.open_tcaches()?;
        }
        Ok(())
    }

    #[timed]
    fn beacon_block(
        &mut self,
        stream_id: P2pStreamId,
        block: BlockPin,
        producers: &mut SilverSpineProducers,
    ) -> Option<(B256, bool)> {
        let buffer = match block.buffer() {
            Ok((buffer, _)) => buffer,
            Err(e) => {
                silver_log::error!(?e, ?stream_id, "failed to read beacon block cache buffer");
                return None;
            }
        };

        if !SignedBeaconBlockView::check_size(buffer) {
            silver_log::debug!(?stream_id, "malformed block");
            return None;
        }
        let slot = SignedBeaconBlockView::slot(buffer);
        if slot <= self.sync_state.data_availability_floor() || self.validator.block_in_future(slot)
        {
            return None;
        }
        let fork = self.spec.body_fork_at_slot(slot);
        let Some(commitments) = SignedBeaconBlockView::blob_kzg_commitments(buffer, fork) else {
            silver_log::debug!(slot, ?stream_id, "malformed commitment list");
            return None;
        };
        let is_gloas = fork.since_gloas();
        let has_columns = !commitments.is_empty();

        silver_log::info!(slot, has_columns, "beacon block recv");

        let block_root = block_root(buffer, fork);

        if !has_columns {
            // recorded once the beacon state accepts the block
            return None;
        }

        if is_gloas {
            self.gloas_context(block_root, slot, producers);
        } else if self.sync_state.is_synced() &&
            let Some(domain) = self.validator.domain_at(slot)
        {
            self.el_fetcher.cache_fulu_block(buffer, block_root, domain);
            if self.validator.is_validated(&block_root) {
                self.fulu_block_context(block_root, producers);
            }
        }

        // Custody columns only — silver floors cgc at SAMPLES_PER_SLOT, so the
        // custody set IS the sample set; no beyond-custody sampling needed.
        let to_request = self.tracker.not_received(&block_root, slot);
        if to_request == 0 {
            return Some((block_root, is_gloas));
        }

        silver_log::trace!(
            block = hex::encode(block_root),
            ?stream_id,
            "data columns by root request: {to_request:b}"
        );

        producers.produce(SyncNeed::Lookup {
            root: block_root,
            slot,
            kind: DataKind::Columns,
            columns: to_request,
        });
        Some((block_root, is_gloas))
    }

    /// Children's sidecars validate against a staged block. Its custody
    /// columns not received, lost ones included, are chased even when the
    /// block never passed through this tile.
    fn note_staged_block(
        &mut self,
        block_root: BlockRoot,
        slot: u64,
        producers: &mut SilverSpineProducers,
    ) {
        self.validator.note_validated(block_root, slot);
        self.gloas_context(block_root, slot, producers);
        self.fulu_block_context(block_root, producers);
        self.release_pending_columns(block_root, producers);
        let to_request = self.tracker.not_received(&block_root, slot);
        if to_request != 0 {
            producers.produce(SyncNeed::missing_columns(block_root, slot, to_request));
        }
    }

    #[timed]
    fn data_columns(
        &mut self,
        column: PendingColumn,
        frame: Option<GossipSidecarFrame>,
        producers: &mut SilverSpineProducers,
    ) -> ColumnDisposition {
        let validated = match column.sidecar.as_ref().buffer() {
            Ok((buf, _)) => {
                // RPC and legacy EL output can satisfy custody without providing
                // sendable backing in the data-columns cache.
                let verify_held = matches!(column.sidecar, Sidecar::Retained(_)) &&
                    self.cells.as_ref().is_some_and(|cells| cells.needs_full_validation(buf));
                self.validator.validate(
                    &column,
                    buf,
                    &self.sync_state,
                    &mut self.tracker,
                    verify_held,
                )
            }
            Err(e) => {
                silver_log::error!(
                    ?e,
                    stream_id = ?column.source.stream_id,
                    "failed to read data column sidecar buffer"
                );
                return ColumnDisposition::Ignored;
            }
        };
        let Some((outcome, is_gloas)) = validated else {
            return ColumnDisposition::Ignored;
        };
        self.handle_column(outcome, column, is_gloas, frame, producers)
    }

    fn handle_column(
        &mut self,
        outcome: ColumnOutcome,
        column: PendingColumn,
        is_gloas: bool,
        frame: Option<GossipSidecarFrame>,
        producers: &mut SilverSpineProducers,
    ) -> ColumnDisposition {
        let stream_id = column.source.stream_id;
        let fetched = ColumnOrigin::from_protocol(stream_id.protocol()) != ColumnOrigin::Gossip;
        match outcome {
            ColumnOutcome::Skip => ColumnDisposition::Ignored,
            ColumnOutcome::AlreadyHeld { block_root, slot } => {
                if fetched {
                    self.tracker.reannounce_custody(block_root, slot, producers);
                }
                ColumnDisposition::Ignored
            }
            ColumnOutcome::Reject { block_root, slot, column } => {
                ColumnDisposition::Rejected { block_root, slot, column }
            }
            ColumnOutcome::Buffer { block_root, column_index, slot } => {
                if !self.pending_columns.park(block_root, block_root, column_index, column) {
                    if fetched {
                        self.tracker.report_again(block_root, slot, column_index);
                    }
                    return ColumnDisposition::Ignored;
                }
                silver_log::debug!(?stream_id, "gloas column before block — buffering");
                if self.validator.is_validated(&block_root) {
                    DataColumnCounters::PendingColumnsUncommitted.inc();
                    return ColumnDisposition::Ignored;
                }
                self.tracker.receive(block_root, slot, 1u128 << column_index, fetched);
                ColumnDisposition::Parked
            }
            ColumnOutcome::AwaitParent { parent_root, block_root, column_index, slot } => {
                debug_assert!(!self.validator.is_validated(&parent_root));
                if !self.pending_columns.park(parent_root, block_root, column_index, column) {
                    if fetched {
                        self.tracker.report_again(block_root, slot, column_index);
                    }
                    return ColumnDisposition::Ignored;
                }
                silver_log::info!(?stream_id, "column parent pending — buffering");
                self.tracker.receive(block_root, slot, 1u128 << column_index, fetched);
                ColumnDisposition::Parked
            }
            ColumnOutcome::Record { block_root, column_index, slot, relay_eligible } => {
                if relay_eligible && !is_gloas {
                    self.fulu_context(&column, block_root, slot, producers);
                }
                let queued = self.kzg_batch.push(PendingKzg {
                    sidecar: column.sidecar,
                    domain: column.source.domain.or_else(|| self.validator.domain_at(slot)),
                    context_eligible: relay_eligible,
                    stream_id: column.source.stream_id,
                    gossip: column.source.gossip,
                    recv_ts: column.source.recv_ts,
                    block_root,
                    column_index,
                    slot,
                    is_gloas,
                    frame: if relay_eligible { frame } else { None },
                });
                if !queued {
                    return ColumnDisposition::Ignored;
                }
                self.tracker.receive(block_root, slot, 1u128 << column_index, true);
                ColumnDisposition::Batched
            }
        }
    }

    fn fulu_context(
        &mut self,
        column: &PendingColumn,
        block_root: BlockRoot,
        slot: u64,
        producers: &SilverSpineProducers,
    ) {
        let Some(domain) = column.source.domain.or_else(|| self.validator.domain_at(slot)) else {
            return
        };
        let Ok((bytes, _)) = column.sidecar.as_ref().buffer() else { return };
        let Some(data) = ContextData::from_fulu_sidecar(bytes) else { return };
        let context = CommitmentContext {
            block_root,
            slot,
            format: ForkName::Fulu,
            blob_count: data.commitments().len() / BYTES_PER_KZG_COMMITMENT,
        };
        if self.sync_state.is_synced() {
            self.el_fetcher.try_fetch(
                context,
                domain,
                data,
                self.tracker.to_request(&block_root, slot),
                producers,
            );
        }
        if matches!(column.sidecar, Sidecar::Retained(_)) &&
            let Some(cells) = &mut self.cells
        {
            cells.admit_current_context(context, domain, data, producers);
        }
    }

    fn gloas_context(
        &mut self,
        block_root: BlockRoot,
        slot: u64,
        producers: &SilverSpineProducers,
    ) {
        let Some(commitments) = self.validator.gloas_commitments(&block_root) else { return };
        let Some(domain) = self.validator.domain_at(slot) else { return };
        let context = CommitmentContext {
            block_root,
            slot,
            format: domain.format(),
            blob_count: commitments.len() / BYTES_PER_KZG_COMMITMENT,
        };
        let data = ContextData::Gloas { commitments };
        if let Some(cells) = &mut self.cells {
            cells.admit_current_context(context, domain, data, producers);
        }
        if self.sync_state.is_synced() && slot > self.sync_state.data_availability_floor() {
            self.el_fetcher.try_fetch(
                context,
                domain,
                data,
                self.tracker.to_request(&block_root, slot),
                producers,
            );
        }
    }

    fn fulu_block_context(&mut self, root: BlockRoot, producers: &SilverSpineProducers) {
        if !self.sync_state.is_synced() {
            return;
        }
        let Some((context, domain, data)) = self.el_fetcher.approve_block(
            root,
            &self.validator,
            &self.sync_state,
            &mut self.tracker,
            producers,
        ) else {
            return
        };
        let Some(cells) = &mut self.cells else { return };
        if cells.store().context(&root).is_some() {
            return;
        }
        cells.admit_current_context(context, domain, data, producers);
    }

    /// Re-validated rejects from buffered columns are not penalized — the
    /// disposition is dropped, matching the pre-batch behaviour.
    #[timed]
    fn release_pending_columns(
        &mut self,
        blocker: BlockRoot,
        producers: &mut SilverSpineProducers,
    ) {
        let mut released = self.pending_columns.unblock(&blocker);
        for unblocked in &mut released {
            let meta = match unblocked {
                Unblocked::Ready(Pending { read, meta }) => {
                    let column = PendingColumn { sidecar: read, source: meta.source };
                    let disposition = self.data_columns(column, None, producers);
                    if matches!(disposition, ColumnDisposition::Batched | ColumnDisposition::Parked)
                    {
                        continue;
                    }
                    meta
                }
                Unblocked::Lost(meta) => {
                    DataColumnCounters::PendingColumnsLapped.inc();
                    meta
                }
            };
            if !self.kzg_batch.holds(&meta.block_root, meta.column_index) {
                self.tracker.forget(meta.block_root, meta.column_index);
            }
        }
        self.pending_columns.recycle(released);
    }

    fn record_validated_column(&mut self, p: PendingKzg, producers: &mut SilverSpineProducers) {
        let PendingKzg { sidecar, stream_id, recv_ts, block_root, column_index, slot, .. } = p;
        if self.tracker.holds(&block_root, column_index) {
            return;
        }
        self.tracker.record_and_notify(block_root, slot, 1u128 << column_index, recv_ts, producers);

        let origin = ColumnOrigin::from_protocol(stream_id.protocol());
        let ssz = sidecar.to_read();
        producers.produce_with_ingestion(
            DataColumnsEvent::Validated { block_root, column_index, slot, origin, ssz },
            recv_ts,
        );
        if self.tracker.is_custody(slot, column_index) {
            producers.produce_with_ingestion(
                DataColumnsEvent::Persist {
                    ssz: silver_common::PersistColumn::Validated(ssz),
                    origin,
                    domain: p.domain,
                    block_root,
                    column_index,
                    slot,
                },
                recv_ts,
            );
            if stream_id.protocol() == StreamProtocol::DataColumnSidecarsByRange {
                producers.produce(PeerEvent::ColumnRangeAnswered { stream_id });
            }
        }
    }

    /// Arrival validates nothing, so no held sidecar is released here.
    #[timed]
    fn handle_beacon_block(
        &mut self,
        t_read: BlockPin,
        stream_id: P2pStreamId,
        producers: &mut SilverSpineProducers,
    ) {
        match t_read.buffer() {
            Ok((buf, _)) if SignedBeaconBlockView::check_size(buf) => {}
            Ok((buf, _)) => {
                silver_log::warn!(?stream_id, len = buf.len(), "malformed beacon block");
                return;
            }
            Err(e) => {
                silver_log::error!(?e, ?stream_id, "failed to read beacon block cache buffer");
                return;
            }
        }
        self.beacon_block(stream_id, t_read, producers);
    }

    #[timed]
    fn gossip_sidecar(
        &mut self,
        custody_group: u64,
        gossip: NewGossipMsg,
        producers: &mut SilverSpineProducers,
    ) {
        silver_log::debug!(custody_group, "data column sidecar over gossip");
        if self.banned.contains(&(custody_group, gossip.gossip_peer)) {
            self.discard_sidecar(gossip);
            return;
        }
        // An absent or expired relay copy still permits validation.
        let frame = gossip.protobuf.and_then(|read| self.reader.acquire_if_live_in(read));
        let sidecar = match gossip.ssz_cache {
            SszCache::DataColumns => {
                let Some(cells) = self.cells.as_mut() else { return };
                if gossip.ssz.id() != silver_common::TCacheId::ControlSlot {
                    return;
                }
                let Some(read) = cells.reader.acquire_if_live_in(gossip.ssz) else { return };
                Sidecar::Retained(read)
            }
            SszCache::Gossip => {
                let Some(read) = self.reader.acquire_if_live_in(gossip.ssz) else { return };
                Sidecar::Gossip(read)
            }
            _ => return,
        };
        self.handle_data_column_sidecar(
            PendingColumn {
                sidecar,
                source: ColumnSource {
                    stream_id: gossip.stream_id,
                    domain: Some(gossip.domain),
                    gossip: Some(GossipSource {
                        subnet: custody_group,
                        peer: gossip.gossip_peer,
                        hash: gossip.msg_hash,
                    }),
                    recv_ts: gossip.recv_ts.into(),
                },
            },
            frame,
            producers,
        );
    }

    #[timed]
    fn handle_data_column_sidecar(
        &mut self,
        column: PendingColumn,
        frame: Option<GossipSidecarFrame>,
        producers: &mut SilverSpineProducers,
    ) {
        let source = column.source;
        let disposition = self.data_columns(column, frame, producers);

        if let ColumnDisposition::Rejected { block_root, slot, column } = disposition {
            self.reject_column(
                source.stream_id,
                source.gossip,
                RpcOffence::InvalidColumn,
                producers,
            );
            if let Some(column) = column {
                self.request_column(block_root, slot, column, producers);
            }
        }
    }

    fn request_column(
        &self,
        root: BlockRoot,
        slot: u64,
        column: u64,
        producers: &SilverSpineProducers,
    ) {
        let missing = self.tracker.not_received(&root, slot);
        let columns = 1u128 << column;
        if missing & columns == 0 {
            return;
        }
        match self.validator.validated_slot(&root) {
            Some(verified) if verified != slot => {}
            Some(_) => producers.produce(SyncNeed::missing_columns(root, slot, missing)),
            // An unchecked sidecar can name any root, so it asks for no more
            // than its own column.
            None => {
                producers.produce(SyncNeed::Lookup { root, slot, kind: DataKind::Columns, columns })
            }
        }
    }

    fn discard_sidecar(&mut self, gossip: NewGossipMsg) {
        if gossip.ssz_cache == SszCache::DataColumns {
            if let Some(cells) = &mut self.cells {
                cells.reader.discard(gossip.ssz);
            }
        } else {
            self.reader.discard(gossip.ssz);
        }
        if let Some(frame) = gossip.protobuf {
            self.reader.discard(frame);
        }
    }

    fn advance_bans(&mut self) {
        let slot = self.validator.current_slot();
        if self.ban_slot != slot {
            self.ban_slot = slot;
            self.banned.clear();
        }
    }

    fn reject_column(
        &mut self,
        stream: P2pStreamId,
        gossip: Option<GossipSource>,
        offence: RpcOffence,
        producers: &SilverSpineProducers,
    ) {
        let Some(source) = gossip else {
            producers.produce(PeerEvent::RpcMisbehaviour {
                p2p_peer: stream.peer(),
                severity: RpcSeverity::Fatal,
                offence,
            });
            return;
        };
        self.advance_bans();
        if self.banned.insert((source.subnet, source.peer)) {
            producers.produce(PeerEvent::P2pGossipInvalidMsg {
                p2p_peer: stream.peer(),
                topic: GossipTopic::DataColumnSidecar(source.subnet),
                hash: source.hash,
                rejection: Some(silver_common::GossipRejection {
                    peer: source.peer,
                    slot: self.ban_slot,
                }),
            });
        }
    }

    /// Columns past a block's `Available` edge verify in a second call so the
    /// edge does not wait on them.
    #[timed]
    fn flush_kzg_batch(&mut self, producers: &mut SilverSpineProducers) {
        let mut cells = match self.cells.as_mut() {
            Some(cells) => cells.prepare_cells(Instant::now(), producers),
            None => std::array::from_fn(|_| None),
        };
        let count = if self.kzg_batch.is_empty() {
            0
        } else {
            self.kzg_batch.columns_until_available(&self.tracker)
        };
        if count != 0 || cells.iter().any(Option::is_some) {
            self.verify_kzg_batch(count, &mut cells, producers);
        }
        if !self.kzg_batch.is_empty() {
            self.verify_kzg_batch(self.kzg_batch.pending.len(), &mut cells, producers);
        }
    }

    /// One pairing check over the first `count` queued sidecars; on failure
    /// each re-verifies alone so the reject lands on the culpable peer only.
    fn verify_kzg_batch(
        &mut self,
        count: usize,
        cells: &mut batch::PreparedCells,
        producers: &mut SilverSpineProducers,
    ) {
        DataColumnCounters::KzgBatchesVerified.inc();
        DataColumnCounters::KzgBatchColumns.add(count as u64);

        let all_ok = {
            let validator = &self.validator;
            util::kzg_verify_batch_multi(
                self.kzg_batch.pending[..count]
                    .iter()
                    .filter_map(|p| batch::kzg_entry(p, validator))
                    .chain(
                        cells
                            .iter()
                            .flatten()
                            .filter_map(|p| p.entry(self.cells.as_ref()?.store())),
                    ),
                &mut self.kzg_scratch,
            )
        };

        for pending in cells.iter_mut().filter_map(Option::take) {
            let Some(handler) = &mut self.cells else { continue };
            let Some(entry) = pending.entry(handler.store()) else { continue };
            let valid =
                all_ok || util::kzg_verify_batch_multi(iter::once(entry), &mut self.kzg_scratch);
            handler.resolve_cell(pending, valid, producers);
        }

        // Back to front, so each swap pulls in an element at or past `i`, never
        // one still to be removed.
        for i in (0..count).rev() {
            let p = self.kzg_batch.pending.swap_remove(i);
            if batch::kzg_entry(&p, &self.validator).is_none() {
                silver_log::error!(stream_id = ?p.stream_id, "batched sidecar inputs unavailable at flush");
                self.tracker.forget(p.block_root, p.column_index);
                self.request_column(p.block_root, p.slot, p.column_index, producers);
                continue;
            }
            let valid = all_ok ||
                batch::kzg_entry(&p, &self.validator).is_some_and(|entry| {
                    util::kzg_verify_batch_multi(iter::once(entry), &mut self.kzg_scratch)
                });
            if valid {
                self.resolve_validated(p, producers);
            } else {
                self.resolve_rejected(&p, producers);
            }
        }
    }

    fn resolve_validated(&mut self, mut p: PendingKzg, producers: &mut SilverSpineProducers) {
        if let (Some(protobuf), Some(domain), Some(gossip)) = (p.frame.take(), p.domain, p.gossip) &&
            protobuf.is_live()
        {
            producers.produce(PeerEvent::from(&p));
            producers.produce(PeerEvent::SendGossip {
                originator_stream_id: p.stream_id,
                topic: GossipTopic::DataColumnSidecar(p.column_index),
                domain,
                ssz_cache: if matches!(p.sidecar, Sidecar::Retained(_)) {
                    SszCache::DataColumns
                } else {
                    SszCache::Gossip
                },
                msg_hash: gossip.hash,
                recv_ts: p.recv_ts.into(),
                protobuf: protobuf.to_read().into_untyped(),
                ssz: p.sidecar.descriptor(),
            });
        }
        if let Some(cells) = &mut self.cells {
            cells.retain_validated_column(&p, &self.validator, producers);
        }
        self.record_validated_column(p, producers);
    }

    fn resolve_rejected(&mut self, p: &PendingKzg, producers: &mut SilverSpineProducers) {
        silver_log::warn!(stream_id = ?p.stream_id, "failed to verify sidecar kzg proof");
        DataColumnCounters::KzgBatchRejects.inc();
        self.tracker.forget(p.block_root, p.column_index);
        self.reject_column(p.stream_id, p.gossip, RpcOffence::KzgProof, producers);
        self.request_column(p.block_root, p.slot, p.column_index, producers);
    }
}

/// EF `gossip_validation` verdict for one sidecar.
#[cfg(feature = "ef_tests")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EfVerdict {
    Valid,
    Ignore,
    Reject,
}

#[cfg(feature = "ef_tests")]
use silver_common::{IngestionTime, PeerConnectionId};

/// EF `gossip_validation` harness API: the spine-fed inputs (clock, blocks)
/// set directly, and one sidecar carried through validation and its KZG batch.
#[cfg(feature = "ef_tests")]
impl DataColumnsTile {
    pub fn ef_set_status(&mut self, head_root: B256, finalized_slot: u64) {
        self.sync_state.ef_set(head_root, finalized_slot);
    }

    pub fn ef_tick(&mut self, since_genesis_ms: u64) {
        self.validator.ef_tick(since_genesis_ms);
    }

    /// A block the store holds, as both the gossip block and its persistence
    /// would have delivered it.
    pub fn ef_block(&mut self, ssz: TCacheRead, producers: &mut SilverSpineProducers) {
        let block: BlockPin = self.reader.acquire_in::<routes::PayloadCaches>(ssz).into();
        if let Ok((buf, _)) = block.buffer() {
            let slot = SignedBeaconBlockView::slot(buf);
            let fork = self.spec.body_fork_at_slot(slot);
            let root = block_root(buf, fork);
            self.validator.note_validated(root, slot);
            if fork.since_gloas() &&
                let Some(commitments) = SignedBeaconBlockView::blob_kzg_commitments(buf, fork)
            {
                self.validator.cache_gloas_commitments(root, slot, commitments);
            }
            self.release_pending_columns(root, producers);
        }
        let stream_id =
            P2pStreamId::new(PeerConnectionId::new(0, 0), 0, StreamProtocol::GossipSub, true);
        self.handle_beacon_block(block, stream_id, producers);
    }

    pub fn ef_gossip_sidecar(
        &mut self,
        ssz: TCacheRead,
        subnet: u64,
        producers: &mut SilverSpineProducers,
    ) -> EfVerdict {
        let column = PendingColumn {
            sidecar: Sidecar::Gossip(self.reader.acquire(typed::Read::produced(ssz))),
            source: ColumnSource {
                stream_id: P2pStreamId::new(
                    PeerConnectionId::new(1, 0),
                    1,
                    StreamProtocol::GossipSub,
                    true,
                ),
                domain: None,
                gossip: Some(GossipSource {
                    subnet,
                    peer: PeerConnectionId::new(1, 0),
                    hash: silver_common::MessageId { id: [0; 20] },
                }),
                recv_ts: IngestionTime::now(),
            },
        };
        match self.data_columns(column, None, producers) {
            ColumnDisposition::Rejected { .. } => EfVerdict::Reject,
            ColumnDisposition::Parked | ColumnDisposition::Ignored => EfVerdict::Ignore,
            ColumnDisposition::Batched => {
                let queued = self.kzg_batch.pending.last().expect("batched sidecar is pending");
                let (block_root, column_index) = (queued.block_root, queued.column_index);
                self.flush_kzg_batch(producers);
                if self.tracker.holds(&block_root, column_index) {
                    EfVerdict::Valid
                } else {
                    EfVerdict::Reject
                }
            }
        }
    }
}

impl DataColumnsTile {
    #[timed]
    fn handle_beacon_state_event(
        &mut self,
        event: BeaconStateEvent,
        producers: &mut SilverSpineProducers,
    ) -> Option<[u8; 92]> {
        let mut latest_status_event: Option<[u8; 92]> = None;
        match event {
            BeaconStateEvent::ProposedPayload(proposal) => {
                self.publish_payload_columns(proposal, producers)
            }
            BeaconStateEvent::CustodyChange { columns, from_slot, .. } => {
                self.grow_custody(from_slot, columns)
            }
            BeaconStateEvent::Status { ssz, .. } => {
                let root = *StatusView::head_root(&ssz);
                let slot = StatusView::head_slot(&ssz);
                self.validator.note_validated(root, slot);
                self.gloas_context(root, slot, producers);
                self.fulu_block_context(root, producers);
                // Per-event (not latest-only): BS emits one Status per accepted
                // block, and each newly validated root may unblock buffered
                // children.
                self.release_pending_columns(root, producers);
                latest_status_event = Some(ssz);
            }
            BeaconStateEvent::BlockReceived {
                stage: BlockStage::AwaitData,
                block_root,
                slot,
                ..
            } => {
                self.publish_proposed_columns(&block_root, producers);
                self.note_staged_block(block_root, slot, producers);
            }
            // The `PersistBlock` that follows stages it, after recording a columnless block, so
            // that block starts no chase.
            BeaconStateEvent::BlockReceived {
                stage: BlockStage::Applied | BlockStage::AlreadyKnown,
                block_root,
                ..
            } => self.publish_proposed_columns(&block_root, producers),
            BeaconStateEvent::BlockRejected { block_root, .. } => {
                self.proposed.drop_held(&block_root);
                self.el_fetcher.reject(&block_root);
                self.validator.note_rejected(&block_root);
                self.pending_columns.reject(&block_root);
                if let Some(cells) = &mut self.cells {
                    cells.reject(block_root, producers);
                }
            }
            BeaconStateEvent::PersistBlock { ssz, slot, block_root, .. } => {
                let t_read = self.persist_reader.acquire(ssz);

                match t_read.buffer() {
                    Ok((buf, _)) => {
                        let fork = self.spec.body_fork_at_slot(slot);
                        let Some(commitments) =
                            SignedBeaconBlockView::blob_kzg_commitments(buf, fork)
                        else {
                            silver_log::error!(slot, "malformed persisted commitment list");
                            return latest_status_event;
                        };
                        if commitments.is_empty() {
                            self.tracker.record_columnless(block_root, slot, producers);
                        }

                        if fork.since_gloas() {
                            self.validator.cache_gloas_commitments(block_root, slot, commitments);
                        } else if self.sync_state.is_synced() &&
                            slot > self.sync_state.data_availability_floor() &&
                            let Some(domain) = self.validator.domain_at(slot)
                        {
                            self.el_fetcher.cache_fulu_block(buf, block_root, domain);
                        }
                        self.note_staged_block(block_root, slot, producers);
                    }
                    Err(e) => {
                        silver_log::error!(
                            ?e,
                            seq = t_read.seq(),
                            "persist consumer buffer acquire failed"
                        );
                        producers.produce(SyncNeed::missing_block(block_root, slot));
                    }
                }
            }
            _ => {}
        }
        latest_status_event
    }
}

impl Tile<SilverSpine> for DataColumnsTile {
    fn on_attach(&mut self, adapter: &mut SpineAdapter<SilverSpine>) {
        GossipKind::BeaconBlock.subscribe(adapter);
        GossipKind::DataColumnSidecar.subscribe(adapter);
        adapter.subscribe_broadcast::<SyncUpdate>();
        if self.cells.is_some() {
            adapter.subscribe_broadcast::<RetentionEvent>();
        }
        adapter.subscribe_broadcast::<CellStoreEvent>();
        adapter.subscribe_broadcast::<LockedProposal>();
        adapter.subscribe_broadcast::<RpcInbound>();
        adapter.subscribe_broadcast::<BeaconStateEvent>();
        adapter.subscribe_broadcast::<EngineResp>();
    }

    fn try_init(&mut self, _adapter: &mut SpineAdapter<SilverSpine>) -> bool {
        self.open_tcaches().expect("tcache wiring");
        true
    }

    fn loop_body(&mut self, adapter: &mut SpineAdapter<SilverSpine>) {
        self.advance_bans();
        self.proposed.producer.loop_start();
        self.persist_reader.free();

        adapter.consume(|sync_update: SyncUpdate, _| {
            self.sync_state.set_sync_target(sync_update);
        });

        if let Some(cells) = &mut self.cells {
            cells.advance(Instant::now(), self.sync_state.data_availability_floor());
            adapter.consume(|event: RetentionEvent, _| {
                cells.advance_retention(event);
                self.pending_columns.retain_from(event.retain_from, |meta| {
                    self.tracker.forget(meta.block_root, meta.column_index)
                });
            });
        }

        adapter.consume(|event: CellStoreEvent, producers| {
            if let Some(cells) = &mut self.cells {
                cells.handle_event(event, Instant::now(), producers);
            } else if let CellStoreEvent::Validate(request) = event {
                producers.produce(CellStoreEvent::Validation {
                    request,
                    outcome: CellValidationOutcome::Ignored,
                });
            }
        });

        // Before gossip: the lock emits a proposal ahead of its block's injection.
        adapter.consume(|proposal: LockedProposal, producers| {
            let contents = self.reader.acquire_in::<routes::BoundaryProcessing>(proposal.contents);
            self.hold_proposal_columns(contents, producers);
        });

        let blocks = GossipKind::BeaconBlock.consume(adapter, 1, |gossip, producers| {
            if !self.sync_state.is_synced() {
                self.reader.discard(gossip.ssz);
                return;
            }
            if let Some(block) = self.reader.acquire_if_live_in(gossip.ssz) {
                self.handle_beacon_block(block, gossip.stream_id, producers);
            }
        });
        let sidecars = GossipKind::DataColumnSidecar.consume(adapter, 64, |gossip, producers| {
            let GossipTopic::DataColumnSidecar(group) = gossip.topic else { unreachable!() };
            if self.sync_state.is_synced() {
                self.gossip_sidecar(group, gossip, producers);
            } else {
                self.discard_sidecar(gossip);
            }
        });

        adapter.consume(|rpc: RpcInbound, producers| {
            let RpcInbound::Response(rsp) = rpc else { return };
            let id = RequestId::from(rsp.application_id);
            match rsp.response {
                RpcResponse::BeaconBlock { ssz, .. } if id.is(DataKind::Block, Origin::Live) => {
                    // Beacon State reports the offence for this shared chunk.
                    let Some(block) = rsp.acquire(ssz, &mut self.reader, |_| {}) else { return };
                    let t_read: typed::Pin<routes::PayloadCaches, _> = block.into();
                    self.handle_beacon_block(t_read.into(), rsp.stream_id, producers);
                }
                RpcResponse::DataColumnSidecar { ssz, .. }
                    if id.is(DataKind::Columns, Origin::Live) =>
                {
                    // TODO validate that originating peer has data column index in custody groups
                    silver_log::debug!("data column sidecar over rpc");
                    let Some(column) = rsp.acquire(ssz, &mut self.reader, |e| producers.produce(e)) else {
                        return
                    };
                    let sidecar = Sidecar::Rpc(column);
                    self.handle_data_column_sidecar(
                        PendingColumn { sidecar, source: ColumnSource::rpc(rsp.stream_id) },
                        None,
                        producers,
                    );
                }
                RpcResponse::Error { error, msg, len } if id.is(DataKind::Columns, Origin::Live) => {
                    let err_msg = String::from_utf8_lossy(&msg[..len]).to_string();
                    silver_log::error!(error, err_msg, "rpc error response");
                }
                other => {
                    silver_log::trace!(?other, app_id=rsp.application_id, id=?rsp.stream_id, "ignoring rpc response");
                }
            }
        });

        adapter.consume(|beacon_event: BeaconStateEvent, producers| {
            if let Some(ssz) = self.handle_beacon_state_event(beacon_event, producers) {
                self.sync_state.update(ssz);
                self.validator.prune_finalized(&ssz);
            }
        });

        // Verified before the EL response is read, so `to_request` excludes
        // columns that arrived this iteration and no column is recorded twice.
        if let Some(cells) = &mut self.cells {
            cells.verify_headers(
                &self.validator,
                &self.sync_state,
                &mut self.tracker,
                Instant::now(),
                &adapter.producers,
                |context, domain, data, needed| {
                    if self.sync_state.is_synced() {
                        self.el_fetcher.try_fetch(
                            context,
                            domain,
                            data,
                            needed,
                            &adapter.producers,
                        );
                    }
                },
            );
        }
        if !self.kzg_batch.is_empty() || self.cells.as_ref().is_some_and(CellHandler::has_pending) {
            self.flush_kzg_batch(&mut adapter.producers);
        }

        adapter.consume(|resp: EngineResp, _| {
            if let EngineResp::GetBlobs(r) = resp {
                self.el_fetcher.handle_response(r, &mut self.reader);
            }
        });
        self.el_fetcher.process_responses(
            self.cells.as_mut(),
            &mut self.tracker,
            &self.sync_state,
            &mut adapter.producers,
        );
        if self.cells.as_ref().is_some_and(CellHandler::has_pending) {
            self.flush_kzg_batch(&mut adapter.producers);
        }

        let now = Instant::now();

        self.validator.rotate(now);
        self.tracker.maybe_rotate(now);
        self.pending_columns
            .expire(Nanos::now(), |meta| self.tracker.forget(meta.block_root, meta.column_index));
        if let Some(cells) = &mut self.cells {
            cells.flush_updates(&mut self.tracker, &mut adapter.producers);
        }
        self.tracker.report_waiting(!self.sync_state.is_synced(), &mut adapter.producers);
        self.el_fetcher.rotate(now);
        self.reader.free_except(blocks | sidecars);
        if let Some(cells) = &mut self.cells {
            cells.reader.free_except(sidecars);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{io::Write, path::Path};

    use silver_beacon_state_data::{BeaconState, BeaconStateOwner, BlobParameters, ForkName};
    use silver_common::{
        BlockSource, BlockStage, EngineGetBlobsResp, EngineReq, HeadChange, IngestionTime,
        LOCAL_GOSSIP_STREAM_ID, MessageId, Nanos, P2pStreamId, PayloadResolution, PeerConnectionId,
        RpcResponseInbound, SlotRange, StreamProtocol, TCache, TCacheId, TCacheProducer,
        TCacheRead, TProducer, TReadMode, TileId, block_root_fulu,
        column_util::SidecarIdentity,
        ssz_view::{
            BEACON_BLOCK_BODY_FIXED, BYTES_PER_KZG_PROOF, DATA_COLUMN_SIDECAR_GLOAS_MIN,
            DATA_COLUMN_SIDECAR_MIN, DataColumnSidecarFuluView, NUMBER_OF_COLUMNS,
            SIGNED_BEACON_BLOCK_MIN,
        },
        test_util::{ShmemDir, SynthBlock},
        ticker::MAXIMUM_GOSSIP_CLOCK_DISPARITY,
    };

    use super::*;

    mod publication;

    const PEER_A: PeerConnectionId = PeerConnectionId::new(1, 1);
    const PEER_B: PeerConnectionId = PeerConnectionId::new(2, 1);
    const CUSTODY_COLUMNS: u128 = (1u128 << 3) | (1u128 << 7);

    /// A tile on its own spine, with an injector adapter to read what it
    /// produced. Tcaches are heap-allocated and leaked, so the producers need
    /// not outlive this. Declaration order is drop order: adapters before the
    /// spine, spine before the directory it is mapped in.
    struct Rig {
        inj: SpineAdapter<SilverSpine>,
        conn: SpineAdapter<SilverSpine>,
        tile: DataColumnsTile,
        gossip_p: TProducer,
        frame_p: TProducer,
        state_reader: typed::Reader<routes::BeaconState>,
        rpc_p: TProducer,
        rpc_columns_p: TProducer,
        engine_p: TProducer,
        state_p: TProducer,
        _spine: Box<SilverSpine>,
        _dir: ShmemDir,
    }

    struct Injector;

    impl Tile<SilverSpine> for Injector {
        fn loop_body(&mut self, _: &mut SpineAdapter<SilverSpine>) {}
    }

    impl Rig {
        fn new(custody: u128) -> Self {
            Self::with_spec(custody, SpecConfig::mainnet())
        }

        fn gloas(custody: u128) -> Self {
            Self::with_spec(custody, SpecConfig { gloas_fork_epoch: 0, ..SpecConfig::mainnet() })
        }

        fn with_spec(custody: u128, spec: SpecConfig) -> Self {
            let mut state = BeaconStateOwner::empty_test(0);
            let anchor = state.roll_fresh();
            state.publish_state_id(anchor);
            Self::with_state(custody, state.reader(), spec)
        }

        fn with_state(custody: u128, beacon_state: BeaconStateReader, spec: SpecConfig) -> Self {
            let gossip_p = TCache::producer(TCacheId::ControlProcessing, 1024 * 1024);
            let frame_p = TCache::producer(TCacheId::ControlGossip, 1024 * 1024);
            let rpc_p = TCache::producer(TCacheId::NetworkProcessing, 1024 * 1024);
            let rpc_columns_p = TCache::producer(TCacheId::RpcColumns, 1024 * 1024);
            let engine_p = TCache::producer(TCacheId::BoundaryProcessing, 1024 * 1024);
            let state_p = TCache::producer(TCacheId::BeaconStateHandoff, 1024 * 1024);
            let ticker = SlotTicker::new(0, &spec, Duration::from_secs(4));

            let mut tile = DataColumnsTile::new(
                TCacheTable::from_iter(
                    [&gossip_p, &frame_p, &rpc_p, &rpc_columns_p, &engine_p, &state_p]
                        .map(|p| p.cache_ref()),
                ),
                beacon_state,
                custody,
                Arc::new(spec),
                ticker,
                TCache::producer(TCacheId::ProposedColumns, 1 << 20),
            );
            tile.open_tcaches().unwrap();
            let mut state_reader = typed::Reader::new(*tile.reader.table());
            state_reader
                .dynamic()
                .open_forwarder(
                    TileId::BeaconState,
                    TCacheId::ControlProcessing,
                    TReadMode::Sliding,
                )
                .unwrap();

            let dir = ShmemDir::new().unwrap();
            let mut spine = Box::new(SilverSpine::new_with_base_dir(dir.path(), None));
            let conn = SpineAdapter::connect_tile(&tile, &mut spine);
            let mut inj = SpineAdapter::connect_tile(&Injector, &mut spine);
            // Cursors snap on their first consume, so prime them while empty.
            inj.consume(|_: DataColumnsEvent, _| {});
            inj.consume(|_: SyncNeed, _| {});
            inj.consume(|_: EngineReq, _| {});
            inj.consume(|_: PeerEvent, _| {});
            inj.consume(|_: CellStoreEvent, _| {});
            Self {
                inj,
                conn,
                tile,
                gossip_p,
                frame_p,
                state_reader,
                rpc_p,
                rpc_columns_p,
                engine_p,
                state_p,
                _spine: spine,
                _dir: dir,
            }
        }

        fn turn(&mut self) {
            self.tile.loop_body(&mut self.conn);
        }

        fn engine_blobs(&mut self, block_root: BlockRoot, slot: u64, frame: &[u8]) {
            let data = tcache_write(&mut self.engine_p, frame);
            self.inj.produce(EngineResp::GetBlobs(EngineGetBlobsResp {
                block_root,
                slot,
                blobs_present: 1,
                data: Some(data),
            }));
        }

        fn follow(&mut self, head_root: BlockRoot) {
            self.tile.sync_state.set_sync_target(SyncUpdate::Following);
            let mut ssz = status_ssz(0);
            ssz[44..76].copy_from_slice(&head_root);
            self.tile.sync_state.update(ssz);
        }

        /// The protobuf placeholder cannot decode as a sidecar, exposing relays
        /// that substitute its handle for SSZ.
        fn gossip_sidecar(&mut self, index: u64, bytes: &[u8]) {
            let ssz = tcache_write(&mut self.gossip_p, bytes);
            let protobuf = tcache_write(&mut self.frame_p, b"encoded frame");
            let recv_ts = Nanos::now();
            let mut id = [0u8; 20];
            id.copy_from_slice(&bytes[..20]);
            let gossip = NewGossipMsg {
                gossip_peer: PEER_A,
                stream_id: P2pStreamId::new(PEER_A, 0, StreamProtocol::GossipSub, true),
                topic: GossipTopic::DataColumnSidecar(index),
                domain: self
                    .tile
                    .validator
                    .domain_at(SidecarIdentity::of(bytes).unwrap().slot)
                    .unwrap(),
                ssz_cache: SszCache::Gossip,
                msg_hash: MessageId { id },
                recv_ts,
                ssz,
                protobuf: Some(protobuf),
                validation: silver_common::BroadcastValidation::Gossip,
            };
            self.tile.gossip_sidecar(index, gossip, &mut self.conn.producers);
        }

        fn rpc_pin(&mut self, bytes: &[u8]) -> Sidecar {
            let ssz = tcache_write(&mut self.rpc_columns_p, bytes);
            Sidecar::Rpc(self.tile.reader.acquire(typed::Read::produced(ssz)))
        }

        fn rpc_sidecar(&mut self, bytes: &[u8]) {
            let sidecar = self.rpc_pin(bytes);
            let stream_id =
                P2pStreamId::new(PEER_A, 0, StreamProtocol::DataColumnSidecarsByRange, true);
            self.tile.handle_data_column_sidecar(
                PendingColumn { sidecar, source: ColumnSource::rpc(stream_id) },
                None,
                &mut self.conn.producers,
            );
        }

        fn block_pin(&mut self, protocol: StreamProtocol, bytes: &[u8]) -> BlockPin {
            let producer = if protocol.is_gossip() { &mut self.gossip_p } else { &mut self.rpc_p };
            let ssz = tcache_write(producer, bytes);
            self.tile.reader.acquire_in::<routes::PersistCaches>(ssz)
        }

        fn local_block(&mut self, bytes: &[u8]) {
            let read = self.block_pin(StreamProtocol::GossipSub, bytes);
            self.tile.handle_beacon_block(read, LOCAL_GOSSIP_STREAM_ID, &mut self.conn.producers);
        }

        fn block(&mut self, bytes: &[u8]) {
            let read = self.block_pin(StreamProtocol::GossipSub, bytes);
            self.tile.handle_beacon_block(
                read,
                P2pStreamId::new(PEER_A, 0, StreamProtocol::GossipSub, true),
                &mut self.conn.producers,
            );
        }

        fn persisted(&mut self, bytes: &[u8]) -> routes::BlockRead {
            let read = tcache_write(&mut self.gossip_p, bytes);
            self.state_reader.acquire_in::<routes::PersistCaches>(read).to_read()
        }

        fn persist(&mut self, bytes: &[u8]) {
            let slot = SignedBeaconBlockView::slot(bytes);
            let block_root = block_root(bytes, self.tile.spec.body_fork_at_slot(slot));
            let ssz = self.persisted(bytes);
            self.tile.handle_beacon_state_event(
                BeaconStateEvent::PersistBlock {
                    ssz,
                    source: BlockSource::Gossip,
                    slot,
                    block_root,
                },
                &mut self.conn.producers,
            );
        }

        fn drain(&mut self) -> Produced {
            let mut out = Produced::default();
            self.inj.consume(|event: DataColumnsEvent, _| match event {
                DataColumnsEvent::Available { .. } => out.available += 1,
                DataColumnsEvent::Validated { column_index, .. } => {
                    out.validated |= 1u128 << column_index
                }
                DataColumnsEvent::Persist { .. } => out.receipts.push(event),
                DataColumnsEvent::Publish { column_index, .. } => {
                    out.published_only |= 1u128 << column_index
                }
            });
            self.inj.consume(|need: SyncNeed, _| match need {
                SyncNeed::Lookup { .. } | SyncNeed::Missing { .. } => out.missing.push(need),
                SyncNeed::Arrived { kind: DataKind::Columns, .. } => out.custody_complete += 1,
                SyncNeed::Waiting { root, slot, kind: DataKind::Columns, columns } => {
                    out.waiting.push((root, slot, columns))
                }
                SyncNeed::LostColumn { .. } |
                SyncNeed::Dependency { .. } |
                SyncNeed::Arrived { .. } |
                SyncNeed::Waiting { .. } |
                SyncNeed::Persisted { .. } |
                SyncNeed::BackfillPrefill(_) => {}
            });
            self.inj.consume(|_: EngineReq, _| out.engine += 1);
            let reader = self.tile.reader.dynamic();
            let data_columns = &mut self.tile.cells;
            self.inj.consume(|event: PeerEvent, _| {
                let (origin, topic, domain, sidecar) = match event {
                    PeerEvent::SendGossip { topic, domain, ssz, ssz_cache, .. } => {
                        let read = match ssz_cache {
                            SszCache::DataColumns => data_columns
                                .as_mut()
                                .unwrap()
                                .reader
                                .dynamic()
                                .acquire_strict(ssz)
                                .unwrap(),
                            SszCache::Gossip => reader.acquire(ssz),
                            _ => panic!("unexpected gossip cache"),
                        };
                        (ColumnOrigin::Gossip, topic, domain, read)
                    }
                    PeerEvent::P2pGossipInvalidMsg { .. } | PeerEvent::RpcMisbehaviour { .. } => {
                        out.misbehaviours += 1;
                        return;
                    }
                    PeerEvent::ColumnRangeAnswered { stream_id } => {
                        out.range_answers.push(stream_id);
                        return;
                    }
                    _ => return,
                };
                let (bytes, _) = sidecar.buffer().expect("published bytes readable");
                let column = SidecarIdentity::of(bytes).expect("a published sidecar has a layout");
                out.publications.push((origin, topic, column));
                out.domains.push(domain);
            });
            out
        }
    }

    fn tcache_write(producer: &mut TProducer, bytes: &[u8]) -> TCacheRead {
        let mut reservation = producer.reserve(bytes.len(), true).expect("tcache reserve");
        reservation.write_all(bytes).expect("tcache write");
        reservation.flush().expect("tcache flush");
        reservation.read()
    }

    #[derive(Default)]
    struct Produced {
        available: usize,
        custody_complete: usize,
        validated: u128,
        receipts: Vec<DataColumnsEvent>,
        published_only: u128,
        publications: Vec<(ColumnOrigin, GossipTopic, SidecarIdentity)>,
        domains: Vec<silver_common::GossipDomain>,
        engine: usize,
        missing: Vec<SyncNeed>,
        waiting: Vec<(BlockRoot, u64, u128)>,
        misbehaviours: usize,
        range_answers: Vec<P2pStreamId>,
    }

    impl Produced {
        fn persisted(&self, root: BlockRoot, index: u64) -> bool {
            self.receipts.iter().any(|event| {
                matches!(event,
                    DataColumnsEvent::Persist { block_root, column_index, .. }
                        if *block_root == root && *column_index == index
                )
            })
        }
    }

    /// Synthetic Fulu block for layout parsing, with one placeholder
    /// commitment.
    fn blob_block_bytes(slot: u64) -> Vec<u8> {
        SynthBlock::fulu(slot, &[0; BYTES_PER_KZG_COMMITMENT]).into_bytes()
    }

    /// `Status` fixing only what [`SyncStatus::update`] reads.
    fn status_ssz(finalized_epoch: u64) -> [u8; 92] {
        let mut ssz = [0u8; 92];
        ssz[36..44].copy_from_slice(&finalized_epoch.to_le_bytes());
        ssz
    }

    fn block_received(stage: BlockStage, block_root: B256, slot: u64) -> BeaconStateEvent {
        BeaconStateEvent::BlockReceived {
            slot,
            block_root,
            stage,
            source: BlockSource::Rpc,
            parent_root: [0; 32],
            parent_slot: None,
            parent_empty: false,
        }
    }

    /// EF fixtures run the fork under test from genesis; signatures verify
    /// against the fork version the config puts at the block's epoch.
    fn fulu_from_genesis() -> SpecConfig {
        SpecConfig { fulu_fork_epoch: 0, ..SpecConfig::mainnet() }
    }

    fn ef_sidecar(case: &str) -> Option<(Vec<u8>, Vec<u8>)> {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../beacon_state/tile/consensus-spec-tests/tests")
            .join(silver_preset::PRESET_BASE)
            .join("fulu");
        if !fixtures.try_exists().expect("check EF fixture directory") {
            eprintln!("EF sidecar coverage unavailable: run just ef-tests-download");
            return None;
        }
        let directory = fixtures.join(case);
        let sidecars: Vec<_> = std::fs::read_dir(&directory)
            .expect("installed EF fixtures must contain the sidecar case")
            .map(|entry| entry.expect("read EF case entry").path())
            .filter(|path| {
                let name = path.file_name().unwrap().to_string_lossy();
                name.starts_with("data_column_sidecar_") && name.ends_with(".ssz_snappy")
            })
            .collect();
        let [sidecar] = sidecars.as_slice() else {
            panic!("expected one sidecar in {}", directory.display());
        };
        let decode = |path: &Path| {
            let compressed = std::fs::read(path).expect("read EF fixture");
            snap::raw::Decoder::new().decompress_vec(&compressed).expect("decode EF fixture")
        };
        Some((decode(sidecar), decode(&directory.join("state.ssz_snappy"))))
    }

    /// The case's `BLOB_SCHEDULE`. The whole `config.yaml` does not parse: it
    /// writes integers wider than any YAML number type.
    fn ef_blob_schedule(case: &str) -> Vec<BlobParameters> {
        let config = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../beacon_state/tile/consensus-spec-tests/tests")
            .join(silver_preset::PRESET_BASE)
            .join("fulu")
            .join(case)
            .join("config.yaml");
        let yaml = std::fs::read_to_string(config).unwrap_or_default();
        let entries = yaml
            .lines()
            .skip_while(|line| !line.starts_with("BLOB_SCHEDULE:"))
            .skip(1)
            .take_while(|line| line.starts_with([' ', '-']));
        let mut schedule = Vec::new();
        for line in entries {
            let (key, value) = line.trim_start_matches([' ', '-']).split_once(':').unwrap();
            let value = value.trim().parse().unwrap();
            match key {
                "EPOCH" => schedule.push(BlobParameters { epoch: value, max_blobs_per_block: 0 }),
                "MAX_BLOBS_PER_BLOCK" => schedule.last_mut().unwrap().max_blobs_per_block = value,
                other => panic!("unexpected BLOB_SCHEDULE key {other}"),
            }
        }
        schedule
    }

    fn reader_over(state_ssz: &[u8]) -> BeaconStateReader {
        reader_with_head(state_ssz, [0; 32])
    }

    /// The state alone cannot give its latest block's root: the beacon state
    /// tile sets it on import.
    fn reader_with_head(state_ssz: &[u8], head_root: B256) -> BeaconStateReader {
        let state = BeaconState::from_checkpoint(state_ssz, &fulu_from_genesis(), &[]).unwrap();
        let mut owner = BeaconStateOwner::new(state);
        let mut writer = owner.fresh_fork_writer();
        writer.view.slot.state_mut().latest_block_root = head_root;
        let anchor = writer.commit();
        owner.publish_state_id(anchor);
        owner.reader()
    }

    /// A block the beacon state holds for its data columns may never have
    /// passed through this tile: dropped while unsynced, or lapped in its
    /// ring. The report alone must start the chase for its custody columns.
    #[test]
    fn staged_block_requests_its_columns() {
        let mut rig = Rig::new(CUSTODY_COLUMNS);
        rig.tile.handle_beacon_state_event(
            block_received(BlockStage::AwaitData, [7u8; 32], 42),
            &mut rig.conn.producers,
        );
        let out = rig.drain();

        let [SyncNeed::Missing { root, slot, kind, columns }] = out.missing[..] else {
            panic!("expected exactly one missing-columns need, got {}", out.missing.len());
        };
        assert_eq!((root, slot), ([7u8; 32], 42));
        assert_eq!(kind, DataKind::Columns);
        assert_eq!(columns, CUSTODY_COLUMNS, "nothing held yet: the whole custody set");
    }

    #[test]
    fn custody_change_widens_chases_from_its_slot() {
        let mut rig = Rig::new(CUSTODY_COLUMNS);
        let added = 1u128 << 9;
        rig.tile.handle_beacon_state_event(
            BeaconStateEvent::CustodyChange {
                custody_group_count: 3,
                columns: CUSTODY_COLUMNS | added,
                from_slot: 42,
            },
            &mut rig.conn.producers,
        );
        for (root, slot, owed) in
            [([6u8; 32], 41, CUSTODY_COLUMNS), ([7u8; 32], 42, CUSTODY_COLUMNS | added)]
        {
            rig.tile.handle_beacon_state_event(
                block_received(BlockStage::AwaitData, root, slot),
                &mut rig.conn.producers,
            );
            let out = rig.drain();
            let [SyncNeed::Missing { columns, .. }] = out.missing[..] else {
                panic!("expected one missing-columns need, got {}", out.missing.len());
            };
            assert_eq!(columns, owed, "slot {slot}");
        }
    }

    /// A staged block vouches for its children's sidecars only while the
    /// beacon state holds it; the EL can still declare it invalid.
    #[test]
    fn rejected_block_stops_vouching_for_its_children() {
        let mut rig = Rig::new(CUSTODY_COLUMNS);
        let root = [7u8; 32];
        rig.tile.handle_beacon_state_event(
            block_received(BlockStage::AwaitData, root, 42),
            &mut rig.conn.producers,
        );
        assert!(rig.tile.validator.is_validated(&root));

        rig.tile.handle_beacon_state_event(
            BeaconStateEvent::BlockRejected { block_root: root, source: BlockSource::Rpc },
            &mut rig.conn.producers,
        );
        assert!(!rig.tile.validator.is_validated(&root), "the rejection is forgotten with it");
    }

    /// A waiting sidecar becomes persistable when its parent is staged or
    /// observed as head, including when the head observation repeats.
    #[test]
    fn sidecar_of_observed_parent_is_accepted() {
        #[derive(Debug)]
        enum ParentObservation {
            BeforeSidecar,
            AfterSidecar,
            RepeatedStatus,
        }

        // A valid sidecar whose parent root names no block, over the state it
        // was built on.
        const CASE: &str = "networking/gossip_data_column_sidecar/pyspec_tests/\
                            gossip_data_column_sidecar__ignore_parent_not_seen";
        let Some((sidecar, state)) = ef_sidecar(CASE) else { return };
        let reader = reader_over(&state);
        let slot = DataColumnSidecarFuluView::slot(&sidecar);
        let index = DataColumnSidecarFuluView::index(&sidecar);
        let block_root = util::block_root_from_sidecar(&sidecar);
        let parent_root = *DataColumnSidecarFuluView::parent_root(&sidecar);
        let staged_parent = || block_received(BlockStage::AwaitData, parent_root, slot - 1);

        for observation in [
            ParentObservation::BeforeSidecar,
            ParentObservation::AfterSidecar,
            ParentObservation::RepeatedStatus,
        ] {
            let mut rig = Rig::with_state(1 << index, reader.clone(), fulu_from_genesis());
            rig.tile.sync_state.set_sync_target(SyncUpdate::Following);
            rig.tile.sync_state.update(status_ssz(0));

            if matches!(observation, ParentObservation::BeforeSidecar) {
                rig.tile.handle_beacon_state_event(staged_parent(), &mut rig.conn.producers);
            }
            rig.gossip_sidecar(index, &sidecar);
            match observation {
                ParentObservation::BeforeSidecar => {}
                ParentObservation::AfterSidecar => {
                    rig.tile.handle_beacon_state_event(staged_parent(), &mut rig.conn.producers);
                }
                ParentObservation::RepeatedStatus => {
                    rig.conn.consume(|_: BeaconStateEvent, _| {});
                    for _ in 0..2 {
                        rig.inj.producers.produce(head_status(parent_root, slot - 1));
                        rig.tile.loop_body(&mut rig.conn);
                    }
                }
            }
            rig.turn();
            let out = rig.drain();

            if matches!(observation, ParentObservation::BeforeSidecar) {
                assert_eq!(out.publications, [(
                    ColumnOrigin::Gossip,
                    GossipTopic::DataColumnSidecar(index),
                    SidecarIdentity { slot, block_root, column_index: index }
                )]);
            } else {
                assert!(out.publications.is_empty(), "a buffered copy is not relayed");
            }
            assert!(out.persisted(block_root, index), "{observation:?}: the sidecar was processed");
        }
    }

    /// Validation is announced independently of custody. Unchecked duplicate
    /// bytes cannot produce another validation event or persistence offer.
    #[test]
    fn validated_once_persist_for_custody() {
        const CASE: &str = "networking/gossip_data_column_sidecar/pyspec_tests/\
                            gossip_data_column_sidecar__ignore_parent_not_seen";
        let Some((sidecar, state)) = ef_sidecar(CASE) else { return };
        let reader = reader_over(&state);
        let slot = DataColumnSidecarFuluView::slot(&sidecar);
        let index = DataColumnSidecarFuluView::index(&sidecar);
        let parent_root = *DataColumnSidecarFuluView::parent_root(&sidecar);

        for (custody, receipts) in [(1u128 << index, 1usize), (0, 0)] {
            let mut rig = Rig::with_state(custody, reader.clone(), fulu_from_genesis());
            rig.tile.sync_state.set_sync_target(SyncUpdate::Following);
            rig.tile.sync_state.update(status_ssz(0));
            rig.tile.handle_beacon_state_event(
                block_received(BlockStage::AwaitData, parent_root, slot - 1),
                &mut rig.conn.producers,
            );

            rig.gossip_sidecar(index, &sidecar);
            rig.turn();
            let out = rig.drain();
            assert_eq!(out.validated, 1u128 << index, "custody {custody:b}: the fact fires");
            assert_eq!(
                out.receipts.len(),
                receipts,
                "custody {custody:b}: storage is custody-gated"
            );

            rig.gossip_sidecar(index, &sidecar);
            rig.turn();
            let out = rig.drain();
            assert_eq!(out.validated, 0, "custody {custody:b}: a repeat restates nothing");
            assert_eq!(
                out.receipts.len(),
                0,
                "custody {custody:b}: unchecked duplicate bytes must not be persisted"
            );
        }
    }

    fn head_status(head_root: BlockRoot, head_slot: u64) -> BeaconStateEvent {
        let mut ssz = status_ssz(0);
        ssz[44..76].copy_from_slice(&head_root);
        ssz[76..84].copy_from_slice(&head_slot.to_le_bytes());
        BeaconStateEvent::Status {
            ssz,
            latest_block_slot: head_slot,
            sync_ancestor: None,
            wall_slot: head_slot,
            head_optimistic: false,
            enr_fork_id: [0u8; 16],
            head_roots: None,
            head_payload: PayloadResolution::Full,
            head_ptc: Default::default(),
            build_on_full: true,
            head_change: HeadChange::None,
            epoch_transition: false,
        }
    }

    #[test]
    fn only_in_range_rpc_blocks_start_column_recovery() {
        let mut rig = Rig::new(CUSTODY_COLUMNS);
        rig.tile.sync_state.set_sync_target(SyncUpdate::Following);
        rig.turn();
        for start in [43, 42] {
            let ssz = typed::Read::produced(tcache_write(&mut rig.rpc_p, &blob_block_bytes(42)));
            rig.inj.produce(RpcInbound::Response(RpcResponseInbound {
                application_id: RequestId {
                    kind: DataKind::Block,
                    origin: Origin::Live,
                    seq: start,
                }
                .into(),
                stream_id: P2pStreamId::new(PEER_B, 2, StreamProtocol::BeaconBlocksByRange, false),
                requested_range: Some(SlotRange { start, count: 1 }),
                response: RpcResponse::BeaconBlock { fork_digest: [0; 4], ssz },
            }));
            rig.turn();
            let out = rig.drain();
            assert_eq!(out.missing.len(), usize::from(start == 42));
            assert_eq!(out.misbehaviours, 0, "Beacon State owns the block offence");
        }
    }

    #[test]
    fn sidecars_in_both_layouts_are_checked_before_validation() {
        let mut rig = Rig::new(CUSTODY_COLUMNS);
        rig.turn();
        let mut gloas = vec![0; DATA_COLUMN_SIDECAR_GLOAS_MIN];
        for off in [8, 12] {
            gloas[off..off + 4]
                .copy_from_slice(&(DATA_COLUMN_SIDECAR_GLOAS_MIN as u32).to_le_bytes());
        }
        gloas[16..24].copy_from_slice(&42u64.to_le_bytes());
        for (seq, bytes) in [synth_fulu_sidecar(3, 42), gloas].into_iter().enumerate() {
            let ssz = typed::Read::produced(tcache_write(&mut rig.rpc_columns_p, &bytes));
            let application_id =
                RequestId { kind: DataKind::Columns, origin: Origin::Live, seq: seq as u64 }.into();
            rig.inj.produce(RpcInbound::Response(RpcResponseInbound {
                application_id,
                stream_id: P2pStreamId::new(
                    PEER_B,
                    2,
                    StreamProtocol::DataColumnSidecarsByRange,
                    false,
                ),
                requested_range: Some(SlotRange { start: 40, count: 2 }),
                response: RpcResponse::DataColumnSidecar { fork_digest: [0; 4], ssz },
            }));
            rig.turn();
            let mut charges = Vec::new();
            rig.inj.consume(|event: PeerEvent, _| {
                if let PeerEvent::RpcMisbehaviour { offence, .. } = event {
                    charges.push(offence);
                }
            });
            assert_eq!(charges, [RpcOffence::OutsideRange { request_id: application_id }]);
        }
    }

    #[test]
    fn raw_blocks_respect_clock_disparity_even_while_syncing() {
        let slot = 42;
        let bytes = blob_block_bytes(slot);
        let root = block_root_fulu(&bytes);
        for target in [SyncUpdate::default(), SyncUpdate::Following] {
            let mut rig = Rig::new(CUSTODY_COLUMNS);
            rig.tile.sync_state.set_sync_target(target);
            let bound = slot * rig.tile.spec.slot_duration_ms() -
                MAXIMUM_GOSSIP_CLOCK_DISPARITY.as_millis() as u64;
            for protocol in [StreamProtocol::GossipSub, StreamProtocol::BeaconBlocksByRoot] {
                for (tick, admitted) in [(bound - 1, false), (bound, true)] {
                    rig.tile.validator.ef_tick(tick);
                    let read = rig.block_pin(protocol, &bytes);
                    let received = rig.tile.beacon_block(
                        P2pStreamId::new(PEER_B, 2, protocol, true),
                        read,
                        &mut rig.conn.producers,
                    );
                    assert_eq!(received, admitted.then_some((root, false)));
                    assert_eq!(rig.drain().missing.len(), usize::from(admitted));
                }
            }
        }
    }

    #[test]
    fn block_reports_its_missing_custody_columns() {
        let block_bytes = blob_block_bytes(42);
        let block_root = block_root_fulu(&block_bytes);

        for protocol in [StreamProtocol::BeaconBlocksByRange, StreamProtocol::GossipSub] {
            let mut rig = Rig::new(CUSTODY_COLUMNS);
            rig.tile.sync_state.set_sync_target(SyncUpdate::Following);
            let read = rig.block_pin(protocol, &block_bytes);

            rig.tile.beacon_block(
                P2pStreamId::new(PEER_B, 2, protocol, true),
                read,
                &mut rig.conn.producers,
            );
            let out = rig.drain();

            assert_eq!(out.missing.len(), 1, "{protocol:?}");
            let SyncNeed::Lookup { root, slot, kind, columns } = out.missing[0] else {
                panic!("expected a missing-columns need from {protocol:?}");
            };
            assert_eq!(kind, DataKind::Columns);
            assert_eq!(columns, CUSTODY_COLUMNS);
            assert_eq!(root, block_root);
            assert_eq!(slot, 42, "the need carries the slot the engine suppresses against");
            assert_eq!(out.available, 0, "commitments owed: nothing is available yet");

            rig.tile.tracker.receive(root, slot, 1 << 3, true);
            rig.persist(&block_bytes);
            assert_eq!(rig.drain().missing, [SyncNeed::missing_columns(root, slot, 1 << 7)]);
        }
    }

    /// A sidecar whose gossip checks could not all be completed is still
    /// imported, but must not reach the mesh with us as its relayer. The relay
    /// is dropped at batch time, so the flush has nothing to send.
    #[test]
    fn relay_ineligible_column_is_batched_without_a_relay() {
        for relay_eligible in [true, false] {
            let mut rig = Rig::new(CUSTODY_COLUMNS);
            let read = rig.rpc_pin(&blob_block_bytes(7));
            let frame = tcache_write(&mut rig.frame_p, b"frame");
            let frame = rig.tile.reader.acquire(typed::Read::produced(frame));
            let stream_id =
                P2pStreamId::new(PEER_B, 2, StreamProtocol::DataColumnSidecarsByRange, true);

            let disposition = rig.tile.handle_column(
                ColumnOutcome::Record {
                    block_root: [4u8; 32],
                    column_index: 3,
                    slot: 7,
                    relay_eligible,
                },
                PendingColumn { sidecar: read, source: ColumnSource::rpc(stream_id) },
                false,
                Some(frame),
                &mut rig.conn.producers,
            );

            assert!(
                matches!(disposition, ColumnDisposition::Batched),
                "relay_eligible={relay_eligible}: imported either way"
            );
            let queued = rig.tile.kzg_batch.pending.first().expect("batched");
            assert_eq!(queued.frame.is_some(), relay_eligible, "relay_eligible={relay_eligible}");
            rig.tile.kzg_batch.pending.clear();
        }
    }

    /// Fulu-layout sidecar with empty lists: enough for `SidecarLayout::of`
    /// and the index read, which is all these cases need.
    fn synth_fulu_sidecar(index: u64, slot: u64) -> Vec<u8> {
        let mut buf = vec![0u8; DATA_COLUMN_SIDECAR_MIN];
        buf[0..8].copy_from_slice(&index.to_le_bytes());
        for off in [8usize, 12, 16] {
            buf[off..off + 4].copy_from_slice(&(DATA_COLUMN_SIDECAR_MIN as u32).to_le_bytes());
        }
        buf[20..28].copy_from_slice(&slot.to_le_bytes());
        buf
    }

    fn feed_sidecar(rig: &mut Rig, bytes: &[u8]) -> ColumnDisposition {
        let read = rig.rpc_pin(bytes);
        let stream_id =
            P2pStreamId::new(PEER_B, 2, StreamProtocol::DataColumnSidecarsByRange, true);
        rig.tile.data_columns(
            PendingColumn { sidecar: read, source: ColumnSource::rpc(stream_id) },
            None,
            &mut rig.conn.producers,
        )
    }

    /// `1u128 << index` is only defined below 128, and `release-prod` masks an
    /// over-wide shift rather than trapping — so an out-of-range index used to
    /// reject while naming a different, innocent column to re-request.
    #[test]
    fn out_of_range_column_index_names_no_column_to_refetch() {
        for index in [NUMBER_OF_COLUMNS as u64, NUMBER_OF_COLUMNS as u64 + 3, u64::MAX] {
            let mut rig = Rig::new(CUSTODY_COLUMNS);
            let disposition = feed_sidecar(&mut rig, &synth_fulu_sidecar(index, 7));
            let out = rig.drain();

            assert!(
                matches!(disposition, ColumnDisposition::Rejected { column: None, .. }),
                "index {index}: rejected with no column named"
            );
            assert!(out.missing.is_empty(), "index {index}: nothing to re-own");
        }

        // Control: an in-range index does name its column, so the assertions
        // above are about the bound and not about a blanket missing column.
        let mut rig = Rig::new(CUSTODY_COLUMNS);
        let disposition = feed_sidecar(&mut rig, &synth_fulu_sidecar(3, 7));
        assert!(
            matches!(disposition, ColumnDisposition::Rejected { column: Some(3), .. }),
            "an in-range index is re-owed"
        );
    }

    /// `handle_beacon_block` is the gossip and RPC entry, so it owns the size
    /// gate: every `SignedBeaconBlockView` accessor slices a compile-time
    /// offset and `unwrap`s, and `release-prod` aborts on panic.
    #[test]
    fn short_block_stops_at_the_entry_gate() {
        for len in [0, 1, 100, 107, SIGNED_BEACON_BLOCK_MIN - 1] {
            let mut rig = Rig::new(CUSTODY_COLUMNS);
            rig.tile.sync_state.set_sync_target(SyncUpdate::Following);
            let read = rig.block_pin(StreamProtocol::GossipSub, &vec![0u8; len]);

            rig.tile.handle_beacon_block(
                read,
                P2pStreamId::new(PEER_B, 2, StreamProtocol::GossipSub, true),
                &mut rig.conn.producers,
            );
            let out = rig.drain();

            assert_eq!(
                out.available + out.receipts.len() + out.engine + out.missing.len(),
                0,
                "len {len}: a malformed block says nothing"
            );
        }
    }

    /// A block at or below the DA floor owes no columns, and coverage there is
    /// unobservable — so nothing is emitted at all. Per-block events no
    /// consumer can act on are pure spam on the live path.
    #[test]
    fn block_below_da_floor_says_nothing() {
        let mut rig = Rig::new(CUSTODY_COLUMNS);
        rig.tile.sync_state.set_sync_target(SyncUpdate::Following);
        // floor = 2 * 32 = 64, above the block's slot.
        rig.tile.sync_state.update(status_ssz(2));

        let block_bytes = blob_block_bytes(42);
        let read = rig.block_pin(StreamProtocol::BeaconBlocksByRange, &block_bytes);

        let ret = rig.tile.beacon_block(
            P2pStreamId::new(PEER_B, 2, StreamProtocol::BeaconBlocksByRange, true),
            read,
            &mut rig.conn.producers,
        );
        let out = rig.drain();

        assert!(ret.is_none(), "no column tracking below the floor");
        assert_eq!(out.available + out.receipts.len() + out.engine + out.missing.len(), 0);
    }

    /// No peer can serve columns for a block without blobs, so its custody set
    /// is complete once the beacon state accepts it, and the import must not
    /// chase it. Before that, the block is untrusted and leaves no record.
    #[test]
    fn blobless_block_completes_custody_without_a_chase() {
        let mut rig = Rig::new(CUSTODY_COLUMNS);
        rig.follow([0u8; 32]);

        let block_bytes = SynthBlock::fulu(42, &[]).into_bytes();
        let root = block_root_fulu(&block_bytes);
        let read = rig.block_pin(StreamProtocol::BeaconBlocksByRoot, &block_bytes);

        let ret = rig.tile.beacon_block(
            P2pStreamId::new(PEER_B, 2, StreamProtocol::BeaconBlocksByRoot, true),
            read,
            &mut rig.conn.producers,
        );
        assert!(ret.is_none());
        assert_eq!(rig.drain().available, 0, "an unvalidated block records nothing");

        let persisted = rig.persisted(&block_bytes);
        for event in
            [block_received(BlockStage::Applied, root, 42), BeaconStateEvent::PersistBlock {
                ssz: persisted,
                source: BlockSource::Rpc,
                slot: 42,
                block_root: root,
            }]
        {
            rig.tile.handle_beacon_state_event(event, &mut rig.conn.producers);
        }
        let out = rig.drain();

        assert_eq!(out.available, 1);
        assert_eq!(out.custody_complete, 1, "the sync window learns the slot is covered");
        assert!(out.missing.is_empty(), "no chase for columns that do not exist");

        // Sync re-fetches it after a reorg dropped the slot's coverage.
        let persisted = rig.persisted(&block_bytes);
        let again = BeaconStateEvent::PersistBlock {
            ssz: persisted,
            source: BlockSource::Rpc,
            slot: 42,
            block_root: root,
        };
        rig.tile.handle_beacon_state_event(again, &mut rig.conn.producers);
        let out = rig.drain();
        assert_eq!(out.custody_complete, 1, "covered again, as no column will say so");
        assert_eq!(out.available, 0, "availability fires once");
    }

    #[test]
    fn unreadable_persisted_commitments_do_not_announce_custody() {
        let mut rig = Rig::new(CUSTODY_COLUMNS);
        let mut bytes = blob_block_bytes(42);
        let commitments_offset = 184 + BEACON_BLOCK_BODY_FIXED - 8;
        bytes[commitments_offset..commitments_offset + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        let root = [9; 32];
        let ssz = rig.persisted(&bytes);
        let event = BeaconStateEvent::PersistBlock {
            ssz,
            slot: 42,
            block_root: root,
            source: BlockSource::Rpc,
        };
        rig.tile.handle_beacon_state_event(event, &mut rig.conn.producers);
        assert!(!rig.tile.validator.is_validated(&root));
        let out = rig.drain();
        assert_eq!(out.custody_complete, 0);
        assert!(out.missing.is_empty());
    }

    /// A known column answers an outstanding chase without trusting the
    /// duplicate's unchecked bytes for storage or gossip.
    #[test]
    fn held_sidecar_is_not_persisted_but_answers_only_when_asked_for() {
        let block_root = [9u8; 32];
        for (protocol, answers) in
            [(StreamProtocol::GossipSub, 0), (StreamProtocol::DataColumnSidecarsByRange, 1)]
        {
            let mut rig = Rig::new(CUSTODY_COLUMNS);
            rig.tile.tracker.record(block_root, 7, CUSTODY_COLUMNS);

            let read = if protocol.is_gossip() {
                let ssz = tcache_write(&mut rig.gossip_p, &blob_block_bytes(7));
                Sidecar::Gossip(rig.tile.reader.acquire(typed::Read::produced(ssz)))
            } else {
                rig.rpc_pin(&blob_block_bytes(7))
            };

            let disposition = rig.tile.handle_column(
                ColumnOutcome::AlreadyHeld { block_root, slot: 7 },
                PendingColumn {
                    sidecar: read,
                    source: ColumnSource {
                        stream_id: P2pStreamId::new(PEER_B, 2, protocol, true),
                        domain: None,
                        gossip: None,
                        recv_ts: IngestionTime::now(),
                    },
                },
                false,
                None,
                &mut rig.conn.producers,
            );
            let out = rig.drain();

            assert!(
                matches!(disposition, ColumnDisposition::Ignored),
                "{protocol:?}: a duplicate is never relayed"
            );
            assert_eq!(
                out.receipts.len(),
                0,
                "{protocol:?}: unchecked duplicate bytes must not be persisted"
            );
            assert_eq!(
                out.custody_complete, answers,
                "{protocol:?}: only a requested duplicate answers"
            );
            assert_eq!(out.available, 0, "{protocol:?}: availability is never re-announced");
        }
    }
}

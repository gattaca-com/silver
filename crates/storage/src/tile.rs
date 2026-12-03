#[cfg(feature = "thread_park")]
use std::os::fd::AsRawFd;
use std::{
    collections::VecDeque,
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use flux::{spine::SpineAdapter, tile::Tile};
use flux_profiler::timed;
use silver_beacon_state_data::{B256, BeaconStateReader, SLOTS_PER_EPOCH, SpecConfig};
use silver_common::{
    BeaconApiRequest, BeaconApiResponse, BeaconStateEvent, CustodyChange, DataColumnsEvent,
    DataKind, Origin, P2pSend, PayloadResolution, PeerControl, PeerEvent, PersistedCustody,
    RaisedCustody, ReplayBlock, RequestId, RpcInbound, SilverSpine, SilverSpineProducers, SyncNeed,
    SyncUpdate, SyncingStrategy, TCacheError, TCacheId, TCacheProducer, TCacheReader, TCacheTable,
    TProducer, TReadMode, TileId, block_root,
    ssz_view::{SignedBeaconBlockView, SignedExecutionPayloadEnvelopeView, StatusView},
};

use crate::{
    StorageCounters,
    store::{ReplayEntry, Store},
};

const MAX_REPLAY_BLOCKS_PER_LOOP: usize = 16;

/// Bounds a wait that nothing signals, such as tcache room for a read.
#[cfg_attr(not(feature = "thread_park"), allow(dead_code))]
pub(crate) const IDLE_WAIT: Duration = Duration::from_millis(10);

/// Readable after any spine produce, so the tile can block on it beside the
/// disk rings instead of parking, which no completion could end.
#[cfg(feature = "thread_park")]
struct SpineWake {
    poll: mio::Poll,
    events: mio::Events,
}

#[cfg(feature = "thread_park")]
impl SpineWake {
    /// The waker goes to the spine, which wakes it on every produce.
    fn new() -> (Self, mio::Waker) {
        let poll = mio::Poll::new().expect("storage spine poll");
        let waker = mio::Waker::new(poll.registry(), mio::Token(0)).expect("storage spine waker");
        (Self { poll, events: mio::Events::with_capacity(1) }, waker)
    }

    /// Blocks until the spine, a disk ring or `IDLE_WAIT` wakes it.
    fn wait(&mut self, store: &mut Store) {
        store.wait(Some(self.poll.as_raw_fd()), IDLE_WAIT);
        // Takes the wake, so the next wait blocks again.
        let _ = self.poll.poll(&mut self.events, Some(Duration::ZERO));
    }
}

enum ReplayStep {
    Block { path: PathBuf, columns_on_disk: bool },
    Envelope { path: PathBuf },
}

impl ReplayStep {
    /// Block-then-envelope steps in slot order, from the anchor block up.
    /// Unfinalized leftovers below it would be ignored as pre-finalized,
    /// leaving their envelopes without a block.
    fn sequence(
        mut entries: Vec<ReplayEntry>,
        anchor_block_slot: u64,
        anchor_envelope: Option<PathBuf>,
    ) -> VecDeque<Self> {
        entries.retain(|e| e.slot >= anchor_block_slot);
        entries.sort_unstable_by_key(|e| e.slot);
        let entries_replay_anchor = entries.first().is_some_and(|e| e.slot == anchor_block_slot);
        let anchor_envelope = anchor_envelope.filter(|_| !entries_replay_anchor);

        anchor_envelope
            .map(|path| Self::Envelope { path })
            .into_iter()
            .chain(entries.into_iter().flat_map(|e| {
                [Some(Self::Block { path: e.block, columns_on_disk: e.columns_on_disk })]
                    .into_iter()
                    .chain([e.envelope.map(|path| Self::Envelope { path })])
                    .flatten()
            }))
            .collect()
    }

    fn path(&self) -> &PathBuf {
        match self {
            Self::Block { path, .. } | Self::Envelope { path } => path,
        }
    }
}

/// Persist a finalized-state checkpoint only when within this many slots of
/// the wall-clock head (i.e. not fast-syncing) — avoids stalling the writer
/// and re-encoding every intermediate finalized epoch while catching up.
const CAUGHT_UP_SLACK_SLOTS: u64 = 2 * SLOTS_PER_EPOCH;

pub struct StorageTile {
    delivery_producer: TProducer,
    beacon_state: BeaconStateReader,
    store: Store,
    persisted_custody: PersistedCustody,
    genesis_validators_root: Option<B256>,

    spec: Arc<SpecConfig>,

    // Highest Status finalized epoch we've scheduled a checkpoint for; dedups
    // the trigger so we encode at most once per finalized-epoch advance.
    // Advanced when a persist is queued; re-derived from disk on restart.
    checkpointed_epoch: u64,
    wall_slot: u64,
    // Set by a Status when finality advanced past the last persisted epoch and
    // we are caught up to head; consumed when a persist is started (the
    // in-flight checkpoint then lives on the `Store`, driven by `file_io`).
    persist_pending: bool,

    /// Flattened replay stream: each block is immediately followed by its
    /// envelope, so a gloas child's precheck sees the parent payload verified.
    replay_steps: VecDeque<ReplayStep>,
    replay_done: bool,
    /// Boot decision from control: `None` = waiting; gates `drive_replay` so we
    /// don't replay the on-disk fork tree before learning whether peers are
    /// finalized ahead (in which case we skip it and sync from them).
    syncing_strategy: Option<SyncingStrategy>,
    peers_loaded: bool,
    // Empty leaves them unpinned.
    io_worker_cores: &'static [usize],
    #[cfg(feature = "thread_park")]
    spine_wake: Option<SpineWake>,

    // Last: the store's acquired reads point into them. Persisted reads are
    // long-lived, so they track their own tails.
    reader: TCacheReader,
    persist_reader: TCacheReader,
}

impl StorageTile {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tcaches: TCacheTable,
        delivery_producer: TProducer,
        beacon_state: BeaconStateReader,
        custody_group_columns: u128,
        spec: Arc<SpecConfig>,
        data_store_dir: String,
        replay_from_disk: bool,
        io_worker_cores: &'static [usize],
    ) -> io::Result<Self> {
        let persisted_custody = PersistedCustody::new(Path::new(&data_store_dir));
        let custody_from_slot = persisted_custody.load()?.map_or(0, |raised| raised.from_slot);
        let custody =
            CustodyChange { from_slot: custody_from_slot, columns: custody_group_columns };
        let store = Store::load(data_store_dir, spec.clone(), custody)?;
        let checkpointed_epoch = store.last_persisted_finalized_slot() / SLOTS_PER_EPOCH;
        let replay_steps = if replay_from_disk {
            let anchor_block_slot =
                beacon_state.read(|v| v.slot.state().latest_block_header.slot).unwrap_or(0);
            ReplayStep::sequence(
                store.replay_entries(),
                anchor_block_slot,
                store.finalized_envelope(anchor_block_slot),
            )
        } else {
            VecDeque::new()
        };
        silver_log::info!("have {} replay steps", replay_steps.len());

        Ok(Self {
            delivery_producer,
            beacon_state,
            store,
            persisted_custody,
            genesis_validators_root: None,
            spec,
            checkpointed_epoch,
            wall_slot: u64::MAX,
            persist_pending: false,
            replay_steps,
            replay_done: !replay_from_disk,
            syncing_strategy: None,
            peers_loaded: false,
            io_worker_cores,
            #[cfg(feature = "thread_park")]
            spine_wake: None,
            reader: TCacheReader::new(tcaches),
            persist_reader: TCacheReader::new(tcaches),
        })
    }

    fn grow_custody(&mut self, from_slot: u64, custody_group_count: u64, columns: u128) {
        self.store.grow_custody(from_slot, columns);
        let raised = RaisedCustody { custody_group_count, from_slot };
        if let Err(e) = self.persisted_custody.store(raised) {
            silver_log::error!(?e, custody_group_count, "custody group count not persisted");
        }
    }

    pub fn open_tcaches(&mut self) -> Result<(), TCacheError> {
        self.reader.open(
            TCacheId::NetworkProcessing,
            "ds_network_processing",
            TReadMode::Sliding,
        )?;
        self.reader.open(TCacheId::RpcColumns, "ds_rpc_columns", TReadMode::Sliding)?;
        self.persist_reader.open(
            TCacheId::ControlProcessing,
            "ds_persist_control_processing",
            TReadMode::Sliding,
        )?;
        self.persist_reader.open(
            TCacheId::NetworkProcessing,
            "ds_persist_network_processing",
            TReadMode::Sliding,
        )?;
        self.persist_reader.open(
            TCacheId::BoundaryProcessing,
            "ds_persist_boundary_processing",
            TReadMode::Sliding,
        )?;
        self.persist_reader.open(
            TCacheId::ControlSlot,
            "ds_persist_control_slot",
            TReadMode::Sliding,
        )?;
        self.persist_reader.open(
            TCacheId::ProposedColumns,
            "ds_persist_proposed_columns",
            TReadMode::Sliding,
        )?;
        self.persist_reader.open(
            TCacheId::RpcColumns,
            "ds_persist_rpc_columns",
            TReadMode::Sliding,
        )?;
        let forwarders = [TileId::BeaconState, TileId::Columns];
        self.persist_reader.declare(TCacheId::ControlProcessing, &forwarders);
        self.persist_reader.declare(TCacheId::NetworkProcessing, &forwarders);
        self.persist_reader.declare(TCacheId::BoundaryProcessing, &[TileId::BeaconState]);
        self.persist_reader.declare(TCacheId::ControlSlot, &[TileId::Columns]);
        self.persist_reader.declare(TCacheId::RpcColumns, &[TileId::Columns]);
        Ok(())
    }

    fn drive_replay(&mut self, adapter: &mut SpineAdapter<SilverSpine>) {
        if self.replay_done {
            return;
        }

        let Some(strategy) = self.syncing_strategy else { return };
        if matches!(strategy, SyncingStrategy::SyncFromPeers) {
            silver_log::info!(
                staged = self.replay_steps.len(),
                "skipping on-disk replay; peers finalized ahead — syncing from peers"
            );
            self.replay_steps.clear();
            adapter.produce(ReplayBlock::Done);
            self.replay_done = true;
            return;
        }

        let mut sent = 0;
        while sent < MAX_REPLAY_BLOCKS_PER_LOOP {
            let Some(step) = self.replay_steps.front() else {
                break;
            };
            let path = step.path();

            let (mut file, len) = match File::open(path).and_then(|f| {
                let len = f.metadata()?.len() as usize;
                Ok((f, len))
            }) {
                Ok(pair) => pair,
                Err(e) => {
                    silver_log::warn!(?e, ?path, "replay data file open failed; skipping");
                    self.replay_steps.pop_front();
                    continue;
                }
            };

            let Some(mut reservation) = self.delivery_producer.reserve(len, true) else {
                return; // tcache full — retry next loop
            };
            let buf = match reservation.buffer() {
                Ok(buf) => buf,
                Err(e) => {
                    silver_log::error!(?e, ?path, "replay reservation buffer failed; skipping");
                    self.replay_steps.pop_front();
                    continue;
                }
            };
            if let Err(e) = file.read_exact(&mut buf[..len]) {
                silver_log::error!(?e, ?path, "replay read failed; skipping");
                self.replay_steps.pop_front();
                continue;
            }

            // TODO: request the missing columns instead of dropping?
            let ssz = &buf[..len];
            // Gloas checks availability on the envelope, which is persisted only after it.
            let needs_columns = SignedBeaconBlockView::check_size(ssz) &&
                !self.spec.is_gloas_at_slot(SignedBeaconBlockView::slot(ssz)) &&
                SignedBeaconBlockView::has_data_columns(ssz, false);
            if let ReplayStep::Block { columns_on_disk: false, .. } = step &&
                needs_columns
            {
                silver_log::warn!(?path, "replay skip: custody columns missing on disk");
                self.replay_steps.pop_front();
                continue;
            }

            reservation.increment_offset(len);
            let ssz = reservation.read();
            adapter.produce(match step {
                ReplayStep::Block { .. } => ReplayBlock::Block { ssz },
                ReplayStep::Envelope { .. } => ReplayBlock::Envelope { ssz },
            });
            self.replay_steps.pop_front();
            sent += 1;
        }

        if self.replay_steps.is_empty() {
            adapter.produce(ReplayBlock::Done);
            self.replay_done = true;
        }
    }
}

impl StorageTile {
    fn on_status(&mut self, ssz: &[u8; 92], wall_slot: u64, head_payload: PayloadResolution) {
        self.wall_slot = wall_slot;
        let head_slot = StatusView::head_slot(ssz);
        let finalized_epoch = StatusView::finalized_epoch(ssz);
        self.store.update_head(
            head_slot,
            *StatusView::head_root(ssz),
            head_payload,
            finalized_epoch * SLOTS_PER_EPOCH,
            *StatusView::finalized_root(ssz),
        );

        if finalized_epoch > self.checkpointed_epoch &&
            head_slot + CAUGHT_UP_SLACK_SLOTS >= wall_slot
        {
            self.checkpointed_epoch = finalized_epoch;
            self.persist_pending = true;
        }
    }

    #[timed]
    fn handle_beacon_state_event(
        &mut self,
        event: BeaconStateEvent,
        needs: &mut impl FnMut(SyncNeed),
    ) -> Option<BeaconStateEvent> {
        let mut latest_status_event = None;
        match event {
            BeaconStateEvent::Status { .. } => {
                latest_status_event = Some(event);
            }
            BeaconStateEvent::CustodyChange { custody_group_count, columns, from_slot } => {
                self.grow_custody(from_slot, custody_group_count, columns)
            }
            BeaconStateEvent::PersistBlock { ssz, source, slot, block_root: announced_root } => {
                let t_read = self.persist_reader.acquire(ssz);

                match t_read.buffer() {
                    Ok((buf, _)) => {
                        let slot = SignedBeaconBlockView::slot(buf);
                        let parent_root = *SignedBeaconBlockView::parent_root(buf);
                        let block_root = block_root(buf, self.spec.is_gloas_at_slot(slot));
                        self.store.add_block(block_root, t_read, slot, parent_root);
                    }
                    Err(e) => {
                        silver_log::error!(
                            ?e,
                            seq = t_read.seq(),
                            ?source,
                            slot,
                            "persist block buffer acquire failed"
                        );
                        StorageCounters::PersistAcquireFailed.inc();
                        needs(SyncNeed::missing_block(announced_root, slot));
                    }
                }
            }
            BeaconStateEvent::EnvelopeAvailable { ssz, source, slot, block_root, .. } => {
                if !self.store.is_envelope_owed(&block_root, slot) {
                    return None;
                }
                let t_read = self.persist_reader.acquire(ssz);
                match t_read.buffer() {
                    Ok((buf, _)) if SignedExecutionPayloadEnvelopeView::check_size(buf) => {
                        self.store.add_envelope(block_root, t_read);
                    }
                    Ok(_) => silver_log::error!(slot, "envelope available: bad ssz size"),
                    Err(e) => {
                        silver_log::error!(
                            ?e,
                            seq = t_read.seq(),
                            ?source,
                            slot,
                            "envelope buffer acquire failed"
                        );
                        StorageCounters::PersistAcquireFailed.inc();
                        needs(SyncNeed::missing_envelope(block_root, slot));
                    }
                }
            }
            _ => {}
        }
        latest_status_event
    }
}

impl Tile<SilverSpine> for StorageTile {
    fn on_attach(&mut self, adapter: &mut SpineAdapter<SilverSpine>) {
        adapter.subscribe_broadcast::<SyncingStrategy>();
        adapter.subscribe_broadcast::<BeaconStateEvent>();
        adapter.subscribe_broadcast::<SyncUpdate>();
    }

    fn try_init(&mut self, adapter: &mut SpineAdapter<SilverSpine>) -> bool {
        self.open_tcaches().expect("tcache wiring");
        if !self.io_worker_cores.is_empty() &&
            let Err(error) = flux_disk::pin_io_workers(self.io_worker_cores)
        {
            silver_log::warn!(?error, cores = ?self.io_worker_cores, "io workers not pinned");
        }
        #[cfg(feature = "thread_park")]
        {
            let (spine_wake, waker) = SpineWake::new();
            adapter.register_waker(waker);
            self.spine_wake = Some(spine_wake);
        }
        #[cfg(not(feature = "thread_park"))]
        let _ = adapter;
        true
    }

    fn loop_body(&mut self, adapter: &mut SpineAdapter<SilverSpine>) {
        self.delivery_producer.loop_start();
        adapter.consume(|d: SyncingStrategy, _| self.syncing_strategy = Some(d));
        self.drive_replay(adapter);

        self.reader.free();
        self.persist_reader.free();

        adapter.consume(|request: BeaconApiRequest, producers| match request {
            BeaconApiRequest::Block { request_id, lookup, with_bytes: true } => {
                self.store.queue_block_request(request_id, lookup)
            }
            BeaconApiRequest::Block { request_id, lookup, with_bytes: false } => {
                let block = self.store.block_facts(lookup);
                let response = BeaconApiResponse::Block { request_id, block };
                producers.beacon_api_responses.produce(&response.into());
            }
            BeaconApiRequest::StoredEnvelope { request_id, lookup } => {
                self.store.queue_envelope_request(request_id, lookup)
            }
            _ => {}
        });

        // Check for data columns and incoming blocks via RPC.
        adapter.consume(|rpc: RpcInbound, producers| match rpc {
            RpcInbound::Request(req) => {
                self.store.rpc_request(&mut self.reader, req);
            }
            RpcInbound::Response(rsp) => {
                let id = RequestId::from(rsp.application_id);
                match rsp.response {
                    silver_common::RpcResponse::BeaconBlock { fork_digest: _, ssz }
                        if id.is(DataKind::Block, Origin::Backfill) =>
                    {
                        let t_read = self.reader.acquire(ssz);
                        self.store.backfill_block(t_read);
                    }
                    silver_common::RpcResponse::DataColumnSidecar { fork_digest: _, ssz }
                        if id.is(DataKind::Columns, Origin::Backfill) =>
                    {
                        silver_log::debug!("backfill data column sidecar over rpc");
                        let t_read = self.reader.acquire(ssz);
                        self.store.backfill_data_column(
                            t_read,
                            rsp.stream_id.peer(),
                            Instant::now(),
                            &mut |io| io.produce(producers),
                        );
                    }
                    silver_common::RpcResponse::ExecutionPayloadEnvelope {
                        fork_digest: _,
                        ssz,
                    } if id.is(DataKind::Envelope, Origin::Backfill) => {
                        let t_read = self.reader.acquire(ssz);
                        self.store.backfill_envelope(t_read, &mut |io| io.produce(producers));
                    }
                    silver_common::RpcResponse::Error { error, msg, len }
                        if id.origin == Origin::Backfill =>
                    {
                        let err_msg = String::from_utf8_lossy(&msg[..len]);
                        silver_log::error!(error, %err_msg, "backfill rpc error response");
                    }
                    _ => {}
                }
            }
        });

        let mut latest_status_event = None;

        adapter.consume(|beacon_event: BeaconStateEvent, producers| {
            let mut needs = |need: SyncNeed| {
                producers.sync_needs.produce(&need.into());
            };
            if let Some(latest) = self.handle_beacon_state_event(beacon_event, &mut needs) {
                latest_status_event.replace(latest);
            }
        });

        adapter.consume(|dc_event: DataColumnsEvent, producers| {
            if let DataColumnsEvent::Persist {
                ssz, origin, block_root, column_index, slot, ..
            } = dc_event
            {
                let sidecar_ssz = self.persist_reader.acquire(ssz);
                match sidecar_ssz.buffer() {
                    Ok(_) => self.store.add_data_column(
                        block_root,
                        column_index,
                        sidecar_ssz,
                        slot,
                        false,
                    ),
                    Err(e) => {
                        silver_log::error!(
                            ?e,
                            seq = sidecar_ssz.seq(),
                            ?origin,
                            slot,
                            column_index,
                            "persist data column buffer acquire failed"
                        );
                        StorageCounters::PersistAcquireFailed.inc();
                        producers.sync_needs.produce(
                            &SyncNeed::missing_column(block_root, slot, column_index).into(),
                        );
                    }
                }
            }
        });

        if let Some(BeaconStateEvent::Status { ssz, wall_slot, head_payload, .. }) =
            latest_status_event
        {
            self.on_status(&ssz, wall_slot, head_payload);
        }

        adapter.consume(|sync_update: SyncUpdate, _| self.store.sync_update(sync_update));

        adapter.consume(|peer_control: PeerControl, _| {
            if let PeerControl::PersistPeer { enr } = peer_control {
                self.store.persist_peer(enr);
            }
        });

        if !self.peers_loaded {
            self.peers_loaded = true;
            self.store.load_peers();
        }

        // Start a checkpoint persist when one is pending and none is in flight;
        // `file_io` then streams it one section per turn and commits at the end.
        if self.persist_pending && !self.store.checkpoint_in_flight() {
            self.persist_pending = false;
            self.store.begin_checkpoint(self.beacon_state.clone());
        }

        // Genesis validators root is constant post-genesis; latch it once the
        // reader has a published state. Feeds the per-slot served fork-digest.
        if self.genesis_validators_root.is_none() {
            self.genesis_validators_root =
                self.beacon_state.read(|v| v.imm.genesis_validators_root);
        }

        // Run store file i/o (also advances any in-flight checkpoint persist).
        let spec = &*self.spec;
        let gvr = self.genesis_validators_root;
        let fork_digest_at = move |slot: u64| match gvr {
            Some(gvr) => spec.fork_digest_at(slot / SLOTS_PER_EPOCH, &gvr),
            None => [0u8; 4],
        };
        let io =
            self.store.file_io(fork_digest_at, &mut self.delivery_producer, &mut |io| match io {
                IoEvent::P2pSend(p2p_send) => adapter.produce(p2p_send),
                IoEvent::PeerEvent(peer_event) => adapter.produce(peer_event),
                IoEvent::Need(need) => adapter.produce(need),
                IoEvent::ApiResponse(response) => adapter.produce(response),
            });
        // A failed write still finished, so it counts as progress.
        let progressed = io.unwrap_or_else(|e| {
            silver_log::error!(
                ?e,
                store_dir = self.store.store_dir(),
                "storage store file i/o failed"
            );
            true
        });
        #[cfg(feature = "thread_park")]
        if !progressed &&
            !adapter.did_work() &&
            let Some(spine_wake) = &mut self.spine_wake
        {
            spine_wake.wait(&mut self.store);
        }
        #[cfg(not(feature = "thread_park"))]
        let _ = progressed;
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub(crate) enum IoEvent {
    P2pSend(P2pSend),
    PeerEvent(PeerEvent),
    Need(SyncNeed),
    ApiResponse(BeaconApiResponse),
}

impl IoEvent {
    fn produce(self, producers: &mut SilverSpineProducers) {
        match self {
            IoEvent::P2pSend(send) => producers.p2p_send.produce(&send.into()),
            IoEvent::PeerEvent(event) => producers.peer_events.produce(&event.into()),
            IoEvent::Need(need) => producers.sync_needs.produce(&need.into()),
            IoEvent::ApiResponse(response) => {
                producers.beacon_api_responses.produce(&response.into())
            }
        };
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use silver_beacon_state_data::BeaconStateOwner;
    use silver_common::{DataColumnsEvent, TCache, TCacheId, TCacheProducer, test_util::ShmemDir};
    use tempfile::TempDir;

    use super::*;

    /// A spine produce ends the wait at once, and the wait takes the wake,
    /// so the next one blocks again.
    #[cfg(feature = "thread_park")]
    #[test]
    fn spine_signal_ends_the_disk_wait() {
        let dir = TempDir::new().unwrap();
        let spec = Arc::new(SpecConfig::mainnet());
        let mut store = Store::load(
            dir.path().to_str().unwrap().to_owned(),
            spec,
            CustodyChange::from_genesis(0),
        )
        .unwrap();
        let (mut spine_wake, waker) = SpineWake::new();
        flux::park::SIGNAL.register_waker(waker);

        flux::park::SIGNAL.signal();
        let started = std::time::Instant::now();
        spine_wake.wait(&mut store);
        assert!(started.elapsed() < IDLE_WAIT / 2, "woke on the signal");

        let mut poll_fd =
            libc::pollfd { fd: spine_wake.poll.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: `poll_fd` outlives the call.
        let ready = unsafe { libc::poll(&mut poll_fd, 1, 0) };
        assert_eq!(ready, 0, "the wake was taken");
    }

    /// Leftovers below a newer checkpoint anchor are not replayed; the anchor
    /// block's own envelope still is.
    #[test]
    fn replay_starts_at_the_anchor_block() {
        let entry = |slot: u64| ReplayEntry {
            slot,
            block: PathBuf::from(format!("b{slot}")),
            columns_on_disk: true,
            envelope: Some(PathBuf::from(format!("e{slot}"))),
        };
        let anchor = Some(PathBuf::from("finalized-e10"));
        let steps = ReplayStep::sequence(vec![entry(12), entry(5), entry(10)], 10, anchor);
        let paths: Vec<_> = steps.iter().map(|s| s.path().to_str().unwrap()).collect();
        assert_eq!(paths, ["b10", "e10", "b12", "e12"]);
    }

    /// A persisted-checkpoint anchor is no replay entry: its finalized
    /// envelope leads, so the first child's parent payload is verified.
    #[test]
    fn replay_leads_with_the_finalized_anchor_envelope() {
        let entry = |slot: u64| ReplayEntry {
            slot,
            block: PathBuf::from(format!("b{slot}")),
            columns_on_disk: true,
            envelope: Some(PathBuf::from(format!("e{slot}"))),
        };
        let anchor = Some(PathBuf::from("e10"));
        let steps = ReplayStep::sequence(vec![entry(12), entry(11)], 10, anchor);
        let paths: Vec<_> = steps.iter().map(|s| s.path().to_str().unwrap()).collect();
        assert_eq!(paths, ["e10", "b11", "e11", "b12", "e12"]);
    }

    /// Synthetic SignedBeaconBlock: message at 100, slot at [100..108), body
    /// at 184. `has_data_columns` is `blob_kzg_commitments_offset <
    /// execution_requests_offset`, so equal offsets ⇒ no columns.
    fn make_block(slot: u64, with_data_columns: bool) -> Vec<u8> {
        let mut b = vec![0u8; 784];
        b[0..4].copy_from_slice(&100u32.to_le_bytes());
        b[100..108].copy_from_slice(&slot.to_le_bytes());
        b[180..184].copy_from_slice(&84u32.to_le_bytes());
        let (blob_off, exec_off): (u32, u32) =
            if with_data_columns { (400, 500) } else { (500, 500) };
        b[184 + 388..184 + 392].copy_from_slice(&blob_off.to_le_bytes());
        b[184 + 392..184 + 396].copy_from_slice(&exec_off.to_le_bytes());
        b
    }

    fn status_ssz(head_slot: u64, finalized_epoch: u64) -> [u8; 92] {
        let mut ssz = [0u8; 92];
        ssz[36..44].copy_from_slice(&finalized_epoch.to_le_bytes());
        ssz[44..76].copy_from_slice(&[0xAB; 32]);
        ssz[76..84].copy_from_slice(&head_slot.to_le_bytes());
        ssz
    }

    fn empty_tile(store_dir: &str) -> StorageTile {
        empty_tile_with_columns(store_dir).0
    }

    /// Also returns the data-columns producer the tile's persist reader is on.
    fn empty_tile_with_columns(store_dir: &str) -> (StorageTile, TProducer) {
        let pg = TCache::producer(TCacheId::ControlProcessing, 1 << 16);
        let dc = TCache::producer(TCacheId::ControlSlot, 1 << 16);
        let rpc = TCache::producer(TCacheId::NetworkProcessing, 1 << 16);
        let boundary = TCache::producer(TCacheId::BoundaryProcessing, 1 << 16);
        let proposed = TCache::producer(TCacheId::ProposedColumns, 1 << 12);
        let rpc_columns = TCache::producer(TCacheId::RpcColumns, 1 << 16);
        let mut tile = StorageTile::new(
            TCacheTable::from_iter(
                [&pg, &dc, &rpc, &boundary, &proposed, &rpc_columns].map(|p| p.cache_ref()),
            ),
            TCache::producer(TCacheId::StorageDelivery, 1 << 16),
            BeaconStateOwner::empty_test(0).reader(),
            0,
            Arc::new(SpecConfig::mainnet()),
            store_dir.to_string(),
            true,
            &[],
        )
        .unwrap();
        tile.open_tcaches().unwrap();
        (tile, dc)
    }

    /// Backfill sidecars come straight from the network; live ones come
    /// forwarded by the columns tile, to be persisted.
    #[test]
    fn fetched_columns_are_readable_through_both_readers() {
        let directory = TempDir::new().unwrap();
        let mut tile = empty_tile(directory.path().to_str().unwrap());
        let mut ring = TCache::producer(TCacheId::RpcColumns, 1 << 16);
        let mut table = *tile.reader.table();
        table.set(ring.cache_ref());
        (tile.reader, tile.persist_reader) = (TCacheReader::new(table), TCacheReader::new(table));
        tile.open_tcaches().unwrap();
        let mut columns = TCacheReader::new(table);
        columns.open_forwarder(TileId::Columns, TCacheId::RpcColumns, TReadMode::Sliding).unwrap();

        let backfill = ring.write_with(7, |buf| buf.copy_from_slice(b"sidecar")).unwrap();
        let fetched = columns.acquire(backfill);
        for (reader, read) in
            [(&mut tile.reader, backfill), (&mut tile.persist_reader, fetched.to_read())]
        {
            assert_eq!(reader.acquire(read).buffer().unwrap().0, b"sidecar");
        }
    }

    #[test]
    fn idle_storage_follows_the_data_columns_floor_without_persist_events() {
        let directory = TempDir::new().unwrap();
        let (mut tile, mut producer) = empty_tile_with_columns(directory.path().to_str().unwrap());
        let base = ShmemDir::new().unwrap();
        let mut spine = Box::new(SilverSpine::new_with_base_dir(base.path(), None));
        let mut adapter = SpineAdapter::connect_tile(&tile, &mut spine);
        tile.loop_body(&mut adapter);
        let mut written = 0;
        while let Some(mut reservation) = producer.reserve(1024, false) {
            reservation.write_all(&[0; 1024]).unwrap();
            reservation.flush().unwrap();
            written += 1;
            assert!(written < 1000);
        }
        // The producing tile publishes at its loop end; then two passes here:
        // snapshot the producer floor, then apply it.
        producer.loop_start();
        tile.loop_body(&mut adapter);
        tile.loop_body(&mut adapter);
        assert!(producer.reserve(1024, false).is_some());
    }

    #[test]
    fn custody_change_is_persisted_for_the_next_boot() {
        let store_dir = format!("/tmp/test_storage_custody_{}", rand::random::<u32>());
        let _ = std::fs::remove_dir_all(&store_dir);
        let mut tile = empty_tile(&store_dir);

        let change = BeaconStateEvent::CustodyChange {
            custody_group_count: 16,
            columns: 0b11,
            from_slot: 64,
        };
        tile.handle_beacon_state_event(change, &mut |_| {});
        let persisted = PersistedCustody::new(Path::new(&store_dir)).load().unwrap();
        assert_eq!(persisted, Some(RaisedCustody { custody_group_count: 16, from_slot: 64 }));
        let _ = std::fs::remove_dir_all(&store_dir);
    }

    /// Private scheduling state substitutes for a checkpoint writer here;
    /// consumption is simulated, so this does not verify disk persistence.
    #[test]
    fn deferred_checkpoint_remains_eligible_and_repeated_status_does_not_reschedule() {
        let store_dir = format!("/tmp/test_storage_status_{}", rand::random::<u32>());
        let _ = std::fs::remove_dir_all(&store_dir);
        let mut tile = empty_tile(&store_dir);

        tile.on_status(&status_ssz(96, 2), 96 + CAUGHT_UP_SLACK_SLOTS + 1, PayloadResolution::Full);
        assert!(!tile.persist_pending, "checkpoint deferred while catching up");

        tile.on_status(&status_ssz(96, 2), 96, PayloadResolution::Full);
        assert!(
            tile.persist_pending,
            "caught up at the same finalization, the checkpoint is not lost"
        );

        tile.persist_pending = false;
        tile.on_status(&status_ssz(96, 2), 96, PayloadResolution::Full);
        assert!(!tile.persist_pending, "the same finalization was already scheduled");

        tile.on_status(&status_ssz(128, 3), 128, PayloadResolution::Full);
        assert!(tile.persist_pending, "an advanced finalization arms the next one");

        let _ = std::fs::remove_dir_all(&store_dir);
    }

    #[test]
    fn replay_skips_blocks_missing_custody_columns() {
        // Checkpoint at slot 32 plus three unfinalized blocks above it. Custody
        // set = {3, 7}. Needs-columns comes from the block bytes, presence
        // from the disk bitmask:
        //   slot 33 — has columns, full custody set on disk   ⇒ replayed
        //   slot 34 — has columns, only column 3 on disk      ⇒ skipped
        //   slot 35 — columnless block, nothing on disk       ⇒ replayed
        // Only the unavailable block is dropped; replay continues past it and
        // ends with Done so the peer manager resyncs the gap.
        let custody = (1u128 << 3) | (1u128 << 7);
        let store_dir = TempDir::new().unwrap();

        // Committed-checkpoint marker → last_persisted_finalized_slot = 32.
        let ckpt = store_dir.path().join("finalized_checkpoints/32");
        std::fs::create_dir_all(&ckpt).unwrap();
        std::fs::write(ckpt.join("32.ssz"), b"x").unwrap();

        // Unfinalized blocks: `<slot>_<parent>_<root>.ssz`. The root in the
        // name keys the column bitmask; needs-columns is parsed from the bytes.
        let unfin = store_dir.path().join("unfinalized");
        std::fs::create_dir_all(&unfin).unwrap();
        let (root_a, root_b, root_c) = ("a".repeat(64), "b".repeat(64), "c".repeat(64));
        for (slot, root, dc) in [(33, &root_a, true), (34, &root_b, true), (35, &root_c, false)] {
            std::fs::write(
                unfin.join(format!("{slot}_{}_{}.ssz", "0".repeat(64), root)),
                make_block(slot, dc),
            )
            .unwrap();
        }

        // Custody columns on disk: `<slot>_<root>_<column>.ssz`.
        let cols = store_dir.path().join("unfinalized_columns");
        std::fs::create_dir_all(&cols).unwrap();
        for col in [3, 7] {
            std::fs::write(cols.join(format!("33_{root_a}_{col}.ssz")), b"c").unwrap();
        }
        std::fs::write(cols.join(format!("34_{root_b}_3.ssz")), b"c").unwrap(); // partial

        let pg_tc = TCache::producer(TCacheId::ControlProcessing, 1 << 20);
        let dc_tc = TCache::producer(TCacheId::ControlSlot, 1 << 20);
        let rpc_tc = TCache::producer(TCacheId::NetworkProcessing, 1 << 20);
        let boundary_tc = TCache::producer(TCacheId::BoundaryProcessing, 1 << 20);
        let proposed_tc = TCache::producer(TCacheId::ProposedColumns, 1 << 12);
        let rpc_columns_tc = TCache::producer(TCacheId::RpcColumns, 1 << 12);

        let mut tile = StorageTile::new(
            TCacheTable::from_iter(
                [&pg_tc, &dc_tc, &rpc_tc, &boundary_tc, &proposed_tc, &rpc_columns_tc]
                    .map(|p| p.cache_ref()),
            ),
            TCache::producer(TCacheId::StorageDelivery, 1 << 20),
            BeaconStateOwner::empty_test(0).reader(),
            custody,
            Arc::new(SpecConfig::mainnet()),
            store_dir.path().to_str().unwrap().to_owned(),
            true,
            &[],
        )
        .unwrap();
        tile.open_tcaches().unwrap();
        assert_eq!(tile.replay_steps.len(), 3, "skip decided at replay, not load");

        // Spine + injector: the tile produces, the injector drains.
        let base = ShmemDir::new().unwrap();
        let mut spine = Box::new(SilverSpine::new_with_base_dir(base.path(), None));
        let mut tile_adapter = SpineAdapter::connect_tile(&tile, &mut spine);
        let inj = Injector;
        let mut inj_adapter = SpineAdapter::connect_tile(&inj, &mut spine);
        // Prime injector cursors while queues are empty.
        inj_adapter.consume(|_: DataColumnsEvent, _| {});
        inj_adapter.consume(|_: ReplayBlock, _| {});

        tile.syncing_strategy = Some(SyncingStrategy::ReplayDisk);
        tile.drive_replay(&mut tile_adapter);

        let mut das = 0;
        inj_adapter.consume(|_: DataColumnsEvent, _| das += 1);
        let (mut blocks, mut done) = (0, 0);
        inj_adapter.consume(|m: ReplayBlock, _| match m {
            ReplayBlock::Block { .. } => blocks += 1,
            ReplayBlock::Envelope { .. } => {}
            ReplayBlock::Done => done += 1,
        });

        assert_eq!(das, 0, "replay emits no separate DataColumnsAvailable event");
        assert_eq!(blocks, 2, "slots 33 and 35 replayed; 34 skipped");
        assert_eq!(done, 1, "replay terminated with Done");
        assert!(tile.replay_done);
    }

    struct Injector;

    impl Tile<SilverSpine> for Injector {
        fn loop_body(&mut self, _: &mut SpineAdapter<SilverSpine>) {}
    }
}

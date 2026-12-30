mod backfill;
mod by_root;
mod peers;
mod ranges;
mod select;
mod sync_window;
mod syncing;

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use backfill::Backfill;
use by_root::{ByRootRequests, Reason};
use peers::PeerView;
use silver_chain_spec::SpecConfig;
use silver_common::{
    AvoidedPeers, BeaconStateEvent, BlockStage, DataKind, Origin, PeerConnectionId, PeerEvent,
    PeerStatus, RequestId, RpcInbound, RpcOffence, RpcRequest, RpcRequestInbound, RpcResponse,
    RpcResponseInbound, SLOTS_PER_EPOCH, SyncAncestor, SyncNeed, SyncRequest, SyncUpdate,
    SyncingStrategy,
    ssz_view::{STATUS_V2_SIZE, StatusView},
};
use silver_peer::SyncingConfig;
use sync_window::{FETCH_CEILING, SyncWindow, column_ceiling};
use syncing::Syncing;

use crate::ControlCounters;

pub const BATCH: u64 = 64;
pub(super) const BACKFILL_BATCH: u64 = 32;

const SYNCING_STRATEGY_TIMEOUT_WINDOW: Duration = Duration::from_secs(15);

const ISSUE_RETRY_BACKOFF: Duration = Duration::from_millis(250);

/// How long to wait for a report of data being settled on the interested tile
/// before refetching it.
pub(super) const SETTLE_TIMEOUT: Duration = Duration::from_secs(2);

pub(super) const BACKFILL_SETTLE_TIMEOUT: Duration = Duration::from_secs(30);

pub enum SyncAction {
    /// Ask the peer manager to place this, with any peer but `exclude`. A peer
    /// in `avoid` ranks behind every other peer that has not stalled. The
    /// answer is whether any peer took it.
    Request {
        request_id: u64,
        request: SyncRequest,
        exclude: Option<PeerConnectionId>,
        avoid: AvoidedPeers,
    },
    /// Nobody can serve what we need; go looking for peers who can.
    DiscoverPeers,
    OmittedBlock(PeerConnectionId),
}

#[derive(Clone, Copy)]
pub(super) enum Placement {
    WithPeer,
    AwaitingPeer { retry_at: Instant },
}

impl Placement {
    pub(super) fn after_emit(placed: bool, now: Instant) -> Self {
        match placed {
            true => Self::WithPeer,
            false => Self::AwaitingPeer { retry_at: now + ISSUE_RETRY_BACKOFF },
        }
    }

    pub(super) fn needs_reoffer(self, now: Instant) -> bool {
        matches!(self, Self::AwaitingPeer { retry_at } if now >= retry_at)
    }
}

enum ReplayGate {
    Open,
    AwaitingStatus,
    Deciding { since: Instant },
    Decided,
}

impl ReplayGate {
    fn new(awaiting_local_replay: bool) -> Self {
        match awaiting_local_replay {
            true => Self::AwaitingStatus,
            false => Self::Open,
        }
    }

    fn is_pending(&self) -> bool {
        !matches!(self, Self::Open)
    }

    fn open(&mut self) {
        *self = Self::Open;
    }

    fn deciding_for(&mut self, now: Instant) -> Option<Duration> {
        match *self {
            Self::Open | Self::Decided => None,
            Self::AwaitingStatus => {
                *self = Self::Deciding { since: now };
                Some(Duration::ZERO)
            }
            Self::Deciding { since } => Some(now.saturating_duration_since(since)),
        }
    }

    fn decided(&mut self) {
        *self = Self::Decided;
    }
}

#[derive(Default)]
struct LocalView {
    have_status: bool,
    finalized_epoch: u64,
    finalized_root: [u8; 32],
    head_slot: u64,
    // Reorg gives us the common ancestor's slot before the next Status
    // supplies the new selected root.
    head_root: Option<[u8; 32]>,
    ancestor: Option<SyncAncestor>,
    wall_slot: u64,
}

impl LocalView {
    fn finalized_slot(&self) -> u64 {
        self.finalized_epoch.saturating_mul(SLOTS_PER_EPOCH)
    }
}

struct Ctx {
    cfg: SyncingConfig,
    custody_columns: u128,
    column_ceiling: u64,
    spec: Arc<SpecConfig>,
    next_request_id: u64,
    local: LocalView,
    /// The slot clock, where there is one: the local Status only moves with
    /// the head.
    clock_slot: Option<u64>,
    peers: PeerView,
    backfill: Backfill,
    root_requests: ByRootRequests,
}

impl Ctx {
    fn wall_slot(&self) -> Option<u64> {
        self.local.have_status.then_some(self.local.wall_slot).max(self.clock_slot)
    }

    fn admits_live_slot(&self, slot: u64) -> bool {
        slot > self.local.finalized_slot() &&
            self.wall_slot().is_some_and(|wall| {
                slot <= wall.saturating_add(self.cfg.pending.future_tolerance)
            })
    }
}

#[allow(clippy::large_enum_variant)]
enum Phase {
    Idle,
    Syncing(Syncing),
    Following,
    Stalled,
}

impl Phase {
    fn target(&self) -> Option<SyncUpdate> {
        match self {
            Self::Idle => None,
            Self::Syncing(s) => Some(s.target()),
            Self::Following => Some(SyncUpdate::Following),
            Self::Stalled => Some(SyncUpdate::Stalled),
        }
    }

    fn is_following(&self) -> bool {
        matches!(self, Self::Following)
    }

    fn column_claim(&self) -> Option<(u64, u64)> {
        match self {
            Self::Syncing(s) => s.inflight_span(DataKind::Columns),
            Self::Idle | Self::Following | Self::Stalled => None,
        }
    }

    fn on_terminator(
        &mut self,
        ctx: &mut Ctx,
        window: &mut SyncWindow,
        request_id: u64,
        peer: PeerConnectionId,
        delivered: bool,
        now: Instant,
    ) {
        if let Self::Syncing(s) = self {
            s.on_terminator(ctx, window, request_id, peer, delivered, now);
        }
    }

    fn on_reorg(&mut self) {
        if let Self::Syncing(s) = self {
            s.restart();
        }
    }

    fn note_report(&mut self, kind: DataKind, slot: u64) {
        if let Self::Syncing(s) = self {
            s.ranges.note_report(kind, slot);
        }
    }

    fn on_block_rejected(&mut self) {
        if let Self::Syncing(s) = self {
            s.on_block_rejected();
        }
    }

    /// Returns true when the chain was marked unavailable, so the caller
    /// re-runs target selection.
    fn drive(
        &mut self,
        ctx: &mut Ctx,
        window: &mut SyncWindow,
        now: Instant,
        emit: &mut impl FnMut(SyncAction) -> bool,
    ) -> bool {
        match self {
            Self::Syncing(s) => s.drive(ctx, window, now, emit),
            Self::Following => {
                ctx.backfill.drive(ctx.custody_columns, &mut ctx.next_request_id, now, emit);
                false
            }
            Self::Idle | Self::Stalled => false,
        }
    }
}

pub struct SyncEngine {
    ctx: Ctx,
    window: SyncWindow,
    /// The next status restarts the window at the imported head: at boot, and
    /// again once the on-disk replay has run.
    awaiting_start: bool,
    phase: Phase,
    published: Option<SyncUpdate>,
    dirty: bool,
    /// `has_block_gap()` is the only `select_target` input no event owns.
    prev_has_block_gap: bool,
    just_synced: bool,
    replay: ReplayGate,
}

impl SyncEngine {
    pub fn new(
        cfg: SyncingConfig,
        awaiting_local_replay: bool,
        custody_columns: u128,
        spec: Arc<SpecConfig>,
    ) -> Self {
        // Buffer discipline: coverage is only durable if every block we fetch
        // ahead can be parked.
        assert!(
            FETCH_CEILING <= cfg.pending.max_dc as u64,
            "fetch ceiling {FETCH_CEILING} exceeds max_dc {}",
            cfg.pending.max_dc
        );
        assert!(
            FETCH_CEILING <= cfg.pending.max_chain_len as u64 &&
                FETCH_CEILING <= cfg.pending.max_parents as u64,
            "fetch ceiling {FETCH_CEILING} exceeds the orphan bounds: max_chain_len {}, max_parents {}",
            cfg.pending.max_chain_len,
            cfg.pending.max_parents
        );

        // A staged block may want its columns and, once lapped, its bytes.
        let by_root_cap =
            cfg.pending.max_parents.saturating_add(cfg.pending.max_dc.saturating_mul(2));
        let lookup_ttl = Duration::from_millis(spec.slot_duration_ms()) * 3;
        Self {
            ctx: Ctx {
                custody_columns,
                column_ceiling: column_ceiling(
                    custody_columns,
                    spec.max_scheduled_blobs_per_block(),
                ),
                spec,
                next_request_id: 0,
                local: LocalView::default(),
                clock_slot: None,
                peers: PeerView::new(cfg.rejected_cap),
                cfg,
                backfill: Backfill::new(),
                root_requests: ByRootRequests::new(by_root_cap, lookup_ttl),
            },
            window: SyncWindow::new(),
            awaiting_start: true,
            phase: Phase::Idle,
            published: None,
            dirty: false,
            prev_has_block_gap: false,
            just_synced: false,
            replay: ReplayGate::new(awaiting_local_replay),
        }
    }

    pub fn maybe_choose_syncing_strategy(&mut self, now: Instant) -> Option<SyncingStrategy> {
        if !self.ctx.local.have_status {
            return None;
        }
        let deciding_for = self.replay.deciding_for(now)?;
        let strategy =
            match select::select_target(&self.ctx, self.has_block_gap(), self.phase.target()) {
                Some(SyncUpdate::SyncingFinalized { .. }) => SyncingStrategy::SyncFromPeers,
                _ if deciding_for >= SYNCING_STRATEGY_TIMEOUT_WINDOW => SyncingStrategy::ReplayDisk,
                _ => return None,
            };
        self.replay.decided();
        Some(strategy)
    }

    pub fn current_target(&self) -> Option<SyncUpdate> {
        self.phase.target()
    }

    fn has_block_gap(&self) -> bool {
        self.window.unknown_blocks_up_to_slot(self.ctx.local.wall_slot) >=
            self.ctx.cfg.head_lag_threshold_slots
    }

    pub fn fell_behind(&self) -> bool {
        matches!(self.phase, Phase::Following | Phase::Stalled) &&
            self.ctx.local.have_status &&
            self.has_block_gap()
    }

    pub fn take_just_synced(&mut self) -> bool {
        std::mem::take(&mut self.just_synced)
    }

    pub fn grow_custody(&mut self, columns: u128) {
        assert!(self.ctx.custody_columns & !columns == 0, "custody only grows");
        self.ctx.custody_columns = columns;
        self.ctx.column_ceiling =
            column_ceiling(columns, self.ctx.spec.max_scheduled_blobs_per_block());
        if let Phase::Syncing(syncing) = &mut self.phase {
            syncing.grow_custody(columns);
        }
    }

    pub fn set_clock_slot(&mut self, slot: u64) {
        let previous = self.ctx.clock_slot.replace(slot);
        if previous.map(|s| s / SLOTS_PER_EPOCH) != Some(slot / SLOTS_PER_EPOCH) {
            self.prune_settled_needs();
        }
    }

    pub fn on_peer_event(&mut self, event: PeerEvent, fork_digest: Option<[u8; 4]>) {
        match &event {
            PeerEvent::P2pPeerStatus { p2p_peer, status_ssz } => {
                if let Some(status) = checked_status(status_ssz, fork_digest) {
                    self.on_peer_status(*p2p_peer, status);
                }
            }
            PeerEvent::P2pDisconnect { p2p_peer, .. } => self.on_peer_disconnected(*p2p_peer),
            PeerEvent::RpcMisbehaviour {
                offence: RpcOffence::OutsideRange { request_id }, ..
            } => {
                if let Some(ranges) = self.ranges_for(*request_id) {
                    ranges.on_chunk_rejected(*request_id);
                }
            }
            _ => {}
        }
    }

    pub fn rpc_event(&mut self, rpc: &RpcInbound, fork_digest: Option<[u8; 4]>) {
        match rpc {
            RpcInbound::Response(RpcResponseInbound {
                application_id,
                response:
                    RpcResponse::BeaconBlock { .. } |
                    RpcResponse::DataColumnSidecar { .. } |
                    RpcResponse::ExecutionPayloadEnvelope { .. },
                ..
            }) => self.on_chunk_received(*application_id),
            RpcInbound::Request(RpcRequestInbound {
                stream_id,
                request: RpcRequest::StatusV2(status),
            }) |
            RpcInbound::Response(RpcResponseInbound {
                stream_id,
                response: RpcResponse::StatusV2(status),
                ..
            }) => {
                let status_ssz = PeerStatus::V2(*status);
                if let Some(status) = checked_status(&status_ssz, fork_digest) {
                    self.on_peer_status(stream_id.peer(), status);
                }
            }
            RpcInbound::Request(RpcRequestInbound {
                stream_id,
                request: RpcRequest::StatusV1(status),
            }) |
            RpcInbound::Response(RpcResponseInbound {
                stream_id,
                response: RpcResponse::StatusV1(status),
                ..
            }) => {
                let status_ssz = PeerStatus::V1(*status);
                if let Some(status) = checked_status(&status_ssz, fork_digest) {
                    self.on_peer_status(stream_id.peer(), status);
                }
            }
            _ => {}
        }
    }

    pub fn on_sync_need(&mut self, need: SyncNeed, now: Instant) {
        match need {
            SyncNeed::Lookup { root, slot, kind, columns } => {
                self.want(root, slot, kind, columns, Reason::Lookup, now);
            }
            SyncNeed::Dependency { root, slot: Some(slot), kind } => {
                self.want(root, slot, kind, 0, Reason::Dependency, now);
            }
            SyncNeed::Dependency { root, slot: None, kind } => {
                self.ctx.root_requests.release_dependency(root, kind);
            }
            SyncNeed::LostColumn { root, slot, column } => {
                let columns = 1u128 << column;
                self.want(root, slot, DataKind::Columns, columns, Reason::LostColumn, now);
            }
            SyncNeed::Missing { root, slot, kind, columns } => {
                self.want(root, slot, kind, columns, Reason::Missing(Origin::Live), now);
            }
            SyncNeed::Arrived { root, slot, kind } => match kind {
                DataKind::Columns => self.on_columns_covered(slot, root),
                DataKind::Envelope => self.on_envelope_covered(slot, root),
                DataKind::Block => {
                    // The window event may still be queued when we drive.
                    if let Phase::Syncing(s) = &mut self.phase {
                        s.note_arrival(root);
                    }
                    self.ctx.root_requests.retire(&root, kind, Origin::Live);
                }
            },
            // A waiting report has not been verified. A different root cannot
            // satisfy a known block or cancel its by-root request.
            SyncNeed::Waiting { root, slot, .. } if !self.window.accepts_data(slot, root) => {}
            SyncNeed::Waiting { root, slot, kind, columns } => match kind {
                // A by-root chase is left alone: the columns may still be lost
                // before their block validates.
                DataKind::Columns => {
                    self.window.columns_received(slot, columns);
                    self.phase.note_report(DataKind::Columns, slot);
                }
                DataKind::Envelope => self.on_envelope_covered(slot, root),
                DataKind::Block => debug_assert!(false, "a block waits as `BlockReceived`"),
            },
            SyncNeed::Persisted { kind, slot, columns_covered, parent_slot } => {
                self.ctx.backfill.on_persisted(kind, slot, columns_covered, parent_slot);
            }
            SyncNeed::BackfillPrefill(prefill) => {
                self.ctx.backfill.on_prefill(prefill, &mut self.ctx.root_requests)
            }
        }
    }

    fn want(
        &mut self,
        root: [u8; 32],
        slot: u64,
        kind: DataKind,
        columns: u128,
        reason: Reason,
        now: Instant,
    ) {
        if !self.ctx.admits_live_slot(slot) ||
            (kind == DataKind::Columns && slot <= self.data_availability_floor()) ||
            self.ctx.peers.is_rejected(&root)
        {
            return;
        }
        self.ctx.root_requests.want(root, kind, columns, reason, slot, now);
    }

    /// Status is handled separately - to only consume the latest one and in
    /// sync with the other part of the Control tile.
    pub fn on_beacon_state_event(&mut self, event: &BeaconStateEvent) {
        match *event {
            BeaconStateEvent::BlockRejected { block_root, .. } => {
                self.on_block_rejected(block_root)
            }
            BeaconStateEvent::ReplayComplete => self.on_replay_complete(),
            BeaconStateEvent::SyncGap { parent_slot, child_slot, child_root }
                if matches!(self.phase, Phase::Syncing(_)) =>
            {
                self.window.selected_gap(parent_slot, child_slot, child_root);
            }
            BeaconStateEvent::BlockReceived {
                slot,
                block_root,
                parent_root,
                parent_slot,
                parent_empty,
                stage,
                ..
            } => {
                let accepted = self.on_block_received(slot, block_root, stage);
                if matches!(self.phase, Phase::Syncing(_)) &&
                    matches!(stage, BlockStage::Applied | BlockStage::AlreadyKnown)
                {
                    self.ctx.peers.check_empty(slot, block_root, parent_root);
                }
                if accepted &&
                    parent_empty &&
                    matches!(stage, BlockStage::Applied | BlockStage::AlreadyKnown) &&
                    let Some(parent_slot) = parent_slot &&
                    self.window.accepts_data(parent_slot, parent_root)
                {
                    self.window.payload_withheld(parent_slot);
                    self.phase.note_report(DataKind::Envelope, parent_slot);
                    self.phase.note_report(DataKind::Columns, parent_slot);
                }
            }
            BeaconStateEvent::Reorg { lca_slot } => self.on_reorg(lca_slot),
            _ => {}
        }
    }

    fn on_peer_status(&mut self, peer: PeerConnectionId, status: &[u8]) {
        let finalized_root = *StatusView::finalized_root(status);
        let (head_slot, finalized_epoch) =
            (StatusView::head_slot(status), StatusView::finalized_epoch(status));
        silver_log::debug!(?peer, head_slot, finalized_epoch, "sync: peer status");
        if self.ctx.peers.is_rejected(&finalized_root) {
            return;
        }
        let wall_slot = self.ctx.wall_slot();
        let block_request = match &self.phase {
            Phase::Syncing(s) => s.ranges.block_request(),
            _ => None,
        };
        if self.ctx.peers.upsert(peer, status, wall_slot, &self.ctx.cfg, block_request) {
            self.ctx.peers.retry_chains_backed_by(peer);
        }
        self.mark_dirty();
    }

    fn on_peer_disconnected(&mut self, peer: PeerConnectionId) {
        self.dirty |= self.ctx.peers.remove(peer);
    }

    pub fn on_local_status(
        &mut self,
        status: &[u8; STATUS_V2_SIZE],
        ancestor: Option<SyncAncestor>,
        wall_slot: u64,
    ) {
        let head_slot = StatusView::head_slot(status);
        let finalized_epoch = StatusView::finalized_epoch(status);
        silver_log::debug!(head_slot, finalized_epoch, wall_slot, "sync: local status updated");
        self.ctx.local = LocalView {
            have_status: true,
            head_slot,
            head_root: Some(*StatusView::head_root(status)),
            ancestor,
            finalized_epoch,
            finalized_root: *StatusView::finalized_root(status),
            wall_slot,
        };
        self.window.set_floor(self.ctx.local.finalized_slot());
        if self.awaiting_start || matches!(self.phase, Phase::Following | Phase::Stalled) {
            self.window.set_tail(head_slot);
        }
        self.awaiting_start = false;
        self.prune_settled_needs();
        self.mark_dirty();
    }

    fn on_block_rejected(&mut self, block_root: [u8; 32]) {
        self.ctx.peers.mark_rejected(block_root);
        self.ctx.root_requests.retire_all(&block_root);
        self.window.forget_parked();
        self.phase.on_block_rejected();
        self.mark_dirty();
    }

    fn on_replay_complete(&mut self) {
        self.replay.open();
        self.awaiting_start = true;
        self.mark_dirty();
    }

    pub fn on_terminator(
        &mut self,
        request_id: u64,
        peer: PeerConnectionId,
        delivered: bool,
        now: Instant,
    ) {
        self.ctx.backfill.on_terminator(
            &self.ctx.peers,
            &mut self.ctx.root_requests,
            request_id,
            peer,
            delivered,
            now,
        );
        self.phase.on_terminator(&mut self.ctx, &mut self.window, request_id, peer, delivered, now);
    }

    fn ranges_for(&mut self, request_id: u64) -> Option<&mut ranges::Ranges> {
        match RequestId::from(request_id).origin {
            Origin::Backfill => Some(&mut self.ctx.backfill.ranges),
            Origin::Live => match &mut self.phase {
                Phase::Syncing(s) => Some(&mut s.ranges),
                _ => None,
            },
        }
    }

    fn on_chunk_received(&mut self, request_id: u64) {
        if let Some(ranges) = self.ranges_for(request_id) {
            ranges.on_chunk_received(request_id);
        }
    }

    fn on_block_received(&mut self, slot: u64, block_root: [u8; 32], stage: BlockStage) -> bool {
        let applied = matches!(stage, BlockStage::Applied | BlockStage::AlreadyKnown);
        // An import on a sibling cannot reopen a selected gap. Reorg does that.
        let accepted = self.window.accepts_block(slot, block_root);
        if accepted {
            self.window.block_received(slot, block_root, applied);
        }
        // Either queue can report the target first. Only Arrived can
        // settle other reasons, because it is ordered with later losses.
        if let Phase::Syncing(s) = &mut self.phase &&
            s.note_block(block_root)
        {
            self.ctx.root_requests.retire_target(block_root);
        }
        self.phase.note_report(DataKind::Block, slot);
        accepted
    }

    fn on_envelope_covered(&mut self, slot: u64, block_root: [u8; 32]) {
        self.ctx.root_requests.retire(&block_root, DataKind::Envelope, Origin::Live);
        if self.window.accepts_data(slot, block_root) {
            self.window.envelope_covered(slot);
        }
        self.phase.note_report(DataKind::Envelope, slot);
    }

    fn on_columns_covered(&mut self, slot: u64, block_root: [u8; 32]) {
        self.ctx.root_requests.retire(&block_root, DataKind::Columns, Origin::Live);
        if self.window.accepts_data(slot, block_root) {
            self.window.columns_covered(slot);
        }
        self.phase.note_report(DataKind::Columns, slot);
    }

    fn on_reorg(&mut self, lca_slot: u64) {
        self.ctx.peers.clear_empty();
        silver_log::info!(lca_slot, "sync: reorg, dropping coverage above the ancestor");
        if self.ctx.local.head_slot > lca_slot {
            self.ctx.local.head_slot = lca_slot;
            self.ctx.local.head_root = None;
            self.ctx.local.ancestor = None;
        }
        self.mark_dirty();
        self.window.set_tail(self.window.tail().min(lca_slot));
        self.window.drop_above(lca_slot);
        self.phase.on_reorg();
    }

    fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    pub fn advance(&mut self) -> Option<SyncUpdate> {
        let has_block_gap = self.has_block_gap();
        let dirty = std::mem::take(&mut self.dirty);
        if !dirty && has_block_gap == self.prev_has_block_gap {
            return None;
        }

        self.prev_has_block_gap = has_block_gap;
        self.enter_phase_for(select::select_target(&self.ctx, has_block_gap, self.phase.target()));

        let target = self.phase.target()?;
        if self.published == Some(target) {
            return None;
        }
        let previous = self.published.replace(target);
        silver_log::info!("Sync target updated from: {previous:?} to {target:?}");
        self.prune_settled_needs();
        Some(target)
    }

    fn data_availability_floor(&self) -> u64 {
        let finalized_slot = self.ctx.local.finalized_slot();
        // Peer Manager can place a request at the retention start itself.
        let start =
            self.ctx.spec.data_column_retention_start_slot(self.ctx.wall_slot().unwrap_or(0));
        self.published
            .map_or(finalized_slot, |t| t.data_availability_floor(finalized_slot))
            .max(start.saturating_sub(1))
    }

    fn prune_settled_needs(&mut self) {
        self.ctx
            .root_requests
            .prune_settled(self.ctx.local.finalized_slot(), self.data_availability_floor());
    }

    fn enter_phase_for(&mut self, chosen: Option<SyncUpdate>) {
        if self.replay.is_pending() && !chosen.is_some_and(SyncUpdate::is_syncing) {
            return;
        }

        if self.phase.target() == chosen {
            return;
        }

        if let Phase::Syncing(s) = &self.phase {
            self.ctx.peers.clear_empty();
            self.ctx.root_requests.retire_target(s.chain_root());
        }
        self.just_synced |=
            matches!(chosen, Some(SyncUpdate::Following)) && !self.phase.is_following();
        self.phase = match chosen {
            None => Phase::Idle,
            Some(SyncUpdate::Following) => {
                // The status that completed the sync may also have crossed
                // skipped slots that are still open in the range window.
                self.window.set_tail(self.ctx.local.head_slot);
                Phase::Following
            }
            Some(SyncUpdate::Stalled) => Phase::Stalled,
            Some(target) => {
                // Coverage above the imported head came from gossip on the
                // chain we are leaving; the new target is chased from the head.
                let head = self.ctx.local.head_slot;
                self.window.set_tail(self.window.tail().min(head));
                self.window.drop_above(self.window.tail());
                Phase::Syncing(Syncing::new(target, self.ctx.custody_columns))
            }
        };
    }

    pub fn drive_requests(&mut self, now: Instant, emit: &mut impl FnMut(SyncAction) -> bool) {
        for peer in self.ctx.peers.omissions.drain(..) {
            emit(SyncAction::OmittedBlock(peer));
        }
        if self.replay.is_pending() {
            self.ctx.root_requests.expire(now);
            return;
        }

        if let Phase::Syncing(s) = &mut self.phase {
            s.retry_requests(&mut self.ctx, &mut self.window, now, emit);
        }
        let claim = self.phase.column_claim();
        self.ctx.root_requests.drive(
            &mut self.ctx.next_request_id,
            now,
            |slot| claim.is_some_and(|(start, end)| (start..=end).contains(&slot)),
            emit,
        );

        self.dirty |= self.phase.drive(&mut self.ctx, &mut self.window, now, emit);
    }
}

/// A peer `Status` worth aggregating: `None` for a malformed payload or a
/// wrong-fork-digest peer (which PM evicts before aggregating).
fn checked_status(status_ssz: &PeerStatus, our_fork_digest: Option<[u8; 4]>) -> Option<&[u8]> {
    let buf: &[u8] = match status_ssz {
        PeerStatus::V1(b) => b,
        PeerStatus::V2(b) => b,
    };
    if !StatusView::check_size(buf) {
        return None;
    }
    if let Some(fd) = our_fork_digest &&
        *StatusView::fork_digest(buf) != fd
    {
        silver_log::info!("peer status fork digest mismatch");
        return None;
    }
    Some(buf)
}

#[cfg(test)]
mod tests;

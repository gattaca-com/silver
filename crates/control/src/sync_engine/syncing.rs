use std::time::{Duration, Instant};

use silver_common::{DataKind, Origin, PeerConnectionId, Scope, SyncUpdate, hex32};

use super::{
    BATCH, ControlCounters, Ctx, SETTLE_TIMEOUT, SyncAction,
    ranges::Ranges,
    sync_window::{Needs, Slot, SyncWindow},
};

pub(super) const TAIL_UNAVAILABLE_TIMEOUT: Duration = Duration::from_secs(8);
pub(super) const CHAIN_UNAVAILABLE_TIMEOUT: Duration = Duration::from_secs(32);

#[derive(Default)]
struct Stall {
    since: Option<Instant>,
    reported: Option<Slot>,
    abandoned: Option<Slot>,
}

pub(super) struct Syncing {
    target: SyncUpdate,
    pub(super) ranges: Ranges,
    stall: Stall,
    target_seen: bool,
    arrivals_stale: bool,
}

impl Syncing {
    pub(super) fn new(target: SyncUpdate, custody_columns: u128) -> Self {
        debug_assert!(target.is_syncing(), "`Syncing` requires a head or finalized checkpoint");
        Self {
            target,
            ranges: Ranges::new(Origin::Live, BATCH, custody_columns, SETTLE_TIMEOUT),
            stall: Stall::default(),
            target_seen: false,
            arrivals_stale: false,
        }
    }

    pub(super) fn grow_custody(&mut self, columns: u128) {
        self.ranges.set_columns(columns);
    }

    pub(super) fn target(&self) -> SyncUpdate {
        self.target
    }

    pub(super) fn restart(&mut self) {
        self.ranges.reset();
        self.stall = Stall::default();
        self.target_seen = false;
    }

    /// The tail did not move, so the stall keeps its age: rejections must not
    /// put off giving up on the chain.
    pub(super) fn on_block_rejected(&mut self) {
        self.ranges.reset();
        // A parked target may have been dropped along with a rejected parent.
        // Its arrival can still be queued on `sync_needs`, read after this.
        self.target_seen = false;
        self.arrivals_stale = true;
    }

    pub(super) fn note_arrival(&mut self, root: [u8; 32]) {
        if !self.arrivals_stale {
            self.note_block(root);
        }
    }

    /// True on the first receipt of this target.
    pub(super) fn note_block(&mut self, root: [u8; 32]) -> bool {
        if self.target_seen || root != self.chain_root() {
            return false;
        }
        self.target_seen = true;
        true
    }

    pub(super) fn retry_requests(
        &mut self,
        ctx: &mut Ctx,
        window: &mut SyncWindow,
        now: Instant,
        emit: &mut impl FnMut(SyncAction) -> bool,
    ) {
        self.arrivals_stale = false;
        // A selected link and the last RPC terminator can arrive together.
        // Settle the gap before spending the next peer's quota on a retry.
        self.advance_tail(ctx, window, now);
        self.ranges.retire_overtaken(window.tail());
        let seeking_child = self.ranges.retrying_empty_blocks();
        let blocked = self.ranges.blocked_probe();
        self.ranges.reoffer_unplaced(now, emit);
        // By-root has a separate quota. A distant target can itself be
        // the next child. Beacon State still bounds any missing-parent chase.
        let slot = self.target.target_slot().expect("syncing has a target");
        if !self.target_seen &&
            ctx.admits_live_slot(slot) &&
            (ctx.local.head_slot >= slot ||
                window.tail() >= slot ||
                window.seen_blocks(slot).count > 0 ||
                blocked ||
                (slot <= window.ceiling() &&
                    seeking_child &&
                    self.ranges.inflight_span(DataKind::Block).is_none()))
        {
            ctx.root_requests.want_target(self.chain_root(), slot, now);
        }
    }

    pub(super) fn chain_root(&self) -> [u8; 32] {
        self.target.target_root().expect("syncing has a target")
    }

    fn needs(&self, ctx: &Ctx) -> Needs {
        Needs {
            data_availability_floor: self
                .target
                .data_availability_floor(ctx.local.finalized_slot()),
            custody: ctx.custody_columns,
            gloas_fork_slot: ctx.spec.gloas_fork_slot(),
            column_ceiling: ctx.column_ceiling,
        }
    }

    pub(super) fn inflight_span(&self, kind: DataKind) -> Option<(Slot, Slot)> {
        self.ranges.inflight_span(kind)
    }

    pub(super) fn on_terminator(
        &mut self,
        ctx: &mut Ctx,
        window: &mut SyncWindow,
        request_id: u64,
        peer: PeerConnectionId,
        delivered: bool,
        now: Instant,
    ) {
        // Column silence proves nothing: the peer may custody none of ours.
        let attempt = self.ranges.block_request();
        let Some((kind, span)) =
            self.ranges.on_terminator(&ctx.peers, request_id, peer, delivered, now)
        else {
            return;
        };
        match kind {
            DataKind::Block => ctx.peers.note_empty(peer, attempt, span.0..=span.1),
            DataKind::Envelope => {
                let needs = self.needs(ctx);
                (span.0..=span.1).for_each(|slot| window.note_envelope_silence(slot, needs));
            }
            DataKind::Columns => {}
        }
    }

    /// Returns true when the chain was marked unavailable, so the caller
    /// re-runs target selection.
    pub(super) fn drive(
        &mut self,
        ctx: &mut Ctx,
        window: &mut SyncWindow,
        now: Instant,
        emit: &mut impl FnMut(SyncAction) -> bool,
    ) -> bool {
        let abandoned = self.report_stalled_tail(ctx, window, now, emit);
        self.issue_requests(ctx, window, now, emit);
        abandoned
    }

    fn advance_tail(&mut self, ctx: &Ctx, window: &mut SyncWindow, now: Instant) {
        let needs = self.needs(ctx);
        if window.advance_tail(self.target.end_slot(), needs) {
            self.stall = Stall::default();
        } else {
            self.stall.since.get_or_insert(now);
        }
    }

    fn report_stalled_tail(
        &mut self,
        ctx: &mut Ctx,
        window: &mut SyncWindow,
        now: Instant,
        emit: &mut impl FnMut(SyncAction) -> bool,
    ) -> bool {
        let Some(since) = self.stall.since else { return false };
        let stalled_for = now.saturating_duration_since(since);
        let slot = window.tail().saturating_add(1);

        if stalled_for >= TAIL_UNAVAILABLE_TIMEOUT && self.stall.reported != Some(slot) {
            self.stall.reported = Some(slot);
            ControlCounters::TailUnavailable.inc();
            emit(SyncAction::DiscoverPeers);
            let (needs_outstanding, oldest) = ctx.root_requests.outstanding();
            let arrivals = window.seen_blocks(slot);
            let (coverage, needs) = (window.coverage(slot), self.needs(ctx));
            let owed: Vec<_> = DataKind::ALL
                .into_iter()
                .filter(|&kind| coverage.owes(kind, slot, needs))
                .collect();
            silver_log::error!(
                owed_from = slot,
                ?owed,
                applied_head = ctx.local.head_slot,
                ?coverage,
                block_root = (arrivals.count > 0).then(|| hex32(&arrivals.root)),
                blocks_seen = arrivals.count,
                asked_for_blocks = ?self.inflight_span(DataKind::Block),
                ?stalled_for,
                target = ?self.target,
                needs_outstanding,
                need_root = oldest.as_ref().map(|n| hex32(&n.root)),
                need_kind = ?oldest.as_ref().map(|n| n.kind),
                need_wanted_at = oldest.as_ref().map(|n| n.wanted_at),
                need_attempts = oldest.as_ref().map(|n| n.attempts),
                "sync stalled: no peer served this slot's missing coverage"
            );
        }

        if stalled_for < CHAIN_UNAVAILABLE_TIMEOUT || self.stall.abandoned == Some(slot) {
            return false;
        }
        self.stall.abandoned = Some(slot);
        let arrivals = window.seen_blocks(slot);
        ctx.peers.mark_unavailable(self.chain_root());
        silver_log::error!(
            owed_from = slot,
            coverage = ?window.coverage(slot),
            block_root = (arrivals.count > 0).then(|| hex32(&arrivals.root)),
            blocks_seen = arrivals.count,
            ?stalled_for,
            target = ?self.target,
            "sync stalled on one slot: marking the chain unavailable for selection"
        );
        true
    }

    fn issue_requests(
        &mut self,
        ctx: &mut Ctx,
        window: &mut SyncWindow,
        now: Instant,
        emit: &mut impl FnMut(SyncAction) -> bool,
    ) {
        if !ctx.local.have_status {
            return;
        }
        let needs = self.needs(ctx);
        let target = self.target;
        self.ranges.issue(window, target.end_slot(), needs, &mut ctx.next_request_id, now, &mut |action| {
            if let SyncAction::Request { request, .. } = &action &&
                let Scope::Range { start, count } = request.scope
            {
                silver_log::info!(kind = ?request.kind, start, count, ?target, "sync: range request");
            }
            emit(action)
        });
    }
}

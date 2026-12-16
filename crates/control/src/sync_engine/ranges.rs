use std::time::{Duration, Instant};

use silver_common::{
    AvoidedPeers, DataKind, Origin, PeerConnectionId, RequestId, Scope, SyncRequest,
};

use super::{
    ControlCounters, Placement, SyncAction,
    peers::PeerView,
    sync_window::{Needs, Slot, SyncWindow},
};

#[derive(Clone, Copy)]
struct Range {
    request_id: u64,
    start: Slot,
    count: u64,
    columns: u128,
}

impl Range {
    fn end(self) -> Slot {
        self.start.saturating_add(self.count.saturating_sub(1))
    }

    fn covers(self, slot: Slot) -> bool {
        (self.start..=self.end()).contains(&slot)
    }

    fn action(
        self,
        kind: DataKind,
        origin: Origin,
        exclude: Option<PeerConnectionId>,
        avoid: AvoidedPeers,
    ) -> SyncAction {
        SyncAction::Request {
            request_id: self.request_id,
            request: SyncRequest {
                kind,
                origin,
                scope: Scope::Range { start: self.start, count: self.count },
                columns: self.columns,
            },
            exclude,
            avoid,
        }
    }
}

/// Peers whose answer left `start`, the first slot asked for, still owed.
#[derive(Clone, Copy, Default)]
struct Unhelpful {
    start: Slot,
    peers: AvoidedPeers,
}

#[derive(Clone, Copy)]
struct Inflight {
    range: Range,
    placement: Placement,
    received: u32,
    reported: u32,
    silent_from: Option<PeerConnectionId>,
}

#[derive(Clone, Copy)]
struct Settling {
    range: Range,
    received: u32,
    reported: u32,
    progress_at: u32,
    since: Instant,
}

impl Settling {
    fn holds(&mut self, start: Slot, now: Instant, settle: Duration) -> bool {
        if !self.range.covers(start) || self.reported >= self.received {
            return false;
        }
        if self.reported != self.progress_at {
            (self.progress_at, self.since) = (self.reported, now);
        }
        now.saturating_duration_since(self.since) < settle
    }
}

#[derive(Clone, Copy, Default)]
enum RangeState {
    #[default]
    Idle,
    WithPeers(Inflight),
    Settling(Settling),
}

pub(super) struct Ranges {
    origin: Origin,
    batch: u64,
    columns: u128,
    settle: Duration,
    ranges: [RangeState; 3],
    unhelpful: [Unhelpful; 3],
}

impl Ranges {
    pub(super) fn new(origin: Origin, batch: u64, columns: u128, settle: Duration) -> Self {
        Self {
            origin,
            batch,
            columns,
            settle,
            ranges: [RangeState::Idle; 3],
            unhelpful: [Unhelpful::default(); 3],
        }
    }

    pub(super) fn set_columns(&mut self, columns: u128) {
        self.columns = columns;
    }

    pub(super) fn reset(&mut self) {
        self.ranges = [RangeState::Idle; 3];
    }

    fn inflight_of(&mut self, request_id: u64) -> Option<(DataKind, &mut Inflight)> {
        self.ranges.iter_mut().enumerate().find_map(|(i, state)| match state {
            RangeState::WithPeers(r) if r.range.request_id == request_id => {
                Some((DataKind::ALL[i], r))
            }
            _ => None,
        })
    }

    pub(super) fn inflight_span(&self, kind: DataKind) -> Option<(Slot, Slot)> {
        match self.ranges[kind.index()] {
            RangeState::WithPeers(r) => Some((r.range.start, r.range.end())),
            RangeState::Idle | RangeState::Settling(_) => None,
        }
    }

    pub(super) fn on_chunk_received(&mut self, request_id: u64) {
        if let Some((_, r)) = self.inflight_of(request_id) {
            r.received = r.received.saturating_add(1);
        }
    }

    pub(super) fn missing_block_witness(&self) -> bool {
        matches!(
            self.ranges[DataKind::Block.index()],
            RangeState::WithPeers(Inflight {
                silent_from: Some(_),
                placement: Placement::AwaitingPeer { .. },
                ..
            })
        )
    }

    pub(super) fn note_report(&mut self, kind: DataKind, slot: Slot) {
        self.report(kind, |range| range.covers(slot));
    }

    /// A dropped chunk still disproves silence. Its rejection settles exactly
    /// one receipt, even if the report beats the chunk or follows the EOF.
    pub(super) fn on_chunk_rejected(&mut self, request_id: u64) {
        self.report(RequestId::from(request_id).kind, |range| range.request_id == request_id);
    }

    fn report(&mut self, kind: DataKind, matches: impl FnOnce(Range) -> bool) {
        let (range, reported) = match &mut self.ranges[kind.index()] {
            RangeState::WithPeers(r) => (r.range, &mut r.reported),
            RangeState::Settling(s) => (s.range, &mut s.reported),
            RangeState::Idle => return,
        };
        if matches(range) {
            *reported = reported.saturating_add(1);
        }
    }

    /// Returns a span that two peers holding it answered with silence. One
    /// peer's silence is not believed: it re-offers the range to any other
    /// peer. A peer holds an envelope span only below its head: the head's
    /// payload may not be revealed yet.
    pub(super) fn on_terminator(
        &mut self,
        peers: &PeerView,
        request_id: u64,
        peer: PeerConnectionId,
        delivered: bool,
        now: Instant,
    ) -> Option<(DataKind, (Slot, Slot))> {
        let (kind, r) = self.inflight_of(request_id)?;
        let (range, received, reported) = (r.range, r.received, r.reported);
        let span = (range.start, range.end());
        let held_up_to = match kind {
            DataKind::Envelope => span.1.saturating_add(1),
            DataKind::Block | DataKind::Columns => span.1,
        };
        let silent = delivered &&
            received == 0 &&
            kind != DataKind::Columns &&
            peers.claims_span(peer, span.0..=held_up_to);
        let confirmed = silent && r.silent_from.is_some_and(|first| first != peer);
        // A confirming request that fails, or lands on a peer without the
        // span, must not erase the first silence: the range would go back to
        // the silent peer.
        if !confirmed && received == 0 && (silent || r.silent_from.is_some()) {
            silver_log::debug!(?peer, start = span.0, end = span.1, "silent range, confirming");
            r.silent_from.get_or_insert(peer);
            r.placement = Placement::AwaitingPeer { retry_at: now };
            if delivered {
                self.unhelpful[kind.index()].peers.push(peer);
            }
            return None;
        }

        // Columns come from several peers, each holding a part.
        if delivered && kind != DataKind::Columns {
            self.unhelpful[kind.index()].peers.push(peer);
        }

        // Silence leaves nothing in anyone's hands to wait for, so the span is
        // free to be offered to another peer at once.
        self.ranges[kind.index()] = match delivered && received > 0 {
            true => RangeState::Settling(Settling {
                range,
                received,
                reported,
                progress_at: reported,
                since: now,
            }),
            false => RangeState::Idle,
        };
        silent.then_some((kind, span))
    }

    pub(super) fn reoffer_unplaced(
        &mut self,
        now: Instant,
        emit: &mut impl FnMut(SyncAction) -> bool,
    ) {
        for kind in DataKind::ALL {
            let RangeState::WithPeers(mut r) = self.ranges[kind.index()] else { continue };
            if !r.placement.needs_reoffer(now) {
                continue;
            }
            let avoid = self.unhelpful[kind.index()].peers;
            let placed = emit(r.range.action(kind, self.origin, r.silent_from, avoid));
            r.placement = Placement::after_emit(placed, now);
            self.ranges[kind.index()] = RangeState::WithPeers(r);
        }
    }

    pub(super) fn retire_overtaken(&mut self, tail: Slot) {
        for state in &mut self.ranges {
            let end = match state {
                RangeState::WithPeers(r) => r.range.end(),
                RangeState::Settling(s) => s.range.end(),
                RangeState::Idle => continue,
            };
            if end <= tail {
                *state = RangeState::Idle;
            }
        }
    }

    /// Columns already stored for a slot are not asked for again. A range
    /// names at least one column, so an empty union asks for all of them.
    fn columns_missing(&self, window: &SyncWindow, start: Slot, end: Slot, needs: Needs) -> u128 {
        let missing = (start..=end)
            .map(|slot| (slot, window.coverage(slot)))
            .filter(|(slot, coverage)| coverage.owes(DataKind::Columns, *slot, needs))
            .fold(0, |missing, (_, coverage)| missing | coverage.columns_missing(self.columns));
        if missing == 0 { self.columns } else { missing }
    }

    /// A kind already in flight, or still settling over the slot the next range
    /// would start at, is left alone.
    pub(super) fn issue(
        &mut self,
        window: &SyncWindow,
        up_to: Slot,
        needs: Needs,
        next_id: &mut u64,
        now: Instant,
        emit: &mut impl FnMut(SyncAction) -> bool,
    ) {
        // A block fetched past the columns the ring holds waits for them and
        // chases them by root.
        let mut ceiling = window.ceiling();
        if needs.reachable(DataKind::Columns, up_to.min(ceiling)) {
            ceiling = ceiling.min(window.tail().saturating_add(needs.column_ceiling));
        }
        let last = up_to.min(ceiling);
        // The ceiling rises with the tail one slot at a time, so a range it
        // cuts short waits until a whole batch fits under it.
        let shortest = self.batch.min(ceiling - window.tail());
        for kind in DataKind::ALL {
            let state = &mut self.ranges[kind.index()];
            if matches!(state, RangeState::WithPeers(_)) || !needs.reachable(kind, last) {
                continue;
            }
            let Some(start) = (window.tail().saturating_add(1)..=last)
                .find(|&slot| window.coverage(slot).owes(kind, slot, needs))
            else {
                continue;
            };
            if last < up_to && last - start < shortest - 1 {
                continue;
            }
            if let RangeState::Settling(settling) = state &&
                settling.holds(start, now, self.settle)
            {
                continue;
            }
            // Trim both ends to what is owed: `start` already skipped what we
            // hold below, and gossip fills the top of the window while the
            // middle is still being fetched.
            let cap = last.min(start.saturating_add(self.batch.saturating_sub(1)));
            // Isolate a live block gap. A response containing the child
            // could never give two peers a chance to confirm the gap alone.
            let owed = |&slot: &Slot| window.coverage(slot).owes(kind, slot, needs);
            let end = if self.origin == Origin::Live && kind == DataKind::Block {
                (start..=cap).take_while(owed).last()
            } else {
                (start..=cap).rev().find(owed)
            }
            .unwrap_or(start);
            let count = end.saturating_sub(start).saturating_add(1);
            let request_id = RequestId::next(kind, self.origin, next_id);
            let columns = match kind {
                DataKind::Columns => self.columns_missing(window, start, end, needs),
                DataKind::Block | DataKind::Envelope => self.columns,
            };
            let range = Range { request_id, start, count, columns };

            // A good answer covers the first slot it was asked for, so asking
            // from the same slot again means the last one did not.
            let unhelpful = &mut self.unhelpful[kind.index()];
            if unhelpful.start != start {
                *unhelpful = Unhelpful { start, peers: AvoidedPeers::default() };
            }

            silver_log::debug!(?kind, start, count, origin = ?self.origin, "range request");
            let placed = emit(range.action(kind, self.origin, None, unhelpful.peers));
            if placed {
                ControlCounters::RangesIssued.inc();
            } else {
                ControlCounters::RangesUnplaced.inc();
            }
            self.ranges[kind.index()] = RangeState::WithPeers(Inflight {
                range,
                placement: Placement::after_emit(placed, now),
                received: 0,
                reported: 0,
                silent_from: None,
            });
        }
    }
}

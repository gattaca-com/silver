//! One estimate of the rate the path has delivered, and a window derived from
//! it.
//!
//! `rate` is the highest rate the path delivered over a round trip. A sample
//! may lower it only in a round where the sender was held back and the path
//! showed it was full: a queue through the whole round, loss, or a mark. The
//! window is never stepped. It is what `rate` keeps in flight over the base
//! RTT, plus a headroom share that makes each round a probe:
//!
//! ```text
//! window = rate * (base + headroom * max(base, DELAY_REFERENCE)) + 2 packets
//! ```
//!
//! Quinn paces at `1.25 * window / srtt`, so a burst after idle leaves at
//! about 1.56 times the proven rate. Idle time and trickle deliver no sample
//! worth a round trip of the window, and so move nothing.
//!
//! Until a round shows the path full, the window is `STARTUP_GAIN` times
//! that, and within a burst it grows by what is acknowledged.
//!
//! Loss shrinks the headroom, not the estimate. A path that loses at random
//! still delivers `(1 - loss) * (1 + headroom) * rate`, which is no evidence
//! against `rate`.
//!
//! The base is the path's delay without a queue of ours. Delay that does not
//! answer our cuts is not our queue, but a longer route or another sender's
//! queue. The base then moves up to it, and the cuts are undone
//! (`REBASE_ROUNDS`).
//!
//! A path that delays packets at random reads as a queue in every round.
//! `JitterGuard` measures that noise, and it widens the queue mark and the
//! window.
//!
//! Quinn reports a connection as limited by its application whenever it has
//! nothing to send. That covers a flight the receiver's flow control stopped
//! short of the window. `PathSignal` carries what quinn does not: whether
//! the peer's streams hold data the transport refused.

use std::{
    any::Any,
    mem,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use quinn_proto::{
    Connection, RttEstimator,
    congestion::{Controller, ControllerFactory},
};

mod base_rtt;
mod jitter;

use base_rtt::BaseRtt;
use jitter::JitterGuard;

/// The window before any round showed the path full. Two of the peer's ack
/// units of 16 packets.
const INITIAL_PACKETS: u64 = 32;
/// The window's floor once a round has: the initial window is more than a
/// slow path's buffer holds.
const MIN_PACKETS: u64 = 4;
const MAX_WINDOW: u64 = 8 << 20;
/// Ack batches in a row over half the headroom's delay that hold slow start:
/// the flight has passed what the path carries without a queue.
const QUEUED_BATCHES: u32 = 4;
/// How long the peer may hold the acknowledgement of a packet sent alone:
/// the `max_ack_delay` this node asks of it.
const ACK_HOLD: Duration = Duration::from_millis(4);
/// Delay terms are shares of the base RTT, and of this where the base is
/// under it. The headroom then keeps a flight of under an ack unit moving
/// over the peer's hold, and the hold stays under the queue mark.
const DELAY_REFERENCE: Duration = ACK_HOLD.saturating_mul(4);
/// Packets over what `rate` keeps in flight. Quinn sends only while the
/// flight and a full packet stay under the window, and a flight is whole
/// packets.
const ALLOWANCE_PACKETS: u64 = 2;
/// The share of the base RTT the window adds to it, until loss shrinks it.
const HEADROOM_MAX: f64 = 0.25;
/// The loss a policer is left to take once loss has shrunk the headroom.
const HEADROOM_MIN: f64 = 1.0 / 32.0;
/// The queue mark over the headroom: the queue the window itself aims at
/// stays under the mark.
const QUEUE_MARK_OVER_HEADROOM: f64 = 1.5;
/// A queue found at the mark is still there down to this, halfway to the
/// queue the window aims at.
const QUEUE_HELD_OVER_HEADROOM: f64 = 1.25;
const LOSS_FLOOR_PACKETS: u64 = 3;
/// The share of a round's bytes lost past which the round is lossy: three
/// times the 2 % of random loss that is to move nothing.
const LOSS_MARK: f64 = 1.0 / 16.0;
/// The share of the window a round's flight reaches when the window held it
/// back.
const WINDOW_LIMITED: f64 = 0.75;
/// The least a flagged round leaves of `rate`.
const RATE_DOWN: f64 = 0.7;
/// Rounds without loss before the headroom doubles back.
const CLEAN_ROUNDS: u32 = 8;
/// The window over what `rate` needs until a round shows the path full:
/// `rate` then doubles a round.
const STARTUP_GAIN: f64 = 1.6;
/// Held-back rounds without a higher sample before startup ends.
const FLAT_ROUNDS: u32 = 3;
/// The least span a delivery sample is taken over.
const SAMPLE_FLOOR: Duration = Duration::from_millis(10);
/// An estimate no round confirmed for this long starts a burst at half its
/// window.
const STALE: Duration = Duration::from_secs(60);
/// Queued rounds in a row before delay that did not answer the cuts becomes
/// the base.
const REBASE_ROUNDS: u32 = 3;
/// Delay still at this share of what it was when the cuts began has not
/// answered them.
const UNRESPONSIVE: f64 = 7.0 / 8.0;
/// Widening of the queue mark, in units of the RTT's noise.
const NOISE_GAIN: f64 = 2.0;
/// The window's widening over the queue mark's: under it, so that the queue
/// the window can make stays under the mark.
const WINDOW_OVER_MARK: f64 = 0.75;
/// Swing that pacing makes on a clean path: this many packets at `rate`, up
/// to `BURST_SWING_MAX`.
const BURST_PACKETS: u64 = 6;
const BURST_SWING_MAX: Duration = ACK_HOLD.saturating_mul(2);

/// What a connection's `Peer` and the controller of its path tell each
/// other.
#[derive(Debug)]
pub(super) struct PathSignal {
    epoch: Instant,
    /// From the peer: a stream holds data the transport refused.
    backlogged: AtomicBool,
    /// From the controller: when a packet was last declared lost, in
    /// nanoseconds from `epoch`. `NEVER` until one is.
    lost_at: AtomicU64,
}

const NEVER: u64 = u64::MAX;

impl PathSignal {
    fn new(epoch: Instant) -> Self {
        Self { epoch, backlogged: AtomicBool::new(false), lost_at: AtomicU64::new(NEVER) }
    }

    pub(super) fn set_backlogged(&self, backlogged: bool) {
        self.backlogged.store(backlogged, Ordering::Relaxed);
    }

    pub(super) fn backlogged(&self) -> bool {
        self.backlogged.load(Ordering::Relaxed)
    }

    fn lost(&self, now: Instant) {
        let at = now.saturating_duration_since(self.epoch).as_nanos() as u64;
        self.lost_at.store(at, Ordering::Relaxed);
    }

    pub(super) fn lost_within(&self, span: Duration, now: Instant) -> bool {
        let at = self.lost_at.load(Ordering::Relaxed);
        at != NEVER && now.saturating_duration_since(self.epoch + Duration::from_nanos(at)) < span
    }
}

/// The `PathSignal` of a connection's current path. Quinn builds a controller
/// of its own for a path to a new address, and returns to the old one if the
/// new path fails validation.
#[derive(Debug, Default)]
pub(super) struct CurrentPathSignal {
    remote: Option<SocketAddr>,
    signal: Option<Arc<PathSignal>>,
}

impl CurrentPathSignal {
    pub(super) fn of(&mut self, connection: &Connection) -> Option<&PathSignal> {
        let remote = connection.remote_address();
        if self.remote != Some(remote) {
            self.remote = Some(remote);
            // The trait gives no other way from a `&dyn Controller` to its
            // type.
            let controller = connection.congestion_state().clone_box().into_any();
            self.signal = controller.downcast::<ProvenRate>().ok().map(|proven| proven.signal);
        }
        self.signal.as_deref()
    }
}

/// The acknowledgements of one ACK frame.
#[derive(Debug, Clone, Default)]
struct Batch {
    acked: u64,
    newest_sent: Option<Instant>,
    oldest_sent: Option<Instant>,
}

/// The span a delivery sample is taken over: from one ack batch to the first
/// that is a round trip later.
#[derive(Debug, Clone)]
struct Interval {
    started: Instant,
    /// When the newest packet acknowledged by `started` was sent.
    sent_from: Instant,
    acked: u64,
    lost: u64,
    marked: bool,
    batches: u32,
    peak_flight: u64,
    /// The least of each batch's raw RTT. Over the queue mark, every
    /// acknowledgement of the span waited in a queue.
    least_rtt: Duration,
    /// A batch showed packets held and let go together.
    bunched: bool,
    /// The peer's streams held data back at every batch.
    backlogged: bool,
    window_at_start: u64,
}

/// Queued rounds in a row: a trial of whether the queue is this
/// connection's. Holds what the first round found, to compare and to put
/// back.
#[derive(Debug, Clone, Default)]
struct QueuedRun {
    rounds: u32,
    /// When the first round was judged, and the first cut made. Only packets
    /// sent after it can show an answer to the cuts.
    started: Option<Instant>,
    rate: f64,
    startup: bool,
    /// The highest delay of the run. The first round may have closed with
    /// the queue still filling.
    rtt: Duration,
    /// The largest window the run's rounds were sent under.
    window: u64,
}

#[derive(Debug, Clone)]
struct ProvenRate {
    signal: Arc<PathSignal>,
    mtu: u64,
    /// Bytes per second. Zero until the first sample.
    rate: f64,
    /// When a sample last raised, lowered or confirmed `rate`.
    rated_at: Instant,
    base: BaseRtt,
    /// Quinn's smoothed RTT as of the last `on_ack`: one batch stale.
    srtt: Duration,
    /// The share of the base RTT the window adds to it.
    headroom: f64,
    /// No round has shown the path full yet.
    startup: bool,
    /// `rate` is stale: half the window until a round confirms it.
    halved: bool,
    /// Persistent congestion, until the next acknowledgement.
    collapsed: bool,
    /// The last ack batch left nothing in flight.
    flight_was_empty: bool,
    window: u64,
    /// In startup, the window of the burst in flight, grown by what was
    /// acknowledged while the window held it back. `rate`, sampled a round
    /// trip late, doubles the flight in two round trips; this doubles it in
    /// one. Zero between bursts: only `rate` is kept.
    slow_start_window: u64,
    queued_batches: u32,
    batch: Batch,
    interval: Option<Interval>,
    /// The window at the start of the round judged last. The packets of the
    /// round judged next were sent under it.
    last_round_window: u64,
    queued_run: QueuedRun,
    jitter: JitterGuard,
    clean_rounds: u32,
    flat_rounds: u32,
}

impl ProvenRate {
    fn new(now: Instant, mtu: u16) -> Self {
        let mtu = mtu as u64;
        Self {
            signal: Arc::new(PathSignal::new(now)),
            mtu,
            rate: 0.0,
            rated_at: now,
            base: BaseRtt::default(),
            srtt: Duration::ZERO,
            headroom: HEADROOM_MAX,
            startup: true,
            halved: false,
            collapsed: false,
            flight_was_empty: true,
            window: INITIAL_PACKETS * mtu,
            slow_start_window: 0,
            queued_batches: 0,
            batch: Batch::default(),
            interval: None,
            last_round_window: 0,
            queued_run: QueuedRun::default(),
            jitter: JitterGuard::default(),
            clean_rounds: 0,
            flat_rounds: 0,
        }
    }

    fn floor(&self) -> u64 {
        self.mtu * if self.startup { INITIAL_PACKETS } else { MIN_PACKETS }
    }

    /// Swing the path shows with no jitter: the peer's hold, or the bursts
    /// quinn paces.
    fn clean_swing(&self) -> Duration {
        if self.rate == 0.0 {
            return ACK_HOLD;
        }
        let burst = (BURST_PACKETS * self.mtu) as f64 / self.rate;
        ACK_HOLD.max(Duration::from_secs_f64(burst.min(BURST_SWING_MAX.as_secs_f64())))
    }

    /// The jitter of packets sent alone, which the base already holds.
    fn base_jitter(&self) -> Duration {
        self.base.get().unwrap_or_default().saturating_sub(self.base.least().unwrap_or_default())
    }

    fn noise_over_base(&self, gain: f64) -> Duration {
        self.jitter.noise.mul_f64(gain).saturating_sub(self.base_jitter())
    }

    /// The noise widens the queue mark by more than the headroom.
    fn widened(&self) -> bool {
        let headroom =
            self.base.get().unwrap_or_default().max(DELAY_REFERENCE).mul_f64(HEADROOM_MAX);
        self.noise_over_base(NOISE_GAIN) > headroom
    }

    /// The delay the window covers over the base and its headroom: what the
    /// RTT shows, up to a share of the queue mark's widening.
    fn window_widening(&self, base: Duration) -> Duration {
        let headroom = base.max(DELAY_REFERENCE).mul_f64(self.headroom);
        let shown = self.srtt.saturating_sub(base + headroom / 2 + self.base_jitter());
        shown.min(self.noise_over_base(NOISE_GAIN * WINDOW_OVER_MARK))
    }

    fn queue_mark(&self, base: Duration) -> Duration {
        self.delay_over(base, QUEUE_MARK_OVER_HEADROOM)
    }

    /// `base` and the headroom's delay `over_headroom` times, widened by the
    /// noise.
    fn delay_over(&self, base: Duration, over_headroom: f64) -> Duration {
        base + base.max(DELAY_REFERENCE).mul_f64(over_headroom * HEADROOM_MAX) +
            self.noise_over_base(NOISE_GAIN).mul_f64(over_headroom / QUEUE_MARK_OVER_HEADROOM)
    }

    fn recompute(&mut self) {
        let Some(base) = self.base.get() else { return };
        let in_flight_for =
            base + base.max(DELAY_REFERENCE).mul_f64(self.headroom) + self.window_widening(base);
        let mut window =
            self.rate * in_flight_for.as_secs_f64() + (ALLOWANCE_PACKETS * self.mtu) as f64;
        if self.startup {
            window *= STARTUP_GAIN;
        }
        if self.halved {
            window /= 2.0;
        }
        self.window = (window as u64).max(self.slow_start_window).clamp(self.floor(), MAX_WINDOW);
    }

    /// In startup, grows the window by the bytes acknowledged while the
    /// window held the flight back and no queue shows.
    fn slow_start(&mut self, flight: u64, acked: u64, in_flight: u64, rtt: Duration) {
        let Some(base) = self.base.get() else { return };
        if !self.startup || in_flight == 0 {
            (self.slow_start_window, self.queued_batches) = (0, 0);
            return;
        }
        let queue_starts = base +
            base.max(DELAY_REFERENCE).mul_f64(HEADROOM_MAX / 2.0) +
            self.noise_over_base(NOISE_GAIN);
        self.queued_batches = if rtt >= queue_starts { self.queued_batches + 1 } else { 0 };
        let window_limited = flight as f64 >= WINDOW_LIMITED * self.window as f64;
        if window_limited && self.queued_batches < QUEUED_BATCHES {
            self.slow_start_window = self.window + acked;
        }
    }

    fn open_interval(
        &self,
        now: Instant,
        sent_from: Instant,
        flight: u64,
        rtt: Duration,
        backlogged: bool,
    ) -> Interval {
        Interval {
            started: now,
            sent_from,
            acked: 0,
            lost: 0,
            marked: false,
            batches: 0,
            peak_flight: flight,
            least_rtt: rtt,
            bunched: false,
            backlogged,
            window_at_start: self.window,
        }
    }

    fn acknowledged(&mut self, sent: Instant, bytes: u64, srtt: Duration, min_rtt: Duration) {
        self.collapsed = false;
        self.batch.acked += bytes;
        self.batch.oldest_sent =
            Some(self.batch.oldest_sent.map_or(sent, |oldest| oldest.min(sent)));
        self.batch.newest_sent =
            Some(self.batch.newest_sent.map_or(sent, |newest| newest.max(sent)));
        self.srtt = srtt;
        self.base.observe(srtt, min_rtt);
    }

    /// The only place `rate` moves. `sample` is what the path delivered over
    /// `interval`, in bytes per second.
    fn judge(&mut self, now: Instant, interval: &Interval, sample: f64) {
        let before = (self.rate, self.startup);
        // Held back by the window, or by anything else under the peer's
        // streams: flow control stops the flight short of a window it cannot
        // fill.
        let held_back = interval.backlogged ||
            interval.peak_flight as f64 >= WINDOW_LIMITED * interval.window_at_start as f64;
        let Some(base) = self.base.get() else { return };
        let sent = interval.acked + interval.lost;
        let lossy =
            interval.lost > (LOSS_FLOOR_PACKETS * self.mtu).max((LOSS_MARK * sent as f64) as u64);
        let sent_under = mem::replace(&mut self.last_round_window, interval.window_at_start);
        if !lossy && !interval.marked {
            let clean_swing = self.clean_swing();
            let queued_run = self.queued_run.rounds > 0;
            self.jitter.on_round(interval.batches, interval.bunched, clean_swing, queued_run);
        }
        let queued = interval.least_rtt >= self.queue_mark(base);
        // The path was full through the round, so the sample is this
        // connection's share of it, not a lower bound.
        let flagged = held_back && (queued || lossy || interval.marked);

        let confirmed = if sample > self.rate {
            self.rate = sample;
            self.flat_rounds = 0;
            true
        } else if flagged {
            self.rate = sample.max(RATE_DOWN * self.rate);
            true
        } else {
            self.flat_rounds += held_back as u32;
            sample >= self.rate / 2.0
        };
        // A held-back round that raised no flag found nothing against
        // `rate`, though at half the window it cannot deliver it.
        if confirmed || held_back {
            (self.rated_at, self.halved) = (now, false);
        }
        if flagged || self.flat_rounds >= FLAT_ROUNDS {
            self.startup = false;
        }

        if held_back && (lossy || interval.marked) {
            self.headroom = (self.headroom / 2.0).max(HEADROOM_MIN);
            self.clean_rounds = 0;
        } else if held_back {
            self.clean_rounds += 1;
            if self.clean_rounds == CLEAN_ROUNDS {
                self.headroom = (self.headroom * 2.0).min(HEADROOM_MAX);
                self.clean_rounds = 0;
            }
        }

        let still_queued = self.queued_run.rounds > 0 &&
            interval.least_rtt >= self.delay_over(base, QUEUE_HELD_OVER_HEADROOM);
        if held_back && (queued || still_queued) {
            self.count_queued_round(now, interval, before, sent_under);
        } else {
            self.queued_run.rounds = 0;
        }
    }

    /// A queue of this connection's shortens as its window is cut: alone on
    /// a full path, delay is the flight over the rate. Delay that
    /// `REBASE_ROUNDS` of cuts did not shorten is a longer route or another
    /// sender's queue. The base moves up to it, and what the cuts took,
    /// `before` the first of them, is put back.
    fn count_queued_round(
        &mut self,
        now: Instant,
        interval: &Interval,
        before: (f64, bool),
        sent_under: u64,
    ) {
        let floor = self.floor();
        let widened = self.widened();
        let run = &mut self.queued_run;
        if run.rounds == 0 {
            *run = QueuedRun {
                rounds: 1,
                started: Some(now),
                rate: before.0,
                startup: before.1,
                rtt: interval.least_rtt,
                window: sent_under,
            };
            return;
        }
        run.window = run.window.max(sent_under);
        run.rtt = run.rtt.max(interval.least_rtt);
        if run.started.is_some_and(|started| interval.sent_from < started) {
            return;
        }
        if interval.least_rtt < run.rtt.mul_f64(UNRESPONSIVE) {
            run.rounds = 0;
            return;
        }
        // Noise can hold the window up while `rate` is cut. A round sent
        // under a window that was not cut shows no answer to a cut.
        let cut = sent_under <= floor || sent_under as f64 <= run.window as f64 * UNRESPONSIVE;
        if widened && !cut {
            return;
        }
        run.rounds += 1;
        if run.rounds < REBASE_ROUNDS {
            return;
        }
        run.rounds = 0;
        if self.rate < run.rate {
            self.base.rebase(interval.least_rtt);
            (self.rate, self.startup) = (run.rate, run.startup);
        }
    }
}

impl Controller for ProvenRate {
    fn on_sent(&mut self, now: Instant, _bytes: u64, _last_packet_number: u64) {
        // Quinn reports ack-only packets as sent, so no idle time shows
        // here: the estimate's age does.
        let stale = now.saturating_duration_since(self.rated_at) > STALE;
        if stale && !self.halved && self.rate > 0.0 {
            self.halved = true;
            self.recompute();
        }
    }

    fn on_ack(
        &mut self,
        _now: Instant,
        sent: Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.acknowledged(sent, bytes, rtt.get(), rtt.min());
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        _app_limited: bool,
        _largest_packet_num_acked: Option<u64>,
    ) {
        let batch = mem::take(&mut self.batch);
        let Some(newest_sent) = batch.newest_sent else { return };
        let rtt = now.saturating_duration_since(newest_sent);
        let flight = in_flight + batch.acked;
        let backlogged = self.signal.backlogged();
        if self.flight_was_empty && flight <= ALLOWANCE_PACKETS * self.mtu {
            self.base.observe_unloaded(rtt);
        }
        self.flight_was_empty = in_flight == 0;

        let bunched = self.jitter.on_batch(now, &batch, newest_sent, rtt, self.rate, self.mtu);
        match &mut self.interval {
            None => {
                self.interval = Some(self.open_interval(now, newest_sent, flight, rtt, backlogged))
            }
            Some(interval) => {
                interval.acked += batch.acked;
                interval.batches += 1;
                interval.peak_flight = interval.peak_flight.max(flight);
                interval.least_rtt = interval.least_rtt.min(rtt);
                interval.backlogged &= backlogged;
                interval.bunched |= bunched;
                // The longer of the two: acknowledgements that arrive in a
                // clump do not time the packets they acknowledge.
                let elapsed = now
                    .saturating_duration_since(interval.started)
                    .max(newest_sent.saturating_duration_since(interval.sent_from));
                if elapsed >= self.srtt.max(SAMPLE_FLOOR) {
                    let sample = interval.acked as f64 / elapsed.as_secs_f64();
                    let next = self.open_interval(now, newest_sent, flight, rtt, backlogged);
                    if let Some(closed) = self.interval.replace(next) {
                        self.judge(now, &closed, sample);
                    }
                }
            }
        }
        if in_flight == 0 {
            // Less than a round trip of delivery is no sample.
            self.interval = None;
        }
        self.slow_start(flight, batch.acked, in_flight, rtt);
        self.recompute();
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        _sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        if lost_bytes > 0 {
            self.signal.lost(now);
        }
        if is_persistent_congestion {
            self.rate /= 2.0;
            (self.startup, self.collapsed, self.interval) = (false, true, None);
            // A trial that spans the collapse would put back the rate from
            // before it.
            self.queued_run.rounds = 0;
            self.recompute();
            return;
        }
        let Some(interval) = &mut self.interval else { return };
        if lost_bytes == 0 {
            interval.marked = true;
        } else {
            interval.lost += lost_bytes;
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu as u64;
        self.window = self.window.max(self.floor());
    }

    fn window(&self) -> u64 {
        if self.collapsed { 2 * self.mtu } else { self.window }
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        INITIAL_PACKETS * self.mtu
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

#[derive(Debug)]
pub(super) struct ProvenRateFactory;

impl ControllerFactory for ProvenRateFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(ProvenRate::new(now, current_mtu))
    }
}

#[cfg(test)]
mod tests;

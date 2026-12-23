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
mod clock;
mod jitter;

use base_rtt::BaseRtt;
use clock::{Stamp, nanos, scaled, secs};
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

/// What `on_ack` gathers until `on_end_acks`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BatchState {
    Empty,
    Open,
    /// Persistent congestion came after the first acknowledgement.
    Collapsed,
}

/// The span a delivery sample is taken over: from one ack batch to the first
/// that is a round trip later. Times are as `Stamp::nanos` reads them.
#[derive(Debug, Clone, Copy, Default)]
struct Interval {
    /// `NOT_OPEN` between flights. What else is here then means nothing.
    started: i64,
    /// When the newest packet acknowledged by `started` was sent.
    sent_from: i64,
    acked: u64,
    peak_flight: u64,
    /// The least of each batch's raw RTT. Over the queue mark, every
    /// acknowledgement of the span waited in a queue.
    least_rtt: u64,
    batches: u32,
    /// A batch showed packets held and let go together.
    bunched: bool,
    /// The peer's streams held data back at every batch.
    backlogged: bool,
    marked: bool,
    lost: u64,
    window_at_start: u64,
}

/// So long ago that any span since is over.
const NOT_OPEN: i64 = i64::MIN / 2;

/// `queued_rounds` in a row: a trial of whether the queue is this
/// connection's. Holds what the first round found, to compare and to put
/// back.
#[derive(Debug, Clone, Default)]
struct QueuedRun {
    /// When the first round was judged, and the first cut made. Only packets
    /// sent after it can show an answer to the cuts.
    started: i64,
    rate: f64,
    /// The highest delay of the run. The first round may have closed with
    /// the queue still filling.
    rtt: u64,
    /// The largest window the run's rounds were sent under.
    window: u64,
    startup: bool,
}

/// The window that `rate` asks for on a path with noise, where it follows the
/// smoothed RTT.
#[derive(Debug, Clone, Default)]
struct NoisyWindow {
    /// The smoothed RTT over which the window widens.
    threshold: u64,
    /// The noise that `cap` is of.
    noise: u64,
    cap: u64,
    widening: u64,
    window: u64,
}

/// Fields in the order of how often they are read. Spans are in nanoseconds.
#[derive(Debug, Clone)]
#[repr(C)]
struct ProvenRate {
    /// `open_window`, or what persistent congestion leaves of it.
    window: u64,
    batch_acked: u64,
    batch_newest: Stamp,
    batch_oldest: Stamp,
    /// `STALE` after a sample last raised, lowered or confirmed `rate`.
    stale_after: Stamp,
    batch: BatchState,
    /// Persistent congestion, until the next acknowledgement.
    collapsed: bool,
    /// The last ack batch left nothing in flight.
    flight_was_empty: bool,
    /// No round has shown the path full yet.
    startup: bool,
    /// `rate` is stale: half the window until a round confirms it.
    halved: bool,
    /// Without noise, `steady_window` holds until one of its inputs moves.
    is_steady: bool,
    mtu: u64,
    /// Quinn's smoothed RTT as of the last `on_ack`: one batch stale.
    srtt: u64,
    signal: Arc<PathSignal>,
    interval: Interval,
    jitter: JitterGuard,
    base: BaseRtt,
    /// Bytes per second. Zero until the first sample.
    rate: f64,
    open_window: u64,
    /// What `rate` asks for, within the window's bounds.
    steady_window: u64,
    /// In startup, the window of the burst in flight, grown by what was
    /// acknowledged while the window held it back. `rate`, sampled a round
    /// trip late, doubles the flight in two round trips; this doubles it in
    /// one. Zero between bursts: only `rate` is kept.
    slow_start_window: u64,
    queued_batches: u32,
    clean_rounds: u32,
    flat_rounds: u32,
    queued_rounds: u32,
    /// The share of the base RTT the window adds to it.
    headroom: f64,
    /// The window at the start of the round judged last. The packets of the
    /// round judged next were sent under it.
    last_round_window: u64,
    /// If not zero, `steady_window` is the floor, and stays so over any base
    /// under this. The base of packets sent alone moves with each of them.
    floor_under: u64,
    /// The delay that the window covers without noise.
    in_flight_for: u64,
    in_flight_secs: f64,
    noisy: NoisyWindow,
    queued_run: QueuedRun,
}

impl ProvenRate {
    fn new(now: Instant, mtu: u16) -> Self {
        let mtu = mtu as u64;
        Self {
            window: INITIAL_PACKETS * mtu,
            batch_acked: 0,
            batch_newest: Stamp::of(now),
            batch_oldest: Stamp::of(now),
            stale_after: stale_after(now),
            batch: BatchState::Empty,
            collapsed: false,
            flight_was_empty: true,
            startup: true,
            halved: false,
            is_steady: false,
            mtu,
            srtt: 0,
            signal: Arc::new(PathSignal::new(now)),
            interval: Interval { started: NOT_OPEN, ..Default::default() },
            jitter: JitterGuard::default(),
            base: BaseRtt::default(),
            rate: 0.0,
            open_window: INITIAL_PACKETS * mtu,
            steady_window: 0,
            slow_start_window: 0,
            queued_batches: 0,
            clean_rounds: 0,
            flat_rounds: 0,
            queued_rounds: 0,
            headroom: HEADROOM_MAX,
            last_round_window: 0,
            floor_under: 0,
            in_flight_for: 0,
            in_flight_secs: 0.0,
            noisy: NoisyWindow::default(),
            queued_run: QueuedRun::default(),
        }
    }

    fn floor(&self) -> u64 {
        self.mtu * if self.startup { INITIAL_PACKETS } else { MIN_PACKETS }
    }

    fn noise_over_base(&self) -> u64 {
        const { assert!(NOISE_GAIN == 2.0) };
        (2 * nanos(self.jitter.noise)).saturating_sub(self.base.jitter())
    }

    #[cfg(test)]
    fn queue_mark(&mut self, base: Duration) -> Duration {
        assert_eq!(self.base.get(), Some(base));
        self.base.queue_start();
        Duration::from_nanos(self.base.queue_mark + self.noise_over_base())
    }

    /// Noise widens the queue mark by all of `noise`, and this by a share.
    fn queue_held_mark_over(&self, noise: u64) -> u64 {
        let clean = self.base.queue_held_mark;
        if noise == 0 {
            return clean;
        }
        clean + scaled(noise, QUEUE_HELD_OVER_HEADROOM / QUEUE_MARK_OVER_HEADROOM)
    }

    #[inline]
    fn recompute(&mut self) {
        if !self.is_steady {
            if !self.base.is_known() {
                return;
            }
            self.steady_window = self.rate_window().max(self.floor()).min(MAX_WINDOW);
            self.is_steady = self.jitter.noise.is_zero();
        }
        self.open_window = self.steady_window.max(self.slow_start_window.min(MAX_WINDOW));
        if !self.collapsed {
            self.window = self.open_window;
        }
    }

    /// After a change of what `rate` asks for over the same base.
    fn forget_rate_window(&mut self) {
        (self.is_steady, self.noisy.window, self.floor_under) = (false, 0, 0);
    }

    /// After a change of the base or the headroom.
    #[inline]
    fn forget_delays(&mut self) {
        self.in_flight_for = 0;
        self.is_steady &= self.base.nanos() < self.floor_under;
    }

    #[inline]
    fn rate_window(&mut self) -> u64 {
        // The allowance alone is under any floor.
        if self.rate == 0.0 {
            self.floor_under = u64::MAX;
            return 0;
        }
        if self.in_flight_for == 0 {
            self.work_out_delays();
        }
        if !self.jitter.noise.is_zero() {
            return self.noisy_rate_window();
        }
        self.window_over(self.in_flight_secs)
    }

    #[inline(never)]
    fn work_out_delays(&mut self) {
        let base = self.base.nanos();
        let headroom_delay = self.headroom_delay(base);
        self.in_flight_for = base + headroom_delay;
        self.in_flight_secs = secs(self.in_flight_for);
        self.noisy.threshold = base + headroom_delay / 2 + self.base.jitter();
        // `cap` follows the base's jitter.
        (self.noisy.noise, self.noisy.window) = (0, 0);

        self.floor_under = 0;
        if self.jitter.noise.is_zero() && self.window_over(self.in_flight_secs) <= self.floor() {
            // Longer delay asks for no smaller a window.
            let longer = base * 2;
            let in_flight_for = longer + self.headroom_delay(longer);
            if self.window_over(secs(in_flight_for)) <= self.floor() {
                self.floor_under = longer;
            }
        }
    }

    #[inline(never)]
    fn noisy_rate_window(&mut self) -> u64 {
        let noise = nanos(self.jitter.noise);
        if self.noisy.noise != noise {
            self.noisy.noise = noise;
            self.noisy.cap =
                scaled(noise, NOISE_GAIN * WINDOW_OVER_MARK).saturating_sub(self.base.jitter());
        }
        let widening = self.srtt.saturating_sub(self.noisy.threshold).min(self.noisy.cap);
        if self.noisy.window == 0 || self.noisy.widening != widening {
            self.noisy.window = self.window_over(secs(self.in_flight_for + widening));
            self.noisy.widening = widening;
        }
        self.noisy.window
    }

    fn headroom_delay(&self, base: u64) -> u64 {
        scaled(base.max(nanos(DELAY_REFERENCE)), self.headroom)
    }

    /// What `rate` keeps in flight for a while, and the allowance.
    fn window_over(&self, in_flight_secs: f64) -> u64 {
        let mut window = self.rate * in_flight_secs + (ALLOWANCE_PACKETS * self.mtu) as f64;
        if self.startup {
            window *= STARTUP_GAIN;
        }
        if self.halved {
            window /= 2.0;
        }
        window as u64
    }

    #[inline(never)]
    fn end_interval(&mut self, now: Instant, elapsed: u64, in_flight: u64, rtt: u64) {
        self.judge(now, elapsed);
        self.open_interval(Stamp::of(now).nanos(), in_flight, rtt);
        if self.window_may_move(in_flight) {
            self.move_window(in_flight, rtt);
        }
    }

    #[inline]
    fn open_interval(&mut self, now: i64, in_flight: u64, rtt: u64) {
        if in_flight == 0 {
            // Less than a round trip of delivery is no sample.
            self.interval.started = NOT_OPEN;
            return;
        }
        self.interval = Interval {
            started: now,
            sent_from: self.batch_newest.nanos(),
            peak_flight: in_flight + self.batch_acked,
            least_rtt: rtt,
            backlogged: self.signal.backlogged(),
            window_at_start: self.open_window,
            ..Default::default()
        };
    }

    #[inline]
    fn window_may_move(&self, in_flight: u64) -> bool {
        let in_burst = in_flight != 0 || self.slow_start_window != 0 || self.queued_batches != 0;
        !self.is_steady || self.startup && in_burst
    }

    #[inline(never)]
    fn move_window(&mut self, in_flight: u64, rtt: u64) {
        if self.startup && in_flight != 0 {
            self.slow_start(in_flight + self.batch_acked, self.batch_acked, rtt);
        } else {
            (self.slow_start_window, self.queued_batches) = (0, 0);
        }
        self.recompute();
    }

    /// Grows the window by the bytes acknowledged while the window held the
    /// flight back and no queue shows.
    fn slow_start(&mut self, flight: u64, acked: u64, rtt: u64) {
        let queue_start = self.base.queue_start();
        let queued = rtt >= queue_start &&
            (self.jitter.noise.is_zero() || rtt >= queue_start + self.noise_over_base());
        self.queued_batches = if queued { self.queued_batches + 1 } else { 0 };
        if reaches_limit(flight, self.open_window) && self.queued_batches < QUEUED_BATCHES {
            self.slow_start_window = self.open_window + acked;
        }
    }

    #[inline]
    fn acknowledged(&mut self, sent: Instant, bytes: u64, srtt: Duration, min_rtt: Duration) {
        if self.collapsed {
            (self.collapsed, self.window) = (false, self.open_window);
        }
        self.batch = BatchState::Open;
        self.batch_acked = bytes;
        self.batch_newest = Stamp::of(sent);
        self.batch_oldest = self.batch_newest;
        self.srtt = nanos(srtt);
        if self.base.observe(srtt, min_rtt) {
            self.forget_delays();
        }
    }

    #[cold]
    fn recover(&mut self) {
        (self.collapsed, self.window, self.batch) = (false, self.open_window, BatchState::Open);
    }

    /// The only place `rate` moves. The interval delivered over `elapsed`.
    #[inline]
    fn judge(&mut self, now: Instant, elapsed: u64) {
        let interval = self.interval;
        let sample = interval.acked as f64 / secs(elapsed);
        let before = (self.rate, self.startup);
        // Held back by the window, or by anything else under the peer's
        // streams: flow control stops the flight short of a window it cannot
        // fill.
        let held_back =
            interval.backlogged || reaches_limit(interval.peak_flight, interval.window_at_start);
        let lossy = interval.lost > LOSS_FLOOR_PACKETS * self.mtu &&
            interval.lost > (LOSS_MARK * (interval.acked + interval.lost) as f64) as u64;
        let sent_under = self.last_round_window;
        self.last_round_window = interval.window_at_start;
        if !lossy && !interval.marked {
            self.jitter.on_round_at_rate(
                interval.batches,
                interval.bunched,
                self.rate,
                self.mtu,
                self.queued_rounds > 0,
            );
        }
        // Both marks are over the start of a queue.
        let may_queue = held_back && interval.least_rtt >= self.base.queue_start();
        let noise_over = if may_queue { self.noise_over_base() } else { 0 };
        let queued = may_queue && interval.least_rtt >= self.base.queue_mark + noise_over;
        // The path was full through the round, so the sample is this
        // connection's share of it, not a lower bound.
        let flagged = held_back && (queued || lossy || interval.marked);

        let mut has_moved = flagged || self.halved;
        let confirmed = if sample > self.rate {
            self.rate = sample;
            self.flat_rounds = 0;
            has_moved = true;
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
            (self.stale_after, self.halved) = (stale_after(now), false);
        }
        if self.startup && (flagged || self.flat_rounds >= FLAT_ROUNDS) {
            (self.startup, has_moved) = (false, true);
        }

        if held_back {
            if lossy || interval.marked {
                self.headroom = (self.headroom / 2.0).max(HEADROOM_MIN);
                (self.clean_rounds, self.in_flight_for) = (0, 0);
            } else {
                self.clean_rounds += 1;
                if self.clean_rounds == CLEAN_ROUNDS {
                    if self.headroom != HEADROOM_MAX {
                        self.headroom = (self.headroom * 2.0).min(HEADROOM_MAX);
                        (self.in_flight_for, has_moved) = (0, true);
                    }
                    self.clean_rounds = 0;
                }
            }
        }
        if has_moved {
            self.forget_rate_window();
        } else if !self.jitter.noise.is_zero() {
            self.is_steady = false;
        }

        let still_queued = may_queue &&
            !queued &&
            self.queued_rounds > 0 &&
            interval.least_rtt >= self.queue_held_mark_over(noise_over);
        if queued || still_queued {
            self.count_queued_round(
                Stamp::of(now).nanos(),
                &interval,
                before,
                sent_under,
                noise_over,
            );
        } else {
            self.queued_rounds = 0;
        }
    }

    /// A queue of this connection's shortens as its window is cut: alone on
    /// a full path, delay is the flight over the rate. Delay that
    /// `REBASE_ROUNDS` of cuts did not shorten is a longer route or another
    /// sender's queue. The base moves up to it, and what the cuts took,
    /// `before` the first of them, is put back.
    #[inline(never)]
    fn count_queued_round(
        &mut self,
        judged: i64,
        interval: &Interval,
        before: (f64, bool),
        sent_under: u64,
        noise_over: u64,
    ) {
        let run = &mut self.queued_run;
        if self.queued_rounds == 0 {
            self.queued_rounds = 1;
            *run = QueuedRun {
                started: judged,
                rate: before.0,
                rtt: interval.least_rtt,
                window: sent_under,
                startup: before.1,
            };
            return;
        }
        run.window = run.window.max(sent_under);
        run.rtt = run.rtt.max(interval.least_rtt);
        if interval.sent_from < run.started {
            return;
        }
        if interval.least_rtt < scaled(run.rtt, UNRESPONSIVE) {
            self.queued_rounds = 0;
            return;
        }
        // Noise can hold the window up while `rate` is cut. A round sent
        // under a window that was not cut shows no answer to a cut.
        let cut = sent_under as f64 <= run.window as f64 * UNRESPONSIVE;
        if !cut && sent_under > self.floor() && noise_over > self.base.share(HEADROOM_MAX) {
            return;
        }
        self.queued_rounds += 1;
        if self.queued_rounds < REBASE_ROUNDS {
            return;
        }
        self.queued_rounds = 0;
        let run = &self.queued_run;
        if self.rate < run.rate {
            (self.rate, self.startup) = (run.rate, run.startup);
            self.base.rebase(interval.least_rtt);
            self.in_flight_for = 0;
            self.forget_rate_window();
        }
    }
}

fn stale_after(now: Instant) -> Stamp {
    const { assert!(STALE.subsec_nanos() == 0) };
    Stamp::of(now).plus_secs(STALE.as_secs())
}

/// A flight that the window held back.
#[inline]
fn reaches_limit(flight: u64, window: u64) -> bool {
    4 * flight >= 3 * window
}

impl Controller for ProvenRate {
    fn on_sent(&mut self, now: Instant, _bytes: u64, _last_packet_number: u64) {
        // Quinn reports ack-only packets as sent, so no idle time shows
        // here: the estimate's age does.
        if Stamp::of(now) > self.stale_after && !self.halved && self.rate > 0.0 {
            self.halved = true;
            self.forget_rate_window();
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
        if self.batch != BatchState::Open {
            if self.batch == BatchState::Empty {
                // Quinn updates its RTT estimator only after the entire ACK
                // frame.
                return self.acknowledged(sent, bytes, rtt.get(), rtt.min());
            }
            self.recover();
        }
        self.batch_acked += bytes;
        let sent = Stamp::of(sent);
        if sent >= self.batch_newest {
            self.batch_newest = sent;
        } else if sent < self.batch_oldest {
            self.batch_oldest = sent;
        }
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        _app_limited: bool,
        _largest_packet_num_acked: Option<u64>,
    ) {
        if self.batch == BatchState::Empty {
            return;
        }
        self.batch = BatchState::Empty;
        let now_nanos = Stamp::of(now).nanos();
        let newest_sent = self.batch_newest.nanos();
        let rtt = (now_nanos - newest_sent).max(0) as u64;
        let acked = self.batch_acked;
        let flight = in_flight + acked;
        let backlogged = self.signal.backlogged();

        if self.flight_was_empty &&
            flight <= ALLOWANCE_PACKETS * self.mtu &&
            self.base.observe_unloaded_nanos(rtt)
        {
            self.forget_delays();
        }
        self.flight_was_empty = in_flight == 0;

        let sent = (self.batch_oldest, newest_sent);
        let bunched = self.jitter.on_batch_at(now_nanos, sent, acked, rtt, self.rate, self.mtu);

        let interval = &mut self.interval;
        interval.acked += acked;
        interval.batches += 1;
        interval.peak_flight = interval.peak_flight.max(flight);
        interval.least_rtt = interval.least_rtt.min(rtt);
        interval.backlogged &= backlogged;
        interval.bunched |= bunched;
        // The longer of the two: acknowledgements that arrive in a clump do
        // not time the packets they acknowledge.
        let elapsed = (now_nanos - interval.started).max(newest_sent - interval.sent_from);
        if elapsed >= self.srtt.max(nanos(SAMPLE_FLOOR)) as i64 {
            if self.interval.started != NOT_OPEN {
                return self.end_interval(now, elapsed as u64, in_flight, rtt);
            }
            self.open_interval(now_nanos, in_flight, rtt);
        } else if in_flight == 0 {
            self.interval.started = NOT_OPEN;
        }
        if self.window_may_move(in_flight) {
            self.move_window(in_flight, rtt);
        }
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
            (self.startup, self.collapsed) = (false, true);
            self.interval.started = NOT_OPEN;
            if self.batch == BatchState::Open {
                self.batch = BatchState::Collapsed;
            }
            self.forget_rate_window();
            // A trial that spans the collapse would put back the rate from
            // before it.
            self.queued_rounds = 0;
            self.recompute();
            self.window = 2 * self.mtu;
            // The next batch ends the burst in flight.
            self.is_steady = false;
        } else if lost_bytes == 0 {
            self.interval.marked = true;
        } else {
            self.interval.lost += lost_bytes;
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu as u64;
        self.forget_rate_window();
        self.open_window = self.open_window.max(self.floor());
        self.window = if self.collapsed { 2 * self.mtu } else { self.open_window };
    }

    fn window(&self) -> u64 {
        self.window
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

use super::*;

const MTU: u64 = 1200;
const RTT: Duration = Duration::from_millis(50);
/// A queue past the mark of a path at `RTT`.
const QUEUED_RTT: Duration = Duration::from_millis(80);
/// Between ack batches.
const STEP: Duration = Duration::from_millis(5);
/// Bytes per second.
const RATE: f64 = 1e6;

/// How much of the window a round's flight takes.
#[derive(Clone, Copy)]
enum Flight {
    Full,
    Light,
}

struct Path {
    controller: ProvenRate,
    now: Instant,
}

impl Path {
    fn new() -> Self {
        let now = Instant::now();
        Self { controller: ProvenRate::new(now, MTU as u16), now }
    }

    /// A path that delivered `RATE` until startup ended, its flight then
    /// drained.
    fn proven() -> Self {
        let mut path = Self::new();
        for _ in 0..8 {
            path.round(RATE, RTT, Flight::Full);
        }
        path.batch(MTU, RTT, 0);
        assert!(!path.controller.startup);
        assert_near(path.controller.rate, RATE);
        path
    }

    /// An ack batch of `bytes` sent `rtt` ago, which leaves `in_flight`.
    fn batch(&mut self, bytes: u64, rtt: Duration, in_flight: u64) {
        self.now += STEP;
        self.controller.acknowledged(self.now - rtt, bytes, rtt, RTT);
        self.controller.on_end_acks(self.now, in_flight, false, None);
    }

    /// The batches of one judged round at `rate`, the first of which opens
    /// it.
    fn round(&mut self, rate: f64, rtt: Duration, flight: Flight) {
        let bytes = (rate * STEP.as_secs_f64()) as u64;
        for _ in 0..=rtt.as_millis() / STEP.as_millis() {
            let in_flight = match flight {
                Flight::Full => self.controller.window(),
                Flight::Light => bytes,
            };
            self.batch(bytes, rtt, in_flight);
        }
    }

    fn lose(&mut self, bytes: u64) {
        self.controller.on_congestion_event(self.now, self.now - RTT, false, bytes);
    }

    /// The window `rate` keeps in flight at `headroom`, out of startup.
    fn window_for(rate: f64, base: Duration, headroom: f64) -> f64 {
        rate * base.as_secs_f64() * (1.0 + headroom) + (ALLOWANCE_PACKETS * MTU) as f64
    }
}

#[track_caller]
fn assert_near(actual: f64, expected: f64) {
    assert!((actual - expected).abs() <= expected * 0.01, "{actual} is not near {expected}");
}

#[test]
fn the_window_is_what_the_rate_keeps_in_flight() {
    let path = Path::proven();
    let window = path.controller.window() as f64;
    assert_near(window, Path::window_for(RATE, RTT, HEADROOM_MAX));
}

#[test]
fn startup_grows_the_window_by_what_is_acknowledged() {
    let mut path = Path::new();
    let initial = path.controller.window();
    assert_eq!(initial, INITIAL_PACKETS * MTU);
    path.batch(10 * MTU, RTT, initial);
    assert_eq!(path.controller.window(), initial + 10 * MTU);

    // Four batches in a row that show a queue hold it.
    for _ in 0..QUEUED_BATCHES - 1 {
        let window = path.controller.window();
        path.batch(MTU, QUEUED_RTT, window);
        assert_eq!(path.controller.window(), window + MTU);
    }
    let window = path.controller.window();
    path.batch(MTU, QUEUED_RTT, window);
    assert_eq!(path.controller.window(), window);

    // Between bursts only `rate` is kept, and none is proven yet.
    path.batch(MTU, RTT, 0);
    assert_eq!(path.controller.window(), initial);
}

#[test]
fn trickle_and_idle_move_nothing() {
    let mut path = Path::proven();
    let window = path.controller.window();

    // Half a minute of packets sent alone.
    for _ in 0..6000 {
        path.controller.on_sent(path.now, MTU, 0);
        path.batch(MTU, RTT, 0);
    }
    assert_eq!(path.controller.window(), window);

    // A flight that never empties, at a tenth of the rate.
    for _ in 0..100 {
        path.round(RATE / 10.0, RTT, Flight::Light);
    }
    assert_eq!(path.controller.window(), window);
    assert_near(path.controller.rate, RATE);
}

#[test]
fn a_stale_estimate_starts_at_half_until_a_round_confirms_it() {
    let mut path = Path::proven();
    let window = path.controller.window();

    path.now += STALE + STEP;
    path.controller.on_sent(path.now, MTU, 0);
    assert_near(path.controller.window() as f64, window as f64 / 2.0);

    path.round(RATE / 2.0, RTT, Flight::Full);
    assert_eq!(path.controller.window(), window);
    assert_near(path.controller.rate, RATE);
}

#[test]
fn loss_shrinks_the_headroom_not_the_rate() {
    let mut path = Path::proven();
    path.batch(MTU, RTT, path.controller.window());
    path.lose(5 * MTU);
    path.round(RATE, RTT, Flight::Full);

    assert_eq!(path.controller.headroom, HEADROOM_MAX / 2.0);
    assert_near(path.controller.rate, RATE);
    let window = path.controller.window() as f64;
    assert_near(window, Path::window_for(RATE, RTT, HEADROOM_MAX / 2.0));

    for _ in 0..CLEAN_ROUNDS {
        path.round(RATE, RTT, Flight::Full);
    }
    assert_eq!(path.controller.headroom, HEADROOM_MAX);
}

#[test]
fn a_few_lost_packets_shrink_nothing() {
    let mut path = Path::proven();
    path.batch(MTU, RTT, path.controller.window());
    path.lose(LOSS_FLOOR_PACKETS * MTU);
    path.round(RATE, RTT, Flight::Full);
    assert_eq!(path.controller.headroom, HEADROOM_MAX);
}

#[test]
fn a_queue_lowers_the_rate_only_of_a_sender_held_back() {
    let mut light = Path::proven();
    light.round(RATE / 2.0, QUEUED_RTT, Flight::Light);
    assert_near(light.controller.rate, RATE);

    let mut full = Path::proven();
    full.round(RATE / 2.0, QUEUED_RTT, Flight::Full);
    assert_near(full.controller.rate, RATE_DOWN * RATE);
    full.round(RATE / 2.0, QUEUED_RTT, Flight::Full);
    assert_near(full.controller.rate, RATE / 2.0);
}

#[test]
fn noise_widens_the_queue_mark() {
    let mut path = Path::proven();
    path.controller.jitter.noise = Duration::from_millis(10);
    assert!(path.controller.queue_mark(RTT) > QUEUED_RTT);
    path.round(RATE / 2.0, QUEUED_RTT, Flight::Full);
    assert_near(path.controller.rate, RATE);
}

#[test]
fn a_queue_the_cuts_do_not_shorten_becomes_the_base() {
    let mut path = Path::proven();
    path.round(RATE / 2.0, QUEUED_RTT, Flight::Full);
    path.round(RATE / 2.0, QUEUED_RTT, Flight::Full);
    assert_eq!(path.controller.base.get(), Some(RTT));
    assert_near(path.controller.rate, RATE / 2.0);

    for _ in 0..REBASE_ROUNDS {
        path.round(RATE / 2.0, QUEUED_RTT, Flight::Full);
    }
    assert_eq!(path.controller.base.get(), Some(QUEUED_RTT));
    // What the cuts took is put back, and the delay is no queue now.
    assert_near(path.controller.rate, RATE);
    path.round(RATE / 2.0, QUEUED_RTT, Flight::Full);
    assert_near(path.controller.rate, RATE);
}

#[test]
fn a_queue_that_answers_the_cuts_stays_a_queue() {
    let mut path = Path::proven();
    path.round(RATE / 2.0, QUEUED_RTT, Flight::Full);
    path.round(RATE / 2.0, QUEUED_RTT, Flight::Full);
    for _ in 0..2 * REBASE_ROUNDS {
        path.round(RATE / 2.0, RTT, Flight::Full);
    }
    assert_eq!(path.controller.base.get(), Some(RTT));
    assert_near(path.controller.rate, RATE / 2.0);
}

#[test]
fn waiting_data_counts_a_round_as_held_back() {
    let lossy_round = |backlogged| {
        let mut path = Path::proven();
        path.controller.signal.set_backlogged(backlogged);
        path.batch(MTU, RTT, MTU);
        path.lose(5 * MTU);
        path.round(RATE / 10.0, RTT, Flight::Light);
        path.controller.headroom
    };
    assert_eq!(lossy_round(false), HEADROOM_MAX);
    assert_eq!(lossy_round(true), HEADROOM_MAX / 2.0);
}

#[test]
fn persistent_congestion_collapses_the_window_until_an_acknowledgement() {
    let mut path = Path::proven();
    path.controller.on_congestion_event(path.now, path.now - RTT, true, MTU);
    assert_eq!(path.controller.window(), 2 * MTU);
    assert_near(path.controller.rate, RATE / 2.0);

    path.batch(MTU, RTT, 0);
    let window = path.controller.window() as f64;
    assert_near(window, Path::window_for(RATE / 2.0, RTT, HEADROOM_MAX));
}

#[test]
fn persistent_congestion_ends_a_trial_of_the_queue() {
    let mut path = Path::proven();
    path.round(RATE / 2.0, QUEUED_RTT, Flight::Full);
    path.round(RATE / 2.0, QUEUED_RTT, Flight::Full);
    path.controller.on_congestion_event(path.now, path.now - RTT, true, MTU);
    assert_near(path.controller.rate, RATE / 4.0);

    for _ in 0..2 * REBASE_ROUNDS {
        path.round(RATE / 4.0, QUEUED_RTT, Flight::Full);
    }
    assert_near(path.controller.rate, RATE / 4.0);
}

#[test]
fn the_signal_tells_of_a_loss_for_a_span() {
    let mut path = Path::proven();
    let signal = path.controller.signal.clone();
    assert!(!signal.lost_within(3 * RTT, path.now));
    // A mark is no loss.
    path.lose(0);
    assert!(!signal.lost_within(3 * RTT, path.now));

    path.lose(MTU);
    assert!(signal.lost_within(3 * RTT, path.now + 2 * RTT));
    assert!(!signal.lost_within(3 * RTT, path.now + 3 * RTT));
}

#[test]
fn a_clone_shares_its_signal() {
    let path = Path::new();
    let clone = path.controller.clone();
    path.controller.signal.set_backlogged(true);
    assert!(clone.signal.backlogged());
}

#[test]
fn a_stale_estimate_does_not_keep_the_window_of_a_burst_that_collapsed() {
    let mut path = Path::new();
    path.round(RATE, RTT, Flight::Full);
    assert!(path.controller.startup && path.controller.slow_start_window > 0);

    path.now += STALE + STEP;
    path.controller.on_congestion_event(path.now, path.now - RTT, true, MTU);
    path.controller.on_sent(path.now, MTU, 0);
    path.batch(MTU, RTT, MTU);
    let window = Path::window_for(path.controller.rate, RTT, HEADROOM_MAX);
    assert_near(path.controller.window() as f64, (window / 2.0).max((MIN_PACKETS * MTU) as f64));
}

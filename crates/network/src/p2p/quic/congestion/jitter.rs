use std::time::Duration;
#[cfg(test)]
use std::time::Instant;

use super::{ACK_HOLD, BURST_PACKETS, BURST_SWING_MAX, clock::Stamp, nanos, secs};

/// Ack batches that show a swing of the RTT.
const SWING_BATCHES: u32 = 4;
/// Two batches of packets sent `BUNCHED_SENT` apart or more and acknowledged
/// within `BUNCHED_ACKED` were held and let go together: a bottleneck would
/// have spaced them.
const BUNCHED_SENT: Duration = Duration::from_millis(1);
const BUNCHED_ACKED: Duration = Duration::from_micros(100);
const BUNCHED_SPAN: Duration = ACK_HOLD.saturating_mul(2);
/// One ACK frame covers what arrived within `ACK_HOLD`. This many packets,
/// sent over twice that at `rate` or more, were let go together too.
const BUNCHED_PACKETS: u64 = 4;

/// The swing that pacing makes at `rate`, in nanoseconds.
#[inline(never)]
fn clean_swing(rate: f64, mtu: u64) -> u64 {
    if rate == 0.0 {
        return nanos(ACK_HOLD);
    }
    let burst = (BURST_PACKETS * mtu) as f64 / rate;
    if burst <= ACK_HOLD.as_secs_f64() {
        return nanos(ACK_HOLD);
    }
    nanos(Duration::from_secs_f64(burst.min(BURST_SWING_MAX.as_secs_f64())))
}

/// The largest rise and the largest fall of the RTT over some ack batches, in
/// nanoseconds.
#[derive(Debug, Clone)]
struct Swing {
    least: u64,
    most: u64,
    rise: u64,
    fall: u64,
    batches: u32,
}

impl Default for Swing {
    fn default() -> Self {
        Self { least: u64::MAX, most: 0, rise: 0, fall: 0, batches: 0 }
    }
}

impl Swing {
    #[inline]
    fn add_nanos(&mut self, rtt: u64) {
        self.batches += 1;
        self.least = self.least.min(rtt);
        self.most = self.most.max(rtt);
        self.rise = self.rise.max(rtt - self.least);
        self.fall = self.fall.max(self.most - rtt);
    }

    fn nanos(&self) -> u64 {
        self.rise.min(self.fall)
    }
}

/// How far the RTT swings without a queue, on a path that delays packets at
/// random and keeps them in order.
///
/// Such a path holds a loaded flight behind each late packet. Read as a
/// queue, that delay cuts the window, which delivers less, and is cut again.
/// A queue also swings the RTT, but its packets arrive at the pace of the
/// bottleneck. So a swing counts as noise only where packets arrive bunched.
///
/// Times are as `Stamp::nanos` reads them.
#[derive(Debug, Clone)]
pub(super) struct JitterGuard {
    last_acked: i64,
    /// When the newest packet of the last batch was sent. So late before the
    /// first that none is sent after it.
    last_sent: i64,
    /// Taken over rounds until it has `SWING_BATCHES`: a small window gets
    /// two or three a round.
    swing: Swing,
    /// A bit per round, the last one lowest: packets arrived bunched.
    bunched_rounds: u8,
    /// Smoothed swing over what a clean path shows. Zero on a clean path.
    pub(super) noise: Duration,
}

impl Default for JitterGuard {
    fn default() -> Self {
        Self {
            last_acked: 0,
            last_sent: i64::MAX / 2,
            swing: Swing::default(),
            bunched_rounds: 0,
            noise: Duration::ZERO,
        }
    }
}

impl JitterGuard {
    /// True if a batch of `acked` bytes shows packets held and let go together.
    #[inline]
    pub(super) fn on_batch_at(
        &mut self,
        now: i64,
        (oldest_sent, newest_sent): (Stamp, i64),
        acked: u64,
        rtt: u64,
        rate: f64,
        mtu: u64,
    ) -> bool {
        self.swing.add_nanos(rtt);
        let with_last = now - self.last_acked <= nanos(BUNCHED_ACKED) as i64 &&
            newest_sent - self.last_sent >= nanos(BUNCHED_SENT) as i64;
        (self.last_acked, self.last_sent) = (now, newest_sent);
        // A sender that paused while a queue drained also has packets sent
        // far apart in one frame, but few of them for `rate`.
        if with_last || acked <= (BUNCHED_PACKETS - 1) * mtu {
            return with_last;
        }
        let span = (newest_sent - oldest_sent.nanos()) as u64;
        span > nanos(BUNCHED_SPAN) && acked as f64 >= rate * secs(span)
    }

    #[inline]
    pub(super) fn on_round_at_rate(
        &mut self,
        batches: u32,
        bunched: bool,
        rate: f64,
        mtu: u64,
        queued_run: bool,
    ) {
        self.finish_round(batches, bunched, queued_run, || clean_swing(rate, mtu));
    }

    /// During a queue trial, widening the window would undo the cuts under
    /// test.
    #[inline]
    fn finish_round(
        &mut self,
        batches: u32,
        bunched: bool,
        queued_run: bool,
        clean_swing: impl FnOnce() -> u64,
    ) {
        if batches >= SWING_BATCHES || bunched {
            self.bunched_rounds = self.bunched_rounds << 1 | u8::from(bunched);
        }
        if self.swing.batches < SWING_BATCHES {
            return;
        }
        let swing = self.swing.nanos();
        let over = if self.bunched_rounds == 0 || swing <= nanos(ACK_HOLD) {
            0
        } else {
            swing.saturating_sub(clean_swing())
        };
        self.swing = Swing::default();
        if over != 0 || !self.noise.is_zero() {
            self.follow(over, queued_run);
        }
    }

    #[inline(never)]
    fn follow(&mut self, swing: u64, queued_run: bool) {
        let noise = nanos(self.noise);
        if swing <= noise {
            self.noise = Duration::from_nanos((noise * 7 + swing) / 8);
        } else if !queued_run {
            self.noise = Duration::from_nanos((noise + swing) / 2);
        }
    }
}

#[cfg(test)]
impl Swing {
    fn add(&mut self, rtt: Duration) {
        self.add_nanos(nanos(rtt));
    }

    fn get(&self) -> Duration {
        Duration::from_nanos(self.nanos())
    }
}

/// A batch as the tests describe one.
#[cfg(test)]
struct Batch {
    acked: u64,
    newest_sent: Option<Instant>,
    oldest_sent: Option<Instant>,
}

#[cfg(test)]
impl JitterGuard {
    fn on_batch(
        &mut self,
        now: Instant,
        batch: &Batch,
        newest_sent: Instant,
        rtt: Duration,
        rate: f64,
        mtu: u64,
    ) -> bool {
        assert_eq!(batch.newest_sent, Some(newest_sent));
        let oldest_sent = Stamp::of(batch.oldest_sent.expect("a batch of packets"));
        let sent = (oldest_sent, Stamp::of(newest_sent).nanos());
        self.on_batch_at(Stamp::of(now).nanos(), sent, batch.acked, nanos(rtt), rate, mtu)
    }

    fn on_round(&mut self, batches: u32, bunched: bool, clean_swing: Duration, queued_run: bool) {
        self.finish_round(batches, bunched, queued_run, || nanos(clean_swing));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MTU: u64 = 1200;
    const MS: Duration = Duration::from_millis(1);

    /// A batch of `packets` whose newest was sent at `sent`, the oldest
    /// `over` before it.
    fn batch(packets: u64, sent: Instant, over: Duration) -> Batch {
        Batch { acked: packets * MTU, newest_sent: Some(sent), oldest_sent: Some(sent - over) }
    }

    /// Feeds a round of four batches whose RTT reads `rtts`, `gap` apart, the
    /// packets of each sent 5 ms after the last.
    fn round(guard: &mut JitterGuard, at: &mut Instant, rtts: [u32; 4], gap: Duration) -> bool {
        let mut bunched = false;
        for (i, rtt) in rtts.into_iter().enumerate() {
            *at += gap;
            let sent = *at - 50 * MS + 5 * MS * i as u32;
            bunched |= guard.on_batch(*at, &batch(2, sent, MS), sent, rtt * MS, 1e6, MTU);
        }
        bunched
    }

    #[test]
    fn the_swing_is_what_the_rtt_both_rose_and_fell_by() {
        let mut swing = Swing::default();
        for rtt in [50, 60, 70, 80] {
            swing.add(rtt * MS);
        }
        // A queue that fills only rises.
        assert_eq!(swing.get(), Duration::ZERO);
        swing.add(65 * MS);
        assert_eq!(swing.get(), 15 * MS);
    }

    #[test]
    fn batches_let_go_together_are_bunched() {
        let now = Instant::now();
        let mut guard = JitterGuard::default();
        let sent = now - 50 * MS;
        assert!(!guard.on_batch(now, &batch(2, sent, MS), sent, 50 * MS, 1e6, MTU));
        // Sent 5 ms later, acknowledged at once.
        let later = sent + 5 * MS;
        assert!(guard.on_batch(
            now + BUNCHED_ACKED,
            &batch(2, later, MS),
            later,
            45 * MS,
            1e6,
            MTU
        ));
        // Spaced as they were sent: a bottleneck's pace.
        let last = later + 5 * MS;
        assert!(!guard.on_batch(now + 5 * MS, &batch(2, last, MS), last, 45 * MS, 1e6, MTU));
    }

    #[test]
    fn one_frame_for_packets_sent_far_apart_is_bunched() {
        let now = Instant::now();
        let sent = now - 50 * MS;
        let mut guard = JitterGuard::default();
        // 12 kB sent over 10 ms at 1 MB/s: all that the rate sends.
        assert!(guard.on_batch(now, &batch(10, sent, 10 * MS), sent, 50 * MS, 1e6, MTU));
        // A sender that paused sent less.
        let mut guard = JitterGuard::default();
        assert!(!guard.on_batch(now, &batch(4, sent, 10 * MS), sent, 50 * MS, 1e6, MTU));
    }

    #[test]
    fn a_swing_is_noise_only_where_packets_arrive_bunched() {
        let mut at = Instant::now();
        let (mut spaced, mut bunched) = (JitterGuard::default(), JitterGuard::default());
        for _ in 0..8 {
            let shown = round(&mut spaced, &mut at, [50, 70, 50, 70], 5 * MS);
            assert!(!shown);
            spaced.on_round(4, shown, ACK_HOLD, false);
            let shown = round(&mut bunched, &mut at, [50, 70, 50, 70], BUNCHED_ACKED);
            assert!(shown);
            bunched.on_round(4, shown, ACK_HOLD, false);
        }
        assert_eq!(spaced.noise, Duration::ZERO);
        // The swing of 20 ms, less what a clean path shows.
        assert!(bunched.noise > 15 * MS && bunched.noise <= 16 * MS, "{:?}", bunched.noise);
    }

    #[test]
    fn noise_does_not_grow_in_a_queued_run_and_decays_on_a_clean_path() {
        let mut at = Instant::now();
        let mut guard = JitterGuard::default();
        let shown = round(&mut guard, &mut at, [50, 70, 50, 70], BUNCHED_ACKED);
        guard.on_round(4, shown, ACK_HOLD, true);
        assert_eq!(guard.noise, Duration::ZERO);
        let shown = round(&mut guard, &mut at, [50, 70, 50, 70], BUNCHED_ACKED);
        guard.on_round(4, shown, ACK_HOLD, false);
        let noise = guard.noise;
        assert_eq!(noise, 8 * MS);
        let shown = round(&mut guard, &mut at, [50; 4], 5 * MS);
        guard.on_round(4, shown, ACK_HOLD, false);
        assert_eq!(guard.noise, noise * 7 / 8);
    }
}

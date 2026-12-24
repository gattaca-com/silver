use std::time::Duration;

use super::{ACK_HOLD, BURST_PACKETS, BURST_SWING_MAX, nanos, secs};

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
pub(super) fn clean_swing(rate: f64, mtu: u64) -> u64 {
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
    fn add(&mut self, rtt: u64) {
        self.batches += 1;
        self.least = self.least.min(rtt);
        self.most = self.most.max(rtt);
        self.rise = self.rise.max(rtt - self.least);
        self.fall = self.fall.max(self.most - rtt);
    }

    fn get(&self) -> u64 {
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
/// Times are in nanoseconds from an epoch of the caller's.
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
    #[allow(clippy::too_many_arguments)]
    pub(super) fn on_batch(
        &mut self,
        now: i64,
        newest_sent: i64,
        sent_over: impl FnOnce() -> u64,
        acked: u64,
        rtt: u64,
        rate: f64,
        mtu: u64,
    ) -> bool {
        self.swing.add(rtt);
        let with_last = now - self.last_acked <= nanos(BUNCHED_ACKED) as i64 &&
            newest_sent - self.last_sent >= nanos(BUNCHED_SENT) as i64;
        (self.last_acked, self.last_sent) = (now, newest_sent);
        // A sender that paused while a queue drained also has packets sent
        // far apart in one frame, but few of them for `rate`.
        if with_last || acked <= (BUNCHED_PACKETS - 1) * mtu {
            return with_last;
        }
        let span = sent_over();
        span > nanos(BUNCHED_SPAN) && acked as f64 >= rate * secs(span)
    }

    /// During a queue trial, widening the window would undo the cuts under
    /// test.
    #[inline]
    pub(super) fn on_round(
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
        let swing = self.swing.get();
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
mod tests {
    use super::*;

    const MTU: u64 = 1200;
    const MS: u64 = nanos(Duration::from_millis(1));
    const RATE: f64 = 1e6;
    const BUNCHED: i64 = nanos(BUNCHED_ACKED) as i64;

    /// Times in milliseconds.
    fn ms(at: i64) -> i64 {
        at * MS as i64
    }

    /// A batch of two packets sent over 1 ms.
    fn batch(guard: &mut JitterGuard, now: i64, sent: i64, rtt: u64) -> bool {
        guard.on_batch(now, sent, || MS, 2 * MTU, rtt, RATE, MTU)
    }

    /// Feeds a round of four batches whose RTT reads `rtts`, `gap` apart, the
    /// packets of each sent 5 ms after the last.
    fn round(guard: &mut JitterGuard, at: &mut i64, rtts: [u64; 4], gap: i64) -> bool {
        let mut bunched = false;
        for (i, rtt) in rtts.into_iter().enumerate() {
            *at += gap;
            bunched |= batch(guard, *at, *at + ms(5 * i as i64 - 50), rtt * MS);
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
        assert_eq!(swing.get(), 0);
        swing.add(65 * MS);
        assert_eq!(swing.get(), 15 * MS);
    }

    #[test]
    fn batches_let_go_together_are_bunched() {
        let mut guard = JitterGuard::default();
        assert!(!batch(&mut guard, 0, ms(-50), 50 * MS));
        // Sent 5 ms later, acknowledged at once.
        assert!(batch(&mut guard, BUNCHED, ms(-45), 45 * MS));
        // Spaced as they were sent: a bottleneck's pace.
        assert!(!batch(&mut guard, ms(5), ms(-40), 45 * MS));
    }

    #[test]
    fn one_frame_for_packets_sent_far_apart_is_bunched() {
        let bunched = |packets| {
            let over = || 10 * MS;
            JitterGuard::default().on_batch(0, ms(-50), over, packets * MTU, 50 * MS, RATE, MTU)
        };
        // 12 kB sent over 10 ms at 1 MB/s: all that the rate sends.
        assert!(bunched(10));
        // A sender that paused sent less.
        assert!(!bunched(4));
    }

    #[test]
    fn a_swing_is_noise_only_where_packets_arrive_bunched() {
        let mut at = 0;
        let (mut spaced, mut bunched) = (JitterGuard::default(), JitterGuard::default());
        for _ in 0..8 {
            let shown = round(&mut spaced, &mut at, [50, 70, 50, 70], ms(5));
            assert!(!shown);
            spaced.on_round(4, shown, false, || nanos(ACK_HOLD));
            let shown = round(&mut bunched, &mut at, [50, 70, 50, 70], BUNCHED);
            assert!(shown);
            bunched.on_round(4, shown, false, || nanos(ACK_HOLD));
        }
        assert_eq!(spaced.noise, Duration::ZERO);
        // The swing of 20 ms, less what a clean path shows.
        let noise = nanos(bunched.noise);
        assert!(noise > 15 * MS && noise <= 16 * MS, "{noise}");
    }

    #[test]
    fn noise_does_not_grow_in_a_queued_run_and_decays_on_a_clean_path() {
        let mut at = 0;
        let mut guard = JitterGuard::default();
        let shown = round(&mut guard, &mut at, [50, 70, 50, 70], BUNCHED);
        guard.on_round(4, shown, true, || nanos(ACK_HOLD));
        assert_eq!(guard.noise, Duration::ZERO);
        let shown = round(&mut guard, &mut at, [50, 70, 50, 70], BUNCHED);
        guard.on_round(4, shown, false, || nanos(ACK_HOLD));
        let noise = guard.noise;
        assert_eq!(nanos(noise), 8 * MS);
        let shown = round(&mut guard, &mut at, [50; 4], ms(5));
        guard.on_round(4, shown, false, || nanos(ACK_HOLD));
        assert_eq!(guard.noise, noise * 7 / 8);
    }
}

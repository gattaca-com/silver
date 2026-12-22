use std::{
    mem,
    time::{Duration, Instant},
};

use super::{ACK_HOLD, Batch};

/// Ack batches that show a swing of the RTT.
const SWING_BATCHES: u32 = 4;
/// Two batches of packets sent `BUNCHED_SENT` apart or more and acknowledged
/// within `BUNCHED_ACKED` were held and let go together: a bottleneck would
/// have spaced them.
const BUNCHED_SENT: Duration = Duration::from_millis(1);
const BUNCHED_ACKED: Duration = Duration::from_micros(100);
/// One ACK frame covers what arrived within `ACK_HOLD`. This many packets,
/// sent over twice that at `rate` or more, were let go together too.
const BUNCHED_PACKETS: u64 = 4;

/// The largest rise and the largest fall of the RTT over some ack batches.
#[derive(Debug, Clone, Default)]
struct Swing {
    batches: u32,
    least: Duration,
    most: Duration,
    rise: Duration,
    fall: Duration,
}

impl Swing {
    fn add(&mut self, rtt: Duration) {
        if self.batches == 0 {
            (self.least, self.most) = (rtt, rtt);
        }
        self.batches += 1;
        (self.least, self.most) = (self.least.min(rtt), self.most.max(rtt));
        (self.rise, self.fall) = (self.rise.max(rtt - self.least), self.fall.max(self.most - rtt));
    }

    /// What the RTT both rose and fell by: a queue that fills or drains does
    /// one of the two.
    fn get(&self) -> Duration {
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
#[derive(Debug, Clone, Default)]
pub(super) struct JitterGuard {
    /// Smoothed swing over what a clean path shows. Zero on a clean path.
    pub(super) noise: Duration,
    /// Taken over rounds until it has `SWING_BATCHES`: a small window gets
    /// two or three a round.
    swing: Swing,
    /// A bit per round, the last one lowest: packets arrived bunched.
    bunched_rounds: u8,
    /// When the last batch was acknowledged, and its newest packet sent.
    last_batch: Option<(Instant, Instant)>,
}

impl JitterGuard {
    /// True if `batch` shows packets held and let go together.
    pub(super) fn on_batch(
        &mut self,
        now: Instant,
        batch: &Batch,
        newest_sent: Instant,
        rtt: Duration,
        rate: f64,
        mtu: u64,
    ) -> bool {
        self.swing.add(rtt);
        let with_last = self.last_batch.replace((now, newest_sent)).is_some_and(|(acked, sent)| {
            newest_sent.saturating_duration_since(sent) >= BUNCHED_SENT &&
                now.saturating_duration_since(acked) <= BUNCHED_ACKED
        });
        let sent_over = batch
            .oldest_sent
            .map_or(Duration::ZERO, |oldest| newest_sent.saturating_duration_since(oldest));
        // A sender that paused while a queue drained also has packets sent
        // far apart in one frame, but few of them for `rate`.
        let within = sent_over > 2 * ACK_HOLD &&
            batch.acked > (BUNCHED_PACKETS - 1) * mtu &&
            batch.acked as f64 >= rate * sent_over.as_secs_f64();
        with_last || within
    }

    /// Takes the swing of a round of `batches` into `noise`. In a
    /// `queued_run`, `noise` does not grow: wider, the window would undo the
    /// cuts that the run tests.
    pub(super) fn on_round(
        &mut self,
        batches: u32,
        bunched: bool,
        clean_swing: Duration,
        queued_run: bool,
    ) {
        if batches >= SWING_BATCHES || bunched {
            self.bunched_rounds = self.bunched_rounds << 1 | u8::from(bunched);
        }
        if self.swing.batches < SWING_BATCHES {
            return;
        }
        let swing = mem::take(&mut self.swing).get().saturating_sub(clean_swing);
        let swing = if self.bunched_rounds == 0 { Duration::ZERO } else { swing };
        if swing <= self.noise {
            self.noise = (self.noise * 7 + swing) / 8;
        } else if !queued_run {
            self.noise = (self.noise + swing) / 2;
        }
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

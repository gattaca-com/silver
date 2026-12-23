use std::time::Duration;

use super::{
    ACK_HOLD, DELAY_REFERENCE, HEADROOM_MAX, QUEUE_HELD_OVER_HEADROOM, QUEUE_MARK_OVER_HEADROOM,
    nanos, scaled,
};

const UNKNOWN: u64 = u64::MAX;

/// The path's delay with no queue of ours on it: the least smoothed RTT. The
/// least raw sample sits under it by the path's jitter. In nanoseconds.
///
/// What may move the base returns whether it, or its jitter, moved.
#[derive(Debug, Clone)]
pub(super) struct BaseRtt {
    /// `UNKNOWN` before the first RTT.
    least: u64,
    /// `least`, raised by `unloaded`.
    base: u64,
    /// An upper smoothed RTT of packets sent alone into an empty flight, the
    /// peer's hold taken off. A link that keeps packets in order holds a
    /// flight behind its slowest packet. A loaded flight so sees the upper
    /// end of the path's jitter, and none of it is a queue a cut would
    /// shorten. `UNKNOWN` before the first of them.
    unloaded: u64,
    /// These are zero until asked for: they never are while a base exists.
    queue_start: u64,
    pub(super) queue_mark: u64,
    pub(super) queue_held_mark: u64,
}

impl Default for BaseRtt {
    fn default() -> Self {
        Self {
            least: UNKNOWN,
            base: UNKNOWN,
            unloaded: UNKNOWN,
            queue_start: 0,
            queue_mark: 0,
            queue_held_mark: 0,
        }
    }
}

impl BaseRtt {
    #[cfg(test)]
    pub(super) fn get(&self) -> Option<Duration> {
        self.is_known().then_some(Duration::from_nanos(self.base))
    }

    pub(super) fn is_known(&self) -> bool {
        self.least != UNKNOWN
    }

    pub(super) fn nanos(&self) -> u64 {
        debug_assert!(self.is_known());
        self.base
    }

    /// The jitter of packets sent alone, which the base already holds.
    pub(super) fn jitter(&self) -> u64 {
        self.base - self.least
    }

    /// A share of the base, or of `DELAY_REFERENCE` where that is longer.
    pub(super) fn share(&self, of: f64) -> u64 {
        scaled(self.base.max(nanos(DELAY_REFERENCE)), of)
    }

    /// The delay at which a queue starts to show on a path without noise: half
    /// the headroom's delay, and so under every mark of a queue.
    #[inline]
    pub(super) fn queue_start(&mut self) -> u64 {
        if self.queue_start == 0 {
            self.work_out_marks();
        }
        self.queue_start
    }

    #[inline(never)]
    fn work_out_marks(&mut self) {
        self.queue_start = self.base + self.share(HEADROOM_MAX / 2.0);
        self.queue_mark = self.base + self.share(QUEUE_MARK_OVER_HEADROOM * HEADROOM_MAX);
        self.queue_held_mark = self.base + self.share(QUEUE_HELD_OVER_HEADROOM * HEADROOM_MAX);
    }

    #[cfg(test)]
    fn observe_unloaded(&mut self, rtt: Duration) -> bool {
        self.observe_unloaded_nanos(nanos(rtt))
    }

    /// Steps up four times as fast as down: it settles where a third of the
    /// samples read over it.
    #[inline]
    pub(super) fn observe_unloaded_nanos(&mut self, rtt: u64) -> bool {
        let rtt = rtt.saturating_sub(nanos(ACK_HOLD));
        let previous = self.unloaded;
        let unloaded = if previous == UNKNOWN {
            rtt
        } else if rtt > previous {
            previous + (rtt - previous) / 4
        } else {
            previous - (previous - rtt) / 16
        };
        self.unloaded = unloaded;
        self.settle(unloaded)
    }

    #[inline]
    pub(super) fn observe(&mut self, srtt: Duration, min_rtt: Duration) -> bool {
        let (srtt, min_rtt) = (nanos(srtt), nanos(min_rtt));
        // Quinn calls `on_ack` before its first `rtt.update`, so the first
        // read is its 333 ms initial estimate. A measured smoothed RTT is
        // never under `min_rtt`: a base under it is that estimate.
        (self.least < min_rtt || srtt < self.least) && self.rebase(srtt)
    }

    #[inline(never)]
    pub(super) fn rebase(&mut self, to: u64) -> bool {
        let moved = self.least != to;
        self.least = to;
        let unloaded = if self.unloaded == UNKNOWN { 0 } else { self.unloaded };
        self.settle(unloaded) || moved
    }

    #[inline]
    fn settle(&mut self, unloaded: u64) -> bool {
        let most = self.least + self.least.max(nanos(DELAY_REFERENCE));
        let base = unloaded.min(most).max(self.least);
        let moved = base != self.base;
        if moved {
            (self.base, self.queue_start) = (base, 0);
        }
        moved
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RTT: Duration = Duration::from_millis(100);

    #[test]
    fn the_base_is_the_least_smoothed_rtt() {
        let mut base = BaseRtt::default();
        assert_eq!(base.get(), None);
        base.observe(RTT * 2, RTT);
        assert_eq!(base.get(), Some(RTT * 2));
        base.observe(RTT, RTT);
        base.observe(RTT * 3, RTT);
        assert_eq!(base.get(), Some(RTT));
    }

    #[test]
    fn the_first_measured_rtt_replaces_the_initial_estimate() {
        let mut base = BaseRtt::default();
        let (initial, measured) = (Duration::from_millis(333), Duration::from_millis(500));
        base.observe(initial, initial);
        assert_eq!(base.get(), Some(initial));
        base.observe(measured, measured);
        assert_eq!(base.get(), Some(measured));
    }

    #[test]
    fn packets_sent_alone_raise_the_base_by_the_paths_jitter() {
        let mut base = BaseRtt::default();
        base.observe(RTT, RTT);
        // Under the least: the least stands.
        base.observe_unloaded(RTT);
        assert_eq!(base.get(), Some(RTT));
        for _ in 0..64 {
            base.observe_unloaded(RTT * 3 / 2 + ACK_HOLD);
        }
        let raised = base.get().unwrap();
        assert!(raised > RTT * 5 / 4 && raised <= RTT * 3 / 2, "{raised:?}");
        // No further than twice the least.
        for _ in 0..64 {
            base.observe_unloaded(RTT * 10);
        }
        assert_eq!(base.get(), Some(RTT * 2));
    }
}

use std::time::Duration;

use super::{ACK_HOLD, DELAY_REFERENCE};

/// The path's delay with no queue of ours on it: the least smoothed RTT. The
/// least raw sample sits under it by the path's jitter.
#[derive(Debug, Clone, Default)]
pub(super) struct BaseRtt {
    least: Option<Duration>,
    /// An upper smoothed RTT of packets sent alone into an empty flight, the
    /// peer's hold taken off. A link that keeps packets in order holds a
    /// flight behind its slowest packet. A loaded flight so sees the upper
    /// end of the path's jitter, and none of it is a queue a cut would
    /// shorten.
    unloaded: Option<Duration>,
}

impl BaseRtt {
    pub(super) fn get(&self) -> Option<Duration> {
        let least = self.least?;
        let jitter_bound = least + least.max(DELAY_REFERENCE);
        Some(least.max(self.unloaded.unwrap_or_default().min(jitter_bound)))
    }

    pub(super) fn least(&self) -> Option<Duration> {
        self.least
    }

    /// Steps up four times as fast as down: it settles where a third of the
    /// samples read over it.
    pub(super) fn observe_unloaded(&mut self, rtt: Duration) {
        let rtt = rtt.saturating_sub(ACK_HOLD);
        self.unloaded = Some(match self.unloaded {
            None => rtt,
            Some(upper) if rtt > upper => upper + (rtt - upper) / 4,
            Some(upper) => upper - (upper - rtt) / 16,
        });
    }

    pub(super) fn observe(&mut self, srtt: Duration, min_rtt: Duration) {
        // Quinn calls `on_ack` before its first `rtt.update`, so the first
        // read is its 333 ms initial estimate. A measured smoothed RTT is
        // never under `min_rtt`: a base under it is that estimate.
        if self.least.is_some_and(|least| least < min_rtt) {
            self.rebase(srtt);
            return;
        }
        self.least = Some(self.least.map_or(srtt, |least| least.min(srtt)));
    }

    pub(super) fn rebase(&mut self, to: Duration) {
        self.least = Some(to);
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

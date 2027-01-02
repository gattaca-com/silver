use std::{collections::BTreeSet, time::Duration};

use silver_beacon_state_data::{MIN_SEED_LOOKAHEAD, SLOTS_PER_EPOCH, Slot};
use silver_common::ticker::SlotTicker;

/// Covers a slow connect, while keeping the connection idle for less than the
/// 5 s after which some servers close one.
const LEAD: Duration = Duration::from_secs(2);
/// Proposers are known through the next epoch.
const MAX_SLOTS_AHEAD: u64 = (MIN_SEED_LOOKAHEAD + 1) * SLOTS_PER_EPOCH;

/// The builders to connect to shortly before each upcoming proposal.
pub(crate) struct Warmups {
    urls: BTreeSet<(Slot, Box<str>)>,
    ticker: SlotTicker,
}

impl Warmups {
    pub(crate) fn new(ticker: SlotTicker) -> Self {
        Self { urls: BTreeSet::new(), ticker }
    }

    pub(crate) fn schedule(&mut self, slot: Slot, url: &str) {
        let current_slot = self.ticker.current_slot();
        if slot > current_slot && slot - current_slot <= MAX_SLOTS_AHEAD {
            self.urls.insert((slot, url.into()));
        }
    }

    pub(crate) fn pop_due(&mut self) -> Option<Box<str>> {
        let (slot, _) = self.urls.first()?;
        if self.ticker.is_future_slot(*slot, LEAD) {
            return None;
        }
        self.urls.pop_first().map(|(_, url)| url)
    }
}

#[cfg(test)]
mod tests {
    use silver_beacon_state_data::SpecConfig;

    use super::*;

    #[test]
    fn upcoming_proposals_are_due_ahead_of_their_slot_each_builder_once() {
        let mut ticker = SlotTicker::new(0, &SpecConfig::mainnet(), Duration::from_secs(4));
        ticker.set_current_slot(99);
        let mut warmups = Warmups::new(ticker);
        for (slot, url) in [
            (101, "http://later"),
            (100, "http://b"),
            (100, "http://a"),
            (100, "http://b"),
            (99, "http://current"),
            (99 + MAX_SLOTS_AHEAD + 1, "http://too-far"),
        ] {
            warmups.schedule(slot, url);
        }

        let lead_ms = LEAD.as_millis() as u64;
        warmups.ticker.set_since_genesis_ms(100 * 12_000 - lead_ms - 1);
        assert_eq!(warmups.pop_due(), None);
        warmups.ticker.set_since_genesis_ms(100 * 12_000 - lead_ms);
        let due: Vec<_> = std::iter::from_fn(|| warmups.pop_due()).collect();
        assert_eq!(due, ["http://a".into(), "http://b".into()]);
        assert_eq!(warmups.urls.into_iter().collect::<Vec<_>>(), [(101, "http://later".into())]);
    }
}

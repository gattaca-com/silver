use silver_chain_spec::{ForkName, SpecConfig};
use silver_common::{
    FAR_FUTURE_EPOCH, GossipDomain, GossipTopic, SLOTS_PER_EPOCH, ticker::SlotTicker,
};

// Teku and Lodestar join the next fork's topics two epochs ahead.
const ADVANCE_EPOCHS: u64 = 2;
const RETAIN_EPOCHS: u64 = 2;

struct Transition {
    epoch: u64,
    domain: GossipDomain,
    enr_fork_id: [u8; 16],
}

pub(super) struct GossipSchedule {
    pub(super) ticker: SlotTicker,
    transitions: Vec<Transition>,
    last_epoch: Option<u64>,
    current: GossipDomain,
}

pub(super) struct DomainUpdate {
    pub current: GossipDomain,
    pub draining: Option<GossipDomain>,
    pub upcoming: Option<GossipDomain>,
    pub topics: Vec<GossipTopic>,
    pub epoch: u64,
    pub enr_fork_id: [u8; 16],
}

impl DomainUpdate {
    pub(super) fn neighbours(&self) -> impl Iterator<Item = GossipDomain> + use<> {
        [self.draining, self.upcoming].into_iter().flatten()
    }
}

impl GossipSchedule {
    fn gloas_topics(mut routable: impl Iterator<Item = GossipDomain>) -> Vec<GossipTopic> {
        if !routable.any(|domain| domain.format().since_gloas()) {
            return Vec::new();
        }
        vec![
            GossipTopic::ExecutionPayloadBid,
            GossipTopic::ExecutionPayload,
            GossipTopic::PayloadAttestationMessage,
            GossipTopic::ProposerPreferences,
        ]
    }

    pub(super) fn new(
        spec: &SpecConfig,
        genesis_validators_root: &[u8; 32],
        ticker: SlotTicker,
    ) -> Self {
        let mut epochs: Vec<_> = ForkName::ALL
            .into_iter()
            .map(|fork| spec.fork_epoch(fork))
            .chain(spec.blob_schedule.iter().map(|entry| entry.epoch))
            .filter(|epoch| *epoch != FAR_FUTURE_EPOCH)
            .collect();
        epochs.sort_unstable();
        epochs.dedup();
        let mut transitions: Vec<Transition> = Vec::with_capacity(epochs.len());
        for epoch in epochs {
            let domain = GossipDomain::new(
                spec.fork_digest_at(epoch, genesis_validators_root),
                spec.fork_at(epoch),
            );
            if transitions.last().is_some_and(|previous| previous.domain == domain) {
                continue;
            }
            let enr_fork_id = spec.enr_fork_id(epoch, domain.digest());
            transitions.push(Transition { epoch, domain, enr_fork_id });
        }
        let epoch = ticker.current_slot() / SLOTS_PER_EPOCH;
        let index = transitions.partition_point(|transition| transition.epoch <= epoch);
        let current = transitions[index.saturating_sub(1)].domain;
        Self { ticker, transitions, last_epoch: None, current }
    }

    pub(super) fn current(&self) -> GossipDomain {
        self.current
    }

    pub(super) fn domains(&self) -> impl Iterator<Item = GossipDomain> + '_ {
        self.transitions.iter().map(|transition| transition.domain)
    }

    pub(super) fn advance(&mut self) -> Option<DomainUpdate> {
        let epoch = self.ticker.current_slot() / SLOTS_PER_EPOCH;
        if self.last_epoch == Some(epoch) {
            return None;
        }
        self.last_epoch = Some(epoch);
        let index = self
            .transitions
            .partition_point(|transition| transition.epoch <= epoch)
            .saturating_sub(1);
        let transition = &self.transitions[index];
        self.current = transition.domain;
        let draining = (index > 0 && epoch - transition.epoch < RETAIN_EPOCHS)
            .then(|| self.transitions[index - 1].domain);
        let upcoming = self
            .transitions
            .get(index + 1)
            .filter(|next| next.epoch - epoch <= ADVANCE_EPOCHS)
            .map(|next| next.domain);
        Some(DomainUpdate {
            current: self.current,
            draining,
            upcoming,
            topics: Self::gloas_topics(
                [Some(self.current), draining, upcoming].into_iter().flatten(),
            ),
            epoch,
            enr_fork_id: transition.enr_fork_id,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use silver_chain_spec::BlobParameters;

    use super::*;

    fn schedule() -> GossipSchedule {
        let mut spec = SpecConfig::mainnet();
        spec.fulu_fork_epoch = 0;
        spec.gloas_fork_epoch = 10;
        spec.blob_schedule = vec![BlobParameters { epoch: 20, max_blobs_per_block: 21 }];
        let mut ticker = SlotTicker::new(0, &spec, Duration::from_secs(3));
        ticker.set_current_slot(0);
        GossipSchedule::new(&spec, &[0; 32], ticker)
    }

    fn at(schedule: &mut GossipSchedule, epoch: u64) -> DomainUpdate {
        schedule.ticker.set_current_slot(epoch * SLOTS_PER_EPOCH);
        schedule.advance().unwrap()
    }

    #[test]
    fn advance_cutover_and_retirement_follow_wall_epoch() {
        let mut schedule = schedule();
        let initial = at(&mut schedule, 0);
        assert_eq!(initial.current.format(), ForkName::Fulu);
        assert!(initial.neighbours().next().is_none());
        assert!(schedule.advance().is_none());
        assert!(at(&mut schedule, 7).upcoming.is_none());
        let advance = at(&mut schedule, 8);
        let gloas = advance.upcoming.unwrap();
        assert_eq!(gloas.format(), ForkName::Gloas);
        assert_eq!(advance.topics, [
            GossipTopic::ExecutionPayloadBid,
            GossipTopic::ExecutionPayload,
            GossipTopic::PayloadAttestationMessage,
            GossipTopic::ProposerPreferences
        ]);
        let cutover = at(&mut schedule, 10);
        assert_eq!(cutover.current, gloas);
        assert_eq!(cutover.draining, Some(initial.current));
        assert_eq!(cutover.topics, advance.topics);
        assert_eq!(&cutover.enr_fork_id[..4], &gloas.digest());
        assert_eq!(at(&mut schedule, 11).draining, Some(initial.current));
        let steady = at(&mut schedule, 12);
        assert!(steady.neighbours().next().is_none());
        assert_eq!(steady.topics, advance.topics);
    }

    #[test]
    fn blob_schedule_changes_digest_without_changing_format() {
        let mut schedule = schedule();
        let advance = at(&mut schedule, 19);
        let next = advance.upcoming.unwrap();
        assert_eq!(next.format(), advance.current.format());
        assert_ne!(next.digest(), advance.current.digest());
        let cutover = at(&mut schedule, 20);
        assert_eq!(cutover.current, next);
        assert_eq!(cutover.draining, Some(advance.current));
    }

    #[test]
    fn skipped_epochs_and_startup_reconstruct_the_active_domains() {
        let mut schedule = schedule();
        at(&mut schedule, 0);
        let after = at(&mut schedule, 21);
        assert_eq!(after.current, schedule.transitions[2].domain);
        assert_eq!(after.draining, Some(schedule.transitions[1].domain));
        assert!(at(&mut schedule, 25).neighbours().next().is_none());
        schedule.last_epoch = None;
        let startup = at(&mut schedule, 11);
        assert_eq!(startup.current.format(), ForkName::Gloas);
        assert_eq!(startup.draining.unwrap().format(), ForkName::Fulu);
    }

    #[test]
    fn tightly_spaced_forks_route_the_draining_and_the_upcoming_domain() {
        let mut spec = SpecConfig::mainnet();
        spec.fulu_fork_epoch = 0;
        spec.gloas_fork_epoch = 5;
        spec.heze_fork_epoch = 7;
        spec.blob_schedule = Vec::new();
        let mut ticker = SlotTicker::new(0, &spec, Duration::from_secs(3));
        ticker.set_current_slot(0);
        let mut schedule = GossipSchedule::new(&spec, &[0; 32], ticker);

        let update = at(&mut schedule, 5);
        assert_eq!(update.current.format(), ForkName::Gloas);
        assert_eq!(update.draining.unwrap().format(), ForkName::Fulu);
        assert_eq!(update.upcoming.unwrap().format(), ForkName::Heze);
    }
}

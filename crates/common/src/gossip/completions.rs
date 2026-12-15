use std::time::{Duration, Instant};

use flux::{
    spine::{SpineAdapter, SpineProducers},
    timing::IngestionTime,
    type_hash_derive::TypeHash,
};

use crate::{GossipKind, GossipTopic, PeerEvent, SilverSpine};

const REPORT_INTERVAL: Duration = Duration::from_millis(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq, TypeHash)]
#[repr(u8)]
pub enum GossipOwner {
    BeaconState,
    DataColumns,
}

impl GossipOwner {
    pub fn owns(self, kind: GossipKind) -> bool {
        match self {
            Self::BeaconState => kind != GossipKind::DataColumnSidecar,
            Self::DataColumns => kind == GossipKind::DataColumnSidecar,
        }
    }
}

pub struct GossipCompletions {
    owner: GossipOwner,
    finished: [u32; GossipKind::COUNT],
    next_report: Instant,
}

impl GossipCompletions {
    pub fn new(owner: GossipOwner) -> Self {
        Self { owner, finished: [0; GossipKind::COUNT], next_report: Instant::now() }
    }

    pub fn deadline(&self) -> Instant {
        self.next_report
    }

    pub fn consumed(&mut self, topic: GossipTopic) {
        if let Some(kind) = topic.kind() &&
            self.owner.owns(kind)
        {
            let count = &mut self.finished[kind as usize];
            *count = count.wrapping_add(1);
        }
    }

    /// Run after flushing validation batches. Repeat even on idle passes so
    /// losing the last report cannot leave Control waiting on a full budget.
    pub fn report(&mut self, now: Instant, adapter: &mut SpineAdapter<SilverSpine>) {
        if now >= self.next_report {
            self.next_report = now + REPORT_INTERVAL;
            adapter.producers.produce_with_ingestion(
                PeerEvent::GossipFinished { owner: self.owner, finished: self.finished },
                IngestionTime::now(),
            );
            adapter.mark_work();
        }
    }
}

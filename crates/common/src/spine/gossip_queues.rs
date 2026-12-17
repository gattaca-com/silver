//! Control is the sole writer. Each kind has a distinct Flux type and FIFO,
//! shared by its subnets and fork digests. Consumers select the TCache route
//! when dequeuing, so observers of a single queue need no special wiring.
use flux::{
    communication::queue::StartPosition,
    spine::{SpineAdapter, SpineProducers},
    timing::IngestionTime,
    type_hash_derive::TypeHash,
};

use super::{NewGossipMsg, SilverSpine, SilverSpineConfig, SilverSpineProducers};
use crate::GossipKind;

macro_rules! gossip_queues {
    ($($kind:ident => $message:ident, $queue:ident;)*) => {
        $(
            #[derive(Clone, Copy, Debug, TypeHash)]
            #[repr(transparent)]
            pub struct $message(pub NewGossipMsg);
        )*

        impl SilverSpineProducers {
            pub fn produce_gossip(&self, msg: NewGossipMsg) {
                match msg.topic.kind().expect("unsupported gossip topic") {
                    $(GossipKind::$kind => self.produce_with_ingestion($message(msg), IngestionTime::now()),)*
                }
            }

            pub fn gossip_writable(&self, kind: GossipKind) -> usize {
                match kind {
                    $(GossipKind::$kind => self.$queue.max_writable_msgs_without_speeding_past(),)*
                }
            }
        }

        impl GossipKind {
            pub fn subscribe(self, adapter: &mut SpineAdapter<SilverSpine>) {
                match self {
                    $(Self::$kind => {
                        adapter.set_start::<$message>(StartPosition::Session);
                        adapter.subscribe_broadcast::<$message>();
                    })*
                }
            }

            /// Return this queue's bit if the cap was reached without
            /// observing an empty queue. Only empty queues license snapshots.
            pub fn consume(
                self,
                adapter: &mut SpineAdapter<SilverSpine>,
                n: usize,
                mut handle: impl FnMut(NewGossipMsg, &mut SilverSpineProducers),
            ) -> u64 {
                let mut remaining = n;
                let mut visit = |mut msg: NewGossipMsg, producers: &mut SilverSpineProducers| {
                    debug_assert_eq!(msg.topic.kind(), Some(self));
                    let queue = self as u8 + 1;
                    msg.ssz = msg.ssz.on_queue(queue);
                    msg.protobuf = msg.protobuf.map(|read| read.on_queue(queue));
                    remaining -= 1;
                    handle(msg, producers);
                };
                match self {
                    $(Self::$kind => {
                        let deliver = |$message(msg), producers: &mut SilverSpineProducers| visit(msg, producers);
                        if n == 1 {
                            adapter.consume_one(deliver);
                        } else {
                            adapter.consume_n(n, deliver);
                        }
                    })*
                }
                if remaining == 0 { self.queue_bit() } else { 0 }
            }
        }
    };
}

gossip_queues! {
    BeaconBlock => GossipBlock, gossip_blocks;
    ExecutionPayload => GossipPayload, gossip_payloads;
    DataColumnSidecar => GossipSidecar, gossip_sidecars;
    BeaconAggregateAndProof => GossipAggregate, gossip_aggregates;
    SyncCommitteeContributionAndProof => GossipSyncContribution, gossip_sync_contributions;
    ExecutionPayloadBid => GossipPayloadBid, gossip_payload_bids;
    ProposerPreferences => GossipProposerPreferences, gossip_proposer_preferences;
    VoluntaryExit => GossipVoluntaryExit, gossip_voluntary_exits;
    ProposerSlashing => GossipProposerSlashing, gossip_proposer_slashings;
    AttesterSlashing => GossipAttesterSlashing, gossip_attester_slashings;
    BlsToExecutionChange => GossipBlsChange, gossip_bls_changes;
    BeaconAttestation => GossipAttestation, gossip_attestations;
    PayloadAttestationMessage => GossipPayloadVote, gossip_payload_votes;
    SyncCommittee => GossipSyncMessage, gossip_sync_messages;
}

impl GossipKind {
    // Bit zero is reserved for unlabelled reads.
    pub const fn queue_bit(self) -> u64 {
        1 << (self as u8 + 1)
    }
}

impl SilverSpineConfig {
    pub fn for_validators(count: usize) -> Self {
        let mut config = Self::default();
        config.gossip_attestations.size = (4 * (count / 32).max(1)).next_power_of_two();
        config
    }
}

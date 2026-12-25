use flux::spine::SpineProducers;
use silver_beacon_state_data::{B256, SLOTS_PER_EPOCH, Slot};
use silver_common::{
    BeaconApiResponse, TCacheProducer, TCacheRead, routes,
    ssz_view::SYNC_COMMITTEE_CONTRIBUTION_SIZE,
};

use super::{BeaconStateTile, Producers};

impl BeaconStateTile {
    pub(super) fn serve_aggregate(
        &mut self,
        request_id: u64,
        slot: Slot,
        committee_index: u64,
        data_root: B256,
        producers: &mut Producers,
    ) {
        let aggregate = self.vote_pools.attestations.aggregate(slot, committee_index, data_root);
        let ssz = aggregate.and_then(|aggregate| {
            let mut verifiable = false;
            let written = self
                .events_producer
                .write_with(aggregate.ssz_len(), |buffer| verifiable = aggregate.write_ssz(buffer));
            if written.is_none() {
                silver_log::error!(
                    slot,
                    committee_index,
                    "beacon_state tcache full; aggregate not served"
                );
            }
            written.filter(|_| verifiable)
        });
        producers.produce(BeaconApiResponse::AggregateAttestation { request_id, ssz });
    }

    pub(super) fn serve_contribution(
        &mut self,
        request_id: u64,
        slot: Slot,
        subcommittee_index: u64,
        beacon_block_root: B256,
        producers: &mut Producers,
    ) {
        let pool = &self.vote_pools.sync_contributions;
        let contribution = pool.contribution(slot, subcommittee_index, beacon_block_root);
        let ssz = contribution.and_then(|contribution| {
            let written =
                self.events_producer.write_with(SYNC_COMMITTEE_CONTRIBUTION_SIZE, |buffer| {
                    contribution.write_ssz(buffer.try_into().expect("reserved to size"))
                });
            if written.is_none() {
                silver_log::error!(
                    slot,
                    subcommittee_index,
                    "beacon_state tcache full; contribution not served"
                );
            }
            written
        });
        producers.produce(BeaconApiResponse::SyncCommitteeContribution { request_id, ssz });
    }

    pub(super) fn record_proposer_preparations(
        &mut self,
        preparations: TCacheRead,
        producers: &mut Producers,
    ) {
        let acquired = self.reader.acquire_in::<routes::BoundaryProcessing>(preparations);
        let Ok((encoded, _)) = acquired.buffer() else {
            silver_log::error!(
                seq = acquired.seq(),
                "proposer preparations overwritten before read"
            );
            return;
        };
        let epoch = self.ticker.current_slot() / SLOTS_PER_EPOCH;
        self.proposer_settings.record_preparations(encoded, epoch);
        self.refresh_payload_preparation(producers);
        self.refresh_payload_attributes(producers);
    }
}

use std::{
    os::fd::RawFd,
    sync::Arc,
    time::{Duration, Instant},
};

use flux::{
    spine::{FluxSpine, SpineAdapter, SpineProducers},
    tile::Tile,
};
use silver_beacon_state_data::{
    B256, BeaconStateOwner, BeaconStateReader, Checkpoint, CheckpointState, Epoch,
    ExecutionAddress, Slot, SpecConfig, bls,
};
use silver_common::{
    BeaconApiRequest, BeaconApiResponse, BeaconStateEvent, BuilderBidsResponse, DataColumnsEvent,
    EngineResp, GossipKind, NewGossipMsg, PayloadValidationStatus, ReplayBlock, RpcInbound,
    SidecarBidResponse, SilverSpine, SyncUpdate, TCacheError, TCacheProducer, TCacheTable,
    TProducer, hex32, routes,
    ticker::{SlotTicker, TickEvent},
    typed,
};
use silver_config::SyncingConfig;
use silver_slashing::SlashingDetection;

// `pub` for the crate's `attestation_root_memo` criterion bench.
pub use crate::shared::attestation_root_memo;
pub use crate::{components::proposer_settings::ValidatorCustody, shared::feedback::Feedback};
use crate::{
    components::{
        block_production::{BlockProduction, PayloadAttributes, Proposal},
        builder_bids::BuilderBids,
        fork_choice::ForkChoice,
        gossip_bans::GossipBans,
        last_announced::LastAnnounced,
        operation_pools::OperationPools,
        payload_execution_requests::PayloadExecutionRequests,
        pending_blocks::{PendingBlocks, StagedVerdict},
        pending_envelopes::PendingEnvelopes,
        proposer_settings::ProposerSettings,
        states::StateStore,
        vote_pools::VotePools,
    },
    ssz_hash,
    tile::{
        aggregates::AggregateBatch, block_production::PackedOperations, votes::SingleVoteBatch,
    },
};

mod aggregates;
mod anchor;
mod api_requests;
mod bids;
mod block;
mod block_production;
#[cfg(feature = "ef_tests")]
mod ef_harness;
mod envelopes;
mod finalize;
mod fork_choice;
mod gossip;
mod orphan_pool;
mod payload_attributes;
mod payload_publication;
mod slashing_detection;
mod slot;
mod status;
mod sync;
mod votes;

pub struct BeaconStateTile {
    sync_target: SyncUpdate,
    ticker: SlotTicker,

    spec: Arc<SpecConfig>,

    fork_choice: ForkChoice,
    events_producer: TProducer,
    gossip_bans: GossipBans,
    vote_pools: VotePools,
    vote_batch: SingleVoteBatch,
    aggregate_batch: AggregateBatch,
    proposer_settings: ProposerSettings,
    block_production: BlockProduction,
    payload_attributes: PayloadAttributes,
    /// Reused by every block we build.
    packed_operations: PackedOperations,
    operation_pools: OperationPools,
    slashing_detection: SlashingDetection,
    proof_handoff_stalled: bool,

    states: StateStore,

    justified_balances_pending: bool,

    bootstrap_root: B256,
    last_announced: LastAnnounced,
    cached_fork_digest: Option<(Epoch, [u8; 4])>,

    /// Every BLS verification the tile runs, for blocks and for gossip alike.
    ///
    /// A block's pre-validation pass collects its signatures here, then
    /// `verify_all` runs once before pass 2 mutates state. Each gossip handler
    /// builds its own batch the same way. They share one instance for two
    /// reasons: no two of them are ever live at once, and sharing lets them
    /// reuse each other's cache of hashed signing roots.
    sig_batch: bls::SigBatch,
    pending_blocks: PendingBlocks,
    /// Gloas: payload envelopes that wait, and when each was first seen.
    pending_envelopes: PendingEnvelopes,
    /// Gload: payload bids for the current slot
    builder_bids: BuilderBids,
    payload_execution_requests: PayloadExecutionRequests,

    verify_weak_subjectivity: bool,

    // Last: acquired reads above point into it.
    reader: typed::Reader<routes::BeaconState>,
}

type Producers = <SilverSpine as FluxSpine>::Producers;

// A full sweep visits every subscribed queue before returning to ticks and
// duties.
fn gossip_budget(kind: GossipKind) -> usize {
    match kind {
        GossipKind::BeaconAttestation => votes::VOTE_BATCH_CAP,
        GossipKind::BeaconAggregateAndProof |
        GossipKind::PayloadAttestationMessage |
        GossipKind::SyncCommittee => 16,
        GossipKind::SyncCommitteeContributionAndProof => 4,
        GossipKind::DataColumnSidecar => 0,
        _ => 1,
    }
}

impl BeaconStateTile {
    /// Builds the tile owning the checkpoint `state` (from
    /// [`BeaconState::from_checkpoint`]), seeds the anchor + fork choice, and
    /// publishes. Boots Syncing; PM flips it to `Following` once
    /// caught up to head. Wire other tiles' read handles afterwards with
    /// [`reader`](Self::reader) (valid across the publish — same allocation).
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        ticker: SlotTicker,
        spec: Arc<SpecConfig>,
        syncing: &SyncingConfig,
        tcaches: TCacheTable,
        events_producer: TProducer,
        verify_weak_subjectivity: bool,
        checkpoint: CheckpointState,
        default_fee_recipient: Option<ExecutionAddress>,
        payload_timeout: Duration,
        validator_custody: ValidatorCustody,
        surround_epochs: u8,
    ) -> Self {
        let (state, expected_root) = match checkpoint {
            CheckpointState::Trusted(state) => (state, None),
            CheckpointState::Downloaded { state, block_root } => (state, Some(block_root)),
        };
        let mut owner = BeaconStateOwner::new(state);
        let val_cap = owner.state().validators.finalized().capacity();
        let validators = owner.state().validators.finalized().validator_count();
        let slashing_detection = SlashingDetection::new(surround_epochs, validators);
        if surround_epochs > 0 {
            silver_log::info!(
                surround_epochs,
                validators,
                reserved_mib = slashing_detection.reserved_bytes() >> 20,
                "reserved surround vote history"
            );
        }
        let (anchor, anchor_header) = Self::roll_anchor(&mut owner, expected_root);
        let mut tile = Self {
            sync_target: SyncUpdate::default(),
            ticker,
            spec,
            states: StateStore::new(owner, anchor),
            fork_choice: ForkChoice::default(),
            events_producer,
            gossip_bans: GossipBans::default(),
            vote_pools: VotePools::new(val_cap),
            vote_batch: SingleVoteBatch::new(),
            aggregate_batch: AggregateBatch::new(),
            proposer_settings: ProposerSettings::new(default_fee_recipient, validator_custody),
            block_production: BlockProduction::new(payload_timeout),
            payload_attributes: PayloadAttributes::default(),
            packed_operations: PackedOperations::default(),
            operation_pools: OperationPools::new(val_cap),
            slashing_detection,
            proof_handoff_stalled: false,
            justified_balances_pending: false,
            bootstrap_root: [0; 32],
            last_announced: LastAnnounced::default(),
            cached_fork_digest: None,
            sig_batch: bls::SigBatch::new(),
            pending_blocks: PendingBlocks::new(syncing.pending),
            pending_envelopes: PendingEnvelopes::new(syncing.pending.max_dc),
            builder_bids: BuilderBids::default(),
            payload_execution_requests: PayloadExecutionRequests::default(),
            verify_weak_subjectivity,
            reader: typed::Reader::new(tcaches),
        };
        tile.seed_anchor(anchor, anchor_header, val_cap);
        silver_log::info!("created BeaconStateTile: head_state_slot is {}", tile.head_state_slot());
        tile
    }

    pub fn open_tcaches(&mut self) -> Result<(), TCacheError> {
        self.reader.open()?;
        let mut queues = 0;
        for kind in GossipKind::ALL {
            if gossip_budget(kind) != 0 {
                queues |= kind.queue_bit();
            }
        }
        self.reader.split_queues::<routes::ControlProcessing>(None, queues);
        self.reader.split_queues::<routes::ControlGossip>(None, queues);
        // Submitted attestations and payloads are copied to ControlProcessing.
        let boundary = queues &
            !(GossipKind::BeaconAttestation.queue_bit() |
                GossipKind::ExecutionPayload.queue_bit() |
                GossipKind::ExecutionPayloadBid.queue_bit());
        self.reader.split_queues::<routes::BoundaryProcessing>(
            Some(silver_common::TileId::Control),
            boundary,
        );
        Ok(())
    }

    /// A read handle on the owned state, for wiring other tiles (lock-free
    /// seqlock reads). Valid across the anchor publish — same allocation.
    pub fn reader(&self) -> BeaconStateReader {
        self.states.reader()
    }

    pub fn head_block_root(&self) -> B256 {
        self.states.slot_state(self.states.last_applied()).latest_block_root
    }

    pub fn fork_choice_head(&self) -> B256 {
        self.fork_choice.find_head()
    }

    pub fn head_state_slot(&self) -> Slot {
        self.states.slot_state(self.states.last_applied()).slot
    }

    pub fn head_validator_count(&self) -> usize {
        self.states.validator_count(self.states.last_applied())
    }

    /// Fork-choice finalized epoch — advances only when `finalize` promotes a
    /// new base. The perf harness asserts this moved past the anchor so the
    /// replay actually exercises finalization.
    pub fn fork_choice_finalized_epoch(&self) -> u64 {
        self.fork_choice.finalized_checkpoint().epoch
    }

    /// Fork-choice finalized block root — what a restart's `seed_anchor`
    /// re-derives from the persisted checkpoint. Test/harness surface.
    pub fn fork_choice_finalized_root(&self) -> B256 {
        self.fork_choice.finalized_checkpoint().root
    }

    /// `(current_justified, finalized)` as seen by the canonical head's
    /// post-state. Reads the epoch delta if the head fork owns one; otherwise
    /// falls back to the finalized base epoch state.
    fn head_checkpoints(&self) -> (Checkpoint, Checkpoint) {
        let es = self.states.epoch_state(self.states.last_applied());
        (es.current_justified_checkpoint, es.finalized_checkpoint)
    }

    fn head_finalized_checkpoint(&self) -> Checkpoint {
        self.head_checkpoints().1
    }

    /// SSZ `hash_tree_root` of the most-recently-applied block's full
    /// BeaconState. Used by integration tests to cross-check tile-applied
    /// STF output against EF post-state vectors.
    pub fn head_state_root(&mut self) -> B256 {
        let rv = self.states.read_view(self.states.last_applied());
        ssz_hash::hash_tree_root_state(&rv)
    }

    /// Slot of the last applied block, which may differ from the selected head.
    fn last_applied_block_slot(&self) -> Slot {
        self.states.slot_state(self.states.last_applied()).latest_block_header.slot
    }

    fn handle_engine_response(&mut self, eng_resp: EngineResp, producers: &mut Producers) {
        match eng_resp {
            EngineResp::NewPayload(r) => {
                match self.pending_blocks.on_payload_verdict(&r.block_root, r.status) {
                    StagedVerdict::Rejected { dropped_from, parent_root } => {
                        if let Some(source) = dropped_from {
                            silver_log::warn!(
                                block = hex32(&r.block_root),
                                "EL rejected a staged block; dropped"
                            );
                            producers.produce(BeaconStateEvent::BlockRejected {
                                block_root: r.block_root,
                                source,
                            });
                        }
                        if let Some(latest_valid_hash) = r.latest_valid_hash {
                            self.fork_choice
                                .on_unimported_payload_invalid(&parent_root, latest_valid_hash);
                            self.recompute_head(|event| producers.produce(event));
                        }
                    }
                    StagedVerdict::Kept => {}
                    StagedVerdict::NotStaged => self.on_new_payload_verdict(r, producers),
                }
            }
            EngineResp::Fcu(r) => {
                self.on_payload_verdict(&r.block_root, r.latest_valid_hash, r.status, |event| {
                    producers.produce(event)
                });
                if r.status == PayloadValidationStatus::Valid {
                    self.promote_unknown_root_votes(producers);
                }
            }
            EngineResp::PreparePayload(r) => self.on_payload_prepared(r, producers),
            EngineResp::GetPayload(r) => self.on_payload(r, producers),
            // EL-mempool blob fetch. Belongs to the storage tile (it owns
            // column validation/availability), not here; see the TODO at its
            // column-request path.
            EngineResp::GetBlobs(_) => {}
        }
    }

    fn syncing_loop(&mut self, adapter: &mut SpineAdapter<SilverSpine>) {
        self.consume_shared(adapter);

        self.consume_gossip(adapter, |tile, m, producers| {
            silver_log::trace!(
                topic = ?m.topic,
                p2p_peer = ?m.stream_id.peer(),
                staged_len = tile.pending_blocks.staged_len(),
                head_slot = tile.head_state_slot(),
                "gossip dropped: BeaconState in Syncing mode"
            );
            tile.discard_gossip(&m);
            Self::local_verdict(&m, Feedback::Ignore, producers);
        });
    }

    fn following_loop(&mut self, adapter: &mut SpineAdapter<SilverSpine>) {
        self.consume_shared(adapter);

        match self.ticker.tick() {
            TickEvent::SlotStart(slot) => {
                self.expire_orphans(slot, &mut adapter.producers);
                self.pending_envelopes.expire(slot);
                self.block_production.prune_before(slot);
                self.answer_complete(&mut adapter.producers);
                let prev_head = self.fork_choice.find_head();
                let advanced = self.slot_tick(slot, &mut adapter.producers);
                if advanced || self.fork_choice.find_head() != prev_head {
                    self.publish_status(&mut adapter.producers);
                }
            }
            TickEvent::AnnouncePayload(slot) => {
                self.announce_payload_attributes(slot + 1, &mut adapter.producers)
            }
            TickEvent::StateAdvance(slot) => self.on_state_advance(slot),
            TickEvent::ForkChoiceLookahead(slot) => self.on_fc_lookahead(slot),
            TickEvent::PreparePayload(slot) => {
                self.prepare_or_announce_payload(slot + 1, &mut adapter.producers)
            }
            TickEvent::None => {}
        }
        self.expire_payload_waits(&mut adapter.producers);

        adapter.consume(|request: BeaconApiRequest, producers| match request {
            BeaconApiRequest::PublishPayloadEnvelope {
                request_id,
                ssz,
                blob_data_included,
                validation,
            } => {
                self.publish_payload_envelope(
                    request_id,
                    ssz,
                    blob_data_included,
                    validation,
                    producers,
                );
            }
            BeaconApiRequest::PublishBlock { ssz, hashed_body: Some(body), .. } => {
                let submission = self.reader.acquire_in::<routes::BoundaryProcessing>(ssz);
                self.block_production.hold_submitted_body(submission, body)
            }
            BeaconApiRequest::AggregateAttestation {
                request_id,
                slot,
                committee_index,
                data_root,
            } => self.serve_aggregate(request_id, slot, committee_index, data_root, producers),
            BeaconApiRequest::SyncCommitteeContribution {
                request_id,
                slot,
                subcommittee_index,
                beacon_block_root,
            } => self.serve_contribution(
                request_id,
                slot,
                subcommittee_index,
                beacon_block_root,
                producers,
            ),
            BeaconApiRequest::ProposerPreparations { preparations } => {
                self.record_proposer_preparations(preparations, producers)
            }
            BeaconApiRequest::PayloadAttributesWanted(wanted) => {
                self.set_payload_attributes_wanted(wanted, producers)
            }
            BeaconApiRequest::ExecutionPayloadEnvelope { request_id, slot, beacon_block_root } => {
                let envelope = self.local_payload_envelope(slot, &beacon_block_root);
                producers
                    .produce(BeaconApiResponse::ExecutionPayloadEnvelope { request_id, envelope });
            }
            BeaconApiRequest::ProduceBlock {
                request_id,
                slot,
                randao_reveal,
                graffiti,
                bid_policy,
                builder_config_hash,
            } => {
                let parent_root = self.head_block_root();
                let proposal = Proposal {
                    slot,
                    parent_root,
                    randao_reveal,
                    graffiti,
                    bid_policy,
                    builder_config_hash,
                };
                self.produce_block(request_id, proposal, producers)
            }
            _ => {}
        });

        self.consume_gossip(adapter, Self::on_gossip);
        self.publish_slashings(&mut adapter.producers);

        self.post_shufflings(|event| adapter.producers.produce(event));

        if self.states.verify_deposits_before_gloas(&self.spec, self.states.last_applied()) {
            adapter.mark_work();
        }
    }

    fn consume_gossip(
        &mut self,
        adapter: &mut SpineAdapter<SilverSpine>,
        mut handle: impl FnMut(&mut Self, NewGossipMsg, &mut Producers),
    ) {
        let mut undrained = 0;
        for kind in GossipKind::ALL {
            let budget = gossip_budget(kind);
            if budget != 0 {
                undrained |=
                    kind.consume(adapter, budget, |m, producers| handle(self, m, producers));
            }
        }
        self.flush_votes(&mut adapter.producers);
        self.flush_aggregates(&mut adapter.producers);
        self.reader.free_except(undrained);
    }

    fn consume_shared(&mut self, adapter: &mut SpineAdapter<SilverSpine>) {
        adapter.consume(|target: SyncUpdate, producers| self.on_sync_update(target, producers));

        adapter.consume(|m: RpcInbound, producers| self.on_rpc_inbound(m, producers));

        adapter.consume(|m: DataColumnsEvent, producers| {
            if let DataColumnsEvent::Available { block_root, slot } = m {
                self.handle_data_columns_available(block_root, slot, producers);
            }
        });

        adapter.consume(|eng_resp: EngineResp, producers| {
            self.handle_engine_response(eng_resp, producers);
        });

        adapter.consume(|answer: SidecarBidResponse, producers| {
            self.on_sidecar_bid(answer, producers);
        });

        adapter.consume(|answer: BuilderBidsResponse, producers| {
            self.on_builder_bids(answer, producers);
        });

        adapter.consume(|m: ReplayBlock, producers| self.on_replay(m, producers));
    }
}

impl Tile<SilverSpine> for BeaconStateTile {
    fn on_attach(&mut self, adapter: &mut SpineAdapter<SilverSpine>) {
        for kind in GossipKind::ALL {
            if gossip_budget(kind) != 0 {
                kind.subscribe(adapter);
            }
        }
        adapter.subscribe_broadcast::<SyncUpdate>();
        adapter.subscribe_broadcast::<RpcInbound>();
        adapter.subscribe_broadcast::<DataColumnsEvent>();
        adapter.subscribe_broadcast::<EngineResp>();
        adapter.subscribe_broadcast::<SidecarBidResponse>();
        adapter.subscribe_broadcast::<BuilderBidsResponse>();
        adapter.subscribe_broadcast::<ReplayBlock>();
        // Read only once Following; requests made while syncing must wait.
        adapter.subscribe_broadcast::<BeaconApiRequest>();
    }

    fn wait_sources(&mut self, _fds: &mut Vec<RawFd>) -> Option<Instant> {
        if !self.sync_target.is_syncing() {
            return Some(self.ticker.next_tick_at());
        }
        // Only following_loop advances the ticker; unanswered envelopes are
        // still resent each slot.
        let (_, slot_start) = self.ticker.current_slot_start();
        Some(slot_start + self.ticker.slot_duration())
    }

    fn try_init(&mut self, adapter: &mut SpineAdapter<SilverSpine>) -> bool {
        self.open_tcaches().expect("tcache wiring");
        self.operation_pools.with_producer(adapter.producers.beacon_events);
        true
    }

    fn loop_body(&mut self, adapter: &mut SpineAdapter<SilverSpine>) {
        let wall_slot = self.ticker.current_slot();
        self.gossip_bans.advance(wall_slot);
        self.events_producer.loop_start();
        self.resend_unanswered_envelopes(wall_slot, &mut adapter.producers);
        // Finish a deep branch change before any new input can prune or replace its
        // nodes.
        if self.last_announced.has_sync_gaps() {
            self.publish_sync_gaps(&mut adapter.producers);
            adapter.mark_work();
            return;
        }
        if !self.last_announced.any_status() {
            silver_log::info!("producing initial status");
            self.publish_status(&mut adapter.producers);
        }

        if !self.sync_target.is_syncing() {
            self.following_loop(adapter)
        } else {
            self.syncing_loop(adapter)
        }

        if self.fork_choice.take_head_moved() || self.last_announced.replays_sync_gaps() {
            self.announce_head_change(&mut adapter.producers);
            if self.last_announced.has_sync_gaps() {
                adapter.mark_work();
            }
        }

        if self.boundary_precompute_step() || self.justified_balances_step() {
            adapter.mark_work();
        }
    }
}

/// Parsed view over a SignedAggregateAndProof gossip message.

#[cfg(test)]
mod tests;

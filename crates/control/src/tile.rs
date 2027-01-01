use std::{
    mem,
    os::fd::RawFd,
    sync::Arc,
    time::{Duration, Instant},
};

use flux::{
    spine::{SpineAdapter, SpineProducers},
    tile::Tile,
};
use silver_chain_spec::SpecConfig;
use silver_common::{
    BeaconApiRequest, BeaconStateEvent, BroadcastValidation, ClusterAdminRequest, ClusterIn,
    DataColumnsEvent, Error, GossipDomain, GossipMsgIn, GossipTopic, IngestionTime,
    LocalGossipFailure, P2pSend, PeerControl, PeerEvent, PeerStats, RelayRejected, RpcInbound,
    RpcOutbound, RpcRequest, RpcRequestOutbound, SLOTS_PER_EPOCH, SilverSpine,
    SilverSpineProducers, SlotSubnets, SyncAncestor, SyncNeed, SyncUpdate, TCacheError,
    TCacheProducer, TCacheRead, TCacheTable, TILE_IDLE_WAIT, TProducer,
    cell_store::{CellStoreConfig, CellStoreEvent, PartialColumnsMode, StoreError},
    routes,
    ssz_view::{
        ExecutionPayloadEnvelopeView, ExecutionPayloadView, METADATA_SIZE,
        PayloadAttestationDataView, PayloadAttestationMessageView, ProposerPreferencesView,
        STATUS_V2_SIZE, SignedAggregateAndProofView, SignedExecutionPayloadEnvelopeView,
        SignedProposerPreferencesView, SignedSyncCommitteeProofView, StatusView, SyncCommitteeView,
    },
    ticker::SlotTicker,
    typed,
};
use silver_gossip::{GossipHandler, GossipHandlerEvent, GossipTx, SpinEvent};
use silver_peer::{PeerManager, SweepOutput};
use silver_relay_pool::{GossipWriter, Refusals};

use self::{
    gossip_schedule::GossipSchedule,
    local_gossip::{LocalGossipHandler, LocalMessage, produce_response},
    slashing_protection::{PendingAttestation, SlashingProtectionHandler, SubmittedBlock},
    subnet_duties::{SubnetDuties, Subnets},
};
use crate::{
    ControlCounters,
    cell_ingress::{CellIngress, handle_data_column_event},
    cluster::{ClusterError, SlashingProtectionConfig},
    partial_exchange::PartialExchange,
    sync_engine::{SyncAction, SyncEngine},
};

mod gossip_schedule;
mod local_gossip;
mod slashing_protection;
mod subnet_duties;

const PEER_PERSIST_INTERVAL: Duration = Duration::from_secs(300);

#[cfg(test)]
mod tests;

pub struct Controller {
    peer_manager: PeerManager,
    gossip_handler: GossipHandler,
    /// Authoritative sync driver: owns target selection (produces the
    /// `sync_target`) and forward block issuance. PM serves its requests
    /// (peer-pick, caps, send) and owns column sync.
    sync_engine: SyncEngine,
    rpc_producer: TProducer,
    slashing_protection: SlashingProtectionHandler,
    local_gossip: LocalGossipHandler,
    /// Originated messages waiting out a transient injection failure.
    originated: Vec<(GossipTopic, TCacheRead)>,
    last_tick: Instant,
    /// The last tick saw a relay pool refuse a frame.
    relay_refusing: bool,
    /// Set by a tick, so the redial runs on the next loop instead of beside
    /// the tick's sweep, and sees the deficits and evictions it leaves.
    redial_due: bool,
    last_ping: Instant,
    last_status: Instant,
    last_peer_persist: Instant,
    /// Generation used by both the inbound filter and the subscription frame.
    announced_subscriptions: Option<u64>,

    /// When false, the 17000ms heartbeat skips the per-peer Ping fan-out.
    /// Tests use this to keep the peer-state machine ticking without
    /// generating background Ping traffic that would interfere with
    /// targeted RPC assertions.
    auto_ping: bool,

    /// Long-lived subnets are advertised (ENR/MetaData) from boot but
    /// subscribed only once the node is Following — grafted-while-syncing
    /// meshes would earn P3 deficit at peers since nothing validates or
    /// forwards until then.
    long_lived_pending: bool,
    attestation_assignment: Option<(silver_common::NodeId, u8, u64)>,
    subnet_duties: SubnetDuties,
    cell_ingress: Option<CellIngress>,
    partial_exchange: Option<PartialExchange>,
    /// Chain schedule, used to resolve the active gossip fork domain from
    /// the wall slot.
    spec: Arc<SpecConfig>,
    gossip_schedule: Option<GossipSchedule>,
    scheduled_gossip_topics: Vec<GossipTopic>,
    io_worker_cores: &'static [usize],

    // Last: acquired reads above point into it.
    reader: typed::Reader<routes::Control>,
}

impl Controller {
    /// Borrow the same outbound storage used by this controller and its Network
    /// tile.
    pub fn gossip_writer_mut(&mut self) -> &mut GossipWriter {
        &mut self.gossip_handler.tx.writer
    }

    /// Build a Controller. `status` and `metadata` start empty — callers
    /// update them via `set_status` / `set_metadata` once chain state is
    /// available.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        peer_manager: PeerManager,
        gossip_handler: GossipHandler,
        rpc_producer: TProducer,
        tcaches: TCacheTable,
        cluster_outbound_producer: TProducer,
        cluster_config: Option<SlashingProtectionConfig>,
        sync_engine: SyncEngine,
        spec: Arc<SpecConfig>,
        long_lived_attnets: u64,
        long_lived_syncnets: u8,
    ) -> Result<Self, ClusterError> {
        let now = Instant::now();
        let slashing_protection =
            SlashingProtectionHandler::new(cluster_outbound_producer, cluster_config, now)?;

        Ok(Self {
            peer_manager,
            gossip_handler,
            sync_engine,
            rpc_producer,
            slashing_protection,
            local_gossip: LocalGossipHandler::default(),
            originated: Vec::new(),
            last_tick: now,
            relay_refusing: false,
            redial_due: false,
            last_ping: now,
            last_status: now,
            last_peer_persist: now,
            announced_subscriptions: None,
            auto_ping: true,
            long_lived_pending: true,
            attestation_assignment: None,
            subnet_duties: SubnetDuties::new(Subnets {
                attnets: long_lived_attnets,
                syncnets: long_lived_syncnets,
            }),
            cell_ingress: None,
            partial_exchange: None,
            spec,
            gossip_schedule: None,
            scheduled_gossip_topics: Vec::new(),
            io_worker_cores: &[],
            reader: typed::Reader::new(tcaches),
        })
    }

    fn on_local_block(
        &mut self,
        request_id: u64,
        ssz_read: TCacheRead,
        validation: BroadcastValidation,
        block_root: [u8; 32],
        now: Instant,
        producers: &mut SilverSpineProducers,
    ) {
        let contents = self.reader.acquire_in::<routes::BoundaryProcessing>(ssz_read);
        let Ok((ssz, _)) = contents.buffer() else {
            silver_log::error!(request_id, "submitted block overwritten before it was read");
            return produce_response(producers, request_id, Err(LocalGossipFailure::Internal));
        };
        let block = SubmittedBlock::framed(ssz, validation);
        self.slashing_protection.on_local_block(
            request_id,
            contents,
            block,
            block_root,
            now,
            &mut self.local_gossip,
            &mut self.gossip_handler,
            producers,
        );
    }

    fn on_local_gossip(
        &mut self,
        request_id: u64,
        topic: GossipTopic,
        ssz_read: TCacheRead,
        validation: BroadcastValidation,
        now: Instant,
        producers: &mut SilverSpineProducers,
    ) {
        let acquired = self.reader.acquire_in::<routes::LocalGossipCaches>(ssz_read);
        let Ok((ssz, _)) = acquired.buffer() else {
            silver_log::error!(
                request_id,
                ?topic,
                "submitted message overwritten before it was read"
            );
            return produce_response(producers, request_id, Err(LocalGossipFailure::Internal));
        };
        // Restamp API bytes at the forwarder. Each downstream queue can
        // advance independently of the original API input.
        let forwarded =
            acquired.try_to_read::<routes::BoundaryProcessing>().map(|read| read.into_untyped());
        // `slot` only labels the logs.
        let (ssz_read, slot) = match topic {
            GossipTopic::ExecutionPayload => {
                if !SignedExecutionPayloadEnvelopeView::check_canonical(ssz) {
                    return produce_response(
                        producers,
                        request_id,
                        Err(LocalGossipFailure::Invalid),
                    );
                }
                let envelope = SignedExecutionPayloadEnvelopeView::message(ssz);
                let payload = ExecutionPayloadEnvelopeView::payload(envelope);
                (None, ExecutionPayloadView::slot_number(payload))
            }
            GossipTopic::BeaconAttestation(subnet) => {
                let Ok(ssz) = ssz.try_into() else {
                    silver_log::error!(
                        request_id,
                        len = ssz.len(),
                        "submitted attestation is misframed"
                    );
                    return produce_response(
                        producers,
                        request_id,
                        Err(LocalGossipFailure::Internal),
                    );
                };
                return self.slashing_protection.on_local_attestation(
                    PendingAttestation::new(request_id, subnet, ssz, now),
                    now,
                    &mut self.local_gossip,
                    &mut self.gossip_handler,
                    producers,
                );
            }
            GossipTopic::SyncCommittee(_) => {
                let Ok(message) = ssz.try_into() else {
                    silver_log::error!(
                        request_id,
                        len = ssz.len(),
                        "submitted sync committee message is misframed"
                    );
                    return produce_response(
                        producers,
                        request_id,
                        Err(LocalGossipFailure::Internal),
                    );
                };
                (forwarded, SyncCommitteeView::slot(message))
            }
            GossipTopic::BeaconAggregateAndProof => {
                (forwarded, SignedAggregateAndProofView::agg_slot(ssz))
            }
            GossipTopic::SyncCommitteeContributionAndProof => {
                let Ok(proof) = ssz.try_into() else {
                    silver_log::error!(
                        request_id,
                        len = ssz.len(),
                        "submitted contribution is misframed"
                    );
                    return produce_response(
                        producers,
                        request_id,
                        Err(LocalGossipFailure::Internal),
                    );
                };
                (forwarded, SignedSyncCommitteeProofView::slot(proof))
            }
            GossipTopic::PayloadAttestationMessage => {
                let Ok(message) = ssz.try_into() else {
                    silver_log::error!(
                        request_id,
                        len = ssz.len(),
                        "submitted payload attestation is misframed"
                    );
                    return produce_response(
                        producers,
                        request_id,
                        Err(LocalGossipFailure::Internal),
                    );
                };
                let data = PayloadAttestationMessageView::data(message);
                (forwarded, PayloadAttestationDataView::slot(data))
            }
            GossipTopic::ProposerPreferences => {
                let Ok(signed) = ssz.try_into() else {
                    silver_log::error!(
                        request_id,
                        len = ssz.len(),
                        "submitted proposer preferences are misframed"
                    );
                    return produce_response(
                        producers,
                        request_id,
                        Err(LocalGossipFailure::Internal),
                    );
                };
                let preferences = SignedProposerPreferencesView::message(signed);
                (forwarded, ProposerPreferencesView::proposal_slot(preferences))
            }
            GossipTopic::VoluntaryExit |
            GossipTopic::BlsToExecutionChange |
            GossipTopic::ProposerSlashing |
            GossipTopic::AttesterSlashing => (forwarded, 0),
            topic => {
                silver_log::error!(request_id, ?topic, "no local submission path for the topic");
                return produce_response(producers, request_id, Err(LocalGossipFailure::Internal));
            }
        };
        self.local_gossip.submit(
            LocalMessage { request_id, topic, ssz, ssz_read, slot, validation },
            now,
            &mut self.gossip_handler,
            producers,
        );
    }

    fn publish_originated(&mut self, producers: &SilverSpineProducers) {
        let mut originated = std::mem::take(&mut self.originated);
        originated.retain(|&(topic, ssz_read)| {
            let acquired = self.reader.acquire_in::<routes::LocalGossipCaches>(ssz_read);
            let Ok((ssz, _)) = acquired.buffer() else {
                silver_log::warn!(?topic, "originated message overwritten before it was injected");
                return false;
            };
            let validation = BroadcastValidation::Gossip;
            match self.gossip_handler.publish_local(topic, ssz, None, validation, None, producers) {
                Ok(Some(_)) => false,
                Ok(None) | Err(Error::BufferTooSmall) => true,
                Err(error) => {
                    silver_log::warn!(?error, ?topic, "failed to inject originated message");
                    false
                }
            }
        });
        self.originated = originated;
    }

    fn on_attestation_subscriptions(&mut self, subscriptions: TCacheRead, wall_slot: u64) {
        let acquired = self.reader.acquire_in::<routes::BoundaryProcessing>(subscriptions);
        let Ok((bytes, _)) = acquired.buffer() else {
            silver_log::error!("submitted subscriptions overwritten before they were read");
            return;
        };
        for slot_subnets in SlotSubnets::decode_all(bytes) {
            self.subnet_duties.add(slot_subnets, wall_slot);
        }
    }

    fn advance_duty_subnets(
        &mut self,
        wall_slot: u64,
        now: Instant,
        producers: &mut SilverSpineProducers,
    ) {
        let emit = &mut |evt| {
            handle_peer_control(&mut self.gossip_handler.tx, &mut self.rpc_producer, evt, producers)
        };
        let Some(changes) = self.subnet_duties.advance(wall_slot) else {
            return;
        };
        silver_log::debug!(wall_slot, ?changes, "duty subnets changed");
        self.peer_manager.update_duty_subnets(
            changes.attesting,
            changes.joined(),
            changes.left(),
            now,
            emit,
        );
    }

    pub fn open_tcaches(&mut self) -> Result<(), TCacheError> {
        self.reader.open()?;
        self.gossip_handler.open_tcaches()
    }

    pub fn with_io_worker_cores(mut self, cores: &'static [usize]) -> Self {
        self.io_worker_cores = cores;
        self
    }

    pub fn with_data_columns_cache(
        mut self,
        config: CellStoreConfig,
        custody: u128,
        producer: TProducer,
        slot: u64,
        slot_start: Instant,
        mode: PartialColumnsMode,
    ) -> Result<Self, StoreError> {
        self.partial_exchange = mode
            .supports_sending()
            .then(|| PartialExchange::new(&config, custody, slot, slot_start, mode));
        self.gossip_handler.set_partial_columns_mode(mode);
        self.cell_ingress = Some(CellIngress::new(config, custody, producer, slot, slot_start)?);
        Ok(self)
    }

    fn grow_custody(
        &mut self,
        from_slot: u64,
        custody_group_count: u64,
        columns: u128,
        producers: &mut SilverSpineProducers,
    ) {
        self.peer_manager.grow_custody(custody_group_count, columns, &mut |event| {
            handle_peer_control(
                &mut self.gossip_handler.tx,
                &mut self.rpc_producer,
                event,
                producers,
            )
        });
        self.sync_engine.grow_custody(columns);
        if let Some(ingress) = &mut self.cell_ingress {
            ingress.grow_custody(from_slot, columns);
            if let Some(exchange) = &mut self.partial_exchange {
                exchange.grow_custody(ingress.config(), columns);
            }
        }
    }

    pub fn set_gossip_clock(&mut self, ticker: SlotTicker, genesis_validators_root: &[u8; 32]) {
        self.subnet_duties
            .set_rejoin_wait(self.peer_manager.topic_rejoin_wait(), ticker.slot_duration());
        self.slashing_protection.set_clock(ticker.clone());
        let schedule = GossipSchedule::new(&self.spec, genesis_validators_root, ticker);
        self.gossip_handler.set_scheduled_domains(schedule.domains());
        self.peer_manager.set_scheduled_gossip_domains(schedule.domains());
        self.gossip_schedule = Some(schedule);
    }

    fn report_relay_pools(&mut self) {
        let writer = &mut self.gossip_handler.tx.writer;
        let [inbound, local, controls] = writer.pools();
        for (pool, used, outstanding, largest_free) in [
            (
                inbound,
                ControlCounters::RelayInboundUsed,
                ControlCounters::RelayInboundOutstanding,
                ControlCounters::RelayInboundLargestFree,
            ),
            (
                local,
                ControlCounters::RelayLocalUsed,
                ControlCounters::RelayLocalOutstanding,
                ControlCounters::RelayLocalLargestFree,
            ),
            (
                controls,
                ControlCounters::RelayControlUsed,
                ControlCounters::RelayControlOutstanding,
                ControlCounters::RelayControlLargestFree,
            ),
        ] {
            used.set(pool.used() as u64);
            outstanding.set(pool.outstanding() as u64);
            largest_free.set(pool.largest_free() as u64);
        }

        let refusals = writer.take_refusals();
        let refusing = refusals != Refusals::default();
        if refusing {
            ControlCounters::RelayRefusedDescriptors.add(refusals.descriptors);
            ControlCounters::RelayRefusedBytes.add(refusals.bytes);
            ControlCounters::RelayRefusedFragmentation.add(refusals.fragmentation);
            if !self.relay_refusing {
                silver_log::error!(?refusals, "gossip relay pool full; not relaying");
            }
        }
        self.relay_refusing = refusing;
    }

    fn refresh_announced_subscriptions(&mut self) {
        let generation = self.peer_manager.subscriptions_generation();
        if self.announced_subscriptions == Some(generation) {
            return;
        }
        self.announced_subscriptions = Some(generation);
        self.gossip_handler.set_subscriptions(self.peer_manager.our_subscriptions());
    }

    fn spin_gossip(&mut self, adapter: &mut SpineAdapter<SilverSpine>, now: Instant) {
        let peer_manager = &mut self.peer_manager;
        self.gossip_handler.spin(
            adapter,
            self.cell_ingress.as_mut(),
            &mut |event, tx, ingress, producers| match event {
                // Charge once per topic per slot. Excess traffic has no
                // validation verdict and does not count as an invalid delivery.
                SpinEvent::RateLimited(peer) => peer_manager.set_application_score(peer, -1.0),
                SpinEvent::IHave { peer, received, wanted } => {
                    peer_manager.on_ihave(peer, received, wanted, now, |ids| {
                        let iwant = tx.encode_iwant(peer, ids)?;
                        producers
                            .produce_with_ingestion(P2pSend::Gossip(iwant), IngestionTime::now());
                        Some(iwant.frame.seq())
                    });
                }
                SpinEvent::Partial(_) |
                SpinEvent::Event(GossipHandlerEvent::PartialMetadata(_)) => {
                    let Some(ingress) = ingress else { return };
                    let slot = ingress.slot_window().0;
                    if let SpinEvent::Partial(payload) = event {
                        ingress.receive_partial(payload, producers);
                    } else {
                        ingress.spin(Instant::now(), producers);
                    }

                    let Some(exchange) = &mut self.partial_exchange else { return };
                    if slot != ingress.slot_window().0 {
                        advance_partial_exchange(
                            exchange,
                            ingress,
                            peer_manager,
                            &mut tx.writer,
                            now,
                            producers,
                        );
                    }
                    if let SpinEvent::Event(GossipHandlerEvent::PartialMetadata(metadata)) = event {
                        exchange.metadata(*metadata, ingress, peer_manager, now);
                    }
                }
                SpinEvent::Event(GossipHandlerEvent::PeerEvent(peer_event)) => {
                    self.sync_engine.on_peer_event(*peer_event, peer_manager.our_fork_digest());
                    if let Some(exchange) = &mut self.partial_exchange {
                        exchange.peer_event(peer_event, now);
                    }
                    let serving = ingress
                        .and_then(|ingress| ingress.serving_column(peer_event, now))
                        .is_some();
                    peer_manager.handle_event_with_partial(*peer_event, now, serving, &mut |pc| {
                        handle_peer_control(tx, &mut self.rpc_producer, pc, producers);
                    });
                }
                SpinEvent::Event(GossipHandlerEvent::NewGossip(message)) => {
                    producers.produce_gossip(*message)
                }
            },
        );
    }

    pub fn set_attestation_subnet_assignment(
        &mut self,
        node: silver_common::NodeId,
        count: u8,
        configured: u64,
    ) {
        self.attestation_assignment = Some((node, count, configured));
    }

    fn advance_gossip_domains(&mut self, now: Instant, producers: &mut SilverSpineProducers) {
        let Some(schedule) = &mut self.gossip_schedule else { return };
        let Some(update) = schedule.advance() else { return };
        let wall_slot = schedule.ticker.current_slot();
        if self.gossip_handler.current_domain() != Some(update.current) {
            silver_log::info!(domain = ?update.current, "fork digest changed; gossip subscriptions updated");
        }
        self.gossip_handler.set_domains(update.current, update.neighbours());
        self.peer_manager.set_active_gossip_domains(
            update.current,
            update.neighbours(),
            &mut |event| {
                handle_peer_control(
                    &mut self.gossip_handler.tx,
                    &mut self.rpc_producer,
                    event,
                    producers,
                )
            },
        );
        if let Some((node, count, configured)) = self.attestation_assignment {
            let attnets =
                u64::from_le_bytes(node.attestation_subnets(update.epoch, count)) | configured;
            if self.subnet_duties.set_long_lived_attnets(attnets, self.long_lived_pending) &&
                !self.long_lived_pending
            {
                // Once activated, these subscriptions stay live during catch-up.
                self.advance_duty_subnets(wall_slot, now, producers);
            }
            self.peer_manager.advertise_attnets(attnets.to_le_bytes(), &mut |event| {
                handle_peer_control(
                    &mut self.gossip_handler.tx,
                    &mut self.rpc_producer,
                    event,
                    producers,
                )
            });
        }
        self.update_scheduled_gossip_topics(&update.topics, now, producers);
        producers.peer_control.produce(
            &PeerControl::UpdateEnrForkId { epoch: update.epoch, enr_fork_id: update.enr_fork_id }
                .into(),
        );
    }

    fn update_scheduled_gossip_topics(
        &mut self,
        wanted: &[GossipTopic],
        now: Instant,
        producers: &mut SilverSpineProducers,
    ) {
        let mut activate = Vec::new();
        for &topic in wanted {
            if self.scheduled_gossip_topics.contains(&topic) {
                continue;
            }
            if !self.peer_manager.has_topic(topic) {
                self.scheduled_gossip_topics.push(topic);
                activate.push(topic);
            }
        }
        if !activate.is_empty() {
            self.peer_manager.activate_topics(activate, &mut |event| {
                handle_peer_control(
                    &mut self.gossip_handler.tx,
                    &mut self.rpc_producer,
                    event,
                    producers,
                )
            });
        }

        let mut deactivate = Vec::new();
        self.scheduled_gossip_topics.retain(|topic| {
            if wanted.contains(topic) {
                true
            } else {
                deactivate.push(*topic);
                false
            }
        });
        if !deactivate.is_empty() {
            self.peer_manager.deactivate_topics(deactivate, now, &mut |event| {
                handle_peer_control(
                    &mut self.gossip_handler.tx,
                    &mut self.rpc_producer,
                    event,
                    producers,
                )
            });
        }
    }

    pub fn set_status(&mut self, mut status: [u8; STATUS_V2_SIZE]) {
        if let Some(schedule) = &self.gossip_schedule {
            status[..4].copy_from_slice(&schedule.current().digest());
        }
        self.peer_manager.set_status(status);
    }

    pub fn set_metadata(&mut self, metadata: [u8; METADATA_SIZE]) {
        self.peer_manager.set_metadata(metadata);
    }

    /// Toggle the heartbeat-driven outbound Ping fan-out. Default is on.
    pub fn set_auto_ping(&mut self, enabled: bool) {
        self.auto_ping = enabled;
    }

    pub fn peer_manager(&self) -> &PeerManager {
        &self.peer_manager
    }

    fn handle_latest_status(
        &mut self,
        latest_status_event: Option<([u8; STATUS_V2_SIZE], Option<SyncAncestor>, u64)>,
        producers: &mut SilverSpineProducers,
    ) {
        if let Some((mut ssz, sync_ancestor, wall_slot)) = latest_status_event {
            if let Some(ingress) = &mut self.cell_ingress {
                ingress.set_min_slot(
                    StatusView::finalized_epoch(&ssz).saturating_mul(SLOTS_PER_EPOCH),
                );
            }
            silver_log::debug!(
                wall_slot,
                latest_block_slot = StatusView::head_slot(&ssz),
                "new status set"
            );
            if let Some(schedule) = &self.gossip_schedule {
                // Delayed status cannot roll back a wall-clock transition.
                ssz[..4].copy_from_slice(&schedule.current().digest());
            } else {
                // Clockless test harnesses drive the domain through status.
                let domain = GossipDomain::new(
                    *StatusView::fork_digest(&ssz),
                    self.spec.fork_at_slot(wall_slot),
                );
                if self.gossip_handler.current_domain() != Some(domain) {
                    silver_log::info!(?domain, "fork digest changed; gossip subscriptions updated");
                }
                self.gossip_handler.set_domains(domain, None);
                self.peer_manager.set_active_gossip_domains(domain, None, &mut |event| {
                    handle_peer_control(
                        &mut self.gossip_handler.tx,
                        &mut self.rpc_producer,
                        event,
                        producers,
                    );
                });
            }
            self.peer_manager.set_status(ssz);
            self.sync_engine.on_local_status(&ssz, sync_ancestor, wall_slot);
        }
    }
}

impl Tile<SilverSpine> for Controller {
    fn on_attach(&mut self, adapter: &mut SpineAdapter<SilverSpine>) {
        adapter.subscribe_broadcast::<BeaconStateEvent>();
        adapter.subscribe_broadcast::<GossipMsgIn>();
        adapter.subscribe_broadcast::<RelayRejected>();
        adapter.subscribe_broadcast::<PeerEvent>();
        if self.cell_ingress.is_some() {
            adapter.subscribe_broadcast::<CellStoreEvent>();
        }
        adapter.subscribe_broadcast::<BeaconApiRequest>();
        adapter.subscribe_broadcast::<ClusterIn>();
        adapter.subscribe_broadcast::<ClusterAdminRequest>();
        adapter.subscribe_broadcast::<SyncNeed>();
        adapter.subscribe_broadcast::<DataColumnsEvent>();
        adapter.subscribe_broadcast::<RpcInbound>();
    }

    fn loop_body(&mut self, adapter: &mut SpineAdapter<SilverSpine>) {
        self.gossip_handler.loop_start();
        // Timers can write a gossip frame without consuming a spine message.
        let gossip_seq = self.gossip_handler.tx.writer.next_seq();
        self.rpc_producer.loop_start();
        self.slashing_protection.loop_start();
        if let Some(ingress) = &mut self.cell_ingress {
            ingress.loop_start();
        }

        let now = Instant::now();
        if self.gossip_handler.tx.writer.take_gap() {
            // An IWANT write confirmation can still be queued, and a send can
            // survive the lap. Unconfirmed requests expire without penalty.
            if let Some(exchange) = &mut self.partial_exchange {
                exchange.retry_unconfirmed(now);
            }
        }
        self.advance_gossip_domains(now, &mut adapter.producers);
        // A first-pass connection can request the full frame before the sweep.
        self.refresh_announced_subscriptions();
        self.reader.free();

        if let Some(ingress) = &mut self.cell_ingress {
            ingress.spin(now, &adapter.producers);
            if let Some(exchange) = &mut self.partial_exchange {
                advance_partial_exchange(
                    exchange,
                    ingress,
                    &self.peer_manager,
                    &mut self.gossip_handler.tx.writer,
                    now,
                    &adapter.producers,
                );
            }
            adapter.consume(|event: CellStoreEvent, producers| {
                ingress.handle(event, now, producers);
                if let Some(exchange) = &mut self.partial_exchange {
                    match event {
                        CellStoreEvent::Allocate(request)
                            if request.context.slot == ingress.slot_window().0 =>
                        {
                            exchange.context(request, ingress.slot_window().1, now);
                        }
                        CellStoreEvent::Available(column) => {
                            if let Some(column) =
                                ingress.availability(&column.block_root, column.column, now)
                            {
                                exchange.available(column, &self.peer_manager, now, false);
                            }
                        }
                        CellStoreEvent::RejectedContext { block_root } => {
                            exchange.reject(&block_root)
                        }
                        _ => {}
                    }
                }
            });
        }

        // Local status must land before the sync drive below: issuance is
        // capped against the imported head, and a one-loop-stale watermark
        // stalls lock-step tests (and costs a loop of latency live).
        let mut latest_status_event = None;
        adapter.consume(|beacon_event: BeaconStateEvent, producers| {
            self.sync_engine.on_beacon_state_event(&beacon_event);

            match beacon_event {
                BeaconStateEvent::Status { ssz, sync_ancestor, wall_slot, .. } => {
                    let synced =
                        matches!(self.sync_engine.current_target(), Some(SyncUpdate::Following));
                    self.slashing_protection.on_status(wall_slot, synced);
                    latest_status_event = Some((ssz, sync_ancestor, wall_slot));
                }
                BeaconStateEvent::LocalGossipVerdict { hash, result, block_root } => {
                    self.local_gossip.complete(hash, result, block_root, producers)
                }
                // PM keeps the reject for peer eviction (Status backing a
                // rejected chain); the engine owns target invalidation.
                BeaconStateEvent::BlockRejected { block_root, source } => {
                    self.peer_manager.record_block_rejected(block_root, source)
                }
                BeaconStateEvent::CustodyChange { custody_group_count, columns, from_slot } => {
                    self.grow_custody(from_slot, custody_group_count, columns, producers)
                }
                BeaconStateEvent::PublishSlashing { kind, ssz } => {
                    self.originated.push((kind.topic(), ssz))
                }
                _ => {}
            }
        });
        self.publish_originated(&adapter.producers);

        let wall_slot =
            self.gossip_schedule.as_ref().map(|schedule| schedule.ticker.current_slot());
        if let Some(wall_slot) = wall_slot {
            self.sync_engine.set_clock_slot(wall_slot);
            self.gossip_handler.set_slot(wall_slot);
        }
        if let Some(slot) =
            wall_slot.or_else(|| latest_status_event.as_ref().map(|status| status.2))
        {
            self.peer_manager
                .set_column_retention_start(self.spec.data_column_retention_start_slot(slot));
        }

        adapter.consume(|request: BeaconApiRequest, producers| match request {
            BeaconApiRequest::LocalGossip { request_id, topic, ssz, validation } => {
                self.on_local_gossip(request_id, topic, ssz, validation, now, producers)
            }
            BeaconApiRequest::PublishBlock { request_id, ssz, validation, block_root, .. } => {
                self.on_local_block(request_id, ssz, validation, block_root, now, producers)
            }
            BeaconApiRequest::LockBlindedBlock { request_id, ssz, block_root } => {
                self.slashing_protection.on_local_block(
                    request_id,
                    self.reader.acquire_in::<routes::BoundaryProcessing>(ssz),
                    SubmittedBlock::Blinded,
                    block_root,
                    now,
                    &mut self.local_gossip,
                    &mut self.gossip_handler,
                    producers,
                )
            }
            BeaconApiRequest::BeaconCommitteeSubscriptions { subscriptions } => {
                if let Some(wall_slot) = wall_slot {
                    self.on_attestation_subscriptions(subscriptions, wall_slot);
                }
            }
            BeaconApiRequest::SyncCommitteeSubscriptions { until_epochs } => {
                if let Some(wall_slot) = wall_slot {
                    self.subnet_duties.add_sync(until_epochs, wall_slot);
                }
            }
            BeaconApiRequest::AggregateAttestation { .. } |
            BeaconApiRequest::SyncCommitteeContribution { .. } |
            BeaconApiRequest::Block { .. } |
            BeaconApiRequest::StoredEnvelope { .. } |
            BeaconApiRequest::ProposerPreparations { .. } |
            BeaconApiRequest::PayloadAttributesWanted(_) |
            BeaconApiRequest::ProduceBlock { .. } |
            BeaconApiRequest::PublishPayloadEnvelope { .. } |
            BeaconApiRequest::ExecutionPayloadEnvelope { .. } => {}
        });

        self.slashing_protection.spin(
            now,
            adapter,
            &mut self.local_gossip,
            &mut self.gossip_handler,
            &mut self.reader,
            &mut self.peer_manager,
        );

        adapter.consume(|need: SyncNeed, _producers| self.sync_engine.on_sync_need(need, now));

        self.handle_latest_status(latest_status_event, &mut adapter.producers);

        adapter.consume(|event: DataColumnsEvent, producers| {
            if let Some(exchange) = &mut self.partial_exchange {
                exchange.validated(event, now);
            }
            handle_data_column_event(
                event,
                &mut self.reader,
                self.cell_ingress.as_mut(),
                &mut self.gossip_handler,
                &mut self.peer_manager,
                &mut |evt, gossip_handler| {
                    handle_peer_control(
                        &mut gossip_handler.tx,
                        &mut self.rpc_producer,
                        evt,
                        producers,
                    )
                },
            );
        });

        adapter.consume(|event: PeerEvent, producers| {
            if let PeerEvent::P2pGossipInvalidMsg { topic, rejection: Some(rejection), .. } = event
            {
                self.gossip_handler.reject(rejection.peer, topic, rejection.slot);
            }
            if let PeerEvent::P2pNewConnection { p2p_peer_id, peer_id_full, .. } = event {
                self.gossip_handler.on_connect(p2p_peer_id, peer_id_full);
            }
            if let PeerEvent::P2pDisconnect { p2p_peer, .. } = event {
                self.gossip_handler
                    .on_disconnect(p2p_peer, producers.timestamp().ingestion_t().internal());
            }
            self.sync_engine.on_peer_event(event, self.peer_manager.our_fork_digest());

            if let PeerEvent::SendGossip { topic, domain, msg_hash, protobuf, .. } = event &&
                !self.gossip_handler.mcache_insert(msg_hash, topic, domain, protobuf.ticket)
            {
                return;
            }

            if let Some(exchange) = &mut self.partial_exchange {
                exchange.peer_event(&event, now);
            }
            let serving_column =
                self.cell_ingress.as_ref().and_then(|ingress| ingress.serving_column(&event, now));
            if let (
                Some(exchange),
                Some(column),
                PeerEvent::SendGossip { originator_stream_id, .. },
            ) = (&mut self.partial_exchange, serving_column, event)
            {
                exchange.validated_sender(originator_stream_id.peer(), column);
            }
            let partial_serving = serving_column.is_some();
            // A busy pass may have started before this IWANT was written.
            let event_time = match event {
                PeerEvent::P2pIWantWritten { .. } => Instant::now(),
                _ => now,
            };
            self.peer_manager.handle_event_with_partial(
                event,
                event_time,
                partial_serving,
                &mut |evt| {
                    handle_peer_control(
                        &mut self.gossip_handler.tx,
                        &mut self.rpc_producer,
                        evt,
                        producers,
                    )
                },
            );
        });

        // Consume every validation outcome already queued before expiring
        // requests, so an event arriving at the deadline wins the race.
        self.local_gossip.expire(now, &mut adapter.producers);

        adapter.consume(|rpc: RpcInbound, producers| {
            self.sync_engine.rpc_event(&rpc, self.peer_manager.our_fork_digest());
            self.peer_manager.on_rpc_inbound(rpc, now, &mut |evt| {
                handle_peer_control(
                    &mut self.gossip_handler.tx,
                    &mut self.rpc_producer,
                    evt,
                    producers,
                )
            });
        });

        // Settle replies against the old target before selection can discard its
        // evidence.
        let sync_engine = &mut self.sync_engine;
        for (request_id, peer, delivered) in self.peer_manager.drain_finished_requests() {
            sync_engine.on_terminator(request_id, peer, delivered, now);
        }

        // Target selection: the engine is authoritative. Produce its target
        // onto the `sync_target` queue, and feed it to PM for peer-pick + column
        // gating (PM keeps `current_target` in step; runs its column reset).
        if let Some(target) = self.sync_engine.advance() {
            adapter.produce(target);
        }
        if let Some(target) = self.sync_engine.current_target() {
            self.peer_manager.set_sync_target(target);
        }
        if let Some(strategy) = self.sync_engine.maybe_choose_syncing_strategy(now) {
            adapter.produce(strategy);
        }

        let following = matches!(self.sync_engine.current_target(), Some(SyncUpdate::Following));
        if self.long_lived_pending && following {
            self.long_lived_pending = false;
            let long_lived = self.subnet_duties.long_lived();
            silver_log::info!(
                attnets = format_args!("{:#x}", long_lived.attnets),
                syncnets = format_args!("{:#b}", long_lived.syncnets),
                "activating long-lived subnet subscriptions"
            );
            self.peer_manager.activate_topics(long_lived.topics(), &mut |evt| {
                handle_peer_control(
                    &mut self.gossip_handler.tx,
                    &mut self.rpc_producer,
                    evt,
                    &mut adapter.producers,
                )
            });
        }
        if following && let Some(wall_slot) = wall_slot {
            self.advance_duty_subnets(wall_slot, now, &mut adapter.producers);
        }

        // Syncing → Following edge: fan out Status to every peer
        // so they reciprocate with their fresh head — primes the head-sync
        // set — and announce our topic subscriptions so peers connected
        // while syncing start gossiping to us. Subsequent Status fan-outs
        // run on the periodic 300s heartbeat.
        if self.sync_engine.take_just_synced() {
            self.last_status = now;
            self.peer_manager.schedule_status();
            self.peer_manager.fan_out_subscriptions();
        }

        // Sync issuance: the engine (Syncing or Following) decides the ranges +
        // owns completion. Forward requests are PM-picked (peer matched to the
        // target); backfill requests (BACKFILL/COLUMN_BACKFILL prefix) route via
        // PM's history-/custody-aware path, peer-agnostic.
        let peer_manager = &mut self.peer_manager;
        let gossip_handler = &mut self.gossip_handler;
        let rpc_producer = &mut self.rpc_producer;
        self.sync_engine.drive_requests(now, &mut |action| {
            handle_sync_action(peer_manager, action, now, &mut |pc| {
                handle_peer_control(
                    &mut gossip_handler.tx,
                    rpc_producer,
                    pc,
                    &mut adapter.producers,
                )
            })
        });

        self.peer_manager.poll_dial_addresses(&mut |evt| {
            handle_peer_control(
                &mut self.gossip_handler.tx,
                &mut self.rpc_producer,
                evt,
                &mut adapter.producers,
            )
        });

        if mem::take(&mut self.redial_due) {
            self.peer_manager.redial_known_peers(now, &mut |evt| {
                handle_peer_control(
                    &mut self.gossip_handler.tx,
                    &mut self.rpc_producer,
                    evt,
                    &mut adapter.producers,
                )
            });
        }

        if self.last_tick.elapsed() > Duration::from_millis(700) {
            self.last_tick = now;
            self.redial_due = true;
            self.report_relay_pools();
            self.peer_manager.tick(now, self.gossip_handler.processed_through());

            if self.auto_ping && self.last_ping.elapsed() > Duration::from_secs(17) {
                self.last_ping = now;
                self.peer_manager.schedule_ping();
            }
        }

        if self.last_peer_persist.elapsed() > PEER_PERSIST_INTERVAL {
            self.last_peer_persist = now;
            self.peer_manager.schedule_persist();
        }

        // Off-schedule Status fan-out on a silent fall-behind. Tight 1 s
        // backoff: if we suddenly look behind wall_slot, peers either know
        // a newer head or we need to learn we're stranded — either way,
        // refresh sooner rather than waiting on the 5 min keepalive.
        let fell_behind =
            self.sync_engine.fell_behind() && self.last_status.elapsed() > Duration::from_secs(1);
        if fell_behind || self.last_status.elapsed() > Duration::from_secs(30) {
            self.last_status = now;
            self.peer_manager.schedule_status();
        }

        // Duty updates in this pass can also change the inbound filter.
        self.refresh_announced_subscriptions();
        let Self { peer_manager, gossip_handler, rpc_producer, .. } = self;
        peer_manager.sweep(now, &mut |output| match output {
            SweepOutput::Control(evt) => handle_peer_control(
                &mut gossip_handler.tx,
                rpc_producer,
                evt,
                &mut adapter.producers,
            ),
            SweepOutput::Scores(scores) => adapter.produce(PeerStats::Scores(scores)),
            SweepOutput::TopicScores(scores) => adapter.produce(PeerStats::Topic(scores)),
        });

        self.spin_gossip(adapter, now);
        if let (Some(exchange), Some(ingress)) = (&mut self.partial_exchange, &self.cell_ingress) {
            if exchange.spin(
                ingress,
                &self.peer_manager,
                &mut self.gossip_handler.tx.writer,
                now,
                &mut |send| adapter.producers.produce_with_ingestion(send, IngestionTime::now()),
                &mut |need| adapter.producers.produce_with_ingestion(need, IngestionTime::now()),
            ) {
                adapter.mark_work();
            }
            for peer in exchange.take_penalties() {
                self.peer_manager.on_broken_partial_offer(peer);
            }
        }
        let queue_end = adapter.producers.p2p_send.queue.count();
        self.gossip_handler.tx.writer.finish_pass(queue_end);
        if self.gossip_handler.tx.writer.next_seq() != gossip_seq {
            adapter.mark_work();
        }
    }

    fn wait_sources(&mut self, _fds: &mut Vec<RawFd>) -> Option<Instant> {
        Some(Instant::now() + TILE_IDLE_WAIT)
    }

    fn try_init(&mut self, _adapter: &mut SpineAdapter<SilverSpine>) -> bool {
        self.open_tcaches().expect("tcache wiring");
        if !self.io_worker_cores.is_empty() &&
            let Err(error) = flux_disk::pin_io_workers(self.io_worker_cores)
        {
            silver_log::warn!(?error, cores = ?self.io_worker_cores, "io workers not pinned");
        }
        self.last_tick = Instant::now() + Duration::from_millis(700);
        true
    }
}

fn advance_partial_exchange(
    exchange: &mut PartialExchange,
    ingress: &CellIngress,
    peers: &PeerManager,
    writer: &mut GossipWriter,
    now: Instant,
    producers: &SilverSpineProducers,
) {
    exchange.advance(
        ingress,
        peers,
        writer,
        now,
        &mut |send| producers.produce_with_ingestion(send, IngestionTime::now()),
        &mut |need| producers.produce_with_ingestion(need, IngestionTime::now()),
    );
}

fn handle_peer_control(
    tx: &mut GossipTx,
    rpc_producer: &mut TProducer,
    pc: PeerControl,
    producers: &mut SilverSpineProducers,
) {
    if let Some(gossip) = tx.encode_peer_control(pc) {
        producers.produce_with_ingestion(P2pSend::Gossip(gossip), IngestionTime::now());
    }

    match pc {
        PeerControl::P2pSend(send) => {
            producers.p2p_send.produce(&send.into());
        }
        PeerControl::P2pBlockByRootRequest { app_id, peer, block_root } => {
            match RpcRequest::by_root(rpc_producer, &block_root) {
                Ok(read) => {
                    producers.p2p_send.produce(
                        &P2pSend::Rpc(RpcOutbound::Request(RpcRequestOutbound {
                            application_id: app_id,
                            peer,
                            request: RpcRequest::BlockByRoot(read),
                        }))
                        .into(),
                    );
                }
                Err(e) => {
                    silver_log::error!(?e, "failed to allocate blocks by root request");
                }
            }
        }
        PeerControl::P2pDataColumnsRequest { app_id, peer, block_root, columns } => {
            silver_log::debug!(?peer, columns, "emit data columns P2pSend");
            match RpcRequest::data_columns_by_root(rpc_producer, &block_root, columns) {
                Ok(tcache) => {
                    producers.p2p_send.produce(
                        &P2pSend::Rpc(RpcOutbound::Request(RpcRequestOutbound {
                            application_id: app_id,
                            peer,
                            request: RpcRequest::DataColumnsByRoot(tcache),
                        }))
                        .into(),
                    );
                }
                Err(e) => {
                    silver_log::error!(?e, "failed to allocate data columns request");
                }
            };
        }
        PeerControl::P2pEnvelopeByRootRequest { app_id, peer, block_root } => {
            match RpcRequest::by_root(rpc_producer, &block_root) {
                Ok(read) => {
                    producers.p2p_send.produce(
                        &P2pSend::Rpc(RpcOutbound::Request(RpcRequestOutbound {
                            application_id: app_id,
                            peer,
                            request: RpcRequest::ExecutionPayloadEnvelopesByRoot(read),
                        }))
                        .into(),
                    );
                }
                Err(e) => {
                    silver_log::error!(?e, "failed to allocate envelopes by root request");
                }
            }
        }
        other => {
            producers.peer_control.produce(&other.into());
        }
    }
}

fn handle_sync_action(
    peer_manager: &mut PeerManager,
    action: SyncAction,
    now: Instant,
    emit: &mut impl FnMut(PeerControl),
) -> bool {
    match action {
        SyncAction::Request { request_id, request, exclude, avoid } => {
            peer_manager.place(request, request_id, exclude, avoid, now, emit)
        }
        SyncAction::OmittedBlock(peer) => {
            peer_manager.record_omitted_block(peer);
            true
        }
        SyncAction::DiscoverPeers => {
            emit(PeerControl::DiscoverNodes);
            true
        }
    }
}

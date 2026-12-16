use std::time::Instant;

use flux::spine::SpineProducers;
use fxhash::FxHashMap;
use silver_common::{
    ColumnOrigin, DataColumnsEvent, ForkName, GossipTopic, PeerControl, PeerEvent,
    SilverSpineProducers, SszCache, StreamProtocol, TProducer,
    cell_store::{
        CellKey, CellStoreConfig, CellStoreEvent, ColumnAvailability, PendingCell, StoreError,
    },
    routes,
    ssz_view::{BYTES_PER_CELL, BYTES_PER_KZG_PROOF},
    typed,
};
use silver_gossip::GossipHandler;
use silver_peer::PeerManager;

use crate::cell_allocator::CellAllocator;

mod partial;
use partial::{PartialBudget, ProvisionalClaims};

pub(super) fn handle_data_column_event<F>(
    event: DataColumnsEvent,
    reader: &mut typed::Reader<routes::Control>,
    cell_ingress: Option<&mut CellIngress>,
    gossip_handler: &mut GossipHandler,
    peer_manager: &mut PeerManager,
    handle_peer_control: &mut F,
) where
    F: FnMut(PeerControl, &mut GossipHandler),
{
    use silver_common::{PersistColumn, ValidatedColumn};

    let (ssz, domain, column_index) = match event {
        DataColumnsEvent::Persist { ssz, origin, sender, domain, column_index, .. } => {
            if let Some(stream) = sender &&
                stream.protocol() == StreamProtocol::DataColumnSidecarsByRange
            {
                peer_manager.column_range_answered(stream);
            }
            if origin == ColumnOrigin::Gossip {
                return;
            }
            (ssz, domain, column_index)
        }
        DataColumnsEvent::Publish { ssz, domain, column_index } => {
            (PersistColumn::Proposed(ssz), Some(domain), column_index)
        }
        DataColumnsEvent::Available { .. } | DataColumnsEvent::Validated { .. } => return,
    };
    let pin;
    let bytes = match ssz {
        PersistColumn::Validated(ValidatedColumn::Rpc(read)) => {
            pin = reader.acquire(read).into_inner();
            pin.buffer().map(|(bytes, _)| bytes)
        }
        PersistColumn::Proposed(read) => {
            pin = reader.acquire(read).into_inner();
            pin.buffer().map(|(bytes, _)| bytes)
        }
        PersistColumn::Validated(ValidatedColumn::Assembled(read)) => {
            let Some(ingress) = cell_ingress else { return };
            read.read_buffer(ingress.producer_mut())
        }
        PersistColumn::Validated(ValidatedColumn::Retained(read)) => {
            let Some(ingress) = cell_ingress else { return };
            read.read_buffer(ingress.producer_mut())
        }
        PersistColumn::Validated(ValidatedColumn::Gossip(_)) => return,
    };
    let topic = GossipTopic::DataColumnSidecar(column_index);
    match bytes {
        Ok(bytes) => {
            let published = match domain {
                Some(domain) => gossip_handler.publish_in_domain(topic, domain, bytes),
                None => gossip_handler.publish(topic, bytes),
            };
            if let Some(published) = published {
                peer_manager.publish_local(topic, published, &mut |evt| {
                    handle_peer_control(evt, gossip_handler)
                });
            }
        }
        Err(e) => silver_log::warn!(?e, ?topic, "publish column ssz read failed"),
    }
}

pub struct CellIngress {
    allocator: CellAllocator,
    available: FxHashMap<([u8; 32], usize), ColumnAvailability>,
    capacity: usize,
    min_slot: u64,
    partial_budget: PartialBudget,
    provisional_claims: ProvisionalClaims,
}

impl CellIngress {
    pub fn loop_start(&mut self) {
        self.allocator.loop_start();
    }

    pub fn new(
        config: CellStoreConfig,
        custody: u128,
        producer: TProducer,
        slot: u64,
        slot_start: Instant,
    ) -> Result<Self, StoreError> {
        let capacity = config.column_capacity(custody);
        let partial_budget = PartialBudget::new(&config, custody);
        let provisional_claims = ProvisionalClaims::new(&config);
        Ok(Self {
            allocator: CellAllocator::new(config, custody, producer, slot, slot_start)?,
            available: FxHashMap::with_capacity_and_hasher(capacity, Default::default()),
            capacity,
            min_slot: 0,
            partial_budget,
            provisional_claims,
        })
    }

    pub fn grow_custody(&mut self, from_slot: u64, columns: u128) {
        if !self.allocator.grow_custody(from_slot, columns) {
            return;
        }
        self.capacity = self.allocator.config().column_capacity(columns);
        self.partial_budget.resize(self.allocator.config(), columns);
    }

    pub fn config(&self) -> &CellStoreConfig {
        self.allocator.config()
    }

    pub fn set_min_slot(&mut self, min_slot: u64) {
        self.min_slot = self.min_slot.max(min_slot);
    }

    pub fn spin(&mut self, now: Instant, producers: &SilverSpineProducers) {
        let expired = now >= self.allocator.slot_window().1;
        if let Some(event) = self.allocator.advance(now, self.min_slot) {
            self.available.clear();
            producers.produce(event);
        }
        if expired {
            self.partial_budget.clear();
            self.provisional_claims.clear();
        }
    }

    pub fn handle(
        &mut self,
        event: CellStoreEvent,
        now: Instant,
        producers: &SilverSpineProducers,
    ) {
        self.spin(now, producers);
        match event {
            CellStoreEvent::RejectedContext { block_root } => {
                self.provisional_claims.forget(&block_root);
                self.allocator.reject(&block_root);
                self.available.retain(|(root, _), _| *root != block_root);
            }
            CellStoreEvent::Allocate(request) => {
                if let Some(verdict) = self.provisional_claims.contradicted(&request.context) {
                    producers.produce(verdict);
                }
                let set = match self.allocator.allocate(request) {
                    Ok(set) => Some(set),
                    Err(e) => {
                        silver_log::debug!(
                            ?e,
                            slot = request.context.slot,
                            "cell allocation failed"
                        );
                        None
                    }
                };
                producers.produce(CellStoreEvent::Allocated { request, set });
            }
            CellStoreEvent::Available(update)
                if now < update.expires &&
                    update.slot == self.allocator.slot_window().0 &&
                    update.slot >= self.min_slot =>
            {
                self.update_availability(update, now);
            }
            _ => {}
        }
    }

    pub(crate) fn update_availability(&mut self, update: ColumnAvailability, now: Instant) {
        let key = (update.block_root, update.column);
        if now < update.expires &&
            update.slot == self.allocator.slot_window().0 &&
            update.slot >= self.min_slot &&
            (self.available.contains_key(&key) || self.available.len() < self.capacity)
        {
            self.available.insert(key, update);
        }
    }

    pub fn availability(
        &self,
        root: &[u8; 32],
        column: usize,
        now: Instant,
    ) -> Option<ColumnAvailability> {
        self.available
            .get(&(*root, column))
            .copied()
            .filter(|update| now < update.expires && update.slot >= self.min_slot)
    }

    pub fn slot_window(&self) -> (u64, Instant) {
        self.allocator.slot_window()
    }

    pub fn columns(&self, now: Instant) -> impl Iterator<Item = ColumnAvailability> + '_ {
        self.available
            .values()
            .copied()
            .filter(move |column| now < column.expires && column.slot >= self.min_slot)
    }

    pub fn serving_column(&self, event: &PeerEvent, now: Instant) -> Option<ColumnAvailability> {
        let (topic, digest, full) = match event {
            PeerEvent::SendGossip {
                topic, domain, ssz, ssz_cache: SszCache::DataColumns, ..
            } => (*topic, domain.digest(), Some(*ssz)),
            PeerEvent::OutboundIHave { topic, digest, .. } => (*topic, *digest, None),
            _ => return None,
        };
        let GossipTopic::DataColumnSidecar(index) = topic else { return None };
        self.columns(now).find(|column| {
            column.column == index as usize &&
                column.domain.digest() == digest &&
                column.available != 0 &&
                (column.domain.format() != ForkName::Fulu || column.header.is_some()) &&
                full.is_none_or(|read| column.full.is_some_and(|(source, ..)| source == read))
        })
    }

    pub fn stage_cell(
        &self,
        key: CellKey,
        cell: &[u8; BYTES_PER_CELL],
        proof: &[u8; BYTES_PER_KZG_PROOF],
        now: Instant,
    ) -> Result<Option<PendingCell>, StoreError> {
        if self
            .availability(&key.block_root, key.column, now)
            .is_some_and(|column| column.cell(key.row).is_some())
        {
            return Ok(None);
        }
        let reference = self.allocator.column(key).ok_or(StoreError::UnknownCell)?;
        if now >= reference.expires || reference.slot != self.allocator.slot_window().0 {
            return Err(StoreError::ContextExpired);
        }
        self.allocator.stage(key, cell, proof)
    }

    pub fn cancel(&mut self, pending: PendingCell, now: Instant) -> bool {
        if self.allocator.column(pending.key).is_none_or(|column| now >= column.expires) {
            return false;
        }
        self.allocator.cancel(pending).unwrap_or(false)
    }

    pub fn allocator_mut(&mut self) -> &mut CellAllocator {
        &mut self.allocator
    }
    pub fn producer_mut(&mut self) -> &mut TProducer {
        self.allocator.producer_mut()
    }
}

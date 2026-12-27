use std::{
    collections::{VecDeque, hash_map::Entry},
    time::{Duration, Instant},
};

use fxhash::FxHashMap;
use silver_common::{
    DataColumnsEvent, ForkName, GossipTopic, P2pSend, PeerConnectionId, PeerEvent, SyncNeed,
    TProducer,
    cell_store::{AssemblyRequest, CellStoreConfig, ColumnAvailability, PartialColumnsMode},
};
use silver_gossip::{ColumnGroupKey, PartialMetadataReceived, PartsMetadata};
use silver_peer::PeerManager;

use self::{
    acquisition::{Acquisition, MAX_ATTEMPTS},
    headers::HeaderTracker,
    peer_column::{ExchangeKey, PeerColumnExchange},
    peer_exchange::PeerExchange,
    response::PartialResponse,
};
use crate::{ControlCounters, cell_ingress::CellIngress};

mod acquisition;
mod headers;
mod peer_column;
mod peer_exchange;
mod response;
#[cfg(test)]
mod tests;

const WORK_PER_SPIN: usize = 64;
const MAX_FRAMES_PER_GROUP: u8 = 32;
const HEARTBEAT: Duration = Duration::from_millis(500);
const RETRY: Duration = Duration::from_millis(100);

struct Capacity {
    open: usize,
    /// Extra seats for mesh peers and peers we request cells from, so others
    /// filling the open ones cannot shut them out.
    reserved: usize,
    per_peer: usize,
}

impl Capacity {
    fn new(config: &CellStoreConfig, custody: u128, mesh_limit: usize) -> Self {
        let columns = config.column_capacity(custody);
        let per_peer = columns.max(16);
        Self {
            open: (per_peer * 32).min(8192),
            reserved: columns * (mesh_limit + MAX_ATTEMPTS as usize),
            per_peer,
        }
    }

    fn total(&self) -> usize {
        self.open + self.reserved
    }
}

pub(crate) struct PartialExchange {
    exchanges: FxHashMap<ExchangeKey, PeerColumnExchange>,
    peer_exchanges: FxHashMap<PeerConnectionId, PeerExchange>,
    headers: HeaderTracker,
    ready: VecDeque<ExchangeKey>,
    capacity: Capacity,
    /// Exchanges for roots without a trusted context. Metadata often precedes
    /// the block, so they are admitted, but only into half the open seats.
    untrusted: usize,
    trusted_roots: Vec<[u8; 32]>,
    max_rows: usize,
    columns: u128,
    slot: u64,
    next_heartbeat: Instant,
    acquisition: Option<Acquisition>,
}

impl PartialExchange {
    pub fn new(
        config: &CellStoreConfig,
        custody: u128,
        slot: u64,
        now: Instant,
        mode: PartialColumnsMode,
        mesh_limit: usize,
    ) -> Self {
        let capacity = Capacity::new(config, custody, mesh_limit);
        let total = capacity.total();
        Self {
            exchanges: FxHashMap::with_capacity_and_hasher(total, Default::default()),
            peer_exchanges: FxHashMap::with_capacity_and_hasher(total, Default::default()),
            headers: HeaderTracker::new(total),
            ready: VecDeque::with_capacity(total),
            capacity,
            untrusted: 0,
            trusted_roots: Vec::with_capacity(config.live_blocks()),
            max_rows: config.max_blobs(),
            columns: custody,
            slot,
            next_heartbeat: now,
            acquisition: mode.requests().then(|| Acquisition::new(config, custody, slot, now)),
        }
    }

    pub fn grow_custody(&mut self, config: &CellStoreConfig, columns: u128, mesh_limit: usize) {
        self.capacity = Capacity::new(config, columns, mesh_limit);
        self.headers.grow_capacity(self.capacity.total());
        self.columns = columns;
        if let Some(acquisition) = &mut self.acquisition {
            acquisition.grow_custody(columns);
        }
    }

    pub fn context(&mut self, request: AssemblyRequest, expires: Instant, now: Instant) {
        self.trust(request.context.block_root);
        if let Some(acquisition) = &mut self.acquisition {
            acquisition.context(request, expires, now);
        }
    }

    pub fn validated(&mut self, event: DataColumnsEvent, now: Instant) {
        if let Some(acquisition) = &mut self.acquisition {
            acquisition.validated(event, now);
        }
    }

    pub fn acquire(
        &mut self,
        ingress: &CellIngress,
        peers: &PeerManager,
        now: Instant,
        recover: &mut impl FnMut(SyncNeed),
    ) {
        let Some(acquisition) = &mut self.acquisition else { return };
        acquisition.drive(ingress, peers, &self.exchanges, now, recover);
        while let Some(key) = self.acquisition.as_mut().and_then(Acquisition::pop_changed) {
            let Some(column) =
                ingress.availability(&key.group.block_root, key.group.column as usize, now)
            else {
                continue
            };
            if self.admit(key, column.slot, column.blob_count, column.expires, peers, now).is_some()
            {
                self.schedule(key);
            }
        }
    }

    pub fn take_penalties(&mut self) -> impl Iterator<Item = PeerConnectionId> + '_ {
        self.acquisition.iter_mut().flat_map(Acquisition::take_penalties)
    }

    fn admit(
        &mut self,
        key: ExchangeKey,
        slot: u64,
        rows: usize,
        expires: Instant,
        peers: &PeerManager,
        now: Instant,
    ) -> Option<&mut PeerColumnExchange> {
        let len = self.exchanges.len();
        match self.exchanges.entry(key) {
            Entry::Occupied(entry) => Some(entry.into_mut()),
            Entry::Vacant(entry) => {
                let trusted = self.trusted_roots.contains(&key.group.block_root);
                let peer = self.peer_exchanges.get(&key.peer);
                let Capacity { open, reserved, per_peer } = self.capacity;
                let fits = |extra: usize| {
                    len < open + extra &&
                        (trusted || self.untrusted < open / 2 + extra) &&
                        match peer {
                            Some(peer) => peer.columns < per_peer,
                            None => self.peer_exchanges.len() < open + extra,
                        }
                };
                let fits_open = fits(0);
                let admitted = fits_open ||
                    (fits(reserved) &&
                        Self::has_priority(self.acquisition.as_ref(), peers, key, now));
                if !admitted {
                    ControlCounters::PartialStateLimited.inc();
                    return None;
                }
                self.peer_exchanges.entry(key.peer).or_default().add(key.group.column);
                self.untrusted += usize::from(!trusted);
                let exchange =
                    entry.insert(PeerColumnExchange::new(slot, rows, expires, now, trusted));
                exchange.reserved = !fits_open;
                Some(exchange)
            }
        }
    }

    fn has_priority(
        acquisition: Option<&Acquisition>,
        peers: &PeerManager,
        key: ExchangeKey,
        now: Instant,
    ) -> bool {
        acquisition.is_some_and(|acquisition| acquisition.requests(key) != 0) ||
            peers.settled_in_mesh(
                key.peer,
                GossipTopic::DataColumnSidecar(key.group.column),
                key.group.domain.digest(),
                now,
            )
    }

    fn trust(&mut self, root: [u8; 32]) {
        if self.trusted_roots.contains(&root) {
            return;
        }
        self.trusted_roots.push(root);
        for (key, exchange) in &mut self.exchanges {
            if key.group.block_root == root && !exchange.trusted {
                exchange.trusted = true;
                self.untrusted -= 1;
            }
        }
    }

    fn schedule(&mut self, key: ExchangeKey) {
        if let Some(exchange) = self.exchanges.get_mut(&key) &&
            !exchange.scheduled
        {
            exchange.scheduled = true;
            self.ready.push_back(key);
        }
    }

    pub fn available(
        &mut self,
        column: ColumnAvailability,
        peers: &PeerManager,
        now: Instant,
        lazy: bool,
    ) {
        if now >= column.expires || column.slot != self.slot {
            return;
        }
        if let Some(acquisition) = &mut self.acquisition {
            acquisition.wake(now);
        }
        let group = ColumnGroupKey::from(column);
        let topic = GossipTopic::DataColumnSidecar(group.column);
        let mut lazy_remaining = if lazy { peers.lazy_gossip_limit() } else { 0 };
        for peer in peers.partial_peers(topic, group.domain.digest()) {
            let key = ExchangeKey { peer: peer.connection, group };
            if !peer.meshed && !self.exchanges.contains_key(&key) {
                if lazy_remaining == 0 {
                    continue;
                }
                lazy_remaining -= 1;
            }
            let Some(exchange) =
                self.admit(key, column.slot, column.blob_count, column.expires, peers, now)
            else {
                continue;
            };
            exchange.slot = column.slot;
            exchange.n_rows = column.blob_count;
            exchange.expires = column.expires;
            if !exchange.remote_matches(column.slot, column.blob_count) {
                exchange.remote = None;
                exchange.remote_slot = None;
                ControlCounters::PartialMetadataIgnored.inc();
            }
            if exchange.remote.is_some() && group.domain.format() == ForkName::Fulu {
                self.headers.known(key.peer, group);
            }
            self.schedule(key);
        }
    }

    pub fn metadata(
        &mut self,
        message: PartialMetadataReceived,
        ingress: &CellIngress,
        peers: &PeerManager,
        now: Instant,
    ) {
        ControlCounters::PartialMetadataReceived.inc();
        let group = message.group;
        let (slot, expires) = ingress.slot_window();
        if group.column >= 128 ||
            self.columns & (1u128 << group.column) == 0 ||
            message.metadata.n_rows == 0 ||
            message.metadata.n_rows > self.max_rows ||
            message.slot.is_some_and(|s| s != slot)
        {
            ControlCounters::PartialMetadataIgnored.inc();
            return;
        }
        let Some(peer) = peers.partial_peer(
            message.stream_id.peer(),
            GossipTopic::DataColumnSidecar(group.column),
            group.domain.digest(),
        ) else {
            ControlCounters::PartialMetadataIgnored.inc();
            return;
        };
        let column = ingress.availability(&group.block_root, group.column as usize, now);
        if column.is_some_and(|c| {
            c.domain != group.domain ||
                c.blob_count != message.metadata.n_rows ||
                message.slot.is_some_and(|s| s != c.slot)
        }) {
            ControlCounters::PartialMetadataIgnored.inc();
            return;
        }
        let key = ExchangeKey { peer: message.stream_id.peer(), group };
        let Some(exchange) = self.admit(key, slot, message.metadata.n_rows, expires, peers, now)
        else {
            return;
        };
        if exchange.remote.is_some() {
            ControlCounters::PartialMetadataReplaced.inc();
        }
        let requested = exchange.replace(message.metadata, message.slot);
        if peer.requests && requested != 0 {
            ControlCounters::PartialCellsRequested.add(requested as u64);
        }
        if column.is_some() && group.domain.format() == ForkName::Fulu {
            self.headers.known(key.peer, group);
        }
        self.schedule(key);
        if let Some(acquisition) = &mut self.acquisition {
            acquisition.wake(now);
        }
    }

    pub fn peer_event(&mut self, event: &PeerEvent, now: Instant) {
        match *event {
            PeerEvent::P2pOutboundMessageDropped {
                msg: P2pSend::SegmentedGossip { peer_id, frame, partial_cells, .. },
                ..
            } => {
                if partial_cells.is_some() {
                    ControlCounters::PartialFramesDropped.inc();
                }
                // Only inspect the descriptor's sequence: its TCache bytes may
                // already have expired. One failure resets this peer's batch.
                if self
                    .peer_exchanges
                    .get_mut(&peer_id)
                    .is_some_and(|peer| peer.dropped(frame.read().seq()))
                {
                    self.retry_peer(peer_id, now);
                }
            }
            PeerEvent::P2pDisconnect { p2p_peer, .. } => self.remove_peer(p2p_peer),
            PeerEvent::P2pGossipExtensions { p2p_peer, .. } => {
                self.remove_where(|key, _| key.peer == p2p_peer);
                self.headers.remove_peer(p2p_peer);
            }
            PeerEvent::P2pNewConnection { p2p_peer_id, .. } => self.remove_peer(p2p_peer_id),
            PeerEvent::P2pGossipTopicUnsubscribe {
                p2p_peer,
                topic: GossipTopic::DataColumnSidecar(column),
                digest,
            } |
            PeerEvent::P2pGossipPartialCaps { p2p_peer, subnet: column, digest, .. } => {
                // Subscription entries are cheap to send in bulk: scan only for
                // a column this peer holds exchanges in.
                if self.peer_exchanges.get(&p2p_peer).is_some_and(|peer| {
                    peer.per_column.get(column as usize).is_some_and(|&n| n != 0)
                }) {
                    self.remove_where(|key, _| {
                        key.peer == p2p_peer &&
                            key.group.column == column &&
                            key.group.domain.digest() == digest
                    });
                }
            }
            PeerEvent::P2pStreamClosed { stream_id, .. } if stream_id.protocol().is_gossip() => {
                self.retry_peer(stream_id.peer(), now);
            }
            _ => {}
        }
    }

    fn retry_peer(&mut self, peer: PeerConnectionId, now: Instant) {
        self.headers.retry_peer(peer);
        if let Some(exchange) = self.peer_exchanges.get_mut(&peer) {
            exchange.reset_sends();
        }
        for (key, exchange) in &mut self.exchanges {
            if key.peer != peer {
                continue;
            }
            // Preserve the latest remote requests, but no longer assume our
            // availability, cells or headers reached this peer. No quota refund.
            exchange.sent = 0;
            exchange.advertised = None;
            exchange.advertised_requests = 0;
            exchange.retry_at = now + RETRY;
            if !exchange.scheduled {
                exchange.scheduled = true;
                self.ready.push_back(*key);
            }
        }
    }

    fn remove_where(
        &mut self,
        mut predicate: impl FnMut(&ExchangeKey, &PeerColumnExchange) -> bool,
    ) {
        self.exchanges.retain(|key, exchange| {
            if !predicate(key, exchange) {
                return true;
            }
            // Keep the spent per-peer budget until the next heartbeat, even
            // when unsubscribing removes the peer's last column exchange.
            if let Some(peer) = self.peer_exchanges.get_mut(&key.peer) {
                peer.remove(key.group.column);
            } else {
                silver_log::error!(?key, "partial exchange has no peer budget during removal");
            }
            self.untrusted -= usize::from(!exchange.trusted);
            self.headers.forget_sent(key.peer, key.group);
            false
        });
        self.ready.retain(|key| self.exchanges.contains_key(key));
    }

    fn remove_peer(&mut self, peer: PeerConnectionId) {
        self.remove_where(|key, _| key.peer == peer);
        self.headers.remove_peer(peer);
        self.peer_exchanges.remove(&peer);
    }

    pub fn reject(&mut self, root: &[u8; 32]) {
        if let Some(acquisition) = &mut self.acquisition {
            acquisition.reject(root);
        }
        self.remove_where(|key, _| &key.group.block_root == root);
        self.headers.remove_root(root);
    }

    pub fn validated_sender(&mut self, peer: PeerConnectionId, column: ColumnAvailability) {
        if column.domain.format() == ForkName::Fulu {
            self.headers.known(peer, column.into());
        }
    }

    pub fn spin(
        &mut self,
        ingress: &CellIngress,
        peers: &PeerManager,
        producer: &mut TProducer,
        now: Instant,
        emit: &mut impl FnMut(P2pSend),
        recover: &mut impl FnMut(SyncNeed),
    ) -> bool {
        let mut did_work = false;
        self.acquire(ingress, peers, now, &mut |need| {
            did_work = true;
            recover(need);
        });
        for _ in 0..self.ready.len().min(WORK_PER_SPIN) {
            let Some(key) = self.ready.pop_front() else { break };
            let Some(exchange) = self.exchanges.get_mut(&key) else {
                silver_log::error!(?key, "scheduled partial exchange is missing");
                continue;
            };
            exchange.scheduled = false;
            if now < exchange.retry_at {
                exchange.scheduled = true;
                self.ready.push_back(key);
                continue;
            }
            if now >= exchange.expires || exchange.frames_sent >= MAX_FRAMES_PER_GROUP {
                continue;
            }
            let Some(peer) = peers.partial_peer(
                key.peer,
                GossipTopic::DataColumnSidecar(key.group.column),
                key.group.domain.digest(),
            ) else {
                continue;
            };
            let Some(column) = ingress
                .availability(&key.group.block_root, key.group.column as usize, now)
                .filter(|c| c.domain == key.group.domain)
            else {
                continue;
            };
            if !exchange.remote_matches(column.slot, column.blob_count) {
                continue;
            }
            let rows = if peer.requests { exchange.requested(column.available) } else { 0 };
            let requests =
                self.acquisition.as_ref().map_or(0, |acquisition| acquisition.requests(key));
            let header = peer.requests &&
                key.group.domain.format() == ForkName::Fulu &&
                column.header.is_some() &&
                self.headers.needed(key.peer, key.group);
            if rows == 0 &&
                !header &&
                exchange.advertised == Some(column.available) &&
                exchange.advertised_requests == requests
            {
                continue;
            }
            let response = PartialResponse {
                group: key.group,
                slot: column.slot,
                metadata: PartsMetadata {
                    available: column.available,
                    requests,
                    n_rows: column.blob_count,
                },
                column: Some(column),
                rows,
                header,
            };
            let Some(budget) = self.peer_exchanges.get_mut(&key.peer) else {
                silver_log::error!(?key, "partial exchange has no peer budget; skipping send");
                continue;
            };
            let (frame, bytes) =
                match response.write(producer, column.expires, budget.remaining_bytes()) {
                    Ok(Some(frame)) => frame,
                    Ok(None) => {
                        ControlCounters::PartialRateLimited.inc();
                        continue;
                    }
                    Err(_) => {
                        exchange.retry_at = now + RETRY;
                        ControlCounters::PartialFramesDropped.inc();
                        continue;
                    }
                };
            let seq = frame.read().seq();
            budget.record(seq, bytes);
            exchange.sent |= rows;
            exchange.advertised = Some(column.available);
            ControlCounters::PartialCellsRequestedOutbound
                .add((requests & !exchange.advertised_requests).count_ones() as u64);
            if requests & !exchange.advertised_requests != 0 {
                exchange.requests_sent_at = now;
            }
            exchange.advertised_requests = requests;
            exchange.frames_sent += 1;
            if header {
                self.headers.sent(key.peer, key.group);
            }
            ControlCounters::PartialFramesQueued.inc();
            emit(P2pSend::SegmentedGossip {
                peer_id: key.peer,
                frame,
                traffic: key.group.traffic(),
                partial_cells: Some(rows.count_ones() as u8),
            });
            did_work = true;
        }
        ControlCounters::PartialExchanges.set(self.exchanges.len() as u64);
        did_work
    }

    /// Advance the slot and heartbeat before processing this loop's incoming
    /// events.
    pub fn advance(
        &mut self,
        ingress: &CellIngress,
        peers: &PeerManager,
        producer: &mut TProducer,
        now: Instant,
        emit: &mut impl FnMut(P2pSend),
        recover: &mut impl FnMut(SyncNeed),
    ) {
        let heartbeat = now >= self.next_heartbeat;
        if heartbeat {
            self.next_heartbeat = now + HEARTBEAT;
            self.peer_exchanges.retain(|_, peer| {
                peer.heartbeat();
                peer.columns != 0
            });
        }
        let (slot, _) = ingress.slot_window();
        if let Some(acquisition) = &mut self.acquisition {
            acquisition.advance_slot(slot, now, recover);
        }
        if slot != self.slot {
            self.expire(slot, peers, producer, now, emit);
        }
        if heartbeat {
            for (key, exchange) in self.exchanges.iter_mut().filter(|(_, e)| e.reserved) {
                if !Self::has_priority(self.acquisition.as_ref(), peers, *key, now) {
                    exchange.expires = now;
                }
            }
            self.withdraw(peers, producer, now, emit, |exchange| now >= exchange.expires);
            self.remove_where(|key, exchange| {
                now >= exchange.expires ||
                    peers
                        .partial_peer(
                            key.peer,
                            GossipTopic::DataColumnSidecar(key.group.column),
                            key.group.domain.digest(),
                        )
                        .is_none()
            });
            for column in ingress.columns(now) {
                self.available(column, peers, now, true);
            }
        }
    }

    fn expire(
        &mut self,
        slot: u64,
        peers: &PeerManager,
        producer: &mut TProducer,
        now: Instant,
        emit: &mut impl FnMut(P2pSend),
    ) {
        self.withdraw(peers, producer, now, emit, |_| true);
        self.exchanges.clear();
        self.untrusted = 0;
        self.trusted_roots.clear();
        for peer in self.peer_exchanges.values_mut() {
            peer.clear_columns();
            peer.reset_sends();
        }
        self.headers.clear();
        self.ready.clear();
        self.slot = slot;
    }

    fn withdraw(
        &mut self,
        peers: &PeerManager,
        producer: &mut TProducer,
        now: Instant,
        emit: &mut impl FnMut(P2pSend),
        leaving: impl Fn(&PeerColumnExchange) -> bool,
    ) {
        for (key, exchange) in self
            .exchanges
            .iter()
            .filter(|(_, e)| {
                (e.advertised.is_some_and(|a| a != 0) || e.advertised_requests != 0) && leaving(e)
            })
            .take(WORK_PER_SPIN)
        {
            if peers
                .partial_peer(
                    key.peer,
                    GossipTopic::DataColumnSidecar(key.group.column),
                    key.group.domain.digest(),
                )
                .is_none()
            {
                continue;
            }
            let response = PartialResponse {
                group: key.group,
                slot: exchange.slot,
                metadata: PartsMetadata { available: 0, requests: 0, n_rows: exchange.n_rows },
                column: None,
                rows: 0,
                header: false,
            };
            let Some(budget) = self.peer_exchanges.get_mut(&key.peer) else {
                silver_log::error!(
                    ?key,
                    "partial exchange has no peer budget; skipping withdrawal"
                );
                continue;
            };
            if let Ok(Some((frame, bytes))) =
                response.write(producer, now + RETRY, budget.remaining_bytes())
            {
                budget.record(frame.read().seq(), bytes);
                emit(P2pSend::SegmentedGossip {
                    peer_id: key.peer,
                    frame,
                    traffic: key.group.traffic(),
                    partial_cells: None,
                });
                ControlCounters::PartialWithdrawals.inc();
            }
        }
    }
}

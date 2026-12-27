use std::{
    collections::VecDeque,
    io::Write,
    str,
    time::{Duration, Instant},
};

use buffa::MessageView;
use flux::{spine::SpineAdapter, timing::Instant as NetworkInstant};
use fxhash::FxHashSet;
use silver_common::{
    BroadcastValidation, Error, GOSSIP_TOPIC_COUNTER_SLOTS, GossipDomain, GossipMsgIn, GossipOffer,
    GossipTopic, GossipTraffic, GossipTrafficBytes, LOCAL_GOSSIP_STREAM_ID,
    MAX_ROUTABLE_GOSSIP_DOMAINS, MessageId, Nanos, NewGossipMsg, P2pStreamId, PeerConnectionId,
    PeerEvent, PeerId, SelfBuiltGossip, SilverSpine, SilverSpineProducers, StreamProtocol,
    TCacheError, TCacheProducer, TCacheRead, TCacheTable, TProducer,
    cell_store::PartialColumnsMode, msg_id_valid_snappy, routes, typed,
};

use crate::{
    ColumnIngress, GossipHandlerEvent, GossipTx, PartialInbound, PartialMetadataReceived,
    admission::GossipAdmission,
    control::{
        copy_ihaves_to_protobuf_output, handle_grafts, handle_idontwants, handle_ihaves,
        handle_iwants, handle_prunes, handle_subscriptions, idontwant_entries_len,
        ihave_entries_len, iwant_entries_len,
    },
    dedup::DedupCache,
    field_allowance::FrameDecision,
    generated::RPCView,
    mcache::MessageCache,
    message::{copy_compressed_to_protobuf_output, handle_incoming},
    topic_preview,
};

const MAX_FRAMES_PER_PASS: usize = 256;

/// Reads incoming gossip protobuf messages (sequential consumer):
/// - handles control messages and emits spine messages
/// - deduplicates individual gossip messages
///   - decompresses individual messages and writes SSZ to downstream TCache
///   - copies individual message snappy to message cache TCache wrapped in
///     protobuf ready for sending
///   - produces `NewGossipMsg` on spine for downstream consumers
///  - periodically generates new IHAVE messages
///    - produces `NewIHaveMsg`s on spine
pub struct GossipHandler {
    incoming_gossip_publish: TProducer,
    domains: ActiveDomains,
    dedup_cache: DedupCache,
    admission: GossipAdmission,

    pub tx: GossipTx,
    mcache: MessageCache,

    // Scratch buffer for IWANT message IDs.
    iwant_buffer: Vec<GossipOffer>,

    // snappy block-compression for locally published messages.
    snap_encoder: snap::raw::Encoder,
    snap_scratch: Vec<u8>,

    extensions: ExtensionTracker,
    disconnected: FxHashSet<PeerConnectionId>,
    disconnect_order: VecDeque<(PeerConnectionId, NetworkInstant)>,
    processed_through: Instant,

    // Last: the mcache's acquired reads point into it.
    reader: typed::Reader<routes::Gossip>,
}

pub enum SpinEvent<'a> {
    Event(&'a GossipHandlerEvent),
    RateLimited(PeerConnectionId),
    Partial(PartialInbound<'a>),
    /// Offer the unseen IDs for an immediate IWANT.
    IHave {
        peer: PeerConnectionId,
        received: usize,
        wanted: &'a [GossipOffer],
    },
}

/// The decoder and the callback take turns borrowing the same writer and column
/// ingress.
pub(crate) struct Dispatch<'a, I, F> {
    pub(crate) tx: &'a mut GossipTx,
    pub(crate) columns: Option<&'a mut I>,
    callback: F,
}

impl<'a, I, F> Dispatch<'a, I, F>
where
    F: FnMut(SpinEvent<'_>, &mut GossipTx, Option<&mut I>),
{
    pub(crate) fn new(tx: &'a mut GossipTx, columns: Option<&'a mut I>, callback: F) -> Self {
        Self { tx, columns, callback }
    }

    pub(crate) fn dispatch(&mut self, event: SpinEvent<'_>) {
        (self.callback)(event, self.tx, self.columns.as_deref_mut())
    }

    pub(crate) fn emit(&mut self, event: GossipHandlerEvent) {
        self.dispatch(SpinEvent::Event(&event));
    }

    pub(crate) fn unobserved(&mut self, p2p_peer: PeerConnectionId) {
        self.emit(GossipHandlerEvent::PeerEvent(PeerEvent::P2pGossipUnobserved { p2p_peer }));
    }
}

impl GossipHandler {
    pub fn new(
        tcaches: TCacheTable,
        ssz_gossip_publish: TProducer,
        protobuf_gossip_publish: TProducer,
        domain: Option<GossipDomain>,
        slot_duration: Duration,
        validator_count: usize,
    ) -> Result<Self, Error> {
        let mcache = MessageCache::new();

        Ok(Self {
            incoming_gossip_publish: ssz_gossip_publish,
            domains: ActiveDomains::new(domain),
            dedup_cache: DedupCache::default(),
            admission: GossipAdmission::new(validator_count, slot_duration),
            tx: GossipTx::new(protobuf_gossip_publish),
            mcache,
            extensions: ExtensionTracker::default(),
            disconnected: FxHashSet::default(),
            disconnect_order: VecDeque::new(),
            processed_through: Instant::now(),
            iwant_buffer: Vec::with_capacity(256),
            snap_encoder: snap::raw::Encoder::new(),
            snap_scratch: Vec::new(),
            reader: typed::Reader::new(tcaches),
        })
    }

    pub fn set_slot(&mut self, slot: u64) {
        self.admission.peers.set_slot(slot);
    }

    pub fn reject(&mut self, peer: PeerConnectionId, topic: GossipTopic, slot: u64) {
        self.admission.peers.reject(peer, topic, slot);
    }

    pub fn on_connect(&mut self, connection: PeerConnectionId, id: PeerId) {
        self.admission.peers.connected(connection, id);
    }

    /// Network stamps both queues in order, with the disconnect after the
    /// connection's last frame.
    pub fn on_disconnect(&mut self, peer: PeerConnectionId, at: NetworkInstant) {
        if self.disconnected.insert(peer) {
            self.disconnect_order.push_back((peer, at));
        }
    }

    pub fn open_tcaches(&mut self) -> Result<(), TCacheError> {
        self.reader.open()
    }

    fn generate_ihave_messages<I, F>(
        mcache: &mut MessageCache,
        domains: &ActiveDomains,
        now: Instant,
        out: &mut Dispatch<'_, I, F>,
    ) where
        F: FnMut(SpinEvent<'_>, &mut GossipTx, Option<&mut I>),
    {
        if mcache.generate_ihaves(now) {
            let mut seen = [[false; GOSSIP_TOPIC_COUNTER_SLOTS]; MAX_ROUTABLE_GOSSIP_DOMAINS];
            for &(topic, domain) in mcache.topics() {
                // A drained domain's leftover entries advertise nothing.
                let Some((lane, hex)) = domains.index_hex(domain) else {
                    continue;
                };
                if seen[lane][topic.counter_slot()] {
                    continue;
                }
                seen[lane][topic.counter_slot()] = true;

                let msgs_iter = mcache.get_ihaves(topic, domain);
                let (msg_count, _) = msgs_iter.size_hint(); // exact size iterator
                if msg_count > 0 {
                    if let Ok(tcache) = copy_ihaves_to_protobuf_output(
                        &mut out.tx.writer,
                        &topic.to_wire(hex),
                        msgs_iter,
                    ) {
                        out.emit(GossipHandlerEvent::PeerEvent(PeerEvent::OutboundIHave {
                            digest: domain.digest(),
                            topic,
                            msg_count,
                            protobuf: tcache,
                        }));
                    }
                }
            }
        }
    }

    /// Publish an already-validated message that did not arrive over gossip
    /// on `topic`: compress, wrap as protobuf into the outgoing tcache,
    /// register with dedup + mcache (so gossip copies dedupe and IWANTs can
    /// be served). Returns `None` when a gossip copy was already seen, or
    /// pre-Status (no fork digest yet).
    pub fn publish(&mut self, topic: GossipTopic, ssz: &[u8]) -> Option<SelfBuiltGossip> {
        self.publish_in_domain(topic, self.domains.current_domain()?, ssz)
    }

    pub fn publish_in_domain(
        &mut self,
        topic: GossipTopic,
        domain: GossipDomain,
        ssz: &[u8],
    ) -> Option<SelfBuiltGossip> {
        if !topic.supports_format(domain.format()) {
            return None;
        }
        let mut encoded = [0; 8];
        let digest = if let Some((_, digest)) = self.domains.index_hex(domain) {
            digest
        } else {
            hex::encode_to_slice(domain.digest(), &mut encoded).expect("fork digest hex size");
            str::from_utf8(&encoded).expect("hex is ASCII")
        };
        let wire = topic.to_wire(digest);
        if ssz.len() > topic.max_uncompressed_size() {
            silver_log::error!(?topic, len = ssz.len(), "outgoing gossip payload too large");
            return None;
        }
        let n = match self.compress(ssz) {
            Ok(n) => n,
            Err(e) => {
                silver_log::error!(?e, ?topic, "publish snappy compress failed");
                return None;
            }
        };
        let msg_id = msg_id_valid_snappy(&wire, ssz);
        let fast_hash = self.dedup_cache.contains_fast(&wire, &self.snap_scratch[..n]).ok()?;
        if !self.dedup_cache.insert(fast_hash, msg_id) {
            return None;
        }
        let read =
            copy_compressed_to_protobuf_output(&mut self.tx.writer, &self.snap_scratch[..n], &wire)
                .inspect_err(|e| silver_log::error!(?e, ?topic, "publish protobuf write failed"))
                .ok()?;
        self.mcache.insert(msg_id, topic, domain, read, &mut self.reader)?;
        Some(SelfBuiltGossip { msg_id, domain, protobuf: read })
    }

    /// Bypass inbound dedup for API submissions. Check capacity before
    /// inserting the ID, then protect the request through its validation
    /// deadline.
    pub fn publish_local(
        &mut self,
        topic: GossipTopic,
        ssz: &[u8],
        ssz_read: Option<TCacheRead>,
        validation: BroadcastValidation,
        deadline: Option<Instant>,
        producers: &SilverSpineProducers,
    ) -> Result<Option<MessageId>, Error> {
        let kind = topic.kind().ok_or(Error::TopicNotInFork)?;
        if !self.admission.has_room(kind, true, |kind| producers.gossip_writable(kind)) {
            return Err(Error::BufferTooSmall);
        }
        let Some(msg) = self.inject_local(topic, ssz, ssz_read, validation, Nanos::now())? else {
            return Ok(None);
        };
        producers.produce_gossip(msg);
        self.admission.published(kind, deadline);
        Ok(Some(msg.msg_hash))
    }

    fn inject_local(
        &mut self,
        topic: GossipTopic,
        ssz: &[u8],
        ssz_read: Option<TCacheRead>,
        validation: BroadcastValidation,
        recv_ts: Nanos,
    ) -> Result<Option<NewGossipMsg>, Error> {
        let Some(state) = &self.domains.routable[0] else {
            return Ok(None);
        };
        let domain = state.domain;
        if !topic.supports_format(domain.format()) {
            return Err(Error::TopicNotInFork);
        }
        let wire = topic.to_wire(&state.hex);
        if ssz.len() > topic.max_uncompressed_size() {
            return Err(Error::GossipPayloadTooLarge);
        }

        let compressed_len = self.compress(ssz)?;
        let compressed = &self.snap_scratch[..compressed_len];
        let msg_id = msg_id_valid_snappy(&wire, ssz);
        let fast_hash = self.dedup_cache.contains_fast(&wire, compressed).ok();

        let (ssz_read, ssz_reservation) = match ssz_read {
            Some(read) => (read, None),
            None => {
                let mut reservation = self
                    .incoming_gossip_publish
                    .reserve(ssz.len(), false)
                    .ok_or(Error::BufferTooSmall)?;
                reservation.write_all(ssz)?;
                (reservation.descriptor(), Some(reservation))
            }
        };

        // From here onward a network duplicate must not race this local
        // candidate into Beacon State first. Roll the entry back if either
        // TCache message cannot be completed.
        let inserted =
            fast_hash.is_some_and(|fast_hash| self.dedup_cache.insert(fast_hash, msg_id));
        let protobuf =
            match copy_compressed_to_protobuf_output(&mut self.tx.writer, compressed, &wire) {
                Ok(protobuf) => protobuf,
                Err(error) => {
                    if inserted {
                        self.dedup_cache.remove(fast_hash.unwrap(), &msg_id);
                    }
                    return Err(error);
                }
            };
        if let Err(error) = ssz_reservation.map_or(Ok(()), |mut reservation| reservation.flush()) {
            if inserted {
                self.dedup_cache.remove(fast_hash.unwrap(), &msg_id);
            }
            return Err(error.into());
        }

        Ok(Some(NewGossipMsg {
            gossip_peer: LOCAL_GOSSIP_STREAM_ID.peer(),
            stream_id: LOCAL_GOSSIP_STREAM_ID,
            topic,
            domain,
            ssz_cache: silver_common::SszCache::Gossip,
            msg_hash: msg_id,
            recv_ts,
            ssz: ssz_read,
            protobuf: Some(protobuf),
            validation,
        }))
    }

    fn compress(&mut self, ssz: &[u8]) -> Result<usize, snap::Error> {
        let bound = snap::raw::max_compress_len(ssz.len());
        if self.snap_scratch.len() < bound {
            self.snap_scratch.resize(bound, 0);
        }
        self.snap_encoder.compress(ssz, &mut self.snap_scratch)
    }

    /// Replace the routable domains: `current` plus its neighbours (next
    /// during advance subscription, previous while it drains).
    pub fn set_domains(
        &mut self,
        current: GossipDomain,
        neighbours: impl IntoIterator<Item = GossipDomain>,
    ) {
        self.domains.set(current, neighbours);
    }

    /// A peer may subscribe on these ahead of their fork.
    pub fn set_scheduled_domains(&mut self, domains: impl Iterator<Item = GossipDomain>) {
        self.domains.scheduled = domains.map(DomainState::new).collect();
    }

    pub fn loop_start(&mut self) {
        self.admission.loop_start();
        self.incoming_gossip_publish.loop_start();
        self.tx.writer.loop_start();
    }

    pub fn current_domain(&self) -> Option<GossipDomain> {
        self.domains.current_domain()
    }

    pub fn mcache_insert(
        &mut self,
        id: MessageId,
        topic: GossipTopic,
        domain: GossipDomain,
        protobuf: TCacheRead,
    ) -> Option<TCacheRead> {
        self.mcache.insert(id, topic, domain, protobuf, &mut self.reader)
    }

    pub fn set_partial_columns_mode(&mut self, mode: PartialColumnsMode) {
        self.tx.partial_columns = mode;
    }

    pub fn set_subscriptions(
        &mut self,
        subscriptions: impl IntoIterator<Item = (GossipTopic, [u8; 4])>,
    ) {
        self.tx.set_subscriptions(subscriptions);
    }

    /// Deadlines beyond this point may still have timely replies in gossip_in.
    pub fn processed_through(&self) -> Instant {
        self.processed_through
    }

    pub fn spin<I: ColumnIngress, F>(
        &mut self,
        adapter: &mut SpineAdapter<SilverSpine>,
        mut data_columns: Option<&mut I>,
        emit: &mut F,
    ) where
        F: FnMut(SpinEvent<'_>, &mut GossipTx, Option<&mut I>, &mut SilverSpineProducers),
    {
        let now = Instant::now();
        self.dedup_cache.maybe_rotate(now);
        self.mcache.maybe_rotate(now);
        {
            let mut out =
                Dispatch::new(&mut self.tx, data_columns.as_deref_mut(), |event, tx, columns| {
                    emit(event, tx, columns, &mut adapter.producers)
                });
            Self::generate_ihave_messages(&mut self.mcache, &self.domains, now, &mut out);
        }

        let outputs = adapter.producers;
        let mut consumed = 0;
        adapter.consume_n(MAX_FRAMES_PER_PASS, |msg: GossipMsgIn, producers| {
            consumed += 1;
            let mut out =
                Dispatch::new(&mut self.tx, data_columns.as_deref_mut(), |event, tx, columns| {
                    emit(event, tx, columns, producers)
                });

            let acquired = self.reader.acquire_in::<routes::NetworkIngress>(msg.tcache);
            let Ok((mut buffer, recv_ts)) = acquired.buffer() else {
                out.unobserved(msg.p2p_id.peer());
                return;
            };

            // Incoming gossip messages are prefixed with P2pStreamId
            let stream_id: &P2pStreamId = buffer.into();
            silver_log::trace!(?stream_id, len = buffer.len(), "gossip protobuf recv");

            buffer = &buffer[size_of::<P2pStreamId>()..];
            // Published payloads count toward their topic, IHAVE and IWANT
            // entries toward their own; the rest of the frame is control.
            let mut counted = 0;

            let gossip_proto = match self.admission.peers.admit_frame(stream_id.peer(), buffer, now)
            {
                FrameDecision::Decode => match RPCView::decode_view(buffer) {
                    Ok(p) => Some(p),
                    Err(e) => {
                        silver_log::debug!(?stream_id, len = buffer.len(), ?e, "RPC decode failed");
                        None
                    }
                },
                FrameDecision::TooManyFields => {
                    silver_log::warn!(?stream_id, len = buffer.len(), "RPC field budget exceeded");
                    out.emit(GossipHandlerEvent::PeerEvent(PeerEvent::P2pGossipInvalidFrame {
                        p2p_peer: stream_id.peer(),
                    }));
                    None
                }
                FrameDecision::OverAllowance { first } => {
                    if first {
                        silver_log::warn!(
                            ?stream_id,
                            "peer used up its RPC fields; dropping frames"
                        );
                    }
                    out.unobserved(stream_id.peer());
                    None
                }
            };
            if let Some(gossip_proto) = gossip_proto {
                // A final frame can outlive the connection. Keep its publications,
                // but don't recreate announcements that would wait for another open.
                if self.disconnected.is_empty() || !self.disconnected.contains(&stream_id.peer()) {
                    let announced = || {
                        gossip_proto
                            .control
                            .as_option()
                            .and_then(|control| control.extensions.as_option())
                            .and_then(|extensions| extensions.partial_messages)
                            .unwrap_or(false)
                    };
                    if let Some(partial_messages) = self.extensions.first_rpc(stream_id, announced)
                    {
                        out.emit(GossipHandlerEvent::PeerEvent(PeerEvent::P2pGossipExtensions {
                            p2p_peer: stream_id.peer(),
                            partial_messages,
                        }));
                    }
                    handle_subscriptions(
                        stream_id,
                        gossip_proto.subscriptions,
                        &self.domains,
                        &mut |e| out.emit(e),
                    );
                }

                if let Some(partial) = gossip_proto.partial.as_option() &&
                    let Some(message) = partial.partial_message &&
                    let Some(topic_id) = partial.topic_id &&
                    let Ok(wire) = str::from_utf8(topic_id) &&
                    let Ok((topic, _)) = self.domains.parse(wire)
                {
                    GossipTrafficBytes::Recv.add(GossipTraffic::of(topic), message.len());
                    counted += message.len();
                }

                // Receiving cells can advance the slot used to check this frame's metadata.
                if out.tx.partial_columns.requests() &&
                    stream_id.protocol() == StreamProtocol::GossipSubV13 &&
                    let Some(partial) = gossip_proto.partial.as_option() &&
                    let Some(message) =
                        PartialInbound::decode(partial, *stream_id, recv_ts, &self.domains)
                {
                    out.dispatch(SpinEvent::Partial(message));
                }

                if out.tx.partial_columns.supports_sending() &&
                    let Some(partial) = gossip_proto.partial.as_option() &&
                    let Some(metadata) =
                        PartialMetadataReceived::decode(partial, *stream_id, &self.domains)
                {
                    out.emit(GossipHandlerEvent::PartialMetadata(metadata));
                }

                if let Some(control) = gossip_proto.control.as_option() {
                    let ihave = ihave_entries_len(&control.ihave);
                    let iwant = iwant_entries_len(&control.iwant);
                    let idontwant = idontwant_entries_len(&control.idontwant);
                    GossipTrafficBytes::Recv.add(GossipTraffic::IHAVE, ihave);
                    GossipTrafficBytes::Recv.add(GossipTraffic::IWANT, iwant);
                    GossipTrafficBytes::Recv.add(GossipTraffic::IDONTWANT, idontwant);
                    counted += ihave + iwant + idontwant;
                    handle_grafts(stream_id, &control.graft, &self.domains, &mut |e| out.emit(e));
                    handle_prunes(stream_id, &control.prune, &self.domains, &mut |e| out.emit(e));
                    let mut malformed_ids =
                        handle_iwants(stream_id, &control.iwant, &mut self.mcache, &mut |e| {
                            out.emit(e)
                        });
                    malformed_ids +=
                        handle_idontwants(stream_id, &control.idontwant, &mut |e| out.emit(e));
                    malformed_ids += handle_ihaves(
                        stream_id,
                        &control.ihave,
                        &self.domains,
                        &self.mcache,
                        &self.dedup_cache,
                        &mut out,
                        &mut self.iwant_buffer,
                    );
                    if malformed_ids > 0 {
                        silver_log::debug!(?stream_id, malformed_ids, "invalid message hashes");
                        out.emit(GossipHandlerEvent::PeerEvent(
                            PeerEvent::P2pGossipInvalidControl { p2p_peer: stream_id.peer() },
                        ));
                    }
                }

                let mut invalid_publish = false;
                for gossip_msg in &gossip_proto.publish {
                    if gossip_msg.key.is_some() ||
                        gossip_msg.signature.is_some() ||
                        gossip_msg.seqno.is_some() ||
                        gossip_msg.from.is_some()
                    {
                        // Spec violation
                        invalid_publish = true;
                        continue;
                    }
                    if let Some(snappy_data) = gossip_msg.data {
                        let parsed = self.domains.parse(gossip_msg.topic);
                        if let Ok((topic, _)) = parsed {
                            GossipTrafficBytes::Recv
                                .add(GossipTraffic::of(topic), snappy_data.len());
                            counted += snappy_data.len();
                        }
                        if let Err(e) = handle_incoming(
                            gossip_msg.topic,
                            parsed,
                            snappy_data,
                            stream_id,
                            recv_ts,
                            &mut self.dedup_cache,
                            &mut self.admission,
                            |kind| outputs.gossip_writable(kind),
                            &mut self.incoming_gossip_publish,
                            &mut out,
                        ) {
                            silver_log::error!(
                                ?e,
                                ?stream_id,
                                topic = topic_preview(gossip_msg.topic),
                                topic_len = gossip_msg.topic.len(),
                                "error handling incoming gossip message"
                            );
                        }
                    } else {
                        invalid_publish = true;
                    }
                }
                if invalid_publish {
                    out.emit(GossipHandlerEvent::PeerEvent(PeerEvent::P2pGossipInvalidFrame {
                        p2p_peer: stream_id.peer(),
                    }));
                }
            }
            GossipTrafficBytes::Recv.add(GossipTraffic::CONTROL, buffer.len() - counted);
        });

        // A later frame lets us retire a disconnect even if ingress never empties.
        let drained = consumed < MAX_FRAMES_PER_PASS;
        let last_frame = adapter.ingestion_t().internal();
        // The single producer stamps frames in order. A full pass only proves
        // progress through its last frame, even under continuous input.
        if drained {
            self.processed_through = now;
        } else if let Some(at) = now.checked_sub(last_frame.elapsed().into()) {
            self.processed_through = self.processed_through.max(at);
        }
        while let Some(&(peer, at)) = self.disconnect_order.front() {
            if !drained && last_frame <= at {
                break;
            }
            self.disconnect_order.pop_front();
            self.disconnected.remove(&peer);
            self.admission.peers.disconnected(peer);
            self.extensions.streams.remove(&peer);
        }

        self.reader.free_after_ingress(drained);
    }
}

/// The routable fork domains: the current one first, then its neighbours —
/// the next domain during advance subscription, the previous one while it
/// drains. Empty until the first status.
#[derive(Default)]
pub struct ActiveDomains {
    routable: [Option<DomainState>; MAX_ROUTABLE_GOSSIP_DOMAINS],
    scheduled: Vec<DomainState>,
}

struct DomainState {
    domain: GossipDomain,
    hex: String,
}

impl DomainState {
    fn new(domain: GossipDomain) -> Self {
        Self { domain, hex: hex::encode(domain.digest()) }
    }
}

impl ActiveDomains {
    pub(crate) fn new(current: Option<GossipDomain>) -> Self {
        Self { routable: [current.map(DomainState::new), None, None], scheduled: Vec::new() }
    }

    fn set(&mut self, current: GossipDomain, neighbours: impl IntoIterator<Item = GossipDomain>) {
        if let Some(index) = self.scheduled.iter().position(|s| s.domain == current) {
            self.scheduled.drain(..=index);
        }
        let mut wanted = std::iter::once(current).chain(neighbours);
        for state in &mut self.routable {
            let wanted = wanted.next();
            if state.as_ref().map(|s| s.domain) != wanted {
                *state = wanted.map(DomainState::new);
            }
        }
    }

    /// Resolve a wire topic against the routable domains; unknown
    /// digests are ignored, never penalized.
    pub(crate) fn parse(&self, wire: &str) -> Result<(GossipTopic, GossipDomain), Error> {
        Self::parse_in(self.routable.iter().flatten(), wire)
    }

    /// A subscription may arrive before its domain is routable.
    pub(crate) fn parse_subscription(
        &self,
        wire: &str,
    ) -> Result<(GossipTopic, GossipDomain), Error> {
        Self::parse_in(self.routable.iter().flatten().chain(&self.scheduled), wire)
    }

    fn parse_in<'a>(
        states: impl Iterator<Item = &'a DomainState>,
        wire: &str,
    ) -> Result<(GossipTopic, GossipDomain), Error> {
        for state in states {
            if let Ok(topic) = GossipTopic::from_wire(wire, &state.hex) {
                if !topic.supports_format(state.domain.format()) {
                    return Err(Error::TopicNotInFork);
                }
                return Ok((topic, state.domain));
            }
        }
        Err(Error::ParseTopicError)
    }

    fn current_domain(&self) -> Option<GossipDomain> {
        self.routable[0].as_ref().map(|s| s.domain)
    }

    fn index_hex(&self, domain: GossipDomain) -> Option<(usize, &str)> {
        self.routable.iter().flatten().enumerate().find_map(|(index, state)| {
            (state.domain == domain).then_some((index, state.hex.as_str()))
        })
    }
}

/// Latest inbound gossip stream per peer. Gossipsub 1.3 extensions count
/// only in the first RPC of a meshsub 1.3 stream; any replacement stream
/// resets the peer's capability, so a 1.2 or announcement-less stream
/// turns it off.
#[derive(Default)]
struct ExtensionTracker {
    streams: fxhash::FxHashMap<PeerConnectionId, P2pStreamId>,
}

impl ExtensionTracker {
    /// `Some(capability)` when this frame is the first on its stream;
    /// `None` when the announcement state is unchanged.
    fn first_rpc(
        &mut self,
        stream_id: &P2pStreamId,
        announced: impl FnOnce() -> bool,
    ) -> Option<bool> {
        match self.streams.get(&stream_id.peer()) {
            Some(seen) if seen == stream_id => None,
            _ => {
                self.streams.insert(stream_id.peer(), *stream_id);
                Some(stream_id.protocol() == StreamProtocol::GossipSubV13 && announced())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use buffa::{Message, MessageField};
    use flux::tile::Tile;
    use silver_common::{
        ForkName, GossipMsgOut, IngestionTime, MESSAGE_ID_LEN, PeerControl, TCache, TCacheId,
        TCacheProducer, TCacheTable, TReadMode,
        ssz_view::SINGLE_ATT_SIZE,
        test_util::{ShmemDir, TestReader},
    };
    use tracing_subscriber::{fmt::MakeWriter, util::SubscriberInitExt};

    use super::*;
    use crate::{
        control::MAX_WANT_IDS,
        field_budget::MAX_RPC_FIELDS,
        generated::{
            ControlGraft, ControlIDontWant, ControlIHave, ControlIWant, ControlMessage,
            Message as Publish, RPC,
        },
    };

    const PEER: PeerConnectionId = PeerConnectionId::new(1, 2);

    fn v13_stream(peer: PeerConnectionId, stream: u64) -> P2pStreamId {
        P2pStreamId::new(peer, stream, StreamProtocol::GossipSubV13, true)
    }

    #[test]
    fn capped_ingress_reclaims_relay_space_and_retires_disconnects_under_backlog() {
        struct Receiver;
        impl Tile<SilverSpine> for Receiver {
            fn loop_body(&mut self, _: &mut SpineAdapter<SilverSpine>) {}
        }

        let dir = ShmemDir::new().unwrap();
        let mut spine = Box::new(SilverSpine::new_with_base_dir(dir.path(), None));
        let mut adapter = SpineAdapter::connect_tile(&Receiver, &mut spine);
        adapter.subscribe_broadcast::<GossipMsgIn>();
        let mut incoming = TCache::producer(TCacheId::NetworkIngress, 1 << 20);
        let protobuf = TCache::producer(TCacheId::ControlGossip, 1 << 16);
        let mut handler = GossipHandler::new(
            TCacheTable::from_iter([incoming.cache_ref(), protobuf.cache_ref()]),
            TCache::producer(TCacheId::ControlProcessing, 1 << 16),
            protobuf,
            None,
            Duration::from_secs(12),
            128,
        )
        .unwrap();
        handler.open_tcaches().unwrap();
        let relay_size = handler.tx.writer.cache_ref().max_payload_len();
        handler.tx.writer.write_with(relay_size, |_| {}).unwrap();
        handler.loop_start();
        assert!(handler.tx.writer.reserve(1, false).is_none());

        // Each closed connection's final frame follows a pass of live traffic.
        let live = PeerConnectionId::new(2, 1);
        let next = PeerConnectionId::new(PEER.index(), PEER.generation() + 1);
        for (peer, count) in [(PEER, MAX_FRAMES_PER_PASS + 1), (next, MAX_FRAMES_PER_PASS)] {
            adapter.set_ingestion_time(IngestionTime::now());
            for i in 1..=count {
                let stream = v13_stream(if i == count { peer } else { live }, i as u64);
                let tcache = incoming
                    .write_with(size_of::<P2pStreamId>(), |buf| {
                        buf.copy_from_slice(stream.as_ref())
                    })
                    .unwrap();
                adapter.produce(GossipMsgIn { p2p_id: stream, tcache });
            }
            handler.on_disconnect(peer, NetworkInstant::now());
            handler.on_disconnect(peer, NetworkInstant::now());
        }
        incoming.loop_start();

        let mut spin = |handler: &mut GossipHandler| {
            let mut frames = 0;
            handler.spin(&mut adapter, None::<&mut TProducer>, &mut |event, _, _, _| {
                if matches!(
                    event,
                    SpinEvent::Event(GossipHandlerEvent::PeerEvent(
                        PeerEvent::P2pGossipExtensions { .. }
                    ))
                ) {
                    frames += 1;
                }
            });
            frames
        };
        let before_spin = Instant::now();
        assert_eq!(spin(&mut handler), MAX_FRAMES_PER_PASS);
        assert!(handler.processed_through() <= before_spin);
        assert_eq!(handler.disconnect_order.len(), 2);
        assert!(handler.disconnected.contains(&PEER));
        assert_eq!(spin(&mut handler), MAX_FRAMES_PER_PASS - 1);
        assert!(!handler.disconnected.contains(&PEER));
        assert!(handler.disconnected.contains(&next));
        assert!(handler.tx.writer.reserve(1, false).is_some());
        let before_drain = Instant::now();
        assert_eq!(spin(&mut handler), 0);
        assert!(handler.processed_through() >= before_drain);
        assert!(handler.disconnected.is_empty());
        assert_eq!(handler.extensions.streams.len(), 1);
        assert!(handler.extensions.streams.contains_key(&live));

        handler.on_disconnect(live, NetworkInstant::now());
        assert_eq!(spin(&mut handler), 0);
        assert!(handler.disconnected.is_empty());
        assert!(handler.disconnect_order.is_empty());
        assert!(handler.extensions.streams.is_empty());
    }

    #[test]
    fn unusable_frames_log_nothing_at_info() {
        struct Receiver;
        impl Tile<SilverSpine> for Receiver {
            fn loop_body(&mut self, _: &mut SpineAdapter<SilverSpine>) {}
        }

        let control_frame = |control| {
            RPC { control: MessageField::some(control), ..Default::default() }.encode_to_vec()
        };
        let iwant_frame = |id_len: usize| {
            let message_ids = (0..MAX_WANT_IDS as u32)
                .map(|i| {
                    let mut id = i.to_le_bytes().to_vec();
                    id.resize(id_len, 0);
                    id
                })
                .collect();
            control_frame(ControlMessage {
                iwant: vec![ControlIWant { message_ids, ..Default::default() }],
                ..Default::default()
            })
        };
        let invalid_grafts = control_frame(ControlMessage {
            graft: vec![
                ControlGraft { topic_id: Some(String::new()), ..Default::default() };
                (MAX_RPC_FIELDS as usize - 1) / 2
            ],
            ..Default::default()
        });
        let undecodable = vec![0x0a, 0x0a, 0x00];

        let dir = ShmemDir::new().unwrap();
        let mut spine = Box::new(SilverSpine::new_with_base_dir(dir.path(), None));
        let mut adapter = SpineAdapter::connect_tile(&Receiver, &mut spine);
        adapter.subscribe_broadcast::<GossipMsgIn>();
        let mut incoming = TCache::producer(TCacheId::NetworkIngress, 4 << 20);
        let protobuf = TCache::producer(TCacheId::ControlGossip, 1 << 16);
        let mut handler = GossipHandler::new(
            TCacheTable::from_iter([incoming.cache_ref(), protobuf.cache_ref()]),
            TCache::producer(TCacheId::ControlProcessing, 1 << 16),
            protobuf,
            None,
            Duration::from_secs(12),
            128,
        )
        .unwrap();
        handler.open_tcaches().unwrap();

        static LOGS: Mutex<Vec<u8>> = Mutex::new(Vec::new());
        let _guard =
            tracing_subscriber::fmt().with_writer(|| LOGS.make_writer()).finish().set_default();

        let stream = v13_stream(PEER, 1);
        for (name, frame, penalties) in [
            ("invalid grafts", invalid_grafts, 0),
            ("unknown ids", iwant_frame(MESSAGE_ID_LEN), 0),
            ("malformed ids", iwant_frame(MESSAGE_ID_LEN + 1), 1),
            ("undecodable", undecodable, 0),
        ] {
            let tcache = incoming
                .write_with(size_of::<P2pStreamId>() + frame.len(), |buf| {
                    let (id, body) = buf.split_at_mut(size_of::<P2pStreamId>());
                    id.copy_from_slice(stream.as_ref());
                    body.copy_from_slice(&frame);
                })
                .unwrap();
            adapter.produce(GossipMsgIn { p2p_id: stream, tcache });

            let mut invalid_controls = 0;
            handler.spin(&mut adapter, None::<&mut TProducer>, &mut |event, _, _, _| match event {
                SpinEvent::Event(GossipHandlerEvent::PeerEvent(
                    PeerEvent::P2pGossipInvalidControl { p2p_peer: PEER },
                )) => invalid_controls += 1,
                SpinEvent::Event(GossipHandlerEvent::PeerEvent(
                    PeerEvent::P2pGossipExtensions { .. },
                )) => {}
                _ => panic!("{name}: unexpected event"),
            });
            assert_eq!(invalid_controls, penalties, "{name}");

            let logs = std::mem::take(&mut *LOGS.lock().unwrap());
            let lines = logs.iter().filter(|&&byte| byte == b'\n').count();
            assert_eq!(lines, 0, "{name}");
        }
    }

    const TOPIC: GossipTopic = GossipTopic::BeaconAttestation(0);
    const WIRE: &str = "/eth2/00000000/beacon_attestation_0/ssz_snappy";

    /// A handler subscribed to `TOPIC`, fed one frame at a time.
    struct Fixture {
        handler: GossipHandler,
        adapter: SpineAdapter<SilverSpine>,
        incoming: TProducer,
        _spine: Box<SilverSpine>,
        _dir: ShmemDir,
    }

    #[derive(Debug, Default, PartialEq)]
    struct Received {
        gossip: usize,
        ihave_ids: Option<usize>,
        dont_wants: usize,
        unobserved: usize,
        invalid_frames: usize,
        invalid_controls: usize,
    }

    struct Observer;
    impl Tile<SilverSpine> for Observer {
        fn loop_body(&mut self, _: &mut SpineAdapter<SilverSpine>) {}
    }

    impl Fixture {
        /// Slots last a day, so that no allowance returns during a test.
        fn new() -> Self {
            let dir = ShmemDir::new().unwrap();
            let mut spine = Box::new(SilverSpine::new_with_base_dir(dir.path(), None));
            let mut adapter = SpineAdapter::connect_tile(&Observer, &mut spine);
            adapter.subscribe_broadcast::<GossipMsgIn>();
            let incoming = TCache::producer(TCacheId::NetworkIngress, 1 << 20);
            let protobuf = TCache::producer(TCacheId::ControlGossip, 1 << 16);
            let mut handler = GossipHandler::new(
                TCacheTable::from_iter([incoming.cache_ref(), protobuf.cache_ref()]),
                TCache::producer(TCacheId::ControlProcessing, 1 << 16),
                protobuf,
                Some(GossipDomain::new([0; 4], ForkName::Fulu)),
                Duration::from_secs(24 * 60 * 60),
                128,
            )
            .unwrap();
            handler.open_tcaches().unwrap();
            handler.set_subscriptions([(TOPIC, [0; 4])]);
            handler.set_slot(1);
            Self { handler, adapter, incoming, _spine: spine, _dir: dir }
        }

        fn receive(&mut self, peer: PeerConnectionId, frame: &[u8]) -> Received {
            let stream = P2pStreamId::new(peer, 0, StreamProtocol::GossipSub, true);
            self.incoming.loop_start();
            let tcache = self
                .incoming
                .write_with(size_of::<P2pStreamId>() + frame.len(), |buf| {
                    let (id, body) = buf.split_at_mut(size_of::<P2pStreamId>());
                    id.copy_from_slice(stream.as_ref());
                    body.copy_from_slice(frame);
                })
                .unwrap();
            self.adapter.produce(GossipMsgIn { p2p_id: stream, tcache });
            self.spin()
        }

        fn spin(&mut self) -> Received {
            let mut received = Received::default();
            self.handler.spin(&mut self.adapter, None::<&mut TProducer>, &mut |event, _, _, _| {
                match event {
                    SpinEvent::IHave { received: ids, .. } => received.ihave_ids = Some(ids),
                    SpinEvent::Event(GossipHandlerEvent::NewGossip(_)) => received.gossip += 1,
                    SpinEvent::Event(GossipHandlerEvent::PeerEvent(event)) => match event {
                        PeerEvent::P2pGossipDontWant { .. } => received.dont_wants += 1,
                        PeerEvent::P2pGossipUnobserved { .. } => received.unobserved += 1,
                        PeerEvent::P2pGossipInvalidFrame { .. } => received.invalid_frames += 1,
                        PeerEvent::P2pGossipInvalidControl { .. } => received.invalid_controls += 1,
                        PeerEvent::P2pGossipExtensions { .. } | PeerEvent::NewGossip { .. } => {}
                        _ => panic!("unexpected peer event"),
                    },
                    _ => panic!("unexpected event"),
                }
            });
            received
        }

        /// Spends a slot's fields on empty subscriptions, in turn on `peers`.
        fn exhaust(&mut self, peers: &[PeerConnectionId]) {
            let frame = [0x0a, 0x00].repeat(MAX_RPC_FIELDS as usize);
            for &peer in peers.iter().cycle().take(64) {
                assert_eq!(self.receive(peer, &frame), Received::default());
            }
        }
    }

    fn message_ids(count: usize) -> Vec<Vec<u8>> {
        (0..count).map(|i| vec![i as u8; MESSAGE_ID_LEN]).collect()
    }

    fn ihave_frame(message_ids: Vec<Vec<u8>>) -> Vec<u8> {
        let ihave = ControlIHave { topic_id: Some(WIRE.into()), message_ids, ..Default::default() };
        let control = ControlMessage { ihave: vec![ihave], ..Default::default() };
        RPC { control: control.into(), ..Default::default() }.encode_to_vec()
    }

    const OVER_ALLOWANCE: Received = Received {
        gossip: 0,
        ihave_ids: None,
        dont_wants: 0,
        unobserved: 1,
        invalid_frames: 0,
        invalid_controls: 0,
    };

    #[test]
    fn all_connections_of_a_peer_spend_one_field_allowance() {
        let mut fixture = Fixture::new();
        let [first, second, reconnected, other] =
            [1, 2, 3, 4].map(|index| PeerConnectionId::new(index, 1));
        let id = PeerId::from_protobuf_encoded(&[1]);
        fixture.handler.on_connect(first, id);
        fixture.handler.on_connect(second, id);
        fixture.handler.on_connect(other, PeerId::from_protobuf_encoded(&[2]));
        let advert = ihave_frame(message_ids(100));

        fixture.exhaust(&[first, second]);
        assert_eq!(fixture.receive(first, &advert), OVER_ALLOWANCE);
        assert_eq!(fixture.receive(second, &advert), OVER_ALLOWANCE);

        fixture.handler.on_disconnect(first, NetworkInstant::now());
        fixture.handler.on_disconnect(second, NetworkInstant::now());
        fixture.spin();
        fixture.handler.on_connect(reconnected, id);
        assert_eq!(fixture.receive(reconnected, &advert), OVER_ALLOWANCE);

        assert_eq!(fixture.receive(other, &advert).ihave_ids, Some(100));
    }

    #[test]
    fn a_peer_over_its_allowance_is_logged_once() {
        static LOGS: Mutex<Vec<u8>> = Mutex::new(Vec::new());
        let mut fixture = Fixture::new();
        fixture.exhaust(&[PEER]);
        let _guard =
            tracing_subscriber::fmt().with_writer(|| LOGS.make_writer()).finish().set_default();
        for _ in 0..10 {
            assert_eq!(fixture.receive(PEER, &ihave_frame(message_ids(100))), OVER_ALLOWANCE);
        }
        let logs = String::from_utf8(LOGS.lock().unwrap().clone()).unwrap();
        assert_eq!(logs.lines().count(), 1, "{logs}");
    }

    #[test]
    fn unusable_publishes_are_reported_once_and_spare_their_siblings() {
        let valid = Publish {
            topic: WIRE.into(),
            data: Some(snap::raw::Encoder::new().compress_vec(&[0; SINGLE_ATT_SIZE]).unwrap()),
            ..Default::default()
        };
        let signed = Publish { signature: Some(vec![1]), ..valid.clone() };
        let empty = Publish { data: None, ..valid.clone() };
        let frame = |publish| RPC { publish, ..Default::default() }.encode_to_vec();
        let mut fixture = Fixture::new();

        let invalid = Received { invalid_frames: 1, ..Default::default() };
        assert_eq!(fixture.receive(PEER, &frame(vec![empty.clone(); 100])), invalid);
        assert_eq!(fixture.receive(PEER, &frame(vec![signed.clone(); 100])), invalid);
        assert_eq!(
            fixture.receive(PEER, &frame(vec![empty.clone(), signed.clone(), valid, signed])),
            Received { gossip: 1, invalid_frames: 1, ..Default::default() }
        );
    }

    #[test]
    fn malformed_ids_are_reported_once_and_spare_their_siblings() {
        let mut message_ids = vec![vec![0; MESSAGE_ID_LEN + 1]; 100];
        message_ids.push(vec![1; MESSAGE_ID_LEN]);
        let control = ControlMessage {
            ihave: vec![ControlIHave {
                topic_id: Some(WIRE.into()),
                message_ids: message_ids.clone(),
                ..Default::default()
            }],
            iwant: vec![ControlIWant { message_ids: message_ids.clone(), ..Default::default() }],
            idontwant: vec![ControlIDontWant { message_ids, ..Default::default() }],
            ..Default::default()
        };
        let frame = RPC { control: control.into(), ..Default::default() }.encode_to_vec();
        assert_eq!(Fixture::new().receive(PEER, &frame), Received {
            ihave_ids: Some(1),
            dont_wants: 1,
            invalid_controls: 1,
            ..Default::default()
        });
    }

    #[test]
    fn payload_topics_follow_the_fork_of_the_wire_digest() {
        let fulu = GossipDomain::new([1; 4], ForkName::Fulu);
        let gloas = GossipDomain::new([2; 4], ForkName::Gloas);
        let topic = GossipTopic::ExecutionPayload;
        let mut domains = ActiveDomains::default();
        for (current, other) in [(fulu, gloas), (gloas, fulu)] {
            domains.set(current, Some(other));
            assert!(matches!(
                domains.parse(&topic.to_wire("01010101")),
                Err(Error::TopicNotInFork)
            ));
            assert_eq!(domains.parse(&topic.to_wire("02020202")).unwrap(), (topic, gloas));
        }
    }

    #[test]
    fn only_subscriptions_resolve_against_scheduled_domains() {
        let current = GossipDomain::new([1; 4], ForkName::Fulu);
        let scheduled = GossipDomain::new([2; 4], ForkName::Gloas);
        let topic = GossipTopic::BeaconBlock;
        let mut domains = ActiveDomains::new(Some(current));
        domains.scheduled.push(DomainState::new(scheduled));
        let wire = topic.to_wire("02020202");
        assert!(matches!(domains.parse(&wire), Err(Error::ParseTopicError)));
        assert_eq!(domains.parse_subscription(&wire).unwrap(), (topic, scheduled));
        assert!(domains.parse_subscription(&topic.to_wire("03030303")).is_err());

        domains.set(scheduled, None);
        domains.set(GossipDomain::new([3; 4], ForkName::Gloas), None);
        assert!(domains.parse_subscription(&wire).is_err());
    }

    #[test]
    fn delayed_publications_keep_their_fork_and_digest_domain() {
        let old = GossipDomain::new([1; 4], ForkName::Fulu);
        let incoming = TCache::producer(TCacheId::NetworkIngress, 1 << 16);
        let protobuf = TCache::producer(TCacheId::ControlGossip, 1 << 16);
        let mut output =
            Box::new(TestReader::single(protobuf.cache_ref(), "", TReadMode::Sliding).unwrap());
        let mut handler = GossipHandler::new(
            TCacheTable::from_iter([incoming.cache_ref(), protobuf.cache_ref()]),
            TCache::producer(TCacheId::ControlProcessing, 1 << 16),
            protobuf,
            Some(old),
            Duration::from_secs(12),
            128,
        )
        .unwrap();
        handler.open_tcaches().unwrap();
        let payload = GossipTopic::ExecutionPayload;
        assert!(matches!(
            handler.inject_local(payload, &[], None, BroadcastValidation::Gossip, Nanos::now()),
            Err(Error::TopicNotInFork)
        ));
        assert!(handler.publish_in_domain(payload, old, &[]).is_none());
        let topic = GossipTopic::DataColumnSidecar(3);
        for (index, current) in
            [GossipDomain::new([2; 4], ForkName::Fulu), GossipDomain::new([3; 4], ForkName::Gloas)]
                .into_iter()
                .enumerate()
        {
            handler.set_domains(current, None);
            let bytes = [index as u8; 20];
            let built = handler.publish_in_domain(topic, old, &bytes).unwrap();
            let read = output.acquire(built.protobuf);
            let mut buf = read.buffer().unwrap().0;
            let len = buffa::encoding::decode_varint(&mut buf).unwrap() as usize;
            assert_eq!(buf.len(), len);
            let rpc = RPCView::decode_view(buf).unwrap();
            let published = rpc.publish.iter().next().unwrap();
            assert_eq!(published.topic, topic.to_wire("01010101"));
            assert_eq!(built.msg_id, msg_id_valid_snappy(&topic.to_wire("01010101"), &bytes));
        }
    }

    /// One frame per connection carries every subscription; the partial
    /// options follow the mode, re-encoded when it changes.
    #[test]
    fn new_connection_gets_every_subscription_in_one_frame() {
        let incoming = TCache::producer(TCacheId::NetworkIngress, 1 << 16);
        let protobuf = TCache::producer(TCacheId::ControlGossip, 1 << 16);
        let mut output =
            Box::new(TestReader::single(protobuf.cache_ref(), "", TReadMode::Sliding).unwrap());
        let mut handler = GossipHandler::new(
            TCacheTable::from_iter([incoming.cache_ref(), protobuf.cache_ref()]),
            TCache::producer(TCacheId::ControlProcessing, 1 << 16),
            protobuf,
            None,
            Duration::from_secs(12),
            128,
        )
        .unwrap();
        handler.open_tcaches().unwrap();
        handler.set_partial_columns_mode(PartialColumnsMode::Enabled);

        let announce = PeerControl::P2pGossipAnnounceSubscriptions { p2p_connection: PEER };
        assert!(handler.tx.encode_peer_control(announce).is_none());

        let column = GossipTopic::DataColumnSidecar(3);
        handler.set_subscriptions([
            (GossipTopic::BeaconBlock, [0; 4]),
            (column, [0; 4]),
            (column, [1; 4]),
        ]);

        let Some(GossipMsgOut { peer_id: PEER, tcache, .. }) =
            handler.tx.encode_peer_control(announce)
        else {
            panic!("expected a single frame to the subscribing peer")
        };

        let read = output.acquire(tcache);
        let mut buf = read.buffer().unwrap().0;
        let len = buffa::encoding::decode_varint(&mut buf).unwrap() as usize;
        assert_eq!(buf.len(), len);
        let rpc = RPCView::decode_view(buf).unwrap();
        let subscriptions: Vec<_> = rpc
            .subscriptions
            .iter()
            .map(|sub| (sub.topic_id.unwrap_or_default().to_owned(), sub.requests_partial))
            .collect();
        assert_eq!(subscriptions, [
            (GossipTopic::BeaconBlock.to_wire("00000000"), None),
            (column.to_wire("00000000"), Some(true)),
            (column.to_wire("01010101"), Some(true)),
        ]);
    }

    /// Extensions are stream-scoped: only the first RPC counts, a
    /// replacement stream resets the capability, and a 1.2 stream can
    /// never set it.
    #[test]
    fn extension_tracker_scopes_announcements_to_streams() {
        let mut tracker = ExtensionTracker::default();
        let first = v13_stream(PEER, 4);

        assert_eq!(tracker.first_rpc(&first, || true), Some(true));
        // Repeated or late announcements on the same stream are ignored.
        assert_eq!(tracker.first_rpc(&first, || false), None);
        assert_eq!(tracker.first_rpc(&first, || true), None);

        // Replacement stream without an announcement resets to off.
        let reopened = v13_stream(PEER, 8);
        assert_eq!(tracker.first_rpc(&reopened, || false), Some(false));
        assert_eq!(tracker.first_rpc(&reopened, || true), None);

        // A renegotiated 1.2 stream cannot announce extensions.
        let downgraded = P2pStreamId::new(PEER, 12, StreamProtocol::GossipSub, true);
        assert_eq!(tracker.first_rpc(&downgraded, || true), Some(false));

        // Reusing the connection slot leaves the old stream distinct.
        assert_eq!(
            tracker.first_rpc(&v13_stream(PeerConnectionId::new(1, 3), 4), || true),
            Some(true)
        );
        assert_eq!(tracker.first_rpc(&downgraded, || true), None);
    }

    #[test]
    fn local_injection_uses_inbound_tcaches_without_precaching() {
        let incoming = TCache::producer(TCacheId::NetworkIngress, 1 << 12);

        let ssz_producer = TCache::producer(TCacheId::ControlProcessing, 1 << 12);
        let mut ssz_consumer = TestReader::single(
            ssz_producer.cache_ref(),
            "inject_local_ssz_test",
            TReadMode::Sliding,
        )
        .expect("ssz consumer");
        let protobuf_producer = TCache::producer(TCacheId::ControlGossip, 1 << 12);
        let mut protobuf_consumer = TestReader::single(
            protobuf_producer.cache_ref(),
            "inject_local_protobuf_test",
            TReadMode::Sliding,
        )
        .expect("protobuf consumer");

        let mut handler = GossipHandler::new(
            TCacheTable::from_iter([incoming.cache_ref(), protobuf_producer.cache_ref()]),
            ssz_producer,
            protobuf_producer,
            Some(GossipDomain::new([1, 2, 3, 4], silver_common::ForkName::Fulu)),
            Duration::from_secs(12),
            128,
        )
        .expect("gossip handler");
        handler.open_tcaches().unwrap();
        let topic = GossipTopic::BeaconAttestation(7);
        let ssz = [42; SINGLE_ATT_SIZE];

        let message = handler
            .inject_local(topic, &ssz, None, BroadcastValidation::Gossip, Nanos::now())
            .expect("local injection")
            .expect("new message");
        let msg_id = message.msg_hash;
        assert_eq!(message.stream_id, LOCAL_GOSSIP_STREAM_ID);
        assert_eq!(message.topic, topic);
        assert_eq!(ssz_consumer.acquire(message.ssz).buffer().unwrap().0, ssz);
        let protobuf = message.protobuf.expect("local gossip has a relay copy");
        assert!(!protobuf_consumer.acquire(protobuf).buffer().unwrap().0.is_empty());
        assert!(handler.dedup_cache.has(&msg_id));
        assert!(!handler.mcache.has(&msg_id));

        let duplicate = handler
            .inject_local(topic, &ssz, None, BroadcastValidation::Gossip, Nanos::now())
            .expect("local injection")
            .expect("duplicate message");
        assert_eq!(duplicate.msg_hash, msg_id);

        handler.mcache_insert(msg_id, topic, message.domain, protobuf);
        assert!(handler.mcache.has(&msg_id));
    }
}

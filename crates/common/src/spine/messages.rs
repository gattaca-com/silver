use std::{
    io::Write,
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use flux::{timing::Nanos, type_hash_derive::TypeHash};
use silver_beacon_state_data::{
    B256, BLSPubkey, ExecutionAddress, PayloadWithdrawals, SLOTS_PER_EPOCH, SYNC_COMMITTEE_SUBNETS,
    ShufflingId,
};

use crate::{
    CacheFrameRef, DataKind, Enr, ForkName, GossipDomain, GossipTopic, GossipTraffic, Identify,
    LOCAL_GOSSIP_STREAM_ID, MessageId, Origin, P2pStreamId, PayloadFrame, PeerConnectionId, PeerId,
    StreamProtocol, TCacheProducer, TCacheRead, TProducer,
    block_contents::BLOCK_CONTENTS_FIXED,
    column_util::columns_of,
    routes::{
        BlockRead, Cells, Columns, ControlProcessing, ControlRpc, ControlSlot, NetworkProcessing,
        PayloadRead, Persist, ProposedColumns, RpcColumns, StorageDelivery, StoredColumns,
        ValidatedCaches,
    },
    ssz_hash::HashedBody,
    ssz_view::{
        BEACON_BLOCK_FIXED, BLOCKS_BY_RANGE_REQ_SIZE, DC_BY_RANGE_REQ_MAX,
        DataColumnSidecarFuluView, DataColumnSidecarGloasView, EXECUTION_PAYLOAD_ENVELOPE_MIN,
        EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE_REQ_SIZE, EXECUTION_PAYLOAD_FIXED_GLOAS,
        ExecutionPayloadEnvelopeView, ExecutionPayloadView, GOODBYE_SIZE, METADATA_SIZE, PING_SIZE,
        SIGNED_BLS_CHANGE_SIZE, SIGNED_VOLUNTARY_EXIT_SIZE, STATUS_V1_SIZE, STATUS_V2_SIZE,
        SidecarLayout, SignedBeaconBlockView, SignedExecutionPayloadEnvelopeView, SszView,
        StatusView,
    },
    typed::{Accepts, Cache, Pin, Producer, Read, Reader},
};

/// Consumed by network tile. Gossip message indicated by `tcache` will be sent
/// to specified peer.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct GossipMsgOut {
    pub peer_id: PeerConnectionId,
    pub tcache: TCacheRead,
    pub traffic: GossipTraffic,
}

/// A gossip message this node built rather than received from the mesh, after
/// encoding. The payload may be self-built, EL-built or RPC-fetched.
#[derive(Clone, Copy, Debug)]
pub struct SelfBuiltGossip {
    pub msg_id: MessageId,
    pub domain: GossipDomain,
    pub protobuf: TCacheRead,
}

/// An advertised ID and the wire subscription needed to observe its reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GossipOffer {
    pub id: MessageId,
    pub topic: GossipTopic,
    pub digest: [u8; 4],
}

// Consumed by controller tile.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct GossipMsgIn {
    pub p2p_id: P2pStreamId,
    pub tcache: TCacheRead,
}

/// Serialized Raft message to be sent to another cluster node. Produced by
/// the control tile and consumed by the network tile.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct ClusterMsgOut {
    pub to: u64,
    pub data: TCacheRead,
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub enum ClusterIn {
    Msg(ClusterMsgIn),
    NodeUnreachable(u64),
}

/// Serialized Raft message received from another cluster node. Produced by
/// the network tile and consumed by the control tile. `from` is the node ID
/// authenticated by the cluster transport, not one decoded from `data`.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct ClusterMsgIn {
    pub from: u64,
    pub data: TCacheRead,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
#[repr(C, u8)]
pub enum BeaconApiRequest {
    /// A message a validator client asked this node to publish. `ssz` points
    /// into the `boundary_processing` tcache.
    LocalGossip {
        request_id: u64,
        topic: GossipTopic,
        ssz: TCacheRead,
        validation: BroadcastValidation,
    },
    /// A block a validator client asked this node to publish. `ssz` points
    /// into the `boundary_processing` tcache.
    PublishBlock {
        request_id: u64,
        ssz: TCacheRead,
        validation: BroadcastValidation,
        block_root: B256,
        /// The body the API hashed to check the block's signature, so Beacon
        /// State need not hash it again.
        hashed_body: Option<HashedBody>,
    },
    AggregateAttestation {
        request_id: u64,
        slot: u64,
        committee_index: u64,
        data_root: [u8; 32],
    },
    SyncCommitteeContribution {
        request_id: u64,
        slot: u64,
        subcommittee_index: u64,
        beacon_block_root: [u8; 32],
    },
    Block {
        request_id: u64,
        lookup: BlockLookup,
        with_bytes: bool,
    },
    /// Answered by `BeaconApiResponse::Block`, whose bytes are the envelope.
    StoredEnvelope {
        request_id: u64,
        lookup: BlockLookup,
    },
    BeaconCommitteeSubscriptions {
        subscriptions: TCacheRead,
    },
    /// The epoch each sync subnet is wanted until, exclusive; 0 where none is.
    SyncCommitteeSubscriptions {
        until_epochs: [u64; SYNC_COMMITTEE_SUBNETS],
    },
    ProposerPreparations {
        preparations: TCacheRead,
    },
    /// Sent when the first `payload_attributes` subscriber arrives and after
    /// the last one leaves.
    PayloadAttributesWanted(bool),
    ProduceBlock {
        request_id: u64,
        slot: u64,
        randao_reveal: [u8; 96],
        graffiti: [u8; 32],
        bid_policy: BidPolicy,
        /// Hash of the request's SSZ builder configuration, when it names
        /// builders.
        builder_config_hash: Option<B256>,
    },
    LockBlindedBlock {
        request_id: u64,
        ssz: TCacheRead,
        block_root: B256,
    },
    ExecutionPayloadEnvelope {
        request_id: u64,
        slot: u64,
        beacon_block_root: B256,
    },
    PublishPayloadEnvelope {
        request_id: u64,
        ssz: TCacheRead,
        blob_data_included: bool,
        validation: BroadcastValidation,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, TypeHash)]
#[repr(u8)]
pub enum BroadcastValidation {
    #[default]
    Gossip,
    Consensus,
    ConsensusAndEquivocation,
}

/// `produceBlockV4`'s terms for a p2p builder bid.
#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
pub struct BidPolicy {
    /// Gwei.
    pub min_bid: u64,
    /// Percent; the local build is weighted 100.
    pub builder_boost_factor: u64,
}

impl Default for BidPolicy {
    fn default() -> Self {
        Self { min_bid: 0, builder_boost_factor: 100 }
    }
}

impl BidPolicy {
    /// A zero boost asks for the local build whatever the bid is worth.
    pub fn admits(&self, value_gwei: u64) -> bool {
        self.builder_boost_factor > 0 && value_gwei >= self.min_bid
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProposerPreparation {
    pub validator_index: u64,
    pub fee_recipient: ExecutionAddress,
}

impl ProposerPreparation {
    pub const SIZE: usize = size_of::<u64>() + size_of::<ExecutionAddress>();

    pub fn encode(&self, out: &mut [u8]) {
        out[..8].copy_from_slice(&self.validator_index.to_le_bytes());
        out[8..Self::SIZE].copy_from_slice(&self.fee_recipient);
    }

    pub fn decode_all(bytes: &[u8]) -> impl Iterator<Item = Self> {
        bytes.chunks_exact(Self::SIZE).map(|record| Self {
            validator_index: u64::from_le_bytes(record[..8].try_into().expect("8 bytes")),
            fee_recipient: record[8..Self::SIZE].try_into().expect("20 bytes"),
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlotSubnets {
    pub slot: u64,
    pub attesting: u64,
    pub aggregating: u64,
}

impl SlotSubnets {
    pub const SIZE: usize = 3 * size_of::<u64>();

    pub fn encode(&self, out: &mut [u8]) {
        out[..8].copy_from_slice(&self.slot.to_le_bytes());
        out[8..16].copy_from_slice(&self.attesting.to_le_bytes());
        out[16..Self::SIZE].copy_from_slice(&self.aggregating.to_le_bytes());
    }

    pub fn decode_all(bytes: &[u8]) -> impl Iterator<Item = Self> {
        let word = |record: &[u8], at: usize| {
            u64::from_le_bytes(record[at..at + 8].try_into().expect("8 bytes"))
        };
        bytes.chunks_exact(Self::SIZE).map(move |record| Self {
            slot: word(record, 0),
            attesting: word(record, 8),
            aggregating: word(record, 16),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
#[repr(C, u8)]
pub enum BlockLookup {
    Root([u8; 32]),
    Slot(u64),
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C, u8)]
pub enum BeaconApiResponse {
    LocalGossipResponse {
        request_id: u64,
        #[type_hash(literal = "Result<(), LocalGossipFailure>")]
        response: LocalGossipResult,
        /// A block's root, when Beacon State relayed it or already had it.
        block_root: Option<[u8; 32]>,
    },
    /// `ssz` points into the `beacon_state` tcache.
    AggregateAttestation {
        request_id: u64,
        ssz: Option<TCacheRead>,
    },
    /// `ssz` points into the `beacon_state` tcache.
    SyncCommitteeContribution {
        request_id: u64,
        ssz: Option<TCacheRead>,
    },
    Block {
        request_id: u64,
        block: Option<ServedBlock>,
    },
    ProducedBlock {
        request_id: u64,
        #[type_hash(literal = "Result<ProducedBlock, ProduceBlockFailure>")]
        block: Result<ProducedBlock, ProduceBlockFailure>,
    },
    ExecutionPayloadEnvelope {
        request_id: u64,
        envelope: Option<ProducedEnvelope>,
    },
}

impl BeaconApiResponse {
    pub fn request_id(&self) -> u64 {
        match self {
            Self::LocalGossipResponse { request_id, .. } |
            Self::AggregateAttestation { request_id, .. } |
            Self::SyncCommitteeContribution { request_id, .. } |
            Self::Block { request_id, .. } |
            Self::ProducedBlock { request_id, .. } |
            Self::ExecutionPayloadEnvelope { request_id, .. } => *request_id,
        }
    }
}

/// Fulu contents splice the payload frame into `header` at `payload_at`.
/// Gloas keeps the whole beacon block in `header` and describes its optional
/// envelope separately.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct ProducedBlock {
    pub header: TCacheRead,
    /// Where the payload goes in `header`; its end when there is none.
    pub payload_at: u32,
    /// `None` for a blinded Fulu block or a Gloas block from an external
    /// builder.
    pub payload: Option<TCacheRead>,
    /// Gloas envelope's fixed SSZ part; its payload and requests are in
    /// `payload`.
    pub envelope_header: Option<[u8; EXECUTION_PAYLOAD_ENVELOPE_MIN]>,
    /// Little-endian wei.
    pub execution_payload_value: [u8; 32],
    /// Little-endian wei.
    pub consensus_block_value: [u8; 32],
    /// The `BuilderEntry` whose bid the block commits to.
    pub builder_entry: Option<u32>,
    /// A blinded body shares its full body's root.
    pub body_root: B256,
}

impl ProducedBlock {
    /// Compares `body` part by part against what `header` and `payload` read,
    /// without assembling the produced body.
    pub fn has_body(&self, header: &[u8], payload: Option<&[u8]>, body: &[u8]) -> bool {
        let Some(parts) = self.body_parts(header, payload) else { return false };
        let mut rest = body;
        for part in parts {
            let Some(after) = rest.strip_prefix(part) else { return false };
            rest = after;
        }
        rest.is_empty()
    }

    fn body_parts<'a>(&self, header: &'a [u8], payload: Option<&'a [u8]>) -> Option<[&'a [u8]; 4]> {
        let Some(payload) = payload.filter(|_| self.splices_payload()) else {
            return Some([header.get(BEACON_BLOCK_FIXED..)?, &[], &[], &[]]);
        };
        let frame = PayloadFrame::parse(payload)?;
        let (before_payload, bls_changes) = header.split_at_checked(self.payload_at as usize)?;
        let body_head = before_payload.get(BLOCK_CONTENTS_FIXED + BEACON_BLOCK_FIXED..)?;
        let tail_len = frame.commitments.len() + frame.execution_requests.len();
        Some([
            body_head,
            frame.execution_payload,
            bls_changes,
            frame.after_payload.get(..tail_len)?,
        ])
    }

    /// Only a Fulu block with its payload is framed as contents; Gloas and
    /// blinded blocks are whole in `header`.
    pub fn splices_payload(&self) -> bool {
        self.payload.is_some() && self.envelope_header.is_none()
    }
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct ProducedEnvelope {
    pub header: [u8; EXECUTION_PAYLOAD_ENVELOPE_MIN],
    /// Payload frame in the engine cache; includes requests, proofs and blobs.
    pub payload: TCacheRead,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ProduceBlockFailure {
    SlotNotProposable,
    InvalidRandaoReveal,
    NoFeeRecipient,
    PayloadUnavailable,
    Invalid,
    Internal,
}

/// `ssz` points into the `outgoing_rpc` tcache.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct ServedBlock {
    pub slot: u64,
    pub root: [u8; 32],
    pub finalized: bool,
    pub canonical: bool,
    pub ssz: Option<TCacheRead>,
}

pub type LocalGossipResult = Result<(), LocalGossipFailure>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum LocalGossipFailure {
    NotSynced,
    BeforeStartupFloor,
    TooOld,
    Future,
    ConflictingAttestation,
    SurroundVote,
    ConflictingProposal,
    TimedOut,
    LockPending,
    Invalid,
    Unverifiable,
    Internal,
}

/// Wall-clock rejection window. The peer key follows same-slot reconnects.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct GossipRejection {
    pub peer: PeerConnectionId,
    pub slot: u64,
}

/// Decoded network or local message for Beacon State or Columns. Each
/// topic queue carries independent SSZ and relay reclamation floors.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct NewGossipMsg {
    /// Stable admission key across this peer's connections for the slot.
    /// Always route replies using `stream_id`, which names the actual
    /// connection.
    pub gossip_peer: PeerConnectionId,
    pub stream_id: P2pStreamId,
    pub topic: GossipTopic,
    /// Originating fork domain: fixed at receipt, never rewritten.
    pub domain: GossipDomain,
    pub ssz_cache: SszCache,
    /// What a local block must pass before it is relayed; anything else is
    /// relayed once it passes gossip validation.
    pub validation: BroadcastValidation,
    pub msg_hash: MessageId,
    pub recv_ts: Nanos,
    /// Decompressed message SSZ
    pub ssz: TCacheRead,
    /// Protobuf-wrapped Snappy payload, either retained from network ingress
    /// or constructed for a local message.
    /// The validator pins this frame and forwards a fresh read on approval.
    /// `None` when the relay cache was full at receipt: the message is still
    /// processed here, but not relayed.
    pub protobuf: Option<TCacheRead>,
}

impl NewGossipMsg {
    /// A local block or attestation takes a slashing-protection lock, so the
    /// API verifies its signature first.
    pub fn is_api_verified(&self) -> bool {
        self.stream_id == LOCAL_GOSSIP_STREAM_ID &&
            matches!(self.topic, GossipTopic::BeaconBlock | GossipTopic::BeaconAttestation(_))
    }
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[allow(clippy::large_enum_variant)]
#[repr(C)]
pub enum RpcRequest<C: flux::type_hash::TypeHash = ControlRpc> {
    StatusV1([u8; STATUS_V1_SIZE]),
    StatusV2([u8; STATUS_V2_SIZE]),
    Ping([u8; PING_SIZE]),
    Goodbye([u8; GOODBYE_SIZE]),
    MetaData,
    BlocksByRange([u8; BLOCKS_BY_RANGE_REQ_SIZE]),
    BlockByRoot(Read<C>),
    DataColumnsByRange { ssz: [u8; DC_BY_RANGE_REQ_MAX], len: usize },
    DataColumnsByRoot(Read<C>),
    ExecutionPayloadEnvelopesByRange([u8; EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE_REQ_SIZE]),
    ExecutionPayloadEnvelopesByRoot(Read<C>),
}

impl<C: flux::type_hash::TypeHash + Cache> RpcRequest<C> {
    pub fn protocol(&self) -> StreamProtocol {
        match self {
            RpcRequest::StatusV1(_) => StreamProtocol::StatusV1,
            RpcRequest::StatusV2(_) => StreamProtocol::StatusV2,
            RpcRequest::Ping(_) => StreamProtocol::Ping,
            RpcRequest::Goodbye(_) => StreamProtocol::Goodbye,
            RpcRequest::MetaData => StreamProtocol::Metadata,
            RpcRequest::BlocksByRange(_) => StreamProtocol::BeaconBlocksByRange,
            RpcRequest::BlockByRoot { .. } => StreamProtocol::BeaconBlocksByRoot,
            RpcRequest::DataColumnsByRange { .. } => StreamProtocol::DataColumnSidecarsByRange,
            RpcRequest::DataColumnsByRoot { .. } => StreamProtocol::DataColumnSidecarsByRoot,
            RpcRequest::ExecutionPayloadEnvelopesByRange(_) => {
                StreamProtocol::ExecutionPayloadEnvelopesByRange
            }
            RpcRequest::ExecutionPayloadEnvelopesByRoot { .. } => {
                StreamProtocol::ExecutionPayloadEnvelopesByRoot
            }
        }
    }

    pub fn blocks_by_range(start_slot: u64, count: u64) -> Self {
        let mut ssz = [0u8; BLOCKS_BY_RANGE_REQ_SIZE];
        ssz[0..8].copy_from_slice(&start_slot.to_le_bytes());
        ssz[8..16].copy_from_slice(&count.to_le_bytes());
        // `step` is deprecated in the spec and every range we ask for is dense.
        ssz[16..24].copy_from_slice(&1u64.to_le_bytes());
        Self::BlocksByRange(ssz)
    }

    pub fn envelopes_by_range(start_slot: u64, count: u64) -> Self {
        let mut ssz = [0u8; EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE_REQ_SIZE];
        ssz[..8].copy_from_slice(&start_slot.to_le_bytes());
        ssz[8..16].copy_from_slice(&count.to_le_bytes());
        Self::ExecutionPayloadEnvelopesByRange(ssz)
    }

    /// `start_slot | count | offset(=20) | column indices (u64 LE each)`,
    /// expanding the custody bitmask to the indices it names.
    pub fn data_columns_by_range(start_slot: u64, count: u64, columns: u128) -> Self {
        let mut ssz = [0u8; DC_BY_RANGE_REQ_MAX];
        ssz[0..8].copy_from_slice(&start_slot.to_le_bytes());
        ssz[8..16].copy_from_slice(&count.to_le_bytes());
        ssz[16..20].copy_from_slice(&20u32.to_le_bytes());
        let mut len = 20;
        for column in columns_of(columns) {
            ssz[len..len + 8].copy_from_slice(&column.to_le_bytes());
            len += 8;
        }
        Self::DataColumnsByRange { ssz, len }
    }

    /// A `List[Root, N]` of one root — the only shape we ask for.
    pub fn by_root(producer: &mut TProducer, root: &[u8; 32]) -> Result<Read<C>, std::io::Error> {
        let Some(mut reservation) = producer.reserve(32, true) else {
            return Err(std::io::ErrorKind::StorageFull.into());
        };
        reservation.write_all(root)?;
        reservation.flush()?;
        Ok(Read::produced(reservation.read()))
    }

    /// A `List[DataColumnsByRootIdentifier, N]` of one entry: `N x 4B` list
    /// offsets (so `offset[0] / 4` is the length), then the 32B block root, the
    /// 4B inner-list offset (always 36), and one 8B index per column.
    pub fn data_columns_by_root(
        producer: &mut TProducer,
        root: &[u8; 32],
        columns: u128,
    ) -> Result<Read<C>, std::io::Error> {
        let length = 4 + 32 + 4 + 8 * columns.count_ones() as usize;
        let Some(mut reservation) = producer.reserve(length, true) else {
            return Err(std::io::ErrorKind::StorageFull.into());
        };
        reservation.write_all(&4u32.to_le_bytes())?;
        reservation.write_all(root)?;
        reservation.write_all(&36u32.to_le_bytes())?;
        for column in columns_of(columns) {
            reservation.write_all(&column.to_le_bytes())?;
        }
        reservation.flush()?;
        Ok(Read::produced(reservation.read()))
    }
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct RpcRequestInbound {
    pub stream_id: P2pStreamId,
    pub request: RpcRequest<NetworkProcessing>,
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct RpcRequestOutbound {
    pub application_id: u64,
    pub peer: PeerConnectionId,
    pub request: RpcRequest,
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub enum RpcResponse<
    Body: flux::type_hash::TypeHash = Read<NetworkProcessing>,
    Column: flux::type_hash::TypeHash = Read<RpcColumns>,
> {
    StatusV1([u8; STATUS_V1_SIZE]),
    StatusV2([u8; STATUS_V2_SIZE]),
    Ping([u8; PING_SIZE]),
    MetaData([u8; METADATA_SIZE]),
    BeaconBlock {
        fork_digest: [u8; 4],
        ssz: Body,
    },
    DataColumnSidecar {
        fork_digest: [u8; 4],
        ssz: Column,
    },
    ExecutionPayloadEnvelope {
        fork_digest: [u8; 4],
        ssz: Body,
    },
    Error {
        error: u8,
        msg: [u8; 256],
        len: usize,
    },
    /// Indicates that a multi-part response is complete / stream is closed.
    /// Produced following `BeaconBlock`s or `DataColumnSidecar`s unless an
    /// `Error` is produced first.
    Complete,
}

/// Inbound sidecars have their own ring. All served chunks share Storage's
/// ring.
pub type InboundResponse = RpcResponse<Read<NetworkProcessing>, Read<RpcColumns>>;
pub type OutboundResponse = RpcResponse<Read<StorageDelivery>, Read<StorageDelivery>>;

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct RpcResponseInbound {
    pub application_id: u64,
    pub stream_id: P2pStreamId,
    /// Set only for by-range requests. Column counts do not multiply the slot
    /// span.
    pub requested_range: Option<SlotRange>,
    pub response: InboundResponse,
}

impl RpcResponseInbound {
    /// Only the owning tile reports a bad chunk. A second reader of the same
    /// broadcast (live blocks also go to Columns) must drop it silently.
    pub fn acquire<C, R>(
        &self,
        ssz: Read<C>,
        reader: &mut Reader<R>,
        report: impl FnOnce(PeerEvent),
    ) -> Option<Pin<C, R>>
    where
        R: Accepts<C, Producer>,
    {
        let pin = reader.acquire(ssz);
        if let Some(range) = self.requested_range &&
            let Ok((bytes, _)) = pin.buffer() &&
            let Some(slot) = self.chunk_slot(bytes) &&
            !range.contains(slot)
        {
            silver_log::warn!(stream_id = ?self.stream_id, slot, ?range, "rpc chunk outside the requested range");
            report(PeerEvent::RpcMisbehaviour {
                p2p_peer: self.stream_id.peer(),
                severity: RpcSeverity::LowTolerance,
                offence: RpcOffence::OutsideRange { request_id: self.application_id },
            });
            return None;
        }
        Some(pin)
    }

    // Leave malformed SSZ to the consumer's normal validation.
    fn chunk_slot(&self, bytes: &[u8]) -> Option<u64> {
        match self.response {
            RpcResponse::BeaconBlock { .. } => {
                SignedBeaconBlockView::check_size(bytes).then(|| SignedBeaconBlockView::slot(bytes))
            }
            RpcResponse::DataColumnSidecar { .. } => Some(match SidecarLayout::of(bytes)? {
                SidecarLayout::Fulu => DataColumnSidecarFuluView::slot(bytes),
                SidecarLayout::Gloas => DataColumnSidecarGloasView::slot(bytes),
            }),
            RpcResponse::ExecutionPayloadEnvelope { .. } => {
                if !SignedExecutionPayloadEnvelopeView::check_size(bytes) {
                    return None;
                }
                let message = SignedExecutionPayloadEnvelopeView::message(bytes);
                if !ExecutionPayloadEnvelopeView::check_size(message) {
                    return None;
                }
                let payload = ExecutionPayloadEnvelopeView::payload(message);
                (payload.len() >= EXECUTION_PAYLOAD_FIXED_GLOAS)
                    .then(|| ExecutionPayloadView::slot_number(payload))
            }
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
#[repr(C)]
pub struct SlotRange {
    pub start: u64,
    pub count: u64,
}

impl SlotRange {
    pub fn contains(&self, slot: u64) -> bool {
        slot.checked_sub(self.start).is_some_and(|ahead| ahead < self.count)
    }
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct RpcResponseOutbound {
    pub stream_id: P2pStreamId,
    pub response: OutboundResponse,
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
#[allow(clippy::large_enum_variant)]
pub enum RpcInbound {
    Request(RpcRequestInbound),
    Response(RpcResponseInbound),
    /// Follows the last request on this connection so serving work can be
    /// cancelled in order.
    ConnectionClosed(PeerConnectionId),
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
#[allow(clippy::large_enum_variant)]
pub enum RpcOutbound {
    Request(RpcRequestOutbound),
    Response(RpcResponseOutbound),
}

impl RpcOutbound {
    pub fn peer_id(&self) -> PeerConnectionId {
        match self {
            RpcOutbound::Request(req) => req.peer,
            RpcOutbound::Response(rsp) => rsp.stream_id.peer(),
        }
    }

    pub fn protocol(&self) -> StreamProtocol {
        match self {
            RpcOutbound::Request(req) => req.request.protocol(),
            RpcOutbound::Response(rsp) => rsp.stream_id.protocol(),
        }
    }
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C, u8)]
#[allow(clippy::large_enum_variant)]
pub enum PeerEvent {
    /// Peer_id_full contains the secp256k1 pubkey and can be used to derive
    /// discovery id
    P2pNewConnection {
        p2p_peer_id: PeerConnectionId,
        peer_id_full: PeerId,
        ip: IpBytes,
        port: u16,
        local_dial: bool,
    },
    P2pDisconnect {
        p2p_peer: PeerConnectionId,
        peer_id: PeerId,
    },
    /// Gossipsub 1.3 extensions announcement received from the peer.
    P2pGossipExtensions {
        p2p_peer: PeerConnectionId,
        partial_messages: bool,
    },
    /// Partial-column capability flags from a data-column subscription.
    /// `supports_sending` already applies the registry implication
    /// (requestsPartial implies sending support).
    P2pGossipPartialCaps {
        p2p_peer: PeerConnectionId,
        digest: [u8; 4],
        subnet: u64,
        requests: bool,
        supports_sending: bool,
    },
    P2pCannotCreateStream {
        p2p_peer: PeerConnectionId,
        protocol: StreamProtocol,
        /// Response targeted a stream already closed/reset, as opposed to
        /// stream-credit exhaustion opening a new request stream.
        stream_gone: bool,
    },
    P2pStreamClosed {
        stream_id: P2pStreamId,
        application_id: Option<u64>,
    },
    P2pRpcCancelled {
        peer: PeerConnectionId,
        protocol: StreamProtocol,
        application_id: u64,
    },
    /// Storage tile finished (or aborted) serving an inbound RPC request;
    /// the PM logs it with peer identity.
    RpcServeOutcome {
        p2p_peer: PeerConnectionId,
        protocol: StreamProtocol,
        units_total: u32,
        units_sent: u32,
        /// Terminated with ResourceUnavailable on a missing unit rather than
        /// draining to `Complete`.
        missing: bool,
        first_chunk_ms: u64,
        elapsed_ms: u64,
    },
    /// The gossip to a peer fell behind (`high`): its oldest message has
    /// waited `wait_ms` to be taken by the transport, `bytes` queued. Or it
    /// caught up `drain_ms` later, `bytes` the most queued meanwhile. The
    /// transport takes no more than the path's congestion window, so what
    /// waits here is what the path is behind by.
    P2pGossipBacklog {
        p2p_peer: PeerConnectionId,
        high: bool,
        bytes: u32,
        wait_ms: u32,
        drain_ms: u32,
    },
    /// QUIC accepted the full IWANT frame. The sequence identifies its
    /// ControlGossip reservation even after the frame itself is gone.
    P2pIWantWritten {
        p2p_peer: PeerConnectionId,
        seq: u64,
    },
    /// Local pressure blocked a delivery before its message ID was known.
    P2pGossipUnobserved {
        p2p_peer: PeerConnectionId,
    },
    /// A send was rejected or an older queued message was evicted.
    /// This event owns send-failure accounting; stream errors are diagnostics.
    P2pOutboundMessageDropped {
        p2p_peer: PeerConnectionId,
        protocol: StreamProtocol,
        msg: P2pSend,
    },
    P2pGossipTopicSubscribe {
        p2p_peer: PeerConnectionId,
        topic: GossipTopic,
        digest: [u8; 4],
    },
    P2pGossipTopicUnsubscribe {
        p2p_peer: PeerConnectionId,
        topic: GossipTopic,
        digest: [u8; 4],
    },
    P2pGossipTopicGraft {
        p2p_peer: PeerConnectionId,
        topic: GossipTopic,
        digest: [u8; 4],
    },
    P2pGossipTopicPrune {
        p2p_peer: PeerConnectionId,
        topic: GossipTopic,
        digest: [u8; 4],
        backoff_seconds: Option<u64>,
    },
    P2pGossipWant {
        p2p_peer: PeerConnectionId,
        hash: MessageId,
        tcache: TCacheRead,
        traffic: GossipTraffic,
    },
    P2pGossipDontWant {
        p2p_peer: PeerConnectionId,
        hash: MessageId,
    },
    GossipDuplicate {
        p2p_peer: PeerConnectionId,
        topic: GossipTopic,
        hash: MessageId,
        recv_ts: Nanos,
    },
    P2pGossipInvalidMsg {
        p2p_peer: PeerConnectionId,
        /// Validation rejection (peer key, wall slot). Wire errors only score.
        rejection: Option<GossipRejection>,
        topic: GossipTopic,
        hash: MessageId,
    },
    /// Ignored for a slot outside the topic's propagation window.
    P2pGossipOutOfRange {
        p2p_peer: PeerConnectionId,
        topic: GossipTopic,
    },
    ColumnVerdict {
        p2p_peer: PeerConnectionId,
        block_root: [u8; 32],
        column: u64,
        recv_ts: Nanos,
        accepted: bool,
    },
    /// A by-range stream brought a custody column the node did not hold.
    ColumnRangeAnswered {
        stream_id: P2pStreamId,
    },
    P2pGossipInvalidControl {
        p2p_peer: PeerConnectionId,
    },
    P2pGossipInvalidFrame {
        p2p_peer: PeerConnectionId,
    },
    DiscNodeFound {
        enr: Enr,
        #[type_hash(literal = "Option<SocketAddr>")]
        dial_addr: Option<SocketAddr>,
    },
    DiscNodeReload {
        enr: Enr,
    },
    DiscExternalAddress {
        #[type_hash(literal = "SocketAddr")]
        address: SocketAddr,
        seq: u64,
    },
    LocalEnr {
        enr: Enr,
    },
    /// A fully-validated inbound gossip message arrived (post-dedup). Carries
    /// the sending peer, topic, msg id (for promise/score accounting) and,
    /// above the IDONTWANT size threshold, a pre-encoded IDONTWANT protobuf
    /// frame the peer manager can fan out to mesh peers without re-encoding
    /// per target.
    NewGossip {
        p2p_peer: PeerConnectionId,
        topic: GossipTopic,
        msg_hash: MessageId,
        recv_ts: Nanos,
        idontwant: Option<TCacheRead>,
    },
    /// Compression tile has prepared a batched IHAVE frame for `topic`.
    /// Peer manager fans it out to non-mesh subscribers with acceptable score.
    OutboundIHave {
        topic: GossipTopic,
        digest: [u8; 4],
        msg_count: usize,
        protobuf: TCacheRead,
    },
    /// Emitted in order to trigger sending of a gossip message.
    /// Peer manager will generate select peers to send to.
    SendGossip {
        originator_stream_id: P2pStreamId,
        topic: GossipTopic,
        /// Originating fork domain, carried from `NewGossipMsg`.
        domain: GossipDomain,
        ssz_cache: SszCache,
        msg_hash: MessageId,
        recv_ts: Nanos,
        protobuf: TCacheRead,
        /// Handle to the relayed object's decompressed SSZ bytes.
        ssz: TCacheRead,
    },
    /// Misbehaviour observed on the RPC (req/resp) sub-protocol. The peer
    /// manager translates `severity` into a P5 application-score delta;
    /// `Fatal` is calibrated to push the peer below `graylist_threshold`
    /// outright so the next `tick` evicts them.
    RpcMisbehaviour {
        p2p_peer: PeerConnectionId,
        severity: RpcSeverity,
        offence: RpcOffence,
    },
    /// Peer status received over RPC
    P2pPeerStatus {
        p2p_peer: PeerConnectionId,
        status_ssz: PeerStatus,
    },
    /// Peer metadata recevied over RPC
    P2pPeerMetadata {
        p2p_peer: PeerConnectionId,
        metadata_ssz: [u8; METADATA_SIZE],
    },
    /// Goodbye received from peer
    P2pPeerGoodbye {
        p2p_peer: PeerConnectionId,
        status: u64,
    },
    /// Peer identity information.
    P2pPeerIdentity {
        p2p_peer: PeerConnectionId,
        /// Identify information.
        identify: Identify,
    },
    /// The earliest slot we can serve history from, for our own `Status`.
    EarliestSlot(u64),
}

pub const PREFILL_SLOTS: u64 = 32;

/// What storage already holds across one 32-slot range of finalized history,
/// so the sync engine seeds its window with it rather than re-fetching what is
/// already on disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
#[repr(C)]
pub struct Prefill {
    pub start: u64,
    pub have_block: u32,
    /// Proven empty by a parent-root skip.
    pub known_empty: u32,
    /// The whole custody set is on disk, or the slot is below the column
    /// retention floor where none was kept.
    pub columns_covered: u32,
    /// Set below the gloas fork, where no envelope was ever produced.
    pub envelopes: u32,
    /// Custody columns missing anywhere in the range, for the request mask.
    pub columns_missing: u128,
    /// The block the chain links to next. It lies below `start` when no block
    /// fills the range, so only a by-root request reaches it.
    pub wanted_parent: [u8; 32],
}

/// Width of the live sync window. Holders of data waiting on a fetched
/// block size for this many slots above the tail.
pub const SYNC_FETCH_CEILING: u64 = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
#[repr(C, u8)]
pub enum SyncNeed {
    Persisted {
        kind: DataKind,
        slot: u64,
        /// Every column owed for `slot` is on disk.
        columns_covered: bool,
        /// A block's parent, proving the slots between the two empty. Missing
        /// when we do not hold the parent.
        parent_slot: Option<u64>,
    },
    /// The range backfill is working on.
    BackfillPrefill(Prefill),
    /// Lost bytes or outstanding custody for a verified block.
    Missing {
        root: [u8; 32],
        slot: u64,
        kind: DataKind,
        columns: u128,
        origin: Origin,
    },
    Arrived {
        root: [u8; 32],
        slot: u64,
        kind: DataKind,
    },
    /// Stored, but waiting on another block before it can be processed.
    /// `columns` is every column received for `root` so far, 0 for an
    /// envelope.
    Waiting {
        root: [u8; 32],
        slot: u64,
        kind: DataKind,
        columns: u128,
    },
    /// Unconfirmed demand. The referring slot may be later than the block.
    Lookup {
        root: [u8; 32],
        slot: u64,
        kind: DataKind,
        columns: u128,
    },
    /// A parked child needs its parent or the parent's envelope.
    /// `None` releases the last wait on this queue, in order with the request.
    Dependency {
        root: [u8; 32],
        slot: Option<u64>,
        kind: DataKind,
    },
}

impl SyncNeed {
    pub fn lookup_block(root: [u8; 32], slot: u64) -> Self {
        Self::Lookup { root, slot, kind: DataKind::Block, columns: 0 }
    }

    /// Ordered with subsequent losses and requests for the next parent.
    pub fn block_arrived(root: [u8; 32], slot: u64) -> Self {
        Self::Arrived { root, slot, kind: DataKind::Block }
    }

    pub fn missing_block(root: [u8; 32], slot: u64) -> Self {
        Self::live_missing(DataKind::Block, root, slot, 0)
    }

    pub fn missing_envelope(root: [u8; 32], slot: u64) -> Self {
        Self::live_missing(DataKind::Envelope, root, slot, 0)
    }

    pub fn envelope_arrived(root: [u8; 32], slot: u64) -> Self {
        Self::Arrived { root, slot, kind: DataKind::Envelope }
    }

    pub fn envelope_waiting(root: [u8; 32], slot: u64) -> Self {
        Self::Waiting { root, slot, kind: DataKind::Envelope, columns: 0 }
    }

    pub fn columns_waiting(root: [u8; 32], slot: u64, columns: u128) -> Self {
        Self::Waiting { root, slot, kind: DataKind::Columns, columns }
    }

    pub fn missing_columns(root: [u8; 32], slot: u64, columns: u128) -> Self {
        Self::live_missing(DataKind::Columns, root, slot, columns)
    }

    pub fn missing_column(root: [u8; 32], slot: u64, column: u64) -> Self {
        Self::missing_columns(root, slot, 1u128 << column)
    }

    fn live_missing(kind: DataKind, root: [u8; 32], slot: u64, columns: u128) -> Self {
        Self::Missing { root, slot, kind, columns, origin: Origin::Live }
    }
}

/// Sync target chosen by Control.
#[derive(Clone, Copy, PartialEq, Eq, Hash, TypeHash)]
#[repr(C, u8)]
pub enum SyncUpdate {
    /// Chase a specific finalized checkpoint. Pinned until reached or
    /// rejected.
    SyncingFinalized {
        target_epoch: u64,
        target_root: [u8; 32],
    },
    /// Sync to a peer's head block.
    SyncingHead {
        head_root: [u8; 32],
        head_slot: u64,
    },
    Following,
    /// Not synced, without a selected sync target.
    Stalled,
}

impl Default for SyncUpdate {
    fn default() -> Self {
        Self::SyncingHead { head_root: [0; 32], head_slot: 0 }
    }
}

impl SyncUpdate {
    pub fn is_following(self) -> bool {
        matches!(self, SyncUpdate::Following)
    }

    /// A head or finalized checkpoint is selected for syncing.
    /// `Following` and `Stalled` both allow gossip imports.
    pub fn is_syncing(self) -> bool {
        matches!(self, Self::SyncingFinalized { .. } | Self::SyncingHead { .. })
    }

    pub fn data_availability_floor(self, local_finalized_slot: u64) -> u64 {
        let settled_by_target = match self {
            Self::SyncingFinalized { target_epoch, .. } => {
                target_epoch.saturating_mul(SLOTS_PER_EPOCH)
            }
            Self::SyncingHead { .. } | Self::Following | Self::Stalled => 0,
        };
        local_finalized_slot.max(settled_by_target)
    }

    pub fn target_slot(self) -> Option<u64> {
        match self {
            Self::SyncingFinalized { target_epoch, .. } => {
                Some(target_epoch.saturating_mul(SLOTS_PER_EPOCH))
            }
            Self::SyncingHead { head_slot, .. } => Some(head_slot),
            Self::Following | Self::Stalled => None,
        }
    }

    pub fn target_root(self) -> Option<B256> {
        match self {
            Self::SyncingFinalized { target_root, .. } => Some(target_root),
            Self::SyncingHead { head_root, .. } => Some(head_root),
            Self::Following | Self::Stalled => None,
        }
    }

    pub fn end_slot(self) -> u64 {
        const EPOCHS_TO_FINALIZE: u64 = 2;
        match self {
            Self::SyncingFinalized { target_epoch, .. } => {
                target_epoch.saturating_add(EPOCHS_TO_FINALIZE).saturating_mul(SLOTS_PER_EPOCH)
            }
            Self::SyncingHead { head_slot, .. } => head_slot,
            Self::Following | Self::Stalled => 0,
        }
    }

    pub fn is_served_by(&self, peer_status: &[u8]) -> bool {
        match self {
            Self::Following | Self::Stalled => true,
            Self::SyncingFinalized { target_epoch, .. } => {
                *target_epoch <= StatusView::finalized_epoch(peer_status)
            }
            Self::SyncingHead { head_slot, .. } => *head_slot <= StatusView::head_slot(peer_status),
        }
    }
}

impl core::fmt::Debug for SyncUpdate {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        use crate::util::hex32;
        match self {
            Self::SyncingFinalized { target_epoch, target_root } => f
                .debug_struct("SyncingFinalized")
                .field("target_epoch", target_epoch)
                .field("target_root", &format_args!("0x{}", hex32(target_root)))
                .finish(),
            Self::SyncingHead { head_root, head_slot } => f
                .debug_struct("SyncingHead")
                .field("head_slot", head_slot)
                .field("head_root", &format_args!("0x{}", hex32(head_root)))
                .finish(),
            Self::Following => f.write_str("Following"),
            Self::Stalled => f.write_str("Stalled"),
        }
    }
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C, u8)]
pub enum PeerStatus {
    V1([u8; STATUS_V1_SIZE]),
    V2([u8; STATUS_V2_SIZE]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
#[repr(u8)]
pub enum RpcOffence {
    ChunkFraming,
    ErrorResponse,
    OversizedBlock,
    InvalidBlock,
    OutsideRange { request_id: u64 },
    InvalidColumn,
    KzgProof,
    InvalidBackfillColumn,
    InboundStreamRateLimit,
    InboundGossipRateLimit,
    GossipBodySlow,
    GossipPublishSpam,
}

impl RpcOffence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ChunkFraming => "rpc chunk/framing violation",
            Self::ErrorResponse => "rpc error response",
            Self::OversizedBlock => "oversized rpc block",
            Self::InvalidBlock => "invalid rpc block",
            Self::OutsideRange { .. } => "rpc chunk outside the requested range",
            Self::InvalidColumn => "invalid data column",
            Self::KzgProof => "data column kzg proof failed",
            Self::InvalidBackfillColumn => "invalid backfill data column",
            Self::InboundStreamRateLimit => "inbound stream rate limit exceeded",
            Self::InboundGossipRateLimit => "inbound gossip rate limit exceeded",
            Self::GossipBodySlow => "inbound gossip body behind its minimum rate",
            Self::GossipPublishSpam => "gossip publish budget exceeded",
        }
    }
}

/// Severity levels for RPC misbehaviour reports. Mirrors lighthouse's
/// `PeerAction` taxonomy. Mapping to score deltas lives in the peer manager.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(u8)]
pub enum RpcSeverity {
    /// Cryptographic violation (bad signature on a chunk), fork-digest
    /// mismatch on Status, or response root mismatch with the request.
    Fatal,
    /// Invalid SSZ, malformed RPC chunk envelope, chunk-count overflow.
    LowTolerance,
    /// Stream timeout, slow response, missing-but-not-malicious chunks.
    MidTolerance,
    /// Soft signal — single dropped message, transient stream issue.
    HighTolerance,
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C, u8)]
#[allow(clippy::large_enum_variant)]
pub enum P2pSend {
    Gossip(GossipMsgOut),
    SegmentedGossip {
        peer_id: PeerConnectionId,
        frame: CacheFrameRef,
        traffic: GossipTraffic,
        /// Count cells when Network finishes writing a partial response.
        /// None for generic frames and best-effort availability withdrawals.
        partial_cells: Option<u8>,
    },
    Identify(PeerConnectionId),
    Rpc(RpcOutbound),
    CancelRpc {
        peer: PeerConnectionId,
        protocol: StreamProtocol,
        application_id: u64,
    },
}

impl P2pSend {
    pub fn peer_id(&self) -> PeerConnectionId {
        match self {
            P2pSend::Gossip(gossip_msg_out) => gossip_msg_out.peer_id,
            P2pSend::SegmentedGossip { peer_id, .. } => *peer_id,
            P2pSend::Identify(peer) => *peer,
            P2pSend::Rpc(rpc_outbound) => rpc_outbound.peer_id(),
            P2pSend::CancelRpc { peer, .. } => *peer,
        }
    }

    pub fn protocol(&self) -> StreamProtocol {
        match self {
            P2pSend::Gossip(_) | P2pSend::SegmentedGossip { .. } => StreamProtocol::GossipSub,
            P2pSend::Identify(_) => StreamProtocol::Identity,
            P2pSend::Rpc(rpc_outbound) => rpc_outbound.protocol(),
            P2pSend::CancelRpc { protocol, .. } => *protocol,
        }
    }
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C, u8)]
// `PersistPeer { enr }` carries the full ~200B `Enr` while most variants fit
// in ~60B. Boxing would break `Copy` (used widely in this enum's hot path) for
// the sake of one cold-path variant — the spine already pays the larger
// variant's footprint per slot, so we accept the disparity.
#[allow(clippy::large_enum_variant)]
pub enum PeerControl {
    Ban {
        p2p: PeerId,
    },
    BanIp {
        #[type_hash(literal = "IpAddr")]
        ip: IpAddr,
    },
    DiscoverNodes,
    /// Restore a locally persisted peer for dialing, without a discv5 probe.
    RestorePeer {
        enr: Enr,
    },
    UpdateEnrForkId {
        epoch: u64,
        enr_fork_id: [u8; 16],
    },
    UpdateEnrAttnets {
        attnets: [u8; 8],
    },
    UpdateEnrSyncnets {
        syncnets: u8,
    },
    UpdateEnrCgc {
        custody_group_count: u64,
    },
    P2pGossipSubscribe {
        p2p: PeerId,
        p2p_connection: PeerConnectionId,
        topic: GossipTopic,
        /// Fork domain digest this subscription targets.
        digest: [u8; 4],
    },
    /// Every subscription of ours, in one frame, to a new connection.
    P2pGossipAnnounceSubscriptions {
        p2p_connection: PeerConnectionId,
    },
    P2pGossipUnsubscribe {
        p2p: PeerId,
        p2p_connection: PeerConnectionId,
        topic: GossipTopic,
        digest: [u8; 4],
    },
    P2pGossipGraft {
        p2p: PeerId,
        p2p_connection: PeerConnectionId,
        topic: GossipTopic,
        digest: [u8; 4],
    },
    P2pGossipPrune {
        p2p: PeerId,
        p2p_connection: PeerConnectionId,
        topic: GossipTopic,
        digest: [u8; 4],
        /// How long we will refuse a re-GRAFT on this topic, advertised so
        /// the remote's own default doesn't diverge from what we enforce.
        /// `None` on unsubscribe, where we record no backoff.
        backoff_seconds: Option<u64>,
    },
    /// Open a libp2p connection to `p2p` at `addr`. Emitted by the peer
    /// manager when capacity allows. The network tile dedupes against
    /// in-flight dials and existing connections.
    P2pDial {
        p2p: PeerId,
        #[type_hash(literal = "SocketAddr")]
        addr: SocketAddr,
    },
    /// The slashing-protection cluster's replicated address of `node_id`,
    /// new or changed.
    ClusterMember {
        node_id: u64,
        peer_id: PeerId,
        #[type_hash(literal = "SocketAddr")]
        addr: SocketAddr,
    },
    ClusterMemberRemoved {
        node_id: u64,
    },
    TrustedPeerIp {
        peer_id: PeerId,
        #[type_hash(literal = "IpAddr")]
        ip: IpAddr,
    },
    P2pSend(P2pSend),
    P2pDataColumnsRequest {
        app_id: u64,
        peer: PeerConnectionId,
        block_root: [u8; 32],
        columns: u128,
    },
    P2pBlockByRootRequest {
        app_id: u64,
        peer: PeerConnectionId,
        block_root: [u8; 32],
    },
    P2pEnvelopeByRootRequest {
        app_id: u64,
        peer: PeerConnectionId,
        block_root: [u8; 32],
    },
    P2pDisconnect {
        p2p: PeerId,
        p2p_connection: PeerConnectionId,
    },
    /// Peer-level ban has timed out — counterpart to `Ban`. Network tile
    /// removes the peer from any deny-list / discv5 routing-table eviction
    /// state. Emitted from `tick` when the per-peer ban TTL expires.
    Unban {
        p2p: PeerId,
    },
    /// IP-level ban has timed out — counterpart to `BanIp`. Network tile
    /// removes the IP from its socket-level deny set. Emitted from `tick`
    /// when `banned_ip_ttl` elapses since the ban.
    UnbanIp {
        #[type_hash(literal = "IpAddr")]
        ip: IpAddr,
    },
    PersistPeer {
        enr: Enr,
    },
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub enum IpBytes {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl From<IpAddr> for IpBytes {
    fn from(value: IpAddr) -> Self {
        match value {
            IpAddr::V4(ipv4_addr) => IpBytes::V4(ipv4_addr.octets()),
            IpAddr::V6(ipv6_addr) => IpBytes::V6(ipv6_addr.octets()),
        }
    }
}

/// Origin of a rejected block. PM treats RPC rejects as evidence that the
/// active syncing target is bad (chain poisoning); gossip rejects are not
/// chain-attributable and only blacklist the individual block_root.
#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
#[repr(u8)]
pub enum BlockSource {
    Gossip,
    /// Includes disk replay.
    Rpc,
    LocalGossip,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, TypeHash)]
#[repr(u8)]
pub enum SszCache {
    Gossip,
    DataColumns,
    Rpc,
    ProposedColumns,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, TypeHash)]
#[repr(u8)]
pub enum ColumnOrigin {
    Gossip,
    Rpc,
    El,
    Assembly,
}

impl ColumnOrigin {
    pub const fn from_protocol(protocol: StreamProtocol) -> Self {
        if protocol.is_gossip() { Self::Gossip } else { Self::Rpc }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, TypeHash)]
#[repr(C)]
pub struct HeadRoots {
    pub state_root: B256,
    /// Root at the slot before the head block's previous epoch starts,
    /// saturating to slot zero.
    pub previous_duty_dependent_root: B256,
    /// Root at the slot before the head block's epoch starts, saturating to
    /// slot zero.
    pub current_duty_dependent_root: B256,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
#[repr(u8)]
pub enum HeadChange {
    None,
    Payload,
    Head,
}

/// Fork choice's selection of the block's own payload, independent of its
/// execution validation status. Selected pre-Gloas blocks resolve `Full`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
#[repr(u8)]
pub enum PayloadResolution {
    Empty,
    Full,
}

impl PayloadResolution {
    /// The beacon-API `payload_status` spelling.
    pub fn name(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Full => "full",
        }
    }
}

/// What a PTC member attests for the head block at `slot`: an envelope seen
/// by the payload deadline, and its blob data available now.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, TypeHash)]
pub struct PtcObservation {
    pub slot: u64,
    pub payload_present: bool,
    pub blob_data_available: bool,
}

/// The selected head's last block at or before a sync target. An epoch
/// boundary may be skipped, but a head claim names an actual block slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
#[repr(C)]
pub struct SyncAncestor {
    pub target_slot: u64,
    pub block_slot: u64,
    pub block_root: B256,
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub enum BeaconStateEvent {
    ReplayComplete,
    CustodyChange {
        custody_group_count: u64,
        columns: u128,
        from_slot: u64,
    },
    ProposedPayload(ProposedPayload),
    LocalGossipVerdict {
        hash: MessageId,
        #[type_hash(literal = "Result<(), LocalGossipFailure>")]
        result: LocalGossipResult,
        /// A block's root, when it was relayed or already known.
        block_root: Option<[u8; 32]>,
    },
    Status {
        ssz: [u8; STATUS_V2_SIZE],
        latest_block_slot: u64,
        sync_ancestor: Option<SyncAncestor>,
        wall_slot: u64,
        head_optimistic: bool,
        enr_fork_id: [u8; 16],
        /// `None` when checkpoint history has overwritten a dependent root.
        head_roots: Option<HeadRoots>,
        head_payload: PayloadResolution,
        head_ptc: PtcObservation,
        build_on_full: bool,
        head_change: HeadChange,
        epoch_transition: bool,
    },
    EnvelopeAvailable {
        ssz: PayloadRead,
        source: BlockSource,
        slot: u64,
        block_root: [u8; 32],
        newly_verified: bool,
    },
    AttestersShuffling {
        id: ShufflingId,
        indices: TCacheRead,
    },
    BlockReceived {
        slot: u64,
        block_root: [u8; 32],
        stage: BlockStage,
        source: BlockSource,
        parent_root: [u8; 32],
        // missing if we haven't seen the parent, which is then reported
        // separately as `RequestBlock`
        parent_slot: Option<u64>,
        parent_empty: bool,
    },
    BlockRejected {
        block_root: [u8; 32],
        source: BlockSource,
    },
    Reorg {
        lca_slot: u64,
    },
    /// The selected child builds directly on the parent. Only slots strictly
    /// between them are empty.
    SyncGap {
        parent_slot: u64,
        child_slot: u64,
        child_root: [u8; 32],
    },
    PersistBlock {
        ssz: BlockRead,
        source: BlockSource,
        slot: u64,
        block_root: [u8; 32],
    },
    PoolChange(PoolChange),
    PayloadAttributes(PreparedPayloadAttributes),
    PublishSlashing {
        kind: SlashingKind,
        ssz: TCacheRead,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
#[repr(u8)]
pub enum SlashingKind {
    Proposer,
    Attester,
}

impl SlashingKind {
    pub const fn topic(self) -> GossipTopic {
        match self {
            Self::Proposer => GossipTopic::ProposerSlashing,
            Self::Attester => GossipTopic::AttesterSlashing,
        }
    }
}

/// The attributes an EL was just asked to build on.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct PreparedPayloadAttributes {
    pub proposal_slot: u64,
    pub proposer_index: u64,
    pub parent_block_root: B256,
    pub parent_block_hash: B256,
    /// `None` for a Gloas proposal: the event no longer carries it.
    pub parent_block_number: Option<u64>,
    pub timestamp: u64,
    pub prev_randao: B256,
    pub fee_recipient: ExecutionAddress,
    pub target_gas_limit: u64,
    /// SSZ `Withdrawal`s back to back in the Beacon State handoff cache, so
    /// the event stays small. `None` when there are none.
    pub withdrawals: Option<TCacheRead>,
}

/// A membership change in Beacon State's operation pools. Exits and BLS
/// changes are keyed by validator; slashings by an id the pool assigns in
/// admission order, with their SSZ in the handoff tcache.
#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
pub enum PoolChange {
    ExitAdded([u8; SIGNED_VOLUNTARY_EXIT_SIZE]),
    ExitRemoved { validator_index: u32 },
    BlsChangeAdded([u8; SIGNED_BLS_CHANGE_SIZE]),
    BlsChangeRemoved { validator_index: u32 },
    ProposerSlashingAdded { id: u64, ssz: TCacheRead },
    ProposerSlashingRemoved { id: u64 },
    AttesterSlashingAdded { id: u64, ssz: TCacheRead },
    AttesterSlashingRemoved { id: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
#[repr(u8)]
pub enum BlockStage {
    /// Nothing computed yet.
    AwaitParent,
    /// State transition committed.
    AwaitData,
    Applied,
    AlreadyKnown,
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C, u8)]
pub enum ReplayBlock {
    Block { ssz: TCacheRead },
    Envelope { ssz: TCacheRead },
    Done,
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct LockedProposal {
    pub contents: TCacheRead,
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct ProposedPayload {
    pub request_id: u64,
    /// Bare signed envelope in the Beacon State handoff cache.
    pub ssz: TCacheRead,
    pub contents: TCacheRead,
    /// Cached payload frame; absent when `contents` supplies blobs and proofs.
    pub payload: Option<TCacheRead>,
    pub commitments: TCacheRead,
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct SidecarBidRequest {
    pub slot: u64,
    pub parent_hash: B256,
    pub prev_randao: B256,
    pub withdrawals_root: B256,
    pub block_number: u64,
    pub parent_gas_limit: u64,
    pub proposer_pubkey: BLSPubkey,
}

/// A Gloas proposal's branch, for the boundary tile to ask the request's
/// builder entries for bids. Every request is answered.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct BuilderBidsRequest {
    pub request_id: u64,
    pub slot: u64,
    pub parent_hash: B256,
    pub parent_root: B256,
    pub proposer_pubkey: BLSPubkey,
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct BuilderBidsResponse {
    pub request_id: u64,
    /// [`crate::BuilderBid`]s in the `boundary_processing` tcache; `None`
    /// when no builder answered with one.
    pub bids: Option<TCacheRead>,
}

/// Every [`SidecarBidRequest`] is answered; `signed_bid` is `None` when the
/// sidecar offered no bid that passed verification.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct SidecarBidResponse {
    pub slot: u64,
    pub parent_hash: B256,
    /// `SignedBuilderBid` in the `boundary_processing` tcache.
    pub signed_bid: Option<TCacheRead>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
#[repr(u8)]
pub enum SyncingStrategy {
    SyncFromPeers,
    ReplayDisk,
}

/// Maximum blob commitments per block (Fulu target; increase as the spec
/// evolves).
pub const MAX_BLOBS_PER_BLOCK: usize = 21;

/// Execution-payload validation result returned by the EL.
#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
#[repr(u8)]
pub enum PayloadValidationStatus {
    Valid = 0,
    Invalid = 1,
    Syncing = 2,
    Accepted = 3,
    Unanswered = 4,
    Refused = 5,
}

/// Fork-choice update without payload attributes. Fully inline — no TCache
/// needed.
///
/// `block_root` is the beacon root of the `head_block_hash` block. The EL
/// response carries no beacon identity, so the engine tile echoes it in
/// `EngineFcuResp` to let fork choice apply the verdict.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct EngineFcuReq {
    pub block_root: [u8; 32],
    pub head_block_hash: [u8; 32],
    pub safe_block_hash: [u8; 32],
    pub finalized_block_hash: [u8; 32],
    pub is_gloas: bool,
}

/// `engine_newPayloadV4` request.
///
/// `data` is a single TCache entry whose layout is:
/// ```text
/// [u32 LE payload_ssz_len] [payload_ssz_len bytes: ExecutionPayload SSZ]
/// [u8 exec_req_count]      [for each: u32 LE len, then bytes]
/// ```
/// `versioned_hashes[..versioned_hash_count]` are the expected KZG commitment
/// hashes for the blobs carried by this payload.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct EngineNewPayloadReq {
    pub data: PayloadRead,
    pub block_root: [u8; 32],
    pub slot: u64,
    pub block_source: BlockSource,
}

/// `engine_newPayloadV5` for a Gloas `SignedExecutionPayloadEnvelope`. Unlike a
/// pre-Gloas block, the payload / `parent_beacon_block_root` / execution
/// requests live in the envelope (`data`), but the blob KZG commitments do not
/// — so the caller derives `versioned_hashes[..hash_count]` from the committed
/// bid in state and passes them here.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct EngineNewPayloadEnvelopeReq {
    pub data: PayloadRead,
    pub block_root: [u8; 32],
    pub block_source: BlockSource,
    pub hash_count: u8,
    pub versioned_hashes: [[u8; 32]; MAX_BLOBS_PER_BLOCK],
}

/// Response to a fork-choice update. Fully inline.
///
/// `block_root` echoes the request's head beacon root.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct EngineFcuResp {
    pub block_root: [u8; 32],
    pub status: PayloadValidationStatus,
    pub latest_valid_hash: Option<[u8; 32]>,
}

/// Response to `engine_newPayloadV4`.  Fully inline.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct EngineNewPayloadResp {
    pub block_root: [u8; 32],
    pub status: PayloadValidationStatus,
    pub latest_valid_hash: Option<[u8; 32]>,
}

impl EngineNewPayloadResp {
    pub fn unanswered(block_root: [u8; 32]) -> Self {
        Self { block_root, status: PayloadValidationStatus::Unanswered, latest_valid_hash: None }
    }

    pub fn refused(block_root: [u8; 32]) -> Self {
        Self { block_root, status: PayloadValidationStatus::Refused, latest_valid_hash: None }
    }
}

/// The EL's returned payload ID must be fetched using the same fork as this
/// request.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct EnginePreparePayloadReq {
    pub id: u64,
    pub head_block_hash: [u8; 32],
    pub safe_block_hash: [u8; 32],
    pub finalized_block_hash: [u8; 32],
    pub attrs_timestamp: u64,
    pub attrs_prev_randao: [u8; 32],
    pub attrs_fee_recipient: [u8; 20],
    pub attrs_parent_beacon_block_root: [u8; 32],
    pub attrs_withdrawals: PayloadWithdrawals,
    pub is_gloas: bool,
    pub attrs_slot_number: u64,
    pub attrs_target_gas_limit: u64,
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct EnginePreparePayloadResp {
    pub id: u64,
    pub payload_id: Option<[u8; 8]>,
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct EngineGetPayloadReq {
    pub id: u64,
    pub payload_id: [u8; 8],
    pub fork: ForkName,
}

/// Response to `EngineGetPayloadReq`.
/// `data` holds a [`crate::PayloadFrame`] encoded for the requested fork.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct EngineGetPayloadResp {
    pub id: u64,
    pub data: Option<TCacheRead>,
}

/// `engine_getBlobsV3` request. `hashes[..hash_count]` are the versioned hashes
/// derived from the block's KZG commitments; the block root is the request's
/// identity and is echoed back on the response.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct EngineGetBlobsReq {
    pub block_root: [u8; 32],
    pub slot: u64,
    pub hash_count: u8,
    pub hashes: [[u8; 32]; MAX_BLOBS_PER_BLOCK],
}

/// Response to `EngineGetBlobsReq`.
/// `data` is a TCache slot with binary-encoded blobs:
/// `[u32 count] ([u8 present] [u8 proof_count] [48B proof]* [u32 blob_len]
/// [blob bytes])*`, where `present == 0` is a null entry and is that byte
/// alone. `data` is present even when the EL returned nothing, so
/// `blobs_present` is the field that says whether it delivered.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct EngineGetBlobsResp {
    pub block_root: [u8; 32],
    pub slot: u64,
    pub blobs_present: u8,
    pub data: Option<TCacheRead>,
}

impl EngineGetBlobsResp {
    pub fn failed(block_root: [u8; 32], slot: u64) -> Self {
        Self { block_root, slot, blobs_present: 0, data: None }
    }
}

/// Multiplexed engine request. A single spine queue carries FCU,
/// new-payload, and raw passthrough requests, preserving strict FIFO ordering.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C, u8)]
#[allow(clippy::large_enum_variant)]
pub enum EngineReq {
    Fcu(EngineFcuReq),
    NewPayload(EngineNewPayloadReq),
    NewPayloadEnvelope(EngineNewPayloadEnvelopeReq),
    PreparePayload(EnginePreparePayloadReq),
    GetPayload(EngineGetPayloadReq),
    GetBlobs(EngineGetBlobsReq),
}

/// Multiplexed engine response.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C, u8)]
#[allow(clippy::large_enum_variant)]
pub enum EngineResp {
    Fcu(EngineFcuResp),
    PreparePayload(EnginePreparePayloadResp),
    NewPayload(EngineNewPayloadResp),
    GetPayload(EngineGetPayloadResp),
    GetBlobs(EngineGetBlobsResp),
}

/// Sync status of the attached execution layer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, TypeHash)]
#[repr(u8)]
pub enum ELSyncStatus {
    #[default]
    Unknown = 0,
    Syncing = 1,
    Synced = 2,
    Offline = 3,
}

/// Published to the `engine_health` spine queue whenever the EL sync status
/// changes.  Other tiles subscribe to suppress block proposals during outages
/// or to gate fork-choice updates on EL liveness.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct EngineHealthEvent {
    pub sync_status: ELSyncStatus,
}

impl BeaconStateEvent {
    pub fn view(&self) -> SszView {
        match self {
            Self::Status { .. } => SszView::Status(StatusView {}),
            Self::PersistBlock { .. } => SszView::SignedBeaconBlock(SignedBeaconBlockView {}),
            Self::EnvelopeAvailable { .. } => {
                SszView::SignedExecutionPayloadEnvelope(SignedExecutionPayloadEnvelopeView {})
            }
            Self::PublishSlashing { kind, .. } => kind.topic().view(),
            Self::BlockRejected { .. } |
            Self::ReplayComplete |
            Self::CustodyChange { .. } |
            Self::ProposedPayload(_) |
            Self::LocalGossipVerdict { .. } |
            Self::BlockReceived { .. } |
            Self::AttestersShuffling { .. } |
            Self::Reorg { .. } |
            Self::SyncGap { .. } |
            Self::PoolChange(_) |
            Self::PayloadAttributes(_) => SszView::None,
        }
    }
}

/// The discriminator replaces a separate cache hint, so it cannot disagree
/// with the descriptor. Assembly finishes the producer's reservation, while
/// a retained full sidecar carries the strict cell reader's stamp.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C, u8)]
pub enum ValidatedColumn {
    Gossip(Read<ControlProcessing, Columns>),
    Rpc(Read<RpcColumns, Columns>),
    Retained(Read<ControlSlot, Cells>),
    Assembled(Read<ControlSlot>),
}

impl ValidatedColumn {
    pub fn acquire<R>(self, reader: &mut Reader<R>) -> Pin<ValidatedCaches, R>
    where
        R: Accepts<ControlProcessing, Columns>
            + Accepts<RpcColumns, Columns>
            + Accepts<ControlSlot, Cells>
            + Accepts<ControlSlot, Producer>,
    {
        use crate::routes::ColumnCaches;
        match self {
            Self::Gossip(read) => Pin::<ColumnCaches, R>::from(reader.acquire(read)).into(),
            Self::Rpc(read) => Pin::<ColumnCaches, R>::from(reader.acquire(read)).into(),
            Self::Retained(read) => reader.acquire(read).into(),
            Self::Assembled(read) => reader.acquire(read).into(),
        }
    }
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C, u8)]
pub enum PersistColumn {
    Validated(ValidatedColumn),
    Proposed(Read<ProposedColumns>),
}

impl PersistColumn {
    pub fn acquire(self, reader: &mut Reader<Persist>) -> Pin<StoredColumns, Persist> {
        match self {
            Self::Validated(column) => column.acquire(reader).into(),
            Self::Proposed(read) => reader.acquire(read).into(),
        }
    }
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub enum DataColumnsEvent {
    /// The block's data is available; its DA gate opens. Once per block root.
    Available { block_root: [u8; 32], slot: u64 },
    /// A column passed validation. Once per (block_root, column_index).
    Validated {
        block_root: [u8; 32],
        column_index: u64,
        slot: u64,
        origin: ColumnOrigin,
        ssz: ValidatedColumn,
    },
    /// Bytes for storage to write. A repeat offer is allowed; storage dedups.
    Persist {
        ssz: PersistColumn,
        origin: ColumnOrigin,
        /// Retain the validated fork domain when republishing after a fork
        /// boundary. EL reconstructions without a domain use the
        /// current gossip domain.
        domain: Option<GossipDomain>,
        block_root: [u8; 32],
        column_index: u64,
        slot: u64,
    },
    /// A column of a block this node proposed, outside its custody: published,
    /// not stored. `ssz` points into the `proposed_columns` tcache.
    Publish { ssz: Read<ProposedColumns>, domain: GossipDomain, column_index: u64 },
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub enum PeerStats {
    P2p(P2pConnectionStats),
    Scores(PeerScores),
    Topic(PeerTopicScores),
    Cluster(ClusterPeerStats),
    ClusterLink(ClusterLinkStats),
}

pub const CLUSTER_STATS_INTERVAL: Duration = Duration::from_secs(1);

/// Only a leader tracks replication, so a follower reports `Follower`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
#[repr(u8)]
pub enum ClusterProgress {
    Follower,
    Probe,
    Replicate,
    Snapshot,
}

/// A Raft voter as the reporting node's Raft state sees it.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct ClusterPeerStats {
    pub node_id: u64,
    pub is_leader: bool,
    /// Age of the newest message from this peer; `None` before the first.
    #[type_hash(literal = "Option<Duration>")]
    pub last_contact: Option<Duration>,
    pub progress: ClusterProgress,
    pub match_index: u64,
    pub next_index: u64,
    pub inflight: u64,
    /// Heartbeat to its response; only a leader sends heartbeats.
    #[type_hash(literal = "Option<Duration>")]
    pub raft_rtt: Option<Duration>,
    pub messages_out: u64,
    pub messages_in: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
#[repr(u8)]
pub enum ClusterDuty {
    Attestation,
    Block,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, TypeHash)]
#[repr(u8)]
pub enum ClusterOutcome {
    Accepted,
    Same,
    Conflicting,
    Surrounding,
    TooOld,
    Invalid,
    TimedOut,
}

/// One locally proposed lock, once committed or timed out. The stages split
/// `total`: into this node's Raft log, then onto its journal, then committed
/// and applied. A stage not reached before a timeout is `None`.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct ClusterCommit {
    pub slot: u64,
    #[type_hash(literal = "Duration")]
    pub slot_offset: Duration,
    #[type_hash(literal = "Duration")]
    pub total: Duration,
    #[type_hash(literal = "Option<Duration>")]
    pub append: Option<Duration>,
    #[type_hash(literal = "Option<Duration>")]
    pub persist: Option<Duration>,
    #[type_hash(literal = "Option<Duration>")]
    pub quorum: Option<Duration>,
    pub duty: ClusterDuty,
    pub leader_origin: bool,
    pub outcome: ClusterOutcome,
}

/// A Raft voter as the reporting node's network tile sees it.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct ClusterLinkStats {
    pub node_id: u64,
    pub connected: bool,
    #[type_hash(literal = "Duration")]
    pub rtt: Duration,
    pub out_queue_len: u64,
    /// Messages the full cluster stream queue evicted, over this connection.
    pub overwrites: u64,
}

/// Fixed-size copy of an identify user-agent, sized to match
/// `Identify::user_agent`.
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct AgentString {
    bytes: [u8; 64],
    len: u8,
}

impl Default for AgentString {
    fn default() -> Self {
        Self { bytes: [0u8; 64], len: 0 }
    }
}

impl AgentString {
    pub fn new(s: &str) -> Self {
        let mut len = s.len().min(64);
        while !s.is_char_boundary(len) {
            len -= 1;
        }
        let mut bytes = [0u8; 64];
        bytes[..len].copy_from_slice(&s.as_bytes()[..len]);
        Self { bytes, len: len as u8 }
    }

    pub fn as_str(&self) -> &str {
        str::from_utf8(&self.bytes[..self.len as usize]).unwrap_or("")
    }
}

/// One meshed (peer, topic) pair's raw gossipsub counters — the per-topic
/// inputs behind the P1–P4 components in [`PeerScores`].
#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct PeerTopicScores {
    pub id: PeerId,
    pub topic: GossipTopic,
    pub meshed_secs: u64,
    pub first_deliveries: f64,
    pub mesh_deliveries: f64,
    /// `false` when the topic class is not delivery-scored at all, in which
    /// case `mesh_active` never becomes true.
    pub p3_scored: bool,
    pub mesh_active: bool,
    pub fanout_total: u64,
    pub fanout_sent: u64,
    pub mesh_failure_penalty: f64,
    pub invalid_deliveries: f64,
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct P2pConnectionStats {
    pub id: PeerId,
    pub connection: usize,
    #[type_hash(literal = "SocketAddr")]
    pub addr: SocketAddr,
    #[type_hash(literal = "Duration")]
    pub connected: Duration,
    #[type_hash(literal = "Duration")]
    pub rtt: Duration,
    pub lost_packets: u64,
    pub rx_blocking: u64,
    pub tx_blocking: u64,
    pub rx_datagrams: u64,
    pub tx_datagrams: u64,
    /// Congestion window, bytes.
    pub cwnd: u64,
    /// Live stream states on the connection. Climbing toward the remote's
    /// MAX_STREAMS limit precedes "cannot create stream" bursts.
    pub streams: u64,
    /// Peer dialed us (QUIC server side), as opposed to us dialing them.
    pub inbound: bool,
}

#[derive(Clone, Copy, Debug, TypeHash)]
#[repr(C)]
pub struct PeerScores {
    pub id: PeerId,
    pub user_agent: AgentString,
    pub mesh_count: u32,
    pub p1_time_in_mesh: f64,
    pub p2_first_deliveries: f64,
    pub p3_mesh_deficit: f64,
    pub p3b_mesh_failure: f64,
    pub p4_invalid: f64,
    pub p5_application: f64,
    pub p6_ip_colocation: f64,
    pub p7_behaviour: f64,
    pub total: f64,
}

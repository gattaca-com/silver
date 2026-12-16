mod pool;
mod request_in;
mod request_out;
mod reservation;
mod response_in;
mod response_out;

#[cfg(test)]
mod tests;

pub(crate) use pool::{RpcCodecDirection, RpcCodecPool};
pub use request_in::RpcReadRequest;
pub use request_out::RpcWriteRequest;
use reservation::{Rpc, RpcReservation, alloc_incoming_rpc};
pub use response_in::RpcReadResponse;
pub use response_out::RpcWriteResponse;
use silver_common::{
    OutboundResponse, P2pStreamId, PeerConnectionId, RpcOutbound, RpcRequest, RpcRequestOutbound,
    RpcResponse, RpcResponseOutbound, SlotRange, StreamProtocol, data_columns_by_range_tokens,
    data_columns_by_root_tokens,
    routes::{ControlRpc, Network, StorageDelivery},
    rpc_rate_limit::{RPC_ERR_RATE_LIMITED, RPC_RATE_LIMITED_MSG},
    ssz_view::{
        BLOCKS_BY_RANGE_REQ_SIZE, BeaconBlocksByRangeRequestView, DC_BY_RANGE_REQ_MAX,
        DataColumnSidecarsByRangeRequestView, EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE_REQ_SIZE,
        ExecutionPayloadEnvelopesByRangeRequestView, GOODBYE_SIZE, METADATA_SIZE, PING_SIZE,
        STATUS_V1_SIZE, STATUS_V2_SIZE,
    },
    typed::{Pin, Reader},
};

use crate::p2p::streams::{
    StreamError,
    snappy::{SnappyDecoder, SnappyEncoder},
};

#[derive(Debug)]
pub struct RpcCodec {
    pub enc: SnappyEncoder,
    pub dec: SnappyDecoder,
}

impl RpcCodec {
    fn allocate() -> Box<Self> {
        Box::new(Self { enc: SnappyEncoder::new(), dec: SnappyDecoder::default() })
    }
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum RpcIn {
    ReadRequest(RpcReadRequest),
    WriteResponse(RpcWriteResponse),
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub enum RpcOut {
    WriteRequest(RpcWriteRequest),
    ReadResponse(RpcReadResponse),
}

// Consumer acquired wrapper for rpc outbound messages
#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum AcquiredRpcOutbound {
    Request(AcquiredRpcRequestOutbound),
    Response(AcquiredRpcResponseOutbound),
}

impl AcquiredRpcOutbound {
    pub(crate) fn into_message(self, peer: PeerConnectionId) -> RpcOutbound {
        match self {
            Self::Request(req) => RpcOutbound::Request(RpcRequestOutbound {
                application_id: req.application_id,
                peer,
                request: req.request.into(),
            }),
            Self::Response(rsp) => RpcOutbound::Response(RpcResponseOutbound {
                stream_id: rsp.stream_id,
                response: rsp.response.into(),
            }),
        }
    }

    pub fn protocol(&self) -> StreamProtocol {
        match self {
            Self::Request(req) => req.request.protocol(),
            Self::Response(rsp) => rsp.stream_id.protocol(),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct AcquiredRpcRequestOutbound {
    pub(crate) application_id: u64,
    pub(crate) request: AcquiredRpcRequest,
}

#[derive(Clone, Debug)]
pub(crate) struct AcquiredRpcResponseOutbound {
    pub(crate) stream_id: P2pStreamId,
    pub(crate) response: AcquiredRpcResponse,
}

impl From<(RpcOutbound, &mut Reader<Network>)> for AcquiredRpcOutbound {
    fn from((rpc, consumer): (RpcOutbound, &mut Reader<Network>)) -> Self {
        match rpc {
            RpcOutbound::Request(req) => Self::Request(AcquiredRpcRequestOutbound {
                application_id: req.application_id,
                request: (req.request, consumer).into(),
            }),
            RpcOutbound::Response(rsp) => Self::Response(AcquiredRpcResponseOutbound {
                stream_id: rsp.stream_id,
                response: (rsp.response, consumer).into(),
            }),
        }
    }
}

// Holds the storage pins until Network finishes writing the response.
#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum AcquiredRpcResponse {
    StatusV1([u8; STATUS_V1_SIZE]),
    StatusV2([u8; STATUS_V2_SIZE]),
    Ping([u8; PING_SIZE]),
    MetaData([u8; METADATA_SIZE]),
    BeaconBlock { fork_digest: [u8; 4], ssz: Pin<StorageDelivery, Network> },
    DataColumnSidecar { fork_digest: [u8; 4], ssz: Pin<StorageDelivery, Network> },
    ExecutionPayloadEnvelope { fork_digest: [u8; 4], ssz: Pin<StorageDelivery, Network> },
    Error { error: u8, msg: [u8; 256], len: usize },
    Complete,
}

impl AcquiredRpcResponse {
    pub(crate) fn rate_limited() -> Self {
        let mut msg = [0u8; 256];
        msg[..RPC_RATE_LIMITED_MSG.len()].copy_from_slice(RPC_RATE_LIMITED_MSG);
        Self::Error { error: RPC_ERR_RATE_LIMITED, msg, len: RPC_RATE_LIMITED_MSG.len() }
    }
}

impl From<(OutboundResponse, &mut Reader<Network>)> for AcquiredRpcResponse {
    fn from((rsp, consumer): (OutboundResponse, &mut Reader<Network>)) -> Self {
        match rsp {
            RpcResponse::StatusV1(b) => Self::StatusV1(b),
            RpcResponse::StatusV2(b) => Self::StatusV2(b),
            RpcResponse::Ping(b) => Self::Ping(b),
            RpcResponse::MetaData(b) => Self::MetaData(b),
            RpcResponse::BeaconBlock { fork_digest, ssz } => {
                let acquired = consumer.acquire(ssz);
                Self::BeaconBlock { fork_digest, ssz: acquired }
            }
            RpcResponse::DataColumnSidecar { fork_digest, ssz } => {
                let acquired = consumer.acquire(ssz);
                Self::DataColumnSidecar { fork_digest, ssz: acquired }
            }
            RpcResponse::ExecutionPayloadEnvelope { fork_digest, ssz } => {
                let acquired = consumer.acquire(ssz);
                Self::ExecutionPayloadEnvelope { fork_digest, ssz: acquired }
            }
            RpcResponse::Error { error, msg, len } => Self::Error { error, msg, len },
            RpcResponse::Complete => Self::Complete,
        }
    }
}

impl From<AcquiredRpcResponse> for OutboundResponse {
    fn from(rsp: AcquiredRpcResponse) -> Self {
        match rsp {
            AcquiredRpcResponse::StatusV1(b) => Self::StatusV1(b),
            AcquiredRpcResponse::StatusV2(b) => Self::StatusV2(b),
            AcquiredRpcResponse::Ping(b) => Self::Ping(b),
            AcquiredRpcResponse::MetaData(b) => Self::MetaData(b),
            AcquiredRpcResponse::BeaconBlock { fork_digest, ssz } => {
                Self::BeaconBlock { fork_digest, ssz: ssz.original() }
            }
            AcquiredRpcResponse::DataColumnSidecar { fork_digest, ssz } => {
                Self::DataColumnSidecar { fork_digest, ssz: ssz.original() }
            }
            AcquiredRpcResponse::ExecutionPayloadEnvelope { fork_digest, ssz } => {
                Self::ExecutionPayloadEnvelope { fork_digest, ssz: ssz.original() }
            }
            AcquiredRpcResponse::Error { error, msg, len } => Self::Error { error, msg, len },
            AcquiredRpcResponse::Complete => Self::Complete,
        }
    }
}

#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum AcquiredRpcRequest {
    StatusV1([u8; STATUS_V1_SIZE]),
    StatusV2([u8; STATUS_V2_SIZE]),
    Ping([u8; PING_SIZE]),
    Goodbye([u8; GOODBYE_SIZE]),
    MetaData,
    BlocksByRange([u8; BLOCKS_BY_RANGE_REQ_SIZE]),
    BlockByRoot(Pin<ControlRpc, Network>),
    DataColumnsByRange { ssz: [u8; DC_BY_RANGE_REQ_MAX], len: usize },
    DataColumnsByRoot(Pin<ControlRpc, Network>),
    ExecutionPayloadEnvelopesByRange([u8; EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE_REQ_SIZE]),
    ExecutionPayloadEnvelopesByRoot(Pin<ControlRpc, Network>),
}

impl AcquiredRpcRequest {
    pub fn protocol(&self) -> StreamProtocol {
        match self {
            AcquiredRpcRequest::StatusV1(_) => StreamProtocol::StatusV1,
            AcquiredRpcRequest::StatusV2(_) => StreamProtocol::StatusV2,
            AcquiredRpcRequest::Ping(_) => StreamProtocol::Ping,
            AcquiredRpcRequest::Goodbye(_) => StreamProtocol::Goodbye,
            AcquiredRpcRequest::MetaData => StreamProtocol::Metadata,
            AcquiredRpcRequest::BlocksByRange(_) => StreamProtocol::BeaconBlocksByRange,
            AcquiredRpcRequest::BlockByRoot { .. } => StreamProtocol::BeaconBlocksByRoot,
            AcquiredRpcRequest::DataColumnsByRange { .. } => {
                StreamProtocol::DataColumnSidecarsByRange
            }
            AcquiredRpcRequest::DataColumnsByRoot { .. } => {
                StreamProtocol::DataColumnSidecarsByRoot
            }
            AcquiredRpcRequest::ExecutionPayloadEnvelopesByRange(_) => {
                StreamProtocol::ExecutionPayloadEnvelopesByRange
            }
            AcquiredRpcRequest::ExecutionPayloadEnvelopesByRoot { .. } => {
                StreamProtocol::ExecutionPayloadEnvelopesByRoot
            }
        }
    }
}

impl AcquiredRpcRequest {
    /// Chunks a conforming response may carry: the request's rate-limit cost,
    /// as `RpcRequest::rate_limit_tokens` derives it from the same bytes.
    pub fn max_response_chunks(&self) -> Result<u64, StreamError> {
        let chunks = match self {
            Self::StatusV1(_) |
            Self::StatusV2(_) |
            Self::Ping(_) |
            Self::Goodbye(_) |
            Self::MetaData => 1,
            Self::BlocksByRange(ssz) => BeaconBlocksByRangeRequestView::count(ssz),
            Self::ExecutionPayloadEnvelopesByRange(ssz) => {
                ExecutionPayloadEnvelopesByRangeRequestView::count(ssz)
            }
            Self::DataColumnsByRange { ssz, len } => {
                ssz.get(..*len).map_or(1, data_columns_by_range_tokens)
            }
            Self::BlockByRoot(read) | Self::ExecutionPayloadEnvelopesByRoot(read) => {
                read.len()?.div_ceil(32) as u64
            }
            Self::DataColumnsByRoot(read) => data_columns_by_root_tokens(read.buffer()?.0),
        };
        Ok(chunks.max(1))
    }

    pub fn requested_range(&self) -> Option<SlotRange> {
        match self {
            Self::BlocksByRange(ssz) => Some(SlotRange {
                start: BeaconBlocksByRangeRequestView::start_slot(ssz),
                count: BeaconBlocksByRangeRequestView::count(ssz),
            }),
            Self::DataColumnsByRange { ssz, .. } => Some(SlotRange {
                start: DataColumnSidecarsByRangeRequestView::start_slot(ssz),
                count: DataColumnSidecarsByRangeRequestView::count(ssz),
            }),
            Self::ExecutionPayloadEnvelopesByRange(ssz) => Some(SlotRange {
                start: ExecutionPayloadEnvelopesByRangeRequestView::start_slot(ssz),
                count: ExecutionPayloadEnvelopesByRangeRequestView::count(ssz),
            }),
            _ => None,
        }
    }
}

impl From<(RpcRequest, &mut Reader<Network>)> for AcquiredRpcRequest {
    fn from((req, consumer): (RpcRequest, &mut Reader<Network>)) -> Self {
        match req {
            RpcRequest::StatusV1(b) => Self::StatusV1(b),
            RpcRequest::StatusV2(b) => Self::StatusV2(b),
            RpcRequest::Ping(b) => Self::Ping(b),
            RpcRequest::Goodbye(b) => Self::Goodbye(b),
            RpcRequest::MetaData => Self::MetaData,
            RpcRequest::BlocksByRange(b) => Self::BlocksByRange(b),
            RpcRequest::BlockByRoot(tcache_read) => {
                let acquired = consumer.acquire(tcache_read);
                Self::BlockByRoot(acquired)
            }
            RpcRequest::DataColumnsByRange { ssz, len } => Self::DataColumnsByRange { ssz, len },
            RpcRequest::DataColumnsByRoot(tcache_read) => {
                let acquired = consumer.acquire(tcache_read);
                Self::DataColumnsByRoot(acquired)
            }
            RpcRequest::ExecutionPayloadEnvelopesByRange(b) => {
                Self::ExecutionPayloadEnvelopesByRange(b)
            }
            RpcRequest::ExecutionPayloadEnvelopesByRoot(tcache_read) => {
                let acquired = consumer.acquire(tcache_read);
                Self::ExecutionPayloadEnvelopesByRoot(acquired)
            }
        }
    }
}

impl From<AcquiredRpcRequest> for RpcRequest {
    fn from(req: AcquiredRpcRequest) -> Self {
        match req {
            AcquiredRpcRequest::StatusV1(b) => Self::StatusV1(b),
            AcquiredRpcRequest::StatusV2(b) => Self::StatusV2(b),
            AcquiredRpcRequest::Ping(b) => Self::Ping(b),
            AcquiredRpcRequest::Goodbye(b) => Self::Goodbye(b),
            AcquiredRpcRequest::MetaData => Self::MetaData,
            AcquiredRpcRequest::BlocksByRange(b) => Self::BlocksByRange(b),
            AcquiredRpcRequest::BlockByRoot(read) => Self::BlockByRoot(read.original()),
            AcquiredRpcRequest::DataColumnsByRange { ssz, len } => {
                Self::DataColumnsByRange { ssz, len }
            }
            AcquiredRpcRequest::DataColumnsByRoot(read) => Self::DataColumnsByRoot(read.original()),
            AcquiredRpcRequest::ExecutionPayloadEnvelopesByRange(b) => {
                Self::ExecutionPayloadEnvelopesByRange(b)
            }
            AcquiredRpcRequest::ExecutionPayloadEnvelopesByRoot(read) => {
                Self::ExecutionPayloadEnvelopesByRoot(read.original())
            }
        }
    }
}

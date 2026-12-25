use std::time::{Duration, Instant};

use buffa::Message;
use silver_common::{
    P2pStreamId, RpcInbound, RpcRequest, RpcRequestInbound, RpcResponse, RpcResponseInbound,
    SlotRange, StreamProtocol, TCacheId, TProducer, encode_observed_addr, routes,
    rpc_rate_limit::{RpcRateLimit, RpcRateLimitSet},
};

use super::{gossip_in::GossipReadState, gossip_out::GossipWriteState};
use crate::{
    NetEvent,
    p2p::{
        context::Context,
        inbound_rate_limits::InboundRateLimits,
        streams::{
            AcquiredRpcOutbound, StreamError, StreamIo,
            cluster_in::{BODY_STALL_TIMEOUT, ClusterRead},
            cluster_out::ClusterWrite,
            identify_in::WriteIdentifyResponse,
            identify_out::ReadIdentifyResponse,
            negotiate::NegotiateState,
            rpc::{
                AcquiredRpcResponse, RpcCodec, RpcIn, RpcOut, RpcReadRequest, RpcReadResponse,
                RpcWriteRequest, RpcWriteResponse,
            },
        },
    },
};

const FIN_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Default)]
#[allow(clippy::large_enum_variant)]
pub enum StreamState {
    Negotiate(NegotiateState),
    Gossip {
        read: GossipReadState,
        write: GossipWriteState,
    },
    Cluster {
        read: ClusterRead,
        write: ClusterWrite,
    },
    IncomingRpc {
        rpc: RpcIn,
    },
    OutgoingRpc {
        rpc: RpcOut,
        max_chunks: u64,
        requested_range: Option<SlotRange>,
    },
    IncomingIdentify(WriteIdentifyResponse),
    OutgoingIdentify(ReadIdentifyResponse),
    /// The response is complete but its FIN is not here yet. Stopping the
    /// stream now would send STOP_SENDING for data already sent in full.
    AwaitingFin {
        deadline: Instant,
    },
    #[default]
    Finished,
}

enum InboundRpcAdmission {
    Admit,
    RateLimited,
    Drop,
}

fn admit_inbound_rpc(
    limits: &mut RpcRateLimitSet,
    stream_id: P2pStreamId,
    request: &RpcRequest<routes::NetworkProcessing>,
    now: Instant,
    rpc_in: &TProducer,
) -> InboundRpcAdmission {
    let protocol = request.protocol();
    let tokens = request.rate_limit_tokens(rpc_in).unwrap_or(1);
    match limits.admit_inbound(protocol, tokens, now) {
        RpcRateLimit::Allowed => InboundRpcAdmission::Admit,
        RpcRateLimit::TooLarge | RpcRateLimit::TooSoon => {
            silver_log::debug!(?stream_id, ?protocol, tokens, "inbound rpc request rate limited");
            if protocol == StreamProtocol::Goodbye {
                InboundRpcAdmission::Drop
            } else {
                InboundRpcAdmission::RateLimited
            }
        }
    }
}

impl StreamState {
    pub fn new_inbound() -> Self {
        Self::Negotiate(NegotiateState::new_inbound())
    }

    pub fn new_outbound(protocol: StreamProtocol) -> Self {
        Self::Negotiate(NegotiateState::new_outbound(protocol))
    }

    /// Cheap variant name for diagnostics (stream-error logging). Captured
    /// before `spin` consumes the state so a teardown log can report which
    /// phase the stream was in.
    pub fn name(&self) -> &'static str {
        match self {
            StreamState::Negotiate(_) => "Negotiate",
            StreamState::Gossip { .. } => "Gossip",
            StreamState::Cluster { .. } => "Cluster",
            StreamState::IncomingRpc { .. } => "IncomingRpc",
            StreamState::OutgoingRpc { .. } => "OutgoingRpc",
            StreamState::IncomingIdentify(_) => "IncomingIdentify",
            StreamState::OutgoingIdentify(_) => "OutgoingIdentify",
            StreamState::AwaitingFin { .. } => "AwaitingFin",
            StreamState::Finished => "Finished",
        }
    }

    pub fn is_complete(&self) -> bool {
        match self {
            StreamState::Negotiate(_) => false,
            StreamState::Gossip { read, write } => {
                matches!(read, GossipReadState::Closed) && matches!(write, GossipWriteState::Idle)
            }
            StreamState::IncomingRpc { rpc, .. } => {
                matches!(rpc, RpcIn::WriteResponse(RpcWriteResponse::Idle | RpcWriteResponse::Done))
            }
            StreamState::OutgoingRpc { rpc, .. } => {
                matches!(rpc, RpcOut::ReadResponse(RpcReadResponse::ReadingPrefix { read, .. }) if *read == 0)
            }
            StreamState::IncomingIdentify(write) => matches!(write, WriteIdentifyResponse::Done),
            StreamState::OutgoingIdentify(_) => false,
            StreamState::Cluster { read, write } => {
                matches!(read, ClusterRead::Closed) && matches!(write, ClusterWrite::Idle)
            }
            StreamState::AwaitingFin { .. } | StreamState::Finished => true,
        }
    }

    /// Parked waiting on a tcache reservation. Space frees when another tile
    /// consumes — no quinn event fires, so the owner must poll-retry.
    pub fn reading_gossip_body(&self) -> bool {
        matches!(self, StreamState::Gossip { read: GossipReadState::ReadingBody { .. }, .. })
    }

    pub fn awaiting_alloc(&self) -> bool {
        matches!(
            self,
            StreamState::Gossip { read: GossipReadState::AllocBody { .. }, .. } |
                StreamState::IncomingRpc {
                    rpc: RpcIn::ReadRequest(RpcReadRequest::AllocBody { .. }),
                    ..
                } |
                StreamState::OutgoingRpc {
                    rpc: RpcOut::ReadResponse(RpcReadResponse::AllocBody { .. }),
                    ..
                } |
                StreamState::Cluster { read: ClusterRead::AllocBody { .. }, .. }
        )
    }

    /// Read side yielded with input that may sit in quinn unannounced.
    pub fn read_yielded(&self) -> bool {
        matches!(self, StreamState::Gossip { read: GossipReadState::Yielded { .. }, .. })
    }

    #[cfg(test)]
    pub(crate) fn reading_request_state() -> Self {
        Self::IncomingRpc { rpc: RpcIn::ReadRequest(RpcReadRequest::default()) }
    }

    pub fn reading_request(&self) -> bool {
        matches!(self, StreamState::IncomingRpc { rpc: RpcIn::ReadRequest(_) })
    }

    /// Write side parked idle, able to pull a queued outbound msg. Starting
    /// that pull is spin-only work — no quinn event fires for it. Mid-write
    /// parks are excluded: they are write-blocked and Writable re-drives
    /// them; re-spinning would busy-loop until the peer grants credit.
    pub fn write_idle(&self) -> bool {
        matches!(
            self,
            StreamState::Gossip { write: GossipWriteState::Idle, .. } |
                StreamState::IncomingRpc {
                    rpc: RpcIn::WriteResponse(RpcWriteResponse::Idle),
                    ..
                }
        )
    }

    /// Instant at which this state times out if not spun; `None` when no
    /// timeout applies. A silent peer produces no quinn event, so the owner
    /// must arrange a spin at this deadline.
    pub fn deadline(&self) -> Option<Instant> {
        match self {
            StreamState::OutgoingRpc { rpc: RpcOut::ReadResponse(read_response), .. } => {
                read_response.deadline()
            }
            StreamState::Gossip { read, .. } => read.deadline(),
            StreamState::Cluster { read: ClusterRead::ReadingBody { last_read, .. }, .. } => {
                Some(*last_read + BODY_STALL_TIMEOUT)
            }
            StreamState::AwaitingFin { deadline } => Some(*deadline),
            _ => None,
        }
    }

    pub fn in_setup(&self) -> bool {
        matches!(
            self,
            StreamState::Negotiate(_) |
                StreamState::OutgoingIdentify(_) |
                StreamState::IncomingIdentify(_) |
                StreamState::OutgoingRpc { rpc: RpcOut::WriteRequest(_), .. }
        )
    }

    pub fn is_receive_only(&self, protocol: StreamProtocol) -> bool {
        match self {
            StreamState::Negotiate(state) => matches!(state, NegotiateState::OutReading { .. }),
            StreamState::Gossip { read, write } => {
                matches!(write, GossipWriteState::Idle) && !matches!(read, GossipReadState::Closed)
            }
            StreamState::IncomingRpc { .. } => protocol == StreamProtocol::Goodbye,
            StreamState::OutgoingRpc { rpc, .. } => {
                matches!(rpc, RpcOut::ReadResponse(_)) || protocol == StreamProtocol::Metadata
            }
            StreamState::IncomingIdentify(_) => false,
            StreamState::OutgoingIdentify(_) => true,
            StreamState::Cluster { .. } => false,
            StreamState::AwaitingFin { .. } | StreamState::Finished => true,
        }
    }

    // TODO unused pending a recv-EOF hook (`StreamEvent::{Finished,Stopped}`
    // are send-half only): on recv-EOF this emits the synthetic
    // `RpcResponse::Complete` terminator.
    #[allow(dead_code)]
    pub fn on_close<F>(&self, p2p_id: &P2pStreamId, emit: &mut F)
    where
        F: FnMut(NetEvent),
    {
        if p2p_id.protocol().has_multipart_response() &&
            let StreamState::OutgoingRpc {
                rpc: RpcOut::ReadResponse(RpcReadResponse::ReadingPrefix { app_id, .. }),
                ..
            } = self
        {
            emit(NetEvent::RpcInbound(RpcInbound::Response(RpcResponseInbound {
                application_id: *app_id,
                stream_id: *p2p_id,
                requested_range: None,
                response: RpcResponse::Complete,
            })))
        }
    }

    /// Step the stream state.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn spin<S, F>(
        self,
        io: &mut S,
        id: &mut P2pStreamId,
        context: &mut Context,
        codec: Option<&mut RpcCodec>,
        now: Instant,
        inbound_limits: &mut InboundRateLimits,
        emit: &mut F,
    ) -> Result<Self, StreamError>
    where
        S: StreamIo,
        F: FnMut(NetEvent),
    {
        match self {
            StreamState::Negotiate(negotiate_state) => {
                match negotiate_state.spin(id.stream_id(), io)? {
                    NegotiateState::Done(stream_protocol) => {
                        // Pin the negotiated protocol onto the stream id
                        // so downstream dispatch — and the gossip handler's
                        // per-stream extension tracking — sees the version.
                        id.set_protocol(stream_protocol);
                        match stream_protocol {
                            StreamProtocol::Unset => unreachable!(),
                            StreamProtocol::GossipSub | StreamProtocol::GossipSubV13 => {
                                // 1.3 requires the extensions announcement in
                                // the first RPC of each stream we write on;
                                // starting here covers stream recreation.
                                let announce = stream_protocol == StreamProtocol::GossipSubV13 &&
                                    !id.is_incoming();
                                Ok(Self::Gossip {
                                    read: GossipReadState::default(),
                                    write: if announce {
                                        GossipWriteState::Announcing {
                                            written: 0,
                                            partial_columns: context
                                                .reader
                                                .is_open(TCacheId::ControlSlot),
                                        }
                                    } else {
                                        GossipWriteState::Idle
                                    },
                                })
                            }
                            StreamProtocol::Cluster => match context.raft_id(id.peer()) {
                                Some(raft_id) => Ok(Self::Cluster {
                                    read: ClusterRead::new(raft_id),
                                    write: ClusterWrite::Idle,
                                }),
                                None => Err(StreamError::StreamRejected),
                            },
                            StreamProtocol::Identity => {
                                if id.is_incoming() {
                                    let mut identify = context
                                        .identify
                                        .clone()
                                        .ok_or(StreamError::StreamRejected)?;
                                    silver_log::trace!(
                                        "send identify protocols: {:?}",
                                        identify.protocols
                                    );
                                    identify.observedAddr =
                                        Some(encode_observed_addr(&io.remote_addr()));
                                    let identify_protobuf = identify.encode_to_vec();
                                    Ok(Self::IncomingIdentify(WriteIdentifyResponse::new(
                                        identify_protobuf,
                                    )?))
                                } else {
                                    io.close_write(id.stream_id())?;
                                    Ok(Self::OutgoingIdentify(ReadIdentifyResponse::default()))
                                }
                            }
                            rpc => {
                                if id.is_incoming() {
                                    if rpc == StreamProtocol::Metadata {
                                        // Per spec MetaData has no request body —
                                        // emit the inbound request now so the
                                        // controller can issue a response without
                                        // silver trying to read a non-existent
                                        // varint+snappy body off the wire.
                                        let request = RpcRequest::MetaData;
                                        match admit_inbound_rpc(
                                            &mut inbound_limits.rpc,
                                            *id,
                                            &request,
                                            now,
                                            &context.rpc_producer,
                                        ) {
                                            InboundRpcAdmission::Admit => {
                                                emit(NetEvent::RpcInbound(RpcInbound::Request(
                                                    RpcRequestInbound { stream_id: *id, request },
                                                )));
                                                Ok(Self::IncomingRpc {
                                                    rpc: RpcIn::WriteResponse(
                                                        RpcWriteResponse::Idle,
                                                    ),
                                                })
                                            }
                                            InboundRpcAdmission::RateLimited => {
                                                Ok(Self::IncomingRpc {
                                                    rpc: RpcIn::WriteResponse(
                                                        RpcWriteResponse::new(
                                                            AcquiredRpcResponse::rate_limited(),
                                                        )?,
                                                    ),
                                                })
                                            }
                                            InboundRpcAdmission::Drop => {
                                                io.close_write(id.stream_id())?;
                                                Ok(Self::Finished)
                                            }
                                        }
                                    } else {
                                        Ok(Self::IncomingRpc {
                                            rpc: RpcIn::ReadRequest(RpcReadRequest::default()),
                                        })
                                    }
                                } else {
                                    let (app_id, request) = match io.rpc_next() {
                                        Some(AcquiredRpcOutbound::Request(req)) => {
                                            (req.application_id, req.request)
                                        }
                                        _ => return Err(StreamError::InvalidRpc),
                                    };
                                    let max_chunks = request.max_response_chunks()?;
                                    let requested_range = request.requested_range();
                                    Ok(Self::OutgoingRpc {
                                        rpc: RpcOut::WriteRequest(RpcWriteRequest::new(
                                            app_id, request,
                                        )?),
                                        max_chunks,
                                        requested_range,
                                    })
                                }
                            }
                        }
                    }
                    other => Ok(Self::Negotiate(other)),
                }
            }
            StreamState::Gossip { mut read, mut write } => {
                read = read.spin(
                    io,
                    &mut context.gossip_producer,
                    &mut context.evict_ingress,
                    id,
                    now,
                    inbound_limits,
                    emit,
                )?;
                write = write.spin(io, id, emit)?;

                if matches!(read, GossipReadState::Closed) && id.is_incoming() {
                    // read closed on incoming gossip stream - terminate.
                    Ok(Self::Finished)
                } else {
                    Ok(Self::Gossip { read, write })
                }
            }
            StreamState::Cluster { mut read, mut write } => {
                if context.raft_id(id.peer()).is_none() {
                    return Err(StreamError::StreamRejected);
                }
                read = read.spin(io, &mut context.cluster_inbound_producer, id, now, emit)?;
                write = write.spin(io, id)?;

                if matches!(read, ClusterRead::Closed) {
                    Ok(Self::Finished)
                } else {
                    Ok(Self::Cluster { read, write })
                }
            }
            StreamState::IncomingRpc { rpc } => {
                let codec = codec.ok_or(StreamError::InvalidRpc)?;
                match rpc {
                    RpcIn::ReadRequest(read_request) => {
                        match read_request.spin(
                            io,
                            id,
                            &mut context.rpc_producer,
                            &mut codec.dec,
                        )? {
                            RpcReadRequest::Complete { msg } => {
                                match admit_inbound_rpc(
                                    &mut inbound_limits.rpc,
                                    *id,
                                    &msg,
                                    now,
                                    &context.rpc_producer,
                                ) {
                                    InboundRpcAdmission::Admit => {
                                        emit(NetEvent::RpcInbound(RpcInbound::Request(
                                            RpcRequestInbound { stream_id: *id, request: msg },
                                        )));
                                        Ok(Self::IncomingRpc {
                                            rpc: RpcIn::WriteResponse(RpcWriteResponse::Idle),
                                        })
                                    }
                                    InboundRpcAdmission::RateLimited => Self::IncomingRpc {
                                        rpc: RpcIn::WriteResponse(RpcWriteResponse::new(
                                            AcquiredRpcResponse::rate_limited(),
                                        )?),
                                    }
                                    .spin(io, id, context, Some(codec), now, inbound_limits, emit),
                                    InboundRpcAdmission::Drop => {
                                        io.close_write(id.stream_id())?;
                                        Ok(Self::Finished)
                                    }
                                }
                            }
                            other => Ok(Self::IncomingRpc { rpc: RpcIn::ReadRequest(other) }),
                        }
                    }
                    RpcIn::WriteResponse(mut write_response) => {
                        write_response = write_response.spin(id, io, &mut codec.enc)?;
                        if matches!(write_response, RpcWriteResponse::Done) {
                            return Ok(Self::Finished);
                        }
                        Ok(Self::IncomingRpc { rpc: RpcIn::WriteResponse(write_response) })
                    }
                }
            }
            StreamState::OutgoingRpc { rpc, max_chunks, requested_range } => {
                let codec = codec.ok_or(StreamError::InvalidRpc)?;
                match rpc {
                    RpcOut::WriteRequest(write_request) => {
                        match write_request.spin(id, io, &mut codec.enc)? {
                            RpcWriteRequest::Complete(app_id) => {
                                // close write side
                                io.close_write(id.stream_id())?;

                                if id.protocol() == StreamProtocol::Goodbye {
                                    Ok(Self::Finished)
                                } else {
                                    let read = RpcReadResponse::new(app_id, 0, now, &mut codec.dec);
                                    Ok(Self::OutgoingRpc {
                                        rpc: RpcOut::ReadResponse(read),
                                        max_chunks,
                                        requested_range,
                                    })
                                }
                            }
                            other => Ok(Self::OutgoingRpc {
                                rpc: RpcOut::WriteRequest(other),
                                max_chunks,
                                requested_range,
                            }),
                        }
                    }
                    RpcOut::ReadResponse(read_response) => {
                        let mut read_response = read_response;
                        loop {
                            match read_response.spin(
                                io,
                                id,
                                now,
                                context.response_producer(id.protocol()),
                                &mut codec.dec,
                            )? {
                                RpcReadResponse::Complete { app_id, chunk, msg } => {
                                    // For multipart, `RpcResponse::Complete` is the
                                    // synthetic terminator emitted on recv-EOF — at
                                    // that point the stream is done from our side
                                    // and re-arming `ReadingPrefix` would just hit
                                    // `ClosedStream` on the next poll, tripping the
                                    // spin error path and a spurious
                                    // `P2pStreamClosed` peer-score hit. Re-arm only
                                    // for non-terminator chunks; transition to
                                    // `Finished` on `Complete`/`Error`.
                                    let terminal = !id.protocol().has_multipart_response() ||
                                        matches!(
                                            msg,
                                            RpcResponse::Complete | RpcResponse::Error { .. }
                                        );
                                    if !terminal && u64::from(chunk) >= max_chunks {
                                        silver_log::debug!(
                                            ?id,
                                            chunk,
                                            max_chunks,
                                            "rpc response exceeds the requested chunks"
                                        );
                                        return Err(StreamError::ExcessResponseChunks);
                                    }
                                    emit(NetEvent::RpcInbound(RpcInbound::Response(
                                        RpcResponseInbound {
                                            application_id: app_id,
                                            stream_id: *id,
                                            requested_range,
                                            response: msg,
                                        },
                                    )));
                                    if terminal {
                                        io.close_write(id.stream_id())?;
                                        return Ok(Self::await_fin(io, id, now, now + FIN_TIMEOUT));
                                    }
                                    // Loop: the next chunk may already be buffered
                                    // in quinn with no further Readable coming.
                                    read_response = RpcReadResponse::new(
                                        app_id,
                                        chunk + 1,
                                        now,
                                        &mut codec.dec,
                                    );
                                }
                                other => {
                                    return Ok(Self::OutgoingRpc {
                                        rpc: RpcOut::ReadResponse(other),
                                        max_chunks,
                                        requested_range,
                                    });
                                }
                            }
                        }
                    }
                }
            }
            StreamState::IncomingIdentify(incoming_identify) => {
                match incoming_identify.spin(id, io)? {
                    WriteIdentifyResponse::Done => {
                        io.close_write(id.stream_id())?;
                        Ok(Self::Finished)
                    }
                    other => Ok(Self::IncomingIdentify(other)),
                }
            }
            StreamState::OutgoingIdentify(outgoing_identify) => {
                match outgoing_identify.spin(io, id)? {
                    ReadIdentifyResponse::Complete { identify } => {
                        io.close_write(id.stream_id())?;
                        emit(NetEvent::PeerIdentify { peer: id.peer(), identify });
                        Ok(Self::await_fin(io, id, now, now + FIN_TIMEOUT))
                    }
                    other => Ok(Self::OutgoingIdentify(other)),
                }
            }
            StreamState::AwaitingFin { deadline } => Ok(Self::await_fin(io, id, now, deadline)),
            StreamState::Finished => Err(StreamError::StreamClosed),
        }
    }

    fn await_fin<S: StreamIo>(
        io: &mut S,
        id: &P2pStreamId,
        now: Instant,
        deadline: Instant,
    ) -> Self {
        let blocked = matches!(io.read_from_stream(id.stream_id(), &mut [0; 1]), Ok(0));
        if blocked && now < deadline { Self::AwaitingFin { deadline } } else { Self::Finished }
    }
}

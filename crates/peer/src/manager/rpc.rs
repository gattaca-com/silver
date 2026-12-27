use std::{mem, ops::Deref, time::Instant};

use flux_profiler::timed;
use silver_common::{
    AvoidedPeers, DataKind, Origin, P2pSend, PeerConnectionId, PeerControl, PeerEvent, PeerStatus,
    RpcInbound, RpcOffence, RpcOutbound, RpcRequest, RpcRequestInbound, RpcRequestOutbound,
    RpcResponse, RpcResponseInbound, RpcResponseOutbound, RpcSeverity, Scope, StreamProtocol,
    SyncRequest,
    rpc_rate_limit::RPC_ERR_RATE_LIMITED,
    ssz_view::{MetadataView, StatusView},
};

use crate::{PeerManager, manager::attempts::OutboundAttempt, state::ColumnRange};

/// Per-peer cap on outstanding RPC requests per protocol. Bounds load on any
/// single peer and keeps fan-out useful when many ranges are pending.
pub(super) const MAX_RPC_PROTOCOL_IN_FLIGHT: u32 = 2;

#[derive(Clone, Copy)]
pub(super) struct ColumnCandidate {
    peer: PeerConnectionId,
    /// The requested columns it custodies.
    custody: u128,
    /// A custody claim costs nothing to make, so what the peer has served
    /// ranks ahead of it.
    columns_owed: u32,
    priority: (bool, f64),
}

/// Cap on concurrent by-root column requests across all peers.
pub(crate) const MAX_COLUMN_ROOT_REQUESTS: usize = 4;

/// Result-byte values for eth2 RPC error chunks. Per
/// `consensus-specs/p2p-interface.md`, only 0x01..=0x03 are spec-defined and
/// [0x04, 0x7f] is RESERVED; codes >= 0x80 are client extensions. 0x8b is
/// lighthouse's `RateLimited`. Prysm overloads 0x01 (`InvalidRequest`) for
/// rate limiting, which is indistinguishable from a genuine malformed request.
const RPC_ERR_INVALID_REQUEST: u8 = 0x01;
const RPC_ERR_SERVER_ERROR: u8 = 0x02;
const RPC_ERR_RESOURCE_UNAVAILABLE: u8 = 0x03;
/// Map a received `RpcResponse::Error` to an `RpcSeverity`. Returns `None`
/// when the error is informational and shouldn't impact peer score (notably
/// `ResourceUnavailable` for blob/column-by-root, where missing data is
/// expected). All RpcResponse::Error events at this layer are responses to
/// requests **we** initiated (the inbound branch handles request parsing
/// errors separately via the network tile), so direction is always
/// "outgoing-from-us". Whether the peer owed the data depends on the request
/// and the peer's Status.
fn severity_for_error_response(
    code: u8,
    protocol: StreamProtocol,
    owed: bool,
) -> Option<RpcSeverity> {
    match code {
        // Peer says our request was malformed. Either we're buggy or peer is
        // — LowTolerance gives a few strikes before disconnect.
        RPC_ERR_INVALID_REQUEST => Some(RpcSeverity::LowTolerance),
        // Peer's internal trouble. Not malicious — tolerate, but track.
        RPC_ERR_SERVER_ERROR => Some(RpcSeverity::MidTolerance),
        // Nothing was owed, so nothing was withheld: see `owed_the_request`.
        RPC_ERR_RESOURCE_UNAVAILABLE if !owed => None,
        RPC_ERR_RESOURCE_UNAVAILABLE => match protocol {
            // Peer can't serve blocks they should have. Useless to keep
            // around — ban (mirrors lighthouse for outbound block sync).
            StreamProtocol::BeaconBlocksByRange | StreamProtocol::BeaconBlocksByRoot => {
                Some(RpcSeverity::Fatal)
            }
            // By-root is naturally sparse: many peers won't custody every
            // requested root. No penalty.
            StreamProtocol::DataColumnSidecarsByRoot => None,
            // By-range — peer should custody columns in their group;
            // missing column data is suspicious but not necessarily
            // malicious.
            StreamProtocol::DataColumnSidecarsByRange => Some(RpcSeverity::MidTolerance),
            // Status/Ping/Goodbye/MetaData/Identity/GossipSub — odd but
            // not abusive.
            _ => Some(RpcSeverity::HighTolerance),
        },
        // Lighthouse's rate-limit signal (0x8b). We're hammering them, not
        // misbehaviour — moderate, decaying penalty rotates us off this backer
        // without banning. Prysm's code-0x01 rate limit can't be told apart
        // from a real malformed request and lands on the arm above.
        RPC_ERR_RATE_LIMITED => Some(RpcSeverity::MidTolerance),
        // Unknown / reserved code. Spec may add new codes — forward-compat
        // mild penalty rather than crash.
        _ => Some(RpcSeverity::HighTolerance),
    }
}

/// Does this `response` terminate an outbound RPC stream we initiated?
/// Single-chunk protocols (Status/Ping/MetaData/Goodbye) have no `Complete`
/// sentinel — the one response chunk is the terminator. Multi-chunk
/// protocols (BlocksBy*, DataColumnSidecars*) terminate only on
/// `Complete` or `Error`; intermediate `BeaconBlock`/`DataColumnSidecar`
/// chunks are not terminal.
fn is_terminal_response(protocol: StreamProtocol, response: &RpcResponse) -> bool {
    !protocol.has_multipart_response() ||
        matches!(response, RpcResponse::Complete | RpcResponse::Error { .. })
}

impl PeerManager {
    fn outbound_has_capacity(
        &self,
        peer: PeerConnectionId,
        protocol: StreamProtocol,
        tokens: u64,
        now: Instant,
        max_in_flight: u32,
    ) -> bool {
        self.peers.get(&peer).is_some_and(|peer_state| {
            peer_state.outbound_has_capacity(peer, protocol, tokens, now, max_in_flight)
        })
    }

    fn try_admit(
        &mut self,
        peer: PeerConnectionId,
        protocol: StreamProtocol,
        tokens: u64,
        now: Instant,
        claim_in_flight: bool,
    ) -> bool {
        self.peers.get_mut(&peer).is_some_and(|peer_state| {
            peer_state.try_admit_outbound(peer, protocol, tokens, now, claim_in_flight)
        })
    }

    fn holds_slots_from(&self, peer: PeerConnectionId, asking_for: u64) -> bool {
        match self.database.earliest_available_slot(peer) {
            Some(earliest) if asking_for < earliest => {
                silver_log::trace!(
                    ?peer,
                    asking_for,
                    earliest,
                    "request precedes peer's earliest slot"
                );
                false
            }
            _ => true,
        }
    }

    /// Whether `peer` was obliged to hold what request `request_id` asked it
    /// for.
    fn owed_the_request(
        &self,
        peer: PeerConnectionId,
        request_id: u64,
        protocol: StreamProtocol,
    ) -> bool {
        let Some(attempt) = self.outbound_attempts.iter().find(|attempt| {
            attempt.request_id == request_id &&
                attempt.peer_id == peer &&
                attempt.request.protocol() == protocol
        }) else {
            return protocol != StreamProtocol::BeaconBlocksByRoot;
        };

        if protocol == StreamProtocol::BeaconBlocksByRoot {
            let Scope::Root { root, .. } = attempt.request.scope else { return false };
            // Status gives an exact slot only for the advertised head root.
            return self.database.peer_status_bytes(peer).is_some_and(|status| {
                StatusView::head_root(status) == &root &&
                    StatusView::earliest_available_slot(status)
                        .is_some_and(|earliest| earliest <= StatusView::head_slot(status))
            });
        }

        if attempt.request.origin == Origin::Live {
            return true;
        }
        // A historical root may be from another fork even within the peer's advertised
        // range.
        let Scope::Range { start, .. } = attempt.request.scope else { return false };
        self.database.earliest_available_slot(peer).is_some_and(|earliest| start >= earliest)
    }

    /// Peers that advertise the protocol, hold the slots asked for, and custody
    /// some of `request.columns`. These do not change while one request is
    /// placed, so they are gathered once.
    fn column_candidates_for(
        &self,
        request: &SyncRequest,
    ) -> impl Iterator<Item = ColumnCandidate> + '_ {
        // By-range only: a peer whose claimed head is below the range start
        // could not cover one requested slot, so its `Complete` proves nothing.
        let (first_slot, min_head) = match request.scope {
            Scope::Range { start, .. } => (start, start),
            Scope::Root { slot, .. } => (slot, 0),
        };
        let columns = request.columns;
        self.database.live_peers_supporting(request.protocol()).filter_map(move |p| {
            if min_head > 0 &&
                self.database.peer_status_bytes(p).map(StatusView::head_slot).unwrap_or(0) <
                    min_head
            {
                return None;
            }
            if !self.holds_slots_from(p, first_slot) {
                return None;
            }
            let custody = self.database.data_column_custody_groups_intersection(p, columns);
            if custody == 0 {
                return None;
            }
            let state = self.peers.get(&p)?;
            Some(ColumnCandidate {
                peer: p,
                custody,
                columns_owed: state.columns_owed,
                priority: state.rpc_priority(),
            })
        })
    }

    pub(super) fn can_hand_over(&self, attempt: &OutboundAttempt, now: Instant) -> bool {
        let request = &attempt.request;
        self.column_candidates_for(request).any(|candidate| {
            let (responsive, _) = candidate.priority;
            let tokens = SyncRequest { columns: candidate.custody, ..*request }.tokens();
            candidate.peer != attempt.peer_id &&
                responsive &&
                self.outbound_has_capacity(
                    candidate.peer,
                    request.protocol(),
                    tokens,
                    now,
                    MAX_RPC_PROTOCOL_IN_FLIGHT,
                )
        })
    }

    /// Prefer peers without a stall, then those that owe the fewest columns,
    /// then custody overlap and score.
    fn best_column_candidate(
        &self,
        candidates: &[ColumnCandidate],
        request: &SyncRequest,
        remaining: u128,
        now: Instant,
    ) -> Option<(usize, u128)> {
        let protocol = request.protocol();
        let max_in_flight = match request.origin {
            Origin::Backfill => MAX_RPC_PROTOCOL_IN_FLIGHT / 2,
            Origin::Live => MAX_RPC_PROTOCOL_IN_FLIGHT,
        };
        candidates
            .iter()
            .enumerate()
            .filter_map(|(index, candidate)| {
                let p = candidate.peer;
                let overlap = candidate.custody & remaining;
                silver_log::trace!(peer = ?p, overlap, remaining, "peer data columns overlap");
                if overlap == 0 {
                    return None;
                }
                let tokens = SyncRequest { columns: overlap, ..*request }.tokens();
                if !self.outbound_has_capacity(p, protocol, tokens, now, max_in_flight) {
                    silver_log::trace!(
                        peer = ?p,
                        tokens,
                        max_in_flight,
                        origin = ?request.origin,
                        "data columns peer lacks outbound rpc capacity"
                    );
                    return None;
                }
                // Only a live range moves the count, so only one is ranked on it.
                let owed = if request.is_live_range() { candidate.columns_owed } else { 0 };
                Some((index, overlap, owed, candidate.priority))
            })
            .max_by(|(_, a_columns, a_owed, a), (_, b_columns, b_owed, b)| {
                let ((a_preferred, a_score), (b_preferred, b_score)) = (a, b);
                a_preferred
                    .cmp(b_preferred)
                    .then_with(|| b_owed.cmp(a_owed))
                    .then_with(|| a_columns.count_ones().cmp(&b_columns.count_ones()))
                    .then_with(|| a_score.partial_cmp(b_score).unwrap_or(std::cmp::Ordering::Equal))
            })
            .map(|(index, overlap, ..)| (index, overlap))
    }

    /// Dispatch an inbound RPC event. For requests this gates on the
    /// per-peer rate limit, then handles Status/Ping/Goodbye/MetaData
    /// inline (response on `emit`); block/column/envelope requests are
    /// ignored here — the storage tile consumes the same `RpcInbound`
    /// stream and serves them. For responses this maps errors to severity,
    /// updates peer database via `handle_event`, and releases the outbound
    /// in-flight slot on a terminal chunk.
    pub fn on_rpc_inbound(
        &mut self,
        rpc: RpcInbound,
        now: Instant,
        emit: &mut impl FnMut(PeerControl),
    ) {
        silver_log::trace!(?rpc, "received rpc inbound");

        match rpc {
            RpcInbound::ConnectionClosed(_) => {}
            RpcInbound::Request(RpcRequestInbound { stream_id, request }) => {
                silver_log::debug!(?stream_id, "inbound rpc request");
                match request {
                    RpcRequest::StatusV1(status_v1) => {
                        self.handle_event(
                            PeerEvent::P2pPeerStatus {
                                p2p_peer: stream_id.peer(),
                                status_ssz: PeerStatus::V1(status_v1),
                            },
                            now,
                            emit,
                        );
                        if let Some(status) = self.status() {
                            let status_v1 = StatusView::as_v1(status).try_into().unwrap();
                            emit(PeerControl::P2pSend(P2pSend::Rpc(RpcOutbound::Response(
                                RpcResponseOutbound {
                                    stream_id,
                                    response: RpcResponse::StatusV1(status_v1),
                                },
                            ))));
                        } else {
                            let mut msg = [0u8; 256];
                            let err_bytes = "peer not initialised".as_bytes();
                            msg[..err_bytes.len()].copy_from_slice(err_bytes);
                            emit(PeerControl::P2pSend(P2pSend::Rpc(RpcOutbound::Response(
                                RpcResponseOutbound {
                                    stream_id,
                                    response: RpcResponse::Error {
                                        error: RPC_ERR_SERVER_ERROR,
                                        msg,
                                        len: err_bytes.len(),
                                    },
                                },
                            ))));
                        }
                    }
                    RpcRequest::StatusV2(status_v2) => {
                        self.handle_event(
                            PeerEvent::P2pPeerStatus {
                                p2p_peer: stream_id.peer(),
                                status_ssz: PeerStatus::V2(status_v2),
                            },
                            now,
                            emit,
                        );
                        if let Some(status) = self.status() {
                            emit(PeerControl::P2pSend(P2pSend::Rpc(RpcOutbound::Response(
                                RpcResponseOutbound {
                                    stream_id,
                                    response: RpcResponse::StatusV2(*status),
                                },
                            ))));
                        } else {
                            let mut msg = [0u8; 256];
                            let err_bytes = "peer not initialised".as_bytes();
                            msg[..err_bytes.len()].copy_from_slice(err_bytes);
                            emit(PeerControl::P2pSend(P2pSend::Rpc(RpcOutbound::Response(
                                RpcResponseOutbound {
                                    stream_id,
                                    response: RpcResponse::Error {
                                        error: RPC_ERR_SERVER_ERROR,
                                        msg,
                                        len: err_bytes.len(),
                                    },
                                },
                            ))));
                        }
                    }
                    RpcRequest::Ping(ping) => {
                        let current_peer_metadata_seq = self.peer_metadata_seq(stream_id.peer());
                        let metadata_seq = u64::from_le_bytes(ping);

                        let our_seq = MetadataView::seq_number(self.metadata()).to_le_bytes();

                        silver_log::debug!(?stream_id, "P2pSend ping response");
                        emit(PeerControl::P2pSend(P2pSend::Rpc(RpcOutbound::Response(
                            RpcResponseOutbound { stream_id, response: RpcResponse::Ping(our_seq) },
                        ))));

                        if !matches!(current_peer_metadata_seq, Some(seq) if seq == metadata_seq) &&
                            self.try_admit(
                                stream_id.peer(),
                                StreamProtocol::Metadata,
                                1,
                                now,
                                true,
                            )
                        {
                            emit(PeerControl::P2pSend(P2pSend::Rpc(RpcOutbound::Request(
                                RpcRequestOutbound {
                                    application_id: 0,
                                    peer: stream_id.peer(),
                                    request: RpcRequest::MetaData,
                                },
                            ))));
                        }
                    }
                    RpcRequest::Goodbye(goodbye) => {
                        crate::PeerCounters::GoodbyeReceived.inc();
                        self.handle_event(
                            PeerEvent::P2pPeerGoodbye {
                                p2p_peer: stream_id.peer(),
                                status: u64::from_le_bytes(goodbye),
                            },
                            now,
                            emit,
                        )
                    }
                    RpcRequest::MetaData => {
                        let metadata = *self.metadata();
                        emit(PeerControl::P2pSend(P2pSend::Rpc(RpcOutbound::Response(
                            RpcResponseOutbound {
                                stream_id,
                                response: RpcResponse::MetaData(metadata),
                            },
                        ))));
                    }
                    RpcRequest::BlocksByRange(_) |
                    RpcRequest::BlockByRoot(_) |
                    RpcRequest::DataColumnsByRange { .. } |
                    RpcRequest::DataColumnsByRoot(_) |
                    RpcRequest::ExecutionPayloadEnvelopesByRange(_) |
                    RpcRequest::ExecutionPayloadEnvelopesByRoot(_) => {}
                }
            }
            RpcInbound::Response(RpcResponseInbound {
                application_id,
                stream_id,
                response,
                ..
            }) => {
                let terminal_protocol = is_terminal_response(stream_id.protocol(), &response)
                    .then_some(stream_id.protocol());
                if let Some(protocol) = terminal_protocol &&
                    !self.accepts_rpc_termination(
                        Some(application_id),
                        stream_id.peer(),
                        protocol,
                    )
                {
                    self.finish_rpc_cancellation(application_id, stream_id.peer(), protocol);
                    return;
                }
                let completed_ok = matches!(response, RpcResponse::Complete);
                let progress_protocol = matches!(
                    response,
                    RpcResponse::BeaconBlock { .. } |
                        RpcResponse::DataColumnSidecar { .. } |
                        RpcResponse::ExecutionPayloadEnvelope { .. }
                )
                .then_some(stream_id.protocol());
                match response {
                    RpcResponse::StatusV1(status_v1) => self.handle_event(
                        PeerEvent::P2pPeerStatus {
                            p2p_peer: stream_id.peer(),
                            status_ssz: PeerStatus::V1(status_v1),
                        },
                        now,
                        emit,
                    ),
                    RpcResponse::StatusV2(status_v2) => self.handle_event(
                        PeerEvent::P2pPeerStatus {
                            p2p_peer: stream_id.peer(),
                            status_ssz: PeerStatus::V2(status_v2),
                        },
                        now,
                        emit,
                    ),
                    RpcResponse::Ping(ping) => {
                        let current_peer_metadata_seq = self.peer_metadata_seq(stream_id.peer());
                        let metadata_seq = u64::from_le_bytes(ping);
                        if !matches!(current_peer_metadata_seq, Some(seq) if seq == metadata_seq) &&
                            self.try_admit(
                                stream_id.peer(),
                                StreamProtocol::Metadata,
                                1,
                                now,
                                true,
                            )
                        {
                            emit(PeerControl::P2pSend(P2pSend::Rpc(RpcOutbound::Request(
                                RpcRequestOutbound {
                                    application_id: 0,
                                    peer: stream_id.peer(),
                                    request: RpcRequest::MetaData,
                                },
                            ))));
                        }
                    }
                    RpcResponse::MetaData(metadata_ssz) => self.handle_event(
                        PeerEvent::P2pPeerMetadata { p2p_peer: stream_id.peer(), metadata_ssz },
                        now,
                        emit,
                    ),
                    RpcResponse::Error { error, msg, len } => {
                        let err = String::from_utf8_lossy(&msg[..len]);
                        silver_log::error!(
                            error,
                            err = err.deref(),
                            application_id,
                            ?stream_id,
                            "rpc error response"
                        );

                        let protocol = stream_id.protocol();
                        let owed = error != RPC_ERR_RESOURCE_UNAVAILABLE ||
                            self.owed_the_request(stream_id.peer(), application_id, protocol);
                        if let Some(severity) = severity_for_error_response(error, protocol, owed) {
                            self.handle_event(
                                PeerEvent::RpcMisbehaviour {
                                    p2p_peer: stream_id.peer(),
                                    severity,
                                    offence: RpcOffence::ErrorResponse,
                                },
                                now,
                                emit,
                            );
                        }
                    }
                    RpcResponse::Complete => {
                        silver_log::debug!("complete for {stream_id:?}");
                    }
                    _ => {}
                }
                if let Some(protocol) = terminal_protocol {
                    if let Some(peer) = self.peers.get_mut(&stream_id.peer()) {
                        peer.outbound_in_flight[protocol.ordinal() as usize] =
                            peer.outbound_in_flight[protocol.ordinal() as usize].saturating_sub(1);

                        silver_log::debug!(
                            ?stream_id,
                            "peer in-flight count is now: {}",
                            peer.outbound_in_flight[protocol.ordinal() as usize]
                        );
                    }
                    self.finish_attempt(application_id, stream_id.peer(), protocol, completed_ok);
                }
                if let Some(protocol) = progress_protocol {
                    self.progress_outbound_attempt(application_id, stream_id.peer(), protocol, now);
                }
            }
        }
    }

    fn control_event(request: SyncRequest, request_id: u64, peer: PeerConnectionId) -> PeerControl {
        let rpc = |req| {
            PeerControl::P2pSend(P2pSend::Rpc(RpcOutbound::Request(RpcRequestOutbound {
                application_id: request_id,
                peer,
                request: req,
            })))
        };
        match (request.kind, request.scope) {
            (DataKind::Block, Scope::Range { start, count }) => {
                rpc(RpcRequest::blocks_by_range(start, count))
            }
            (DataKind::Envelope, Scope::Range { start, count }) => {
                rpc(RpcRequest::envelopes_by_range(start, count))
            }
            (DataKind::Columns, Scope::Range { start, count }) => {
                rpc(RpcRequest::data_columns_by_range(start, count, request.columns))
            }
            (DataKind::Block, Scope::Root { root: block_root, .. }) => {
                PeerControl::P2pBlockByRootRequest { app_id: request_id, peer, block_root }
            }
            (DataKind::Envelope, Scope::Root { root: block_root, .. }) => {
                PeerControl::P2pEnvelopeByRootRequest { app_id: request_id, peer, block_root }
            }
            (DataKind::Columns, Scope::Root { root: block_root, .. }) => {
                PeerControl::P2pDataColumnsRequest {
                    app_id: request_id,
                    peer,
                    block_root,
                    columns: request.columns,
                }
            }
        }
    }

    fn send(
        &mut self,
        peer: PeerConnectionId,
        request: SyncRequest,
        request_id: u64,
        now: Instant,
        emit: &mut impl FnMut(PeerControl),
    ) -> bool {
        let protocol = request.protocol();
        if !self.try_admit(peer, protocol, request.tokens(), now, true) {
            return false;
        }
        emit(Self::control_event(request, request_id, peer));
        self.track_outbound_attempt(OutboundAttempt {
            request_id,
            peer_id: peer,
            request,
            started_at: now,
            last_progress_at: now,
            cancelling: false,
            siblings_clean: true,
        });
        true
    }

    #[timed]
    pub fn place(
        &mut self,
        request: SyncRequest,
        request_id: u64,
        exclude: Option<PeerConnectionId>,
        avoid: AvoidedPeers,
        now: Instant,
        emit: &mut impl FnMut(PeerControl),
    ) -> bool {
        if self.column_root_requests_saturated(&request) {
            return false;
        }
        match request.kind {
            DataKind::Columns => self.place_across_custody(request, request_id, now, emit),
            DataKind::Block | DataKind::Envelope => {
                self.place_with_one(request, request_id, exclude, avoid, now, emit)
            }
        }
    }

    fn column_root_requests_saturated(&self, request: &SyncRequest) -> bool {
        let Scope::Root { root, .. } = request.scope else { return false };
        if request.kind != DataKind::Columns {
            return false;
        }

        let mut seen = [0u64; MAX_COLUMN_ROOT_REQUESTS];
        let mut distinct = 0;
        for attempt in &self.outbound_attempts {
            let held = &attempt.request;
            if held.kind != DataKind::Columns {
                continue;
            }
            let Scope::Root { root: held_root, .. } = held.scope else { continue };
            if held_root == root {
                return true;
            }
            if seen[..distinct].contains(&attempt.request_id) {
                continue;
            }
            if distinct == MAX_COLUMN_ROOT_REQUESTS {
                return true;
            }
            seen[distinct] = attempt.request_id;
            distinct += 1;
        }
        false
    }

    #[timed]
    fn place_with_one(
        &mut self,
        request: SyncRequest,
        request_id: u64,
        exclude: Option<PeerConnectionId>,
        avoid: AvoidedPeers,
        now: Instant,
        emit: &mut impl FnMut(PeerControl),
    ) -> bool {
        let (protocol, tokens) = (request.protocol(), request.tokens());
        let first_slot = match request.scope {
            Scope::Range { start, .. } => start,
            Scope::Root { slot, .. } => slot,
        };
        let block_root = match request.scope {
            Scope::Root { root, .. }
                if request.kind == DataKind::Block && request.origin == Origin::Live =>
            {
                Some(root)
            }
            _ => None,
        };
        // A forward range has to come from a peer claiming the chain we are
        // chasing; backfill and by-root only need a peer that can serve it.
        let peer = match request.scope {
            Scope::Range { start, count } if request.origin == Origin::Live => {
                self.pick_sync_peer(protocol, start, count, exclude, avoid, now)
            }
            _ => self.best_peer_for(protocol, block_root, avoid, |i| {
                Some(i) != exclude &&
                    self.holds_slots_from(i, first_slot) &&
                    self.outbound_has_capacity(
                        i,
                        protocol,
                        tokens,
                        now,
                        MAX_RPC_PROTOCOL_IN_FLIGHT,
                    )
            }),
        };
        let Some(peer) = peer else {
            emit(PeerControl::DiscoverNodes);
            return false;
        };
        self.send(peer, request, request_id, now, emit)
    }

    #[timed]
    fn place_across_custody(
        &mut self,
        mut request: SyncRequest,
        request_id: u64,
        now: Instant,
        emit: &mut impl FnMut(PeerControl),
    ) -> bool {
        let retention_start = self.column_retention_start;
        match request.scope {
            Scope::Range { start, count } if start < retention_start => {
                let count = count.saturating_sub(retention_start - start);
                if count == 0 {
                    return false;
                }
                request.scope = Scope::Range { start: retention_start, count };
            }
            Scope::Root { slot, .. } if slot < retention_start => return false,
            _ => {}
        }
        let live_range = match request.scope {
            Scope::Range { start, .. } if request.origin == Origin::Live => {
                Some(ColumnRange { start, columns: request.columns, placed_at: now })
            }
            _ => None,
        };
        if let Some(next) = live_range {
            let slot_time = self.progress_timeout();
            for (_, state) in self.peers.iter_mut() {
                state.settle_column_range(next, slot_time);
            }
        }

        let mut remaining = request.columns;
        let mut placed = false;
        let mut candidates = mem::take(&mut self.column_candidates);
        candidates.clear();
        candidates.extend(self.column_candidates_for(&request));

        while remaining != 0 {
            let Some((index, overlap)) =
                self.best_column_candidate(&candidates, &request, remaining, now)
            else {
                break;
            };
            let peer = candidates.swap_remove(index).peer;
            let sent =
                self.send(peer, SyncRequest { columns: overlap, ..request }, request_id, now, emit);
            if sent &&
                let Some(range) = live_range &&
                let Some(state) = self.peers.get_mut(&peer)
            {
                state.column_range = Some(ColumnRange { columns: overlap, ..range });
            }
            placed |= sent;
            remaining &= !overlap;
        }
        self.column_candidates = candidates;

        if remaining != 0 {
            silver_log::debug!(request_id, remaining, "no peer custodies the rest of the request");
            emit(PeerControl::DiscoverNodes);
        }
        placed
    }

    /// Rank peers backing the sync target with capacity for a `protocol` range.
    pub(crate) fn pick_sync_peer(
        &self,
        protocol: StreamProtocol,
        start: u64,
        count: u64,
        exclude: Option<PeerConnectionId>,
        avoid: AvoidedPeers,
        now: Instant,
    ) -> Option<PeerConnectionId> {
        let target = self.current_sync_target();
        if !target.is_syncing() {
            return None;
        }

        let mut best = None;
        for (peer, ssz) in self.database.iter_live_status_bytes() {
            if Some(peer) == exclude || !self.holds_slots_from(peer, start) {
                continue;
            }
            if !target.is_served_by(ssz) {
                silver_log::debug!(
                    ?peer,
                    ?target,
                    peer_finalized_epoch = StatusView::finalized_epoch(ssz),
                    peer_head_slot = StatusView::head_slot(ssz),
                    "pick_sync_peer peer cannot serve sync target range"
                );
                continue;
            }
            let Some(rank) = self.placement_rank(peer, avoid) else {
                continue;
            };
            if !self.outbound_has_capacity(peer, protocol, count, now, MAX_RPC_PROTOCOL_IN_FLIGHT) {
                silver_log::debug!(?peer, ?protocol, "sync peer lacks outbound capacity");
                continue;
            }
            if best.is_none_or(|(_, best)| rank > best) {
                best = Some((peer, rank));
            }
        }
        best.map(|(p, _)| p)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use silver_common::{Enr, Identify, IpBytes, Keypair, P2pStreamId, RequestId, SyncUpdate};
    use silver_config::ScoreParams;

    use super::*;
    use crate::manager::{attempts::OutboundAttempt, fixture::*};

    #[test]
    fn dropped_message_releases_only_rpc_request_capacity() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        let protocol = StreamProtocol::Ping;
        let index = protocol.ordinal() as usize;
        mgr.peers.get_mut(&connection_id(1)).unwrap().outbound_in_flight[index] = 2;
        let response = RpcOutbound::Response(RpcResponseOutbound {
            stream_id: P2pStreamId::new(connection_id(1), 3, protocol, true),
            response: RpcResponse::Ping([0; 8]),
        });
        let request = RpcOutbound::Request(RpcRequestOutbound {
            application_id: 7,
            peer: connection_id(1),
            request: RpcRequest::Ping([0; 8]),
        });
        for (msg, remaining) in [(response, 2), (request, 1)] {
            mgr.handle_event(
                PeerEvent::P2pCannotCreateStream {
                    p2p_peer: connection_id(1),
                    protocol,
                    stream_gone: matches!(msg, RpcOutbound::Response(_)),
                },
                now,
                &mut |control| cap.0.push(control),
            );
            assert_eq!(mgr.peers[&connection_id(1)].outbound_in_flight[index], 2);
            mgr.handle_event(
                PeerEvent::P2pOutboundMessageDropped {
                    p2p_peer: connection_id(1),
                    protocol,
                    msg: P2pSend::Rpc(msg),
                },
                now,
                &mut |control| cap.0.push(control),
            );
            assert_eq!(mgr.peers[&connection_id(1)].outbound_in_flight[index], remaining);
        }
    }

    #[test]
    fn invalid_request_is_low_tolerance() {
        // Same severity for any protocol — peer claims our request was bad.
        assert!(matches!(
            severity_for_error_response(RPC_ERR_INVALID_REQUEST, StreamProtocol::Ping, true),
            Some(RpcSeverity::LowTolerance)
        ));
        assert!(matches!(
            severity_for_error_response(
                RPC_ERR_INVALID_REQUEST,
                StreamProtocol::BeaconBlocksByRange,
                true
            ),
            Some(RpcSeverity::LowTolerance)
        ));
    }

    #[test]
    fn server_error_is_mid_tolerance() {
        assert!(matches!(
            severity_for_error_response(RPC_ERR_SERVER_ERROR, StreamProtocol::StatusV2, true),
            Some(RpcSeverity::MidTolerance)
        ));
    }

    #[test]
    fn resource_unavailable_blocks_outbound_is_fatal() {
        // Ban: peer admits they can't serve us blocks we expected.
        assert!(matches!(
            severity_for_error_response(
                RPC_ERR_RESOURCE_UNAVAILABLE,
                StreamProtocol::BeaconBlocksByRange,
                true
            ),
            Some(RpcSeverity::Fatal)
        ));
        assert!(matches!(
            severity_for_error_response(
                RPC_ERR_RESOURCE_UNAVAILABLE,
                StreamProtocol::BeaconBlocksByRoot,
                true
            ),
            Some(RpcSeverity::Fatal)
        ));
    }

    /// History nobody undertook to keep. Scoring the miss as `Fatal` bans a
    /// peer for pruning, and it lands on exactly the peers we backfill from.
    #[test]
    fn resource_unavailable_for_data_not_owed_is_never_a_penalty() {
        for protocol in [
            StreamProtocol::BeaconBlocksByRange,
            StreamProtocol::BeaconBlocksByRoot,
            StreamProtocol::DataColumnSidecarsByRange,
            StreamProtocol::ExecutionPayloadEnvelopesByRange,
        ] {
            assert!(
                severity_for_error_response(RPC_ERR_RESOURCE_UNAVAILABLE, protocol, false)
                    .is_none(),
                "{protocol:?}: unkept history is not misbehaviour"
            );
            assert!(
                severity_for_error_response(RPC_ERR_RESOURCE_UNAVAILABLE, protocol, true).is_some(),
                "{protocol:?}: what the peer undertook to serve still scores"
            );
        }
    }

    /// Only `ResourceUnavailable` reads as pruning. A request a peer calls
    /// malformed is our bug or theirs whatever span it named.
    #[test]
    fn data_not_owed_does_not_excuse_other_error_codes() {
        assert!(matches!(
            severity_for_error_response(
                RPC_ERR_INVALID_REQUEST,
                StreamProtocol::BeaconBlocksByRange,
                false
            ),
            Some(RpcSeverity::LowTolerance)
        ));
        assert!(matches!(
            severity_for_error_response(
                RPC_ERR_SERVER_ERROR,
                StreamProtocol::BeaconBlocksByRange,
                false
            ),
            Some(RpcSeverity::MidTolerance)
        ));
    }

    #[test]
    fn resource_unavailable_columns_by_root_is_silent() {
        // Sparse custody — no penalty.
        assert!(
            severity_for_error_response(
                RPC_ERR_RESOURCE_UNAVAILABLE,
                StreamProtocol::DataColumnSidecarsByRoot,
                true
            )
            .is_none()
        );
    }

    #[test]
    fn resource_unavailable_columns_by_range_is_mid() {
        assert!(matches!(
            severity_for_error_response(
                RPC_ERR_RESOURCE_UNAVAILABLE,
                StreamProtocol::DataColumnSidecarsByRange,
                true
            ),
            Some(RpcSeverity::MidTolerance)
        ));
    }

    #[test]
    fn resource_unavailable_other_is_high_tolerance() {
        // Status/Ping/Goodbye/MetaData/Identity/GossipSub all share this.
        assert!(matches!(
            severity_for_error_response(RPC_ERR_RESOURCE_UNAVAILABLE, StreamProtocol::Ping, true),
            Some(RpcSeverity::HighTolerance)
        ));
    }

    #[test]
    fn rate_limited_is_mid_tolerance() {
        // Self-throttle, don't ban. Assert the literal wire code (lighthouse
        // `RateLimited` = 139) so a regressed constant is caught here.
        assert_eq!(RPC_ERR_RATE_LIMITED, 139);
        assert!(matches!(
            severity_for_error_response(139, StreamProtocol::BeaconBlocksByRange, true),
            Some(RpcSeverity::MidTolerance)
        ));
        // Prysm overloads InvalidRequest (1) for rate limiting; by code alone
        // that is indistinguishable from a malformed request.
        assert!(matches!(
            severity_for_error_response(1, StreamProtocol::BeaconBlocksByRange, true),
            Some(RpcSeverity::LowTolerance)
        ));
    }

    #[test]
    fn unknown_code_is_high_tolerance() {
        // Forward-compat: spec might add new codes — don't crash, don't ban.
        assert!(matches!(
            severity_for_error_response(0xff, StreamProtocol::Ping, true),
            Some(RpcSeverity::HighTolerance)
        ));
        assert!(matches!(
            severity_for_error_response(0x42, StreamProtocol::BeaconBlocksByRange, true),
            Some(RpcSeverity::HighTolerance)
        ));
    }

    #[test]
    fn peer_data_columns_prioritization_and_slot_reservation() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());

        // Connect and identify Peer 1
        let kp1 = Keypair::from_secret(&[1u8; 32]).unwrap();
        let enr1 = Enr::builder().cgc(4).build(kp1.secret_key()).unwrap();
        mgr.database.add_enr(enr1);
        mgr.handle_event(
            PeerEvent::P2pNewConnection {
                p2p_peer_id: connection_id(1),
                peer_id_full: kp1.peer_id(),
                ip: IpBytes::V4([10, 0, 0, 1]),
                port: 4001,
                local_dial: false,
            },
            now,
            &mut |c| cap.0.push(c),
        );
        let mut identify1 = Identify::default();
        identify1.protocols |= 1 << StreamProtocol::DataColumnSidecarsByRoot.ordinal();
        mgr.handle_event(
            PeerEvent::P2pPeerIdentity { p2p_peer: connection_id(1), identify: identify1 },
            now,
            &mut |c| cap.0.push(c),
        );

        // Connect and identify Peer 2
        let kp2 = Keypair::from_secret(&[2u8; 32]).unwrap();
        let enr2 = Enr::builder().cgc(4).build(kp2.secret_key()).unwrap();
        mgr.database.add_enr(enr2);
        mgr.handle_event(
            PeerEvent::P2pNewConnection {
                p2p_peer_id: connection_id(2),
                peer_id_full: kp2.peer_id(),
                ip: IpBytes::V4([10, 0, 0, 2]),
                port: 4002,
                local_dial: false,
            },
            now,
            &mut |c| cap.0.push(c),
        );
        let mut identify2 = Identify::default();
        identify2.protocols |= 1 << StreamProtocol::DataColumnSidecarsByRoot.ordinal();
        mgr.handle_event(
            PeerEvent::P2pPeerIdentity { p2p_peer: connection_id(2), identify: identify2 },
            now,
            &mut |c| cap.0.push(c),
        );

        let custody_mask1 =
            mgr.database.data_column_custody_groups_intersection(connection_id(1), u128::MAX);
        let custody_mask2 =
            mgr.database.data_column_custody_groups_intersection(connection_id(2), u128::MAX);
        assert!(custody_mask1 != 0);
        assert!(custody_mask2 != 0);

        // Peer-exclusive custody columns so a request can split cleanly: peer 1
        // covers `m1`, peer 2 covers `m2`, no overlap. A request for `m1 | m2`
        // sent while one peer is at capacity yields partial coverage: the
        // covered part is placed, while the unsent remainder is left for the
        // storage live/backfill wheels to retry.
        let m1 = custody_mask1 & !custody_mask2;
        let m2 = custody_mask2 & !custody_mask1;
        assert!(m1 != 0 && m2 != 0, "test needs peer-exclusive custody columns");
        let both = m1 | m2;
        let dcbr = StreamProtocol::DataColumnSidecarsByRoot.ordinal() as usize;

        // A distinct root per ask: PM refuses a second request for a root already
        // out there, and what this probes is the *per-peer* capacity — which
        // custody overlap makes root-independent, so the roots are free to vary.
        let mut seq = 0;
        let mut ask = |mgr: &mut PeerManager, cap: &mut Captured, origin, columns| {
            let request = SyncRequest {
                kind: DataKind::Columns,
                origin,
                scope: Scope::Root { root: [seq as u8 + 1; 32], slot: 1 },
                columns,
            };
            let id = RequestId::next(DataKind::Columns, origin, &mut seq);
            mgr.place(request, id, None, AvoidedPeers::default(), now, &mut |c| cap.0.push(c));
        };
        let in_flight =
            |mgr: &PeerManager, peer| mgr.peers.get(&peer).unwrap().outbound_in_flight[dcbr];

        // Per-peer caps: backfill = MAX_RPC_PROTOCOL_IN_FLIGHT / 2 = 1, live = 2.

        // 1) Backfill `m1` → peer 1 (sole custodian), filling its one backfill slot.
        ask(&mut mgr, &mut cap, Origin::Backfill, m1);
        assert_eq!((in_flight(&mgr, connection_id(1)), in_flight(&mgr, connection_id(2))), (1, 0));

        // 2) Backfill `both`: peer 1 is at its backfill cap, so only peer 2's `m2` is
        //    placed; peer 1's `m1` can't be sent and — being backfill — is dropped, not
        //    queued (storage's column backfill re-reports it).
        ask(&mut mgr, &mut cap, Origin::Backfill, both);
        assert_eq!((in_flight(&mgr, connection_id(1)), in_flight(&mgr, connection_id(2))), (1, 1));

        // 3) Live `m1` → peer 1: backfill used 1 of its 2 live slots, so this fits.
        ask(&mut mgr, &mut cap, Origin::Live, m1);
        assert_eq!(in_flight(&mgr, connection_id(1)), 2);

        // 4) Live `both`: peer 1 is at its live cap (2), so peer 2 takes `m2` and `m1`
        //    is left for the engine to re-offer.
        ask(&mut mgr, &mut cap, Origin::Live, both);
        assert_eq!((in_flight(&mgr, connection_id(1)), in_flight(&mgr, connection_id(2))), (2, 2));
    }

    /// A by-root column request for `root`.
    fn column_root(root: [u8; 32]) -> SyncRequest {
        SyncRequest {
            kind: DataKind::Columns,
            origin: Origin::Live,
            scope: Scope::Root { root, slot: 1 },
            columns: 0b1,
        }
    }

    /// Each by-root column request fans out across every peer custodying its
    /// mask, so a burst of needs would become a burst times the custody set. PM
    /// refuses past the cap; the engine re-offers after its own backoff.
    #[test]
    fn concurrent_by_root_column_requests_are_capped() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);

        for seq in 0..crate::manager::rpc::MAX_COLUMN_ROOT_REQUESTS as u64 {
            let id = u64::from(RequestId { kind: DataKind::Columns, origin: Origin::Live, seq });
            mgr.track_outbound_attempt(OutboundAttempt {
                request_id: id,
                peer_id: connection_id(1),
                request: column_root([seq as u8; 32]),
                started_at: now,
                last_progress_at: now,
                cancelling: false,
                siblings_clean: true,
            });
        }

        let id = u64::from(RequestId { kind: DataKind::Columns, origin: Origin::Live, seq: 99 });
        assert!(
            !mgr.place(column_root([0xEE; 32]), id, None, AvoidedPeers::default(), now, &mut |c| {
                cap.0.push(c)
            }),
            "refused at the cap, not queued"
        );
    }

    /// One root can be reported missing again before the first response lands —
    /// beacon state and the columns tile both re-declare per block. Asking
    /// twice at once would double the work for nothing.
    #[test]
    fn the_same_root_is_not_asked_for_twice_at_once() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);

        const ROOT: [u8; 32] = [0xAB; 32];
        let first = u64::from(RequestId { kind: DataKind::Columns, origin: Origin::Live, seq: 1 });
        mgr.track_outbound_attempt(OutboundAttempt {
            request_id: first,
            peer_id: connection_id(1),
            request: column_root(ROOT),
            started_at: now,
            last_progress_at: now,
            cancelling: false,
            siblings_clean: true,
        });

        let second = u64::from(RequestId { kind: DataKind::Columns, origin: Origin::Live, seq: 2 });
        assert!(
            !mgr.place(column_root(ROOT), second, None, AvoidedPeers::default(), now, &mut |c| cap
                .0
                .push(c)),
            "already out there"
        );
        assert!(
            mgr.place(
                column_root([0xCD; 32]),
                second,
                None,
                AvoidedPeers::default(),
                now,
                &mut |c| cap.0.push(c)
            ) || mgr.outbound_attempts.len() == 1,
            "another root is not blocked by it"
        );
    }

    /// One peer that serves column ranges, custodies every group, and has
    /// pruned its history below `earliest`. `head_slot` is far ahead, as a
    /// pruned-but-synced peer's is.
    fn connect_column_peer_pruned_below(
        mgr: &mut PeerManager,
        cap: &mut Captured,
        earliest: u64,
        now: Instant,
    ) {
        connect_column_peer(mgr, cap, connection_id(1), 128, earliest, now);
    }

    fn connect_column_peer(
        mgr: &mut PeerManager,
        cap: &mut Captured,
        peer: PeerConnectionId,
        cgc: u64,
        earliest: u64,
        now: Instant,
    ) {
        let seed = peer.index() as u8;
        let kp = Keypair::from_secret(&[seed; 32]).unwrap();
        mgr.database.add_enr(Enr::builder().cgc(cgc).build(kp.secret_key()).unwrap());
        mgr.handle_event(
            PeerEvent::P2pNewConnection {
                p2p_peer_id: peer,
                peer_id_full: kp.peer_id(),
                ip: IpBytes::V4([10, 0, 0, seed]),
                port: 4000 + u16::from(seed),
                local_dial: false,
            },
            now,
            &mut |c| cap.0.push(c),
        );
        let mut identify = Identify::default();
        identify.protocols |= 1 << StreamProtocol::DataColumnSidecarsByRange.ordinal();
        mgr.handle_event(PeerEvent::P2pPeerIdentity { p2p_peer: peer, identify }, now, &mut |c| {
            cap.0.push(c)
        });

        let mut ssz = status_v2_ssz([0u8; 4], [0u8; 32], 0, [7u8; 32], 10_000);
        ssz[84..92].copy_from_slice(&earliest.to_le_bytes());
        send_status(mgr, cap, peer, PeerStatus::V2(ssz));
        assert_eq!(mgr.database.earliest_available_slot(peer), Some(earliest));
    }

    fn backfill_column_range(start: u64) -> SyncRequest {
        SyncRequest {
            kind: DataKind::Columns,
            origin: Origin::Backfill,
            scope: Scope::Range { start, count: 64 },
            columns: 0b11,
        }
    }

    /// Backfill walks *down*, so a range's slots sit far below our head. Gating
    /// on our head instead of the range asks peers for history they have said
    /// they pruned — and their spec-compliant `ResourceUnavailable` is then
    /// scored as misbehaviour, driving our only backers negative for answering
    /// correctly.
    #[test]
    fn column_range_below_a_peers_earliest_slot_is_not_placed() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        connect_column_peer_pruned_below(&mut mgr, &mut cap, 100, now);
        cap.0.clear();

        assert!(
            !mgr.place(
                backfill_column_range(10),
                1,
                None,
                AvoidedPeers::default(),
                now,
                &mut |c| cap.0.push(c)
            ),
            "a peer that pruned slot 10 cannot serve it"
        );
        assert!(mgr.outbound_attempts.is_empty(), "and nothing goes out to be penalised for");
    }

    /// The other half: the gate must not swallow ranges the peer *can* serve,
    /// or column backfill never places at all.
    #[test]
    fn column_range_above_a_peers_earliest_slot_is_placed() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        connect_column_peer_pruned_below(&mut mgr, &mut cap, 100, now);
        cap.0.clear();

        assert!(
            mgr.place(
                backfill_column_range(200),
                2,
                None,
                AvoidedPeers::default(),
                now,
                &mut |c| cap.0.push(c)
            ),
            "slot 200 is above the peer's floor"
        );
        assert_eq!(mgr.outbound_attempts.len(), 1);
    }

    #[test]
    fn by_root_requests_are_gated_by_the_requested_slot() {
        let now = Instant::now();
        for origin in [Origin::Live, Origin::Backfill] {
            let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
            let earliest = 32;
            connect_column_peer_pruned_below(&mut mgr, &mut cap, earliest, now);
            let mut identify = Identify::default();
            identify.protocols |= 1 << StreamProtocol::BeaconBlocksByRoot.ordinal();
            identify.protocols |= 1 << StreamProtocol::DataColumnSidecarsByRoot.ordinal();
            identify.protocols |= 1 << StreamProtocol::ExecutionPayloadEnvelopesByRoot.ordinal();
            mgr.handle_event(
                PeerEvent::P2pPeerIdentity { p2p_peer: connection_id(1), identify },
                now,
                &mut |c| cap.0.push(c),
            );

            for kind in DataKind::ALL {
                for (slot, placed) in [(earliest - 1, false), (earliest, true)] {
                    let request = SyncRequest {
                        kind,
                        origin,
                        scope: Scope::Root { root: [3; 32], slot },
                        columns: 0b11,
                    };
                    let id = u64::from(RequestId { kind, origin, seq: slot });
                    assert_eq!(
                        mgr.place(request, id, None, AvoidedPeers::default(), now, &mut |c| cap
                            .0
                            .push(c)),
                        placed,
                        "{origin:?} {kind:?} at slot {slot}"
                    );
                }
            }
        }
    }

    #[test]
    fn column_requests_use_the_later_of_peer_and_retention_slots() {
        let now = Instant::now();
        for (earliest, retention_start) in [(32, 64), (64, 32)] {
            let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
            connect_column_peer_pruned_below(&mut mgr, &mut cap, earliest, now);
            mgr.set_column_retention_start(retention_start);
            let mut identify = Identify::default();
            identify.protocols |= 1 << StreamProtocol::DataColumnSidecarsByRange.ordinal();
            identify.protocols |= 1 << StreamProtocol::DataColumnSidecarsByRoot.ordinal();
            mgr.handle_event(
                PeerEvent::P2pPeerIdentity { p2p_peer: connection_id(1), identify },
                now,
                &mut |c| cap.0.push(c),
            );

            let floor = earliest.max(retention_start);
            let mut seq = 0;
            for (slot, placed) in [(floor - 1, false), (floor, true)] {
                for scope in
                    [Scope::Range { start: slot, count: 1 }, Scope::Root { root: [3; 32], slot }]
                {
                    let request = SyncRequest {
                        kind: DataKind::Columns,
                        origin: Origin::Live,
                        scope,
                        columns: 0b11,
                    };
                    let id = RequestId::next(request.kind, request.origin, &mut seq);
                    assert_eq!(
                        mgr.place(request, id, None, AvoidedPeers::default(), now, &mut |c| cap
                            .0
                            .push(c)),
                        placed
                    );
                }
            }

            if retention_start > earliest {
                let request = SyncRequest {
                    origin: Origin::Live,
                    ..backfill_column_range(retention_start - 1)
                };
                let id = RequestId::next(request.kind, request.origin, &mut seq);
                assert!(mgr.place(request, id, None, AvoidedPeers::default(), now, &mut |c| {
                    cap.0.push(c)
                }));
                assert_eq!(mgr.outbound_attempts.last().unwrap().request.scope, Scope::Range {
                    start: retention_start,
                    count: 63
                });
            }
        }
    }

    /// A column range, for tests that build attempts directly.
    fn column_range() -> SyncRequest {
        SyncRequest {
            kind: DataKind::Columns,
            origin: Origin::Live,
            scope: Scope::Range { start: 0, count: 1 },
            columns: 0b11,
        }
    }

    /// One identified peer and one placed by-root block chase.
    fn issue_by_root(mgr: &mut PeerManager, cap: &mut Captured, request_id: u64, now: Instant) {
        connect(mgr, cap, connection_id(1), 1, now);
        let mut identify = Identify::default();
        identify.protocols |= 1 << StreamProtocol::BeaconBlocksByRoot.ordinal();
        mgr.handle_event(
            PeerEvent::P2pPeerIdentity { p2p_peer: connection_id(1), identify },
            now,
            &mut |c| cap.0.push(c),
        );
        let request = SyncRequest {
            kind: DataKind::Block,
            origin: Origin::Live,
            scope: Scope::Root { root: [3; 32], slot: 1 },
            columns: 0,
        };
        assert!(
            mgr.place(request, request_id, None, AvoidedPeers::default(), now, &mut |c| cap
                .0
                .push(c)),
            "chase placed"
        );
        assert_eq!(mgr.outbound_attempts.len(), 1, "tracked like a range");
    }

    #[test]
    fn resource_unavailable_by_root_only_penalizes_an_advertised_head() {
        let now = Instant::now();
        let peer = connection_id(1);
        let protocol = StreamProtocol::BeaconBlocksByRoot;
        let id = u64::from(RequestId { kind: DataKind::Block, origin: Origin::Live, seq: 5 });
        let mut status = status_v2_ssz([0; 4], [0; 32], 0, [3; 32], 1);
        status[84..92].copy_from_slice(&1u64.to_le_bytes());
        let other_root = status_v2_ssz([0; 4], [0; 32], 0, [7; 32], 1);
        let status_v1 = PeerStatus::V1(StatusView::as_v1(&status).try_into().unwrap());

        for (status, tracked, penalty) in [
            (None, true, 0.0),
            (Some(status_v1), true, 0.0),
            (Some(PeerStatus::V2(other_root)), true, 0.0),
            (Some(PeerStatus::V2(status)), false, 0.0),
            (Some(PeerStatus::V2(status)), true, -200.0),
        ] {
            let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
            if tracked {
                issue_by_root(&mut mgr, &mut cap, id, now);
            } else {
                connect(&mut mgr, &mut cap, peer, 1, now);
            }
            if let Some(status) = status {
                send_status(&mut mgr, &mut cap, peer, status);
            }
            let before = mgr.peers[&peer].application_score;
            mgr.on_rpc_inbound(
                RpcInbound::Response(RpcResponseInbound {
                    application_id: id,
                    stream_id: P2pStreamId::new(peer, 13, protocol, false),
                    requested_range: None,
                    response: RpcResponse::Error {
                        error: RPC_ERR_RESOURCE_UNAVAILABLE,
                        msg: [0; 256],
                        len: 0,
                    },
                }),
                now,
                &mut |c| cap.0.push(c),
            );
            assert_eq!(mgr.peers[&peer].application_score, before + penalty);
            assert!(mgr.outbound_attempts.is_empty());
        }
    }

    /// The engine holds an in-flight slot per by-root chase and releases it on
    /// the terminator. A peer that abandons the stream sends none — the
    /// network tile has no recv-EOF hook to synthesise one — so PM reporting
    /// the failure is the only thing that frees it.
    #[test]
    fn by_root_chase_is_reported_when_its_stream_dies() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        let id = u64::from(RequestId { kind: DataKind::Block, origin: Origin::Live, seq: 5 });
        issue_by_root(&mut mgr, &mut cap, id, now);

        mgr.handle_event(
            PeerEvent::P2pStreamClosed {
                stream_id: P2pStreamId::new(
                    connection_id(1),
                    13,
                    StreamProtocol::BeaconBlocksByRoot,
                    false,
                ),
                application_id: Some(id),
            },
            now,
            &mut |c| cap.0.push(c),
        );

        assert!(mgr.outbound_attempts.is_empty());
        assert_eq!(
            mgr.drain_finished_requests().next(),
            Some((id, connection_id(1), false)),
            "reported to the engine, and not as a delivery"
        );
    }

    /// Same for a peer that takes the request and simply never answers.
    #[test]
    fn stalled_by_root_chase_is_swept_and_reported() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        let id = u64::from(RequestId { kind: DataKind::Block, origin: Origin::Live, seq: 6 });
        issue_by_root(&mut mgr, &mut cap, id, now);
        let peer = connection_id(1);
        let protocol = StreamProtocol::BeaconBlocksByRoot;
        let ord = protocol.ordinal() as usize;
        let sibling_id = id + 1;
        let request = mgr.outbound_attempts[0].request;

        let later = now +
            Duration::from_millis(mgr.syncing.inflight_progress_timeout_ms) +
            Duration::from_millis(1);
        assert!(mgr.place(request, sibling_id, None, AvoidedPeers::default(), later, &mut |c| {
            cap.0.push(c)
        }));
        mgr.run_tick(later, &mut |c| cap.0.push(c));

        assert!(cap.0.iter().any(|control| matches!(
            control,
            PeerControl::P2pSend(P2pSend::CancelRpc {
                peer: target, protocol: StreamProtocol::BeaconBlocksByRoot, application_id
            }) if *target == peer && *application_id == id
        )));
        assert_eq!(mgr.peers[&peer].application_score, -10.0);
        assert_eq!(mgr.peers[&peer].outbound_in_flight[ord], 2);
        assert!(mgr.drain_finished_requests().next().is_none());

        for _ in 0..2 {
            mgr.handle_event(
                PeerEvent::P2pRpcCancelled { peer, protocol, application_id: id },
                later,
                &mut |c| cap.0.push(c),
            );
        }
        let stream_id = P2pStreamId::new(peer, 13, protocol, false);
        mgr.handle_event(
            PeerEvent::P2pStreamClosed { stream_id, application_id: Some(id) },
            later,
            &mut |c| cap.0.push(c),
        );
        mgr.on_rpc_inbound(
            RpcInbound::Response(RpcResponseInbound {
                stream_id,
                requested_range: None,
                application_id: id,
                response: RpcResponse::Complete,
            }),
            later,
            &mut |c| cap.0.push(c),
        );
        assert_eq!(mgr.drain_finished_requests().collect::<Vec<_>>(), [(id, peer, false)]);
        assert_eq!(mgr.outbound_attempts[0].request_id, sibling_id);
        assert_eq!(mgr.peers[&peer].outbound_in_flight[ord], 1);
        assert_eq!(mgr.peers[&peer].application_score, -10.0);
    }

    #[test]
    fn a_block_chase_prefers_the_peer_that_advertised_the_root() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        let (other, backer) = (connection_id(1), connection_id(2));
        for (peer, seed) in [(other, 1), (backer, 2)] {
            connect(&mut mgr, &mut cap, peer, seed, now);
            let mut identify = Identify::default();
            identify.protocols |= 1 << StreamProtocol::BeaconBlocksByRoot.ordinal();
            mgr.handle_event(
                PeerEvent::P2pPeerIdentity { p2p_peer: peer, identify },
                now,
                &mut |c| cap.0.push(c),
            );
            let status = make_status_v2([0; 4], [seed; 32], 1, [seed + 2; 32], 100);
            send_status(&mut mgr, &mut cap, peer, status);
        }
        mgr.peers.get_mut(&other).unwrap().cached_score = 100.0;
        for (seq, slot, root) in [(0, 100, [4; 32]), (1, 32, [2; 32])] {
            let request = SyncRequest {
                kind: DataKind::Block,
                origin: Origin::Live,
                scope: Scope::Root { root, slot },
                columns: 0,
            };
            assert!(
                mgr.place(request, seq, None, AvoidedPeers::default(), now, &mut |c| cap.0.push(c))
            );
            assert_eq!(mgr.outbound_attempts.last().unwrap().peer_id, backer);
        }
    }

    #[test]
    fn stalled_peer_is_a_fallback_until_a_request_makes_progress() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        let (stalled, healthy) = (connection_id(1), connection_id(2));
        let protocol = StreamProtocol::BeaconBlocksByRoot;
        issue_by_root(&mut mgr, &mut cap, 1, now);
        connect(&mut mgr, &mut cap, healthy, 2, now);
        let mut identify = Identify::default();
        identify.protocols |= 1 << protocol.ordinal();
        mgr.handle_event(
            PeerEvent::P2pPeerIdentity { p2p_peer: healthy, identify },
            now,
            &mut |c| cap.0.push(c),
        );
        for peer in [stalled, healthy] {
            send_status(&mut mgr, &mut cap, peer, make_status_v2([0; 4], [0; 32], 0, [7; 32], 40));
        }
        mgr.set_sync_target(SyncUpdate::SyncingHead { head_slot: 40, head_root: [7; 32] });
        mgr.peers.get_mut(&stalled).unwrap().cached_score = 100.0;

        let later = now + Duration::from_millis(mgr.syncing.inflight_progress_timeout_ms);
        mgr.sweep_stalled_attempts(later, &mut |c| cap.0.push(c));
        let request = mgr.outbound_attempts[0].request;
        mgr.finish_rpc_cancellation(1, stalled, protocol);

        assert_eq!(
            mgr.best_peer_for(protocol, None, AvoidedPeers::default(), |_| true),
            Some(healthy)
        );
        assert_eq!(
            mgr.pick_sync_peer(
                StreamProtocol::BeaconBlocksByRange,
                1,
                1,
                None,
                AvoidedPeers::default(),
                later
            ),
            Some(healthy)
        );
        assert!(mgr.place(request, 2, Some(healthy), AvoidedPeers::default(), later, &mut |c| {
            cap.0.push(c)
        }));
        assert_eq!(mgr.outbound_attempts[0].peer_id, stalled);

        mgr.progress_outbound_attempt(2, stalled, protocol, later);
        assert_eq!(
            mgr.best_peer_for(protocol, None, AvoidedPeers::default(), |_| true),
            Some(stalled)
        );
        assert_eq!(
            mgr.pick_sync_peer(
                StreamProtocol::BeaconBlocksByRange,
                1,
                1,
                None,
                AvoidedPeers::default(),
                later
            ),
            Some(stalled)
        );
    }

    #[test]
    fn avoided_peer_is_picked_only_when_no_other_can_serve() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        let (unhelpful, other) = (connection_id(1), connection_id(2));
        for (peer, seed) in [(unhelpful, 1), (other, 2)] {
            connect(&mut mgr, &mut cap, peer, seed, now);
            send_status(&mut mgr, &mut cap, peer, make_status_v2([0; 4], [0; 32], 0, [7; 32], 40));
        }
        mgr.set_sync_target(SyncUpdate::SyncingHead { head_slot: 40, head_root: [7; 32] });
        mgr.peers.get_mut(&unhelpful).unwrap().cached_score = 100.0;
        let mut avoid = AvoidedPeers::default();
        assert_eq!(
            mgr.pick_sync_peer(StreamProtocol::BeaconBlocksByRange, 1, 1, None, avoid, now),
            Some(unhelpful)
        );

        avoid.push(unhelpful);
        let pick = |mgr: &PeerManager, protocol, exclude| {
            mgr.pick_sync_peer(protocol, 1, 1, exclude, avoid, now)
        };
        let (blocks, envelopes) =
            (StreamProtocol::BeaconBlocksByRange, StreamProtocol::ExecutionPayloadEnvelopesByRange);
        assert_eq!(pick(&mgr, blocks, None), Some(other));
        assert_eq!(pick(&mgr, blocks, Some(other)), Some(unhelpful));

        let other_state = mgr.peers.get_mut(&other).unwrap();
        other_state.outbound_in_flight[envelopes.ordinal() as usize] = MAX_RPC_PROTOCOL_IN_FLIGHT;
        assert_eq!(pick(&mgr, envelopes, None), Some(unhelpful), "capacity is per protocol");

        mgr.peers.get_mut(&other).unwrap().rpc_stalled = true;
        assert_eq!(pick(&mgr, blocks, None), Some(unhelpful), "a stalled peer ranks below it");
    }

    #[test]
    fn avoided_peer_is_a_last_resort_outside_live_ranges() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        let (unhelpful, other) = (connection_id(1), connection_id(2));
        let protocol = StreamProtocol::BeaconBlocksByRange;
        for (peer, seed) in [(unhelpful, 1), (other, 2)] {
            connect(&mut mgr, &mut cap, peer, seed, now);
            let mut identify = Identify::default();
            identify.protocols |= 1 << protocol.ordinal();
            mgr.handle_event(
                PeerEvent::P2pPeerIdentity { p2p_peer: peer, identify },
                now,
                &mut |c| cap.0.push(c),
            );
        }
        mgr.peers.get_mut(&unhelpful).unwrap().cached_score = 100.0;
        let mut avoid = AvoidedPeers::default();
        avoid.push(unhelpful);

        assert_eq!(mgr.best_peer_for(protocol, None, avoid, |_| true), Some(other));
        assert_eq!(mgr.best_peer_for(protocol, None, avoid, |peer| peer != other), Some(unhelpful));
    }

    #[test]
    fn column_peer_that_owes_columns_ranks_behind_a_narrower_one() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        let (claimant, server) = (connection_id(1), connection_id(2));
        connect(&mut mgr, &mut cap, claimant, 1, now);
        connect(&mut mgr, &mut cap, server, 2, now);
        let best = |mgr: &PeerManager, request: SyncRequest| {
            let candidates = [(claimant, 0b11), (server, 0b01)].map(|(peer, custody)| {
                let state = &mgr.peers[&peer];
                ColumnCandidate {
                    peer,
                    custody,
                    columns_owed: state.columns_owed,
                    priority: state.rpc_priority(),
                }
            });
            let (index, _) = mgr.best_column_candidate(&candidates, &request, 0b11, now)?;
            Some(candidates[index].peer)
        };
        let range = column_range();
        assert_eq!(best(&mgr, range), Some(claimant), "the wider claim wins a tie");

        mgr.peers.get_mut(&claimant).unwrap().columns_owed = 2;
        assert_eq!(best(&mgr, range), Some(server));
        assert_eq!(best(&mgr, column_root([1; 32])), Some(claimant), "by-root is not ranked on it");
    }

    const COLUMN_RANGE: StreamProtocol = StreamProtocol::DataColumnSidecarsByRange;

    /// Two peers that serve column ranges: one custodies every column, the
    /// other only some.
    struct ColumnPeers {
        mgr: PeerManager,
        cap: Captured,
        wide: PeerConnectionId,
        narrow: PeerConnectionId,
        /// Columns both peers custody.
        shared: u128,
        /// A column only `wide` custodies.
        exclusive: u128,
    }

    impl ColumnPeers {
        fn new(now: Instant) -> Self {
            let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
            let (wide, narrow) = (connection_id(1), connection_id(2));
            connect_column_peer(&mut mgr, &mut cap, wide, 128, 0, now);
            connect_column_peer(&mut mgr, &mut cap, narrow, 8, 0, now);
            let shared = mgr.database.data_column_custody_groups_intersection(narrow, u128::MAX);
            let exclusive = 1 << shared.trailing_ones();
            Self { mgr, cap, wide, narrow, shared, exclusive }
        }

        /// Asks for every column from `start` on. Returns the columns asked of
        /// each peer.
        fn place(
            &mut self,
            origin: Origin,
            start: u64,
            now: Instant,
        ) -> Vec<(PeerConnectionId, u128)> {
            let request = SyncRequest {
                kind: DataKind::Columns,
                origin,
                scope: Scope::Range { start, count: 64 },
                columns: self.shared | self.exclusive,
            };
            assert!(self.mgr.place(request, 1, None, AvoidedPeers::default(), now, &mut |c| {
                self.cap.0.push(c)
            }));
            self.mgr.outbound_attempts.iter().map(|a| (a.peer_id, a.request.columns)).collect()
        }

        fn validate_sidecar_from(&mut self, peer: PeerConnectionId, now: Instant) {
            let stream_id = P2pStreamId::new(peer, 1, COLUMN_RANGE, false);
            self.mgr.handle_event(PeerEvent::ColumnRangeAnswered { stream_id }, now, &mut |c| {
                self.cap.0.push(c)
            });
        }

        fn complete(&mut self, peer: PeerConnectionId, now: Instant) {
            self.mgr.on_rpc_inbound(
                RpcInbound::Response(RpcResponseInbound {
                    application_id: 1,
                    stream_id: P2pStreamId::new(peer, 1, COLUMN_RANGE, false),
                    requested_range: None,
                    response: RpcResponse::Complete,
                }),
                now,
                &mut |c| self.cap.0.push(c),
            );
        }

        /// Sends one sidecar every 1.9 s for `span`. Returns how long the first
        /// attempt lasted, if it was cancelled.
        fn trickle(&mut self, placed_at: Instant, span: Duration) -> Option<Duration> {
            let step = Duration::from_millis(100);
            let steps = (span.as_millis() / step.as_millis()) as u32;
            (1..=steps).find_map(|n| {
                let now = placed_at + step * n;
                if n % 19 == 0 {
                    let peer = self.mgr.outbound_attempts[0].peer_id;
                    self.mgr.progress_outbound_attempt(1, peer, COLUMN_RANGE, now);
                }
                self.mgr.sweep_stalled_attempts(now, &mut |c| self.cap.0.push(c));
                self.mgr.outbound_attempts[0].cancelling.then_some(step * n)
            })
        }
    }

    #[test]
    fn trickled_column_range_is_cancelled_unscored_when_another_peer_has_a_column() {
        let now = Instant::now();
        let mut peers = ColumnPeers::new(now);
        let (wide, narrow) = (peers.wide, peers.narrow);
        let everything = peers.shared | peers.exclusive;
        assert_eq!(peers.place(Origin::Live, 1, now), [(wide, everything)]);

        let lasted = peers.trickle(now, Duration::from_secs(60));
        assert_eq!(lasted, Some(Duration::from_secs(8)));
        assert!(peers.cap.0.iter().any(|control| matches!(
            control,
            PeerControl::P2pSend(P2pSend::CancelRpc { peer, application_id: 1, .. })
                if *peer == wide
        )));
        assert_eq!(peers.mgr.peers[&wide].application_score, 0.0);
        assert!(!peers.mgr.peers[&wide].rpc_stalled);

        let later = now + Duration::from_secs(9);
        peers.mgr.finish_rpc_cancellation(1, wide, COLUMN_RANGE);
        assert_eq!(peers.place(Origin::Live, 1, later), [
            (narrow, peers.shared),
            (wide, peers.exclusive)
        ]);
    }

    #[test]
    fn slow_column_range_is_kept_when_no_other_peer_can_take_it() {
        let now = Instant::now();
        let mut peers = ColumnPeers::new(now);
        let (wide, narrow) = (peers.wide, peers.narrow);
        peers.place(Origin::Live, 1, now);
        peers.mgr.peers.get_mut(&narrow).unwrap().rpc_stalled = true;
        assert_eq!(peers.trickle(now, Duration::from_secs(60)), None);

        let mut peers = ColumnPeers::new(now);
        peers.place(Origin::Live, 1, now);
        peers.mgr.peers.get_mut(&narrow).unwrap().outbound_in_flight
            [COLUMN_RANGE.ordinal() as usize] = MAX_RPC_PROTOCOL_IN_FLIGHT;
        assert_eq!(peers.trickle(now, Duration::from_secs(60)), None, "the other has no room");

        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        connect_column_peer(&mut mgr, &mut cap, wide, 128, 0, now);
        connect_column_peer(&mut mgr, &mut cap, narrow, 8, 100, now);
        let mut peers = ColumnPeers { mgr, cap, ..peers };
        peers.place(Origin::Live, 1, now);
        assert_eq!(peers.trickle(now, Duration::from_secs(60)), None, "the other pruned the slot");
        assert_eq!(peers.mgr.peers[&wide].application_score, 0.0);
    }

    #[test]
    fn silent_column_range_still_costs_score() {
        let now = Instant::now();
        let mut peers = ColumnPeers::new(now);
        peers.place(Origin::Live, 1, now);
        let later = now + Duration::from_secs(2);
        peers.mgr.sweep_stalled_attempts(later, &mut |c| peers.cap.0.push(c));
        let wide = &peers.mgr.peers[&peers.wide];
        assert!(peers.mgr.outbound_attempts[0].cancelling);
        assert_eq!((wide.application_score, wide.rpc_stalled), (-10.0, true));
    }

    #[test]
    fn one_sidecar_does_not_clear_a_slow_column_range() {
        let now = Instant::now();
        let mut peers = ColumnPeers::new(now);
        let (wide, narrow) = (peers.wide, peers.narrow);
        peers.place(Origin::Live, 1, now);
        peers.validate_sidecar_from(wide, now);
        peers.complete(wide, now);

        let later = now + Duration::from_secs(3);
        let placed = peers.place(Origin::Live, 1, later);
        assert_eq!(placed, [(narrow, peers.shared), (wide, peers.exclusive)]);
    }

    #[test]
    fn time_does_not_clear_an_unanswered_column_range() {
        let now = Instant::now();
        let mut peers = ColumnPeers::new(now);
        let (wide, narrow) = (peers.wide, peers.narrow);
        peers.place(Origin::Live, 1, now);
        peers.complete(wide, now);

        let later = now + Duration::from_secs(60);
        for seconds in [12, 24, 36, 48, 60] {
            let at = now + Duration::from_secs(seconds);
            peers.mgr.run_tick(at, &mut |c| peers.cap.0.push(c));
        }
        let placed = peers.place(Origin::Live, 1, later);
        assert_eq!(placed, [(narrow, peers.shared), (wide, peers.exclusive)]);
    }

    #[test]
    fn peer_whose_sidecars_await_validation_keeps_its_rank() {
        let now = Instant::now();
        let mut peers = ColumnPeers::new(now);
        let wide = peers.wide;
        let everything = peers.shared | peers.exclusive;
        peers.place(Origin::Live, 1, now);
        peers.validate_sidecar_from(wide, now);
        peers.complete(wide, now);
        let second_at = now + Duration::from_secs(10);
        assert_eq!(peers.place(Origin::Live, 65, second_at), [(wide, everything)]);
        peers.complete(wide, second_at);

        let newcomer = connection_id(3);
        connect_column_peer(&mut peers.mgr, &mut peers.cap, newcomer, 128, 0, second_at);
        peers.mgr.peers.get_mut(&newcomer).unwrap().cached_score = 100.0;
        let third_at = second_at + Duration::from_secs(10);
        assert_eq!(peers.place(Origin::Live, 129, third_at), [(wide, everything)]);
    }

    #[test]
    fn backfill_ignores_slow_live_column_ranges() {
        let now = Instant::now();
        let mut peers = ColumnPeers::new(now);
        let wide = peers.wide;
        let everything = peers.shared | peers.exclusive;
        for seconds in [0, 10, 20] {
            let at = now + Duration::from_secs(seconds);
            assert_eq!(peers.place(Origin::Backfill, 1, at), [(wide, everything)]);
            peers.complete(wide, at);
            for (peer, _) in peers.place(Origin::Live, 1, at) {
                peers.complete(peer, at);
            }
        }
    }

    /// Setup shared by the backfill-range tests: one identified peer and one
    /// issued range.
    fn issue_backfill_range(
        mgr: &mut PeerManager,
        cap: &mut Captured,
        request_id: u64,
        start: u64,
        count: u64,
        now: Instant,
    ) {
        connect(mgr, cap, connection_id(1), 1, now);
        let mut identify = Identify::default();
        identify.protocols |= 1 << StreamProtocol::BeaconBlocksByRange.ordinal();
        mgr.handle_event(
            PeerEvent::P2pPeerIdentity { p2p_peer: connection_id(1), identify },
            now,
            &mut |c| cap.0.push(c),
        );
        let request = SyncRequest {
            kind: DataKind::Block,
            origin: Origin::Backfill,
            scope: Scope::Range { start, count },
            columns: 0,
        };
        assert!(
            mgr.place(request, request_id, None, AvoidedPeers::default(), now, &mut |c| cap
                .0
                .push(c)),
            "range placed"
        );
        assert_eq!(mgr.outbound_attempts.len(), 1);
        assert_eq!(mgr.outbound_attempts[0].request_id, request_id);
    }

    #[test]
    fn excluded_peer_is_not_given_the_range() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        let mut identify = Identify::default();
        identify.protocols |= 1 << StreamProtocol::BeaconBlocksByRange.ordinal();
        mgr.handle_event(
            PeerEvent::P2pPeerIdentity { p2p_peer: connection_id(1), identify },
            now,
            &mut |c| cap.0.push(c),
        );
        let request = SyncRequest {
            kind: DataKind::Block,
            origin: Origin::Backfill,
            scope: Scope::Range { start: 20, count: 3 },
            columns: 0,
        };
        assert!(
            !mgr.place(
                request,
                1,
                Some(connection_id(1)),
                AvoidedPeers::default(),
                now,
                &mut |c| cap.0.push(c)
            ),
            "only peer excluded"
        );
        assert!(mgr.outbound_attempts.is_empty());
        assert!(
            mgr.place(request, 1, None, AvoidedPeers::default(), now, &mut |c| cap.0.push(c)),
            "placed without it"
        );
    }

    #[test]
    fn block_backfill_range_attempt_is_tracked_until_complete() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        let id = u64::from(RequestId { kind: DataKind::Block, origin: Origin::Backfill, seq: 7 });
        issue_backfill_range(&mut mgr, &mut cap, id, 20, 3, now);

        mgr.on_rpc_inbound(
            RpcInbound::Response(RpcResponseInbound {
                application_id: id,
                stream_id: P2pStreamId::new(
                    connection_id(1),
                    11,
                    StreamProtocol::BeaconBlocksByRange,
                    false,
                ),
                requested_range: None,
                response: RpcResponse::Complete,
            }),
            now,
            &mut |c| cap.0.push(c),
        );

        assert!(mgr.outbound_attempts.is_empty());
        assert_eq!(
            mgr.drain_finished_requests().next(),
            Some((id, connection_id(1), true)),
            "reported as delivered — the engine reads that as emptiness evidence"
        );
    }

    /// The engine owns retry, so an error terminator releases the attempt and
    /// reports it as undelivered; PM no longer re-queues anything.
    #[test]
    fn block_backfill_range_error_is_reported_not_retried() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        let id = u64::from(RequestId { kind: DataKind::Block, origin: Origin::Backfill, seq: 8 });
        issue_backfill_range(&mut mgr, &mut cap, id, 20, 3, now);

        mgr.on_rpc_inbound(
            RpcInbound::Response(RpcResponseInbound {
                application_id: id,
                stream_id: P2pStreamId::new(
                    connection_id(1),
                    12,
                    StreamProtocol::BeaconBlocksByRange,
                    false,
                ),
                requested_range: None,
                response: RpcResponse::Error { error: 2, msg: [0; 256], len: 0 },
            }),
            now,
            &mut |c| cap.0.push(c),
        );

        assert!(mgr.outbound_attempts.is_empty());
        assert_eq!(mgr.drain_finished_requests().next(), Some((id, connection_id(1), false)));
    }

    /// A stall has no terminator, so this is the one PM has to report itself.
    /// Every kind is swept now, not just backfill.
    #[test]
    fn stalled_range_is_swept_and_reported() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        let id = u64::from(RequestId { kind: DataKind::Block, origin: Origin::Backfill, seq: 9 });
        issue_backfill_range(&mut mgr, &mut cap, id, 30, 2, now);

        let later = now +
            Duration::from_millis(mgr.syncing.inflight_progress_timeout_ms) +
            Duration::from_millis(1);
        mgr.run_tick(later, &mut |c| cap.0.push(c));

        mgr.handle_event(
            PeerEvent::P2pRpcCancelled {
                peer: connection_id(1),
                protocol: StreamProtocol::BeaconBlocksByRange,
                application_id: id,
            },
            later,
            &mut |c| cap.0.push(c),
        );
        assert!(mgr.outbound_attempts.is_empty());
        assert_eq!(
            mgr.peers.get(&connection_id(1)).unwrap().outbound_in_flight
                [StreamProtocol::BeaconBlocksByRange.ordinal() as usize],
            0,
            "slot released"
        );
        assert_eq!(mgr.drain_finished_requests().collect::<Vec<_>>(), vec![(
            id,
            connection_id(1),
            false
        )]);
    }

    /// PM is the engine's only liveness signal, so a request fanned across
    /// peers must reach it exactly once — on the last attempt to end, not on
    /// each. Reporting early would free a range still streaming elsewhere.
    #[test]
    fn fanned_out_request_is_reported_once_on_its_last_attempt() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        let id = u64::from(RequestId { kind: DataKind::Columns, origin: Origin::Live, seq: 11 });
        let request = column_range();
        let protocol = request.protocol();

        for peer in 1..=3usize {
            connect(&mut mgr, &mut cap, connection_id(peer), peer as u8, now);
            mgr.track_outbound_attempt(OutboundAttempt {
                request_id: id,
                peer_id: connection_id(peer),
                request,
                started_at: now,
                last_progress_at: now,
                cancelling: false,
                siblings_clean: true,
            });
        }

        for peer in 1..=2usize {
            mgr.finish_attempt(id, connection_id(peer), protocol, true);
            assert!(
                mgr.drain_finished_requests().next().is_none(),
                "attempt on peer {peer} ended, the rest still stream"
            );
        }
        mgr.finish_attempt(id, connection_id(3), protocol, true);
        assert_eq!(
            mgr.drain_finished_requests().collect::<Vec<_>>(),
            vec![(id, connection_id(3), true)],
            "the last attempt reports the whole request"
        );
    }

    /// One bad sub-request makes the logical request incomplete, so the report
    /// must not claim delivery however the remaining attempts end. The engine
    /// reads `delivered` as proof the unfilled slots were empty.
    #[test]
    fn one_failed_attempt_makes_the_whole_request_undelivered() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        let id = u64::from(RequestId { kind: DataKind::Columns, origin: Origin::Live, seq: 12 });
        let request = column_range();
        let protocol = request.protocol();

        for peer in 1..=2usize {
            connect(&mut mgr, &mut cap, connection_id(peer), peer as u8, now);
            mgr.track_outbound_attempt(OutboundAttempt {
                request_id: id,
                peer_id: connection_id(peer),
                request,
                started_at: now,
                last_progress_at: now,
                cancelling: false,
                siblings_clean: true,
            });
        }

        mgr.finish_attempt(id, connection_id(1), protocol, false);
        mgr.finish_attempt(id, connection_id(2), protocol, true);
        assert_eq!(
            mgr.drain_finished_requests().collect::<Vec<_>>(),
            vec![(id, connection_id(2), false)],
            "the failure carried through to the last attempt's report"
        );
    }

    /// A peer holding several requests must have every one of them reported on
    /// disconnect. The scan restarts after each removal: indexing a subslice
    /// and removing at that index from the whole vec used to report a foreign
    /// request and leak the real one.
    #[test]
    fn disconnect_reports_every_request_the_peer_held() {
        let now = Instant::now();
        let (mut mgr, mut cap) = fixture(vec![], ScoreParams::default());
        let mine = [
            u64::from(RequestId { kind: DataKind::Block, origin: Origin::Live, seq: 21 }),
            u64::from(RequestId { kind: DataKind::Columns, origin: Origin::Live, seq: 22 }),
        ];
        let theirs = u64::from(RequestId { kind: DataKind::Block, origin: Origin::Live, seq: 23 });

        connect(&mut mgr, &mut cap, connection_id(1), 1, now);
        connect(&mut mgr, &mut cap, connection_id(2), 2, now);
        // Interleaved so a wrong index lands on the other peer's attempt.
        for (request_id, peer_id) in [(mine[0], 1), (theirs, 2), (mine[1], 1)] {
            mgr.track_outbound_attempt(OutboundAttempt {
                request_id,
                peer_id: connection_id(peer_id),
                request: SyncRequest {
                    kind: DataKind::Block,
                    origin: Origin::Live,
                    scope: Scope::Range { start: 0, count: 1 },
                    columns: 0,
                },
                started_at: now,
                last_progress_at: now,
                cancelling: false,
                siblings_clean: true,
            });
        }

        mgr.fail_attempts_on_disconnect(connection_id(1));

        let mut reported: Vec<u64> = mgr.drain_finished_requests().map(|(id, ..)| id).collect();
        reported.sort_unstable();
        assert_eq!(reported, vec![mine[0], mine[1]], "both of the peer's requests, and only those");
        assert_eq!(mgr.outbound_attempts.len(), 1, "the other peer's attempt is untouched");
        assert_eq!(mgr.outbound_attempts[0].request_id, theirs);
    }
}

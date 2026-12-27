use std::time::{Duration, Instant};

use silver_common::{
    DataKind, P2pSend, PeerConnectionId, PeerControl, RpcSeverity, StreamProtocol, SyncRequest,
};

use crate::PeerManager;

/// How many progress timeouts a live column range may run while another peer
/// could take it over.
const COLUMN_RANGE_TIMEOUTS: u32 = 4;

impl PeerManager {
    pub(crate) fn track_outbound_attempt(&mut self, attempt: OutboundAttempt) {
        self.outbound_attempts.retain(|existing| {
            existing.request_id != attempt.request_id ||
                existing.peer_id != attempt.peer_id ||
                existing.request.protocol() != attempt.request.protocol()
        });
        self.outbound_attempts.push(attempt);
    }

    pub(super) fn progress_outbound_attempt(
        &mut self,
        request_id: u64,
        peer_id: PeerConnectionId,
        protocol: StreamProtocol,
        now: Instant,
    ) {
        if let Some(attempt) = self.outbound_attempts.iter_mut().find(|attempt| {
            attempt.request_id == request_id &&
                attempt.peer_id == peer_id &&
                attempt.request.protocol() == protocol &&
                !attempt.cancelling
        }) {
            attempt.last_progress_at = now;
            if let Some(peer) = self.peers.get_mut(&peer_id) {
                peer.rpc_stalled = false;
            }
        }
    }

    fn finish_attempt_at(&mut self, pos: usize, delivered: bool) {
        let attempt = self.outbound_attempts.swap_remove(pos);
        let clean = delivered && attempt.siblings_clean;

        let mut last = true;
        for sibling in &mut self.outbound_attempts {
            if sibling.request_id == attempt.request_id {
                sibling.siblings_clean &= clean;
                last = false;
            }
        }
        silver_log::debug!(
            request_id = attempt.request_id,
            peer_id = ?attempt.peer_id,
            protocol = ?attempt.request.protocol(),
            delivered,
            last,
            "outbound attempt finished"
        );
        if last {
            self.finished_requests.push((attempt.request_id, attempt.peer_id, clean));
        }
    }

    fn finish_attempts_where(
        &mut self,
        delivered: bool,
        mut pred: impl FnMut(&OutboundAttempt) -> bool,
    ) {
        while let Some(pos) = self.outbound_attempts.iter().position(&mut pred) {
            self.finish_attempt_at(pos, delivered);
        }
    }

    pub(crate) fn finish_attempt(
        &mut self,
        request_id: u64,
        peer_id: PeerConnectionId,
        protocol: StreamProtocol,
        delivered: bool,
    ) {
        if let Some(pos) = self.outbound_attempt_position(request_id, peer_id, protocol) {
            self.finish_attempt_at(pos, delivered);
        }
    }

    fn outbound_attempt_position(
        &self,
        request_id: u64,
        peer_id: PeerConnectionId,
        protocol: StreamProtocol,
    ) -> Option<usize> {
        self.outbound_attempts.iter().position(|attempt| {
            attempt.request_id == request_id &&
                attempt.peer_id == peer_id &&
                attempt.request.protocol() == protocol
        })
    }

    pub(super) fn accepts_rpc_termination(
        &self,
        request_id: Option<u64>,
        peer_id: PeerConnectionId,
        protocol: StreamProtocol,
    ) -> bool {
        !protocol.has_multipart_response() ||
            request_id
                .and_then(|id| self.outbound_attempt_position(id, peer_id, protocol))
                .is_some_and(|pos| !self.outbound_attempts[pos].cancelling)
    }

    pub(super) fn fail_outbound_request(
        &mut self,
        request_id: Option<u64>,
        peer_id: PeerConnectionId,
        protocol: StreamProtocol,
    ) -> bool {
        if !self.accepts_rpc_termination(request_id, peer_id, protocol) {
            if let Some(request_id) = request_id {
                self.finish_rpc_cancellation(request_id, peer_id, protocol);
            }
            return false;
        }
        if let Some(request_id) = request_id {
            self.finish_attempt(request_id, peer_id, protocol, false);
        }
        self.release_outbound_in_flight(peer_id, protocol);
        true
    }

    pub(super) fn finish_rpc_cancellation(
        &mut self,
        request_id: u64,
        peer_id: PeerConnectionId,
        protocol: StreamProtocol,
    ) {
        if let Some(pos) = self.outbound_attempt_position(request_id, peer_id, protocol) &&
            self.outbound_attempts[pos].cancelling
        {
            self.finish_attempt_at(pos, false);
            self.release_outbound_in_flight(peer_id, protocol);
        }
    }

    pub(crate) fn fail_attempts_on_disconnect(&mut self, peer_id: PeerConnectionId) {
        self.finish_attempts_where(false, |attempt| attempt.peer_id == peer_id);
    }

    pub(super) fn progress_timeout(&self) -> Duration {
        Duration::from_millis(self.syncing.inflight_progress_timeout_ms)
    }

    pub(crate) fn sweep_stalled_attempts(
        &mut self,
        now: Instant,
        emit: &mut impl FnMut(PeerControl),
    ) {
        let timeout = self.progress_timeout();
        for pos in 0..self.outbound_attempts.len() {
            let attempt = self.outbound_attempts[pos];
            if attempt.cancelling {
                continue;
            }
            let stalled = now.saturating_duration_since(attempt.last_progress_at) >= timeout;
            let outlived = attempt.request.kind == DataKind::Columns &&
                attempt.request.is_live_range() &&
                now.saturating_duration_since(attempt.started_at) >=
                    timeout * COLUMN_RANGE_TIMEOUTS;
            let handed_over = outlived && self.can_hand_over(&attempt);
            if !stalled && !handed_over {
                continue;
            }
            self.outbound_attempts[pos].cancelling = true;
            let peer_id = attempt.peer_id;
            emit(PeerControl::P2pSend(P2pSend::CancelRpc {
                peer: peer_id,
                protocol: attempt.request.protocol(),
                application_id: attempt.request_id,
            }));
            if !stalled {
                continue;
            }
            if let Some(peer) = self.peers.get_mut(&peer_id) {
                peer.rpc_stalled = true;
            }
            self.on_rpc_misbehaviour(
                peer_id,
                RpcSeverity::LowTolerance,
                "outbound request progress stall",
            );
        }
    }

    /// Release capacity after a request ends without a response terminator.
    pub(super) fn release_outbound_in_flight(
        &mut self,
        conn: PeerConnectionId,
        protocol: StreamProtocol,
    ) {
        if let Some(peer) = self.peers.get_mut(&conn) {
            let ord = protocol.ordinal() as usize;
            peer.outbound_in_flight[ord] = peer.outbound_in_flight[ord].saturating_sub(1);
            silver_log::debug!(
                ?conn,
                ?protocol,
                in_flight = peer.outbound_in_flight[ord],
                "released in-flight slot"
            );
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct OutboundAttempt {
    pub request_id: u64,
    pub peer_id: PeerConnectionId,
    /// What was asked for. `protocol` is derived, and the scope is what lets
    /// the by-root column cap tell one root from another.
    pub request: SyncRequest,
    pub started_at: Instant,
    pub last_progress_at: Instant,
    /// The network still owns this stream until it acknowledges cancellation.
    pub cancelling: bool,
    /// Cleared when any attempt under this `request_id` ends badly, so
    /// whichever attempt finishes last reports the outcome for all of them.
    pub siblings_clean: bool,
}

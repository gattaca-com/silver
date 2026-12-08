use std::time::{Duration, Instant};

use silver_common::{
    P2pSend, PeerConnectionId, PeerControl, RpcSeverity, Scope, StreamProtocol, SyncRequest,
};

use crate::PeerManager;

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
                attempt.request.protocol() == protocol
        }) {
            attempt.last_progress_at = now;
            attempt.served = true;
        }
    }

    fn finish_attempt_at(&mut self, pos: usize, delivered: bool) {
        let attempt = self.outbound_attempts.swap_remove(pos);
        if delivered && !attempt.served && matches!(attempt.request.scope, Scope::Root(_)) {
            self.empty_attempts.push((attempt.request_id, attempt.peer_id));
        }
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
            served = attempt.served,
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

    pub(crate) fn has_outbound_attempt(
        &self,
        request_id: u64,
        peer_id: PeerConnectionId,
        protocol: StreamProtocol,
    ) -> bool {
        self.outbound_attempts.iter().any(|attempt| {
            attempt.request_id == request_id &&
                attempt.peer_id == peer_id &&
                attempt.request.protocol() == protocol
        })
    }

    pub(crate) fn finish_attempt(
        &mut self,
        request_id: u64,
        peer_id: PeerConnectionId,
        protocol: StreamProtocol,
        delivered: bool,
    ) -> bool {
        let Some(pos) = self.outbound_attempts.iter().position(|attempt| {
            attempt.request_id == request_id &&
                attempt.peer_id == peer_id &&
                attempt.request.protocol() == protocol
        }) else {
            return false;
        };
        self.finish_attempt_at(pos, delivered);
        true
    }

    pub(crate) fn fail_attempts_on_disconnect(&mut self, peer_id: PeerConnectionId) {
        self.finish_attempts_where(false, |attempt| attempt.peer_id == peer_id);
    }

    pub(crate) fn sweep_stalled_attempts(
        &mut self,
        now: Instant,
        emit: &mut impl FnMut(PeerControl),
    ) {
        let timeout = Duration::from_millis(self.syncing.inflight_progress_timeout_ms);
        while let Some(pos) = self
            .outbound_attempts
            .iter()
            .position(|attempt| now.saturating_duration_since(attempt.last_progress_at) >= timeout)
        {
            let (request_id, peer_id, protocol) = (
                self.outbound_attempts[pos].request_id,
                self.outbound_attempts[pos].peer_id,
                self.outbound_attempts[pos].request.protocol(),
            );
            self.finish_attempt_at(pos, false);
            self.release_outbound_in_flight(peer_id, protocol);
            emit(PeerControl::P2pSend(P2pSend::CancelRpc {
                peer: peer_id,
                application_id: request_id,
                protocol,
            }));
            self.on_rpc_misbehaviour(
                peer_id,
                RpcSeverity::HighTolerance,
                "outbound request progress stall",
            );
        }
    }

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
                "released outbound in-flight slot"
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
    pub last_progress_at: Instant,
    /// Cleared when any attempt under this `request_id` ends badly, so
    /// whichever attempt finishes last reports the outcome for all of them.
    pub siblings_clean: bool,
    /// Set once this attempt receives at least one data chunk.
    pub served: bool,
}

/// Sync protocols tracked in `outbound_attempts`.
pub(crate) fn is_tracked_sync_protocol(protocol: StreamProtocol) -> bool {
    protocol.has_multipart_response()
}

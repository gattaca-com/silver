use std::time::Instant;

use fxhash::FxHashMap;
use silver_common::{GossipTopic, PeerConnectionId, PeerControl};

use super::PeerManager;
use crate::state::PartialCapabilities;

/// A peer's first gossip frame can reach the manager before its connection
/// does: the subscription list is announced once, so dropping it loses those
/// topics for the session. 1024 covers a supernode's list: 128 column topics on
/// two digests, each with partial caps.
const MAX_PER_CONNECTION: usize = 1024;

// A full PeerEvent reserves space for much larger messages such as Identify.
pub(super) enum Announcement {
    Subscribe { topic: GossipTopic, digest: [u8; 4] },
    Unsubscribe { topic: GossipTopic, digest: [u8; 4] },
    Extensions(bool),
    PartialCaps { subnet: u64, digest: [u8; 4], caps: PartialCapabilities },
}

#[derive(Default)]
pub(super) struct PendingAnnouncements(FxHashMap<PeerConnectionId, Vec<Announcement>>);

impl PendingAnnouncements {
    fn hold(&mut self, conn: PeerConnectionId, event: Announcement, capacity: usize) {
        if conn.index() >= capacity || (self.0.len() >= capacity && !self.0.contains_key(&conn)) {
            return;
        }
        let held = self.0.entry(conn).or_default();
        if held.len() < MAX_PER_CONNECTION {
            held.push(event);
        }
    }

    pub(super) fn take(&mut self, conn: PeerConnectionId) -> Vec<Announcement> {
        self.0.remove(&conn).unwrap_or_default()
    }

    pub(super) fn forget(&mut self, conn: PeerConnectionId) {
        self.0.remove(&conn);
    }
}

impl PeerManager {
    pub(super) fn on_announcement(
        &mut self,
        conn: PeerConnectionId,
        announcement: Announcement,
        now: Instant,
        emit: &mut impl FnMut(PeerControl),
    ) {
        let Some(peer) = self.peers.get_mut(&conn) else {
            self.pending_announcements.hold(conn, announcement, self.peers.capacity());
            return;
        };
        match announcement {
            Announcement::Subscribe { topic, digest } => {
                self.on_subscribe(conn, topic, digest, now, emit)
            }
            Announcement::Unsubscribe { topic, digest } => {
                self.on_unsubscribe(conn, topic, digest, now, emit)
            }
            Announcement::Extensions(enabled) => peer.partial_extensions = enabled,
            Announcement::PartialCaps { subnet, digest, caps } => {
                if let Some(current) =
                    peer.subscriptions.get_mut(&(digest, GossipTopic::DataColumnSidecar(subnet)))
                {
                    *current = caps;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_generations_are_bounded_without_displacing_early_lists() {
        let mut pending = PendingAnnouncements::default();
        let hold = |pending: &mut PendingAnnouncements, id| {
            pending.hold(id, Announcement::Extensions(true), 2);
        };
        hold(&mut pending, PeerConnectionId::new(2, 0));
        for generation in 0..100 {
            hold(&mut pending, PeerConnectionId::new(0, generation));
        }
        let first = PeerConnectionId::new(0, 0);
        for _ in 0..MAX_PER_CONNECTION {
            hold(&mut pending, first);
        }
        assert_eq!(pending.0.len(), 2);
        assert_eq!(pending.take(first).len(), MAX_PER_CONNECTION);
        let next = PeerConnectionId::new(1, 1);
        hold(&mut pending, next);
        assert_eq!(pending.take(next).len(), 1);
        assert_eq!(pending.take(PeerConnectionId::new(0, 1)).len(), 1);
        assert!(pending.0.is_empty());
    }
}

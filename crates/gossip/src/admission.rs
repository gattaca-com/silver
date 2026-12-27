use std::time::{Duration, Instant};

use fxhash::FxHashMap;
use silver_common::{
    ATTESTATION_SUBNETS, GossipKind, GossipTopic, PeerConnectionId, PeerId, SLOTS_PER_EPOCH,
};

use crate::field_allowance::{FieldAllowance, FrameDecision};

#[derive(Clone, Copy, Default)]
struct Credit {
    remaining: usize,
    protect_until: Option<Instant>,
}

// Control is the sole publisher. A positive capacity sample stays conservative
// as readers advance, provided every publication (including local) spends it.
#[derive(Default)]
pub(super) struct GossipAdmission {
    credits: [Credit; GossipKind::COUNT],
    full: u64,
    pub(super) peers: PeerLimits,
}

impl GossipAdmission {
    pub(super) fn new(validators: usize, slot_duration: Duration) -> Self {
        Self { peers: PeerLimits::new(validators, slot_duration), ..Self::default() }
    }

    pub(super) fn loop_start(&mut self) {
        self.full = 0;
    }

    pub(super) fn has_room(
        &mut self,
        kind: GossipKind,
        local: bool,
        writable: impl FnOnce(GossipKind) -> usize,
    ) -> bool {
        let credit = &mut self.credits[kind as usize];
        if !local && !matches!(kind, GossipKind::BeaconBlock | GossipKind::ExecutionPayload) {
            if let Some(deadline) = credit.protect_until &&
                deadline <= Instant::now()
            {
                credit.protect_until = None;
            }
            if credit.protect_until.is_none() {
                return true;
            }
        }
        if credit.remaining == 0 {
            if self.full & kind.queue_bit() != 0 {
                return false;
            }
            credit.remaining = writable(kind);
            if credit.remaining == 0 {
                self.full |= kind.queue_bit();
                return false;
            }
        }
        true
    }

    pub(super) fn published(&mut self, kind: GossipKind, protect_until: Option<Instant>) {
        let credit = &mut self.credits[kind as usize];
        credit.remaining = credit.remaining.saturating_sub(1);
        credit.protect_until = credit.protect_until.max(protect_until);
    }
}

#[derive(Default)]
struct Window {
    slot: u64,
    count: usize,
    banned: bool,
}

#[derive(Default)]
struct Peer {
    connections: usize,
    fields: FieldAllowance,
    topics: FxHashMap<GossipTopic, Window>,
}

impl Peer {
    fn window(&mut self, topic: GossipTopic, slot: u64) -> &mut Window {
        let window = self.topics.entry(topic).or_default();
        if window.slot != slot {
            *window = Window { slot, ..Window::default() };
        }
        window
    }
}

// A peer's first connection generation is its compact identity on the
// validation queues. All its simultaneous streams and same-slot reconnects
// share this key. The original stream remains the address for scoring/sends.
#[derive(Default)]
pub(super) struct PeerLimits {
    slot: Option<u64>,
    slot_nanos: u128,
    has_bans: bool,
    attestation_limit: usize,
    identities: FxHashMap<PeerId, PeerConnectionId>,
    connections: FxHashMap<PeerConnectionId, (PeerId, PeerConnectionId)>,
    peers: FxHashMap<PeerConnectionId, Peer>,
    retired: Vec<(PeerId, PeerConnectionId)>,
}

#[derive(Debug, PartialEq)]
pub(super) enum Decision {
    Admit(PeerConnectionId),
    Penalise,
    Drop,
}

impl PeerLimits {
    pub(super) fn new(validators: usize, slot_duration: Duration) -> Self {
        assert!(!slot_duration.is_zero(), "slot duration must be positive");
        // Four times the expected votes per subnet, with room for a committee
        // even on networks that use fewer than 64 committees per slot.
        let per_subnet = validators.div_ceil(SLOTS_PER_EPOCH as usize * ATTESTATION_SUBNETS);
        Self {
            slot_nanos: slot_duration.as_nanos(),
            attestation_limit: 4 * per_subnet.max(128),
            ..Self::default()
        }
    }

    pub(super) fn connected(&mut self, connection: PeerConnectionId, id: PeerId) {
        let key = *self.identities.entry(id).or_insert(connection);
        if self.connections.insert(connection, (id, key)).is_some() {
            return;
        }
        // The frame and connection queues can race. Fold any early traffic
        // into the existing peer's allowance when the identity becomes known.
        let early = if key != connection { self.peers.remove(&connection) } else { None };
        let peer = self.peers.entry(key).or_default();
        peer.connections += 1;
        if let Some(early) = early {
            peer.fields.merge(early.fields);
            for (topic, w) in early.topics {
                if Some(w.slot) == self.slot {
                    let merged = peer.window(topic, w.slot);
                    merged.count = merged.count.saturating_add(w.count);
                    merged.banned |= w.banned;
                }
            }
        }
    }

    pub(super) fn disconnected(&mut self, connection: PeerConnectionId) {
        let Some((id, key)) = self.connections.remove(&connection) else {
            // An early frame can create a window before the connection
            // event. A repeated disconnect must not erase another stream's key.
            if self.peers.get(&connection).is_some_and(|peer| peer.connections == 0) {
                self.peers.remove(&connection);
            }
            return;
        };
        let peer = self.peers.get_mut(&key).unwrap();
        peer.connections -= 1;
        if peer.connections == 0 {
            if self.slot.is_some() {
                self.retired.push((id, key));
            } else {
                self.peers.remove(&key);
                self.identities.remove(&id);
            }
        }
    }

    pub(super) fn set_slot(&mut self, slot: u64) {
        if self.slot == Some(slot) {
            return;
        }
        self.slot = Some(slot);
        self.has_bans = false;
        // Only disconnected identities require housekeeping. Live topic
        // counts and bans expire lazily on first access in the new slot.
        for (id, key) in self.retired.drain(..) {
            if self.peers.get(&key).is_some_and(|p| p.connections == 0) {
                self.peers.remove(&key);
                self.identities.remove(&id);
            }
        }
    }

    pub(super) fn reject(&mut self, key: PeerConnectionId, topic: GossipTopic, slot: u64) {
        let key = self.connections.get(&key).map_or(key, |&(_, canonical)| canonical);
        if self.slot == Some(slot) &&
            let Some(peer) = self.peers.get_mut(&key)
        {
            peer.window(topic, slot).banned = true;
            self.has_bans = true;
        }
    }

    // Check before crediting fast duplicates, without peer lookups in slots
    // where validation has reported no rejections.
    pub(super) fn is_banned(&self, connection: PeerConnectionId, topic: GossipTopic) -> bool {
        if !self.has_bans {
            return false;
        }
        let key = self.connections.get(&connection).map_or(connection, |&(_, key)| key);
        self.peers
            .get(&key)
            .and_then(|peer| peer.topics.get(&topic))
            .is_some_and(|w| w.banned && self.slot == Some(w.slot))
    }

    pub(super) fn admit_frame(
        &mut self,
        connection: PeerConnectionId,
        rpc: &[u8],
        now: Instant,
    ) -> FrameDecision {
        let key = self.connections.get(&connection).map_or(connection, |&(_, key)| key);
        self.peers.entry(key).or_default().fields.admit(rpc, self.slot_nanos, now)
    }

    pub(super) fn admit(&mut self, connection: PeerConnectionId, topic: GossipTopic) -> Decision {
        let key = self.connections.get(&connection).map_or(connection, |&(_, key)| key);
        // A standalone decoder without a chain clock has no slot window.
        let Some(slot) = self.slot else { return Decision::Admit(key) };
        let limit = match topic {
            GossipTopic::BeaconBlock | GossipTopic::ExecutionPayload => 3,
            GossipTopic::DataColumnSidecar(_) => 8,
            GossipTopic::BeaconAttestation(_) => self.attestation_limit,
            GossipTopic::BeaconAggregateAndProof => 2048,
            GossipTopic::SyncCommittee(_) => 256,
            GossipTopic::PayloadAttestationMessage => 1024,
            GossipTopic::SyncCommitteeContributionAndProof => 128,
            _ => 64,
        };
        let window = self.peers.entry(key).or_default().window(topic, slot);
        if window.banned || window.count > limit {
            return Decision::Drop;
        }
        window.count += 1;
        if window.count > limit {
            return Decision::Penalise;
        }
        Decision::Admit(key)
    }
}

#[cfg(test)]
mod tests {
    use Decision::*;

    use super::*;
    use crate::field_budget::MAX_RPC_FIELDS;

    const SLOT: Duration = Duration::from_secs(12);

    const A: PeerConnectionId = PeerConnectionId::new(1, 1);
    const B: PeerConnectionId = PeerConnectionId::new(2, 1);
    const NEXT: PeerConnectionId = PeerConnectionId::new(1, 2);
    const BLOCK: GossipTopic = GossipTopic::BeaconBlock;

    #[test]
    fn same_identity_shares_limits_through_reconnect_without_penalising_a_reused_index() {
        let mut peers = PeerLimits::new(1_000_000, SLOT);
        let id = PeerId::from_protobuf_encoded(&[1]);
        peers.set_slot(42);
        peers.connected(A, id);
        assert_eq!(peers.admit(A, BLOCK), Admit(A));
        peers.disconnected(A);
        peers.connected(B, id);
        peers.connected(NEXT, PeerId::from_protobuf_encoded(&[2]));
        for _ in 0..2 {
            assert_eq!(peers.admit(B, BLOCK), Admit(A));
        }
        assert_eq!(peers.admit(B, BLOCK), Penalise);
        assert_eq!(peers.admit(B, BLOCK), Drop);
        assert_eq!(peers.admit(B, GossipTopic::ExecutionPayload), Admit(A));
        assert_eq!(peers.admit(NEXT, BLOCK), Admit(NEXT));
        peers.set_slot(43);
        assert_eq!(peers.admit(B, BLOCK), Admit(A));
        peers.disconnected(B);
        peers.set_slot(44);
        assert!(!peers.peers.contains_key(&A));
        assert!(!peers.identities.contains_key(&id));
    }

    #[test]
    fn early_frames_merge_on_connect_and_stale_feedback_does_not_renew_a_ban() {
        let mut peers = PeerLimits::new(128, SLOT);
        peers.set_slot(1);
        let id = PeerId::from_protobuf_encoded(&[3]);
        peers.connected(A, id);
        assert_eq!(peers.admit(A, BLOCK), Admit(A));
        assert_eq!(peers.admit(B, BLOCK), Admit(B));
        peers.connected(B, id);
        assert_eq!(peers.admit(B, BLOCK), Admit(A));
        assert_eq!(peers.admit(A, BLOCK), Penalise);
        let subnet = GossipTopic::BeaconAttestation(2);
        peers.reject(A, subnet, 1);
        assert!(peers.is_banned(B, subnet));
        assert!(!peers.is_banned(B, GossipTopic::BeaconAttestation(3)));
        assert_eq!(peers.admit(B, subnet), Drop);
        assert_eq!(peers.admit(B, GossipTopic::BeaconAttestation(3)), Admit(A));
        peers.set_slot(2);
        peers.reject(A, subnet, 1);
        assert!(!peers.is_banned(A, subnet));
        assert_eq!(peers.admit(A, subnet), Admit(A));
    }

    #[test]
    fn early_frames_spend_the_fields_of_the_peer_that_sent_them() {
        let start = Instant::now();
        let frame = [0x0a, 0x00].repeat(MAX_RPC_FIELDS as usize);
        // Without a chain clock.
        let mut peers = PeerLimits::new(128, SLOT);
        let id = PeerId::from_protobuf_encoded(&[4]);
        peers.connected(A, id);
        for (connection, frames) in [(A, 31), (B, 33)] {
            for _ in 0..frames {
                assert_eq!(peers.admit_frame(connection, &frame, start), FrameDecision::Decode);
            }
        }
        peers.connected(B, id);
        for (connection, first) in [(A, true), (B, false)] {
            assert_eq!(
                peers.admit_frame(connection, &frame, start),
                FrameDecision::OverAllowance { first }
            );
        }
        assert_eq!(peers.admit_frame(B, &frame, start + SLOT), FrameDecision::Decode);
    }

    #[test]
    fn credits_cover_all_writers_and_skip_scans_on_the_unprotected_path() {
        let mut admission = GossipAdmission::new(128, SLOT);
        let block = GossipKind::BeaconBlock;
        let vote = GossipKind::BeaconAttestation;
        let no_scan = |_| panic!("unexpected capacity scan");
        assert!(admission.has_room(vote, false, no_scan));
        admission.published(vote, None);
        assert!(admission.has_room(block, false, |_| 2));
        admission.published(block, None);
        assert!(admission.has_room(block, true, no_scan));
        admission.published(block, None);
        assert!(!admission.has_room(block, false, |_| 0));
        assert!(!admission.has_room(block, false, no_scan));
        admission.loop_start();
        assert!(admission.has_room(block, false, |_| 1));

        assert!(admission.has_room(vote, true, |_| 1));
        admission.published(vote, Some(Instant::now() + Duration::from_secs(1)));
        assert!(!admission.has_room(vote, false, |_| 0));
        admission.credits[vote as usize].protect_until = Some(Instant::now());
        assert!(admission.has_room(vote, false, no_scan));
    }
}

//! Per-topic mesh membership, split by fork domain across a transition.
//!
//! At steady state a topic has one mesh. Around a fork the same
//! `GossipTopic` briefly carries one mesh per routable digest, with
//! independent membership, before collapsing back to one once the old
//! domain drains. Scoring and backoff stay keyed by
//! the semantic `GossipTopic`; only membership and forward routing are
//! per-digest.

use silver_common::{MAX_ROUTABLE_GOSSIP_DOMAINS, PeerConnectionId};

/// One digest's mesh: the connections we have grafted for `(topic, digest)`.
#[derive(Debug)]
pub(super) struct Mesh {
    pub(super) digest: [u8; 4],
    pub(super) peers: Vec<PeerConnectionId>,
}

impl Mesh {
    fn new(digest: [u8; 4], capacity: usize) -> Self {
        Self { digest, peers: Vec::with_capacity(capacity) }
    }
}

/// The meshes for one topic, one per routable digest. The current digest's
/// mesh is first.
#[derive(Debug)]
pub(super) struct TopicMeshes([Option<Mesh>; MAX_ROUTABLE_GOSSIP_DOMAINS]);

impl TopicMeshes {
    pub(super) fn single(digest: [u8; 4], capacity: usize) -> Self {
        Self([Some(Mesh::new(digest, capacity)), None, None])
    }

    pub(super) fn into_meshes(self) -> [Option<Mesh>; MAX_ROUTABLE_GOSSIP_DOMAINS] {
        self.0
    }

    pub(super) fn get(&self, digest: [u8; 4]) -> Option<&Mesh> {
        self.iter().find(|m| m.digest == digest)
    }

    pub(super) fn get_mut(&mut self, digest: [u8; 4]) -> Option<&mut Mesh> {
        self.iter_mut().find(|m| m.digest == digest)
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &Mesh> {
        self.0.iter().flatten()
    }

    pub(super) fn iter_mut(&mut self) -> impl Iterator<Item = &mut Mesh> {
        self.0.iter_mut().flatten()
    }

    #[cfg(test)]
    pub(super) fn digests(&self) -> impl Iterator<Item = [u8; 4]> + '_ {
        self.iter().map(|m| m.digest)
    }

    /// Membership is a semantic fact: `true` if `conn` is meshed on any
    /// live digest of this topic.
    pub(super) fn contains(&self, conn: PeerConnectionId) -> bool {
        self.iter().any(|m| m.peers.contains(&conn))
    }

    /// Total meshed connections across all live digests (deduplicated:
    /// counts a peer once even if meshed on several).
    pub(super) fn total(&self) -> usize {
        self.iter()
            .enumerate()
            .map(|(index, mesh)| {
                mesh.peers
                    .iter()
                    .filter(|conn| !self.iter().take(index).any(|m| m.peers.contains(conn)))
                    .count()
            })
            .sum()
    }

    /// Remove `conn` from every sub-mesh; returns whether it was present.
    pub(super) fn remove(&mut self, conn: PeerConnectionId) -> bool {
        let mut removed = false;
        for mesh in self.iter_mut() {
            if let Some(index) = mesh.peers.iter().position(|c| *c == conn) {
                mesh.peers.swap_remove(index);
                removed = true;
            }
        }
        removed
    }

    /// Whether `digest` is one of the live meshes.
    #[cfg(test)]
    pub(super) fn has_digest(&self, digest: [u8; 4]) -> bool {
        self.iter().any(|m| m.digest == digest)
    }

    /// Reuse surviving meshes, create missing ones, and return retired meshes
    /// for administrative pruning. `digests` starts with the current one.
    pub(super) fn set_domains(
        &mut self,
        digests: [Option<[u8; 4]>; MAX_ROUTABLE_GOSSIP_DOMAINS],
        capacity: usize,
    ) -> [Option<Mesh>; MAX_ROUTABLE_GOSSIP_DOMAINS] {
        let mut old = std::mem::take(&mut self.0);
        let mut len = 0;
        for digest in digests.into_iter().flatten() {
            if self.get(digest).is_some() {
                continue;
            }
            let mesh = old
                .iter_mut()
                .find(|m| m.as_ref().is_some_and(|m| m.digest == digest))
                .and_then(Option::take)
                .unwrap_or_else(|| Mesh::new(digest, capacity));
            self.0[len] = Some(mesh);
            len += 1;
        }
        old
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manager::fixture::connection_id;

    const A: [u8; 4] = [0xaa; 4];
    const B: [u8; 4] = [0xbb; 4];

    #[test]
    fn single_multi_single_lifecycle() {
        let mut m = TopicMeshes::single(A, 4);
        m.get_mut(A).unwrap().peers.extend([1, 2].map(connection_id));
        assert!(m.contains(connection_id(1)) && m.contains(connection_id(2)));
        assert_eq!(m.total(), 2);

        // Enter overlap: second, empty mesh for B.
        m.set_domains([Some(A), Some(B), None], 4);
        assert!(m.has_digest(A) && m.has_digest(B));
        assert_eq!(m.get(B).unwrap().peers.len(), 0);
        m.get_mut(B).unwrap().peers.push(connection_id(3));
        assert_eq!(m.total(), 3);
        assert_eq!(m.digests().collect::<Vec<_>>(), vec![A, B]);

        // Drain: keep only B; A's peers are returned for pruning.
        let dropped = m.set_domains([Some(B), None, None], 4);
        assert_eq!(dropped[0].as_ref().unwrap().peers, [1, 2].map(connection_id));
        assert!(m.has_digest(B) && !m.has_digest(A));
        assert!(m.contains(connection_id(3)));
    }

    #[test]
    fn remove_clears_all_submeshes_and_total_dedupes() {
        let mut m = TopicMeshes::single(A, 4);
        m.get_mut(A).unwrap().peers.push(connection_id(1));
        m.set_domains([Some(A), Some(B), None], 4);
        m.get_mut(B).unwrap().peers.push(connection_id(1)); // same peer meshed on both
        assert_eq!(m.total(), 1, "a peer on both digests counts once");
        assert!(m.remove(connection_id(1)));
        assert_eq!(m.total(), 0);
        assert!(!m.remove(connection_id(1)));
    }

    #[test]
    fn reconcile_handles_skipped_transitions() {
        let mut m = TopicMeshes::single(A, 4);
        m.set_domains([Some(A), Some(A), None], 4);
        assert_eq!(m.digests().collect::<Vec<_>>(), [A]);
        m.get_mut(A).unwrap().peers.push(connection_id(1));
        let dropped = m.set_domains([Some(B), None, None], 4);
        assert_eq!(dropped[0].as_ref().unwrap().peers, [connection_id(1)]);
        assert_eq!(m.digests().collect::<Vec<_>>(), [B]);
        m.get_mut(B).unwrap().peers.push(connection_id(2));
        m.set_domains([Some(B), Some(A), None], 4);
        m.set_domains([Some([0xcc; 4]), Some(B), None], 4);
        assert!(!m.has_digest(A));
        assert_eq!(m.get(B).unwrap().peers, [connection_id(2)]);
        assert!(m.has_digest([0xcc; 4]));
    }
}

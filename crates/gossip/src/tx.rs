use silver_common::{
    GossipMsgOut, GossipTopic, GossipTraffic, MessageId, PeerConnectionId, PeerControl, TProducer,
    cell_store::PartialColumnsMode,
};

use crate::control;

/// Outbound gossip state that can be reborrowed while an inbound RPC is being
/// decoded.
pub struct GossipTx {
    pub writer: TProducer,
    pub(crate) partial_columns: PartialColumnsMode,
    /// The SUBSCRIBE frame announcing our topics, encoded once per change.
    subscriptions_frame: Vec<u8>,
}

impl GossipTx {
    pub(crate) fn new(writer: TProducer) -> Self {
        Self { writer, partial_columns: PartialColumnsMode::Off, subscriptions_frame: Vec::new() }
    }

    pub(crate) fn set_subscriptions(
        &mut self,
        subscriptions: impl IntoIterator<Item = (GossipTopic, [u8; 4])>,
    ) {
        self.subscriptions_frame.clear();
        for (topic, digest) in subscriptions {
            let partial = (matches!(topic, GossipTopic::DataColumnSidecar(_)) &&
                self.partial_columns.supports_sending())
            .then_some(self.partial_columns);
            let wire = topic.to_wire(&hex::encode(digest));
            control::append_subscription(&mut self.subscriptions_frame, &wire, partial);
        }
    }

    /// Encode one IWANT covering every ID in the admitted request.
    pub fn encode_iwant(
        &mut self,
        peer_id: PeerConnectionId,
        ids: &[MessageId],
    ) -> Option<GossipMsgOut> {
        if ids.is_empty() || ids.len() > control::MAX_WANT_IDS {
            return None;
        }
        let tcache = control::copy_iwants_to_protobuf_output(&mut self.writer, ids.iter()).ok()?;
        Some(GossipMsgOut { peer_id, tcache, traffic: GossipTraffic::IWANT })
    }

    pub fn encode_peer_control(&mut self, peer_control: PeerControl) -> Option<GossipMsgOut> {
        let (peer_id, tcache) = match peer_control {
            PeerControl::P2pGossipSubscribe { p2p_connection, topic, digest, .. } => {
                let wire = topic.to_wire(&hex::encode(digest));
                let mode = if matches!(topic, GossipTopic::DataColumnSidecar(_)) {
                    self.partial_columns
                } else {
                    PartialColumnsMode::Off
                };
                let tcache = control::copy_subscriptions(&mut self.writer, &[&wire], mode).ok()?;
                silver_log::debug!(?p2p_connection, ?topic, "Emit new gossip subscribe");
                (p2p_connection, tcache)
            }
            PeerControl::P2pGossipAnnounceSubscriptions { p2p_connection } => {
                if self.subscriptions_frame.is_empty() {
                    return None;
                }
                let tcache = control::copy_encoded(&mut self.writer, &self.subscriptions_frame)
                    .inspect_err(|e| {
                        silver_log::warn!(?p2p_connection, ?e, "subscriptions frame not sent")
                    })
                    .ok()?;
                silver_log::debug!(?p2p_connection, "Emit gossip subscriptions");
                (p2p_connection, tcache)
            }
            PeerControl::P2pGossipUnsubscribe { p2p_connection, topic, digest, .. } => {
                let wire = topic.to_wire(&hex::encode(digest));
                let tcache =
                    control::copy_unsubscribes_to_protobuf_output(&mut self.writer, &[&wire])
                        .ok()?;
                silver_log::debug!(?p2p_connection, ?topic, "Emit new gossip unsubscribe");
                (p2p_connection, tcache)
            }
            PeerControl::P2pGossipGraft { p2p_connection, topic, digest, .. } => {
                let wire = topic.to_wire(&hex::encode(digest));
                let tcache =
                    control::copy_grafts_to_protobuf_output(&mut self.writer, &[&wire]).ok()?;
                silver_log::debug!(?p2p_connection, ?topic, "Emit new gossip graft");
                (p2p_connection, tcache)
            }
            PeerControl::P2pGossipPrune {
                p2p_connection, topic, digest, backoff_seconds, ..
            } => {
                let wire = topic.to_wire(&hex::encode(digest));
                let tcache = control::copy_prunes_to_protobuf_output(
                    &mut self.writer,
                    &[&wire],
                    backoff_seconds,
                )
                .ok()?;
                silver_log::debug!(?p2p_connection, ?topic, "Emit new gossip prune");
                (p2p_connection, tcache)
            }
            _ => return None,
        };
        Some(GossipMsgOut { peer_id, tcache, traffic: GossipTraffic::CONTROL })
    }
}

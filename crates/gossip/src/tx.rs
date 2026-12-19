use fxhash::FxHashMap;
use silver_common::{
    Error, GOSSIP_TOPIC_COUNTER_SLOTS, GossipMsgOut, GossipOffer, GossipTopic, GossipTraffic,
    Nanos, PeerConnectionId, PeerControl, RelayFrame, cell_store::PartialColumnsMode,
};
use silver_relay_pool::{GossipWriter, Refused};

use crate::control;

/// Outbound gossip state that can be reborrowed while an inbound RPC is being
/// decoded.
pub struct GossipTx {
    pub writer: GossipWriter,
    pub(crate) partial_columns: PartialColumnsMode,
    /// The SUBSCRIBE frame announcing our topics, encoded once per change.
    subscriptions_frame: Vec<u8>,
    subscriptions: FxHashMap<[u8; 4], [u64; GOSSIP_TOPIC_COUNTER_SLOTS.div_ceil(64)]>,
}

impl GossipTx {
    pub(crate) fn new(writer: GossipWriter) -> Self {
        Self {
            writer,
            partial_columns: PartialColumnsMode::Off,
            subscriptions_frame: Vec::new(),
            subscriptions: FxHashMap::default(),
        }
    }

    pub(crate) fn stage_relay(&mut self, snappy: &[u8], topic: &str) -> Result<RelayFrame, Error> {
        self.stage(snappy, topic, false)
    }

    pub(crate) fn stage_local(&mut self, snappy: &[u8], topic: &str) -> Result<RelayFrame, Error> {
        self.stage(snappy, topic, true)
    }

    fn stage(&mut self, snappy: &[u8], topic: &str, local: bool) -> Result<RelayFrame, Error> {
        let (len, encode) = crate::message::protobuf_frame(snappy, topic)?;
        // Recover abandoned validation after 60s independently of API response
        // timeouts.
        let deadline = Nanos::now().0.saturating_add(60_000_000_000);
        if local {
            self.writer.stage_local(len, deadline, encode)
        } else {
            self.writer.stage_inbound(len, deadline, encode)
        }
        .map_err(|err| match err {
            Refused::InvalidLength => Error::GossipFrameTooLarge,
            _ => Error::BufferTooSmall,
        })
    }

    pub(crate) fn set_subscriptions(
        &mut self,
        subscriptions: impl IntoIterator<Item = (GossipTopic, [u8; 4])>,
    ) {
        self.subscriptions_frame.clear();
        self.subscriptions.clear();
        for (topic, digest) in subscriptions {
            let slot = topic.counter_slot();
            self.subscriptions.entry(digest).or_default()[slot / 64] |= 1 << (slot % 64);
            let partial = (matches!(topic, GossipTopic::DataColumnSidecar(_)) &&
                self.partial_columns.supports_sending())
            .then_some(self.partial_columns);
            let wire = topic.to_wire(&hex::encode(digest));
            control::append_subscription(&mut self.subscriptions_frame, &wire, partial);
        }
    }

    pub(crate) fn subscribed(&self, topic: GossipTopic, digest: [u8; 4]) -> bool {
        let slot = topic.counter_slot();
        self.subscriptions
            .get(&digest)
            .is_some_and(|bits| bits[slot / 64] & (1 << (slot % 64)) != 0)
    }

    /// Encode one IWANT covering every ID in the admitted request.
    pub fn encode_iwant(
        &mut self,
        peer_id: PeerConnectionId,
        offers: &[GossipOffer],
    ) -> Option<GossipMsgOut> {
        if offers.is_empty() || offers.len() > control::MAX_WANT_IDS {
            return None;
        }
        let frame = control::copy_iwants_to_protobuf_output(
            &mut self.writer,
            offers.iter().map(|offer| &offer.id),
        )
        .ok()?;
        Some(GossipMsgOut { peer_id, frame, traffic: GossipTraffic::IWANT })
    }

    pub fn encode_peer_control(&mut self, peer_control: PeerControl) -> Option<GossipMsgOut> {
        let (peer_id, frame) = match peer_control {
            PeerControl::P2pGossipSubscribe { p2p_connection, topic, digest, .. } => {
                let wire = topic.to_wire(&hex::encode(digest));
                let mode = if matches!(topic, GossipTopic::DataColumnSidecar(_)) {
                    self.partial_columns
                } else {
                    PartialColumnsMode::Off
                };
                let frame = control::copy_subscriptions(&mut self.writer, &[&wire], mode).ok()?;
                silver_log::debug!(?p2p_connection, ?topic, "Emit new gossip subscribe");
                (p2p_connection, frame)
            }
            PeerControl::P2pGossipAnnounceSubscriptions { p2p_connection } => {
                if self.subscriptions_frame.is_empty() {
                    return None;
                }
                let frame = control::copy_encoded(&mut self.writer, &self.subscriptions_frame)
                    .inspect_err(|e| {
                        silver_log::warn!(?p2p_connection, ?e, "subscriptions frame not sent")
                    })
                    .ok()?;
                silver_log::debug!(?p2p_connection, "Emit gossip subscriptions");
                (p2p_connection, frame)
            }
            PeerControl::P2pGossipUnsubscribe { p2p_connection, topic, digest, .. } => {
                let wire = topic.to_wire(&hex::encode(digest));
                let frame =
                    control::copy_unsubscribes_to_protobuf_output(&mut self.writer, &[&wire])
                        .ok()?;
                silver_log::debug!(?p2p_connection, ?topic, "Emit new gossip unsubscribe");
                (p2p_connection, frame)
            }
            PeerControl::P2pGossipGraft { p2p_connection, topic, digest, .. } => {
                let wire = topic.to_wire(&hex::encode(digest));
                let frame =
                    control::copy_grafts_to_protobuf_output(&mut self.writer, &[&wire]).ok()?;
                silver_log::debug!(?p2p_connection, ?topic, "Emit new gossip graft");
                (p2p_connection, frame)
            }
            PeerControl::P2pGossipPrune {
                p2p_connection, topic, digest, backoff_seconds, ..
            } => {
                let wire = topic.to_wire(&hex::encode(digest));
                let frame = control::copy_prunes_to_protobuf_output(
                    &mut self.writer,
                    &[&wire],
                    backoff_seconds,
                )
                .ok()?;
                silver_log::debug!(?p2p_connection, ?topic, "Emit new gossip prune");
                (p2p_connection, frame)
            }
            _ => return None,
        };
        Some(GossipMsgOut { peer_id, frame, traffic: GossipTraffic::CONTROL })
    }
}

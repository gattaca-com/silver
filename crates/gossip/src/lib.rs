mod control;
mod dedup;
mod field_budget;
#[path = "generated/protobuf.gossipsub.rs"]
#[allow(dead_code)]
#[rustfmt::skip]
#[allow(clippy::all)]
mod generated;
mod handler;
mod mcache;
mod message;
mod partial;
mod publish_budget;
mod tx;

pub use control::{
    copy_grafts_to_protobuf_output, copy_prunes_to_protobuf_output,
    copy_subscribes_to_protobuf_output, copy_unsubscribes_to_protobuf_output,
};
pub use handler::{GossipHandler, SpinEvent};
pub use partial::{
    ColumnGroupKey, ColumnIngress, PartialFrame, PartialInbound, PartialMetadataReceived,
    PartsMetadata,
};
use silver_common::{NewGossipMsg, PeerEvent};
pub use tx::GossipTx;

/// Events emitted by the GossipHandler.
#[allow(clippy::large_enum_variant)]
#[cfg_attr(test, derive(Clone, Copy))]
pub enum GossipHandlerEvent {
    PartialMetadata(PartialMetadataReceived),
    PeerEvent(PeerEvent),
    NewGossip(NewGossipMsg),
}

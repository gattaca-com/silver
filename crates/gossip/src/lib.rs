mod control;
mod dedup;
mod field_allowance;
mod field_budget;
#[path = "generated/protobuf.gossipsub.rs"]
#[allow(dead_code)]
#[rustfmt::skip]
#[allow(clippy::all)]
mod generated;
mod admission;
mod handler;
mod mcache;
mod message;
mod partial;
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

/// Bound peer-supplied topics before the log formatter escapes their contents.
fn topic_preview(topic: &str) -> &str {
    const MAX_BYTES: usize = 64;
    &topic[..topic.floor_char_boundary(MAX_BYTES)]
}

/// Events emitted by the GossipHandler.
#[allow(clippy::large_enum_variant)]
#[cfg_attr(test, derive(Clone, Copy))]
pub enum GossipHandlerEvent {
    PartialMetadata(PartialMetadataReceived),
    PeerEvent(PeerEvent),
    NewGossip(NewGossipMsg),
}

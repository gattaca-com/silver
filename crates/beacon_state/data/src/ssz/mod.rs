//! A whole state's SSZ: `layout` says where each fork has its fields, `read`
//! and `write` go by it. A field's own codec is beside its type.

mod bytes;
mod layout;
mod read;
mod record;
mod write;

pub(crate) use bytes::{b256, read_checkpoint, u32_le, u64_le};
pub use layout::FULU_CHECKPOINT_SECTIONS;
pub(crate) use layout::{Section, StateLayout, position};
pub use read::DecomposeError;
pub(crate) use read::Sections;
pub use record::SszRecord;
pub use write::{CheckpointChunk, CheckpointCursor};
pub(crate) use write::{FixedPart, VALIDATORS_PER_CHUNK};

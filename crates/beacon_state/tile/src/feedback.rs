use std::fmt::{self, Debug};

use silver_beacon_state_data::{B256, Slot};
use silver_common::{
    BeaconStateEvent, LocalGossipFailure, MessageId, SyncNeed, hex32,
    ticker::{MAXIMUM_GOSSIP_CLOCK_DISPARITY, SlotTicker},
};
use silver_slashing::Offence;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Feedback {
    Accept,
    /// `block_root` is set (only) when the reject came from a
    /// post-`body_root`/STF path in block validation, so PM can blacklist
    /// the chain.
    Reject {
        block_root: Option<B256>,
        reason: &'static str,
    },
    /// The block was added to fork choice and its status is published.
    BlockImported(B256),
    BlockKnown(B256),
    RequestParent {
        parent_root: B256,
        block_root: B256,
        scheduled: bool,
    },
    AwaitData(B256),
    AwaitParentPayload {
        parent_root: B256,
        block_root: B256,
        scheduled: bool,
    },
    Request(SyncNeed),
    Ignore,
    /// Ignored: a local message slashable against one seen on public gossip.
    Slashable(Offence),
    AlreadySeen,
    TooOld,
    Future,
}

// Manual Debug to hex-encode the `B256` roots (`B256 = [u8; 32]`, whose
// derived Debug prints a raw byte array).
impl Debug for Feedback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Accept => f.write_str("Accept"),
            Self::BlockImported(r) => write!(f, "BlockImported(0x{})", hex32(r)),
            Self::Ignore => f.write_str("Ignore"),
            Self::Slashable(offence) => write!(f, "Slashable({offence:?})"),
            Self::AlreadySeen => f.write_str("AlreadySeen"),
            Self::TooOld => f.write_str("TooOld"),
            Self::Future => f.write_str("Future"),
            Self::Reject { block_root: Some(r), reason } => {
                write!(f, "Reject(0x{}, {reason})", hex32(r))
            }
            Self::Reject { block_root: None, reason } => write!(f, "Reject({reason})"),
            Self::RequestParent { parent_root, block_root, .. } => write!(
                f,
                "RequestParent(parent=0x{}, block=0x{})",
                hex32(parent_root),
                hex32(block_root)
            ),
            Self::AwaitData(r) => write!(f, "AwaitData(0x{})", hex32(r)),
            Self::AwaitParentPayload { parent_root, block_root, .. } => write!(
                f,
                "AwaitPayload(parent=0x{}, block=0x{})",
                hex32(parent_root),
                hex32(block_root)
            ),
            Self::Request(need) => write!(f, "Request({need:?})"),
            Self::BlockKnown(r) => write!(f, "BlockKnown(0x{})", hex32(r)),
        }
    }
}

impl Feedback {
    pub(crate) const fn reject(reason: &'static str) -> Self {
        Self::Reject { block_root: None, reason }
    }

    pub(crate) const fn reject_block(block_root: B256, reason: &'static str) -> Self {
        Self::Reject { block_root: Some(block_root), reason }
    }

    pub(crate) fn local_verdict(self, hash: MessageId) -> BeaconStateEvent {
        let result = match self {
            Self::Accept => Ok(()),
            Self::Reject { .. } => Err(LocalGossipFailure::Invalid),
            // Already on the network is published, as fallback validator
            // clients that submit to several nodes rely on.
            Self::AlreadySeen | Self::BlockKnown(_) => Ok(()),
            Self::Slashable(offence) => Err(match offence {
                Offence::DoubleProposal => LocalGossipFailure::ConflictingProposal,
                Offence::DoubleVote => LocalGossipFailure::ConflictingAttestation,
                Offence::SurroundVote => LocalGossipFailure::SurroundVote,
            }),
            Self::TooOld => Err(LocalGossipFailure::TooOld),
            Self::Future => Err(LocalGossipFailure::Future),
            _ => Err(LocalGossipFailure::Unverifiable),
        };
        let block_root = match self {
            Self::BlockKnown(block_root) => Some(block_root),
            _ => None,
        };
        BeaconStateEvent::LocalGossipVerdict { hash, result, block_root }
    }

    pub(crate) fn outside_window(clock: &SlotTicker, slot: Slot) -> Self {
        if clock.is_future_slot(slot, MAXIMUM_GOSSIP_CLOCK_DISPARITY) {
            Self::Future
        } else {
            Self::TooOld
        }
    }
}

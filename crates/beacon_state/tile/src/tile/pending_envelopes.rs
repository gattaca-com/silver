use flux::spine::SpineProducers;
use silver_beacon_state_data::{B256, Slot};
use silver_common::{
    BlockSource, Pending, SyncNeed, Unblocked, Waiting, hex32,
    ssz_view::{
        ExecutionPayloadEnvelopeView as Envelope,
        SignedExecutionPayloadEnvelopeView as SignedPayload,
    },
};

use super::Producers;

/// Slots a signed envelope waits for its block, its own included. A block
/// later than that has its envelope fetched by root, like any other.
pub(super) const BLOCK_WAIT_SLOTS: Slot = 2;

/// Each wait is keyed by the envelope's block root. An envelope passes its
/// block's checks between `BlockImported` and `Verdict`; only the last release
/// marks its payload verified.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(super) enum EnvelopeBlocker {
    BlockImported(B256),
    Verdict(B256),
    ColumnsAvailable(B256),
}

impl EnvelopeBlocker {
    fn root(self) -> B256 {
        match self {
            Self::BlockImported(root) | Self::Verdict(root) | Self::ColumnsAvailable(root) => root,
        }
    }
}

pub(super) struct EnvelopeMeta {
    pub(super) slot: Slot,
    pub(super) arrival: EnvelopeArrival,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum EnvelopeArrival {
    /// Over gossip only its signature is checked before its block: the signer
    /// can still put a body the bid does not commit to under it. Sync fetches
    /// it ahead of its block with nothing checked: sync runs past the gossip
    /// wait window, and the parent's state that checks the signer is not built
    /// yet either.
    Network(BlockSource),
    Disk,
}

impl EnvelopeArrival {
    pub(super) fn source(self) -> BlockSource {
        match self {
            Self::Network(source) => source,
            Self::Disk => BlockSource::Rpc,
        }
    }

    fn signed(self) -> bool {
        matches!(self, Self::Network(BlockSource::Gossip | BlockSource::LocalGossip))
    }
}

/// Announced only once the EL has not rejected it: consensus checks cannot tie
/// the body to its block hash, so a forged body would otherwise be persisted
/// and served.
pub(super) struct PendingEnvelopes {
    waiting: Waiting<EnvelopeBlocker, EnvelopeMeta>,
}

impl PendingEnvelopes {
    /// Sync fetches up to `cap` envelopes ahead of their blocks, and as many
    /// imported ones can wait on their columns.
    pub(super) fn new(cap: usize) -> Self {
        Self { waiting: Waiting::new(2 * cap) }
    }

    /// False when the buffer is full.
    pub(super) fn park(
        &mut self,
        blocker: EnvelopeBlocker,
        pending: Pending<EnvelopeMeta>,
    ) -> bool {
        debug_assert!(self.waiting.waiting_on(&blocker).is_empty());
        let parked = self.waiting.park(blocker, pending);
        if !parked {
            silver_log::warn!(
                block = hex32(&blocker.root()),
                ?blocker,
                "pending-envelope buffer full; envelope dropped"
            );
        }
        parked
    }

    /// A lapped envelope is fetched again.
    pub(super) fn unblock(
        &mut self,
        blocker: &EnvelopeBlocker,
        producers: &mut Producers,
    ) -> Option<Pending<EnvelopeMeta>> {
        match self.waiting.unblock(blocker).next()? {
            Unblocked::Ready(pending) => Some(pending),
            Unblocked::Lost(meta) => {
                let block_root = blocker.root();
                silver_log::warn!(
                    block = hex32(&block_root),
                    slot = meta.slot,
                    "parked envelope lapped; refetching"
                );
                self.request(block_root, meta.slot, producers);
                None
            }
        }
    }

    pub(super) fn awaits_verdict(&self, block_root: &B256) -> bool {
        !self.waiting.waiting_on(&EnvelopeBlocker::Verdict(*block_root)).is_empty()
    }

    /// Passed its block's checks: the EL has it, or only its columns are left.
    pub(super) fn checked(&self, block_root: &B256) -> bool {
        self.awaits_verdict(block_root) ||
            !self.waiting.waiting_on(&EnvelopeBlocker::ColumnsAvailable(*block_root)).is_empty()
    }

    pub(super) fn holds(&self, block_root: &B256) -> bool {
        self.checked(block_root) || self.awaiting_block(block_root).is_some()
    }

    /// The slot of the envelope parked until `block_root` imports.
    pub(super) fn awaiting_block(&self, block_root: &B256) -> Option<Slot> {
        let parked = self.waiting.waiting_on(&EnvelopeBlocker::BlockImported(*block_root));
        parked.first().map(|envelope| envelope.meta.slot)
    }

    pub(super) fn awaiting_columns(&self) -> impl Iterator<Item = B256> + '_ {
        self.waiting.iter().filter_map(|(blocker, _)| match blocker {
            EnvelopeBlocker::ColumnsAvailable(root) => Some(*root),
            EnvelopeBlocker::BlockImported(_) | EnvelopeBlocker::Verdict(_) => None,
        })
    }

    /// A signer publishes one envelope per slot, so a second root under the
    /// same signer and slot is the signer spamming, not a payload to keep.
    pub(super) fn admits_signed(&self, block_root: &B256, slot: Slot, builder_index: u64) -> bool {
        let signer = |ssz: &[u8]| Envelope::builder_index(SignedPayload::message(ssz));
        let same_signer = |pending: &Pending<EnvelopeMeta>| {
            pending.meta.arrival.signed() &&
                pending.meta.slot == slot &&
                pending.read.buffer().is_ok_and(|(ssz, _)| signer(ssz) == builder_index)
        };
        !self.holds(block_root) &&
            !self.waiting.iter().any(|(blocker, waiting)| {
                matches!(blocker, EnvelopeBlocker::BlockImported(_)) &&
                    waiting.iter().any(same_signer)
            })
    }

    pub(super) fn drop_signed_before(&mut self, oldest_slot: Slot) {
        self.waiting.retain(|blocker, pending| {
            !matches!(blocker, EnvelopeBlocker::BlockImported(_)) ||
                !pending.meta.arrival.signed() ||
                pending.meta.slot >= oldest_slot
        });
    }

    /// A block at or below the finalized slot is never imported, so an
    /// envelope synced or replayed ahead of it is never released.
    pub(super) fn drop_synced_through(&mut self, finalized_slot: Slot) {
        self.waiting.retain(|blocker, pending| {
            !matches!(blocker, EnvelopeBlocker::BlockImported(_)) ||
                pending.meta.arrival.signed() ||
                pending.meta.slot > finalized_slot
        });
    }

    /// Drops checked envelopes whose block left fork choice.
    pub(super) fn drop_checked_unless(&mut self, keep: impl Fn(&B256) -> bool) {
        self.waiting.retain(|blocker, _| {
            matches!(blocker, EnvelopeBlocker::BlockImported(_)) || keep(&blocker.root())
        });
    }

    /// A held envelope needs no second copy.
    pub(super) fn request(&self, block_root: B256, slot: Slot, producers: &mut Producers) {
        if !self.holds(&block_root) {
            producers.produce(SyncNeed::missing_envelope(block_root, slot));
        }
    }
}

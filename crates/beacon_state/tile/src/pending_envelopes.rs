use std::mem;

use flux::spine::{FluxSpine, SpineProducers};
use rustc_hash::FxHashMap;
use silver_beacon_state_data::{B256, Slot};
use silver_common::{
    BlockSource, EngineNewPayloadEnvelopeReq, EngineReq, PayloadValidationStatus, Pending,
    SilverSpine, SyncNeed, Unblocked, Waiting, hex32,
    routes::EnvelopePin,
    ssz_view::{
        ExecutionPayloadEnvelopeView as Envelope, ExecutionPayloadView,
        SignedExecutionPayloadEnvelopeView as SignedPayload,
    },
    ticker::{MAXIMUM_GOSSIP_CLOCK_DISPARITY, SlotTicker, slot_component_ms},
};

use crate::{feedback::Feedback, validate::envelope_block_hash_matches};

type Producers = <SilverSpine as FluxSpine>::Producers;

/// Slots a signed envelope waits for its block, its own included. A block
/// later than that has its envelope fetched by root, like any other.
pub(super) const BLOCK_WAIT_SLOTS: Slot = 2;

const PAYLOAD_DUE_BPS: u64 = 5000;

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
    unanswered: bool,
}

impl EnvelopeMeta {
    pub(super) fn new(slot: Slot, arrival: EnvelopeArrival) -> Self {
        Self { slot, arrival, unanswered: false }
    }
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

struct FirstSeen {
    slot: Slot,
    ms_since_genesis: u64,
}

/// Announced only once the EL has not rejected it: consensus checks cannot tie
/// the body to its block hash, so a forged body would otherwise be persisted
/// and served. Each stage holds one envelope per block root.
pub(super) struct PendingEnvelopes {
    awaiting_block: Waiting<B256, EnvelopeMeta, EnvelopePin>,
    awaiting_verdict: Waiting<B256, EnvelopeMeta, EnvelopePin>,
    awaiting_columns: Waiting<B256, EnvelopeMeta, EnvelopePin>,
    resent_slot: Slot,
    spare_roots: Vec<B256>,
    /// Signature → block root.
    el_rejected: FxHashMap<[u8; 96], B256>,
    /// First time an envelope for each recent block passed gossip checks.
    /// Outlives the envelope's waits.
    first_seen: FxHashMap<B256, FirstSeen>,
}

pub(super) enum EnvelopeVerdict {
    NotJudged,
    /// With the envelope that waited for the verdict.
    Judged(Option<Pending<EnvelopeMeta, EnvelopePin>>),
}

impl PendingEnvelopes {
    /// Sync fetches up to `cap` envelopes ahead of their blocks.
    pub(super) fn new(cap: usize) -> Self {
        Self {
            awaiting_block: Waiting::new(cap),
            awaiting_verdict: Waiting::new(cap),
            awaiting_columns: Waiting::new(cap),
            resent_slot: 0,
            spare_roots: Vec::with_capacity(cap),
            el_rejected: FxHashMap::default(),
            first_seen: FxHashMap::default(),
        }
    }

    fn waiting(&self, blocker: EnvelopeBlocker) -> &Waiting<B256, EnvelopeMeta, EnvelopePin> {
        match blocker {
            EnvelopeBlocker::BlockImported(_) => &self.awaiting_block,
            EnvelopeBlocker::Verdict(_) => &self.awaiting_verdict,
            EnvelopeBlocker::ColumnsAvailable(_) => &self.awaiting_columns,
        }
    }

    fn waiting_mut(
        &mut self,
        blocker: EnvelopeBlocker,
    ) -> &mut Waiting<B256, EnvelopeMeta, EnvelopePin> {
        match blocker {
            EnvelopeBlocker::BlockImported(_) => &mut self.awaiting_block,
            EnvelopeBlocker::Verdict(_) => &mut self.awaiting_verdict,
            EnvelopeBlocker::ColumnsAvailable(_) => &mut self.awaiting_columns,
        }
    }

    /// A copy lapped in the ring is not held.
    fn live(&self, blocker: EnvelopeBlocker) -> Option<&Pending<EnvelopeMeta, EnvelopePin>> {
        let waiting = self.waiting(blocker).waiting_on(&blocker.root());
        waiting.first().filter(|envelope| envelope.read.is_live())
    }

    /// False when the buffer is full. A lapped copy is replaced.
    pub(super) fn park(
        &mut self,
        blocker: EnvelopeBlocker,
        pending: Pending<EnvelopeMeta, EnvelopePin>,
    ) -> bool {
        debug_assert!(self.live(blocker).is_none());
        let root = blocker.root();
        let waiting = self.waiting_mut(blocker);
        waiting.discard(&root);
        let parked = waiting.park(root, pending);
        if !parked {
            silver_log::warn!(
                block = hex32(&root),
                ?blocker,
                "pending-envelope buffer full; envelope dropped"
            );
        }
        parked
    }

    /// A lapped envelope is fetched again.
    pub(super) fn unblock(
        &mut self,
        blocker: EnvelopeBlocker,
        producers: &mut Producers,
    ) -> Option<Pending<EnvelopeMeta, EnvelopePin>> {
        let root = blocker.root();
        let waiting = self.waiting_mut(blocker);
        let mut released = waiting.unblock(&root);
        let unblocked = released.next();
        waiting.recycle(released);
        match unblocked? {
            Unblocked::Ready(pending) => Some(pending),
            Unblocked::Lost(meta) => {
                silver_log::warn!(
                    block = hex32(&root),
                    slot = meta.slot,
                    "parked envelope lapped; refetching"
                );
                self.request(root, meta.slot, producers);
                None
            }
        }
    }

    /// The EL has the envelope, so its verdict is pending even when the ring
    /// lapped the copy held here.
    pub(super) fn awaits_verdict(&self, block_root: &B256) -> bool {
        !self.awaiting_verdict.waiting_on(block_root).is_empty()
    }

    /// Passed its block's checks: the EL has it, or only its columns are left.
    pub(super) fn checked(&self, block_root: &B256) -> bool {
        self.live(EnvelopeBlocker::Verdict(*block_root)).is_some() ||
            self.live(EnvelopeBlocker::ColumnsAvailable(*block_root)).is_some()
    }

    pub(super) fn holds(&self, block_root: &B256) -> bool {
        self.checked(block_root) || self.awaiting_block(block_root).is_some()
    }

    /// The slot of the envelope parked until `block_root` imports.
    fn awaiting_block(&self, block_root: &B256) -> Option<Slot> {
        let parked = self.live(EnvelopeBlocker::BlockImported(*block_root));
        parked.map(|envelope| envelope.meta.slot)
    }

    /// Hand the buffer back with `recycle_roots`.
    pub(super) fn awaiting_columns_through(&mut self, slot: Slot) -> Vec<B256> {
        let mut roots = mem::take(&mut self.spare_roots);
        let due = self
            .awaiting_columns
            .iter()
            .filter(|(_, parked)| parked.iter().any(|envelope| envelope.meta.slot <= slot));
        roots.extend(due.map(|(root, _)| *root));
        roots
    }

    pub(super) fn recycle_roots(&mut self, mut roots: Vec<B256>) {
        roots.clear();
        self.spare_roots = roots;
    }

    /// A signer publishes one envelope per slot, so a second root under the
    /// same signer and slot is the signer spamming, not a payload to keep.
    pub(super) fn admits_signed(&self, block_root: &B256, ssz: &[u8], clock: &SlotTicker) -> bool {
        let envelope = SignedPayload::message(ssz);
        let slot = ExecutionPayloadView::slot_number(Envelope::payload(envelope));
        let builder_index = Envelope::builder_index(envelope);
        let signer = |ssz: &[u8]| Envelope::builder_index(SignedPayload::message(ssz));
        let same_signer = |pending: &Pending<EnvelopeMeta, EnvelopePin>| {
            pending.meta.arrival.signed() &&
                pending.meta.slot == slot &&
                pending.read.is_live() &&
                pending.read.buffer().is_ok_and(|(ssz, _)| signer(ssz) == builder_index)
        };
        clock.is_within_slot_range(slot, BLOCK_WAIT_SLOTS - 1, MAXIMUM_GOSSIP_CLOCK_DISPARITY) &&
            !self.holds(block_root) &&
            !self.awaiting_block.iter().any(|(_, parked)| parked.iter().any(same_signer))
    }

    /// Every check runs when its block imports, and a copy that fails it is
    /// refetched by root. The first copy parked stays.
    pub(super) fn park_synced(
        &mut self,
        block_root: B256,
        acquired: EnvelopePin,
        ssz: &[u8],
        producers: &mut Producers,
    ) -> Feedback {
        if !SignedPayload::check_canonical(ssz) {
            return Feedback::reject("envelope malformed");
        }
        // Sync forgets what it was told on a reorg or retarget and fetches
        // again, so a copy of a parked envelope reports it again.
        let arrival = EnvelopeArrival::Network(BlockSource::Rpc);
        let waiting = self
            .awaiting_block(&block_root)
            .or_else(|| self.park_unchecked(block_root, acquired, ssz, arrival));
        if let Some(slot) = waiting {
            producers.produce(SyncNeed::envelope_waiting(block_root, slot));
        }
        Feedback::Ignore
    }

    /// The first copy parked stays. The slot of a newly parked one.
    pub(super) fn park_unchecked(
        &mut self,
        block_root: B256,
        acquired: EnvelopePin,
        ssz: &[u8],
        arrival: EnvelopeArrival,
    ) -> Option<Slot> {
        if self.holds(&block_root) {
            return None;
        }
        let envelope = SignedPayload::message(ssz);
        let slot = ExecutionPayloadView::slot_number(Envelope::payload(envelope));
        let pending = Pending { read: acquired, meta: EnvelopeMeta::new(slot, arrival) };
        self.park(EnvelopeBlocker::BlockImported(block_root), pending).then_some(slot)
    }

    /// BLS signatures are deterministic: a rejected one either repeats the
    /// rejected envelope or fails verification.
    pub(super) fn is_el_rejected(&self, ssz: &[u8]) -> bool {
        SignedPayload::check_size(ssz) &&
            self.el_rejected.contains_key(SignedPayload::signature(ssz))
    }

    fn remember_el_rejected(
        &mut self,
        block_root: B256,
        envelope: &Pending<EnvelopeMeta, EnvelopePin>,
    ) {
        if let Ok((ssz, _)) = envelope.read.buffer() {
            self.el_rejected.insert(*SignedPayload::signature(ssz), block_root);
        }
    }

    /// The EL's answer to the envelope of an imported block.
    pub(super) fn on_verdict(
        &mut self,
        block_root: B256,
        status: PayloadValidationStatus,
        producers: &mut Producers,
    ) -> EnvelopeVerdict {
        let awaited = self.awaits_verdict(&block_root);
        let envelope = self.unblock(EnvelopeBlocker::Verdict(block_root), producers);
        // Gossip hashed its copy on arrival.
        let committed = |envelope: &Pending<EnvelopeMeta, EnvelopePin>| {
            envelope.meta.arrival == EnvelopeArrival::Network(BlockSource::Gossip) ||
                envelope.read.buffer().is_ok_and(|(ssz, _)| envelope_block_hash_matches(ssz))
        };
        match status {
            // A body that does not hash to the bid's block hash is not the
            // committed payload, so its rejection says nothing about it:
            // another envelope may carry it. A lapped copy cannot be hashed,
            // and `unblock` has already asked for it again.
            PayloadValidationStatus::Invalid
                if awaited && !envelope.as_ref().is_some_and(committed) =>
            {
                if let Some(envelope) = &envelope {
                    self.remember_el_rejected(block_root, envelope);
                    self.request(block_root, envelope.meta.slot, producers);
                }
            }
            PayloadValidationStatus::Refused => {
                if let Some(envelope) = &envelope {
                    self.remember_el_rejected(block_root, envelope);
                }
            }
            PayloadValidationStatus::Unanswered => {
                if let Some(envelope) = envelope {
                    self.park_unanswered(block_root, envelope, producers);
                }
            }
            _ => return EnvelopeVerdict::Judged(envelope),
        }
        EnvelopeVerdict::NotJudged
    }

    pub(super) fn record_seen(&mut self, block_root: B256, slot: Slot, ms_since_genesis: u64) {
        self.first_seen.entry(block_root).or_insert(FirstSeen { slot, ms_since_genesis });
    }

    /// Spec `payload_present` for a PTC member: seen before
    /// `PAYLOAD_DUE_BPS` into the block's slot.
    pub(super) fn seen_in_time(&self, block_root: &B256, slot_ms: u64) -> bool {
        self.first_seen.get(block_root).is_some_and(|first| {
            first.ms_since_genesis <=
                first.slot * slot_ms + slot_component_ms(slot_ms, PAYLOAD_DUE_BPS)
        })
    }

    /// PTC members attest only to the current slot's block.
    pub(super) fn expire_seen(&mut self, slot: Slot) {
        self.first_seen.retain(|_, first| first.slot >= slot.saturating_sub(1));
    }

    pub(super) fn expire(&mut self, wall_slot: Slot) {
        let oldest_slot = (wall_slot + 1).saturating_sub(BLOCK_WAIT_SLOTS);
        self.awaiting_block.trim(|_, parked| {
            parked.retain(|p| !p.meta.arrival.signed() || p.meta.slot >= oldest_slot)
        });
    }

    /// Drops checked envelopes, and the record of rejected ones, whose block
    /// left fork choice. A block at or below the finalized slot is never
    /// imported, so an envelope synced or replayed ahead of it is never
    /// released.
    pub(super) fn drop_outdated(&mut self, finalized_slot: Slot, keep: impl Fn(&B256) -> bool) {
        for waiting in [&mut self.awaiting_verdict, &mut self.awaiting_columns] {
            waiting.trim(|root, checked| {
                if !keep(root) {
                    checked.clear();
                }
            });
        }
        self.el_rejected.retain(|_, root| keep(root));
        self.awaiting_block.trim(|_, parked| {
            parked.retain(|p| p.meta.arrival.signed() || p.meta.slot > finalized_slot)
        });
    }

    /// Spec: an envelope the EL did not judge is not imported, and may be
    /// queued. It waits for the next `resend_unanswered`, so a dead EL is not
    /// called in a loop.
    fn park_unanswered(
        &mut self,
        block_root: B256,
        mut envelope: Pending<EnvelopeMeta, EnvelopePin>,
        producers: &mut Producers,
    ) {
        envelope.meta.unanswered = true;
        let slot = envelope.meta.slot;
        if !self.park(EnvelopeBlocker::Verdict(block_root), envelope) {
            self.request(block_root, slot, producers);
        }
    }

    /// Runs once per `wall_slot`. `request` builds the EL request; an envelope
    /// it has none for waits on. A lapped copy is fetched again.
    pub(super) fn resend_unanswered(
        &mut self,
        wall_slot: Slot,
        producers: &mut Producers,
        request: impl Fn(
            B256,
            &Pending<EnvelopeMeta, EnvelopePin>,
        ) -> Option<EngineNewPayloadEnvelopeReq>,
    ) {
        if wall_slot <= self.resent_slot {
            return;
        }
        self.resent_slot = wall_slot;
        self.awaiting_verdict.trim(|root, waiting| {
            waiting.retain_mut(|envelope| {
                if !envelope.meta.unanswered {
                    return true;
                }
                if !envelope.read.is_live() {
                    silver_log::warn!(
                        block = hex32(root),
                        slot = envelope.meta.slot,
                        "unanswered envelope lapped; refetching"
                    );
                    producers.produce(SyncNeed::missing_envelope(*root, envelope.meta.slot));
                    return false;
                }
                if let Some(req) = request(*root, envelope) {
                    envelope.meta.unanswered = false;
                    producers.produce(EngineReq::NewPayloadEnvelope(req));
                }
                true
            })
        });
    }

    /// A held envelope needs no second copy.
    pub(super) fn request(&self, block_root: B256, slot: Slot, producers: &mut Producers) {
        if !self.holds(&block_root) {
            producers.produce(SyncNeed::missing_envelope(block_root, slot));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SLOT_MS: u64 = 12_000;
    const ROOT: B256 = [7; 32];

    #[test]
    fn the_first_sighting_decides_and_ages_out() {
        let mut envelopes = PendingEnvelopes::new(1);
        envelopes.record_seen(ROOT, 10, 10 * SLOT_MS + SLOT_MS / 2);
        envelopes.record_seen(ROOT, 10, 11 * SLOT_MS);
        assert!(envelopes.seen_in_time(&ROOT, SLOT_MS));

        let late = [8; 32];
        envelopes.record_seen(late, 10, 10 * SLOT_MS + SLOT_MS / 2 + 1);
        assert!(!envelopes.seen_in_time(&late, SLOT_MS));
        assert!(!envelopes.seen_in_time(&[9; 32], SLOT_MS));

        envelopes.expire_seen(11);
        assert!(envelopes.seen_in_time(&ROOT, SLOT_MS));
        envelopes.expire_seen(12);
        assert!(!envelopes.seen_in_time(&ROOT, SLOT_MS));
    }
}

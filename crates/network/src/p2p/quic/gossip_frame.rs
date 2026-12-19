use std::{cell::Cell, ptr::NonNull, time::Instant};

use bytes::Bytes;
use fxhash::FxHashMap;
use silver_common::{
    AcquiredCacheFrame, AcquiredCacheSegment, CacheFrameView, GossipMsgOut, GossipTraffic, P2pSend,
    PeerConnectionId, RelayFrame,
};

use super::{Leased, leased::OutboundLeaseWheel};
use crate::{NetworkCounters, p2p::Context};

const MAX_RETAINED_BYTES: usize = 64 * 1024 * 1024;
const MAX_RETAINED_OWNERS: usize = 8 * 1024;
/// A peer that withholds flow-control credit keeps its frames queued until
/// the delivery timeout; bound its share of the global frame budget.
const PEER_FRAME_SHARE_DIVISOR: usize = 8;

#[derive(Debug)]
pub(crate) enum OutboundGossip {
    Contiguous(Leased<silver_relay_pool::Claim>, u64, GossipTraffic),
    Segmented(SegmentedFrame, GossipTraffic),
}

impl OutboundGossip {
    /// Encoded bytes on the stream.
    pub(crate) fn wire_len(&self) -> usize {
        match self {
            Self::Contiguous(claim, ..) => claim.as_ref().len(),
            Self::Segmented(frame, _) => frame.wire_len(),
        }
    }

    pub(crate) fn into_message(self, peer_id: PeerConnectionId) -> P2pSend {
        match self {
            Self::Contiguous(claim, seq, traffic) => P2pSend::Gossip(GossipMsgOut {
                peer_id,
                frame: RelayFrame { ticket: claim.ticket(), seq },
                traffic,
            }),
            Self::Segmented(frame, traffic) => P2pSend::SegmentedGossip {
                peer_id,
                frame: frame.segments.reference(),
                traffic,
                partial_cells: frame.partial_cells,
            },
        }
    }
}

pub(crate) struct SegmentedGossipLimits {
    frames: Cell<usize>,
    owners: Cell<usize>,
    retained_bytes: Cell<usize>,
    frames_by_peer: FxHashMap<PeerConnectionId, usize>,
    max_frames: usize,
    max_frames_per_peer: usize,
    max_bytes: usize,
    max_owners: usize,
}

impl Default for SegmentedGossipLimits {
    fn default() -> Self {
        Self::new(128)
    }
}

impl SegmentedGossipLimits {
    pub(crate) fn new(max_frames: usize) -> Self {
        Self {
            frames: Cell::new(0),
            owners: Cell::new(0),
            retained_bytes: Cell::new(0),
            // Entries leave at zero, so there are at most `max_frames`: the
            // frame path never allocates.
            frames_by_peer: FxHashMap::with_capacity_and_hasher(max_frames, Default::default()),
            max_frames,
            max_frames_per_peer: (max_frames / PEER_FRAME_SHARE_DIVISOR).max(1),
            max_bytes: MAX_RETAINED_BYTES,
            max_owners: MAX_RETAINED_OWNERS,
        }
    }

    pub(crate) fn acquire(
        &mut self,
        view: CacheFrameView,
        context: &mut Context,
        wheel: &OutboundLeaseWheel,
        peer: PeerConnectionId,
        now: Instant,
    ) -> Option<SegmentedFrame> {
        let bytes = view.descriptor_len().checked_add(view.wire_len())?;
        let owners = view.segment_count() + 1;
        if bytes > self.max_bytes.saturating_sub(self.retained_bytes.get()) ||
            owners > self.max_owners.saturating_sub(self.owners.get()) ||
            self.frames.get() >= self.max_frames
        {
            NetworkCounters::CacheSegmentedCapacity.inc();
            return None;
        }
        let peer_frames = self.frames_by_peer.entry(peer).or_insert(0);
        if *peer_frames >= self.max_frames_per_peer {
            NetworkCounters::CacheSegmentedPeerCapacity.inc();
            return None;
        }
        *peer_frames += 1;

        self.frames.set(self.frames.get() + 1);
        self.owners.set(self.owners.get() + owners);
        self.retained_bytes.set(self.retained_bytes.get() + bytes);
        let budget = FrameBudget { limits: NonNull::from(self), peer, owners, bytes };
        let frame = view.acquire_segments(&mut context.reader)?;
        NetworkCounters::CacheSegmentedAdmitted.inc();
        NetworkCounters::CacheSegmentedSegments.add(frame.segment_count() as u64);
        Some(SegmentedFrame { segments: wheel.leased(frame, now), budget, partial_cells: None })
    }

    pub(crate) fn publish_gauges(&self) {
        NetworkCounters::CacheSegmentedFrames.set(self.frames.get() as u64);
        NetworkCounters::CacheSegmentedOwners.set(self.owners.get() as u64);
        NetworkCounters::CacheSegmentedRetainedBytes.set(self.retained_bytes.get() as u64);
    }
}

impl Drop for SegmentedGossipLimits {
    fn drop(&mut self) {
        debug_assert_eq!(self.frames.get(), 0, "limits dropped with active frames");
        debug_assert_eq!(self.owners.get(), 0, "limits dropped with active owners");
        debug_assert_eq!(self.retained_bytes.get(), 0, "limits dropped with retained bytes");
    }
}

#[derive(Debug)]
pub(crate) struct SegmentedFrame {
    pub(crate) partial_cells: Option<u8>,
    segments: Leased<AcquiredCacheFrame>,
    budget: FrameBudget,
}

impl SegmentedFrame {
    pub(crate) fn wire_len(&self) -> usize {
        self.segments.wire_len()
    }

    pub(crate) fn into_writer(self) -> SegmentedWriter {
        let remaining = self.wire_len();
        SegmentedWriter { frame: self, current: Bytes::new(), descriptor: Bytes::new(), remaining }
    }
}

#[derive(Debug)]
pub(crate) struct SegmentedWriter {
    frame: SegmentedFrame,
    current: Bytes,
    descriptor: Bytes,
    remaining: usize,
}

impl SegmentedWriter {
    pub(crate) fn chunk(&mut self) -> Option<&mut Bytes> {
        if self.current.is_empty() {
            let SegmentedFrame { segments, budget, .. } = &mut self.frame;
            self.current = match segments.take_next()? {
                AcquiredCacheSegment::Framing(range) => {
                    if self.descriptor.is_empty() {
                        self.descriptor = match segments.pooled_descriptor() {
                            Some(bytes) => budget.owner(segments.child(bytes)),
                            None => budget.owner(segments.child(segments.descriptor_range()?)),
                        };
                    }
                    self.descriptor.slice(range)
                }
                AcquiredCacheSegment::Data(range) => budget.owner(segments.child(range)),
            };
        }
        Some(&mut self.current)
    }

    pub(crate) fn written(&mut self, bytes: usize) -> bool {
        assert!(bytes <= self.remaining);
        self.remaining -= bytes;
        self.remaining == 0
    }

    pub(crate) fn complete(&mut self) {
        assert_eq!(self.remaining, 0);
        if let Some(cells) = self.frame.partial_cells.take() {
            NetworkCounters::PartialFramesWritten.inc();
            if cells != 0 {
                NetworkCounters::PartialResponsesSent.inc();
                NetworkCounters::PartialCellsServed.add(cells as u64);
            }
        }
    }
}

#[derive(Debug)]
struct FrameBudget {
    limits: NonNull<SegmentedGossipLimits>,
    peer: PeerConnectionId,
    owners: usize,
    bytes: usize,
}

// Budgets and owners remain on NetworkTile. P2p's boxed limits outlive all
// peer queues, stream state, and Quinn-owned Bytes.
unsafe impl Send for FrameBudget {}

impl FrameBudget {
    fn owner<T: AsRef<[u8]> + Send + 'static>(&mut self, data: Leased<T>) -> Bytes {
        assert!(self.owners > 0 && data.as_ref().len() <= self.bytes);
        self.owners -= 1;
        self.bytes -= data.as_ref().len();
        let owner = SegmentOwner { data, limits: self.limits };
        NetworkCounters::CacheSegmentedOwnerAllocations.inc();
        Bytes::from_owner(owner)
    }
}

impl Drop for FrameBudget {
    fn drop(&mut self) {
        let limits = unsafe { self.limits.as_mut() };
        if let Some(peer_frames) = limits.frames_by_peer.get_mut(&self.peer) {
            *peer_frames -= 1;
            if *peer_frames == 0 {
                limits.frames_by_peer.remove(&self.peer);
            }
        }
        limits.frames.set(limits.frames.get() - 1);
        limits.owners.set(limits.owners.get() - self.owners);
        limits.retained_bytes.set(limits.retained_bytes.get() - self.bytes);
    }
}

struct SegmentOwner<T: AsRef<[u8]>> {
    data: Leased<T>,
    limits: NonNull<SegmentedGossipLimits>,
}

// Bytes requires Send. Creation and destruction remain on NetworkTile,
// whose boxed limits outlive every peer's Quinn connection.
unsafe impl<T: AsRef<[u8]> + Send> Send for SegmentOwner<T> {}

impl<T: AsRef<[u8]>> AsRef<[u8]> for SegmentOwner<T> {
    fn as_ref(&self) -> &[u8] {
        self.data.as_ref()
    }
}

impl<T: AsRef<[u8]>> Drop for SegmentOwner<T> {
    fn drop(&mut self) {
        let limits = unsafe { self.limits.as_ref() };
        limits.owners.set(limits.owners.get() - 1);
        limits.retained_bytes.set(limits.retained_bytes.get() - self.data.as_ref().len());
    }
}

#[cfg(test)]
mod tests;

use std::io::Write;

use flux_profiler::timed;
use silver_beacon_state_data::{BeaconBlockHeader, BodyFork, BodyOffsets, Slot};
use silver_common::{
    PayloadFrame, ProduceBlockFailure, TCacheProducer, TCacheRead, TProducer,
    block_contents::BLOCK_CONTENTS_FIXED,
    ssz_view::{
        BEACON_BLOCK_BODY_FIXED, BEACON_BLOCK_FIXED, BuilderBidFuluView, SYNC_AGGREGATE_SIZE,
        SignedBuilderBidFuluView,
    },
    wei_saturating,
};
use silver_ssz::block_body::{BeaconBlockBodyFulu, BeaconBlockBodyGloas, EMPTY_SYNC_AGGREGATE};

use super::{BidCommitment, BoundaryPin, Proposal, ProposalParent};

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BodyOperations<'a> {
    pub proposer_slashings: &'a [u8],
    pub attester_slashings: &'a [u8],
    pub attestations: &'a [u8],
    pub voluntary_exits: &'a [u8],
    pub sync_aggregate: &'a [u8; SYNC_AGGREGATE_SIZE],
    pub bls_to_execution_changes: &'a [u8],
    /// Gloas only.
    pub payload_attestations: &'a [u8],
}

impl BodyOperations<'static> {
    pub const NONE: Self = Self {
        proposer_slashings: &[],
        attester_slashings: &[],
        attestations: &[],
        voluntary_exits: &[],
        sync_aggregate: &EMPTY_SYNC_AGGREGATE,
        bls_to_execution_changes: &[],
        payload_attestations: &[],
    };
}

/// What a block commits to for its slot's payload.
pub enum PayloadSource<'a> {
    /// Before Gloas: the EL's payload, whole in the body.
    Local { pin: &'a BoundaryPin, frame: PayloadFrame<'a> },
    /// Before Gloas: a sidecar's `SignedBuilderBid`, its header in the body.
    Sidecar(&'a [u8]),
    /// Since Gloas.
    Bid(&'a BidCommitment<'a>, &'a ProposalParent),
}

impl<'a> PayloadSource<'a> {
    pub fn local(
        pin: &'a BoundaryPin,
        slot: Slot,
        max_blobs: u64,
    ) -> Result<Self, ProduceBlockFailure> {
        let Ok((bytes, _)) = pin.buffer() else {
            silver_log::error!(slot, "payload overwritten before the block was assembled");
            return Err(ProduceBlockFailure::Internal);
        };
        let Some(frame) = PayloadFrame::parse(bytes) else {
            silver_log::error!(slot, "payload frame is misframed");
            return Err(ProduceBlockFailure::Internal);
        };
        if frame.blob_count as u64 > max_blobs {
            silver_log::warn!(
                slot,
                blobs = frame.blob_count,
                max_blobs,
                "EL built over the blob limit"
            );
            return Err(ProduceBlockFailure::Invalid);
        }
        Ok(Self::Local { pin, frame })
    }

    pub fn builds_on_full_parent(&self) -> bool {
        matches!(self, Self::Bid(commitment, _) if commitment.builds_on_full_parent)
    }

    pub(super) fn log_assembled(&self, slot: Slot) {
        match self {
            Self::Local { frame, .. } => {
                silver_log::info!(slot, blobs = frame.blob_count, "block assembled")
            }
            Self::Sidecar(_) => {
                silver_log::info!(slot, "blinded block assembled on a sidecar bid")
            }
            Self::Bid(commitment, _) => silver_log::info!(
                slot,
                execution_value = wei_saturating(&commitment.value),
                builder_entry = commitment.builder_entry,
                "block assembled on a bid"
            ),
        }
    }
}

enum DraftBody<'a> {
    Fulu(BeaconBlockBodyFulu<'a>),
    Gloas(BeaconBlockBodyGloas<'a>, BodyFork),
}

/// A block of ours before its state transition, on borrowed parts.
pub struct BlockDraft<'a> {
    pub(super) proposal: &'a Proposal,
    pub(super) payload: &'a PayloadSource<'a>,
    body: DraftBody<'a>,
}

impl<'a> BlockDraft<'a> {
    /// `eth1_data` is the parent state's.
    pub fn new(
        proposal: &'a Proposal,
        payload: &'a PayloadSource<'a>,
        eth1_data: &'a [u8; 72],
        operations: BodyOperations<'a>,
        fork: BodyFork,
    ) -> Self {
        let fulu = |execution_payload, blob_kzg_commitments, execution_requests| {
            DraftBody::Fulu(BeaconBlockBodyFulu {
                randao_reveal: &proposal.randao_reveal,
                eth1_data,
                graffiti: &proposal.graffiti,
                proposer_slashings: operations.proposer_slashings,
                attester_slashings: operations.attester_slashings,
                attestations: operations.attestations,
                deposits: &[],
                voluntary_exits: operations.voluntary_exits,
                sync_aggregate: operations.sync_aggregate,
                execution_payload,
                bls_to_execution_changes: operations.bls_to_execution_changes,
                blob_kzg_commitments,
                execution_requests,
            })
        };
        let body = match payload {
            PayloadSource::Local { frame, .. } => {
                fulu(frame.execution_payload, frame.commitments, frame.execution_requests)
            }
            PayloadSource::Sidecar(signed_bid) => {
                let bid = SignedBuilderBidFuluView::message(signed_bid);
                fulu(
                    BuilderBidFuluView::header(bid),
                    BuilderBidFuluView::blob_kzg_commitments(bid),
                    BuilderBidFuluView::execution_requests(bid),
                )
            }
            PayloadSource::Bid(commitment, parent) => {
                let body = BeaconBlockBodyGloas {
                    randao_reveal: &proposal.randao_reveal,
                    eth1_data: (fork == BodyFork::Gloas).then_some(eth1_data),
                    graffiti: &proposal.graffiti,
                    proposer_slashings: operations.proposer_slashings,
                    attester_slashings: operations.attester_slashings,
                    attestations: operations.attestations,
                    deposits: &[],
                    voluntary_exits: operations.voluntary_exits,
                    sync_aggregate: operations.sync_aggregate,
                    bls_to_execution_changes: operations.bls_to_execution_changes,
                    signed_execution_payload_bid: &commitment.signed_bid,
                    payload_attestations: operations.payload_attestations,
                    parent_execution_requests: &parent.requests,
                };
                DraftBody::Gloas(body, fork)
            }
        };
        Self { proposal, payload, body }
    }

    /// Fills `encoded` with the body, or before Gloas with its fixed part
    /// alone, so the payload is not copied.
    pub fn encode<'b>(
        &self,
        encoded: &'b mut Vec<u8>,
    ) -> Result<BodyOffsets<'b>, ProduceBlockFailure>
    where
        'a: 'b,
    {
        let slot = self.proposal.slot;
        let blinded = matches!(self.payload, PayloadSource::Sidecar(_));
        let offsets = match &self.body {
            DraftBody::Fulu(body) => {
                encoded.resize(BEACON_BLOCK_BODY_FIXED, 0);
                if blinded { body.write_fixed_blinded(encoded) } else { body.write_fixed(encoded) }
            }
            DraftBody::Gloas(body, fork) => {
                encoded.resize(body.ssz_len(), 0);
                body.encode(encoded);
                BodyOffsets::new(encoded, *fork)
            }
        };
        let offsets = offsets.map_err(|e| {
            silver_log::warn!(?e, slot, blinded, "assembled body is not canonical");
            ProduceBlockFailure::Invalid
        })?;
        offsets.validate().map_err(|e| {
            silver_log::warn!(?e, slot, blinded, "assembled body is over its limits");
            ProduceBlockFailure::Invalid
        })?;
        Ok(offsets)
    }

    /// SSZ `BeaconBlock`. With a local Fulu payload, SSZ `BlockContents`
    /// without the payload frame's parts: returns where the frame's payload
    /// goes, and its `after_payload` goes at the end.
    #[timed]
    pub(super) fn write(
        &self,
        header: &BeaconBlockHeader,
        encoded_body: &[u8],
        producer: &mut TProducer,
    ) -> Result<(TCacheRead, u32), ProduceBlockFailure> {
        const PAYLOAD_FIELD: usize = 5;
        let mut contents_offsets = [0; BLOCK_CONTENTS_FIXED];
        let fields;
        let (mut contents, mut before_payload, mut after_payload) = (&[][..], &[][..], &[][..]);
        if let DraftBody::Fulu(body) = &self.body {
            fields = body.variable_fields();
            before_payload = &fields;
            if let PayloadSource::Local { frame, .. } = self.payload {
                let proofs_at = BLOCK_CONTENTS_FIXED + BEACON_BLOCK_FIXED + body.ssz_len();
                let offsets =
                    [BLOCK_CONTENTS_FIXED, proofs_at, proofs_at + frame.cell_proofs.len()];
                for (at, offset) in contents_offsets.chunks_exact_mut(4).zip(offsets) {
                    at.copy_from_slice(&(offset as u32).to_le_bytes());
                }
                contents = &contents_offsets;
                before_payload = &fields[..PAYLOAD_FIELD];
                after_payload = body.bls_to_execution_changes;
            }
        }
        let (slot, proposer_index) =
            (header.slot.to_le_bytes(), header.proposer_index.to_le_bytes());
        let body_at = (BEACON_BLOCK_FIXED as u32).to_le_bytes();
        let block: [&[u8]; 7] = [
            contents,
            &slot,
            &proposer_index,
            &header.parent_root,
            &header.state_root,
            &body_at,
            encoded_body,
        ];
        let before_payload = block.iter().chain(before_payload);
        let payload_at = before_payload.clone().map(|part| part.len()).sum::<usize>();
        let len = payload_at + after_payload.len();
        let written = producer.write_with(len, |mut out| {
            for part in before_payload.chain([&after_payload]) {
                out.write_all(part).expect("sized to its parts");
            }
        });
        let Some(written) = written else {
            silver_log::error!(
                slot = header.slot,
                len,
                "beacon_state tcache full; block not served"
            );
            return Err(ProduceBlockFailure::Internal);
        };
        Ok((written, payload_at as u32))
    }
}

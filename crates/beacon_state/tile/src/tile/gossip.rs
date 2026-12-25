use std::fmt::{self, Display};

use flux::spine::SpineProducers;
use silver_beacon_state_data::{B256, ParsedAggregateAndProof, Slot};
use silver_common::{
    BeaconStateEvent, BlockSource, BroadcastValidation, GossipTopic, LOCAL_GOSSIP_STREAM_ID,
    LocalGossipFailure, NewGossipMsg, PeerEvent, Pending, TCacheRead, hex32,
    metrics::timed,
    routes::{BeaconState, BlockPin, ControlGossip, PayloadCaches, PersistCaches},
    ssz_view::{
        PAYLOAD_ATTESTATION_MESSAGE_SIZE, PayloadAttestationDataView,
        PayloadAttestationMessageView, SINGLE_ATT_SIZE, SYNC_COMMITTEE_MSG_SIZE,
        SignedBeaconBlockView, SingleAttestationView, SyncCommitteeView,
    },
    typed::Pin,
};

use super::{BeaconStateTile, Feedback, Producers};
use crate::{components::pending_blocks::BlockArrival, error::RejectReason};

pub(super) type RelayPin = Pin<ControlGossip, BeaconState>;

// Both descriptors leave the independently scheduled validation queues on
// peer_events. Control reads the frame and Beacon API reads the SSZ.
#[derive(Clone, Copy)]
pub(super) struct Relay<'a> {
    ssz: &'a BlockPin,
    protobuf: &'a RelayPin,
}

impl Relay<'_> {
    /// `None` once a ring has lapped either copy.
    fn event(&self, m: &NewGossipMsg) -> Option<PeerEvent> {
        (self.ssz.is_live() && self.protobuf.is_live()).then(|| PeerEvent::SendGossip {
            originator_stream_id: m.stream_id,
            topic: m.topic,
            domain: m.domain,
            ssz_cache: m.ssz_cache,
            msg_hash: m.msg_hash,
            recv_ts: m.recv_ts,
            protobuf: self.protobuf.to_read().into_untyped(),
            ssz: self.ssz.to_read().into_untyped(),
        })
    }
}

pub(super) struct BatchedVote {
    pub vote: NewGossipMsg,
    pub pin: Pin<PersistCaches, BeaconState>,
    pub relay: Option<RelayPin>,
}

impl BatchedVote {
    fn relay(&self) -> Option<Relay<'_>> {
        Some(Relay { ssz: &self.pin, protobuf: self.relay.as_ref()? })
    }
}

impl BeaconStateTile {
    /// Votes and aggregates may be verified independently. Flush before a
    /// later operation can observe their effects.
    pub(super) fn on_gossip(&mut self, m: NewGossipMsg, producers: &mut Producers) {
        if self.gossip_bans.contains(&m) {
            self.discard_gossip(&m);
            return;
        }
        match m.topic {
            GossipTopic::BeaconAttestation(_) |
            GossipTopic::SyncCommittee(_) |
            GossipTopic::PayloadAttestationMessage => return self.defer_vote(m, producers),
            GossipTopic::BeaconAggregateAndProof => return self.defer_aggregate(m, producers),
            GossipTopic::SyncCommitteeContributionAndProof => {}
            _ => self.flush_aggregates(producers),
        }
        self.flush_votes(producers);
        self.handle_gossip(m.ssz, m, false, producers);
    }

    pub(super) fn gossip_verdict(
        &mut self,
        batched: &BatchedVote,
        feedback: Feedback,
        producers: &mut Producers,
    ) {
        let m = &batched.vote;
        match feedback {
            Feedback::Reject { reason, .. } => {
                let data = batched.pin.buffer().ok().map_or(&[][..], |(d, _)| d);
                self.reject_gossip(m, data, reason, producers)
            }
            Feedback::Accept => Self::relay_gossip(m, batched.relay(), None, producers),
            Feedback::Request(need) => {
                producers.produce(need);
                Self::local_verdict(m, feedback, producers);
            }
            feedback => Self::local_verdict(m, feedback, producers),
        }
    }

    #[timed]
    pub(super) fn handle_voluntary_exit(&mut self, data: &[u8]) -> Feedback {
        let Ok(exit) = data.try_into() else {
            return Feedback::reject("exit size");
        };
        let head = self.states.read_view(self.canonical_state_id());
        self.operation_pools.pool_exit(exit, &head, &self.spec, &self.ticker)
    }

    pub(super) fn handle_proposer_slashing(&mut self, data: &[u8]) -> Feedback {
        let Ok(slashing) = data.try_into() else {
            return Feedback::reject("proposer slashing size");
        };
        let head = self.states.read_view(self.canonical_state_id());
        self.operation_pools.pool_proposer_slashing(
            slashing,
            &head,
            &mut self.sig_batch,
            &mut self.events_producer,
        )
    }

    pub(super) fn handle_attester_slashing(&mut self, data: &[u8]) -> Feedback {
        let head = self.states.read_view(self.canonical_state_id());
        let offenders = match self.operation_pools.pool_attester_slashing(
            data,
            &head,
            &self.spec,
            &self.ticker,
            &mut self.sig_batch,
            &mut self.events_producer,
        ) {
            Ok(offenders) => offenders,
            Err(feedback) => return feedback,
        };
        // Mark the equivocators (spec `on_attester_slashing`) so fork choice
        // excludes them. Idempotent; removes any live LMD weight next recompute.
        for &idx in offenders {
            self.fork_choice.mark_equivocating(idx as usize);
        }
        Feedback::Accept
    }

    #[timed]
    pub(super) fn handle_bls_to_execution_change(&mut self, data: &[u8]) -> Feedback {
        let Ok(change) = data.try_into() else {
            return Feedback::reject("bls change size");
        };
        let head = self.states.read_view(self.canonical_state_id());
        self.operation_pools.pool_bls_change(change, &head)
    }

    pub(super) fn discard_gossip(&mut self, m: &NewGossipMsg) {
        self.reader.discard(m.ssz);
        if let Some(frame) = m.protobuf {
            self.reader.discard(frame);
        }
    }

    pub(super) fn pin_relay(&mut self, m: &NewGossipMsg) -> Option<RelayPin> {
        self.reader.acquire_if_live_in(m.protobuf?)
    }

    /// Orphans and unknown-root aggregates keep the descriptor, not an
    /// unbounded pin on the relay ring. Never replay the original stamp.
    pub(super) fn retry_relay(&mut self, m: &NewGossipMsg) -> Option<RelayPin> {
        self.reader.reacquire_in(m.protobuf?)
    }

    /// False when the ring lapped `read` before it could be handled.
    pub(super) fn handle_gossip(
        &mut self,
        read: TCacheRead,
        m: NewGossipMsg,
        pre_verified: bool,
        producers: &mut Producers,
    ) -> bool {
        if matches!(m.topic, GossipTopic::DataColumnSidecar(_)) {
            self.discard_gossip(&m);
            return true;
        }
        let acquired = self.reader.acquire_in::<PersistCaches>(read);
        let relay = self.pin_relay(&m);
        self.handle_pinned_gossip(acquired, m, relay.as_ref(), pre_verified, producers)
    }

    pub(super) fn handle_pinned_gossip(
        &mut self,
        acquired: BlockPin,
        m: NewGossipMsg,
        relay: Option<&RelayPin>,
        pre_verified: bool,
        producers: &mut Producers,
    ) -> bool {
        let Some(data) = acquired.buffer().ok().map(|(d, _)| d) else { return false };
        let pre_verified = pre_verified || m.is_api_verified();
        let relay = relay.map(|protobuf| Relay { ssz: &acquired, protobuf });

        let source = if m.stream_id == LOCAL_GOSSIP_STREAM_ID {
            BlockSource::LocalGossip
        } else {
            BlockSource::Gossip
        };
        let feedback = match m.topic {
            GossipTopic::BeaconBlock if self.sync_target.is_syncing() => {
                match self.admit_block(data, source, pre_verified) {
                    Ok(parsed) => Self::relay_gossip(&m, relay, Some(parsed.block_root), producers),
                    Err(err) => match self.block_gossip_verdict(&m, err.feedback()) {
                        Feedback::Reject { reason, .. } => {
                            self.reject_gossip(&m, data, reason, producers)
                        }
                        feedback => Self::local_verdict(&m, feedback, producers),
                    },
                }
                return true;
            }
            GossipTopic::BeaconBlock => {
                let relay_once_parsed = m.validation == BroadcastValidation::Gossip;
                let mut relayed = false;
                let feedback = self.apply_block(
                    data,
                    &acquired,
                    source,
                    pre_verified,
                    producers,
                    |block_root, p| {
                        if relay_once_parsed {
                            Self::relay_gossip(&m, relay, Some(block_root), p);
                            relayed = true;
                        }
                    },
                );
                if !relayed && m.stream_id == LOCAL_GOSSIP_STREAM_ID {
                    self.relay_once_applied(&m, relay, data, feedback, producers);
                }
                self.block_gossip_verdict(&m, feedback)
            }
            GossipTopic::BeaconAttestation(subnet) => self.handle_attestation(data, subnet),
            GossipTopic::BeaconAggregateAndProof => {
                self.handle_aggregate_and_proof(data, m.stream_id == LOCAL_GOSSIP_STREAM_ID)
            }
            GossipTopic::VoluntaryExit => self.handle_voluntary_exit(data),
            GossipTopic::ProposerSlashing => self.handle_proposer_slashing(data),
            GossipTopic::AttesterSlashing => self.handle_attester_slashing(data),
            GossipTopic::BlsToExecutionChange => self.handle_bls_to_execution_change(data),
            GossipTopic::ExecutionPayload => match acquired.clone().try_narrow::<PayloadCaches>() {
                Ok(payload) => self.handle_execution_payload_envelope(
                    payload.into(),
                    data,
                    BlockSource::Gossip,
                    producers,
                ),
                Err(_) => Feedback::Ignore,
            },
            GossipTopic::SyncCommitteeContributionAndProof => self.handle_sync_contribution(data),
            GossipTopic::ExecutionPayloadBid => self.handle_execution_payload_bid(data),
            GossipTopic::ProposerPreferences => {
                self.handle_proposer_preferences(data, m.stream_id == LOCAL_GOSSIP_STREAM_ID)
            }
            _ => return true,
        };
        match feedback {
            Feedback::Reject { reason, .. } => self.reject_gossip(&m, data, reason, producers),
            Feedback::Accept => {
                Self::relay_gossip(&m, relay, None, producers);
                self.publish_status(producers);
            }
            Feedback::RequestParent { .. } | Feedback::AwaitParentPayload { .. } => self
                .park_block(
                    feedback,
                    Pending { read: acquired.clone(), meta: BlockArrival::Gossip(m) },
                    data,
                    producers,
                ),
            Feedback::Request(need) => {
                producers.produce(need);
                Self::local_verdict(&m, feedback, producers);
            }
            Feedback::Ignore |
            Feedback::Slashable(_) |
            Feedback::AlreadySeen |
            Feedback::TooOld |
            Feedback::Future => Self::local_verdict(&m, feedback, producers),
            Feedback::BlockKnown(_) => Self::local_verdict(&m, feedback, producers),
            Feedback::BlockImported(_) | Feedback::AwaitData(_) => {}
        }
        true
    }

    /// A local block the parse did not relay, held by a `consensus` level or
    /// staged before it arrived, is relayed once its transition has passed; a
    /// block waiting on its columns has passed it.
    pub(super) fn relay_once_applied(
        &self,
        m: &NewGossipMsg,
        relay: Option<Relay<'_>>,
        data: &[u8],
        feedback: Feedback,
        producers: &mut Producers,
    ) {
        let (Feedback::BlockImported(block_root) | Feedback::AwaitData(block_root)) = feedback
        else {
            return;
        };
        let slot = SignedBeaconBlockView::slot(data);
        let proposer_index = SignedBeaconBlockView::proposer_index(data);
        if m.validation == BroadcastValidation::ConsensusAndEquivocation &&
            self.equivocates(slot, proposer_index, &block_root)
        {
            let result = Err(LocalGossipFailure::ConflictingProposal);
            let hash = m.msg_hash;
            producers.produce(BeaconStateEvent::LocalGossipVerdict {
                hash,
                result,
                block_root: None,
            });
            return;
        }
        Self::relay_gossip(m, relay, Some(block_root), producers);
    }

    /// Another imported or held block from the same proposer for the same slot.
    pub(super) fn equivocates(&self, slot: Slot, proposer_index: u64, block_root: &B256) -> bool {
        if self.pending_blocks.holds_other_proposal(slot, proposer_index, block_root) {
            return true;
        }
        self.fork_choice.blocks().any(|node| {
            node.slot == slot &&
                node.block_root != *block_root &&
                self.states
                    .read_view(node.state_id)
                    .slot
                    .state()
                    .latest_block_header
                    .proposer_index ==
                    proposer_index
        })
    }

    fn relay_gossip(
        m: &NewGossipMsg,
        relay: Option<Relay<'_>>,
        block_root: Option<B256>,
        producers: &mut Producers,
    ) {
        if let Some(event) = relay.and_then(|relay| relay.event(m)) {
            producers.produce(event);
        }
        if m.stream_id == LOCAL_GOSSIP_STREAM_ID {
            let hash = m.msg_hash;
            producers.produce(BeaconStateEvent::LocalGossipVerdict {
                hash,
                result: Ok(()),
                block_root,
            });
        }
    }

    /// Gossip validation never runs a block's own transition, so failing it
    /// is no fault of the peer that delivered the block.
    fn block_gossip_verdict(&self, m: &NewGossipMsg, feedback: Feedback) -> Feedback {
        match feedback {
            Feedback::Reject { block_root: Some(block_root), .. }
                if m.stream_id != LOCAL_GOSSIP_STREAM_ID &&
                    self.pending_blocks.rejected_reason(&block_root) ==
                        Some(RejectReason::FailedTransition) =>
            {
                Feedback::Ignore
            }
            feedback => feedback,
        }
    }

    pub(super) fn reject_gossip(
        &mut self,
        m: &NewGossipMsg,
        data: &[u8],
        reason: &'static str,
        producers: &mut Producers,
    ) {
        if m.stream_id == LOCAL_GOSSIP_STREAM_ID {
            return Self::local_verdict(m, Feedback::reject(reason), producers);
        }
        let slot = self.ticker.current_slot();
        if !self.gossip_bans.reject(m, slot) {
            return;
        }
        silver_log::warn!(
            p2p_peer = ?m.stream_id.peer(),
            topic = ?m.topic,
            reason,
            message = %GossipFields { topic: m.topic, data },
            head_slot = self.head_state_slot(),
            wall_slot = self.ticker.current_slot(),
            time_into_slot = ?self.ticker.slot_time_elapsed(),
            justified_epoch = self.fork_choice.justified_checkpoint().epoch,
            finalized_epoch = self.fork_choice.finalized_checkpoint().epoch,
            "gossip rejected"
        );
        producers.produce(PeerEvent::P2pGossipInvalidMsg {
            rejection: Some(silver_common::GossipRejection { peer: m.gossip_peer, slot }),
            p2p_peer: m.stream_id.peer(),
            topic: m.topic,
            hash: m.msg_hash,
        });
    }

    /// Network gossip ignores are deliberately silent, except a slot window
    /// miss: it costs the sender, as nothing else bounds such messages. A
    /// local API request needs a terminal verdict so Control can complete it.
    pub(super) fn local_verdict(m: &NewGossipMsg, feedback: Feedback, producers: &mut Producers) {
        if m.stream_id != LOCAL_GOSSIP_STREAM_ID {
            if matches!(feedback, Feedback::TooOld | Feedback::Future) {
                producers.produce(PeerEvent::P2pGossipOutOfRange {
                    p2p_peer: m.stream_id.peer(),
                    topic: m.topic,
                });
            }
            return;
        }
        producers.produce(feedback.local_verdict(m.msg_hash));
    }
}

/// A rejected message's identifying fields, decoded only when logged.
struct GossipFields<'a> {
    topic: GossipTopic,
    data: &'a [u8],
}

impl Display for GossipFields<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let data = self.data;
        match self.topic {
            GossipTopic::BeaconAttestation(_) if data.len() == SINGLE_ATT_SIZE => {
                let buf = data[..SINGLE_ATT_SIZE].try_into().unwrap();
                let d = SingleAttestationView::data(buf);
                write!(
                    f,
                    "slot={} committee={} attester={} index={} block_root={} source_epoch={} \
                     target={}/{}",
                    d.slot(),
                    SingleAttestationView::committee_index(buf),
                    SingleAttestationView::attester_index(buf),
                    d.index(),
                    hex32(d.beacon_block_root()),
                    d.source_epoch(),
                    d.target_epoch(),
                    hex32(d.target_root()),
                )
            }
            GossipTopic::BeaconAggregateAndProof => match ParsedAggregateAndProof::try_from(data) {
                Some(p) => write!(
                    f,
                    "slot={} aggregator={} committee_bits={:#x} index={} block_root={} \
                     source_epoch={} target={}/{}",
                    p.agg_slot,
                    p.aggregator_index,
                    p.committee_bits,
                    p.agg_data_index,
                    hex32(p.agg_data.beacon_block_root()),
                    p.agg_data.source_epoch(),
                    p.agg_data.target_epoch(),
                    hex32(p.agg_data.target_root()),
                ),
                None => write!(f, "len={}", data.len()),
            },
            GossipTopic::SyncCommittee(_) if data.len() == SYNC_COMMITTEE_MSG_SIZE => {
                let buf = data[..SYNC_COMMITTEE_MSG_SIZE].try_into().unwrap();
                write!(
                    f,
                    "slot={} validator={} block_root={}",
                    SyncCommitteeView::slot(buf),
                    SyncCommitteeView::validator_index(buf),
                    hex32(SyncCommitteeView::beacon_block_root(buf)),
                )
            }
            GossipTopic::PayloadAttestationMessage
                if data.len() == PAYLOAD_ATTESTATION_MESSAGE_SIZE =>
            {
                let buf = data[..PAYLOAD_ATTESTATION_MESSAGE_SIZE].try_into().unwrap();
                let d = PayloadAttestationMessageView::data(buf);
                write!(
                    f,
                    "slot={} validator={} block_root={} present={} blob_data_available={}",
                    PayloadAttestationDataView::slot(d),
                    PayloadAttestationMessageView::validator_index(buf),
                    hex32(PayloadAttestationDataView::beacon_block_root(d)),
                    PayloadAttestationDataView::payload_present(d),
                    PayloadAttestationDataView::blob_data_available(d),
                )
            }
            _ => write!(f, "len={}", data.len()),
        }
    }
}

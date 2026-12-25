use flux::spine::SpineProducers;
use silver_common::{
    BeaconStateEvent, BlockSource, DataKind, Origin, ReplayBlock, RequestId, RpcInbound,
    RpcResponse, SyncUpdate, routes, typed,
};

use super::{BeaconStateTile, Producers};

impl BeaconStateTile {
    pub(super) fn on_sync_update(&mut self, target: SyncUpdate, producers: &mut Producers) {
        if target.is_syncing() != self.sync_target.is_syncing() {
            silver_log::info!(from = ?self.sync_target, to = ?target, "BeaconState mode transition");
        }
        self.last_announced.on_sync_target(self.sync_target, target);
        self.sync_target = target;
        // A batch can cross the target before Control's selection reaches us.
        if let Some(slot) = target.target_slot().filter(|&s| s != 0) {
            let head = self.fork_choice.selected_head();
            if head.slot > slot {
                self.publish_selected_head(head, producers);
            }
        }
        let floor = self.data_availability_floor();
        let dropped = self.pending_blocks.drop_staged_through(floor);
        if dropped > 0 {
            silver_log::warn!(
                dropped,
                floor,
                "staged blocks dropped: at or below the data availability floor"
            );
        }
        self.release_envelopes_awaiting_columns(floor, producers);
    }

    pub(super) fn on_rpc_inbound(&mut self, m: RpcInbound, producers: &mut Producers) {
        let RpcInbound::Response(rsp) = m else { return };
        let id = RequestId::from(rsp.application_id);
        let stream_id = rsp.stream_id;
        match rsp.response {
            RpcResponse::BeaconBlock { fork_digest: _, ssz }
                if id.is(DataKind::Block, Origin::Live) =>
            {
                silver_log::debug!(?stream_id, "received beacon block over rpc");
                let Some(acquired) = rsp.acquire(ssz, &mut self.reader, |e| producers.produce(e))
                else {
                    return
                };
                self.handle_rpc_block(
                    stream_id,
                    typed::Pin::<routes::PayloadCaches, _>::from(acquired).into(),
                    false,
                    producers,
                );
            }
            RpcResponse::ExecutionPayloadEnvelope { fork_digest: _, ssz }
                if id.is(DataKind::Envelope, Origin::Live) =>
            {
                let Some(acquired) = rsp.acquire(ssz, &mut self.reader, |e| producers.produce(e))
                else {
                    return
                };
                match acquired.buffer() {
                    Ok((data, _)) => {
                        self.handle_execution_payload_envelope(
                            typed::Pin::<routes::PayloadCaches, _>::from(acquired.clone()).into(),
                            data,
                            BlockSource::Rpc,
                            producers,
                        );
                    }
                    Err(e) => silver_log::error!(
                        ?e,
                        seq = acquired.seq(),
                        "rpc envelope buffer acquire failed"
                    ),
                }
            }
            _ => {}
        }
    }

    /// Replay an on-disk block stream (no EL notify / producer events), then
    /// emit completion status on `Done`.
    pub(super) fn on_replay(&mut self, m: ReplayBlock, producers: &mut Producers) {
        match m {
            ReplayBlock::Block { ssz } => {
                self.replay_block(ssz, |event| producers.produce(event));
            }
            ReplayBlock::Envelope { ssz } => {
                self.replay_envelope(ssz, |event| producers.produce(event));
            }
            ReplayBlock::Done => {
                producers.produce(BeaconStateEvent::ReplayComplete);
                self.publish_status(producers);
            }
        }
    }
}

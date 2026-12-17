//! Silver's TCache wiring. Each row names a cache, read mode, consumer
//! (or `forward` for the tile's emitter), and accepted forwarding readers.
//! Every open also accepts the cache's own producer.

use flux::type_hash::{TypeHash, hash_u64};

use super::{Error, ReadMode, TCacheId, TileId, typed::*};

caches!(
    NetworkIngress,
    NetworkProcessing,
    ClusterInbound,
    ControlProcessing,
    ControlGossip,
    ControlRpc,
    ClusterOutbound,
    ControlSlot,
    StorageDelivery,
    BoundaryProcessing,
    BeaconStateHandoff,
    ProposedColumns,
    RpcColumns,
);

cache_set!(PayloadCaches = ControlProcessing | NetworkProcessing);
cache_set!(PersistCaches = PayloadCaches | BoundaryProcessing);
cache_set!(EnvelopeCaches = PayloadCaches | StorageDelivery);
cache_set!(LocalGossipCaches = BoundaryProcessing | BeaconStateHandoff);

pub type BlockPin = Pin<PersistCaches, BeaconState>;
pub type EnvelopePin = Pin<EnvelopeCaches, BeaconState>;
pub type BlockRead = Read<PersistCaches, BeaconState>;
pub type PayloadRead = Read<PayloadCaches, BeaconState>;
cache_set!(ColumnCaches = ControlProcessing | RpcColumns);
cache_set!(ValidatedCaches = ColumnCaches | ControlSlot);
cache_set!(StoredColumns = ValidatedCaches | ProposedColumns);

reader!(BeaconState as BeaconState {
    ControlGossip, Sliding, forward, [];
    ControlProcessing, Sliding, forward, [];
    NetworkProcessing, Sliding, forward, [];
    BoundaryProcessing, Sliding, forward, [Control];
    StorageDelivery, Sliding, "bs_storage_delivery", [];
});

reader!(Columns as Columns {
    ControlProcessing, Sliding, forward, [BeaconState];
    NetworkProcessing, Sliding, forward, [BeaconState];
    ControlGossip, Sliding, forward, [];
    BeaconStateHandoff, Sliding, forward, [];
    RpcColumns, Sliding, forward, [];
    BoundaryProcessing, Sliding, "dc_boundary_processing", [Control, BeaconState];
});

reader!(ColumnBlocks {
    ControlProcessing, Sliding, "dc_persist_control_processing", [BeaconState, Columns];
    NetworkProcessing, Sliding, "dc_persist_network_processing", [BeaconState, Columns];
    BoundaryProcessing, Sliding, "dc_persist_boundary_processing", [BeaconState];
});

reader!(Cells as Columns {
    ControlSlot, Strict, forward, [];
});

reader!(Control as Control {
    NetworkProcessing, Sliding, "ctl_network_processing", [BeaconState, Columns];
    ClusterInbound, Strict, "control_cluster_inbound", [];
    BoundaryProcessing, Sliding, forward, [];
    RpcColumns, Sliding, "ctl_rpc_columns", [Columns];
    ProposedColumns, Sliding, "ctl_proposed_columns", [];
    BeaconStateHandoff, Sliding, "ctl_beacon_state_handoff", [Columns];
});

reader!(Gossip as Control {
    NetworkIngress, Sliding, "gossip_network_ingress", [];
    ControlGossip, SlidingManualFree, forward, [BeaconState, Columns];
});

reader!(Backfill {
    NetworkProcessing, Sliding, "ds_network_processing", [];
    RpcColumns, Sliding, "ds_rpc_columns", [];
});

reader!(Persist {
    ControlProcessing, Sliding, "ds_persist_control_processing", [BeaconState, Columns];
    NetworkProcessing, Sliding, "ds_persist_network_processing", [BeaconState, Columns];
    BoundaryProcessing, Sliding, "ds_persist_boundary_processing", [BeaconState];
    ControlSlot, Sliding, "ds_persist_control_slot", [Cells];
    ProposedColumns, Sliding, "ds_persist_proposed_columns", [];
    RpcColumns, Sliding, "ds_persist_rpc_columns", [Columns];
});

reader!(Network {
    ControlGossip, Strict, "p2p_control_gossip", [Gossip];
    ControlRpc, Sliding, "p2p_control_rpc", [];
    StorageDelivery, Sliding, "p2p_storage_delivery", [];
    ClusterOutbound, Strict, "network_cluster_outbound", [];
});

reader!(Engine {
    ControlProcessing, Sliding, "eng_control_processing", [BeaconState];
    NetworkProcessing, Sliding, "eng_network_processing", [BeaconState];
});

reader!(BeaconApi {
    ControlProcessing, Sliding, "api_control_processing", [BeaconState, Columns];
    NetworkProcessing, Sliding, "api_network_processing", [BeaconState, Columns];
    ControlSlot, Sliding, "api_control_slot", [Cells];
    RpcColumns, Sliding, "api_rpc_columns", [Columns];
    StorageDelivery, Sliding, "api_storage_delivery", [];
    BeaconStateHandoff, SlidingManualFree, "api_beacon_state_handoff", [];
    BoundaryProcessing, SlidingManualFree, "api_boundary_processing", [Control, BeaconState];
});

impl Reader<Gossip> {
    /// Only NetworkIngress reads can remain on gossip_in. Control drains
    /// relay approvals on peer_events independently of the frame limit.
    pub fn free_after_ingress(&mut self, drained: bool) {
        self.inner.consumer(NetworkIngress::ID).pass(drained);
        self.inner.consumer(ControlGossip::ID).pass(true);
    }
}

impl Reader<Network> {
    /// Only negotiated partial-column sends reference the retained cell ring.
    pub fn open_partial_columns(&mut self) -> Result<(), Error> {
        self.inner.open(ControlSlot::ID, "p2p_control_slot", ReadMode::Strict)
    }
}

impl Reader<Cells> {
    /// Full sidecars and reservations share the strict ControlSlot consumer.
    pub fn cells_open(&self) -> bool {
        self.inner.is_strict(ControlSlot::ID)
    }
}

impl<C: Cache> Pin<C, Network> {
    /// Rebuild an undelivered RPC without stamping Network as a forwarder.
    pub fn original(&self) -> Read<C> {
        Read::produced(self.descriptor())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        InboundResponse, OutboundResponse, TCache, TCacheProducer, TCacheRead, TCacheTable, TRead,
    };

    #[test]
    fn markers_preserve_layout_and_distinguish_queue_types() {
        assert_eq!(size_of::<PayloadRead>(), size_of::<TCacheRead>());
        assert_eq!(align_of::<PayloadRead>(), align_of::<TCacheRead>());
        assert_eq!(size_of::<BlockPin>(), size_of::<TRead>());
        assert_eq!(align_of::<BlockPin>(), align_of::<TRead>());
        assert_ne!(Read::<RpcColumns>::TYPE_HASH, Read::<RpcColumns, Columns>::TYPE_HASH);
        assert_ne!(InboundResponse::TYPE_HASH, OutboundResponse::TYPE_HASH);
    }

    #[test]
    fn network_follows_relay_stamps_while_sends_remain_backlogged() {
        let mut caches = TCacheId::ALL.map(|id| TCache::producer(id, 1 << 18));
        let table = TCacheTable::from_iter(caches.iter().map(TCacheProducer::cache_ref));
        let mut columns = Reader::<Columns>::new(table);
        let mut control = Reader::<Gossip>::new(table);
        let mut network = Reader::<Network>::new(table);
        columns.open().unwrap();
        control.open().unwrap();
        network.open().unwrap();
        let relay = &mut caches[ControlGossip::ID as usize];
        for _ in 0..24 {
            let frame = relay.write_with(1 << 15, |b| b[0] = 42).unwrap();
            relay.loop_start();
            let column = columns.acquire(Read::<ControlGossip>::produced(frame));
            let cached = control.acquire(column.to_read());
            drop(column);
            // Network receives control frames directly and all approved
            // sidecars through the message cache. It never drains here.
            network.discard(frame);
            assert_eq!(network.acquire(cached.to_read()).buffer().unwrap().0[0], 42);
            drop(cached);
            columns.free();
            control.free();
            network.free_undrained();
        }
    }

    #[test]
    fn a_staged_pin_moves_between_sets_without_reacquiring() {
        let mut caches = TCacheId::ALL.map(|id| TCache::producer(id, 1 << 14));
        let table = TCacheTable::from_iter(caches.iter().map(TCacheProducer::cache_ref));
        let mut state = Reader::<BeaconState>::new(table);
        let mut engine = Reader::<Engine>::new(table);
        state.open().unwrap();
        engine.open().unwrap();

        let bytes = caches[NetworkProcessing::ID as usize].write_with(1, |b| b[0] = 42).unwrap();
        let live: Pin<PayloadCaches, BeaconState> =
            state.acquire(Read::<NetworkProcessing>::produced(bytes)).into();
        let staged: BlockPin = live.into();
        assert_eq!(state.inner.active_count(NetworkProcessing::ID), 1);
        let payload = staged.try_to_read::<PayloadCaches>().unwrap();
        assert_eq!(engine.acquire(payload).buffer().unwrap().0, &[42]);
        drop(staged);
        assert_eq!(state.inner.active_count(NetworkProcessing::ID), 0);

        let bytes = caches[StorageDelivery::ID as usize].write_with(1, |_| {}).unwrap();
        let replay: EnvelopePin = state.acquire(Read::<StorageDelivery>::produced(bytes)).into();
        assert!(replay.try_to_read::<PayloadCaches>().is_none());
        assert!(replay.try_narrow::<PayloadCaches>().is_err());
    }

    #[test]
    #[should_panic(expected = "unexpected cache")]
    fn legacy_input_is_checked_before_consumer_lookup() {
        let mut rpc = TCache::producer(RpcColumns::ID, 1 << 14);
        let mut reader = Reader::<Backfill>::new(TCacheTable::default());
        reader.acquire_in::<NetworkProcessing>(rpc.write_with(1, |_| {}).unwrap());
    }

    #[test]
    #[should_panic(expected = "forwarded")]
    fn producer_cannot_relabel_a_forwarded_read() {
        let mut cache = TCache::producer(RpcColumns::ID, 1 << 14);
        let mut columns = crate::test_util::column_forwarder(&[&cache]);
        let bytes = cache.write_with(1, |_| {}).unwrap();
        let pin = columns.acquire(Read::<RpcColumns>::produced(bytes));
        Read::<RpcColumns>::produced(pin.to_read().into_untyped());
    }
}

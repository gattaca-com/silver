//! Per-tile counters exposed via `silver_common`'s shmem-mapped
//! atomic-counter primitive. Surfer maps `counters-columns` into
//! its TUI by registering [`DataColumnCounters::NAMES`] in its schema
//! table.
//!
//! Counters are interpreted by position — append before `_Count`, do
//! not reorder.

crate::declare_counters! {
    pub DataColumnCounters => "columns" {
        // store side
        DataColumnsAvailableEmitted,
        // EL-mempool blob fetch (engine_getBlobsV3)
        ElBlobsFetched,
        // Reserved legacy counter; EL output now uses assembly metrics.
        ElColumnsBuilt,
        // Batched KZG verification: calls, sidecars per call (ratio = batch
        // size), and sidecars rejected via the per-sidecar fallback.
        KzgBatchesVerified,
        KzgBatchColumns,
        KzgBatchRejects,
        CellStoreCapacity: gauge,
        CellStoreLiveCells: gauge,
        CellStoreLiveBytes: gauge,
        CellStoreFullBytes: gauge,
        CellStoreContexts: gauge,
        CellStoreActiveSlots: gauge,
        CellStoreBlocks: gauge,
        CellStoreAdmissions,
        CellStoreDuplicates,
        CellStoreExpired,
        CellStoreFull,
        CellStoreCacheFull,
        PartialCellsQueued,
        PartialCellsAccepted,
        PartialCellsRejected,
        PartialCellsIgnored,
        PartialHeadersQueued,
        PartialHeadersAccepted,
        PartialHeadersRejected,
        ElCellsQueued,
        // Sidecars the ring overwrote while they waited for their block.
        PendingColumnsLapped,
        // Gloas sidecars of a validated block whose commitments are not cached:
        // they stay owed, so its block's chase asks for them again.
        PendingColumnsUncommitted,
    }
}

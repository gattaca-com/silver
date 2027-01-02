use silver_common::ssz_view::{BYTES_PER_CELL, BYTES_PER_KZG_PROOF};

use super::*;
use crate::tile::pending_columns::ColumnMeta;

const SLOT: u64 = 42;
const ROOT: BlockRoot = [5; 32];

impl Rig {
    /// The custody columns a block's validation asks for by root.
    fn chase_at_validation(&mut self, root: BlockRoot, slot: u64) -> u128 {
        let validated = block_received(BlockStage::AwaitData, root, slot);
        self.tile.handle_beacon_state_event(validated, &mut self.conn.producers);
        let out = self.drain();
        let [SyncNeed::Missing { root: chased, columns, .. }] = out.missing[..] else {
            panic!("expected one by-root chase, got {}", out.missing.len());
        };
        assert_eq!(chased, root);
        columns
    }

    /// Junk the validator drops at once, so the reader's tail follows the
    /// producer past anything not pinned.
    fn lap_rpc_columns(&mut self) {
        const JUNK_BYTES: usize = 1 << 12;
        for _ in 0..(2 << 20) / JUNK_BYTES {
            self.rpc_columns_p.loop_start();
            self.rpc_sidecar(&[0; JUNK_BYTES]);
            self.turn();
        }
    }
}

/// Sync hears of a sidecar waiting for its block as soon as it is held. Once
/// the ring overwrites it, the loss is counted and its block's validation
/// chases the column by root.
#[test]
fn lapped_pending_sidecar_is_counted_and_chased() {
    let mut rig = Rig::gloas(CUSTODY_COLUMNS);
    let sidecar = BlockBlob::counting().gloas_sidecar(3, SLOT, &ROOT);
    rig.rpc_sidecar(&sidecar);
    rig.rpc_sidecar(&sidecar);
    rig.turn();
    assert_eq!(rig.drain().waiting, [(ROOT, SLOT, 1 << 3)], "reported once per root and pass");

    let lapped = DataColumnCounters::PendingColumnsLapped.get();
    rig.lap_rpc_columns();
    assert_eq!(rig.chase_at_validation(ROOT, SLOT), CUSTODY_COLUMNS);
    assert!(DataColumnCounters::PendingColumnsLapped.get() > lapped, "the loss is counted");
}

/// Sync forgets what it was told on a reorg or retarget and fetches again. A
/// fetched copy of a held sidecar reports its root again; a gossip copy does
/// not.
#[test]
fn held_sidecar_fetched_again_is_reported_again() {
    let mut rig = Rig::gloas(CUSTODY_COLUMNS);
    let sidecar = BlockBlob::counting().gloas_sidecar(3, SLOT, &ROOT);
    rig.rpc_sidecar(&sidecar);
    rig.turn();
    assert_eq!(rig.drain().waiting, [(ROOT, SLOT, 1 << 3)]);

    rig.gossip_sidecar(3, &sidecar);
    rig.turn();
    assert!(rig.drain().waiting.is_empty(), "a gossip repeat is no refetch");

    rig.rpc_sidecar(&sidecar);
    rig.turn();
    assert_eq!(rig.drain().waiting, [(ROOT, SLOT, 1 << 3)]);
}

/// Sync keys what it hears by slot, and a gossip sidecar held for an unseen
/// block can name any root. Its root is reported once a fetched copy vouches
/// for it.
#[test]
fn gossip_held_sidecar_waits_for_a_fetched_copy_to_report() {
    let mut rig = Rig::gloas(CUSTODY_COLUMNS);
    let blob = BlockBlob::counting();
    rig.gossip_sidecar(3, &blob.gloas_sidecar(3, SLOT, &ROOT));
    rig.turn();
    assert!(rig.drain().waiting.is_empty());

    rig.rpc_sidecar(&blob.gloas_sidecar(7, SLOT, &ROOT));
    rig.turn();
    assert_eq!(rig.drain().waiting, [(ROOT, SLOT, CUSTODY_COLUMNS)]);
}

/// Only range sync reads waiting reports, so a synced node sends none.
#[test]
fn synced_node_reports_no_waiting_sidecar() {
    let mut rig = Rig::gloas(CUSTODY_COLUMNS);
    rig.follow([1; 32]);
    rig.rpc_sidecar(&BlockBlob::counting().gloas_sidecar(3, SLOT, &ROOT));
    rig.turn();
    assert!(rig.drain().waiting.is_empty());
}

/// `Status` names a head this tile may never have seen staged. It releases
/// the sidecars waiting on that head and chases nothing.
#[test]
fn status_releases_pending_sidecars_without_a_chase() {
    let mut rig = Rig::gloas(CUSTODY_COLUMNS);
    rig.rpc_sidecar(&BlockBlob::counting().gloas_sidecar(3, SLOT, &ROOT));
    rig.drain();

    rig.tile.handle_beacon_state_event(head_status(ROOT, SLOT), &mut rig.conn.producers);
    assert!(rig.drain().missing.is_empty(), "only a staged block is chased");
    let released = rig.tile.tracker.not_received(&ROOT, SLOT);
    assert_eq!(released, CUSTODY_COLUMNS, "re-parked without commitments, so not received");
}

#[test]
fn expired_pending_sidecar_is_owed_again() {
    let mut rig = Rig::gloas(CUSTODY_COLUMNS);
    rig.rpc_sidecar(&BlockBlob::counting().gloas_sidecar(3, SLOT, &ROOT));
    let epoch = Duration::from_millis(rig.tile.spec.slot_duration_ms()) * SLOTS_PER_EPOCH as u32;
    let past_the_hold = Nanos(Nanos::now().0 + (epoch * 3 / 2).as_nanos() as u64);

    let tile = &mut rig.tile;
    let forget = |meta: &ColumnMeta| tile.tracker.forget(meta.block_root, meta.column_index);
    tile.pending_columns.expire(past_the_hold, forget);
    assert!(!rig.tile.pending_columns.contains(&ROOT));
    assert_eq!(rig.chase_at_validation(ROOT, SLOT), CUSTODY_COLUMNS);
}

/// A sidecar waits on a parent not yet seen. A retry before the parent
/// validates parks it again, so its block's validation asks only for the
/// columns it does not hold.
#[test]
fn reparked_sidecar_chases_only_the_columns_it_lacks() {
    const CASE: &str = "networking/gossip_data_column_sidecar/pyspec_tests/\
                        gossip_data_column_sidecar__ignore_parent_not_seen";
    let Some((sidecar, state)) = ef_sidecar(CASE) else { return };
    let slot = DataColumnSidecarFuluView::slot(&sidecar);
    let index = DataColumnSidecarFuluView::index(&sidecar);
    let root = util::block_root_from_sidecar(&sidecar);
    let parent = *DataColumnSidecarFuluView::parent_root(&sidecar);
    let other_index = (index + 1) % NUMBER_OF_COLUMNS as u64;
    let custody = (1 << index) | (1 << other_index);
    let mut rig = Rig::with_state(custody, reader_over(&state), fulu_from_genesis());
    rig.tile.sync_state.set_sync_target(SyncUpdate::Following);
    rig.tile.sync_state.update(status_ssz(0));

    rig.gossip_sidecar(index, &sidecar);
    rig.tile.release_pending_columns(parent, &mut rig.conn.producers);
    assert_eq!(rig.tile.pending_columns.len_of(&parent), 1, "it waits again");

    rig.drain();
    assert_eq!(rig.chase_at_validation(root, slot), 1 << other_index);
}

/// A batched sidecar that cannot be checked at flush, or that fails its
/// proof, leaves the received columns and is asked for again.
#[test]
fn batched_sidecar_failing_at_flush_is_owed_again() {
    for is_gloas in [true, false] {
        let (mut rig, bytes) = if is_gloas {
            // No block delivered its commitments.
            (Rig::gloas(CUSTODY_COLUMNS), BlockBlob::counting().gloas_sidecar(3, SLOT, &ROOT))
        } else {
            (Rig::new(CUSTODY_COLUMNS), unprovable_fulu_sidecar(3, SLOT))
        };
        let sidecar = rig.rpc_pin(&bytes);
        let stream_id =
            P2pStreamId::new(PEER_A, 0, StreamProtocol::DataColumnSidecarsByRange, true);
        let column = PendingColumn { sidecar, source: ColumnSource::rpc(stream_id) };
        let outcome = ColumnOutcome::Record {
            block_root: ROOT,
            column_index: 3,
            slot: SLOT,
            relay_eligible: false,
        };
        rig.tile.handle_column(outcome, column, is_gloas, None, &mut rig.conn.producers);
        assert_eq!(rig.tile.tracker.not_received(&ROOT, SLOT), CUSTODY_COLUMNS & !(1 << 3));

        rig.tile.flush_kzg_batch(&mut rig.conn.producers);
        let out = rig.drain();
        assert_eq!(
            out.missing,
            [SyncNeed::Lookup { root: ROOT, slot: SLOT, kind: DataKind::Columns, columns: 1 << 3 }],
            "gloas {is_gloas}"
        );
        assert_eq!(rig.tile.tracker.not_received(&ROOT, SLOT), CUSTODY_COLUMNS);
        assert_eq!(out.misbehaviours, usize::from(!is_gloas), "only a bad proof is blamed");
    }
}

#[test]
fn only_missing_custody_at_the_validated_slot_is_repaired() {
    let mut rig = Rig::gloas(CUSTODY_COLUMNS);
    rig.tile.validator.note_validated(ROOT, SLOT);
    rig.tile.request_column(ROOT, SLOT, 3, &rig.conn.producers);
    let whole_gap = SyncNeed::missing_columns(ROOT, SLOT, CUSTODY_COLUMNS);
    assert_eq!(rig.drain().missing, [whole_gap], "the engine replaces its mask with this one");

    rig.tile.tracker.record(ROOT, SLOT, 1 << 7);
    for (slot, column) in [(SLOT + 1, 3), (SLOT, 1), (SLOT, 7), (SLOT, 3)] {
        rig.tile.request_column(ROOT, slot, column, &rig.conn.producers);
    }
    assert_eq!(rig.drain().missing, [SyncNeed::missing_columns(ROOT, SLOT, 1 << 3)]);
}

/// Gossip's share of keys leaves a full column fetch ceiling, one key per
/// slot, for sidecars this node asked for.
#[test]
fn fetched_sidecars_keep_a_full_fetch_ceiling_beside_gossip() {
    const FETCH_CEILING: u8 = 128;
    let blob = BlockBlob::counting();
    let mut rig = Rig::gloas(CUSTODY_COLUMNS);
    for i in 0..2 * SLOTS_PER_EPOCH as u8 {
        rig.gossip_sidecar(3, &blob.gloas_sidecar(3, SLOT, &[i; 32]));
    }
    let fetched_root = |i: u8| {
        let mut root = [0xF0; 32];
        root[0] = i;
        root
    };
    for i in 0..=FETCH_CEILING {
        rig.rpc_sidecar(&blob.gloas_sidecar(3, SLOT, &fetched_root(i)));
    }
    let fetched = |i| rig.tile.pending_columns.contains(&fetched_root(i));
    assert!(fetched(FETCH_CEILING - 1) && !fetched(FETCH_CEILING), "every key is taken");
}

/// `synth_fulu_sidecar` with one blob of bytes that are no field or curve
/// elements, so its KZG check fails.
fn unprovable_fulu_sidecar(index: u64, slot: u64) -> Vec<u8> {
    let mut buf = synth_fulu_sidecar(index, slot);
    let commitments = DATA_COLUMN_SIDECAR_MIN + BYTES_PER_CELL;
    let proofs = commitments + BYTES_PER_KZG_COMMITMENT;
    buf.resize(proofs + BYTES_PER_KZG_PROOF, 0xAA);
    buf[12..16].copy_from_slice(&(commitments as u32).to_le_bytes());
    buf[16..20].copy_from_slice(&(proofs as u32).to_le_bytes());
    buf
}

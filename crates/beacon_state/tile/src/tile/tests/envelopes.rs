use super::*;

/// A replayed block can wait, e.g. on its parent's payload, while its envelope
/// replays right after it: the envelope parks until the block imports.
#[test]
fn replayed_envelope_before_its_block_imports_parks() {
    let (mut tile, _gp, _rp, mut replay) =
        make_tile_with_producers(200, BeaconState::empty_test(0), SpecConfig::mainnet());
    seed_tile(&mut tile, 4, 10);

    let waiting_root = [0xE6u8; 32];
    tile.replay_envelope(write_ssz(&mut replay, &empty_signed_envelope(11, waiting_root)), |_| {});
    assert!(tile.pending_envelopes.holds(&waiting_root));
}

/// The envelope's availability wait ends at `DataColumnsAvailable` for a block
/// that was never staged. The fake envelope fails validation on release, so
/// the drain is what empties the buffer.
#[test]
fn gloas_columns_available_releases_the_parked_envelope() {
    let mut forks = ThreeForks::new();
    let (_, _gp, mut rp, _spine, mut adapter) = tile_with_producers(2);
    let read =
        forks.tile.reader.acquire_in::<routes::EnvelopeCaches>(rpc_envelope(&mut rp, D_ROOT));
    let meta = EnvelopeMeta::new(2, EnvelopeArrival::Network(BlockSource::Gossip));
    let columns = EnvelopeBlocker::ColumnsAvailable(D_ROOT);
    forks.tile.pending_envelopes.park(columns, silver_common::Pending { read, meta });

    forks.tile.handle_data_columns_available(D_ROOT, 2, &mut adapter.producers);

    assert!(!forks.tile.pending_envelopes.holds(&D_ROOT));
    assert!(forks.tile.pending_blocks.is_available(&D_ROOT), "availability outlives the release");
}

/// An envelope verified against its block waits only on columns, so a
/// signed one for another root under the same signer cannot hold it out.
#[test]
fn verified_envelope_parks_beside_a_signed_one_from_its_signer() {
    let mut forks = ThreeForks::new();
    let (_, _gp, mut rp, _spine, _adapter) = tile_with_producers(2);
    // The signer is read from the parked bytes, so they must be in this ring.
    let mut table = *forks.tile.reader.table();
    table.set(rp.cache_ref());
    forks.tile.reader = typed::Reader::new(table);
    forks.tile.open_tcaches().unwrap();
    let mut park = |blocker, root| {
        let mut ssz = empty_signed_envelope(2, root);
        ssz[108..116].copy_from_slice(&7u64.to_le_bytes());
        let read = forks.tile.reader.acquire_in::<routes::EnvelopeCaches>(write_ssz(&mut rp, &ssz));
        let meta = EnvelopeMeta::new(2, EnvelopeArrival::Network(BlockSource::Gossip));
        forks.tile.pending_envelopes.park(blocker, silver_common::Pending { read, meta });
    };
    park(EnvelopeBlocker::BlockImported(F2_ROOT), F2_ROOT);
    park(EnvelopeBlocker::ColumnsAvailable(D_ROOT), D_ROOT);

    forks.tile.ticker.set_current_slot(3);
    let signed = |slot| {
        let mut ssz = empty_signed_envelope(slot, [0xAB; 32]);
        ssz[108..116].copy_from_slice(&7u64.to_le_bytes());
        ssz
    };
    let (envelopes, clock) = (&forks.tile.pending_envelopes, &forks.tile.ticker);
    assert!(envelopes.holds(&F2_ROOT) && envelopes.holds(&D_ROOT));
    assert!(!envelopes.admits_signed(&[0xAB; 32], &signed(2), clock));
    assert!(envelopes.admits_signed(&[0xAB; 32], &signed(3), clock));
}

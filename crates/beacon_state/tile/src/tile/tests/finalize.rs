use silver_beacon_state_data::{Eth1Data, HistoricalSummary, Id, StateView, TreeGroup, TreeSpec};
use silver_common::ssz_view::ProposerSlashingView;

use super::*;

// A proof used only on the head must survive finalization for possible reorgs.
#[test]
fn finalization_prunes_proofs_against_the_finalized_state() {
    let mut forks = ThreeForks::new();
    let (finalized_registry, head_registry) = {
        let mut g = forks.tile.states.owner().write();
        let mut w = g.validators.roll_from(forks.d_id.validators_idx);
        w.set_slashed(1, true);
        let finalized = w.commit();
        let mut w = g.validators.roll_from(finalized);
        w.set_slashed(0, true);
        (finalized, w.commit())
    };
    for id in forks.tile.fork_choice.live_state_ids_mut() {
        id.validators_idx = finalized_registry;
    }
    forks.tile.states.last_applied_mut().validators_idx = head_registry;

    let head = forks.tile.states.read_view(forks.tile.states.last_applied());
    for vi in [0u64, 1] {
        let mut proof = [0u8; PROPOSER_SLASHING_SIZE];
        proof[8..16].copy_from_slice(&vi.to_le_bytes());
        forks.tile.operation_pools.slashing_pool().insert_proposer_slashing(
            &proof,
            &head,
            &mut forks.tile.events_producer,
        );
    }

    forks.tile.maybe_finalize();

    let tile = &mut forks.tile;
    let base = tile.fork_choice.base().state_id;
    let both_slashable = {
        let mut g = tile.states.owner().write();
        let mut w = g.validators.roll_from(base.validators_idx);
        w.set_slashed(0, false);
        w.set_slashed(1, false);
        StateId { validators_idx: w.commit(), ..base }
    };
    let (selection, ..) = selected(tile, both_slashable);
    let offenders: Vec<_> = selection
        .proposer_slashings()
        .as_chunks()
        .0
        .iter()
        .map(ProposerSlashingView::h1_proposer_index)
        .collect();
    assert_eq!(offenders, [0]);
}

/// A `PendingDeposit` for a brand-new validator (spec key 0), signed under
/// the genesis deposit domain (fork version + gvr both zero).
fn signed_new_validator_deposit() -> (BLSPubkey, PendingDeposit) {
    const DOMAIN_DEPOSIT: u32 = 0x03;
    let pk = test_signing::pubkey_bytes(0);
    let wc = Withdrawals([0xAAu8; 32]);
    let amount = 32_000_000_000u64;

    let msg_root =
        merkle::merkleize(&[merkle::hash_fixed_bytes(&pk), wc.0, merkle::uint64_chunk(amount)]);
    let domain = bls::compute_domain(DOMAIN_DEPOSIT, [0; 4], &[0u8; 32]);
    let signing_root = bls::compute_signing_root(&msg_root, &domain);
    let sig = test_signing::sign(0, &signing_root);

    (pk, PendingDeposit { pubkey: pk, withdrawal_credentials: wc, amount, signature: sig, slot: 0 })
}

/// Speculative validator appends from deposit processing must land on the
/// head fork's `validators` delta, not on the shared finalized base —
/// the base only advances at Casper finality.
#[test]
fn epoch_transition_keeps_base_until_finality() {
    let mut tile = make_tile();
    // Arm with epoch 1 already finalized in the base (finality lives in the
    // base, so this is equivalent to advancing it — and avoids mutating the
    // published base mid-test) so slot-0 deposits are eligible.
    let (_eb, seeds) = build_seed_finalized(1, false);
    let epoch_base = epoch_base_with(Checkpoint { epoch: 0, root: ANCHOR_ROOT }, Checkpoint {
        epoch: 1,
        root: ANCHOR_ROOT,
    });
    arm_tile(&mut tile, epoch_base, &seeds, 0);

    let (pk, deposit) = signed_new_validator_deposit();
    // Queue the deposit append-only: roll a fresh pending fork off the
    // head, push, and repoint the head bundle at the committed id.
    tile.states.last_applied_mut().pending_idx = {
        let head = tile.states.last_applied();
        let mut g = tile.states.owner().write();
        let mut pw = g.pending.roll_from(head.pending_idx);
        pw.deposits.push(deposit);
        pw.commit()
    };

    tile.on_slot_start(SLOTS_PER_EPOCH, |_| {});

    // Base unchanged; the new validator lives on the head fork's delta.
    assert_eq!(
        tile.states.owner().state().validators.finalized().validator_count(),
        1,
        "base must wait for finality"
    );
    let head = tile.states.last_applied();
    let head_validators = tile.states.owner().state().validators.view(head.validators_idx);
    assert_eq!(head_validators.count(), 2);
    assert_eq!(*head_validators.pubkey(1), pk);
}

/// `maybe_finalize` with `fin_idx > 0` must (a) promote the finalized
/// delta into the base, (b) prune non-descendant siblings from fork
/// choice, (c) leave the surviving descendant reading the same values it
/// read before the promote, and (d) hand the survivor its re-anchored
/// bundle. This is the only place the survivor re-base path is exercised —
/// single-fork tests take the no-promote branch (`fin_idx == 0`).
#[test]
fn multi_fork_finalize_promotes_and_rebases() {
    let mut forks = ThreeForks::new();
    let d_id = forks.d_id;

    // Sanity: pre-finalize state.
    assert_eq!(forks.tile.states.owner().state().slot_states.finalized_view().slot_number(), 0);
    assert_eq!(forks.block_roots(d_id, &[1, 2]), [F_ROOT, D_ROOT]);
    assert!(forks.tile.fork_choice.contains(&F2_ROOT));

    forks.tile.maybe_finalize();

    // (a) Base advanced to F's slot scalars.
    let base = forks.tile.states.owner().state().slot_states.finalized_view();
    assert_eq!(base.slot_number(), 1, "base slot promoted to F's slot");
    let tile = &forks.tile;

    // (b) F2 pruned from fork choice; F is now node 0 (anchor); D survives.
    assert!(!tile.fork_choice.contains(&F2_ROOT), "F2 dropped");
    assert_eq!(tile.fork_choice.base().block_root, F_ROOT, "F is the new anchor");
    let d_node = tile.fork_choice.block(&D_ROOT).expect("D survives");

    // (c) D still reads both roots: F's through the pages the promote moved
    //     into the base, D's through its own. Finalize re-anchored D into a
    //     fresh slot fork, so re-read its bundle from the fork-choice node.
    let d_rebased = d_node.state_id;
    assert_eq!(forks.block_roots(d_rebased, &[1, 2]), [F_ROOT, D_ROOT], "D's roots survive");

    // (d) D was the head, so `last_applied` got the same re-anchored
    //     bundle (not the stale pre-finalize one).
    assert_eq!(tile.states.last_applied(), d_rebased, "head bundle refreshed");
    assert_ne!(tile.states.last_applied(), d_id, "stale head bundle replaced");
}

/// Distinct slot-zero markers identify which state bundle supplies the roots
/// after finalization remaps the surviving head.
#[test]
fn status_reads_the_surviving_head_after_finalization_remaps_its_node() {
    let mut forks = ThreeForks::new();
    // Justification follows finality here, as `lift_checkpoints` would have it.
    forks.tile.fork_choice.set_justified_checkpoint(Checkpoint { epoch: 0, root: F_ROOT });
    let (_, _gp, _rp, mut spine, mut adapter) = tile_with_producers(2);
    let mut sink = SpineAdapter::connect_tile(&Sink, &mut spine.spine);
    sink.consume(|_: BeaconStateEvent, _| {});
    forks.tile.ticker.set_since_genesis_ms(2 * 12_000);
    forks.tile.loop_body(&mut adapter);
    assert_eq!(Published::drain(&mut sink).last_head().root, D_ROOT);
    let position = |tile: &BeaconStateTile| {
        tile.fork_choice.blocks().position(|block| block.block_root == D_ROOT).unwrap()
    };
    let old_idx = position(&forks.tile);

    forks.tile.maybe_finalize();
    let new_idx = position(&forks.tile);
    assert_ne!(old_idx, new_idx, "pruning moved the surviving head's index");
    forks.tile.ticker.set_since_genesis_ms(3 * 12_000);
    forks.tile.loop_body(&mut adapter);

    assert_eq!(
        Published::drain(&mut sink).last_head(),
        StatusHead {
            root: D_ROOT,
            slot: 2,
            optimistic: true,
            roots: Some(HeadRoots {
                state_root: state_root_of(D_ROOT),
                previous_duty_dependent_root: D_ROOT,
                current_duty_dependent_root: D_ROOT,
            }),
            payload: PayloadResolution::Full,
        },
        "epoch 0 decides at slot 0, where each bundle carries its own root"
    );
}

/// A block staged on its data columns holds a committed state off a live
/// parent: finalization re-anchors it like a node when its parent survives
/// and drops it when its parent is pruned.
#[test]
fn staged_blocks_follow_finalization() {
    const S_ROOT: B256 = [0x05; 32];
    const S2_ROOT: B256 = [0x52; 32];
    let mut forks = ThreeForks::new();
    let mut producer = TCache::producer(TCacheId::ControlProcessing, 1 << 12);
    let s_id = forks.stage(&mut producer, S_ROOT, D_ROOT, forks.d_id, 3);
    forks.stage(&mut producer, S2_ROOT, F2_ROOT, forks.f2_id, 2);

    forks.tile.maybe_finalize();

    let held = &mut forks.tile.pending_blocks;
    assert!(!held.is_staged(&S2_ROOT), "S2 dropped with F2");
    assert!(held.is_staged(&S_ROOT), "S survives");
    let s_rebased = *held.state_ids_mut().next().expect("S is the only staged block");
    assert_ne!(s_rebased, s_id, "stale staged bundle replaced");
    assert_eq!(
        forks.block_roots(s_rebased, &[1, 2, 3]),
        [F_ROOT, D_ROOT, S_ROOT],
        "S's roots survive"
    );
}

/// A child parked on a staged block leaves with it when finalization prunes
/// the staged block's fork: nothing would ever import that parent.
#[test]
fn pruned_staged_block_takes_its_children() {
    const S2_ROOT: B256 = [0x52; 32];
    let mut forks = ThreeForks::new();
    let (_spine, mut adapter) = spine_adapter(&forks.tile);
    let mut producer = TCache::producer(TCacheId::ControlProcessing, 1 << 12);
    forks.stage(&mut producer, S2_ROOT, F2_ROOT, forks.f2_id, 2);
    let child = gossip_pending(&mut forks.tile, &mut producer, 3);
    let parked = forks.tile.buffer_orphan(
        S2_ROOT,
        [0x53; 32],
        child,
        unscheduled(3, 0),
        &mut adapter.producers,
    );
    assert!(parked, "child parked on S2");

    forks.tile.maybe_finalize();

    assert!(!forks.tile.pending_blocks.is_staged(&S2_ROOT), "S2 dropped with F2");
    assert_eq!(
        forks.tile.pending_blocks.len_of(BlockBlocker::ParentImported(S2_ROOT)),
        0,
        "its child goes with it"
    );
}

/// Write a sentinel into every tier on a fork, finalize it, and require the
/// encoded→decomposed state to carry each sentinel and match the live head's
/// field roots — the check a restart's `seed_anchor` performs. A tier missing
/// its `finalize` wiring stays live-correct (reads go through fork ids) but
/// persists its boot-time base: the slashings checkpoint-corruption bug.
#[test]
fn finalize_promotes_every_tier_into_checkpoint_encode() {
    fn set1<C: TreeSpec>(
        g: &mut TreeGroup<C>,
        parent: Id<TreeGroup<C>>,
        ix: u32,
        v: C::Val,
    ) -> Id<TreeGroup<C>> {
        let mut w = g.roll_from(parent);
        w.set(ix, v);
        w.commit()
    }

    let mut tile = make_tile();
    // Real keys: decompose re-derives decompressed pubkeys from the encoded
    // registry, so they must be valid points.
    seed_tile_with_keys(&mut tile, 4, 0);
    let anchor_id = tile.states.last_applied();

    const F_ROOT: B256 = [0x0F; 32];
    let f_cp = Checkpoint { epoch: 0, root: F_ROOT };

    let f_id = {
        let mut g = tile.states.owner().write();
        let bs = &mut *g;

        let mut w = bs.slot_states.roll_from(anchor_id.slot_idx);
        w.state_mut().slot = 1;
        w.state_mut().latest_block_root = F_ROOT;
        w.state_mut().eth1_deposit_index = 77;
        let slot_idx = w.commit();

        let mut w = bs.eth1.roll_from(anchor_id.eth1_idx);
        w.push(Eth1Data { deposit_root: [0xE1; 32], deposit_count: 17, block_hash: [0xE2; 32] });
        let eth1_idx = w.commit();

        let mut w = bs.pending.roll_from(anchor_id.pending_idx);
        w.deposits.push(PendingDeposit {
            pubkey: placeholder_pubkey(0),
            withdrawal_credentials: Withdrawals::default(),
            amount: 888,
            signature: [0u8; 96],
            slot: 0,
        });
        let pending_idx = w.commit();

        let mut w = bs.validators.roll_from(anchor_id.validators_idx);
        w.set_effective_balance(0, 31_000_000_000);
        let validators_idx = w.commit();

        let mut w = bs.epoch.roll_inheriting(anchor_id.epoch_idx);
        w.state_mut().deposit_balance_to_consume = 55;
        let epoch_idx = Some(w.commit());

        let mut w = bs.longtail.roll_inheriting(anchor_id.longtail_idx);
        w.push_historical_summary(HistoricalSummary {
            block_summary_root: [0xB5; 32],
            state_summary_root: [0x55; 32],
        });
        let longtail_idx = Some(w.commit());

        // Deliberately no `..anchor_id` shorthand: every field is written out,
        // so adding a field to `StateId` is a compile error here. Whoever adds
        // one must then write a sentinel for it in this test and call its
        // `finalize` in `BeaconState::finalize`. Builders get no sentinel: the
        // field is Gloas-only and a Fulu encode never reads it.
        let a = &anchor_id;
        StateId {
            slot_idx,
            eth1_idx,
            pending_idx,
            validators_idx,
            epoch_idx,
            longtail_idx,
            balances_idx: set1(&mut bs.balances, a.balances_idx, 0, 111),
            previous_participation_idx: set1(
                &mut bs.previous_participation,
                a.previous_participation_idx,
                0,
                5,
            ),
            current_participation_idx: set1(
                &mut bs.current_participation,
                a.current_participation_idx,
                0,
                6,
            ),
            inactivity_idx: set1(&mut bs.inactivity, a.inactivity_idx, 0, 42),
            slashings_idx: set1(&mut bs.slashings, a.slashings_idx, 3, 999),
            block_roots_idx: set1(&mut bs.block_roots, a.block_roots_idx, 1, [0xB1; 32]),
            state_roots_idx: set1(&mut bs.state_roots, a.state_roots_idx, 1, [0x51; 32]),
            randao_mixes_idx: set1(&mut bs.randao_mixes, a.randao_mixes_idx, 0, [0xAA; 32]),
            builders_idx: a.builders_idx,
            validator_pq_registrations_idx: a.validator_pq_registrations_idx,
            builder_pq_registrations_idx: a.builder_pq_registrations_idx,
        }
    };

    tile.fork_choice.on_block(BlockImport {
        slot: 1,
        block_root: F_ROOT,
        state_root: state_root_of(F_ROOT),
        parent_root: ANCHOR_ROOT,
        execution_block_hash: [0u8; 32],
        justified: f_cp,
        unrealized_justified: f_cp,
        unrealized_finalized: f_cp,
        state_id: f_id,
        bid_block_hash: [0u8; 32],
        parent_payload_status: PayloadStatus::Full,
        payload_verified: true,
        is_gloas: false,
        timely: true,
        ptc_timely: true,
        proposer_index: 0,
    });
    let unsent = tile.states.adopt(f_id);
    tile.fork_choice.set_finalized_checkpoint(f_cp);
    tile.states.publish(unsent);

    tile.maybe_finalize();
    assert_eq!(
        tile.states.owner().state().slot_states.finalized_view().slot_number(),
        1,
        "finalize did not promote"
    );

    let mut ssz = Vec::new();
    tile.states.owner().state().encode_ssz(&mut ssz).expect("encode");
    let reloaded =
        BeaconState::decompose(&ssz, &SpecConfig::mainnet(), None).expect("decompose own encode");
    let mut owner = BeaconStateOwner::new(reloaded);
    let reload_anchor = owner.roll_fresh();
    let rv = owner.read_view(reload_anchor);

    assert_eq!(rv.slot.state().slot, 1, "slot scalars");
    assert_eq!(rv.slot.state().eth1_deposit_index, 77, "slot scalars");
    assert_eq!(rv.balances.get(0), 111, "balances");
    assert_eq!(rv.previous_participation.get(0), 5, "previous_participation");
    assert_eq!(rv.current_participation.get(0), 6, "current_participation");
    assert_eq!(rv.inactivity.get(0), 42, "inactivity");
    assert_eq!(rv.slashings.get(3), 999, "slashings");
    assert_eq!(rv.block_roots.at_slot(1), [0xB1; 32], "block_roots");
    assert_eq!(rv.state_roots.get(1), [0x51; 32], "state_roots");
    assert_eq!(rv.randao_mixes.get(0), [0xAA; 32], "randao_mixes");
    assert_eq!(rv.eth1.len(), 1, "eth1 votes");
    assert_eq!(rv.eth1.iter().next().unwrap().deposit_count, 17, "eth1 votes");
    assert_eq!(rv.pending.deposits.len(), 1, "pending deposits");
    assert_eq!(rv.pending.deposits.get(0).amount, 888, "pending deposits");
    assert_eq!(rv.validators.effective_balance(0), 31_000_000_000, "validators");
    assert_eq!(rv.epoch.state().deposit_balance_to_consume, 55, "epoch scalars");
    assert_eq!(rv.longtail.historical_summaries_len(), 1, "historical summaries");
    assert_eq!(
        rv.longtail.historical_summary(0).unwrap().block_summary_root,
        [0xB5; 32],
        "historical summaries"
    );

    // Reload must match the live head field-by-field, so a divergence names
    // the guilty field instead of "root mismatch".
    const FIELD_NAMES: [&str; 38] = [
        "genesis_time",
        "genesis_validators_root",
        "slot",
        "fork",
        "latest_block_header",
        "block_roots",
        "state_roots",
        "historical_roots",
        "eth1_data",
        "eth1_data_votes",
        "eth1_deposit_index",
        "validators",
        "balances",
        "randao_mixes",
        "slashings",
        "previous_epoch_participation",
        "current_epoch_participation",
        "justification_bits",
        "previous_justified_checkpoint",
        "current_justified_checkpoint",
        "finalized_checkpoint",
        "inactivity_scores",
        "current_sync_committee",
        "next_sync_committee",
        "latest_execution_payload_header",
        "next_withdrawal_index",
        "next_withdrawal_validator_index",
        "historical_summaries",
        "deposit_requests_start_index",
        "deposit_balance_to_consume",
        "exit_balance_to_consume",
        "earliest_exit_epoch",
        "consolidation_balance_to_consume",
        "earliest_consolidation_epoch",
        "pending_deposits",
        "pending_partial_withdrawals",
        "pending_consolidations",
        "proposer_lookahead",
    ];
    let live = tile.states.read_view(tile.states.last_applied());
    let field_roots = |v: &StateView| {
        let eph = ssz_hash::hash_execution_payload_header(
            &v.slot.state().latest_execution_payload_header,
        );
        ssz_hash::hash_common_fields(v, eph)
    };
    for ((name, reload_root), live_root) in
        FIELD_NAMES.iter().zip(field_roots(&rv)).zip(field_roots(&live))
    {
        assert_eq!(
            reload_root, live_root,
            "persisted checkpoint diverges from the live state at `{name}`"
        );
    }
}

#[test]
fn held_blocks_at_or_below_the_finalized_slot_are_dropped() {
    const S_ROOT: B256 = [0x05; 32];
    let mut forks = ThreeForks::new();
    let mut producer = TCache::producer(TCacheId::ControlProcessing, 1 << 12);
    forks.stage(&mut producer, S_ROOT, D_ROOT, forks.d_id, 3);

    forks.tile.pending_blocks.drop_outdated(2, |_| true);
    assert!(forks.tile.pending_blocks.is_staged(&S_ROOT));
    forks.tile.pending_blocks.drop_outdated(3, |_| true);
    assert!(!forks.tile.pending_blocks.is_staged(&S_ROOT));
}

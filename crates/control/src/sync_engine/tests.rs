use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use silver_chain_spec::SpecConfig;
use silver_common::{
    AvoidedPeers, BeaconStateEvent, BlockSource, BlockStage, DataKind, Origin, PeerConnectionId,
    PeerEvent, Prefill, RequestId, RpcOffence, RpcSeverity, Scope, SyncAncestor, SyncNeed,
    SyncRequest, SyncUpdate, SyncingStrategy,
};
use silver_peer::SyncingConfig;

use super::{
    BACKFILL_BATCH, BACKFILL_SETTLE_TIMEOUT, BATCH, ByRootRequests, Phase, SETTLE_TIMEOUT,
    SLOTS_PER_EPOCH, SYNCING_STRATEGY_TIMEOUT_WINDOW, SyncAction, SyncEngine,
    sync_window::{BlockState, Coverage},
    syncing::{CHAIN_UNAVAILABLE_TIMEOUT, TAIL_UNAVAILABLE_TIMEOUT},
};

/// Read the same knobs the engine does, so a config change moves the tests
/// with it rather than silently invalidating them.
fn progress_timeout() -> Duration {
    Duration::from_millis(SyncingConfig::default().inflight_progress_timeout_ms)
}

fn awaiting_peer_backoff() -> Duration {
    super::ISSUE_RETRY_BACKOFF
}

fn head_lag() -> u64 {
    SyncingConfig::default().head_lag_threshold_slots
}

const PEER: PeerConnectionId = PeerConnectionId::new(1, 1);

/// A second peer holding the span, to confirm `PEER`'s silence.
const WITNESS: PeerConnectionId = PeerConnectionId::new(9, 1);

fn tail(e: &SyncEngine) -> u64 {
    e.window.tail()
}
const HEAD_ROOT: [u8; 32] = [7; 32];

/// Any non-empty custody set: a node that custodies nothing is owed no
/// columns, which is a different régime (see `no_custody_owes_no_columns`).
const CUSTODY: u128 = 0b1;

fn engine() -> SyncEngine {
    // Fixtures use custody columns from the first epoch.
    gloas_engine(CUSTODY, SpecConfig::mainnet().gloas_fork_epoch)
}

/// Booting with a fork tree on disk, so the replay gate starts closed.
fn engine_awaiting_replay() -> SyncEngine {
    SyncEngine::new(SyncingConfig::default(), true, CUSTODY, Arc::new(SpecConfig::mainnet()))
}

fn gloas_engine(custody: u128, gloas_fork_epoch: u64) -> SyncEngine {
    SyncEngine::new(
        SyncingConfig::default(),
        false,
        custody,
        Arc::new(SpecConfig { fulu_fork_epoch: 0, gloas_fork_epoch, ..SpecConfig::mainnet() }),
    )
}

/// Real `Status` bytes, so these go in through the same parse the wire
/// does. Finalized stays at epoch 0 unless a test says otherwise.
fn status_ssz(head_root: [u8; 32], head_slot: u64, finalized: (u64, [u8; 32])) -> [u8; 92] {
    let mut ssz = [0u8; 92];
    ssz[4..36].copy_from_slice(&finalized.1);
    ssz[36..44].copy_from_slice(&finalized.0.to_le_bytes());
    ssz[44..76].copy_from_slice(&head_root);
    ssz[76..84].copy_from_slice(&head_slot.to_le_bytes());
    ssz
}

fn peer_status(e: &mut SyncEngine, peer: PeerConnectionId, head_root: [u8; 32], head_slot: u64) {
    e.on_peer_status(peer, &status_ssz(head_root, head_slot, (0, [0; 32])));
}

fn peer_finalized(e: &mut SyncEngine, peer: PeerConnectionId, head: ([u8; 32], u64), epoch: u64) {
    e.on_peer_status(peer, &status_ssz(head.0, head.1, (epoch, [5; 32])));
}

fn local_status(e: &mut SyncEngine, head_slot: u64, wall_slot: u64) {
    e.on_local_status(&status_ssz(HEAD_ROOT, head_slot, (0, [0; 32])), None, wall_slot);
}

fn block_at(e: &mut SyncEngine, slot: u64, parent_slot: Option<u64>) {
    e.on_sync_need(SyncNeed::block_arrived([slot as u8; 32], slot), Instant::now());
    e.on_beacon_state_event(&BeaconStateEvent::BlockReceived {
        slot,
        block_root: [slot as u8; 32],
        stage: BlockStage::Applied,
        source: BlockSource::Rpc,
        parent_root: [0; 32],
        parent_slot,
        parent_empty: false,
    });
}

/// A block in hand but not applied — beacon state parked it on a
/// dependency.
fn parked_at(e: &mut SyncEngine, slot: u64, parent_slot: Option<u64>) {
    e.on_beacon_state_event(&BeaconStateEvent::BlockReceived {
        slot,
        block_root: [slot as u8; 32],
        stage: BlockStage::AwaitParent,
        source: BlockSource::Rpc,
        parent_root: [0; 32],
        parent_slot,
        parent_empty: false,
    });
}

/// The columns tile holds the whole custody set for the block at `slot`.
fn columns_covered(e: &mut SyncEngine, slot: u64, root: [u8; 32]) {
    e.on_sync_need(SyncNeed::Arrived { root, slot, kind: DataKind::Columns }, Instant::now());
}

/// A fully-satisfied slot: block present and its data covered. Says
/// nothing about *who* served it — use `served` for a range delivery.
fn covered(e: &mut SyncEngine, slot: u64, parent_slot: Option<u64>) {
    block_at(e, slot, parent_slot);
    columns_covered(e, slot, [slot as u8; 32]);
    e.on_envelope_covered(slot, [slot as u8; 32]);
}

/// A slot as request `rid` delivered it: the delivery that attributes it to
/// that peer, then the import report.
fn served(e: &mut SyncEngine, rid: u64, slot: u64, parent_slot: Option<u64>) {
    e.on_chunk_received(rid);
    covered(e, slot, parent_slot);
}

/// `PEER`, then `WITNESS`, answer range `rid` with silence.
fn silent(e: &mut SyncEngine, rid: u64, peer_head: u64, now: Instant) {
    e.on_terminator(rid, PEER, true, now);
    peer_status(e, WITNESS, HEAD_ROOT, peer_head);
    e.on_terminator(rid, WITNESS, true, now);
}

/// Re-select, discarding the target. Tests that care about what was
/// published read `SyncEngine::advance`'s return directly.
fn advance(e: &mut SyncEngine) {
    let _ = e.advance();
}

fn actions(e: &mut SyncEngine, now: Instant, placed: bool) -> Vec<SyncAction> {
    let mut out = Vec::new();
    e.drive_requests(now, &mut |a| {
        out.push(a);
        placed
    });
    out
}

/// The range fetches of one kind that a drive emitted, as
/// `(request_id, start, count)`.
fn ranges(actions: &[SyncAction], kind: DataKind) -> Vec<(u64, u64, u64)> {
    actions
        .iter()
        .filter_map(|a| match a {
            SyncAction::Request { request_id, request, .. }
                if request.kind == kind && matches!(request.scope, Scope::Range { .. }) =>
            {
                let Scope::Range { start, count } = request.scope else { unreachable!() };
                Some((*request_id, start, count))
            }
            _ => None,
        })
        .collect()
}

/// The roots chased for one kind.
fn roots(actions: &[SyncAction], kind: DataKind) -> Vec<[u8; 32]> {
    actions
        .iter()
        .filter_map(|a| match a {
            SyncAction::Request { request, .. } if request.kind == kind => match request.scope {
                Scope::Root { root, .. } => Some(root),
                Scope::Range { .. } => None,
            },
            _ => None,
        })
        .collect()
}

fn block_range(actions: Vec<SyncAction>) -> Option<(u64, u64, u64)> {
    ranges(&actions, DataKind::Block).into_iter().next()
}

/// Drive one issuance: returns the emitted block `(request_id, start,
/// count)`, if any. The request is placed with a peer.
fn drive(e: &mut SyncEngine, now: Instant) -> Option<(u64, u64, u64)> {
    block_range(actions(e, now, true))
}

/// As `drive`, but no peer took the request.
fn drive_unplaced(e: &mut SyncEngine, now: Instant) -> Option<(u64, u64, u64)> {
    block_range(actions(e, now, false))
}

fn by_root_chases(e: &mut SyncEngine, now: Instant) -> Vec<[u8; 32]> {
    roots(&actions(e, now, true), DataKind::Block)
}

/// Bring the engine to `Syncing` against a single head peer and issue the
/// first range, routed to `PEER`. Returns `(request_id, start, count)`.
fn issue_one(e: &mut SyncEngine, peer_head: u64, local_head: u64, now: Instant) -> (u64, u64, u64) {
    peer_status(e, PEER, HEAD_ROOT, peer_head);
    local_status(e, local_head, peer_head);
    advance(e);
    assert!(matches!(e.current_target(), Some(SyncUpdate::SyncingHead { .. })), "entered Syncing");
    drive(e, now).expect("range issued")
}

#[test]
fn caught_up_enters_following_and_latches_just_synced() {
    let mut e = engine();
    peer_status(&mut e, PEER, HEAD_ROOT, 200);
    local_status(&mut e, 0, 200);
    advance(&mut e);
    assert!(matches!(e.current_target(), Some(SyncUpdate::SyncingHead { .. })));

    local_status(&mut e, 200, 200);
    advance(&mut e);
    assert_eq!(e.current_target(), Some(SyncUpdate::Following));
    assert!(e.take_just_synced());
    assert!(!e.take_just_synced(), "one-shot");
}

#[test]
fn either_receipt_stops_the_selected_target_before_the_next_drive() {
    let now = Instant::now();
    for window_first in [false, true] {
        let mut e = engine();
        issue_one(&mut e, 64, 0, now);
        e.on_local_status(&status_ssz([8; 32], 64, (0, [0; 32])), None, 70);
        advance(&mut e);
        assert_eq!(by_root_chases(&mut e, now), [HEAD_ROOT]);
        let arrived = SyncNeed::block_arrived(HEAD_ROOT, 64);
        if window_first {
            e.on_block_received(64, HEAD_ROOT, BlockStage::AwaitData);
        } else {
            e.on_sync_need(arrived, now);
        }
        let later = now + Duration::from_secs(1);
        assert!(by_root_chases(&mut e, later).is_empty());
        if window_first {
            e.on_sync_need(arrived, later);
        } else {
            e.on_sync_need(SyncNeed::missing_block(HEAD_ROOT, 64), later);
            e.on_block_received(64, HEAD_ROOT, BlockStage::AwaitData);
            assert_eq!(by_root_chases(&mut e, later), [HEAD_ROOT], "a later loss survives");
            e.on_sync_need(arrived, later);
        }
        assert!(by_root_chases(&mut e, later + Duration::from_secs(1)).is_empty());
    }
}

/// Beacon State queues an arrival before the rejection that drops the block,
/// but the engine reads the rejection first.
#[test]
fn an_arrival_older_than_a_rejection_does_not_stop_the_target() {
    let now = Instant::now();
    let mut e = engine();
    issue_one(&mut e, 64, 0, now);
    e.on_local_status(&status_ssz([8; 32], 64, (0, [0; 32])), None, 70);
    advance(&mut e);
    assert_eq!(by_root_chases(&mut e, now), [HEAD_ROOT]);

    e.on_block_received(64, HEAD_ROOT, BlockStage::AwaitParent);
    e.on_block_rejected([9; 32]);
    e.on_sync_need(SyncNeed::block_arrived(HEAD_ROOT, 64), now);
    let later = now + Duration::from_secs(1);
    assert_eq!(by_root_chases(&mut e, later), [HEAD_ROOT]);

    e.on_sync_need(SyncNeed::block_arrived(HEAD_ROOT, 64), later);
    let later = later + Duration::from_secs(1);
    assert!(by_root_chases(&mut e, later).is_empty(), "a new copy counts again");
}

#[test]
fn head_sync_needs_the_advertised_block_on_the_selected_chain() {
    let now = Instant::now();
    let mut e = engine();
    issue_one(&mut e, 64, 0, now);
    let target = e.current_target();
    let sibling = [8; 32];
    e.on_local_status(&status_ssz(sibling, 64, (0, [0; 32])), None, 70);
    assert_eq!(e.advance(), None);
    assert_eq!(e.current_target(), target);
    assert!(!e.take_just_synced());
    assert_eq!(by_root_chases(&mut e, now), [HEAD_ROOT]);
    assert!(by_root_chases(&mut e, now).is_empty(), "retry backoff");

    e.on_block_received(64, HEAD_ROOT, BlockStage::AlreadyKnown);
    e.on_sync_need(SyncNeed::block_arrived(HEAD_ROOT, 64), now);
    assert!(by_root_chases(&mut e, now + Duration::from_secs(1)).is_empty());
    let descendant = status_ssz([9; 32], 70, (0, [0; 32]));
    let proof = SyncAncestor { target_slot: 64, block_slot: 64, block_root: HEAD_ROOT };
    for wrong in [
        None,
        Some(SyncAncestor { block_root: sibling, ..proof }),
        Some(SyncAncestor { target_slot: 65, ..proof }),
        Some(SyncAncestor { block_slot: 63, ..proof }),
    ] {
        e.on_local_status(&descendant, wrong, 70);
        assert_eq!(e.advance(), None);
        assert_eq!(e.current_target(), target);
    }
    e.on_local_status(&descendant, Some(proof), 70);
    e.on_reorg(64);
    assert_eq!(e.advance(), None, "the previous branch's proof no longer applies");
    e.on_local_status(&descendant, Some(proof), 70);
    assert_eq!(e.advance(), Some(SyncUpdate::Following));
    assert_eq!(tail(&e), 70);
    assert!(e.take_just_synced());
}

#[test]
fn checkpoint_requires_its_root_and_allows_a_skipped_boundary() {
    let now = Instant::now();
    let mut e = engine();
    let slot = 3 * SLOTS_PER_EPOCH;
    peer_finalized(&mut e, PEER, (HEAD_ROOT, 200), 3);
    local_status(&mut e, 0, 200);
    let target = SyncUpdate::SyncingFinalized { target_epoch: 3, target_root: [5; 32] };
    assert_eq!(e.advance(), Some(target));
    local_status(&mut e, slot, 200);
    assert_eq!(e.advance(), None);
    assert_eq!(by_root_chases(&mut e, now), [[5; 32]]);
    let later = status_ssz([6; 32], slot + 2, (0, [0; 32]));
    let mut proof = SyncAncestor { target_slot: slot, block_slot: slot - 1, block_root: [4; 32] };
    e.on_local_status(&later, Some(proof), 200);
    assert_eq!(e.advance(), None);
    assert_eq!(e.current_target(), Some(target));
    proof.block_root = [5; 32];
    e.on_local_status(&later, Some(proof), 200);
    assert_eq!(e.advance(), Some(SyncUpdate::SyncingHead { head_slot: 200, head_root: HEAD_ROOT }));
    assert!(by_root_chases(&mut e, now + Duration::from_secs(1)).is_empty());
}

#[test]
fn checkpoint_selection_checks_the_root_at_equal_height() {
    let mut e = engine();
    let slot = 3 * SLOTS_PER_EPOCH;
    peer_finalized(&mut e, PEER, ([5; 32], slot), 3);
    local_status(&mut e, slot, 200);
    assert_eq!(
        e.advance(),
        Some(SyncUpdate::SyncingFinalized { target_epoch: 3, target_root: [5; 32] })
    );
    e.on_local_status(&status_ssz([5; 32], slot, (0, [0; 32])), None, 200);
    assert_eq!(e.advance(), Some(SyncUpdate::Following));
}

#[test]
fn same_slot_competing_head_is_fetched_by_root_without_a_range() {
    let now = Instant::now();
    let mut e = engine();
    peer_status(&mut e, PEER, HEAD_ROOT, 100);
    e.on_local_status(&status_ssz([2; 32], 100, (0, [0; 32])), None, 100);
    assert_eq!(e.advance(), Some(SyncUpdate::SyncingHead { head_slot: 100, head_root: HEAD_ROOT }));
    let issued = actions(&mut e, now, true);
    assert_eq!(roots(&issued, DataKind::Block), [HEAD_ROOT]);
    assert!(ranges(&issued, DataKind::Block).is_empty());
    local_status(&mut e, 100, 100);
    assert_eq!(e.advance(), Some(SyncUpdate::Following));
    assert!(by_root_chases(&mut e, now + Duration::from_secs(1)).is_empty());
}

#[test]
fn unavailable_competing_head_stalls_until_the_chain_changes() {
    let now = Instant::now();
    let mut e = engine();
    peer_status(&mut e, PEER, HEAD_ROOT, 100);
    let sibling = status_ssz([2; 32], 100, (0, [0; 32]));
    e.on_local_status(&sibling, None, 100);
    advance(&mut e);
    actions(&mut e, now, true);
    actions(&mut e, now + CHAIN_UNAVAILABLE_TIMEOUT, true);
    assert_eq!(e.advance(), Some(SyncUpdate::Stalled));
    e.on_local_status(&sibling, None, 101);
    assert_eq!(e.advance(), None);
    assert!(!e.take_just_synced());
    local_status(&mut e, 100, 101);
    assert_eq!(e.advance(), Some(SyncUpdate::Following));
}

#[test]
fn a_sibling_claim_cannot_stop_gossip_while_following() {
    let mut e = following_at(100, 100);
    peer_status(&mut e, PEER, [8; 32], 100);
    assert_eq!(e.advance(), None);
    assert_eq!(e.current_target(), Some(SyncUpdate::Following));
}

#[test]
fn replacing_an_unreached_target_does_not_require_a_second_lag_threshold() {
    let mut e = engine();
    issue_one(&mut e, 100, 0, Instant::now());
    e.on_local_status(&status_ssz([2; 32], 100, (0, [0; 32])), None, 101);
    peer_status(&mut e, PEER, [8; 32], 101);
    assert_eq!(e.advance(), Some(SyncUpdate::SyncingHead { head_slot: 101, head_root: [8; 32] }));
}

#[test]
fn a_target_chase_does_not_own_an_independent_parent_need() {
    let now = Instant::now();
    let mut e = engine();
    issue_one(&mut e, 64, 0, now);
    e.on_local_status(&status_ssz([8; 32], 64, (0, [0; 32])), None, 200);
    advance(&mut e);
    assert_eq!(by_root_chases(&mut e, now), [HEAD_ROOT]);
    e.on_sync_need(
        SyncNeed::Dependency { root: HEAD_ROOT, slot: Some(65), kind: DataKind::Block },
        now,
    );
    peer_status(&mut e, PEER, [3; 32], 200);
    advance(&mut e);
    assert_eq!(by_root_chases(&mut e, now + Duration::from_secs(1)), [HEAD_ROOT]);
    e.on_sync_need(
        SyncNeed::Dependency { root: HEAD_ROOT, slot: None, kind: DataKind::Block },
        now,
    );
    assert!(by_root_chases(&mut e, now + Duration::from_secs(2)).is_empty());
}

/// A node restarted at the tip concludes `Following` straight out of
/// `Idle`. Publishing nothing there leaves every tile that gates on the
/// target — gossip, backfill — waiting forever on a target that is already
/// correct.
#[test]
fn entering_following_from_idle_publishes_the_target() {
    let mut e = engine();
    peer_status(&mut e, PEER, HEAD_ROOT, 100);
    local_status(&mut e, 100, 100);
    assert_eq!(e.advance(), Some(SyncUpdate::Following), "the conclusion is published");

    local_status(&mut e, 100, 101);
    assert_eq!(e.advance(), None, "and not republished");
}

#[test]
fn cold_start_stays_idle_until_a_peer_has_spoken() {
    let mut e = engine();
    local_status(&mut e, 0, 1000);
    let emitted = e.advance();
    assert_eq!(emitted, None, "Following suppressed with nothing to compare against");
    assert!(matches!(e.phase, Phase::Idle), "no peer heard from: still Idle");
}

/// Slots go unproposed, so a wall-clock gap is not evidence of anything.
/// Gating cold start on one stranded us in `Idle` on a quiet chain.
#[test]
fn quiet_chain_is_caught_up_not_behind() {
    let mut e = engine();
    peer_status(&mut e, PEER, HEAD_ROOT, 100);
    local_status(&mut e, 100, 1000);
    advance(&mut e);
    assert_eq!(
        e.current_target(),
        Some(SyncUpdate::Following),
        "level with the only peer that told us anything"
    );
}

/// Withdraw Following after the last peer disconnects and the block gap reaches
/// the threshold.
fn stalled_engine() -> SyncEngine {
    let mut e = engine();
    peer_status(&mut e, PEER, HEAD_ROOT, 100);
    local_status(&mut e, 100, 100);
    assert_eq!(e.advance(), Some(SyncUpdate::Following));
    assert!(e.take_just_synced(), "consume the initial Following transition");

    e.on_peer_disconnected(PEER);
    local_status(&mut e, 100, 100 + head_lag());
    assert_eq!(e.advance(), Some(SyncUpdate::Stalled));
    e
}

/// A block gap marks the node as not synced when no peer claims a head within
/// the lag.
#[test]
fn block_gap_with_no_level_peer_withdraws_following() {
    let mut e = engine();
    peer_status(&mut e, PEER, HEAD_ROOT, 100);
    e.on_peer_disconnected(PeerConnectionId::new(PEER.index(), PEER.generation() - 1));
    local_status(&mut e, 100, 100);
    assert_eq!(e.advance(), Some(SyncUpdate::Following));

    e.on_peer_disconnected(PEER);
    local_status(&mut e, 100, 100 + head_lag());
    assert_eq!(e.advance(), Some(SyncUpdate::Stalled), "no longer synced");
    assert!(!e.phase.is_following());

    local_status(&mut e, 100, 100 + head_lag() + 1);
    assert_eq!(e.advance(), None, "the withdrawal is published once");

    peer_status(&mut e, PEER, [9; 32], 100 - head_lag() - 1);
    assert_eq!(e.advance(), None, "a peer beyond the lag does not restore Following");
    assert_ne!(e.current_target(), Some(SyncUpdate::Following));
}

/// A cached peer claim within the lag preserves Following despite unknown block
/// coverage.
#[test]
fn level_peer_keeps_following_through_a_block_gap() {
    let mut e = engine();
    peer_status(&mut e, PEER, HEAD_ROOT, 100 - head_lag());
    local_status(&mut e, 100, 100);
    assert_eq!(e.advance(), Some(SyncUpdate::Following));

    local_status(&mut e, 100, 100 + 4 * head_lag());
    assert_eq!(e.advance(), None, "still following");
    assert_eq!(e.current_target(), Some(SyncUpdate::Following));
}

/// Losing all peers preserves Following while the block gap remains below the
/// threshold.
#[test]
fn peerless_node_follows_until_the_gap_forms() {
    let mut e = engine();
    peer_status(&mut e, PEER, HEAD_ROOT, 100);
    local_status(&mut e, 100, 100);
    assert_eq!(e.advance(), Some(SyncUpdate::Following));

    e.on_peer_disconnected(PEER);
    local_status(&mut e, 100, 100 + head_lag() - 1);
    assert_eq!(e.advance(), None, "one slot short of the lag");
    assert_eq!(e.current_target(), Some(SyncUpdate::Following));
}

/// A peer claim within the lag restores Following and requests a fresh status
/// fan-out.
#[test]
fn level_peer_status_ends_a_stall() {
    let mut e = stalled_engine();
    peer_status(&mut e, PEER, HEAD_ROOT, 100 - head_lag());
    assert_eq!(e.advance(), Some(SyncUpdate::Following));
    assert!(e.take_just_synced());
}

/// Imported block coverage can restore Following before any peer status
/// arrives.
#[test]
fn coverage_without_peers_ends_a_stall() {
    let mut e = stalled_engine();
    block_at(&mut e, 100 + head_lag(), Some(100));
    local_status(&mut e, 100 + head_lag(), 100 + head_lag());
    assert_eq!(e.advance(), Some(SyncUpdate::Following));
    assert!(e.take_just_synced());
}

/// An unavailable chain ahead of our head withdraws Following without selecting
/// a sync target.
#[test]
fn unavailable_chain_ahead_withdraws_following() {
    let mut e = engine();
    peer_status(&mut e, PEER, HEAD_ROOT, 100);
    local_status(&mut e, 100, 100);
    assert_eq!(e.advance(), Some(SyncUpdate::Following));

    let ahead = [8; 32];
    e.ctx.peers.mark_unavailable(ahead);
    e.set_clock_slot(100 + 2 * head_lag());
    peer_status(&mut e, PEER, ahead, 100 + 2 * head_lag());
    assert_eq!(e.advance(), Some(SyncUpdate::Stalled));
    assert_eq!(e.current_target(), Some(SyncUpdate::Stalled));
}

#[test]
fn peer_ahead_of_a_stalled_node_is_chased() {
    let mut e = stalled_engine();
    let peer_head = 100 + head_lag();
    peer_status(&mut e, PEER, HEAD_ROOT, peer_head);
    assert_eq!(
        e.advance(),
        Some(SyncUpdate::SyncingHead { head_root: HEAD_ROOT, head_slot: peer_head })
    );
}

#[test]
fn unselectable_chains_with_peers_ahead_enter_stalled() {
    let mut e = engine();
    peer_status(&mut e, PEER, HEAD_ROOT, 20_000);
    local_status(&mut e, 0, 20_000);
    advance(&mut e);
    assert!(matches!(e.current_target(), Some(SyncUpdate::SyncingHead { .. })));

    e.ctx.peers.mark_unavailable(HEAD_ROOT);
    e.mark_dirty();
    assert_eq!(e.advance(), Some(SyncUpdate::Stalled));
    assert_eq!(e.current_target(), Some(SyncUpdate::Stalled));
}

#[test]
fn lost_sync_peer_stalls_until_block_coverage_recovers() {
    let mut e = engine();
    peer_status(&mut e, PEER, HEAD_ROOT, 200);
    local_status(&mut e, 100, 200);
    assert_eq!(e.advance(), Some(SyncUpdate::SyncingHead { head_root: HEAD_ROOT, head_slot: 200 }));

    e.on_peer_disconnected(PEER);
    assert_eq!(e.advance(), Some(SyncUpdate::Stalled));
    assert_eq!(e.current_target(), Some(SyncUpdate::Stalled));
    assert!(e.fell_behind());

    local_status(&mut e, 100, 200);
    assert_eq!(e.advance(), None, "an unchanged stall is not republished");

    block_at(&mut e, 200, Some(100));
    local_status(&mut e, 200, 200);
    assert_eq!(e.advance(), Some(SyncUpdate::Following));
    assert!(e.take_just_synced());
}

#[test]
fn replay_completion_allows_following_or_stalled() {
    for (peer_head, expected) in
        [(100, SyncUpdate::Following), (100 - head_lag() - 1, SyncUpdate::Stalled)]
    {
        let mut e = engine_awaiting_replay();
        peer_status(&mut e, PEER, HEAD_ROOT, peer_head);
        local_status(&mut e, 100, 100 + head_lag());
        assert_eq!(e.advance(), None, "replay still pending");
        assert_eq!(e.current_target(), None);

        e.on_replay_complete();
        assert_eq!(e.advance(), Some(expected));
        assert_eq!(e.current_target(), Some(expected));
    }
}

#[test]
fn lost_sync_peer_during_replay_stalls_after_replay_completes() {
    let mut e = engine_awaiting_replay();
    peer_status(&mut e, PEER, HEAD_ROOT, 200);
    local_status(&mut e, 100, 200);
    assert_eq!(e.advance(), Some(SyncUpdate::SyncingHead { head_root: HEAD_ROOT, head_slot: 200 }));

    e.on_peer_disconnected(PEER);
    assert_eq!(e.advance(), None, "live processing must wait for replay");

    e.on_replay_complete();
    assert_eq!(e.advance(), Some(SyncUpdate::Stalled));
    assert_eq!(e.current_target(), Some(SyncUpdate::Stalled));
}

#[test]
fn tail_advances_only_on_coverage() {
    let now = Instant::now();
    let mut e = engine();
    let (_rid, start, _count) = issue_one(&mut e, 200, 0, now);
    assert_eq!(start, 1);
    assert_eq!(tail(&e), 0, "nothing covered yet");

    // Block alone is not enough — its data is still outstanding.
    block_at(&mut e, 1, Some(0));
    drive(&mut e, now);
    assert_eq!(tail(&e), 0, "block without its data does not retire the slot");

    columns_covered(&mut e, 1, [1; 32]);
    drive(&mut e, now);
    assert_eq!(tail(&e), 1, "covered slot retires");
}

/// Coverage is what this node is owed, not what the chain holds. A node
/// custodying nothing is never told a slot's columns are available, so
/// requiring them would stall the tail on the first block carrying blobs —
/// and nothing would ever be asked for, since issuance skips columns too.
#[test]
fn no_custody_owes_no_columns() {
    let now = Instant::now();
    let mut e = gloas_engine(0, SpecConfig::mainnet().gloas_fork_epoch);
    issue_one(&mut e, 200, 0, now);

    block_at(&mut e, 1, Some(0));
    let issued = drive_all(&mut e, now);
    assert_eq!(tail(&e), 1, "the block alone satisfies the slot");
    assert!(issued.columns.is_none(), "and nothing was asked for");
}

#[test]
fn no_live_block_can_write_off_the_gap_below_it() {
    for source in [BlockSource::Rpc, BlockSource::Gossip, BlockSource::LocalGossip] {
        for stage in [
            BlockStage::AwaitParent,
            BlockStage::AwaitData,
            BlockStage::Applied,
            BlockStage::AlreadyKnown,
        ] {
            let now = Instant::now();
            let mut e = engine();
            let (rid, ..) = issue_one(&mut e, 200, 0, now);
            e.on_beacon_state_event(&BeaconStateEvent::BlockReceived {
                slot: 10,
                block_root: [3; 32],
                stage,
                source,
                parent_root: [0; 32],
                parent_slot: Some(0),
                parent_empty: false,
            });
            e.on_terminator(rid, PEER, false, now);
            let (_, start, count) = drive(&mut e, now).unwrap();
            assert_eq!((start, count), (1, 9), "{source:?} {stage:?}");
            assert_eq!(tail(&e), 0);
            assert_eq!(e.window.coverage(1), Coverage::default());
        }
    }
}

fn gap(e: &mut SyncEngine, parent_slot: u64, child_slot: u64) {
    e.on_beacon_state_event(&BeaconStateEvent::SyncGap {
        parent_slot,
        child_slot,
        child_root: [child_slot as u8; 32],
    });
}

fn linked_block(
    e: &mut SyncEngine,
    slot: u64,
    root: u8,
    parent: u8,
    stage: BlockStage,
) -> Vec<PeerConnectionId> {
    e.on_beacon_state_event(&BeaconStateEvent::BlockReceived {
        slot,
        block_root: [root; 32],
        parent_root: [parent; 32],
        stage,
        source: BlockSource::Rpc,
        parent_slot: None,
        parent_empty: false,
    });
    std::mem::take(&mut e.ctx.peers.omissions)
}

#[test]
fn empty_replies_cost_only_the_connection_whose_chain_contains_the_block() {
    let now = Instant::now();
    let mut e = engine();
    let (id, ..) = issue_one(&mut e, 100, 0, now);
    peer_status(&mut e, PEER, HEAD_ROOT, 100); // an unchanged status during the request
    e.on_terminator(id, PEER, true, now);
    peer_status(&mut e, WITNESS, [8; 32], 100);
    assert_eq!(drive(&mut e, now).unwrap().0, id);
    e.on_terminator(id, WITNESS, true, now);
    assert!(linked_block(&mut e, 1, 1, 0, BlockStage::Applied).is_empty());
    assert!(linked_block(&mut e, 70, 2, 1, BlockStage::Applied).is_empty());
    assert!(linked_block(&mut e, 1, 1, 0, BlockStage::AlreadyKnown).is_empty());
    assert!(linked_block(&mut e, 100, 8, 0, BlockStage::Applied).is_empty(), "a different fork");
    assert!(linked_block(&mut e, 100, 7, 2, BlockStage::AwaitData).is_empty());
    assert_eq!(linked_block(&mut e, 100, 7, 2, BlockStage::Applied), [PEER]);
    assert!(linked_block(&mut e, 100, 7, 2, BlockStage::AlreadyKnown).is_empty());
}

#[test]
fn proof_can_arrive_before_the_empty_reply_finishes() {
    for early_head in [false, true] {
        let now = Instant::now();
        let mut e = engine();
        let (id, ..) = issue_one(&mut e, 100, 0, now);
        peer_status(&mut e, WITNESS, [8; 32], 100);
        e.on_terminator(id, PEER, true, now);
        assert_eq!(drive(&mut e, now).unwrap().0, id);
        assert!(linked_block(&mut e, 5, 5, 0, BlockStage::Applied).is_empty());
        if early_head {
            assert!(linked_block(&mut e, 100, 8, 5, BlockStage::Applied).is_empty());
        }
        e.on_terminator(id, WITNESS, true, now);
        if early_head {
            let charged: Vec<_> = actions(&mut e, now, true)
                .into_iter()
                .filter_map(|a| match a {
                    SyncAction::OmittedBlock(peer) => Some(peer),
                    _ => None,
                })
                .collect();
            assert_eq!(charged, [WITNESS]);
        } else {
            assert_eq!(linked_block(&mut e, 100, 8, 5, BlockStage::Applied), [WITNESS]);
        }
        assert!(linked_block(&mut e, 100, 8, 5, BlockStage::AlreadyKnown).is_empty());
    }
}

#[test]
fn a_finalized_anchor_can_lie_before_its_boundary() {
    let now = Instant::now();
    let mut e = engine();
    peer_finalized(&mut e, PEER, (HEAD_ROOT, 200), 2);
    local_status(&mut e, 0, 200);
    advance(&mut e);
    let (id, ..) = drive(&mut e, now).unwrap();
    e.on_terminator(id, PEER, true, now);
    assert_eq!(linked_block(&mut e, 63, 5, 0, BlockStage::Applied), [PEER]);
}

#[test]
fn stale_or_incomplete_evidence_never_costs_a_peer() {
    for scenario in
        ["new head", "in flight", "disconnect", "reorg", "retarget", "error", "chunk", "parked"]
    {
        let now = Instant::now();
        let mut e = engine();
        let (id, ..) = issue_one(&mut e, 100, 0, now);
        if scenario == "chunk" {
            e.on_chunk_received(id);
        }
        if scenario == "in flight" {
            peer_status(&mut e, PEER, [8; 32], 100);
        }
        e.on_terminator(id, PEER, scenario != "error", now);
        let stage =
            if scenario == "parked" { BlockStage::AwaitParent } else { BlockStage::Applied };
        assert!(linked_block(&mut e, 1, 1, 0, stage).is_empty());
        match scenario {
            "new head" => peer_status(&mut e, PEER, [8; 32], 100),
            "disconnect" => e.on_peer_disconnected(PEER),
            "reorg" => e.on_reorg(0),
            "retarget" => e.enter_phase_for(Some(SyncUpdate::SyncingHead {
                head_root: [9; 32],
                head_slot: 101,
            })),
            _ => {}
        }
        let root = if scenario == "in flight" { 8 } else { 7 };
        assert!(linked_block(&mut e, 100, root, 1, BlockStage::Applied).is_empty(), "{scenario}");
    }
}

#[test]
fn gaps_outside_the_ring_wait_for_the_parent_and_survive_a_batch_jump() {
    let now = Instant::now();
    let mut e = gloas_engine(CUSTODY, u64::MAX);
    issue_one(&mut e, 1024, 0, now);
    block_at(&mut e, 1, Some(0));
    gap(&mut e, 200, 204);
    gap(&mut e, 1, 200);
    gap(&mut e, 1, 200);
    drive(&mut e, now);
    assert_eq!(tail(&e), 0);
    columns_covered(&mut e, 1, [1; 32]);
    drive(&mut e, now);
    assert_eq!(tail(&e), 199);
    block_at(&mut e, 200, Some(1));
    columns_covered(&mut e, 200, [200; 32]);
    drive(&mut e, now);
    assert_eq!(tail(&e), 203);
    e.on_reorg(1);
    assert_eq!(drive(&mut e, now).unwrap().1, 2);
    assert_eq!(tail(&e), 1);
}

#[test]
fn a_selected_link_cancels_a_retry_before_it_goes_on_the_wire() {
    let now = Instant::now();
    let mut e = engine();
    let (id, ..) = issue_one(&mut e, 200, 0, now);
    e.on_terminator(id, PEER, true, now);
    gap(&mut e, 0, BATCH + 1);
    let issued = ranges(&actions(&mut e, now, true), DataKind::Block);
    assert_eq!(issued.len(), 1);
    assert_eq!(issued[0].1, BATCH + 1);
    assert_eq!(tail(&e), BATCH);
}

#[test]
fn reselected_child_needs_its_own_block_and_data_in_either_order() {
    for child in [5, 200] {
        for data_first in [false, true] {
            let now = Instant::now();
            let mut e = gloas_engine(CUSTODY, 0);
            issue_one(&mut e, 512, 0, now);
            let root = [child as u8; 32];
            if data_first {
                columns_covered(&mut e, child, [9; 32]);
                e.on_envelope_covered(child, [9; 32]);
            }
            gap(&mut e, 0, child);
            drive(&mut e, now);
            assert_eq!(tail(&e), child - 1);
            linked_block(&mut e, child, 9, 0, BlockStage::Applied);
            columns_covered(&mut e, child, [9; 32]);
            e.on_envelope_covered(child, [9; 32]);
            drive(&mut e, now);
            assert_eq!(e.window.coverage(child), Coverage::default());
            block_at(&mut e, child, Some(0));
            linked_block(&mut e, child, 9, 0, BlockStage::AlreadyKnown);
            columns_covered(&mut e, child, [9; 32]);
            e.on_envelope_covered(child, [9; 32]);
            drive(&mut e, now);
            assert_eq!(tail(&e), child - 1);
            assert_eq!(e.window.seen_blocks(child).root, root);
            columns_covered(&mut e, child, root);
            drive(&mut e, now);
            assert_eq!(tail(&e), child - 1);
            e.on_envelope_covered(child, root);
            drive(&mut e, now);
            assert_eq!(tail(&e), child);
        }
    }
}

#[test]
fn a_replayed_link_resolves_a_gap_far_behind_the_selected_head() {
    let now = Instant::now();
    let mut e = engine();
    issue_one(&mut e, 500, 70, now);
    local_status(&mut e, 200, 500);
    gap(&mut e, 70, 72);
    e.enter_phase_for(Some(SyncUpdate::SyncingHead { head_root: [9; 32], head_slot: 510 }));
    assert_eq!(tail(&e), 70);
    gap(&mut e, 70, 72);
    let (_, first, _) = drive(&mut e, now).unwrap();
    assert_eq!((tail(&e), first), (71, 72));
}

#[test]
fn selected_links_settle_multiple_skips_without_another_request() {
    let now = Instant::now();
    let mut e = engine();
    let (rid, ..) = issue_one(&mut e, 200, 0, now);
    served(&mut e, rid, 5, Some(0));
    served(&mut e, rid, 7, Some(5));
    e.on_terminator(rid, PEER, true, now);
    gap(&mut e, 0, 5);
    gap(&mut e, 5, 7);
    let (_, start, _) = drive(&mut e, now).unwrap();
    assert_eq!((tail(&e), start), (7, 8));

    e.on_reorg(5);
    let (_, start, _) = drive(&mut e, now).unwrap();
    assert_eq!((tail(&e), start), (5, 6));
}

#[test]
fn a_selected_gap_cannot_retire_an_unfinished_parent_or_its_child() {
    let now = Instant::now();
    let mut e = gloas_engine(CUSTODY, 0);
    issue_one(&mut e, 200, 0, now);
    block_at(&mut e, 1, Some(0));
    block_at(&mut e, 5, Some(1));
    parked_at(&mut e, 2, Some(1));
    gap(&mut e, 1, 5);
    parked_at(&mut e, 3, Some(1));
    drive(&mut e, now);
    assert_eq!(tail(&e), 0);
    covered(&mut e, 1, Some(0));
    drive(&mut e, now);
    assert_eq!(tail(&e), 4);
    columns_covered(&mut e, 5, [5; 32]);
    drive(&mut e, now);
    assert_eq!(tail(&e), 4);
    e.on_envelope_covered(5, [5; 32]);
    drive(&mut e, now);
    assert_eq!(tail(&e), 5);
}

#[test]
fn one_peer_can_supply_a_nearby_target_without_proving_a_gap_empty() {
    for target_slot in [64, 200] {
        let now = Instant::now();
        let mut e = engine();
        let (rid, ..) = issue_one(&mut e, target_slot, 0, now);
        served(&mut e, rid, 5, Some(0));
        e.on_terminator(rid, PEER, true, now);
        let (gap, start, count) = drive(&mut e, now).unwrap();
        assert_eq!((start, count), (1, 4));
        e.on_terminator(gap, PEER, true, now);
        let chases = roots(&actions(&mut e, now, false), DataKind::Block);
        if target_slot <= e.window.ceiling() {
            assert_eq!(chases, [HEAD_ROOT]);
            local_status(&mut e, target_slot, target_slot);
            assert_eq!(e.advance(), Some(SyncUpdate::Following));
        } else {
            assert!(chases.is_empty(), "the parent chain would exceed the window");
        }
        assert_eq!(e.window.coverage(1).block, BlockState::Unknown);
    }
}

#[test]
fn empty_block_replies_leave_all_kinds_owed_and_do_not_reset_the_stall() {
    let now = Instant::now();
    let mut e = gloas_engine(CUSTODY, 0);
    let (rid, start, count) = issue_one(&mut e, 200, 0, now);
    assert_eq!((start, count), (1, BATCH));
    silent(&mut e, rid, 200, now);
    let (probe, start, count) = drive(&mut e, now).expect("search for a child");
    assert_eq!((start, count), (BATCH + 1, BATCH / 2));
    assert_eq!(tail(&e), 0);
    for slot in 1..=BATCH {
        assert_eq!(e.window.coverage(slot), Coverage::default());
    }

    e.on_terminator(probe, PEER, true, now);
    assert!(actions(&mut e, now, true).into_iter().any(|a| matches!(a,
        SyncAction::Request { request_id, exclude: Some(PEER), .. } if request_id == probe)));
    e.on_terminator(probe, WITNESS, true, now);
    let (_, start, _) = drive(&mut e, now).expect("return to the missing batch");
    assert_eq!(start, 1);
    drive(&mut e, now + CHAIN_UNAVAILABLE_TIMEOUT);
    assert!(e.ctx.peers.is_excluded(&HEAD_ROOT));
}

#[test]
fn a_withheld_parent_can_find_its_child_past_the_column_ceiling() {
    let now = Instant::now();
    let mut e = gloas_engine(u128::MAX, 0);
    let (rid, _, ceiling) = issue_one(&mut e, 512, 0, now);
    assert!(ceiling < BATCH);
    e.on_chunk_received(rid);
    block_at(&mut e, 1, Some(0));
    e.on_terminator(rid, PEER, true, now);
    let (retry, start, count) = drive(&mut e, now).expect("short range above withheld parent");
    assert_eq!(start, 2);
    e.on_terminator(retry, PEER, true, now);
    let mut placed = Vec::new();
    e.drive_requests(now, &mut |a| {
        if matches!(a, SyncAction::Request { exclude: Some(PEER), .. }) {
            return false;
        }
        placed.push(a);
        true
    });
    let (probe, child, _) = block_range(placed).expect("look beyond the short range");
    assert_eq!(child, start + count);
    assert!(child > ceiling);
    assert_eq!(tail(&e), 0);
    e.on_chunk_received(probe);
    e.on_beacon_state_event(&BeaconStateEvent::BlockReceived {
        slot: child,
        block_root: [child as u8; 32],
        parent_root: [1; 32],
        parent_slot: Some(1),
        parent_empty: true,
        stage: BlockStage::Applied,
        source: BlockSource::Rpc,
    });
    e.on_terminator(probe, PEER, true, now);
    gap(&mut e, 1, child);
    drive(&mut e, now);
    assert_eq!(tail(&e), child - 1);
}

#[test]
fn a_distant_direct_child_can_use_the_root_quota_after_two_full_batches() {
    use silver_common::{
        StreamProtocol,
        rpc_rate_limit::{RpcRateLimit, RpcRateLimitSet},
    };
    let start = Instant::now();
    let mut now = start;
    let target = 456;
    let target_root = [target as u8; 32];
    let mut e = gloas_engine(0, u64::MAX);
    peer_status(&mut e, PEER, target_root, target);
    local_status(&mut e, 0, target);
    advance(&mut e);
    let mut quota = RpcRateLimitSet::default();
    let mut found = false;
    let mut refetched = false;
    while tail(&e) < target {
        assert!(now.duration_since(start) < CHAIN_UNAVAILABLE_TIMEOUT);
        let mut placed = Vec::new();
        e.drive_requests(now, &mut |action| {
            let SyncAction::Request { request_id, request, exclude, .. } = action else {
                return true
            };
            if exclude == Some(PEER) {
                return false;
            }
            let (protocol, count) = match request.scope {
                Scope::Range { count, .. } => (StreamProtocol::BeaconBlocksByRange, count),
                Scope::Root { .. } => (StreamProtocol::BeaconBlocksByRoot, 1),
            };
            if quota.admit_outbound(protocol, count, now) != RpcRateLimit::Allowed {
                return false;
            }
            placed.push((request_id, request.scope));
            true
        });
        for (id, scope) in placed {
            match scope {
                Scope::Range { start, count } if start <= 2 * BATCH => {
                    for slot in start..start + count {
                        served(&mut e, id, slot, Some(slot - 1));
                    }
                }
                Scope::Range { start, .. } if start == target => {
                    assert!(found);
                    served(&mut e, id, target, Some(2 * BATCH));
                    refetched = true;
                }
                Scope::Range { .. } => {}
                Scope::Root { root, slot } => {
                    assert_eq!((root, slot), (target_root, target));
                    assert_eq!(tail(&e), 2 * BATCH);
                    block_at(&mut e, target, Some(2 * BATCH));
                    gap(&mut e, 2 * BATCH, target);
                    found = true;
                }
            }
            e.on_terminator(id, PEER, true, now);
        }
        advance(&mut e);
        assert!(!e.ctx.peers.is_excluded(&target_root));
        now += awaiting_peer_backoff();
    }
    assert!(refetched);
    e.on_local_status(&status_ssz(target_root, target, (0, [0; 32])), None, target);
    assert_eq!(e.advance(), Some(SyncUpdate::Following));
}

#[test]
fn a_single_peer_can_bridge_a_skip_longer_than_the_window() {
    use silver_common::{
        StreamProtocol,
        rpc_rate_limit::{RpcRateLimit, RpcRateLimitSet},
    };

    let start = Instant::now();
    let mut now = start;
    let mut e = engine();
    peer_status(&mut e, PEER, HEAD_ROOT, 512);
    local_status(&mut e, 0, 512);
    advance(&mut e);
    let child = e.window.ceiling() + 3;
    let mut quota = RpcRateLimitSet::default();
    let mut next = 1;
    loop {
        assert!(now.duration_since(start) < CHAIN_UNAVAILABLE_TIMEOUT);
        let mut placed = None;
        e.drive_requests(now, &mut |action| {
            let SyncAction::Request { request_id, request, exclude, .. } = action else {
                return true
            };
            let Scope::Range { start, count } = request.scope else { return true };
            if request.kind != DataKind::Block {
                return true;
            }
            if exclude == Some(PEER) ||
                quota.admit_outbound(StreamProtocol::BeaconBlocksByRange, count, now) !=
                    RpcRateLimit::Allowed
            {
                return false;
            }
            assert!(placed.replace((request_id, start, count)).is_none());
            true
        });
        assert_eq!(tail(&e), 0);
        if let Some((id, first, count)) = placed {
            assert!(first == 1 || first == next);
            next = next.max(first + count);
            if (first..first + count).contains(&child) {
                e.on_chunk_received(id);
                block_at(&mut e, child, Some(0));
                e.on_terminator(id, PEER, true, now);
                break;
            }
            e.on_terminator(id, PEER, true, now);
        }
        now += awaiting_peer_backoff();
    }
    columns_covered(&mut e, child, [child as u8; 32]);
    gap(&mut e, 0, child);
    let (issued, start, _) = drive(&mut e, now).unwrap();
    assert_eq!(start, child, "re-fetch the child to recover early data reports");
    assert_eq!(tail(&e), child - 1);
    served(&mut e, issued, child, Some(0));
    drive(&mut e, now);
    assert_eq!(tail(&e), child);
}

/// Serving fewer slots than asked is legal, so a clean terminator says
/// nothing about the part the peer never reached.
#[test]
fn truncated_response_proves_nothing_past_its_last_block() {
    let now = Instant::now();
    let mut e = engine();
    let (rid, _, _) = issue_one(&mut e, 200, 0, now);

    // Peer served 1..=3 of the batch, then completed.
    for slot in 1..=3 {
        served(&mut e, rid, slot, Some(slot - 1));
    }
    e.on_terminator(rid, PEER, true, now);

    let (_, start, count) = drive(&mut e, now).expect("remainder re-requested");
    assert_eq!(tail(&e), 3, "the tail stops at the last block delivered");
    assert_eq!((start, count), (4, BATCH), "the unserved remainder is asked for again");
}

/// Gossip fills the top of the window while the middle is still being fetched,
/// so the reachable span has slots we hold at both ends. `start` already skips
/// the ones below; the range must stop below the ones above rather than pay a
/// peer to send them back.
#[test]
fn range_stops_at_the_top_of_what_is_owed() {
    let now = Instant::now();
    let mut e = engine();
    peer_status(&mut e, PEER, HEAD_ROOT, 200);
    local_status(&mut e, 0, 200);
    advance(&mut e);

    // Slots 60..=64 arrived on gossip, whole. Nothing below them has.
    for slot in 60..=64 {
        covered(&mut e, slot, None);
    }

    let (_, start, count) = drive(&mut e, now).expect("range issued");
    assert_eq!(start, 1, "from the lowest slot still owed");
    assert_eq!(count, 59, "and up to the last one, not a full batch through what we hold");
}

fn rejected_chunk(e: &mut SyncEngine, request_id: u64) {
    e.on_peer_event(
        PeerEvent::RpcMisbehaviour {
            p2p_peer: PEER,
            severity: RpcSeverity::LowTolerance,
            offence: RpcOffence::OutsideRange { request_id },
        },
        None,
    );
}

#[test]
fn rejected_chunks_are_neither_silence_nor_pending_work() {
    for backfill in [false, true] {
        for early in [false, true] {
            let now = Instant::now();
            let mut e = engine();
            let (rid, start, count) = if backfill {
                e = following_at(100, 120);
                e.on_sync_need(prefill(0, ALL, ALL), now);
                drive(&mut e, now).unwrap()
            } else {
                issue_one(&mut e, 200, 0, now)
            };
            if early {
                rejected_chunk(&mut e, rid);
            }
            e.on_chunk_received(rid);
            e.on_terminator(rid, PEER, true, now);
            if !early {
                assert!(drive(&mut e, now).is_none());
                rejected_chunk(&mut e, rid);
            }
            let (retry, again, length) = drive(&mut e, now).unwrap();
            assert_ne!(retry, rid, "the bad answer did not count as silence");
            assert_eq!((again, length), (start, count));
            e.on_chunk_received(retry);
            e.on_terminator(retry, WITNESS, true, now);
            rejected_chunk(&mut e, rid);
            assert!(drive(&mut e, now).is_none(), "a late report cannot settle a new request");
        }
    }
}

#[test]
fn rejected_chunk_does_not_release_a_valid_chunk_still_being_processed() {
    let now = Instant::now();
    let mut e = engine();
    let (rid, ..) = issue_one(&mut e, 200, 0, now);
    e.on_chunk_received(rid);
    e.on_chunk_received(rid);
    rejected_chunk(&mut e, rid);
    e.on_terminator(rid, PEER, true, now);
    assert!(drive(&mut e, now).is_none());
    covered(&mut e, 1, Some(0));
    assert_eq!(drive(&mut e, now).unwrap().1, 2);
}

/// A response ending says the peer is done, not that the tiles are. Until they
/// have reported on every chunk that arrived, the rest of the span is in their
/// hands — asking again would download it twice.
#[test]
fn delivery_the_tiles_still_hold_is_not_asked_for_again() {
    let now = Instant::now();
    let mut e = engine();
    let (rid, ..) = issue_one(&mut e, 200, 0, now);

    // Ten blocks came off the wire; beacon state has reported on three.
    for _ in 0..10 {
        e.on_chunk_received(rid);
    }
    for slot in 1..=3 {
        block_at(&mut e, slot, Some(slot - 1));
    }
    e.on_terminator(rid, PEER, true, now);

    assert!(
        drive(&mut e, now).is_none(),
        "seven chunks are still in beacon state's hands, and slot 4 may be one of them"
    );

    // It works through the rest. Nothing is outstanding now, so whatever is
    // still owed above was never served.
    for slot in 4..=10 {
        block_at(&mut e, slot, Some(slot - 1));
    }
    let (_, start, _) = drive(&mut e, now).expect("the span is accounted for, so it is asked past");
    assert_eq!(start, 11, "and only for what never arrived");
}

/// What a peer put on the wire is not evidence about the slots it covers:
/// beacon state may still be verifying those blocks, or have dropped
/// orphans it could not buffer, and either way has not reported them yet.
/// Reading the delivery as emptiness settles live slots — which then owe
/// nothing, so the tail walks over a chain that was never applied.
#[test]
fn served_slots_are_not_empty_before_beacon_state_reports_them() {
    let now = Instant::now();
    let mut e = engine();
    let (rid, ..) = issue_one(&mut e, 200, 0, now);

    // The batch arrives and the peer completes cleanly, but the only slot
    // beacon state has reported on is the bottom one, parked on its data.
    e.on_chunk_received(rid);
    parked_at(&mut e, 1, Some(0));
    e.on_terminator(rid, PEER, true, now);

    assert_eq!(tail(&e), 0, "a slot holding an unapplied block never settles");
    let (_, start, _) = drive(&mut e, now).expect("the rest of the batch is still owed");
    assert_eq!(start, 2, "slots the peer served are still owed, not written off empty");
}

#[test]
fn late_blocks_after_silence_still_count() {
    let now = Instant::now();
    let mut e = engine();
    let (rid, ..) = issue_one(&mut e, 200, 0, now);
    silent(&mut e, rid, 200, now);
    drive(&mut e, now);
    parked_at(&mut e, 3, Some(2));
    drive(&mut e, now);
    assert_eq!(tail(&e), 0);
    assert_eq!(e.window.coverage(3).block, BlockState::Parked);
    for slot in 1..=3 {
        covered(&mut e, slot, Some(slot - 1));
    }
    drive(&mut e, now);
    assert_eq!(tail(&e), 3);
}

/// A retarget invalidates the whole window above the imported head: coverage
/// is keyed by slot, and a slot says nothing about which branch filled it. That
/// is safe because the slot is asked for again, and a tile handed an object it
/// already holds announces it a second time.
#[test]
fn retarget_drops_the_window_and_re_asks_for_what_it_held() {
    let now = Instant::now();
    let mut e = engine();
    let (rid, ..) = issue_one(&mut e, 200, 0, now);

    // Slot 1 has columns but still needs its block.
    columns_covered(&mut e, 1, [1; 32]);
    e.on_terminator(rid, PEER, true, now);
    assert!(e.window.coverage(1).columns_covered);

    // Selection moves to another chain.
    e.set_clock_slot(220);
    peer_status(&mut e, PEER, [9; 32], 220);
    advance(&mut e);
    assert!(
        matches!(e.current_target(), Some(SyncUpdate::SyncingHead { head_root, .. }) if head_root == [9; 32]),
        "the test needs a real retarget: {:?}",
        e.current_target()
    );
    assert_eq!(
        e.window.coverage(1),
        Coverage::default(),
        "nothing above the imported head is carried over"
    );

    let issued = actions(&mut e, now, true);
    assert_eq!(
        ranges(&issued, DataKind::Columns).first().map(|&(_, start, _)| start),
        Some(1),
        "the slot is owed again"
    );
    columns_covered(&mut e, 1, [1; 32]);
    assert!(e.window.coverage(1).columns_covered, "and the re-delivery restores it");
}

/// Reaching a finalized checkpoint is not what usually ends a chase — being
/// abandoned is. Selection then picks the best head among peers, which is
/// backed by whoever is loudest and need not descend from the checkpoint we
/// gave up on, so its coverage cannot be carried into the new chase.
#[test]
fn chain_abandoned_for_a_head_target_does_not_carry_its_coverage() {
    let t0 = Instant::now();
    let mut e = engine();
    peer_finalized(&mut e, PEER, (HEAD_ROOT, 200), 3);
    local_status(&mut e, 0, 200);
    advance(&mut e);
    assert!(
        matches!(e.current_target(), Some(SyncUpdate::SyncingFinalized { .. })),
        "the chase being abandoned has to be a checkpoint one"
    );

    // Slot 1 goes unserved and holds the tail; slot 5's columns did arrive.
    drive(&mut e, t0).expect("range issued");
    columns_covered(&mut e, 5, [5; 32]);

    let mut now = t0;
    while now.saturating_duration_since(t0) < CHAIN_UNAVAILABLE_TIMEOUT {
        now += Duration::from_secs(1);
        actions(&mut e, now, true);
    }
    assert_eq!(tail(&e), 0, "the slot was never skipped");

    // A peer on some other chain is all that is left to chase.
    e.set_clock_slot(220);
    peer_status(&mut e, PeerConnectionId::new(2, 1), [9; 32], 220);
    advance(&mut e);
    assert!(
        matches!(e.current_target(), Some(SyncUpdate::SyncingHead { head_root, .. }) if head_root == [9; 32]),
        "the test needs the abandoned checkpoint replaced by a head: {:?}",
        e.current_target()
    );
    assert_eq!(
        e.window.coverage(5),
        Coverage::default(),
        "the abandoned chain's coverage went with it"
    );
}

/// Only a peer claiming the whole span can prompt a search for a child.
#[test]
fn peer_that_does_not_claim_the_range_proves_nothing_by_silence() {
    let now = Instant::now();
    const SHORT_PEER: PeerConnectionId = PeerConnectionId::new(2, 1);
    let mut e = engine();
    let (rid, _, count) = issue_one(&mut e, 200, 0, now);

    // A peer whose head sits below the range completes with nothing.
    peer_status(&mut e, SHORT_PEER, [8; 32], count / 2);
    e.on_terminator(rid, SHORT_PEER, true, now);
    let (rid, ..) = drive(&mut e, now).expect("range re-asked, not written off");
    assert_eq!(tail(&e), 0, "silence from a peer without the range is not emptiness");

    // Even an eligible answer can only start a search.
    silent(&mut e, rid, 200, now);
    drive(&mut e, now);
    assert_eq!(tail(&e), 0);
}

/// A peer whose history starts above the range answers a request for it
/// exactly as a peer holding an empty range does: cleanly, with nothing.
/// Its head says it is far ahead, so only the history claim tells them
/// apart.
#[test]
fn peer_that_pruned_the_range_proves_nothing_by_silence() {
    let now = Instant::now();
    const PRUNED_PEER: PeerConnectionId = PeerConnectionId::new(2, 1);
    let mut e = engine();
    let (rid, _, count) = issue_one(&mut e, 200, 0, now);

    let mut ssz = status_ssz(HEAD_ROOT, 200, (0, [0; 32]));
    ssz[84..92].copy_from_slice(&(count / 2).to_le_bytes());
    e.on_peer_status(PRUNED_PEER, &ssz);

    e.on_terminator(rid, PRUNED_PEER, true, now);
    let (rid, ..) = drive(&mut e, now).expect("range re-asked, not written off");
    assert_eq!(tail(&e), 0, "silence from a peer without the history is not emptiness");

    silent(&mut e, rid, 200, now);
    drive(&mut e, now);
    assert_eq!(tail(&e), 0);
}

#[test]
fn retry_excludes_the_silent_connection_then_searches_ahead() {
    let now = Instant::now();
    let mut e = engine();
    let (rid, _, count) = issue_one(&mut e, 200, 0, now);

    e.on_terminator(rid, PEER, true, now);
    let exclude = actions(&mut e, now, true).into_iter().find_map(|a| match a {
        SyncAction::Request { request_id, exclude, .. } if request_id == rid => Some(exclude),
        _ => None,
    });
    assert_eq!(exclude, Some(Some(PEER)), "re-offered to any peer but the silent one");
    assert_eq!(tail(&e), 0, "one peer's silence is not emptiness");

    peer_status(&mut e, WITNESS, HEAD_ROOT, 200);
    e.on_terminator(rid, WITNESS, true, now);
    let (_, start, _) = drive(&mut e, now).unwrap();
    assert_eq!(start, count + 1);
    assert_eq!(tail(&e), 0);
}

/// The peers a re-issued block range is kept away from while others can serve.
fn avoided(e: &mut SyncEngine, now: Instant) -> AvoidedPeers {
    actions(e, now, true)
        .into_iter()
        .find_map(|a| match a {
            SyncAction::Request { request, avoid, .. }
                if request.kind == DataKind::Block &&
                    matches!(request.scope, Scope::Range { .. }) =>
            {
                Some(avoid)
            }
            _ => None,
        })
        .expect("block range issued")
}

/// One block from the top of the range is an answer, but it leaves the range
/// where it was. Asking the same peer again would let it hold the tail still.
#[test]
fn peer_whose_answer_left_the_start_owed_is_avoided() {
    let now = Instant::now();
    let mut e = engine();
    let (rid, start, count) = issue_one(&mut e, 200, 0, now);

    e.on_chunk_received(rid);
    parked_at(&mut e, start + count - 1, None);
    e.on_terminator(rid, PEER, true, now);

    assert!(avoided(&mut e, now).contains(PEER));
    assert_eq!(tail(&e), 0);
}

#[test]
fn peer_whose_answer_covered_the_start_is_asked_again() {
    let now = Instant::now();
    let mut e = engine();
    let (rid, start, _) = issue_one(&mut e, 200, 0, now);

    served(&mut e, rid, start, Some(0));
    e.on_terminator(rid, PEER, true, now);

    assert!(!avoided(&mut e, now).contains(PEER));
}

#[test]
fn rejection_does_not_forget_who_was_unhelpful() {
    let now = Instant::now();
    let mut e = engine();
    let (rid, start, count) = issue_one(&mut e, 200, 0, now);
    e.on_chunk_received(rid);
    parked_at(&mut e, start + count - 1, None);
    e.on_terminator(rid, PEER, true, now);

    e.on_block_rejected([9; 32]);
    assert!(avoided(&mut e, now).contains(PEER));
}

#[test]
fn peer_whose_empty_answer_proves_nothing_is_avoided() {
    let now = Instant::now();
    const SHORT_PEER: PeerConnectionId = PeerConnectionId::new(2, 1);
    let mut e = engine();
    let (rid, _, count) = issue_one(&mut e, 200, 0, now);

    peer_status(&mut e, SHORT_PEER, [8; 32], count / 2);
    e.on_terminator(rid, SHORT_PEER, true, now);

    assert!(avoided(&mut e, now).contains(SHORT_PEER));
}

/// Each rejection restarts the ranges. If it also restarted the stall, a peer
/// could hold us on a chain for as long as it has invalid blocks to serve.
#[test]
fn rejected_blocks_do_not_put_off_abandoning_the_chain() {
    let t0 = Instant::now();
    let mut e = engine();
    issue_one(&mut e, 200, 0, t0);

    let mut now = t0;
    for second in 1..CHAIN_UNAVAILABLE_TIMEOUT.as_secs() {
        now += Duration::from_secs(1);
        let not_the_head = [100 + second as u8; 32];
        e.on_block_rejected(not_the_head);
        actions(&mut e, now, true);
    }
    assert!(!e.ctx.peers.is_excluded(&HEAD_ROOT), "not yet stalled for the full timeout");

    actions(&mut e, now + Duration::from_secs(1), true);
    assert!(e.ctx.peers.is_excluded(&HEAD_ROOT), "the stall kept its age");
}

/// The slot would otherwise stay parked: ranges skip it and the tail cannot
/// pass it.
#[test]
fn rejected_block_frees_the_slots_parked_behind_it() {
    let now = Instant::now();
    let mut e = engine();
    let (rid, start, _) = issue_one(&mut e, 200, 0, now);
    e.on_chunk_received(rid);
    parked_at(&mut e, start, None);
    e.on_terminator(rid, PEER, true, now);

    e.on_block_rejected([start as u8; 32]);
    let (_, again, _) = drive(&mut e, now).expect("re-issued");
    assert_eq!(again, start, "the rejected block's slot is owed again");
}

#[test]
fn failed_second_attempt_does_not_block_the_search_for_a_child() {
    let now = Instant::now();
    const FAILING: PeerConnectionId = PeerConnectionId::new(5, 1);
    let mut e = engine();
    let (rid, _, count) = issue_one(&mut e, 200, 0, now);
    let excluded = |e: &mut SyncEngine| {
        actions(e, now, true).into_iter().find_map(|a| match a {
            SyncAction::Request { request_id, exclude, .. } if request_id == rid => exclude,
            _ => None,
        })
    };

    e.on_terminator(rid, PEER, true, now);
    assert_eq!(excluded(&mut e), Some(PEER));

    e.on_terminator(rid, FAILING, false, now);
    let (_, start, _) = drive(&mut e, now).unwrap();
    assert_eq!(start, count + 1);
    assert_eq!(tail(&e), 0);
}

/// A peer short of the range is a poor choice for the next request.
#[test]
fn peer_that_cannot_confirm_a_silence_is_avoided() {
    let now = Instant::now();
    const SHORT_PEER: PeerConnectionId = PeerConnectionId::new(2, 1);
    let mut e = engine();
    let (rid, _, count) = issue_one(&mut e, 200, 0, now);
    peer_status(&mut e, SHORT_PEER, [8; 32], count / 2);

    e.on_terminator(rid, PEER, true, now);
    e.on_terminator(rid, SHORT_PEER, true, now);

    assert!(avoided(&mut e, now).contains(SHORT_PEER));
}

/// A peer answering silently over blocks it holds skips nothing: the peer
/// asked to confirm serves them.
#[test]
fn silence_over_blocks_is_disproved_by_the_second_peer() {
    let now = Instant::now();
    let mut e = engine();
    let (rid, ..) = issue_one(&mut e, 200, 0, now);

    e.on_terminator(rid, PEER, true, now);
    peer_status(&mut e, WITNESS, HEAD_ROOT, 200);
    for slot in 1..=3 {
        served(&mut e, rid, slot, Some(slot - 1));
    }
    e.on_terminator(rid, WITNESS, true, now);

    let (_, start, _) = drive(&mut e, now).expect("remainder re-requested");
    assert_eq!(tail(&e), 3, "the tail stops at the last block delivered");
    assert_eq!(start, 4, "nothing was written off empty");
}

/// A block can land inside an in-flight range without that range's peer
/// having served it — a by-root chase answering, or a previous peer still
/// draining. Counting it as this peer's delivery would read its clean
/// terminator as proof about slots its response never contained.
#[test]
fn block_this_peer_did_not_serve_is_not_its_delivery() {
    let now = Instant::now();
    const SHORT_PEER: PeerConnectionId = PeerConnectionId::new(2, 1);
    let mut e = engine();
    let (rid, _, count) = issue_one(&mut e, 200, 0, now);

    // The range lands on a peer whose head sits below it, so its silence
    // proves nothing. Meanwhile a by-root chase answers inside the span.
    peer_status(&mut e, SHORT_PEER, [8; 32], count / 2);
    covered(&mut e, 20, Some(19));
    e.on_terminator(rid, SHORT_PEER, true, now);

    drive(&mut e, now);
    assert_eq!(tail(&e), 0, "the chased block is not evidence about slots 1..20");
}

#[test]
fn error_terminator_leaves_slots_unknown() {
    let now = Instant::now();
    let mut e = engine();
    let (rid, _start, _count) = issue_one(&mut e, 200, 0, now);

    e.on_terminator(rid, PEER, false, now);
    let reissued = drive(&mut e, now).map(|(_, start, _)| start);
    assert_eq!(tail(&e), 0, "an error proves nothing");
    assert_eq!(reissued, Some(1), "range re-derived from the tail");
}

#[test]
fn scan_skips_slots_already_known() {
    let now = Instant::now();
    let mut e = engine();
    let (rid, _, _) = issue_one(&mut e, 200, 0, now);

    // Slots 1..=3 arrived; the rest of the range did not.
    for slot in 1..=3 {
        covered(&mut e, slot, Some(slot - 1));
    }
    e.on_terminator(rid, PEER, false, now);

    let (_, start, _) = drive(&mut e, now).expect("re-issued");
    assert_eq!(start, 4, "refetch starts past what is already in hand");
}

#[test]
fn unplaced_request_re_emits_after_backoff() {
    let t0 = Instant::now();
    let mut e = engine();
    peer_status(&mut e, PEER, HEAD_ROOT, 200);
    local_status(&mut e, 0, 200);
    advance(&mut e);
    let (rid, start, count) = drive_unplaced(&mut e, t0).expect("range issued");
    assert!(drive(&mut e, t0).is_none(), "awaits peer; no re-emit before backoff");

    // The re-emit lands with a peer, so it stops re-emitting on its own.
    let later = t0 + awaiting_peer_backoff();
    assert_eq!(drive(&mut e, later), Some((rid, start, count)), "re-emits same request");
    assert!(drive(&mut e, later).is_none(), "placed; stops re-emitting");
}

/// A placed range is PM's until PM says it ended. The engine holds it
/// however long that takes and keeps no deadline beside PM's — two timers
/// on one request race, and the loser reissues into a peer the winner
/// still counts as busy.
#[test]
fn placed_range_is_held_until_pm_reports_its_end() {
    let t0 = Instant::now();
    let mut e = engine();
    let (rid, start, count) = issue_one(&mut e, 200, 0, t0);

    let mut now = t0;
    for _ in 0..8 {
        now += progress_timeout();
        assert!(drive(&mut e, now).is_none(), "PM has it; the engine does not second-guess");
    }

    // PM's terminator — a stall it swept, so nothing was proven.
    e.on_terminator(rid, PEER, false, now);
    let (rid2, start2, count2) = drive(&mut e, now).expect("re-issued once released");
    assert_ne!(rid2, rid, "a new range, not the stalled one");
    assert_eq!((start2, count2), (start, count), "same span, nothing was proven");
}

#[test]
fn unconfirmed_reports_expire_without_progress_or_finality() {
    let now = Instant::now();
    let mut e = engine();
    local_status(&mut e, 70, 70);
    let ttl = Duration::from_millis(e.ctx.spec.slot_duration_ms()) * 3;
    let hint = SyncNeed::lookup_block(HEAD_ROOT, 70);
    e.on_sync_need(hint, now);
    assert_eq!(by_root_chases(&mut e, now), [HEAD_ROOT]);
    e.on_sync_need(hint, now + ttl / 2);
    assert!(by_root_chases(&mut e, now + ttl).is_empty());
    assert_eq!(e.ctx.root_requests.outstanding().0, 0);
}

#[test]
fn before_local_status_only_the_slot_clock_can_admit_live_work() {
    let now = Instant::now();
    let mut e = engine();
    peer_status(&mut e, PEER, HEAD_ROOT, 10_000);
    e.on_sync_need(SyncNeed::missing_block(HEAD_ROOT, 10_000), now);
    assert_eq!(e.ctx.root_requests.outstanding().0, 0);
    e.set_clock_slot(70);
    let bound = 70 + e.ctx.cfg.pending.future_tolerance;
    e.on_sync_need(SyncNeed::missing_block([9; 32], bound + 1), now);
    e.on_sync_need(SyncNeed::missing_block(HEAD_ROOT, bound), now);
    assert_eq!(by_root_chases(&mut e, now), [HEAD_ROOT]);
}

#[test]
fn a_target_learned_before_local_status_waits_for_the_pending_window() {
    let mut e = engine();
    let now = Instant::now();
    peer_status(&mut e, PEER, HEAD_ROOT, 100);
    local_status(&mut e, 90, 95);
    advance(&mut e);
    parked_at(&mut e, 100, None);
    assert!(by_root_chases(&mut e, now).is_empty());
    e.set_clock_slot(100 - e.ctx.cfg.pending.future_tolerance);
    assert_eq!(by_root_chases(&mut e, now), [HEAD_ROOT]);
}

#[test]
fn future_reports_cannot_insert_or_refresh_an_earlier_repair() {
    let now = Instant::now();
    let mut e = engine();
    local_status(&mut e, 70, 70);
    e.set_clock_slot(71);
    let latest = 71 + e.ctx.cfg.pending.future_tolerance;
    let root = [9; 32];
    let kind = DataKind::Columns;
    e.on_sync_need(SyncNeed::missing_columns(root, latest, 0b10), now);
    e.on_sync_need(SyncNeed::Lookup { root, kind, slot: latest + 1, columns: 0b11 }, now);
    e.on_sync_need(SyncNeed::missing_columns(root, latest + 1, 0b01), now);
    e.on_sync_need(SyncNeed::Dependency { root, kind: DataKind::Block, slot: Some(u64::MAX) }, now);
    let (count, oldest) = e.ctx.root_requests.outstanding();
    assert_eq!(count, 1);
    assert_eq!(oldest.unwrap().wanted_at, latest);
    assert_eq!(column_mask(&actions(&mut e, now + Duration::from_secs(1), true)), Some(0b10));
    e.on_local_status(&status_ssz(HEAD_ROOT, 98, (3, [3; 32])), None, 98);
    e.on_sync_need(SyncNeed::missing_columns(root, latest, 0b11), now);
    assert_eq!(e.ctx.root_requests.outstanding().0, 0);
}

#[test]
fn column_retention_prunes_on_clock_advance_without_a_new_status() {
    let now = Instant::now();
    let mut e = engine();
    let first = 2 * SLOTS_PER_EPOCH;
    let wall = first + e.ctx.spec.min_epochs_for_data_column_sidecars_requests * SLOTS_PER_EPOCH;
    local_status(&mut e, first, wall);
    e.on_sync_need(SyncNeed::missing_columns(HEAD_ROOT, first - 1, 1), now);
    assert_eq!(e.ctx.root_requests.outstanding().0, 0);
    e.on_sync_need(SyncNeed::missing_columns(HEAD_ROOT, first, 1), now);
    assert_eq!(e.ctx.root_requests.outstanding().0, 1);
    e.set_clock_slot(wall + SLOTS_PER_EPOCH);
    assert_eq!(e.ctx.root_requests.outstanding().0, 0);
}

#[test]
fn only_a_placed_range_can_suppress_a_column_lookup() {
    let now = Instant::now();
    for placed in [false, true] {
        let mut e = engine();
        peer_status(&mut e, PEER, HEAD_ROOT, 200);
        local_status(&mut e, 0, 200);
        advance(&mut e);
        let kind = DataKind::Columns;
        let range = actions(&mut e, now, placed);
        let (_, slot, _) = ranges(&range, kind)[0];
        e.on_sync_need(SyncNeed::missing_columns(HEAD_ROOT, slot, 1), now);
        let mut requested = Vec::new();
        e.drive_requests(now + Duration::from_millis(400), &mut |action| {
            let by_root = matches!(action, SyncAction::Request {
                request: SyncRequest { scope: Scope::Root { .. }, .. },
                ..
            });
            requested.push(action);
            by_root || placed
        });
        assert_eq!(roots(&requested, kind).contains(&HEAD_ROOT), !placed);
    }
}

#[test]
fn a_parent_releases_space_for_the_next_link_and_anchor_retries_use_the_child_slot() {
    let now = Instant::now();
    let mut e = gloas_engine(0, 0);
    e.ctx.root_requests = ByRootRequests::new(1, Duration::from_secs(36));
    let anchor = [5; 32];
    e.on_local_status(&status_ssz(anchor, 96, (3, anchor)), None, 98);
    let parent = [4; 32];
    e.on_block_received(97, parent, BlockStage::AwaitParent);
    e.on_sync_need(
        SyncNeed::Dependency { root: parent, slot: Some(98), kind: DataKind::Block },
        now,
    );
    e.on_sync_need(SyncNeed::block_arrived(parent, 97), now);
    let kind = DataKind::Envelope;
    let wait = SyncNeed::Dependency { root: anchor, slot: Some(97), kind };
    e.on_sync_need(wait, now);
    assert_eq!(roots(&actions(&mut e, now, true), kind), [anchor]);
    e.on_sync_need(SyncNeed::envelope_arrived(anchor, 96), now);
    e.on_sync_need(wait, now);
    assert_eq!(roots(&actions(&mut e, now, true), kind), [anchor]);
}

#[test]
fn release_cannot_cancel_a_later_loss_or_an_independent_lookup() {
    let now = Instant::now();
    let mut e = engine();
    local_status(&mut e, 70, 70);
    let root = [9; 32];
    let dependency = |kind, slot| SyncNeed::Dependency { root, slot, kind };
    let kind = DataKind::Block;
    e.on_sync_need(dependency(kind, Some(70)), now);
    e.on_sync_need(SyncNeed::block_arrived(root, 60), now);
    e.on_sync_need(SyncNeed::missing_block(root, 60), now);
    // The window event may lag behind both reports on sync_needs.
    e.on_block_received(60, root, BlockStage::AwaitData);
    e.on_sync_need(dependency(kind, None), now);
    assert_eq!(by_root_chases(&mut e, now + Duration::from_secs(60)), [root]);
    e.on_block_received(60, root, BlockStage::Applied);
    e.on_sync_need(SyncNeed::block_arrived(root, 60), now);
    e.on_sync_need(dependency(kind, Some(70)), now);
    e.on_sync_need(dependency(kind, None), now);
    assert_eq!(e.ctx.root_requests.outstanding().0, 0, "a late dependency was also released");

    let kind = DataKind::Envelope;
    e.on_sync_need(SyncNeed::Lookup { root, slot: 65, kind, columns: 0 }, now);
    e.on_sync_need(dependency(kind, Some(70)), now);
    e.on_sync_need(dependency(kind, None), now);
    assert_eq!(roots(&actions(&mut e, now, true), kind), [root]);
    e.on_sync_need(SyncNeed::envelope_waiting(root, 60), now);
    assert_eq!(e.ctx.root_requests.outstanding().0, 0);
}

#[test]
fn unplaceable_parent_is_chased_by_root() {
    let now = Instant::now();
    let mut e = engine();
    issue_one(&mut e, 200, 0, now);

    // Beacon state parked a block it could not place — no range scan finds
    // the parent, so it reports the root and the engine chases it.
    let orphan_parent = [9u8; 32];
    e.on_sync_need(
        SyncNeed::Dependency { root: orphan_parent, slot: Some(201), kind: DataKind::Block },
        now,
    );
    assert_eq!(by_root_chases(&mut e, now), vec![orphan_parent], "parent chased by root");

    // Arrival of that very block retires the chase.
    e.on_block_received(39, orphan_parent, BlockStage::Applied);
    e.on_sync_need(SyncNeed::block_arrived(orphan_parent, 39), now);
    assert!(
        by_root_chases(&mut e, now + Duration::from_secs(1)).is_empty(),
        "arrival retires the chase"
    );
}

/// A rejected block never imports, so no chase for its root can be answered;
/// left in place the chase would re-fetch the same block every backoff.
#[test]
fn a_rejected_block_retires_every_chase_for_its_root() {
    let now = Instant::now();
    let mut e = engine();
    issue_one(&mut e, 200, 0, now);

    let root = [9u8; 32];
    e.on_sync_need(SyncNeed::missing_block(root, 201), now);
    e.on_sync_need(SyncNeed::missing_columns(root, 201, 1), now);
    assert_eq!(by_root_chases(&mut e, now), vec![root], "chased by root");

    e.on_beacon_state_event(&BeaconStateEvent::BlockRejected {
        block_root: root,
        source: BlockSource::Rpc,
    });
    e.on_sync_need(SyncNeed::missing_block(root, 201), now);
    e.on_sync_need(SyncNeed::missing_columns(root, 201, 1), now);
    let emitted = actions(&mut e, now + Duration::from_secs(5), true);
    assert!(roots(&emitted, DataKind::Block).is_empty(), "the block chase is retired");
    assert!(roots(&emitted, DataKind::Columns).is_empty(), "so is the columns chase");
}

/// The regression this whole redesign is about: a slot whose data never
/// arrives must stop the tail *there*, not reset progress and not skip it.
#[test]
fn an_unsatisfiable_slot_stalls_the_tail_without_conceding() {
    let t0 = Instant::now();
    let mut e = engine();
    issue_one(&mut e, 200, 0, t0);

    // Slots 1..=4 land fully; slot 5's block arrives but its columns never
    // do — a peer that has the block and not the data.
    for slot in 1..=4 {
        covered(&mut e, slot, Some(slot - 1));
    }
    block_at(&mut e, 5, Some(4));
    drive(&mut e, t0);
    assert_eq!(tail(&e), 4, "the tail stops below the unsatisfied slot");

    // Nothing arriving must not move it, in either direction — and the
    // stall escalates once for the slot rather than every loop.
    let mut now = t0;
    let mut discoveries = 0;
    while now.saturating_duration_since(t0) < TAIL_UNAVAILABLE_TIMEOUT * 2 {
        now += Duration::from_secs(1);
        discoveries += actions(&mut e, now, true)
            .iter()
            .filter(|a| matches!(a, SyncAction::DiscoverPeers))
            .count();
        assert_eq!(tail(&e), 4, "progress is neither reset nor advanced past it");
    }
    assert_eq!(discoveries, 1, "escalates once for the stalled slot");

    // Coverage finally arriving releases it — the slot was never skipped.
    columns_covered(&mut e, 5, [5; 32]);
    drive(&mut e, now);
    assert_eq!(tail(&e), 5, "the tail resumes from the slot it held at");
}

/// A slot can hold more than one block, so "we have it" and "it applied"
/// are different facts and the window keeps both. A parked block is held —
/// re-asking a peer for it would spin a range for as long as its dependency
/// is outstanding — but it settles nothing, so the tail waits for the
/// apply.
#[test]
fn parked_block_is_not_refetched_and_does_not_settle_its_slot() {
    let t0 = Instant::now();
    let mut e = engine();
    let (rid, ..) = issue_one(&mut e, 200, 0, t0);

    for slot in 1..=3 {
        served(&mut e, rid, slot, Some(slot - 1));
    }
    // Slot 4 arrives whole — data and all — but beacon state parks it, so
    // the tail stops there while the slots above stay genuinely owed.
    e.on_chunk_received(rid);
    parked_at(&mut e, 4, Some(3));
    columns_covered(&mut e, 4, [4; 32]);
    e.on_envelope_covered(4, [4; 32]);

    e.on_terminator(rid, PEER, true, t0);
    let next = drive(&mut e, t0).expect("a further range is issued");
    assert_eq!(tail(&e), 3, "the tail stops below the block that has not applied");
    assert_eq!(next.1, 5, "and the parked block is not asked for a second time");

    // The apply is what releases it, and the tail then runs on through the
    // slots that were already settled behind it.
    block_at(&mut e, 4, Some(3));
    drive(&mut e, t0);
    assert_eq!(tail(&e), 4, "applying the parked block settles its slot");
}

/// Storage is owed exactly one answer, and the engine owes it promptly: the
/// on-disk tree is only worth replaying if no peer is finalized ahead of
/// it.
#[test]
fn peers_finalized_ahead_skip_the_disk_replay_without_waiting() {
    let t0 = Instant::now();
    let mut e = engine_awaiting_replay();
    peer_finalized(&mut e, PEER, (HEAD_ROOT, 400), 10);
    local_status(&mut e, 0, 400);

    assert!(
        matches!(e.advance(), Some(SyncUpdate::SyncingFinalized { target_epoch: 10, .. })),
        "a syncing target is announced while replay is pending"
    );
    assert_eq!(
        e.maybe_choose_syncing_strategy(t0),
        Some(SyncingStrategy::SyncFromPeers),
        "decided on the first status, with no window spent"
    );
    assert_eq!(e.maybe_choose_syncing_strategy(t0), None, "and storage is told once");
}

/// With nobody ahead, the disk is the best chain we have — but only after
/// giving peers the window to say otherwise.
#[test]
fn nobody_ahead_replays_the_disk_once_the_window_closes() {
    let t0 = Instant::now();
    let mut e = engine_awaiting_replay();
    peer_status(&mut e, PEER, HEAD_ROOT, 1);
    local_status(&mut e, 0, 1);

    assert_eq!(e.maybe_choose_syncing_strategy(t0), None, "the window is still open");
    let almost = t0 + SYNCING_STRATEGY_TIMEOUT_WINDOW - Duration::from_millis(1);
    assert_eq!(e.maybe_choose_syncing_strategy(almost), None, "and right up to its edge");
    assert_eq!(
        e.maybe_choose_syncing_strategy(t0 + SYNCING_STRATEGY_TIMEOUT_WINDOW),
        Some(SyncingStrategy::ReplayDisk)
    );
}

/// The window is timed from the first status, not from boot: a node that
/// takes a while to hear from anyone must still get its full window to
/// learn that peers are ahead, rather than having spent it while deaf.
#[test]
fn the_decision_window_starts_at_the_first_status_not_at_boot() {
    let t0 = Instant::now();
    let mut e = engine_awaiting_replay();
    let deaf_for = SYNCING_STRATEGY_TIMEOUT_WINDOW * 4;

    assert_eq!(e.maybe_choose_syncing_strategy(t0 + deaf_for), None, "no status, no clock");

    peer_status(&mut e, PEER, HEAD_ROOT, 1);
    local_status(&mut e, 0, 1);
    let first_status = t0 + deaf_for;
    assert_eq!(e.maybe_choose_syncing_strategy(first_status), None, "the clock starts here");
    assert_eq!(
        e.maybe_choose_syncing_strategy(first_status + SYNCING_STRATEGY_TIMEOUT_WINDOW),
        Some(SyncingStrategy::ReplayDisk),
        "a full window later, and not before"
    );
}

/// Nothing may be requested while beacon state is still replaying the disk:
/// a range issued now would race the replay for the same slots. Replay is
/// unbounded in duration — a large on-disk tree can take arbitrarily long —
/// so the only thing that opens the gate is `ReplayComplete`.
#[test]
fn the_replay_gate_holds_every_request_until_replay_reports_complete() {
    let t0 = Instant::now();
    let mut e = engine_awaiting_replay();
    peer_status(&mut e, PEER, HEAD_ROOT, 200);
    local_status(&mut e, 0, 200);
    advance(&mut e);
    e.on_sync_need(SyncNeed::lookup_block([9; 32], 150), t0);
    e.on_sync_need(SyncNeed::missing_block([8; 32], 150), t0);

    let mut now = t0;
    for _ in 0..10 {
        now += Duration::from_secs(60);
        assert!(actions(&mut e, now, true).is_empty(), "gated, however long it takes");
    }

    assert_eq!(e.ctx.root_requests.outstanding().0, 1);
    e.on_replay_complete();
    let emitted = actions(&mut e, now, true);
    assert_eq!(roots(&emitted, DataKind::Block), [[8; 32]]);
    assert!(block_range(emitted).is_some(), "released by the report");
}

/// The columns tile refuses to acknowledge data availability at or below
/// what finalization already settles, so the engine must not ask for it
/// there: the columns would arrive, go unacknowledged, and hold the tail on
/// a slot nothing will ever complete. One method on `SyncUpdate` derives
/// the floor for both sides so they cannot drift apart across the
/// queue.
#[test]
fn columns_are_not_asked_for_below_what_finalization_settles() {
    let t0 = Instant::now();
    let mut e = engine();
    // A checkpoint ahead of us settles availability up to itself — trusted, so no
    // columns are owed below it — while the blocks are still owed from the tail.
    // Near enough that the settled floor falls inside the window's reach.
    let target_epoch = 2;
    let settled = target_epoch * SLOTS_PER_EPOCH;

    peer_finalized(&mut e, PEER, (HEAD_ROOT, 200), target_epoch);
    local_status(&mut e, 0, 200);
    e.on_sync_need(SyncNeed::missing_columns(HEAD_ROOT, settled, 1), t0);
    assert_eq!(e.ctx.root_requests.outstanding().0, 1);
    advance(&mut e);
    e.on_sync_need(SyncNeed::missing_columns(HEAD_ROOT, settled, 1), t0);
    assert_eq!(e.ctx.root_requests.outstanding().0, 0);
    assert!(
        matches!(e.current_target(), Some(SyncUpdate::SyncingFinalized { .. })),
        "the checkpoint is what raises the floor"
    );

    let issued = actions(&mut e, t0, true);
    assert_eq!(
        ranges(&issued, DataKind::Columns).first().map(|&(_, start, _)| start),
        Some(settled + 1),
        "columns start above the settled checkpoint, not at the window's tail"
    );
    // Blocks have no availability floor: history below the checkpoint is still
    // owed, which is what makes the columns floor a real difference.
    assert_eq!(
        ranges(&issued, DataKind::Block).first().map(|&(_, start, _)| start),
        Some(1),
        "blocks are still asked for from the tail up"
    );
}

/// What the stall report reads. Beacon state's logs are keyed by root, not
/// by slot, so a stalled slot is only traceable into them if the window
/// kept the root — and the root has to be the one whose state it reports,
/// or the report names a block that is not the one holding things up.
#[test]
fn the_window_names_the_block_whose_state_it_reports() {
    const A: [u8; 32] = [0xaa; 32];
    const B: [u8; 32] = [0xbb; 32];
    let mut e = engine();

    e.on_block_received(4, A, BlockStage::AwaitParent);
    assert_eq!(e.window.seen_blocks(4).root, A, "the parked block is named");
    assert_eq!(e.window.seen_blocks(4).count, 1);

    // A sibling parks at the same slot. It did not change what the slot is
    // waiting on, so it must not rename it — but it is worth knowing there
    // are two.
    e.on_block_received(4, B, BlockStage::AwaitParent);
    assert_eq!(e.window.seen_blocks(4).root, A, "a second parked block does not rename it");
    assert_eq!(e.window.seen_blocks(4).count, 2, "and both are counted");

    // The sibling applying does change it, and the name moves with it.
    e.on_block_received(4, B, BlockStage::Applied);
    assert_eq!(e.window.seen_blocks(4).root, B, "the applied block renames the slot");
    assert_eq!(e.window.coverage(4).block, BlockState::Applied);
}

#[test]
fn an_already_known_block_covers_its_slot_as_applied() {
    const C: [u8; 32] = [0xcc; 32];
    let mut e = engine();

    e.on_block_received(4, C, BlockStage::AlreadyKnown);
    assert_eq!(e.window.coverage(4).block, BlockState::Applied);
    assert_eq!(e.window.seen_blocks(4).root, C);
}

/// Step 3 of the starvation policy: one slot holding the tail long enough
/// is the chain's problem, not the round's, so selection is handed
/// something else to try. Nothing is conceded — the slot is still owed.
#[test]
fn chain_stalled_on_one_slot_is_abandoned_for_selection() {
    let t0 = Instant::now();
    let mut e = engine();
    issue_one(&mut e, 200, 0, t0);
    block_at(&mut e, 1, Some(0));

    let mut now = t0;
    while now.saturating_duration_since(t0) < CHAIN_UNAVAILABLE_TIMEOUT {
        now += Duration::from_secs(1);
        actions(&mut e, now, true);
    }
    assert_eq!(tail(&e), 0, "the slot was never skipped");

    // The only chain on offer is excluded, so there is nothing to sync to.
    advance(&mut e);
    assert!(!matches!(e.current_target(), Some(SyncUpdate::SyncingHead { .. })), "chain dropped");

    // The peer that already failed us re-sending its Status is not new
    // evidence — believing it would loop on the same unserved slot forever.
    peer_status(&mut e, PEER, HEAD_ROOT, 200);
    advance(&mut e);
    assert!(
        !matches!(e.current_target(), Some(SyncUpdate::SyncingHead { .. })),
        "a repeat Status from the same peer does not lift the exclusion"
    );

    // Nor does a new peer on some other chain: it knows nothing about the
    // slot that went unserved. Lifting every exclusion on any new connection
    // would mean nothing stays abandoned, since peer churn never stops. Its
    // head sits below the lag threshold so it is not a target in its own
    // right, which is what makes this an assertion about the exclusion.
    peer_status(&mut e, PeerConnectionId::new(3, 1), [3; 32], 5);
    advance(&mut e);
    assert!(
        !matches!(e.current_target(), Some(SyncUpdate::SyncingHead { .. })),
        "a peer backing another chain does not lift this one's exclusion"
    );

    // A peer we have not asked, on the chain itself, does — the data may be
    // theirs.
    peer_status(&mut e, PeerConnectionId::new(2, 1), HEAD_ROOT, 200);
    advance(&mut e);
    assert!(
        matches!(e.current_target(), Some(SyncUpdate::SyncingHead { .. })),
        "a new peer backing the chain earns it another go"
    );
}

/// Reach `Following` with the head at 100, then let the wall run to 120 so
/// there is a lag to diagnose.
fn following_at(head: u64, wall: u64) -> SyncEngine {
    let mut e = engine();
    // A peer level with us: nothing to sync to, but we have heard from
    // someone, which is what lets `Following` be a conclusion.
    peer_status(&mut e, PEER, HEAD_ROOT, head);
    local_status(&mut e, head, head);
    advance(&mut e);
    assert_eq!(e.current_target(), Some(SyncUpdate::Following), "entered Following");
    local_status(&mut e, head, wall);
    e
}

/// The four things a wall-clock lag used to conflate. Only one of them is
/// a reason to sync, and the window tells them apart by inspection.
#[test]
fn falling_behind_is_diagnosed_from_coverage_not_wall_lag() {
    // A slot holding a block but missing its columns is a data problem —
    // the by-root chasers' job, and syncing would be actively wrong.
    let mut e = following_at(100, 120);
    block_at(&mut e, 101, Some(100));
    assert!(!e.fell_behind(), "missing columns is not a block gap");

    // While following, fork choice can move the head across a quiet run.
    let mut e = following_at(100, 120);
    covered(&mut e, 120, Some(100));
    assert!(e.fell_behind(), "a block on its own says nothing about the gap");
    local_status(&mut e, 120, 120);
    assert!(!e.fell_behind(), "a run of proven-empty slots is not a gap");

    // A run of slots we have neither seen nor proven empty is.
    let e = following_at(100, 120);
    assert!(e.fell_behind(), "nothing known above the head is a block gap");
}

/// Envelopes chase by root exactly like blocks, and retire the same way:
/// on the coverage that satisfies them, not on a clear message.
#[test]
fn an_unverified_payload_is_chased_by_root() {
    let now = Instant::now();
    let mut e = engine();
    issue_one(&mut e, 200, 0, now);

    let root = [9u8; 32];
    e.on_sync_need(
        SyncNeed::Missing { root, slot: 201, kind: DataKind::Envelope, columns: 0 },
        now,
    );
    let emitted = actions(&mut e, now, true);
    assert_eq!(roots(&emitted, DataKind::Envelope), vec![root], "chased by root, not by range");
    assert!(ranges(&emitted, DataKind::Envelope).is_empty(), "and not by range");

    e.on_envelope_covered(9, root);
    assert!(
        roots(&actions(&mut e, now, true), DataKind::Envelope).is_empty(),
        "coverage retires the need"
    );
}

const RANGE: u64 = 64;
const ALL: u32 = u32::MAX;
/// The root storage wants next; it lies below `RANGE`.
const WANTED: [u8; 32] = [9; 32];

fn prefill(have_block: u32, columns_covered: u32, envelopes: u32) -> SyncNeed {
    SyncNeed::BackfillPrefill(Prefill {
        start: RANGE,
        have_block,
        known_empty: 0,
        columns_covered,
        envelopes,
        columns_missing: 0,
        wanted_parent: WANTED,
    })
}

fn persisted(kind: DataKind, slot: u64, parent_slot: Option<u64>) -> SyncNeed {
    SyncNeed::Persisted { kind, slot, columns_covered: true, parent_slot }
}

fn column_mask(actions: &[SyncAction]) -> Option<u128> {
    actions.iter().find_map(|a| match a {
        SyncAction::Request { request, .. } if request.kind == DataKind::Columns => {
            Some(request.columns)
        }
        _ => None,
    })
}

/// Storage describes a range and what it already holds in it. The engine asks
/// only for what is missing, at the backfill origin, and stops once storage
/// reports the rest on disk.
#[test]
fn prefill_seeds_the_backfill_window() {
    let now = Instant::now();
    let mut e = following_at(100, 120);

    // Every block and column held; not one envelope.
    e.on_sync_need(prefill(ALL, ALL, 0), now);
    let issued = actions(&mut e, now, true);
    assert!(ranges(&issued, DataKind::Block).is_empty(), "blocks are held");
    assert!(ranges(&issued, DataKind::Columns).is_empty(), "columns are held");
    let envelopes = ranges(&issued, DataKind::Envelope);
    assert_eq!(envelopes.len(), 1, "one range in flight at a time");
    let (rid, start, count) = envelopes[0];
    assert_eq!((start, count), (RANGE, BACKFILL_BATCH), "the whole range owes an envelope");
    assert_eq!(RequestId::from(rid).origin, Origin::Backfill, "not the live origin");

    // Storage reports each envelope landing; the range is then complete.
    e.on_chunk_received(rid);
    for slot in RANGE..RANGE + BACKFILL_BATCH {
        e.on_sync_need(persisted(DataKind::Envelope, slot, None), now);
    }
    e.on_terminator(rid, PEER, true, now);
    let later = now + BACKFILL_SETTLE_TIMEOUT + Duration::from_secs(1);
    assert!(
        ranges(&actions(&mut e, later, true), DataKind::Envelope).is_empty(),
        "nothing left owed, nothing asked"
    );
}

#[test]
fn fully_covered_prefill_asks_for_nothing() {
    let now = Instant::now();
    let mut e = following_at(100, 120);
    e.on_sync_need(prefill(ALL, ALL, ALL), now);
    assert!(actions(&mut e, now, true).is_empty(), "every slot is complete");
}

#[test]
fn persisted_blocks_parent_link_proves_the_slots_between_empty() {
    let now = Instant::now();
    let mut e = following_at(100, 120);
    let last = RANGE + BACKFILL_BATCH - 1;

    e.on_sync_need(prefill(0, ALL, ALL), now);
    let (rid, start, count) = drive(&mut e, now).expect("unknown slots owe blocks");
    assert_eq!((start, count), (RANGE, BACKFILL_BATCH));

    // The peer served one block, at the top of the range, whose parent sits at
    // the bottom: everything between them was empty.
    e.on_chunk_received(rid);
    e.on_sync_need(persisted(DataKind::Block, last, Some(RANGE)), now);
    e.on_terminator(rid, PEER, true, now);

    let later = now + BACKFILL_SETTLE_TIMEOUT + Duration::from_secs(1);
    let (_, start, count) =
        drive(&mut e, later).expect("the one slot below the link is still owed");
    assert_eq!((start, count), (RANGE, 1), "only the parent's own slot is unproven");
}

#[test]
fn the_column_request_carries_the_prefills_wanted_mask() {
    let now = Instant::now();
    let mut e = following_at(100, 120);
    e.on_sync_need(
        SyncNeed::BackfillPrefill(Prefill {
            start: RANGE,
            have_block: ALL,
            known_empty: 0,
            columns_covered: 0,
            envelopes: ALL,
            columns_missing: 0b101,
            wanted_parent: WANTED,
        }),
        now,
    );
    assert_eq!(column_mask(&actions(&mut e, now, true)), Some(0b101));
}

/// A slot storage first described as covered can owe again once its block
/// lands and turns out to carry blobs. The republish must be able to uncover
/// it, so a description replaces the last one rather than adding to it.
#[test]
fn republished_prefill_can_uncover_a_slot() {
    let now = Instant::now();
    let mut e = following_at(100, 120);
    e.on_sync_need(prefill(ALL, ALL, ALL), now);
    assert!(actions(&mut e, now, true).is_empty(), "nothing owed at first");

    let third = 1u32 << 3;
    e.on_sync_need(prefill(ALL, ALL & !third, ALL), now);
    let issued = ranges(&actions(&mut e, now, true), DataKind::Columns);
    assert_eq!(issued.len(), 1, "the uncovered slot is asked for");
    assert_eq!((issued[0].1, issued[0].2), (RANGE + 3, 1));
}

/// Silence from a peer that holds the span is the one emptiness storage cannot
/// prove: no block above the run means no link over it.
#[test]
fn silence_from_a_peer_holding_the_span_proves_it_empty() {
    let now = Instant::now();
    let mut e = following_at(100, 120);
    e.on_sync_need(prefill(0, ALL, ALL), now);
    let (rid, ..) = drive(&mut e, now).expect("blocks owed");

    // Delivered, but nothing served: both claim from slot 0 to their head.
    silent(&mut e, rid, 100, now);
    assert!(drive(&mut e, now).is_none(), "the span is empty, not missing");
}

/// A silent range may simply hold no block, leaving the one the chain wants
/// further down. Only a by-root request reaches it, and once storage wants
/// another root it is no longer chased.
#[test]
fn silence_chases_the_wanted_parent_by_root() {
    let now = Instant::now();
    let mut e = following_at(100, 120);
    e.on_sync_need(prefill(0, ALL, ALL), now);
    let (rid, ..) = drive(&mut e, now).expect("blocks owed");
    silent(&mut e, rid, 100, now);

    let issued = actions(&mut e, now, true);
    assert_eq!(roots(&issued, DataKind::Block), vec![WANTED], "the wanted parent, by root");
    let origin = issued.iter().find_map(|a| match a {
        SyncAction::Request { request, .. } if matches!(request.scope, Scope::Root { .. }) => {
            Some(request.origin)
        }
        _ => None,
    });
    assert_eq!(origin, Some(Origin::Backfill), "answered into storage's backfill");

    // It landed below the range: storage moves on and wants its parent.
    e.on_sync_need(
        SyncNeed::BackfillPrefill(Prefill {
            start: RANGE - BACKFILL_BATCH,
            have_block: 0,
            known_empty: 0,
            columns_covered: ALL,
            envelopes: ALL,
            columns_missing: 0,
            wanted_parent: [8; 32],
        }),
        now,
    );
    let later = now + Duration::from_secs(5);
    assert!(
        !roots(&actions(&mut e, later, true), DataKind::Block).contains(&WANTED),
        "no longer chased"
    );
}

#[test]
fn a_live_block_and_a_history_parent_share_neither_retry_nor_retirement() {
    let now = Instant::now();
    let request = SyncNeed::missing_block(WANTED, 100);
    let chases = |e: &mut SyncEngine, now| {
        actions(e, now, true)
            .into_iter()
            .filter_map(|action| {
                let SyncAction::Request { request_id, request, .. } = action else { return None };
                let Scope::Root { root: WANTED, slot } = request.scope else { return None };
                assert_eq!(RequestId::from(request_id).origin, request.origin);
                Some((request.origin, slot))
            })
            .collect::<Vec<_>>()
    };
    for live_first in [false, true] {
        let mut e = following_at(100, 120);
        e.on_sync_need(prefill(0, ALL, ALL), now);
        let (rid, ..) = drive(&mut e, now).unwrap();
        let later = now + Duration::from_millis(100);
        if live_first {
            e.on_sync_need(request, now);
            assert_eq!(chases(&mut e, now), [(Origin::Live, 100)]);
            silent(&mut e, rid, 100, later);
            assert_eq!(chases(&mut e, later), [(Origin::Backfill, RANGE)]);
        } else {
            silent(&mut e, rid, 100, now);
            assert_eq!(chases(&mut e, now), [(Origin::Backfill, RANGE)]);
            e.on_sync_need(request, later);
            assert_eq!(chases(&mut e, later), [(Origin::Live, 100)]);
        }
        e.on_sync_need(prefill(0, ALL, ALL), later);
        let both = later + Duration::from_secs(1);
        assert_eq!(chases(&mut e, both), [(Origin::Backfill, RANGE), (Origin::Live, 100)]);

        if live_first {
            e.on_block_received(100, WANTED, BlockStage::Applied);
            e.on_sync_need(SyncNeed::block_arrived(WANTED, 100), both);
            e.on_sync_need(request, both);
            assert_eq!(chases(&mut e, both), [(Origin::Live, 100)], "a fresh loss");
            e.on_block_rejected(WANTED);
            e.on_local_status(&status_ssz(HEAD_ROOT, 100, (3, [3; 32])), None, 120);
            assert_eq!(chases(&mut e, both + Duration::from_secs(1)), [(Origin::Backfill, RANGE)]);
        } else {
            let SyncNeed::BackfillPrefill(mut next) = prefill(ALL, ALL, ALL) else {
                unreachable!()
            };
            next.wanted_parent = [8; 32];
            e.on_sync_need(SyncNeed::BackfillPrefill(next), both);
            assert_eq!(chases(&mut e, both + Duration::from_secs(1)), [(Origin::Live, 100)]);
        }
    }
}

/// Storage cannot use a peer's silence: with no block in the range it keeps
/// describing the same one. A peer may also answer silently over blocks it
/// holds. Either way the engine asks again instead of waiting forever.
#[test]
fn silence_storage_never_moves_past_is_asked_again() {
    let now = Instant::now();
    let mut e = following_at(100, 120);
    e.on_sync_need(prefill(0, ALL, ALL), now);
    let (first, ..) = drive(&mut e, now).expect("blocks owed");
    silent(&mut e, first, 100, now);
    assert!(drive(&mut e, now).is_none(), "silence counts as empty at first");

    let later = now + BACKFILL_SETTLE_TIMEOUT + Duration::from_secs(1);
    let (rid, start, count) = drive(&mut e, later).expect("asked again once storage stood still");
    assert_ne!(rid, first, "a fresh request");
    assert_eq!((start, count), (RANGE, BACKFILL_BATCH), "for the whole range");
}

/// A backfill range only exists while `Following`, so its terminator has to
/// reach the backfill walk whether or not the peer delivered. Routing the
/// failure anywhere else leaves the walk holding a range that already
/// ended, and the sweep never resumes.
#[test]
fn failed_backfill_range_is_released_and_reasked() {
    let now = Instant::now();
    let mut e = following_at(100, 120);
    e.on_sync_need(prefill(0, ALL, ALL), now);

    let first = drive(&mut e, now).expect("range issued");
    assert!(drive(&mut e, now).is_none(), "held while it is out there");

    e.on_terminator(first.0, PEER, false, now);
    let (rid, start, count) = drive(&mut e, now).expect("re-asked after the failure");
    assert_ne!(rid, first.0, "a fresh request");
    assert_eq!((start, count), (first.1, first.2), "covering the same gap");
}

#[test]
fn new_prefill_range_replaces_the_old_one() {
    let now = Instant::now();
    let mut e = following_at(100, 120);
    e.on_sync_need(prefill(0, ALL, ALL), now);
    let (old, ..) = drive(&mut e, now).expect("range issued at RANGE");

    let below = RANGE - BACKFILL_BATCH;
    e.on_sync_need(
        SyncNeed::BackfillPrefill(Prefill {
            start: below,
            have_block: 0,
            known_empty: 0,
            columns_covered: ALL,
            envelopes: ALL,
            columns_missing: 0,
            wanted_parent: WANTED,
        }),
        now,
    );
    let (rid, start, count) = drive(&mut e, now).expect("the new range is asked for at once");
    assert_ne!(rid, old, "the old request no longer holds anything");
    assert_eq!((start, count), (below, BACKFILL_BATCH), "and the tail moved down with it");
}

#[test]
fn reorg_drops_coverage_above_the_ancestor() {
    let now = Instant::now();
    let mut e = engine();
    let (rid, _, _) = issue_one(&mut e, 200, 0, now);
    for slot in 1..=10 {
        covered(&mut e, slot, Some(slot - 1));
    }
    e.on_terminator(rid, PEER, false, now);
    drive(&mut e, now);
    assert_eq!(tail(&e), 10);

    // Everything above slot 4 belonged to the abandoned branch: the tail
    // comes back with the coverage, and the in-flight range goes with it.
    e.on_reorg(4);
    assert_eq!(tail(&e), 4, "tail follows the coverage back");
    let (_, start, _) = drive(&mut e, now).expect("refetch above the ancestor");
    assert_eq!(start, 5, "shared prefix kept, abandoned suffix refetched");
}

/// Fork choice can settle on a heavier but shorter branch, putting the
/// ancestor below what we had already imported. Having imported slot 10 is
/// no longer a statement about the canonical chain.
#[test]
fn reorg_below_the_applied_head_pulls_it_back() {
    let now = Instant::now();
    let mut e = engine();
    let (rid, _, _) = issue_one(&mut e, 200, 0, now);
    for slot in 1..=10 {
        covered(&mut e, slot, Some(slot - 1));
    }
    e.on_terminator(rid, PEER, false, now);
    local_status(&mut e, 10, 200);
    drive(&mut e, now);
    assert_eq!(tail(&e), 10);

    e.on_reorg(4);
    assert_eq!(tail(&e), 4, "import through 10 was on the abandoned branch");

    let (_, start, _) = drive(&mut e, now).expect("refetch above the ancestor");
    assert_eq!(start, 5, "the new chain's 5.. is fetched, not skipped");
}

/// An import landing above the tail is progress on one chain, not proof
/// about the slots it skipped: those may hold blocks of the chain being
/// fetched. So the tail follows coverage, and the gap stays owed.
#[test]
fn import_above_the_tail_does_not_settle_the_slots_below_it() {
    let now = Instant::now();
    let mut e = engine();
    let (rid, start, _) = issue_one(&mut e, 200, 0, now);
    assert_eq!(start, 1);

    // Beacon state applied a block well above the tail, with nothing
    // reported for the slots in between.
    local_status(&mut e, BATCH + 22, 200);
    local_status(&mut e, BATCH + 22, 200);
    drive(&mut e, now);
    assert_eq!(tail(&e), 0, "an apply above the tail settles nothing below it");

    // The range in flight still owns that gap, so a failed one is re-asked
    // from the same place rather than written off.
    e.on_terminator(rid, PEER, false, now);
    let (_, start, _) = drive(&mut e, now).expect("the gap is re-asked");
    assert_eq!(start, 1, "the slots the import skipped are still owed");
}

/// Replay applies a whole tree on disk without the window seeing a slot of
/// it, so its head is where this window starts — fetching back over it
/// would re-download the fork tree we just loaded.
#[test]
fn replay_head_becomes_the_window_floor() {
    let now = Instant::now();
    let mut e = engine_awaiting_replay();
    peer_status(&mut e, PEER, HEAD_ROOT, 200);
    local_status(&mut e, 0, 200);
    advance(&mut e);
    assert!(drive(&mut e, now).is_none(), "the replay gate holds requests");

    local_status(&mut e, 60, 200);
    assert!(actions(&mut e, now, true).is_empty(), "intermediate Status leaves requests gated");

    e.on_replay_complete();
    local_status(&mut e, 100, 200);

    let (_, start, _) = drive(&mut e, now).expect("requests open after replay");
    assert_eq!(tail(&e), 100, "the replayed head is the floor, not a gap to fetch");
    assert_eq!(start, 101, "so fetching resumes above it");
}

/// Coverage is keyed by slot with nothing recording which branch it came
/// from. A block beacon state merely parks moves the tail without moving
/// the head, so no reorg is reported — and reading that as progress on
/// a different chain writes those slots off for good.
#[test]
fn new_chain_does_not_inherit_the_old_chains_coverage() {
    let now = Instant::now();
    let mut e = engine();
    let (rid, _, _) = issue_one(&mut e, 200, 0, now);

    // Chain A's 1..=10 covered, nothing imported: the blocks are parked, so
    // fork choice never moves and nothing reports a reorg.
    for slot in 1..=10 {
        covered(&mut e, slot, Some(slot - 1));
    }
    e.on_terminator(rid, PEER, false, now);
    drive(&mut e, now);
    assert_eq!(tail(&e), 10, "the tail followed chain A's coverage");

    // Selection moves to an unrelated chain.
    e.on_peer_disconnected(PEER);
    e.set_clock_slot(300);
    peer_status(&mut e, PeerConnectionId::new(2, 1), [9; 32], 300);
    local_status(&mut e, 0, 300);
    advance(&mut e);

    assert_eq!(tail(&e), 0, "chain A's coverage is not progress on chain B");
    let (_, start, _) = drive(&mut e, now).expect("re-issued for the new chain");
    assert_eq!(start, 1, "so chain B is fetched from the anchor, not from 11");
}

/// Nothing ties the rejected block to the target's chain.
#[test]
fn rpc_block_reject_keeps_the_finalized_target() {
    let mut e = engine();
    peer_finalized(&mut e, PEER, (HEAD_ROOT, 4000), 100);
    local_status(&mut e, 0, 4000);
    advance(&mut e);
    let target = e.current_target();
    assert!(
        matches!(target, Some(SyncUpdate::SyncingFinalized { target_root, .. }) if target_root == [5; 32])
    );

    e.on_block_rejected([1; 32]);
    advance(&mut e);
    assert_eq!(e.current_target(), target, "one bad block does not condemn the chain");
}

#[test]
fn rejected_finalized_root_is_not_a_target() {
    let mut e = engine();
    peer_finalized(&mut e, PEER, (HEAD_ROOT, 4000), 100);
    local_status(&mut e, 0, 4000);
    advance(&mut e);

    e.on_block_rejected([5; 32]);
    advance(&mut e);
    assert!(
        !matches!(e.current_target(), Some(SyncUpdate::SyncingFinalized { .. })),
        "a target that is itself the rejected block is dropped",
    );
}

/// Every range request one drive emits, by kind.
#[derive(Default)]
struct Issued {
    block: Option<(u64, u64, u64)>,
    columns: Option<(u64, u64, u64, u128)>,
    envelope: Option<(u64, u64, u64)>,
}

fn drive_all(e: &mut SyncEngine, now: Instant) -> Issued {
    let emitted = actions(e, now, true);
    let columns = emitted.iter().find_map(|a| match a {
        SyncAction::Request { request_id, request, .. } if request.kind == DataKind::Columns => {
            let Scope::Range { start, count } = request.scope else { return None };
            Some((*request_id, start, count, request.columns))
        }
        _ => None,
    });
    Issued {
        block: ranges(&emitted, DataKind::Block).into_iter().next(),
        columns,
        envelope: ranges(&emitted, DataKind::Envelope).into_iter().next(),
    }
}

/// A column range becomes several wire requests across custody peers, but
/// that is PM's business: the engine is told the range ended once, and one
/// report is what frees it.
/// At the tip the owed span is a slot or two, so a response ending re-derives
/// the identical range at once — while the sidecars it delivered are still
/// being verified a tile away. A span that has not moved is one still in that
/// tile's hands, however many passes that takes.
#[test]
fn delivered_tip_span_is_not_re_asked_until_it_moves() {
    let now = Instant::now();
    let mut e = gloas_engine(0b11, u64::MAX);
    peer_status(&mut e, PEER, HEAD_ROOT, 200);
    local_status(&mut e, 0, 200);
    advance(&mut e);

    let mut issued = 0;
    let mut at = now;
    let mut delivered_for = None;
    for _ in 0..24 {
        if let Some((rid, start, ..)) = drive_all(&mut e, at).columns {
            issued += 1;
            e.on_chunk_received(rid);
            e.on_terminator(rid, PEER, true, at);
            delivered_for = Some(start);
        }
        at += Duration::from_millis(1);
    }
    assert_eq!(issued, 1, "one request while its delivery goes uncovered");

    // The columns tile reports what it made of them: the span moves on, and
    // the next one is asked for without waiting out the backstop.
    let covered = delivered_for.expect("a range was issued");
    columns_covered(&mut e, covered, [7; 32]);
    let (_, start, ..) = drive_all(&mut e, at).columns.expect("the span moved, so it is asked");
    assert!(start > covered, "and only for what is still owed");
}

#[test]
fn range_is_freed_by_its_one_terminator() {
    let now = Instant::now();
    let mut e = gloas_engine(0b11, u64::MAX);
    peer_status(&mut e, PEER, HEAD_ROOT, 200);
    local_status(&mut e, 0, 200);
    advance(&mut e);

    let (rid, ..) = drive_all(&mut e, now).columns.expect("column range issued");
    assert!(drive_all(&mut e, now).columns.is_none(), "held while it is out there");

    e.on_chunk_received(rid);
    e.on_terminator(rid, PEER, true, now);
    assert!(
        drive_all(&mut e, now).columns.is_none(),
        "what it delivered is not covered yet, so the same span waits"
    );
    assert!(
        drive_all(&mut e, now + SETTLE_TIMEOUT).columns.is_some(),
        "and is asked again if coverage never comes"
    );
}

#[test]
fn columns_are_requested_alongside_blocks() {
    let now = Instant::now();
    let mut e = gloas_engine(0b1011, SpecConfig::mainnet().gloas_fork_epoch);
    peer_status(&mut e, PEER, HEAD_ROOT, 200);
    local_status(&mut e, 0, 200);
    advance(&mut e);

    // Both go out on the same drive: waiting for the blocks to land first
    // would split every batch into two serialised round trips.
    let issued = drive_all(&mut e, now);
    let (_, bstart, bcount) = issued.block.expect("block range issued");
    let (crid, cstart, ccount, ccols) = issued.columns.expect("column range issued");
    assert_eq!((cstart, ccount), (bstart, bcount), "same span as the blocks");
    assert_eq!(ccols, 0b1011, "requests the full custody mask");
    assert_eq!(
        (RequestId::from(crid).kind, RequestId::from(crid).origin),
        (DataKind::Columns, Origin::Live)
    );
}

#[test]
fn proven_empty_slots_are_not_asked_for() {
    let now = Instant::now();
    let mut e = gloas_engine(0b1011, SpecConfig::mainnet().gloas_fork_epoch);
    peer_status(&mut e, PEER, HEAD_ROOT, 200);
    local_status(&mut e, 0, 200);
    advance(&mut e);

    block_at(&mut e, 5, Some(0));
    let first = drive_all(&mut e, now);
    let (request, _, _) = first.block.unwrap();
    let (columns, start, ..) = first.columns.unwrap();
    assert_eq!(start, 1);
    e.on_terminator(request, PEER, true, now);
    gap(&mut e, 0, 5);
    e.on_terminator(columns, PEER, false, now);
    let issued = drive_all(&mut e, now);
    let (_, cstart, _, _) = issued.columns.expect("column range issued");
    assert_eq!(cstart, 5, "empty slots are skipped, not asked about");
}

#[test]
fn envelopes_are_requested_alongside_blocks_in_gloas() {
    let now = Instant::now();
    let mut e = gloas_engine(0, 0);
    peer_status(&mut e, PEER, HEAD_ROOT, 200);
    local_status(&mut e, 0, 200);
    advance(&mut e);

    let issued = drive_all(&mut e, now);
    let (_, bstart, _) = issued.block.expect("block range issued");
    let (erid, estart, _) = issued.envelope.expect("envelope range issued");
    assert_eq!(estart, bstart, "same span as the blocks");
    assert_eq!(
        (RequestId::from(erid).kind, RequestId::from(erid).origin),
        (DataKind::Envelope, Origin::Live)
    );
}

/// A child whose bid skips the parent's payload orphans that envelope: range
/// servers follow the canonical chain and will never return it.
#[test]
fn empty_parent_owes_no_envelope() {
    let now = Instant::now();
    let mut e = gloas_engine(0, 0);
    peer_status(&mut e, PEER, HEAD_ROOT, 200);
    local_status(&mut e, 0, 200);
    advance(&mut e);

    block_at(&mut e, 1, Some(0));
    e.on_beacon_state_event(&BeaconStateEvent::BlockReceived {
        slot: 2,
        block_root: [2; 32],
        stage: BlockStage::Applied,
        source: BlockSource::Rpc,
        parent_root: [1; 32],
        parent_slot: Some(1),
        parent_empty: true,
    });

    let issued = drive_all(&mut e, now);
    let (_, estart, _) = issued.envelope.expect("envelope range issued");
    assert_eq!(estart, 2, "slot 1's payload is not on the chain");
}

/// A withheld payload has no columns either: they belong to the payload, so
/// a node that custodies columns must not wait for slot 1's.
#[test]
fn empty_parent_owes_no_columns() {
    let now = Instant::now();
    let mut e = gloas_engine(0b1, 0);
    peer_status(&mut e, PEER, HEAD_ROOT, 200);
    local_status(&mut e, 0, 200);
    advance(&mut e);

    block_at(&mut e, 1, Some(0));
    e.on_beacon_state_event(&BeaconStateEvent::BlockReceived {
        slot: 2,
        block_root: [2; 32],
        stage: BlockStage::Applied,
        source: BlockSource::Rpc,
        parent_root: [1; 32],
        parent_slot: Some(1),
        parent_empty: true,
    });

    let issued = drive_all(&mut e, now);
    let (_, cstart, _, _) = issued.columns.expect("column range issued");
    assert_eq!(cstart, 2, "slot 1's columns are not owed");
    assert_eq!(tail(&e), 1);
}

/// A withheld payload's child can sit past the fetch window (the chain went
/// quiet), so no `parent_empty` ever covers it. Two peers holding the span
/// that serve no envelope count as withholding. Column silence proves
/// nothing because the peer may custody none of ours.
#[test]
fn silent_envelope_range_proves_payloads_withheld() {
    let now = Instant::now();
    let mut e = gloas_engine(0b1, 0);
    peer_status(&mut e, PEER, HEAD_ROOT, 200);
    local_status(&mut e, 0, 200);
    advance(&mut e);

    block_at(&mut e, 1, Some(0));
    let issued = drive_all(&mut e, now);
    let (crid, ..) = issued.columns.expect("column range issued");
    let (erid, estart, _) = issued.envelope.expect("envelope range issued");
    assert_eq!(estart, 1);

    e.on_terminator(crid, PEER, true, now);
    drive_all(&mut e, now);
    assert_eq!(tail(&e), 0, "column silence leaves slot 1 owed");

    silent(&mut e, erid, 200, now);
    drive_all(&mut e, now);
    assert_eq!(tail(&e), 1, "no envelope, so no columns either");
}

/// The head's payload may not be revealed yet, so a peer's silence settles
/// only the slots below its head.
#[test]
fn silent_envelope_range_leaves_the_peers_head_slot_owed() {
    let now = Instant::now();
    let mut e = gloas_engine(0b1, 0);
    peer_status(&mut e, PEER, HEAD_ROOT, 200);
    local_status(&mut e, 0, 200);
    advance(&mut e);

    block_at(&mut e, 1, Some(0));
    let (erid, estart, ecount) = drive_all(&mut e, now).envelope.expect("envelope range issued");
    let end = estart + ecount - 1;
    peer_status(&mut e, PEER, HEAD_ROOT, end);
    silent(&mut e, erid, end, now);

    let issued = drive_all(&mut e, now);
    assert_eq!(tail(&e), 0, "slot 1 still owes its envelope");
    assert_eq!(issued.envelope.map(|(_, start, _)| start), Some(1), "asked for again");
}

// The peer can answer a contiguous range with silence while we receive an
// envelope for an interior slot elsewhere. Neither event ordering covers
// that slot's columns.
#[test]
fn silent_envelope_range_preserves_column_debt_for_delivered_payloads() {
    let now = Instant::now();
    let mut e = gloas_engine(0b1, 0);
    peer_status(&mut e, PEER, HEAD_ROOT, 200);
    local_status(&mut e, 0, 200);
    advance(&mut e);

    for slot in 1..=5 {
        block_at(&mut e, slot, Some(slot - 1));
    }
    e.on_envelope_covered(2, [2; 32]); // covered before the request
    let (rid, start, count) = drive_all(&mut e, now).envelope.unwrap();
    assert_eq!(start, 1);
    assert!(count >= 5);
    e.on_envelope_covered(3, [3; 32]); // covered with the request in flight
    silent(&mut e, rid, 200, now);
    e.on_envelope_covered(4, [4; 32]); // arrives after the terminator

    drive_all(&mut e, now);
    assert_eq!(tail(&e), 1);
    for slot in 2..=4 {
        assert!(!e.window.coverage(slot).columns_covered);
        columns_covered(&mut e, slot, [slot as u8; 32]);
    }
    drive_all(&mut e, now);
    assert_eq!(tail(&e), 5);
}

#[test]
fn no_envelopes_below_gloas_fork() {
    let now = Instant::now();
    let mut e = gloas_engine(0, 32);
    peer_status(&mut e, PEER, HEAD_ROOT, 200);
    local_status(&mut e, 0, 200);
    advance(&mut e);

    let issued = drive_all(&mut e, now);
    assert!(issued.block.is_some(), "blocks are still fetched");
    assert!(issued.envelope.is_none(), "no envelope request below the gloas fork slot");
}

/// CL-244: a synced node ignores one peer's claim of a finalized checkpoint
/// one epoch ahead, and of a head past the clock.
#[test]
fn implausible_status_does_not_move_a_synced_node() {
    let mut e = engine();
    let wall_slot = 10 * SLOTS_PER_EPOCH + 4;
    e.on_local_status(&status_ssz(HEAD_ROOT, wall_slot, (8, [1; 32])), None, wall_slot);
    e.set_clock_slot(wall_slot);
    peer_status(&mut e, PEER, HEAD_ROOT, wall_slot);
    assert_eq!(e.advance(), Some(SyncUpdate::Following));

    // Finalized at the next epoch, with a head to match.
    let hostile = PeerConnectionId::new(2, 1);
    e.on_peer_status(hostile, &status_ssz([9; 32], 11 * SLOTS_PER_EPOCH, (11, [6; 32])));
    assert_eq!(e.advance(), None);
    // A head inside the old 32-slot tolerance, past the lag threshold.
    peer_status(&mut e, hostile, [9; 32], wall_slot + head_lag() + 1);
    assert_eq!(e.advance(), None);
    // Finalized ahead of its own head.
    e.on_peer_status(hostile, &status_ssz([9; 32], wall_slot, (10, [6; 32])));
    assert_eq!(e.advance(), None);
    assert_eq!(e.current_target(), Some(SyncUpdate::Following));
}

/// An implausible Status also withdraws what the peer claimed before.
#[test]
fn implausible_status_drops_the_peers_earlier_claim() {
    let mut e = engine();
    e.set_clock_slot(100);
    peer_status(&mut e, PEER, HEAD_ROOT, 100);
    let target = SyncUpdate::SyncingHead { head_slot: 100, head_root: HEAD_ROOT };
    assert_eq!(e.ctx.peers.backers(target), 1);

    peer_status(&mut e, PEER, HEAD_ROOT, u64::MAX);
    assert_eq!(e.ctx.peers.backers(target), 0);
    assert!(!e.ctx.peers.any_peer_ahead_of(1, &SyncingConfig::default()));
}

/// A node fresh from a checkpoint reports its head at the finalized slot.
#[test]
fn checkpoint_synced_peer_status_is_plausible() {
    let mut e = engine();
    e.set_clock_slot(10 * SLOTS_PER_EPOCH);
    e.on_peer_status(PEER, &status_ssz(HEAD_ROOT, 8 * SLOTS_PER_EPOCH, (8, [5; 32])));
    assert_eq!(
        e.ctx.peers.backers(SyncUpdate::SyncingFinalized { target_epoch: 8, target_root: [5; 32] }),
        1
    );
}

/// A target needs one in `target_backing_divisor` of the peers with a Status
/// behind it.
#[test]
fn head_claims_do_not_pool_backing_across_different_heights() {
    let mut e = engine();
    let divisor = SyncingConfig::default().target_backing_divisor as usize;
    local_status(&mut e, 100, 200);
    for index in 0..2 * divisor - 2 {
        peer_status(&mut e, PeerConnectionId::new(index, 1), HEAD_ROOT, 100);
    }
    peer_status(&mut e, PeerConnectionId::new(1_000, 1), [8; 32], 199);
    peer_status(&mut e, PeerConnectionId::new(1_001, 1), [8; 32], 200);
    assert_eq!(e.advance(), Some(SyncUpdate::Stalled));
    peer_status(&mut e, PeerConnectionId::new(1_000, 1), [8; 32], 200);
    assert_eq!(e.advance(), Some(SyncUpdate::SyncingHead { head_slot: 200, head_root: [8; 32] }));
}

#[test]
fn target_needs_a_share_of_the_peers_behind_it() {
    let divisor = SyncingConfig::default().target_backing_divisor as usize;
    let mut e = engine();
    e.set_clock_slot(200);
    local_status(&mut e, 100, 200);
    for index in 0..2 * divisor - 1 {
        let peer = PeerConnectionId::new(index, 1);
        peer_status(&mut e, peer, HEAD_ROOT, 100);
    }
    let ahead = [9; 32];
    peer_status(&mut e, PeerConnectionId::new(1_000, 1), ahead, 200);
    e.advance();
    assert!(
        !matches!(e.current_target(), Some(SyncUpdate::SyncingHead { .. })),
        "one backer in {} peers is not enough: {:?}",
        2 * divisor,
        e.current_target()
    );

    peer_status(&mut e, PeerConnectionId::new(1_001, 1), ahead, 200);
    e.advance();
    assert!(
        matches!(e.current_target(), Some(SyncUpdate::SyncingHead { head_root, .. }) if head_root == ahead),
        "two backers in {} peers are: {:?}",
        2 * divisor + 1,
        e.current_target()
    );
}

/// A peer is free to claim any `head_slot`; the level check adds the lag
/// threshold to it, so a hostile `u64::MAX` must saturate rather than panic.
#[test]
fn hostile_peer_head_slot_does_not_overflow_level_check() {
    let mut e = engine();
    peer_status(&mut e, PEER, HEAD_ROOT, u64::MAX);

    assert!(e.ctx.peers.any_peer_level_with(1, &SyncingConfig::default()));
    assert!(e.ctx.peers.any_peer_ahead_of(1, &SyncingConfig::default()));
}

/// Status fields come from a checkpoint before the chain is trusted, so a
/// finalized epoch at the `u64` ceiling must not overflow its slot conversion.
#[test]
fn finalized_epoch_saturates_at_the_slot_ceiling() {
    let mut e = engine();
    e.on_local_status(&status_ssz(HEAD_ROOT, 0, (u64::MAX, [0; 32])), None, 0);

    assert_eq!(e.ctx.local.finalized_slot(), u64::MAX);
    assert_eq!(e.window.tail(), u64::MAX);
}

/// A peer-supplied target epoch is multiplied when its availability floor is
/// computed. Selection usually bounds it, but the conversion must not panic on
/// its own.
#[test]
fn target_epoch_saturates_at_the_slot_ceiling() {
    let target = SyncUpdate::SyncingFinalized { target_epoch: u64::MAX, target_root: HEAD_ROOT };

    assert_eq!(target.target_slot(), Some(u64::MAX));
    assert_eq!(target.data_availability_floor(0), u64::MAX);
}

/// Beacon state reports an envelope at consensus verification, ahead of the
/// EL verdict that gates persisting it.
#[test]
fn _envelope_arrival_covers_its_slot() {
    let now = Instant::now();
    let mut e = gloas_engine(0, 0);
    peer_status(&mut e, PEER, HEAD_ROOT, 200);
    local_status(&mut e, 0, 200);
    advance(&mut e);

    block_at(&mut e, 1, Some(0));
    drive_all(&mut e, now);
    assert_eq!(tail(&e), 0, "the envelope is still owed");

    e.on_sync_need(SyncNeed::Arrived { root: [1; 32], slot: 1, kind: DataKind::Envelope }, now);
    drive_all(&mut e, now);
    assert_eq!(tail(&e), 1);
}

#[test]
fn grown_custody_widens_live_column_requests() {
    let now = Instant::now();
    let mut e = engine();
    peer_status(&mut e, PEER, HEAD_ROOT, 200);
    local_status(&mut e, 0, 200);
    advance(&mut e);
    assert!(matches!(e.current_target(), Some(SyncUpdate::SyncingHead { .. })));

    e.grow_custody(CUSTODY | 0b100);
    assert_eq!(column_mask(&actions(&mut e, now, true)), Some(CUSTODY | 0b100));
}

fn columns_waiting(e: &mut SyncEngine, slot: u64, columns: u128) {
    e.on_sync_need(SyncNeed::columns_waiting([slot as u8; 32], slot, columns), Instant::now());
}

fn syncing_with_custody(custody: u128) -> SyncEngine {
    let spec = Arc::new(SpecConfig::mainnet());
    let mut e = SyncEngine::new(SyncingConfig::default(), false, custody, spec);
    peer_status(&mut e, PEER, HEAD_ROOT, 200);
    local_status(&mut e, 0, 200);
    advance(&mut e);
    e
}

/// A range asks only for the custody columns its slots have not received.
/// A later loss is chased by root and leaves its slot covered.
#[test]
fn column_range_skips_received_columns() {
    let now = Instant::now();
    let mut e = syncing_with_custody(0b111);
    columns_waiting(&mut e, 1, 0b001);
    columns_waiting(&mut e, 2, 0b011);
    for slot in 3..=BATCH {
        columns_waiting(&mut e, slot, 0b111);
    }
    let issued = drive_all(&mut e, now);
    let (_, start, count, columns) = issued.columns.expect("a column range");
    assert_eq!((start, count), (1, 2), "trimmed to the slots still short");
    assert_eq!(columns, 0b110, "column 0 is held for both");

    e.on_sync_need(SyncNeed::missing_columns([3; 32], 3, 0b001), now);
    assert_eq!(e.window.coverage(3).columns_received, 0b111, "a loss keeps the slot covered");
}

/// A waiting report names a root nothing has checked. Once a block is seen
/// at the slot, a report for another root leaves the slot owed.
#[test]
fn waiting_report_for_another_root_than_the_seen_block_is_ignored() {
    let mut e = syncing_with_custody(0b111);
    e.on_beacon_state_event(&BeaconStateEvent::BlockReceived {
        slot: 2,
        block_root: [2; 32],
        stage: BlockStage::AwaitData,
        source: BlockSource::Rpc,
        parent_root: [0; 32],
        parent_slot: Some(1),
        parent_empty: false,
    });

    e.on_sync_need(SyncNeed::columns_waiting([9; 32], 2, 0b111), Instant::now());
    assert_eq!(e.window.coverage(2).columns_received, 0);
    columns_waiting(&mut e, 2, 0b111);
    assert_eq!(e.window.coverage(2).columns_received, 0b111);
}

/// A supernode's columns for one slot are sixteen times a small node's, so
/// fewer of its slots fit in the ring and its ranges stay short. Blocks stop
/// there too: past it, each would chase its columns by root.
#[test]
fn ranges_stop_at_the_column_ceiling() {
    let max_blobs = SpecConfig::mainnet().max_scheduled_blobs_per_block();
    let ceiling = super::sync_window::column_ceiling(u128::MAX, max_blobs);
    assert!(ceiling < BATCH);
    let issued = drive_all(&mut syncing_with_custody(u128::MAX), Instant::now());
    assert_eq!(issued.block.map(|(_, _, count)| count), Some(ceiling));
    assert_eq!(issued.columns.map(|(_, start, count, _)| (start, count)), Some((1, ceiling)));
}

/// Each imported block lifts the ceiling one slot. Asking for that slot alone
/// sent one request per block on a fast sync.
#[test]
fn range_cut_by_the_ceiling_waits_for_a_whole_batch() {
    let now = Instant::now();
    let max_blobs = SpecConfig::mainnet().max_scheduled_blobs_per_block();
    let ceiling = super::sync_window::column_ceiling(u128::MAX, max_blobs);
    let mut e = syncing_with_custody(u128::MAX);
    let (rid, _, _, _) = drive_all(&mut e, now).columns.expect("first column range");
    for slot in 1..=ceiling {
        e.on_chunk_received(rid);
        columns_covered(&mut e, slot, [slot as u8; 32]);
    }
    e.on_terminator(rid, PEER, true, now);

    block_at(&mut e, 1, Some(0));
    assert_eq!(drive_all(&mut e, now).columns, None, "one slot above the old ceiling");

    for slot in 2..=ceiling {
        block_at(&mut e, slot, Some(slot - 1));
    }
    let next = drive_all(&mut e, now).columns.map(|(_, start, count, _)| (start, count));
    assert_eq!(next, Some((ceiling + 1, ceiling)));
}

use std::{
    collections::hash_map::Entry,
    time::{Duration, Instant},
};

use fxhash::FxHashMap;
use silver_common::{DataKind, Origin, PeerConnectionId, RequestId, Scope, SyncRequest, hex32};

use super::{ControlCounters, SyncAction, sync_window::Slot};

const COLUMN_RETRY: Duration = Duration::from_millis(3000);
const PARENT_CHASE_BACKOFF: Duration = Duration::from_millis(500);

/// Held before chasing a freshly-declared live column need.
const COLUMN_GOSSIP_WAIT_PERIOD: Duration = Duration::from_millis(400);

/// Bound on excluding a peer that answered empty for a root. Expires even if
/// partial column retries keep placing other columns elsewhere.
const EMPTY_PEER_COOLDOWN: Duration = Duration::from_secs(12);

const ATTEMPTS_BEFORE_REPORT: u32 = 8;

/// A root's block and its columns are chased independently: either may lap
/// while the other is wanted.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct NeedKey {
    root: [u8; 32],
    kind: DataKind,
}

#[derive(Clone, Copy)]
struct InFlight {
    request_id: u64,
    served: bool,
}

#[derive(Clone, Copy)]
struct EmptyPeer {
    peer: PeerConnectionId,
    until: Instant,
}

struct Need {
    kind: DataKind,
    origin: Origin,
    columns: u128,
    /// Latest slot that wants this root.
    wanted_at: Slot,
    due: Instant,
    attempts: u32,
    /// Active request currently on the wire for this root, if any.
    in_flight: Option<InFlight>,
    /// Peers that answered cleanly with no data for this root. Entries expire
    /// after `EMPTY_PEER_COOLDOWN` and clear early when no peer remains.
    empty_peers: Vec<EmptyPeer>,
}

impl Need {
    fn backoff(&self) -> Duration {
        match self.kind {
            DataKind::Columns => COLUMN_RETRY,
            DataKind::Block | DataKind::Envelope => PARENT_CHASE_BACKOFF,
        }
    }

    fn due_in(&self) -> Duration {
        match (self.kind, self.origin) {
            (DataKind::Columns, Origin::Live) => COLUMN_GOSSIP_WAIT_PERIOD,
            _ => Duration::ZERO,
        }
    }

    fn irrelevant_at(&self, finalized_slot: Slot, data_availability_floor: Slot) -> bool {
        let settled_at = match self.kind {
            DataKind::Columns => finalized_slot.max(data_availability_floor),
            DataKind::Block | DataKind::Envelope => finalized_slot,
        };
        self.wanted_at <= settled_at && self.origin == Origin::Live
    }

    fn new(kind: DataKind, origin: Origin, columns: u128, wanted_at: Slot, now: Instant) -> Self {
        let mut need = Self {
            kind,
            origin,
            columns,
            wanted_at,
            due: now,
            attempts: 0,
            in_flight: None,
            empty_peers: Vec::new(),
        };
        need.due = now + need.due_in();
        need
    }

    fn due_now(&self, now: Instant, claim_covers: &impl Fn(Slot) -> bool) -> bool {
        self.in_flight.is_none() &&
            now >= self.due &&
            !(self.kind == DataKind::Columns &&
                self.origin == Origin::Live &&
                claim_covers(self.wanted_at))
    }

    fn request(&self, root: [u8; 32]) -> SyncRequest {
        SyncRequest {
            kind: self.kind,
            origin: self.origin,
            scope: Scope::Root(root),
            columns: self.columns,
        }
    }
}

pub(super) struct OldestNeed {
    pub(super) root: [u8; 32],
    pub(super) kind: DataKind,
    pub(super) wanted_at: Slot,
    pub(super) attempts: u32,
}

pub(super) struct ByRootRequests {
    needs: FxHashMap<NeedKey, Need>,
    /// Active `request_id -> NeedKey` index for O(1) progress, empty-attempt,
    /// and terminator dispatch.
    in_flight: FxHashMap<u64, NeedKey>,
    next_due: Option<Instant>,
    cap: usize,
}

impl ByRootRequests {
    pub(super) fn new(cap: usize) -> Self {
        Self { needs: FxHashMap::default(), in_flight: FxHashMap::default(), next_due: None, cap }
    }

    fn insert(&mut self, root: [u8; 32], need: Need) {
        let key = NeedKey { root, kind: need.kind };
        if self.needs.len() >= self.cap && !self.needs.contains_key(&key) {
            ControlCounters::RootNeedsRefused.inc();
            silver_log::warn!(
                root = hex32(&root),
                kind = ?need.kind,
                wanted_at = need.wanted_at,
                cap = self.cap,
                "by-root chases are full; not chasing this root"
            );
            return;
        }
        match self.needs.entry(key) {
            Entry::Occupied(mut e) => {
                let held = e.get_mut();
                (held.origin, held.columns) = (need.origin, need.columns);
                held.wanted_at = held.wanted_at.max(need.wanted_at);
            }
            Entry::Vacant(e) => {
                let due = need.due;
                e.insert(need);
                self.next_due = Some(self.next_due.map_or(due, |held| held.min(due)));
            }
        }
        ControlCounters::RootNeedsTracked.set(self.needs.len() as u64);
    }

    pub(super) fn want(
        &mut self,
        root: [u8; 32],
        kind: DataKind,
        columns: u128,
        origin: Origin,
        wanted_at: Slot,
        now: Instant,
    ) {
        debug_assert!(
            kind != DataKind::Columns || columns != 0,
            "an empty column mask asks for nothing; `Arrived` is how a need clears"
        );
        self.insert(root, Need::new(kind, origin, columns, wanted_at, now));
    }

    pub(super) fn retire(&mut self, root: &[u8; 32], kind: DataKind) {
        if let Some(need) = self.needs.remove(&NeedKey { root: *root, kind }) {
            if let Some(in_flight) = need.in_flight {
                self.in_flight.remove(&in_flight.request_id);
            }
            silver_log::debug!(
                root = hex32(root),
                kind = ?need.kind,
                wanted_at = need.wanted_at,
                attempts = need.attempts,
                "by-root chase answered"
            );
        }
        ControlCounters::RootNeedsTracked.set(self.needs.len() as u64);
    }

    /// A rejected block answers nothing, so every chase for its root ends.
    pub(super) fn retire_all(&mut self, root: &[u8; 32]) {
        for kind in DataKind::ALL {
            self.retire(root, kind);
        }
    }

    pub(super) fn prune_settled(&mut self, finalized_slot: Slot, data_availability_floor: Slot) {
        self.needs.retain(|_, need| {
            let keep = !need.irrelevant_at(finalized_slot, data_availability_floor);
            if !keep && let Some(in_flight) = need.in_flight {
                self.in_flight.remove(&in_flight.request_id);
            }
            keep
        });
        ControlCounters::RootNeedsTracked.set(self.needs.len() as u64);
    }

    pub(super) fn on_msg_served(&mut self, request_id: u64) {
        if let Some(key) = self.in_flight.get(&request_id) &&
            let Some(need) = self.needs.get_mut(key) &&
            let Some(in_flight) = &mut need.in_flight
        {
            in_flight.served = true;
        }
    }

    pub(super) fn on_empty_attempt(
        &mut self,
        request_id: u64,
        peer: PeerConnectionId,
        now: Instant,
    ) {
        if let Some(key) = self.in_flight.get(&request_id) &&
            let Some(need) = self.needs.get_mut(key)
        {
            let until = now + EMPTY_PEER_COOLDOWN;
            if let Some(entry) = need.empty_peers.iter_mut().find(|entry| entry.peer == peer) {
                entry.until = until;
            } else {
                need.empty_peers.push(EmptyPeer { peer, until });
            }
        }
    }

    pub(super) fn on_terminator(&mut self, request_id: u64, delivered: bool, now: Instant) {
        let Some(key) = self.in_flight.remove(&request_id) else {
            return;
        };
        let Some(need) = self.needs.get_mut(&key) else {
            return;
        };
        let Some(in_flight) = need.in_flight.take() else {
            return;
        };
        need.due = if delivered && !in_flight.served { now } else { now + need.backoff() };
        self.next_due = Some(self.next_due.map_or(need.due, |held| held.min(need.due)));
    }

    /// What the stall report reads: how many roots are outstanding, and the one
    /// wanted for the oldest slot.
    pub(super) fn outstanding(&self) -> (usize, Option<OldestNeed>) {
        let oldest = self.needs.iter().min_by_key(|(_, need)| need.wanted_at).map(|(key, need)| {
            OldestNeed {
                root: key.root,
                kind: need.kind,
                wanted_at: need.wanted_at,
                attempts: need.attempts,
            }
        });
        (self.needs.len(), oldest)
    }

    pub(super) fn drive(
        &mut self,
        next_id: &mut u64,
        now: Instant,
        claim_covers: impl Fn(Slot) -> bool,
        emit: &mut impl FnMut(SyncAction) -> bool,
    ) {
        if self.next_due.is_none_or(|due| now < due) {
            return;
        }

        if let Some(key) = self.oldest_slot_due(now, &claim_covers) &&
            let Some(need) = self.needs.get_mut(&key)
        {
            drive_one(need, key, &mut self.in_flight, next_id, now, emit);
        }

        let mut next_due = None;
        for (key, need) in self.needs.iter_mut() {
            if need.due_now(now, &claim_covers) {
                drive_one(need, *key, &mut self.in_flight, next_id, now, emit);
            }
            if need.in_flight.is_none() {
                next_due = Some(next_due.map_or(need.due, |held: Instant| held.min(need.due)));
            }
        }
        self.next_due = next_due;
    }

    fn oldest_slot_due(
        &self,
        now: Instant,
        claim_covers: &impl Fn(Slot) -> bool,
    ) -> Option<NeedKey> {
        self.needs
            .iter()
            .filter(|(_, need)| need.due_now(now, claim_covers))
            .min_by_key(|(_, need)| need.wanted_at)
            .map(|(key, _)| *key)
    }
}

fn count_chase(kind: DataKind) {
    if kind == DataKind::Block {
        ControlCounters::BlocksChasedByRoot.inc();
    }
}

/// A chase nobody would carry, said once: the retry cadence would otherwise
/// repeat it every backoff for as long as no peer can serve the root.
fn report_unplaced(need: &Need, root: &[u8; 32]) {
    if need.attempts == 1 {
        silver_log::debug!(
            root = hex32(root),
            kind = ?need.kind,
            wanted_at = need.wanted_at,
            "by-root chase unplaced: no peer took it"
        );
    }
}

fn drive_one(
    need: &mut Need,
    key: NeedKey,
    in_flight: &mut FxHashMap<u64, NeedKey>,
    next_id: &mut u64,
    now: Instant,
    emit: &mut impl FnMut(SyncAction) -> bool,
) {
    count_chase(need.kind);
    let (request_id, action) = offer(need, key.root, next_id, now);
    if emit(action) {
        need.in_flight = Some(InFlight { request_id, served: false });
        in_flight.insert(request_id, key);
    } else {
        // Every remaining peer either answered empty or lacked capacity.
        // Clear exclusions so the next backoff round can retry them.
        need.empty_peers.clear();
        report_unplaced(need, &key.root);
    }
}

fn offer(need: &mut Need, root: [u8; 32], next_id: &mut u64, now: Instant) -> (u64, SyncAction) {
    need.empty_peers.retain(|entry| entry.until > now);
    let request_id = RequestId::next(need.kind, need.origin, next_id);
    need.due = now + need.backoff();
    need.attempts += 1;
    if need.attempts == 1 {
        silver_log::debug!(
            root = hex32(&root),
            kind = ?need.kind,
            origin = ?need.origin,
            wanted_at = need.wanted_at,
            "by-root chase started"
        );
    }
    if need.attempts == ATTEMPTS_BEFORE_REPORT {
        ControlCounters::RootNeedsStalled.inc();
        silver_log::warn!(
            root = hex32(&root),
            kind = ?need.kind,
            attempts = need.attempts,
            "by-root need unanswered; still escalating"
        );
    }
    (request_id, SyncAction::Request {
        request_id,
        request: need.request(root),
        exclude: need.empty_peers.iter().map(|entry| entry.peer).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: [u8; 32] = [1; 32];

    /// Generous enough that no test here is about the cap.
    const BY_ROOT_CAP: usize = 1024;

    fn want_block(needs: &mut ByRootRequests, root: [u8; 32], wanted_at: Slot, now: Instant) {
        needs.want(root, DataKind::Block, 0, Origin::Live, wanted_at, now);
    }

    fn want_envelope(needs: &mut ByRootRequests, root: [u8; 32], wanted_at: Slot, now: Instant) {
        needs.want(root, DataKind::Envelope, 0, Origin::Live, wanted_at, now);
    }

    fn drive(
        needs: &mut ByRootRequests,
        next_id: &mut u64,
        now: Instant,
        placed: bool,
    ) -> Vec<u64> {
        drive_under_claim(needs, next_id, now, placed, |_| false)
    }

    fn drive_under_claim(
        needs: &mut ByRootRequests,
        next_id: &mut u64,
        now: Instant,
        placed: bool,
        claim_covers: impl Fn(Slot) -> bool,
    ) -> Vec<u64> {
        let mut out = Vec::new();
        needs.drive(next_id, now, claim_covers, &mut |a| {
            if let SyncAction::Request { request_id, request, .. } = a {
                assert!(matches!(request.scope, Scope::Root(_)), "chased by root, never by range");
                out.push(if request.kind == DataKind::Columns { request_id } else { 0 });
            }
            placed
        });
        out
    }

    fn capture_one(
        needs: &mut ByRootRequests,
        next_id: &mut u64,
        at: Instant,
        placed: bool,
    ) -> Option<(u64, Vec<PeerConnectionId>)> {
        let mut got = None;
        needs.drive(next_id, at, |_| false, &mut |a| {
            if let SyncAction::Request { request_id, exclude, .. } = a {
                got = Some((request_id, exclude));
            }
            placed
        });
        got
    }

    fn want_columns(needs: &mut ByRootRequests, now: Instant, origin: Origin) {
        needs.want(ROOT, DataKind::Columns, 0b11, origin, 7, now - COLUMN_GOSSIP_WAIT_PERIOD);
    }

    /// Reporting tiles are meant to be capped by the pending buffer behind
    /// them, so the cap is normally slack. It is what stops a report with no
    /// buffer behind it from turning a local fault into unbounded outbound
    /// traffic — and what it sheds is the newest need, because the oldest is
    /// the one holding the tail.
    #[test]
    fn full_chase_set_sheds_the_newest_need() {
        let t0 = Instant::now();
        let (mut needs, mut next_id) = (ByRootRequests::new(2), 0);
        want_block(&mut needs, [1; 32], 10, t0);
        want_block(&mut needs, [2; 32], 11, t0);
        want_block(&mut needs, [3; 32], 12, t0);

        assert_eq!(needs.outstanding().0, 2, "the cap holds");
        assert_eq!(
            needs.outstanding().1.map(|oldest| oldest.wanted_at),
            Some(10),
            "and what it kept is the slot nearest the tail"
        );
        assert_eq!(
            drive(&mut needs, &mut next_id, t0, true).len(),
            2,
            "only what is tracked is chased"
        );

        // A root already tracked is still refreshed at the cap: it is not a
        // newcomer, and refusing it would drop a need we are already serving.
        want_block(&mut needs, [1; 32], 20, t0);
        assert_eq!(needs.outstanding().0, 2);
        assert_eq!(needs.outstanding().1.map(|oldest| oldest.wanted_at), Some(11));
    }

    /// A block arrives just before the last of its sidecars, so an immediate
    /// by-root would duplicate what the subnets are already delivering.
    #[test]
    fn live_column_need_waits_out_the_gossip_delay() {
        let t0 = Instant::now();
        let (mut needs, mut next_id) = (ByRootRequests::new(BY_ROOT_CAP), 0);
        needs.want(ROOT, DataKind::Columns, 0b11, Origin::Live, 7, t0);

        assert!(
            drive(&mut needs, &mut next_id, t0, true).is_empty(),
            "held while gossip may deliver"
        );
        assert_eq!(
            drive(&mut needs, &mut next_id, t0 + COLUMN_GOSSIP_WAIT_PERIOD, true).len(),
            1,
            "chased once the delay expires"
        );
    }

    /// Nothing else is fetching a parent nobody sent us, so there is nothing to
    /// wait for.
    #[test]
    fn parent_chase_is_not_delayed() {
        let t0 = Instant::now();
        let (mut needs, mut next_id) = (ByRootRequests::new(BY_ROOT_CAP), 0);
        want_block(&mut needs, ROOT, 9, t0);

        assert_eq!(drive(&mut needs, &mut next_id, t0, true).len(), 1, "asked straight away");
    }

    #[test]
    fn coverage_retires_a_column_need() {
        let t0 = Instant::now();
        let (mut needs, mut next_id) = (ByRootRequests::new(BY_ROOT_CAP), 0);
        want_columns(&mut needs, t0, Origin::Live);

        let ids = drive(&mut needs, &mut next_id, t0, true);
        assert_eq!(ids.len(), 1, "asked once");
        needs.retire(&ROOT, DataKind::Columns);

        assert!(
            drive(&mut needs, &mut next_id, t0 + COLUMN_RETRY * 4, true).is_empty(),
            "never asked again"
        );
    }

    /// The backoff is the engine's half of the throttle: PM caps how many
    /// column requests are out at once, and this keeps a refused one from
    /// being re-offered on the very next loop.
    #[test]
    fn column_need_backs_off_after_being_offered() {
        let t0 = Instant::now();
        let (mut needs, mut next_id) = (ByRootRequests::new(BY_ROOT_CAP), 0);
        want_columns(&mut needs, t0, Origin::Live);

        assert_eq!(drive(&mut needs, &mut next_id, t0, false).len(), 1, "offered");
        assert!(drive(&mut needs, &mut next_id, t0, false).is_empty(), "gated, not spinning");

        let later = t0 + COLUMN_RETRY + Duration::from_millis(1);
        assert_eq!(drive(&mut needs, &mut next_id, later, true).len(), 1, "re-offered");
    }

    /// Under PM's cap the order decides who waits, and the lowest slot owed is
    /// the one holding the tail. Hash order would let it starve behind slots
    /// the tail has already gone past.
    #[test]
    fn the_lowest_slot_owed_is_offered_first() {
        let t0 = Instant::now();
        let (mut needs, mut next_id) = (ByRootRequests::new(BY_ROOT_CAP), 0);
        for (root, slot) in [([9u8; 32], 90), ([2u8; 32], 20), ([5u8; 32], 50)] {
            needs.want(root, DataKind::Columns, 0b1, Origin::Live, slot, t0);
        }

        let mut order = Vec::new();
        needs.drive(&mut next_id, t0 + COLUMN_GOSSIP_WAIT_PERIOD, |_| false, &mut |a| {
            if let SyncAction::Request { request, .. } = a {
                let Scope::Root(root) = request.scope else { unreachable!() };
                order.push(root[0]);
            }
            true
        });
        assert_eq!(order.first(), Some(&2), "the slot holding the tail goes first");
        order.sort_unstable();
        assert_eq!(order, vec![2, 5, 9], "and nothing else was skipped");
    }

    /// Re-declaration is level-triggered and arrives per block, so it must not
    /// reset the backoff.
    #[test]
    fn redeclaring_a_need_does_not_reset_its_backoff() {
        let t0 = Instant::now();
        let (mut needs, mut next_id) = (ByRootRequests::new(BY_ROOT_CAP), 0);
        want_block(&mut needs, ROOT, 9, t0);

        assert_eq!(drive(&mut needs, &mut next_id, t0, true).len(), 1);
        want_block(&mut needs, ROOT, 9, t0);
        assert!(drive(&mut needs, &mut next_id, t0, true).is_empty(), "backoff survived");
    }

    #[test]
    fn claim_covering_the_slot_suppresses_a_live_by_root() {
        let t0 = Instant::now();
        let (mut needs, mut next_id) = (ByRootRequests::new(BY_ROOT_CAP), 0);
        want_columns(&mut needs, t0, Origin::Live);

        assert!(
            drive_under_claim(&mut needs, &mut next_id, t0, true, |slot| slot == 7).is_empty(),
            "the range claim delivers these columns"
        );
        assert_eq!(
            drive(&mut needs, &mut next_id, t0, true).len(),
            1,
            "asked once the claim is gone"
        );
    }

    /// Backfill columns are outside any forward claim's span, so a claim must
    /// not gate them.
    #[test]
    fn claim_does_not_suppress_a_backfill_by_root() {
        let t0 = Instant::now();
        let (mut needs, mut next_id) = (ByRootRequests::new(BY_ROOT_CAP), 0);
        want_columns(&mut needs, t0, Origin::Backfill);

        let ids = drive_under_claim(&mut needs, &mut next_id, t0, true, |slot| slot == 7);
        assert_eq!(ids.len(), 1);
        assert_eq!(
            RequestId::from(ids[0]).origin,
            Origin::Backfill,
            "issued under the backfill origin"
        );
    }

    /// An unmet need escalates for as long as it could still matter: there is
    /// no conceding path, so the only exits are coverage and finalization.
    #[test]
    fn unanswered_need_escalates_indefinitely() {
        let mut now = Instant::now();
        let (mut needs, mut next_id) = (ByRootRequests::new(BY_ROOT_CAP), 0);
        want_block(&mut needs, ROOT, 9, now);

        for _ in 0..ATTEMPTS_BEFORE_REPORT * 3 {
            let (rid, _) = capture_one(&mut needs, &mut next_id, now, true).expect("still asking");
            needs.on_terminator(rid, false, now);
            now += PARENT_CHASE_BACKOFF;
        }
    }

    #[test]
    fn in_flight_chase_is_not_duplicated_before_terminator() {
        let mut now = Instant::now();
        let (mut needs, mut next_id) = (ByRootRequests::new(BY_ROOT_CAP), 0);
        want_block(&mut needs, ROOT, 9, now);

        let (rid, _) =
            capture_one(&mut needs, &mut next_id, now, true).expect("first chase placed");

        // Even well past backoff, no duplicate request goes out while in flight.
        now += PARENT_CHASE_BACKOFF * 10;
        assert!(drive(&mut needs, &mut next_id, now, true).is_empty());

        // Once terminated unsuccessfully, it retries after backoff.
        needs.on_terminator(rid, false, now);
        assert!(drive(&mut needs, &mut next_id, now, true).is_empty(), "waits backoff on failure");
        now += PARENT_CHASE_BACKOFF;
        assert_eq!(drive(&mut needs, &mut next_id, now, true).len(), 1, "re-offered after backoff");
    }

    #[test]
    fn empty_terminator_excludes_peer_and_retries_immediately() {
        let now = Instant::now();
        let p1 = PeerConnectionId::new(1, 0);
        let p2 = PeerConnectionId::new(2, 0);
        let (mut needs, mut next_id) = (ByRootRequests::new(BY_ROOT_CAP), 0);
        want_block(&mut needs, ROOT, 9, now);

        let (rid1, ex1) = capture_one(&mut needs, &mut next_id, now, true).expect("first attempt");
        assert!(ex1.is_empty());

        // p1 answers Complete with 0 chunks (empty).
        needs.on_empty_attempt(rid1, p1, now);
        needs.on_terminator(rid1, true, now);
        let (rid2, ex2) = capture_one(&mut needs, &mut next_id, now, true)
            .expect("retries immediately without backoff");
        assert_eq!(ex2, vec![p1], "p1 excluded");

        // p2 also answers empty.
        needs.on_empty_attempt(rid2, p2, now);
        needs.on_terminator(rid2, true, now);
        let (_, ex3) =
            capture_one(&mut needs, &mut next_id, now, false).expect("tries remaining peers");
        assert_eq!(ex3, vec![p1, p2], "both p1 and p2 excluded");

        // Nobody left -> exclusions cleared so the next backoff round can retry.
        assert!(
            capture_one(&mut needs, &mut next_id, now, true).is_none(),
            "waits backoff before next round"
        );
        let (_, ex4) = capture_one(&mut needs, &mut next_id, now + PARENT_CHASE_BACKOFF, true)
            .expect("fresh round after backoff");
        assert!(ex4.is_empty(), "exclusions reset once all peers were exhausted");
    }

    #[test]
    fn served_terminator_does_not_exclude_peer() {
        let now = Instant::now();
        let (mut needs, mut next_id) = (ByRootRequests::new(BY_ROOT_CAP), 0);
        want_block(&mut needs, ROOT, 9, now);

        let (rid, _) = capture_one(&mut needs, &mut next_id, now, true).unwrap();

        needs.on_msg_served(rid);
        needs.on_terminator(rid, true, now);

        // Waits backoff (giving the tile time to retire it) and excludes nobody.
        assert!(drive(&mut needs, &mut next_id, now, true).is_empty());
        let (_, ex) = capture_one(&mut needs, &mut next_id, now + PARENT_CHASE_BACKOFF, true)
            .expect("retries after backoff");
        assert!(ex.is_empty());
    }

    /// A fanned-out column chase can have one peer serve its columns while a
    /// sibling answers cleanly with nothing. The empty sibling must still be
    /// excluded on the next chase for the remaining columns.
    #[test]
    fn partial_fanout_excludes_only_empty_peer_on_next_chase() {
        let now = Instant::now();
        let p_empty = PeerConnectionId::new(2, 0);
        let (mut needs, mut next_id) = (ByRootRequests::new(BY_ROOT_CAP), 0);
        want_columns(&mut needs, now, Origin::Live);

        let (rid, ex1) = capture_one(&mut needs, &mut next_id, now, true).expect("first chase");
        assert!(ex1.is_empty());

        // Peer 1 served some columns, peer 2 answered empty, then the aggregate
        // terminator arrived.
        needs.on_msg_served(rid);
        needs.on_empty_attempt(rid, p_empty, now);
        needs.on_terminator(rid, true, now);

        // Waits backoff since data was served, then excludes the empty peer.
        assert!(capture_one(&mut needs, &mut next_id, now, true).is_none());
        let (rid2, ex2) = capture_one(&mut needs, &mut next_id, now + COLUMN_RETRY, true)
            .expect("retries missing columns after backoff");
        assert_eq!(ex2, vec![p_empty], "empty sibling excluded while serving sibling is kept");

        // Even when retries keep placing part of the mask, the empty peer's
        // exclusion expires after EMPTY_PEER_COOLDOWN so it can be retried.
        needs.on_terminator(rid2, true, now + COLUMN_RETRY);
        let (_, ex3) = capture_one(&mut needs, &mut next_id, now + EMPTY_PEER_COOLDOWN, true)
            .expect("retries once cooldown elapses");
        assert!(ex3.is_empty(), "empty peer exclusion expires after cooldown");
    }

    /// `pending_blocks` keys children by parent root, so several blocks at
    /// different slots want one root. Taking the last declaration would let
    /// finalization drop the need while a later child still waits on it.
    #[test]
    fn later_wanter_outlives_an_earlier_declaration() {
        let now = Instant::now();
        let (mut needs, mut next_id) = (ByRootRequests::new(BY_ROOT_CAP), 0);
        want_block(&mut needs, ROOT, 200, now);
        want_block(&mut needs, ROOT, 100, now);

        needs.prune_settled(150, 0);
        assert_eq!(
            drive(&mut needs, &mut next_id, now, true).len(),
            1,
            "the slot-200 child still needs this parent"
        );
    }

    /// The leak this closes: beacon state drops a parked block at finalization
    /// and never tells the engine, so nothing else would ever clear the need.
    #[test]
    fn finalization_drops_needs_nothing_can_want_any_more() {
        let now = Instant::now();
        let (mut needs, mut next_id) = (ByRootRequests::new(BY_ROOT_CAP), 0);
        want_block(&mut needs, ROOT, 9, now);
        want_envelope(&mut needs, [2; 32], 40, now);
        needs.want([3; 32], DataKind::Columns, 0b1, Origin::Live, 12, now);

        needs.prune_settled(32, 0);

        assert_eq!(needs.needs.len(), 1, "only the need above the finalized slot survives");
        assert!(needs.needs.contains_key(&NeedKey { root: [2; 32], kind: DataKind::Envelope }));
        assert_eq!(drive(&mut needs, &mut next_id, now, true).len(), 1);
    }

    /// A finalized sync target settles columns up to its epoch, before local
    /// finalization gets there; blocks below it are still owed.
    #[test]
    fn data_availability_floor_drops_column_needs_only() {
        let now = Instant::now();
        let (mut needs, mut next_id) = (ByRootRequests::new(BY_ROOT_CAP), 0);
        want_block(&mut needs, ROOT, 40, now);
        needs.want([3; 32], DataKind::Columns, 0b1, Origin::Live, 40, now);

        needs.prune_settled(32, 64);

        assert_eq!(needs.needs.len(), 1);
        assert!(needs.needs.contains_key(&NeedKey { root: ROOT, kind: DataKind::Block }));
        assert_eq!(drive(&mut needs, &mut next_id, now, true).len(), 1);
    }

    /// Backfill runs below finalization by definition; storage clears those
    /// needs itself with `missing: 0`.
    #[test]
    fn finalization_does_not_drop_a_backfill_need() {
        let now = Instant::now();
        let (mut needs, mut next_id) = (ByRootRequests::new(BY_ROOT_CAP), 0);
        want_columns(&mut needs, now, Origin::Backfill);

        needs.prune_settled(u64::MAX, 0);
        assert_eq!(drive(&mut needs, &mut next_id, now, true).len(), 1, "still wanted");

        needs.retire(&ROOT, DataKind::Columns);
        assert!(needs.needs.is_empty(), "storage's own `Arrived` retires it");
    }

    /// A block's bytes and its columns are wanted for different reasons; the
    /// block arriving settles only the block.
    #[test]
    fn block_arrival_keeps_column_chase() {
        let t0 = Instant::now();
        let (mut needs, mut next_id) = (ByRootRequests::new(BY_ROOT_CAP), 0);
        want_columns(&mut needs, t0, Origin::Live);
        want_block(&mut needs, ROOT, 7, t0);

        needs.retire(&ROOT, DataKind::Block);

        assert_eq!(drive(&mut needs, &mut next_id, t0, true).len(), 1, "columns still wanted");
    }
}

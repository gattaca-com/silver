use std::time::{Duration, Instant};

use fxhash::FxHashMap;
use silver_common::{AvoidedPeers, DataKind, Origin, RequestId, Scope, SyncRequest, hex32};

use super::{ControlCounters, SyncAction, sync_window::Slot};

const COLUMN_RETRY: Duration = Duration::from_millis(3000);
const PARENT_CHASE_BACKOFF: Duration = Duration::from_millis(500);

/// Held before chasing a freshly-declared live column need.
const COLUMN_GOSSIP_WAIT_PERIOD: Duration = Duration::from_millis(400);

const ATTEMPTS_BEFORE_REPORT: u32 = 8;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct NeedKey {
    root: [u8; 32],
    kind: DataKind,
    origin: Origin,
}

impl NeedKey {
    fn live(root: [u8; 32], kind: DataKind) -> Self {
        Self { root, kind, origin: Origin::Live }
    }

    fn delay(self) -> Duration {
        match (self.kind, self.origin) {
            (DataKind::Columns, Origin::Live) => COLUMN_GOSSIP_WAIT_PERIOD,
            _ => Duration::ZERO,
        }
    }

    fn backoff(self) -> Duration {
        match self.kind {
            DataKind::Columns => COLUMN_RETRY,
            DataKind::Block | DataKind::Envelope => PARENT_CHASE_BACKOFF,
        }
    }

    fn covered(self, slot: Slot, claim_covers: &impl Fn(Slot) -> bool) -> bool {
        self.kind == DataKind::Columns && self.origin == Origin::Live && claim_covers(slot)
    }
}

#[derive(Clone, Copy)]
pub(super) enum Reason {
    Lookup,
    Dependency,
    Missing(Origin),
    LostColumn,
    Target,
}

struct Lookup {
    slot: Slot,
    columns: u128,
    expires: Instant,
}

struct Need {
    // Live slots are strictly above finality. Zero means this reason is absent.
    repair: Slot,
    dependency: Slot,
    target: Slot,
    columns: u128,
    lost_columns: u128,
    lookup: Option<Lookup>,
    due: Instant,
    attempts: u32,
}

impl Need {
    fn new(due: Instant) -> Self {
        Self {
            repair: 0,
            dependency: 0,
            target: 0,
            columns: 0,
            lost_columns: 0,
            lookup: None,
            due,
            attempts: 0,
        }
    }

    fn record(&mut self, reason: Reason, slot: Slot, columns: u128, expires: Instant) {
        match reason {
            Reason::Lookup => {
                let hint = self.lookup.get_or_insert(Lookup { slot, columns, expires });
                if hint.slot == slot {
                    hint.columns |= columns;
                }
            }
            Reason::Dependency => self.dependency = slot,
            Reason::Target => self.target = slot,
            Reason::Missing(_) => {
                self.repair = self.repair.max(slot);
                self.columns = columns;
            }
            Reason::LostColumn => {
                self.repair = self.repair.max(slot);
                self.lost_columns |= columns;
            }
        }
    }

    fn wanted_at(&self) -> Slot {
        // A child's slot is only an upper bound on the missing parent.
        match (self.repair, self.target) {
            (0, 0) if self.dependency != 0 => self.dependency,
            (0, 0) => self.lookup.as_ref().map_or(0, |hint| hint.slot),
            (a, 0) | (0, a) => a,
            (a, b) => a.min(b),
        }
    }

    fn columns(&self) -> u128 {
        if self.repair != 0 {
            self.columns | self.lost_columns
        } else {
            self.lookup.as_ref().map_or(0, |hint| hint.columns)
        }
    }

    fn ordinary(&self) -> bool {
        self.repair != 0 || self.dependency != 0 || self.lookup.is_some()
    }

    fn prune(&mut self, floor: Slot) {
        if self.dependency <= floor {
            self.dependency = 0;
        }
        if self.repair <= floor {
            self.repair = 0;
            self.columns = 0;
            self.lost_columns = 0;
        }
        if self.target <= floor {
            self.target = 0;
        }
        self.lookup.take_if(|hint| hint.slot <= floor);
    }

    fn offer(&mut self, key: NeedKey, next_id: &mut u64, now: Instant) -> SyncAction {
        let request_id = RequestId::next(key.kind, key.origin, next_id);
        self.due = now + key.backoff();
        self.attempts += 1;
        if self.attempts == 1 {
            silver_log::debug!(
                root = hex32(&key.root),
                kind = ?key.kind,
                origin = ?key.origin,
                wanted_at = self.wanted_at(),
                "by-root chase started"
            );
        }
        if self.attempts == ATTEMPTS_BEFORE_REPORT {
            ControlCounters::RootNeedsStalled.inc();
            silver_log::warn!(
                root = hex32(&key.root),
                kind = ?key.kind,
                attempts = self.attempts,
                "by-root need unanswered; still escalating"
            );
        }
        SyncAction::Request {
            request_id,
            request: SyncRequest {
                kind: key.kind,
                origin: key.origin,
                scope: Scope::Root { root: key.root, slot: self.wanted_at() },
                columns: self.columns(),
            },
            exclude: None,
            avoid: AvoidedPeers::default(),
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
    next_due: Option<Instant>,
    next_expiry: Option<Instant>,
    lookup_ttl: Duration,
    // A target with another live reason uses an ordinary place, so
    // changing the target can always use the reserved one.
    ordinary: usize,
    cap: usize,
}

impl ByRootRequests {
    pub(super) fn new(cap: usize, lookup_ttl: Duration) -> Self {
        Self {
            needs: FxHashMap::default(),
            next_due: None,
            next_expiry: None,
            lookup_ttl,
            ordinary: 0,
            cap,
        }
    }

    fn make_room(&mut self, reason: Reason) -> bool {
        if self.ordinary < self.cap {
            return true;
        }
        if matches!(reason, Reason::Lookup) {
            return false;
        }
        let Some((&key, _)) = self
            .needs
            .iter()
            .find(|(_, need)| need.lookup.is_some() && need.repair == 0 && need.dependency == 0)
        else {
            return false
        };
        self.release(key.root, key.kind, |need| need.lookup = None);
        true
    }

    pub(super) fn want(
        &mut self,
        root: [u8; 32],
        kind: DataKind,
        columns: u128,
        reason: Reason,
        slot: Slot,
        now: Instant,
    ) {
        debug_assert!(kind != DataKind::Columns || columns != 0);
        self.expire(now);
        let origin = match reason {
            Reason::Missing(origin) => origin,
            _ => Origin::Live,
        };
        let key = NeedKey { root, kind, origin };
        let ordinary = origin == Origin::Live &&
            !matches!(reason, Reason::Target) &&
            !self.needs.get(&key).is_some_and(Need::ordinary);
        if ordinary && !self.make_room(reason) {
            ControlCounters::RootNeedsRefused.inc();
            silver_log::warn!(
                root = hex32(&root),
                ?kind,
                wanted_at = slot,
                cap = self.cap,
                "by-root chases are full; not chasing this root"
            );
            return;
        }
        self.ordinary += usize::from(ordinary);
        let need = self.needs.entry(key).or_insert_with(|| {
            let due = now + key.delay();
            self.next_due = Some(self.next_due.map_or(due, |held| held.min(due)));
            Need::new(due)
        });
        need.record(reason, slot, columns, now + self.lookup_ttl);
        if let Some(lookup) = &need.lookup {
            self.next_expiry =
                Some(self.next_expiry.map_or(lookup.expires, |held| held.min(lookup.expires)));
        }
        ControlCounters::RootNeedsTracked.set(self.needs.len() as u64);
    }

    pub(super) fn want_target(&mut self, root: [u8; 32], slot: Slot, now: Instant) {
        if let Some(need) = self.needs.get_mut(&NeedKey::live(root, DataKind::Block)) {
            need.target = slot;
            return;
        }
        self.want(root, DataKind::Block, 0, Reason::Target, slot, now);
    }

    pub(super) fn retire_target(&mut self, root: [u8; 32]) {
        self.release(root, DataKind::Block, |need| need.target = 0);
    }

    pub(super) fn release_dependency(&mut self, root: [u8; 32], kind: DataKind) {
        self.release(root, kind, |need| need.dependency = 0);
    }

    fn release(&mut self, root: [u8; 32], kind: DataKind, release: impl FnOnce(&mut Need)) {
        let key = NeedKey::live(root, kind);
        let Some(need) = self.needs.get_mut(&key) else { return };
        let ordinary = need.ordinary();
        release(need);
        if ordinary && !need.ordinary() {
            self.ordinary -= 1;
        }
        if need.wanted_at() == 0 {
            self.needs.remove(&key);
            ControlCounters::RootNeedsTracked.set(self.needs.len() as u64);
        }
    }

    pub(super) fn retire(&mut self, root: &[u8; 32], kind: DataKind, origin: Origin) {
        if let Some(need) = self.needs.remove(&NeedKey { root: *root, kind, origin }) {
            if origin == Origin::Live && need.ordinary() {
                self.ordinary -= 1;
            }
            silver_log::debug!(
                root = hex32(root),
                ?kind,
                wanted_at = need.wanted_at(),
                attempts = need.attempts,
                "by-root chase answered"
            );
            ControlCounters::RootNeedsTracked.set(self.needs.len() as u64);
        }
    }

    pub(super) fn retire_all(&mut self, root: &[u8; 32]) {
        for kind in DataKind::ALL {
            self.retire(root, kind, Origin::Live);
        }
    }

    fn prune_live(&mut self, mut prune: impl FnMut(DataKind, &mut Need)) {
        self.ordinary = 0;
        self.next_expiry = None;
        self.needs.retain(|key, need| {
            if key.origin == Origin::Backfill {
                return true;
            }
            prune(key.kind, need);
            if let Some(hint) = &need.lookup {
                self.next_expiry =
                    Some(self.next_expiry.map_or(hint.expires, |held| held.min(hint.expires)));
            }
            self.ordinary += usize::from(need.ordinary());
            need.wanted_at() != 0
        });
        ControlCounters::RootNeedsTracked.set(self.needs.len() as u64);
    }

    pub(super) fn expire(&mut self, now: Instant) {
        if self.next_expiry.is_some_and(|expiry| now >= expiry) {
            self.prune_live(|_, need| {
                need.lookup.take_if(|hint| now >= hint.expires);
            });
        }
    }

    pub(super) fn prune_settled(&mut self, finalized_slot: Slot, data_availability_floor: Slot) {
        self.prune_live(|kind, need| {
            need.prune(match kind {
                DataKind::Columns => finalized_slot.max(data_availability_floor),
                DataKind::Block | DataKind::Envelope => finalized_slot,
            });
        });
    }

    pub(super) fn outstanding(&self) -> (usize, Option<OldestNeed>) {
        let oldest =
            self.needs.iter().min_by_key(|(_, need)| need.wanted_at()).map(|(key, need)| {
                OldestNeed {
                    root: key.root,
                    kind: key.kind,
                    wanted_at: need.wanted_at(),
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
        self.expire(now);
        if self.next_due.is_none_or(|due| now < due) {
            return;
        }
        let eligible = |key: &NeedKey, need: &Need| {
            now >= need.due && !key.covered(need.wanted_at(), &claim_covers)
        };
        let mut offer = |key: &NeedKey, need: &mut Need| {
            if key.kind == DataKind::Block {
                ControlCounters::BlocksChasedByRoot.inc();
            }
            let placed = emit(need.offer(*key, next_id, now));
            if !placed && need.attempts == 1 {
                silver_log::debug!(
                    root = hex32(&key.root),
                    kind = ?key.kind,
                    wanted_at = need.wanted_at(),
                    "by-root chase unplaced: no peer took it"
                );
            }
        };
        if let Some((key, need)) = self
            .needs
            .iter_mut()
            .filter(|(key, need)| eligible(key, need))
            .min_by_key(|(_, need)| need.wanted_at())
        {
            offer(key, need);
        }

        self.next_due = None;
        for (key, need) in self.needs.iter_mut() {
            if eligible(key, need) {
                offer(key, need);
            }
            self.next_due = Some(self.next_due.map_or(need.due, |held| held.min(need.due)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: [u8; 32] = [1; 32];

    /// Generous enough that no test here is about the cap.
    const BY_ROOT_CAP: usize = 1024;
    const LOOKUP_TTL: Duration = Duration::from_secs(36);

    fn want_block(needs: &mut ByRootRequests, root: [u8; 32], wanted_at: Slot, now: Instant) {
        needs.want(root, DataKind::Block, 0, Reason::Missing(Origin::Live), wanted_at, now);
    }

    fn want_envelope(needs: &mut ByRootRequests, root: [u8; 32], wanted_at: Slot, now: Instant) {
        needs.want(root, DataKind::Envelope, 0, Reason::Missing(Origin::Live), wanted_at, now);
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
                assert!(
                    matches!(request.scope, Scope::Root { .. }),
                    "chased by root, never by range"
                );
                out.push(if request.kind == DataKind::Columns { request_id } else { 0 });
            }
            placed
        });
        out
    }

    fn want_columns(needs: &mut ByRootRequests, now: Instant, origin: Origin) {
        needs.want(
            ROOT,
            DataKind::Columns,
            0b11,
            Reason::Missing(origin),
            7,
            now - COLUMN_GOSSIP_WAIT_PERIOD,
        );
    }

    #[test]
    fn hints_expire_at_first_admission_even_during_backoff_or_a_claim() {
        let now = Instant::now();
        let mut needs = ByRootRequests::new(3, LOOKUP_TTL);
        for kind in DataKind::ALL {
            let columns = u128::from(kind == DataKind::Columns);
            needs.want(ROOT, kind, columns, Reason::Lookup, 1, now);
            needs.want(ROOT, kind, columns, Reason::Lookup, 2, now + LOOKUP_TTL / 2);
        }
        let almost = now + LOOKUP_TTL - Duration::from_millis(1);
        assert_eq!(drive_under_claim(&mut needs, &mut 0, almost, false, |_| true).len(), 2);
        assert_eq!(needs.outstanding().0, 3);
        assert!(drive(&mut needs, &mut 0, now + LOOKUP_TTL, true).is_empty());
        assert_eq!(needs.outstanding().0, 0);
    }

    #[test]
    fn promotion_preserves_backoff_and_protects_repair_columns_from_hints() {
        let now = Instant::now();
        let mut needs = ByRootRequests::new(1, LOOKUP_TTL);
        let kind = DataKind::Columns;
        needs.want(ROOT, kind, 0b001, Reason::Lookup, 10, now);
        needs.want(ROOT, kind, 0b110, Reason::Lookup, 10, now);
        needs.want(ROOT, kind, 0b1000, Reason::Lookup, 11, now);
        assert_eq!(needs.needs[&NeedKey::live(ROOT, kind)].columns(), 0b111);
        let first = now + COLUMN_GOSSIP_WAIT_PERIOD;
        assert_eq!(drive(&mut needs, &mut 0, first, false).len(), 1);
        for (mask, reason) in [
            (0b0111, Reason::Missing(Origin::Live)),
            (0b1000, Reason::LostColumn),
            (0b0011, Reason::Missing(Origin::Live)),
        ] {
            needs.want(ROOT, kind, mask, reason, 10, first);
        }
        needs.want(ROOT, kind, 0b100, Reason::Lookup, 12, first);
        assert!(drive(&mut needs, &mut 0, first + COLUMN_GOSSIP_WAIT_PERIOD, true).is_empty());
        assert_eq!(needs.outstanding().1.unwrap().attempts, 1);
        for at in [first + COLUMN_RETRY, now + LOOKUP_TTL] {
            let mut emitted = Vec::new();
            needs.drive(&mut 0, at, |_| false, &mut |action| {
                if let SyncAction::Request { request, .. } = action {
                    emitted.push((request.scope, request.columns));
                }
                true
            });
            assert_eq!(emitted, [(Scope::Root { root: ROOT, slot: 10 }, 0b1011)]);
        }
    }

    #[test]
    fn retained_work_displaces_hints_and_leaves_room_for_target_and_history() {
        let now = Instant::now();
        let mut needs = ByRootRequests::new(3, LOOKUP_TTL);
        let kind = DataKind::Block;
        for i in 1..=4 {
            needs.want([i; 32], kind, 0, Reason::Lookup, 9, now);
        }
        assert_eq!(needs.outstanding().0, 3);
        needs.want(ROOT, kind, 0, Reason::Dependency, 10, now);
        needs.want_target([4; 32], 11, now);
        needs.want(ROOT, kind, 0, Reason::Missing(Origin::Backfill), 0, now);
        needs.want([5; 32], kind, 0, Reason::Dependency, 12, now);
        want_block(&mut needs, [6; 32], 13, now);
        assert_eq!(needs.outstanding().0, 5);
        assert_eq!(drive(&mut needs, &mut 0, now + LOOKUP_TTL, true).len(), 5);
        for i in [1, 4, 5, 6] {
            assert!(needs.needs.contains_key(&NeedKey::live([i; 32], kind)));
        }
        needs.release_dependency(ROOT, kind);
        needs.retire_target([4; 32]);
        needs.want_target([7; 32], 14, now);
        needs.want([8; 32], kind, 0, Reason::Lookup, 15, now);
        assert_eq!(needs.outstanding().0, 5);
    }

    #[test]
    fn expiry_frees_capacity_before_the_next_drive() {
        let now = Instant::now();
        let mut needs = ByRootRequests::new(1, LOOKUP_TTL);
        needs.want(ROOT, DataKind::Block, 0, Reason::Lookup, 7, now);
        needs.want([2; 32], DataKind::Block, 0, Reason::Lookup, 9, now + LOOKUP_TTL);
        assert_eq!(needs.outstanding().1.unwrap().root, [2; 32]);
    }

    #[test]
    fn replacing_a_target_keeps_only_unexpired_independent_reasons() {
        let now = Instant::now();
        for target_first in [false, true] {
            let mut needs = ByRootRequests::new(1, LOOKUP_TTL);
            if target_first {
                needs.want_target(ROOT, 10, now);
            }
            needs.want(ROOT, DataKind::Block, 0, Reason::Lookup, 12, now);
            needs.want_target(ROOT, 10, now);
            assert_eq!(drive(&mut needs, &mut 0, now, true).len(), 1);
            needs.retire_target(ROOT);
            assert_eq!(needs.outstanding().1.unwrap().wanted_at, 12);
            needs.want_target(ROOT, 10, now);
            assert!(drive(&mut needs, &mut 0, now, true).is_empty());
            assert_eq!(drive(&mut needs, &mut 0, now + LOOKUP_TTL, true).len(), 1);
            assert_eq!(needs.outstanding().1.unwrap().wanted_at, 10);
            needs.retire_target(ROOT);
            assert_eq!(needs.outstanding().0, 0);
        }
    }

    #[test]
    fn a_hint_sharing_a_target_can_still_yield_its_place_to_a_child() {
        let now = Instant::now();
        let mut needs = ByRootRequests::new(1, LOOKUP_TTL);
        needs.want_target(ROOT, 10, now);
        needs.want(ROOT, DataKind::Block, 0, Reason::Lookup, 10, now);
        needs.want([2; 32], DataKind::Block, 0, Reason::Dependency, 11, now);
        assert_eq!(drive(&mut needs, &mut 0, now, true).len(), 2);
        needs.retire_target(ROOT);
        assert_eq!(needs.outstanding().0, 1);
        assert_eq!(needs.outstanding().1.unwrap().root, [2; 32]);
    }

    /// Reporting tiles are meant to be capped by the pending buffer behind
    /// them, so the cap is normally slack. It is what stops a report with no
    /// buffer behind it from turning a local fault into unbounded outbound
    /// traffic — and what it sheds is the newest need, because the oldest is
    /// the one holding the tail.
    #[test]
    fn full_chase_set_sheds_the_newest_need() {
        let t0 = Instant::now();
        let (mut needs, mut next_id) = (ByRootRequests::new(2, LOOKUP_TTL), 0);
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
        let (mut needs, mut next_id) = (ByRootRequests::new(BY_ROOT_CAP, LOOKUP_TTL), 0);
        needs.want(ROOT, DataKind::Columns, 0b11, Reason::Missing(Origin::Live), 7, t0);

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
        let (mut needs, mut next_id) = (ByRootRequests::new(BY_ROOT_CAP, LOOKUP_TTL), 0);
        want_block(&mut needs, ROOT, 9, t0);

        assert_eq!(drive(&mut needs, &mut next_id, t0, true).len(), 1, "asked straight away");
    }

    #[test]
    fn coverage_retires_a_column_need() {
        let t0 = Instant::now();
        let (mut needs, mut next_id) = (ByRootRequests::new(BY_ROOT_CAP, LOOKUP_TTL), 0);
        want_columns(&mut needs, t0, Origin::Live);

        let ids = drive(&mut needs, &mut next_id, t0, true);
        assert_eq!(ids.len(), 1, "asked once");
        needs.retire(&ROOT, DataKind::Columns, Origin::Live);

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
        let (mut needs, mut next_id) = (ByRootRequests::new(BY_ROOT_CAP, LOOKUP_TTL), 0);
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
        let (mut needs, mut next_id) = (ByRootRequests::new(BY_ROOT_CAP, LOOKUP_TTL), 0);
        for (root, slot) in [([9u8; 32], 90), ([2u8; 32], 20), ([5u8; 32], 50)] {
            needs.want(root, DataKind::Columns, 0b1, Reason::Missing(Origin::Live), slot, t0);
        }

        let mut order = Vec::new();
        needs.drive(&mut next_id, t0 + COLUMN_GOSSIP_WAIT_PERIOD, |_| false, &mut |a| {
            if let SyncAction::Request { request, .. } = a {
                let Scope::Root { root, slot } = request.scope else { unreachable!() };
                order.push((root[0], slot));
            }
            true
        });
        assert_eq!(order.first(), Some(&(2, 20)), "the slot holding the tail goes first");
        order.sort_unstable();
        assert_eq!(order, vec![(2, 20), (5, 50), (9, 90)], "each root carries its slot");
    }

    /// Re-declaration is level-triggered and arrives per block, so it must not
    /// reset the backoff.
    #[test]
    fn redeclaring_a_need_does_not_reset_its_backoff() {
        let t0 = Instant::now();
        let (mut needs, mut next_id) = (ByRootRequests::new(BY_ROOT_CAP, LOOKUP_TTL), 0);
        want_block(&mut needs, ROOT, 9, t0);

        assert_eq!(drive(&mut needs, &mut next_id, t0, true).len(), 1);
        want_block(&mut needs, ROOT, 9, t0);
        assert!(drive(&mut needs, &mut next_id, t0, true).is_empty(), "backoff survived");
    }

    #[test]
    fn claim_covering_the_slot_suppresses_a_live_by_root() {
        let t0 = Instant::now();
        let (mut needs, mut next_id) = (ByRootRequests::new(BY_ROOT_CAP, LOOKUP_TTL), 0);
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
        let (mut needs, mut next_id) = (ByRootRequests::new(BY_ROOT_CAP, LOOKUP_TTL), 0);
        want_columns(&mut needs, t0, Origin::Backfill);

        let ids = drive_under_claim(&mut needs, &mut next_id, t0, true, |slot| slot == 7);
        assert_eq!(ids.len(), 1);
        assert_eq!(
            RequestId::from(ids[0]).origin,
            Origin::Backfill,
            "issued under the backfill origin"
        );
    }

    #[test]
    fn an_unanswered_repair_keeps_escalating() {
        let mut now = Instant::now();
        let (mut needs, mut next_id) = (ByRootRequests::new(BY_ROOT_CAP, LOOKUP_TTL), 0);
        want_block(&mut needs, ROOT, 9, now);

        for _ in 0..ATTEMPTS_BEFORE_REPORT * 3 {
            assert_eq!(drive(&mut needs, &mut next_id, now, true).len(), 1, "still asking");
            now += PARENT_CHASE_BACKOFF;
        }
    }

    #[test]
    fn latest_bucket_snapshot_replaces_the_expired_child_slot() {
        let now = Instant::now();
        let mut needs = ByRootRequests::new(1, LOOKUP_TTL);
        needs.want(ROOT, DataKind::Block, 0, Reason::Dependency, 200, now);
        needs.want(ROOT, DataKind::Block, 0, Reason::Dependency, 100, now);
        needs.prune_settled(150, 0);
        assert_eq!(needs.outstanding().0, 0);
    }

    #[test]
    fn an_expired_hint_cannot_swallow_a_fresh_vote_before_drive() {
        let now = Instant::now();
        let mut needs = ByRootRequests::new(1, LOOKUP_TTL);
        needs.want(ROOT, DataKind::Block, 0, Reason::Lookup, 10, now);
        let later = now + LOOKUP_TTL;
        needs.want(ROOT, DataKind::Block, 0, Reason::Lookup, 13, later);
        assert_eq!(needs.outstanding().1.unwrap().wanted_at, 13);
        assert_eq!(drive(&mut needs, &mut 0, later, true).len(), 1);
    }

    #[test]
    fn known_target_slot_wins_until_only_its_child_remains() {
        for first in [true, false] {
            let now = Instant::now();
            let mut needs = ByRootRequests::new(1, LOOKUP_TTL);
            if first {
                needs.want_target(ROOT, 65, now);
            }
            needs.want(ROOT, DataKind::Block, 0, Reason::Dependency, 100, now);
            needs.want_target(ROOT, 65, now);
            assert_eq!(needs.outstanding().1.unwrap().wanted_at, 65);
            needs.retire_target(ROOT);
            assert_eq!(needs.outstanding().1.unwrap().wanted_at, 100);
        }
    }

    /// The leak this closes: beacon state drops a parked block at finalization
    /// and never tells the engine, so nothing else would ever clear the need.
    #[test]
    fn finalization_drops_needs_nothing_can_want_any_more() {
        let now = Instant::now();
        let (mut needs, mut next_id) = (ByRootRequests::new(BY_ROOT_CAP, LOOKUP_TTL), 0);
        want_block(&mut needs, ROOT, 9, now);
        want_envelope(&mut needs, [2; 32], 40, now);
        needs.want([3; 32], DataKind::Columns, 0b1, Reason::Missing(Origin::Live), 12, now);

        needs.prune_settled(32, 0);

        assert_eq!(needs.needs.len(), 1, "only the need above the finalized slot survives");
        assert!(needs.needs.contains_key(&NeedKey::live([2; 32], DataKind::Envelope)));
        assert_eq!(drive(&mut needs, &mut next_id, now, true).len(), 1);
    }

    /// A finalized sync target settles columns up to its epoch, before local
    /// finalization gets there; blocks below it are still owed.
    #[test]
    fn data_availability_floor_drops_column_needs_only() {
        let now = Instant::now();
        let (mut needs, mut next_id) = (ByRootRequests::new(BY_ROOT_CAP, LOOKUP_TTL), 0);
        want_block(&mut needs, ROOT, 40, now);
        needs.want([3; 32], DataKind::Columns, 0b1, Reason::Missing(Origin::Live), 40, now);

        needs.prune_settled(32, 64);

        assert_eq!(needs.needs.len(), 1);
        assert!(needs.needs.contains_key(&NeedKey::live(ROOT, DataKind::Block)));
        assert_eq!(drive(&mut needs, &mut next_id, now, true).len(), 1);
    }

    /// Backfill runs below finalization by definition; storage clears those
    /// needs itself with `missing: 0`.
    #[test]
    fn finalization_does_not_drop_a_backfill_need() {
        let now = Instant::now();
        let (mut needs, mut next_id) = (ByRootRequests::new(BY_ROOT_CAP, LOOKUP_TTL), 0);
        want_columns(&mut needs, now, Origin::Backfill);

        needs.prune_settled(u64::MAX, 0);
        assert_eq!(drive(&mut needs, &mut next_id, now, true).len(), 1, "still wanted");

        needs.retire(&ROOT, DataKind::Columns, Origin::Backfill);
        assert!(needs.needs.is_empty(), "storage's own `Arrived` retires it");
    }

    /// A block's bytes and its columns are wanted for different reasons; the
    /// block arriving settles only the block.
    #[test]
    fn block_arrival_keeps_column_chase() {
        let t0 = Instant::now();
        let (mut needs, mut next_id) = (ByRootRequests::new(BY_ROOT_CAP, LOOKUP_TTL), 0);
        want_columns(&mut needs, t0, Origin::Live);
        want_block(&mut needs, ROOT, 7, t0);

        needs.retire(&ROOT, DataKind::Block, Origin::Live);

        assert_eq!(drive(&mut needs, &mut next_id, t0, true).len(), 1, "columns still wanted");
    }
}

//! Fixed offered load. Usage: relay_replay <ring|arena> <capacity bytes>
//! <trace.csv> [descriptors]. Set VERIFY_ALL=1 to check every payload byte.
mod stores;

use std::{env, fs, time::Instant};

use bytes::Bytes;
use rustc_hash::FxHashMap;
use serde::Serialize;
use silver_relay_pool::{MAX_GOSSIP_FRAME_SIZE, Refused};
use stores::{Pooled, Ring, Store};

// Match the allocator selected by the Silver binary, including for TCache.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

const ACCEPT: usize = 0;
const REJECT: usize = 1;
const LOCAL: usize = 2;
const STALL: usize = 3;
const MS: u64 = 1_000_000;

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
enum Action {
    EndSend,
    Expire,
    Abort,
    Verdict,
    Arrive,
}

#[derive(Clone, Copy)]
struct Row {
    kind: usize,
    len: usize,
}

struct Trace {
    rows: Vec<Row>,
    events: Vec<(u64, Action, usize)>,
}

impl Trace {
    fn parse(input: &str) -> Self {
        let mut lines = input.lines();
        assert_eq!(lines.next(), Some("ns,kind,bytes,verdict_ns,strict_until_ns,end_ns"));
        let mut rows = Vec::new();
        let mut events = Vec::new();
        for (i, line) in lines.enumerate() {
            let mut fields = line.split(',').map(|s| s.parse::<u64>().unwrap());
            let [t, k, n, v, strict, end] = std::array::from_fn(|_| fields.next().unwrap());
            let row = Row { kind: k as usize, len: n as usize };
            assert!(fields.next().is_none() && (1..=MAX_GOSSIP_FRAME_SIZE).contains(&row.len));
            rows.push(row);
            events.push((t, Action::Arrive, i));
            if matches!(row.kind, ACCEPT | REJECT) {
                assert!(v > t);
                events.push((v, Action::Verdict, i));
            }
            match row.kind {
                STALL => {
                    assert!(end > t);
                    events.push((end, Action::Abort, i));
                }
                ACCEPT | LOCAL => {
                    let (send, expiry) =
                        if row.kind == LOCAL { (t, t + MS) } else { (v, v + 8000 * MS) };
                    assert_eq!(end, strict.max(expiry));
                    events.push((expiry, Action::Expire, i));
                    events.push((strict.max(send + MS), Action::EndSend, i));
                }
                REJECT => assert_eq!(v, end),
                _ => panic!("invalid traffic kind"),
            }
        }
        events.sort_unstable();
        Self { rows, events }
    }
}

#[derive(Default, Serialize)]
struct Stats {
    // Per-kind arrays are [accepted, rejected, local, unfinished].
    offered: [usize; 4],
    refused: [usize; 4],
    expired: [usize; 4],
    retained: [usize; 4],
    missing_at_verdict: usize,
    timeouts: usize,
    send_fail: usize,
    written_bytes: usize,
    descriptor_fail: usize,
    fragmentation_fail: usize,
    free_at_fragmentation: usize,
    hole_at_fragmentation: usize,
    #[serde(skip)]
    snapshot_needed: bool,
    peak_charged: usize,
    peak_descriptors: usize,
    elapsed_ns: u128,
}

impl Stats {
    fn fail(&mut self, kind: usize, why: Refused) {
        self.refused[kind] += 1;
        match why {
            Refused::Bytes => {}
            Refused::Fragmentation => {
                self.snapshot_needed = self.fragmentation_fail == 0;
                self.fragmentation_fail += 1;
            }
            Refused::Descriptors => self.descriptor_fail += 1,
            Refused::InvalidLength => unreachable!(),
        }
    }
}

fn replay(mut store: impl Store, trace: Trace, verify_all: bool) -> Stats {
    let mut stats = Stats::default();
    let mut pending = FxHashMap::default();
    let mut cached = FxHashMap::default();
    let mut sends = FxHashMap::<usize, Bytes>::default();
    let mut writers = FxHashMap::default();
    let mut pointers = vec![0; trace.rows.len()];
    let start = Instant::now();
    for (now, action, i) in trace.events {
        let row = trace.rows[i];
        let Row { kind, len } = row;
        let check = |buf: &[u8], ptr: usize| {
            assert_eq!(buf.len(), len);
            assert_eq!(buf.as_ptr() as usize, ptr);
            assert_eq!(buf[len - 1], (i >> 8) as u8);
            if verify_all {
                assert!(buf[..len - 1].iter().all(|&b| b == i as u8));
            } else if len > 1 {
                assert_eq!(buf[0], i as u8);
            }
        };
        store.begin(now, &mut stats);
        let mut ready = None;
        match action {
            Action::Arrive => {
                stats.offered[kind] += 1;
                if kind == STALL {
                    match store.reserve(len) {
                        Ok(writer) => {
                            writers.insert(i, writer);
                        }
                        Err(why) => stats.fail(kind, why),
                    }
                } else {
                    match store.write(row, |buf| {
                        pointers[i] = buf.as_ptr() as usize;
                        buf.fill(i as u8);
                        buf[len - 1] = (i >> 8) as u8;
                    }) {
                        Ok(frame) => {
                            stats.written_bytes += len;
                            if kind == LOCAL {
                                ready = Some(frame);
                            } else {
                                pending.insert(i, frame);
                            }
                        }
                        Err(why) => stats.fail(kind, why),
                    }
                }
                store.sample(&mut stats);
            }
            Action::Verdict => {
                if let Some(frame) = pending.remove(&i) {
                    if kind == ACCEPT {
                        ready = Some(frame);
                    } else {
                        store.reject(frame);
                    }
                }
            }
            Action::Abort => {
                if let Some(writer) = writers.remove(&i) {
                    store.abort(writer);
                }
            }
            Action::Expire => {
                if let Some(frame) = cached.remove(&i) {
                    if store.retained(&frame, |buf| check(buf, pointers[i])) {
                        stats.retained[kind] += 1;
                    } else {
                        stats.expired[kind] += 1;
                    }
                }
            }
            Action::EndSend => {
                if let Some(bytes) = sends.remove(&i) {
                    check(&bytes, pointers[i]);
                }
            }
        }
        if let Some(frame) = ready {
            if let Some(entry) = store.approve(frame) {
                if let Some(bytes) = store.send(&entry, len) {
                    check(&bytes, pointers[i]);
                    sends.insert(i, bytes);
                } else {
                    stats.send_fail += 1;
                }
                cached.insert(i, entry);
            } else {
                assert_eq!(kind, ACCEPT);
                stats.missing_at_verdict += 1;
            }
        }
        store.end();
    }
    store.finish();
    stats.elapsed_ns = start.elapsed().as_nanos();
    assert!(pending.is_empty() && cached.is_empty() && sends.is_empty() && writers.is_empty());
    for k in [ACCEPT, LOCAL] {
        let missed = if k == ACCEPT { stats.missing_at_verdict } else { 0 };
        assert_eq!(
            stats.offered[k],
            stats.refused[k] + missed + stats.expired[k] + stats.retained[k]
        );
    }
    stats
}

fn main() {
    let mut args = env::args().skip(1);
    let mode = args.next().expect("ring or arena");
    let cap: usize = args.next().expect("capacity in bytes").parse().unwrap();
    let path = args.next().expect("CSV trace");
    let count = args.next().map_or(24576, |n| n.parse().unwrap());
    let trace = Trace::parse(&fs::read_to_string(&path).unwrap());
    let verify = env::var_os("VERIFY_ALL").is_some();
    let stats = match mode.as_str() {
        "ring" => replay(Ring::new(cap), trace, verify),
        "arena" => replay(Pooled::new(cap, count), trace, verify),
        _ => panic!("unknown store"),
    };
    println!("{}", serde_json::to_string(&stats).unwrap());
}

#[test]
fn rejected_frames_do_not_consume_the_space_behind_a_long_send() {
    let trace = || Trace::parse(include_str!("pinned.csv"));
    let capacity = 4 << 20;
    let baseline = replay(Ring::new(capacity), trace(), true);
    assert_eq!(baseline.refused[LOCAL], 1);
    let candidate = replay(Pooled::new(capacity, 8), trace(), true);
    assert_eq!(candidate.refused, [0; 4]);
    assert_eq!(candidate.retained, [1, 0, 2, 0]);
    assert_eq!(candidate.send_fail, 0);
}

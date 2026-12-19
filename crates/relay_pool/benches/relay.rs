//! Isolate ownership work on a single thread. The trace replay separately
//! measures admission and retention against the historical TCache relay policy.

use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use silver_relay_pool::RelayPool;

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn lifecycle(c: &mut Criterion) {
    let mut group = c.benchmark_group("Arena");
    let mut pool = RelayPool::new(1 << 20, 1024);
    group.bench_function("reject", |b| {
        b.iter(|| {
            let ticket = pool.write_with(240, |buf| buf.fill(1)).unwrap();
            assert!(pool.reject(black_box(ticket)));
        });
    });
    group.bench_function("publish_and_retire", |b| {
        b.iter(|| {
            let ticket = pool.write_with(240, |buf| buf.fill(1)).unwrap();
            drop(black_box(pool.approve(ticket).unwrap()));
        });
    });
    pool.reclaim();
    assert_eq!(pool.outstanding(), 0);
    assert_eq!(pool.used(), 0);
}

fn fanout(c: &mut Criterion) {
    // Keep all peer owners live until the last acquisition and reuse the
    // same preallocated vector for per-peer and grouped claims.
    let mut pool = RelayPool::new(1024, 1);
    let net = pool.deliveries();
    let ticket = pool.write_with(1024, |buf| buf.fill(1)).unwrap();
    let retained = pool.approve(ticket).unwrap();
    let mut owners = Vec::with_capacity(32);
    let mut group = c.benchmark_group("claims");
    for peers in [1, 8, 32] {
        group.bench_function(BenchmarkId::new("per_peer", peers), |b| {
            b.iter(|| {
                for _ in 0..peers {
                    owners.push(net.claim_owner(black_box(ticket)).unwrap());
                }
                black_box(&owners);
                owners.clear();
            });
        });
        group.bench_function(BenchmarkId::new("fanout", peers), |b| {
            b.iter(|| {
                for owner in net.claim_fanout(black_box(ticket), peers).unwrap() {
                    owners.push(owner);
                }
                black_box(&owners);
                owners.clear();
            });
        });
    }
    let sent = net.claim_owner(ticket).unwrap();
    drop(retained);
    group.bench_function("retired_with_send", |b| {
        b.iter(|| assert!(net.claim_owner(black_box(ticket)).is_none()));
    });
    drop(sent);
    pool.reclaim();
    assert_eq!(pool.used(), 0);

    let next = pool.write_with(1, |_| {}).unwrap();
    let replacement = pool.approve(next).unwrap();
    group.bench_function("stale_after_reuse", |b| {
        b.iter(|| assert!(net.claim_owner(black_box(ticket)).is_none()));
    });
    drop(replacement);
    pool.reclaim();
    assert_eq!(pool.used(), 0);
}

criterion_group!(benches, lifecycle, fanout);
criterion_main!(benches);

//! Gloas fork upgrade over a queue of builder-credential pending deposits,
//! with and without the pre-fork signature slices.
//!
//! Run: cargo bench -p silver_beacon_state --features ef_tests --bench
//! builder_onboarding

use std::{path::PathBuf, time::Instant};

use blst::min_pk::SecretKey;
use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use silver_beacon_state::stf::{self, DepositSignatures, StfScratch};
use silver_beacon_state_data::{
    PendingDeposit, SLOTS_PER_EPOCH, SpecConfig, Withdrawals,
    bls::{self, DST},
};
use silver_common::merkle;

#[path = "../tests/support/loaded_state.rs"]
mod loaded_state;
use loaded_state::{LoadedState, load_state};

/// Per-deposit cost is linear, so a queue this size stands in for hsf-1's
/// 50,716.
const DEPOSITS: usize = 2048;
const AMOUNT: u64 = 32_000_000_000;

fn pre_state_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("consensus-spec-tests/tests")
        .join(silver_preset::PRESET_BASE)
        .join("fulu/sanity/blocks/pyspec_tests/attestation/pre.ssz_snappy")
}

fn builder_deposits(genesis_fork_version: [u8; 4], slot: u64) -> Vec<PendingDeposit> {
    let domain = bls::compute_domain(bls::DOMAIN_DEPOSIT, genesis_fork_version, &[0; 32]);
    let mut credentials = [0u8; 32];
    credentials[0] = Withdrawals::BUILDER_PREFIX;
    let withdrawal_credentials = Withdrawals(credentials);
    let mut amount_chunk = [0u8; 32];
    amount_chunk[..8].copy_from_slice(&AMOUNT.to_le_bytes());

    (0..DEPOSITS as u64)
        .map(|i| {
            let mut ikm = [0u8; 32];
            ikm[..8].copy_from_slice(&i.to_le_bytes());
            let sk = SecretKey::key_gen(&ikm, &[]).unwrap();
            let pubkey = sk.sk_to_pk().to_bytes();
            let mut pk_chunk = [0u8; 64];
            pk_chunk[..48].copy_from_slice(&pubkey);
            let message_root = merkle::merkleize(&[
                merkle::sha256(&pk_chunk),
                withdrawal_credentials.0,
                amount_chunk,
            ]);
            let signing_root = merkle::merkleize(&[message_root, domain]);
            let signature = sk.sign(&signing_root, DST, &[]).to_bytes();
            // Past the finalized slot, so the boundary epoch leaves them queued.
            PendingDeposit { pubkey, withdrawal_credentials, amount: AMOUNT, signature, slot }
        })
        .collect()
}

/// The fixture state with the deposits queued, and a spec whose Gloas fork is
/// the next epoch.
fn queued_state(deposits: &[PendingDeposit]) -> (LoadedState, SpecConfig) {
    let mut s = load_state(&pre_state_path());
    let mut fork = s.bs.fork_writer(s.state_id);
    for &d in deposits {
        fork.view.pending.deposits.push(d);
    }
    let next_epoch = fork.view.slot.state().slot / SLOTS_PER_EPOCH + 1;
    s.state_id = fork.commit();
    (s, SpecConfig { gloas_fork_epoch: next_epoch, ..SpecConfig::reference() })
}

fn fork_slot(spec: &SpecConfig) -> u64 {
    spec.gloas_fork_epoch * SLOTS_PER_EPOCH
}

/// Runs slices to completion, as the tile does across turns.
fn warm(s: &LoadedState, spec: &SpecConfig) -> DepositSignatures {
    let mut signatures = DepositSignatures::default();
    let view = s.bs.read_view(s.state_id);
    let (mut slices, mut longest, start) = (0, 0.0f64, Instant::now());
    loop {
        let slice = Instant::now();
        let more = signatures.verify_before_gloas(spec.gloas_fork_epoch, &view);
        longest = longest.max(slice.elapsed().as_secs_f64());
        slices += 1;
        if !more {
            break;
        }
    }
    eprintln!(
        "warm-up: {slices} slices, {:.1} ms total, longest {:.3} ms",
        start.elapsed().as_secs_f64() * 1e3,
        longest * 1e3,
    );
    signatures
}

fn bench_fork_upgrade(c: &mut Criterion) {
    let s = load_state(&pre_state_path());
    let genesis_fork_version = s.bs.read_view(s.state_id).imm.genesis_fork_version;
    let deposits = builder_deposits(genesis_fork_version, u64::MAX / 2);

    let mut g = c.benchmark_group(format!("gloas_fork_upgrade_{DEPOSITS}_builder_deposits"));
    g.sample_size(10);

    g.bench_function("cold", |b| {
        b.iter_batched(
            || (queued_state(&deposits), StfScratch::new(0)),
            |((mut s, spec), mut scratch)| {
                let mut fork = s.bs.fork_writer(s.state_id);
                stf::process_slots(&spec, &mut fork, fork_slot(&spec), &mut scratch);
            },
            BatchSize::PerIteration,
        )
    });

    let (s, spec) = queued_state(&deposits);
    let mut scratch = StfScratch::new(0);
    scratch.deposit_signatures = warm(&s, &spec);
    g.bench_function("warm", |b| {
        b.iter_batched(
            || queued_state(&deposits),
            |(mut s, spec)| {
                let mut fork = s.bs.fork_writer(s.state_id);
                stf::process_slots(&spec, &mut fork, fork_slot(&spec), &mut scratch);
            },
            BatchSize::PerIteration,
        )
    });
}

criterion_group!(benches, bench_fork_upgrade);
criterion_main!(benches);

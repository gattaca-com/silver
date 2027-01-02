#![cfg(feature = "ef_tests")]
#![allow(dead_code)]

use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

use silver_beacon_state::{BeaconStateTile, ValidatorCustody, ssz_hash::hash_tree_root_state, stf};
use silver_beacon_state_data::{
    B256, EPOCHS_PER_HISTORICAL_VECTOR, EPOCHS_PER_SLASHINGS_VECTOR, EpochGroup, EpochView,
    LongtailGroup, SpecConfig, StateId, StateWriterView,
};
use silver_common::{NodeId, TCacheId};

#[path = "support/loaded_state.rs"]
mod loaded_state;
#[allow(unused_imports)]
pub use loaded_state::{LoadedState, load_state, load_state_gloas, loader_for, snappy_decode};

impl LoadedState {
    /// The loaded state's working slot number (resolved through the slot
    /// group, keyed by the bundle's `slot_idx`).
    pub fn slot(&self) -> u64 {
        self.bs.slot_states.view(self.state_id.slot_idx).slot_number()
    }

    /// hash_tree_root of the loaded state (single-leaf merkle-proof checks).
    pub fn state_root(&mut self) -> [u8; 32] {
        let sid = self.state_id;
        let (mut view, epoch, longtail) = self.view();
        let rv = view.read(epoch.view_opt(sid.epoch_idx), longtail.view_opt(sid.longtail_idx));
        hash_tree_root_state(&rv)
    }

    /// Roll a fork, run `f` over its writer view, then commit with the
    /// inherited epoch/longtail ids and write the bundle back.
    pub fn with_view<R>(&mut self, f: impl FnOnce(&mut StateWriterView<'_>) -> R) -> R {
        let sid = self.state_id;
        let (mut view, _, _) = self.view();
        let r = f(&mut view);
        self.state_id = view.commit(sid.epoch_idx, sid.longtail_idx);
        r
    }

    /// [`with_view`](Self::with_view) with the inherited epoch view resolved
    /// alongside.
    pub fn with_view_and_epoch<R>(
        &mut self,
        f: impl FnOnce(&mut StateWriterView<'_>, &EpochView<'_>) -> R,
    ) -> R {
        let sid = self.state_id;
        let (mut view, epoch, _) = self.view();
        let epoch_view = epoch.view_opt(sid.epoch_idx);
        let r = f(&mut view, &epoch_view);
        self.state_id = view.commit(sid.epoch_idx, sid.longtail_idx);
        r
    }

    /// Roll a fork, apply a signed block (slot advance + STF), then commit
    /// the (possibly epoch/longtail-rolled) bundle and write it back so the
    /// next block / the post-state comparison sees it.
    pub fn apply_block(&mut self, cfg: &SpecConfig, block_ssz: &[u8]) -> Result<(), String> {
        let mut fork = self.bs.fork_writer(self.state_id);
        match stf::apply_signed_block_debug(cfg, &mut fork, block_ssz) {
            Ok(()) => {
                self.state_id = fork.commit();
                Ok(())
            }
            Err(e) => Err(e.to_string()),
        }
    }
}

const MAX_DIFFS: usize = 150;

/// Walk two iterators in lockstep, appending a formatted diff per mismatch.
/// Saturating: pushes a trailing `(truncated)` marker and returns once the
/// global cap is hit.
fn diff_iter<T, I, J>(
    diffs: &mut Vec<String>,
    n: usize,
    mut a: I,
    mut b: J,
    fmt: impl Fn(usize, T, T) -> String,
) where
    T: Eq,
    I: Iterator<Item = T>,
    J: Iterator<Item = T>,
{
    for i in 0..n {
        let (av, bv) = (a.next().unwrap(), b.next().unwrap());
        if av != bv {
            if diffs.len() >= MAX_DIFFS {
                diffs.push("  ... (truncated)".to_string());
                return;
            }
            diffs.push(fmt(i, av, bv));
        }
    }
}

pub fn compare_states(label: &str, a: &mut LoadedState, b: &mut LoadedState) -> Vec<String> {
    let mut diffs = Vec::new();

    let sid_a = a.state_id;
    let sid_b = b.state_id;
    let (mut va, epoch_a, longtail_a) = a.view();
    let (mut vb, epoch_b, longtail_b) = b.view();

    let root_of =
        |view: &mut StateWriterView, sid: StateId, epoch: &EpochGroup, longtail: &LongtailGroup| {
            let rv = view.read(epoch.view_opt(sid.epoch_idx), longtail.view_opt(sid.longtail_idx));
            hash_tree_root_state(&rv)
        };
    let root_a = root_of(&mut va, sid_a, epoch_a, longtail_a);
    let root_b = root_of(&mut vb, sid_b, epoch_b, longtail_b);
    if root_a == root_b {
        return diffs;
    }
    diffs.push(format!(
        "{label}: state root mismatch: got {}, expected {}",
        hex(&root_a),
        hex(&root_b)
    ));

    let ea = epoch_a.view_opt(sid_a.epoch_idx);
    let eb = epoch_b.view_opt(sid_b.epoch_idx);

    diff_scalars(&mut diffs, &va, &ea, &vb, &eb);

    let n = va.validators.count().min(vb.validators.count());
    diff_validator_columns(&mut diffs, &va, &vb, n);
    diff_rings(&mut diffs, &va, &vb);
    diff_latest_block_header(&mut diffs, &va, &vb);
    diff_latest_execution_payload_header(&mut diffs, &va, &vb);
    diff_proposer_lookahead(&mut diffs, &ea, &eb);
    diff_builders_and_pending(&mut diffs, &va, &vb);

    diffs
}

fn diff_builders_and_pending(diffs: &mut Vec<String>, va: &StateWriterView, vb: &StateWriterView) {
    let (ba, bb) = (va.builders.reader(), vb.builders.reader());
    if ba.len() != bb.len() {
        diffs.push(format!("  builders_len: {} vs {}", ba.len(), bb.len()));
    }
    for (i, (x, y)) in ba.iter().zip(bb.iter()).enumerate() {
        if x != y {
            diffs.push(format!(
                "  builders[{i}]: pk[0]={} bal={} dep_epoch={} vs pk[0]={} bal={} dep_epoch={}",
                x.pubkey[0], x.balance, x.deposit_epoch, y.pubkey[0], y.balance, y.deposit_epoch
            ));
        }
    }

    let (da, db) = (va.pending.deposits.reader(), vb.pending.deposits.reader());
    if da.len() != db.len() {
        diffs.push(format!("  pending_deposits_len: {} vs {}", da.len(), db.len()));
    }
    for i in 0..da.len().min(db.len()) {
        let (x, y) = (da.get(i), db.get(i));
        if (x.pubkey, x.amount, x.slot, x.withdrawal_credentials.0) !=
            (y.pubkey, y.amount, y.slot, y.withdrawal_credentials.0)
        {
            diffs.push(format!(
                "  pending_deposits[{i}]: pk[0]={} amt={} slot={} vs pk[0]={} amt={} slot={}",
                x.pubkey[0], x.amount, x.slot, y.pubkey[0], y.amount, y.slot
            ));
        }
    }
}

fn diff_scalars(
    diffs: &mut Vec<String>,
    va: &StateWriterView,
    ea: &EpochView,
    vb: &StateWriterView,
    eb: &EpochView,
) {
    if va.slot.state().slot != vb.slot.state().slot {
        diffs.push(format!("  slot: {} vs {}", va.slot.state().slot, vb.slot.state().slot));
    }
    let a_cnt = va.validators.count();
    let b_cnt = vb.validators.count();
    if a_cnt != b_cnt {
        diffs.push(format!("  validator_count: {a_cnt} vs {b_cnt}"));
    }
    let a_epoch = ea.state();
    let b_epoch = eb.state();
    if a_epoch.justification_bits != b_epoch.justification_bits {
        diffs.push(format!(
            "  justification_bits: {:#06b} vs {:#06b}",
            a_epoch.justification_bits, b_epoch.justification_bits
        ));
    }
    if a_epoch.finalized_checkpoint != b_epoch.finalized_checkpoint {
        diffs.push(format!(
            "  finalized_checkpoint: epoch {} vs {}",
            a_epoch.finalized_checkpoint.epoch, b_epoch.finalized_checkpoint.epoch
        ));
    }
    if a_epoch.current_justified_checkpoint != b_epoch.current_justified_checkpoint {
        diffs.push(format!(
            "  current_justified: epoch {} vs {}",
            a_epoch.current_justified_checkpoint.epoch, b_epoch.current_justified_checkpoint.epoch
        ));
    }
    if a_epoch.previous_justified_checkpoint != b_epoch.previous_justified_checkpoint {
        diffs.push(format!(
            "  previous_justified: epoch {} vs {}",
            a_epoch.previous_justified_checkpoint.epoch,
            b_epoch.previous_justified_checkpoint.epoch
        ));
    }
    let a_slot = va.slot.state();
    let b_slot = vb.slot.state();
    if a_slot.earliest_exit_epoch != b_slot.earliest_exit_epoch {
        diffs.push(format!(
            "  earliest_exit_epoch: {} vs {}",
            a_slot.earliest_exit_epoch, b_slot.earliest_exit_epoch
        ));
    }
    if a_slot.exit_balance_to_consume != b_slot.exit_balance_to_consume {
        diffs.push(format!(
            "  exit_balance_to_consume: {} vs {}",
            a_slot.exit_balance_to_consume, b_slot.exit_balance_to_consume
        ));
    }
}

fn diff_validator_columns(
    diffs: &mut Vec<String>,
    va: &StateWriterView,
    vb: &StateWriterView,
    n: usize,
) {
    diff_iter(diffs, n, va.balances.iter(), vb.balances.iter(), |i, av, bv| {
        format!("  balance[{i}]: {av} vs {bv}")
    });
    diff_iter(diffs, n, va.inactivity.iter(), vb.inactivity.iter(), |i, av, bv| {
        format!("  inactivity[{i}]: {av} vs {bv}")
    });
    diff_iter(
        diffs,
        n,
        va.current_participation.iter(),
        vb.current_participation.iter(),
        |i, av, bv| format!("  curr_participation[{i}]: {av:#04x} vs {bv:#04x}"),
    );
    diff_iter(
        diffs,
        n,
        va.previous_participation.iter(),
        vb.previous_participation.iter(),
        |i, av, bv| format!("  prev_participation[{i}]: {av:#04x} vs {bv:#04x}"),
    );
    diff_iter(
        diffs,
        n,
        va.validators.iter_effective_balances(),
        vb.validators.iter_effective_balances(),
        |i, av, bv| format!("  effective_balance[{i}]: {av} vs {bv}"),
    );
    diff_iter(
        diffs,
        n,
        va.validators.iter_exit_epochs(),
        vb.validators.iter_exit_epochs(),
        |i, av, bv| format!("  exit_epoch[{i}]: {av} vs {bv}"),
    );
    diff_iter(
        diffs,
        n,
        va.validators.iter_withdrawable_epochs(),
        vb.validators.iter_withdrawable_epochs(),
        |i, av, bv| format!("  withdrawable_epoch[{i}]: {av} vs {bv}"),
    );
    diff_iter(
        diffs,
        n,
        va.validators.iter_activation_epochs(),
        vb.validators.iter_activation_epochs(),
        |i, av, bv| format!("  activation_epoch[{i}]: {av} vs {bv}"),
    );
    diff_iter(diffs, n, va.validators.iter_slashed(), vb.validators.iter_slashed(), |i, av, bv| {
        format!("  slashed[{i}]: {av} vs {bv}")
    });
}

fn diff_rings(diffs: &mut Vec<String>, va: &StateWriterView, vb: &StateWriterView) {
    diff_iter(
        diffs,
        EPOCHS_PER_SLASHINGS_VECTOR,
        va.slashings.iter(),
        vb.slashings.iter(),
        |i, av, bv| format!("  slashings[{i}]: {av} vs {bv}"),
    );
    diff_iter(
        diffs,
        EPOCHS_PER_HISTORICAL_VECTOR,
        va.randao_mixes.iter(),
        vb.randao_mixes.iter(),
        |i, av, bv| format!("  randao[{i}]: {} vs {}", hex(&av), hex(&bv)),
    );
}

fn diff_latest_execution_payload_header(
    diffs: &mut Vec<String>,
    va: &StateWriterView,
    vb: &StateWriterView,
) {
    let (a, b) = (
        va.slot.state().latest_execution_payload_header,
        vb.slot.state().latest_execution_payload_header,
    );
    let fields: [(&str, &[u8], &[u8]); 7] = [
        ("parent_hash", &a.parent_hash, &b.parent_hash),
        ("state_root", &a.state_root, &b.state_root),
        ("prev_randao", &a.prev_randao, &b.prev_randao),
        ("block_hash", &a.block_hash, &b.block_hash),
        ("transactions_root", &a.transactions_root, &b.transactions_root),
        ("withdrawals_root", &a.withdrawals_root, &b.withdrawals_root),
        ("fee_recipient", &a.fee_recipient, &b.fee_recipient),
    ];
    for (name, x, y) in fields {
        if x != y {
            let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
            diffs.push(format!(
                "  latest_execution_payload_header.{name}: {} vs {}",
                hex(x),
                hex(y)
            ));
        }
    }
    let scalars = [
        ("block_number", a.block_number, b.block_number),
        ("timestamp", a.timestamp, b.timestamp),
        ("blob_gas_used", a.blob_gas_used, b.blob_gas_used),
        ("excess_blob_gas", a.excess_blob_gas, b.excess_blob_gas),
    ];
    for (name, x, y) in scalars {
        if x != y {
            diffs.push(format!("  latest_execution_payload_header.{name}: {x} vs {y}"));
        }
    }
}

fn diff_latest_block_header(diffs: &mut Vec<String>, va: &StateWriterView, vb: &StateWriterView) {
    let alh = va.slot.state().latest_block_header;
    let blh = vb.slot.state().latest_block_header;
    if alh.slot == blh.slot &&
        alh.proposer_index == blh.proposer_index &&
        alh.parent_root == blh.parent_root &&
        alh.state_root == blh.state_root &&
        alh.body_root == blh.body_root
    {
        return;
    }
    diffs.push(format!("  latest_block_header.slot: {} vs {}", alh.slot, blh.slot));
    if alh.body_root != blh.body_root {
        diffs.push(format!(
            "  latest_block_header.body_root: {} vs {}",
            hex(&alh.body_root),
            hex(&blh.body_root)
        ));
    }
    if alh.state_root != blh.state_root {
        diffs.push(format!(
            "  latest_block_header.state_root: {} vs {}",
            hex(&alh.state_root),
            hex(&blh.state_root)
        ));
    }
}

fn diff_proposer_lookahead(diffs: &mut Vec<String>, ea: &EpochView, eb: &EpochView) {
    let a = &ea.state().proposer_lookahead;
    let b = &eb.state().proposer_lookahead;
    if a == b {
        return;
    }
    diff_iter(diffs, a.len(), a.iter().copied(), b.iter().copied(), |i, av, bv| {
        format!("  proposer_lookahead[{i}]: {av} vs {bv}")
    });
}

pub fn iter_test_cases(handler_path: &Path) -> Vec<(String, PathBuf)> {
    let mut cases = Vec::new();
    let Ok(suites) = fs::read_dir(handler_path) else {
        return cases;
    };
    for suite in suites.flatten() {
        if !suite.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let Ok(tests) = fs::read_dir(suite.path()) else {
            continue;
        };
        for test in tests.flatten() {
            if test.file_type().is_ok_and(|t| t.is_dir()) {
                let name = format!(
                    "{}/{}",
                    suite.file_name().to_string_lossy(),
                    test.file_name().to_string_lossy()
                );
                cases.push((name, test.path()));
            }
        }
    }
    cases.sort_by(|a, b| a.0.cmp(&b.0));
    cases
}

fn hex(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `RUST_LOG`-filtered tracing for a harness run, so the tile's warn/error
/// lines explain a rejection. Idempotent across tests in one binary.
pub fn init_tracing() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_test_writer()
            .try_init();
    });
}

pub fn spec_tests_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("consensus-spec-tests")
}

pub fn preset_tests_dir() -> PathBuf {
    spec_tests_dir().join("tests").join(silver_preset::PRESET_BASE)
}

/// Parse a `0x`-prefixed 32-byte hex root (fork_choice / sync vectors).
pub fn parse_root(s: &str) -> B256 {
    let h = s.strip_prefix("0x").unwrap_or(s);
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).expect("hex root");
    }
    out
}

/// Snappy-decode a `<stem>.ssz_snappy` object referenced from a steps file.
pub fn case_file(dir: &Path, stem: &str) -> Vec<u8> {
    snappy_decode(&dir.join(format!("{}.ssz_snappy", stem.trim())))
}

/// One integer key of the case's `config.yaml`. The whole file does not load:
/// it writes values wider than any YAML number type.
pub fn config_u64(dir: &Path, key: &str) -> Option<u64> {
    let yaml = fs::read_to_string(dir.join("config.yaml")).ok()?;
    yaml.lines()
        .find_map(|line| line.strip_prefix(key)?.strip_prefix(':'))
        .and_then(|value| value.trim().parse().ok())
}

/// The reference config with the case's own EIP-8560 epoch, if it sets one.
pub fn case_reference_spec(dir: &Path) -> SpecConfig {
    let mut spec = SpecConfig::reference();
    if let Some(epoch) = config_u64(dir, "ATTESTER_SLASHINGS_DISABLED_EPOCH") {
        spec.attester_slashings_disabled_epoch = epoch;
    }
    spec
}

/// Anchor a tile on a decomposed EF state with in-memory stub channels, for the
/// fork_choice / sync vector harnesses. Genesis-relative time is driven by the
/// harness via `ef_tick`; weak-subjectivity is skipped (the anchor is the test
/// genesis).
pub fn ef_tile(
    state: silver_beacon_state_data::BeaconState,
    mut spec: SpecConfig,
) -> BeaconStateTile {
    // Fixtures are generated with the fork under test active from genesis,
    // and they sit in the first epochs: a block signature is verified against
    // the fork version the config says is active at the block's epoch.
    spec.fulu_fork_epoch = 0;
    if state.is_finalized_post_gloas() {
        spec.gloas_fork_epoch = 0;
    }
    if state.finalized_fork().since_heze() {
        spec.heze_fork_epoch = 0;
    }
    ef_tile_with_spec(state, spec)
}

/// `ef_tile` under a vector's own `config.yaml`, for cases that override the
/// network config (blob schedules, fork epochs).
pub fn ef_tile_with_spec(
    state: silver_beacon_state_data::BeaconState,
    spec: SpecConfig,
) -> BeaconStateTile {
    use silver_beacon_state::{BeaconStateTile, SlotTicker};
    use silver_beacon_state_data::CheckpointState;
    use silver_common::{TCache, TCacheProducer, TCacheTable};
    use silver_config::{EngineConfig, SyncingConfig};

    let ticker = SlotTicker::new(0, &spec, std::time::Duration::from_secs(4));
    // Producers stay bound through `new`; the tile's consumers keep their caches
    // alive afterward (mirrors the `make_tile` unit-test harness).
    let (gp, rp, ep, yp, cp, relay) = (
        TCache::producer(TCacheId::ControlProcessing, 1 << 16),
        TCache::producer(TCacheId::NetworkProcessing, 1 << 16),
        TCache::producer(TCacheId::BoundaryProcessing, 1 << 16),
        TCache::producer(TCacheId::StorageDelivery, 1 << 16),
        TCache::producer(TCacheId::ControlSlot, 1 << 16),
        TCache::producer(TCacheId::ControlGossip, 1 << 16),
    );

    let mut tile = BeaconStateTile::new(
        ticker,
        Arc::new(spec),
        &SyncingConfig::default(),
        TCacheTable::from_iter([&gp, &rp, &ep, &yp, &cp, &relay].map(|p| p.cache_ref())),
        TCache::producer(TCacheId::BeaconStateHandoff, 1 << 20),
        false,
        CheckpointState::Trusted(state),
        None,
        EngineConfig::default().get_payload_timeout(),
        None,
        ValidatorCustody::new(NodeId::new(&[0; 32]), 8),
        0,
    );
    tile.open_tcaches().unwrap();
    tile
}

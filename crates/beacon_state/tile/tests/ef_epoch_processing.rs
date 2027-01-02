#![cfg(feature = "ef_tests")]

mod ef_common;

use std::path::Path;

use ef_common::{
    LoadedState, compare_states, config_u64, iter_test_cases, loader_for, preset_tests_dir,
};
use silver_beacon_state::stf::{self, HISTORICAL_SUMMARY_PERIOD};
use silver_beacon_state_data::EPOCHS_PER_SYNC_COMMITTEE_PERIOD;
/// Gloas EF config: mainnet preset with Gloas active from genesis, so the
/// `cfg.gloas_active_at(epoch)`-gated STF branches fire on the loaded Gloas
/// states.
fn gloas_cfg() -> silver_beacon_state_data::SpecConfig {
    let mut cfg = silver_beacon_state_data::SpecConfig::reference();
    cfg.gloas_fork_epoch = 0;
    cfg
}

fn heze_cfg() -> silver_beacon_state_data::SpecConfig {
    let mut cfg = gloas_cfg();
    cfg.heze_fork_epoch = 0;
    cfg
}

fn fork_cfg(fork: &str) -> silver_beacon_state_data::SpecConfig {
    match fork {
        "fulu" => silver_beacon_state_data::SpecConfig::reference(),
        "gloas" => gloas_cfg(),
        "heze" => heze_cfg(),
        _ => panic!("no config for {fork}"),
    }
}

fn epoch_handler(handler_name: &str, run: impl Fn(&mut LoadedState)) {
    epoch_handler_fork("fulu", handler_name, run);
}

fn epoch_handler_fork(fork: &str, handler_name: &str, run: impl Fn(&mut LoadedState)) {
    epoch_handler_with_case(fork, handler_name, |_, s| run(s));
}

fn epoch_handler_with_case(fork: &str, handler_name: &str, run: impl Fn(&Path, &mut LoadedState)) {
    let base = preset_tests_dir().join(fork).join("epoch_processing").join(handler_name);
    let cases = iter_test_cases(&base);
    if cases.is_empty() {
        eprintln!("{handler_name}: no test cases at {}, skipping", base.display());
        return;
    }

    let loader = loader_for(fork);

    let mut pass = 0;
    let mut fail = 0;
    for (name, dir) in &cases {
        let pre_path = dir.join("pre.ssz_snappy");
        let post_path = dir.join("post.ssz_snappy");
        if !post_path.exists() {
            continue;
        }

        let mut pre = loader(&pre_path);
        run(dir, &mut pre);
        let mut post = loader(&post_path);

        let diffs = compare_states(name, &mut pre, &mut post);
        if diffs.is_empty() {
            pass += 1;
        } else {
            fail += 1;
            for d in &diffs {
                eprintln!("{d}");
            }
        }
    }
    eprintln!(
        "{handler_name}: {pass} passed, {fail} failed, {} skipped",
        cases.len() - pass - fail
    );
    assert_eq!(fail, 0, "{handler_name}: {fail} test(s) failed");
}

#[test]
fn fulu_justification_and_finalization() {
    justification_and_finalization("fulu");
}

#[test]
fn heze_justification_and_finalization() {
    justification_and_finalization("heze");
}

fn justification_and_finalization(fork: &str) {
    epoch_handler_fork(fork, "justification_and_finalization", |s| {
        let sid = s.state_id;
        let (mut view, epoch, _) = s.view();
        let current_epoch = view.slot.reader().current_epoch();
        let mut epoch_w = epoch.roll_inheriting(sid.epoch_idx);
        stf::process_justification_and_finalization(&mut view, &mut epoch_w, current_epoch);
        s.state_id = view.commit(Some(epoch_w.commit()), sid.longtail_idx);
    });
}

#[test]
fn fulu_inactivity_updates() {
    inactivity_updates("fulu");
}

#[test]
fn heze_inactivity_updates() {
    inactivity_updates("heze");
}

fn inactivity_updates(fork: &str) {
    let cfg = fork_cfg(fork);
    epoch_handler_fork(fork, "inactivity_updates", move |s| {
        s.with_view_and_epoch(|view, e| {
            let current_epoch = view.slot.reader().current_epoch();
            stf::process_inactivity_updates(&cfg, view, e, current_epoch);
        });
    });
}

#[test]
fn fulu_rewards_and_penalties() {
    rewards_and_penalties("fulu");
}

#[test]
fn heze_rewards_and_penalties() {
    rewards_and_penalties("heze");
}

fn rewards_and_penalties(fork: &str) {
    let cfg = fork_cfg(fork);
    epoch_handler_fork(fork, "rewards_and_penalties", move |s| {
        s.with_view_and_epoch(|view, e| {
            let current_epoch = view.slot.reader().current_epoch();
            stf::process_rewards_and_penalties(&cfg, view, e, current_epoch);
        });
    });
}

#[test]
fn fulu_registry_updates() {
    registry_updates("fulu");
}

#[test]
fn heze_registry_updates() {
    registry_updates("heze");
}

fn registry_updates(fork: &str) {
    let cfg = fork_cfg(fork);
    epoch_handler_fork(fork, "registry_updates", move |s| {
        s.with_view_and_epoch(|view, e| {
            let current_epoch = view.slot.reader().current_epoch();
            stf::process_registry_updates(&cfg, view, e, current_epoch);
        });
    });
}

#[test]
fn fulu_slashings() {
    slashings("fulu");
}

#[test]
fn heze_slashings() {
    slashings("heze");
}

fn slashings(fork: &str) {
    let cfg = fork_cfg(fork);
    epoch_handler_fork(fork, "slashings", move |s| {
        s.with_view_and_epoch(|view, _e| {
            let current_epoch = view.slot.reader().current_epoch();
            stf::process_slashings(&cfg, view, current_epoch);
        });
    });
}

#[test]
fn fulu_eth1_data_reset() {
    epoch_handler("eth1_data_reset", |s| {
        s.with_view(|view| {
            let current_epoch = view.slot.reader().current_epoch();
            stf::process_eth1_data_reset(&mut view.eth1, current_epoch);
        });
    });
}

#[test]
fn fulu_pending_deposits() {
    let cfg = silver_beacon_state_data::SpecConfig::reference();
    epoch_handler("pending_deposits", move |s| {
        let sid = s.state_id;
        let (mut view, epoch, _) = s.view();
        let mut epoch_w = epoch.roll_inheriting(sid.epoch_idx);
        stf::process_pending_deposits(&cfg, &mut view, &mut epoch_w, &mut Vec::new());
        s.state_id = view.commit(Some(epoch_w.commit()), sid.longtail_idx);
    });
}

#[test]
fn fulu_pending_consolidations() {
    pending_consolidations("fulu");
}

#[test]
fn heze_pending_consolidations() {
    pending_consolidations("heze");
}

fn pending_consolidations(fork: &str) {
    epoch_handler_fork(fork, "pending_consolidations", |s| {
        s.with_view(|view| stf::process_pending_consolidations(view));
    });
}

#[test]
fn fulu_effective_balance_updates() {
    effective_balance_updates("fulu");
}

#[test]
fn heze_effective_balance_updates() {
    effective_balance_updates("heze");
}

fn effective_balance_updates(fork: &str) {
    epoch_handler_fork(fork, "effective_balance_updates", |s| {
        s.with_view(|view| stf::process_effective_balance_updates(view, &mut Vec::new()));
    });
}

#[test]
fn fulu_slashings_reset() {
    slashings_reset("fulu");
}

#[test]
fn heze_slashings_reset() {
    slashings_reset("heze");
}

fn slashings_reset(fork: &str) {
    epoch_handler_fork(fork, "slashings_reset", |s| {
        s.with_view(|view| stf::process_slashings_reset(view));
    });
}

#[test]
fn fulu_randao_mixes_reset() {
    randao_mixes_reset("fulu");
}

#[test]
fn heze_randao_mixes_reset() {
    randao_mixes_reset("heze");
}

fn randao_mixes_reset(fork: &str) {
    epoch_handler_fork(fork, "randao_mixes_reset", |s| {
        s.with_view(|view| {
            let current_epoch = view.slot.reader().current_epoch();
            stf::process_randao_mixes_reset(view, current_epoch);
        });
    });
}

#[test]
fn fulu_historical_summaries_update() {
    historical_summaries_update("fulu");
}

#[test]
fn heze_historical_summaries_update() {
    historical_summaries_update("heze");
}

fn historical_summaries_update(fork: &str) {
    epoch_handler_fork(fork, "historical_summaries_update", move |s| {
        let sid = s.state_id;
        let (mut view, _, longtail) = s.view();
        let current_epoch = view.slot.reader().current_epoch();
        // The hub's rotation gate: no-op vectors never roll the longtail.
        if !(current_epoch + 1).is_multiple_of(HISTORICAL_SUMMARY_PERIOD) {
            return;
        }
        let mut longtail_w = longtail.roll_inheriting(sid.longtail_idx);
        stf::process_historical_summaries_update(&mut view, &mut longtail_w);
        s.state_id = view.commit(sid.epoch_idx, Some(longtail_w.commit()));
    });
}

#[test]
fn fulu_participation_flag_updates() {
    participation_flag_updates("fulu");
}

#[test]
fn heze_participation_flag_updates() {
    participation_flag_updates("heze");
}

fn participation_flag_updates(fork: &str) {
    epoch_handler_fork(fork, "participation_flag_updates", |s| {
        s.with_view(|view| {
            stf::process_participation_flag_updates(view);
        });
    });
}

#[test]
fn fulu_sync_committee_updates() {
    epoch_handler("sync_committee_updates", |s| {
        let sid = s.state_id;
        let (mut view, _, longtail) = s.view();
        let current_epoch = view.slot.reader().current_epoch();
        // The hub's rotation gate: no-op vectors never roll the longtail.
        if !(current_epoch + 1).is_multiple_of(EPOCHS_PER_SYNC_COMMITTEE_PERIOD) {
            return;
        }
        let mut longtail_w = longtail.roll_inheriting(sid.longtail_idx);
        let mut active = Vec::new();
        let mut eff = Vec::new();
        stf::process_sync_committee_updates(
            &mut view,
            &mut longtail_w,
            current_epoch,
            &mut active,
            &mut eff,
        );
        s.state_id = view.commit(sid.epoch_idx, Some(longtail_w.commit()));
    });
}

#[test]
fn fulu_proposer_lookahead() {
    proposer_lookahead("fulu");
}

fn proposer_lookahead(fork: &str) {
    epoch_handler_fork(fork, "proposer_lookahead", |s| {
        let sid = s.state_id;
        let (mut view, epoch, _) = s.view();
        let current_epoch = view.slot.reader().current_epoch();
        let mut epoch_w = epoch.roll_inheriting(sid.epoch_idx);
        let mut scratch = Vec::new();
        let mut eff = Vec::new();
        stf::process_proposer_lookahead(
            &mut view,
            &mut epoch_w,
            current_epoch,
            &mut scratch,
            &mut eff,
        );
        s.state_id = view.commit(Some(epoch_w.commit()), sid.longtail_idx);
    });
}

fn run_pending_deposits(cfg: &silver_beacon_state_data::SpecConfig, s: &mut LoadedState) {
    let sid = s.state_id;
    let (mut view, epoch, _) = s.view();
    let mut epoch_w = epoch.roll_inheriting(sid.epoch_idx);
    stf::process_pending_deposits(cfg, &mut view, &mut epoch_w, &mut Vec::new());
    s.state_id = view.commit(Some(epoch_w.commit()), sid.longtail_idx);
}

#[test]
fn gloas_pending_deposits() {
    let cfg = gloas_cfg();
    epoch_handler_fork("gloas", "pending_deposits", move |s| run_pending_deposits(&cfg, s));
}

#[test]
fn gloas_pending_deposits_churn() {
    let cfg = gloas_cfg();
    epoch_handler_fork("gloas", "pending_deposits_churn", move |s| run_pending_deposits(&cfg, s));
}

/// EIP-8365 runs here: new `0x00` validators deposited since the fork are
/// dropped, so a case can move the fork epoch.
#[test]
fn heze_pending_deposits() {
    epoch_handler_with_case("heze", "pending_deposits", |dir, s| {
        let mut cfg = heze_cfg();
        cfg.heze_fork_epoch = config_u64(dir, "HEZE_FORK_EPOCH").unwrap_or(0);
        run_pending_deposits(&cfg, s);
    });
}

#[test]
fn heze_pending_deposits_churn() {
    let cfg = heze_cfg();
    epoch_handler_fork("heze", "pending_deposits_churn", move |s| run_pending_deposits(&cfg, s));
}

#[test]
fn gloas_builder_pending_payments() {
    builder_pending_payments("gloas");
}

#[test]
fn heze_builder_pending_payments() {
    builder_pending_payments("heze");
}

fn builder_pending_payments(fork: &str) {
    epoch_handler_fork(fork, "builder_pending_payments", |s| {
        s.with_view(|view| {
            let current_epoch = view.slot.reader().current_epoch();
            stf::process_builder_pending_payments(view, current_epoch);
        });
    });
}

#[test]
fn gloas_proposer_lookahead() {
    proposer_lookahead("gloas");
}

#[test]
fn heze_proposer_lookahead() {
    proposer_lookahead("heze");
}

#[test]
fn gloas_ptc_window() {
    ptc_window("gloas");
}

#[test]
fn heze_ptc_window() {
    ptc_window("heze");
}

fn ptc_window(fork: &str) {
    epoch_handler_fork(fork, "ptc_window", |s| {
        let sid = s.state_id;
        let (view, epoch, _) = s.view();
        let current_epoch = view.slot.reader().current_epoch();
        let mut epoch_w = epoch.roll_inheriting(sid.epoch_idx);
        stf::process_ptc_window(&view, &mut epoch_w, current_epoch);
        s.state_id = view.commit(Some(epoch_w.commit()), sid.longtail_idx);
    });
}

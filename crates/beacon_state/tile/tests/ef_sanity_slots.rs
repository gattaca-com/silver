#![cfg(feature = "ef_tests")]

use std::fs;

mod ef_common;

use ef_common::{LoadedState, compare_states, iter_test_cases, loader_for, preset_tests_dir};
use silver_beacon_state::stf;
use silver_beacon_state_data::{SLOTS_PER_EPOCH, SpecConfig};

#[test]
fn fulu_sanity_slots() {
    sanity_slots_fork("fulu", SpecConfig::reference());
}

#[test]
fn gloas_sanity_slots() {
    let mut cfg = SpecConfig::reference();
    cfg.gloas_fork_epoch = 0;
    sanity_slots_fork("gloas", cfg);
}

#[test]
fn heze_sanity_slots() {
    let mut cfg = SpecConfig::reference();
    cfg.gloas_fork_epoch = 0;
    cfg.heze_fork_epoch = 0;
    sanity_slots_fork("heze", cfg);
}

fn sanity_slots_fork(fork: &str, cfg: SpecConfig) {
    let base = preset_tests_dir().join(fork).join("sanity").join("slots");
    let cases = iter_test_cases(&base);
    if cases.is_empty() {
        eprintln!("sanity_slots[{fork}]: no test cases at {}, skipping", base.display());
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

        let slots_raw = fs::read_to_string(dir.join("slots.yaml"))
            .unwrap_or_else(|e| panic!("{name}: slots.yaml: {e}"));
        // Strip YAML document end marker.
        let slots_str = slots_raw.split('\n').next().unwrap_or("").trim();
        let target_slots: u64 = slots_str
            .parse()
            .unwrap_or_else(|e| panic!("{name}: bad slots value '{slots_str}': {e}"));

        let mut pre = loader(&pre_path);
        let target_slot = pre.slot() + target_slots;
        let mut scratch = stf::StfScratch::new(0);
        let mut fork = pre.bs.fork_writer(pre.state_id);
        stf::process_slots(&cfg, &mut fork, target_slot, &mut scratch);
        // Write the (possibly epoch/longtail-rolled) bundle back for the
        // post-state comparison.
        pre.state_id = fork.commit();
        let mut post = loader(&post_path);

        let mut diffs = compare_states(name, &mut pre, &mut post);

        let mut piecewise = loader(&pre_path);
        advance_piecewise(&cfg, &mut piecewise, target_slot);
        diffs.extend(compare_states(&format!("{name} (piecewise)"), &mut piecewise, &mut post));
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
        "sanity_slots[{fork}]: {pass} passed, {fail} failed, {} skipped",
        cases.len() - pass - fail
    );
    assert_eq!(fail, 0, "sanity_slots[{fork}]: {fail} test(s) failed");
}

/// Each boundary as an `EpochTransition` whose pieces commit one by one, with
/// validator ranges small enough to split the vectors' registries.
fn advance_piecewise(cfg: &SpecConfig, state: &mut LoadedState, target_slot: u64) {
    let mut scratch = stf::StfScratch::new(0);
    while state.slot() / SLOTS_PER_EPOCH < target_slot / SLOTS_PER_EPOCH {
        let mut transition = stf::EpochTransition::new(5);
        loop {
            let mut fork = state.bs.fork_writer(state.state_id);
            let more = transition.run_piece(cfg, &mut fork, &mut scratch);
            state.state_id = fork.commit();
            if !more {
                break;
            }
        }
    }
    let mut fork = state.bs.fork_writer(state.state_id);
    stf::process_slots(cfg, &mut fork, target_slot, &mut scratch);
    state.state_id = fork.commit();
}

#![cfg(feature = "ef_tests")]

use std::fs;

mod ef_common;

use ef_common::{compare_states, iter_test_cases, loader_for, preset_tests_dir, snappy_decode};
use silver_beacon_state_data::SpecConfig;

#[test]
fn fulu_finality() {
    finality_fork("fulu", SpecConfig::reference());
}

#[test]
fn gloas_finality() {
    let mut cfg = SpecConfig::reference();
    cfg.gloas_fork_epoch = 0;
    finality_fork("gloas", cfg);
}

#[test]
#[ignore = "v1.7.0-beta.5 Heze vectors predate EIP-7805's removal (consensus-specs #5927)"]
fn heze_finality() {
    let mut cfg = SpecConfig::reference();
    cfg.gloas_fork_epoch = 0;
    cfg.heze_fork_epoch = 0;
    finality_fork("heze", cfg);
}

fn finality_fork(fork: &str, cfg: SpecConfig) {
    let base = preset_tests_dir().join(format!("{fork}/finality/finality"));
    let cases = iter_test_cases(&base);
    if cases.is_empty() {
        eprintln!("finality[{fork}]: no test cases, skipping");
        return;
    }
    let loader = loader_for(fork);

    let mut pass = 0;
    let mut fail = 0;
    let mut skip = 0;
    for (name, dir) in &cases {
        let pre_path = dir.join("pre.ssz_snappy");
        let post_path = dir.join("post.ssz_snappy");
        if !post_path.exists() {
            skip += 1;
            continue;
        }

        let mut block_count = 0;
        while dir.join(format!("blocks_{block_count}.ssz_snappy")).exists() {
            block_count += 1;
        }
        if block_count == 0 {
            if let Ok(meta) = fs::read_to_string(dir.join("meta.yaml")) {
                for line in meta.lines() {
                    if let Some(n) = line.strip_prefix("blocks_count:") {
                        block_count = n.trim().parse().unwrap_or(0);
                    }
                }
            }
        }

        let mut pre = loader(&pre_path);

        let mut ok = true;
        for i in 0..block_count {
            let block_ssz = snappy_decode(&dir.join(format!("blocks_{i}.ssz_snappy")));
            if let Err(reason) = pre.apply_block(&cfg, &block_ssz) {
                eprintln!("{name}: block {i}/{block_count}: {reason}");
                ok = false;
                break;
            }
        }

        if !ok {
            fail += 1;
            continue;
        }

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
    eprintln!("finality[{fork}]: {pass} passed, {fail} failed, {skip} skipped");
    assert_eq!(fail, 0, "finality[{fork}]: {fail} test(s) failed");
}

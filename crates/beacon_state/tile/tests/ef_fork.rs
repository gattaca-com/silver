#![cfg(feature = "ef_tests")]

mod ef_common;

use ef_common::{compare_states, iter_test_cases, loader_for, preset_tests_dir};
use silver_beacon_state::stf;
use silver_beacon_state_data::{EpochWriteView, StateWriterView};

/// EF `fork` vectors: decode the previous fork's `pre`, apply the upgrade, and
/// check the result hashes to `post`.
fn fork_upgrade(
    pre_fork: &str,
    fork: &str,
    upgrade: impl Fn(&mut StateWriterView, &mut EpochWriteView),
) {
    let base = preset_tests_dir().join(fork).join("fork").join("fork");
    let cases = iter_test_cases(&base);
    if cases.is_empty() {
        eprintln!("{fork}_fork: no test cases at {}, skipping", base.display());
        return;
    }

    let mut pass = 0;
    let mut fail = 0;
    for (name, dir) in &cases {
        let pre_path = dir.join("pre.ssz_snappy");
        let post_path = dir.join("post.ssz_snappy");
        if !post_path.exists() {
            continue;
        }

        let mut pre = loader_for(pre_fork)(&pre_path);
        // The upgrade writes the epoch tier, so roll its boundary writer — the
        // production `process_slots`-at-boundary shape.
        let sid = pre.state_id;
        pre.state_id = {
            let (mut view, epoch, _longtail) = pre.view();
            let mut epoch_w = epoch.roll_inheriting(sid.epoch_idx);
            upgrade(&mut view, &mut epoch_w);
            view.commit(Some(epoch_w.commit()), sid.longtail_idx)
        };

        let mut post = loader_for(fork)(&post_path);
        let diffs = compare_states(name, &mut pre, &mut post);
        if diffs.is_empty() {
            pass += 1;
        } else {
            fail += 1;
            for d in &diffs {
                eprintln!("{name}: {d}");
            }
        }
    }
    eprintln!("{fork}_fork: {pass} passed, {fail} failed, {} skipped", cases.len() - pass - fail);
    assert_eq!(fail, 0, "{fork}_fork: {fail} test(s) failed");
}

#[test]
fn gloas_fork() {
    fork_upgrade("fulu", "gloas", stf::upgrade_to_gloas);
}

#[test]
#[ignore = "v1.7.0-beta.5 Heze vectors predate EIP-7805's removal (consensus-specs #5927)"]
fn heze_fork() {
    fork_upgrade("gloas", "heze", stf::upgrade_to_heze);
}

#![cfg(feature = "ef_tests")]

mod ef_common;

use ef_common::{preset_tests_dir, snappy_decode};
use silver_beacon_state_data::{BeaconState, DecomposeError, ForkName, SpecConfig};

#[test]
fn gloas_encode_round_trip() {
    encode_round_trip("gloas", ForkName::Gloas, |ssz, cfg| {
        BeaconState::decompose_gloas(ssz, cfg, None)
    });
}

#[test]
fn heze_encode_round_trip() {
    encode_round_trip("heze", ForkName::Heze, |ssz, cfg| {
        BeaconState::decompose_heze(ssz, cfg, None)
    });
}

fn encode_round_trip(
    fork: &str,
    fork_name: ForkName,
    decompose: impl Fn(&[u8], &SpecConfig) -> Result<BeaconState, DecomposeError>,
) {
    let root = preset_tests_dir().join(fork);
    if !root.exists() {
        eprintln!("{fork}_encode_round_trip: no fixtures at {}, skipping", root.display());
        return;
    }

    // Collect every post-state, then stride-sample: each decode+encode
    // moves the ~3.1 MB fixed part, so a bounded spread across handlers is
    // enough to cover the layout.
    let mut posts = Vec::new();
    let mut stack = vec![root];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.file_name().and_then(|n| n.to_str()) == Some("post.ssz_snappy") {
                posts.push(p);
            }
        }
    }
    posts.sort();

    const MAX_CASES: usize = 64;
    let stride = (posts.len() / MAX_CASES).max(1);

    let cfg = SpecConfig::reference();
    let mut checked = 0;
    let mut skipped = 0;
    for path in posts.iter().step_by(stride) {
        let ssz = snappy_decode(path);
        // A post-state is always a full BeaconState; decode failures here are a
        // real regression, not a mixed-fork input.
        let bs = decompose(&ssz, &cfg)
            .unwrap_or_else(|e| panic!("{}: decompose as {fork}: {e}", path.display()));
        // Encode routes on the finalized fork; the rare fork-mutated signature
        // vector decodes as this fork but would route to another on encode — skip it.
        if bs.finalized_fork() != fork_name {
            skipped += 1;
            continue;
        }
        let mut out = Vec::with_capacity(bs.ssz_len());
        bs.encode_ssz(&mut out).expect("encode");
        assert_eq!(out, ssz, "{fork} encode round-trip mismatch: {}", path.display());
        checked += 1;
    }
    eprintln!("{fork}_encode_round_trip: {checked} states checked, {skipped} fork-mutated skipped");
    assert!(checked > 0, "{fork} fixtures present but none round-tripped");
}

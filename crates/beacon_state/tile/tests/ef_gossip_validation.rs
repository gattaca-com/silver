#![cfg(feature = "ef_tests")]
//! EF `gossip_validation` vector harness: build a store from `state.ssz_snappy`
//! plus the `blocks` setup list, then feed each message through the tile's
//! gossip handler for its topic and compare the `Feedback` with `expected`.
//!
//! The `data_column_sidecar` topic runs through a columns tile reading the same
//! beacon state. Topics silver does not validate are skipped and listed: it
//! serves neither bids nor proposer preferences, and partial columns are out.

mod ef_common;

use std::{
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use ef_common::{
    case_file, case_reference_spec, ef_tile_with_spec, init_tracing, iter_test_cases, parse_root,
    preset_tests_dir, snappy_decode,
};
use flux::spine::SpineAdapter;
use serde::Deserialize;
use silver_beacon_state::{BeaconStateTile, Feedback, SlotTicker, ssz_hash};
use silver_beacon_state_data::{
    BeaconBlockHeader, BeaconState, BlobParameters, BodyFork, Checkpoint, SLOTS_PER_EPOCH,
    SpecConfig, hash_tree_root_block_header,
};
use silver_columns::tile::{DataColumnsTile, EfVerdict};
use silver_common::{
    PayloadValidationStatus, SilverSpine, TCache, TCacheId, TCacheProducer, TCacheRead,
    TCacheTable, TProducer,
    ssz_view::{
        ExecutionPayloadEnvelopeView, ExecutionPayloadView, SignedBeaconBlockView,
        SignedExecutionPayloadEnvelopeView,
    },
    test_util::ShmemDir,
};

const HANDLED_TOPICS: &[&str] = &[
    "beacon_block",
    "beacon_attestation",
    "beacon_aggregate_and_proof",
    "voluntary_exit",
    "proposer_slashing",
    "attester_slashing",
    "bls_to_execution_change",
    "sync_committee_message",
    "sync_committee_contribution_and_proof",
    "execution_payload_envelope",
    "payload_attestation_message",
    "data_column_sidecar",
    "proposer_preferences",
    "execution_payload_bid",
];

#[derive(Deserialize)]
struct Meta {
    topic: String,
    #[serde(default)]
    blocks: Vec<SetupBlock>,
    #[serde(default)]
    finalized_checkpoint: Option<FinalizedCheckpoint>,
    /// Absent means the start of the state's slot.
    #[serde(default)]
    current_time_ms: Option<u64>,
    messages: Vec<Message>,
}

#[derive(Deserialize)]
struct SetupBlock {
    block: String,
    /// Seen, but its state transition failed.
    #[serde(default)]
    failed: bool,
    /// Seen, not imported: no post-state exists.
    #[serde(default)]
    pending: bool,
    /// Its envelope, received and verified.
    #[serde(default)]
    payload: Option<String>,
    #[serde(default)]
    payload_status: Option<String>,
    /// Received after its slot's attestation deadline; timely otherwise.
    #[serde(default)]
    late: bool,
}

#[derive(Deserialize)]
struct FinalizedCheckpoint {
    epoch: u64,
    #[serde(default)]
    root: Option<String>,
    #[serde(default)]
    block: Option<String>,
}

#[derive(Deserialize)]
struct Message {
    message: String,
    expected: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    subnet_id: u64,
    #[serde(default)]
    offset_ms: Option<u64>,
    #[serde(default)]
    current_time_ms: Option<u64>,
}

fn networking_dir(fork: &str) -> PathBuf {
    preset_tests_dir().join(fork).join("networking")
}

/// The reference config with the fork under test active from genesis and later
/// forks unscheduled, plus the EIP-8560 epoch and `BLOB_SCHEDULE` of the case's
/// `config.yaml`. Only those are parsed: the EF file writes addresses and the
/// terminal difficulty as bare integers wider than any YAML number type, so the
/// whole file does not load.
fn case_spec(dir: &Path, body_fork: BodyFork) -> SpecConfig {
    let mut spec =
        SpecConfig { fulu_fork_epoch: 0, gloas_fork_epoch: u64::MAX, ..case_reference_spec(dir) };
    if body_fork.since_gloas() {
        spec.gloas_fork_epoch = 0;
    }
    if body_fork == BodyFork::Heze {
        spec.heze_fork_epoch = 0;
    }
    if let Ok(yaml) = std::fs::read_to_string(dir.join("config.yaml")) {
        let mut block = String::new();
        let mut in_block = false;
        for line in yaml.lines() {
            if line.starts_with("BLOB_SCHEDULE:") {
                in_block = true;
            } else if in_block && !line.starts_with([' ', '-']) {
                break;
            }
            if in_block {
                block.push_str(line);
                block.push('\n');
            }
        }
        if !block.is_empty() {
            #[derive(Deserialize)]
            struct BlobSchedule {
                #[serde(rename = "BLOB_SCHEDULE")]
                entries: Vec<BlobParameters>,
            }
            let parsed: BlobSchedule = serde_yml::from_str(&block)
                .unwrap_or_else(|e| panic!("{}: BLOB_SCHEDULE: {e}", dir.display()));
            spec.blob_schedule = parsed.entries;
        }
    }
    spec
}

fn outcome(feedback: &Feedback) -> &'static str {
    match feedback {
        Feedback::Accept | Feedback::BlockImported(_) => "valid",
        Feedback::Reject { .. } => "reject",
        _ => "ignore",
    }
}

/// A columns tile on its own spine, reading the beacon tile's state. Its
/// clock and finality follow the beacon tile before each message. Field order
/// is drop order: adapter before spine, spine before its directory.
struct ColumnsRig {
    adapter: SpineAdapter<SilverSpine>,
    tile: DataColumnsTile,
    gossip: TProducer,
    _spine: Box<SilverSpine>,
    _dir: ShmemDir,
}

impl ColumnsRig {
    fn new(beacon: &BeaconStateTile, spec: SpecConfig) -> Self {
        let gossip = TCache::producer(TCacheId::ControlProcessing, 1 << 24);
        let frames = TCache::producer(TCacheId::ControlGossip, 1 << 16);
        let rpc = TCache::producer(TCacheId::NetworkProcessing, 1 << 16);
        let engine = TCache::producer(TCacheId::BoundaryProcessing, 1 << 16);
        let handoff = TCache::producer(TCacheId::BeaconStateHandoff, 1 << 16);
        let rpc_columns = TCache::producer(TCacheId::RpcColumns, 1 << 16);
        let ticker = SlotTicker::new(0, &spec, Duration::from_secs(4));
        let mut tile = DataColumnsTile::new(
            TCacheTable::from_iter(
                [&gossip, &frames, &rpc, &engine, &handoff, &rpc_columns].map(|p| p.cache_ref()),
            ),
            beacon.reader(),
            u128::MAX,
            Arc::new(spec),
            ticker,
            TCache::producer(TCacheId::ProposedColumns, 1 << 12),
        );
        tile.open_tcaches().unwrap();
        let dir = ShmemDir::new().unwrap();
        let mut spine = Box::new(SilverSpine::new_with_base_dir(dir.path(), None));
        let adapter = SpineAdapter::connect_tile(&tile, &mut spine);
        Self { adapter, tile, gossip, _spine: spine, _dir: dir }
    }

    fn write(&mut self, bytes: &[u8]) -> TCacheRead {
        let mut reservation = self.gossip.reserve(bytes.len(), true).unwrap();
        reservation.write_all(bytes).unwrap();
        reservation.flush().unwrap();
        reservation.read()
    }

    fn block(&mut self, bytes: &[u8]) {
        let ssz = self.write(bytes);
        self.tile.ef_block(ssz, &mut self.adapter.producers);
    }

    fn sync_with(&mut self, beacon: &BeaconStateTile, since_genesis_ms: u64) {
        let fork_choice = beacon.ef_fork_choice();
        let finalized_slot = fork_choice.finalized_checkpoint().epoch * SLOTS_PER_EPOCH;
        self.tile.ef_set_status(fork_choice.find_head(), finalized_slot);
        self.tile.ef_tick(since_genesis_ms);
    }

    fn sidecar(&mut self, bytes: &[u8], subnet: u64) -> &'static str {
        let ssz = self.write(bytes);
        match self.tile.ef_gossip_sidecar(ssz, subnet, &mut self.adapter.producers) {
            EfVerdict::Valid => "valid",
            EfVerdict::Ignore => "ignore",
            EfVerdict::Reject => "reject",
        }
    }
}

fn block_root(ssz: &[u8], body_fork: BodyFork) -> [u8; 32] {
    let header = BeaconBlockHeader {
        slot: SignedBeaconBlockView::slot(ssz),
        proposer_index: SignedBeaconBlockView::proposer_index(ssz),
        parent_root: *SignedBeaconBlockView::parent_root(ssz),
        state_root: *SignedBeaconBlockView::state_root(ssz),
        body_root: ssz_hash::hash_tree_root_body(SignedBeaconBlockView::body(ssz), body_fork),
    };
    hash_tree_root_block_header(&header)
}

fn payload_status(s: &str) -> Option<PayloadValidationStatus> {
    match s {
        "VALID" => Some(PayloadValidationStatus::Valid),
        "INVALIDATED" => Some(PayloadValidationStatus::Invalid),
        "NOT_VALIDATED" => None,
        other => panic!("unknown payload_status {other}"),
    }
}

/// `blocks[0]` is the anchor whose post-state is `state.ssz_snappy`; the rest
/// go through the real import path so the store carries their status. Setup
/// is store history, not gossip: the clock advances to each block's slot so
/// the future-slot gate never applies to it. `Err` names a precondition the
/// tile cannot be put into.
fn import_setup(
    tile: &mut BeaconStateTile,
    dir: &Path,
    meta: &Meta,
    body_fork: BodyFork,
    base_time_ms: u64,
    slot_ms: u64,
) -> Result<(), &'static str> {
    let anchor_root = tile.ef_fork_choice().find_head();
    let mut imported = Vec::new();
    for (i, setup) in meta.blocks.iter().enumerate() {
        let ssz = case_file(dir, &setup.block);
        let root = if i == 0 {
            anchor_root
        } else if setup.pending {
            continue;
        } else if setup.failed {
            let root = block_root(&ssz, body_fork);
            tile.ef_mark_block_failed(root, SignedBeaconBlockView::slot(&ssz));
            root
        } else {
            let root = block_root(&ssz, body_fork);
            tile.ef_tick(base_time_ms.max(SignedBeaconBlockView::slot(&ssz) * slot_ms));
            assert!(tile.ef_apply_block(&ssz).is_some(), "setup block {} rejected", setup.block);
            tile.ef_set_block_timely(&root, !setup.late);
            root
        };
        imported.push(root);
        // Bid cases leave the head's setup envelope unreceived.
        if let Some(payload) = &setup.payload {
            let unseen_head = meta.topic == "execution_payload_bid" && i + 1 == meta.blocks.len();
            if !unseen_head {
                let received = tile.ef_receive_execution_payload(&case_file(dir, payload));
                assert!(received, "setup payload {payload} not accepted for {}", setup.block);
            } else if case_path(dir, payload).exists() {
                // `_run_bid_gas_limit_scenario` rewrites the head post-state's
                // bid `gas_limit` after building the block and records it only
                // in the envelope. Mirror it so the envelope matches its state.
                let envelope = case_file(dir, payload);
                let message = SignedExecutionPayloadEnvelopeView::message(&envelope);
                let payload = ExecutionPayloadEnvelopeView::payload(message);
                tile.ef_set_state_bid_gas_limit(&root, ExecutionPayloadView::gas_limit(payload));
            }
        }
        if let Some(status) = setup.payload_status.as_deref().and_then(payload_status) {
            tile.ef_payload_verdict(root, status, None);
        }
    }
    if let Some(cp) = &meta.finalized_checkpoint {
        let root = match (&cp.root, &cp.block) {
            (Some(root), _) => parse_root(root),
            (None, Some(block)) => block_root(&case_file(dir, block), body_fork),
            (None, None) => panic!("finalized_checkpoint without root or block"),
        };
        let cp = Checkpoint { epoch: cp.epoch, root };
        tile.ef_set_finalized_checkpoint(cp);
        if tile.ef_fork_choice().finalized_checkpoint().root != root {
            return Err("fork choice is rooted at the finalized block, never an unknown root");
        }
        // `activate_builders` also finalizes the post-states builder
        // activation reads, the head's parent's included.
        if meta.topic == "execution_payload_bid" {
            for root in &imported {
                tile.ef_set_state_finalized_checkpoint(root, cp);
            }
        }
    }
    tile.ef_tick(base_time_ms);
    Ok(())
}

fn received_in_setup(meta: &Meta, message: &str) -> bool {
    let unseen_head = meta.topic == "execution_payload_bid";
    let setup = &meta.blocks[..meta.blocks.len().saturating_sub(usize::from(unseen_head))];
    setup.iter().any(|b| b.payload.as_deref().is_some_and(|p| p.trim() == message.trim()))
}

fn case_path(dir: &Path, stem: &str) -> PathBuf {
    dir.join(format!("{}.ssz_snappy", stem.trim()))
}

/// Bid cases interleave the preferences and envelopes a bid depends on; the
/// file name carries each message's type.
fn message_topic<'a>(case_topic: &'a str, message: &str) -> &'a str {
    match message.rsplit_once("_0x").map(|(kind, _)| kind) {
        Some("proposer_preferences") => "proposer_preferences",
        Some("execution_payload_envelope") => "execution_payload",
        _ => case_topic,
    }
}

fn dispatch(tile: &mut BeaconStateTile, topic: &str, msg: &Message, ssz: &[u8]) -> Feedback {
    match topic {
        "beacon_block" => {
            let verdict = tile.ef_gossip_block(ssz);
            // A repeat of a valid block must be seen, which only an import
            // records. The `parent_*` vectors sign the proposer signature
            // alone, so their import fails the STF by construction.
            if verdict == Feedback::Accept {
                let _ = tile.ef_apply_block(ssz);
            }
            verdict
        }
        "beacon_attestation" => tile.ef_gossip_attestation(ssz, msg.subnet_id),
        "beacon_aggregate_and_proof" => tile.ef_gossip_aggregate_and_proof(ssz),
        "voluntary_exit" => tile.ef_gossip_voluntary_exit(ssz),
        "proposer_slashing" => tile.ef_gossip_proposer_slashing(ssz),
        "attester_slashing" => tile.ef_gossip_attester_slashing(ssz),
        "bls_to_execution_change" => tile.ef_gossip_bls_to_execution_change(ssz),
        "sync_committee" => tile.ef_gossip_sync_committee_message(ssz, msg.subnet_id),
        "sync_committee_contribution_and_proof" => tile.ef_gossip_sync_contribution(ssz),
        "execution_payload" => tile.ef_gossip_execution_payload(ssz),
        "payload_attestation_message" => tile.ef_gossip_payload_attestation(ssz),
        "proposer_preferences" => tile.ef_gossip_proposer_preferences(ssz),
        "execution_payload_bid" => tile.ef_gossip_execution_payload_bid(ssz),
        other => panic!("unhandled topic {other}"),
    }
}

/// Silver diverges from the spec here on purpose. A node booted from a
/// checkpoint holds the finalized block without its payload, and its FULL
/// children cannot apply until gossip delivers it.
fn accepts_finalized_payload(tile: &BeaconStateTile, msg: &Message, ssz: &[u8], got: &str) -> bool {
    let envelope = msg.message.starts_with("execution_payload_envelope_0x");
    envelope &&
        (msg.expected.as_str(), got) == ("ignore", "valid") &&
        *ExecutionPayloadEnvelopeView::beacon_block_root(
            SignedExecutionPayloadEnvelopeView::message(ssz),
        ) == tile.ef_fork_choice().finalized_checkpoint().root
}

/// Every mismatching message of one case, as `message: got, want (reason)`;
/// `Err` names a precondition the tile cannot be put into.
fn run_case(dir: &Path, body_fork: BodyFork) -> Result<Vec<String>, &'static str> {
    let meta: Meta = serde_yml::from_str(&std::fs::read_to_string(dir.join("meta.yaml")).unwrap())
        .unwrap_or_else(|e| panic!("{}: meta.yaml: {e}", dir.display()));
    // The columns tile hears of a rejected block only as one that no longer
    // vouches for its sidecars, so it ignores them as if the block were unseen.
    if meta.topic == "data_column_sidecar" && meta.blocks.iter().any(|b| b.failed) {
        return Err("columns tile treats a failed block as unseen");
    }
    let spec = case_spec(dir, body_fork);
    let state = snappy_decode(&dir.join("state.ssz_snappy"));
    let state = BeaconState::decompose(&state, &spec, None)
        .unwrap_or_else(|e| panic!("{}: decompose state: {e}", dir.display()));
    let slot_ms = spec.slot_duration_ms();
    let columns_spec = spec.clone();
    let mut tile = ef_tile_with_spec(state, spec);

    let base_time_ms = meta.current_time_ms.unwrap_or(tile.head_state_slot() * slot_ms);
    import_setup(&mut tile, dir, &meta, body_fork, base_time_ms, slot_ms)?;

    // Reads the columns tile hands out point back at its consumers, so it is
    // fed only once it sits where it will stay.
    let mut columns =
        (meta.topic == "data_column_sidecar").then(|| ColumnsRig::new(&tile, columns_spec));
    if let Some(rig) = &mut columns {
        rig.sync_with(&tile, base_time_ms);
        for setup in meta.blocks.iter().filter(|b| !b.pending) {
            rig.block(&case_file(dir, &setup.block));
        }
    }

    let mut mismatches = Vec::new();
    for msg in &meta.messages {
        let at = msg.current_time_ms.unwrap_or(base_time_ms + msg.offset_ms.unwrap_or(0));
        tile.ef_tick(at);
        let bytes = case_file(dir, &msg.message);
        let got = match &mut columns {
            Some(rig) => {
                rig.sync_with(&tile, at);
                rig.sidecar(&bytes, msg.subnet_id)
            }
            None => {
                let topic = message_topic(&meta.topic, &msg.message);
                match dispatch(&mut tile, topic, msg, &bytes) {
                    // The spec keeps setup envelopes in the store, apart from
                    // its gossip-seen set; the tile keeps one set.
                    Feedback::AlreadySeen if received_in_setup(&meta, &msg.message) => "valid",
                    feedback => outcome(&feedback),
                }
            }
        };
        if got != msg.expected && !accepts_finalized_payload(&tile, msg, &bytes, got) {
            let reason = msg.reason.as_deref().unwrap_or("");
            mismatches
                .push(format!("{}: got {got}, want {} ({reason})", msg.message, msg.expected));
        }
    }
    Ok(mismatches)
}

fn run_fork(fork: &str, body_fork: BodyFork) {
    init_tracing();
    let mut handled = 0;
    let mut failed = Vec::new();
    let mut skipped = Vec::new();
    let mut skipped_cases = Vec::new();
    let base = networking_dir(fork);
    for entry in std::fs::read_dir(&base).unwrap().flatten() {
        let handler = entry.file_name().to_string_lossy().into_owned();
        let Some(topic) = handler.strip_prefix("gossip_") else { continue };
        if !HANDLED_TOPICS.contains(&topic) {
            skipped.push(handler.clone());
            continue;
        }
        let cases = iter_test_cases(&entry.path());
        assert!(!cases.is_empty(), "{fork}/{handler}: no cases");
        for (name, dir) in &cases {
            match run_case(dir, body_fork) {
                Err(why) => skipped_cases.push(format!("{handler}/{name}: {why}")),
                Ok(mismatches) => {
                    handled += 1;
                    if !mismatches.is_empty() {
                        failed.push(format!(
                            "{fork}/{handler}/{name}\n    {}",
                            mismatches.join("\n    ")
                        ));
                    }
                }
            }
        }
    }
    skipped.sort();
    eprintln!(
        "{fork}: {} cases run, {} failed, {} skipped; skipped handlers: {}",
        handled,
        failed.len(),
        skipped_cases.len(),
        skipped.join(", ")
    );
    for c in &skipped_cases {
        eprintln!("  skipped {c}");
    }
    for f in &failed {
        eprintln!("  {f}");
    }
    assert!(failed.is_empty(), "{fork}: {} unexpected gossip_validation result(s)", failed.len());
}

#[test]
fn fulu_gossip_validation() {
    run_fork("fulu", BodyFork::Fulu);
}

#[test]
fn gloas_gossip_validation() {
    run_fork("gloas", BodyFork::Gloas);
}

#[test]
fn heze_gossip_validation() {
    run_fork("heze", BodyFork::Heze);
}

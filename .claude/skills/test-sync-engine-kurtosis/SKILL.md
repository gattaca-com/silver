---
name: test-sync-engine-kurtosis
description: Use when asked to test, regression-test or verify silver's sync engine on the local kurtosis devnet — "test syncing in kurtosis", "run the sync scenarios", "check checkpoint sync / restart / backfill / fall-behind still work", "did this change break sync", "verify sync across the gloas fork". Runs a chosen set of sync scenarios (cold start, restart, restart after downtime, falling behind, missed slots, forks, reorgs, blob load, custody change, gloas fork), checks each against its pass criteria, and reports the result per scenario.
---

# Test the sync engine on kurtosis

Read `docs/syncing-architecture.md` and `kurtosis/README.md` first.
The first defines the target, the window, the tail, backfill and by-root requests.
The second describes the enclave and how to run silver against it.

All nodes run on one host, with no packet loss and no NAT.
So the devnet can test protocol behaviour with real peers.
It can not test timeouts or a shortage of peers.

## Rules

- A scenario passes only if all of its own pass criteria hold, and all criteria in "Pass criteria for every scenario" hold.
- A criterion that was not checked is reported as "not checked". It does not count as a pass.
- For each failure, record the log lines from section 5, and these values: finalized slot, tail, target, custody.
- Before you report a fault as silver's, run a Lighthouse/Prysm node under the same load and compare.

## 0. Before each run

```bash
kurtosis enclave ls
CL_IP=$(docker inspect $(docker ps -qf name=cl-1-lighthouse | head -1) \
  --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')
curl -s http://$CL_IP:4000/eth/v1/beacon/states/head/finality_checkpoints | jq -c .data.finalized
```

- After the enclave is recreated or restarted, run `kurtosis/setup.sh` again.
- Execution client: run `kurtosis/run-reth.sh` in a second terminal, or set `UNSAFE_NO_EL=1` for `setup.sh`.
- Build: `cargo build --release --bin silver`, with the default features.
- Stop silver with `for p in $(pgrep -x silver); do kill -9 $p; done`.
  Do not use `pkill -f`: the pattern also matches the shell that runs it.
- Clean start:
  ```bash
  rm -rf ~/.local/silver ~/.local/share/silver
  find /dev/shm -maxdepth 1 -name 'shmem_*' -delete
  ```
  For a restart, keep `~/.local/silver` and delete only the other two.
  Shared memory left over after `kill -9` can stop the node from syncing after a restart.
- If Lighthouse banned silver in an earlier run, delete `~/.local/silver/devnet-<id>/node.key`.
- If silver gets only 1–2 Prysm peers, and each sends `goodbye code=Fault`, recreate the enclave with `setup.sh --recreate`.

## 1. Start silver

```bash
LOG=/tmp/silver-kurtosis.log
LOG_STDOUT=1 RUST_LOG=info,silver_control::sync_engine=debug,silver_peer=info,silver_storage=info \
  ./target/release/silver --config kurtosis/silver-devnet.toml > $LOG 2>&1
```

Run it in the background.
The log has ANSI colour codes. Remove them before each grep: `S=$(sed 's/\x1b\[[0-9;]*m//g' $LOG)`.

## 2. What to read

| What | Where |
|---|---|
| Sync target | log `Sync target updated from: ... to ...` |
| Beacon state mode | log `BeaconState mode transition`, field `to=` |
| Range requests | log `sync: range request`, fields `kind`, `start`, `count`, `target` |
| Reorg | log `sync: reorg, dropping coverage above the ancestor` |
| Sync stopped on one slot | log `sync stalled on one slot: marking the chain unavailable for selection` |
| By-root requests that get no answer | log `by-root need unanswered; still escalating` and `by-root chases are full; not chasing this root` |
| Silver head | `curl -s localhost:5051/eth/v1/node/syncing \| jq -c .data` |
| Lighthouse head | `curl -s http://$CL_IP:4000/eth/v1/beacon/headers/head \| jq -r .data.header.message.slot` |
| Counters | `cargo run -p silver_surfer`: `RangesIssued`, `RangesUnplaced`, `RangesTimedOut`, `RootNeedsStalled`, `RootNeedsTracked`, `RootNeedsRefused` |

Storage does not log its backfill windows or the earliest slot it claims to serve.
For a backfill scenario, you may add `silver_log::info!` at both places.

### Pass criteria for every scenario

- These log lines do not appear: `sync stalled on one slot`, `evicting greylisted peer`,
  `unfreed lagging consumers dropped!`, `panicked`, `by-root chases are full`.
- `RangesUnplaced` and `RootNeedsRefused` stay at 0.
- On a healthy chain, the target does not go `Following` → `Syncing*` → `Following` within 2 epochs.
- Each real target change logs `Sync target updated` once.
- No range is requested twice. Two `sync: range request` lines with the same `kind` and `start`, for the same target,
  are a failure, unless `RangesTimedOut` increased or the first response was empty.
- No Lighthouse node bans silver. Check with `docker logs <cl> | grep -iE 'banned|goodbye'`.

### Stays in Following

"Stays in Following" means: 12 minutes in `Following`, the head never stops for 2 minutes, and no peer is evicted.
Run this in the background:

```bash
until sed 's/\x1b\[[0-9;]*m//g' $LOG | grep -q "BeaconState mode transition.*to=Following"; do
  sleep 5; pgrep -x silver >/dev/null || { echo "FAIL exited before Following"; exit 1; }
done
last=0; same=0
for i in $(seq 1 72); do
  h=$(curl -s localhost:5051/eth/v1/node/syncing | jq -r .data.head_slot)
  ev=$(sed 's/\x1b\[[0-9;]*m//g' $LOG | grep -c "evicting greylisted")
  if [ "$h" = "$last" ]; then same=$((same+1)); else same=0; last=$h; fi
  [ "$same" -ge 12 ] && { echo "FAIL head stopped at $h"; exit 1; }
  [ "$ev" -gt 0 ] && { echo "FAIL peer evicted at $h"; exit 2; }
  pgrep -x silver >/dev/null || { echo "FAIL exited at $h"; exit 1; }
  sleep 10
done
echo "PASS head=$last"
```

## 3. Scenarios

### A. Start and restart

| Id | Setup | Pass criteria |
|---|---|---|
| A1 Sync from genesis | Chain finalized past epoch 5. Empty store, genesis anchor. | `SyncingFinalized`, then `Following`. Stays in Following. Silver head = other client (Lighthouse) head. |
| A2 Checkpoint sync | `setup.sh --finalized-anchor`, empty store. | `Following` within 30 s of the first peer. Then `head_slot` = wall slot. Backfill reaches slot 1. Gloas envelopes reach the fork slot. Every blob slot has all custody columns. 5 stored slots and 5 empty slots match `/eth/v2/beacon/blocks/$SLOT` on the other client. |
| A3 Restart | Silver in `Following`. Wait until `find ~/.local/silver -path '*finalized_checkpoints*' -name '*.ssz'` finds a file. `kill -9`, delete shared memory, start. Do this 3 times. | Starts from the saved checkpoint. `Following` within 30 s. A peer status update does not cancel ranges in flight. |
| A4 Restart after downtime | Sync from genesis to `Following`. Stop silver. Wait 3 or more epochs. Run `setup.sh --finalized-anchor` and keep the store. Start silver. | Syncs to the new anchor. Backfill fills the gap down to the old data, and the two ranges join. No `backfill blocks not linking`. |
| A5 Chain not finalized | Sync from genesis while `finalized.epoch == 0`. | Expected: sync stops at the first blob block below the peers' `earliest_available_slot`. Not a failure. Wait for finality. |

### B. Disturbances

| Id | Setup | Pass criteria |
|---|---|---|
| B1 Fall behind | `kill -STOP` silver for 2 or more epochs, then `kill -CONT`. | Leaves `Following` within 8 slots after the resume. Returns to `Following` and stays in Following. No `Stalled` while peers are ahead. |
| B2 Missed slots | `kurtosis service stop <enclave> <cl-N>` for 1 epoch, then `start`. | Silver head = other client head after the gap. Empty slots are not requested again. Finality advances. |
| B3 No finality | Stop two CL nodes until justification stops. Then start them. | Stays in `Following` on its fork-choice head. Never `SyncingHead` to a lighter fork with a higher slot. Finality advances again. |
| B4 Peer loss | Stop all CL nodes except one for 1 epoch. Then start them. | No `Stalled` while that peer is ahead. No change of target when that peer is at capacity. Stays in Following after. |
| B5 Lighthouse syncs from silver | Stop a CL node for 2 epochs, so that it syncs ranges from silver when it starts. | Silver returns no `ResourceUnavailable` for ranges after its head. No ban. |
| B6 Reorg during sync | Split the CL nodes into two groups for 1–2 epochs (see below). Start silver on the smaller side with an empty store. Remove the split while silver is in `Syncing`. | One `sync: reorg` at the common ancestor. Slots above it are requested again. Slots at or below it are **not** requested again. The tail does not go past a block of the new chain that is not applied. Stays in Following after. |
| B7 New target below the head, no reorg event | As B6, but copy silver's store during the split. Start silver from that copy after the split is removed. | Silver gets the missing parents by root and reaches `Following`. Failure: the head does not move and the tail is at the end of the window. Coverage of the old branch does not come back from a late response. |

Split the network (needs root). In each CL container, drop traffic from the other group:

```bash
pid=$(docker inspect -f '{{.State.Pid}}' <cl-container>)
sudo nsenter -t $pid -n iptables -A INPUT -s <other-group-ip> -j DROP   # once per IP of the other group
# remove the split: the same command with -D
```

Each group must have enough validators to keep producing blocks.

### C. Data availability

| Id | Setup | Pass criteria |
|---|---|---|
| C1 Many blobs | spamoor `throughput: 4, sidecars: 6` in `net.yaml`. Run A1 or A3. | Stays in Following. No repeated `AwaitData` → `RequestParent`. Range `count` is below 64 where gossip already filled the top of the window. |
| C2 Custody change | Stop a synced node. Change `data_column_custody_group_count` from 8 to 16. Start it. | The new columns are backfilled for each blob slot. No existing column file is written again (check mtimes). |
| C3 Deleted columns | Silver in `Following`. Delete some files in the store's unfinalized columns directory, for slots near the head. | Each file is fetched again before the next finality. None are missing after. |

### D. Gloas

Host process: add `gloas_fork_epoch: N` under `network_params` in `kurtosis/net.yaml`. Revert this local change after the test.
In the enclave: use `kurtosis/net-vc-gloas.yaml`. The fork is at epoch 4. Use a new enclave for each run.

| Id | Setup | Pass criteria |
|---|---|---|
| D1 Sync across the fork | Chain past the fork and finalized. Empty store, genesis anchor. | Envelopes from range requests wait until their blocks are imported. No sync stop on `UnverifiedParentPayload`. No `replayed envelope precedes its block`. Stays in Following. |
| D2 Anchor after the fork | Fork at epoch 6–12. Checkpoint sync after finality is past the fork. | No envelope range with `start` below the fork slot. Backfill ends as one continuous range across the fork. Each Gloas block has its envelope on disk. |
| D3 Fork while in Following | Genesis anchor, `Following` before the fork. Watch from one epoch before the fork to two epochs after. | Stays in `Following`. Number of envelopes on disk = number of Gloas blocks. |
| D4 Restart after the fork | `kill -9` within one epoch after the fork. Delete shared memory, start. | Replay starts with the anchor's envelope. The first Gloas block is accepted. `Following` within 30 s. |
| D5 Kill during backfill | During D2 backfill, `kill -9` twice, at least 5 minutes apart. | Backfill continues at the window it was on, or lower. Never higher. No file is written again (check mtimes). |

### Order on one enclave (about 90 minutes, Gloas at epoch 6)

1. t=0: recreate the enclave. Run A1 from genesis. Keep this store for A4.
2. t≈30 min: move the store to a different directory. Run A2 through the fork. This also covers D3, B1 and B2.
3. t≈70 min: put the first store back and use a new finalized anchor. This runs A4 and D2.
4. t≈75 min: empty store, finalized anchor. Run D5, then A3.
5. B3–B7, C1 and C2 need separate runs, because they change the enclave for the next scenario.

## 4. Fixes on main that the scenarios test

| Commit | Fix | Scenario |
|---|---|---|
| `62b636d3` (#551) | Envelopes from range requests wait until their blocks are imported | D1 |
| `9c88c814` (#536) | Custody group count is calculated again | C2 |
| `63fa301e` (#512) | An empty BlocksByRange is retried; a second peer confirms it | B2, A2 |
| `79b13661` (#509) | Peer status values are bounded; a target needs a share of peers | B3, B4 |
| `2a95d075` (#503) | Envelopes are verified before they wait; column fixes | D1, C1 |
| `28ada6eb` (#497) | Envelope and execution-client result handling | D1, D3 |
| `536edaec` (#479) | One peer can not fill the request queue; column request roots | C1, B4 |
| `9dab5084` (#429) | Checkpoint load when the anchor slot has no block | A2, A3 |
| `3dc57cd2` (#367) | Orphan limits cover the 128-slot fetch window | A1, C1 |
| `69d91092` (#349) | A controller that attached late never got a target | A1, A3 |
| `51953e63` (#345) | Finalization rebase, envelope replay order, peer admission | A3, D4 |
| `c6b00f0e` (#320) | An empty parent needs no envelope; by-root and Gloas epoch fixes | D1, D3 |
| `e34295ba` (#304) | Backfill of blocks older than the column floor | A2 |
| `eb2efad7` (#269) | Gossip imports continue in `Stalled` | B4 |
| `39fb82d7` (#243) | Backfill stores only the gaps | A2, A4, C3, D2, D5 |
| `b64b1b73` (#195) | Syncing rewrite: window, tail, settlement, reorg | all, B6, B7 |

## 5. Log lines when sync stops

| Log | Problem | Cause |
|---|---|---|
| `AwaitData(...)` → `RequestParent`; `block parent precheck failed ... last_applied_slot=N block_slot=N+1`, same parent root | Data not available | The custody columns of slot N+1 did not arrive. A different parent root means a fork. |
| `evicting greylisted peer ... p4_invalid=` | Peers removed for invalid gossip | Silver rejected a gossip message that it should have ignored (unknown parent, slot at or below finality). |
| `tried to release: X which is < Y`, `unfreed lagging consumers dropped!` | tcache overrun | A consumer was too slow, and data was dropped. |
| `by-root need unanswered; still escalating` | By-root request gets no answer | Peers are at capacity, banned, or do not custody the data. |
| `sync stalled on one slot` | Tail does not move | The `coverage` field shows what the slot still needs. |
| Lighthouse log `Stream Timeout` → `Bad Score` | Peer connection lost | Usually a result of an earlier problem. Check for evicted peers first. |

Silver reads a peer's custody only from the `cgc` field in its ENR.
Silver does not request columns from a peer without `cgc`.

Try to reproduce a failure in a test first.

- `crates/control/src/sync_engine/tests.rs`
- `crates/beacon_state/tile/tests/sync_scenarios/`
- `crates/e2e/tests/sync_pm_bs*.rs`

## 6. Report

For each scenario:

- PASS, FAIL or NOT CHECKED for each criterion, and the commit tested.
- Time to `Following`, and sync speed in slots per second.
- The list of `Sync target updated` lines.
- Counter changes: `RangesTimedOut`, `RangesUnplaced`, `RootNeedsStalled`, `RootNeedsRefused`.
- Each failed criterion from "Pass criteria for every scenario", with 20 lines of log around it.
- For a failure: finalized slot, tail, target and custody, then the problem from section 5.

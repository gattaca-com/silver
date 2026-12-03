# pqreplay — vote replay into the real beacon-state tile

A dv port of `pqreplay.v3` from the other session's `replay-design/` folder, which stays untouched.
Sources: `REPLAY-DESIGN.md` (v1) and `REPLAY-DESIGN-E2E.md` (v2) there, by Mythos, 2026-12-01; the user's v3 decision; `pqreplay.consult.md`.
Code facts are quoted from those notes, for pq-silver `origin/pq-devnet-1` 5f0de8f3. They were not re-read from code in this port.
Short paths: `bs/` = `crates/beacon_state/tile/src/`, `agg/` = `bs/tile/pq_aggregation/`.

## PRs
| PR | Purpose (one line) | Views |
| --- | --- | --- |
| 1 | `silver_e2e` binary `pq_replay`: `MockedPqTile`, fixtures, `ReplayReport` | L0, L1-MOCK, L1-BS |
| 2 | `MergeStart` setting on the merge planner | L1-BS |

## Parts
| Id | Role | Level | Part | Kind | Status | Owner | Source |
| --- | --- | --- | --- | --- | --- | --- | --- |
| MockedPqTile | replays votes, duties, reads | L0 | `MockedPqTile`: stands in for the controller tile and the HTTP API tile | tile | proposed | spine thread | user, 2026-12-01 (v3) |
| BeaconStateTile | verifies votes, builds aggregates | L0 | `BeaconStateTile`, unchanged: vote checks, batch XMSS verify, fork choice, `PqAggregator`, `serve_aggregate` | tile | existing | spine thread, core 0 | bs/tile.rs:1560 |
| LeanVmTile | proves each merge, cores 1–7 | L0 | `LeanVmTile` | tile | existing | spine threads, cores 1–7 | crates/leanvm/src/lib.rs:49 |
| ReplayReport | logs vote delays, merges, CPU | L0 | `ReplayReport`: `pq_dump` lines plus per-slot rows | tile | proposed | spine thread | REPLAY-DESIGN-E2E §4 |
| ControlProcessing | holds vote and block bytes | L0 | `ControlProcessing`: the controller's tcache | tcache | existing | written by MockedPqTile in the replay | crates/bin/src/main.rs:152-153 |
| fixture files | hold votes to replay | L0 | one format, two sources: a devnet gossip capture, or a generated mainnet-size set (754k validators) | external | proposed | user | REPLAY-DESIGN-E2E §3 Q2 |
| — | — | L0 | `BeaconStateHandoff`, `LeanVmProcessing`: tcaches for proof requests and proofs | tcache | existing | BeaconStateTile, LeanVmTile | crates/bin/src/main.rs:62-63 |
| — | — | L0 | `sync_target` (`SyncUpdate::Following`), `data_columns` (`Available`): sent once and per block by MockedPqTile | queue | existing | spine | bs/tile.rs:831, :1589 |
| GossipCapture | holds recorded votes and blocks | L1 MOCK | `GossipCapture`: anchor state, voter public keys, gossip records (time, topic, SSZ) | subcomponent | proposed | MockedPqTile | user, 2026-12-01 (v3) |
| Delivery | picks which subnets reach the node | L1 MOCK | `Delivery`: `joined` (a 2-subnet node) or `all`; duplicate copies | subcomponent | proposed | MockedPqTile | REPLAY-DESIGN-E2E §3 Q1 |
| record cursor | releases each one at its time | L1 MOCK | walks the records in time order; slots run back to back on a ticker with a shifted genesis | subcomponent | proposed | MockedPqTile | REPLAY-DESIGN-E2E §3 Q4 |
| gossip writer | writes it as the controller would | L1 MOCK | writes SSZ into `ControlProcessing` and sends `new_gossip` with the receive time | subcomponent | proposed | MockedPqTile | user, 2026-12-01 (v3) |
| API stand-in | asks as a validator client would | L1 MOCK | sends duties once per epoch and one aggregate read per aggregator position | subcomponent | proposed | MockedPqTile | REPLAY-DESIGN-E2E §3 Q3 |
| vote batch | verifies votes in batches | L1 BS | `defer_vote`, `flush_votes`, `verify_and_commit_pq_votes`: up to 1,024 votes per batch | subcomponent | existing | BeaconStateTile | bs/tile/gossip.rs:689-727 |
| PqAggregator | merges stored votes | L1 BS | `PqAggregator` with its `MergePlanner` | subcomponent | existing | BeaconStateTile | agg/aggregator.rs:90 |
| MergeStart | — | L1 BS | `MergeStart { AtFirstVote, Latest { top_ups } }`: read at the hold and at the growth guard | state | proposed | MergePlanner | REPLAY-DESIGN §7; sites agg/merge_planner/mod.rs:153, pick.rs:119 |

## Interfaces
| From | To | Via | Carries | Variants | Status |
| --- | --- | --- | --- | --- | --- |
| fixture files | MockedPqTile | file read | — | anchor state, keys, gossip records | proposed |
| MockedPqTile | ControlProcessing | write | — | SSZ of each vote and block | proposed |
| ControlProcessing | BeaconStateTile | ref | — | `TCacheRead` from `new_gossip` | existing |
| MockedPqTile | BeaconStateTile | `new_gossip` | votes, blocks | `NewGossipMsg` with `recv_ts` | proposed |
| MockedPqTile | BeaconStateTile | `beacon_api_requests` | duties, aggregate reads | `BeaconCommitteeSubscriptions`, `AggregateAttestation` | proposed |
| BeaconStateTile | MockedPqTile | `beacon_api_responses` | aggregates | the served aggregate; its SSZ sits in `BeaconStateHandoff` | existing |
| BeaconStateTile | LeanVmTile | `leanvm_reqs` | merge jobs | `LeanVmReq` | existing |
| LeanVmTile | BeaconStateTile | `leanvm_resps` | proofs | `LeanVmResp::Proven` | existing |
| BeaconStateTile | ReplayReport | `pq_events` | votes, merges, reads | `Vote`, `AggregateDuty`, `MergeSent`, `MergeSettled`, `ProofRead` | proposed |

From, To and the Parts `Id` column use the names as drawn. A queue row is `proposed` when the replay adds a producer or a consumer.

## Lifecycle
- One replayed vote. `MockedPqTile`: `waits for its recorded time --> written as gossip`; skipped when `Delivery` does not deliver its subnet.
- `BeaconStateTile`, vote batch: `arrives on new_gossip --> waits for the batch verify (1,024 votes or the end of the loop pass) --> [head unknown: waits for its block] --> stored for proving`.
- After the batch verify the tile emits `PqEvent::Vote`; `ReplayReport` subtracts the write time.
- Failure sink: a vote that fails a check or its signature is counted; the report fails the run above a threshold.
- One committee's aggregate, in `PqAggregator`: `first stored vote --> [MergeStart::Latest: holds the first merge] --> merge job out --> Proven --> read at 7.2 s (position 0) or 9.0 s (position 3)`. New votes after a proof start one more merge.

## Facts
- Batch: up to 1,024 votes, closed at the end of the loop pass. [bs/tile/gossip.rs:66, :699, :704-711; bs/tile.rs:1159-1160]
- `PqEvent::Vote` is emitted after the verify. [gossip.rs:814]
- Unknown head: the vote is buffered until its block arrives. [gossip.rs:826-841, :873-897]
- Growth guard: `pick` refuses a multi-input merge planned above 2× the longest round trip seen. [agg/merge_planner/pick.rs:119-127]
- Hold: `hold_until` applies only once a proof is running. [agg/merge_planner/mod.rs:153-160]
- Read due times: 7.2 s for position 0, 9.0 s for position 3. [ticker.rs:19-20]
- Devnet committee: 164 votes of 2,548 B. [REPLAY-DESIGN-E2E §3 Q2] Mainnet committee: about 1,400 votes. [REPLAY-DESIGN §1]
- "About 10 µs per vote" for the controller's work is quoted from `pqreplay.consult.md`. It is not in the two design notes.

## Decisions
- v2: votes go through the real `BeaconStateTile`, because verification time is part of what is measured. (user, 2026-12-01)
- v3: one `MockedPqTile` replaces the controller tile, the API tile and `mock_vc.py`. (user, 2026-12-01)
- Goal 1 is the user's wording. Goal 3 and the L1 lines come from `pqreplay.consult.md`. Goal 2 is the consult's, reworded to say "merge" and "read" in plain words (`GOAL/FIRST_USE`).

## Open questions
- Controller and API CPU on core 0 is left out. Read it from the devnet node's per-thread CPU, or enter one queue earlier.
- `leanvm_resps` is not drawn at L0: two reader messages would share one gap (`SYSTEM/FIT`). L1-BS draws it.

## Versions
| v | Change | Why |
| --- | --- | --- |
| 1 | first draw of Mythos's design: `PqReplayTile` with its own aggregator | user asked to visualise |
| 2 | replay feeds the real node tiles; duties and reads over HTTP | user: vote validation must be in the measurement |
| 3 | one `MockedPqTile` replaces the controller, the API tile and `mock_vc.py` | user: they add little per-vote work |

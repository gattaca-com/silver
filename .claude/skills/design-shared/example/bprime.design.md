# B′ — Gloas sync: envelopes and columns

Code base: silver `origin/main` c90c2dff + PR #551 (5cc79fe5). Sources: `bprime-history/bprime.v15.proposal.md` and `waiting.consult.md` (Mythos; [V] verified, [I] inferred). Earlier inventories and docs: `bprime-history/`. Design versions count from v1 (= former revision 16).

## PRs
| # | Unit | Content | Size | Views |
| --- | --- | --- | --- | --- |
| 1 | **Incident fix** | `SyncNeed::Waiting`; DataColumns emits it on both edges; Control arm; `Needs.column_ceiling` in `Ranges::issue`; key cap 192; `PendingColumnsLapped` counter at tile.rs:282. Budget is half the shared ring until unit 2. | ~200 + tests | L0, L1-DC, L1-CTL |
| 2 | Ring split | `TCacheId::RpcColumns`, emitter entry, config size, Network producer and routing, five readers, exact budget, `NetworkProcessing` check. | ~250 | L0 |
| 3 | Envelope `Waiting` at park | BeaconState emits `Waiting{Envelope}`; `park` returns bool. | ~60 | L1-BS, L1-CTL |
| 4 | `Waiting<Blocker, Meta>` + blocks | New type in `silver_common` with tests; `OrphanPool` ×2 become one `Waiting<BlockBlocker, BlockMeta>`. | ~250 | L2, L1-BS |
| 5 | Envelopes on `Waiting<Blocker, Meta>` | `BlockImported → Verdict → ColumnsAvailable`; newPayload before columns; lapped envelope → `Missing`. | ~200 | L1-BS, L1-CTL |
| 6 | Columns on `Waiting<Blocker, Meta>` | Two holders merge into one; per-item expiry; wheel removed; `Unblocked::Lost` is counted; the existing by-root request, now `custody − received`, fetches it; `Status` gains that request. | ~220 | L1-DC, L2 |

Unit 1 tests: a columns-tile case that laps pending sidecars in the 1 MiB harness ring [V columns/src/tile.rs:1111]; a `sync_engine` case that `Waiting` covers and `Missing` keeps coverage.

## Parts
| Id | Role | Level | Part | Kind | Status | Owner | Source |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Network | routes responses by kind | L0 | Network | tile | existing | — | network/src/tile.rs:368 |
| Control | plans what sync fetches | L0 | Control | tile | existing | — | control/src/tile.rs:588 |
| Beacon state | imports blocks and envelopes | L0 | BeaconState | tile | existing | — | beacon_state/tile/src/tile.rs:1399 |
| Data columns | validates column sidecars | L0 | DataColumns | tile | existing | — | columns/src/tile.rs:886 |
| Storage | persists blocks and columns | L0 | Storage | tile | existing | — | storage/src/tile.rs:413 |
| Boundary | calls the execution client | L0 | ApplicationBoundary | tile | existing | — | application_boundary/src/lib.rs:63 |
| Beacon API | serves HTTP clients | L0 | BeaconApi; new in the picture | tile | existing | — | beacon_api/src/server.rs:1100-1104 reads forwarded sidecars |
| Peers | send blocks, columns | L0 | libp2p peers, outside the process | external | existing | — | — |
| NetworkProcessing | holds blocks and envelopes | L0 | `NetworkProcessing`; now blocks and envelopes only | tcache | existing | Network | bin/src/main.rs:148-149 |
| RpcColumns | holds fetched columns | L0 | `RpcColumns` | tcache | proposed | Network | write site network/src/p2p/streams/rpc/reservation.rs:166-187 |
| — | — | L0 | `TileId::emitter(Columns, RpcColumns) = "dc_rpc_columns"` | invariant | proposed | common | common/src/spine/tcache/emitters.rs:19-31 panics without it |
| fetch limit | — | L0 | Column fetch ceiling | invariant | proposed | Control | beside control/src/sync_engine/sync_window.rs:7 |
| — | — | L0 | `NetworkProcessing` holds 128 slots of blocks and envelopes; v14, narrowed | invariant | proposed | Network | network/src/p2p/context.rs:41-52 |
| — | — | L0 | `sync_needs` producer in DataColumns; gains `Waiting` | interface | existing | DataColumns | columns/src/tile.rs:237, availability.rs:100 |
| — | — | L1 BS | `PendingBlocks.staged` | subcomponent | existing | BeaconState | beacon_state/tile/src/tile/held_blocks.rs:156 |
| OrphanPool | — | L1 BS | `OrphanPool` ×2 | type | removed | PendingBlocks | held_blocks.rs:58, :154-155 |
| PendingBlocks | holds blocks until their parent imports | L1 BS | `Waiting<BlockBlocker, BlockMeta>`, one instance; `BlockBlocker::{ParentImported(root), ParentPayloadVerified(root)}`; one event per park; v2 | subcomponent | proposed | PendingBlocks | waiting.consult.md; orphan_pool.rs:154-181 |
| — | — | L1 BS | `PendingEnvelopes`; reshaped | subcomponent | existing | BeaconState | tile/pending_envelopes.rs:46-50 |
| awaiting_verdict | — | L1 BS | `ParkedKind`, `awaiting_verdict` | type | removed | PendingEnvelopes | pending_envelopes.rs:17-48 |
| PendingEnvelopes | holds unverified envelopes | L1 BS | `Waiting<EnvelopeBlocker, EnvelopeMeta>`: `BlockImported → Verdict → ColumnsAvailable`, one event per park; newPayload goes out when the block imports; a event already recorded skips its wait; v2 | state | proposed | PendingEnvelopes | waiting.consult.md; gossip.rs:1500-1520, tile.rs:941-961 |
| ColumnValidator | checks each sidecar against its block | L1 DC | `ColumnValidator` | subcomponent | existing | DataColumns | columns/src/validate.rs:94 |
| KzgBatch | verifies KZG proofs in batches | L1 DC | `KzgBatch` | subcomponent | existing | DataColumns | columns/src/tile.rs:63 |
| ColumnTracker | tracks columns received per block | L1 DC | `ColumnTracker`; v4 adds a received mask per root (pending, in the KZG batch, or validated) behind the by-root request and `Waiting{Columns}` | subcomponent | proposed | DataColumns | v4 received mask; columns/src/availability.rs:50 |
| gloas_pending_columns | — | L1 DC | `gloas_pending_columns`, `parent_pending_columns`; v2: merged | subcomponent | removed | DataColumns | tile.rs:67, :71 |
| PendingColumns | holds sidecars until their block validates | L1 DC | `PendingColumns.waiting: Waiting<BlockRoot, ColumnMeta>`, one instance; key = own block root (Gloas) or parent root (Fulu); event = that block validated; v2 | subcomponent | proposed | DataColumns | waiting.consult.md; tile.rs:249-253, :810-819 |
| — | — | L1 DC | `PendingColumns.wheel`; unit 6 | field | removed | PendingColumns | tile/held_columns.rs:17 |
| ColumnMeta | — | L1 DC | `ColumnMeta { block_root, column_index: u8, source: ColumnSource }`; age from `read.acquired`, one hold constant `PENDING_COLUMN_HOLD` (v4) | type | proposed | PendingColumns | wheel.rs:30-36 |
| — | — | L1 DC | `PendingColumn { sidecar, source: ColumnSource }`; unit 6 | type | proposed | DataColumns | splits validate.rs:31-39 |
| — | — | L1 DC | `reader` forwards `RpcColumns` | subcomponent | proposed | DataColumns | tile.rs:137-142 |
| `Waiting<Blocker, Meta>` | parks items behind their blocker | L2 | `Waiting<Blocker, Meta> { blocked_on: FxHashMap<B, Vec<Pending<Meta>>>, max_keys }`; `park(on, pending) -> bool`, `release(&on) -> impl Iterator<Item = Unblocked<Meta>>`, `retain`, `waiting_on`, `iter`; v2 | type | proposed | silver_common | waiting.consult.md |
| `Pending<Meta>` | — | L2 | `Pending<Meta> { read: TRead, meta: M }`; `#[must_use] enum Unblocked<Meta> { Ready(Pending<Meta>), Lost(M) }`; v2 | type | proposed | Waiting<Blocker, Meta> | waiting.consult.md |
| Waiting{Columns} | — | L2 | `SyncNeed::Waiting { root, slot, kind, columns: u128 }`; `columns` is the root's received mask, 0 for an envelope | event | proposed | common | common/src/spine/messages.rs:886-910 |
| — | — | L2 | `Needs.column_ceiling` | field | proposed | Control | sync_window.rs:30-34 |
| received mask | tracks which columns each slot has received | L2 | `Coverage { block, columns_received: u128, envelope_covered }`; `columns_covered: bool` becomes a received mask; covered when it contains the custody set (v3) | type | proposed | SyncWindow | sync_window.rs:47-51 |
| SyncWindow | tracks what each slot still owes | L1 CTL | `SyncWindow`: one `Coverage` mark per slot and kind | subcomponent | proposed | Control | v3 received mask; control/src/sync_engine/sync_window.rs:82 |
| Ranges | fetches owed slots in batches | L1 CTL | `Ranges`; a re-issued range asks only for columns missing from the received mask (v3) | subcomponent | proposed | Control | v3 missing columns only; control/src/sync_engine/ranges.rs:87 |
| ByRootRequests | fetches single items by root | L1 CTL | `ByRootRequests`; `Missing` goes straight here [V mod.rs:376-378]; a live column need waits while a range claim covers its slot [V by_root.rs:66-71] | subcomponent | existing | Control | control/src/sync_engine/by_root.rs:91 |

## Interfaces
| From | To | Via | Carries | Variants | Status |
| --- | --- | --- | --- | --- | --- |
| Control | Network | `p2p_send` | fetch requests | range and by-root requests | existing |
| Network | NetworkProcessing | write | — | blocks, envelopes, inbound request bodies | existing |
| Network | RpcColumns | write | — | `RpcResponse::DataColumnSidecar` chunks only: by-range and by-root, live and backfill | proposed |
| NetworkProcessing | Beacon state, Boundary | ref | — | `TCacheRead` from `rpc_inbound`, `new_gossip`, `engine_reqs` | existing |
| RpcColumns | Data columns, Storage, Control, Beacon API | ref | — | `TCacheRead` from `rpc_inbound`, `data_columns` | proposed |
| Network | Beacon state | `rpc_inbound` | blocks, envelopes | `RpcInbound::Response` + `TCacheRead` | existing |
| Network | Data columns | `rpc_inbound` | column sidecars | `RpcInbound::Response` + `TCacheRead` | existing |
| Network | Control, Storage | `rpc_inbound` | — | `RpcInbound::Response` + `TCacheRead` | existing |
| (gossip) | Beacon state | `new_gossip` | blocks, envelopes | gossip blocks, envelopes | existing |
| (gossip) | Data columns | `new_gossip` | column sidecars | gossip sidecars | existing |
| Storage | Beacon state | `replay_blocks` | blocks from disk | disk replay | existing |
| Beacon state | Data columns | `beacon_events` | block validated | `BlockReceived{AwaitData}`, `PersistBlock`, `Status`, `BlockRejected` (release and drop triggers) | existing |
| Data columns | Beacon state, Storage, Control, Beacon API | `data_columns` | validated columns | `Available`; `Validated`, `Persist` + `TCacheRead` into `RpcColumns` | existing |
| Beacon state | Control | `sync_needs` | waiting, arrived, missing | `Waiting{Envelope}` · `Arrived{Envelope}` · `Missing{Block, Envelope}` | proposed |
| Data columns | Control | `sync_needs` | waiting, arrived, missing | `Waiting{Columns}` · `Arrived{Columns}` · `Missing{Columns}` | proposed |
| Storage | Control | `sync_needs` | persisted, missing | `Persisted` · `BackfillPrefill` · `Missing{Columns}` [V storage/src/tile.rs:540] | existing |
| Beacon state | Boundary | `engine_reqs` | newPayload | newPayload + `TCacheRead` | existing |
| Boundary | Beacon state | `engine_resps` | EL verdict | verdict | existing |
| Beacon state | Storage | `beacon_events` | available envelopes | `EnvelopeAvailable` + `TCacheRead` | existing |

From, To and the Parts `Id` column use the names as drawn. A `Status` of `proposed` on a queue row means the row gains a variant.
`Role` is the line drawn under a box's name. `Carries` is drawn beside a queue chip; `Variants` stays on record.

`RpcColumns` readers: `dc_rpc_columns` (forwarder), `ds_rpc_columns`, `ds_persist_rpc_columns`, `ctl_rpc_columns`, `api_rpc_columns`.
Evidence: storage/src/tile.rs:475-486 and :516-521, control/src/cell_ingress.rs:44, beacon_api/src/server.rs:1100-1104.
BeaconState and the engine never open it.
Reads route by `TCacheRead::id`, so a missed reader panics on first acquire. [V common/src/spine/tcache/reader.rs:127-144]

## Lifecycle
**Rule for every wait** (v2): an item waits for exactly one event. A chain of waits is a release, then a park on the next event. The owner records a event before it releases, checks the event right before it parks (skip the wait if already true), and keeps the record until finalization. Owner asserts: `debug_assert!(!self.met(&event))` before park, `debug_assert!(self.met(&event))` before release.

**`PendingColumns`, one instance, per root it waits for** (`on` = own block root on Gloas, parent root on Fulu):
- `arrives, block not validated --park--> pending`; when a root's received mask grows, emits `Waiting{Columns, mask}`, at most once per root per loop pass (v3).
- `pending --block validated: BlockReceived{AwaitData} | PersistBlock | Status--> released --> KZG batch --valid--> Validated/Persist`; custody complete emits `Arrived{Columns}`.
- Failure sinks: `Unblocked::Lost` → removed from the received mask and counted (`PendingColumnsLapped`); the by-root request at every block-validated site, `custody − received`, fetches it [V columns/src/tile.rs:252-258]; `Status` gains that request (v4). A separate lost-only `Missing` would clash: Control replaces a mask [V by_root.rs:113-119]; `BlockRejected → dropped`; `expires → dropped`; `cap refuses → not pending`, slot stays owed.

**Blocks, `Waiting<BlockBlocker, BlockMeta>`, on the parent root:** `arrives --parent unknown--> waits ParentImported --released, replayed; builds on the parent's payload and it is not verified--> waits ParentPayloadVerified --released--> replayed`.
- Failure sinks: `Unblocked::Lost → Missing{Block}`; `parent rejected → dropped`; `expired → Missing{Block, parent}` [V held_blocks.rs:119-136]; `finalized → dropped`.

**Envelopes, `Waiting<EnvelopeBlocker, EnvelopeMeta>`, on the block root:** `arrives --block unknown--> waits BlockImported --released, checks pass, newPayload sent--> waits Verdict --Valid and has blobs and columns not yet available--> waits ColumnsAvailable --released--> available`. Each wait is skipped when its event is already recorded.
- Storing a synced envelope emits `Waiting{Envelope}`. `Arrived{Envelope}` moves to submit time, when the envelope passes its block's checks [I].
- Only `mark_payload_verified` + `EnvelopeAvailable` make the envelope visible, at the final release; every reader gates on `payload.verified` [V fork_choice/head.rs:227, :268].
- Failure sinks: `Unblocked::Lost | rejected → Missing{Envelope}`; `Invalid verdict → judged at once`; `finalized | signed too old → dropped`.

**Control `SyncWindow`, per slot and per kind** (marks already exist [V sync_window.rs:47-51]):
- `owed --Waiting | Arrived--> covered`
- Columns (v3): `Waiting{Columns, mask}` ORs the mask into the slot's received mask; the slot is covered when the received mask contains the custody set. A re-issued live range asks only for the union of custody columns missing across its slots [precedent: `Prefill.columns_missing`, messages.rs:877-878].
- `covered --Missing--> covered`, plus a by-root need. [V mod.rs:393-395]
- `covered --reorg | new target--> owed` [V sync_window.rs:210-228]
- The tail is kept by `block == Applied`, not by coverage. [V sync_window.rs:69-72]

## Facts
Items that can wait forever today (found in the v2 consult, independent of B′):
1. `da_required()` flips: envelopes parked on columns are never released or dropped [V block.rs:333-335, pending_envelopes.rs:100-114].
2. Gloas commitments past 256 roots are refused silently; a sidecar for such a block parks after its release and expires with no `Missing` [V columns/src/validate.rs:20-21, :169-173].
3. A `PersistBlock` whose read fails skips `note_staged_block`; `Status` rescues the head only, never Gloas [V columns tile.rs:871-877, :812-815].
4. An envelope lapped while awaiting its verdict is marked verified and announced with a dead read [V tile.rs:954-960, gossip.rs:1404-1408]; `Unblocked::Lost` fixes it.

- Waiting maps: OrphanPool ×2 (held_blocks.rs:154-155), PendingEnvelopes.parked and .awaiting_verdict (pending_envelopes.rs:47-48).
- Clean-up methods: drop_verdicts_unless, drop_signed_before, drop_synced_through, drop_evicted (pending_envelopes.rs:69-132); expire, drop_outdated, clear_outdated (held_blocks.rs:119-274).
- drop_evicted only logs a lapped envelope; it never re-requests it (pending_envelopes.rs:132-143).
- `rpc_inbound` consumers: tile.rs:1126 (beacon), columns tile.rs:947, control tile.rs:782, storage tile.rs:462.
- `sync_needs` consumer: control tile.rs:727 only.
- `engine_reqs` producer for envelopes: gossip.rs:1508; consumer engine_api api.rs:140.
- `beacon_events` consumers include storage tile.rs:507.

Incident mechanism:
1. A Gloas sidecar whose block is not validated is pending, keyed by block root. [V columns/src/validate.rs:462-467, columns/src/tile.rs:324-328]
2. Its pin is dropped once the same reader acquires a seq 0.9 ring ahead. [V common/src/spine/tcache/consumer.rs:584-597, common/src/spine/tcache.rs:52-54]
3. **Correction to the review:** `retain_from` never touches these sidecars. It filters only `SszCache::DataColumns`, driven by `RetentionEvent`. [V columns/src/tile/held_columns.rs:94-101, columns/src/tile/cell_handler.rs:280-291]
4. RPC sidecars stay pending as dead reads. They fail at drain with `StaleSeq`, are logged, and are ignored. [V columns/src/tile.rs:268-289, consumer.rs:288-294] That is the ~150k failed reads.
5. Columns report only at custody complete. [V columns/src/availability.rs:98-104]
6. A range with unreported slots settles for 2 s, then is issued again from the first owed slot. [V control/src/sync_engine/ranges.rs:66-74, :232-252, mod.rs:38]
7. A re-issued range is contiguous, so it also re-delivers slots already in hand. [V ranges.rs:245-250]
8. **Correction to the review:** a by-root column request at stage time already exists. [V columns/src/tile.rs:252-258] It is deferred while an in-flight column range covers the slot. [V control/src/sync_engine/by_root.rs:67-72, mod.rs:606-612]
9. A blobless block keeps its slot's columns owed until the block persists. [V columns/src/tile.rs:208-211, :857-859] That re-issues the range too. [I, not confirmed in incident logs]

## Decisions
- Type parameters are named `Blocker` and `Meta`, not `B` and `M`: `Waiting<Blocker, Meta>`, `Pending<Meta>`, `Unblocked<Meta>`. Rename within v4. (user)
- The lifecycle view is dropped; its three Control pairs move to a new `L1 · CONTROL` view. Drawing change within v4. (user + Mythos lifecycle consult)
- v4: item meta keeps only how it arrived and what a re-fetch needs. `EnvelopeMeta { slot, arrival: EnvelopeArrival::{Gossip, Rpc, Disk} }`: signature and builder index are read from the envelope bytes, has-blobs from the block's state [V tile.rs:648-655]. `ColumnMeta { block_root, column_index: u8, source }`: `block_root` stays so Fulu siblings on one parent stay apart and coverage is right on both forks; age comes from `read.acquired` with one hold constant. `max_per_key` is dropped. (user + Mythos meta consult)
- v4: DataColumns keeps one received mask per root (pending, in the KZG batch, or validated). The by-root request asks for `custody − received`, and `Waiting{Columns}` sends the same mask, so neither request asks for a column the tile already has. (user)
- Each item's own data is `meta`: `Pending<Meta> { read, meta: M }`, with `BlockMeta`, `EnvelopeMeta`, `ColumnMeta`; the blocker `B` is the shared lookup key, `M` the per-item data. (user)
- "Held" is renamed "pending" everywhere: `Pending<Meta>`, `PendingBlocks` (today `HeldBlocks`), `PendingColumns` (today `HeldColumns`), the per-slot pending mask. File paths in Source keep today's names. (user, rename within v3)
- v3: `Waiting{Columns}` carries the pending mask and Control tracks a per-slot pending mask, so stored columns are never fetched again. (user)
- What an item waits for is its blocker: `BlockBlocker` / `EnvelopeBlocker` (type parameter `Blocker`, map `blocked_on`, method `unblock`); "awaited", "until" and "facts" were unclear. Buckets stay `Vec`, no `SmallVec`. (user)
- v2: waits are single events chained by release then park, not sets of needs: an envelope's column need and a block's parent-payload need are unknown at park, and two events trigger actions. (Mythos consult, user)
- v2: `Waiting<Blocker, Meta>` keyed by a per-user `…Until` enum; no trait, no callback; `unblock` returns `Unblocked<Meta>`. (Mythos consult, user)
- v2: newPayload is sent when the block imports, before columns are available; spec-safe because only the final release marks the payload verified. (Mythos consult [V spec on_execution_payload_envelope], user)
- v2: blocks use one holder with two events; columns merge their two holders into one with per-item expiry. (Mythos consult, user)
- The event for stored, not yet processed data is `SyncNeed::Waiting{kind}`, named after the `Waiting<Meta>` holder it is sent from. (user, rename within revision 16)
- `RpcColumns` has a fixed size of 64 MiB, not sized from custody. The column fetch ceiling follows from it: 128 slots at 8 custody columns, 10 for a supernode. (user, revision 16)

## Open questions
- Merged block key cap `max_parents + max_dc`: orphans could crowd out payload waiters; two instances are the fallback.
- Fulu retry on block arrival (columns tile.rs:551) looks redundant [I]; count its releases, delete at zero.
- Parking paths have no benchmark: add `#[timed]` on the three release functions and read one sync run.
- Which custody count did the incident box run? It decides whether refill or ring size dominated. Unknown; read it from the box's config or startup log before unit 1 lands.
- Is step 9 (blobless blocks) visible in the incident logs?
- Unit 1 budget of half the shared ring is a guess. It gives 85 slots at 8 columns and 5 at 128.
- Should gossip-pending sidecars emit `Waiting`? Their rings have no sizing rule.
- `buffer()` warns on every stale read. [V consumer.rs:291] Add a quiet `is_live()`?
- Should a `lost` by-root need skip the range-claim deferral? [V by_root.rs:67-72]
- `buffer_awaiting_payload` has no window check, unlike `buffer_orphan`. (carried from v14)

## Rejected alternatives
- Needs bitset with `satisfy`: the set is not known at park, and two needs carry actions. (v2)
- `trait Wait { type Need }`: existed only to type the bitset. (v2)
- `satisfy(on, need, lost: impl FnMut)`: borrows the holder while the caller needs `&mut self`. (v2)
- `Lost(Pending<Meta>)`: hands back a dead read. (v2)
- Two column holders: same event, same key; the wheel hides the real hold time. (v2)
- Secondary root index for blocks: today's check is a bucket scan plus a flat scan of ≤512 roots. [V held_blocks.rs:74-76, :97-99]
- `Wheel` inside `Waiting<Meta>`: only columns expire by wall clock.
- Gossip quota inside `Waiting<Meta>`: one user's policy.
- One `Waiting` instance with the trigger in the item data and `take(on)`: would release the wrong waiters. (Solved with per-item needs and `satisfy`, so blocks use one instance again.)
- `retain_from` as the lap detector: it covers the `DataColumns` cache only.
- Eager lap sweep: re-fetches into the ring that is under pressure.
- `Missing` clears coverage: brings the range refill back.
- Reuse `Arrived` for pending data: `Arrived{Columns}` means custody complete to its readers. [V columns/src/tile.rs:1266]
- Hard startup assert on column bytes: custody grows at run time.
- Unify without the ring split: columns would still lap blocks and envelopes.
- Verify sidecars against an unvalidated block's commitments: removes the hold, but spends KZG on unchecked blocks.
- A trait or closure on `park` for duplicate identity: two of three users would pass a constant.

## Versions
| v | Change | Why |
| --- | --- | --- |
| 1 | Former revision 16: B′ merged with the column fix; `RpcColumns` fixed 64 MiB; `SyncNeed::Waiting` | starting point after renumbering |
| 2 | `Waiting<Blocker, Meta>` with single-event waits and `Unblocked<Meta>`; newPayload before columns; one block holder; one column holder with per-item expiry; early-event rule as owner asserts | user + Mythos consult: cleanest design, easy to reason about, no perf cost |
| 3 | `Waiting{Columns}` carries the pending column mask and is sent as it grows; Control keeps a per-slot pending mask; a re-issued live range asks only for the union of missing custody columns, as backfill's `Prefill.columns_missing` does | user: with full-custody-only `Waiting`, a partial set stays owed and the range re-fetches stored columns after the 2 s settle |
| 4 | Slimmer meta (`EnvelopeMeta {slot, arrival}`, `ColumnMeta {block_root, column_index, source}`, age from `read.acquired`); `max_per_key` dropped; lost columns go through the existing by-root request, which now uses a received mask (pending, batch, validated) shared with `Waiting{Columns}`; `Status` gains the request | user: duplicated data in meta; by-root asked for columns already received |

## Revisions before renumbering
| v | Change | Why |
| --- | --- | --- |
| 1 | First inventory, from the three-view page | skill's visualise mode |
| 2 | Three PRs become one PR with three change areas; statuses and captions name the area instead of a PR number | user: land everything in a single PR |
| 3 | Captions describe each layer, then every area's footprint at it (drawing only, no design change) | user: captions did not match their layers |
| 14 | Layer texts name concrete things (block, envelope) and what the node does, not 'item'/'holder' abstractions (drawing only) | user: wording was abstract |
| 13 | Goal titles are directions (speed, unification); descriptions are reason → gain in simple words (drawing only) | user: title should give the direction |
| 12 | Goals rewritten as reason → gain: envelopes limit sync speed; blocks and envelopes share the same kind of wait but not the code (drawing only) | user: goals must say why we change it |
| 11 | Goal 2 states today's count (4 maps, 7 clean-up methods, silent drop) and the target (drawing only) | user: goal 2 did not say what the problem was |
| 10 | Heading lists two goals (speed, simplicity); each layer states Problem / Decision / Expected with its goal (drawing only) | user: unification missing from the heading; wants layered decisions |
| 9 | Pending blocks and envelopes share one holder `Waiting<W>`; OrphanPool ×2 removed; new L2 type view (adjust) | user: unification goal was missing |
| 5 | Problem statement under the title; each bullet becomes "what — why" (drawing only) | user: bullets did not say why each part is needed |
| 4 | Page becomes a layered design: title, then per layer at most three design bullets; PR cards and footnotes removed (drawing only) | user: wants the layered design, not a PR description |
| 15 | Merged with the column fix (Mythos v15 proposal): `RpcColumns` with five readers and a column fetch ceiling; `Held{kind}` from BeaconState and DataColumns; `HeldColumns` becomes the third `Waiting<W>` user; `Waiting<W>` moves to `silver_common`, buckets by awaited root, `take(on, lost)`; blocks use two instances; one PR becomes six units | user: sync stall after restart (columns overwritten in `NetworkProcessing`); unify pending blocks, envelopes and columns |
| 16 | `RpcColumns` fixed at 64 MiB; supernode ceiling 10 slots accepted; supernode-default question closed | user: fixed tcache size, 64 MiB is ok |

# Syncing

How silver goes from a cold start to the chain head, and back if it falls behind. This doc gives the division of work between the tiles.

## 1. Tiles responsibilities

**Each tile reports facts about its own domain. Only the sync engine makes requests from those facts.**

| Tile | Owns | Never does |
|---|---|---|
| **control** | *All sync policy.* The **sync engine** selects the data to get, and decides if we are synced. The **peer manager** selects the peer for each request, and owns request liveness. | Touch state or disk |
| **beacon_state** | Blocks, envelopes, fork choice, the canonical head. Reports what it applied, parked, or refused. | Select the data to get |
| **storage** | Blocks, columns and envelopes on disk. Knows which history is missing, and the `earliest_available_slot` that we claim to serve. | Select the data to get |
| **columns** | Sidecar validation. Decides when the data of a block is available, and when our custody set is complete. | Select the data to get |
| **network** | The wire (QUIC + discv5). | Anything sync-shaped |

The policy is in one tile. Thus the other tiles stay thin. Each one monitors its own domain, but holds no request, no retry timer, and no view of the sync progress.

## 2. Messages

```mermaid
flowchart LR
  NET["Network"]
  CTL["Control<br/><i>SyncEngine + PeerManager</i>"]
  BS["BeaconState"]
  ST["Storage"]
  DC["Columns"]

  BS -->|"beacon_events: Status · BlockReceived · BlockRejected · Reorg · SyncGap · ReplayComplete"| CTL
  BS -->|"sync_needs: Lookup · Dependency · Missing · Waiting · Arrived"| CTL
  DC -->|"sync_needs: Lookup · Missing · Waiting · Arrived"| CTL
  ST -->|"sync_needs: Missing · LostColumn · Persisted · BackfillPrefill"| CTL
  CTL -->|"sync_target: SyncUpdate"| BS
  CTL -->|"sync_target: SyncUpdate"| ST
  CTL -->|"sync_target: SyncUpdate"| DC
  CTL -->|"p2p_send"| NET
  NET -->|"rpc_inbound (broadcast)"| CTL
  NET -->|"rpc_inbound"| BS
  NET -->|"rpc_inbound"| ST
  NET -->|"rpc_inbound"| DC
```

Four channels carry the protocol.

- **`sync_needs`**: the one "I need X" / "I have X" channel. Its variants:
  - `Lookup` reports a temporary hint. `Dependency` reports when a buffered child starts or stops waiting. `Missing` reports data the node needs to recover. `LostColumn` reports a column whose bytes Storage lost (§7).
  - `Waiting` reports buffered data. `Arrived` reports a received block, completed custody or an envelope.
  - `Persisted { kind, slot, columns, parent_slot }` and `BackfillPrefill(Prefill)` drive backfill.
- **`beacon_events`** carries chain facts.
  - `BlockReceived { slot, block_root, stage, parent_slot, parent_root, parent_empty, .. }` accounts for one block. A block on another branch can have a different parent at the same slot.
  - `stage` shows the difference between *we hold it* and *it is in the chain*.
  - `SyncGap { parent_slot, child_slot, child_root }` reports a direct parent link on the branch selected by fork choice. Beacon State reports each skip crossed by a batch, after any `Reorg`. It walks at most 128 links per pass and resumes a deeper walk before processing new input. When the live target changes, Beacon State replays the retained branch in the same bounded passes. Control can still need a gap more than 128 links behind an unchanged head.
  - In Gloas, `parent_empty` on an applied or already known child tells Control which `parent_slot` had its payload withheld.
  - `Status` pairs the selected head's slot and root with the local finalized checkpoint. When fork choice has passed the current target, `sync_ancestor` also carries the target slot and the selected chain's last block at or before it.
- **`peer_events`** carries `RpcMisbehaviour` reports. An `OutsideRange` offence includes the request ID so the sync engine can account for a discarded response while the peer manager applies the penalty.
- **`sync_target`**: the one decision that the engine publishes. It puts each other tile into the correct mode.

The columns tile reports custody completion as `Arrived { kind: Columns }`. `DataColumnsEvent::Available` is not that signal: a supernode reaches it at 64 of 128 columns while it still owes the rest. Coverage must mean that the node holds what it owes.

`rpc_inbound` is a **broadcast**. Each tile sees each response, and filters on the `(kind, origin)` pair of the request id (`RequestId::is`). Each tile takes only the data that it requested. Live blocks and envelopes go to the beacon state tile, backfill data to the storage tile, live columns to the columns tile. That filter is the routing contract. It keeps a response out of a tile that did not request it. Without the filter, each foreign object costs a tcache acquire and an import attempt.

Two tiles can need one object. One pair is shared on purpose: `(Block, Live)` goes to the beacon state tile *and* to the columns tile. The columns tile needs the block before the beacon state tile makes a decision on it. If not, a block that waits for columns never gets to the tile that requests them.

Network attaches the original slot span to each by-range response in `RpcResponseInbound::requested_range`. This span is independent of the number of columns requested per slot. The shared `RpcResponseInbound::acquire` check runs before the receiving tile processes a block, sidecar or envelope. Both readers drop a bad live block, and only Beacon State reports it. Columns owns live sidecar reports and Storage owns all backfill reports. By-root requests carry no span. Control never needs to read the response bytes.

## 3. Sync engine target

`select_target` (`sync_engine/select.rs`) is a pure function of the local status, the peer statuses, and the block gap of the window. It gives one `SyncUpdate`:

- `SyncingFinalized { target_epoch, target_root }`: a finalized checkpoint of a peer in front of us
- `SyncingHead { head_root, head_slot }`: the head of a peer, if no checkpoint is applicable
- `Following`: there is nothing better to get
- `Stalled`: we are behind, but no peer offers a usable target

Peer votes count towards the exact target, including its height and root. Control checks a head target against fork choice at the advertised slot. For a finalized target it accepts a matching finalized checkpoint or the matching block at the epoch boundary on the selected chain. If that slot was skipped, the preceding block can be the checkpoint. A head always needs an actual block at its slot. Beacon State republishes status if it has already passed a newly selected target, so a batch that crosses the target can settle it.

When a sibling fills the target slot, Control asks for the advertised block by root. Among responsive peers the peer manager prefers those that actually advertised that root. Receiving the block ends that request. Fork choice still has to select its branch for the target to be reached. A target change cancels the request unless a child independently needs the same parent. Once following, the node handles competing blocks at the same height through gossip and fork choice.

The target is sticky. The engine keeps it while the node did not reach it, peers still back it, and it is not excluded. The `Phase` of the engine agrees with the target (`Idle` / `Syncing` / `Following` / `Stalled`) and owns the state of that phase. `Ctx` holds the facts that stay longer than one target: the config, the peer and local views, backfill, and the by-root needs. The `SyncWindow` is next to `Ctx` on the engine, because it is a ledger for the current target. Selection runs only after a change to its inputs. The engine publishes the target once for each real change.

`Stalled` sends no range requests, but gossip imports continue.

## 4. Syncing: the window

The `SyncWindow` is a ring of 128 slots (`FETCH_CEILING = 2 × BATCH`) above the tail. Each slot records its coverage.

```
Coverage { block: Unknown | Empty | Parked | Applied,
           columns_covered: bool,
           columns_received: u128,
           payload: Owed | Revealed | Withheld | Silent }
```

Two derived questions control the behaviour:

- **`owes(kind, slot, needs)`**: what to get. An `Empty` slot owes nothing. Otherwise:
  - a block, if the block is `Unknown`;
  - columns, if we custody any and the slot is above the data-availability floor;
  - an envelope, if the slot is at or after the Gloas fork.
- **`complete(slot, needs)`**: if the tail can go past the slot. The block must be `Empty` or `Applied`, and nothing must be owed.

The data-availability floor is the higher of the local finalized slot and a finalized target's slot. Finalized blocks import without their columns.

The difference between `Parked` and `Applied` is important. A slot can hold more than one block. Thus a block that we hold prevents a second request, but settles nothing. Only an apply settles a slot. Thus the tail can not go past a slot that the chain is not built on. `Applied` never changes back: a sibling that parks later tells nothing about the block that applied. A rejected block takes the blocks parked on it down with it, so a `BlockRejected` makes every parked slot owed again.

The tail marks the end of completed work. The head selected by fork choice sets the tail at the first status, after a replay, and on each status while `Following` or `Stalled`. While `Syncing`, the tail advances through complete slots and proven gaps. The local finalized slot sets a floor because Beacon State refuses blocks before finality.

Only `SyncGap` can mark a live slot `Empty`. It covers the slots strictly between the parent and child, even if a sibling arrives there. Both endpoints still need their own data. Control retains the selected child root so an earlier or later sibling cannot supply the child's block, columns or envelope. The window retains up to 128 links beyond the ring, preferring those nearest the tail. Once the parent is complete the tail can jump to the slot before the child. Control asks for the child again if its earlier reports fell outside the ring. A reorg removes the invalidated links and their coverage above the common ancestor.

One cycle uses four tiles:

1. The **control** tile finds the lowest slot above the tail that owes data, and sends a range request. A range has a maximum of 64 slots (`BATCH`). One request for each kind can be in flight, thus a maximum of three.
2. The peer manager in the **control** tile selects a peer that claims that span and has spare capacity. The **network** tile sends the request.
3. The responses come in. **beacon_state** applies or parks each block and envelope, then reports it. **columns** validates the sidecars, then reports custody completion.
4. **control** puts those reports into the window. The tail moves across the consecutive complete slots.

The engine handles incomplete replies as follows.

- **Empty block replies.** Control offers the missing range to another peer. Even repeated empty replies leave every kind of data owed and the stall timer running. If the retry fails or also comes back empty, Control looks for a child farther ahead. A block probe can reach past the ring, up to the target, in batches of at most 32 slots. This costs half a normal batch against the peer's quota. Each probe gives the oldest missing range another turn. Only one block range can be outstanding. An empty probe also gets one try on another connection. A node waiting on a Gloas payload can request a short block range to find the child that resolves it, even when the column budget limits the batch.
- **By-root fallback.** Control asks for a nearby target by root if a second peer is unavailable. If a probe cannot be placed, the target itself could be the next child across a long gap. Its by-root request has a separate quota. Beacon State still enforces its limit on how far ahead it parks an orphan.
- **Scoring.** Control remembers up to 128 eligible empty replies and 128 recent verified links. This covers evidence arriving before or after the end of a request. A new placement on another peer starts a fresh check of its advertised chain. For each reply it follows one path of applied or already known blocks from inside the span, matching parent roots. The path must reach the answering peer's advertised finalized root for a finalized span, or its exact head otherwise. Control sends one `OmittedBlock` action to Peer Manager for each contradicted reply. Peer Manager applies a two-point penalty to that connection. Ambiguous paths, lost evidence, changes to the relevant claim, disconnects, reorgs and changes of target can leave an omission unpenalized.
- **Answers that do not help.** A range starts at the first slot owed. If the next range starts at the same slot, the last answer did not cover it. Control puts that peer in `avoid`, and the peer manager ranks it behind other peers that have made progress. The list holds the last four peers and resets when the earliest missing slot moves. Forward probes leave this list alone.
- **Escalation after a stall.** If the tail stops, the engine escalates. After 8 s it looks for more peers. After 32 s it marks the chain unavailable, thus selection tries a different chain.
- **Settlement.** Control counts received chunks separately from processing reports. An out-of-range chunk rules out silence. Its rejection settles one receipt on the matching request, even if the report arrives before the wire event or after the terminator. A rejected chunk adds no coverage. Control can retry as soon as all receipts have reports. Timeouts still cover incomplete reports, such as one custody completion for several sidecars.

A change to a different chain discards the ranges in flight. It also lowers the tail to the imported head and drops all coverage above it. Coverage uses the slot as the key, and a slot number tells nothing about the branch that filled it. The window is a work ledger for the current target, not a record of a branch. A `Reorg` does the same at the common ancestor, and a rejected block restarts the ranges.

## 5. Backfill

The storage tile knows which history is missing, because it writes the history. Backfill runs only while `Following`. Storage then publishes the highest window at or below finality that misses data, as `BackfillPrefill(Prefill)`. A `Prefill` describes 32 slots (`PREFILL_SLOTS`): blocks held, slots proven empty, columns and envelopes covered, the custody columns missing, and `wanted_parent`: the root of the block the chain links to next.

The engine's `Backfill` seeds its own `SyncWindow` from that description. It then runs the same range machinery as the live chase, with `Origin::Backfill`. Each storage write comes back as `Persisted`, which updates that window. Storage links blocks by parent root from finalized history. A persisted block's `parent_slot` can therefore settle the gap between those two blocks. One mechanism covers all three kinds, and the backfill state stays constant for any quantity of history.

**Storage confirms completion; the peer does not.** After a range ends, the engine waits for `Persisted` reports. After `BACKFILL_SETTLE_TIMEOUT` (30 s) without progress, it asks for the range again. This finds a peer that ended a range but served only a part of it. The storage tile can not link across the hole, and backfill data goes to no other tile that could find it. Thus a "done" from the peer has no value here.

**A silent range.** Storage links blocks by root, from `wanted_parent` downward. Thus it proves emptiness only from a block. A range that holds no block gives it nothing to link. Two peers confirming silence can mark the span `Empty` in the engine. Storage still needs a block to link. So on that silence the engine also asks for `wanted_parent` by root, with `Origin::Backfill`. Storage accepts that block even below its window. Its parent link then proves the gap empty, and the walk moves below it. The chase ends when a `Prefill` names a different `wanted_parent`.

**Standing still.** A window can have nothing left to ask while storage still describes it. That means the engine took something as done that never reached the disk. A peer can answer silently over blocks it holds, for example. After `BACKFILL_SETTLE_TIMEOUT`, the engine forgets its own marks on the window and asks for it again.

Columns backfill uses a range, not a root, for the same reason as blocks. Storage hands out one dense window at a time. One range covers such a window efficiently.

## 6. Following

In `Following` the window continues to get data. Gossip blocks come in as `BlockReceived`, and custody completion as `Arrived { kind: Columns }`. Thus the window stays a live picture of the head region.

From the window the engine calculates the block gap: the consecutive slots above the tail with no block and no proof of emptiness, up to the wall slot. That is different from "behind on data" and from "the chain is quiet". A single "are we behind" flag would mix those three conditions. At `head_lag_threshold_slots` (8) or more, `fell_behind()` becomes true in `Following` or `Stalled`. Selection runs again, and the engine goes back to `Syncing`.

## 7. Requests by root

A vote can name an unknown block. An orphan can wait for that same block as its parent. Storage can also need it to bridge a gap in finalized history. Control can serve the first two with one live request. Storage needs a separate request because each tile checks the origin in the request ID before taking a reply.

The tile that notices a gap reports why it needs the data on `sync_needs`. Control’s `ByRootRequests` decides when to try a peer and when to stop.

| Reason | What starts the request | What ends it |
| --- | --- | --- |
| Temporary lookup | A vote, a raw block or a partial column points to unconfirmed data. An expired orphan can trigger a final lookup. | The lookup expires three slot durations after first admission on the local clock. Repeats preserve the deadline. |
| Buffered dependency | A retained child needs a parent block or its payload envelope. | The data arrives or Beacon State releases the wait when the last child leaves. |
| Repair | A validated block lacks custody columns or a tile loses bytes it still needs. Each report of missing custody replaces the last. A column that Storage lost stays in the request beside it. | The data arrives, the block is rejected or the request becomes obsolete. |
| Selected target | The sync engine needs the selected block by root (§4). | The block arrives, is rejected or the target changes. |
| Backfill parent | Two empty replies leave Storage waiting for a parent (§5). | Storage names a different `wanted_parent` in its next prefill. |

A slot hint from a vote or child can be later than the missing block. Control checks the hint against local time plus `pending.future_tolerance` (two slots by default) on both insertion and refresh. Finality bounds live work. Columns must also clear the data availability floor and lie within the local retention period. Data Columns applies Beacon State’s clock disparity check to raw gossip and live RPC blocks before reading commitments or computing the block root.

A column availability marker can release a staged block and remains available for a later import. Beacon State suppresses the fetch while the block is staged or held as a readable orphan. If the orphan expires, is evicted or is dropped at replay, children still waiting on it can request it again. A block rejected at replay is not requested again.

Either block notification stops retries for the selected target. `BlockReceived` updates the sync window. `Arrived` ends the matching live fetch for a block, columns or envelope. It travels on the same queue as a later loss, so a delayed window update cannot cancel the repair. Control can read a rejection before an older `Arrived`, so an arrival read in the same pass does not mark the target as received. A buffered envelope can also end the fetch, while buffered columns only update range coverage. Rejection clears live work for all three kinds. In the example above, the vote can expire while the child keeps the request active. The live block can then arrive while Storage still needs the history reply.

Beacon State reports the highest slot among children still waiting for each parent or envelope. A child can need the envelope of a finalized checkpoint. If the envelope is lost, the child’s slot keeps its request eligible. When the last child expires, a final temporary lookup keeps the existing retry time.

The engine allows `max_parents + 2 × max_dc` ordinary live entries (512 by default). A repair or dependency can displace a speculative lookup when the table fills. The selected target and backfill parent each have a reserved place.

Control offers the earliest eligible slot first. Columns wait 400 ms for gossip and pause while a peer is serving a range that covers their slot. Each attempt schedules a retry after 3 s for columns or 500 ms for blocks and envelopes, even when no peer takes it. Adding another reason preserves that schedule.

## 8. Startup syncing strategy

The engine compares the data on disk with the peer statuses, then sends a `SyncingStrategy`: `ReplayDisk` replays the fork tree on disk, and `SyncFromPeers` skips it because peers are finalized in front of us. The engine decides 15 s after the first local status. It decides immediately when selection already picks a finalized target. The storage tile obeys the strategy and streams `replay_blocks` into the beacon state tile, which then reports `ReplayComplete`.

Only then does the engine start to send requests. The replay time has no limit, because it depends on the size of the tree on disk. A timeout here would fire during a replay, and the engine would compete with the beacon state tile for the same slots.

## 9. Code

```
crates/control/src/sync_engine/
├── mod.rs          Phase, Ctx, event intake, the dirty/advance cycle, the replay gate
├── select.rs       select_target: pure target choice
├── syncing.rs      the Syncing phase: tail advance, stall escalation
├── ranges.rs       one range per kind: issue, settle, retire (live and backfill)
├── sync_window.rs  the 128-slot coverage ring
├── backfill.rs     the backfill window, seeded from storage's Prefill; silent-range parent chase
├── by_root.rs      single-object chasing, live and backfill
└── peers.rs        peer status aggregation, exclusions

crates/peer/src/manager/rpc.rs        request placement, fan-out, liveness, rate limits
crates/common/src/request.rs          SyncRequest / RequestId: the one request taxonomy
crates/common/src/spine/messages.rs   SyncNeed, Prefill, SyncUpdate, BeaconStateEvent
```

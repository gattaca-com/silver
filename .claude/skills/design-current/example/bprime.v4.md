# B′ · Gloas sync: envelopes and columns · layered design

## Goals

| Goal | Problem | Decision |
| --- | --- | --- |
| **1 · speed** | A node catching up on Gloas fetches blocks, envelopes and data columns in batches of slots. Pending envelopes and data columns, waiting for earlier blocks, are not reported to sync, so it fetches the same batch again every 2 s. That limits range sync to about 31 slots/s (estimate). | Tiles report each pending envelope and data column once stored, and sync moves on. Range sync then reaches about 60 slots/s (estimate). |
| **2 · liveness** | After a restart the node stalled for 15 minutes. Column data it was holding got overwritten, and nothing fetched it again. | Each tile reports the column data it lost, and sync fetches just that by root. A lost column then costs 1 extra request instead of a 15-minute stall. |
| **3 · unification** | Blocks, envelopes and columns that wait for a block sit in 6 separate maps, each with its own clean-up code. Only one of them notices when its data was overwritten. | One shared type holds all three, and unblocking hands back what was lost. The 6 maps become 3 instances of one type. |

<details open>
<summary><strong>L0 · SYSTEM · root</strong></summary>

| Problem | Decision |
| --- | --- |
| Column data fetched ahead overwrites the waiting blocks in the one shared 64 MiB buffer. | Column data gets its own 64 MiB `RpcColumns` buffer. |
| Column data fetched ahead also overwrites itself. | Control fetches at most one buffer ahead: 128 slots at 8 custody columns. |
| Sync cannot tell which envelopes and columns are already pending, so it fetches them again. | Beacon state and data columns report what they store with `sync_needs: Waiting`, and Control asks only for the columns not stored. |

**Expected:** fetched data is not overwritten before use, and each slot's columns are fetched by range once. *(Goal 1, Goal 2)*  

![L0](bprime.v4.L0.svg)

**Zoom in:** **Beacon state** opens in L1 · BEACON STATE; **Data columns** opens in L1 · DATA COLUMNS; **Control** opens in L1 · CONTROL.  

</details>

<details open>
<summary><strong>L1 · BEACON STATE · in system</strong></summary>

| Problem | Decision |
| --- | --- |
| Waiting blocks sit in two `OrphanPool`s and envelopes in two maps, one `awaiting_verdict`, each with its own clean-up. | Blocks and envelopes each wait in one `Waiting` holder, for one event at a time. |
| An overwritten envelope is only logged. | An overwritten block or envelope is fetched again by root. |
| The EL check of a payload waits for its columns, which it does not need. | newPayload goes out when the block imports, before the columns arrive. |

**Expected:** one piece of code stores, releases and re-fetches blocks and envelopes, and the EL check no longer waits for columns. *(Goal 3, Goal 1)*  

![L1-BS](bprime.v4.L1-BS.svg)

**Inside:** the box **Beacon state** of L0 · SYSTEM.  

</details>

<details open>
<summary><strong>L1 · DATA COLUMNS · in system</strong></summary>

| Problem | Decision |
| --- | --- |
| Column data waits in `gloas_pending_columns` or its Fulu twin, each with its own expiry wheel. | One `Waiting` holder keyed by the block a sidecar waits for, with one hold time for every sidecar. |
| An overwritten sidecar is only logged. | When a block validates, overwritten sidecars leave the received mask, and the tile sends `Missing` for every custody column not received. |
| Sync hears of a slot's columns only once all are validated, so it fetches received columns again every 2 s. | `ColumnTracker` keeps one received mask per block and sends it in `Waiting{Columns}` whenever it grows. |

**Expected:** no column is lost silently; each lost column is fetched once by root. *(Goal 2)*  

![L1-DC](bprime.v4.L1-DC.svg)

**Inside:** the box **Data columns** of L0 · SYSTEM.  

</details>

<details open>
<summary><strong>L1 · CONTROL · in system</strong></summary>

| Problem | Decision |
| --- | --- |
| A stored envelope or column set stays owed in sync's window until earlier blocks import, so sync fetches its batch again every 2 s. | `Waiting` or `Arrived` marks the envelope as covered and adds pending columns to the slot's received mask. |
| A re-issued range asks again for columns already stored. | A re-issued range asks only for the columns missing from the slot's received mask. |
| An item overwritten after it was reported would never be fetched again. | `Missing` asks for just that item by root and leaves the slot covered. |

**Expected:** no pauses, no repeated fetches, and no stall when pending data is overwritten. *(Goal 1, Goal 2)*  

![L1-CTL](bprime.v4.L1-CTL.svg)

**Inside:** the box **Control** of L0 · SYSTEM.  

</details>

<details open>
<summary><strong>L2 · <code>Waiting&lt;Blocker, Meta&gt;</code> · in silver_common</strong></summary>

| Problem | Decision |
| --- | --- |
| Three holders keep buffer references, release and clean them up, each with its own code. | One type parks each item behind one blocker, such as its parent's import, and each owner keeps its rules for duplicates and expiry. |
| Only one holder notices when the buffer overwrote what it kept. | Unblocking returns overwritten items as a separate case the caller must handle. |
| Each item's data copies fields that its bytes, its blocker or a record already hold. | An item keeps only how it arrived and what a re-fetch needs, and reads the rest from its bytes. |

**Expected:** unblocking is one map lookup with no allocation, and an overwritten item comes back as `Lost` instead of being dropped. *(Goal 3)*  

![L2](bprime.v4.L2.svg)

```rust
pub struct Waiting<Blocker, Meta> {
    blocked_on: FxHashMap<Blocker, Vec<Pending<Meta>>>,
    max_keys: usize,
}

pub struct Pending<Meta> { pub read: TRead, pub meta: Meta }

#[must_use]
pub enum Unblocked<Meta> { Ready(Pending<Meta>), Lost(Meta) }

impl<Blocker: Copy + Eq + Hash, Meta> Waiting<Blocker, Meta> {
    pub fn new(max_keys: usize) -> Self;
    pub fn park(&mut self, blocker: Blocker, pending: Pending<Meta>) -> bool;
    pub fn unblock(&mut self, blocker: &Blocker) -> impl Iterator<Item = Unblocked<Meta>> + use<Blocker, Meta>;
    pub fn retain(&mut self, keep: impl FnMut(&Blocker, &Pending<Meta>) -> bool);
    pub fn waiting_on(&self, blocker: &Blocker) -> &[Pending<Meta>];
    pub fn iter(&self) -> impl Iterator<Item = (&Blocker, &[Pending<Meta>])>;
}
```

</details>

<!-- generated by design-drafter from bprime.doc.yaml and bprime.*.view.yaml; edit the specs, not this file -->

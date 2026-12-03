# Design inventory and view specs

The sources of one design, all with the prefix `<design>` in the session scratchpad:

- `<design>.design.md`, the inventory: the written record of the design. `visualise` draws from it, and `adjust` edits it.
- `<design>.doc.yaml` and one `<design>.<view>.view.yaml` per view: what `dv` draws.

A picture never holds a fact the inventory lacks. [example/](example/bprime.design.md) holds a full set.

## Inventory template

```markdown
# <design name>

## PRs
| PR | Purpose (one line) | Views |
<!-- Views: the view ids that show this PR, comma separated: L0, L1-BS. -->

## Parts
| Id | Role | Level | Part | Kind | Status | Owner | Source |
<!-- Id: the name as drawn, and the name specs use. — for a part kept on record only.
     Role: what the part does, drawn under its name (SHAPE/ROLE). Verb first, at most six plain words.
           — for a part that is never a box: a state, an event, a field, an invariant.
     Level: L0 system · L1 tile · L2 subcomponent.
     Part: the full description. Free text about the status goes here.
     Kind: tile · subcomponent · tcache · queue · state · event · type · field · invariant · external.
     Status: exactly existing, proposed or removed.
     Source: file:line for existing parts; the decision in the conversation for proposed ones. -->

## Interfaces
| From | To | Via | Carries | Variants | Status |
<!-- From, To: Ids. To may list several, comma separated. Give a consumer its own row when it gets other cargo.
     Via: a queue field (`sync_needs`), `write` or `ref` for a tcache, or a method.
     Carries: what moves, drawn beside the queue chip (LINK/CARRIES). At most three plain words. — for `write` and `ref`.
     Variants: the message variants, or `TCacheRead`. On record only.
     Status: existing or proposed. A queue that gains a variant, a producer or a consumer is proposed. -->

## Lifecycle
<!-- States per owner, with transitions as `A --trigger--> B`, plus the failure sink. -->

## Facts
<!-- facts.sh output that the views rely on, trimmed, with file:line. -->

## Decisions
<!-- Answers the user gave to open questions, with the revision. An answered question moves here. -->

## Open questions

## Versions
| v | Change | Why |
```

## Inventory rules

All four are `dv check` findings.

- **[C] INV/SOURCE.** An existing part has a `file:line`, except an `external`. A proposed part names the decision that introduced it.
- **[C] INV/STATUS.** `Status` is exactly `existing`, `proposed` or `removed`, and it alone drives colour: `proposed` is orange. A `removed` part is never a box; it is named in a `Replaces` row. A spec's explicit `status` must not contradict the part it names.
- **[C] INV/COVERAGE.** Every PR lists at least one view of the doc in its `Views` cell.
- **[C] INV/HOME.** `dv check` computes each part's home: a picture, the lines, or the record only. A part with an `Id` appears in at least one view. Every box name and queue chip drawn is found in the inventory text.

## Where roles and cargo come from

| Drawn text | Looked up as | Else |
| --- | --- | --- |
| role under a box name | the `Role` cell of the `Parts` row whose `Id` is the name | `role:` on the item in the spec, for a box with no row |
| cargo beside a queue chip | `carries:` on the edge, input or output in the spec | the `Carries` cell of the Interfaces row with the same From, To and Via |
| cargo of a focus input | the labels of its `to` map, when it forks to several areas | as above, by the tile and the first queue |

A part has one role: a spec `role` that differs from the inventory's is a `dv check` finding.

## Where orange comes from

The renderer looks the status up, in this order. Set `status` in a spec only when the inventory cannot answer.

| Drawn item | Looked up as |
| --- | --- |
| node, area, tcache, type | the `Parts` row whose `Id` is its name |
| owned-state row in a tile | the `Parts` row named by the row's `part` key |
| edge in a `system` view | the `Interfaces` row with the same From, To and Via (`write` and `ref` included) |
| output queue of a `focus` view | the `Interfaces` rows from that tile over that queue |
| flow between areas | the status of the area it leaves |
| wait chip | `status` on the wait, else the status of its area |

## Doc spec: `<design>.doc.yaml`

```yaml
title: "B′ · Gloas sync: envelopes and columns · layered design"
goals:                      # GOAL/*; a view's Expected cites them by number
  - {title: speed, text: "What cannot be done today. What it costs. What the design does. The gain, with a number."}
  - {title: simplicity, gain: effect, text: "… The last sentence states an effect a person can observe."}
views: [L0, L1-BS, L1-DC, L1-CTL, L2]     # LEVEL/ORDER
stem: bprime                # optional; default <design>.v<N> from the Versions table
```

`gain: effect` marks a goal whose last sentence holds no number (`GOAL/GAIN`).
The doc spec has no key for an explanation paragraph or a glossary (`DOC/PR`).

## View spec: `<design>.<view>.view.yaml`

Every kind shares these keys. Backticks mark mono text, as in markdown. `dv` escapes `<` and `>` for the doc.

```yaml
view: L1-BS                 # the id; equals the file name's middle part
kind: focus                 # system | focus | type | raw
caption: "L1 · BEACON STATE · in system"     # LEVEL/CAPTION
aria: "one sentence for screen readers"
lines:                      # LEVEL/DECISION
  problem: "..."              # one decision: one problem and one decision, plain strings
  decision: "..."
  # or two to four decisions, rendered as a Problem | Decision table:
  # pairs:
  #   - problem: "One sentence."
  #     decision: "One sentence."
  expected: "..."
  goals: [3, 1]
picture: {}                 # per kind, below
code: |                     # optional Rust block under the image (L2)
  pub struct ...
```

`dv check` reports an unknown or missing key with its path and the allowed keys.
`dv explained` records a hash of what a reader sees: the title and goals, then per view its caption, its layer text and its SVG. `details`, `code` and `aria` are left out, so editing them needs no new read (`READ/NEWCOMER`).

### `kind: system` (L0)

List nodes and edges only. The renderer derives lanes, reader order, sizes and ports (`SYSTEM/*`). A design that breaks `SYSTEM/FIT` is refused with the fix.
Roles and cargo come from the inventory, so a node is often just a name and a kind.

```yaml
picture:
  nodes:
    - {name: Control, kind: tile, rows: [{text: "column fetch limit: `RpcColumns` size", part: column fetch limit}]}
    - {name: Peers, kind: external}
    - {name: RpcColumns, kind: tcache, size: 64 MiB, fill: 4}
  edges:
    - {from: Peers, to: Network}                          # link: msg is the default
    - {from: Network, to: RpcColumns, link: write}
    - {from: RpcColumns, to: Data columns, link: ref}
    - {from: Data columns, to: Control, queue: sync_needs}
  legend: {ref: "ring reference, delivered by a queue message"}
```

| Key | Meaning |
| --- | --- |
| `nodes[].kind` | `tile`, `tcache` or `external` |
| `nodes[].role` | the role line, only for a node with no inventory row |
| `nodes[].rows` | at most two owned-state rows: `text`, and `part` or `status` |
| `nodes[].size`, `fill` | tcache size label, and how many of its 10 cells are filled |
| `edges[].link` | `msg`, `write` or `ref`; an edge with `queue` is a spine message |
| `edges[].carries` | the cargo of a queue edge, when the Interfaces row has none or another view needs other words |

Three shapes beyond the bprime example, as in [pqreplay.L0.view.yaml](example/pqreplay/pqreplay.L0.view.yaml):

- no band tile: the one queue from a reader back to the writer runs over the top;
- a tile that reads no tcache sits in the reader column, next to the reader it exchanges a message with;
- a second queue from the writer to a lane's reader runs under the trigger.

### `kind: focus` (L1)

One tile is the canvas. Its areas either all hold `waits` (chains) or all sit in a grid by `col` and `row`.

Chains, as in [bprime.L1-BS.view.yaml](example/bprime.L1-BS.view.yaml):

```yaml
picture:
  tile: Beacon state
  areas:
    - name: PendingEnvelopes
      note: "one line, at most ten words"
      waits: [BlockImported, Verdict, {name: ColumnsAvailable, skip: "no blobs"}]
  in:
    - {queues: [new_gossip, rpc_inbound], to: {PendingBlocks: blocks, PendingEnvelopes: envelopes}}
    - {queue: engine_resps, releases: Verdict}            # enters the wait it releases, from below
  flow:
    - {from: PendingBlocks, releases: BlockImported, label: block imports}
  out:
    - {queue: sync_needs, from: [PendingBlocks, PendingEnvelopes], far: "→ Control"}
    - {queue: engine_reqs, after: BlockImported, far: "→ Boundary", status: proposed}       # cargo from the Interfaces row
    - {queue: beacon_events, end: PendingEnvelopes, carries: available envelope, far: "→ Storage"}
  legend: {holder: "`Waiting` holder", wait: "waits for this event; skipped if recorded", skip: wait skipped}
```

Grid, as in [bprime.L1-DC.view.yaml](example/bprime.L1-DC.view.yaml):

```yaml
picture:
  tile: Data columns
  areas:
    - {name: ColumnValidator, col: 1, row: 1}                         # its role comes from the inventory
    - {name: PendingColumns, col: 2, row: 1, note: "mask grows → `Waiting` · overwritten → `Missing`"}
  in:
    - {queues: [rpc_inbound, new_gossip], to: ColumnValidator}        # left edge; cargo under the chips
    - {queue: beacon_events, to: PendingColumns}                         # enters from the top; cargo on its line
  flow:
    - {from: ColumnValidator, to: PendingColumns}
    - {from: ColumnValidator, to: KzgBatch, label: block already validated, skip: true}
  out:
    - {queue: sync_needs, from: [PendingColumns, ColumnTracker], far: "→ Control"}
  legend: {area: subcomponent, skip: wait skipped}
```

A grid may also take a file as input and write a tcache, as in [pqreplay.L1-MOCK.view.yaml](example/pqreplay/pqreplay.L1-MOCK.view.yaml):

```yaml
  in:
    - {external: fixture files, to: GossipCapture}        # a dashed box on the left edge, with its role
  out:
    - {tcache: ControlProcessing, from: [gossip writer], carries: their bytes}     # a thick line and a flat chip
```

| Key | Meaning |
| --- | --- |
| `role` | the tile's role, only when it has no inventory row; the same for `areas[].role` |
| `areas[].note` | one line of at most ten words, beside the name in a chain view and under the role in a grid |
| `areas[].waits` | the chain, left to right; `skip` is the condition of the skip path, in at most four words; `status` when a wait differs from its area |
| `areas[].col`, `row` | grid cell, from 1; the only layout hint you give |
| `in[].queues` + `to` | queues that join on the left edge; `to` maps area to arrow label in a chain view |
| `in[].carries` | the cargo of an input, when the Interfaces row has none |
| `in[].external` | grid view: an input that is no queue; it reaches an area with no area left of it |
| `in[].releases` | chain view: the wait this queue releases; it must sit in the bottom area |
| `flow[].releases` | chain view: the wait in a lower area that this area's exit releases |
| `flow[].to` | grid view: right neighbour, straight down, or down and across; `skip: true` draws it muted |
| `out[].from` | areas the queue leaves from; in a grid the first one sits in the last column |
| `out[].after`, `end` | chain view: a tap right after a wait's release, or the end of an area's chain |
| `out[].carries`, `far` | the cargo and the far end; together they make the far line (`LEVEL/STUBS`) |
| `out[].tcache` | a write into a tcache instead of a queue |

### `kind: type` (L2)

One container type: what parks in it, how it is stored, what a release hands back, and who holds one.

```yaml
picture:
  type: "Waiting<Blocker, Meta>"
  item: "Pending<Meta>"
  in: park                               # label of the entry arrow
  rows:                                  # the stored layout; an item enters the last row
    - {key: event y, items: 1}
    - {key: event x, items: 2}
  out:
    method: "release(event)"
    cases:                               # one to three outcomes
      - name: Ready
        then:
          - {label: park on next event, back: true}       # only the first case can loop back
          - {label: owner continues}
      - name: Lost
        then:
          - {label: re-fetch, queue: sync_needs, far: "`Missing` → Control"}
  owners:
    - {name: PendingBlocks, text: "Waiting<BlockBlocker, BlockMeta>"}
  legend: {pair: an event and the items parked on it, move: an item moves, inst: holds one instance}
```

The type and each owner take their role from the inventory, or from `role:`.

### `kind: raw`

A view that fits no kind. `dv` copies the hand-drawn SVG and runs every picture check on it.

```yaml
picture: {svg: bprime.L3.hand.svg}       # next to the spec
```

The SVG follows `DOC/STANDALONE_SVG` and uses the class names of a generated view, so the checks can read it.

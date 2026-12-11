# Design inventory and view specs

The sources of one design share the prefix `<design>` in one folder. It is the session scratchpad for a current design, and the design's folder for a diff ([design-diff](../design-diff/SKILL.md)):

- `<design>.design.md`, the inventory: the written record of the design. A current design's is written by `design-drafter draw-from-code`; a diff's by you ([design-diff](../design-diff/inventory.md)).
- `<design>.doc.yaml` and one `<design>.<view>.view.yaml` per view: what `design-drafter` draws.

A picture never holds a fact the inventory lacks. [example/](example/bprime.design.md) holds a full set.

## Inventory template

A diff adds `PRs`, `Decisions` and `Open questions`, and the statuses `proposed` and `removed` ([design-diff](../design-diff/inventory.md)).

```markdown
# <design name>

## Parts
| Id | Role | Level | Part | Kind | Status | Owner | Source | Guard | Purpose |
<!-- Id: the name as drawn, and the name specs use. — for a part kept on record only.
     Role: what the part does, drawn under its name (SHAPE/ROLE). Verb first, at most six plain words.
           — for a part that is never a box: a state, an event, a field, an invariant.
     Level: L0 system · L1 tile · L2 subcomponent.
     Part: the full description. Free text about the status goes here.
     Kind: tile · subcomponent · tcache · queue · state · event · type · field · invariant · external.
     Status: existing in a current design.
     Source: file:line.
     Guard: only in a design of an agentic system (GUARD/KIND). One of
            `deterministic · <command>`, `checked · <command> · <rule IDs> · <checker>`,
            `agent-only · <rule IDs> · <checker>`, or — where no guard applies.
            A checker is reader, reviewer or user.
     Purpose: only in a current design, written by `design-drafter draw-from-code` as the last column: what the part is for. The doc shows it only for a box that a deeper view opens (DOC/PARTS). -->

## Interfaces
| From | To | Via | Carries | Variants | Status | Guard |
<!-- From, To: Ids. To may list several, comma separated. Give a consumer its own row when it gets other cargo.
     Via: a queue field (`sync_needs`), `write` or `ref` for a tcache, or a method.
     Carries: what moves, drawn beside the queue chip (LINK/CARRIES). At most three plain words. — for `write` and `ref`.
              A command's row reads `returns <reply>`: what its caller gets back (LINK/PAIR). It is never drawn as cargo.
     Variants: the message variants, or `TCacheRead`. On record only.
     Status: existing in a current design.
     Guard: as in Parts. A command edge is deterministic. A hand-off to an agent takes its step's guard.
            A user's event takes the Guard cell of its Flow table row. -->

## Lifecycle
<!-- States per owner, with transitions as `A --trigger--> B`, plus the failure sink. -->

## Flow
<!-- Only in a current design of a skill, written by `design-drafter draw-from-code`: the skills' `## Flow` tables, one row per event, with its source.
     The doc leaves it out (DOC/BUDGET). -->

## Not drawn
<!-- Only in a current design, written by `design-drafter draw-from-code`: every fact a view folds, as `- <view>: <fact>` (CURRENT/FOLD). The doc does not repeat them. -->

## Facts
<!-- The facts the views rely on, with file:line. For silver, `design-drafter draw-from-code` writes the counts, the commit and each UNRESOLVED site.
     L1 and deeper facts come from the `ast-grep` rules in `facts.yml`, trimmed. -->

## Versions
| v | Change | Why |
```

## Inventory rules

Both are `design-drafter check` findings.

- **[C] INV/SOURCE.** An existing part has a `file:line`, except an `external`. An extracted silver row carries the repo-relative `file:line`. A proposed part names the decision that introduced it.
- **[C] INV/HOME.** `design-drafter check` computes each part's home: a picture, the lines, or the record only. A part with an `Id` appears in at least one view. Every box name and queue chip drawn is found in the inventory text.

## Where roles and cargo come from

| Drawn text | Looked up as | Else |
| --- | --- | --- |
| role under a box name | the `Role` cell of the `Parts` row whose `Id` is the name | `role:` on the item in the spec, for a box with no row |
| purpose in the list under a picture | the `parts` rows of the view's `lines` | — |
| cargo beside a queue chip | `carries:` on the edge, input or output in the spec | the `Carries` cell of the Interfaces row with the same From, To and Via |
| cargo of a focus input | the labels of its `to` map, when it forks to several areas | as above, by the tile and the first queue |

A part has one role: a spec `role` that differs from the inventory's is a `design-drafter check` finding.

## Current-design doc spec

`design-drafter draw-from-code` writes a current design's doc spec, specs and inventory; nobody edits them, except a hand-written silver current design (`CURRENT/HAND`, [current.md](current.md)). The doc spec has `current` in place of `goals`:

```yaml
title: "design-current + design-diff · current design"
current:
  overview: "what the system is for and its main parts, in two to five plain sentences"     # DOC/OVERVIEW
  source: "facts <hash>, extracted from <folder>"         # ends the doc, as a comment
  tags: {AGENT: "an AI model following instructions"}      # optional: what each kind label means, in each picture's key (TEXT/LEGEND)
  terms: {drift: "every place where the built code differs from the agreed design."}     # optional: a collapsed Terms section ends the doc (TEXT/TERMS)
views: [L0, L1-DV, L2-DIFF]
```

A current-design view's `lines` are `shows` and optionally `parts` (`CURRENT/LINES`, `DOC/PARTS`). The doc puts `shows` in the view's summary line, and the rows in the list under the picture.

## Notes: `<design>.notes.yaml`

`design-drafter draw-from-code` adds an empty entry for each wording it lacks and prints it as `MISSING`, with its format. You fill them (`CURRENT/NOTES`, [current.md](current.md)).
A key that no view reads and no fact has prints as `ORPHAN`, and a section not shown here as `UNKNOWN SECTION`. Neither is deleted (`NOTES/KEY`).

```yaml
overview: "two to five plain sentences: what the system is for, and its main parts"
terms:
  drift: "every place where the built code differs from the agreed design."
roles:
  part:design-drafter.check.py:                  # one entry per box, keyed by fact id
    text: tests every rule a program can                                  # drawn in the box: at most six words
    purpose: "Catches mistakes before a person sees them."                # the list under the picture: one sentence, at most 20 words
    seen: 0a5b2e147da1               # the fact's hash when it was worded; `design-drafter draw-from-code --accept` renews it
cargo:
  channel:brief: {text: doc and questions, seen: 3285ed5619de}        # what is sent (`LINK/CARRIES`)
  reply:channel:design-drafter build: {text: "doc, failed checks", seen: 8797a1920954}   # what a command's caller gets back (`LINK/PAIR`)
  channel:agreed: user agrees        # an event's words, for a flow label (`FLOW/LOOP`); unworded, an event keeps its name
  back:part:Agent.show.Read: {text: Agent fixed a misreading, seen: a94e7c4d6492}      # the label of a step's "repeat step N"
  fail:part:Agent.current.Draw: {text: gaps, seen: 7c0d1e2f3a4b}        # a program's verdicts on a step a later gate reruns (`GUARD/RETRY`)
  pass:part:Agent.current.Draw: {text: no gaps, seen: 7c0d1e2f3a4b}
  write:part:Agent.diff.Cut: {text: "doc, view specs", seen: 5dcceadcb8c2}  # a write of several files out of one step
shows:
  L1-DV: "The modules of the `design-drafter` program, and which one imports which."
roles:
  box:design sources:                # a store box's role and purpose, keyed by its name
    text: describe one design, as text
    purpose: "`design-drafter` takes only a design name, so these files carry the design between sessions."
names:
  group:Agent>design-drafter: design sources     # one store group, keyed by its writers and readers
  group:Agent+design-drafter>design-drafter: design sources  # the same name on a group of the same lane writer merges the two into one box
  own:design-drafter: keeps facts and receipts   # the row text of the files only that component uses
  in:the code tree: reads the code   # the row of an input store, which nothing in the system writes (`SYSTEM/BOUNDARY`)
facts:
  edges: []                          # the few relations only prose states
```

## Drift doc spec

`design-drafter drift` writes a drift doc beside a diff's agreed design. It holds the built current design's views that differ, with the differences in orange ([design-diff](../design-diff/rules.md), `DRIFT/*`). Nobody edits it.
Its doc spec has `drift: {agreed: "<design>.design.md v<N> <hash>", built: "<current source>"}` in place of `goals` or `current`.
A view's `lines` keep `shows`, and add `drift`, one sentence per kind of finding, and `decisions`, the log entries that touch the view.

## View spec: `<design>.<view>.view.yaml`

Every kind shares these keys. Backticks mark mono text, as in markdown. `design-drafter` escapes `<` and `>` for the doc.

```yaml
view: L1-BS                 # the id; equals the file name's middle part
kind: focus                 # system | focus | type | raw
caption: "L1 · BEACON STATE · in system"     # LEVEL/CAPTION
aria: "one sentence for screen readers"
lines:                      # CURRENT/LINES; a diff's lines are in design-diff's inventory.md
  shows: "the one question this view answers"
  parts:                                          # DOC/PARTS: one row per box that a deeper view opens, shown as the list under the picture
    - {name: cli.py, purpose: "one sentence of at most 20 words: what the box is for"}
picture: {}                 # per kind, below
code: |                     # optional Rust block under the image (L2)
  pub struct ...
```

`design-drafter check` reports an unknown or missing key with its path and the allowed keys.
`design-drafter explained` records a hash of what a reader sees: the title and the goals or the current-design head, then per view its caption, its layer text with the parts rows, and its SVG. `details`, `code` and `aria` are left out, so editing them needs no new read (`READ/NEWCOMER`).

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
| `nodes[].label` | the kind label, such as `AGENT` or `PROGRAM`; in a system that mixes them, every component has one (`SYSTEM/GUARD`) |
| `nodes[].rows` | at most two owned-state rows: `text`, and `part` or `status`; `kind: helper` names folded helpers, drawn with no bar (`CURRENT/FOLD`) |
| `nodes[].size`, `fill` | tcache size label, and how many of its 10 cells are filled |
| `edges[].link` | `msg`, `write` or `ref`; an edge with `queue` is a spine message |
| `edges[].carries` | the cargo of a queue edge, when the Interfaces row has none or another view needs other words |
| `edges[].back` | what the request returns, such as `EL verdict` for `engine_reqs`: its response queue rides its line, drawn as `← …` after the cargo, with a head at each end (`LINK/PAIR`) |

Three shapes beyond the bprime example, as in [pqreplay.L0.view.yaml](example/pqreplay/pqreplay.L0.view.yaml):

- no band tile: the one queue from a reader back to the writer runs over the top;
- a tile that reads no tcache sits in the reader column, next to the reader it exchanges a message with;
- a second queue from the writer to a lane's reader runs under the trigger.

Three more shapes the lanes hold:

- several writers: each writes its own adjacent tcaches, and they stack in lane order; a reader can read the lanes of several writers;
- a writer hop: a queue between two neighbouring writers runs down the writer column;
- the way out: a tcache the last reader writes and one external reads, under the body (`SYSTEM/LOOP`).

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
| `areas[].guard` | `deterministic`, `checked` or `agent-only`, when the inventory has no `Guard` cell; it sets the kind label (`GUARD/KIND`) |
| `areas[].label`, `gate` | a kind label in place of the guard's; the command that checks a `checked` grid area, drawn as "checked by `design-drafter build`" |
| `in[].queues` + `to` | queues that join on the left edge; `to` maps area to arrow label in a chain view |
| `in[].carries` | the cargo of an input, when the Interfaces row has none |
| `in[].external` | grid view: an input that is no queue; it reaches an area with no area left of it; `label`, such as `PERSON`, is its kind label |
| `answered` | grid view, on an `in[].external`, a `flow[]` or an `out[]` queue: `true` when the answer comes back on the line; drawn with a head at each end (`LINK/ANSWERED`). An `out[].answer` draws it too |
| `in[].releases` | chain view: the wait this queue releases; it must sit in the bottom area |
| `flow[].releases` | chain view: the wait in a lower area that this area's exit releases |
| `flow[].to` | grid view: right neighbour, straight down, or down and across; `skip: true` draws it muted |
| `flow[].feedback` | grid or steps view: `true` when a later area updates an earlier one; drawn dashed, under the last row or up a lane on the left; `legend.feedback` renames its legend entry |
| `out[].from` | areas the queue leaves from; in a grid the first one sits in the last column, and the others may sit anywhere (`FOCUS/JOIN`) |
| `out[]` with no `from` | grid view: a line every area shares, from the tile's right edge under the last row; `far_label` is the far end's kind label (`LEVEL/CARRY`) |
| `out[].from[]` as `{area, label}` | grid view: a producer outside the last column whose line carries a label, such as `{area: slashing checks, label: REJECT}` |
| `out[].after`, `end` | chain view: a tap right after a wait's release, or the end of an area's chain |
| `out[].carries`, `far` | the cargo and the far end; together they make the far line above the arrow (`LEVEL/STUBS`) |
| `out[].tcache` | a write into a tcache instead of a queue |
| `folded` | the fold row inside the tile's bottom edge, such as "not drawn: `svg.py`, which most modules import" (`LEVEL/WHOLE`) |
| `legend.message`, `legend.answered` | the entries for a one-head and a two-head line, such as "sends" and "asks and gets an answer" |

A skill's steps use `layout: steps`, as in the self-design's [dvskill.L2-IMPLEMENT.view.yaml](example/dvskill/dvskill.L2-IMPLEMENT.view.yaml). The areas stand in one column, in order, with no `col` or `row`:

```yaml
picture:
  tile: implement
  layout: steps
  areas:
    - {name: Brief, guard: deterministic}
    - {name: Send, guard: checked}
  in:
    - {queues: [build], to: Brief, far: "← User"}            # a user's request; the chip is its name
    - {hand: "current, diff", to: Render}                        # a hand-over from siblings: no chip (`FLOW/HANDOVER`)
  flow:
    - {from: Present, to: Send, label: user says go}
    - {from: Present, to: Brief, label: user sends one back, feedback: true}     # a way back, up a lane on the left
  out:
    - {queue: build brief, from: [Code], far: "→ Implementer", answer: "commit range, checks"}     # `LINK/PAIR`
    - {hand: draw, from: [Present], carries: user accepts a decision}         # the last step's first hand-over leaves through the bottom
    - {queue: design-drafter pr, from: [Send], far: "→ design-drafter", answer: PR body, repeat: until it passes}      # a gate's call (`GUARD/KIND`)
  legend: {steps: the Agent does every step}           # a step has no kind label
```

| Key | Meaning |
| --- | --- |
| `in[].far` | who sends it, such as `← User` |
| `in[].hand`, `out[].hand` | a hand-over from or to sibling boxes of the parent view; it has no chip |
| `out[].answer` | what the caller gets back, drawn below the arrow as `← …`, with a head at each end of the line; in a grid view too (`LINK/PAIR`) |
| `out[].from` | exactly one step: a call belongs to its caller (`LINK/OWN`) |
| `out[].repeat` | how often the step calls, such as "until it passes", drawn as the last line below the arrow |
| `legend.steps` | who does every step, in words; a step has no kind label (`GUARD/KIND`) |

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

A view that fits no kind. `design-drafter` copies the hand-drawn SVG and runs every picture check on it.

```yaml
picture: {svg: bprime.L3.hand.svg}       # next to the spec
```

The SVG follows `DOC/STANDALONE_SVG` and uses the class names of a generated view, so the checks can read it.

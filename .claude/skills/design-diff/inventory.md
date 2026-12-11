# Diff inventory and doc spec

A diff's inventory is design-current's ([inventory.md](../design-current/inventory.md)) plus what a change needs: the PRs that build it, the decisions, the open questions, and parts that are `proposed` or `removed`.
View specs are design-current's, except `lines`, below.

When the change starts from a current design, copy its `.design.md` as the baseline: drop its generated header, then add the sections below.

## Added sections

```markdown
## PRs
| PR | Purpose (one line) | Views |
<!-- Views: the view ids that show this PR, comma separated: L0, L1-BS. -->

## Decisions
<!-- Answers the user gave to open questions, with the revision. An answered question moves here. -->

## Open questions

```

In `Parts` and `Interfaces`, `Status` is exactly `existing`, `proposed` or `removed`. `Source` is a `file:line` for an existing part and the decision in the conversation for a proposed one.
In a diff you write `Guard` for each drawn step. `design-drafter drift` compares it with the built current design's.

## Inventory rules

Both are `design-drafter check` findings, beside design-current's `INV/SOURCE` and `INV/HOME`.

- **[C] INV/STATUS.** `Status` is exactly `existing`, `proposed` or `removed`, and it alone drives colour: `proposed` is orange. A `removed` part is never a box; it is named in a `Replaces` row. A spec's explicit `status` must not contradict the part it names.
- **[C] INV/COVERAGE.** Every PR lists at least one view of the doc in its `Views` cell.

## What the scope reads

The scope report of `design-drafter build` and the `SCOPE` rules ([rules.md](rules.md)) read the inventory alone.

| Column | Read as |
| --- | --- |
| `Status` | `proposed` or `removed` marks a change; this holds for `Parts` and `Interfaces` rows |
| `Level` | the view the part belongs to: `L1 BS` is the view `L1-BS` |
| `Kind` | at L0 only `tile`, `tcache`, `queue` and `external` count; any other kind there is owned state |
| `Owner` | the tile whose L1 view draws an owned-state row recorded at L0 |

An `Interfaces` row counts at the deeper level of its two ends. A row from an L0 person into an L2 step is drawn in the L2 view.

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

## Decisions log: `<design>.decisions.yaml`

The implementer writes it while it codes, beside the inventory (`IMPL/DECISIONS`). It holds every call the agreed design left open, in the order made. Nobody asks the user while it grows: the user reads it at Present.

```yaml
- decided: "`Version` treats a second removal of one part as done"
  why: "the design never says what removing a removed part does"
  instead: "refuse the second removal"
  at: design-diff/diff.md:57
  parts: [Version]            # inventory Ids, or code names the design lacks; an interface is `From → To via Via`
  views: [L2-DIFF]             # optional when `parts` places it
```

| Key | Holds |
| --- | --- |
| `decided` | what was decided, in one sentence |
| `why` | why, in one sentence |
| `instead` | the alternative not taken |
| `at` | the `file:line` of the code that carries the call |
| `parts`, `views` | the parts and views it touches; at least one of the two |

An entry is `D<n>` by its position. It covers a drift finding when `parts` names its part, by code name or `Id`, or its interface.
An accepted entry moves to the inventory's `Decisions` through [diff.md](diff.md). A redone one leaves the log with its code.

## Doc spec: `<design>.doc.yaml`

```yaml
title: "B′ · Gloas sync: envelopes and columns · layered design"
goals:                      # GOAL/*; one table row each; a view's Expected cites them by number
  - title: speed
    problem: "What the reviewer saw. What it costs."             # one or two sentences
    decision: "What the design does. The gain, with a number."   # one or two sentences
    source: "CL-294"                                             # optional: an issue ID, or the complaint verbatim in quotes
  - {title: simplicity, gain: effect, problem: "…", decision: "… The last sentence states an effect a person can observe."}
views: [L0, L1-BS, L1-DC, L1-CTL, L2]     # LEVEL/ORDER
stem: bprime                # optional; default <design>.v<N> from the Versions table
```

`gain: effect` marks a goal whose Decision ends on a sentence with no number (`GOAL/GAIN`). That effect is something a person gets, never "nothing new was added" (`GOAL/DISTINCT`).
The doc spec has no key for an explanation paragraph or a glossary (`DOC/PR`). A current design's doc spec has both ([design-current](../design-current/inventory.md), `DOC/OVERVIEW`).

## View lines

A diff view's `lines` hold the layer's pairs and its Expected line (`LEVEL/DECISION`):

```yaml
lines:                      # LEVEL/DECISION
  problem: "..."              # one decision: one problem and one decision, plain strings
  decision: "..."
  # or two to four decisions, rendered as a Problem | Decision table:
  # pairs:
  #   - problem: "One sentence."
  #     decision: "One sentence."
  expected: "..."
  goals: [3, 1]
  # optional, DOC/PARTS: a list under the picture, one row per box that needs one
  # parts:
  #   - {name: PendingBlocks, purpose: "One sentence of at most 20 words: what the box is for."}
```


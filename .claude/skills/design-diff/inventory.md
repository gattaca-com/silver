# Diff design file and doc spec

A skill diff is one file the Design Architect writes, `<design>.design.yaml`, and one design-goals writes, `<design>.goals.yaml`. design-drafter merges both over `base.facts.yaml` and `base.notes.yaml`, and writes every other source from the result: the view specs, `<design>.doc.yaml` and `<design>.design.md`.
The inventory `<design>.design.md` is then a generated record. Never edit it.

## Design file: `<design>.design.yaml`

`design-drafter template <design>` writes an empty one, with the owner paths and kinds its delta may use.

```yaml
title: "design-current + design-diff: a planned design · layered design"
base: base.facts.yaml
goals:                       # GOAL/*; one row each in the doc's goals table; design-goals writes the texts
  G1: {source: "pq-silver#93"}
system:                      # parts with a system kind: process (agent, program), external, store (file, tree)
  add:
    - {id: Planner, kind: process, form: agent, folder: design-diff/planner, role: splits the design into pieces, purpose: "One sentence of at most 20 words."}
    - {id: Estimator, kind: process, form: agent, folder: design-diff/planner, brief: estimator.md, role: prices one piece, purpose: "…"}   # owned by Planner, drawn in its view
    - {id: work plan, kind: store, form: file, path: <design>.plan.yaml, role: "…", purpose: "…"}
  links:
    - {from: Planner, to: work plan, kind: write, signature: "pieces[<id>]: {owner, files, budget}"}
inside:                      # any other part, under its owner's path, at any depth
  Agent/implement:
    add:
      - {id: Plan, kind: part, form: step, after: Brief, guard: agent-only · IMPL/PIECES · user, role: gets work split, purpose: "…"}
    change:
      - {id: Code, role: builds the pieces}          # only the fields that change
    remove:
      - {id: Audit}                                  # a part, with what it owns and its links
      - {id: Code > Reviewer}                        # one link
    links:
      - {from: Plan, to: Planner, via: plan brief, carries: cost rows, answer: plan summary, signature: "plan brief: <design path>, cost rows"}
problems:
  - id: P1
    goal: [G1]
    changes: [Planner, work plan, Planner > work plan, {id: Code, what: "starts one implementer per piece"}]
layers:                      # keyed by view id; the build adds a MISSING slot for each drawn view
  L0: {expected: "What improves at this view."}
  # a view with no homed Problem also takes one to four pairs: [{problem: "…", decision: "…"}]
prs:
  - {id: 1, problems: [P1], purpose: "one line"}
decisions: ["An answer the user gave, with what it replaced."]
open: ["A question the user has not answered."]
versions:
  - {v: 1, why: "what the user asked for"}
```

| Key | Holds |
| --- | --- |
| `kind`, `form` | `process` is `agent` or `program`; `store` is `file` or `tree`; `part` is `mode`, `step` or `module` |
| `after` | a new step's place: it follows that step, and takes over its next edge |
| `guard` | a step's Guard cell: a kind, then the commands, rule IDs and checkers, joined by ` · ` |
| `links` | `kind` is `send`, `read`, `write` or `call`; a `via` makes it a send, a command `via` a call, and a link to a person with no `via` sends its `carries` |
| `passes` | on a program's step, what it hands the next step, drawn on the arrow between them |
| `exit` | on a program's step, the flag that ends the run after it, such as `--grader-only` |
| `copies` | on a link to an agent, how many copies run and how many at once, such as `1 per goal, 6 at once` |
| `folder` | on a process, its folder from the skills directory, such as `design-diff/architect`; a component with no `brief` owns that folder |
| `brief` | on a leaf agent, its one file in its owner's folder, such as `reader.md`; it opens no view |
| `under` | on a process, the component that owns it, such as `Planner`, never a skill; only for a part with no folder, or a folder that cannot move yet |
| `changes` | each item the Problem pays for: a part's `id`, a link as `A > B`, or `{id, what}` when two Problems share it |
| `layers` | per drawn view, its `expected` line, and one to four `pairs` when no Problem is homed there |

A word left empty is a `MISSING` slot. The build lists each with its format.
Goal and Problem texts are never slots here: `<design>.goals.yaml` holds them, and its texts win over any in the design file. Until it exists, the build prints `GOALS NOT RUN` once; then a text it lacks is `MISSING` until `design-goals write` runs.
A silver diff still has no cut. Write its inventory and view specs by hand, as below.

## Goal texts: `<design>.goals.yaml`

`design-goals write` writes it ([goals.md](architect/goals/goals.md)). The user may edit a text; the Design Architect never does. `design-drafter build` merges its texts into the goals and Problems of the design file.

```yaml
stage: save                  # the last stage done; a run saves after each, and only `save` ends it
design: 035b33a98c71974b     # the design file a stopped run goes on from
goals:
  G1: {title: size, problem: "What the reviewer saw. What it costs.", decision: "What the design does. The gain, with a number."}
  G2: {title: isolation, problem: "…", decision: "… An effect a person can observe.", gain: effect}
problems:
  P1: {problem: "What goes wrong today, at this Problem's home.", decision: "What changes and who gains."}
grades:                      # GOAL/GRADED: each grade keeps the text it graded
  G1: {problem: 8, decision: 7, notes: {problem: "…", decision: "…"}, graded: {title: size, problem: "…", decision: "…"}}
questions: ["P1: the Writer's question, when a reason is missing"]
inputs:                      # what each text was written from, copied from the design file; a change makes the text pending
  G1: {source: '"the quote"', problems: {P1: [run, Read]}}
  P1: {goal: [G1], changes: [{change: run, entries: [{id: run, kind: part, role: …, purpose: …}]}, …]}
written: {P1: {problem: "…", decision: "…"}}   # each Problem as last saved, so a user's edit is seen
pending: [G1, P1]            # only while a run is unfinished: the texts it works on
```

A goal whose title, problem or decision differs from every `graded` text is ungraded, and so is every goal while `stage` is not `save`. The build then prints `GRADER NOT RUN`, and `design-drafter agree` refuses it.
A design with no such file, such as a silver diff or one agreed before design-goals, is never ungraded.
A rule a saved Problem text still breaks prints as `STILL FAILING`, and fails no build.

## Design file rules

`design-drafter build` refuses on the first four; `design-drafter check` fails the rest.

- **[C] DESIGN/KIND.** A part with a system kind sits under `system`, any other under an owner path. Its `form` is one its kind allows.
- **[C] DESIGN/OWNER.** Every owner path, link end and removed item names a part of the base or of the file.
- **[C] DESIGN/PRECISE.** A `change` entry names at least one field it changes.
- **[C] DESIGN/FOLDER.** One component per folder has no `brief`, and a `brief` needs a `folder`. A `folder` or `brief` the design writes sits in a known root. A folder no component owns only groups others, as in the base, so the part starts at the nearest owned folder up. Each other component keeps the owner of its nearest owned folder up. The check runs after the removals.
- **[C] DESIGN/ONCE.** A part or a link is written once, at its deepest ends.
- **[C] DESIGN/CLAIM.** Every added, changed or removed item is claimed by a Problem, and each claim names such an item.
- **[C] DESIGN/SHARE.** Two Problems that claim one item each say what they change there, as `{id, what}`.
- **[C] DESIGN/GOAL.** Every goal id a Problem names exists, and every goal has a Problem.
- **[C] DESIGN/BUMP.** A design whose parts or links differ from those last read has a new version. The build prints each one removed since.
- **[C] DESIGN/LAYER.** Every drawn view has an `expected` in `layers`. A view with no homed Problem also has `pairs`. A `layers` key names a drawn view.
- **[C] DESIGN/SIG.** `design-drafter agree` refuses a link between two components without its `signature`.

## How the cut reads it

- A Problem's home is the lowest owner of all its changes. Its view is `L<level>-<the box it opens>`, or L0 for the system.
- The owners of a component come from its folder and its callers (`LEVEL/OWNER`). A component with one pipeline opens straight into it.
- The build refuses an `under` that a caller sits outside of, that no step of its owner asks, or that puts a component inside itself (`LEVEL/OWNER`).
- The doc draws one view per home, each view between L0 and a home, and L0 when a link between components changes.
- A view shows the pair of each Problem homed there, or else its own `layers` pairs, then its `expected`.
- An owner with a change inside, drawn as a box, gets an orange dashed outline, "changed inside".

## Hand inventory, for silver

A silver diff's hand inventory is design-current's ([inventory.md](../design-current/inventory.md)) plus what a change needs: the PRs that build it, the decisions, the open questions, and parts that are `proposed` or `removed`.
When the change starts from a current design, copy its `.design.md` as the baseline: drop its generated header, then add the sections below.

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

- **[C] INV/STATUS.** `Status` is exactly `existing`, `proposed` or `removed`, and it alone drives colour: `proposed` is orange. A `removed` part is never a box; it is named in a `Replaces` row. A spec's explicit `status` must not contradict the part it names.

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
  at: design-diff/architect/architect.md:44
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
An accepted entry moves to the design file's `decisions`, or the inventory's for silver, through [diff.md](diff.md) and the Design Architect. A redone one leaves the log with its code.

## Doc spec: `<design>.doc.yaml`

The cut writes it from the design file. For silver you write it.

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

A diff view's `lines` hold the layer's pairs and its Expected line (`LEVEL/DECISION`). Both forms render as a `Problem | Decision` table:

```yaml
lines:                      # LEVEL/DECISION
  problem: "..."              # one decision: one problem and one decision, plain strings
  decision: "..."
  # or two to four decisions:
  # pairs:
  #   - problem: "One sentence."
  #     decision: "One sentence."
  expected: "..."
  goals: [3, 1]
  # optional, DOC/PARTS: a list under the picture, one row per box that needs one
  # parts:
  #   - {name: PendingBlocks, purpose: "One sentence of at most 20 words: what the box is for."}
```


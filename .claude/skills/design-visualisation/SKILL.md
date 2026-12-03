---
name: design-visualisation
description: Visualise a discussed design as box-and-arrow SVG views at the right zoom level (system, one tile, one type), and adjust it on request. Two modes share one design inventory - visualise draws from it, adjust edits it, checks the ripple and design-review rules, records a revision and redraws. Use when the user asks for a picture, diagram, ownership or data-flow view of a design, a proposal or existing code, or wants to move, rename, add or drop parts of a design they have seen.
---

# Design visualisation

Draw one design as rectangles and typed connections, like a state machine, in a markdown doc with one section per layer.
Every box and arrow comes from code or from a named proposal.
The reader can tell at a glance what exists and what is proposed.

The doc is optimised for time to understand, and it can go into a pull request as it is.
Its reader knows the Ethereum specs and silver's basic vocabulary (tiles, tcaches, spine queues), but not this design.
So every box says what it does, every queue says what it carries, and every goal starts from what cannot be done today.
There is no separate explanation section and no glossary.

You write small specs. The `dv` tool draws the pictures, assembles the doc and checks both.
Never write or edit an SVG or the doc by hand: they are outputs.

## Zoom model

A design is a tree you zoom into, the way magic-trace zooms a trace from the whole run down to a single call. Each level expands one box of the level above. The leaves are code.

| Level | View | `kind` | Boxes | Interfaces between boxes |
| --- | --- | --- | --- | --- |
| L0 | system | `system` | tiles, tcaches | spine queue messages; tcache byte layouts |
| L1 | tile | `focus` | the tile's subcomponents | methods the tile loop calls; queue ports in and out |
| L2 | subcomponent | `type` | its type, states and data | public method signatures, invariants as `debug_assert!` |
| L3 | leaf | — | function bodies | none: this is the code, linked by `file:line` |

People settle L0–L2; agents implement L3. The `LEVEL` rules in [rules.md](rules.md) say how a view sits in the tree.

## Invariants

1. Facts come from code. Writers, readers, owners and messages are read from the source, not recalled.
2. Proposed parts are orange; nothing else marks them (`BUDGET/COLOUR`, `LINK/PROPOSED`). The inventory's `Status` decides it.
3. One diagram answers one question, for example ownership and data forwarding. Other views go to another diagram.
4. `dv check` exits 0. Then look once at each changed view's PNG before showing it.
5. A doc whose check prints `READER NOT RUN` is not shown as finished: run the newcomer read first (`READ/NEWCOMER`).
6. The reply starts with the reader's result. It then states what was verified, what was inferred, and what was left out.

## Files of one design

All files sit in one folder, the session scratchpad by default. `<design>` is their shared prefix.

| File | Role | Written by |
| --- | --- | --- |
| `<design>.design.md` | the inventory: parts with their roles, interfaces with their cargo, lifecycle, decisions, versions | you |
| `<design>.doc.yaml` | title, goals, view order | you |
| `<design>.<view>.view.yaml` | one view: caption, problem/decision (or pairs), Expected, picture | you |
| `<design>.v<N>.md` | the doc the user reads | `dv` |
| `<design>.v<N>.<view>.svg` | one picture per view | `dv` |
| `<design>-png/<view>.{light,dark,430}.png` | previews | `dv` |
| `<design>.dv.lock` | what the newcomer reader has read | `dv explained` |
| `<design>-history/v<N>/` | the sources of an earlier version | `dv bump` |

[inventory.md](inventory.md) gives the inventory template and the spec schema for each view kind.

## Tooling

Run [dv](dv) from any folder. It needs python3 with PyYAML, and nothing else. Chrome is optional and gives the PNGs.

| Command | Does |
| --- | --- |
| `dv build <design>` | renders every view, writes the doc, runs every check |
| `dv render <view.yaml> [--skeleton]` | one spec to its SVG, and prints the trace; the skeleton drops notes, arrow labels and far ends |
| `dv doc <design>` | `doc.yaml` plus the specs to `<design>.v<N>.md` |
| `dv check <design \| view.yaml \| svg>…` | schema, inventory, roles and cargo, goals and sentence length, text budget, geometry, `SYSTEM/CALM`, PNGs in light, dark and at 430 px; prints `READER NOT RUN` until the read is recorded |
| `dv rename OLD NEW [<design>] [--dry-run]` | whole-name replace in the sources, then build; prints a count per file |
| `dv bump <design>` | copies the sources to `<design>-history/v<N>/` and adds a `Versions` row stub |
| `dv explained <design> [view…]` | records that the newcomer reader read the doc head and these views; default every view |
| `dv contract <design>` | the allowed surface for an implementer: changed Parts, proposed Interfaces, L2 signatures |
| `dv conform <design> <repo> <base>..<head>` | lists the diff's added `pub` items, fields, spine variants and files that the inventory never names |
| `dv pr <design> [VIEW=URL…]` | the doc as a PR body with attachment placeholders, plus 2x PNGs to upload; with URLs, fills the placeholders |

- A build of five views takes about 20 ms, and about 2 s with the PNGs.
- The output is deterministic: the same specs give the same bytes.
- A spec the renderer cannot draw is refused with a rule ID and the fix, for example `SYSTEM/FIT`.
- A view that fits no kind uses `kind: raw` with a hand-drawn SVG. It still gets every check.
- [facts.sh](facts.sh) lists tiles, queues and tcaches from code.

## Modes

The skill has three modes that share one record of the design, the inventory ([inventory.md](inventory.md)).

| Mode | When | Does |
| --- | --- | --- |
| [visualise.md](visualise.md) | the user wants to see a discussed design | writes the inventory and the specs, then builds |
| [adjust.md](adjust.md) | the user wants to change a design they have seen | edits the inventory and the specs, checks the ripple and the design rules, records a revision, rebuilds |
| [implement.md](implement.md) | the user wants an approved design built and sent as a PR | briefs the implementer with `dv contract`, gates the diff with `dv conform`, runs two reviews, writes the PR body with attached pictures |

Both modes end with `<design>.v<N>.md` and one SVG per view. The user reviews it layer by layer in the T3 side viewer and folds each settled layer.

Pick the mode from the request. "Show", "draw" and "visualise" mean `visualise`. "Move", "rename", "add", "drop" and "what if" mean `adjust`. "Implement", "build it" and "make a PR" mean `implement`. When both apply, adjust first, then draw.

## Where agents remain

| Agent | Count | For |
| --- | --- | --- |
| You | 1 | inventory, the cut, specs, roles and cargo, wording, one look at each changed PNG, the reply |
| Reader | 1 per build that changes what a reader sees | the newcomer read ([visualise.md](visualise.md) step 6) |
| Drawing agents | 0 | `dv render` draws |

## Maintaining this skill

- Every rule in [rules.md](rules.md) has an ID and an owner tag: R (renderer), C (`dv check`) or L (your judgment).
- A new visual rule changes the renderer in `dvlib/`, then gets its line in [rules.md](rules.md). A new mechanical check goes into `dvlib/check.py`.
- A new design-change check goes into [adjust.md](adjust.md). A new inventory field or spec key goes into [inventory.md](inventory.md) and `dvlib/design.py`.
- [example/](example/bprime.v4.md) is built from its specs with `dv build example/bprime`. Replace the specs only with a design the user approved.
- [example/pqreplay/](example/pqreplay/pqreplay.v3.md) shows the shapes bprime lacks: a system view with no band tile, a file input, a tcache write. The user has not reviewed it yet.
- `dv check` must fail when a role or a cargo is removed from an example. Try it after changing a check.

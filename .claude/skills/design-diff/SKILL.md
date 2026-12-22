---
name: design-diff
description: Draw a proposed change to a design as box-and-arrow views with goals, decisions and the proposed parts in orange, adjust it on request, and build the approved version as a pull request. Use when the user asks to see or visualise a proposal or a discussed design, wants to move, rename, add or drop parts of a design they have seen, or asks to implement an approved design. Use also when the Agent, or an agent it delegated, proposes a design change. What exists today, with nothing proposed, is drawn with design-current. While a design is only discussed, nothing is drawn or written; a proposal is drawn before it is presented.
---

# Design diff

Draw a change to a design: what exists, and in orange what is proposed.
A diff is drawn with the tool and drawing rules it shares with [design-current](../design-current/SKILL.md) ([rules.md](../design-shared/rules.md)), and with that skill's zoom model. This skill adds goals, layer lines, orange, versions and the pull request ([rules.md](rules.md)).
The Agent keeps the conversation and the implement stage. A fresh Design Architect draws each design, and its design-goals program writes the goal texts ([architect.md](architect/architect.md)).
When a current design of the same code exists, the diff starts from its inventory.

The doc can go into a pull request as it is. Every goal opens with what the reviewer saw go wrong today.
Each Problem is drawn at its home, the lowest owner of all its changes. The views between L0 and a home are drawn too, so no level is skipped.

## Flow

A change is in one state at a time. The state is what is on disk, and `design-drafter build` prints it. The user's word moves it.

| State | On disk | Event | Runs | Next | Guard |
| --- | --- | --- | --- | --- | --- |
| Discussed | nothing | `diff`: the user agrees in conversation, or asks to see it, or an agent brings a proposal | [diff.md](diff.md) **Design** | Shown | `FLOW/DISCUSS`, the user |
| Shown | `base.*`; the sources; `<design>.goals.yaml`; `v<N>.md` and its SVGs; the read receipt | `change`: the user asks for a change | [diff.md](diff.md) **Design** | Shown | `FLOW/DISCUSS`, the user |
| Shown | | `build`: the user asks to build it | [implement.md](implement.md) from **Brief** | Built | `design-drafter agree` refuses an unread doc, or ungraded goals |
| Built | code; `<design>.decisions.yaml`; `built.*`; `<design>-drift.*`; the agreed, brief and drift receipts | `accept`: the user accepts a decision | [diff.md](diff.md) **Design**, then `design-drafter agree` and [implement.md](implement.md) **Drift** | Built | `IMPL/SHOW`, the user |
| Built | | `redo`: the user sends a call back | [implement.md](implement.md) from **Brief** | Built | `IMPL/SHOW`, the user |
| Built | an empty decisions log | `go`: the user says go | [implement.md](implement.md) **Send** | Sent | `design-drafter pr` refuses while a call waits |

The user's "build it", given after seeing the doc, is their agreement: Brief records it with `design-drafter agree`.
The implementer never stops to ask. It makes each call the design left open and logs it, so the user reviews every call in one pass at Present.

## Invariants

1. Proposed parts are orange; nothing else marks them (`BUDGET/COLOUR`). The status of each node and link in the merged facts decides it.
2. Every other invariant of [design-current](../design-current/SKILL.md) holds: facts from code, one question per diagram, `design-drafter check` exits 0, the newcomer read before showing, the reader's result first.
3. Nothing is written while a design is only discussed (`FLOW/DISCUSS`). The sources are written when the user asks to see the design, or says it is agreed. A proposal, from the Agent or a delegated agent, is drawn before it is presented.
4. A command refuses out of state (`FLOW/STATE`).

## Files of one design

A diff's files sit in the design's folder, `~/.claude/projects/-arch-home-alexey-development-silver/designs/<design>/`. They are written there from the first draw, because implementation often runs in a later session. diff, implement and `design-drafter drift` use that folder by default.
A current design stays in the session scratchpad. A current design that becomes a diff's baseline is copied into the design's folder.
The files sit beside design-current's files of one design, with the same `<design>` prefix.

| File | Role | Written by | Read by |
| --- | --- | --- | --- |
| `<design>.design.yaml` | the design file: the delta, Problems, layer lines, PRs, decisions, open questions, versions, goal sources | Design Architect | `design-drafter` |
| `<design>.goals.yaml` | the goal and Problem texts, and the grades of the goals, saved by design-goals | Design Architect | `design-drafter` |
| `<design>.design.md` | the inventory: a record of the merged facts, with Problems, PRs, decisions and versions | `design-drafter build`, Design Architect | `design-drafter`, the user |
| `<design>.doc.yaml` | title, goals, view order | `design-drafter build`, Design Architect | `design-drafter` |
| `<design>.<view>.view.yaml` | one view: caption, problem/decision (or pairs), Expected, picture | `design-drafter build`, Design Architect | `design-drafter` |
| `base.*` | the current design of what exists, the baseline | `design-drafter draw-from-code` | `design-drafter` |
| `built.*` | the current design of the built tree, with the baseline's wording | `design-drafter drift` | `design-drafter` |
| `<design>.drafter.lock` | four receipts: the read, the agreed design, the brief and the drift | `design-drafter explained`, `design-drafter agree`, `design-drafter brief`, `design-drafter drift` | `design-drafter` |
| `<design>.decisions.yaml` | the decisions log: each call the implementer made that the design left open | the implementer | `design-drafter drift` |
| `<design>-drift.v1.md` | the built views that differ from the agreed design, differences in orange, with the decisions that touch them | `design-drafter drift` | the user |
| `<design>-history/v<N>/` | the sources of an earlier version | `design-drafter bump` | `design-drafter check` |
| `<design>.pr.md` | the doc as a PR body | `design-drafter pr` | the user |
| `<design>-pr/<design>-<view>.png` | pictures to attach to the PR | `design-drafter pr` | the user |

[inventory.md](inventory.md) gives the design file, the goal texts file, a silver diff's hand inventory, the decisions log, and the goals doc spec.

## Outside the design's folder

| Store | Role | Written by | Read by |
| --- | --- | --- | --- |
| the code tree | what the implementer changes | the implementer | `design-drafter draw-from-code`, `design-drafter drift`, the reviewer |

## Tooling

[design-goals](architect/goals/goals.md) writes the goal and Problem texts with `design-goals write <design>`.
[design-drafter](../design-shared/design-drafter) is the tool both skills share. Beside `design-drafter build`, `design-drafter check`, `design-drafter rename` and `design-drafter explained`, a diff uses:

| Command | Does |
| --- | --- |
| `design-drafter template <design>` | writes an empty `<design>.design.yaml`, with the owner paths and kinds its delta may use |
| `design-drafter bump <design>` | copies the sources to `<design>-history/v<N>/` and adds a `versions` entry, or a `Versions` row stub for silver |
| `design-drafter agree <design>` | at Brief, after a recorded read: records the agreed design (`IMPL/FROZEN`, `FLOW/STATE`); refuses ungraded goals (`GOAL/GRADED`), and a link between components without its signature |
| `design-drafter brief <design>` | the allowed surface for an implementer: changed Parts, proposed Interfaces, L2 signatures, the signed links; refuses a design that is not agreed, or that changed since |
| `design-drafter drift <design> <folder> [--with <folder>]` | draws the current design of a built skill folder into `built` with the baseline's wording, lists where it differs from the agreed inventory and the decisions that cover it, and draws the drift doc |
| `design-drafter drift <design> --git <repo> <base>..<head>` | the diff's added `pub` items, fields, spine variants and files that the inventory never names. On silver, also each uncovered tile edge to a spine queue or tcache |
| `design-drafter pr <design> [VIEW=URL…]` | the doc as a PR body with attachment placeholders, plus 2x PNGs to upload; with URLs, fills the placeholders |

## Modes

diff and implement share one record of the design: the design file, or the inventory for silver.

| Mode | When | Does |
| --- | --- | --- |
| [diff.md](diff.md) | the user asks to see a discussed design, says it is agreed, or wants a drawn design changed; an agent brings a proposal | starts the Design Architect with the user's words, and replies with its doc |
| [implement.md](implement.md) | the user wants an agreed design built | records the agreement, briefs the implementer, finds the drift, runs two reviews, shows all of it to the user, then writes the PR on the user's go |

diff ends with `<design>.v<N>.md` and one SVG per view. implement ends with the drift reply, then the pull request. The user reviews a doc layer by layer in the T3 side viewer and folds each settled layer.

## Where agents remain

| Agent | Count | For | Gets | Returns |
| --- | --- | --- | --- | --- |
| Agent | 1 | the design brief, the reply, and the implement stage | — | — |
| Design Architect | 1 per request to see or change a design | the design file and its newcomer read ([architect.md](architect/architect.md)) | `design brief` | `doc` |
| Implementer | 1 per implement run | the code as commits and the decisions log, from the brief | `build brief` | `report` |
| Reviewer | 2 per implement run | the shape review with `/design-review`, and the lifecycle review | `review brief` | `findings` |

A hand-off is one brief out and a few lines back. A fact that a program or a later step needs goes to a file. The reply only points at it.
The Design Architect starts its own Reader and runs design-goals, which starts the Writer and the Grader. Every other agent replies to you, you bring every result to the user, and the user decides what to redo.

## Maintaining this skill

- A new design-change check goes into [architect.md](architect/architect.md), and a goal check into [rules.py](architect/goals/rules.py). A new flow, scope, goal, line or PR rule gets its ID in [rules.md](rules.md).
- The tool, the drawing rules and the examples live in `design-shared`; change them there. A diff's newcomer read lives in [reader.md](architect/reader.md).

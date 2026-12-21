---
name: design-current
description: Draw the current design of existing code as box-and-arrow views, from facts a tool extracts - what runs, what it owns and what passes between the parts. Nothing is proposed and there are no goals. Use when the user asks how something works today, asks for a current design or diagram of what exists, or wants to understand code before changing it. Any change, even a small one, is drawn with design-diff.
---

# Design current

Draw one design as rectangles and typed connections, like a state machine, in a markdown doc with one section per layer.
Every box and arrow comes from code. A current design draws what exists; a change to it is drawn with [design-diff](../design-diff/SKILL.md), which shares this skill's tool and drawing rules. Both live in `design-shared`.

The doc is optimised for time to understand.
Its reader knows the Ethereum specs and silver's basic vocabulary (tiles, tcaches, spine queues), but not this design.
So the doc explains itself where the reader looks, and a reader zooms in only where needed:

- on top, an overview of two to five sentences, and nothing else before the first picture;
- each section's title, then one concrete sentence that says what this picture holds, with the system's own names;
- in each picture: every box says what it does, every line says what passes, and the key defines each kind label;
- under each picture: a line only for a box that opens deeper, or whose reason the box cannot hold;
- each deeper section sits inside the section whose box it opens, so opening a box zooms in;
- the words no picture can hold, in one collapsed **Terms** section at the end.

The `design-drafter` tool extracts the facts, draws the pictures, assembles the doc and checks both. You word the notes.
Never write or edit an SVG or the doc by hand: they are outputs.

## Zoom model

A design is a tree you zoom into, the way magic-trace zooms a trace from the whole run down to a single call. Each level expands one box of the level above. The leaves are code.

| Level | View | `kind` | Boxes | Interfaces between boxes |
| --- | --- | --- | --- | --- |
| L0 | who | `focus` on the system; in a diff, `system` | components: what runs in its own session (tiles; agents, programs); a diff adds shared stores | who asks whom; a diff adds spine queue messages and tcache byte layouts |
| L1 | inside one component | `focus`; `pipeline` for a component with one pipeline | its parts: a tile's subcomponents; one owned box opened, or a root agent's skills | methods the tile loop calls, queue ports in and out; requests in, replies and prompts out |
| L2 | one part | `type`; `focus` with `layout: steps` for a skill | a subcomponent's type, states and data; an owned box of L1 opened, or a root agent's skill as its steps | public method signatures, invariants as `debug_assert!`; each step's commands and files |
| L3 | leaf | — | function bodies | none: this is the code, linked by `file:line` |

People settle L0–L2; agents implement L3. The `LEVEL` rules in [rules.md](../design-shared/rules.md) say how a view sits in the tree.

## Flow

A current design is in one state at a time. The state is what is on disk, and `design-drafter build` prints it.

| State | On disk | Event | Runs | Next | Guard |
| --- | --- | --- | --- | --- | --- |
| Undrawn | nothing | `current`: the user asks how it works | [current.md](current.md) from **Draw**, then [show.md](../design-shared/show.md) | Drawn | `CURRENT/EXTRACTOR`: `design-drafter draw-from-code` reads a skill folder or a silver checkout, and refuses any other folder |
| Drawn | facts, notes, inventory, specs, doc, SVGs, the read receipt | `stale`: the code changed | [current.md](current.md) from **Draw** | Drawn | `CURRENT/NOTES`: `design-drafter draw-from-code` prints `STALE` |
| Drawn | | `diff`: the user asks for a change | design-diff's [diff.md](../design-diff/diff.md) from **Baseline** | a change, Shown | `FLOW/DISCUSS`, the user |

Failure paths stay inside a run. The state does not change until the step's gate passes.
Inside a run, `design-drafter draw-from-code` prints `Gaps N` until the notes are complete, then `Worded` until the newcomer read ([current.md](current.md)).

## Invariants

1. Facts come from code. Writers, readers, owners and messages are read from the source, not recalled.
2. A current design draws nothing proposed: no orange, no goals, no decisions.
3. One diagram answers one question, for example ownership and data forwarding. Other views go to another diagram.
4. `design-drafter check` exits 0. Then look once at each changed view's PNG before showing it.
5. A doc whose check prints `READER NOT RUN` is not shown as finished: run the newcomer read first ([show.md](../design-shared/show.md)).
6. The reply starts with the reader's result. It then states what was verified, what was inferred, and what was left out.

## Files of one design

All files sit in one folder. `<design>` is their shared prefix. A current design's folder is the session scratchpad by default. A diff's is its design's folder ([design-diff](../design-diff/SKILL.md)).

| File | Role | Written by | Read by |
| --- | --- | --- | --- |
| `<design>.facts.yaml` | what the code holds, each fact with its `file:line` | `design-drafter draw-from-code` | `design-drafter` |
| `<design>.notes.yaml` | the wording: the overview, the terms, each box's role and purpose, cargo and replies, what each view shows | you | `design-drafter` |
| `<design>.design.md` | the inventory: parts with their roles and purposes, interfaces with their cargo, what no view draws | `design-drafter draw-from-code` | `design-drafter` |
| `<design>.doc.yaml` | title, overview, terms, view order | `design-drafter draw-from-code` | `design-drafter` |
| `<design>.<view>.view.yaml` | one view: caption, lines, picture | `design-drafter draw-from-code` | `design-drafter` |
| `<design>.v<N>.md` | the doc the user reads | `design-drafter` | the user, the reader |
| `<design>.v<N>.<view>.svg` | one picture per view | `design-drafter` | the user, the reader |
| `<design>-png/<view>.{light,dark,430}.png` | previews | `design-drafter` | you |
| `<design>.drafter.lock` | what the newcomer reader has read | `design-drafter explained` | `design-drafter` |

[inventory.md](inventory.md) gives the inventory template and the spec schema for each view kind.

## Outside the design's folder

| Store | Role | Written by | Read by |
| --- | --- | --- | --- |
| the code tree | what a current design is read from | — | `design-drafter draw-from-code` |

## Tooling

Run [design-drafter](../design-shared/design-drafter) from any folder. It needs python3 with PyYAML, `ast-grep` and git. Chrome is optional and gives the PNGs.

| Command | Does |
| --- | --- |
| `design-drafter draw-from-code <folder> <design> [--with <folder>] [--accept]` | reads the code of skill folders and the notes, draws every view, builds; prints each gap with its format, each `FOLD`, and the `state:` line; exits 1 while a gap is left. On a silver checkout it writes the L0 facts and inventory from tiles, spine queues and tcaches, and draws no view |
| `design-drafter build <design> [--skeleton]` | for a diff with a design file, cuts it: prints each Problem's home and writes the view specs, the doc spec and the record; then renders every view, writes the doc, runs every check, then prints the `state:` line; `--skeleton` draws each view without roles, cargo, notes, labels and far ends, prints its trace, and stops |
| `design-drafter check <design \| view.yaml \| svg>…` | schema, inventory, a design file's `DESIGN/*` rules, roles and cargo, a current design's overview, purposes, terms and zoom, sentence length, text budget, geometry, `SYSTEM/CALM`, PNGs in light, dark and at 430 px; prints `READER NOT RUN` until the read is recorded |
| `design-drafter rename OLD NEW [<design>] [--dry-run]` | whole-name replace in the sources, then build; prints a count per file |
| `design-drafter explained <design> [view…]` | records that the newcomer reader read the doc head and these views; default every view |

- A build of five views takes about 20 ms, and about 2 s with the PNGs.
- The output is deterministic: the same specs give the same bytes.
- A spec the renderer cannot draw is refused with a rule ID and the fix. A fit rule, such as `SYSTEM/FIT`, only warns ([rules.md](../design-shared/rules.md)).
- A view that fits no kind uses `kind: raw` with a hand-drawn SVG. It still gets every check.
- [facts.yml](../design-shared/facts.yml) holds `ast-grep` rules that list a silver file's tile fields and ports, and its types' methods and asserts. Run `ast-grep scan -r <this folder>/facts.yml --report-style short <file.rs>` from the repository root. It feeds the hand-written L1 and L2 rows of a silver design (`CURRENT/HAND`).
- `design-drafter draw-from-code` reads silver's L0 with `ast-grep` (`CURRENT/SILVER`).

## Modes

| Mode | When | Does |
| --- | --- | --- |
| [current.md](current.md) | the user wants to understand what exists today | runs `design-drafter draw-from-code`, words the notes, shows the current design with nothing proposed |
| [show.md](../design-shared/show.md) | a current design or a change has sources to show | renders, looks, has a newcomer read it, replies |

"How does it work", "current design", "what exists today" and "draw what exists" mean this skill. "Show a proposal", "move", "rename", "add", "drop", "what if" and "implement" mean design-diff.

## Where agents remain

| Agent | Count | For | Gets | Returns |
| --- | --- | --- | --- | --- |
| Agent | 1 | the notes, the folds, one look at each changed PNG, the reply | — | — |
| Reader | 1 per build that changes what a reader sees | the newcomer read ([show.md](../design-shared/show.md)) | `brief` | `answers` |
| Drawing agents | 0 | `design-drafter build` draws | — | — |

## Maintaining this skill

- Every rule in [rules.md](../design-shared/rules.md) has an ID and an owner tag: R (renderer), C (`design-drafter check`) or L (your judgment).
- A new visual rule changes the renderer in `design-shared/drafterlib/`, then gets its line in [rules.md](../design-shared/rules.md). A new mechanical check goes into `drafterlib/check.py`. A new inventory field or spec key goes into [inventory.md](inventory.md) and `drafterlib/design.py`.
- [example/](../design-shared/example/bprime.v4.md) is built from its specs with `design-drafter build example/bprime`. Replace the specs only with a design the user approved.
- [example/pqreplay/](../design-shared/example/pqreplay/pqreplay.v3.md) shows the shapes bprime lacks: a system view with no band tile, a file input, a tcache write. The user has not reviewed it yet.
- `design-drafter check` must fail when a role or a cargo is removed from an example, and when a purpose is removed from the self-design's specs. Try it after changing a check.
- [example/dvskill/](../design-shared/example/dvskill/dvskill.v1.md) is this skill and design-diff drawn by `design-drafter draw-from-code ../design-current example/dvskill/dvskill --with ../design-diff --with .`, run in `design-shared`. Rerun it after changing `drafterlib/`, a mode file such as [show.md](../design-shared/show.md), or a `SKILL.md` table of either skill, the Flow tables included; a `STALE` line names the wording to redo.

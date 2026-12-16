# Current

Draw what exists, from facts a tool reads out of the code. A current design has no goals, no decisions and nothing orange. A change is a diff: draw it with [design-diff](../design-diff/SKILL.md), starting from the current design's inventory.

The drawing stays with the hand-tuned kinds (`system` lanes, `focus` grids). `design-drafter draw-from-code` only cuts the facts into views those kinds can hold (`CURRENT/CUT`). What a view cannot hold is folded and named, never dropped (`CURRENT/FOLD`).

The reader may know nothing of the system, and reads the pictures first. So the doc explains itself where the reader looks: one concrete sentence under each section's title, a role in each box, and a line under the picture only for a box that opens deeper.

Two steps form a loop. Draw reads the code and the notes, and lists every gap in the notes. Word fills the gaps, and Draw runs again.
`design-drafter draw-from-code` prints the state on its `state:` line:

| State | On disk | Next |
| --- | --- | --- |
| `Gaps N` | facts and pictures; N notes entries are empty, stale, unknown or failing | Word |
| `Worded` | no gap; no newcomer read recorded | [show.md](../design-shared/show.md) |
| `Drawn` | a fresh read receipt | nothing, until someone edits the code |

1. **Draw.** Run `design-drafter draw-from-code <folder> <design>`, adding `--with <folder>` for each other skill folder of the same system. It draws every view from the code and the notes, and prints each gap with its format.
   - It reads skill folders: their agents and files from the `SKILL.md` tables, their modes and numbered steps, the commands each step runs, and the program's modules and imports.
   - It also reads a silver checkout's L0: its tiles, spine queues and tcaches, and the edges between them (`CURRENT/SILVER`).
   - A gap is a `MISSING`, `STALE`, `ORPHAN`, `UNKNOWN SECTION` or `FAIL` line. Each names its key, its rule and the fix (`GUARD/FORMAT`).
   - A `FOLD` line is no gap. It names a relation a view could not hold (`CURRENT/FOLD`).
   - **Gate:** `design-drafter draw-from-code` refuses a folder it cannot read (`CURRENT/EXTRACTOR`). It exits 1 while a gap is left.
   - On `state: Gaps N`, go to step 2.
   - On `state: Worded`, no gap is left. Then run [show.md](../design-shared/show.md). In its reply, say what was extracted, what the notes added, and what the inventory's `Not drawn` section holds.
2. **Word.** Fill each gap in `<design>.notes.yaml`, in the format of its key (`CURRENT/NOTES`). Write for a newcomer: plain words, and no word the doc does not define.

   | Key | Format | Rule |
   | --- | --- | --- |
   | `overview` | two to five sentences: what the system is for, and its main parts | `DOC/OVERVIEW` |
   | `terms.<word>` | one sentence | `TEXT/TERMS` |
   | `roles.<id>.text` | what the box adds, verb first, at most six words | `SHAPE/ROLE` |
   | `roles.<id>.purpose` | what the box is for, one sentence of at most 20 words | — |
   | `roles.<id>.closed` | why the box opens no deeper view: a label, then one sentence | `DOC/CLOSED` |
   | `cargo.<id>.text` | what is sent, at most three words | `LINK/CARRIES` |
   | `cargo.reply:<channel id>` | what the caller of a command gets back, at most three words | `LINK/CARRIES` |
   | `cargo.channel:<event>` | the event, naming who acts, such as "user agrees" | — |
   | `cargo.back:<step id>` | who sends work back, at most four words | `FLOW/LOOP` |
   | `cargo.write:<step id>` | the files a step writes, when it writes several | `LINK/CARRIES` |
   | `cargo.fail:<step id>`, `cargo.pass:<step id>` | a program's verdict on the step, at most three words | `GUARD/RETRY` |
   | `shows.<view>` | at most two sentences | `CURRENT/LINES` |
   | `names.<group>` | the name of a group of files | — |
   | every sentence | at most 25 words | `TEXT/SENTENCE` |

   - `terms`: the few words of the system a reader cannot avoid. First try to define a word where it first appears, in a role, a cargo or a `shows` line. The terms left go into a collapsed section at the end of the doc.
   - `roles.text` is drawn in the box. Never name who does the work: the stub says who. Deny a side effect a reader could assume, such as "changes none". Write the `purpose` first, then cut it down to the role.
   - `purpose` names why the box exists, not how it works. The doc shows it under the picture when a deeper view opens the box; the inventory keeps it.
   - `closed` is for a component or part that opens no deeper view, such as "No deeper picture yet. Planned, see `design-shared/TODO.md`." Boxes with the same reason share it.
   - `cargo` says what is sent, never what comes back. A command sends nothing worth a word: its chip is the request.
   - `reply:` says what the caller gets back: "pictures, gaps", never the work inside, "read code, draw". A hand-off's reply is the cargo of its answer channel.
   - A `back` label names who causes the way back, in the active voice, such as "user sends one back". A cause outside the system says so, such as "others edit the code".
   - `shows`: the first sentence opens with what someone gets, and why they can rely on it. The second says who or what starts each way back, and what is never touched. Never open with a box name or retell the boxes; name a box exactly, and only when it repeats.
   - `names` keys a group of files as `group:<writers>><readers>`. Give two groups of one writer the same name to make them one box, and word its role and purpose under `roles` as `box:<name>`. `own:<component>` words the row of the files only that component uses, and `in:<store>` the row of an input store nothing in the system writes.
   - At L0, word each role as the box's one responsibility, naming what only that box does. Word the system's role under the key `system`.
   - At L0, mark at most two components `apart: true`, when their purpose gives a reason the role lacks. The box that opens always has its line.
   - A `STALE` entry: reword it, and add `--accept` when step 1 runs again.
   - An `ORPHAN` or `UNKNOWN SECTION` entry: fix the mistyped key, or delete the entry (`NOTES/KEY`).
   - A width refusal in a `FOLD` or `FAIL` line is fixed by shorter wording. A structure refusal stays folded: the inventory's `Not drawn` section lists it.
   - A `DOC/BUDGET` finding means the doc's text is over its word budget. Shorten the overview or a purpose, or drop a term.
   - **Gate:** `design-drafter draw-from-code` in step 1 finds no gap (`GUARD/RETRY`).
   - Then repeat step 1.

**Silver.** `design-drafter draw-from-code <silver> <design>` writes the facts and the L0 inventory, every row `existing` with its `file:line` (`CURRENT/SILVER`).
It draws no view yet and exits 0. Each `UNRESOLVED` line names a call site it could not tie to a tile or a spine queue; read that code.
Then write the rest by hand, in the current-design format (`CURRENT/HAND`): the `Role` and `Purpose` cells, each `Carries`, and the specs with `shows` lines.
L1 and deeper rows come from `ast-grep scan -r <this folder>/facts.yml --report-style short <file.rs>`, run from the repository root.
It prints one fact per line with `file:line`: a tile's fields and ports, and each type's methods and asserts. Keep the rows of the tile or type you draw.
`<design>.doc.yaml` has `current:` in place of `goals`, with an `overview` and the `terms`. Its `source` reads `L0 extracted at <commit>, the rest hand-written`. Each view's `lines` take `parts` rows, one per box.
Cut L0 by the session test: a box runs alone, owns alone, and talks only through named channels. Then `design-drafter build <design>`, and [show.md](../design-shared/show.md).

The skills draw their own current design: `design-drafter draw-from-code ../design-current example/dvskill/dvskill --with ../design-diff --with .`, run in `design-shared`. That `example/dvskill/` folder is the baseline a change to either skill is drawn against.

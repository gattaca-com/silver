# Current

Draw what exists, from facts a tool reads out of the code. A current design has no goals, no decisions and nothing orange. A change is a diff: draw it with [design-diff](../design-diff/SKILL.md), starting from the current design's inventory.

The drawing stays with the hand-tuned kinds (`system` lanes, `focus` grids). `dv current` only cuts the facts into views those kinds can hold (`CURRENT/CUT`). What a view cannot hold is folded and named, never dropped (`CURRENT/FOLD`).

The reader may know nothing of the system, and reads the pictures first. So the doc explains itself where the reader looks: one concrete sentence under each section's title, a role in each box, and a line under the picture only for a box that opens deeper.

1. **Extract.** Run `dv current <folder> <design>`, adding `--with <folder>` for each other skill folder of the same system. Today it reads skill folders: their agents and files from the `SKILL.md` tables, their modes and numbered steps, the commands each step runs, and the program's modules and imports. It writes `<design>.facts.yaml` and the views, then builds and checks them.
   - **Gate:** `dv current` refuses a folder it cannot read (`CURRENT/EXTRACTOR`).
2. **Word.** Fill every `MISSING` entry in `<design>.notes.yaml` (`CURRENT/NOTES`). Write for a newcomer: plain words, and no word the doc does not define.
   - `overview`: what the system is for and its main parts, in two to five sentences (`DOC/OVERVIEW`);
   - `terms`: the few words of the system a reader cannot avoid, each defined in one sentence (`TEXT/TERMS`). First try to define a word where it first appears, in a role, a cargo or a `shows` line; the terms left go into a collapsed section at the end of the doc;
   - `roles`, per box, two fields:
     - `text`: what the box does, verb first, at most six plain words; it is drawn in the box (`SHAPE/ROLE`);
     - `purpose`: what the box is for, in one sentence of at most 20 words; the doc shows it under the picture when a deeper view opens the box, and the inventory keeps it (`DOC/PARTS`). Name why it exists, not how it works;
     - `closed`: for a component that opens no deeper view, a short label, then one sentence of why, such as "No deeper picture yet. Planned, see `design-current/TODO.md`."; the label leads its line, and boxes with the same reason share it (`DOC/CLOSED`);
   - `cargo`: what a command or hand-off carries, at most three words. Also, keyed by what they label:
     - `channel:<event>`: an event's words, such as "user agrees", drawn on the hand-overs it causes (`FLOW/HANDOVER`);
     - `back:<step id>`: when a step's "repeat step N" fires, such as "after a fix", drawn on its way back (`FLOW/LOOP`);
     - `write:<step id>`: the files a step writes, when it writes several, such as "doc, view specs";
   - `shows`: per view, at most two sentences: what comes out of this level, and when each loop fires. Use the box names exactly, and name a box only for what it produces or when it repeats (`CURRENT/LINES`);
   - `names`: the name of each store group, keyed `group:<writers>><readers>`; give two groups of one writer the same name to make them one box, and word its role and purpose under `roles` as `box:<name>`. `own:<component>` words the row of the files only that component uses, and `in:<store>` the row of an input store nothing in the system writes (`SYSTEM/BOUNDARY`);
   - at L0, word each role as the box's one responsibility, naming what only that box does. Word the system's role under the key `system`;
   - at L0, mark at most two components `apart: true`, when their purpose gives a reason the role lacks. The box that opens always has its line (`DOC/PARTS`);
   - A `STALE` entry means its code changed since it was worded. Reword it, then run `dv current` again with `--accept`.
   - Each `FOLD` line names a relation a view refused, and the rule (`CURRENT/FOLD`). A width refusal is fixed by shorter wording in the notes. A structure refusal stays folded: the inventory's `Not drawn` section lists it.
   - A `DOC/BUDGET` finding means the doc's text is over its word budget. Shorten the overview or a purpose, or drop a term.
   - **Gate:** `dv current` exits 0 once no entry is `MISSING` and every check passes.
   - Then run [show.md](show.md). In the reply, say what was extracted, what the notes added, and what the inventory's `Not drawn` section holds.

**Silver, until its extractor exists.** `dv current` refuses a folder with no `SKILL.md` (`CURRENT/EXTRACTOR`). Draw a silver current design by hand, in the current-design format (`CURRENT/HAND`):
run [facts.sh](facts.sh), write the inventory with every row `existing` and its `file:line`, and write the specs with `shows` lines.
`<design>.doc.yaml` has `current:` in place of `goals`, with an `overview` and the `terms`. Its `source` reads `hand-written from facts.sh at <commit>`. Each view's `lines` take `parts` rows, one per box.
The readers of each tcache are written by hand there, as a skill's `Read by` column states them. Cut L0 by `SYSTEM/BOX` and `SYSTEM/BOUNDARY`. Then `dv build <design>`, and [show.md](show.md).

The skills draw their own current design: `dv current . self/dvskill --with ../design-diff`, run in this folder. Its `self/` folder is the baseline a change to either skill is drawn against.

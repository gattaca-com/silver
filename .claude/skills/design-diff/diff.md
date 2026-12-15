# Diff

Draw a change to a design, or change one already drawn. The design file ([inventory.md](inventory.md)) is the design; design-drafter builds the pictures, the doc and the inventory from it.
Run it when the user asks to see the design, says it is agreed, or wants a drawn design changed (`FLOW/DISCUSS`). Before that, answer in conversation and write nothing.
Start at **Baseline** when the design's folder is empty, and at **Change** when it holds a design.

1. **Baseline.** Record what exists, as a current design in the design's folder ([SKILL.md](SKILL.md)) with the prefix `base`.
   - For a skill folder: run `design-drafter draw-from-code <folder> <folder of the design>/base`. When a current design of the same code exists, copy its notes file to `base.notes.yaml` first, so its wording is kept.
   - For silver: run `design-drafter draw-from-code <repo> <folder of the design>/base` first. It writes L0: tiles, spine queues, tcaches and their edges, with `file:line`.
     For deeper levels, run the rules in [facts.yml](../design-current/facts.yml) from the repository root: `ast-grep scan -r <design-current folder>/facts.yml --report-style short <file.rs>`. Read code for what they can't see.
     Record those facts in the inventory's `Facts` section, and say so in its `source` (`CURRENT/HAND`).
   - **Gate:** `design-drafter draw-from-code` exits 0 once no gap is left. A hand-written baseline has no gate.
2. **Change.** Write the change once, in the design file `<design>.design.yaml` ([inventory.md](inventory.md)). It is the only file you edit; design-drafter writes every other source from it.
   - For a skill design, run `design-drafter template <design>` the first time. It writes the empty file and lists the owner paths and kinds the delta may use.
   - Fill the delta first. A part with a system kind goes under `system`; any other part under its owner's path, such as `Agent/implement`, at any depth (`DESIGN/KIND`, `DESIGN/OWNER`).
     A part lives once, and a link once, at its deepest ends. Never repeat a link a deeper one lifts to (`DESIGN/ONCE`). A `change` entry names only the fields it changes (`DESIGN/PRECISE`).
   - Then write each Problem: its goals, problem, decision, the changes it pays for, and its `cost` (`net`, `counted_from`, `cheaper`).
     Every added, changed or removed item is claimed by a Problem (`DESIGN/CLAIM`). Two Problems that claim one item each say what they change there, as `{id, what}` (`DESIGN/SHARE`). Each goal has a Problem (`DESIGN/GOAL`).
   - Then fill each word the build lists as `MISSING`, in its format. A role is verb first, at most six plain words (`SHAPE/ROLE`); a cargo at most three (`LINK/CARRIES`).
     A call's reply is its link's `answer`. A new link between two components carries its exact `signature`.
   - The first time, the delta comes from the conversation. Later, restate the user's request as edits. If it can be read two ways, ask which. A gap or a contradiction is a question for the user.
   - Apply a rename with `design-drafter rename OLD NEW <design> --dry-run`: read the counts, then run it without `--dry-run`. Never rename by hand.
   - Update every part the edits touch: the far side of each changed link, every consumer of a changed event, and the goals when the change touches what the design is for.
     Add a variant rather than change what an existing event means.
   - Only the user changes a Problem's `net`. A PR's size is the sum of its Problems' nets.
   - An accepted call from a review is one such edit: add its delta, and move its entry from `<design>.decisions.yaml` to `decisions`.
   - For silver, until its cut exists, write the inventory `<design>.design.md` and the view specs by hand, from `base.design.md`, as [inventory.md](inventory.md) says.
3. **Judge.** On a change only, judge the edited parts against `/design-review`'s [rules.md](../design-review/rules.md) (`STATE`, `FIELDS`, `PARAMS`, `ISOLATION`, `COMPACT`, `INVARIANT`, `PERF`), and against code facts. For every wait, ask what happens when its release event comes before the waiter parks: it must be remembered and checked at park, or the waiter hangs. Report a broken rule as a finding with its ID and a fix; never apply the fix silently. A change the code can't support, or one that reopens an earlier decision, goes back to the user before anything is drawn (`FLOW/JUDGE`).
4. **Cut.** Run `design-drafter build <design>`. You write nothing: it merges the design file over `base.facts.yaml` and `base.notes.yaml`, and draws from the result.
   - Each Problem sits at its home, the lowest owner of all its changes. A view is drawn for each home, and L0 for a new link between two components.
   - A box with a change inside gets an orange outline, "changed inside". A view above a Problem's home names it under "From below".
   - A crowded picture is drawn anyway and says "not drawn: N"; the inventory lists what it left out. A fit warning never asks you to change the design.
   - It refuses a design file that breaks a `DESIGN/*` rule, and lists each empty word as `MISSING`. Fix the design file, then build again.
   - For silver, write `<design>.doc.yaml` and one `<design>.<view>.view.yaml` per view, starting from the matching spec in [example/](../design-current/example/bprime.v4.md): `system` from [bprime.L0.view.yaml](../design-current/example/bprime.L0.view.yaml), wait chains from [bprime.L1-BS.view.yaml](../design-current/example/bprime.L1-BS.view.yaml), a grid from [bprime.L1-DC.view.yaml](../design-current/example/bprime.L1-DC.view.yaml), a `type` from [bprime.L2.view.yaml](../design-current/example/bprime.L2.view.yaml).
     Start at the highest level the change reaches, and never add a view only for context.
   - Goals follow `TEXT/PLAIN` (`GOAL/FLOW`). A goal's problem opens with what the reviewer saw, cited as `source`, verbatim in quotes or as an issue ID (`GOAL/WHY`).
     Its decision ends on a number or an effect someone can observe (`GOAL/GAIN`). Each goal names an outcome no other goal names (`GOAL/DISTINCT`).
   - Say any jargon beyond spec and silver terms in plain words where it first appears (`GOAL/FIRST_USE`). Never add an explanation section or a glossary (`DOC/PR`).
   - **Gate:** `design-drafter build` refuses a design file that breaks a `DESIGN/*` rule.
5. **Version.** On a change only, keep earlier docs intact: a changed design gets a new doc that names what it removed (`DOC/VERSION`, `DESIGN/BUMP`).
   - `design-drafter build` compares the parts and links with those the reader last read, and prints each one removed since. A changed graph needs `design-drafter bump <design>`.
   - The bump copies the sources to `<design>-history/v<N>/` and adds a `versions` entry. Write its `why`. The next build writes `<design>.v<N+1>.md`.
   - A rename, a wording or a layout fix changes no part or link: no bump. The build rewrites the current doc in place.
   - An unchanged view's SVG is linked from the earlier version, not copied (`DOC/REUSE`). The revision gets no new colour (`BUDGET/COLOUR`).
   - **Gate:** `design-drafter build` fails a design that differs from the one last read without a bump, and a `versions` entry with no `why`.
   - Then run [show.md](../design-current/show.md).

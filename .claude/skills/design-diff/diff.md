# Diff

Draw a change to a design, or change one already drawn. The inventory ([inventory.md](inventory.md)) is the design; the pictures are built from it and from the view specs.
Run it when the user asks to see the design, says it is agreed, or wants a drawn design changed (`FLOW/DISCUSS`). Before that, answer in conversation and write nothing.
Start at **Baseline** when the design's folder is empty, and at **Change** when it holds a design.

1. **Baseline.** Record what exists, as a current design in the design's folder ([SKILL.md](SKILL.md)) with the prefix `base`.
   - For a skill folder: run `design-drafter draw-from-code <folder> <folder of the design>/base`. When a current design of the same code exists, copy its notes file to `base.notes.yaml` first, so its wording is kept.
   - For silver: run `design-drafter draw-from-code <repo> <folder of the design>/base` first. It writes L0: tiles, spine queues, tcaches and their edges, with `file:line`.
     For deeper levels, run the rules in [facts.yml](../design-current/facts.yml) from the repository root: `ast-grep scan -r <design-current folder>/facts.yml --report-style short <file.rs>`. Read code for what they can't see.
     Record those facts in the inventory's `Facts` section, and say so in its `source` (`CURRENT/HAND`).
   - Start the inventory from `base.design.md`: drop its generated header, then add `PRs`, `Decisions` and `Open questions`.
   - **Gate:** `design-drafter draw-from-code` exits 0 once no gap is left. A hand-written baseline has no gate.
2. **Change.** Write the change as edits to the inventory, `<design>.design.md`: add, remove, rename or move a part; change an interface; add a state or an event.
   - The first time, the edits come from the conversation. List every part the change touches as a `proposed` or `removed` row: PRs, new or changed types, states, events and rings.
   - Later, restate the user's request as edits. If it can be read two ways, ask which. A gap or a contradiction is a question for the user, not something to fill in.
   - Apply a rename with `design-drafter rename OLD NEW <design> --dry-run`: read the counts, then run it without `--dry-run`. Never rename by hand.
   - Give every part that will be a box its `Role`: what it does, verb first, at most six plain words (`SHAPE/ROLE`). Read the code for it; do not paraphrase the name.
   - Give every queue row its `Carries`: what is sent, in at most three plain words (`LINK/CARRIES`).
     A response queue rides its request's line: write what it returns as `back` on the edge, or `answer` on the stub (`LINK/PAIR`).
   - Update every part the edits touch, so no part is left half-changed:
     - the ports, messages and tcache readers on the far side of each changed interface;
     - every consumer of a changed event (the Interfaces table lists them); add a variant rather than change what an existing one means;
     - the `Role` of each part whose job changed, and the `Carries` of each queue whose cargo changed;
     - the goals in `<design>.doc.yaml`, when the change touches what the design is for;
     - the PR that owns each changed part.
   - Price the change in the inventory's `Cost` section, one row per mechanism ([inventory.md](inventory.md), `COST/ROW`).
     - Count comparable code for each row and cite it. A moved part costs 0; its crossings are priced (`COST/BOUNDARY`).
     - Give each row its cheapest alternative that still serves the goal, with its price (`COST/CHEAPER`).
     - Write each `PRs` unit's `Size` cell as `net +N`, the sum of its rows. Only the user changes a `Net` or a `Size`.
   - An accepted call from a review is one such edit: add its rows, and move its entry from `<design>.decisions.yaml` to `Decisions`.
3. **Judge.** On a change only, judge the edited parts against `/design-review`'s [rules.md](../design-review/rules.md) (`STATE`, `FIELDS`, `PARAMS`, `ISOLATION`, `COMPACT`, `INVARIANT`, `PERF`), and against code facts. For every wait, ask what happens when its release event comes before the waiter parks: it must be remembered and checked at park, or the waiter hangs. Report a broken rule as a finding with its ID and a fix; never apply the fix silently. A change the code can't support, or one that reopens an earlier decision, goes back to the user before anything is drawn (`FLOW/JUDGE`).
4. **Cut.** Pick the views, then write the specs.
   - Run `design-drafter build <design>` first. Until the doc spec lists views, it prints the scope and stops: the changed parts and interfaces per level, then the top view.
   - Start the doc at the view it names (`SCOPE/TOP`). Never add a view only for context (`SCOPE/EMPTY`).
   - When a level above the top is dropped, state its one fact in the first view's lines, such as "no new spine queue or message".
   - A first view below L0 says what it sits in through its caption: ``L1 · `BeaconStateTile` · in system``. That caption is enough context.
   - A later change can move the top level up or down, so it may add or drop a view. For a dropped view, remove it from `<design>.doc.yaml` and from each PR's `Views` cell, and move its one fact into the new first view's lines.
   - Then name the question each view answers, such as "who owns what, and how data moves". Pick the view for each level in scope:
     - a `focus` view when the change sits inside one tile (`BUDGET/FOCUS`);
     - the `system` view when the scope's top is L0;
     - a `type` view for a new shared type;
     - a `focus` view for every tile whose behaviour changes, its waits included (`BUDGET/TWO_VIEWS`).
   - Write `<design>.doc.yaml` and one `<design>.<view>.view.yaml` per view, starting from the matching spec in [example/](../design-current/example/bprime.v4.md):

     | Kind | Start from |
     | --- | --- |
     | `system` | [bprime.L0.view.yaml](../design-current/example/bprime.L0.view.yaml); with no band tile, [pqreplay.L0.view.yaml](../design-current/example/pqreplay/pqreplay.L0.view.yaml) |
     | `focus`, wait chains | [bprime.L1-BS.view.yaml](../design-current/example/bprime.L1-BS.view.yaml) |
     | `focus`, grid | [bprime.L1-DC.view.yaml](../design-current/example/bprime.L1-DC.view.yaml); with a file input or a tcache write, [pqreplay.L1-MOCK.view.yaml](../design-current/example/pqreplay/pqreplay.L1-MOCK.view.yaml) |
     | `type` | [bprime.L2.view.yaml](../design-current/example/bprime.L2.view.yaml) |

   - When a current design exists, start each view from the current design's spec of that view. L0 is the exception: a diff draws the `system` lanes view (`CURRENT/CUT`). Replace its `shows` line with the pairs and Expected. Keep its `parts` rows where the purposes still hold, and add a row for each proposed box (`DOC/PARTS`).
   - In `<design>.doc.yaml` write the goals, each a `problem` and a `decision`, following `TEXT/PLAIN` (`GOAL/FLOW`).
     The Problem opens with what the reviewer saw, one complaint per goal, in their words when they gave them (`GOAL/WHY`). Cite it as `source`, verbatim in quotes or as an issue ID.
     How the code produces it goes to a layer's Problem line. The Decision ends on a number or an effect someone can observe (`GOAL/GAIN`).
   - Each goal names an outcome no other goal names (`GOAL/DISTINCT`). Rejected options and "nothing new was added" are not goals: they go to the inventory's `Decisions` or a layer's lines.
   - Spec terms and silver's basic terms need no definition. Say any other jargon in plain words where it first appears, or replace it (`GOAL/FIRST_USE`). Never add an explanation section or a glossary (`DOC/PR`).
   - Every goal needs a view whose Expected line names it. A goal with no view means a view is missing.
   - Every fact of a view goes to one place: the `picture`, the three `lines`, or the inventory only.
   - A part with an `Id` must appear in a view (`INV/HOME`). A part kept on record only has the Id `—`.
   - Keep about 12 boxes per view. Do not set `status` where the inventory can answer.
   - Write notes and labels sparingly (`TEXT/EARN`). Roles and cargo are not optional; notes are.
   - **Gate:** `design-drafter build` fails a doc that starts above the top level, and a view that holds no change (`SCOPE/TOP`, `SCOPE/EMPTY`).
5. **Version.** On a change only, decide whether it alters what the design does (`DOC/VERSION`).
   - It does: run `design-drafter bump <design>`. It copies the sources to `<design>-history/v<N>/` and adds a `Versions` row stub. Fill the row: what changed, and why. The next build writes `<design>.v<N+1>.md`.
   - It does not (a rename, a wording, a layout fix): no bump. The build rewrites the current doc in place.
   - An unchanged view's SVG is linked from the earlier version, not copied (`DOC/REUSE`). The revision is recorded only in the inventory; it gets no new colour (`BUDGET/COLOUR`).
   - **Gate:** `design-drafter build` fails a version that changes nothing, and a `Versions` row left as a stub.
   - On a change that touches a `Cost` row, the reply gives the Cost table after the reader's result: each row, the sum per goal, the total.
   - Then run [show.md](../design-current/show.md).

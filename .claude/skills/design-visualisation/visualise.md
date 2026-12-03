# Visualise

Draw the design recorded in its inventory ([inventory.md](inventory.md)). This mode draws; it never changes the design.

1. **Inventory.** Write or update `<design>.design.md` in the session scratchpad, from the conversation. List every part: PRs, new or changed types, states, events and rings. A gap or a contradiction is a question for the user, not something to fill in.
   - Give every part that will be a box its `Role`: what it does, verb first, at most six plain words (`SHAPE/ROLE`). Read the code for it; do not paraphrase the name.
   - Give every queue row its `Carries`: what moves, in at most three plain words (`LINK/CARRIES`).
2. **Question.** Name the question each view answers, such as "who owns what, and how data moves". Pick the zoom level that holds the change, then the view:
   - a `focus` view when the change sits inside one tile (`BUDGET/FOCUS`);
   - otherwise the `system` view;
   - a `type` view for a new shared type;
   - a `focus` view for every tile whose behaviour changes, its waits included (`BUDGET/TWO_VIEWS`).
3. **Facts.** Run [facts.sh](facts.sh) from the repository root: `facts.sh system`, `facts.sh tile <tile.rs>` or `facts.sh type <file.rs> <Type>`. It lists tiles, queues with sizes, consumers, producers (approximate), tcaches and owned fields, with `file:line`. Read code for what it can't see. Record the facts in the inventory's `Facts` section.
4. **Cut and write the specs.** Write `<design>.doc.yaml` and one `<design>.<view>.view.yaml` per view, starting from the matching spec in [example/](example/bprime.v4.md):

   | Kind | Start from |
   | --- | --- |
   | `system` | [bprime.L0.view.yaml](example/bprime.L0.view.yaml); with no band tile, [pqreplay.L0.view.yaml](example/pqreplay/pqreplay.L0.view.yaml) |
   | `focus`, wait chains | [bprime.L1-BS.view.yaml](example/bprime.L1-BS.view.yaml) |
   | `focus`, grid | [bprime.L1-DC.view.yaml](example/bprime.L1-DC.view.yaml); with a file input or a tcache write, [pqreplay.L1-MOCK.view.yaml](example/pqreplay/pqreplay.L1-MOCK.view.yaml) |
   | `type` | [bprime.L2.view.yaml](example/bprime.L2.view.yaml) |

   - In `<design>.doc.yaml` write the goals. A goal starts from what cannot be done today and what that costs, in the user's words when they gave them (`GOAL/WHY`). It ends on a number or an effect someone can observe (`GOAL/GAIN`). The mechanism goes to the layer's Problem line.
   - Spec terms and silver's basic terms need no definition. Say any other jargon in plain words where it first appears, or replace it (`GOAL/FIRST_USE`). Never add an explanation section or a glossary (`DOC/PR`).
   - Every goal needs a view whose Expected line names it. A goal with no view means a view is missing.
   - Every fact of a view goes to one place: the `picture`, the three `lines`, or the inventory only.
   - A part with an `Id` must appear in a view (`INV/HOME`). A part kept on record only has the Id `—`.
   - Keep about 12 boxes per view. Do not set `status` where the inventory can answer.
   - Write notes and labels sparingly (`TEXT/EARN`). Roles and cargo are not optional; notes are.
5. **Build.** Run `dv build <design>`.
   - A refusal names a rule and the fix: change the spec, not the tool. A role or a cargo that does not fit is shortened, never dropped.
   - `dv build` must exit 0. Then do what the tool cannot (`READ/CHECK`):
     - compare each printed `trace:` with the inventory's `Lifecycle` or `Interfaces`;
     - delete test for each note and label (`TEXT/EARN`), and echo test by meaning (`TEXT/NO_ECHO`);
     - look once at each changed view in `<design>-png/`: `light`, `dark` and `430`. Without Chrome, use `html_preview` in both appearances and at `width: 430`.
   - For the delete test, `dv render <view.yaml> --skeleton` draws a view without roles, cargo, notes, labels and far ends.
6. **Newcomer read** (`READ/NEWCOMER`), whenever `dv check` prints `READER NOT RUN`. Start one fresh reader agent per doc with this brief, and give it no other context:

   > You are a consensus engineer who knows the Ethereum specs and silver's basic vocabulary (tiles, tcaches, spine queues), but not this design. Do not be charitable: if something is unclear, say so. Read `<absolute path of <design>.v<N>.md>` with the Read tool. Look at its pictures with `html_preview`, as inline HTML holding one `<img src="<absolute path>">` per file, with no `file://` prefix: `<absolute paths of the SVGs, in doc order>`. Load the tool with ToolSearch, query `select:mcp__t3-code__html_preview`. Read no other file, and not the SVG source. 
   > 1. What is this for, in one sentence?
   > 2. Per picture, what does every box do?
   > 3. Per picture, what moves along every arrow or queue?
   > 4. Per goal: what cannot be done today, what it costs, what the design does, what someone gets.
   > 5. What happens to one item from arrival to done, per picture that follows one?
   > 6. What is proposed and what exists? How did you tell?
   > 7. Every word, name or symbol the doc did not explain.
   > 8. Every place where you guessed, per picture.
   > 9. Anything that looked wrong or contradictory, or that slowed you down.

   Compare the answer with the inventory:
   - a wrong statement means fix the spec: a role, a cargo, a goal, a line or the structure; fix the renderer when the shape itself misleads;
   - a guess means a role or a cargo is too thin, or a term needs plain words where it first appears; add a note only when no slot fits;
   - a contradiction between two layers is fixed in the lines;
   - a missed fact goes to the picture or the lines if the reader needs it, else it stays in the inventory.

   Target: 0 wrong statements, and at most 2 guesses per view, not counting domain words. Build again, and read again once if a statement was wrong. Then run `dv explained <design>`. Keep both results for the reply.
7. **Show.** The reply's first line is the reader's result: wrong statements and guesses, or that the reader was not run and why. Then a few lines: what is verified, what is proposed, what is left out. Link `<design>.v<N>.md` by its absolute path, so it opens in the T3 side viewer, and give the inventory path.

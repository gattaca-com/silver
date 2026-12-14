# TODO

Deferred work for design-current and design-diff.
Each item: what it is, then why it waits or the signal that it is needed.

## Views and drawing

- **A pipeline view of one `design-drafter` command**, to replace the dropped module views L1-DV and L2-KINDS.
  Wait until a reader asks how `design-drafter` works inside; today's views answer who does what.
- **Module views and their rules back** (`CURRENT/HUB`, `CURRENT/ZOOM`, `CURRENT/CHAIN`).
  Bring them back only if the pipeline view above cannot answer a reader's question about the code.
- **A state view with loops**: Undrawn → Shown → Agreed → Built → Sent.
  The Agreed and Sent states are gone from the Flow table; redraw once the states settle.
- **`FLOW/GATE`: draw a filter where it acts**, in flow order, not where its writer sits.
  Signal: a reader again sees a gate as a passive store at the end of a flow.
- **Feedback edges in focus grids** (`FLOW/FEEDBACK`): a later part that updates an earlier gate.
  `focus.py` draws only right, down and down-across; wait for the next design with such a cycle.
- **A second reader of the way out at L0.**
  Wait for a current design that needs it; today `CURRENT/FOLD` folds it into the Agent.
- **Open the Implementer at L1.** Its steps are no facts today: they live in the text `design-drafter brief` prints.
  It needs a short numbered list in `implement.md` that the extractor reads.
- **Open `design-drafter` at L1.** It has ten commands, over the nine-box span (`LEVEL/SPAN`).
  It needs a rule that groups commands first; the pipeline view above may be that view.
- **Silver's L0: tiles only, or the lanes view.** Decide with the first silver current design (`LEVEL/ADDS`).
- **Retire lanes-only drawing once no skill needs the fallback**: the `back` line, the helper row and the over-the-top write in `system.py`.
  Diffs still draw the lanes, so this waits on the diff L0 too.
- **Lanes in step views**: each called component a lane with a line down, the User the left lane, each call an arrow into its lane.
  It needs well over 150 lines in `steps.py`, and crossing exemptions in `check.py`. Today each command's far end says `→ design-drafter`.
  Still deferred: the `←` line below a call answers what it gives back without lanes.
- **A third stub per step, or a fold line in the picture.** Read → `design-drafter explained` is folded today.
  Signal: a reader asks who records the read.
- **Every skill box at L1 shows its result out.** Today `implement`'s reply to the User is folded.
  The `SKILL` key promises "a request in, a result out", and `current`, `diff` and `implement` draw no result out.
- **A `Not drawn` section for `bprime`**, with its two missing L0 triggers.
  `beacon_events` into Data columns and `data_columns` into Beacon state are not drawn and not listed.
- **Rename the `form: mode` fact and the mode files to skills.**
  The pictures say `SKILL`, while the extractor still reads `## Modes` tables. It renames tables and notes keys in both skill folders, so it is its own change.
- **Calibrate the first-screen words-to-pixels constant.**
  3.3 px per word undercounts; 4.5 px was measured at 16 px. Fix it with the next `LAYOUT/SCREEN` work.
- **Show the pull request and the two-skill split on L0.**
  The overview promises a PR, but no box shows one. Readers could not tell which modes belong to which skill.
- **Reach the L0 reading target**: about 1 minute, 0 wrong statements, at most 2 guesses.
  The last focused read took 3–4 minutes, with 10 wrong-looking statements and 11 guesses.

- **L1 · `design-drafter`: its commands, grouped by job** (draw, check, record a stage), each with what it reads and writes.
  Today `design-drafter` is listed under **Boxes without a deeper picture**. Its module import graph helped no reader.
- **L1 · `Implementer`: read the brief, build, log each open decision, report.**
  Its steps are prose in `implement.md` and in the `design-drafter brief` text; the extractor needs them as numbered steps.
- **A second in-box line for a leaf's purpose.** A step's purpose reaches no reader today.
  Signal: six words cannot hold a step's result.

## Checks and rules

- **Judge `DOC/BUDGET` and `LAYOUT/SCREEN` on a real silver current design.**
  Keep the formulas only if they catch a real problem there.
- **Test `SCOPE/*` on the next real diff.**
  The rules are untested on a design that is not the self-design.
- **Drop `GUARD/NAMED`, `GUARD/BARE`, and the `On disk` and `Guard` columns of the Flow tables.**
  Wait until a run shows nobody reads them.
- **`SYSTEM/APART`, `SYSTEM/SPAN`, `SYSTEM/WHOLE`, `SYSTEM/CLOSED` back.**
  Dropped with the old L0 cut; bring one back if a current design breaks what it guarded.
- **A take-back in `CURRENT/FOLD`**: unfold a part when room frees up.
  Dropped for simplicity; `SYSTEM/FIT` now fails instead of folding silently.
- **The `also` text on L0 parts, and purpose rows for stores.**
  Dropped to keep L0 short; bring back if a reader cannot tell what a store holds.
- **Reader questions 11 to 14, and the show `Read` gate line.**
  Dropped from `show.md`; bring back if the newcomer read misses what they asked.
- **A hand-written design declares its calls.** An `Answers` cell in the Interfaces row of a response, and the `LINK/PAIR` check on it.
  Today only the extractor marks a call. Signal: a hand-written tile view draws a request without its `back`.
- **A system view's key entry for two heads.** Both tile L0 keys are full, so a `back` line has no "asks and gets an answer" entry.
  Signal: a reader misreads the second head; then shorten a `ref` entry to make room.
- **A command's missing reply fails `LINK/CARRIES` as well as `LINK/PAIR`.** The stub audit cannot tell a command from a queue.
  Signal: the double finding misleads the Agent.
- **One wording for the pill in every key.** The cut names only the kinds a view holds, so keys read "request, prompt or reply", "command or prompt" or "command, prompt or request".
  A newcomer reader flagged the three wordings as a contradiction. Candidate: one fixed wording, such as "command, prompt or request".
- **A `repeat` worded per step.** Every gated call reads "until it passes", even where passing means "no gaps left", as at Baseline.
  Today the view's lines say what passes. Candidate: a `repeat:<step>` notes key.
- **A check that a loop label names an actor.**
  Today the reader judges it. Signal: a label without an actor is misread again.
- **One `GAP <rule> <key>` line for each `FAIL` line of `design-drafter draw-from-code`.**
  A `FAIL` line names the view and the box, not the notes key, so the Agent must find the key itself.
  It waits because `check.py` does not know the notes keys. Signal: the Agent edits the wrong key for a `FAIL` line.
- **`design-drafter draw-from-code --accept <id>`**: accept one reworded entry, not every entry.
  `--accept` stamps every stale entry, reworded or not. Signal: an entry is accepted without a reword.
- **`GUARD/FORMAT` as `[C]` across show, diff and implement**, with a named format for findings files.
  Today only `draw-from-code` validates what the Agent writes; Audit's findings files have no reader that validates them.
  The check: the extractor fails a files row that an agent writes and no command validates. Wait until `current` has run on real designs.
- **Test the `SHAPE/ROLE` wording rule on tiles**, with the first silver current design.
  It was tried only on skill steps. A guess for a filter tile: "lets only valid votes through".

## Flow and agents

- **Merge `design-drafter agree` into `design-drafter brief`, and drop the Agreed state from `print_state`.**
  `design-drafter agree` now runs inside Brief; the state line still says "design-drafter agree on a yes".
- **A separate Agree step and an Agreed state.**
  Dropped: the user's "build it" is the agreement. Bring back if users want a yes apart from a build.
- **Automatic fix rounds between agents**: drift or review findings sent straight to the Implementer.
  Deferred by decision; every redo goes through the user. Signal: users redo the same finding every time.
- **Split `diff.md` back into diff and adjust.**
  Do it if real use shows the "first time / later" branches confuse.
- **The report as a file, `<design>.report.yaml`, read by `design-drafter pr`.**
  Signal: a run crosses a session or a compaction, and the checks line is lost.
- **`design-drafter` prints the Reader brief with the right questions.**
  Signal: a wrong question set is sent, or a fourth condition on the questions appears.
- **`design-drafter drift` prints the review brief.**
  Signal: a reviewer asks for a path, or misses the log.
- **An Agent verify pass on findings: keep, drop, ask.**
  Signal: the user sends back a fix that came from a finding, or rejected findings crowd the log.
- **Reviews re-run after fixes.**
  Signal: a bug from a fix round reaches the user.
- **Parallel Implementers, one per `PRs` unit.**
  Signal: a build no longer fits one context. It needs a log per unit, since `D<n>` is by position.

## Tooling

- **Rename `design-drafter build` to `design-drafter draw`**, so the two commands that draw pictures share one verb.
  It touches every mode file, the rules, the state lines and the notes keys, so it is its own change.
- **Stage 2: silver's L0 who-view drawn from the facts, and L1 and L2 facts.**
  L1 reads one tile's fields, queue ports and tcache ports; L2 reads types. They reuse the rules of `facts.yml`, which an agent runs by hand today.
  It waits because `mapgen.py` cuts views for skills only, and the L0 cut for silver is still undecided.
- **Stage 2: a `Path` per L1 part, so drift compares edges below L0.**
  It maps each L1 part to its code, as a reflexion model does. It needs the L1 extractor.
- **Stage 3: a committed edge snapshot in silver, and a `just` recipe that fails on an unlisted tile edge.**
  It works like `just log-check`, and reuses the edge diff of `drafterlib/edges.py`. It edits silver, so it is its own change.
- **Stage 4: the built design stays the standing current design after `Sent`.**
  The as-built work in silver's copy of the skills must land first.
- **A split by entry for a system over the component cap.**
  Wait for the first real system that does not fit one L0.
- **`design-drafter drift --doc`: new arrows coloured, removed parts as ghosts.**
  Today the drift doc colours only differences; wait until a reader misses a removed part.
- **`design-drafter diff <before> <after>` to seed a diff's statuses.**
  Statuses are set by hand today; wait until that costs a real diff time.
- **Redraw the current design of the open `skill-workflow` design under the new cut.**
  Do it when that design is picked up again.
- **Idea: `design-drafter` hands the Agent a template to fill, for current designs and diffs.**
  The template comes from the drafter, so structure is a deterministic rule there, not prose the Agent must follow.
  The Agent fills only the words: roles, cargo, purposes, goals and lines.
  Rules the template enforces can then be dropped from the skill's prose, so the Agent reads fewer rules.
  Signal: the build keeps refusing a doc for structure rules, such as `GOAL/FLOW` after a schema change or `FOCUS/FIT` layouts.
- **Idea: one layered design file per diff, `<design>.design.yaml`, and every picture cut from it.** Extends the template idea above to diffs.
  Root cause it targets: a diff is written twice, in the inventory and in view specs, and every hard gate checks only the picture.
  So the Agent changes the design to pass fit: costplan v2 dropped the Implementer from L0 and invented a link to pass `SYSTEM/FIT`.
  - Keys: `system` (parts with a system kind), `inside: <owner path>` (parts under one owner, any depth), `problems`, `prs`, `decisions`, `open`, `versions`.
  - Kind puts a part at L0; its owner path puts it lower. A stack or crate is a group, never an owner. `DESIGN/KIND` checks the two agree.
  - A Problem lists the parts it `changes` and its `cost`. design-drafter puts it on the lowest owner of all of them, so a change inside one tile adds no L0 Problem.
  - Fit rules warn, never refuse. `agree` refuses a link between components with no signature, or a Problem with no cost.
  - Drawn as the `design-file` design (v2, Shown, not agreed): `~/.claude/projects/-arch-home-alexey-development-silver/designs/design-file/`; the proposal, layer rule and an example file are in its `research/`.
  - Open: today's grid cannot draw its own L0 within 920 px; "changed inside" outlines and "From below" lines do not exist yet; orange marks changed parts as well as new ones.
  Signal: test before building. Write costplan v2 as the design file, merge it into base facts with a throwaway script, and run today's cut.
  Pass if L0 holds Planner and Implementer with no hand edit, and each of the v2 session's fit refusals becomes a warning, a word slot or nothing.

## Correctness misses

Found on the pq-includable diff (2026-12-09). The agreed design and a conforming drift still shipped two bugs, a scope change and test gaps. Only the two reviews after the build caught them.
Each item states the miss; the fix is open. The ideas listed are candidates, not decisions.

- **No step checks the design's timing before the build.** The design and drift check structure only: parts, owners, cargo, names.
  Miss: the head state lagged the wall epoch after a late block (L1), and init set no head (L5). Both were design gaps.
  Candidate: a lifecycle review of the design before Brief, over late blocks, epoch boundaries, init, sync and reorgs.
- **Interface preconditions live in prose.** `ChainCheckpoints::new` required a state in the proposal epoch, in a doc comment only.
  Nobody checked the callers against it. Candidate: a precondition per Interfaces row, written as a `debug_assert!`.
- **A decision's `why` can rest on an unchecked assumption.** D7 claimed a head at every proposal from one call path; `seed_anchor` was another.
  Candidate: a decision names the callers it checked, by `file:line`.
- **The implementer can widen behaviour beyond the goals and log it as a decision.** D8 changed BLS packing, outside the PQ goal.
  The "never stops" rule pushes such changes into the log. Candidate: keep old behaviour outside the goals and log the widening as a proposal.
- **Nothing requires a test per changed Lifecycle step.** Reverting the re-plan on head change, or restoring the gossip filter, failed no test.
  Candidate: each changed Lifecycle line names a test that fails when the step is reverted.

# TODO

Deferred work for design-current and design-diff.
Each item: what it is, then why it waits or the signal that it is needed.

## Views and drawing

- **A pipeline view of one `dv` command**, to replace the dropped module views L1-DV and L2-KINDS.
  Wait until a reader asks how `dv` works inside; today's views answer who does what.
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
- **Open the Implementer at L1.** Its steps are no facts today: they live in the text `dv brief` prints.
  It needs a short numbered list in `implement.md` that the extractor reads.
- **Open `dv` at L1.** It has ten commands, over the nine-box span (`LEVEL/SPAN`).
  It needs a rule that groups commands first; the pipeline view above may be that view.
- **Silver's L0: tiles only, or the lanes view.** Decide with the first silver current design (`LEVEL/ADDS`).
- **L2 entries name the giver mode for a user's request.** L2-IMPLEMENT says "user asks to build ← diff".
  L1 now draws `build` as a request from the User. The L2 cut was kept byte-identical on purpose.
- **Retire lanes-only drawing once no skill needs the fallback**: the `back` line, the helper row and the over-the-top write in `system.py`.
  Diffs still draw the lanes, so this waits on the diff L0 too.
- **Calibrate the first-screen words-to-pixels constant.**
  3.3 px per word undercounts; 4.5 px was measured at 16 px. Fix it with the next `LAYOUT/SCREEN` work.
- **Show the pull request and the two-skill split on L0.**
  The overview promises a PR, but no box shows one. Readers could not tell which modes belong to which skill.
- **Reach the L0 reading target**: about 1 minute, 0 wrong statements, at most 2 guesses.
  The last focused read took 3–4 minutes, with 10 wrong-looking statements and 11 guesses.

- **L1 · `dv`: its commands, grouped by job** (draw, check, record a stage), each with what it reads and writes.
  Today `dv` is listed under **Boxes without a deeper picture**. Its module import graph helped no reader.
- **L1 · `Implementer`: read the brief, build, log each open decision, report.**
  Its steps are prose in `implement.md` and in the `dv brief` text; the extractor needs them as numbered steps.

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

## Flow and agents

- **Merge `dv agree` into `dv brief`, and drop the Agreed state from `print_state`.**
  `dv agree` now runs inside Brief; the state line still says "dv agree on a yes".
- **A separate Agree step and an Agreed state.**
  Dropped: the user's "build it" is the agreement. Bring back if users want a yes apart from a build.
- **Automatic fix rounds between agents**: drift or review findings sent straight to the Implementer.
  Deferred by decision; every redo goes through the user. Signal: users redo the same finding every time.
- **Split `diff.md` back into diff and adjust.**
  Do it if real use shows the "first time / later" branches confuse.
- **The report as a file, `<design>.report.yaml`, read by `dv pr`.**
  Signal: a run crosses a session or a compaction, and the checks line is lost.
- **`dv` prints the Reader brief with the right questions.**
  Signal: a wrong question set is sent, or a fourth condition on the questions appears.
- **`dv drift` prints the review brief.**
  Signal: a reviewer asks for a path, or misses the log.
- **An Agent verify pass on findings: keep, drop, ask.**
  Signal: the user sends back a fix that came from a finding, or rejected findings crowd the log.
- **Reviews re-run after fixes.**
  Signal: a bug from a fix round reaches the user.
- **Parallel Implementers, one per `PRs` unit.**
  Signal: a build no longer fits one context. It needs a log per unit, since `D<n>` is by position.

## Tooling

- **A silver extractor, so `dv current` and `dv drift` run on silver.**
  It replaces `CURRENT/HAND`; it waits until the skill flow settles on skill folders.
- **A split by entry for a system over the component cap.**
  Wait for the first real system that does not fit one L0.
- **`dv drift --doc`: new arrows coloured, removed parts as ghosts.**
  Today the drift doc colours only differences; wait until a reader misses a removed part.
- **`dv diff <before> <after>` to seed a diff's statuses.**
  Statuses are set by hand today; wait until that costs a real diff time.
- **Redraw the current design of the open `skill-workflow` design under the new cut.**
  Do it when that design is picked up again.

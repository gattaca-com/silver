# Diff rules

A diff is drawn by design-current's rules ([rules.md](../design-current/rules.md)), with the same tags: **R** the renderer, **C** `design-drafter check`, **L** you. The rules below add what a diff has and a current design lacks: a scope, goals, layer lines, orange, versions and the pull request.

## SCOPE — the levels a change touches

A reader pays for every view. A level where nothing visible changes is context, and it costs reading time without showing the change.

- **[C] SCOPE/TOP.** A diff doc's first view is the highest level where something visible changes. Visible means a proposed or removed part drawn as a box, an edge or a queue chip, or a proposed or removed `Interfaces` row. `design-drafter build` computes it from the inventory alone and prints it first. It reads the `Level`, `Kind`, `Status` and `Owner` of each `Parts` row, and the `Status` of each `Interfaces` row.
  - At L0 only a `tile`, a `tcache`, a `queue` and an `external` are drawn. A proposed `field` owned by a tile does not count at L0: it belongs to that tile's L1 view.
  - So a system view whose only orange is owned-state rows is out of scope.
  - Each view above the top level is dropped. Its one useful fact, such as "no new spine message", becomes one sentence in the first view's lines.
  - The finding names the fix: drop `<view>`; state 'no system change' in `<next view>`'s lines.
  - A first view below L0 says what it sits in through its caption, such as ``L1 · `BeaconStateTile` · in system`` (`LEVEL/CAPTION`). That caption is enough context.
- **[C] SCOPE/EMPTY.** A diff-doc view holds at least one proposed or removed part or interface of its level. A view is never added only for context. A part belongs to the view its `Level` cell names: `L1 BS` is the view `L1-BS`. Current-design docs are exempt.

## BUDGET — a full design
- **[C] BUDGET/TWO_VIEWS.** A full design has at least two views in one doc. One view is enough only when the scope report lists every change under it (`SCOPE/TOP`). The system view shows structure: tiles, tcaches, queues. A change of behaviour, such as a new event or state, belongs in the L1 `focus` view of the tile that owns it: its wait chains and areas show the behaviour, and its pairs say what changed. A system view alone shows only structural PRs. `design-drafter check` asks for a `focus` view when the inventory has a proposed state or event.
- **[C] BUDGET/FULL_DESIGN.** A design is one markdown doc of layers: a one-line `#` title, the goals (`GOAL/*`), then the views top-down by level, each tagged with the goal it serves. The first view is the top of the scope (`SCOPE/TOP`). It has no PR cards: the PR mapping lives in the inventory. Every part with an `Id` appears in a view (`INV/HOME`). Every goal is named by the Expected line of at least one view.

## GOAL — the goals under the title

A goal is read first, by people who know the least. It says why the work is worth doing, in words a newcomer can follow.

- **[C] GOAL/TITLE.** A goal's title is its direction in one or two words: `speed`, `liveness`, `unification`, `simplicity`, `safety`, `load testing`, `comparison`.
- **[C+L·reader] GOAL/WHY.** A goal's Problem opens with what the reviewer saw: one complaint per goal, in their words when they gave them. How the code produces it, meaning which state, queue or type, goes to a layer's Problem line (`LEVEL/DECISION`). The goal may cite the complaint as `source`: the complaint verbatim, in quotes, or an issue ID. **[C]** `design-drafter check` fails a goal Problem that names a proposed inventory `Id`, since that is the change, not the complaint. It fails a `source` that holds neither an issue ID, such as `CL-294` or `#557`, nor a quotation.
  - Before: "every PQ vote is XMSS-verified on the beacon-state thread before the aggregator sees it, in batches of up to 1,024. At mainnet vote rates that verification delays votes …"
  - After, as Problem: "Today PQ aggregation is tested only on a devnet, where load is low. Mainnet-size committees of about 1,400 votes are never tried." As Decision: "An end-to-end replay plays recorded votes through the real beacon-state tile on one machine. Any load scenario then runs in minutes."
- **[R+C+L·reader] GOAL/FLOW.** **[R]** The goals render as a table, `Goal | Problem | Decision`, one row per goal, like a layer's pairs. **[L]** Each cell follows `TEXT/PLAIN`: the Problem tells one case, the Decision the change and what someone gets. **[C]** `design-drafter check` counts one to three sentences in a Problem and one or two in a Decision, and fails a `;` outside code spans. A doc spec with a goal's old one-paragraph `text` is refused with this fix.
- **[C+L·user] GOAL/GAIN.** The Decision's last sentence says what someone gets: a number with its unit and what it measures, or an effect a person can observe. Give the before and the after when both exist. Mark estimates. **[C]** `design-drafter check` looks at that sentence only. It passes when the sentence holds a digit, or when the goal is marked `gain: effect`. It fails "little", "faster", "better", "at scale" and their like without a digit. **[L]** Whether a marked effect can really be observed is yours to judge.
- **[C+L·reader] GOAL/DISTINCT.** Each goal names an outcome no other goal names. A goal that only lists rejected options, or the absence of new parts, is dropped. Rejected options go to the inventory's `Decisions`. What a layer does not add goes to that layer's Problem or Decision line. **[C]** `design-drafter check` fails two goals with one title. It also fails a `gain: effect` goal whose Decision ends on only what is not added: "no new", "without a new", "adds no". **[L]** Whether two goals with different titles name one outcome is yours to judge.
  - Dropped: "**simplicity:** … This design adds one field and one small queue type. It needs no new spine message and no new thread."
- **[C+L·reader] GOAL/FIRST_USE.** The reader is expected to know two sets of terms, and these need no definition: spec terms (XMSS, attestation, aggregate, data column, envelope) and repo terms (tile, tcache, spine queue). Any other jargon is said in plain words where it first appears, or replaced: "in steps called merges", not a bare "the merge planner". The doc has no glossary and no "what this is" section (`DOC/PR`). **[C]** `design-drafter check` tests two things in the goals, the layer lines and the `parts` rows. A code name in backticks must be drawn in a picture, or be an inventory `Id` or queue. An acronym outside the expected list (`EL`, `SSZ`, `KZG`, `XMSS`, `RPC`, `HTTP`, `API`, `CPU` and a few more) must carry a gloss in parentheses. **[L]** Plain-word jargon is yours to catch.

## COST — what a decision costs

A reviewer agrees to a size as well as a shape. A size nobody derived is found again in the PR.

- **[L·user] COST/ROW.** Every `proposed` part and interface is paid for by exactly one `Cost` row ([inventory.md](inventory.md)). A row holds one goal, a production net, and the count it comes from. The `Size` of a `PRs` unit is the sum of its rows.
- **[L·user] COST/BOUNDARY.** A part that changes tile or crate lists every read and write it shared with its old owner, with `file:line`. Each crossing is priced by class: a fact message, a mirrored table, or bytes by reference.
- **[L·user] COST/CHEAPER.** Each row names the cheapest option that still serves its goal, with its price and what it gives up. The reply sums the rows per goal.

## LINK — proposed links
- **[R] LINK/PROPOSED.** A proposed link keeps its style and turns orange. A queue that exists is proposed when the design adds its producer or its consumer.

## LEVEL — the layer lines
- **[C+L·reader] LEVEL/DECISION.** Under each heading, write the layer's pairs and one **Expected** line. A pair is one **Problem** (what is wrong at this layer today) and the one **Decision** that answers it (what this layer changes, in the design's terms). Expected says what improves, with a tag naming the goals it serves.
  **[R]** A layer with one decision writes `problem` and `decision` as plain strings, and the doc renders a **Problem** line and a **Decision** line. A layer with two to four writes `pairs`, and the doc renders a two-column table, `Problem | Decision`, one row per pair. The row is the link: a decision never appears apart from its problem.
  **[C]** In `pairs`, a `problem` is one or two sentences and a `decision` one, each within `TEXT/SENTENCE`, with no `;` outside code spans. The pairs of one layer total at most 140 words. `design-drafter check` fails a spec that has both forms or neither, `pairs` with fewer than two or more than four items, and a `decision` repeated word for word in two views. A fifth pair means the view asks two questions (`BUDGET/ONE_QUESTION`): split the view. The single form keeps its limits: each line at most three sentences and 45 words, and a Decision of one sentence.
  **[L]** One pair holds one problem and one change. A sentence that needs `;` or "and also" holds two: write two pairs. Two problems with one cause are one pair, and its Problem names the cause.
  **[L]** The decisions across layers read top to bottom as the design's high-level choices. Never narrate the view, and never repeat a decision from a higher layer. A layer's Problem says the goal's cause in that layer's own terms (its states, queues, types), not the goal's words again: Control's L1 says "a stored envelope or column set stays owed in sync's window until earlier blocks import, so sync fetches its batch again every 2 s". The Decision states the choice; the picture shows the mechanism. A sentence that walks the picture's arrows in order is deleted. Every tile whose behaviour the design changes at this level is named in the Decision with what it now does: a new Control behaviour ("Control asks only for the columns not stored") belongs there, not only in a lower layer or the inventory.

## DOC — the doc as a PR
- **[L·reader] DOC/PR.** The doc can go into a pull request as it is. It explains itself through its goals, layer lines, role lines and cargo. It has no "what this is" paragraph and no glossary: a term that needs one is fixed where it is used (`GOAL/FIRST_USE`). A current-design doc, whose reader may know nothing, has both (`DOC/OVERVIEW`, `TEXT/TERMS`). The zoom lines are the same in both (`DOC/ZOOM`).
- **[R] DOC/REUSE.** A new version links an unchanged view's SVG from the earlier version, rather than copying it.
- **[C+L·user] DOC/VERSION.** Versions count from v1 per design; the inventory's `Versions` table lists them, and the doc's version is the inventory version. `design-drafter bump` starts a version and keeps the earlier sources in `<design>-history/v<N>/`. **[C]** A `Versions` row left as a stub is a finding. **[L]** Only a change to what the design does bumps it: a part, interface, state or behaviour added, removed or changed. A rename, a wording, layout or drawing fix rebuilds the current doc in place, without a new revision, so the user keeps one file open. A rename the user decided goes under the inventory's `Decisions`. Redrawing the same design another way, such as a pipeline as a set of needs, is a drawing change. When unsure, update in place and ask before bumping. An earlier revision's doc is never overwritten.

## FLOW — when a design is written

- **[L·user] FLOW/DISCUSS.** Nothing is written while a design is only discussed. The inventory and the specs are written when the user asks to see the design, or says it is agreed. A question, an option or a "what if" is answered in conversation.
- **[L·user] FLOW/JUDGE.** Before a change is drawn, judge it against `/design-review`'s rules and against code facts. A broken rule is a finding for the user, never a silent fix.
- **[C] FLOW/STATE.** The state of a design is read from its files and its receipts, and `design-drafter build` prints it. `design-drafter agree` refuses an unread doc. `design-drafter brief` and `design-drafter drift` refuse a design that is not agreed, or that changed since. `design-drafter pr` refuses while a finding is unlogged or a call waits in the log.

## IMPL — from design to pull request

- **[R+C+L·reviewer] IMPL/CONTRACT.** The implementer's brief holds `design-drafter brief` output. **[R]** `design-drafter brief` also prints the paths, the log entry format and the report lines. **[L]** Anything it does not list that is `pub`, crosses a tile or adds a spine variant is logged as a decision (`IMPL/DECISIONS`).
- **[C+L·reviewer] IMPL/DECISIONS.** **[L]** The implementer never stops to ask. It makes each call the design left open, and logs every call that affects the design in `<design>.decisions.yaml` ([inventory.md](inventory.md)). A call is a corner case, an unconsidered situation, a new `pub` item, field, variant or file, or a choice between options. **[C]** `design-drafter drift`, with or without `--git`, marks each finding with the decision that covers it, or `UNLOGGED`, and fail on an unlogged one. `design-drafter drift` also fails a decision that names a part or view neither side holds. **[L]** The shape reviewer lists each call the log lacks.
- **[L·user] IMPL/PIECES.** You split the agreed design into pieces, each with one owner type, its files, the interfaces it exposes and consumes, a budget and its tests. The interfaces are frozen in the plan, and only you change them. Inside its files a piece is free.
- **[C+L·user] IMPL/BUDGET.** The pieces of a `Cost` row sum to at most its `Net`. A piece over its budget by more than 25% and 30 lines reports `over`. You stop for the user when the plan, the projection or the drift passes the agreed size. **[C]** `design-drafter drift --git` fails past 15%.
- **[C] IMPL/FROZEN.** `design-drafter agree` records the agreed design. `design-drafter brief` and `design-drafter drift` refuse an inventory whose parts, interfaces, statuses or budgets changed since. **[L]** The user's "build it", given after seeing the doc, is the agreement: Brief runs `design-drafter agree`. Only the user reopens an agreed design; then run `design-drafter agree` again.
- **[C+L·user] IMPL/DRIFT.** `design-drafter drift` compares the agreed inventory with the current design of the built code, by kind, owner and name. With `--git` it compares names: what the diff adds that the inventory never names, a proposed name nowhere in the code, and a removed name still there. On silver it also extracts L0 at both ends of the diff and compares edges between tiles and spine queues or tcaches. `NOT IN DESIGN` marks an added tile, spine queue, tcache or edge that no proposed row names. `REMOVED UNPLANNED`, `NOT BUILT` and `NOT REMOVED` mark edges against the Interfaces rows. **[L]** A `NOT BUILT`, `NOT REMOVED` or `REMOVED UNPLANNED` line is fixed in the code, or logged and shown to the user. A `NOT IN DESIGN` line that no decision covers is removed from the code, or logged. It also lists a step whose built guard differs from the agreed one.
- **[L·user] IMPL/AUDIT.** Two independent reviewers read the diff before the user does: one for shape, one against the Lifecycle. Their findings go to the user with the drift. No agent sends work to another: the user decides what to redo, and a redo starts again at Brief.
- **[L·user] IMPL/SHOW.** The user sees the drift and every decision before the pull request. The counts come first, then each decision by view, with its place, reason and alternative. The user accepts each decision or asks for a redo. You never settle a decision in the inventory yourself.
- **[C+L·user] IMPL/PR.** `design-drafter pr` writes the PR body from the doc, with pictures as attachments of the description. **[L]** Pictures never go into the PR's branch: they are description attachments, or else live on an images-only orphan branch linked by commit sha.

## DRIFT — the built code against the agreed design

- **[R] DRIFT/VIEWS.** A drift doc holds only the built views with a difference or a decision. With neither there is no doc. It needs no newcomer read: its views are the current design's.
- **[R] DRIFT/ORANGE.** In a drift doc orange marks what is built and not agreed, and the legend says so. What is agreed and absent is no box: the view's Drift line names it.
- **[R] DRIFT/DECISIONS.** Each decision sits under the views it touches, as a table row with its reason, alternative and place. A finding in a Drift line names the decision that covers it, or says `unlogged`. A decision that touches no drawn view sits under the first view.

## INV — the inventory

[inventory.md](inventory.md) states `INV/STATUS` and `INV/COVERAGE`. Both are **[C]**.

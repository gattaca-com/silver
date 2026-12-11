# Implement

Turn an agreed design into code, show the user where the code left the design, then send the pull request. The inventory is the agreed design. It does not change while the code is written.
Each agent here replies only to you, and you bring every result to the user. The user decides what to redo.

1. **Brief.** Run `design-drafter agree <design>`, then `design-drafter brief <design>`. The user's "build it", given after seeing the doc, is their agreement (`IMPL/FROZEN`).
   - `design-drafter agree` records the agreed design: its parts, interfaces, statuses and budgets.
   - The output of `design-drafter brief` is the whole brief: the surface, the paths, the log entry format and the report lines (`IMPL/CONTRACT`).
   - It lists the allowed surface: add or widen only what it lists.
   - It tells the implementer never to stop to ask, to log each open call, and to make one commit per piece.
   - For a redo, append a `Fix` list of what the user sent back: `UNLOGGED` lines, findings, or `D<n>`.
   - **Gate:** `design-drafter agree` refuses a doc the newcomer reader has not read. `design-drafter brief` refuses a design that is not agreed, or that changed since (`IMPL/FROZEN`).
2. **Plan.** Write `<design>.plan.yaml` from the brief and the inventory ([inventory.md](inventory.md), `IMPL/PIECES`).
   - A piece is one owner type, its files, what it exposes and consumes, a budget and its tests. The first piece lands the frozen interfaces.
   - The pieces of a `Cost` row sum to at most its `Net`. Under 150 lines in total, or with one row, plan one piece.
   - **Gate:** when a row's pieces exceed its `Net`, write no code. Return to the user with the repriced row and its `Cheaper` (`IMPL/BUDGET`).
3. **Code.** Start one fresh implementer agent per piece, one after another, in `after` order. Each gets the brief, the plan's `interfaces` and its own piece (`IMPL/DECISIONS`).
   - A fresh agent per piece sees one owner and one budget, so it has no reason to grow its neighbours.
   - It edits only its piece's files and never the frozen interfaces. Inside its files it is free: private types, algorithms, layout and tests are its own.
   - The budget is a ceiling, not a target. It never drops a test, a log line or an error path to meet it. It reports `over` instead.
   - It adds one report line: `size: <net> of <budget>`, or `over: <net> of <budget>, <what costs it>, <the cheaper shape>`. Or `blocked: <interface>, <why>, <the signature it needs>`.
   - After each piece run `just clippy`, its tests, and Drift's `--git` command on the piece's commits. Its `size:` net goes into the plan as `actual`.
   - On `over`, project the total: actuals plus the budgets left. Within 15% of the agreed size, go on. Past it, stop and bring the row to the user.
   - On `blocked`, change the interface in the plan and rerun the pieces it touches. A change outside the brief's surface is a logged decision.
   - Log every call that affects the design. A call is a corner case, an unconsidered situation, a new `pub` item, field, variant or file, or a choice between options.
   - Do not edit the inventory while it works, and do not ask the user: every open call waits in the log for Present.
4. **Drift.** Run `design-drafter drift <design> <folder>` on the implemented tree (`IMPL/DRIFT`).
   - For a skill folder: it draws the current design of `<folder>` into `built`, beside the design, with the baseline's wording. It lists parts and interfaces that are not built, not removed, not in the design, or removed unplanned. It draws them in `<design>-drift.v1.md`.
   - For silver: run `design-drafter drift <design> --git <repo> <base>..<head>`. It lists the diff's added `pub` items, `pub` fields, spine variants and files that the inventory never names. It also lists a proposed name that is nowhere in the code, and a removed name that still is.
     It also extracts L0 at both ends of the diff. It lists each edge between a tile and a spine queue or tcache that the Interfaces rows do not cover. Neither check is a review.
   - Each finding carries the decision that covers it, or `UNLOGGED`. A finding that no decision covers is a miss. Both kinds go to the user at Present.
   - A `MISSING` line names a built part with no wording. Word it in `built.notes.yaml`, then run the command again.
   - With `--git` it also prints production and test lines. It fails when production net exceeds the budgets by more than 15%.
   - **Gate:** `design-drafter drift` refuses a design that changed since it was agreed.
5. **Audit.** Start one reviewer agent for shape, and a second, independent reviewer agent for the Lifecycle. Each gets the diff, the inventory and the doc (`IMPL/AUDIT`).
   - The shape reviewer runs `/design-review`. Its brief holds the Drift output and asks for an interface audit: each added item mapped to a design row, and who should own it.
   - It also asks for each call the diff makes that the log lacks (`IMPL/DECISIONS`).
   - The lifecycle reviewer reviews correctness against the Lifecycle: items that wait forever, are lost silently, or are released twice or early.
   - It judges tests by value, not lines. Each new case pins a changed Lifecycle transition or a real bug, and fails when that code is reverted.
   - Each writes a scratchpad findings file in `/design-review`'s finding format, the lifecycle findings numbered `L<n>`. Each replies with the path, the count per severity and the top three.
6. **Present.** Reply to the user before any pull request (`IMPL/SHOW`).
   - The first line is the drift result: the count per kind and the number of decisions, or "no drift, no decisions".
   - Then list each decision, grouped by the view it touches: what was decided, why, the alternative, and its `file:line`.
   - With drift or decisions, link `<design>-drift.v1.md` by its absolute path. It draws them on the views they touch.
   - Then give the `UNLOGGED` lines, the review findings with their file paths, and the checks not run.
   - Give the size per `Cost` row: estimate, actual, and each piece that reported `over` with its cause.
   - Sort each thing the user sends back: (a) the design was silent, so it becomes a decision and a `Cost` row; (b) the same miss as an earlier PR, so it becomes one rule here with its why; (c) taste, so nothing changes.
   - Append one row to `~/.claude/projects/-arch-home-alexey-development-silver/designs/ledger.md`: actual over agreed size, total and worst row; sent back as a / b / c; the decisions logged. Complete it after the PR review.
   - The user accepts each decision, and picks what to redo. An accepted one goes into the agreed design through [diff.md](diff.md), under `Decisions`, and is drawn. Then it leaves the log.
   - A redo is a new brief: start again at Brief, only for what the user sent back.
7. **Send.** On the user's go, run `design-drafter pr <design>` (`IMPL/PR`).
   - It writes `<design>.pr.md` (the doc without its title, each picture an `ATTACH:<view>` placeholder) and `<design>-pr/<design>-<view>.png` at 2x.
   - Host the pictures outside the code branch. Never commit them to the PR's branch.
     - Preferred: attachments of the PR description, dragged into GitHub's editor or uploaded through the browser preview signed in to GitHub.
     - Without browser access: an images-only orphan branch, `<user>/<design>-design-assets`, holding just the SVGs and PNGs. Link each picture by commit sha (`https://github.com/<owner>/<repo>/blob/<sha>/<path>?raw=true`), so the links survive a squash merge and later pushes. Keep the branch until the PR no longer needs the pictures.
   - Run `design-drafter pr <design> L0=<url> L1-BS=<url> …` with the uploaded URLs, then set the description from `<design>.pr.md` (`gh api -X PATCH repos/<owner>/<repo>/pulls/<n> -F body=@<design>.pr.md`).
   - Append one short section: the decisions the user accepted, the gate results, and what was not run.
   - **Gate:** `design-drafter pr` refuses while a finding is unlogged or a call waits in the log (`FLOW/STATE`). Then repeat step 6: the user decides.

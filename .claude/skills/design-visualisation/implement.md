# Implement

Turn an approved design into code and a pull request without drift. The inventory is the contract; the tool checks the diff against it.

1. **Contract.** Run `dv contract <design>` and put its output in the implementer's brief, with the inventory and doc paths (`IMPL/CONTRACT`).
   - The brief says: add or widen only what the contract lists. Anything else that is `pub`, crosses a tile or adds a spine variant is a question to the orchestrator before coding, not a deviation reported after.
   - The orchestrator answers each question in the inventory (adjust mode): a new Parts row, or "no". A design change bumps the version and redraws.
   - One commit per `PRs` unit, each compiling on its own.
2. **Conformance gate.** After the implementer reports, run `dv conform <design> <repo> <base>..<head>` (`IMPL/CONFORM`).
   - Each `NOT IN DESIGN` line is removed from the code, or recorded in the inventory with the reason. Never ship it silently.
   - It also prints production and test lines (inline `#[cfg(test)]` modules count as tests) and fails when production net exceeds the `PRs` table's `net +N` budgets by more than 15%. Write those budgets per unit before briefing. Only the user changes a budget; never raise one to make the gate pass.
   - Tests are judged by value, not lines: each new case must pin a changed Lifecycle transition or a real bug, and fail when that production code is reverted. Audit them before the PR.
   - The name check is not a review: it lists added `pub` items, `pub` fields, spine variants and new files that the inventory never names.
3. **Reviews, before the PR.** Two independent reviewers, each with the diff, the inventory and the doc:
   - `/design-review` for shape and isolation. Its brief includes the `dv conform` output and asks for an interface audit: each added item mapped to a design row, and who should own it.
   - A correctness review against the Lifecycle: items that wait forever, are lost silently, or are released twice or early.
   Apply the verified findings, then run the gate again until it is clean or every line is recorded.
4. **PR body.** Run `dv pr <design>` (`IMPL/PR`).
   - It writes `<design>.pr.md` (the doc without its title, each picture an `ATTACH:<view>` placeholder) and `<design>-pr/<design>-<view>.png` at 2x.
   - Host the pictures outside the code branch. Never commit them to the PR's branch.
     - Preferred: attachments of the PR description, dragged into GitHub's editor or uploaded through the browser preview signed in to GitHub.
     - Without browser access: an images-only orphan branch, `<user>/<design>-design-assets`, holding just the SVGs and PNGs. Link each picture by commit sha (`https://github.com/<owner>/<repo>/blob/<sha>/<path>?raw=true`), so the links survive a squash merge and later pushes. Keep the branch until the PR no longer needs the pictures.
   - Run `dv pr <design> L0=<url> L1-BS=<url> …` with the uploaded URLs, then set the description from `<design>.pr.md` (`gh api -X PATCH repos/<owner>/<repo>/pulls/<n> -F body=@<design>.pr.md`).
   - Append one short section: deviations recorded in step 2, gate results, and what was not run.

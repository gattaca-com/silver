# Adjust

Change a design the user has already seen. The inventory ([inventory.md](inventory.md)) is the design; the pictures are built from it and from the view specs.

1. **Restate.** Write the requested change as edits to the inventory and the specs: add, remove, rename or move a part; change an interface; add a state or an event. If the request can be read two ways, ask which.
2. **Ripple.** List every part the edits touch, and update each one in the inventory, so no part is left half-changed:
   - the ports, messages and tcache readers on the far side of each changed interface;
   - every consumer of a changed event (`facts.sh` lists them); add a variant rather than change what an existing one means;
   - the `Role` of each part whose job changed, and the `Carries` of each queue whose cargo changed;
   - the goals in `<design>.doc.yaml`, when the change touches what the design is for;
   - the PR that owns each changed part.
3. **Check.** Judge the edited parts against `/design-review`'s [rules.md](../design-review/rules.md) (`STATE`, `FIELDS`, `PARAMS`, `ISOLATION`, `COMPACT`, `INVARIANT`, `PERF`), and against code facts. For every wait, ask what happens when its release event comes before the waiter parks: it must be remembered and checked at park, or the waiter hangs. Report a broken rule as a finding with its ID and a fix; never apply the fix silently. A change the code can't support, or one that reopens an earlier decision, goes back to the user before anything is drawn.
4. **Record.** Decide whether the change alters what the design does (`DOC/VERSION`).
   - It does: run `dv bump <design>`. It copies the sources to `<design>-history/v<N>/` and adds a `Versions` row stub. Fill the row: what changed, and why. The next build writes `<design>.v<N+1>.md`.
   - It does not (a rename, a wording, a layout fix): no bump. The build rewrites the current doc in place.
5. **Rebuild.** Pick the smallest path:

   | Change | Do | Agents |
   | --- | --- | --- |
   | `code` or `aria` | edit the spec, `dv build <design>` | none |
   | a goal, a line, a role, a cargo, a note, a label | edit the spec or the inventory, `dv build <design>`, then [visualise.md](visualise.md) step 6 | one reader |
   | rename | `dv rename OLD NEW <design> --dry-run`, read the counts, then run it without `--dry-run`; then step 6 | one reader |
   | structure of a view | edit the spec, `dv build <design>`, then [visualise.md](visualise.md) steps 5–6 | one reader |
   | a new view | [visualise.md](visualise.md) from step 2, for that view | one reader |

   `dv check` prints `READER NOT RUN` with the views a reader has not seen in their current form. One reader covers every listed view in one run.

   An unchanged view's SVG is linked from the earlier version, not copied (`DOC/REUSE`). The revision is recorded only in the inventory; it gets no new colour (`BUDGET/COLOUR`).
6. **Reply.** Start with the reader's result. Then give the revision's edits, the ripple, the findings, and the old and new file paths, so the user can compare or roll back.

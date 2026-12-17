# Show

The shared tail of [current.md](../design-current/current.md) and design-diff's [diff.md](../design-diff/diff.md): render, look, have a newcomer read, reply.
A step here is a command or a judgment, never both (`GUARD/ONE`).

1. **Render.** Run `design-drafter build <design>`. It draws every view, writes the doc and runs every check.
   - A refusal names a rule and the fix: change the design file, the notes or a hand spec, not the tool.
   - A fit rule only warns. A crowded view is drawn anyway and says "not drawn: N"; the inventory's `Not drawn` section lists what it left out.
   - An `ASSERT` line is a bug in the tool, never yours to fix in the design: pass it to the user.
   - A role or a cargo that does not fit is shortened, never dropped.
   - **Gate:** `design-drafter build` exits 0.
2. **Look.** Do what the tool cannot, for each changed view:
   - compare each printed `trace:` with the inventory's `Lifecycle` or `Interfaces` (`READ/TRACE`);
   - delete test for each note and label (`TEXT/EARN`), and echo test by meaning (`TEXT/NO_ECHO`);
   - for the delete test, `design-drafter build <design> --skeleton` draws the views without roles, cargo, notes, labels and far ends;
   - look once at `<design>-png/`: `light`, `dark` and `430` (`READ/HALF`). Without Chrome, use `html_preview` in both appearances and at `width: 430`.
3. **Read.** Whenever the last line of `design-drafter build` says `READER NOT RUN`, start one fresh reader agent per doc with this brief, and give it no other context (`READ/NEWCOMER`):

   > You are a consensus engineer who knows the Ethereum specs and silver's basic vocabulary (tiles, tcaches, spine queues), but not this design. Do not be charitable: if something is unclear, say so. Read `<absolute path of <design>.v<N>.md>` with the Read tool. Look at its pictures with `html_preview`, as inline HTML holding one `<img src="<absolute path>">` per file, with no `file://` prefix: `<absolute paths of the SVGs, in doc order>`. Load the tool with ToolSearch, query `select:mcp__t3-code__html_preview`. Read no other file, and not the SVG source.
   > 1. What is this for, in one sentence?
   > 2. Per picture, what does every box do, and what would be missing without it?
   > 3. Per picture, what moves along every arrow or queue, and who or what starts each way back?
   > 4. Per goal: what someone saw go wrong, what it costs, what the design does, what someone gets.
   > 5. What happens to one item from arrival to done, per picture that follows one?
   > 6. What is proposed and what exists? How did you tell?
   > 7. Every word, name or symbol the doc did not explain.
   > 8. Every place where you guessed, per picture.
   > 9. Anything that looked wrong or contradictory, or that slowed you down.
   > 10. Which view could you skip without losing anything about the change?
   > 11. Per Problem, of a goal or a layer: retell it step by step, from its cause to what it costs, and say who pays: a user, our node, a peer, or an engineer changing this code. Mark every step you guessed.
   > 12. Per goal: name each object the goal talks about, and say in a few words what each one is. Then say in one sentence what the Decision changes.

   - A current design has no goals, nothing proposed and no change. Drop questions 4, 6, 10, 11 and 12 from its brief, and keep the numbers of the others.
   - Compare the answer with the inventory:
     - a wrong statement means fix the source: a role, a purpose, a cargo, a line or the structure, in `<design>.notes.yaml` or the specs;
     - a shape that misleads by itself goes into [TODO.md](TODO.md) and to the user; never edit the renderer during show;
     - a guess means a role, a purpose or a cargo is too thin, or a word needs plain words; in a current design, a word that must stay is defined under `terms` (`TEXT/TERMS`); add a note only when no slot fits;
     - a contradiction between two views is fixed in the lines;
     - a missed fact goes to the picture or the lines if the reader needs it, else it stays in the inventory;
     - a view named under question 10 means a Problem sits too high: move its changes to their owner in the design file;
     - compare each retell under question 11 with the code: a retell the code contradicts is a wrong statement, and a guessed step means the Problem tells a category, not one case (`TEXT/PLAIN`).
     - a goal's retell under question 11 that names no cost and nobody who pays gives no reason (`GOAL/WHY`): find where the reason came from, or ask the user;
     - compare the objects under question 12 with the code and the spec: two objects the reader took for one, or one taken for two, is a wrong statement, and the fix is the term (`GOAL/OBJECTS`). A Decision retold differently from what the code does is a wrong statement too.
   - For a diff, also start a second fresh grader agent. Give it the doc's Goals table and [grader/goals.md](grader/goals.md), and no other context: no pictures, no views, no code.
     - It grades each goal's Problem and Decision from 1 to 10, and marks each finding `improve` or `keep`.
     - A side graded below 7 is rewritten in the design file, from the code and the design, never from the grader's wording. An `improve` finding says what the reader lacked. The grader does not see the design, so it does not say what to write.
     - The rewritten side keeps every fact the old side had. A fact that no longer fits moves to a layer line. A fact the reader lacked comes from the code, or goes to the user as a question.
     - Leave every `keep` finding.
     - After a rewrite, repeat step 1 and grade once more. A side still below 7 goes to the user with its findings.
   - Target: 0 wrong statements, and at most 2 guesses per view, not counting domain words. If a statement was wrong, fix it, then repeat step 1, and read again once.
   - Then run `design-drafter explained <design>`. It records the read.
4. **Reply.** Reply to the user. The first line is the reader's result: wrong statements and guesses, or that the reader was not run and why (`READ/NEWCOMER`).
   - For a diff, the second line is the grader's result: the lowest Problem grade and the lowest Decision grade, and each side still below 7.
   - When the build printed `removed since v<N> was read`, the next line names each removed part and link.
   - Then a few lines: what is verified, what is inferred or proposed, what is left out.
   - Link `<design>.v<N>.md` by its absolute path, so it opens in the T3 side viewer, and give the inventory path.
   - After a change, add the edits, the ripple, the findings, and the old and new file paths.

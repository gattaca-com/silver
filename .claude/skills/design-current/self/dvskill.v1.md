# design-current + design-diff · current design

Two skills for an AI agent. design-current draws how existing code works. design-diff draws a proposed change and builds it into a pull request.

<details open>
<summary><strong>L0 · SYSTEM · design-current + design-diff</strong><br><br>You ask the Agent and get back a doc of pictures, or a pull request. The Agent runs <code>dv</code> and starts the Reader, Implementer and Reviewer, each a fresh agent given one task.</summary>

![L0](dvskill.v1.L0.svg)

- **Agent**: The user's only contact: it starts every other part and brings back each result. Opens in L1 · `Agent`.

**Boxes without a deeper picture:**

- **No deeper picture yet:** Implementer, dv. Planned, see `design-current/TODO.md`.
- **Nothing deeper to show:** Reader, Reviewer. Each starts fresh with one brief, a written task, and returns one answer.


<details>
<summary><strong>L1 · <code>Agent</code> · in system</strong><br><br><code>current</code> or <code>diff</code> draws a doc, and <code>show</code> tests it on a Reader and sends you its link. <code>build</code> runs <code>implement</code>, which ends in a pull request; a decision you accept goes back through <code>diff</code>.</summary>

![L1-AGENT](dvskill.v1.L1-AGENT.svg)

- **current**: Answers how something works now, with nothing proposed. Opens in L2 · `current`.
- **diff**: Turns a change the user asked for into pictures, new parts in orange. Opens in L2 · `diff`.
- **show**: Checks that a newcomer can read the doc before the user sees it. Opens in L2 · `show`.
- **implement**: Gets an agreed design built, and shows the user where the code differs. Opens in L2 · `implement`.

**Legend:**

- **brief**: what one agent hands another to start a task.


<details>
<summary><strong>L2 · <code>current</code> · in Agent</strong><br><br>Extract has <code>dv</code> read the code and draw the boxes; Word writes their text, and <code>dv current</code> checks it. When the code changes, it starts again at Extract.</summary>

![L2-CURRENT](dvskill.v1.L2-CURRENT.svg)

</details>

<details>
<summary><strong>L2 · <code>show</code> · in Agent</strong><br><br>Render has <code>dv</code> draw the doc, Look checks each picture, and Read has a fresh Reader explain it back. After each fix to a misreading, Render runs again; then Reply sends you the doc link.</summary>

![L2-SHOW](dvskill.v1.L2-SHOW.svg)

**Legend:**

- **brief**: what one agent hands another to start a task.

</details>

<details>
<summary><strong>L2 · <code>diff</code> · in Agent</strong><br><br>Baseline records what exists, Change writes the change down, Judge checks it for design faults, Cut chooses the pictures, and Version numbers the doc. A change you ask for, or a decision you accept, restarts it at Change.</summary>

![L2-DIFF](dvskill.v1.L2-DIFF.svg)

</details>

<details>
<summary><strong>L2 · <code>implement</code> · in Agent</strong><br><br>Brief has <code>dv</code> list the changes, the Implementer builds them in Code, Drift compares code with design, and two Reviewers read it in Audit. Present shows you every difference; one you send back restarts Brief, and your go makes Send write the pull request.</summary>

![L2-IMPLEMENT](dvskill.v1.L2-IMPLEMENT.svg)

**Legend:**

- **brief**: what one agent hands another to start a task.

</details>
</details>
</details>

<details>
<summary>Terms</summary>

- **brief**: what one agent hands another to start a task.

</details>

<!-- generated from dvskill.facts.yaml and dvskill.notes.yaml by `dv current`; facts 17e732c68d82, extracted from `design-current, design-diff`; edit the notes, not this file -->

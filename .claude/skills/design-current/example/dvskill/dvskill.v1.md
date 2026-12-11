# design-current + design-diff · current design

Two skill folders give an AI agent four skills. design-current draws how existing code works, with `current` and `show`. design-diff draws a proposed change with `diff`, and builds it into a pull request with `implement`.

<details open>
<summary><strong>L0 · SYSTEM · design-current + design-diff</strong><br><br>You ask the Agent and get a doc of pictures, checked by a program and a newcomer, or a pull request. Only the Implementer changes code, and only after you say build.</summary>

![L0](dvskill.v1.L0.svg)

- **Agent**: The user's only contact: it starts every other part and brings back each result.

**Boxes without a deeper picture:**

- **No deeper picture yet:** Implementer, design-drafter. Planned, see `design-current/TODO.md`.
- **Nothing deeper to show:** Reader, Reviewer. Each starts fresh with one brief, a written task, and replies once; a Reviewer also writes a findings file.


<details>
<summary><strong>L1 · <code>Agent</code> · in system</strong><br><br>You get a doc from <code>current</code> or <code>diff</code>, read by a newcomer before you see it, or a pull request from <code>implement</code>. A decision you accept goes back through <code>diff</code>; only <code>implement</code> gets code changed.</summary>

![L1-AGENT](dvskill.v1.L1-AGENT.svg)

- **current**: Answers how something works now, with nothing proposed.
- **diff**: Turns a change the user asked for into pictures, new parts in orange.
- **show**: Checks that a newcomer can read the doc before the user sees it.
- **implement**: Gets an agreed design built, and shows the user where the code differs.

**Legend:**

- **brief**: what one agent hands another to start a task.


<details>
<summary><strong>L2 · <code>current</code> · in Agent</strong><br><br>You get pictures of today's code you can trust: design-drafter reads the structure from the code, and only the words come from the Agent. Draw runs again when the Agent fills the gaps, or others edit the code; no code changes here.</summary>

![L2-CURRENT](dvskill.v1.L2-CURRENT.svg)

</details>

<details>
<summary><strong>L2 · <code>show</code> · in Agent</strong><br><br>You get a doc that a newcomer with no context could explain back, and you hear first what they guessed. A fixed wrong statement reruns Render and one more read; Read's last call, <code>design-drafter explained</code>, is not drawn.</summary>

![L2-SHOW](dvskill.v1.L2-SHOW.svg)

**Legend:**

- **brief**: what one agent hands another to start a task.

</details>

<details>
<summary><strong>L2 · <code>diff</code> · in Agent</strong><br><br>You get pictures of a proposed change against today's facts, new parts in orange, once Baseline has no gaps left. A change you ask for, or a decision you accept, restarts it at Change; no code changes here.</summary>

![L2-DIFF](dvskill.v1.L2-DIFF.svg)

**Legend:**

- **on a change**: on a later edit to a drawn design, not on its first drawing.

</details>

<details>
<summary><strong>L2 · <code>implement</code> · in Agent</strong><br><br>You get a pull request built to the agreed design; Audit briefs two Reviewers, and every difference reaches you first. A difference you send back restarts Brief; an accepted decision goes through <code>diff</code> and <code>design-drafter agree</code>, then re-enters at Drift, not drawn.</summary>

![L2-IMPLEMENT](dvskill.v1.L2-IMPLEMENT.svg)

**Legend:**

- **brief**: what one agent hands another to start a task.

</details>
</details>
</details>

<details>
<summary>Terms</summary>

- **brief**: what one agent hands another to start a task.
- **on a change**: on a later edit to a drawn design, not on its first drawing.

</details>

<!-- generated from dvskill.facts.yaml and dvskill.notes.yaml by `design-drafter draw-from-code`; facts 46a96e498af9, extracted from `design-current, design-diff`; edit the notes, not this file -->

# Grading goals

The rules the grader follows when it grades the goals of a design diff. [goals.md](goals.md) says how the grader is tested.

The grader judges how clear a goal is, not whether it is true. Whether the reader's picture matches the code is checked by the newcomer read ([reader.md](../reader.md)).

## The reader

A general reader of a silver design doc: an engineer on the team, or a reviewer of the pull request.

- The reader usually knows the terms of the area the change touches. A reviewer might not.
- So an area term is not a fault by itself. It becomes one when a side of the goal cannot be followed without it and the text gives no simple explanation.
- The doc may explain a few words in a dedicated terms section. The grader sees only the goals, so it proposes that section as a fix and does not assume it exists.
- English is a second language. A rare everyday word slows the read.
- The reader reads the goal once, with nothing else open.

## Grades, given to the problem and to the decision separately

Each side gets a grade from 1 to 10.

| Grade | For the reader, after one read |
| --- | --- |
| 9–10 | Clear. Nothing needs to change for me to understand it. |
| 7–8 | Understood, but some pieces could be described better. |
| 5–6 | Probably understandable, but hard to read. |
| 3–4 | Only a very rough idea of what happens. |
| 1–2 | No clue what is going on. |

What to retell:

- Problem: why someone wanted this change before any fix was known, what today costs, and who pays: a user, our node, a peer, or the engineer who next changes this code.
- Decision:
  - the one rule the change applies: what is limited, added, moved or checked;
  - where a new part sits next to what exists today, when the change adds a part;
  - what the node gains, after "so", said as a general effect and not as the problem turned round.

Two tests for a problem, both made on the text alone:

- **Mirror.** Cover the decision. A problem that only says the code did not yet do what the decision does is the decision turned round. It gives no reason, however clear its words are.
- **Weigh.** Could you argue that the change is not worth making? A problem that leaves nothing to argue with states no cost.

Any real cost is a reason. These two problems read well, and their costs are of different kinds:

> `Control` read all waiting gossip frames before it sent any decoded message to validation. So validation of the first message waited for the last frame, and end-to-end processing took more wall time.

> Today PQ aggregation is tested only on a devnet, where load is low. Mainnet-size committees of about 1,400 votes are never tried.

Two decisions that read well. Each gives the idea and no detail:

> `Controller` adds a separate queue for each gossip type, in front of the shared queue. It limits how many messages of one type can sit in the shared queue unchecked, so an attestation spike no longer holds back blocks.

> `Controller` limits how many messages of one type a single peer can have in a queue, so the queue keeps room for other peers even when one peer sends spam.

Limits, settings, internal names and the order of internal steps are detail. They belong to a layer of the design, not to the goal.

Grade a decision by its own words. When it is hard to follow only because its problem is unclear, put the finding on the problem.

Grade what the text states, not what you can work out. You know more than the reader. Each step you supplied from your own knowledge is a guess for the reader, and lowers the grade.

A goal written as one paragraph has no separate cells. Grade its problem part and its decision part anyway.

## Findings

List each place that made the read harder. Quote the exact words. Give each finding one action:

- `improve`: fixing it raises the grade or removes a guess, and the fix is short. Say what the reader lacks: a plainer everyday word, a missing step, or a gloss beside a term.
  Never ask to replace an exact term of the area with a paraphrase. Ask for a short gloss beside it, or for the terms section. The term must stay, so a reader who knows the area keeps the object.
  When a fact is missing, name the missing fact and do not supply it. You do not see the design, so your fact is a guess, and the writer may copy it.
- `keep`: the reader notices it, but the goal stands without it, and fixing it would make the goal longer or more complicated. Examples: why a limit has its value, how a part works inside, an edge case.

Kinds of finding to look for:

- a missing step between cause and effect;
- a sentence with no actor;
- a decision that gives settings, numbers or internal names without first saying what changes in behaviour;
- several area terms carrying one side, with no plain-word explanation;
- a phrase the author coined, or a count of something the reader never saw;
- a problem told too narrowly, about one past case, so the general complaint is lost;
- a rare everyday word, with a common word in its place;
- a verb with a small word after it, such as "pass on", "sent on" or "hand off", which hides who receives;
- a new part with no word on where it sits next to what exists;
- a list of limits or settings in the goal, which belongs to a layer;
- a problem that fails the mirror test or the weigh test;
- one thing under two words within a goal.

A grade of 9 or 10 carries no `improve` finding. Every grade below 9 carries at least one `improve` finding that explains it.

## Output

The same tables as a reader's score file ([evals/reader-1.goals.md](evals/reader-1.goals.md)): one heading per goal, as given, such as `### 643-1` or `### G1`, and a Problem row and a Decision row with the text, the grade and a note.
The note holds the findings of that side, each as the quoted words, the action and the fix.

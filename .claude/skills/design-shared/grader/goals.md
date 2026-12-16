# Grading goals

The rules the grader follows when it grades the goals of a design diff. [README.md](README.md) says how the grader is tested.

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

- Problem: who or what acts, what goes wrong, and why that matters.
- Decision, in three parts:
  - what is added or changed, and where it sits next to what exists today;
  - the one rule it applies;
  - how that removes the problem, in the problem's own words.

A decision that reads well gives the idea and no detail:

> `Controller` adds a separate queue for each gossip type, in front of the shared queue. It limits how many messages of one type can sit in the shared queue unchecked, so an attestation spike no longer holds back blocks.

Limits, settings and internal names are detail. They belong to a layer of the design, not to the goal.

Grade what the text states, not what you can work out. You know more than the reader. Each step you supplied from your own knowledge is a guess for the reader, and lowers the grade.

A goal written as one paragraph has no separate cells. Grade its problem part and its decision part anyway.

## Findings

List each place that made the read harder. Quote the exact words. Give each finding one action:

- `improve`: fixing it raises the grade or removes a guess, and the fix is short. Give the fix: a rewording, a missing step in a few words, or "explain in the terms section".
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
- a list of limits or settings in the goal, which belongs to a layer.

A grade of 9 or 10 carries no `improve` finding. Every grade below 9 carries at least one `improve` finding that explains it.

## Output

The same tables as a reader's score file ([evals/reader-1.goals.md](evals/reader-1.goals.md)): one `### <pr>-<goal>` heading per goal, and a Problem row and a Decision row with the text, the grade and a note.
The note holds the findings of that side, each as the quoted words, the action and the fix.

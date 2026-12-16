# Grader

The grader is an agent that reads one part of a design doc as its reader would, and grades how clear it is.
It grades goals today. The system view, the layer views and a component's implementation come later, each with its own rules file and its own evals.

No file here names a person: not the author of a goal, and not a reader who scored it. The scores measure the text.

| File | Holds |
| --- | --- |
| `goals.md` | the rules the grader follows for goals |
| `evals/reader-<N>.goals.md` | one reader's scores for the goal items |
| `score.py` | compares a grader run, or a second reader, with a reader |

The suffix names what was graded: `.goals.md` for goals.

## How it works

1. The grader gets a design's goals and `goals.md`, and nothing else: no code, no pictures, no other part of the doc.
2. It grades each problem and each decision from 1 to 10, and lists what made the read harder.
3. Each finding is marked `improve` or `keep`, so a goal is not rewritten for a gap that does not matter.

It is used in two places.
Before a design diff is shown, the Read step of [show.md](../show.md) starts it beside the newcomer reader. A side graded below 7 is rewritten from its `improve` findings.
On the evals here, it shows whether a change to `goals.md` or to the skills made goals clearer or not.

## The evals

Each item is one goal from a merged design pull request, split into its problem and its decision.
A goal that was one paragraph in its pull request was cut into the two sides.
The pull requests are data only: nobody rewrites a merged design from these scores.

### Score rules for a reader

Read each problem and each decision once, as in a pull request, with nothing else open.
Score what the text tells you, not what you can work out from knowing the code.

| Score | Meaning |
| --- | --- |
| 9–10 | Clear. I can retell it, with nothing to guess. |
| 7–8 | Clear, with a word or step I would ask about. |
| 5–6 | Partly clear. I retell it only by guessing one step. |
| 3–4 | Unclear. I guess the main point. |
| 1–2 | I cannot retell it. |

What a retell holds:

- Problem: who or what acts, what goes wrong, and why that matters.
- Decision: what behaves differently now, and how that removes the problem.

A problem and its decision get separate scores. A clear problem does not raise the score of its decision.
Write a note for every score below 9: the words that stopped you, and your guess if you made one.

### Adding a reader

Copy `evals/reader-1.goals.md` to the next free `evals/reader-<N>.goals.md`, empty the Score and Note cells, and fill them in.
Do not read another reader's scores first.

### Running the grader

Give the grader the items without scores or notes. It writes its grades in the same table format.
Then: `python3 score.py evals/reader-1.goals.md <grader run>.goals.md`

## What the grader must satisfy

| Measure | Target | `goals.md` today, two models, all 36 scores |
| --- | --- | --- |
| Average distance from the reader, per side | 1.5 or less | 1.6 to 2.8 |
| Bias, per side | between −1 and +1 | −1.8 to +2.5 |
| Rank agreement with the reader | 0.7 or more | 0.16 to 0.39 |
| Missed unclear items: reader 4 or less, grader 7 or more | none | 2 and 6 |
| False alarms: reader 9 or more, grader 6 or less | at most 2 of 36 | 5 and 2 |

The grader does not meet these targets yet. Its findings point at the right words more often than its grades match.

A missed unclear item is the worst error: the reviewer then reads a goal they cannot follow.
A false alarm costs a rewrite of a goal that was fine.

Only a trusted score counts towards the targets. Two kinds of score are not trusted, and `score.py` reports them apart:

- A score marked `*`: the reader labelled the whole goal, and the side's score was copied from that label.
- A score on a design the reader wrote. The reader knows what the text leaves out, so the score runs about 1.5 points above the grader's.

Of the 36 scores, 11 are trusted today. On those, rank agreement is 0.64 to 0.70. On the `*` scores it is below zero.

The targets come from one reader.
Once a second reader scores the set, the target becomes: the grader is as close to each reader as the readers are to each other.

A change to `goals.md` is kept only if no measure gets worse on these evals.

# Grader

An agent that reads a design's goals as a reviewer would, and scores how clear each problem and each decision is.
Later it will also grade the system view, the layer views and a component's implementation.

| File | Holds |
| --- | --- |
| `goals.md` | the grader's rules for goals |
| `evals/reader-<N>.goals.md` | one reader's scores for goals from design pull requests |
| `evals.py` | runs one eval: grades the goals, compares with the reader, rewrites each goal and grades it again |
| `report.py` | prints a run's `results.json`, compact or full |
| `tests/` | tests of `evals.py`, with a stand-in for the agents |

No file names a person. The scores measure the text.

## How a rule change is tested

Run from the repository root, after editing `goals.md` or the `GOAL/*` rules in [rules.md](../../design-diff/rules.md):

```
python3 .claude/skills/design-shared/grader/evals.py .claude/skills/design-shared/grader/evals/reader-1.goals.md
```

1. The Grader, a fresh `claude -p`, grades the original goals. The first report shows how close it is to the reader.
2. A fresh Writer per pull request rewrites its goals by the `GOAL/*` rules. It gets the pull request and its diff in the prompt.
3. The Grader grades the rewrites.
4. The run saves `results.json` and prints the compact report: goals per score band, the targets below as ✓ or ✗, and the goals behind each miss.

Fix the Grader first when the first report misses the targets below; `--grader-only` stops there. Keep a writing rule only when no goal gets worse.
Each run keeps its files in a new temporary folder, or in `--out`. `evals.py show <folder> --full` prints every goal's texts and notes, at no cost.

At the time of writing, the grader was within 2 points of reader 1 on 14 of 18 goals, with no unclear goal called clear. The rewritten goals averaged 7.5 against 6.2 for the originals. One grader run can differ from another by a point. Three of the 18 goals have a reader's ideal wording quoted as a model in the rules, so part of that gain is tuned on its own cases.

## Scoring as a reader

Read each problem and each decision once, with nothing else open. Score what the text says, not what you already know.

| Score | After one read |
| --- | --- |
| 9–10 | Clear. Nothing needs to change for me to understand it. |
| 7–8 | Understood, but some pieces could be described better. |
| 5–6 | Probably understandable, but hard to read. |
| 3–4 | Only a very rough idea of what happens. |
| 1–2 | No clue what is going on. |

Write under each goal what was unclear, in your own words. To add a reader, copy `evals/reader-1.goals.md` to `reader-<N>.goals.md` and replace the scores and the text under `Reader:`.

## What the grader must satisfy

A reader's score is rough, about 2 points either way, so the targets allow for that.
A goal's score is the lower of its two sides, because one unclear side makes the goal unclear.

| The grader should | Target |
| --- | --- |
| be within 2 points of the reader | on 8 goals in 10 |
| never score 7 or more where the reader scored 4 or less | 0 goals |
| rarely score 6 or less where the reader scored 9 or more | at most 1 goal in 20 |

The grader's findings should also name what the reader's note names.
A change to `goals.md` is kept only if no row gets worse.

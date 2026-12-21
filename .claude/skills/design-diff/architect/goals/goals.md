# design-goals

A program that writes the goal and Problem texts of one design, apart from its structure. The Design Architect runs it after each structure edit.
It works only on pending texts: new ones, ones edited since its last run, and ones whose inputs changed. A goal's inputs are its `source` and the `changes` lists of the Problems that claim it. A Problem's are its goals and the full design file entry of each change.
A text that is not pending keeps its words and its grade, and a run with no pending text calls no agent.
It reads the design file, and saves the texts and the goals' grades in `<design>.goals.yaml`. design-drafter merges that file at build (`GOAL/GRADED`).
Run `design-goals write <design>`. Each step runs once, in this order, and the file is saved after each. A stopped run goes on from its last stage, while the design file is unchanged.

1. **Draft.** Start one fresh Writer agent on the design file ([writer.md](writer.md)), with the `GOAL` and `LEVEL` rules of [rules.md](../../rules.md). It drafts each new goal and Problem, and each one whose inputs changed, from the design file and the code. An edited text is not drafted. It may read files, and change none.
2. **Check.** Run the `GOAL/*` checks of [rules.py](rules.py) over every text, and list each text that breaks one.
3. **Grade.** Start one fresh Grader agent on the pending goals ([grader.md](grader.md)). It sees no design and no code, and grades each problem and decision from 1 to 10.
4. **Rewrite.** Start one fresh Writer agent on each pending text that breaks a rule or graded below 7, with the rules it breaks and no grade.
5. **Regrade.** Run the checks again, and start one fresh Grader agent on the rewritten goals. Each text keeps the version that breaks fewer rules. At equal rules it keeps the one whose lower grade is higher, and the rewrite on a tie.
6. **Save.** Write the texts and the last grades, each with the text it graded, to `<design>.goals.yaml`. Print each text still failing or below 7, the Writer's questions and how many rewrites it kept, with no grade and no rule. Then print the agent calls and their cost.

## Where agents remain

| Agent | Count | For | Gets | Returns |
| --- | --- | --- | --- | --- |
| Writer | 1 or 2 per run | every goal and Problem text, then the rewrites ([writer.md](writer.md)) | `draft` | `texts` |
| Grader | 1 or 2 per run | the grades of the goals, from the Goals table alone ([grader.md](grader.md)) | `goals` | `grades` |

Each agent is a fresh `claude -p`, started the same way by `evals.py` ([agents.py](agents.py)), so the evals test the Grader call this program makes. The Writer here drafts from a design file, and no eval covers that.

| File | Holds |
| --- | --- |
| `design-goals` | the program: the six steps above |
| `rules.py` | the `GOAL/*` checks |
| `agents.py` | the Writer's and the Grader's calls |
| `writer.md` | the Writer's brief |
| `grader.md` | the Grader's rules for goals |
| `evals/reader-<N>.goals.md` | one reader's scores for goals from design pull requests |
| `evals.py` | runs one eval: grades the goals, compares with the reader, rewrites each goal and grades it again |
| `report.py` | prints a run's `results.json`, compact or full |
| `tests/` | tests of `design-goals` and `evals.py`, with a stand-in for the agents |

No file names a person. The scores measure the text.

## How a rule change is tested

Run from the repository root, after editing `grader.md`, `writer.md` or the `GOAL/*` rules in [rules.md](../../rules.md):

```
python3 .claude/skills/design-diff/architect/goals/evals.py .claude/skills/design-diff/architect/goals/evals/reader-1.goals.md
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
A change to `grader.md` is kept only if no row gets worse.

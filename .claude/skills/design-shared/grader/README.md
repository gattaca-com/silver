# Grader

An agent that reads a design's goals as a reviewer would, and scores how clear each problem and each decision is.
Later it will also grade the system view, the layer views and a component's implementation.

| File | Holds |
| --- | --- |
| `goals.md` | the grader's rules for goals |
| `evals/reader-<N>.goals.md` | one reader's scores for goals from merged design pull requests |
| `score.py` | compares a grader run, or a second reader, with a reader |

No file names a person. The scores measure the text.

## Where it runs

- **Proofreading.** The Read step of [show.md](../show.md) starts it on a design diff's goals. A side scored below 7 is rewritten.
- **Evals.** `python3 score.py evals/reader-1.goals.md <grader run>.goals.md` shows whether a change to `goals.md` helped.

## Scoring as a reader

Read each problem and each decision once, with nothing else open. Score what the text says, not what you already know.

| Score | After one read |
| --- | --- |
| 9–10 | Clear. Nothing needs to change for me to understand it. |
| 7–8 | Understood, but some pieces could be described better. |
| 5–6 | Probably understandable, but hard to read. |
| 3–4 | Only a very rough idea of what happens. |
| 1–2 | No clue what is going on. |

Add a note to every score below 9. To add a reader, copy `evals/reader-1.goals.md` to `reader-<N>.goals.md` and replace the scores and notes.

## What the grader must satisfy

The grader is good when its scores match a reader's scores on the evals.

| The grader should | Target |
| --- | --- |
| give a score close to the reader's | 1.5 points apart or less, on average |
| order the goals as the reader does, from clearest to least clear | 0.7 or more, where 1 is the same order |
| never score 7 or more where the reader scored 4 or less | 0 goals |
| rarely score 6 or less where the reader scored 9 or more | at most 1 goal in 20 |

The third row matters most: there the grader lets through a goal the reader could not follow.

Two kinds of reader score are left out, because they do not show how a new reader sees the text:

- a score marked `*`: the reader labelled the whole goal, and the same score was copied to both sides;
- a score on a design the reader wrote, since the reader already knows what the text leaves out.

Today 11 scores count. On them the grader orders the goals well enough, and its scores are still too far from the reader's.
A change to `goals.md` is kept only if no row gets worse.

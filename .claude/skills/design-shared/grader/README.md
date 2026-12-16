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

| Score | Meaning |
| --- | --- |
| 9–10 | Clear, nothing to guess. |
| 7–8 | Clear, with a word or step I would ask about. |
| 5–6 | Partly clear: I guess one step. |
| 3–4 | Unclear: I guess the main point. |
| 1–2 | I cannot retell it. |

Add a note to every score below 9. To add a reader, copy `evals/reader-1.goals.md` to `reader-<N>.goals.md` and replace the scores and notes.

## What the grader must satisfy

| Measure | Target |
| --- | --- |
| Average distance from the reader | 1.5 or less |
| Same order as the reader (rank agreement) | 0.7 or more |
| Unclear goals it calls clear (reader ≤ 4, grader ≥ 7) | none |
| Clear goals it calls unclear (reader ≥ 9, grader ≤ 6) | at most 1 in 20 |

Only trusted scores count. A score is not trusted when it is marked `*` (copied from a label for the whole goal), or when the reader wrote the design.

Today the grader meets the order target and misses the distance target, on 11 trusted scores.
A change to `goals.md` is kept only if no measure gets worse.

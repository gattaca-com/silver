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
| 9–10 | I can say in my own words what the problem is, or what the decision changes. Nothing was missing. |
| 7–8 | I can say it. One word or detail was new to me, but it did not stop me. |
| 5–6 | I think I understand it, but I had to fill in one missing piece myself, and I am not sure I filled it in right. |
| 3–4 | I can only guess what the main point is. |
| 1–2 | I understood nothing. |

Example of a 7–8: "Each such message uses 0 bytes for decompressed SSZ or relay copies." The decision is clear, and "relay copies" is the new word.
Example of a 5–6: "A decoded publication waited in Control while the handler read the remaining gossip frames." The reader guesses that Control does not pass a message on while it reads more.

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

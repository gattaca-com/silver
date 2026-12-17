"""Compare a grader run, or a second reader, with a reader.

python3 score.py evals/reader-1.goals.md <other>.goals.md
"""
import re
import sys


def read(path):
    scores, goal = {}, None
    for line in open(path):
        heading = re.match(r"### (\d+-\d+)", line)
        row = re.match(r"\| (Problem|Decision) \|.*\| *(\d+) *\|$", line)
        if heading:
            goal = heading[1]
        elif row:
            scores[f"{goal}-{row[1].lower()}"] = int(row[2])
    return scores


def ranks(values):
    ordered = sorted(values)
    return [(ordered.index(v) + len(ordered) - 1 - ordered[::-1].index(v)) / 2 for v in values]


def rank_agreement(xs, ys):
    a, b = ranks(xs), ranks(ys)
    mean_a, mean_b = sum(a) / len(a), sum(b) / len(b)
    cov = sum((p - mean_a) * (q - mean_b) for p, q in zip(a, b))
    spread = (sum((p - mean_a) ** 2 for p in a) * sum((q - mean_b) ** 2 for q in b)) ** 0.5
    return cov / spread if spread else 0.0


def by_goal(scores):
    goals = {}
    for item, score in scores.items():
        goal = item.rsplit("-", 1)[0]
        goals[goal] = min(goals.get(goal, 10), score)
    return goals


def report(reader, other, unit):
    items = sorted(reader.keys() & other.keys())
    close = sum(1 for i in items if abs(other[i] - reader[i]) <= 2)
    missed = [i for i in items if reader[i] <= 4 and other[i] >= 7]
    false_alarms = [i for i in items if reader[i] >= 9 and other[i] <= 6]
    print(f"{len(items)} {unit}, within 2 points of the reader: {close}")
    print(f"  scored 7 or more where the reader scored 4 or less ({len(missed)}):", ", ".join(missed) or "none")
    print(f"  scored 6 or less where the reader scored 9 or more ({len(false_alarms)}):", ", ".join(false_alarms) or "none")
    print(f"  rank agreement {rank_agreement([reader[i] for i in items], [other[i] for i in items]):.2f}")


reader, other = read(sys.argv[1]), read(sys.argv[2])
report(by_goal(reader), by_goal(other), "goals")
report(reader, other, "sides")

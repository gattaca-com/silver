"""Compare a grader run, or a second reader, with a reader.

python3 score.py evals/reader-1.goals.md <other>.goals.md
"""
import re
import sys


def read(path):
    """Scores by item id, and the ids that are not trusted: a `*` score, or a design the reader wrote."""
    scores, untrusted, goal, own = {}, set(), None, False
    for line in open(path):
        heading = re.match(r"### (\d+-\d+)", line)
        row = re.match(r"\| (Problem|Decision) \|.*\| *(\d+)(\*?) *\|[^|]*\|$", line)
        if line.startswith("## PR"):
            own = False
        elif line.startswith("The reader wrote this design"):
            own = True
        elif heading:
            goal = heading[1]
        elif row:
            item = f"{goal}-{row[1].lower()}"
            scores[item] = int(row[2])
            if own or row[3]:
                untrusted.add(item)
    return scores, untrusted


def ranks(values):
    ordered = sorted(values)
    return [(ordered.index(v) + len(ordered) - 1 - ordered[::-1].index(v)) / 2 for v in values]


def rank_agreement(xs, ys):
    a, b = ranks(xs), ranks(ys)
    mean_a, mean_b = sum(a) / len(a), sum(b) / len(b)
    cov = sum((p - mean_a) * (q - mean_b) for p, q in zip(a, b))
    spread = (sum((p - mean_a) ** 2 for p in a) * sum((q - mean_b) ** 2 for q in b)) ** 0.5
    return cov / spread if spread else 0.0


def report(name, items, reader, other):
    if not items:
        return
    print(f"{name}: {len(items)} items")
    for side in ("problem", "decision"):
        diffs = [other[i] - reader[i] for i in items if i.endswith(side)]
        if diffs:
            distance = sum(map(abs, diffs)) / len(diffs)
            print(f"  {side}: average distance {distance:.2f}, bias {sum(diffs) / len(diffs):+.2f}")
    print(f"  rank agreement {rank_agreement([reader[i] for i in items], [other[i] for i in items]):.2f}")
    missed = [i for i in items if reader[i] <= 4 and other[i] >= 7]
    false_alarms = [i for i in items if reader[i] >= 9 and other[i] <= 6]
    print(f"  missed unclear items ({len(missed)}):", ", ".join(missed) or "none")
    print(f"  false alarms on clear items ({len(false_alarms)}):", ", ".join(false_alarms) or "none")


(reader, untrusted), (other, _) = read(sys.argv[1]), read(sys.argv[2])
shared = sorted(reader.keys() & other.keys())
report("trusted scores", [i for i in shared if i not in untrusted], reader, other)
report("untrusted scores", [i for i in shared if i in untrusted], reader, other)

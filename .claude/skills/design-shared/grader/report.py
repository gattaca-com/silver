"""The results of one eval run: saved as results.json in the run's folder, printed compact or full."""
import json
import math
import textwrap
from pathlib import Path

SIDES = ("problem", "decision")
BANDS = (("unclear", 1, 4), ("hard", 5, 6), ("understood", 7, 8), ("clear", 9, 10))
WIDTH = 110
LISTED = 3


class Results:
    """One dict per goal: id, pr, title, text (original, rewrite), and the side scores of reader, grader and rewrite.

    A goal's score is the lower of its two sides, as the README defines it.
    """

    def __init__(self, goals, cost):
        self.goals, self.cost = goals, cost
        self.columns = ["reader", "grader"] + (["rewrite"] if any("rewrite" in g for g in goals) else [])

    @classmethod
    def load(cls, folder):
        saved = json.loads((folder / "results.json").read_text())
        return cls(saved["goals"], saved["cost"])

    def save(self, folder):
        (folder / "results.json").write_text(json.dumps({"cost": self.cost, "goals": self.goals}, indent=1, ensure_ascii=False) + "\n")

    @staticmethod
    def score(goal, column):
        sides = goal.get(column, {})
        return min(sides[s] for s in SIDES) if all(s in sides for s in SIDES) else None

    def scored(self, *columns):
        return [g for g in self.goals if all(self.score(g, c) is not None for c in columns)]

    def gap(self, goal):
        return self.score(goal, "grader") - self.score(goal, "reader")

    def drop(self, goal):
        return self.score(goal, "rewrite") - self.score(goal, "grader")

    def bands(self):
        header = [f"{len(self.goals)} goals"] + [name for name, _, _ in BANDS] + ["7+", "avg"]
        ranges = [""] + [f"{low}-{high}" for _, low, high in BANDS] + ["", ""]
        rows = [header, ranges]
        for column in self.columns:
            scores = [self.score(g, column) for g in self.scored(column)]
            rows.append([column.capitalize()] + [str(sum(low <= s <= high for s in scores)) for _, low, high in BANDS]
                        + [str(sum(s >= 7 for s in scores)), f"{sum(scores) / len(scores):.1f}" if scores else "-"])
        return grid(rows)

    def checks(self):
        """One grid, so both check tables line up."""
        both = self.scored("reader", "grader")
        n = len(both)
        rows = [["Grader vs Reader", "goals", "target"],
                check("within 2 points", sum(abs(self.gap(g)) <= 2 for g in both), math.ceil(n * 8 / 10), at_least=True),
                check("unclear goals graded 7+", sum(self.score(g, "reader") <= 4 and self.score(g, "grader") >= 7 for g in both), 0),
                check("clear goals graded 6-", sum(self.score(g, "reader") >= 9 and self.score(g, "grader") <= 6 for g in both), n // 20)]
        if "rewrite" in self.columns:
            pairs = self.scored("grader", "rewrite")
            rows += [["", "", ""], ["Rewrite vs original", "goals", "target"],
                     check("2+ points worse", sum(self.drop(g) <= -2 for g in pairs), 0),
                     ["· 1 point worse", str(sum(self.drop(g) == -1 for g in pairs)), ""],
                     ["· better", str(sum(self.drop(g) > 0 for g in pairs)), ""]]
        return [""] + grid(rows)

    def lists(self):
        far = sorted((g for g in self.scored("reader", "grader") if abs(self.gap(g)) > 2), key=lambda g: (-abs(self.gap(g)), g["id"]))
        lines = self.listed("Grader 3+ points from reader", far, ["reader", "grader"], ["Reader", "Grader"])
        if "rewrite" in self.columns:
            lower = sorted((g for g in self.scored("grader", "rewrite") if self.drop(g) < 0), key=lambda g: (self.drop(g), g["id"]))
            lines += self.listed("Rewrite scored lower", lower, ["grader", "rewrite"], ["Original", "Rewrite"])
        return lines

    def listed(self, title, goals, columns, names):
        if not goals:
            return []
        rows = [[title, f"{min(len(goals), LISTED)} of {len(goals)}"] + names]
        rows += [[f"#{g['pr']} {g['title']}", ""] + [str(self.score(g, c)) for c in columns] for g in goals[:LISTED]]
        return [""] + grid(rows)

    def footer(self, folder):
        return ["", f"{self.cost} · every goal: python3 {Path(__file__).with_name('evals.py')} show {folder} --full"]

    def compact(self, folder):
        return self.bands() + self.checks() + self.lists() + self.footer(folder)

    def full(self, folder):
        last = self.columns[-1]
        lines = self.bands() + self.checks()
        for g in sorted(self.goals, key=lambda g: (self.score(g, last) or 0, g["id"])):
            scores = " · ".join(f"{c} {self.score(g, c)} ({'/'.join(str(g[c].get(s, '-')) for s in SIDES)})" for c in self.columns if c in g)
            lines += ["", f"#{g['pr']} {g['title']} · {scores}"]
            for version, column in (("original", "grader"), ("rewrite", "rewrite")):
                for side in SIDES if version in g["text"] else ():
                    lines += wrap(f"{version} {side}, {g.get(column, {}).get(side, '-')}: {g['text'][version][side]}", "  ", "    ")
                    for note in g.get(column, {}).get("notes", {}).get(side, "").split("<br>"):
                        lines += wrap(note, "      ", "        ") if note else []
            if reader_note := g["reader"].get("note"):
                first, *more = reader_note.splitlines()
                lines += wrap(f"reader: {first}", "  ", "    ")
                for note in more:
                    lines += wrap(note, "    ", "      ") if note.strip() else []
        return lines + ["", f"{self.cost} · {folder}"]


def check(label, got, target, at_least=False):
    passed = got >= target if at_least else got <= target
    return [f"{'✓' if passed else '✗'} {label}", str(got), f"{target}{'+' if at_least else ''}"]


def grid(rows):
    """The first column left-aligned, every other column right-aligned."""
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    return ["  ".join(cell.ljust(w) if i == 0 else cell.rjust(w) for i, (cell, w) in enumerate(zip(r, widths))).rstrip() for r in rows]


def wrap(text, first, rest):
    return textwrap.wrap(text, WIDTH, initial_indent=first, subsequent_indent=rest) or [first.rstrip()]

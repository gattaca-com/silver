"""One eval of the goal rules: grade the goals in a reader's eval data, compare with the reader, rewrite, regrade.

python3 evals.py evals/reader-1.goals.md [--grader-only] [--model M] [--out DIR] [--jobs N]
"""
import argparse
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
RULES = HERE.parent.parent / "design-diff" / "rules.md"
REPO = HERE.parents[3]
ROW = re.compile(r"\| (Problem|Decision) \| (.*) \| *(\d+) *\|.*$")
WRITER_TOOLS = ["Bash", "Read", "Grep", "Glob"]
WRITER_ALLOWED = ["Bash(gh pr view:*)", "Bash(gh pr diff:*)", "Read", "Grep", "Glob"]


@dataclass
class Goal:
    id: str
    title: str
    pr: str
    problem: str
    decision: str


class Scores(dict):
    """Side id (`643-1-problem`) to score, read from the tables of a score file."""

    @classmethod
    def parse(cls, text):
        scores, goal = cls(), None
        for line in text.splitlines():
            if heading := re.match(r"### (\d+-\d+)", line):
                goal = heading[1]
            elif goal and (row := ROW.match(line)):
                scores[f"{goal}-{row[1].lower()}"] = int(row[3])
        return scores

    def by_goal(self):
        goals = Scores()
        for side, score in self.items():
            goal = side.rsplit("-", 1)[0]
            goals[goal] = min(goals.get(goal, 10), score)
        return goals


class EvalData:
    def __init__(self, text):
        self.goals, self.scores, pr, goal = [], Scores.parse(text), None, None
        for line in text.splitlines():
            if heading := re.match(r"## PR #(\d+)", line):
                pr = heading[1]
            elif heading := re.match(r"### (\d+-\d+) · (.*)", line):
                goal = Goal(heading[1], heading[2].strip(), pr, "", "")
                self.goals.append(goal)
            elif goal and (row := ROW.match(line)):
                setattr(goal, row[1].lower(), row[2].strip())


def table(goals):
    """The Goals table a reviewer sees: text only, no scores, no reader notes."""
    parts = []
    for g in goals:
        parts.append(f"### {g.id} · {g.title}\n\n| Side | Text |\n| --- | --- |\n| Problem | {g.problem} |\n| Decision | {g.decision} |\n")
    return "\n".join(parts)


class Agents:
    def __init__(self, claude, model):
        self.claude, self.model = claude, model

    def ask(self, prompt, tools=(), allowed=()):
        command = [self.claude, "-p", "--model", self.model, "--no-session-persistence", "--tools", ",".join(tools)]
        if allowed:
            command += ["--allowedTools", *allowed]
        run = subprocess.run(command, input=prompt, capture_output=True, text=True, cwd=REPO, timeout=1800)
        if run.returncode:
            raise RuntimeError(f"{self.claude} exited {run.returncode}: {run.stderr.strip()[:500]}")
        return run.stdout

    def grade(self, goals):
        rules = (HERE / "goals.md").read_text()
        return self.ask(f"{rules}\n\nGrade these goals. Reply with only the output the rules describe.\n\n{table(goals)}")

    def rewrite(self, goal):
        prompt = (f"You rewrite one goal of a design pull request in gattaca-com/silver. Read `{RULES}` first; its GOAL/* rules are yours.\n"
                  f"Read the pull request with `gh pr view {goal.pr}` and `gh pr diff {goal.pr}`. Every fact comes from it.\n"
                  "Keep every fact the old goal had, unless it is detail a layer should hold. Do not invent a reason the pull request does not give.\n\n"
                  f"Title: {goal.title}\nProblem: {goal.problem}\nDecision: {goal.decision}\n\n"
                  "Reply with exactly two lines and nothing else:\nProblem: <text>\nDecision: <text>")
        reply = self.ask(prompt, WRITER_TOOLS, WRITER_ALLOWED)
        sides = dict(re.findall(r"^(Problem|Decision): *(.+)$", reply, re.M))
        if set(sides) != {"Problem", "Decision"}:
            raise RuntimeError(f"Writer reply for {goal.id} has no Problem and Decision lines: {reply[:300]}")
        return Goal(goal.id, goal.title, goal.pr, sides["Problem"].replace("|", "/"), sides["Decision"].replace("|", "/"))


def report_grader(reader, grader, unit):
    items = sorted(reader.keys() & grader.keys())
    close = sum(1 for i in items if abs(grader[i] - reader[i]) <= 2)
    missed = [i for i in items if reader[i] <= 4 and grader[i] >= 7]
    false_alarms = [i for i in items if reader[i] >= 9 and grader[i] <= 6]
    return [f"{len(items)} {unit}, within 2 points of the reader: {close}",
            f"  scored 7 or more where the reader scored 4 or less ({len(missed)}): {', '.join(missed) or 'none'}",
            f"  scored 6 or less where the reader scored 9 or more ({len(false_alarms)}): {', '.join(false_alarms) or 'none'}"]


def report_writer(before, after):
    items = sorted(before.keys() & after.keys())
    lines = [f"{i}: {before[i]} -> {after[i]} ({after[i] - before[i]:+d})" for i in items]
    worse = [i for i in items if after[i] < before[i]]
    mean = lambda scores: sum(scores[i] for i in items) / len(items)
    return lines + [f"mean {mean(before):.1f} -> {mean(after):.1f}, worse on {len(worse)} of {len(items)}: {', '.join(worse) or 'none'}"]


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("data", type=Path)
    parser.add_argument("--grader-only", action="store_true", help="stop after comparing the Grader with the reader")
    parser.add_argument("--model", default="claude-opus-5-5")
    parser.add_argument("--out", type=Path, help="folder for this run's files; a new temporary folder by default")
    parser.add_argument("--jobs", type=int, default=6, help="Writers run at once")
    parser.add_argument("--claude", default="claude", help=argparse.SUPPRESS)
    args = parser.parse_args()

    data = EvalData(args.data.read_text())
    agents = Agents(args.claude, args.model)
    out = args.out or Path(tempfile.mkdtemp(prefix="goal-evals-"))
    out.mkdir(parents=True, exist_ok=True)
    print(f"{len(data.goals)} goals from {args.data}; files in {out}", flush=True)

    graded = agents.grade(data.goals)
    (out / "graded.goals.md").write_text(graded)
    before = Scores.parse(graded)
    print("\nGrader against the reader", *report_grader(data.scores.by_goal(), before.by_goal(), "goals"),
          *report_grader(data.scores, before, "sides"), sep="\n", flush=True)
    if args.grader_only:
        return

    with ThreadPoolExecutor(args.jobs) as pool:
        rewritten = list(pool.map(agents.rewrite, data.goals))
    (out / "rewritten.goals.md").write_text(table(rewritten))
    regraded = agents.grade(rewritten)
    (out / "regraded.goals.md").write_text(regraded)
    print("\nWriter, graded by the same Grader", *report_writer(before.by_goal(), Scores.parse(regraded).by_goal()), sep="\n")


if __name__ == "__main__":
    sys.exit(main())

"""One eval of the goal rules: grade the goals in a reader's eval data, compare with the reader, rewrite, regrade.

python3 evals.py evals/reader-1.goals.md [--grader-only] [--full] [--model M] [--out DIR] [--jobs N]
python3 evals.py show DIR [--full]

A run saves results.json in DIR and prints the compact report; `show` prints it again, compact or full, at no cost.
A rerun with the same --out reuses the files a step already wrote.
"""
import argparse
import json
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from itertools import groupby
from pathlib import Path

from report import Results

HERE = Path(__file__).resolve().parent
RULES = HERE.parent.parent / "design-diff" / "rules.md"
REPO = HERE.parents[3]
GRADE_ROW = re.compile(r"^\| (Problem|Decision) \| (.*?) \| *(\d+) *\|(?: *(.*?) *\|)?\s*$")
TEXT_ROW = re.compile(r"^\| (Problem|Decision) \| (.*?) \|(?: *\d+ *\|)?\s*$")
SIDES = ("problem", "decision")


@dataclass
class Goal:
    id: str
    title: str
    pr: str
    problem: str
    decision: str


def grades(text):
    """Goal id to its side scores and the notes beside them, read from the tables of a score file."""
    found, goal = {}, None
    for line in text.splitlines():
        if heading := re.match(r"### (\d+-\d+)", line):
            goal = heading[1]
        elif goal and (row := GRADE_ROW.match(line)):
            side = row[1].lower()
            found.setdefault(goal, {"notes": {}})[side] = int(row[3])
            if row[4]:
                found[goal]["notes"][side] = row[4].strip()
    return found


class EvalData:
    """Goals under `## PR #N` and `### <id> · <title>` headings, with or without a score column, and the reader's notes."""

    def __init__(self, text):
        self.goals, self.grades, self.notes, pr, goal = [], grades(text), {}, None, None
        for line in text.splitlines():
            if heading := re.match(r"## PR #(\d+)", line):
                pr, goal = heading[1], None
            elif heading := re.match(r"### (\d+-\d+) · (.*)", line):
                goal = Goal(heading[1], heading[2].strip(), pr, "", "")
                self.goals.append(goal)
            elif goal and (row := TEXT_ROW.match(line)):
                setattr(goal, row[1].lower(), row[2].strip())
            elif goal and line.startswith(">"):
                self.notes[goal.id] = (self.notes.get(goal.id, "") + "\n" + line[1:].strip()).strip("\n")


def table(goals):
    """The Goals table a reviewer sees: text only, no scores, no reader notes."""
    parts = []
    for g in goals:
        parts.append(f"### {g.id} · {g.title}\n\n| Side | Text |\n| --- | --- |\n| Problem | {g.problem} |\n| Decision | {g.decision} |\n")
    return "\n".join(parts)


def goals_file(goals):
    return "\n".join(f"## PR #{pr}\n\n{table(list(group))}" for pr, group in groupby(goals, key=lambda g: g.pr))


class Agents:
    """Runs `claude -p` with no MCP servers and no skills, from an empty folder, and adds up what each call cost."""

    def __init__(self, claude, gh, model):
        self.claude, self.gh, self.model = claude, gh, model
        self.home = tempfile.mkdtemp(prefix="goal-evals-home-")
        self.calls = []

    def ask(self, prompt):
        command = [self.claude, "-p", "--model", self.model, "--no-session-persistence", "--tools", "",
                   "--output-format", "json", "--strict-mcp-config", "--disable-slash-commands"]
        run = subprocess.run(command, input=prompt, capture_output=True, text=True, cwd=self.home, timeout=1800)
        if run.returncode:
            raise RuntimeError(f"{self.claude} exited {run.returncode}: {(run.stderr or run.stdout).strip()[:500]}")
        reply = json.loads(run.stdout)
        if reply.get("is_error"):
            raise RuntimeError(f"{self.claude} failed: {str(reply.get('result'))[:500]}")
        self.calls.append(reply)
        return reply["result"]

    def grade(self, goals):
        rules = (HERE / "goals.md").read_text()
        return self.ask(f"{rules}\n\nGrade these goals. Reply with only the output the rules describe.\n\n{table(goals)}")

    def pull_request(self, pr):
        read = lambda *args: subprocess.run([self.gh, "pr", *args, pr], capture_output=True, text=True, cwd=REPO, check=True).stdout
        return read("view"), read("diff")

    def rewrite(self, goals):
        """One Writer per pull request: it reads the pull request once for all of its goals."""
        pr = goals[0].pr
        view, diff = self.pull_request(pr)
        rules = re.search(r"^## GOAL\b.*?(?=^## )", RULES.read_text(), re.S | re.M)[0]
        old = "\n\n".join(f"### {g.id} · {g.title}\nProblem: {g.problem}\nDecision: {g.decision}" for g in goals)
        prompt = (f"You rewrite the goals of design pull request #{pr} in gattaca-com/silver. The rules below are yours.\n"
                  "Every fact comes from the pull request below. Keep every fact an old goal had, unless it is detail a layer should hold. "
                  "Do not invent a reason the pull request does not give.\n\n"
                  f"<rules>\n{rules}</rules>\n\n<pull-request>\n{view}</pull-request>\n\n<diff>\n{diff}</diff>\n\n<goals>\n{old}\n</goals>\n\n"
                  "Reply with each goal in the same order and nothing else: its heading line unchanged, then exactly two lines:\n"
                  "Problem: <text>\nDecision: <text>")
        reply = self.ask(prompt)
        blocks = dict(re.findall(r"^### (\S+).*?\n(.*?)(?=^### |\Z)", reply, re.S | re.M))
        rewritten = []
        for g in goals:
            sides = dict(re.findall(r"^(Problem|Decision): *(.+)$", blocks.get(g.id, ""), re.M))
            if set(sides) != {"Problem", "Decision"}:
                raise RuntimeError(f"Writer reply for {g.id} has no Problem and Decision lines: {reply[:300]}")
            rewritten.append(Goal(g.id, g.title, g.pr, sides["Problem"].replace("|", "/"), sides["Decision"].replace("|", "/")))
        return rewritten

    def usage(self):
        if not self.calls:
            return None
        tokens = sum(sum(c.get("usage", {}).get(k, 0) for k in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens", "output_tokens")) for c in self.calls)
        return f"${sum(c.get('total_cost_usd', 0) for c in self.calls):.2f}, {tokens / 1000:.0f}k tokens"


def collect(data, graded, rewritten=None, regraded=None):
    """One dict per goal for `Results`: its texts and the scores of the reader, the Grader and the rewrite."""
    rewrites = {g.id: g for g in rewritten or []}
    goals = []
    for g in data.goals:
        goal = {"id": g.id, "pr": g.pr, "title": g.title, "text": {"original": {"problem": g.problem, "decision": g.decision}},
                "reader": {**{k: v for k, v in data.grades.get(g.id, {}).items() if k != "notes"}, "note": data.notes.get(g.id, "")},
                "grader": graded.get(g.id, {})}
        if g.id in rewrites:
            goal["text"]["rewrite"] = {"problem": rewrites[g.id].problem, "decision": rewrites[g.id].decision}
            goal["rewrite"] = (regraded or {}).get(g.id, {})
        goals.append(goal)
    return goals


def stage(out, name, make):
    path = out / name
    if path.exists():
        return path.read_text()
    text = make()
    path.write_text(text)
    return text


def show(argv):
    parser = argparse.ArgumentParser(prog="evals.py show", description="print a run's saved results again")
    parser.add_argument("folder", type=Path)
    parser.add_argument("--full", action="store_true", help="every goal's texts and notes, not only the table")
    args = parser.parse_args(argv)
    results = Results.load(args.folder)
    print(*(results.full(args.folder) if args.full else results.compact(args.folder)), sep="\n")


def main():
    if sys.argv[1:2] == ["show"]:
        return show(sys.argv[2:])
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("data", type=Path)
    parser.add_argument("--grader-only", action="store_true", help="stop after comparing the Grader with the reader")
    parser.add_argument("--full", action="store_true", help="print every goal's texts and notes, not only the table")
    parser.add_argument("--model", default="claude-opus-5-5")
    parser.add_argument("--out", type=Path, help="folder for this run's files; a rerun with the same folder reuses them")
    parser.add_argument("--jobs", type=int, default=6, help="Writers run at once, one per pull request")
    parser.add_argument("--claude", default="claude", help=argparse.SUPPRESS)
    parser.add_argument("--gh", default="gh", help=argparse.SUPPRESS)
    args = parser.parse_args()

    data = EvalData(args.data.read_text())
    agents = Agents(args.claude, args.gh, args.model)
    out = args.out or Path(tempfile.mkdtemp(prefix="goal-evals-"))
    out.mkdir(parents=True, exist_ok=True)

    graded = grades(stage(out, "graded.goals.md", lambda: agents.grade(data.goals)))
    rewritten = regraded = None
    if not args.grader_only:
        def rewrite_all():
            by_pr = [list(group) for _, group in groupby(data.goals, key=lambda g: g.pr)]
            with ThreadPoolExecutor(args.jobs) as pool:
                return goals_file([g for goals in pool.map(agents.rewrite, by_pr) for g in goals])

        rewritten = EvalData(stage(out, "rewritten.goals.md", rewrite_all)).goals
        regraded = grades(stage(out, "regraded.goals.md", lambda: agents.grade(rewritten)))

    saved = out / "results.json"
    cost = agents.usage() or (Results.load(out).cost if saved.exists() else "$0, files reused")
    results = Results(collect(data, graded, rewritten, regraded), cost)
    results.save(out)
    print(*(results.full(out) if args.full else results.compact(out)), sep="\n")

if __name__ == "__main__":
    sys.exit(main())

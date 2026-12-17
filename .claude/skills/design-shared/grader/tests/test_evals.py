import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
EVALS = HERE.parent / "evals.py"
sys.path.insert(0, str(HERE.parent))
from report import Results  # noqa: E402

DATA = """# Goal scores: reader 9

## PR #1

### 1-1 · speed

| Side | Text | Score |
| --- | --- | --- |
| Problem | Blocks wait behind votes. | 3 |
| Decision | Blocks get a queue. | 10 |

Reader:

> unclear problem

### 1-2 · fairness

| Side | Text | Score |
| --- | --- | --- |
| Problem | One peer fills the queue. | 8 |
| Decision | Each peer gets a quarter. | 8 |
"""

# A stand-in for `claude -p`: the Grader gives 5 to original text and 8 to rewritten text, except 4 to goal 1-2's rewrite.
FAKE = r'''#!/usr/bin/env python3
import json, re, sys
prompt, out = sys.stdin.read(), []
assert "--strict-mcp-config" in sys.argv and "--output-format" in sys.argv
if "Grade these goals" in prompt:
    assert "Reader:" not in prompt and "unclear problem" not in prompt, "the Grader must not see reader notes"
    for goal, body in re.findall(r"### (\S+) · [^\n]*\n(.*?)(?=\n### |\Z)", prompt, re.S):
        out.append(f"### {goal} · t\n\n| Side | Text | Grade | Note |\n| --- | --- | --- | --- |")
        for side, text in re.findall(r"\| (Problem|Decision) \| (.*) \|", body):
            grade = 5 if "NEW" not in text else 4 if goal == "1-2" else 8
            out.append(f"| {side} | {text} | {grade} | n |")
elif "You rewrite the goals" in prompt:
    assert "unclear problem" not in prompt, "the Writer must not see reader notes"
    assert "DIFF OF 1" in prompt and "GOAL/WHY" in prompt
    for goal in re.findall(r"^### (\S+ · .*)$", prompt, re.M):
        out.append(f"### {goal}\nProblem: NEW problem\nDecision: NEW decision")
print(json.dumps({"result": "\n".join(out), "total_cost_usd": 0.5, "usage": {"input_tokens": 1000, "cache_read_input_tokens": 3000, "output_tokens": 500}}))
'''

# A stand-in for `gh pr view` and `gh pr diff`, counting its calls.
FAKE_GH = r'''#!/usr/bin/env python3
import pathlib, sys
log = pathlib.Path(__file__).with_name("gh.log")
log.write_text(log.read_text() + " ".join(sys.argv[1:]) + "\n" if log.exists() else " ".join(sys.argv[1:]) + "\n")
print(f"{sys.argv[2].upper()} OF {sys.argv[3]}")
'''


class Evals(unittest.TestCase):
    def run_evals(self, *flags):
        folder = Path(tempfile.mkdtemp())
        (folder / "reader-9.goals.md").write_text(DATA)
        fake = folder / "claude"
        fake.write_text(FAKE)
        fake.chmod(0o755)
        gh = folder / "gh"
        gh.write_text(FAKE_GH)
        gh.chmod(0o755)
        self.folder = folder
        return self.rerun(*flags)

    def rerun(self, *flags):
        folder = self.folder
        run = subprocess.run([sys.executable, str(EVALS), str(folder / "reader-9.goals.md"), "--out", str(folder / "run"),
                              "--claude", str(folder / "claude"), "--gh", str(folder / "gh"), *flags], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        return run.stdout, folder / "run"

    def test_grader_report_against_the_reader(self):
        out, _ = self.run_evals("--grader-only")
        self.assertIn(["✗", "within", "2", "points", "1", "2+"], [line.split() for line in out.splitlines()])
        self.assertNotIn("Rewrite", out)

    def test_writer_report_shows_each_goal_and_the_worse_ones(self):
        out, run = self.run_evals()
        self.assertIn("· 1 point worse", out)
        self.assertEqual(sorted(p.name for p in run.iterdir()), ["graded.goals.md", "regraded.goals.md", "results.json", "rewritten.goals.md"])
        self.assertIn("| Problem | NEW problem |", (run / "rewritten.goals.md").read_text())

    def test_compact_lists_the_far_off_and_the_lowest_goals(self):
        out, run = self.run_evals()
        self.assertEqual([line.split() for line in out.splitlines()[2:5]],
                         [["Reader", "1", "0", "1", "0", "1", "5.5"], ["Grader", "0", "2", "0", "0", "0", "5.0"], ["Rewrite", "1", "0", "1", "0", "1", "6.0"]])
        self.assertEqual([line.split()[-3:] for line in out.splitlines() if line.startswith(("✓", "✗", "·"))],
                         [["points", "1", "2+"], ["7+", "0", "0"], ["6-", "0", "0"], ["worse", "0", "0"], ["point", "worse", "1"], ["·", "better", "1"]])
        self.assertEqual([line.split() for line in out.splitlines() if line.startswith("  PR #1 ")], [["PR", "#1", "fairness", "8", "5"], ["PR", "#1", "fairness", "5", "4"]])
        saved = json.loads((run / "results.json").read_text())
        self.assertEqual(saved["goals"][0]["reader"], {"problem": 3, "decision": 10, "note": "unclear problem"})
        self.assertEqual(saved["goals"][1]["rewrite"]["notes"], {"problem": "n", "decision": "n"})

    def test_one_writer_per_pull_request_and_its_cost(self):
        out, _ = self.run_evals()
        self.assertEqual((self.folder / "gh.log").read_text(), "pr view 1\npr diff 1\n")
        self.assertIn("$1.50, 14k tokens", out)

    def test_rerun_reuses_files_and_calls_no_agent(self):
        first, _ = self.run_evals()
        (self.folder / "claude").write_text("#!/bin/sh\nexit 1\n")
        again, _ = self.rerun()
        self.assertIn("$1.50, 14k tokens", again)
        self.assertEqual([l for l in first.splitlines() if l.startswith("#1 ")], [l for l in again.splitlines() if l.startswith("#1 ")])

    def test_show_prints_compact_then_full_from_the_saved_run(self):
        out, run = self.run_evals()
        (self.folder / "claude").write_text("#!/bin/sh\nexit 1\n")
        compact = subprocess.run([sys.executable, str(EVALS), "show", str(run)], capture_output=True, text=True).stdout
        self.assertEqual(compact, out)
        full = subprocess.run([sys.executable, str(EVALS), "show", str(run), "--full"], capture_output=True, text=True).stdout
        self.assertIn("PR #1 fairness · reader 8 (8/8) · grader 5 (5/5) · rewrite 4 (4/4)", full)
        self.assertIn("  rewrite decision, 4: NEW decision", full)
        self.assertIn("  reader: unclear problem", full)


    def test_compact_stays_short_for_many_goals(self):
        goal = lambda i, reader, grader, rewrite: {"id": f"9-{i}", "pr": "9", "title": "t", "text": {},
                                                   "reader": {"problem": reader, "decision": reader},
                                                   "grader": {"problem": grader, "decision": grader}, "rewrite": {"problem": rewrite, "decision": rewrite}}
        results = Results([goal(i, 9, 3, i % 10) for i in range(70)], "$0")
        self.assertLessEqual(len(results.compact(Path("run"))), 27)
        self.assertGreater(len(results.full(Path("run"))), 70)


if __name__ == "__main__":
    unittest.main()

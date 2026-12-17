import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
EVALS = HERE.parent / "evals.py"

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
import re, sys
prompt = sys.stdin.read()
if "Grade these goals" in prompt:
    assert "Reader:" not in prompt and "unclear problem" not in prompt, "the Grader must not see reader notes"
    for goal, body in re.findall(r"### (\S+) · [^\n]*\n(.*?)(?=\n### |\Z)", prompt, re.S):
        print(f"### {goal} · t\n\n| Side | Text | Grade | Note |\n| --- | --- | --- | --- |")
        for side, text in re.findall(r"\| (Problem|Decision) \| (.*) \|", body):
            grade = 5 if "NEW" not in text else 4 if goal == "1-2" else 8
            print(f"| {side} | {text} | {grade} | n |")
elif "You rewrite one goal" in prompt:
    assert "unclear problem" not in prompt, "the Writer must not see reader notes"
    print("Problem: NEW problem\nDecision: NEW decision")
'''


class Evals(unittest.TestCase):
    def run_evals(self, *flags):
        folder = Path(tempfile.mkdtemp())
        (folder / "reader-9.goals.md").write_text(DATA)
        fake = folder / "claude"
        fake.write_text(FAKE)
        fake.chmod(0o755)
        run = subprocess.run([sys.executable, str(EVALS), str(folder / "reader-9.goals.md"), "--out", str(folder / "run"), "--claude", str(fake), *flags],
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        return run.stdout, folder / "run"

    def test_grader_report_against_the_reader(self):
        out, _ = self.run_evals("--grader-only")
        self.assertIn("2 goals, within 2 points of the reader: 1", out)
        self.assertIn("4 sides, within 2 points of the reader: 1", out)
        self.assertIn("scored 6 or less where the reader scored 9 or more (1): 1-1-decision", out)
        self.assertNotIn("Writer", out)

    def test_writer_report_shows_each_goal_and_the_worse_ones(self):
        out, run = self.run_evals()
        self.assertIn("1-1: 5 -> 8 (+3)", out)
        self.assertIn("1-2: 5 -> 4 (-1)", out)
        self.assertIn("worse on 1 of 2: 1-2", out)
        self.assertEqual(sorted(p.name for p in run.iterdir()), ["graded.goals.md", "regraded.goals.md", "rewritten.goals.md"])
        self.assertIn("| Problem | NEW problem |", (run / "rewritten.goals.md").read_text())


if __name__ == "__main__":
    unittest.main()

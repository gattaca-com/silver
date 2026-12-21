import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
PROGRAM = HERE.parent / "design-goals"
FIXTURE = HERE.parents[3] / "design-shared" / "tests" / "fixture"

# A stand-in for `claude -p`. The Writer drafts plain texts and rewrites them as Rewritten texts.
# The Grader gives 5 to a drafted goal, and 8 to a rewrite, or 4 when the file `lower` sits beside it.
FAKE = r'''#!/usr/bin/env python3
import json, pathlib, re, sys
prompt, out = sys.stdin.read(), []
if "Grade these goals" in prompt:
    assert ".design.yaml" not in prompt, "the Grader sees no design"
    lower = pathlib.Path(__file__).with_name("lower").exists()
    for goal, body in re.findall(r"### (\S+) · [^\n]*\n(.*?)(?=\n### |\Z)", prompt, re.S):
        out.append(f"### {goal} · t\n\n| Side | Text | Grade | Note |\n| --- | --- | --- | --- |")
        for side, text in re.findall(r"\| (Problem|Decision) \| (.*) \|", body):
            out.append(f"| {side} | {text} | {(4 if lower else 8) if 'Rewritten' in text else 5} | n |")
elif "Draft every text" in prompt:
    assert "--add-dir" in sys.argv and "GOAL/WHY" in prompt
    out.append("### G1 · goal\nTitle: safety\nProblem: A user saw a bad file go out unchecked.\nDecision: Each run checks the file first. A bad file stops in 1 step.\nQuestion: Who saw it?")
    for p in re.findall(r"^### (P\d+) · Problem", prompt, re.M):
        out.append(f"### {p} · Problem\nProblem: The Tool takes no job.\nDecision: A run reads each job.")
elif "Rewrite each text" in prompt:
    assert "| 5" not in prompt and "Breaks:" not in prompt, "the Writer sees no grade, and these drafts break no rule"
    for goal in re.findall(r"^### (\S+ · .*)$", prompt, re.M):
        out.append(f"### {goal}\nProblem: Rewritten problem.\nDecision: Rewritten decision. It stops in 1 step.")
print(json.dumps({"result": "\n".join(out), "total_cost_usd": 0.1, "usage": {}}))
'''


class Write(unittest.TestCase):
    def write(self, lower=False):
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder)
        shutil.copytree(FIXTURE, folder, dirs_exist_ok=True)
        fake = folder / "claude"
        fake.write_text(FAKE)
        fake.chmod(0o755)
        if lower:
            (folder / "lower").touch()
        run = subprocess.run([sys.executable, str(PROGRAM), "write", str(folder / "tiny"), "--claude", str(fake)], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        return run.stdout, yaml.safe_load((folder / "tiny.goals.yaml").read_text())

    def test_a_low_goal_is_rewritten_once_and_saved_with_its_grade(self):
        out, saved = self.write()
        self.assertEqual(saved["goals"]["G1"], {"title": "safety", "problem": "Rewritten problem.", "decision": "Rewritten decision. It stops in 1 step."})
        self.assertEqual(saved["grades"]["G1"]["graded"]["problem"], "Rewritten problem.")
        self.assertEqual((saved["grades"]["G1"]["problem"], saved["grades"]["G1"]["decision"]), (8, 8))
        self.assertEqual(set(saved["problems"]), {"P1", "P2"})
        self.assertIn("question: G1: Who saw it?", out)
        self.assertIn("0 still failing", out)
        self.assertNotIn("5", out.split("saved")[0])

    def test_a_rewrite_that_grades_lower_keeps_the_old_text_and_reaches_the_user(self):
        out, saved = self.write(lower=True)
        self.assertEqual(saved["goals"]["G1"]["problem"], "A user saw a bad file go out unchecked.")
        self.assertEqual(saved["grades"]["G1"]["problem"], 5)
        self.assertIn("still failing: G1 · safety\n  problem: A user saw a bad file go out unchecked.", out)


if __name__ == "__main__":
    unittest.main()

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
# Beside it, `vague` makes the draft's gain vague, `down` fails the Grader, `drafted` fails a second Draft, and `nocall` fails any call.
# A text the user wrote, which says "It cost a day", grades 8.
FAKE = r'''#!/usr/bin/env python3
import json, pathlib, re, sys
prompt, out = sys.stdin.read(), []
beside = lambda name: pathlib.Path(__file__).with_name(name).exists()
assert not beside("nocall"), "no agent is called"
if "Grade these goals" in prompt:
    assert ".design.yaml" not in prompt, "the Grader sees no design"
    if beside("down"):
        sys.exit(1)
    lower = beside("lower")
    for goal, body in re.findall(r"### (\S+) · [^\n]*\n(.*?)(?=\n### |\Z)", prompt, re.S):
        out.append(f"### {goal} · t\n\n| Side | Text | Grade | Note |\n| --- | --- | --- | --- |")
        for side, text in re.findall(r"\| (Problem|Decision) \| (.*) \|", body):
            out.append(f"| {side} | {text} | {(4 if lower else 8) if 'Rewritten' in text else 8 if 'cost a day' in text else 5} | n |")
elif "Draft every text" in prompt:
    with pathlib.Path(__file__).with_name("drafts.log").open("a") as log:
        log.write(" ".join(re.findall(r"^### (\S+) · ", prompt, re.M)) + "\n")
    assert "--add-dir" in sys.argv and "GOAL/WHY" in prompt and not beside("drafted")
    gain = "stops early" if beside("vague") else "stops in 1 step"
    out.append(f"### G1 · goal\nTitle: safety\nProblem: A user saw a bad file go out unchecked.\nDecision: Each run checks the file first. A bad file {gain}.\nQuestion: Who saw it?")
    for p in re.findall(r"^### (P\d+) · Problem", prompt, re.M):
        out.append(f"### {p} · Problem\nProblem: The Tool takes no job.\nDecision: A run reads each job.")
elif "Rewrite each text" in prompt:
    assert "| 5" not in prompt and ("Breaks:" in prompt) == beside("vague"), "the Writer sees no grade, and only a vague draft breaks a rule"
    for goal in re.findall(r"^### (\S+ · .*)$", prompt, re.M):
        out.append(f"### {goal}\nProblem: Rewritten problem.\nDecision: Rewritten decision. It stops in 1 step.")
print(json.dumps({"result": "\n".join(out), "total_cost_usd": 0.1, "usage": {}}))
'''


class Write(unittest.TestCase):
    def folder(self, beside):
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder)
        shutil.copytree(FIXTURE, folder, dirs_exist_ok=True)
        fake = folder / "claude"
        fake.write_text(FAKE)
        fake.chmod(0o755)
        for name in beside:
            (folder / name).touch()
        return folder

    def write(self, lower=False, beside=()):
        folder = self.folder([*beside, *(["lower"] if lower else [])])
        run = subprocess.run([sys.executable, str(PROGRAM), "write", str(folder / "tiny"), "--claude", str(folder / "claude")], capture_output=True, text=True)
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


    def test_a_rewrite_that_fixes_a_rule_is_kept_though_it_grades_lower(self):
        out, saved = self.write(lower=True, beside=["vague"])
        self.assertEqual(saved["goals"]["G1"]["problem"], "Rewritten problem.")
        self.assertEqual(saved["grades"]["G1"]["problem"], 4)

    def test_a_stopped_run_goes_on_from_its_last_saved_stage(self):
        folder = self.folder(["down"])
        stopped = subprocess.run([sys.executable, str(PROGRAM), "write", str(folder / "tiny"), "--claude", str(folder / "claude")], capture_output=True, text=True)
        self.assertEqual(stopped.returncode, 1)
        self.assertNotIn("Traceback", stopped.stderr)
        self.assertEqual(yaml.safe_load((folder / "tiny.goals.yaml").read_text())["stage"], "draft")
        (folder / "down").unlink()
        (folder / "drafted").touch()
        run = subprocess.run([sys.executable, str(PROGRAM), "write", str(folder / "tiny"), "--claude", str(folder / "claude")], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(yaml.safe_load((folder / "tiny.goals.yaml").read_text())["goals"]["G1"]["problem"], "Rewritten problem.")


    def rerun(self, folder, edit=None):
        if edit:
            path = folder / "tiny.goals.yaml"
            path.write_text(path.read_text().replace(*edit, 1))
        return subprocess.run([sys.executable, str(PROGRAM), "write", str(folder / "tiny"), "--claude", str(folder / "claude")], capture_output=True, text=True)

    def test_a_rerun_on_an_unchanged_design_calls_no_agent_and_keeps_every_text(self):
        folder = self.folder([])
        self.rerun(folder)
        before = (folder / "tiny.goals.yaml").read_text()
        (folder / "nocall").touch()
        run = self.rerun(folder)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("unchanged, no agent called", run.stdout)
        self.assertEqual((folder / "tiny.goals.yaml").read_text(), before)

    def test_a_goal_the_user_edits_is_graded_and_kept_when_it_passes(self):
        folder = self.folder([])
        self.rerun(folder)
        (folder / "drafted").touch()
        run = self.rerun(folder, edit=("problem: Rewritten problem.", "problem: A user saw a bad file ship. It cost a day."))
        self.assertEqual(run.returncode, 0, run.stderr)
        saved = yaml.safe_load((folder / "tiny.goals.yaml").read_text())
        self.assertEqual(saved["goals"]["G1"]["problem"], "A user saw a bad file ship. It cost a day.")
        self.assertEqual(saved["grades"]["G1"]["problem"], 8)
        self.assertIn("0 of 0 rewrites kept", run.stdout)
        self.assertEqual(saved["grades"]["G1"]["graded"]["problem"], "A user saw a bad file ship. It cost a day.")


    def test_a_part_changed_in_place_redrafts_only_the_problem_that_claims_it(self):
        folder = self.folder([])
        self.rerun(folder)
        design = folder / "tiny.design.yaml"
        design.write_text(design.read_text().replace("role: checks the file", "role: deletes the file"))
        run = self.rerun(folder)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual((folder / "drafts.log").read_text().splitlines()[-1], "P2")

    def test_a_problem_the_user_edits_is_rewritten_from_the_edit(self):
        folder = self.folder([])
        self.rerun(folder)
        (folder / "drafted").touch()
        (folder / "vague").touch()
        run = self.rerun(folder, edit=("problem: The Tool takes no job.", "problem: The Tool takes no job; a user waits."))
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(yaml.safe_load((folder / "tiny.goals.yaml").read_text())["problems"]["P1"]["problem"], "Rewritten problem.")


if __name__ == "__main__":
    unittest.main()

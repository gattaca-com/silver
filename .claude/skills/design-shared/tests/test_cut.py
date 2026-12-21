import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE.parent))

from drafterlib.facts import DesignFile  # noqa: E402

DRAFTER = HERE.parent / "design-drafter"
FIXTURE = HERE / "fixture"


class Cut(unittest.TestCase):
    def copy(self, edit=None):
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder)
        shutil.copytree(FIXTURE, folder, dirs_exist_ok=True)
        if edit:
            path = folder / "tiny.design.yaml"
            data = yaml.safe_load(path.read_text())
            edit(data)
            path.write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True))
        return folder

    def build(self, edit=None):
        folder = self.copy(edit)
        run = subprocess.run([sys.executable, str(DRAFTER), "build", str(folder / "tiny"), "--no-png"], capture_output=True, text=True)
        self.assertNotIn("Traceback", run.stderr)
        return run, folder

    def test_old_cost_key_loads(self):
        self.assertEqual(DesignFile(self.copy() / "tiny.design.yaml").over_base().errors, [])

    def test_adding_a_mode_builds(self):
        run, folder = self.build()
        self.assertEqual(run.returncode, 0, run.stdout)
        self.assertNotIn("ASSERT", run.stdout)
        self.assertEqual(yaml.safe_load((folder / "tiny.doc.yaml").read_text())["views"], ["L0", "L1-TOOL", "L2-RUN"])

    def test_every_view_has_a_table_and_one_expected_line(self):
        _, folder = self.build()
        sections = (folder / "tiny.v1.md").read_text().split("<details")[1:]
        self.assertEqual(len(sections), 3)
        for section in sections:
            self.assertIn("| Problem | Decision |\n| --- | --- |\n", section)
            self.assertEqual(len(re.findall(r"^\*\*Expected:\*\* .+ \*\(Goal \d+(, Goal \d+)*\)\*", section, re.M)), 1, section)
            self.assertNotIn("**Problem:**", section)

    def test_no_line_prediction(self):
        _, folder = self.build()
        for name in ("tiny.v1.md", "tiny.design.md"):
            text = (folder / name).read_text()
            for word in ("Net", "From below", "Counted from", "Cheaper"):
                self.assertNotIn(word, text, name)

    def test_missing_layers_are_listed(self):
        run, _ = self.build(lambda data: data.pop("layers"))
        for slot in ("layers.L0 expected", "layers.L0 pairs", "layers.L1-TOOL expected", "layers.L2-RUN expected"):
            self.assertIn(f"MISSING {slot}:", run.stdout)
        self.assertNotIn("MISSING layers.L1-TOOL pairs", run.stdout)

    def test_layer_for_an_undrawn_view_is_a_finding(self):
        run, _ = self.build(lambda data: data["layers"].update({"L2-GONE": {"expected": "Nothing."}}))
        self.assertIn("FAIL DESIGN/LAYER layers.L2-GONE", run.stdout)
        self.assertEqual(run.returncode, 1)


    def test_goal_gain_reaches_the_doc(self):
        def effect(data):
            data["goals"]["G1"]["decision"] = "Each run now checks the file before it writes it."
            data["goals"]["G1"]["gain"] = "effect"
        run, folder = self.build(effect)
        self.assertEqual(yaml.safe_load((folder / "tiny.doc.yaml").read_text())["goals"][0]["gain"], "effect")
        self.assertNotIn("GOAL/GAIN", run.stdout)

    def test_store_written_by_a_person_builds(self):
        def store(data):
            data["system"] = {"add": [{"id": "jobs", "kind": "store", "form": "file", "path": "jobs/<name>.md", "role": "holds the user's jobs", "purpose": "One job per file."}],
                              "links": [{"from": "User", "to": "jobs", "signature": "jobs/<name>.md"}]}
            data["inside"]["Tool/run"]["links"].append({"from": "Read", "to": "jobs", "kind": "read", "signature": "jobs/<name>.md"})
            data["problems"][0]["changes"] += ["jobs", "User > jobs", "Read > jobs"]
        run, folder = self.build(store)
        self.assertNotIn("KeyError", run.stderr)
        picture = yaml.safe_load((folder / "tiny.L0.view.yaml").read_text())["picture"]
        self.assertIn({"name": "jobs", "role": "holds the user's jobs"}, [{k: a[k] for k in ("name", "role") if k in a} for a in picture["areas"]])
        self.assertIn({"from": "Tool", "to": "jobs", "label": "reads", "status": "proposed"}, picture["flow"])

    def test_deterministic_step_without_a_command(self):
        def bare(data):
            data["inside"]["Tool/run"]["add"][1]["guard"] = "deterministic"
        run, _ = self.build(bare)
        self.assertNotIn("GUARD/KIND", run.stdout)

    def test_a_system_from_an_empty_base_is_proposed(self):
        def new_system(data):
            data["system"] = {"add": [{"id": "User", "kind": "external", "role": "sends jobs", "purpose": "The person who asks for each run."},
                                      {"id": "Tool", "kind": "process", "form": "agent", "role": "does the runs", "purpose": "Runs each job it is sent."}]}
            data["problems"][0]["changes"] += ["User", "Tool"]
        folder = self.copy(new_system)
        base = folder / "base.facts.yaml"
        base.write_text(base.read_text().split("nodes:")[0] + "nodes: []\nedges: []\nflow: []\nproblems: []\n")
        run = subprocess.run([sys.executable, str(DRAFTER), "build", str(folder / "tiny"), "--no-png"], capture_output=True, text=True)
        self.assertNotIn("Traceback", run.stderr)
        self.assertNotIn("INV/SOURCE", run.stdout)
        self.assertIn("`tiny tool` | system | proposed |", (folder / "tiny.design.md").read_text())


class GoalTexts(unittest.TestCase):
    """`GOAL/GRADED`: design-goals keeps the texts in `tiny.goals.yaml`, each grade with the text it graded."""

    def drafter(self, folder, *args):
        run = subprocess.run([sys.executable, str(DRAFTER), *args, str(folder / "tiny")], capture_output=True, text=True)
        self.assertNotIn("Traceback", run.stderr)
        return run

    def texts(self, graded_problem):
        folder = Cut.copy(self)
        goal = {"title": "safety", "problem": "A user saw a bad file go out. It cost a day.", "decision": "Each run checks the file first. A bad file stops in 1 step."}
        grade = {"problem": 8, "decision": 8, "graded": dict(goal, problem=graded_problem)}
        (folder / "tiny.goals.yaml").write_text(yaml.safe_dump({"goals": {"G1": goal}, "problems": {"P2": {"problem": "The Tool takes no job.", "decision": "A run reads each job."}},
                                                                "grades": {"G1": grade}}))
        return folder

    def test_the_build_draws_the_saved_texts_and_names_an_ungraded_goal(self):
        folder = self.texts(graded_problem="A user saw a bad file go out. It cost a day.")
        run = self.drafter(folder, "build", "--no-png")
        self.assertEqual(yaml.safe_load((folder / "tiny.doc.yaml").read_text())["goals"][0]["problem"], "A user saw a bad file go out. It cost a day.")
        self.assertEqual(yaml.safe_load((folder / "tiny.L2-RUN.view.yaml").read_text())["lines"]["problem"], "The Tool takes no job.")
        self.assertNotIn("GRADER NOT RUN", run.stdout)
        self.assertNotIn("It cost a day", (folder / "tiny.design.yaml").read_text())
        stale = self.texts(graded_problem="An older text.")
        self.assertIn("GRADER NOT RUN for Goal 1", self.drafter(stale, "build", "--no-png").stdout)

    def test_agree_refuses_an_ungraded_goal(self):
        folder = self.texts(graded_problem="An older text.")
        self.drafter(folder, "build", "--no-png")
        self.drafter(folder, "explained")
        run = self.drafter(folder, "agree")
        self.assertEqual(run.returncode, 2)
        self.assertIn("GOAL/GRADED", run.stderr)

    def test_a_design_with_no_goals_file_agrees(self):
        folder = Cut.copy(self)
        self.assertNotIn("GRADER NOT RUN", self.drafter(folder, "build", "--no-png").stdout)
        self.drafter(folder, "explained")
        self.assertEqual(self.drafter(folder, "agree").returncode, 0)

    def test_a_build_before_the_first_goals_run_says_so_once_and_writes_no_text(self):
        def strip(data):
            data["goals"]["G1"] = {"source": "#1"}
            for problem in data["problems"]:
                del problem["problem"], problem["decision"]
        folder = Cut.copy(self, strip)
        run = self.drafter(folder, "build", "--no-png")
        self.assertEqual(run.stdout.count("GOALS NOT RUN"), 1)
        self.assertNotIn("MISSING goal", run.stdout)
        self.assertNotIn("problem: ''", (folder / "tiny.design.yaml").read_text())

    def test_a_problem_text_still_failing_is_passed_on_and_fails_no_build(self):
        folder = self.texts(graded_problem="A user saw a bad file go out. It cost a day.")
        path = folder / "tiny.goals.yaml"
        data = yaml.safe_load(path.read_text())
        data["problems"]["P2"]["problem"] = "The Tool takes no job, and a `Zorgon` waits."
        path.write_text(yaml.safe_dump(data))
        run = self.drafter(folder, "build", "--no-png")
        self.assertIn("STILL FAILING GOAL/FIRST_USE", run.stdout)
        self.assertNotEqual(run.returncode, 1)


class Pipeline(unittest.TestCase):
    """A program's mode is drawn as a pipeline; the fixture's `Batch/run` has five steps."""

    @classmethod
    def setUpClass(cls):
        cls.folder = Path(tempfile.mkdtemp())
        shutil.copytree(HERE / "pipeline", cls.folder, dirs_exist_ok=True)
        cls.result = subprocess.run([sys.executable, str(DRAFTER), "build", str(cls.folder / "batch"), "--no-png"], capture_output=True, text=True)
        cls.spec = yaml.safe_load((cls.folder / "batch.L1-BATCH.view.yaml").read_text())
        cls.svg = ET.parse(cls.folder / "batch.v1.L1-BATCH.svg").getroot()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.folder)

    def texts(self):
        return [" ".join("".join(t.itertext()).split()) for t in self.svg.iter("{http://www.w3.org/2000/svg}text")]

    def test_builds_clean(self):
        self.assertNotIn("Traceback", self.result.stderr)
        self.assertEqual(self.result.returncode, 0, self.result.stdout)
        self.assertNotIn("ASSERT", self.result.stdout)

    def test_view_kind_is_pipeline(self):
        self.assertEqual(self.spec["kind"], "pipeline")
        self.assertEqual([s["name"] for s in self.spec["picture"]["steps"]], ["Load", "Check", "Fix", "Recheck", "Report"])

    def test_shared_agent_is_drawn_once(self):
        self.assertEqual([n["name"] for n in self.spec["picture"]["nodes"]].count("Checker"), 1)
        self.assertEqual(self.texts().count("Checker"), 1)
        self.assertEqual([a["from"] for a in self.spec["picture"]["asks"] if a["to"] == "Checker"], ["Check", "Recheck"])

    def test_copies_text_is_drawn(self):
        self.assertIn("1 per failure, 4 at once", self.texts())

    def test_exit_text_reads_ends(self):
        self.assertIn("--check-only ends", self.texts())

    def test_passes_label_the_then_arrows(self):
        for label in ("jobs", "verdicts", "fixes"):
            self.assertIn(label, self.texts())

    def test_store_and_printout_sit_above(self):
        self.assertEqual(self.spec["picture"]["reads"], [{"from": "jobs", "to": "Load", "status": "proposed"}])
        self.assertIn("prints a summary", self.texts())


class Folders(unittest.TestCase):
    """`LEVEL/OWNER` and `DESIGN/FOLDER` on a skill whose Planner owns `plan/` and whose program `pricer` owns `plan/price/`.
    The current design is drawn from the skill; a diff builds `folders/shop.design.yaml` over it."""

    def shop(self, plan, ask):
        root = Path(tempfile.mkdtemp()) / "shop"
        self.addCleanup(shutil.rmtree, root.parent)
        (root / "plan" / "price").mkdir(parents=True)
        (root / "SKILL.md").write_text("# shop\n\n## Modes\n\n| Mode | When | Does |\n| --- | --- | --- |\n| [ask.md](ask.md) | the user asks for a plan | plans |\n"
                                       "\n## Where agents remain\n\n| Agent | Count | For | Gets | Returns |\n| --- | --- | --- | --- | --- |\n"
                                       "| Agent | 1 | the reply | — | — |\n| Planner | 1 | a plan | `order` | `plan` |\n")
        (root / "ask.md").write_text(f"# ask\n\n1. **Plan.** {ask}\n")
        (root / "plan" / "plan.md").write_text(f"# Planner\n\n{plan}")
        (root / "plan" / "price" / "price.md").write_text("# Pricer\n\n1. **Load.** Read the order.\n2. **Save.** Write the prices.\n")
        (root / "plan" / "price" / "pricer").write_text("#!/bin/sh\n")
        (root / "plan" / "price" / "pricer").chmod(0o755)
        return root

    def current(self, plan="1. **Split.** Run `pricer price <order>`.\n2. **Write.** Run `design-drafter check <plan>`.\n",
                ask="Start one Planner agent with the order."):
        root = self.shop(plan, ask)
        out = root.parent / "out"
        out.mkdir()
        run = subprocess.run([sys.executable, str(DRAFTER), "draw-from-code", str(root), str(out / "shop"), "--with", str(HERE.parent), "--no-png"],
                             capture_output=True, text=True)
        self.assertNotIn("Traceback", run.stderr)
        views = next(line for line in run.stdout.splitlines() if line.startswith("current ")).split(" → ")[1].split(", ")
        return run, views, out

    def diff(self, edit=None):
        _, _, out = self.current()
        for kind in ("facts", "notes"):
            (out / f"shop.{kind}.yaml").rename(out / f"base.{kind}.yaml")
        data = yaml.safe_load((HERE / "folders" / "shop.design.yaml").read_text())
        if edit:
            edit(data)
        (out / "shop.design.yaml").write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True))
        run = subprocess.run([sys.executable, str(DRAFTER), "build", str(out / "shop"), "--no-png"], capture_output=True, text=True)
        self.assertNotIn("Traceback", run.stderr)
        return run, out

    @staticmethod
    def spec(out, view):
        return yaml.safe_load((out / f"shop.{view}.view.yaml").read_text())

    def test_the_level_comes_from_the_folder(self):
        run, views, out = self.current()
        self.assertEqual(views, ["L0", "L1-AGENT", "L1-PLANNER", "L2-ASK", "L2-PRICER"], run.stdout)
        planner = self.spec(out, "L1-PLANNER")
        self.assertEqual(planner["kind"], "pipeline")
        self.assertEqual({n["name"]: n.get("home") for n in planner["picture"]["nodes"]}, {"pricer": None, "design-drafter": "L0"})
        self.assertNotIn("LEVEL/OWNER", run.stdout)

    def test_a_caller_outside_lifts_the_part(self):
        run, views, _ = self.current(ask="Start one Planner agent with the order, then run `pricer price <order>`.")
        self.assertIn("WARN LEVEL/OWNER pricer: drawn at L0, its folder says L1, because Agent calls it. Move its folder up.", run.stdout)
        self.assertIn("L1-PRICER", views)

    def test_an_orphan_draws_no_view(self):
        run, views, _ = self.current(plan="1. **Split.** Split the order.\n2. **Write.** Write the plan.\n")
        self.assertIn("WARN LEVEL/OWNER pricer: no view of Planner draws its box, so none of its views is drawn: no step of Planner asks it.", run.stdout)
        self.assertNotIn("L2-PRICER", views)

    def test_a_diff_draws_the_views_between_l0_and_a_home(self):
        run, out = self.diff()
        self.assertEqual(yaml.safe_load((out / "shop.doc.yaml").read_text())["views"], ["L1-PLANNER", "L2-PRICER"], run.stdout)
        self.assertIn("P1 home: Planner/pricer → L2-PRICER", run.stdout)

    def test_a_part_placed_too_high_stays_and_is_told_to_move_down(self):
        def checker(data):
            data["system"]["add"].append({"id": "Checker", "kind": "process", "form": "agent", "role": "checks one price", "purpose": "A fresh agent that checks one price."})
            data["inside"]["pricer/run"]["links"].append({"from": "Save", "to": "Checker", "via": "check", "carries": "prices", "answer": "a verdict", "signature": "claude -p: one price"})
            data["problems"][0]["changes"] += ["Checker", "Save > Checker"]
        run, _ = self.diff(checker)
        self.assertIn("WARN LEVEL/OWNER Checker: at L0, but only pricer (L1) calls it. Move its folder there, or write `under: pricer`.", run.stdout)

    def test_a_folder_sits_in_a_known_root_and_may_sit_in_a_grouping_folder(self):
        def place(folder):
            def edit(data):
                data["system"]["add"].append({"id": "Maker", "kind": "process", "form": "agent", "folder": folder, "brief": "maker.md", "role": "makes one plan", "purpose": "Makes one plan."})
                data["inside"]["Planner/run"] = {"links": [{"from": "Split", "to": "Maker", "via": "make", "carries": "a plan", "signature": "claude -p: a plan"}]}
                data["problems"][0]["changes"] += ["Maker", "Split > Maker"]
            return edit
        run, _ = self.diff(place("shpo/agents"))
        self.assertIn("REFUSED DESIGN/FOLDER Maker: shpo is no known root", run.stdout)
        run, out = self.diff(place("shop/plan/agents"))
        self.assertNotIn("DESIGN/FOLDER", run.stdout)
        self.assertIn("→ Maker", str(self.spec(out, "L2-RUN")["picture"]))


if __name__ == "__main__":
    unittest.main()

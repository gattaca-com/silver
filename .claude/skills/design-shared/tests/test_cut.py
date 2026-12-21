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
from drafterlib.mapgen import DiffDesign  # noqa: E402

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


class PipelineAbove(unittest.TestCase):
    """A second shared component whose asking steps interleave with the first sits above the steps."""

    def build(self, keep_reads):
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder)
        shutil.copytree(HERE / "pipeline", folder, dirs_exist_ok=True)
        path = folder / "batch.design.yaml"
        data = yaml.safe_load(path.read_text())
        links = data["inside"]["Batch/run"]["links"]
        if not keep_reads:
            links[:] = [link for link in links if link["to"] not in ("jobs", "User")]
            data["problems"][-1]["changes"] = [c for c in data["problems"][-1]["changes"] if c not in ("Load > jobs", "Report > User")]
        links.append({"from": "Report", "to": "Fixer", "via": "fix", "carries": "a failure", "answer": "a fix", "signature": "claude -p: one failure"})
        data["problems"][-1]["changes"].append("Report > Fixer")
        path.write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True))
        run = subprocess.run([sys.executable, str(DRAFTER), "build", str(folder / "batch"), "--no-png"], capture_output=True, text=True)
        self.assertNotIn("Traceback", run.stderr)
        return run, folder

    def test_the_second_shared_component_sits_above_the_steps(self):
        run, folder = self.build(keep_reads=False)
        svg = ET.parse(folder / "batch.v1.L1-BATCH.svg").getroot()
        y = {"".join(t.itertext()).strip(): float(t.get("y")) for t in svg.iter("{http://www.w3.org/2000/svg}text")}
        self.assertLess(y["Fixer"], y["Load"], run.stdout)
        self.assertGreater(y["Checker"], y["Load"], run.stdout)

    def test_a_box_above_needs_the_space_files_take(self):
        run, _ = self.build(keep_reads=True)
        self.assertIn("PIPELINE/FIT: Fixer: only one shared component fits above the steps, and only with no file or printout there", run.stdout + run.stderr)


class Folders(unittest.TestCase):
    """A component starts at its folder's owner and rises past each caller outside it (`LEVEL/OWNER`): Pricer sits in Planner's folder, Estimator in Pricer's."""

    def build(self, edit=None, base=None):
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder)
        shutil.copytree(HERE / "folders", folder, dirs_exist_ok=True)
        if base:
            (folder / "base.facts.yaml").write_text(base((folder / "base.facts.yaml").read_text()))
        if edit:
            path = folder / "shop.design.yaml"
            data = yaml.safe_load(path.read_text())
            edit(data)
            path.write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True))
        run = subprocess.run([sys.executable, str(DRAFTER), "build", str(folder / "shop"), "--no-png"], capture_output=True, text=True)
        self.assertNotIn("Traceback", run.stderr)
        return run, folder

    def spec(self, folder, view):
        return yaml.safe_load((folder / f"shop.{view}.view.yaml").read_text())

    def test_each_level_opens_one_box_of_the_level_above(self):
        run, folder = self.build()
        self.assertEqual(run.returncode, 0, run.stdout)
        self.assertEqual(yaml.safe_load((folder / "shop.doc.yaml").read_text())["views"], ["L0", "L1-PLANNER", "L2-PRICER"])
        self.assertIn("P1 home: Planner/Pricer/price → L2-PRICER", run.stdout)
        self.assertIn("P2 home: system → L0", run.stdout)
        self.assertNotIn("LEVEL/OWNER", run.stdout)
        self.assertEqual([a["name"] for a in self.spec(folder, "L0")["picture"]["areas"] if a["name"] in ("Planner", "Pricer", "Estimator")], ["Planner"])

    def test_a_box_owned_higher_carries_its_level(self):
        _, folder = self.build()
        spec = self.spec(folder, "L1-PLANNER")
        self.assertEqual({n["name"]: n.get("home") for n in spec["picture"]["nodes"]}, {"Pricer": None, "tool": "L0"})
        self.assertEqual(spec["folders"], ["shop/plan"])
        self.assertEqual(spec["caption"], "L1 · `Planner` · in system")
        self.assertIn("**Lives higher.** tool: opens at L0.", (folder / "shop.v1.md").read_text())
        self.assertNotIn("home", str(self.spec(folder, "L2-PRICER")["picture"]["nodes"]))

    def test_a_caller_outside_the_folder_lifts(self):
        def agent_asks(data):
            data["system"]["links"].append({"from": "Agent", "to": "Estimator", "via": "estimate now", "carries": "one line", "answer": "a price", "signature": "claude -p: one line"})
            data["problems"][1]["changes"].append("Agent > Estimator")
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder)
        shutil.copytree(HERE / "folders", folder, dirs_exist_ok=True)
        dfile = DesignFile(folder / "shop.design.yaml")
        agent_asks(dfile.data)
        dfile.over_base()
        cut = DiffDesign(dfile.facts, dfile.notes, folder / "shop", dfile)
        self.assertIsNone(cut.owners.of["process:Estimator"])
        self.assertEqual(cut.owners.warnings, ["LEVEL/OWNER Estimator: drawn at L0, its folder says L2, because Agent calls it. Move its folder up."])

    def test_a_part_every_caller_sits_below_is_named(self):
        def checker(data):
            data["system"]["add"].append({"id": "Checker", "kind": "process", "form": "agent", "role": "checks one price", "purpose": "A fresh agent that reads one price and says if it holds."})
            data["inside"]["Pricer/price"]["links"].append({"from": "Save", "to": "Checker", "via": "check", "carries": "prices", "answer": "verdict", "signature": "claude -p: one price"})
            data["problems"][0]["changes"] += ["Checker", "Save > Checker"]
        run, _ = self.build(checker)
        self.assertIn("WARN LEVEL/OWNER Checker: at L0, but only Pricer (L1) calls it. Move its folder there, or write `under: Pricer`.", run.stdout)

    def test_an_under_with_a_caller_outside_it_is_refused(self):
        def under(data):
            data["system"]["change"] = [{"id": "Estimator", "under": "Agent"}]
            data["problems"][0]["changes"].append("Estimator")
        run, _ = self.build(under)
        self.assertEqual(run.returncode, 2, run.stdout)
        self.assertIn("REFUSED LEVEL/OWNER Estimator: `under: Agent`, but Pricer calls it from outside", run.stdout)

    def test_an_under_names_a_component(self):
        run, _ = self.build(lambda data: data["system"].update(change=[{"id": "Estimator", "under": "Pricer/price"}]))
        self.assertIn("REFUSED DESIGN/OWNER under Pricer/price", run.stdout)

    def diff(self, edit, base=None):
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder)
        shutil.copytree(HERE / "folders", folder, dirs_exist_ok=True)
        if base:
            (folder / "base.facts.yaml").write_text(base((folder / "base.facts.yaml").read_text()))
        dfile = DesignFile(folder / "shop.design.yaml")
        edit(dfile.data)
        dfile.over_base()
        return DiffDesign(dfile.facts, dfile.notes, folder / "shop", dfile)

    @staticmethod
    def views(folder):
        return yaml.safe_load((folder / "shop.doc.yaml").read_text())["views"]

    @staticmethod
    def second_mode(data, mode="review", step="Look"):
        data["inside"].setdefault("Planner", {}).setdefault("add", []).append({"id": mode, "kind": "part", "form": "mode", "role": "looks at a plan", "purpose": "Looks at one plan again."})
        data["inside"][f"Planner/{mode}"] = {"add": [{"id": step, "kind": "part", "form": "step", "guard": "deterministic", "role": "one plan", "purpose": "Reads one plan."}]}
        data["problems"].append({"id": f"P{len(data['problems']) + 1}", "goal": ["G1"], "problem": "x.", "decision": "y.", "changes": [f"Planner/{mode}", step]})

    def test_a_box_in_a_mode_view_opens_one_level_below_it(self):
        run, folder = self.build(self.second_mode)
        self.assertEqual(self.views(folder), ["L0", "L1-PLANNER", "L2-PLAN", "L3-PRICER"], run.stdout)
        self.assertIn("P1 home: Planner/plan/Pricer/price → L3-PRICER", run.stdout)
        self.assertIn("Pricer", [n["name"] for n in self.spec(folder, "L2-PLAN")["picture"]["nodes"]])

    def test_two_modes_of_one_name_take_their_owners_names(self):
        def two_runs(data):
            self.second_mode(data, "run", "Go")
            data["problems"][-1]["changes"] = ["Go"]
            data["problems"][1]["changes"] += ["Planner/run", "Shipper", "Shipper/run", "stop", "Halt"]
            data["system"]["add"].append({"id": "Shipper", "kind": "process", "form": "agent", "folder": "shop/ship", "role": "ships each plan", "purpose": "Sends each plan out."})
            data["inside"]["Shipper"] = {"add": [{"id": "run", "kind": "part", "form": "mode", "role": "ships", "purpose": "Ships one plan."},
                                                 {"id": "stop", "kind": "part", "form": "mode", "role": "stops", "purpose": "Stops a shipment."}]}
            data["inside"]["Shipper/run"] = {"add": [{"id": "Send", "kind": "part", "form": "step", "guard": "deterministic", "role": "one plan", "purpose": "Sends one plan."}]}
            data["inside"]["Shipper/stop"] = {"add": [{"id": "Halt", "kind": "part", "form": "step", "guard": "deterministic", "role": "one plan", "purpose": "Halts one plan."}]}
            data["problems"].append({"id": "P9", "goal": ["G1"], "problem": "x.", "decision": "y.", "changes": ["Send"]})
        run, folder = self.build(two_runs)
        self.assertIn("L2-PLANNER-RUN", self.views(folder), run.stdout)
        self.assertIn("L2-SHIPPER-RUN", self.views(folder), run.stdout)

    def test_a_part_no_step_of_its_owner_asks_is_an_orphan(self):
        def unasked(data):
            data["inside"]["Pricer/price"]["links"] = []
            data["problems"][0]["changes"].remove("Price > Estimator")
        run, folder = self.build(unasked)
        self.assertIn("WARN LEVEL/OWNER Estimator: no view of Pricer draws its box, so none of its views is drawn: no step of Pricer asks it.", run.stdout)
        self.assertNotIn("Estimator", [a["name"] for a in self.spec(folder, "L0")["picture"]["areas"]])

    def test_an_under_no_step_of_its_owner_asks_is_refused(self):
        def under(data):
            data["system"]["change"] = [{"id": "Estimator", "under": "Planner"}]
            data["problems"][0]["changes"].append("Estimator")
        run, _ = self.build(under)
        self.assertEqual(run.returncode, 2, run.stdout)
        self.assertIn("REFUSED LEVEL/OWNER Estimator: `under: Planner`, but no step of Planner asks it, so no view draws it; drop the `under`", run.stdout)

    def test_an_orphan_draws_none_of_its_views_and_its_problem_moves_up(self):
        def kit(data):
            data["system"]["add"] += [{"id": "Kit", "kind": "process", "form": "agent", "folder": "shop/kit", "role": "keeps parts", "purpose": "Holds the parts of a plan."},
                                      {"id": "Part", "kind": "process", "form": "program", "folder": "shop/kit/part", "role": "checks a part", "purpose": "Checks one part."}]
            data["inside"]["Part"] = {"add": [{"id": "go", "kind": "part", "form": "mode", "role": "one check", "purpose": "Checks one part."}]}
            data["inside"]["Part/go"] = {"add": [{"id": "Check", "kind": "part", "form": "step", "guard": "deterministic", "role": "one part", "purpose": "Checks one part."}]}
            data["problems"][1]["changes"] += ["Kit", "Part", "go"]
            data["problems"].append({"id": "P3", "goal": ["G1"], "problem": "x.", "decision": "y.", "changes": ["Check"]})
        run, folder = self.build(kit)
        self.assertIn("WARN LEVEL/OWNER Part: no view of Kit draws its box, so none of its views is drawn: no step of Kit asks it.", run.stdout)
        self.assertIn("P3 home: Kit/Part/go → L0", run.stdout)
        self.assertNotIn("L2-PART", self.views(folder))
        self.assertNotIn("Part", [a["name"] for a in self.spec(folder, "L0")["picture"]["areas"]])

    def test_a_brief_needs_a_folder(self):
        run, _ = self.build(lambda data: data["system"]["add"][0].update(brief="auditor.md"))
        self.assertEqual(run.returncode, 2, run.stdout)
        self.assertIn("REFUSED DESIGN/FOLDER Auditor: a `brief` needs the `folder` it sits in", run.stdout)

    def test_an_under_naming_a_removed_component_is_refused(self):
        def gone(data):
            data["system"]["change"] = [{"id": "Estimator", "under": "Pricer"}]
            data["system"]["remove"] = [{"id": "Pricer"}]
            data["problems"][0]["changes"] += ["Estimator", "Pricer"]
        run, _ = self.build(gone)
        self.assertEqual(run.returncode, 2, run.stdout)
        self.assertIn("REFUSED DESIGN/OWNER under Pricer: names no component", run.stdout)

    def test_removing_a_folder_owner_is_refused(self):
        def gone(data):
            data["system"]["remove"] = [{"id": "Planner"}]
            data["problems"][0]["changes"].append("Planner")
        run, _ = self.build(gone)
        self.assertEqual(run.returncode, 2, run.stdout)
        self.assertIn("REFUSED DESIGN/FOLDER Pricer: shop/plan is no root and no component's folder", run.stdout)

    def test_one_component_owns_each_folder(self):
        run, _ = self.build(lambda data: data["system"]["add"][0].update(folder="shop/plan"))
        self.assertEqual(run.returncode, 2, run.stdout)
        self.assertIn("REFUSED DESIGN/FOLDER Auditor: Planner owns shop/plan already", run.stdout)

    def test_a_folder_sits_in_a_known_root_or_a_component_folder(self):
        run, _ = self.build(lambda data: data["system"]["add"][0].update(folder="shpo/audit"))
        self.assertIn("REFUSED DESIGN/FOLDER Auditor: shpo is no known root (kit, shop); fix the folder", run.stdout)

    def test_a_lift_warning_prints_when_the_drawing_stops_the_build(self):
        def agent_asks(data):
            data["system"]["links"].append({"from": "Agent", "to": "Estimator", "via": "estimate now", "carries": "one line", "answer": "a price", "signature": "claude -p: one line"})
            data["problems"][1]["changes"].append("Agent > Estimator")
        run, _ = self.build(agent_asks)
        self.assertNotEqual(run.returncode, 0, run.stdout)
        self.assertIn("WARN LEVEL/OWNER Estimator: drawn at L0, its folder says L2, because Agent calls it. Move its folder up.", run.stdout)
        self.assertNotIn("ASSERT", run.stdout)

    def test_a_lift_the_grid_cannot_draw_shows_the_grid_refusal(self):
        def agent_asks(data):
            data["system"]["links"].append({"from": "Agent", "to": "Estimator", "via": "estimate now", "carries": "one line", "answer": "a price", "signature": "claude -p: one line"})
            data["problems"][1]["changes"].append("Agent > Estimator")
        run, _ = self.build(agent_asks)
        out = run.stdout + run.stderr
        self.assertLess(out.index("WARN LEVEL/OWNER Estimator"), out.index("the who grid refused first: FOCUS/FIT: a flow from Planner drops along the port of Agent"), out)

    def test_a_part_too_high_in_a_middle_folder_stays_and_is_told_to_move_down(self):
        def middle(data):
            data["system"]["change"] = [{"id": "Estimator", "folder": "shop/plan", "brief": "estimator.md"}]
            data["problems"][0]["changes"].append("Estimator")
        run, folder = self.build(middle)
        self.assertIn("WARN LEVEL/OWNER Estimator: no view of Planner draws its box, so none of its views is drawn: no step of Planner asks it, and only Pricer (L1) calls it. Move its folder there, or write `under: Pricer`.", run.stdout)
        self.assertNotIn("Move its folder up", run.stdout)
        self.assertNotIn("Estimator", [a["name"] for a in self.spec(folder, "L0")["picture"]["areas"]])

    def test_a_part_an_owner_asks_from_a_step_view_stays_under_it(self):
        def two_calls(data):
            data["inside"]["Planner/plan"] = {"links": [{"from": "Split", "to": "tool", "via": "tool check", "carries": "a plan", "signature": "tool check"}]}
            data["problems"].append({"id": "P3", "goal": ["G1"], "problem": "x.", "decision": "y.", "changes": ["Split > tool"]})
        run, folder = self.build(two_calls)
        self.assertNotIn("LEVEL/OWNER Pricer", run.stdout)
        self.assertEqual(self.views(folder), ["L0", "L1-PLANNER", "L2-PLAN", "L3-PRICER"], run.stdout)
        self.assertIn("P1 home: Planner/plan/Pricer/price → L3-PRICER", run.stdout)
        self.assertEqual(self.spec(folder, "L3-PRICER")["caption"], "L3 · `Pricer` · in plan")

    def test_a_link_from_a_second_mode_is_drawn_in_that_mode_view(self):
        def review(data):
            self.second_mode(data)
            data["inside"]["Planner/review"]["links"] = [{"from": "Look", "to": "Pricer", "via": "pricer look", "carries": "a plan", "signature": "pricer look"}]
            data["problems"][-1]["changes"] = ["Look", "Look > Pricer"]
            data["problems"][1]["changes"].append("Planner/review")
        run, folder = self.build(review)
        self.assertIn("P3 home: Planner/review → L2-REVIEW", run.stdout)
        self.assertIn("L2-REVIEW", self.views(folder))

    @staticmethod
    def grouped(text):
        return text.replace("folder: shop/plan/price", "folder: shop/plan/tools/price")

    def test_a_base_folder_no_component_owns_groups_the_folders_below_it(self):
        run, _ = self.build(base=self.grouped)
        self.assertNotIn("DESIGN/FOLDER", run.stdout)
        self.assertIn("P1 home: Planner/Pricer/price → L2-PRICER", run.stdout)

    def test_a_change_that_writes_no_folder_is_not_checked_for_one(self):
        def reword(data):
            data["system"]["change"] = [{"id": "Pricer", "role": "prices each line"}]
            data["problems"][0]["changes"].append("Pricer")
        run, _ = self.build(reword, base=self.grouped)
        self.assertNotIn("DESIGN/FOLDER", run.stdout)

    def test_emptying_the_nearest_owned_folder_above_a_grouping_folder_is_refused(self):
        def move(data):
            data["system"]["change"] = [{"id": "Planner", "folder": "shop/planning"}]
            data["problems"][0]["changes"].append("Planner")
        run, _ = self.build(move, base=self.grouped)
        self.assertIn("REFUSED DESIGN/FOLDER Pricer: shop/plan is no root and no component's folder", run.stdout)

    def test_two_parts_that_ask_each_other_name_the_grid_refusal(self):
        def back(data):
            data["system"]["links"].append({"from": "Planner", "to": "Agent", "via": "ask back", "carries": "a question", "signature": "claude -p: a question"})
            data["problems"][1]["changes"].append("Planner > Agent")
        run, _ = self.build(back)
        self.assertIn("the who grid refused first: CURRENT/CUT: Agent and Planner ask each other", run.stdout + run.stderr)

    def test_a_lift_repeats_until_no_caller_sits_outside(self):
        def aide(data):
            data["system"]["add"].append({"id": "Aide", "kind": "process", "form": "program", "folder": "shop/plan/price/aide", "role": "helps", "purpose": "Helps."})
            data["system"]["links"] += [{"from": "Agent", "to": "Estimator", "via": "estimate now", "carries": "one line", "signature": "claude -p: one line"},
                                        {"from": "Estimator", "to": "Aide", "via": "aide help", "carries": "a line", "signature": "aide help"}]
        self.assertIsNone(self.diff(aide).owners.of["process:Aide"])

    def test_an_answer_is_no_call(self):
        def answer(text):
            return text.replace("edges:\n", "edges:\n- from: process:Agent\n  to: process:Pricer\n  kind: send\n  source: shop/SKILL.md:9\n  answers: true\n", 1)
        self.assertEqual(self.diff(lambda data: None, base=answer).owners.of["process:Pricer"], "process:Planner")

    def test_a_caller_the_part_owns_is_no_caller(self):
        def unasked(text):
            return text.replace("- from: part:Planner.plan.Split\n  to: process:Pricer\n  kind: send\n  source: shop/plan/plan.md:5\n  via: channel:pricer price\n", "")
        def back(data):
            data["system"]["links"].append({"from": "Estimator", "to": "Pricer", "via": "price again", "carries": "a line", "signature": "pricer price"})
        warnings = self.diff(back, base=unasked).owners.warnings
        self.assertIn("LEVEL/OWNER Pricer: no view of Planner draws its box, so none of its views is drawn: no step of Planner asks it. Have a step of Planner ask it.", warnings)

    def test_a_second_mode_view_that_draws_the_box_is_not_its_way_up(self):
        def review(data):
            self.second_mode(data)
            data["inside"]["Planner/review"]["links"] = [{"from": "Look", "to": "Pricer", "via": "pricer look", "carries": "a plan", "signature": "pricer look"}]
            data["problems"][-1]["changes"] = ["Look", "Look > Pricer"]
            data["problems"][1]["changes"].append("Planner/review")
        _, folder = self.build(review)
        self.assertIn("**Inside:** the box **Pricer** of L2 · `plan`.", (folder / "shop.v1.md").read_text())

    def test_the_first_mode_holds_a_part_whatever_order_the_sections_are_written_in(self):
        def maker(data, review_first):
            self.second_mode(data)
            data["system"]["add"].append({"id": "Maker", "kind": "process", "form": "agent", "folder": "shop/plan", "brief": "maker.md", "role": "makes one plan", "purpose": "Makes one plan."})
            data["inside"]["Planner/review"]["links"] = [{"from": "Look", "to": "Maker", "via": "remake", "carries": "a plan", "signature": "claude -p: a plan"}]
            plan = {"links": [{"from": "Write", "to": "Maker", "via": "make", "carries": "a plan", "signature": "claude -p: a plan"}]}
            data["inside"] = {"Planner/plan": plan, **data["inside"]} if not review_first else {**data["inside"], "Planner/plan": plan}
            data["problems"][-1]["changes"] += ["Maker", "Write > Maker", "Look > Maker"]
        holders = {self.diff(lambda data: maker(data, first)).owners.holder("process:Maker") for first in (False, True)}
        self.assertEqual(holders, {"part:Planner.plan"})

    def test_an_orphan_a_caller_lifts_says_why_it_rose(self):
        def maker(data):
            data["system"]["add"].append({"id": "Maker", "kind": "process", "form": "agent", "folder": "shop/plan", "brief": "maker.md", "role": "makes one plan", "purpose": "Makes one plan."})
            data["system"]["links"].append({"from": "Maker", "to": "Estimator", "via": "estimate fast", "carries": "one line", "signature": "claude -p: one line"})
            data["problems"][0]["changes"] += ["Maker", "Maker > Estimator"]
        self.assertIn("LEVEL/OWNER Estimator: no view of Planner draws its box, so none of its views is drawn: "
                      "Maker calls it from outside Pricer, so it rises to Planner, where no step asks it. Move its folder up.", self.diff(maker).owners.warnings)

    def test_a_diff_prints_the_orphan_its_step_view_folds(self):
        def crowd(data):
            for name in ("Maker", "Taker"):
                data["system"]["add"].append({"id": name, "kind": "process", "form": "agent", "folder": "shop/plan", "brief": f"{name.lower()}.md", "role": "makes one plan", "purpose": "Makes one plan."})
            data["inside"]["Planner/plan"] = {"links": [{"from": "Split", "to": name, "via": name.lower(), "carries": "a plan", "signature": "claude -p: a plan"} for name in ("Maker", "Taker")]}
            data["problems"][0]["changes"] += ["Maker", "Taker", "Split > Maker", "Split > Taker"]
        run, _ = self.build(crowd)
        self.assertRegex(run.stdout, r"WARN LEVEL/OWNER \w+: no view of Planner draws its box, so none of its views is drawn: L2-PLAN folds the call that draws it. Split the step that asks it.")

    def test_a_change_that_writes_only_a_brief_places_the_part(self):
        def brief(data):
            data["system"]["change"] = [{"id": "Pricer", "folder": "shop/plan/pricing"}, {"id": "Estimator", "brief": "estimate.md"}]
            data["problems"][0]["changes"] += ["Pricer", "Estimator"]
        run, _ = self.build(brief)
        self.assertNotIn("DESIGN/FOLDER", run.stdout)

    def test_a_new_program_may_sit_in_a_grouping_folder(self):
        def maker(data):
            data["system"]["add"].append({"id": "Maker", "kind": "process", "form": "program", "folder": "shop/plan/tools/make", "role": "makes one plan", "purpose": "Makes one plan."})
            data["inside"]["Planner/plan"] = {"links": [{"from": "Split", "to": "Maker", "via": "maker go", "carries": "a plan", "signature": "maker go"}]}
            data["problems"][1]["changes"] += ["Maker", "Split > Maker"]
        run, _ = self.build(maker, base=self.grouped)
        self.assertNotIn("DESIGN/FOLDER", run.stdout)
        self.assertEqual(self.diff(maker, base=self.grouped).owners.of["process:Maker"], "process:Planner")

    def test_a_new_agent_brief_may_sit_in_a_grouping_folder(self):
        def helper(data):
            data["system"]["add"].append({"id": "Helper", "kind": "process", "form": "agent", "folder": "shop/plan/agents", "brief": "helper.md", "role": "helps one plan", "purpose": "Helps with one plan."})
            data["inside"]["Planner/plan"] = {"links": [{"from": "Split", "to": "Helper", "via": "help", "carries": "a plan", "signature": "claude -p: a plan"}]}
            data["problems"][1]["changes"] += ["Helper", "Split > Helper"]
        run, _ = self.build(helper)
        self.assertNotIn("DESIGN/FOLDER", run.stdout)
        self.assertEqual(self.diff(helper).owners.of["process:Helper"], "process:Planner")

    def test_a_one_mode_component_draws_the_entry_of_its_first_caller_only(self):
        def busy(data):
            data["inside"]["Planner/plan"] = {"links": [{"from": "Split", "to": "tool", "via": "tool check", "carries": "a plan", "signature": "tool check"}]}
            data["system"]["links"].append({"from": "Auditor", "to": "Planner", "via": "replan", "carries": "findings", "signature": "claude -p: findings"})
            data["problems"][1]["changes"] += ["Split > tool", "Auditor > Planner"]
        _, folder = self.build(busy)
        self.assertEqual(self.spec(folder, "L2-PLAN")["picture"]["in"], [{"queues": ["plan"], "to": "Split", "far": "← Agent"}])

    def test_a_modes_view_draws_a_proposed_step_call_from_its_edge_orange(self):
        def maker(data):
            data["system"]["add"].append({"id": "Maker", "kind": "process", "form": "program", "role": "makes one plan", "purpose": "Makes one plan."})
            data["inside"]["Planner/plan"] = {"links": [{"from": "Split", "to": "Maker", "via": "maker go", "carries": "a plan", "signature": "maker go"}]}
            data["problems"][1]["changes"] += ["Maker", "Split > Maker"]
        _, folder = self.build(maker)
        outs = {o["far"]: o.get("status") for o in self.spec(folder, "L1-PLANNER")["picture"]["out"]}
        self.assertEqual(outs["→ Maker"], "proposed")

    def test_warnings_wait_until_no_owner_is_refused(self):
        def loop(data):
            data["system"]["change"] = [{"id": "Planner", "under": "Estimator"}, {"id": "Estimator", "under": "Planner"}]
            data["problems"][0]["changes"] += ["Planner", "Estimator"]
        run, _ = self.build(loop)
        self.assertIn("REFUSED LEVEL/OWNER", run.stdout)
        self.assertNotIn("WARN", run.stdout)

    def test_the_too_high_advice_names_no_under_that_would_be_refused(self):
        def middle(data):
            data["system"]["change"] = [{"id": "Estimator", "folder": "shop/plan", "brief": "estimator.md"}]
            data["inside"]["Pricer/price"]["links"] = []
            data["system"]["links"].append({"from": "Pricer", "to": "Estimator", "via": "estimate", "carries": "one line", "signature": "claude -p: one line"})
            data["problems"][0]["changes"] = ["Price", "Estimator", "Pricer > Estimator"]
        warnings = self.diff(middle).owners.warnings
        self.assertIn("LEVEL/OWNER Estimator: no view of Planner draws its box, so none of its views is drawn: no step of Planner asks it, and only Pricer (L1) calls it. Move its folder there.", warnings)

    def test_a_caller_that_rises_lifts_what_it_calls(self):
        def chain(data):
            data["system"]["links"] += [{"from": "Agent", "to": "Estimator", "via": "estimate now", "carries": "one line", "signature": "claude -p: one line"},
                                        {"from": "Estimator", "to": "Pricer", "via": "price again", "carries": "a line", "signature": "pricer price"}]
        cut = self.diff(chain)
        self.assertIsNone(cut.owners.of["process:Pricer"])
        self.assertIn("LEVEL/OWNER Pricer: drawn at L0, its folder says L1, because Estimator calls it. Move its folder up.", cut.owners.warnings)

    def test_a_lift_warning_counts_the_level_its_folder_gives(self):
        def both(data):
            data["system"]["links"] += [{"from": "Agent", "to": "Estimator", "via": "estimate now", "carries": "one line", "signature": "claude -p: one line"},
                                        {"from": "Agent", "to": "Pricer", "via": "price now", "carries": "a plan", "signature": "pricer price"}]
        cut = self.diff(both)
        self.assertIn("LEVEL/OWNER Estimator: drawn at L0, its folder says L2, because Agent calls it. Move its folder up.", cut.owners.warnings)

    def test_an_under_inside_itself_is_refused(self):
        def loop(data):
            data["system"]["change"] = [{"id": "Planner", "under": "Estimator"}]
            data["problems"][0]["changes"].append("Planner")
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder)
        shutil.copytree(HERE / "folders", folder, dirs_exist_ok=True)
        path = folder / "shop.design.yaml"
        data = yaml.safe_load(path.read_text())
        loop(data)
        path.write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True))
        run = subprocess.run([sys.executable, str(DRAFTER), "build", str(folder / "shop"), "--no-png"], capture_output=True, text=True, timeout=60)
        self.assertEqual(run.returncode, 2, run.stdout)
        self.assertIn("REFUSED LEVEL/OWNER Planner: `under: Estimator` puts it inside itself; drop the `under`", run.stdout)

    def test_a_file_between_two_parts_that_share_a_line_is_not_drawn_again(self):
        def plans(data):
            data["system"]["add"].append({"id": "plans", "kind": "store", "form": "file", "path": "plans/<id>.md", "role": "holds plans", "purpose": "One plan per file."})
            data["system"]["links"] += [{"from": "Agent", "to": "plans", "signature": "plans/<id>.md"},
                                        {"from": "Planner", "to": "plans", "kind": "read", "signature": "plans/<id>.md"}]
            data["problems"][1]["changes"] += ["plans", "Agent > plans", "Planner > plans"]
        run, folder = self.build(plans)
        self.assertIn("`plans` from `Agent` to `Planner`: the two already share a line", (folder / "shop.design.md").read_text())
        flows = self.spec(folder, "L0")["picture"]["flow"]
        self.assertEqual(sum(1 for flow in flows if {flow["from"], flow["to"]} == {"Agent", "Planner"}), 1)


class Flows(unittest.TestCase):
    """A diff over an agent whose `Flow` rows run its modes: `diff`, then `show`; `implement` from `Brief`, `Drift` or `Send`."""

    def build(self, edit=None):
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder)
        shutil.copytree(HERE / "flows", folder, dirs_exist_ok=True)
        path = folder / "agent.design.yaml"
        data = yaml.safe_load(path.read_text())
        if edit:
            edit(data)
        path.write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True))
        run = subprocess.run([sys.executable, str(DRAFTER), "build", str(folder / "agent"), "--no-png"], capture_output=True, text=True)
        self.assertNotIn("Traceback", run.stderr)
        self.assertNotEqual(run.returncode, 2, run.stdout)
        return run, folder

    def test_a_user_asks_a_mode_with_no_area_left_of_it(self):
        _, folder = self.build()
        picture = yaml.safe_load((folder / "agent.L1-AGENT.view.yaml").read_text())["picture"]
        place = {a["name"]: (a["row"], a["col"]) for a in picture["areas"]}
        asked = {i["to"] for i in picture["in"]}
        self.assertIn("implement", asked)
        for name in asked:
            self.assertFalse([other for other, (row, col) in place.items() if row == place[name][0] and col < place[name][1]], name)

    def test_a_flow_row_naming_a_removed_step_enters_at_the_first_step_left(self):
        def gone(data):
            data["inside"]["Agent/diff"]["remove"] = [{"id": "Change"}]
            data["problems"][0]["changes"].append("Change")
        run, _ = self.build(gone)
        self.assertIn("P1 home: Agent/diff → L2-DIFF", run.stdout)

    def test_a_removed_mode_leaves_its_flow_rows(self):
        def gone(data):
            data["inside"]["Agent"] = {"remove": [{"id": "show"}]}
            data["problems"][0]["changes"].append("show")
        run, _ = self.build(gone)
        self.assertIn("P1 home: Agent → L1-AGENT", run.stdout)

    def test_a_mode_left_with_no_steps_builds(self):
        def empty(data):
            data["inside"]["Agent/show"] = {"remove": [{"id": step} for step in ("Render", "Look", "Read", "Reply")]}
            data["problems"][0]["changes"] += ["Render", "Look", "Read", "Reply"]
        run, _ = self.build(empty)
        self.assertIn("P1 home: Agent → L1-AGENT", run.stdout)

    def test_a_new_step_a_user_event_enters_takes_its_own_guard(self):
        def entered(data):
            data["inside"]["Agent/diff"]["add"] = [{"id": "Ask", "kind": "part", "form": "step", "guard": "agent-only · FLOW/DISCUSS · user", "role": "asks once", "purpose": "Asks the user once."}]
            data["inside"]["Agent/diff"]["links"] = [{"from": "User", "to": "Ask", "via": "diff", "signature": "the user says diff"}]
            data["problems"][0]["changes"] += ["Ask", "User > Ask"]
        _, folder = self.build(entered)
        self.assertIn("| User | Ask | `diff` | — | — | proposed | agent-only · FLOW/DISCUSS · user |", (folder / "agent.design.md").read_text())


class CurrentFolders(unittest.TestCase):
    """`draw-from-code` on a skill whose Planner owns `plan/` and whose programs own folders below it, with every note worded."""

    PRICER = {"plan/price": "pricer"}

    def draw(self, plan="1. **Split.** Run `pricer price <order>`.\n2. **Write.** Write the plan.\n", programs=PRICER, flow=True, files=None):
        root = Path(tempfile.mkdtemp()) / "shop"
        self.addCleanup(shutil.rmtree, root.parent)
        (root / "plan").mkdir(parents=True)
        flows = ("\n## Flow\n\n| State | On disk | Event | Runs | Next | Guard |\n| --- | --- | --- | --- | --- | --- |\n"
                 "| Idle | nothing | `ask`: the user asks for a plan | [ask.md](ask.md) from **Plan**, then [show.md](show.md) | Idle | — |\n")
        (root / "SKILL.md").write_text("# shop\n" + (flows if flow else "") +
                                       "\n## Modes\n\n| Mode | When | Does |\n| --- | --- | --- |\n| [ask.md](ask.md) | the user asks for a plan | plans |\n"
                                       + ("| [show.md](show.md) | a plan is ready | shows it |\n" if flow else "") +
                                       "\n## Where agents remain\n\n| Agent | Count | For | Gets | Returns |\n| --- | --- | --- | --- | --- |\n"
                                       "| Agent | 1 | the reply | — | — |\n| Planner | 1 | a plan | `order` | `plan` |\n")
        (root / "ask.md").write_text("# ask\n\n1. **Plan.** Start one Planner agent with the order.\n")
        (root / "show.md").write_text("# show\n\n1. **Show.** Reply to the user.\n")
        (root / "plan" / "plan.md").write_text("# Planner\n\n" + plan)
        for folder, program in programs.items():
            (root / folder).mkdir(parents=True)
            (root / folder / f"{folder.rpartition('/')[2]}.md").write_text(f"# {program.title()}\n\n1. **Load.** Read the order.\n2. **Save.** Write the result.\n")
            (root / folder / program).write_text("#!/bin/sh\n")
            (root / folder / program).chmod(0o755)
        for path, text in (files or {}).items():
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            (root / path).write_text(text)
        out = root.parent / "out"
        out.mkdir()
        command = [sys.executable, str(DRAFTER), "draw-from-code", str(root), str(out / "shop"), "--with", str(HERE.parent), "--no-png"]
        subprocess.run(command, capture_output=True, text=True)
        self.word_every_note(out / "shop.notes.yaml")
        run = subprocess.run(command, capture_output=True, text=True)
        self.assertNotIn("Traceback", run.stderr)
        return run

    @staticmethod
    def word_every_note(path):
        notes = yaml.safe_load(path.read_text())
        notes["overview"] = "The shop turns an order into a plan. The Agent asks a Planner, which runs its programs."
        for entry in notes["roles"].values():
            entry.update({key: entry.get(key) or text for key, text in (("text", "does one job"), ("purpose", "Does one job."), ("closed", "Nothing deeper. It runs alone."))
                          if key in entry or key == "text"})
        for key in list(notes["cargo"]) + [f"reply:{key}" for key in notes["cargo"] if key.startswith("channel:")]:
            notes["cargo"].setdefault(key, {})["text"] = notes["cargo"].get(key, {}).get("text") or "a plan"
        for entry in notes["shows"].values():
            entry["text"] = entry.get("text") or "You get a plan."
        path.write_text(yaml.safe_dump(notes, sort_keys=False, allow_unicode=True))

    def views(self, run):
        return next(line for line in run.stdout.splitlines() if line.startswith("current ")).split(" → ")[1].split(", ")

    def test_a_pipeline_one_level_below_l0_names_no_caller(self):
        run = self.draw(plan="1. **Split.** Run `pricer price <order>`.\n2. **Write.** Run `design-drafter check`.\n")
        self.assertEqual(self.views(run), ["L0", "L1-AGENT", "L1-PLANNER", "L2-ASK", "L2-SHOW", "L2-PRICER"], run.stdout)
        self.assertNotIn("LEVEL/CARRY", run.stdout)

    def test_a_step_view_holds_the_box_its_step_asks(self):
        run = self.draw(plan="1. **Split.** Run `pricer price <order>`, then `pricer check <order>`.\n2. **Write.** Write the plan.\n")
        self.assertEqual(self.views(run)[-2:], ["L2-RUN", "L3-PRICER"], run.stdout)
        self.assertNotIn("ASSERT", run.stdout)

    def test_a_one_mode_folder_component_draws_the_command_its_step_sends_outside(self):
        run = self.draw(plan="1. **Split.** Run `design-drafter check <d>`, then `pricer price <order>`.\n2. **Write.** Write the plan.\n")
        self.assertIn("L1-PLANNER", self.views(run), run.stdout)
        self.assertNotIn("ASSERT", run.stdout)

    def test_a_one_step_mode_draws_its_title_clear_of_its_label(self):
        run = self.draw()
        self.assertIn("L2-SHOW", self.views(run), run.stdout)
        self.assertNotIn("ASSERT", run.stdout)

    def test_a_one_step_mode_widens_its_frame_to_hold_the_moved_label(self):
        from drafterlib.design import Design
        from drafterlib.kinds import make_view
        from drafterlib.svg import text_width
        run = self.draw()
        out = Path(run.args[4]).parent
        spec = yaml.safe_load((out / "shop.L2-SHOW.view.yaml").read_text())
        view = make_view(spec, Design(out, ""))
        view.place()
        self.assertLessEqual(view.label_x + text_width(spec["picture"]["label"], "kind") + 16, view.frame_right)

    def test_a_step_view_keeps_the_call_that_draws_an_owned_box(self):
        run = self.draw(plan="1. **Split.** Run `design-drafter check`, `design-drafter build`, then `pricer price <order>`.\n2. **Write.** Write the plan.\n")
        self.assertIn("L3-PRICER", self.views(run), run.stdout)
        self.assertNotIn("DOC/ZOOM", run.stdout)

    def test_a_part_whose_call_folds_is_an_orphan(self):
        run = self.draw(plan="1. **Split.** Run `pricer price <order>`, `taxer tax <order>`, then `shipper ship <order>`.\n2. **Write.** Write the plan.\n",
                        programs={"plan/price": "pricer", "plan/tax": "taxer", "plan/ship": "shipper"})
        self.assertIn("WARN LEVEL/OWNER shipper: no view of Planner draws its box, so none of its views is drawn: L2-RUN folds the call that draws it.", run.stdout)
        self.assertNotIn("L3-SHIPPER", self.views(run))
        self.assertNotIn("DOC/ZOOM", run.stdout)

    def test_the_parts_inside_an_orphan_draw_no_view_and_no_warning_of_their_own(self):
        run = self.draw(plan="1. **Split.** Split the order.\n2. **Write.** Write the plan.\n",
                        programs={"plan/price/tax": "taxer", "plan/price/ship": "shipper", "plan/price/box": "boxer"},
                        files={"plan/price/price.md": "# Pricer\n\n1. **Load.** Run `taxer tax <order>`, `shipper ship <order>`, then `boxer box <order>`.\n2. **Save.** Write the result.\n"})
        self.assertIn("WARN LEVEL/OWNER Pricer: no view of Planner draws its box", run.stdout)
        self.assertEqual(run.stdout.count("WARN LEVEL/OWNER"), 1, run.stdout)
        self.assertEqual([view for view in self.views(run) if view.endswith(("PRICER", "TAXER", "SHIPPER", "BOXER"))], [])

    def test_a_part_no_step_asks_draws_no_view(self):
        run = self.draw(plan="1. **Split.** Split the order.\n2. **Write.** Write the plan.\n")
        self.assertIn("WARN LEVEL/OWNER pricer: no view of Planner draws its box, so none of its views is drawn: no step of Planner asks it.", run.stdout)
        self.assertNotIn("L2-PRICER", self.views(run))
        self.assertNotIn("DOC/ZOOM", run.stdout)

    def test_the_notes_ask_no_word_for_an_orphan_view(self):
        run = self.draw(plan="1. **Split.** Split the order.\n2. **Write.** Write the plan.\n")
        notes = yaml.safe_load(Path(run.args[4] + ".notes.yaml").read_text())
        self.assertNotIn("L2-PRICER", notes["shows"])
        self.assertNotIn("part:pricer.run.Load", notes["roles"])

    def test_a_mode_the_user_asks_is_no_pipeline(self):
        run = self.draw(flow=False)
        self.assertEqual(self.views(run)[:4], ["L0", "L1-AGENT", "L1-PLANNER", "L2-ASK"], run.stdout)

    def test_a_folder_no_component_owns_starts_at_the_owner_above(self):
        run = self.draw(programs={"plan/tools/price": "pricer"})
        self.assertIn("L2-PRICER", self.views(run))


class ExtractFolders(unittest.TestCase):
    """`draw-from-code` reads a sub-folder that holds `<folder>.md` as one component, with its folder, its one skill and its agents."""

    def test_sub_folders_are_components(self):
        from drafterlib.extract_skill import extract
        root = Path(tempfile.mkdtemp()) / "shop"
        self.addCleanup(shutil.rmtree, root.parent)
        (root / "plan" / "price").mkdir(parents=True)
        (root / "SKILL.md").write_text("# shop\n\n## Where agents remain\n\n| Agent | Count | For | Gets | Returns |\n| --- | --- | --- | --- | --- |\n| Agent | 1 | the reply | — | — |\n")
        (root / "plan" / "plan.md").write_text("# Planner\n\n1. **Split.** Run `pricer price <order>` and keep the prices.\n"
                                               "\n## Where agents remain\n\n| Agent | Count | For | Gets | Returns |\n| --- | --- | --- | --- | --- |\n| Scout | 1 | a look | `look` | `notes` |\n")
        (root / "plan" / "scout.md").write_text("# Scout\n")
        (root / "plan" / "price" / "price.md").write_text("# Pricer\n\n1. **Load.** Read the order.\n")
        (root / "plan" / "price" / "pricer").write_text("#!/bin/sh\n")
        (root / "plan" / "price" / "pricer").chmod(0o755)
        facts = extract([root, HERE.parent])
        self.assertEqual(facts.nodes["process:Agent"]["folder"], "shop")
        self.assertEqual({k: facts.nodes["process:Planner"].get(k) for k in ("form", "folder")}, {"form": "agent", "folder": "shop/plan"})
        self.assertEqual({k: facts.nodes["process:pricer"].get(k) for k in ("form", "folder")}, {"form": "program", "folder": "shop/plan/price"})
        self.assertEqual({k: facts.nodes["process:Scout"].get(k) for k in ("folder", "brief")}, {"folder": "shop/plan", "brief": "scout.md"})
        self.assertEqual(facts.nodes["part:Planner.run"]["owner"], "process:Planner")
        self.assertIn(("part:Planner.run.Split", "process:pricer", "channel:pricer price"), [(e["from"], e["to"], e.get("via")) for e in facts.edges])


    def test_an_agent_with_no_brief_file_owns_no_folder(self):
        from drafterlib.extract_skill import extract
        root = Path(tempfile.mkdtemp()) / "shop"
        self.addCleanup(shutil.rmtree, root.parent)
        (root / "plan").mkdir(parents=True)
        (root / "SKILL.md").write_text("# shop\n\n## Where agents remain\n\n| Agent | Count | For | Gets | Returns |\n| --- | --- | --- | --- | --- |\n| Agent | 1 | the reply | — | — |\n")
        (root / "plan" / "plan.md").write_text("# Planner\n\n1. **Split.** Split the order.\n"
                                               "\n## Where agents remain\n\n| Agent | Count | For | Gets | Returns |\n| --- | --- | --- | --- | --- |\n| Helper | 1 | a look | `look` | `notes` |\n")
        facts = extract([root, HERE.parent])
        self.assertNotIn("folder", facts.nodes["process:Helper"])
        self.assertEqual(facts.nodes["process:Planner"]["folder"], "shop/plan")


if __name__ == "__main__":
    unittest.main()

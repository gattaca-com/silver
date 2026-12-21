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


class Folders(unittest.TestCase):
    """A component starts at its folder's owner and rises past each caller outside it (`LEVEL/OWNER`): Pricer sits in Planner's folder, Estimator in Pricer's."""

    def build(self, edit=None):
        folder = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, folder)
        shutil.copytree(HERE / "folders", folder, dirs_exist_ok=True)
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
        self.assertEqual(spec["lines"]["higher"], [{"name": "tool", "home": "L0"}])
        self.assertEqual(spec["folder"], "shop/plan")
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


if __name__ == "__main__":
    unittest.main()

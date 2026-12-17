import re
import shutil
import subprocess
import sys
import tempfile
import unittest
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


if __name__ == "__main__":
    unittest.main()

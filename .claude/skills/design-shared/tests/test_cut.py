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

    @unittest.expectedFailure
    def test_adding_a_mode_builds(self):
        run, folder = self.build()
        self.assertEqual(run.returncode, 0, run.stdout)
        self.assertNotIn("ASSERT", run.stdout)
        self.assertEqual(yaml.safe_load((folder / "tiny.doc.yaml").read_text())["views"], ["L0", "L1-TOOL", "L2-RUN"])


if __name__ == "__main__":
    unittest.main()

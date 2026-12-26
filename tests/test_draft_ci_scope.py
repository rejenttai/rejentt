"""Test draft-only scope selection against real local Git histories."""
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/plan-draft-ci.py"
spec = importlib.util.spec_from_file_location("draft_ci", SCRIPT)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class DraftScopeTests(unittest.TestCase):
    def test_only_proven_leaf_paths_are_focused(self):
        cases = [
            (["docs/native-sandbox-migration.md"], "draft-docs"),
            (["crates/rejentt-sandbox/src/linux/contained_run/launch.rs", "README.md"], "draft-linux"),
            (["src/tools/process/host/windows.rs"], "draft-windows"),
            (["crates/rejentt-sandbox/vendor/windows/rejentt-windows-sandbox/src/wfp.rs"], "draft-windows"),
            (["src/tools/process/host/windows.rs", "crates/rejentt-sandbox/src/linux.rs"], "full"),
            (["crates/rejentt-sandbox/src/lib.rs"], "full"),
            (["Cargo.lock"], "full"),
            ([".github/workflows/verify.yml"], "full"),
            (["docs/third-party-licenses.md"], "full"),
            (["src/brain/providers/compatible.rs"], "full"),
            ([], "full"),
        ]
        for paths, expected in cases:
            with self.subTest(paths=paths):
                self.assertEqual(module.classify(paths), expected)

    def test_real_git_delta_and_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = Path.cwd()
            try:
                os.chdir(tmp)
                def git(*args):
                    return subprocess.check_output(["git", *args], stderr=subprocess.DEVNULL).decode().strip()
                git("init", "-b", "main")
                git("config", "user.name", "CI fixture")
                git("config", "user.email", "ci@example.invalid")
                Path("README.md").write_text("base\n")
                git("add", ".")
                git("commit", "-m", "base")
                base = git("rev-parse", "HEAD")
                git("checkout", "-b", "draft")
                Path("README.md").write_text("changed\n")
                git("commit", "-am", "docs")
                head = git("rev-parse", "HEAD")
                git("checkout", "main")
                git("merge", "--no-ff", "draft", "-m", "synthetic merge")
                self.assertEqual(module.select(base, head, base), "draft-docs")
                self.assertEqual(module.select("bad", head, base), "full")
                self.assertEqual(module.select(head, head, base), "full")
                self.assertEqual(module.select(base, head, head), "full")
                self.assertEqual(module.select("0" * 40, head, base), "full")
                git("checkout", "draft")
                self.assertEqual(module.select(base, head, base), "full")
            finally:
                os.chdir(old)


if __name__ == "__main__":
    unittest.main()

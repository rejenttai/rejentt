"""Check the dependency audit triggers for shipped nested crate inputs."""
from pathlib import Path
import re
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[1]


class AuditPathsTests(unittest.TestCase):
    def test_main_and_pr_cover_shipped_manifests_and_provenance(self):
        workflow = (ROOT / ".github/workflows/audit.yml").read_text(encoding="utf-8")
        for event in ("push", "pull_request"):
            with self.subTest(event=event):
                block = re.search(rf"(?m)^  {event}:\n((?:    .*\n)+)", workflow)
                self.assertIsNotNone(block)
                paths = re.findall(r"(?m)^      - (\S+)$", block[1].split("    paths:\n")[1])
                # Git's anchored glob pathspecs support the **/ and /** forms
                # used in these filters. Test real tracked files, not just tokens.
                selected = subprocess.check_output(
                    ["git", "ls-files", "--", *[f":(glob){p}" for p in paths]],
                    cwd=ROOT, text=True,
                ).splitlines()
                self.assertTrue({
                    "Cargo.lock",
                    "examples/opentui-shell/Cargo.lock",
                    "crates/rejentt-bwrap/Cargo.toml",
                    "crates/rejentt-bwrap/UPSTREAM.md",
                    "crates/rejentt-bwrap/vendor/bubblewrap/COPYING",
                    "crates/rejentt-sandbox/Cargo.toml",
                    "crates/rejentt-sandbox/vendor/windows/rejentt-pty/Cargo.toml",
                    "crates/rejentt-sandbox/vendor/windows/rejentt-windows-mxc-sandbox/LICENSE-MIT",
                    "vendor/registry-notices/manifest.json",
                    "NOTICE",
                }.issubset(selected))
                # New first-party crate locks and notices may live outside vendor/.
                for pattern in ("crates/**/Cargo.lock", "crates/**/LICENSE*",
                                "crates/**/COPYING*", "crates/**/NOTICE*"):
                    self.assertIn(pattern, paths)
                self.assertNotIn("src/main.rs", selected)
                self.assertNotIn("tests/fixtures/context_model_eval/bug_clock_minutes/Cargo.toml", selected)


if __name__ == "__main__":
    unittest.main()

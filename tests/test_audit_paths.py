"""Check the shared dependency audit inputs for shipped nested crate files."""
import json
from pathlib import Path
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[1]


class AuditPathsTests(unittest.TestCase):
    def test_registry_covers_shipped_manifests_and_provenance(self):
        registry = json.loads(
            (ROOT / ".github/ci-workflows.json").read_text(encoding="utf-8")
        )
        paths = registry["workflows"]["audit.yml"]["jobs"]["audit-suites"]["inputs"]
        # Git's anchored glob pathspecs support the **/ and /** forms used by
        # the impact registry. Test real tracked files, not just tokens.
        selected = subprocess.check_output(
            ["git", "ls-files", "--", *[f":(glob){p}" for p in paths]],
            cwd=ROOT, text=True,
        ).splitlines()
        self.assertTrue({
            "Cargo.lock",
            "examples/opentui-shell/Cargo.lock",
            "examples/opentui-shell/Cargo.toml",
            "crates/rejentt-bwrap/Cargo.toml",
            "crates/rejentt-bwrap/UPSTREAM.md",
            "crates/rejentt-bwrap/vendor/bubblewrap/COPYING",
            "crates/rejentt-sandbox/Cargo.toml",
            "crates/rejentt-sandbox/vendor/windows/rejentt-pty/Cargo.toml",
            "crates/rejentt-sandbox/vendor/windows/rejentt-windows-mxc-sandbox/LICENSE-MIT",
            "vendor/registry-notices/manifest.json",
            "NOTICE",
        }.issubset(selected))
        # New first-party crate manifests, locks and notices remain in scope.
        for pattern in ("examples/**/Cargo.lock", "crates/**/Cargo.lock",
                        "crates/**/LICENSE*", "crates/**/COPYING*",
                        "crates/**/NOTICE*"):
            self.assertIn(pattern, paths)
        self.assertNotIn("src/main.rs", selected)
        self.assertNotIn("tests/fixtures/context_model_eval/bug_clock_minutes/Cargo.toml", selected)


if __name__ == "__main__":
    unittest.main()

"""Check the shared dependency audit inputs for shipped nested crate files."""
import importlib.util
import json
from pathlib import Path
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("ci_job_plan", ROOT / "scripts/ci_job_plan.py")
PLAN = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PLAN)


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
        self.assertIn("scripts/check-crossterm-backport.py", paths)
        instances = PLAN._job_instances(registry)
        root = instances["audit.yml::audit-suites[suite=root]"]
        opentui = instances["audit.yml::audit-suites[suite=opentui]"]

        def selects(instance, path):
            return (
                any(PLAN.input_matches(pattern, path) for pattern in instance["effective_inputs"])
                and not any(PLAN.input_matches(pattern, path) for pattern in instance["excluded_inputs"])
            )

        self.assertFalse(selects(root, "examples/opentui-shell/Cargo.toml"))
        self.assertTrue(selects(opentui, "examples/opentui-shell/Cargo.toml"))
        self.assertFalse(selects(root, "scripts/check-crossterm-backport.py"))
        self.assertTrue(selects(opentui, "scripts/check-crossterm-backport.py"))
        self.assertNotIn("src/main.rs", selected)
        self.assertNotIn("tests/fixtures/context_model_eval/bug_clock_minutes/Cargo.toml", selected)


if __name__ == "__main__":
    unittest.main()

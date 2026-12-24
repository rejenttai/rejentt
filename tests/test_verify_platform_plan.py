"""Execute the real Verify planner and aggregate gate without network access."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
from textwrap import dedent
import unittest

WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/verify.yml"
PLATFORMS = [
    {"os": "ubuntu-22.04", "run_catalog": True},
    {"os": "macos-15", "run_catalog": False},
    {"os": "windows-latest", "run_catalog": False},
]


class WorkflowPauseTests(unittest.TestCase):
    # Exercise the actual planner shell step, rather than a second policy
    # implementation. No checkout, network, or GitHub credentials needed.
    def select(self, event, full="false", paused="true", measure="false"):
        source = WORKFLOW.read_text(encoding="utf-8")
        step = source.split("      - name: Select platform verification scope\n", 1)[1]
        shell = dedent(step.split("        run: |\n", 1)[1].split("  verify-platforms:\n", 1)[0])
        with tempfile.TemporaryDirectory() as tmp:
            out, summary = Path(tmp) / "out", Path(tmp) / "summary"
            env = {
                **os.environ,
                "GITHUB_EVENT_NAME": event,
                "MACOS_CI_PAUSED": paused,
                "FULL_PLATFORMS": full,
                "MEASURE_PERFORMANCE": measure,
                "GITHUB_OUTPUT": str(out),
                "GITHUB_STEP_SUMMARY": str(summary),
            }
            result = subprocess.run(["bash", "-c", shell], env=env, capture_output=True, text=True)
            values = (
                dict(line.split("=", 1) for line in out.read_text().splitlines())
                if out.exists()
                else {}
            )
            return result.returncode, values, summary.read_text() if summary.exists() else ""

    def test_normal_events_require_linux_and_windows_without_macos(self):
        for event in ("pull_request", "push", "workflow_dispatch"):
            with self.subTest(event=event):
                code, values, summary = self.select(event)
                self.assertEqual(code, 0)
                self.assertEqual(values["scope"], "macos-paused")
                self.assertEqual(
                    json.loads(values["matrix"])["include"],
                    [PLATFORMS[0], PLATFORMS[2]],
                )
                self.assertIn("NOT_RUN", summary)

    def test_only_manual_full_qualification_overrides_pause(self):
        code, values, _ = self.select("workflow_dispatch", full="true")
        self.assertEqual(code, 0)
        self.assertEqual(values["scope"], "full")
        self.assertEqual(json.loads(values["matrix"])["include"], PLATFORMS)
        _, values, _ = self.select("pull_request", full="true")
        self.assertEqual(values["scope"], "macos-paused")

    def test_performance_measurement_requires_full_platforms(self):
        code, values, summary = self.select("workflow_dispatch", measure="true")
        self.assertNotEqual(code, 0)
        self.assertFalse(values)
        self.assertFalse(summary)
        code, values, summary = self.select(
            "workflow_dispatch", full="true", measure="true"
        )
        self.assertEqual(code, 0)
        self.assertEqual(values["scope"], "full")
        self.assertEqual(json.loads(values["matrix"])["include"], PLATFORMS)
        self.assertIn("explicit manual qualification", summary)

    def test_restore_and_invalid_policy(self):
        for event in ("pull_request", "push", "workflow_dispatch"):
            with self.subTest(event=event):
                code, values, _ = self.select(event, paused="false")
                self.assertEqual(code, 0)
                self.assertEqual(values["scope"], "full")
                self.assertEqual(json.loads(values["matrix"])["include"], PLATFORMS)
        code, values, _ = self.select("push", paused="invalid")
        self.assertNotEqual(code, 0)
        self.assertFalse(values)



class AggregateGateTests(unittest.TestCase):
    def gate(
        self,
        scope,
        plan="success",
        platform="success",
        event="workflow_dispatch",
        windows11="success",
    ):
        source = WORKFLOW.read_text(encoding="utf-8")
        step = source.split("      - name: Require all selected platform checks to pass\n", 1)[1]
        shell = dedent(step.split("        run: |\n", 1)[1])
        with tempfile.TemporaryDirectory() as tmp:
            summary = Path(tmp) / "summary"
            env = {
                **os.environ,
                "PLAN_RESULT": plan,
                "RUN_EVENT": event,
                "PLATFORM_SCOPE": scope,
                "PLATFORM_RESULT": platform,
                "WINDOWS11_NATIVE_SANDBOX_RESULT": windows11,
                "GITHUB_STEP_SUMMARY": str(summary),
            }
            result = subprocess.run(["bash", "-c", shell], env=env, capture_output=True, text=True)
            return result.returncode, summary.read_text()

    def test_successful_selected_platforms(self):
        cases = (
            ("full", "workflow_dispatch"),
            ("macos-paused", "pull_request"),
            ("macos-paused", "push"),
        )
        for scope, event in cases:
            with self.subTest(scope=scope, event=event):
                code, summary = self.gate(scope, event=event)
                self.assertEqual(code, 0)
                self.assertEqual("NOT_RUN" in summary, scope == "macos-paused")

    def test_unsuccessful_dependencies_never_pass(self):
        for scope in ("full", "macos-paused"):
            for result in ("failure", "cancelled", "skipped", ""):
                with self.subTest(scope=scope, result=result):
                    self.assertNotEqual(self.gate(scope, plan=result)[0], 0)
                    self.assertNotEqual(self.gate(scope, platform=result)[0], 0)

    def test_invalid_or_removed_scope_never_passes(self):
        for scope in ("", "unknown", "linux-only"):
            with self.subTest(scope=scope):
                self.assertNotEqual(self.gate(scope)[0], 0)

    def test_native_windows_mxc_is_required_on_pull_requests_and_manual_full_runs(self):
        self.assertNotEqual(
            self.gate("full", event="workflow_dispatch", windows11="skipped")[0],
            0,
        )
        self.assertNotEqual(
            self.gate("macos-paused", event="pull_request", windows11="unavailable")[0],
            0,
        )
        self.assertEqual(
            self.gate("macos-paused", event="push", windows11="skipped")[0],
            0,
        )

    def test_manual_aggregate_is_not_the_pr_check(self):
        source = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("name: ${{ github.event_name == 'workflow_dispatch' && 'verify-manual' || 'verify' }}", source)


if __name__ == "__main__":
    unittest.main()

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


def workflow_run(step_name):
    """Extract only a named literal run block, independent of later jobs."""
    source = WORKFLOW.read_text(encoding="utf-8").splitlines(keepends=True)
    header = f"      - name: {step_name}\n"
    positions = [i for i, line in enumerate(source) if line == header]
    if len(positions) != 1:
        raise ValueError(f"expected exactly one workflow step: {step_name}")
    step = []
    for line in source[positions[0] + 1:]:
        if line.strip() and not line.startswith("        "):
            break
        step.append(line)
    start = step.index("        run: |\n") + 1
    body = []
    for line in step[start:]:
        if line.strip() and not line.startswith("          "):
            break
        body.append(line)
    shell = dedent("".join(body))
    if not shell.strip():
        raise ValueError(f"empty workflow run block: {step_name}")
    return shell


class WorkflowPauseTests(unittest.TestCase):
    # Exercise the actual planner shell step, rather than a second policy
    # implementation. No checkout, network, or GitHub credentials needed.
    def select(self, event, full="false", paused="true", measure="false"):
        shell = workflow_run("Select platform verification scope")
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
        draft="false",
    ):
        shell = workflow_run("Require all selected platform checks to pass")
        with tempfile.TemporaryDirectory() as tmp:
            summary = Path(tmp) / "summary"
            env = {
                **os.environ,
                "PLAN_RESULT": plan,
                "RUN_EVENT": event,
                "DRAFT_INCREMENTAL": draft,
                "PLATFORM_SCOPE": scope,
                "PLATFORM_RESULT": platform,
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

    def test_native_windows_mxc_runs_in_the_required_windows_platform_job(self):
        source = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn('"os":"windows-latest"', source)
        self.assertIn("name: Verify native MXC through the integrated x64 exec path", source)
        self.assertIn(
            "tools::process::host::windows::tests::real_windows_sandbox_enforces_filesystem_network_and_cleanup",
            source,
        )
        self.assertIn("test result: ok\\. 1 passed; 0 failed; 0 ignored;", source)
        self.assertIn("name: Clean exact temporary native Windows sandbox state", source)
        self.assertIn("name: Verify native MXC cleanup and unchanged host state", source)
        self.assertLess(
            source.index("name: Verify native MXC through the integrated x64 exec path"),
            source.index("name: Verify installed OpenTUI Windows x64 MSRV preview and console restoration"),
        )
        self.assertNotIn("verify-windows11-native-sandbox", source)

        # This block shares the Linux and macOS matrix job. Native Windows
        # setup, execution and cleanup must not run there: a Windows-target
        # BLAKE3 build needs the MSVC assembler, and host mutation is Windows
        # specific.
        for step in (
            "Record native qualification start time",
            "Install x64 Rust target for native Windows MXC qualification",
            "Build the CLI MXC wrapper and integrated x64 native fixture",
            "Capture Windows host security state before native sandbox tests",
            "Verify native MXC through the integrated x64 exec path",
        ):
            with self.subTest(step=step):
                self.assertIn(
                    f"      - name: {step}\n        if: runner.os == 'Windows'\n",
                    source,
                )
        for step in (
            "Observe WFP state after integrated native execution",
            "Clean exact temporary native Windows sandbox state",
            "Verify native MXC cleanup and unchanged host state",
        ):
            with self.subTest(step=step):
                start = source.index(f"      - name: {step}\n")
                conditional = source[start:source.index("\n      - ", start + 1)]
                self.assertIn("if: runner.os == 'Windows' && always()", conditional)

    def test_required_verify_name_is_stable_for_pr_and_manual_runs(self):
        source = WORKFLOW.read_text(encoding="utf-8")
        self.assertEqual(source.splitlines()[0], "name: Verify")
        self.assertIn("workflow_dispatch:", source)
        self.assertIn("types: [opened, synchronize, reopened, ready_for_review]", source)

    def test_focused_draft_gate_is_advisory_and_requires_actual_selected_results(self):
        cases = (("draft-docs", "skipped", "skipped"),
                 ("draft-linux", "success", "skipped"),
                 ("draft-windows", "success", "success"))
        for scope, platform, _unselected in cases:
            args = dict(scope=scope, platform=platform, event="pull_request")
            with self.subTest(scope=scope):
                code, summary = self.gate(**args, draft="true")
                self.assertEqual(code, 0)
                self.assertIn("NOT_RUN", summary)
                self.assertNotEqual(self.gate(**args)[0], 0)
                self.assertNotEqual(self.gate(**{**args, "event": "workflow_dispatch"}, draft="true")[0], 0)
                self.assertNotEqual(self.gate(**{**args, "platform": "failure"}, draft="true")[0], 0)
                self.assertNotEqual(self.gate(**args, draft="true", plan="failure")[0], 0)


if __name__ == "__main__":
    unittest.main()

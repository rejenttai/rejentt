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
    def select(self, event, full="false", paused="true", measure="false", draft="false"):
        shell = workflow_run("Select platform verification scope")
        with tempfile.TemporaryDirectory() as tmp:
            out, summary = Path(tmp) / "out", Path(tmp) / "summary"
            env = {
                **os.environ,
                "GITHUB_EVENT_NAME": event,
                "MACOS_CI_PAUSED": paused,
                "FULL_PLATFORMS": full,
                "MEASURE_PERFORMANCE": measure,
                "DRAFT_PR": draft,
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

    def test_draft_pr_is_advisory_but_manual_and_main_keep_full_policy(self):
        for event in ("pull_request", "workflow_dispatch", "push"):
            code, values, summary = self.select(event, draft="true")
            self.assertEqual(code, 0)
            self.assertEqual(values["scope"], "draft-fast" if event == "pull_request" else "macos-paused")
            self.assertIn("NOT_RUN", summary)
        code, values, _ = self.select("workflow_dispatch", full="true", draft="true")
        self.assertEqual(code, 0)
        self.assertEqual(values["scope"], "full")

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
        native_windows="success",
        connect_requested="false",
        connect="skipped",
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
                "DRAFT_PR": draft,
                "PLATFORM_SCOPE": scope,
                "PLATFORM_RESULT": platform,
                "NATIVE_WINDOWS_RESULT": native_windows,
                "MANAGED_CONNECT_REQUESTED": connect_requested,
                "MANAGED_CONNECT_RESULT": connect,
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
                    self.assertNotEqual(self.gate(scope, native_windows=result)[0], 0)

    def test_requested_connect_requires_a_real_success(self):
        for state in ("success", "failure", "skipped", "cancelled", ""):
            with self.subTest(state=state):
                code, summary = self.gate("full", connect_requested="true", connect=state)
                self.assertEqual(code == 0, state == "success")
                self.assertIn(f"First-party CONNECT qualification: {state}", summary)
        code, summary = self.gate("full")
        self.assertEqual(code, 0)
        self.assertNotIn("First-party CONNECT qualification: success", summary)

    def test_connect_job_is_manual_only_and_requires_each_exact_fixture(self):
        source = WORKFLOW.read_text(encoding="utf-8")
        job = source.split("  qualify-managed-connect:\n", 1)[1].split("\n  verify-platforms:", 1)[0]
        self.assertIn("if: github.event_name == 'workflow_dispatch' && inputs.qualify_managed_connect", job)
        self.assertIn("ref: ${{ github.sha }}", job)
        self.assertIn("REJENTT_REAL_SANDBOX: '1'", job)
        self.assertIn("real_managed_connect_routes_one_public_destination_and_blocks_bypass", job)
        self.assertIn("real_managed_connect_cancels_an_active_tunnel_and_confirms_cleanup", job)
        self.assertIn("bash scripts/verify-native-test.sh", job)
        self.assertIn("--ignored --exact", job)
        self.assertNotIn("sudo ", job)
        self.assertNotIn("FORCE_BUNDLED", job)

    def test_invalid_or_removed_scope_never_passes(self):
        for scope in ("", "unknown", "linux-only"):
            with self.subTest(scope=scope):
                self.assertNotEqual(self.gate(scope)[0], 0)

    def test_native_windows_mxc_runs_in_the_required_windows_platform_job(self):
        source = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn('"os":"windows-latest"', source)
        self.assertIn("verify-windows-native-mxc:", source)
        self.assertIn("runs-on: windows-11-arm", source)
        self.assertIn("needs: [plan-platforms, verify-platforms, verify-windows-native-mxc, qualify-managed-connect]", source)
        native_job = source.split("  verify-windows-native-mxc:\n", 1)[1].split("\n  verify:\n", 1)[0]
        self.assertIn("name: Verify native MXC through the integrated x64 exec path", source)
        self.assertIn("name: Verify native MXC through the integrated x64 exec path", native_job)
        self.assertIn(
            "tools::process::host::windows::tests::real_windows_sandbox_enforces_filesystem_network_and_cleanup",
            native_job,
        )
        self.assertIn("test result: ok\\. 1 passed; 0 failed; 0 ignored;", native_job)
        self.assertIn("name: Capture Windows host security state before native sandbox tests", native_job)
        self.assertNotIn("-Action VerifyPreEffect", native_job)
        self.assertIn("name: Clean exact temporary native Windows sandbox state", native_job)
        self.assertIn("name: Verify native MXC cleanup and unchanged host state", native_job)
        self.assertNotIn(
            "name: Verify native MXC through the integrated x64 exec path",
            source.split("  verify-windows-native-mxc:", 1)[0],
        )
        self.assertNotIn("verify-windows11-native-sandbox", source)

    def test_required_verify_name_is_stable_for_pr_and_manual_runs(self):
        source = WORKFLOW.read_text(encoding="utf-8")
        self.assertEqual(source.splitlines()[0], "name: Verify")
        self.assertIn("workflow_dispatch:", source)
        self.assertIn("types: [opened, synchronize, reopened, ready_for_review]", source)
        self.assertIn("  verify:\n", source)
        self.assertIn("name: ${{ github.event_name == 'workflow_dispatch' && 'verify-manual'", source)

    def test_draft_gate_never_publishes_full_qualification(self):
        args = dict(scope="draft-fast", platform="skipped", native_windows="skipped",
                    event="pull_request", draft="true")
        code, summary = self.gate(**args)
        self.assertEqual(code, 0)
        self.assertIn("NOT_RUN", summary)
        for field, invalid in (
            ("draft", "false"), ("event", "workflow_dispatch"), ("plan", "failure"),
            ("platform", "success"), ("native_windows", "success"), ("scope", "full"),
        ):
            with self.subTest(field=field):
                self.assertNotEqual(self.gate(**{**args, field: invalid})[0], 0)

    def test_deferred_jobs_use_distinct_check_names_and_ready_trigger(self):
        directory = WORKFLOW.parent
        for filename, draft_name, required in (
            ("msrv.yml", "msrv-draft", "msrv"),
            ("coverage.yml", "coverage-draft", "coverage"),
            ("codeql.yml", "codeql-draft", "Analyze (rust)"),
            ("ubuntu-local-install.yml", "rehearse-local-install-draft", "rehearse-local-install"),
        ):
            with self.subTest(filename=filename):
                source = (directory / filename).read_text(encoding="utf-8")
                self.assertIn("types: [opened, synchronize, reopened, ready_for_review]", source)
                self.assertIn(f"'{draft_name}' || '{required}'", source)
                self.assertIn("if: github.event_name != 'pull_request' || !github.event.pull_request.draft", source)
        source = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("github.event.pull_request.draft && 'verify-draft' || 'verify'", source)
        self.assertIn("outputs.scope != 'draft-fast'", source)


if __name__ == "__main__":
    unittest.main()

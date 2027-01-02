"""Exercise the existing Verify aggregate gate and workflow contracts."""

import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from textwrap import dedent
import unittest


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/verify.yml"
PLANNER_PATH = ROOT / "scripts/plan-draft-ci.py"


def workflow_run(step_name, workflow=WORKFLOW):
    source = workflow.read_text(encoding="utf-8").splitlines(keepends=True)
    header = f"      - name: {step_name}\n"
    positions = [index for index, line in enumerate(source) if line == header]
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
    return dedent("".join(body))


class AggregateGateTests(unittest.TestCase):
    def gate(
        self,
        *,
        scope="full",
        plan="success",
        platform="success",
        platforms_required="true",
        native_windows="success",
        native_required="true",
        scoped_network_native=None,
        scoped_network_required=None,
        run_tui=None,
        run_release=None,
        release_qualification="false",
        unverified_platforms=None,
        selected_platforms=None,
        platform_matrix=None,
        platform_tests_required=None,
        platform_tests=None,
        app_server_required=None,
        app_server=None,
        connect_requested="false",
        connect="skipped",
        tui_runtime=None,
        release_package=None,
        event="pull_request",
        draft="false",
    ):
        shell = workflow_run("Require all selected platform checks to pass")
        if run_tui is None:
            run_tui = "false" if scope in {"docs", "model-catalog-only"} else "true"
        if run_release is None:
            run_release = "true" if scope in ("full", "linux-only", "windows-only", "macos-only", "app-server", "tui") else "false"
        if tui_runtime is None:
            tui_runtime = "success" if run_tui == "true" else "skipped"
        if release_package is None:
            release_package = "success" if run_release == "true" else "skipped"
        if unverified_platforms is None:
            unverified_platforms = (
                '[]' if release_qualification == "true" or event != "pull_request"
                or scope in ("docs", "model-catalog-only", "linux-only", "windows-only")
                else '["macos"]'
            )
        if selected_platforms is None:
            by_scope = {
                "docs": [],
                "model-catalog-only": [],
                "linux-only": ["ubuntu-22.04"],
                "windows-only": ["windows-latest"],
                "macos-only": ["macos-15"],
                "cli": ["ubuntu-22.04", "macos-15", "windows-latest"],
                "providers": ["ubuntu-22.04", "macos-15", "windows-latest"],
                "runtime": ["ubuntu-22.04", "macos-15", "windows-latest"],
                "tui": ["ubuntu-22.04", "macos-15", "windows-latest"],
                "app-server": ["ubuntu-22.04", "macos-15", "windows-latest"],
                "full": ["ubuntu-22.04", "macos-15", "windows-latest"],
            }
            selected = by_scope.get(scope, [])
            if unverified_platforms == '["macos"]':
                selected = [platform for platform in selected if platform != "macos-15"]
        else:
            try:
                selected = json.loads(selected_platforms)
            except ValueError:
                selected = None
        if platform_matrix is None:
            entries = (
                [
                    {"os": platform, "run_catalog": platform == "ubuntu-22.04"}
                    for platform in selected
                ]
                if isinstance(selected, list) and selected
                else [{"os": "ubuntu-22.04", "run_catalog": False}]
            )
            platform_matrix = json.dumps({"include": entries})
        if scoped_network_required is None:
            scoped_network_required = "true" if scope in {"linux-only", "full"} else "false"
        if scoped_network_native is None:
            scoped_network_native = "success" if scoped_network_required == "true" else "skipped"
        if platform_tests_required is None:
            platform_tests_required = "false" if scope in {"docs", "model-catalog-only"} else "true"
        if platform_tests is None:
            platform_tests = "success" if platform_tests_required == "true" else "skipped"
        if app_server_required is None:
            app_server_required = "false" if scope in {"docs", "model-catalog-only"} else "true"
        if app_server is None:
            app_server = "success" if app_server_required == "true" else "skipped"
        with tempfile.TemporaryDirectory() as temporary:
            summary = Path(temporary) / "summary"
            env = {
                **os.environ,
                "PLAN_RESULT": plan,
                "RUN_EVENT": event,
                "DRAFT_PR": draft,
                "PLATFORM_SCOPE": scope,
                "SELECTED_PLATFORMS": json.dumps(selected) if selected_platforms is None else selected_platforms,
                "PLATFORM_MATRIX": platform_matrix,
                "PLATFORMS_REQUIRED": platforms_required,
                "PLATFORM_RESULT": platform,
                "TUI_RUNTIME_RESULT": tui_runtime,
                "RELEASE_PACKAGE_RESULT": release_package,
                "PLATFORM_TESTS_REQUIRED": platform_tests_required,
                "PLATFORM_TESTS_RESULT": platform_tests,
                "APP_SERVER_REQUIRED": app_server_required,
                "APP_SERVER_RESULT": app_server,
                "NATIVE_MXC_REQUIRED": native_required,
                "NATIVE_WINDOWS_RESULT": native_windows,
                "SCOPED_NETWORK_NATIVE_RESULT": scoped_network_native,
                "SCOPED_NETWORK_REQUIRED": scoped_network_required,
                "RUN_TUI": run_tui,
                "RUN_RELEASE": run_release,
                "RELEASE_QUALIFICATION": release_qualification,
                "UNVERIFIED_PLATFORMS": unverified_platforms,
                "MANAGED_CONNECT_REQUESTED": connect_requested,
                "MANAGED_CONNECT_RESULT": connect,
                "GITHUB_STEP_SUMMARY": str(summary),
            }
            result = subprocess.run(
                ["bash", "-c", shell], env=env, capture_output=True, text=True
            )
            return result.returncode, summary.read_text() if summary.exists() else ""

    def test_selected_platform_and_native_jobs_must_succeed_exactly(self):
        for state in ("success", "failure", "cancelled", "skipped", ""):
            with self.subTest(state=state):
                self.assertEqual(self.gate(platform=state)[0] == 0, state == "success")
                self.assertEqual(
                    self.gate(native_windows=state)[0] == 0, state == "success"
                )

    def test_selected_tui_and_release_jobs_must_succeed_independently(self):
        for state in ("failure", "cancelled", "skipped", "pending", ""):
            with self.subTest(state=state):
                self.assertNotEqual(self.gate(tui_runtime=state)[0], 0)
                self.assertNotEqual(self.gate(release_package=state)[0], 0)
        self.assertNotEqual(self.gate(scope="docs", tui_runtime="success")[0], 0)
        self.assertNotEqual(self.gate(scope="docs", release_package="success")[0], 0)
        self.assertEqual(self.gate(
            scope="docs", tui_runtime="skipped", release_package="skipped", platform="skipped",
            platforms_required="false", native_windows="skipped", native_required="false",
            scoped_network_required="false", scoped_network_native="skipped",
        )[0], 0)

    def test_selected_test_and_app_server_jobs_must_match_planner_requirements(self):
        for field in ("platform_tests", "app_server"):
            for result in ("failure", "cancelled", "skipped", "pending", ""):
                with self.subTest(field=field, result=result):
                    self.assertNotEqual(self.gate(**{field: result})[0], 0)
            self.assertNotEqual(
                self.gate(**{f"{field}_required": "false", field: "success"})[0], 0
            )
            self.assertEqual(
                self.gate(**{
                    f"{field}_required": "false",
                    field: "skipped",
                    "scope": "docs",
                    "platform": "skipped",
                    "platforms_required": "false",
                    "native_windows": "skipped",
                    "native_required": "false",
                    "scoped_network_required": "false",
                    "scoped_network_native": "skipped",
                })[0],
                0,
            )

    def test_documentation_only_plan_accepts_only_expected_skips(self):
        code, summary = self.gate(
            scope="docs",
            platform="skipped",
            platforms_required="false",
            native_windows="skipped",
            native_required="false",
        )
        self.assertEqual(code, 0)
        self.assertIn("NOT_RUN", summary)

        self.assertNotEqual(
            self.gate(
                scope="docs",
                platform="success",
                platforms_required="false",
                native_windows="skipped",
                native_required="false",
            )[0],
            0,
        )
        self.assertNotEqual(
            self.gate(
                scope="docs",
                platform="skipped",
                platforms_required="false",
                native_windows="success",
                native_required="false",
            )[0],
            0,
        )

    def test_model_catalog_only_scope_skips_platforms_but_runs_catalog_gate(self):
        self.assertEqual(self.gate(
            scope="model-catalog-only",
            platform="skipped",
            platforms_required="false",
            native_windows="skipped",
            native_required="false",
            scoped_network_required="false",
            scoped_network_native="skipped",
        )[0], 0)

    def test_planner_failure_never_passes_even_if_jobs_succeed(self):
        for state in ("failure", "cancelled", "skipped", ""):
            with self.subTest(state=state):
                self.assertNotEqual(self.gate(plan=state)[0], 0)

    def test_missing_or_invalid_plan_requirements_never_pass(self):
        for field, value in (
            ("scope", ""),
            ("platforms_required", "unknown"),
            ("native_required", "unknown"),
            ("run_tui", "unknown"),
            ("run_release", "unknown"),
            ("release_qualification", "unknown"),
        ):
            with self.subTest(field=field):
                self.assertNotEqual(self.gate(**{field: value})[0], 0)

    def test_selected_platform_list_must_match_the_expanded_matrix(self):
        wrong_matrix = json.dumps({
            "include": [{"os": "windows-latest", "run_catalog": False}]
        })
        self.assertNotEqual(
            self.gate(platform_matrix=wrong_matrix)[0],
            0,
        )
        self.assertNotEqual(
            self.gate(selected_platforms="[]")[0],
            0,
        )

    def test_malformed_and_inconsistent_no_run_plan_cannot_pass(self):
        docs = dict(scope="docs", platform="skipped", platforms_required="false",
                    native_windows="skipped", native_required="false")
        for raw in ("null", "{}", "false", '"ubuntu-22.04"', "[null]", "[1]",
                    '["ubuntu-22.04","ubuntu-22.04"]', '["unknown"]', "not-json"):
            with self.subTest(raw=raw):
                self.assertNotEqual(self.gate(**docs, selected_platforms=raw)[0], 0)
        for scope in ("unknown", "full", "runtime", "providers", "cli", "tui", "app-server", "macos-only"):
            with self.subTest(scope=scope):
                self.assertNotEqual(self.gate(**{
                    **docs, "scope": scope, "run_tui": "false", "run_release": "false",
                })[0], 0)
        for key in ("run_tui", "run_release"):
            self.assertNotEqual(self.gate(**docs, **{key: "true"})[0], 0)
        self.assertNotEqual(self.gate(**docs, platform_matrix='{"include":[{"os":"ubuntu-22.04","run_catalog":0}]}')[0], 0)

    def test_valid_scoped_gate_and_inconsistent_flags(self):
        cases = {
            "linux-only": (["ubuntu-22.04", "macos-15", "windows-latest"], False, True, [], "true"),
            "windows-only": (["ubuntu-22.04", "macos-15", "windows-latest"], True, True, [], "false"),
            "macos-only": (["ubuntu-22.04", "macos-15", "windows-latest"], False, True, [], "false"),
            "cli": (["ubuntu-22.04", "macos-15", "windows-latest"], False, False, [], "false"),
            "providers": (["ubuntu-22.04", "macos-15", "windows-latest"], False, False, [], "false"),
            "runtime": (["ubuntu-22.04", "macos-15", "windows-latest"], False, False, [], "false"),
            "tui": (["ubuntu-22.04", "macos-15", "windows-latest"], False, True, [], "false"),
            "app-server": (["ubuntu-22.04", "macos-15", "windows-latest"], True, True, [], "false"),
            "full": (["ubuntu-22.04", "macos-15", "windows-latest"], True, True, [], "true"),
        }
        for scope, (platforms, native, release, unverified, scoped_network) in cases.items():
            args = dict(scope=scope, selected_platforms=json.dumps(platforms),
                        native_required=str(native).lower(), native_windows="success" if native else "skipped",
                        run_release=str(release).lower(),
                        unverified_platforms=json.dumps(unverified),
                        scoped_network_required=scoped_network,
                        scoped_network_native="success" if scoped_network == "true" else "skipped")
            with self.subTest(scope=scope):
                self.assertEqual(self.gate(**args)[0], 0)
                self.assertNotEqual(self.gate(**{**args, "run_release": str(not release).lower()})[0], 0)
                self.assertNotEqual(self.gate(**{**args, "run_tui": "false"})[0], 0)
                self.assertNotEqual(self.gate(**{**args, "native_required": str(not native).lower()})[0], 0)
                self.assertNotEqual(self.gate(**{**args, "selected_platforms": '["unknown"]'})[0], 0)
                self.assertEqual(self.gate(**{**args,
                    "selected_platforms": '["ubuntu-22.04","macos-15","windows-latest"]',
                })[0], 0)

    def test_requested_connect_requires_a_real_success(self):
        for state in ("success", "failure", "skipped", "cancelled", ""):
            with self.subTest(state=state):
                code, summary = self.gate(
                    connect_requested="true", connect=state
                )
                self.assertEqual(code == 0, state == "success")
                self.assertIn(f"First-party CONNECT qualification: {state}", summary)

    def test_manual_full_qualification_requires_release_and_all_platform_jobs(self):
        code, summary = self.gate(
            event="workflow_dispatch",
            run_tui="true",
            run_release="true",
            release_qualification="true",
        )
        self.assertEqual(code, 0)
        self.assertNotIn("NOT_RUN", summary)

    def test_aggregate_passes_the_planner_unverified_platform_output(self):
        source = WORKFLOW.read_text(encoding="utf-8")
        step = source.split("      - name: Require all selected platform checks to pass\n", 1)[1]
        env = step.split("        run: |", 1)[0]
        self.assertIn("UNVERIFIED_PLATFORMS: ${{ needs.plan-platforms.outputs.unverified_platforms }}", env)

    def test_missing_or_malformed_unverified_platforms_fails_closed(self):
        for event in ("pull_request", "push", "workflow_dispatch"):
            for value in ("", "null", "{}", '[1]', '["windows"]', "not-json"):
                with self.subTest(event=event, value=value):
                    self.assertNotEqual(
                        self.gate(event=event, run_tui="true", run_release="true",
                                  unverified_platforms=value)[0], 0)
        self.assertEqual(self.gate(event="workflow_dispatch", run_tui="true",
                                   run_release="true", unverified_platforms='["macos"]')[0], 0)
        self.assertNotEqual(self.gate(event="workflow_dispatch", run_tui="true",
                                      run_release="true", release_qualification="true",
                                      unverified_platforms='["macos"]')[0], 0)

    def test_main_push_gate_keeps_broad_post_merge_verification(self):
        code, _ = self.gate(
            event="push",
            run_tui="true",
            run_release="true",
        )
        self.assertEqual(code, 0)
        self.assertNotEqual(
            self.gate(
                event="push",
                native_required="false",
                run_tui="true",
                run_release="true",
            )[0],
            0,
        )

    def test_native_windows_mxc_job_keeps_real_host_state_and_cleanup_assertions(self):
        source = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("runs-on: windows-11-arm", source)
        native_job = source.split("  verify-windows-native-mxc:\n", 1)[1].split(
            "\n  verify:\n", 1
        )[0]
        self.assertIn(
            "tools::process::host::windows::tests::real_windows_sandbox_enforces_filesystem_network_and_cleanup",
            native_job,
        )
        self.assertIn("test result: ok\\. 1 passed; 0 failed; 0 ignored;", native_job)
        self.assertIn("name: Capture Windows host security state before native sandbox tests", native_job)
        self.assertIn("name: Clean exact temporary native Windows sandbox state", native_job)
        self.assertIn("name: Verify native MXC cleanup and unchanged host state", native_job)
        self.assertNotIn("-Action VerifyPreEffect", native_job)
        self.assertNotIn("verify-windows11-native-sandbox", source)

    def test_scoped_network_native_job_runs_on_a_systemd_capable_linux_runner(self):
        source = WORKFLOW.read_text(encoding="utf-8")
        native_job = source.split("  verify-scoped-network-native:\n", 1)[1].split(
            "\n  verify-windows-native-mxc:\n", 1
        )[0]
        self.assertIn("runs-on: ubuntu-26.04", native_job)
        self.assertIn('test "$(uname -m)" = x86_64', native_job)
        self.assertIn('test "$VERSION_ID" = 26.04', native_job)
        self.assertIn("systemd_version < 254", native_job)
        self.assertIn("systemctl --user show --property=Version --value", native_job)
        self.assertIn("systemd-run --user --scope --collect /bin/true", native_job)
        self.assertIn("/usr/bin/bwrap --unshare-user --unshare-net", native_job)
        digest_pin = native_job.index(
            'bwrap_digest=$(sha256sum target/debug/rejentt-bwrap'
        )
        compile_fixture = native_job.index("cargo test --locked --lib --no-run")
        self.assertLess(digest_pin, compile_fixture)
        self.assertIn('export REJENTT_BWRAP_SHA256="$bwrap_digest"', native_job)
        self.assertIn(
            "cargo build --locked -p rejentt --bin rejentt-sandbox-runner",
            native_job,
        )
        self.assertIn(
            "real_linux_scoped_generation_revocation_before_ack_settles_broker_and_helper",
            native_job,
        )
        self.assertIn("SCOPED_NETWORK_NATIVE_RESULT: ${{ needs.verify-scoped-network-native.result }}", source)
        self.assertIn("TUI_RUNTIME_RESULT: ${{ needs.verify-tui-runtime.result }}", source)
        self.assertIn("RELEASE_PACKAGE_RESULT: ${{ needs.verify-release-package.result }}", source)
        gate = source.split("  verify:\n", 1)[1].split("    runs-on:", 1)[0]
        self.assertIn("verify-tui-runtime", gate)
        self.assertIn("verify-release-package", gate)

    def test_scoped_network_native_linux_job_is_required_when_linux_is_selected(self):
        self.assertEqual(self.gate(scoped_network_native="success")[0], 0)
        for result in ("skipped", "failure", "cancelled", "pending"):
            with self.subTest(result=result):
                self.assertNotEqual(
                    self.gate(scoped_network_native=result)[0], 0
                )

    def test_scoped_network_native_linux_job_is_skipped_when_its_inputs_are_unaffected(self):
        code, _ = self.gate(
            scope="windows-only",
            selected_platforms='["ubuntu-22.04","macos-15","windows-latest"]',
            scoped_network_required="false",
            scoped_network_native="skipped",
        )
        self.assertEqual(code, 0)
        self.assertNotEqual(
            self.gate(
                scope="windows-only",
                selected_platforms='["ubuntu-22.04","macos-15","windows-latest"]',
                scoped_network_required="false",
                scoped_network_native="success",
            )[0],
            0,
        )

    def test_scoped_network_native_job_uses_registry_impact_even_when_linux_is_selected(self):
        self.assertEqual(self.gate(scoped_network_required="false", scoped_network_native="skipped")[0], 0)
        self.assertNotEqual(self.gate(scoped_network_required="true", scoped_network_native="skipped")[0], 0)

    def test_scoped_network_job_condition_uses_planner_registration_output(self):
        source = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("scoped_network_required: ${{ steps.plan.outputs.scoped_network_required }}", source)
        native_job = source.split("  verify-scoped-network-native:\n", 1)[1].split(
            "\n  verify-windows-native-mxc:\n", 1
        )[0]
        self.assertIn("needs.plan-platforms.outputs.scoped_network_required == 'true'", native_job)
        self.assertNotIn("outputs.action != 'reused'", native_job)

    def test_required_verify_name_and_manual_release_name_remain_stable(self):
        source = WORKFLOW.read_text(encoding="utf-8")
        self.assertEqual(source.splitlines()[0], "name: Verify")
        self.assertIn(
            "types: [opened, synchronize, reopened, ready_for_review, edited]", source,
        )
        self.assertIn(
            "name: ${{ github.event_name == 'workflow_dispatch' && 'verify-manual'",
            source,
        )
        self.assertIn("full_platforms:", source)
        self.assertIn("macos-15", source)
        self.assertIn("github.event_name == 'pull_request' && 2 || 1", source)

    def test_draft_runs_the_same_required_aggregate_check_as_ready_prs(self):
        code, summary = self.gate(
            scope="full",
            event="pull_request",
            draft="true",
            unverified_platforms="[]",
        )
        self.assertEqual(code, 0)
        self.assertNotIn("NOT_RUN", summary)
        for state in ("failure", "cancelled", "skipped", ""):
            with self.subTest(state=state):
                self.assertNotEqual(self.gate(
                    scope="full", event="pull_request", draft="true",
                    unverified_platforms="[]", platform=state,
                )[0], 0)

    def test_expensive_steps_use_planner_outputs_and_fail_on_unexpected_skips(self):
        source = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("needs.plan-platforms.outputs.run_tui == 'true'", source)
        self.assertIn("needs.plan-platforms.outputs.run_release == 'true'", source)
        self.assertIn("scripts/check-ci-step-selection.py", source)
        check_path = ROOT / "scripts/check-ci-step-selection.py"
        spec = importlib.util.spec_from_file_location("ci_step_selection", check_path)
        checker = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(checker)
        failures = checker.validate(
            "Windows",
            component="tui",
            run_tui=True,
            run_release=False,
            release_qualification=False,
            outcomes={
                "tui_dependency_boundary": "success",
                "tui_interactive_host": "success",
                "windows_debug_bundle_build": "success",
                "windows_tui_preview": "skipped",
            },
        )
        self.assertEqual(failures, ["windows_tui_preview"])

    def test_selected_step_checker_rejects_missing_cancelled_and_unexpected_runs(self):
        check_path = ROOT / "scripts/check-ci-step-selection.py"
        spec = importlib.util.spec_from_file_location("ci_step_selection", check_path)
        checker = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(checker)

        cases = (
            ("Linux", "tui", True, False, False, {
                "tui_dependency_boundary": "success", "tui_headless_cli_build": "success",
                "tui_interactive_host": "success", "linux_tui_runtime": "success",
            }, []),
            ("Windows", "tui", True, False, False, {
                "tui_dependency_boundary": "success", "tui_interactive_host": "success",
                "windows_debug_bundle_build": "success", "windows_tui_preview": "skipped",
            }, ["windows_tui_preview"]),
            ("Linux", "release", False, True, True, {
                "tui_dependency_boundary": "success", "unix_release_bundle": "success",
                "linux_release_native_prepare": "success", "linux_release_native_fs": "cancelled",
                "linux_release_native_network": "success", "linux_release_package_smoke": "success",
                "linux_system_bwrap": "success",
            }, ["linux_release_native_fs"]),
            ("macOS", "release", False, True, True, {
                "tui_dependency_boundary": "success", "unix_release_bundle": "success",
                "macos_release_package_smoke": "success", "macos_installed_sandbox": "success",
            }, []),
        )
        for platform, component, run_tui, run_release, qualification, outcomes, expected in cases:
            with self.subTest(platform=platform, outcomes=outcomes):
                failures = checker.validate(
                    platform,
                    component=component,
                    run_tui=run_tui,
                    run_release=run_release,
                    release_qualification=qualification,
                    outcomes=outcomes,
                )
                self.assertCountEqual(failures, expected)

    def test_draft_runs_keep_required_check_names_and_automatic_triggers(self):
        workflows = WORKFLOW.parent
        for filename, required in (
            ("msrv.yml", "msrv"),
            ("coverage.yml", "coverage"),
            ("codeql.yml", "Analyze (rust)"),
            ("ubuntu-local-install.yml", "rehearse-local-install"),
        ):
            with self.subTest(filename=filename):
                source = (workflows / filename).read_text(encoding="utf-8")
                self.assertIn(
                    "types: [opened, synchronize, reopened, ready_for_review, edited]", source,
                )
                self.assertIn(f"name: {required}", source)
                self.assertNotIn("!github.event.pull_request.draft", source)

    def test_workstream_benchmark_builds_only_the_audited_baseline(self):
        source = WORKFLOW.read_text(encoding="utf-8")
        self.assertNotIn("inputs.workstream_baseline", source)
        self.assertNotIn("      workstream_baseline:", source)
        self.assertIn(
            "WORKSTREAM_BASELINE: 570693fdd7e887f69aed9c5f02af93ae21890bfd",
            source,
        )
        shell = workflow_run("Measure paired native workstream submission cadence and resources")
        self.assertIn('git merge-base --is-ancestor "$WORKSTREAM_BASELINE" "$GITHUB_SHA"', shell)
        self.assertIn("https://github.com/rejenttai/rejentt.git", shell)
        self.assertLess(shell.index("git merge-base --is-ancestor"), shell.index("git worktree add"))
        self.assertIn(
            "github.event_name == 'workflow_dispatch' && inputs.full_platforms && inputs.measure_workstream_performance",
            source,
        )

    def test_only_same_pr_runs_are_cancelled(self):
        source = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("github.event.pull_request.number", source)
        self.assertIn("cancel-in-progress: ${{ github.event_name == 'pull_request' }}", source)


class WorkflowPlannerTests(unittest.TestCase):
    def test_platform_native_lane_builds_and_pins_bubblewrap_before_fixture_compile(self):
        source = WORKFLOW.read_text(encoding="utf-8")
        native_job = source.split("  verify-platform-native:\n", 1)[1].split(
            "\n  verify-tui-runtime:\n", 1
        )[0]
        build_helper = native_job.index(
            "cargo build --locked -p rejentt-bwrap --bin rejentt-bwrap"
        )
        pin_digest = native_job.index(
            "printf 'REJENTT_BWRAP_SHA256=%s\\n' \"$bwrap_digest\" >> \"$GITHUB_ENV\""
        )
        compile_fixture = native_job.index("cargo test --locked --lib --no-run")
        self.assertLess(build_helper, pin_digest)
        self.assertLess(pin_digest, compile_fixture)

    def run_planner_step(
        self, repository, *, event, draft="false", full="false", base="", head="",
        measure_workstream=None, expected_error=None,
    ):
        shell = workflow_run("Select platform verification scope")
        if not (repository / ".github/ci-workflows.json").exists():
            shutil.copytree(ROOT / ".github/workflows", repository / ".github/workflows", dirs_exist_ok=True)
            shutil.copy(ROOT / ".github/ci-workflows.json", repository / ".github/ci-workflows.json")
        shutil.copy(ROOT / "scripts/ci_job_plan.py", repository / "scripts/ci_job_plan.py")
        output = repository / "github-output"
        summary = repository / "github-summary"
        environment = {
            **os.environ,
            "GITHUB_EVENT_NAME": event,
            "GITHUB_OUTPUT": str(output),
            "GITHUB_STEP_SUMMARY": str(summary),
            "MACOS_CI_PAUSED": "false",
            "FULL_PLATFORMS": full,
            "MEASURE_PERFORMANCE": "false",
            "DRAFT_PR": draft,
            "BASE_SHA": base,
            "HEAD_SHA": head,
        }
        environment.pop("MEASURE_WORKSTREAM_PERFORMANCE", None)
        if measure_workstream is not None:
            environment["MEASURE_WORKSTREAM_PERFORMANCE"] = measure_workstream
        result = subprocess.run(
            ["bash", "-c", shell],
            cwd=repository,
            env=environment,
            capture_output=True,
            text=True,
        )
        if expected_error is not None:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(expected_error, result.stdout + result.stderr)
            return None
        self.assertEqual(result.returncode, 0, result.stderr)
        values = dict(line.split("=", 1) for line in output.read_text().splitlines())
        return values, summary.read_text()

    def synthetic_pr(self, repository, changed_path):
        shutil.copy(PLANNER_PATH, repository / "scripts/plan-draft-ci.py")
        self.git(repository, "init", "-q")
        self.git(repository, "config", "user.name", "CI planner workflow test")
        self.git(repository, "config", "user.email", "ci-planner@example.invalid")
        path = repository / changed_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("base\n", encoding="utf-8")
        self.git(repository, "add", ".")
        self.git(repository, "commit", "-qm", "base")
        base = self.git(repository, "rev-parse", "HEAD").strip()
        path.write_text("changed\n", encoding="utf-8")
        self.git(repository, "add", changed_path)
        self.git(repository, "commit", "-qm", "head")
        head = self.git(repository, "rev-parse", "HEAD").strip()
        tree = self.git(repository, "rev-parse", "HEAD^{tree}").strip()
        merge = self.git(
            repository,
            "commit-tree", tree, "-p", base, "-p", head,
            input_text="PR merge\n",
        ).strip()
        self.git(repository, "checkout", "-q", "--detach", merge)
        return base, head

    @staticmethod
    def git(repository, *arguments, input_text=None):
        result = subprocess.run(
            ["git", *arguments],
            cwd=repository,
            input=input_text,
            capture_output=True,
            text=True,
            check=True,
        )
        return result.stdout.strip()

    def test_workflow_plan_outputs_match_draft_ready_main_and_manual_scopes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cases = (
                ("docs", "README.md"),
                ("cli", "src/cli/task.rs"),
                ("provider", "src/brain/providers.rs"),
                ("app-server", "src/bin/rejentt-app-server/main.rs"),
                ("workflow", ".github/workflows/verify.yml"),
            )
            for name, path in cases:
                with self.subTest(scope=name):
                    repository = root / name
                    (repository / "scripts").mkdir(parents=True)
                    base, head = self.synthetic_pr(repository, path)
                    values, summary = self.run_planner_step(
                        repository,
                        event="pull_request",
                        base=base,
                        head=head,
                    )
                    plan = json.loads(values["plan"])
                    matrix = json.loads(values["matrix"])
                    expected_matrix = plan["matrix"] or [
                        {"os": "ubuntu-22.04", "run_catalog": False}
                    ]
                    self.assertEqual(json.loads(values["platforms"]), plan["platforms"])
                    self.assertEqual(matrix["include"], expected_matrix)
                    native_matrix = json.loads(values["native_platform_matrix"])
                    self.assertEqual(
                        native_matrix["include"], plan["native_platform_matrix"]
                    )
                    self.assertEqual(
                        values["native_platforms_required"] == "true",
                        plan["native_platforms_required"],
                    )
                    for job, plan_key in (
                        ("platform_tests", "platform_tests"),
                        ("app_server", "app_server"),
                    ):
                        selected_lanes = plan[plan_key]
                        matrix = json.loads(values[f"{job}_matrix"])
                        expected_lanes = selected_lanes or [{"os": "ubuntu-22.04"}]
                        self.assertEqual(matrix, {"include": expected_lanes})
                        self.assertEqual(
                            values[f"{job}_required"] == "true", bool(selected_lanes)
                        )
                    for job, plan_key in (
                        ("model_catalog", "model_catalog"),
                        ("integrity", "integrity"),
                    ):
                        self.assertEqual(
                            values[f"{job}_required"] == "true", bool(plan[plan_key])
                        )
                    expected = {
                        "docs": (False, False, False, []),
                        "cli": (True, True, True, ["ubuntu-22.04", "macos-15", "windows-latest"]),
                        "provider": (True, False, False, ["ubuntu-22.04", "macos-15", "windows-latest"]),
                        "app-server": (True, True, True, ["ubuntu-22.04", "macos-15", "windows-latest"]),
                        "workflow": (True, True, True, ["ubuntu-22.04", "macos-15", "windows-latest"]),
                    }[name]
                    self.assertEqual(
                        (
                            values["platforms_required"] == "true",
                            values["native_mxc_required"] == "true",
                            values["run_release"] == "true",
                            plan["platforms"],
                        ),
                        expected,
                    )
                    self.assertEqual(
                        values["run_tui"] == "true", name in {"cli", "provider", "app-server", "workflow"}
                    )
                    if name == "docs":
                        self.assertIn("NOT_RUN", summary)

            repository = root / "model-snapshot"
            repository.mkdir()
            (repository / "scripts").mkdir()
            base, head = self.synthetic_pr(repository, "snapshots/models-dev/api.json")
            values, _ = self.run_planner_step(
                repository, event="pull_request", base=base, head=head
            )
            plan = json.loads(values["plan"])
            self.assertEqual(plan["platforms"], [])
            self.assertEqual(plan["scope"], "model-catalog-only")
            self.assertEqual(values["platforms_required"], "false")
            self.assertEqual(values["model_catalog_required"], "true")
            self.assertEqual(values["platform_tests_required"], "false")
            self.assertEqual(values["app_server_required"], "false")
            self.assertEqual(values["run_tui"], "false")
            self.assertEqual(values["run_release"], "false")
            self.assertEqual(values["native_mxc_required"], "false")

            for name, event, draft, full, expected_scope, expected_platforms in (
                (
                    "draft", "pull_request", "true", "false", "full",
                    ["ubuntu-22.04", "macos-15", "windows-latest"],
                ),
                (
                    "main", "push", "false", "false", "full",
                    ["ubuntu-22.04", "macos-15", "windows-latest"],
                ),
                (
                    "manual", "workflow_dispatch", "false", "true", "full",
                    ["ubuntu-22.04", "macos-15", "windows-latest"],
                ),
            ):
                with self.subTest(event=name):
                    repository = root / name
                    repository.mkdir()
                    (repository / "scripts").mkdir()
                    shutil.copy(PLANNER_PATH, repository / "scripts/plan-draft-ci.py")
                    shutil.copy(ROOT / "scripts/ci_job_plan.py", repository / "scripts/ci_job_plan.py")
                    values, summary = self.run_planner_step(
                        repository, event=event, draft=draft, full=full
                    )
                    plan = json.loads(values["plan"])
                    self.assertEqual(plan["scope"], expected_scope)
                    self.assertEqual(plan["platforms"], expected_platforms)
                    for job in ("platform_tests", "app_server"):
                        lanes = plan[job]
                        self.assertTrue(all("run_catalog" in lane for lane in lanes))
                        self.assertEqual(
                            json.loads(values[f"{job}_matrix"])["include"], lanes
                        )
                    self.assertEqual(
                        plan["release_qualification"], event == "workflow_dispatch"
                    )
                    self.assertEqual(
                        (plan["native_mxc"], plan["run_tui"], plan["run_release"]),
                        (
                            event != "pull_request" or draft == "true",
                            event != "pull_request" or draft == "true",
                            event != "pull_request" or draft == "true",
                        ),
                    )
                    self.assertEqual(
                        (
                            values["native_mxc_required"] == "true",
                            values["run_tui"] == "true",
                            values["run_release"] == "true",
                        ),
                        (plan["native_mxc"], plan["run_tui"], plan["run_release"]),
                    )
                    self.assertNotIn("NOT_RUN", summary)

    def test_registered_matrix_inputs_preflight_evidence_on_every_platform(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cases = (
                ("windows", "src/tools/process/host/windows.rs", True, False, ["windows-latest"]),
                ("macos", "crates/rejentt-sandbox/src/macos_exec.rs", False, False, ["macos-15"]),
                ("linux", "crates/rejentt-sandbox/src/linux_exec.rs", False, True, ["ubuntu-22.04"]),
                ("shared", "src/cli/task.rs", True, False, []),
            )
            for name, changed_path, native_mxc, scoped_network, native_platforms in cases:
                with self.subTest(path=changed_path):
                    repository = root / name
                    (repository / "scripts").mkdir(parents=True)
                    shutil.copytree(ROOT / ".github", repository / ".github")
                    shutil.copy(ROOT / "scripts/ci_job_plan.py", repository / "scripts/ci_job_plan.py")
                    base, head = self.synthetic_pr(repository, changed_path)
                    values, _ = self.run_planner_step(
                        repository,
                        event="pull_request",
                        base=base,
                        head=head,
                    )
                    plan = json.loads(values["plan"])
                    self.assertEqual(
                        plan["scope"],
                        {"windows": "windows-only", "macos": "macos-only"}.get(name, plan["scope"]),
                    )
                    self.assertEqual(
                        plan["platforms"],
                        ["ubuntu-22.04", "macos-15", "windows-latest"],
                    )
                    self.assertEqual(plan["native_mxc"], native_mxc)
                    self.assertEqual(plan["scoped_network_required"], scoped_network)
                    self.assertEqual(
                        [lane["os"] for lane in plan["native_platforms"]],
                        native_platforms,
                    )
                    self.assertEqual(
                        values["native_platforms_required"] == "true",
                        bool(native_platforms),
                    )


    def test_workstream_measurement_is_manual_full_only_and_defaults_off(self):
        with tempfile.TemporaryDirectory() as temporary:
            repository = Path(temporary)
            (repository / "scripts").mkdir()
            base, head = self.synthetic_pr(repository, "src/brain/providers.rs")
            cases = (
                ("pull_request", "true", "false", "providers"),
                ("pull_request", "false", "false", "providers"),
                ("push", "false", "false", "full"),
                ("workflow_dispatch", "false", "true", "full"),
            )
            for event, draft, full, scope in cases:
                arguments = dict(event=event, draft=draft, full=full, base=base, head=head)
                with self.subTest(event=event, draft=draft):
                    unset, _ = self.run_planner_step(repository, **arguments)
                    explicit_default, _ = self.run_planner_step(
                        repository, measure_workstream="false", **arguments
                    )
                    self.assertEqual(unset, explicit_default)
                    self.assertEqual(json.loads(unset["plan"])["scope"], scope)
                    if event == "workflow_dispatch":
                        opted_in, _ = self.run_planner_step(
                            repository, measure_workstream="true", **arguments
                        )
                        self.assertEqual(opted_in, unset)
                        self.assertEqual(
                            json.loads(opted_in["platforms"]),
                            ["ubuntu-22.04", "macos-15", "windows-latest"],
                        )
                    else:
                        self.run_planner_step(
                            repository, measure_workstream="true",
                            expected_error="requires manual full_platforms", **arguments
                        )
            self.run_planner_step(
                repository, event="workflow_dispatch", full="false",
                measure_workstream="true", expected_error="requires manual full_platforms",
            )
            self.run_planner_step(
                repository, event="workflow_dispatch", full="true",
                measure_workstream="invalid", expected_error="Invalid workstream performance selection",
            )


class RunnerRecoveryTests(unittest.TestCase):
    recovery = ROOT / ".github/workflows/verify-runner-recovery.yml"
    head = "a" * 40
    repo = "owner/product"
    run_id = 123
    step_outcomes = (
        ("Set up job", "success"),
        ("Run actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", "success"),
        ("Run dtolnay/rust-toolchain@d915a31d3cb64096b97269d1c7dd6373c82e7d31", "success"),
        ("Record native qualification start time", "success"),
        ("Install x64 Rust target for native Windows MXC qualification", "success"),
        ("Build the CLI MXC wrapper and integrated x64 native fixture", "success"),
        ("Capture Windows host security state before native sandbox tests", "success"),
        ("Reject confirmed pre-effect WFP stability timeout", "failure"),
        ("Require admitted native MXC baseline", "skipped"),
        ("Verify native MXC through the integrated x64 exec path", "skipped"),
        ("Observe WFP state after integrated native execution", "skipped"),
        ("Clean exact temporary native Windows sandbox state", "skipped"),
        ("Verify native MXC cleanup and unchanged host state", "skipped"),
        ("Post Run actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", "success"),
        ("Complete job", "success"),
    )

    def run_data(self, **changes):
        return {
            "path": ".github/workflows/verify.yml",
            "head_repository": {"full_name": self.repo},
            "head_branch": "main", "head_sha": self.head,
            "workflow_id": 314, "status": "completed", "conclusion": "failure",
            "run_attempt": 1, "event": "push",
            "pull_requests": [{"number": 18}], **changes,
        }

    def jobs_data(self):
        jobs = [
            {"id": 101 + index, "name": name, "conclusion": conclusion,
             "status": "completed", "run_id": self.run_id, "run_attempt": 1,
             "head_sha": self.head, "steps": []}
            for index, (name, conclusion) in enumerate((
                ("plan-platforms", "success"),
                ("First-party CONNECT / native Linux", "skipped"),
                ("verify-platforms (ubuntu-22.04, true)", "success"),
                ("verify-platforms (macos-15, false)", "success"),
                ("verify-platforms (windows-latest, false)", "success"),
                ("verify-scoped-network-native", "success"),
                ("verify", "failure"),
                ("verify-windows-native-mxc", "failure"),
            ))
        ]
        jobs[-1]["steps"] = [
            {"number": index, "name": name, "conclusion": status,
             "status": "completed"}
            for index, (name, status) in zip(
                (*range(1, 14), 26, 27), self.step_outcomes
            )
        ]
        return {"total_count": len(jobs), "jobs": jobs}

    def recover(self, jobs=None, run=None, **overrides):
        # Exercise the actual trusted workflow shell with a fake API, never
        # launch GitHub requests or expose a real token in the test process.
        if not shutil.which("jq"):
            self.fail("runner recovery policy tests require jq")
        if jobs is None:
            jobs = self.jobs_data()
        if run is None:
            run = self.run_data()
        fake = r'''
gh() {
  if [[ "$*" == "api --method POST repos/$GH_REPO/actions/jobs/"*"/rerun" ]]; then
    printf 'FAKE_POST %s\n' "$4"
    return "${POST_STATUS:-0}"
  fi
  [[ "$1" == api ]] || return 97
  case "$2" in
    repos/"$GH_REPO"/actions/runs/"$RUN_ID")
      if [[ "${3:-}" == --jq ]]; then printf '%s\n' "$FINAL_RUN"; else printf '%s\n' "$RUN_JSON"; fi ;;
    repos/"$GH_REPO"/actions/runs/"$RUN_ID"/jobs\?filter=latest\&per_page=100) printf '%s\n' "$JOBS_JSON" ;;
    repos/"$GH_REPO"/actions/runs/"$RUN_ID"/attempts/1/jobs\?per_page=100) printf '%s\n' "$JOBS_JSON" ;;
    repos/"$GH_REPO"/branches/main) printf '%s\n' "$INITIAL_HEAD" ;;
    repos/"$GH_REPO"/git/ref/heads/main) printf '%s\n' "$FINAL_HEAD" ;;
    repos/"$GH_REPO"/actions/workflows/verify.yml) printf '%s\n' "$WORKFLOW_ID" ;;
    repos/"$GH_REPO"/pulls/18) printf '%s\n' "$PR_JSON" ;;
    *) printf 'unexpected fake API request\n' >&2; return 97 ;;
  esac
}
'''
        env = {
            "PATH": os.environ["PATH"], "GH_REPO": self.repo,
            "RUN_ID": str(self.run_id), "RUN_JSON": json.dumps(run),
            "JOBS_JSON": json.dumps(jobs), "INITIAL_HEAD": self.head,
            "FINAL_HEAD": self.head, "WORKFLOW_ID": "314",
            "FINAL_RUN": "completed\tfailure\t1",
            "PR_JSON": json.dumps({
                "state": "open", "base": {"ref": "main"},
                "head": {"repo": {"full_name": self.repo}, "sha": self.head},
            }),
            **overrides,
        }
        shell = workflow_run("Retry only a proven runner admission failure", self.recovery)
        result = subprocess.run(["bash", "-c", fake + "\n" + shell], env=env,
                                capture_output=True, text=True, timeout=20)
        posts = [line for line in result.stdout.splitlines() if line.startswith("FAKE_POST ")]
        return result, posts

    def test_main_timeout_recovers_only_mxc_once(self):
        result, posts = self.recover()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(posts, ["FAKE_POST repos/owner/product/actions/jobs/108/rerun"])
        jobs = self.jobs_data()
        # The authenticated attempt endpoint binds attempt 1 even when the
        # optional per-job run_attempt field is absent.
        for job in jobs["jobs"]:
            del job["run_attempt"]
        result, posts = self.recover(jobs=jobs)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(posts, ["FAKE_POST repos/owner/product/actions/jobs/108/rerun"])
        jobs = self.jobs_data()
        jobs["jobs"] = [job for job in jobs["jobs"]
                        if job["name"] != "verify-platforms (macos-15, false)"]
        jobs["total_count"] = len(jobs["jobs"])
        result, posts = self.recover(jobs=jobs)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(posts, [])

    def test_wfp_recovery_accepts_expanded_registered_workflow_inventory(self):
        jobs = self.jobs_data()
        for index in range(9, 23):
            jobs["jobs"].append({
                "id": 200 + index, "name": f"newly-registered-check-{index}",
                "conclusion": "success", "status": "completed",
                "run_id": self.run_id, "run_attempt": 1,
                "head_sha": self.head, "steps": [],
            })
        jobs["total_count"] = len(jobs["jobs"])
        result, posts = self.recover(jobs=jobs)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(posts, ["FAKE_POST repos/owner/product/actions/jobs/108/rerun"])

    def test_wfp_recovery_rejects_untrusted_stale_or_other_attempts(self):
        for changes in (
            {"head_repository": {"full_name": "fork/product"}},
            {"event": "pull_request"}, {"event": "workflow_dispatch"},
            {"head_branch": "other"}, {"run_attempt": 2},
            {"workflow_id": 999}, {"path": ".github/workflows/other.yml"},
            {"conclusion": "cancelled"},
        ):
            with self.subTest(changes=changes):
                result, posts = self.recover(run=self.run_data(**changes))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(posts, [])
        for overrides in (
            {"INITIAL_HEAD": "b" * 40}, {"FINAL_HEAD": "b" * 40},
            {"FINAL_RUN": "in_progress\t\t2"}, {"FINAL_RUN": "completed\tfailure\t2"},
            {"WORKFLOW_ID": "999"},
        ):
            with self.subTest(overrides=overrides):
                result, posts = self.recover(**overrides)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(posts, [])

    def test_other_native_failures_or_ambiguous_steps_never_recover(self):
        for index, conclusion in (
            (6, "failure"), (7, "skipped"), (8, "success"),
            (9, "failure"), (10, "success"), (11, "failure"), (12, "failure"),
            (13, "failure"),
        ):
            with self.subTest(index=index, conclusion=conclusion):
                jobs = self.jobs_data()
                jobs["jobs"][-1]["steps"][index]["conclusion"] = conclusion
                result, posts = self.recover(jobs=jobs)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(posts, [])
        for mutation in ("missing", "duplicate", "reordered", "wrong_number", "wrong_name"):
            with self.subTest(mutation=mutation):
                jobs = self.jobs_data()
                steps = jobs["jobs"][-1]["steps"]
                if mutation == "missing":
                    steps.pop()
                elif mutation == "duplicate":
                    steps.append(steps[7])
                elif mutation == "reordered":
                    steps[7], steps[8] = steps[8], steps[7]
                elif mutation == "wrong_number":
                    steps[7]["number"] = 7
                else:
                    steps[7]["name"] = "Ambiguous failure"
                result, posts = self.recover(jobs=jobs)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(posts, [])

    def test_other_jobs_or_malformed_membership_never_recover(self):
        for mutation in ("other_failure", "unexpected_connect", "duplicate_id", "wrong_attempt",
                         "missing_head", "partial_page", "duplicate_job"):
            with self.subTest(mutation=mutation):
                jobs = self.jobs_data()
                if mutation == "other_failure":
                    jobs["jobs"][2]["conclusion"] = "failure"
                elif mutation == "unexpected_connect":
                    jobs["jobs"][1]["conclusion"] = "success"
                elif mutation == "duplicate_id":
                    jobs["jobs"][0]["id"] = jobs["jobs"][1]["id"]
                elif mutation == "wrong_attempt":
                    jobs["jobs"][-1]["run_attempt"] = 2
                elif mutation == "missing_head":
                    del jobs["jobs"][-1]["head_sha"]
                elif mutation == "partial_page":
                    jobs["total_count"] += 1
                else:
                    jobs["jobs"].append(jobs["jobs"][-1])
                    jobs["total_count"] += 1
                result, posts = self.recover(jobs=jobs)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(posts, [])

    def test_post_failure_is_not_retried(self):
        result, posts = self.recover(POST_STATUS="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(posts, ["FAKE_POST repos/owner/product/actions/jobs/108/rerun"])

    def test_expanded_unstarted_mac_native_lane_recovers_only_when_isolated(self):
        jobs = self.jobs_data()
        jobs["jobs"][-1]["conclusion"] = "success"
        mac = {
            "id": 300, "name": "verify-platform-native (macos-15)",
            "conclusion": "cancelled", "status": "completed", "runner_id": 0,
            "run_id": self.run_id, "run_attempt": 1, "head_sha": self.head,
            "steps": [],
        }
        jobs["jobs"].append(mac)
        for index in range(21):
            jobs["jobs"].append({
                "id": 301 + index, "name": f"expanded-verify-job-{index}",
                "conclusion": "success", "status": "completed",
                "run_id": self.run_id, "run_attempt": 1,
                "head_sha": self.head, "steps": [],
            })
        jobs["total_count"] = len(jobs["jobs"])
        for event in ("push", "pull_request"):
            result, posts = self.recover(jobs=jobs, run=self.run_data(event=event))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(posts, [f"FAKE_POST repos/owner/product/actions/jobs/{mac['id']}/rerun"])
        for mutation in (
            {"steps": [{"name": "Started"}]}, {"runner_id": 42},
            {"conclusion": "failure"},
        ):
            candidate = json.loads(json.dumps(jobs))
            target = next(job for job in candidate["jobs"] if job["id"] == mac["id"])
            target.update(mutation)
            result, posts = self.recover(jobs=candidate)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(posts, [])

        unrelated_failure = json.loads(json.dumps(jobs))
        unrelated_failure["jobs"][2]["conclusion"] = "failure"
        result, posts = self.recover(jobs=unrelated_failure)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(posts, [])


if __name__ == "__main__":
    unittest.main()

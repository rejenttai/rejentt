"""Exercise the shared change-impact planner used by PR verification."""

import importlib.util
import json
import os
import shutil
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
PLANNER_PATH = ROOT / "scripts/plan-draft-ci.py"
SPEC = importlib.util.spec_from_file_location("ci_impact_plan", PLANNER_PATH)
PLANNER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PLANNER)


class PathPlanTests(unittest.TestCase):
    def test_workflow_inventory_rejects_unregistered_future_workflow(self):
        entries = PLANNER.workflow_contract(ROOT)
        self.assertIn("verify.yml", entries)
        self.assertEqual(entries["codeql.yml"]["selection"], "always")
        self.assertEqual(entries["audit.yml"]["selection"], "existing-trigger")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            shutil.copytree(ROOT / ".github/workflows", root / ".github/workflows")
            shutil.copy(ROOT / ".github/ci-workflows.json", root / ".github/ci-workflows.json")
            (root / ".github/workflows/new.yml").write_text("name: new\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unregistered/missing workflows"):
                PLANNER.workflow_contract(root)
            entries["new.yml"] = {
                "owner": "new component",
                "tier": "operational",
                "selection": "platforms",
                "jobs": {
                    "new": {
                        "selection": "existing-trigger",
                        "build_cache": "none",
                        "inputs": ["**"],
                        "depends_on": [],
                        "inputs_from": [],
                        "runner": "ubuntu-latest",
                        "toolchain": "python3",
                        "check_name": "new",
                    }
                },
            }
            new_workflow = root / ".github/workflows/new.yml"
            new_workflow.write_text("name: new\njobs:\n  new:\n    runs-on: ubuntu-latest\n", encoding="utf-8")
            manifest = json.loads((root / ".github/ci-workflows.json").read_text())
            manifest["workflows"] = entries
            (root / ".github/ci-workflows.json").write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, "invalid workflow selection"):
                PLANNER.workflow_contract(root)
            entries["new.yml"]["selection"] = "existing-trigger"
            manifest["workflows"] = entries
            (root / ".github/ci-workflows.json").write_text(json.dumps(manifest))
            self.assertIn("new.yml", PLANNER.workflow_contract(root))

    def test_native_resource_qualification_is_explicit_and_rejects_wrong_revision(self):
        entries = PLANNER.workflow_contract(ROOT)
        self.assertEqual(entries["native-resource-qualification.yml"]["tier"], "explicit")
        self.assertEqual(entries["native-resource-qualification.yml"]["selection"], "existing-trigger")
        script = ROOT / "scripts/qualify-native-linux-resources.sh"
        for args, diagnostic in [
            (["run", ".", "main", "0" * 40], "invalid candidate revision"),
            (["run", ".", "0" * 40, "0" * 40], "candidate commit mismatch"),
            (["run", ".", "0" * 40, "0" * 40, "arbitrary-command"], "unsupported native qualification suite"),
            (["run", ".", "0" * 40, "0" * 40, ""], "unsupported native qualification suite"),
            (["preflight", "unexpected"], "preflight accepts no arguments"),
        ]:
            with self.subTest(args=args):
                result = subprocess.run(
                    ["bash", str(script), *args], cwd=ROOT,
                    capture_output=True, text=True, check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(diagnostic, result.stderr)
                self.assertNotIn("PASS ", result.stdout)

    def test_native_workflow_provisions_fixed_packages_only_on_hosted_bwrap_suites(self):
        workflow = (ROOT / ".github/workflows/native-resource-qualification.yml").read_text()
        verify = (ROOT / ".github/workflows/verify.yml").read_text()
        # Assert the trusted, static package commands and all preceding gates;
        # no candidate checkout or build may precede this privileged step.
        preflight = "run: bash harness/scripts/qualify-native-linux-resources.sh preflight"
        provision = "      - name: Provision Linux Bubblewrap test prerequisites\n"
        candidate_ref = "ref: ${{ inputs.candidate_sha }}"
        candidate_run = "run: bash harness/scripts/qualify-native-linux-resources.sh run candidate"
        self.assertLess(workflow.index(preflight), workflow.index(provision))
        self.assertLess(workflow.index(provision), workflow.index(candidate_ref))
        self.assertLess(workflow.index(candidate_ref), workflow.index(candidate_run))
        self.assertIn("runs-on: ubuntu-24.04", workflow)
        self.assertIn('[[ "$GITHUB_REF" == refs/heads/main ]]', workflow)
        self.assertIn("default: generic-resources", workflow)
        step = workflow.split(provision, 1)[1].split("      - ", 1)[0]
        self.assertEqual(step, """        if: inputs.suite == 'generic-resources' || inputs.suite == 'bounded-stage-export'
        timeout-minutes: 10
        shell: bash
        env:
          NATIVE_RUNNER_ENVIRONMENT: ${{ runner.environment }}
        run: |
          set -euo pipefail
          [[ "$NATIVE_RUNNER_ENVIRONMENT" == github-hosted ]]
          sudo apt-get update
          sudo apt-get install -y --no-install-recommends bubblewrap libcap-dev
""")
        commands = ["sudo apt-get update", "sudo apt-get install -y --no-install-recommends bubblewrap libcap-dev"]
        self.assertEqual([line.strip() for line in workflow.splitlines() if "sudo " in line], commands)
        for command in commands:
            self.assertIn(command, verify)

    def test_native_suite_selection_fixed_package_features_arguments_and_cleanup(self):
        script = ROOT / "scripts/qualify-native-linux-resources.sh"
        # Exercise the actual dispatcher and commands using a recording host
        # seam. No code here provisions a scope, runs a native payload or
        # claims native evidence from the simulated command status.
        command = r"""
            source "$1"
            candidate="$2"
            shift 2
            host_environment() { printf 'host\n'; }
            assert_revision() { printf 'revision\n'; }
            assert_clean() { printf 'clean\n'; }
            prepare_bubblewrap() { printf 'bwrap\n'; }
            rustc() {
                if [[ "$*" == '+1.94.1 -V' ]]; then
                    printf 'rustc 1.94.1\n'
                elif [[ "$*" == '+1.94.1 --print sysroot' ]]; then
                    printf '%s\n' "$MOCK_SYSROOT"
                else
                    return 1
                fi
            }
            cargo() { printf 'cargo=%s\n' "$*"; }
            systemd-run() {
                printf 'scope-arg=%s\n' "$@"
                [[ "$MOCK_RESULT" == success ]]
            }
            main run "$candidate" "$(printf '%040d' 1)" "$(printf '%040d' 2)" "$@"
        """
        prefix = "tools::process::host::linux_resource_tests::"
        generic_fixtures = [prefix + name for name in [
            "real_linux_generic_exec_enforces_cpu_budget",
            "real_linux_generic_exec_enforces_memory_budget",
            "real_linux_generic_exec_enforces_process_count",
            "real_linux_generic_exec_enforces_composed_soft_limits",
            "real_linux_generic_resources_survive_resume_and_cancel_with_cleanup",
            "real_linux_generic_exec_derives_and_applies_host_resource_limits",
        ]]
        generic_fixtures.append(
            "harness::execution::turn::permission::work_mode_tests::write_stdin_reuses_the_currently_authorized_process_session"
        )
        cpu_fixtures = [
            "linux::exec_resources::late_attach_tests::real_native_budget_denies_payload_after_earlier_members_exhaust_cpu"
        ]
        bounded_prefix = "tools::process::host_fixtures::bounded_workspace::"
        bounded_fixtures = [
            bounded_prefix + "real_bounded_workspace_writes_are_disposable_and_setup_fails_closed",
            bounded_prefix + "real_bounded_workspace_exports_only_after_confirmed_cleanup",
        ]
        with tempfile.TemporaryDirectory(prefix="native suite ") as temporary:
            root = Path(temporary)
            sysroot, cargo_home = root / "sysroot", root / "cargo-home"
            (sysroot / "bin").mkdir(parents=True)
            (cargo_home / "registry").mkdir(parents=True)
            for name in ["rustc", "cargo"]:
                binary = sysroot / "bin" / name
                binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                binary.chmod(0o700)
            base = ["bash", "-c", command, "suite-regression", str(script), str(root)]
            env = dict(os.environ, MOCK_SYSROOT=str(sysroot), CARGO_HOME=str(cargo_home),
                       MOCK_RESULT="success")
            for args, package, fixtures, bounded, requires_bwrap in [
                ([], "rejentt", generic_fixtures, False, True),
                (["generic-resources"], "rejentt", generic_fixtures, False, True),
                (["aggregate-cpu-late-attach"], "rejentt-sandbox", cpu_fixtures, False, False),
                (["bounded-stage-export"], "rejentt", bounded_fixtures, True, True),
            ]:
                with self.subTest(suite=args):
                    result = subprocess.run([*base, *args], capture_output=True, text=True, env=env)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    lines = result.stdout.splitlines()
                    self.assertEqual([line[9:] for line in lines if line.startswith("Fixture: ")], fixtures)
                    self.assertEqual(lines.count("scope-arg=REJENTT_REAL_SANDBOX=1"), len(fixtures))
                    self.assertEqual(lines.count("scope-arg=--ignored"), len(fixtures))
                    self.assertEqual(lines.count("scope-arg=--exact"), len(fixtures))
                    self.assertEqual(lines.count("scope-arg=--offline"), len(fixtures))
                    self.assertEqual(lines.count("scope-arg=--test-threads=1"), len(fixtures))
                    self.assertEqual(lines.count("scope-arg=" + package), len(fixtures))
                    self.assertEqual(lines.count("bwrap"), int(requires_bwrap))
                    self.assertEqual(
                        lines.count("cargo=+1.94.1 build --locked -p rejentt --bin rejentt-sandbox-runner"),
                        int(requires_bwrap),
                    )
                    features = " --features bounded-workspace-host-fixture" if bounded else ""
                    self.assertIn(f"cargo=+1.94.1 test --locked -p {package} --lib{features} --no-run", lines)
                    self.assertEqual(lines.count("scope-arg=bounded-workspace-host-fixture"),
                                     len(fixtures) if bounded else 0)
                    self.assertEqual(lines.count("scope-arg=REJENTT_REAL_BOUNDED_WORKSPACE=1"),
                                     len(fixtures) if bounded else 0)
                    self.assertEqual(lines.count("scope-arg=REJENTT_TEST_TOOLCHAIN=" + str(sysroot)),
                                     len(fixtures) if bounded else 0)
                    self.assertEqual(lines.count("scope-arg=REJENTT_TEST_REGISTRY=" + str(cargo_home / "registry")),
                                     len(fixtures) if bounded else 0)
                    for fixture in fixtures:
                        start = lines.index("Fixture: " + fixture)
                        self.assertEqual(lines[start-2:start], ["revision", "clean"])
                        passed = next(i for i in range(start, len(lines)) if lines[i].startswith("PASS "))
                        self.assertEqual(lines[passed-2:passed], ["clean", "revision"])
                        self.assertIn("scope-arg=" + fixture, lines[start:passed])
            # Failure stops the suite immediately, still checks native cleanup
            # and revision, and does not emit any PASS receipt.
            failed = subprocess.run([*base, "bounded-stage-export"], capture_output=True,
                                    text=True, env=dict(env, MOCK_RESULT="failure"))
            self.assertNotEqual(failed.returncode, 0)
            self.assertNotIn("PASS ", failed.stdout)
            self.assertIn("NOT QUALIFIED", failed.stderr)
            self.assertIn("at least one required native result missing", failed.stderr)
            self.assertNotIn(bounded_fixtures[1], failed.stdout)
            self.assertEqual(failed.stdout.splitlines()[-2:], ["clean", "revision"])
            # Missing registry breaks admission before either gated fixture.
            (cargo_home / "registry").rmdir()
            missing = subprocess.run([*base, "bounded-stage-export"], capture_output=True,
                                     text=True, env=env)
            self.assertNotEqual(missing.returncode, 0)
            self.assertIn("Cargo registry unavailable", missing.stderr)
            self.assertNotIn("scope-arg=", missing.stdout)

    def test_native_wrapper_rejects_explicit_skip_even_with_successful_libtest_summary(self):
        script = ROOT / "scripts/verify-native-test.sh"
        summary = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured;"
        for stdout, exit_code, should_pass in [
            (summary, 0, True),
            ("SKIP fixture: gate missing\n" + summary, 0, False),
            ("test native_fixture ... SKIP native_fixture: gate missing\n" + summary, 0, False),
            ("test result: ok. 0 passed; 0 failed; 0 ignored;", 0, False),
            ("test result: ok. 0 passed; 0 failed; 1 ignored;", 0, False),
            (summary, 3, False),
        ]:
            with self.subTest(stdout=stdout, exit_code=exit_code):
                result = subprocess.run(
                    ["bash", str(script), "bash", "-c", 'printf "%s\\n" "$1"; exit "$2"',
                     "wrapper-regression", stdout, str(exit_code)], capture_output=True, text=True,
                )
                self.assertEqual(result.returncode == 0, should_pass, result.stderr)

    def test_native_resource_cleanup_rejects_generic_units_and_cgroups(self):
        script = ROOT / "scripts/qualify-native-linux-resources.sh"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manager, runtime = root / "manager", root / "runtime"
            manager.mkdir()
            runtime.mkdir()
            # Actual directory entries exercise the real find expression. The
            # offline systemctl response models a native unit inventory; this
            # does not provision or make claims about native execution.
            command = r"""
                source "$1"
                systemctl() {
                    for pattern in "$@"; do
                        if [[ "$pattern" == 'rejentt-exec-*.service' && "$RESIDUE" == unit ]]; then
                            printf 'rejentt-exec-orphan.service loaded active running\n'
                        fi
                    done
                    [[ "$RESIDUE" != unavailable ]]
                }
                assert_no_native_residue "$2" "$3"
            """
            def probe(kind):
                env = dict(os.environ, RESIDUE=kind)
                return subprocess.run(
                    ["bash", "-c", command, "cleanup-regression", str(script),
                     str(manager), str(runtime)], capture_output=True, text=True, env=env,
                )
            self.assertEqual(probe("clean").returncode, 0)
            for kind, message in [("unit", "native unit, cgroup or receipt remains"),
                                  ("unavailable", "cannot inspect native services")]:
                with self.subTest(kind=kind):
                    result = probe(kind)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(message, result.stderr)
            group = manager / "rejentt-exec-orphan.service"
            group.mkdir()
            result = probe("clean")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("native unit, cgroup or receipt remains", result.stderr)
            group.rmdir()
            self.assertEqual(probe("clean").returncode, 0)
            registry = runtime / "rejentt-exec-cgroups"
            registry.mkdir()
            receipt = registry / "orphan.receipt"
            receipt.write_text("fixture", encoding="utf-8")
            result = probe("clean")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("native unit, cgroup or receipt remains", result.stderr)
            receipt.unlink()
            manager.rmdir()
            result = probe("clean")
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("cannot inspect native cgroups", result.stderr)

    def test_native_resource_revision_rejects_corrupt_git_index(self):
        script = ROOT / "scripts/qualify-native-linux-resources.sh"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            subprocess.run(
                ["git", "-C", str(root), "-c", "user.name=Fixture",
                 "-c", "user.email=fixture@example.invalid", "commit", "--allow-empty", "-qm", "fixture"],
                check=True,
            )
            sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
            tree = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=root, text=True).strip()
            command = 'source "$1"; sha="$2"; tree="$3"; assert_revision'
            args = ["bash", "-c", command, "revision-regression", str(script), sha, tree]
            self.assertEqual(subprocess.run(args, cwd=root, capture_output=True).returncode, 0)
            (root / ".git/index").write_bytes(b"invalid index")
            result = subprocess.run(args, cwd=root, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("cannot inspect candidate tracked files", result.stderr)

    def test_cargo_reverse_graph_includes_all_transitive_local_consumers(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            def package(name, path, deps=()):
                return {
                    "name": name, "manifest_path": str(root / path / "Cargo.toml"),
                    "dependencies": [{"name": dep, "path": str(root / loc)} for dep, loc in deps],
                }
            packages = [{"packages": [
                package("root", ".", [("sandbox", "crates/sandbox")]),
                package("sandbox", "crates/sandbox", [("helper", "crates/helper")]),
                package("helper", "crates/helper"),
                package("independent", "crates/independent"),
            ]}]
            self.assertEqual(PLANNER.cargo_affected_packages(
                packages, ["crates/helper/src/lib.rs"], root
            ), [".", "crates/helper", "crates/sandbox"])
            with self.assertRaisesRegex(ValueError, "unrecognized nested"):
                PLANNER.cargo_affected_packages(packages, ["crates/future/src/lib.rs"], root)

    def test_documentation_only_selects_no_product_runners(self):
        plan = PLANNER.classify_paths(["README.md", "docs/runtime-turn-control.md"])

        self.assertEqual(plan["scope"], "docs")
        self.assertEqual(plan["platforms"], [])
        self.assertFalse(plan["native_mxc"])
        self.assertFalse(plan["run_tui"])
        self.assertFalse(plan["run_release"])

    def test_product_modules_select_only_the_affected_expensive_checks(self):
        cases = {
            "TUI": ("examples/opentui-shell/src/main.rs", "tui", True, True),
            "TUI module root": ("src/frontend.rs", "tui", True, True),
            "TUI CLI bridge": ("src/cli/tui_reasoning.rs", "tui", True, True),
            "CLI": ("src/cli/tui_reasoning.rs", "tui", True, True),
            "providers": ("src/brain/providers/openai.rs", "providers", True, False),
            "provider module root": ("src/brain/providers.rs", "providers", True, False),
            "provider bridge root": ("src/brain/provider_bridge.rs", "providers", True, False),
            "catalog module root": ("src/catalog_sources.rs", "providers", True, False),
            "routing module root": ("src/routing.rs", "providers", True, False),
            "provider tests": ("src/brain/tests/providers/openai.rs", "providers", True, False),
            "Streaming": ("src/streaming/event.rs", "runtime", True, False),
        }

        for label, (path, scope, run_tui, release) in cases.items():
            with self.subTest(label=label):
                plan = PLANNER.classify_paths([path])
                self.assertEqual(plan["scope"], scope)
                self.assertEqual(
                    plan["platforms"], ["ubuntu-22.04", "windows-latest"]
                )
                self.assertFalse(plan["native_mxc"])
                self.assertEqual(plan["run_tui"], run_tui)
                self.assertEqual(plan["run_release"], release)

    def test_sandbox_dependencies_and_workflow_changes_expand_verification(self):
        cases = {
            "Sandbox": ("crates/rejentt-sandbox/src/lib.rs", True, True),
            "dependencies": ("crates/rejentt-sandbox/Cargo.toml", True, True),
            "workflow": (".github/workflows/verify.yml", True, True),
        }

        for label, (path, native_mxc, release) in cases.items():
            with self.subTest(label=label):
                plan = PLANNER.classify_paths([path])
                self.assertEqual(plan["scope"], "full")
                self.assertTrue(plan["fallback"] is False)
                self.assertTrue(native_mxc == plan["native_mxc"])
                self.assertTrue(release == plan["run_release"])

        root_dependencies = PLANNER.classify_paths(["Cargo.lock"])
        self.assertIn("dependencies", root_dependencies["components"])
        self.assertTrue(root_dependencies["run_tui"])
        self.assertTrue(root_dependencies["run_release"])

        tui_manifest = PLANNER.classify_paths(["examples/opentui-shell/Cargo.toml"])
        self.assertEqual(tui_manifest["scope"], "full")
        self.assertTrue(tui_manifest["native_mxc"])
        self.assertTrue(tui_manifest["run_tui"])
        self.assertTrue(tui_manifest["run_release"])

        nested_dependency = PLANNER.classify_paths(["crates/rejentt-bwrap/Cargo.toml"])
        self.assertTrue(nested_dependency["native_mxc"])
        self.assertTrue(nested_dependency["run_tui"])
        self.assertTrue(nested_dependency["run_release"])

    def test_platform_specific_sandbox_paths_select_only_the_affected_native_job(self):
        linux = PLANNER.classify_paths(["crates/rejentt-sandbox/src/linux.rs"])
        self.assertEqual(linux["scope"], "linux-only")
        self.assertEqual(linux["platforms"], ["ubuntu-22.04"])
        self.assertFalse(linux["native_mxc"])
        self.assertTrue(linux["run_release"])

        windows = PLANNER.classify_paths(["src/tools/process/host/windows.rs"])
        self.assertEqual(windows["scope"], "windows-only")
        self.assertEqual(windows["platforms"], ["windows-latest"])
        self.assertTrue(windows["native_mxc"])
        self.assertTrue(windows["run_release"])

    def test_documentation_preserves_single_scope_and_mixed_code_widens(self):
        mixed = PLANNER.classify_paths(["src/cli/help.rs", "docs/runtime-turn-control.md"])
        self.assertEqual(mixed["scope"], "cli")
        self.assertEqual(mixed["components"], ["cli", "docs"])
        self.assertEqual(mixed["platforms"], ["ubuntu-22.04", "windows-latest"])
        self.assertFalse(mixed["native_mxc"])

        full = PLANNER.classify_paths(["src/cli/help.rs", "src/brain/providers/openai.rs"])
        self.assertEqual(full["scope"], "full")
        self.assertTrue(full["native_mxc"])
        self.assertTrue(full["run_tui"])
        self.assertTrue(full["run_release"])

        unknown = PLANNER.classify_paths(["src/new_component/file.rs"])
        self.assertEqual(unknown["scope"], "full")
        self.assertTrue(unknown["fallback"])
        self.assertTrue(unknown["native_mxc"])
        self.assertTrue(unknown["run_tui"])
        self.assertTrue(unknown["run_release"])

    def test_host_authority_and_shared_callers_select_native_checks(self):
        for path in (
            "src/core/lifecycle/process_authorization.rs", "src/tools/process.rs",
            "src/tools/git_status.rs", "src/tools/workspace_safety.rs",
            "src/harness/execution/turn/permission.rs", "src/contracts/process_execution.rs",
            "src/cli/task/permissions.rs", "src/bin/rejentt-app-server/main.rs",
            "src/cli/session_host.rs", "src/cli/settings/permission_mode.rs",
            "src/cli/settings/offline_process.rs", "src/cli/settings.rs",
            "src/cli/chat_session.rs", "src/cli/verified_task.rs",
            "src/cli/task_args.rs", "src/cli/unknown_future_authority.rs",
            "vendor/opentui-no-video-0.9.19/crates/opentui-sys/Cargo.toml",
        ):
            with self.subTest(path=path):
                plan = PLANNER.classify_paths([path])
                self.assertTrue(plan["native_mxc"])
                self.assertTrue(plan["run_release"])

    def test_rename_and_delete_records_include_every_changed_path(self):
        paths = PLANNER.parse_name_status_z(
            b"R100\0README.md\0docs/new-guide.md\0D\0src/cli.rs\0"
        )

        self.assertEqual(paths, ["README.md", "docs/new-guide.md", "src/cli.rs"])

    def test_unsupported_statuses_and_unsafe_paths_fail_closed(self):
        self.assertIsNone(PLANNER.parse_name_status_z(b"C100\0src/old.rs\0src/new.rs\0"))
        self.assertIsNone(PLANNER.parse_name_status_z(b"R100\0src/old.rs\0"))

        unsafe_path = PLANNER.classify_paths(["../outside/Cargo.toml"])
        self.assertTrue(unsafe_path["fallback"])
        self.assertTrue(unsafe_path["native_mxc"])
        self.assertTrue(unsafe_path["run_release"])

    def test_exact_merge_head_plan_compares_base_and_head_and_rejects_missing_history(self):
        with tempfile.TemporaryDirectory() as temporary:
            repository = Path(temporary)
            self.git(repository, "init", "-q")
            self.git(repository, "config", "user.name", "CI planner test")
            self.git(repository, "config", "user.email", "ci-planner@example.invalid")
            (repository / "README.md").write_text("base\n", encoding="utf-8")
            self.git(repository, "add", "README.md")
            self.git(repository, "commit", "-qm", "base")
            base = self.git(repository, "rev-parse", "HEAD").strip()
            (repository / "README.md").write_text("changed documentation\n", encoding="utf-8")
            (repository / "docs").mkdir()
            (repository / "docs/new-guide.md").write_text("new\n", encoding="utf-8")
            self.git(repository, "add", "README.md", "docs/new-guide.md")
            self.git(repository, "commit", "-qm", "head")
            head = self.git(repository, "rev-parse", "HEAD").strip()
            tree = self.git(repository, "rev-parse", "HEAD^{tree}").strip()
            merge = self.git(
                repository, "commit-tree", tree, "-p", base, "-p", head,
                input_text="PR merge\n",
            ).strip()
            self.git(repository, "checkout", "-q", "--detach", merge)

            plan = PLANNER.plan_pull_request(base, head, repo_root=repository)
            missing = PLANNER.plan_pull_request("f" * 40, head, repo_root=repository)

        self.assertEqual(plan["scope"], "docs")
        self.assertFalse(plan["fallback"])
        self.assertTrue(missing["fallback"])
        self.assertEqual(missing["scope"], "full")

    def test_registered_non_verification_documentation_schedules_evidence_validation(self):
        with tempfile.TemporaryDirectory() as temporary:
            repository = Path(temporary)
            self.git(repository, "init", "-q")
            self.git(repository, "config", "user.name", "CI planner test")
            self.git(repository, "config", "user.email", "ci-planner@example.invalid")
            shutil.copytree(ROOT / ".github", repository / ".github")
            self.git(repository, "add", ".github")
            self.git(repository, "commit", "-qm", "base")
            base = self.git(repository, "rev-parse", "HEAD").strip()
            guide = repository / ".github/workflows/README.md"
            guide.write_text(guide.read_text(encoding="utf-8") + "\nClarify the registry contract.\n", encoding="utf-8")
            self.git(repository, "add", ".github/workflows/README.md")
            self.git(repository, "commit", "-qm", "document registry behavior")
            head = self.git(repository, "rev-parse", "HEAD").strip()
            merge = self.merge_checkout(repository, base, head)
            self.git(repository, "checkout", "-q", "--detach", merge)

            plan = PLANNER.build_plan(
                event="pull_request", base=base, head=head, repo_root=repository,
            )

        self.assertEqual(plan["scope"], "docs")
        self.assertEqual(plan["platforms"], ["ubuntu-22.04", "macos-15", "windows-latest"])
        self.assertTrue(plan["run_tui"])
        self.assertTrue(plan["run_release"])
        self.assertEqual(plan["registered_affected_jobs"], [])
        self.assertFalse(plan["fallback"])

    def test_real_diff_includes_renamed_old_and_new_paths_and_deletions(self):
        with tempfile.TemporaryDirectory() as temporary:
            repository = Path(temporary)
            self.git(repository, "init", "-q")
            self.git(repository, "config", "user.name", "CI planner test")
            self.git(repository, "config", "user.email", "ci-planner@example.invalid")
            (repository / "docs").mkdir()
            (repository / "docs/old-guide.md").write_text("same bytes\n", encoding="utf-8")
            (repository / "README.md").write_text("delete me\n", encoding="utf-8")
            self.git(repository, "add", "docs/old-guide.md", "README.md")
            self.git(repository, "commit", "-qm", "base")
            base = self.git(repository, "rev-parse", "HEAD").strip()
            self.git(repository, "rm", "README.md")
            (repository / "src").mkdir()
            self.git(repository, "mv", "docs/old-guide.md", "src/cli.rs")
            self.git(repository, "commit", "-qm", "rename and delete")
            head = self.git(repository, "rev-parse", "HEAD").strip()
            merge = self.merge_checkout(repository, base, head)
            self.git(repository, "checkout", "-q", "--detach", merge)

            plan = PLANNER.plan_pull_request(base, head, repo_root=repository)

        self.assertEqual(plan["scope"], "full")
        self.assertEqual(plan["components"], ["docs", "sandbox"])
        self.assertFalse(plan["fallback"])

    def test_pull_request_planner_rejects_invalid_or_unrelated_merge_head(self):
        plan = PLANNER.plan_pull_request("invalid", "0" * 40, repo_root=ROOT)

        self.assertEqual(plan["scope"], "full")
        self.assertTrue(plan["fallback"])

    def test_stale_pr_base_uses_the_actual_tested_merge_delta(self):
        with tempfile.TemporaryDirectory() as temporary:
            repository = Path(temporary)
            self.git(repository, "init", "-q")
            self.git(repository, "config", "user.name", "CI planner test")
            self.git(repository, "config", "user.email", "ci-planner@example.invalid")
            (repository / "README.md").write_text("base\n", encoding="utf-8")
            self.git(repository, "add", "README.md")
            self.git(repository, "commit", "-qm", "fork point")
            fork = self.git(repository, "rev-parse", "HEAD").strip()

            self.git(repository, "checkout", "-qb", "pr-head")
            (repository / "src/cli").mkdir(parents=True)
            (repository / "src/cli/task.rs").write_text("head change\n", encoding="utf-8")
            self.git(repository, "add", "src/cli/task.rs")
            self.git(repository, "commit", "-qm", "PR change")
            head = self.git(repository, "rev-parse", "HEAD").strip()

            self.git(repository, "checkout", "-q", "-b", "base", fork)
            (repository / "src/brain").mkdir(parents=True)
            (repository / "src/brain/providers.rs").write_text("base update\n", encoding="utf-8")
            self.git(repository, "add", "src/brain/providers.rs")
            self.git(repository, "commit", "-qm", "base update")
            base = self.git(repository, "rev-parse", "HEAD").strip()
            self.git(repository, "merge", "--no-ff", "-qm", "synthetic PR merge", head)

            plan = PLANNER.plan_pull_request(base, head, repo_root=repository)

        self.assertFalse(plan["fallback"])
        self.assertEqual(plan["scope"], "full")
        self.assertEqual(plan["components"], ["sandbox"])
        self.assertTrue(plan["run_release"])

    def test_draft_fails_closed_to_full_verification_without_revision_evidence(self):
        draft = PLANNER.build_plan(event="pull_request", draft=True)
        self.assertEqual(draft["scope"], "full")
        self.assertEqual(
            draft["platforms"], ["ubuntu-22.04", "macos-15", "windows-latest"]
        )
        self.assertTrue(draft["fallback"])
        self.assertTrue(draft["native_mxc"])

        pushed = PLANNER.build_plan(event="push")
        self.assertEqual(pushed["scope"], "full")
        self.assertEqual(
            pushed["platforms"], ["ubuntu-22.04", "macos-15", "windows-latest"]
        )
        self.assertTrue(pushed["run_release"])

        manual = PLANNER.build_plan(event="workflow_dispatch", full_platforms=True)
        self.assertEqual(
            manual["platforms"], ["ubuntu-22.04", "macos-15", "windows-latest"]
        )
        self.assertTrue(manual["release_qualification"])
        self.assertTrue(manual["run_release"])

        resumed_macos = PLANNER.build_plan(
            event="pull_request",
            base="0" * 40,
            head="1" * 40,
            macos_paused=False,
        )
        self.assertEqual(
            resumed_macos["platforms"],
            ["ubuntu-22.04", "macos-15", "windows-latest"],
        )
        self.assertEqual(resumed_macos["unverified_platforms"], [])

    def test_shared_ci_planner_and_gate_sources_are_classified_as_ci(self):
        paths = (
            "scripts/plan-draft-ci.py",
            "scripts/ci_job_plan.py",
            "scripts/ci_evidence.py",
            "scripts/check_verify_gate.py",
            "scripts/check_ci_aggregate.py",
            "scripts/check-ci-step-selection.py",
        )
        for path in paths:
            with self.subTest(path=path):
                plan = PLANNER.classify_paths([path])
                self.assertEqual(plan["components"], ["ci"])
                self.assertFalse(plan["fallback"])
                self.assertEqual(plan["scope"], "full")
                self.assertTrue(plan["native_mxc"])
                self.assertTrue(plan["run_release"])

    def test_security_sensitive_changes_keep_native_and_release_qualification(self):
        policy = PLANNER.classify_paths(["src/tools/permission_policy.rs"])
        workflow = PLANNER.classify_paths([".github/workflows/verify.yml"])

        for plan in (policy, workflow):
            with self.subTest(scope=plan["scope"]):
                self.assertEqual(plan["platforms"], ["ubuntu-22.04", "windows-latest"])
                self.assertTrue(plan["native_mxc"])
                self.assertTrue(plan["run_release"])
        self.assertTrue(workflow["run_tui"])

    def test_pull_request_without_full_merge_history_falls_back_to_full(self):
        with tempfile.TemporaryDirectory() as temporary:
            repository = Path(temporary)
            plan = PLANNER.plan_pull_request("a" * 40, "b" * 40, repo_root=repository)

        self.assertTrue(plan["fallback"])
        self.assertEqual(plan["platforms"], ["ubuntu-22.04", "windows-latest"])
        self.assertTrue(plan["native_mxc"])
        self.assertTrue(plan["run_tui"])
        self.assertTrue(plan["run_release"])

    def test_ready_and_subsequent_heads_are_replanned_from_their_actual_diff(self):
        with tempfile.TemporaryDirectory() as temporary:
            repository = Path(temporary)
            self.git(repository, "init", "-q")
            self.git(repository, "config", "user.name", "CI planner test")
            self.git(repository, "config", "user.email", "ci-planner@example.invalid")
            (repository / "src").mkdir()
            (repository / "src/cli.rs").write_text("base\n", encoding="utf-8")
            self.git(repository, "add", "src/cli.rs")
            self.git(repository, "commit", "-qm", "base")
            base = self.git(repository, "rev-parse", "HEAD").strip()
            (repository / "src/cli.rs").write_text("first head\n", encoding="utf-8")
            self.git(repository, "add", "src/cli.rs")
            self.git(repository, "commit", "-qm", "ready head")
            first_head = self.git(repository, "rev-parse", "HEAD").strip()
            first_merge = self.merge_checkout(repository, base, first_head)
            self.git(repository, "checkout", "-q", "--detach", first_merge)
            ready = PLANNER.build_plan(
                event="pull_request", base=base, head=first_head, repo_root=repository
            )
            draft = PLANNER.build_plan(
                event="pull_request", draft=True, base=base, head=first_head,
                repo_root=repository,
            )

            self.git(repository, "checkout", "-q", first_head)
            (repository / "src/cli.rs").write_text("second head\n", encoding="utf-8")
            self.git(repository, "add", "src/cli.rs")
            self.git(repository, "commit", "-qm", "subsequent push")
            second_head = self.git(repository, "rev-parse", "HEAD").strip()
            second_merge = self.merge_checkout(repository, base, second_head)
            self.git(repository, "checkout", "-q", "--detach", second_merge)
            subsequent = PLANNER.build_plan(
                event="pull_request", base=base, head=second_head, repo_root=repository
            )

        self.assertEqual(ready["scope"], "full")
        self.assertEqual(subsequent["scope"], "full")
        self.assertEqual(ready["matrix"], subsequent["matrix"])
        for field in ("scope", "platforms", "matrix", "native_mxc", "run_tui", "run_release"):
            with self.subTest(field=field):
                self.assertEqual(draft[field], ready[field])

    @classmethod
    def merge_checkout(cls, repository, base, head):
        tree = cls.git(repository, "rev-parse", f"{head}^{{tree}}").strip()
        return cls.git(
            repository, "commit-tree", tree, "-p", base, "-p", head,
            input_text="PR merge\n",
        ).strip()

    @staticmethod
    def git(repository, *arguments, input_text=None):
        result = subprocess.run(
            ["git", *arguments], cwd=repository, input=input_text,
            capture_output=True, text=True, check=True,
        )
        return result.stdout.strip()



class InstallJobContractTests(unittest.TestCase):
    def test_install_workflow_keeps_independent_jobs_and_required_gate(self):
        workflow = (ROOT / ".github/workflows/ubuntu-local-install.yml").read_text()
        build, rest = workflow.split("  build-install-candidate:\n", 1)[1].split("  test-install-candidate:\n", 1)
        install, gate = rest.split("  rehearse-local-install:\n", 1)
        self.assertIn("scripts/build-opentui-bundle.sh", build)
        self.assertIn("steps.upload.outputs.artifact-id", build)
        self.assertNotIn("scripts/build-opentui-bundle.sh", install)
        self.assertIn("needs.build-install-candidate.outputs.artifact_id", install)
        self.assertIn("scripts/smoke-linux-binary-bundle.sh", install)
        self.assertIn("needs: [build-install-candidate, test-install-candidate]", gate)
        self.assertIn("if: always()", gate)
        self.assertIn("CI_AGGREGATE_NEEDS_JSON: ${{ toJSON(needs) }}", gate)
        self.assertIn("run: python3 -B scripts/check_ci_aggregate.py", gate)
        self.assertIn("BUILD_RESULT: ${{ needs.build-install-candidate.result }}", gate)
        self.assertIn("INSTALL_RESULT: ${{ needs.test-install-candidate.result }}", gate)

    def test_actual_candidate_archive_restoration(self):
        import io
        import tarfile
        import textwrap

        workflow = (ROOT / ".github/workflows/ubuntu-local-install.yml").read_text()
        restore = workflow.split("      - name: Verify candidate identity", 1)[1]
        code = restore.split("<<'PY'\n", 1)[1].split("\n          PY", 1)[0]
        code = textwrap.dedent(code)
        for kind in ("regular", "traversal", "symlink", "duplicate"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                archive = root / "candidate.tar.gz"
                with tarfile.open(archive, "w:gz") as output:
                    item = tarfile.TarInfo("opentui-bundle/rejentt")
                    item.mode = 0o755
                    payload = b"synthetic fixture"
                    item.size = len(payload)
                    output.addfile(item, io.BytesIO(payload))
                    if kind != "regular":
                        invalid = tarfile.TarInfo(
                            "opentui-bundle/../escape" if kind == "traversal"
                            else "opentui-bundle/rejentt" if kind == "duplicate"
                            else "opentui-bundle/link"
                        )
                        if kind == "symlink":
                            invalid.type = tarfile.SYMTYPE
                            invalid.linkname = "/etc/passwd"
                        output.addfile(invalid)
                result = subprocess.run(
                    ["python3", "-c", code, str(archive), str(root)],
                    capture_output=True,
                )
                self.assertEqual(result.returncode == 0, kind == "regular", result.stderr)
                if kind == "regular":
                    restored = root / "opentui-bundle/rejentt"
                    self.assertEqual(restored.read_bytes(), payload)
                    self.assertTrue(os.access(restored, os.X_OK))
                else:
                    self.assertFalse((root / "opentui-bundle").exists())


if __name__ == "__main__":
    unittest.main()

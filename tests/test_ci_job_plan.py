"""Exercise the shared workflow/job registry at its public planning seam."""

import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("ci_job_plan", ROOT / "scripts/ci_job_plan.py")
PLAN = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PLAN)
PLANNER_SPEC = importlib.util.spec_from_file_location(
    "ci_impact_plan", ROOT / "scripts/plan-draft-ci.py"
)
PLANNER = importlib.util.module_from_spec(PLANNER_SPEC)
PLANNER_SPEC.loader.exec_module(PLANNER)
GATE_SPEC = importlib.util.spec_from_file_location(
    "check_verify_gate", ROOT / "scripts/check_verify_gate.py"
)
GATE = importlib.util.module_from_spec(GATE_SPEC)
GATE_SPEC.loader.exec_module(GATE)


class WorkflowRegistryTests(unittest.TestCase):
    def test_registry_covers_every_workflow_and_job(self):
        registry = PLAN.load_registry(ROOT)
        self.assertEqual(registry["version"], 2)
        self.assertEqual(registry["build_inputs"], ["**"])
        self.assertEqual(set(registry["workflows"]), {
            path.name for path in (ROOT / ".github/workflows").glob("*.yml")
        })
        verify_jobs = registry["workflows"]["verify.yml"]["jobs"]
        self.assertEqual(registry["workflows"]["verify.yml"]["gate_job"], "verify")
        self.assertEqual(registry["workflows"]["msrv.yml"]["gate_job"], "msrv")
        self.assertEqual(registry["workflows"]["audit.yml"]["gate_job"], "audit")
        self.assertEqual(
            registry["workflows"]["ubuntu-local-install.yml"]["gate_job"],
            "rehearse-local-install",
        )
        self.assertEqual(set(verify_jobs), {
            "plan-platforms", "qualify-managed-connect", "verify-platforms",
            "build-tui-debug", "verify-tui-runtime", "build-release-package", "verify-release-package",
            "verify-platform-tests", "verify-app-server",
            "verify-platform-native", "verify-native-adapters", "verify-tui-contract", "verify-model-catalog", "verify-integrity",
            "verify-scoped-network-native", "verify-windows-native-mxc", "verify",
        })

    def test_registered_cargo_caches_use_the_shared_build_input_and_runner_key(self):
        registry = PLAN.load_registry(ROOT)
        cache_key_action = (ROOT / ".github/actions/ci-build-cache-key/action.yml").read_text(
            encoding="utf-8",
        )
        self.assertIn('command -v python3 || command -v python', cache_key_action)
        self.assertIn('"$python_bin" -B scripts/ci_evidence.py cache-key', cache_key_action)
        cache_jobs = []
        for workflow_name, workflow in registry["workflows"].items():
            path = ROOT / ".github/workflows" / workflow_name
            for job_id in workflow["jobs"]:
                lines = path.read_text(encoding="utf-8").splitlines()
                start = lines.index(f"  {job_id}:")
                end = next((
                    i for i in range(start + 1, len(lines))
                    if lines[i].startswith("  ") and not lines[i].startswith("    ")
                ), len(lines))
                block = "\n".join(lines[start:end])
                if "uses: actions/cache@" in block:
                    cache_jobs.append(f"{workflow_name}::{job_id}")
                    self.assertIn("uses: ./.github/actions/ci-build-cache-key", block)
                    self.assertIn("key: ${{ steps.cargo-cache-key.outputs.key }}", block)
        self.assertGreaterEqual(len(cache_jobs), 14)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            shutil.copytree(ROOT / ".github", root / ".github")
            workflow = root / ".github/workflows/coverage.yml"
            workflow.write_text(workflow.read_text(encoding="utf-8").replace(
                "key: ${{ steps.cargo-cache-key.outputs.key }}",
                "key: ${{ runner.os }}-${{ hashFiles('Cargo.lock') }}",
                1,
            ), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "shared build fingerprint"):
                PLAN.load_registry(root)

    def test_future_caches_cannot_add_a_stale_key_or_restore_prefix(self):
        invalid_steps = (
            "      - name: Restore another Cargo target cache\n"
            "        uses: actions/cache@v6\n"
            "        with:\n"
            "          path: target\n"
            "          key: ${{ runner.os }}-cargo\n",
            "      - name: Restore another Cargo target cache\n"
            "        uses: actions/cache@v6\n"
            "        with:\n"
            "          path: target\n"
            "          key: ${{ steps.cargo-cache-key.outputs.key }}\n"
            "          restore-keys: ${{ runner.os }}-cargo-\n",
        )
        for extra_step in invalid_steps:
            with self.subTest(extra_step=extra_step), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                shutil.copytree(ROOT / ".github", root / ".github")
                workflow = root / ".github/workflows/coverage.yml"
                original = workflow.read_text(encoding="utf-8")
                workflow.write_text(original.replace(
                    "      - name: Validate reusable coverage evidence\n",
                    extra_step + "      - name: Validate reusable coverage evidence\n",
                    1,
                ), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "shared build fingerprint"):
                    PLAN.load_registry(root)

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            shutil.copytree(ROOT / ".github", root / ".github")
            workflow = root / ".github/workflows/coverage.yml"
            workflow.write_text(workflow.read_text(encoding="utf-8").replace(
                "matrix-json: '{}'", "matrix-json: ${{ toJSON(matrix) }}", 1,
            ), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "wrong job or matrix"):
                PLAN.load_registry(root)

    def test_native_prerequisites_precede_evidence_and_cache_restore_follows_it(self):
        registry = PLAN.load_registry(ROOT)
        for workflow_name, workflow in registry["workflows"].items():
            path = ROOT / ".github/workflows" / workflow_name
            lines = path.read_text(encoding="utf-8").splitlines()
            for job_id in workflow["jobs"]:
                start = lines.index(f"  {job_id}:")
                end = next((
                    i for i in range(start + 1, len(lines))
                    if lines[i].startswith("  ") and not lines[i].startswith("    ")
                ), len(lines))
                block = lines[start:end]
                evidence = next((
                    i for i, line in enumerate(block)
                    if line.strip() == "uses: ./.github/actions/ci-evidence-check"
                ), None)
                caches = [
                    i for i, line in enumerate(block)
                    if "uses: actions/cache@" in line
                ]
                apt = next((i for i, line in enumerate(block) if "apt-get update" in line), None)
                if evidence is not None and apt is not None:
                    self.assertLess(apt, evidence, f"{workflow_name}::{job_id}")
                if evidence is not None and caches:
                    self.assertLess(evidence, caches[0], f"{workflow_name}::{job_id}")
                    cache_start = max(
                        i for i, line in enumerate(block[:caches[0]])
                        if line.startswith("      - ")
                    )
                    self.assertIn(
                        "steps.ci-evidence.outputs.action == 'execute'",
                        "\n".join(block[cache_start:caches[0]]),
                    )

    def test_core_platform_compilation_tests_and_app_server_are_separate_gated_jobs(self):
        registry = PLAN.load_registry(ROOT)
        jobs = registry["workflows"]["verify.yml"]["jobs"]
        self.assertEqual(
            jobs["verify-platform-tests"]["depends_on"], ["plan-platforms", "verify-platforms"]
        )
        self.assertEqual(
            jobs["verify-app-server"]["depends_on"], ["plan-platforms", "verify-platforms"]
        )
        self.assertEqual(jobs["verify-platform-tests"]["inputs_from"], ["verify-platforms"])
        self.assertEqual(jobs["verify-app-server"]["inputs_from"], ["verify-platforms"])
        self.assertEqual(
            [lane["os"] for lane in jobs["verify-platform-tests"]["matrix_lanes"]],
            ["ubuntu-22.04", "macos-15"],
        )
        self.assertEqual(
            [lane["os"] for lane in jobs["verify-app-server"]["matrix_lanes"]],
            ["ubuntu-22.04", "macos-15", "windows-latest"],
        )
        workflow = (ROOT / ".github/workflows/verify.yml").read_text(encoding="utf-8")
        compile_job = workflow.split("  verify-platforms:\n", 1)[1].split(
            "  verify-platform-tests:\n", 1
        )[0]
        tests_job = workflow.split("  verify-platform-tests:\n", 1)[1].split(
            "  verify-app-server:\n", 1
        )[0]
        app_server_job = workflow.split("  verify-app-server:\n", 1)[1].split(
            "  verify-platform-native:\n", 1
        )[0]
        self.assertIn("cargo check --all-targets --locked", compile_job)
        self.assertNotIn("cargo test", compile_job)
        self.assertNotIn("app_server_probe", compile_job)
        self.assertIn("cargo test --all-targets --locked", tests_job)
        self.assertIn("cargo test --doc --locked", tests_job)
        self.assertIn("app_server_snapshot_fixture", app_server_job)
        self.assertIn("job: verify-platform-tests", tests_job)
        self.assertIn("job: verify-app-server", app_server_job)
        gate = workflow.split("  verify:\n", 1)[1]
        self.assertIn("verify-platform-tests", gate)
        self.assertIn("verify-app-server", gate)

    def test_tui_runtime_and_release_package_are_independent_retryable_jobs(self):
        registry = PLAN.load_registry(ROOT)
        jobs = registry["workflows"]["verify.yml"]["jobs"]
        for job, planner_output in (
            ("verify-tui-runtime", "run_tui"),
            ("verify-release-package", "run_release"),
        ):
            expected = ["plan-platforms", "verify-platforms"]
            expected.append("build-release-package" if job == "verify-release-package" else "build-tui-debug")
            self.assertEqual(jobs[job]["depends_on"], expected)
            self.assertEqual(jobs[job]["matrix_lanes"], jobs["verify-platforms"]["matrix_lanes"])
            self.assertEqual(jobs[job]["planner_output"], planner_output)
        workflow = (ROOT / ".github/workflows/verify.yml").read_text(encoding="utf-8")
        self.assertIn("job: verify-tui-runtime", workflow)
        self.assertIn("job: verify-release-package", workflow)
        self.assertIn("TUI_RUNTIME_RESULT: ${{ needs.verify-tui-runtime.result }}", workflow)
        self.assertIn("RELEASE_PACKAGE_RESULT: ${{ needs.verify-release-package.result }}", workflow)
        runtime = workflow.split("  verify-tui-runtime:\n", 1)[1].split(
            "  build-release-package:\n", 1
        )[0]
        producer = workflow.split("  build-release-package:\n", 1)[1].split("  verify-release-package:\n", 1)[0]
        release = workflow.split("  verify-release-package:\n", 1)[1].split(
            "  verify-scoped-network-native:\n", 1
        )[0]
        debug_producer = workflow.split("  build-tui-debug:\n", 1)[1].split("  verify-tui-runtime:\n", 1)[0]
        self.assertIn("windows_debug_bundle_build", debug_producer)
        self.assertNotIn("windows_debug_bundle_build", runtime)
        self.assertIn("restore_tui_debug_build", runtime)
        self.assertEqual({lane["os"] for lane in jobs["build-tui-debug"]["matrix_lanes"]},
                         {"ubuntu-22.04", "windows-latest"})
        instances = PLAN._job_instances(registry)
        self.assertEqual(instances["verify.yml::verify-tui-runtime[os=macos-15,run_catalog=false]"]["input_dependencies"], set())
        self.assertEqual(instances["verify.yml::verify-tui-runtime[os=windows-latest,run_catalog=false]"]["input_dependencies"],
                         {"verify.yml::build-tui-debug[os=windows-latest,run_catalog=false]"})
        self.assertNotIn("windows_release_bundle_build", runtime)
        self.assertIn("windows_release_bundle_build", producer)
        self.assertNotIn("windows_release_bundle_build", release)
        self.assertIn("restore_release_build", release)
        self.assertIn("artifact-ids: ${{ steps.candidate.outputs.artifact_id }}", release)
        self.assertIn("input-artifacts-json: ${{ steps.candidate.outputs.output_artifacts_json }}", release)
        self.assertNotIn("windows_tui_preview", release)

    def test_native_adapters_and_tui_contract_are_independent_required_groups(self):
        registry = PLAN.load_registry(ROOT)
        jobs = registry["workflows"]["verify.yml"]["jobs"]
        self.assertIn("verify-native-adapters", jobs["verify"]["depends_on"])
        self.assertIn("verify-tui-contract", jobs["verify"]["depends_on"])
        workflow = (ROOT / ".github/workflows/verify.yml").read_text()
        native = workflow.split("  verify-platform-native:\n", 1)[1].split("  verify-native-adapters:\n", 1)[0]
        adapters = workflow.split("  verify-native-adapters:\n", 1)[1].split("  verify-tui-contract:\n", 1)[0]
        for command in ("cargo test -p rejentt-sandbox", "cargo test -p rejentt-pty",
                        "cargo test -p rejentt-windows-mxc-sandbox"):
            self.assertIn(command, adapters)
            self.assertNotIn(command, native)
        runtime = workflow.split("  verify-tui-runtime:\n", 1)[1].split("  verify-release-package:\n", 1)[0]
        contract = workflow.split("  verify-tui-contract:\n", 1)[1].split("  verify-tui-runtime:\n", 1)[0]
        self.assertIn("cargo test --locked --features interactive-host", contract)
        self.assertNotIn("cargo test --locked --features interactive-host", runtime)

    def test_registered_reusable_check_names_match_actual_matrix_job_names(self):
        registry = PLAN.load_registry(ROOT)
        jobs = registry["workflows"]["verify.yml"]["jobs"]
        for job in ("verify-tui-runtime", "verify-release-package"):
            self.assertEqual(
                jobs[job]["check_name"],
                f"{job} ({{matrix.os}}, {{matrix.run_catalog}})",
            )

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            shutil.copytree(ROOT / ".github", root / ".github")
            registry_path = root / ".github/ci-workflows.json"
            source = registry_path.read_text(encoding="utf-8")
            source = source.replace(
                '"check_name": "verify-tui-runtime ({matrix.os}, {matrix.run_catalog})"',
                '"check_name": "verify-tui-runtime ({matrix.os})"',
                1,
            )
            registry_path.write_text(source, encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "registered check identity disagrees"):
                PLAN.load_registry(root)

    def test_strategy_readme_is_explicitly_non_verification_input(self):
        registry = PLAN.load_registry(ROOT)
        evidence = {}
        fingerprints = {}
        for full_id, instance in PLAN._job_instances(registry).items():
            if (instance["tier"] != "verification"
                    or instance["spec"]["selection"] not in {"impact", "always"}):
                continue
            fingerprints[full_id] = f"fingerprint-{full_id}"
            evidence[full_id] = {
                "state": "success", "trusted": True, "compatible": True,
                "input_fingerprint": fingerprints[full_id],
            }
        result = PLAN.plan_jobs(
            registry, [".github/workflows/README.md"],
            evidence=evidence, fingerprints=fingerprints,
            planner_outputs={"run_tui": False, "run_release": False},
        )
        self.assertFalse(result["fallback"])
        self.assertEqual(result["unknown_paths"], [])
        self.assertEqual(
            result["jobs"]["verify.yml::verify-platforms[os=ubuntu-22.04,run_catalog=true]"]["state"],
            "reused",
        )
        for component_job in ("verify-tui-runtime", "verify-release-package"):
            self.assertEqual(
                result["jobs"][f"verify.yml::{component_job}[os=ubuntu-22.04,run_catalog=true]"]["state"],
                "skipped",
            )

    def test_unregistered_future_job_blocks_the_contract(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            shutil.copytree(ROOT / ".github", root / ".github")
            workflow = root / ".github/workflows/coverage.yml"
            workflow.write_text(workflow.read_text() + "\n  future-check:\n    runs-on: ubuntu-latest\n    steps: []\n")
            with self.assertRaisesRegex(ValueError, "unregistered/missing jobs"):
                PLAN.load_registry(root)

    def test_duplicate_registry_keys_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            shutil.copytree(ROOT / ".github", root / ".github")
            registry = root / ".github/ci-workflows.json"
            source = registry.read_text(encoding="utf-8")
            registry.write_text(source.replace('"version": 2,', '"version": 2,\n  "version": 2,', 1))
            with self.assertRaisesRegex(ValueError, "duplicate CI registry key"):
                PLAN.load_registry(root)

    def test_automatic_verification_workflows_keep_pr_and_push_triggers(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            shutil.copytree(ROOT / ".github", root / ".github")
            workflow = root / ".github/workflows/coverage.yml"
            source = workflow.read_text(encoding="utf-8")
            workflow.write_text(source.replace("  push:\n    branches: [main]\n", "", 1))
            with self.assertRaisesRegex(ValueError, "must trigger on PRs and pushes"):
                PLAN.load_registry(root)

    def test_registered_runner_contract_matches_fixed_and_matrix_workflow_runners(self):
        PLAN.load_registry(ROOT)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            shutil.copytree(ROOT / ".github", root / ".github")
            workflow = root / ".github/workflows/coverage.yml"
            workflow.write_text(
                workflow.read_text(encoding="utf-8").replace(
                    "runs-on: ubuntu-latest", "runs-on: ubuntu-24.04", 1,
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "workflow runner disagrees with registry"):
                PLAN.load_registry(root)

            shutil.rmtree(root / ".github")
            shutil.copytree(ROOT / ".github", root / ".github")
            registry_path = root / ".github/ci-workflows.json"
            registry = json.loads(registry_path.read_text(encoding="utf-8"))
            registry["workflows"]["verify.yml"]["jobs"]["verify-platform-native"]["runner"] = (
                "matrix:ubuntu-22.04,windows-latest"
            )
            registry_path.write_text(json.dumps(registry), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "invalid matrix runner registration"):
                PLAN.load_registry(root)

    def test_registered_matrix_lanes_match_static_and_dynamic_workflow_matrices(self):
        PLAN.load_registry(ROOT)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            shutil.copytree(ROOT / ".github", root / ".github")
            workflow = root / ".github/workflows/msrv.yml"
            workflow.write_text(
                workflow.read_text(encoding="utf-8").replace(
                    "suite: [all-targets, app-server, opentui, sandbox, docs]",
                    "suite: [all-targets, app-server, opentui, sandbox, docs, future]",
                    1,
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "workflow matrix lanes disagree with registry"):
                PLAN.load_registry(root)

            shutil.rmtree(root / ".github")
            shutil.copytree(ROOT / ".github", root / ".github")
            workflow = root / ".github/workflows/verify.yml"
            workflow.write_text(
                workflow.read_text(encoding="utf-8").replace(
                    "fromJSON(needs.plan-platforms.outputs.platform_tests_matrix)",
                    "fromJSON(needs.plan-platforms.outputs.matrix)",
                    1,
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "dynamic workflow matrix disagrees with registry"):
                PLAN.load_registry(root)

    def test_verify_registration_requires_aggregate_and_reusable_evidence_coverage(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            shutil.copytree(ROOT / ".github", root / ".github")
            workflow = root / ".github/workflows/verify.yml"
            original = workflow.read_text(encoding="utf-8")
            workflow.write_text(
                original.replace(
                    "verify-tui-runtime, build-release-package, verify-release-package, verify-model-catalog, verify-integrity, verify-windows-native-mxc",
                    "verify-model-catalog, verify-integrity, verify-windows-native-mxc",
                    1,
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "workflow needs disagree"):
                PLAN.load_registry(root)

            workflow.write_text(
                original.replace(
                    "        uses: ./.github/actions/ci-evidence-check\n", "", 1,
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "lacks the shared evidence check"):
                PLAN.load_registry(root)

    def test_registered_verification_jobs_require_workflow_dependencies_and_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            shutil.copytree(ROOT / ".github", root / ".github")
            workflow = root / ".github/workflows/coverage.yml"
            original = workflow.read_text(encoding="utf-8")
            workflow.write_text(original.replace(
                "  coverage:\n", "  coverage:\n    needs: future-dependency\n", 1,
            ), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "workflow needs disagree"):
                PLAN.load_registry(root)

            workflow.write_text(
                original.replace(
                    "jobs:\n", "jobs:\n  future-coverage:\n    runs-on: ubuntu-latest\n    steps: []\n", 1,
                ), encoding="utf-8",
            )
            registry_path = root / ".github/ci-workflows.json"
            registry = json.loads(registry_path.read_text(encoding="utf-8"))
            registry["workflows"]["coverage.yml"]["jobs"]["future-coverage"] = {
                "selection": "impact",
                "build_cache": "none",
                "inputs": ["src/**"],
                "depends_on": [],
                "inputs_from": [],
                "runner": "ubuntu-latest",
                "toolchain": "rust-stable",
                "check_name": "future-coverage",
            }
            registry_path.write_text(json.dumps(registry), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "requires a registered aggregate gate"):
                PLAN.load_registry(root)

            workflow.write_text(
                workflow.read_text(encoding="utf-8")
                + "\n  coverage-gate:\n"
                + "    needs: [coverage, future-coverage]\n"
                + "    runs-on: ubuntu-latest\n"
                + "    steps: []\n",
                encoding="utf-8",
            )
            registry["workflows"]["coverage.yml"]["gate_job"] = "coverage-gate"
            registry["workflows"]["coverage.yml"]["jobs"]["coverage-gate"] = {
                "selection": "always",
                "build_cache": "none",
                "inputs": ["src/**"],
                "depends_on": ["coverage", "future-coverage"],
                "inputs_from": [],
                "runner": "ubuntu-latest",
                "toolchain": "python3",
                "check_name": "coverage-gate",
            }
            registry_path.write_text(json.dumps(registry), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "lacks the shared evidence check"):
                PLAN.load_registry(root)

    def test_msrv_suites_are_independently_registered_with_one_required_gate(self):
        registry = PLAN.load_registry(ROOT)
        jobs = registry["workflows"]["msrv.yml"]["jobs"]
        self.assertEqual(set(jobs), {"msrv-suites", "msrv"})
        self.assertEqual(
            [lane["suite"] for lane in jobs["msrv-suites"]["matrix_lanes"]],
            ["all-targets", "app-server", "opentui", "sandbox", "docs"],
        )
        self.assertEqual(jobs["msrv"]["depends_on"], ["msrv-suites"])
        self.assertEqual(jobs["msrv"]["check_name"], "msrv")
        self.assertEqual(jobs["msrv-suites"]["runner"], "ubuntu-24.04")
        self.assertEqual(jobs["msrv"]["runner"], "ubuntu-24.04")
        workflow = (ROOT / ".github/workflows/msrv.yml").read_text()
        self.assertEqual(workflow.count("runs-on: ubuntu-24.04"), 2)
        for suite in ("all-targets", "app-server", "opentui", "sandbox", "docs"):
            self.assertIn(f"matrix.suite == '{suite}'", workflow)
        self.assertIn("needs: [msrv-suites]", workflow)

    def test_audit_suites_keep_the_existing_required_gate(self):
        registry = PLAN.load_registry(ROOT)
        jobs = registry["workflows"]["audit.yml"]["jobs"]
        self.assertEqual(set(jobs), {"audit-suites", "audit"})
        self.assertEqual(
            [lane["suite"] for lane in jobs["audit-suites"]["matrix_lanes"]],
            ["root", "opentui"],
        )
        self.assertEqual(jobs["audit"]["depends_on"], ["audit-suites"])
        self.assertEqual(jobs["audit"]["check_name"], "audit")
        workflow = (ROOT / ".github/workflows/audit.yml").read_text()
        for suite in ("root", "opentui"):
            self.assertIn(f"matrix.suite == '{suite}'", workflow)
        self.assertIn("needs: [audit-suites]", workflow)

    def test_incomplete_or_cyclic_job_inputs_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            shutil.copytree(ROOT / ".github", root / ".github")
            registry_path = root / ".github/ci-workflows.json"
            manifest = json.loads(registry_path.read_text())
            verify = manifest["workflows"]["verify.yml"]["jobs"]
            verify["verify-platforms"]["inputs"] = []
            registry_path.write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, "missing input declaration"):
                PLAN.load_registry(root)

            verify["verify-platforms"]["inputs"] = ["src/**"]
            verify["verify-platforms"]["matrix_lane_inputs"] = {
                "os=ubuntu-22.04,run_catalog=true": {"exclude": ["../escape"]},
            }
            registry_path.write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, "invalid exclude inputs"):
                PLAN.load_registry(root)

            verify["verify-platforms"].pop("matrix_lane_inputs")
            verify["verify-scoped-network-native"]["exclude_inputs"] = ["../escape"]
            registry_path.write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, "invalid excluded input declaration"):
                PLAN.load_registry(root)

            verify["verify-scoped-network-native"].pop("exclude_inputs")
            verify["verify-platforms"]["depends_on"] = ["verify"]
            verify["verify"]["depends_on"] = ["verify-platforms"]
            registry_path.write_text(json.dumps(manifest))
            with self.assertRaisesRegex(ValueError, "dependency cycle"):
                PLAN.load_registry(root)


class IncrementalSelectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = PLAN.load_registry(ROOT)

    def prior_evidence(self):
        fingerprints = {}
        evidence = {}
        for job, instance in PLAN._job_instances(self.registry).items():
            spec = instance["spec"]
            if (instance["tier"] != "verification"
                    or spec["selection"] not in {"impact", "always"}):
                continue
            fingerprints[job] = f"fingerprint-{job}"
            evidence[job] = {
                "state": "success",
                "trusted": True,
                "compatible": True,
                "input_fingerprint": fingerprints[job],
            }
        return evidence, fingerprints

    def plan_after_changed_inputs(self, paths, selected_lanes=None):
        # Production admission always allows ordinary reusable jobs to
        # validate evidence. Impact only determines whether it is compatible.
        planner_outputs = {"run_tui": True, "run_release": True}
        evidence, fingerprints = self.prior_evidence()
        initial = PLAN.plan_jobs(
            self.registry, paths, evidence=evidence, fingerprints=fingerprints,
            selected_lanes=selected_lanes, planner_outputs=planner_outputs,
        )
        for job in initial["affected_jobs"]:
            if job in fingerprints:
                fingerprints[job] += "-after-change"
        return PLAN.plan_jobs(
            self.registry, paths, evidence=evidence, fingerprints=fingerprints,
            selected_lanes=selected_lanes, planner_outputs=planner_outputs,
        )

    def test_core_suite_matrix_selection_tracks_registered_source_inputs(self):
        result = self.plan_after_changed_inputs(["src/bin/rejentt-app-server/main.rs"])
        for job_id, platforms in (
            ("verify-platform-tests", {"ubuntu-22.04", "macos-15"}),
            ("verify-app-server", {"ubuntu-22.04", "macos-15", "windows-latest"}),
        ):
            selected = {
                result["jobs"][full_id]["matrix"]["os"]
                for full_id in result["affected_jobs"]
                if full_id.startswith(f"verify.yml::{job_id}[")
            }
            self.assertEqual(selected, platforms)
            for full_id in result["jobs"]:
                if full_id.startswith(f"verify.yml::{job_id}["):
                    self.assertEqual(result["jobs"][full_id]["state"], "execute")

        snapshot = self.plan_after_changed_inputs(["snapshots/models-dev/api.json"])
        self.assertEqual(
            snapshot["jobs"]["verify.yml::verify-platforms[os=ubuntu-22.04,run_catalog=true]"]["state"],
            "execute",
        )
        self.assertEqual(
            snapshot["jobs"]["verify.yml::verify-platform-tests[os=ubuntu-22.04,run_catalog=true]"]["state"],
            "execute",
        )
        self.assertEqual(
            snapshot["jobs"]["verify.yml::verify-app-server[os=windows-latest,run_catalog=false]"]["state"],
            "execute",
        )

    def test_windows_only_source_change_selects_only_windows_core_and_app_server(self):
        result = self.plan_after_changed_inputs(["src/tools/process/host/windows.rs"])
        self.assertEqual(
            result["jobs"]["verify.yml::verify-app-server[os=windows-latest,run_catalog=false]"]["state"],
            "execute",
        )
        self.assertEqual(
            result["jobs"]["verify.yml::verify-app-server[os=ubuntu-22.04,run_catalog=true]"]["state"],
            "reused",
        )
        self.assertEqual(
            result["jobs"]["verify.yml::verify-platform-tests[os=ubuntu-22.04,run_catalog=true]"]["state"],
            "reused",
        )
        self.assertFalse(any(
            full_id.startswith("verify.yml::verify-platform-tests[")
            for full_id in result["affected_jobs"]
        ))

    def test_selects_direct_and_transitive_dependents_and_reuses_compatible_prerequisites(self):
        build = "ubuntu-local-install.yml::build-install-candidate"
        install = "ubuntu-local-install.yml::test-install-candidate"
        gate = "ubuntu-local-install.yml::rehearse-local-install"
        result = self.plan_after_changed_inputs(["scripts/build-opentui-bundle.sh"])
        self.assertEqual(result["jobs"][build]["state"], "execute")
        self.assertEqual(result["jobs"][install]["state"], "execute")
        self.assertEqual(result["jobs"][gate]["state"], "execute")
        self.assertEqual(
            result["jobs"]["coverage.yml::coverage"]["state"], "reused"
        )

    def test_a_downstream_change_does_not_rebuild_a_valid_producer(self):
        build = "ubuntu-local-install.yml::build-install-candidate"
        install = "ubuntu-local-install.yml::test-install-candidate"
        result = self.plan_after_changed_inputs(["scripts/smoke-linux-binary-bundle.sh"])
        self.assertEqual(result["jobs"][build]["state"], "reused")
        self.assertEqual(result["jobs"][install]["state"], "execute")

    def test_debug_consumer_only_change_retains_compatible_bundle_producer(self):
        planned = self.plan_after_changed_inputs(["scripts/qualify-realtime-workstream.py"])
        for lane in ("ubuntu-22.04,run_catalog=true", "windows-latest,run_catalog=false"):
            self.assertEqual(planned["jobs"][f"verify.yml::build-tui-debug[os={lane}]"]["state"], "reused")
            self.assertEqual(planned["jobs"][f"verify.yml::verify-tui-runtime[os={lane}]"]["state"], "execute")

    def test_matrix_lanes_have_independent_states_and_stable_check_names(self):
        result = self.plan_after_changed_inputs(["src/tools/process/host/windows.rs"])
        windows = "verify.yml::verify-platforms[os=windows-latest,run_catalog=false]"
        linux = "verify.yml::verify-platforms[os=ubuntu-22.04,run_catalog=true]"
        macos = "verify.yml::verify-platforms[os=macos-15,run_catalog=false]"
        self.assertEqual(result["jobs"][windows]["state"], "execute")
        self.assertEqual(result["jobs"][linux]["state"], "reused")
        self.assertEqual(result["jobs"][macos]["state"], "reused")
        self.assertEqual(result["jobs"][windows]["check_name"],
                         "verify-platforms (windows-latest, false)")

    def test_native_shared_and_app_server_platform_inputs(self):
        for path in ("crates/rejentt-pty/src/lib.rs", "src/harness/runtime.rs"):
            result = self.plan_after_changed_inputs([path])
            for os_name in ("ubuntu-22.04", "macos-15", "windows-latest"):
                self.assertIn(f"verify.yml::verify-platform-native[os={os_name}]",
                              result["affected_jobs"])
        result = self.plan_after_changed_inputs(["src/bin/rejentt-app-server/session/supervisor/macos_pipe.rs"])
        self.assertIn("verify.yml::verify-app-server[os=macos-15,run_catalog=false]",
                      result["affected_jobs"])

    def test_transitive_qualification_inputs_cannot_reuse_stale_evidence(self):
        critical_inputs = {
            "scripts/verify-native-test.sh": [
                "verify.yml::verify-scoped-network-native",
            ],
            "scripts/check-ci-step-selection.py": [
                "verify.yml::verify-tui-contract[os=ubuntu-22.04,run_catalog=true]",
                "verify.yml::verify-tui-contract[os=windows-latest,run_catalog=false]",
            ],
            "src/harness/execution.rs": [
                "verify.yml::verify-scoped-network-native",
                "verify.yml::verify-windows-native-mxc",
            ],
            "src/tools/permission_policy.rs": [
                "verify.yml::verify-scoped-network-native",
                "verify.yml::verify-windows-native-mxc",
            ],
            "src/tools/workspace_safety.rs": [
                "verify.yml::verify-scoped-network-native",
                "verify.yml::verify-windows-native-mxc",
            ],
            "src/tools/adaptive_resources.rs": [
                "verify.yml::verify-scoped-network-native",
                "verify.yml::verify-windows-native-mxc",
            ],
            "src/tools/capability_policy.rs": [
                "verify.yml::verify-scoped-network-native",
                "verify.yml::verify-windows-native-mxc",
            ],
            "scripts/qualify-opentui-no-video.py": [
                "ubuntu-local-install.yml::build-install-candidate",
                "msrv.yml::msrv-suites[suite=opentui]",
            ],
            "scripts/benchmark-opentui-bundle.py": [
                "ubuntu-local-install.yml::build-install-candidate",
            ],
            "scripts/smoke-installed-prefix.py": [
                "ubuntu-local-install.yml::test-install-candidate",
            ],
            "src/frontend.rs": ["msrv.yml::msrv-suites[suite=all-targets]"],
            "tests/headless_frontend.rs": ["msrv.yml::msrv-suites[suite=all-targets]"],
            "tests/fixtures/cli/setup-status-manual.json": [
                "msrv.yml::msrv-suites[suite=all-targets]",
            ],
            "examples/headless_task_view.rs": [
                "msrv.yml::msrv-suites[suite=all-targets]",
            ],
            "LICENSE": [
                "ubuntu-local-install.yml::test-install-candidate",
                "verify.yml::verify-release-package[os=macos-15,run_catalog=false]",
            ],
        }
        for path, owners in critical_inputs.items():
            planned = self.plan_after_changed_inputs([path])
            for owner in owners:
                with self.subTest(path=path, job=owner):
                    self.assertIn(owner, planned["affected_jobs"])
                    self.assertEqual(planned["jobs"][owner]["state"], "execute")

    def test_platform_native_matrix_selects_only_the_affected_host(self):
        result = self.plan_after_changed_inputs(["src/tools/process/host/windows.rs"])
        windows = "verify.yml::verify-platform-native[os=windows-latest]"
        linux = "verify.yml::verify-platform-native[os=ubuntu-22.04]"
        macos = "verify.yml::verify-platform-native[os=macos-15]"
        self.assertIn(windows, result["affected_jobs"])
        self.assertNotIn(linux, result["affected_jobs"])
        self.assertNotIn(macos, result["affected_jobs"])
        self.assertEqual(result["jobs"][windows]["state"], "execute")
        self.assertEqual(result["jobs"][linux]["state"], "unaffected")
        self.assertEqual(result["jobs"][macos]["state"], "unaffected")

    def test_embedded_model_snapshot_invalidates_compiled_consumers(self):
        result = self.plan_after_changed_inputs(["snapshots/models-dev/api.json"])
        for lane in ("ubuntu-22.04,run_catalog=true", "macos-15,run_catalog=false",
                     "windows-latest,run_catalog=false"):
            for job in ("verify-platforms", "verify-app-server",
                        "verify-tui-contract", "verify-tui-runtime",
                        "verify-release-package"):
                self.assertEqual(result["jobs"][f"verify.yml::{job}[os={lane}]"]["state"],
                                 "execute")
            self.assertEqual(result["jobs"][f"verify.yml::verify-native-adapters[os={lane}]"]["state"],
                             "reused")
        for owner in ("verify.yml::verify-model-catalog", "coverage.yml::coverage",
                      "codeql.yml::analyze", "ubuntu-local-install.yml::build-install-candidate"):
            self.assertEqual(result["jobs"][owner]["state"], "execute")
        for suite in ("all-targets", "app-server", "opentui", "docs"):
            self.assertEqual(result["jobs"][f"msrv.yml::msrv-suites[suite={suite}]"]["state"],
                             "execute")
        self.assertEqual(result["jobs"]["msrv.yml::msrv-suites[suite=sandbox]"]["state"], "reused")
        self.assertEqual(result["jobs"]["verify.yml::verify-integrity"]["state"], "reused")

    def test_msrv_matrix_inputs_select_only_the_affected_suite(self):
        result = self.plan_after_changed_inputs(["examples/opentui-shell/src/main.rs"])
        for suite in ("all-targets", "app-server", "sandbox", "docs"):
            lane = f"msrv.yml::msrv-suites[suite={suite}]"
            self.assertEqual(result["jobs"][lane]["state"], "reused")
        opentui = "msrv.yml::msrv-suites[suite=opentui]"
        self.assertEqual(result["jobs"][opentui]["state"], "execute")

    def test_missing_failed_untrusted_or_changed_evidence_is_never_reused(self):
        evidence, fingerprints = self.prior_evidence()
        coverage = "coverage.yml::coverage"
        evidence[coverage]["trusted"] = False
        result = PLAN.plan_jobs(self.registry, [], evidence=evidence, fingerprints=fingerprints)
        self.assertEqual(result["jobs"][coverage]["state"], "execute")
        evidence[coverage]["trusted"] = True
        evidence[coverage]["state"] = "failure"
        result = PLAN.plan_jobs(self.registry, [], evidence=evidence, fingerprints=fingerprints)
        self.assertEqual(result["jobs"][coverage]["state"], "execute")

        evidence[coverage]["state"] = "success"
        evidence[coverage]["input_fingerprint"] = "tampered"
        result = PLAN.plan_jobs(self.registry, [], evidence=evidence, fingerprints=fingerprints)
        self.assertEqual(result["jobs"][coverage]["state"], "execute")

        del evidence[coverage]
        result = PLAN.plan_jobs(self.registry, [], evidence=evidence, fingerprints=fingerprints)
        self.assertEqual(result["jobs"][coverage]["state"], "execute")

        evidence[coverage] = {
            "state": "success", "trusted": True, "compatible": False,
            "input_fingerprint": fingerprints[coverage],
        }
        result = PLAN.plan_jobs(self.registry, [], evidence=evidence, fingerprints=fingerprints)
        self.assertEqual(result["jobs"][coverage]["state"], "execute")

    def test_exact_compatible_evidence_can_be_reused_for_an_affected_job(self):
        evidence, fingerprints = self.prior_evidence()
        result = PLAN.plan_jobs(
            self.registry, ["docs/third-party-licenses.md"],
            evidence=evidence, fingerprints=fingerprints,
        )
        audit = "audit.yml::audit-suites[suite=root]"
        self.assertIn(audit, result["affected_jobs"])
        self.assertEqual(result["jobs"][audit]["state"], "reused")

    def test_dynamic_native_host_assertions_are_fresh_only_when_inputs_are_affected(self):
        evidence, fingerprints = self.prior_evidence()
        result = PLAN.plan_jobs(self.registry, [], evidence=evidence, fingerprints=fingerprints)
        self.assertEqual(
            result["jobs"]["verify.yml::verify-scoped-network-native"]["state"],
            "unaffected",
        )
        self.assertIn(
            "dynamic native host evidence",
            result["jobs"]["verify.yml::verify-windows-native-mxc"]["reason"],
        )
        changed = self.plan_after_changed_inputs(["src/tools/process/host/windows.rs"])
        self.assertEqual(
            changed["jobs"]["verify.yml::verify-windows-native-mxc"]["state"],
            "execute",
        )
        self.assertEqual(
            changed["jobs"]["verify.yml::verify-scoped-network-native"]["state"],
            "unaffected",
        )

    def test_native_unaffected_action_is_reported_without_claiming_reuse(self):
        action = (ROOT / ".github/actions/ci-evidence-check/action.yml").read_text()
        self.assertIn("ACTION: ${{ steps.decide.outputs.action }}", action)
        self.assertIn('echo "action=$ACTION" >> "$GITHUB_OUTPUT"', action)

    def test_fixture_measures_execution_reduction_against_full_run_baseline(self):
        changed = "docs/third-party-licenses.md"
        result = self.plan_after_changed_inputs([changed])
        automatic = [
            (full_id, instance)
            for full_id, instance in PLAN._job_instances(self.registry).items()
            if instance["tier"] == "verification"
            and instance["spec"]["selection"] in {"impact", "always"}
        ]
        baseline = len(automatic)
        counts = {
            state: sum(result["jobs"][full_id]["state"] == state
                       for full_id, _ in automatic)
            for state in ("execute", "reused", "unaffected")
        }
        self.assertEqual(result["fallback"], False)
        self.assertEqual((baseline, counts["execute"], counts["reused"], counts["unaffected"]),
                         (48, 21, 22, 5))
        self.assertAlmostEqual((baseline - counts["execute"]) / baseline * 100, 56.25, places=2)
        self.assertEqual(result["jobs"]["audit.yml::audit"]["state"], "execute")
        self.assertEqual(result["jobs"]["coverage.yml::coverage"]["state"], "reused")


    def test_unknown_paths_expand_all_verification_and_preserve_manual_boundaries(self):
        evidence, fingerprints = self.prior_evidence()
        result = PLAN.plan_jobs(
            self.registry,
            ["unclassified/new-feature.data"],
            evidence=evidence,
            fingerprints=fingerprints,
        )
        self.assertTrue(result["fallback"])
        self.assertIn("unclassified/new-feature.data", result["unknown_paths"])
        self.assertEqual(result["jobs"]["codeql.yml::analyze"]["state"], "execute")
        self.assertEqual(result["jobs"]["native-resource-qualification.yml::linux-resource"]["state"], "not-applicable")
        self.assertEqual(result["jobs"]["verify-runner-recovery.yml::recover"]["state"], "not-applicable")

    def test_explicit_product_documentation_scope_does_not_expand_product_jobs(self):
        evidence, fingerprints = self.prior_evidence()
        result = PLAN.plan_jobs(
            self.registry, ["docs/local-cli-binary-smoke.md"],
            evidence=evidence, fingerprints=fingerprints,
        )
        self.assertFalse(result["fallback"])
        self.assertEqual(result["affected_jobs"], [])
        self.assertEqual(result["jobs"]["verify.yml::verify-platforms[os=ubuntu-22.04,run_catalog=true]"]["state"], "reused")

        future_input = PLAN.plan_jobs(
            self.registry, ["docs/new-verification-fixture.md"],
            evidence=evidence, fingerprints=fingerprints,
        )
        self.assertTrue(future_input["fallback"])
        self.assertIn("docs/new-verification-fixture.md", future_input["unknown_paths"])
        self.assertEqual(future_input["jobs"]["codeql.yml::analyze"]["state"], "execute")

    def test_input_fingerprint_binds_file_blobs_runner_matrix_and_dependencies(self):
        common = dict(files={"src/lib.rs": "blob-a", "Cargo.lock": "blob-lock"},
                      runner="ubuntu-24.04", toolchain="rust-1.94.1")
        original = PLAN.input_digest("msrv.yml::msrv", **common)
        self.assertEqual(original, PLAN.input_digest("msrv.yml::msrv", **common))
        self.assertNotEqual(original, PLAN.input_digest(
            "msrv.yml::msrv", **{**common, "files": {"Cargo.lock": "blob-lock"}},
        ))
        self.assertNotEqual(original, PLAN.input_digest(
            "msrv.yml::msrv", **{**common, "runner": "ubuntu-26.04"},
        ))
        self.assertNotEqual(original, PLAN.input_digest(
            "msrv.yml::msrv", **{**common, "matrix": {"os": "windows-latest"}},
        ))
        self.assertNotEqual(original, PLAN.input_digest(
            "msrv.yml::msrv", **{**common, "dependencies": {"build": "new-output"}},
        ))

    def test_registered_fingerprints_track_deleted_inputs_and_transitive_build_dependencies(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / ".github/workflows").mkdir(parents=True)
            (root / "src").mkdir()
            (root / "tests").mkdir()
            source = root / "src/lib.rs"
            source.write_text("first", encoding="utf-8")
            (root / "tests/test.rs").write_text("test", encoding="utf-8")
            strategy_readme = root / ".github/workflows/README.md"
            strategy_readme.write_text("initial strategy", encoding="utf-8")
            workflow = root / ".github/workflows/build.yml"
            workflow.write_text(
                "name: build\njobs:\n  producer:\n    runs-on: ubuntu-latest\n"
                "  consumer:\n    runs-on: ubuntu-latest\n",
                encoding="utf-8",
            )
            registry = {
                "shared_inputs": [".github/workflows/**"],
                "non_verification_inputs": [".github/workflows/README.md"],
                "workflows": {
                    "build.yml": {
                        "tier": "verification",
                        "jobs": {
                            "producer": {
                                "inputs": ["src/**"], "depends_on": [], "inputs_from": [],
                                "runner": "ubuntu-latest", "toolchain": "rust-stable",
                            },
                            "consumer": {
                                "inputs": ["tests/**"], "depends_on": ["producer"],
                                "inputs_from": ["producer"],
                                "runner": "ubuntu-latest", "toolchain": "rust-stable",
                            },
                        },
                    }
                },
            }
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.name", "CI planner test"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.email", "ci-planner@example.invalid"], cwd=root, check=True)
            subprocess.run(["git", "add", "."], cwd=root, check=True)
            subprocess.run(["git", "commit", "-qm", "initial"], cwd=root, check=True)
            original = PLAN.fingerprint_jobs(root, registry)

            strategy_readme.write_text("documentation-only edit", encoding="utf-8")
            subprocess.run(["git", "add", "-A"], cwd=root, check=True)
            subprocess.run(["git", "commit", "-qm", "update strategy documentation"], cwd=root, check=True)
            documentation_only = PLAN.fingerprint_jobs(root, registry)
            self.assertEqual(original, documentation_only)

            source.unlink()
            subprocess.run(["git", "add", "-A"], cwd=root, check=True)
            subprocess.run(["git", "commit", "-qm", "delete source"], cwd=root, check=True)
            deleted = PLAN.fingerprint_jobs(root, registry)

            self.assertNotEqual(original["build.yml::producer"], deleted["build.yml::producer"])
            self.assertNotEqual(original["build.yml::consumer"], deleted["build.yml::consumer"])

    def test_exact_pr_and_push_diffs_include_deletions_and_both_rename_paths(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            subprocess.run(["git", "init", "-q"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.name", "CI planner test"], cwd=root, check=True)
            subprocess.run(["git", "config", "user.email", "ci-planner@example.invalid"], cwd=root, check=True)
            (root / "old.txt").write_text("same bytes", encoding="utf-8")
            subprocess.run(["git", "add", "old.txt"], cwd=root, check=True)
            subprocess.run(["git", "commit", "-qm", "base"], cwd=root, check=True)
            base = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
            (root / "old.txt").rename(root / "new.txt")
            subprocess.run(["git", "add", "-A"], cwd=root, check=True)
            subprocess.run(["git", "commit", "-qm", "rename"], cwd=root, check=True)
            head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
            tree = subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=root, text=True).strip()
            merge = subprocess.check_output(
                ["git", "commit-tree", tree, "-p", base, "-p", head],
                cwd=root, input="pull request merge\n", text=True,
            ).strip()
            subprocess.run(["git", "checkout", "-q", "--detach", merge], cwd=root, check=True)
            paths, fallback, _ = PLAN.changed_paths_for_event(
                root, "pull_request",
                {"pull_request": {"base": {"sha": base}, "head": {"sha": head}}},
            )
            self.assertFalse(fallback)
            self.assertEqual(paths, ["old.txt", "new.txt"])

            push_paths, push_fallback, _ = PLAN.changed_paths_for_event(
                root, "push", {"before": base, "after": merge},
            )
            self.assertFalse(push_fallback)
            self.assertEqual(push_paths, ["old.txt", "new.txt"])

            wrong_merge, conservative, _ = PLAN.changed_paths_for_event(
                root, "pull_request",
                {"pull_request": {"base": {"sha": head}, "head": {"sha": base}}},
            )
            self.assertEqual(wrong_merge, [])
            self.assertTrue(conservative)


if __name__ == "__main__":
    unittest.main()

class VerifyAggregateGateTests(unittest.TestCase):
    def test_catalog_only_change_requires_all_reusable_evidence(self):
        registry = PLAN.load_registry(ROOT)
        plan = {
            "registered_affected_jobs": ["verify.yml::verify-model-catalog"],
            "run_tui": True,
            "run_release": True,
        }
        expected = GATE.expected_results(
            registry, plan, event="pull_request",
            manual_inputs={"qualify_managed_connect": False},
        )
        self.assertEqual(expected["verify-model-catalog"], "success")
        self.assertEqual(expected["verify-platforms"], "success")
        self.assertEqual(expected["verify-platform-tests"], "success")
        self.assertEqual(expected["verify-app-server"], "success")
        needs = {job: {"result": result} for job, result in expected.items()}
        self.assertEqual(GATE.validate_needs(needs, expected), [])

        needs["verify-model-catalog"]["result"] = "skipped"
        self.assertTrue(any(
            "verify-model-catalog" in issue
            for issue in GATE.validate_needs(needs, expected)
        ))
        del needs["verify-app-server"]
        self.assertTrue(any(
            "verify-app-server" in issue
            for issue in GATE.validate_needs(needs, expected)
        ))

"""Exercise the data-driven Verify gate against registered planner results."""

import sys
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import check_verify_gate as GATE
import ci_job_plan as PLAN


class VerifyJobGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = PLAN.load_registry(ROOT)

    def expected(self, path, *, manual=False):
        plan = PLAN.plan_jobs(self.registry, [path])
        plan["registered_affected_jobs"] = plan["affected_jobs"]
        code = path.startswith(("src/", "crates/", "tests/", "examples/", "scripts/"))
        plan["run_tui"] = code
        plan["run_release"] = code
        return GATE.expected_results(
            self.registry, plan, event="pull_request",
            manual_inputs={"qualify_managed_connect": manual},
        )

    def needs(self, expected, override=None):
        results = {job: {"result": state} for job, state in expected.items()}
        if override:
            for job, state in override.items():
                results.setdefault(job, {})["result"] = state
        return results

    def test_platform_change_runs_registered_dependents_and_skips_unaffected_native_checks(self):
        expected = self.expected("src/tools/process/host/windows.rs")
        self.assertEqual(expected["plan-platforms"], "success")
        self.assertEqual(expected["verify-platforms"], "success")
        self.assertEqual(expected["verify-platform-native"], "success")
        self.assertEqual(expected["verify-tui-runtime"], "success")
        self.assertEqual(expected["verify-release-package"], "success")
        self.assertEqual(expected["verify-model-catalog"], "success")
        self.assertEqual(expected["verify-integrity"], "success")
        self.assertEqual(expected["verify-windows-native-mxc"], "success")
        self.assertEqual(expected["verify-scoped-network-native"], "skipped")
        self.assertEqual(expected["qualify-managed-connect"], "skipped")
        self.assertEqual(GATE.validate_needs(self.needs(expected), expected), [])

    def test_documentation_change_requires_no_product_job_results(self):
        expected = self.expected(".github/workflows/README.md")
        self.assertEqual(expected["plan-platforms"], "success")
        self.assertEqual(expected["verify-platforms"], "skipped")
        self.assertEqual(expected["verify-platform-native"], "skipped")
        self.assertEqual(expected["verify-tui-runtime"], "skipped")
        self.assertEqual(expected["verify-release-package"], "skipped")
        self.assertEqual(expected["verify-model-catalog"], "skipped")
        self.assertEqual(expected["verify-integrity"], "skipped")
        self.assertEqual(expected["verify-scoped-network-native"], "skipped")
        self.assertEqual(GATE.validate_needs(self.needs(expected), expected), [])

    def test_release_input_can_skip_runtime_without_skipping_packaging(self):
        plan = PLAN.plan_jobs(self.registry, ["docs/third-party-licenses.md"])
        plan["registered_affected_jobs"] = plan["affected_jobs"]
        plan["run_tui"] = False
        plan["run_release"] = True
        expected = GATE.expected_results(
            self.registry, plan, event="pull_request",
            manual_inputs={"qualify_managed_connect": False},
        )
        self.assertEqual(expected["verify-tui-runtime"], "skipped")
        self.assertEqual(expected["verify-release-package"], "success")

    def test_missing_failed_cancelled_or_unexpected_results_fail_closed(self):
        expected = self.expected("src/tools/process/host/windows.rs")
        complete = self.needs(expected)
        for result in ("failure", "cancelled", "pending", None):
            with self.subTest(result=result):
                for job in ("verify-tui-runtime", "verify-release-package"):
                    actual = {**complete, job: {"result": result}}
                    self.assertTrue(GATE.validate_needs(actual, expected))
        missing = dict(complete)
        del missing["verify-tui-runtime"]
        self.assertTrue(GATE.validate_needs(missing, expected))
        extra = {**complete, "unregistered-job": {"result": "success"}}
        self.assertTrue(GATE.validate_needs(extra, expected))

    def test_manual_qualification_uses_only_its_registered_authorization_input(self):
        plan = {"registered_affected_jobs": []}
        expected = GATE.expected_results(
            self.registry, plan, event="workflow_dispatch",
            manual_inputs={"qualify_managed_connect": False},
        )
        self.assertEqual(expected["qualify-managed-connect"], "skipped")
        expected = GATE.expected_results(
            self.registry, plan, event="workflow_dispatch",
            manual_inputs={"qualify_managed_connect": True},
        )
        self.assertEqual(expected["qualify-managed-connect"], "success")
        self.assertEqual(expected["verify-tui-runtime"], "success")
        self.assertEqual(expected["verify-release-package"], "success")


if __name__ == "__main__":
    unittest.main()

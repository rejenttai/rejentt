"""Exercise the shared result gate used by multi-job CI workflows."""

import sys
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import check_ci_aggregate as GATE
import ci_job_plan as PLAN


class AggregateGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = PLAN.load_registry(ROOT)

    def needs(self, workflow, gate, override=None):
        jobs = self.registry["workflows"][workflow]["jobs"][gate]["depends_on"]
        results = {job: {"result": "success"} for job in jobs}
        results.update(override or {})
        return results

    def test_registered_audit_msrv_and_install_gates_cover_all_dependencies(self):
        for workflow, gate in (
            ("msrv.yml", "msrv"),
            ("audit.yml", "audit"),
            ("ubuntu-local-install.yml", "rehearse-local-install"),
        ):
            with self.subTest(workflow=workflow):
                self.assertEqual(
                    GATE.validate_needs(
                        self.registry, workflow, gate, self.needs(workflow, gate),
                    ),
                    [],
                )

    def test_missing_extra_failed_cancelled_and_skipped_dependencies_fail_closed(self):
        workflow, gate = "ubuntu-local-install.yml", "rehearse-local-install"
        complete = self.needs(workflow, gate)
        for state in ("failure", "cancelled", "skipped", "pending", None):
            with self.subTest(state=state):
                needs = dict(complete)
                needs["build-install-candidate"] = {"result": state}
                self.assertTrue(GATE.validate_needs(self.registry, workflow, gate, needs))
        missing = dict(complete)
        del missing["test-install-candidate"]
        self.assertTrue(GATE.validate_needs(self.registry, workflow, gate, missing))
        extra = {**complete, "future-job": {"result": "success"}}
        self.assertTrue(GATE.validate_needs(self.registry, workflow, gate, extra))


if __name__ == "__main__":
    unittest.main()

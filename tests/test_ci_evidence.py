"""Adverse-case tests for authenticated, exact-input CI evidence reuse."""

import importlib.util
from datetime import datetime, timezone
from pathlib import Path
import sys
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ci_job_plan as JOB_PLAN

SPEC = importlib.util.spec_from_file_location("ci_evidence", ROOT / "scripts/ci_evidence.py")
EVIDENCE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(EVIDENCE)


class EvidenceArtifactTests(unittest.TestCase):
    def setUp(self):
        self.workflow = "coverage.yml"
        self.job = "coverage.yml::coverage"
        self.fingerprint = "a" * 64
        self.matrix = {}
        self.check_name = "coverage"
        self.now = datetime(2027, 1, 2, 0, 0, tzinfo=timezone.utc)
        self.created = "2027-01-01T22:00:00+00:00"
        self.run_id = 123
        self.attempt = 2
        self.attempt_name = EVIDENCE.artifact_name(
            "attempt", self.workflow, self.job, self.fingerprint,
            self.matrix, self.attempt,
        )
        self.success_name = EVIDENCE.artifact_name(
            "success", self.workflow, self.job, self.fingerprint,
            self.matrix, self.attempt,
        )

    def artifacts(self):
        common = {
            "created_at": self.created,
            "expired": False,
            "workflow_run": {
                "id": self.run_id,
                "repository_id": 7,
                "head_repository_id": 7,
            },
        }
        return [
            {**common, "name": self.attempt_name, "id": 800},
            {**common, "name": self.success_name, "id": 801},
        ]

    class Api:
        def __init__(self, artifacts, run, jobs):
            self._artifacts = artifacts
            self._run = run
            self._jobs = jobs
            self.requests = []

        def artifacts(self):
            return self._artifacts

        def get(self, path):
            self.requests.append(path)
            if path.endswith("/jobs?per_page=100"):
                return {"jobs": self._jobs}
            return self._run

    def run_record(self, **overrides):
        return {
            "path": f".github/workflows/{self.workflow}",
            "event": "pull_request",
            "status": "completed",
            "conclusion": "success",
            "run_attempt": self.attempt,
            "head_sha": "b" * 40,
            "head_repository": {"id": 7},
            **overrides,
        }

    def test_only_exact_same_repository_successful_job_evidence_is_reusable(self):
        api = self.Api(self.artifacts(), self.run_record(), [{
            "name": self.check_name, "status": "completed", "conclusion": "success",
        }])
        result = EVIDENCE.lookup_evidence(
            api,
            repository_id=7,
            workflow=self.workflow,
            job=self.job,
            check_name=self.check_name,
            input_fingerprint=self.fingerprint,
            matrix=self.matrix,
            event="pull_request",
            now=self.now,
        )
        self.assertEqual(result["state"], "success")
        self.assertEqual(result["source_sha"], "b" * 40)
        self.assertTrue(result["trusted"])
        self.assertEqual(result["success_artifact_id"], 801)
        self.assertEqual(len(api.requests), 2)

    def test_duplicate_artifact_names_are_matched_to_their_source_run(self):
        older = self.artifacts()
        newer_run_id = self.run_id + 1
        newer = []
        for artifact in older:
            newer.append({
                **artifact,
                "id": artifact["id"] + 100,
                "created_at": "2027-01-01T23:00:00+00:00",
                "workflow_run": {
                    "id": newer_run_id,
                    "repository_id": 7,
                    "head_repository_id": 7,
                },
            })
        # GitHub returns the more recent artifacts first. The same receipt names
        # can exist in several runs because names bind inputs, not run IDs.
        api = self.Api(
            [*newer, *older],
            self.run_record(head_sha="c" * 40),
            [{"name": self.check_name, "status": "completed", "conclusion": "success"}],
        )
        result = EVIDENCE.lookup_evidence(
            api,
            repository_id=7,
            workflow=self.workflow,
            job=self.job,
            check_name=self.check_name,
            input_fingerprint=self.fingerprint,
            matrix=self.matrix,
            event="pull_request",
            now=self.now,
        )
        self.assertEqual(result["run_id"], newer_run_id)
        self.assertEqual(result["success_artifact_id"], 901)

    def test_failed_or_wrong_job_run_never_reuses_artifact(self):
        for run, jobs in [
            (self.run_record(conclusion="failure"), [{
                "name": self.check_name, "status": "completed", "conclusion": "failure",
            }]),
            (self.run_record(event="push"), [{
                "name": self.check_name, "status": "completed", "conclusion": "success",
            }]),
            (self.run_record(path=".github/workflows/another.yml"), [{
                "name": self.check_name, "status": "completed", "conclusion": "success",
            }]),
            (self.run_record(), [{
                "name": "another-job", "status": "completed", "conclusion": "success",
            }]),
        ]:
            with self.subTest(run=run, jobs=jobs):
                api = self.Api(self.artifacts(), run, jobs)
                self.assertIsNone(EVIDENCE.lookup_evidence(
                    api,
                    repository_id=7,
                    workflow=self.workflow,
                    job=self.job,
                    check_name=self.check_name,
                    input_fingerprint=self.fingerprint,
                    matrix=self.matrix,
                    event="pull_request",
                    now=self.now,
                ))

    def test_newer_failed_attempt_invalidates_older_success(self):
        artifacts = self.artifacts()
        artifacts.append({
            "name": EVIDENCE.artifact_name(
                "attempt", self.workflow, self.job, self.fingerprint,
                self.matrix, self.attempt + 1,
            ),
            "id": 900,
            "created_at": "2027-01-01T23:00:00+00:00",
            "expired": False,
            "workflow_run": {
                "id": self.run_id + 1,
                "repository_id": 7,
                "head_repository_id": 7,
            },
        })
        api = self.Api(artifacts, self.run_record(), [{
            "name": self.check_name, "status": "completed", "conclusion": "success",
        }])
        self.assertIsNone(EVIDENCE.lookup_evidence(
            api,
            repository_id=7,
            workflow=self.workflow,
            job=self.job,
            check_name=self.check_name,
            input_fingerprint=self.fingerprint,
            matrix=self.matrix,
            event="pull_request",
            now=self.now,
        ))

    def test_successful_job_evidence_survives_an_unrelated_job_failure(self):
        api = self.Api(self.artifacts(), self.run_record(conclusion="failure"), [{
            "name": self.check_name, "status": "completed", "conclusion": "success",
        }])
        result = EVIDENCE.lookup_evidence(
            api,
            repository_id=7,
            workflow=self.workflow,
            job=self.job,
            check_name=self.check_name,
            input_fingerprint=self.fingerprint,
            matrix=self.matrix,
            event="pull_request",
            now=self.now,
        )
        self.assertEqual(result["state"], "success")

    def test_fork_expired_stale_or_incomplete_artifacts_are_not_trusted(self):
        for artifact_mutation in [
            lambda artifacts: artifacts[0]["workflow_run"].update(head_repository_id=99),
            lambda artifacts: artifacts[0].update(expired=True),
            lambda artifacts: artifacts[0].update(created_at="2026-12-01T00:00:00+00:00"),
            lambda artifacts: artifacts.pop(),
        ]:
            artifacts = self.artifacts()
            artifact_mutation(artifacts)
            api = self.Api(self.artifacts(), self.run_record(), [{
                "name": self.check_name, "status": "completed", "conclusion": "success",
            }])
            api._artifacts = artifacts
            with self.subTest(artifacts=artifacts):
                self.assertIsNone(EVIDENCE.lookup_evidence(
                    api,
                    repository_id=7,
                    workflow=self.workflow,
                    job=self.job,
                    check_name=self.check_name,
                    input_fingerprint=self.fingerprint,
                    matrix=self.matrix,
                    event="pull_request",
                    max_age_hours=24,
                    now=self.now,
                ))

    def test_evidence_receipt_rejects_tampering_and_environment_mismatch(self):
        facts = {
            "runner": "ubuntu-latest",
            "toolchain": "rust-stable",
            "matrix": {},
            "runner_os": "Linux",
            "runner_arch": "X64",
            "image_os": "ubuntu24",
            "image_version": "20270101.1",
            "github_actions": "true",
            "runner_environment": "github-hosted",
            "rustc": "rustc 1.94.1",
        }
        manifest = EVIDENCE.evidence_manifest(
            kind="success", job=self.job, workflow=self.workflow,
            check_name=self.check_name, input_fingerprint=self.fingerprint,
            facts=facts, run_id=self.run_id, run_attempt=self.attempt,
            source_sha="b" * 40, tested_sha="c" * 40,
            event="pull_request", repository_id=7,
        )
        verified, _ = EVIDENCE.verify_manifest(
            manifest, expected_job=self.job, expected_workflow=self.workflow,
            expected_check_name=self.check_name, input_fingerprint=self.fingerprint,
            facts=facts, run_id=self.run_id, run_attempt=self.attempt,
            repository_id=7, source_sha="d" * 40,
        )
        self.assertFalse(verified)
        verified, _ = EVIDENCE.verify_manifest(
            manifest, expected_job=self.job, expected_workflow=self.workflow,
            expected_check_name=self.check_name, input_fingerprint=self.fingerprint,
            facts=facts, run_id=self.run_id, run_attempt=self.attempt,
            repository_id=7, source_sha="b" * 40,
        )
        self.assertTrue(verified)
        for field, value in [
            ("input_fingerprint", "d" * 64),
            ("repository_id", 99),
            ("run_attempt", 1),
            ("source_sha", "invalid"),
            ("tested_sha", "invalid"),
            ("unexpected", "untrusted extension"),
            ("created_at", "not-a-date"),
        ]:
            changed = dict(manifest, **{field: value})
            with self.subTest(field=field):
                verified, _ = EVIDENCE.verify_manifest(
                    changed, expected_job=self.job, expected_workflow=self.workflow,
                    expected_check_name=self.check_name, input_fingerprint=self.fingerprint,
                    facts=facts, run_id=self.run_id, run_attempt=self.attempt,
                    repository_id=7,
                )
                self.assertFalse(verified)
        changed_facts = dict(facts, image_version="20270102.1")
        verified, _ = EVIDENCE.verify_manifest(
            manifest, expected_job=self.job, expected_workflow=self.workflow,
            expected_check_name=self.check_name, input_fingerprint=self.fingerprint,
            facts=changed_facts, run_id=self.run_id, run_attempt=self.attempt,
            repository_id=7,
        )
        self.assertFalse(verified)

    def test_build_evidence_accepts_well_formed_output_artifact_identity(self):
        facts = {
            "runner": "ubuntu-24.04",
            "toolchain": "rust-stable",
            "matrix": {},
            "runner_os": "Linux",
            "runner_arch": "X64",
            "image_os": "ubuntu24",
            "image_version": "20270101.1",
            "github_actions": "true",
            "runner_environment": "github-hosted",
            "rustc": "rustc 1.94.1",
        }
        outputs = {
            "install-candidate": {
                "artifact_id": 44,
                "archive_sha": "a" * 64,
                "source_sha": "b" * 40,
                "environment_sha": "c" * 64,
            },
        }
        manifest = EVIDENCE.evidence_manifest(
            kind="success", job=self.job, workflow=self.workflow,
            check_name=self.check_name, input_fingerprint=self.fingerprint,
            facts=facts, run_id=self.run_id, run_attempt=self.attempt,
            source_sha="b" * 40, tested_sha="d" * 40,
            event="pull_request", repository_id=7,
            output_artifacts=outputs,
        )
        verified, reason = EVIDENCE.verify_manifest(
            manifest, expected_job=self.job, expected_workflow=self.workflow,
            expected_check_name=self.check_name, input_fingerprint=self.fingerprint,
            facts=facts, run_id=self.run_id, run_attempt=self.attempt,
            repository_id=7,
        )
        self.assertTrue(verified, reason)

        malformed = dict(manifest, output_artifacts={
            "install-candidate": {"artifact_id": "44", "archive_sha": "a" * 64},
        })
        verified, reason = EVIDENCE.verify_manifest(
            malformed, expected_job=self.job, expected_workflow=self.workflow,
            expected_check_name=self.check_name, input_fingerprint=self.fingerprint,
            facts=facts, run_id=self.run_id, run_attempt=self.attempt,
            repository_id=7,
        )
        self.assertFalse(verified)
        self.assertEqual(reason, "evidence output artifact identities are malformed")

    def test_reused_build_output_requires_live_same_run_trusted_artifact(self):
        outputs = {"install-candidate": {"artifact_id": 44, "archive_sha": "a" * 64}}
        common = {
            "id": 44,
            "expired": False,
            "workflow_run": {
                "id": self.run_id, "repository_id": 7, "head_repository_id": 7,
            },
        }
        self.assertTrue(EVIDENCE.output_artifacts_available(
            outputs, [common], run_id=self.run_id, repository_id=7,
        )[0])
        for mutation in (
            lambda artifact: artifact.update(expired=True),
            lambda artifact: artifact["workflow_run"].update(id=999),
            lambda artifact: artifact["workflow_run"].update(head_repository_id=99),
        ):
            artifact = {
                **common,
                "workflow_run": dict(common["workflow_run"]),
            }
            mutation(artifact)
            with self.subTest(artifact=artifact):
                self.assertFalse(EVIDENCE.output_artifacts_available(
                    outputs, [artifact], run_id=self.run_id, repository_id=7,
                )[0])
        self.assertFalse(EVIDENCE.output_artifacts_available(
            outputs, [], run_id=self.run_id, repository_id=7,
        )[0])


class EvidenceDecisionTests(unittest.TestCase):
    def test_boolean_matrix_lane_is_selected_with_canonical_identity(self):
        class EmptyEvidenceApi:
            def __init__(self, _repository, _token):
                pass

            def artifacts(self):
                return []

        for matrix in (
            {"os": "ubuntu-22.04", "run_catalog": True},
            {"os": "windows-latest", "run_catalog": False},
        ):
            with (
                patch.object(
                    JOB_PLAN,
                    "changed_paths_for_event",
                    return_value=(["src/main.rs"], False, "fixture"),
                ),
                patch.object(EVIDENCE, "GitHubActionsApi", EmptyEvidenceApi),
            ):
                result = EVIDENCE.decide(
                    ROOT,
                    workflow="verify.yml",
                    job="verify-platforms",
                    matrix=matrix,
                    event="pull_request",
                    event_payload={},
                    repository="rejenttai/rejentt",
                    repository_id=7,
                    token="read-only-token",
                )

            with self.subTest(matrix=matrix):
                self.assertEqual(result["action"], "execute")
                self.assertEqual(
                    result["reason"],
                    "direct or transitive input impact; previous evidence unavailable",
                )


if __name__ == "__main__":
    unittest.main()

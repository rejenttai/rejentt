"""Adverse-case tests for authenticated, exact-input CI evidence reuse."""

import importlib.util
from datetime import datetime, timezone
from pathlib import Path
import sys
import subprocess
import tempfile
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

    def test_build_cache_key_binds_registered_inputs_and_exact_hosted_environment(self):
        cache_paths = ["target", "examples/opentui-shell/target"]
        facts = {
            "runner": "ubuntu-22.04",
            "toolchain": "rust-stable",
            "matrix": {"os": "ubuntu-22.04"},
            "runner_os": "Linux",
            "runner_arch": "X64",
            "image_os": "ubuntu22",
            "image_version": "20270101.1",
            "github_actions": "true",
            "runner_environment": "github-hosted",
            "rustc": "rustc 1.94.1",
            "cargo": "cargo 1.94.1",
            "system_packages_fingerprint": "e" * 64,
        }
        key = EVIDENCE.build_cache_key("c" * 64, facts, cache_paths)
        self.assertRegex(key, r"^rejentt-cargo-v1-[a-f0-9]{64}$")
        self.assertEqual(EVIDENCE.build_cache_key("c" * 64, facts, cache_paths), key)
        self.assertNotEqual(EVIDENCE.build_cache_key("d" * 64, facts, cache_paths), key)
        self.assertNotEqual(EVIDENCE.build_cache_key(
            "c" * 64, facts, ["target"],
        ), key)
        changed_runner = {**facts, "image_version": "20270102.1"}
        self.assertNotEqual(EVIDENCE.build_cache_key(
            "c" * 64, changed_runner, cache_paths,
        ), key)
        changed_packages = {**facts, "system_packages_fingerprint": "f" * 64}
        self.assertNotEqual(EVIDENCE.build_cache_key(
            "c" * 64, changed_packages, cache_paths,
        ), key)
        self.assertIsNone(EVIDENCE.build_cache_key(
            "c" * 64, {key: value for key, value in facts.items()
                       if key != "system_packages_fingerprint"},
            cache_paths,
        ))
        self.assertIsNone(EVIDENCE.build_cache_key(
            "c" * 64, {**facts, "runner_environment": "self-hosted"},
            cache_paths,
        ))
        with self.assertRaisesRegex(ValueError, "build input fingerprint"):
            EVIDENCE.build_cache_key("not-a-fingerprint", facts, cache_paths)

    def test_linux_runner_facts_require_and_hash_installed_package_versions(self):
        environment = {
            "RUNNER_OS": "Linux", "RUNNER_ARCH": "X64", "ImageOS": "ubuntu24",
            "ImageVersion": "20270101.1", "GITHUB_ACTIONS": "true",
            "RUNNER_ENVIRONMENT": "github-hosted",
        }
        output = "ii  bubblewrap=0.8.0\nrc  removed-package=1.0\nhi  libcap-dev=1:2.66\n"
        completed = subprocess.CompletedProcess(
            ["dpkg-query"], 0, stdout=output, stderr="",
        )
        with patch.object(EVIDENCE.shutil, "which", side_effect=lambda name:
                          "/usr/bin/dpkg-query" if name == "dpkg-query" else None), \
             patch.object(EVIDENCE.subprocess, "run", return_value=completed):
            facts = EVIDENCE.runner_facts(
                runner="ubuntu-24.04", toolchain="native", matrix={},
                environment=environment,
            )
        expected = EVIDENCE.hashlib.sha256(
            EVIDENCE._canonical(["bubblewrap=0.8.0", "libcap-dev=1:2.66"])
        ).hexdigest()
        self.assertEqual(facts["system_packages_fingerprint"], expected)
        self.assertIsNotNone(EVIDENCE.environment_fingerprint(facts))

        with patch.object(EVIDENCE.shutil, "which", side_effect=lambda name:
                          "/usr/bin/dpkg-query" if name == "dpkg-query" else None), \
             patch.object(EVIDENCE.subprocess, "run", side_effect=OSError("dpkg unavailable")):
            incomplete = EVIDENCE.runner_facts(
                runner="ubuntu-24.04", toolchain="native", matrix={},
                environment=environment,
            )
        self.assertIsNone(EVIDENCE.environment_fingerprint(incomplete))

    def test_python_toolchain_requires_actual_python_version_fact(self):
        facts = {
            "runner": "windows-latest", "toolchain": "python3.12", "matrix": {},
            "runner_os": "Windows", "runner_arch": "X64", "image_os": "win24",
            "image_version": "20270101.1", "github_actions": "true",
            "runner_environment": "github-hosted",
        }
        self.assertIsNone(EVIDENCE.environment_fingerprint(facts))
        self.assertIsNotNone(EVIDENCE.environment_fingerprint({**facts, "python": "Python 3.12.8"}))

    def test_build_input_fingerprint_reuses_unrelated_docs_and_invalidates_source(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.name", "CI Test"], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.email", "ci@example.invalid"], check=True)
            source = root / "src/lib.rs"
            source.parent.mkdir(parents=True)
            source.write_text("pub fn value() -> u8 { 1 }\n", encoding="utf-8")
            docs = root / "README.md"
            docs.write_text("initial\n", encoding="utf-8")

            def commit(message):
                subprocess.run(["git", "-C", str(root), "add", "src/lib.rs", "README.md"], check=True)
                subprocess.run(["git", "-C", str(root), "commit", "-qm", message], check=True)

            registry = {"build_inputs": ["src/**"], "non_verification_inputs": []}
            commit("initial")
            initial = JOB_PLAN.build_inputs_fingerprint(root, registry)
            docs.write_text("unrelated documentation update\n", encoding="utf-8")
            commit("docs")
            self.assertEqual(JOB_PLAN.build_inputs_fingerprint(root, registry), initial)
            source.write_text("pub fn value() -> u8 { 2 }\n", encoding="utf-8")
            commit("source")
            self.assertNotEqual(JOB_PLAN.build_inputs_fingerprint(root, registry), initial)

    def test_origin_fingerprint_is_recomputed_from_authenticated_git_objects(self):
        registry = JOB_PLAN.load_registry(ROOT)
        tree = JOB_PLAN.tracked_tree_files(ROOT)
        full_id = "coverage.yml::coverage"
        expected = JOB_PLAN.fingerprint_jobs(ROOT, registry)[full_id]
        source = "a" * 40
        tree_sha = "b" * 40
        manifest = {"source_sha": source, "tested_sha": source, "event": "push"}

        class Origin:
            def __init__(self, files, *, truncated=False):
                self.files = files
                self.truncated = truncated

            def get(self, path):
                if path == f"git/commits/{source}":
                    return {"sha": source, "tree": {"sha": tree_sha}}
                if path == f"git/trees/{tree_sha}?recursive=1":
                    entries = []
                    for filename, object_id in self.files.items():
                        mode, kind, sha = object_id.split(":")
                        entries.append({"path": filename, "mode": mode, "type": kind, "sha": sha})
                    return {"sha": tree_sha, "tree": entries, "truncated": self.truncated}
                raise AssertionError(path)

        def verify(api):
            return EVIDENCE.verify_origin_tree(
                api, ROOT, registry, manifest, full_id=full_id,
                expected_fingerprint=expected, input_artifacts={},
                expected_event="push", repository="example/product",
            )[0]

        self.assertTrue(verify(Origin(tree)))
        self.assertFalse(verify(Origin({**tree, "src/lib.rs": "100644:blob:" + "0" * 40})))
        self.assertFalse(verify(Origin(tree, truncated=True)))
        self.assertFalse(verify(Origin({})))

    def test_origin_pr_merge_must_bind_source_and_current_base(self):
        source = "a" * 40
        tested = "b" * 40
        base = "c" * 40
        manifest = {"source_sha": source, "tested_sha": tested, "event": "pull_request"}
        registry = JOB_PLAN.load_registry(ROOT)

        class WrongBase:
            def get(self, path):
                self.path = path
                return {"sha": tested, "parents": [{"sha": "d" * 40}, {"sha": source}]}

        api = WrongBase()
        # The origin is rejected before a tree read when the authenticated
        # merge uses a different base parent.
        with patch.object(EVIDENCE.subprocess, "check_output",
                          return_value=f"{tested} {base} {source}"):
            compatible, reason = EVIDENCE.verify_origin_tree(
                api, ROOT, registry, manifest, full_id="coverage.yml::coverage",
                expected_fingerprint="e" * 64, input_artifacts={},
                expected_event="pull_request", repository="example/product",
            )
        self.assertFalse(compatible)
        self.assertIn("current base", reason)
        self.assertEqual(api.path, f"git/commits/{tested}")

    def test_origin_pr_rejects_constructed_merge_with_authentic_parents(self):
        source, tested, base = "a" * 40, "b" * 40, "c" * 40
        manifest = {"source_sha": source, "tested_sha": tested, "event": "pull_request"}
        registry = JOB_PLAN.load_registry(ROOT)

        class ForgedMerge:
            def get(self, path):
                self.path = path
                return {"sha": tested, "parents": [{"sha": base}, {"sha": source}],
                        "tree": {"sha": "d" * 40}}

        api = ForgedMerge()
        with patch.object(EVIDENCE.subprocess, "check_output",
                          side_effect=[f"{tested} {base} {source}", "e" * 40]), \
             patch.object(EVIDENCE.subprocess, "run"):
            compatible, reason = EVIDENCE.verify_origin_tree(
                api, ROOT, registry, manifest, full_id="coverage.yml::coverage",
                expected_fingerprint="e" * 64, input_artifacts={},
                expected_event="pull_request", repository="example/product",
            )
        self.assertFalse(compatible)
        self.assertIn("reproducible PR merge", reason)
        self.assertEqual(api.path, f"git/commits/{tested}")
        manifest["event"] = "push"
        compatible, reason = EVIDENCE.verify_origin_tree(
            api, ROOT, registry, manifest, full_id="coverage.yml::coverage",
            expected_fingerprint="e" * 64, input_artifacts={},
            expected_event="pull_request", repository="example/product",
        )
        self.assertFalse(compatible)
        self.assertIn("event differs", reason)

    def discovery_index(self, **changes):
        return {
            "id": 701, "name": EVIDENCE.index_name(
                self.workflow, self.job, self.fingerprint, self.matrix,
            ),
            "created_at": "2026-12-05T00:00:00Z",
            "expires_at": "2027-02-03T00:00:00Z",
            "expired": False,
            "workflow_run": {
                "id": self.run_id, "repository_id": 7, "head_repository_id": 7,
            },
            **changes,
        }

    def production_receipts(self, *, indexes=None, run_attempt=2, receipt_attempt=2,
                            missing_job=False, lookup=False, copied=False):
        """Model exact artifact names; unrelated history is deliberately huge."""
        from urllib.parse import parse_qs, urlsplit
        api = EVIDENCE.GitHubActionsApi("example/product", "read-only-token")
        captured = []
        index = self.discovery_index()
        indexes = [index] if indexes is None else indexes
        artifacts = []
        for item, kind in zip(self.artifacts(), ("attempt", "success")):
            artifacts.append({**item, "name": EVIDENCE.artifact_name(
                kind, self.workflow, self.job, self.fingerprint, self.matrix,
                receipt_attempt,
            )})

        def get(resource):
            captured.append(resource)
            query = parse_qs(urlsplit(resource).query)
            if resource.startswith("actions/workflows/"):
                self.fail("unrelated workflow inventory must not be scanned (2433 runs)")
            if resource.startswith("actions/artifacts?"):
                name = query["name"][0]
                items = indexes if name == index["name"] else [
                    item for item in artifacts if item["name"] == name
                ]
                return {"total_count": len(items), "artifacts": items}
            if resource == f"actions/runs/{self.run_id}":
                return self.run_record(id=self.run_id, run_attempt=run_attempt,
                                       updated_at="2027-01-01T23:30:00Z")
            if resource == f"actions/runs/{self.run_id}/attempts/{receipt_attempt}":
                return self.run_record(id=self.run_id, run_attempt=receipt_attempt)
            def success_job(attempt):
                return {"name": self.check_name, "status": "completed",
                        "conclusion": "success", "run_attempt": attempt,
                        "run_id": self.run_id, "id": 1000 + attempt,
                        "head_sha": "b" * 40, "runner_id": 77,
                        "started_at": self.created, "completed_at": "2027-01-01T22:10:00Z",
                        "steps": [{"name": "Set up job", "number": 1,
                                   "started_at": self.created,
                                   "completed_at": "2027-01-01T22:10:00Z"}]}
            if (run_attempt != receipt_attempt
                    and resource == f"actions/runs/{self.run_id}/attempts/{run_attempt}/jobs?per_page=100"):
                jobs = [{"name": self.check_name, "status": "completed",
                         "conclusion": "failure", "run_attempt": run_attempt,
                         "started_at": "2027-01-01T23:00:00Z"}] if missing_job else (
                         [success_job(run_attempt)] if copied else [])
                return {"total_count": len(jobs), "jobs": jobs}
            if resource == f"actions/runs/{self.run_id}/attempts/{receipt_attempt}/jobs?per_page=100":
                return {"total_count": 1, "jobs": [success_job(receipt_attempt)]}
            if resource.startswith(f"actions/runs/{self.run_id}/attempts/") and "/jobs?" in resource:
                return {"total_count": 0, "jobs": []}
            raise AssertionError(resource)

        args = dict(workflow=self.workflow, job=self.job, fingerprint=self.fingerprint,
                    matrix=self.matrix, event="pull_request",
                    since=datetime(2026, 12, 3, tzinfo=timezone.utc),
                    repository_id=7, check_name=self.check_name)
        with patch.object(api, "get", side_effect=get):
            if lookup:
                result = EVIDENCE.lookup_evidence(
                    api, repository_id=7, workflow=self.workflow, job=self.job,
                    check_name=self.check_name, input_fingerprint=self.fingerprint,
                    matrix=self.matrix, event="pull_request", now=self.now,
                )
            else:
                result = api.receipts(**args)
        return result, captured

    def test_indexed_production_lookup_authenticates_exact_run_and_lane(self):
        result, captured = self.production_receipts(lookup=True)
        self.assertEqual(result["success_artifact_id"], 801)
        self.assertEqual(result["source_sha"], "b" * 40)
        self.assertEqual(result["run_attempt"], 2)
        self.assertEqual(len(captured), 8)

    def test_production_receipt_lookup_filters_exact_registered_names(self):
        receipts, captured = self.production_receipts()
        self.assertEqual(len(receipts), 2)
        self.assertEqual(len(captured), 6)
        self.assertTrue(all("name=" in request for request in captured
                            if request.startswith("actions/artifacts?")))

    def test_legacy_receipts_without_admission_index_are_not_reused(self):
        receipts, captured = self.production_receipts(indexes=[])
        self.assertEqual(receipts, [])
        self.assertEqual(len(captured), 1)

    def test_high_supported_rerun_count_is_discovered_without_workflow_scan(self):
        receipts, captured = self.production_receipts(run_attempt=51, receipt_attempt=51)
        self.assertEqual(len(receipts), 2)
        self.assertEqual(len(captured), 104)
        with self.assertRaisesRegex(RuntimeError, "workflow identity"):
            self.production_receipts(run_attempt=52, receipt_attempt=51)

    def test_newer_failed_attempt_without_receipt_blocks_old_success(self):
        with self.assertRaisesRegex(RuntimeError, "lacks an immutable attempt receipt"):
            self.production_receipts(run_attempt=3, receipt_attempt=2, missing_job=True)
        # Different job was retried; the indexed lane's previous attempt is
        # still the latest actual execution, so its receipt remains visible.
        receipts, _ = self.production_receipts(run_attempt=3, receipt_attempt=2)
        self.assertEqual(len(receipts), 2)
        copied_receipts, _ = self.production_receipts(
            run_attempt=3, receipt_attempt=2, copied=True)
        self.assertEqual(len(copied_receipts), 2)

    def test_index_requires_actual_identity_uniqueness_and_retention(self):
        index = self.discovery_index()
        valid = dict(name=index["name"], run_id=self.run_id, repository_id=7,
                     head_repository_id=7, expected_id=index["id"])
        EVIDENCE.validate_discovery_index(index, **valid)
        for mutation in (
            {"expires_at": "2027-01-04T00:00:00Z"}, {"expired": True},
            {"id": 999}, {"workflow_run": {"id": 999, "repository_id": 7,
                                             "head_repository_id": 7}},
        ):
            with self.subTest(mutation=mutation), self.assertRaises(RuntimeError):
                EVIDENCE.validate_discovery_index({**index, **mutation}, **valid)
        with self.assertRaisesRegex(RuntimeError, "ambiguous"):
            self.production_receipts(indexes=[index, {**index, "id": 702}])

    def test_current_run_index_requires_confirmed_upload_identity(self):
        index = self.discovery_index()
        common = dict(name=index["name"], run_id=self.run_id, repository_id=7,
                      head_repository_id=7, now=self.now)
        api = EVIDENCE.GitHubActionsApi("example/product", "read-only-token")
        with patch.object(api, "get", return_value={"total_count": 0, "artifacts": []}):
            self.assertFalse(EVIDENCE.current_discovery_index(api, **common))
        with patch.object(api, "get", return_value={"total_count": 1, "artifacts": [index]}):
            self.assertTrue(EVIDENCE.current_discovery_index(api, **common, expected_id=index["id"]))
            with self.assertRaisesRegex(RuntimeError, "identity or retention"):
                EVIDENCE.current_discovery_index(api, **common, expected_id=999)
        with patch.object(api, "get", return_value={"total_count": 2, "artifacts": [index, index]}):
            with self.assertRaisesRegex(RuntimeError, "inventory"):
                EVIDENCE.current_discovery_index(api, **common)

    def test_visible_orphan_receipt_invalidates_older_indexed_success(self):
        index = self.discovery_index()
        orphan = {**self.artifacts()[0], "id": 9999,
                  "workflow_run": {"id": 321, "head_repository_id": 7, "repository_id": 7}}
        api = EVIDENCE.GitHubActionsApi("example/product", "read-only-token")
        def response(resource):
            if resource == f"actions/runs/{self.run_id}":
                return self.run_record(id=self.run_id)
            from urllib.parse import parse_qs, urlsplit
            name = parse_qs(urlsplit(resource).query)["name"][0]
            items = [index] if name == index["name"] else [
                item for item in [*self.artifacts(), orphan] if item["name"] == name
            ]
            return {"total_count": len(items), "artifacts": items}
        with patch.object(api, "get", side_effect=response):
            with self.assertRaisesRegex(RuntimeError, "unindexed matching receipt"):
                api.receipts(workflow=self.workflow, job=self.job, fingerprint=self.fingerprint,
                             matrix=self.matrix, event="pull_request", repository_id=7,
                             check_name=self.check_name, since=datetime(2026, 12, 3, tzinfo=timezone.utc))

    def test_named_inventory_truncation_never_qualifies(self):
        api = EVIDENCE.GitHubActionsApi("example/product", "read-only-token")
        for response in ({"total_count": 1001, "artifacts": []},
                         {"total_count": 2, "artifacts": [{"name": "index", "id": 1}]}):
            with patch.object(api, "get", return_value=response), self.assertRaises(RuntimeError):
                api.artifacts("index")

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
                return {"jobs": self._jobs, "total_count": len(self._jobs)}
            return {**self._run, "id": int(path.split("/")[2])}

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
            "cargo": "cargo 1.94.1",
            "system_packages_fingerprint": "e" * 64,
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
            "cargo": "cargo 1.94.1",
            "system_packages_fingerprint": "e" * 64,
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
    def test_explicit_stock_comparison_never_consults_reusable_receipt(self):
        with (
            patch.object(JOB_PLAN, "changed_paths_for_event",
                         return_value=([], False, "fixture")),
            patch.object(EVIDENCE, "GitHubActionsApi",
                         side_effect=AssertionError("explicit qualification must execute")),
        ):
            decision = EVIDENCE.decide(
                ROOT, workflow="ubuntu-local-install.yml", job="build-install-candidate",
                matrix={}, event="pull_request", event_payload={},
                repository="rejenttai/rejentt", repository_id=7,
                token="read-only-token", force_fresh=True,
            )
        self.assertEqual(decision["action"], "execute")
        self.assertIn("fresh qualification", decision["reason"])
        workflow = (ROOT / ".github/workflows/ubuntu-local-install.yml").read_text()
        action = (ROOT / ".github/actions/ci-evidence-check/action.yml").read_text()
        self.assertIn("force-fresh: ${{ (github.event_name == 'pull_request'", workflow)
        self.assertIn('--force-fresh "$FORCE_FRESH"', action)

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

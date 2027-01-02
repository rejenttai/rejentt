"""Exercise independent release producer lookup, provenance and extraction."""
import io
from pathlib import Path
import os
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ci_artifact_transfer as TRANSFER


class ReleaseArtifactTests(unittest.TestCase):
    def setUp(self):
        self.matrix = {"os": "ubuntu-22.04", "run_catalog": True}
        self.run_id = 123
        self.repo_id = 7
        self.check_name = "build-release-package (ubuntu-22.04, true)"

    def artifact(self, name, *, run_id=123, head_repo=7):
        return {"name": name, "id": 55, "expired": False, "workflow_run": {
            "id": run_id, "repository_id": self.repo_id, "head_repository_id": head_repo,
        }}

    def test_lookup_retry_without_producer_rerun_uses_exact_previous_success(self):
        outer = self
        class Api:
            def get(self, resource):
                if "/attempts/2/" in resource:
                    return {"total_count": 0, "jobs": []}
                if "/attempts/1/" in resource:
                    return {"total_count": 1, "jobs": [{
                        "name": outer.check_name, "conclusion": "success", "status": "completed",
                    }]}
                if "/artifacts?" in resource:
                    return {"total_count": 1, "artifacts": [outer.artifact(
                        TRANSFER.envelope_name(outer.run_id, 1, outer.matrix)
                    )]}
                raise AssertionError(resource)
        self.assertEqual(TRANSFER.locate_envelope(
            Api(), run_id=self.run_id, attempt=2, repository_id=7,
            head_repository_id=7, matrix=self.matrix, check_name=self.check_name,
        ), (55, 1))

    def test_retry_inventory_may_include_earlier_successful_producer(self):
        outer = self
        class Api:
            def get(self, resource):
                if "/attempts/2/" in resource:
                    return {"total_count": 1, "jobs": [{
                        "name": outer.check_name, "conclusion": "success",
                        "status": "completed", "run_attempt": 1,
                    }]}
                if "/artifacts?" in resource:
                    return {"total_count": 1, "artifacts": [outer.artifact(
                        TRANSFER.envelope_name(outer.run_id, 1, outer.matrix)
                    )]}
                raise AssertionError(resource)
        self.assertEqual(TRANSFER.locate_envelope(
            Api(), run_id=self.run_id, attempt=2, repository_id=7,
            head_repository_id=7, matrix=self.matrix, check_name=self.check_name,
        ), (55, 1))

    def test_failed_later_producer_never_reuses_older_envelope(self):
        outer = self
        class Api:
            def get(self, resource):
                if "/attempts/2/" not in resource:
                    raise AssertionError("must not fall back to an older producer")
                return {"total_count": 1, "jobs": [{
                    "name": outer.check_name, "status": "completed", "conclusion": "failure",
                }]}
        with self.assertRaisesRegex(ValueError, "not successful"):
            TRANSFER.locate_envelope(Api(), run_id=self.run_id, attempt=2, repository_id=7,
                                     head_repository_id=7, matrix=self.matrix,
                                     check_name=self.check_name)

    def test_envelope_binds_source_environment_lane_and_immutable_artifact(self):
        outer = self
        class Api:
            def get(self, resource):
                if resource != "actions/artifacts/55":
                    raise AssertionError(resource)
                return outer.artifact(TRANSFER.archive_name(123, 1, outer.matrix))
        source, fingerprint, environment = "a" * 40, "b" * 64, "c" * 64
        envelope = {
            "producer": TRANSFER.PRODUCER, "run_id": 123, "run_attempt": 1, "matrix": self.matrix,
            "admitted_source_sha": source, "input_fingerprint": fingerprint,
            "repository_id": 7, "head_repository_id": 7,
            "origin_run_id": 123, "origin_run_attempt": 1,
            "output_artifacts": {"release-candidate": {
                "artifact_id": 55, "source_sha": source, "archive_sha": "d" * 64,
                "environment_sha": environment,
            }},
        }
        kwargs = dict(run_id=123, attempt=1, repository_id=7, head_repository_id=7,
                      matrix=self.matrix, source_sha=source,
                      fingerprint=fingerprint, environment=environment)
        self.assertEqual(TRANSFER.validate_envelope(Api(), envelope, **kwargs)["artifact_id"], 55)
        for key, value in (("source_sha", "e" * 40), ("fingerprint", "e" * 64),
                           ("environment", "e" * 64), ("attempt", 2),
                           ("head_repository_id", 8), ("matrix", {"os": "macos-15", "run_catalog": False})):
            with self.subTest(key=key), self.assertRaises(ValueError):
                TRANSFER.validate_envelope(Api(), envelope, **{**kwargs, key: value})

    def test_debug_producer_namespace_and_lane_are_independent(self):
        matrix = self.matrix
        self.assertNotEqual(TRANSFER.archive_name(123, 1, matrix),
                            TRANSFER.archive_name(123, 1, matrix, "build-tui-debug"))
        self.assertNotEqual(TRANSFER.envelope_name(123, 1, matrix),
                            TRANSFER.envelope_name(123, 1, matrix, "build-tui-debug"))
        with self.assertRaises(ValueError):
            TRANSFER.archive_name(123, 1, {"os": "macos-15", "run_catalog": False},
                                  "build-tui-debug")

    def test_pack_restore_exact_binary_and_reject_tampering(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            stage = root / "stage"
            stage.mkdir()
            binary = stage / "exec"
            binary.write_bytes(b"binary\x00payload")
            binary.chmod(0o755)
            archive = root / "candidate.tar.gz"
            sha = TRANSFER.pack(stage, archive)
            target = root / "out"
            TRANSFER.restore(archive, target, sha)
            self.assertEqual((target / "exec").read_bytes(), binary.read_bytes())
            if os.name != "nt":
                self.assertTrue(os.access(target / "exec", os.X_OK))
            with self.assertRaisesRegex(ValueError, "checksum"):
                TRANSFER.restore(archive, root / "tampered", "0" * 64)

    def test_restore_rejects_path_traversal_and_links_even_with_valid_checksum(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for index, member in enumerate(("../escape", "C:/escape", "badlink", "NUL", "dir/trailing.", "dir/trailing ")):
                archive = root / f"attack{index}.tar.gz"
                with tarfile.open(archive, "w:gz") as output:
                    item = tarfile.TarInfo(member)
                    if member == "badlink":
                        item.type = tarfile.SYMTYPE
                        item.linkname = "../escape"
                        output.addfile(item)
                    else:
                        item.size = 1
                        output.addfile(item, io.BytesIO(b"x"))
                target = root / f"target{index}"
                with self.assertRaisesRegex(ValueError, "invalid release archive"):
                    TRANSFER.restore(archive, target, TRANSFER.digest(archive))
                self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()

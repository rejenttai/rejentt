"""Offline tests for exact-reference artifact admission."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "reference", Path(__file__).resolve().parents[1] / "qualify-linux-codex-reference.py")
REF = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REF)


class ReferenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.download = Path(self.temp.name) / "codex-reference-artifact"
        self.root = self.download / "codex-linux-reference-123-1"
        (self.root / "codex-resources").mkdir(parents=True)
        (self.root / "codex").write_bytes(b"codex-fixture")
        (self.root / "codex-resources/bwrap").write_bytes(b"helper-fixture")
        lock = b"fixture-lock"
        (self.root / "Cargo.lock").write_bytes(lock)
        lock_blob = hashlib.sha1(f"blob {len(lock)}\0".encode() + lock).hexdigest()
        self.addCleanup(patch.stopall)
        patch.object(REF, "LOCK_BLOB", lock_blob).start()
        patch.dict(os.environ, {
            "GITHUB_SHA": "exact-product-head", "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1",
            "RUNNER_OS": "Linux", "RUNNER_ARCH": "X64", "RUNNER_ENVIRONMENT": "github-hosted",
            "ImageOS": "ubuntu22", "ImageVersion": "2026.12",
        }).start()
        self.manifest = self.root / "manifest.json"
        self.metadata = {**REF.context("debug"),
                         "rustc": "release: 1.99.1\nhost: x86_64-unknown-linux-gnu\n",
                         "files": REF.checked_files(self.root)}
        self.manifest.write_text(json.dumps(self.metadata))
        self.digest = REF.digest(self.manifest)

    def verify(self):
        REF.verify(self.root, "debug", self.digest)

    def test_valid(self):
        self.verify()
        self.assertEqual((self.root / "codex").stat().st_mode & 0o777, 0o755)

    def test_id_only_download_nested_layout_and_late_reverification(self):
        self.assertEqual(REF.verify_download(self.download, "debug", self.digest), self.root)
        self.assertEqual(REF.verify_download(self.download, "debug", self.digest), self.root)
        (self.root / "codex-resources/bwrap").write_bytes(b"late mutation")
        with self.assertRaises(ValueError):
            REF.verify_download(self.download, "debug", self.digest)

    def test_wrong_or_additional_artifact_directory_rejected(self):
        wrong = self.download / "codex-linux-reference-123-2"
        self.root.rename(wrong)
        with self.assertRaises(ValueError):
            REF.verify_download(self.download, "debug", self.digest)
        wrong.rename(self.root)
        wrong.mkdir()
        with self.assertRaises(ValueError):
            REF.verify_download(self.download, "debug", self.digest)

    def test_no_flat_layout_fallback(self):
        for child in self.root.iterdir():
            child.rename(self.download / child.name)
        self.root.rmdir()
        with self.assertRaises(ValueError):
            REF.verify_download(self.download, "debug", self.digest)

    def test_download_directory_symlink_rejected(self):
        actual = self.download.parent / "another-location"
        self.root.rename(actual)
        self.root.symlink_to(actual, target_is_directory=True)
        with self.assertRaises(ValueError):
            REF.verify_download(self.download, "debug", self.digest)

    def test_missing_file(self):
        (self.root / "codex").unlink()
        with self.assertRaises(ValueError):
            self.verify()

    def test_corrupt_payload(self):
        (self.root / "codex").write_bytes(b"corrupt")
        with self.assertRaises(ValueError):
            self.verify()

    def test_corrupt_manifest(self):
        self.manifest.write_text("{}")
        with self.assertRaises(ValueError):
            self.verify()

    def test_wrong_run_image_and_attempt(self):
        for name in ("GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "ImageVersion", "GITHUB_SHA", "RUNNER_ARCH"):
            with self.subTest(name=name), patch.dict(os.environ, {name: "wrong"}):
                with self.assertRaises(ValueError):
                    self.verify()

    def test_wrong_profile(self):
        with self.assertRaises(ValueError):
            REF.verify(self.root, "release", self.digest)

    def test_lock_differs(self):
        (self.root / "Cargo.lock").write_bytes(b"wrong-lock")
        with self.assertRaises(ValueError):
            self.verify()

    def test_symlink_rejected(self):
        (self.root / "codex").unlink()
        (self.root / "codex").symlink_to("Cargo.lock")
        with self.assertRaises(ValueError):
            self.verify()


if __name__ == "__main__":
    unittest.main()

"""Offline integrity and configuration checks for the upstream V8 setup."""
import hashlib
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "v8", Path(__file__).resolve().parents[1] / "prepare-linux-codex-v8.py")
V8 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V8)


class V8Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.directory = self.root / "rusty_v8"
        self.directory.mkdir()
        archive = self.directory / V8.ARCHIVE
        binding = self.directory / V8.BINDING
        archive.write_bytes(b"archive-fixture")
        binding.write_bytes(b"binding-fixture")
        self.manifest = self.directory / V8.CHECKSUMS
        self.manifest.write_text(f"{V8.digest(archive)}  {V8.ARCHIVE}\n"
                                 f"{V8.digest(binding)}  {V8.BINDING}\n")
        self.addCleanup(patch.stopall)
        patch.object(V8, "MANIFEST_SHA256", V8.digest(self.manifest)).start()

    def test_valid_and_exact_environment(self):
        env = V8.verify_assets(self.directory)
        with patch.dict(os.environ, env, clear=True):
            V8.verify(self.root)

    def test_missing_binding(self):
        (self.directory / V8.BINDING).unlink()
        with self.assertRaises(ValueError):
            V8.verify_assets(self.directory)

    def test_corrupt_archive_and_binding(self):
        for name in (V8.ARCHIVE, V8.BINDING):
            with self.subTest(name=name):
                path = self.directory / name
                data = path.read_bytes()
                path.write_bytes(b"wrong")
                with self.assertRaises(ValueError):
                    V8.verify_assets(self.directory)
                path.write_bytes(data)

    def test_bad_manifest(self):
        self.manifest.write_text(self.manifest.read_text() + "\n")
        with self.assertRaises(ValueError):
            V8.verify_assets(self.directory)

    def test_symlink_rejected(self):
        (self.directory / V8.ARCHIVE).unlink()
        (self.directory / V8.ARCHIVE).symlink_to(V8.BINDING)
        with self.assertRaises(ValueError):
            V8.verify_assets(self.directory)

    def test_missing_or_alternate_configuration(self):
        env = V8.verify_assets(self.directory)
        for key in env:
            with self.subTest(key=key), patch.dict(os.environ, {**env, key: ""}, clear=True):
                with self.assertRaises(ValueError):
                    V8.verify(self.root)
        for key in ("RUSTY_V8_MIRROR", "RUSTY_V8_MIRROR_TAG", "V8_FROM_SOURCE",
                    "RUSTY_V8_MIRROR_FALLBACK", "RUSTY_V8_SRC_BINDING_URL",
                    "RUSTY_V8_SKIP_DOWNLOAD", "V8_FORCE_DEBUG"):
            with self.subTest(key=key), patch.dict(os.environ, {**env, key: "1"}, clear=True):
                with self.assertRaises(ValueError):
                    V8.verify(self.root)
        for key in ("DOCS_RS", "DENO_TRYBUILD"):
            for value in ("", "1"):
                with self.subTest(key=key, value=value), patch.dict(
                    os.environ, {**env, key: value}, clear=True
                ):
                    with self.assertRaises(ValueError):
                        V8.verify(self.root)

    def test_prepare_exports_only_verified_exact_paths(self):
        expected = V8.verify_assets(self.directory)
        self.directory.rename(self.root / "staged-fixture")
        output = self.root / "github-env"

        def upstream(command, *, check, env):
            self.assertEqual(command, ["bash", "-c", "upstream shell"])
            self.assertTrue(check)
            self.assertEqual(env["TARGET"], V8.TARGET)
            self.assertEqual(env["GITHUB_WORKSPACE"], str(self.root))
            (self.root / "staged-fixture").rename(self.directory)
            Path(env["GITHUB_ENV"]).write_text(
                f"RUSTY_V8_ARCHIVE={expected['RUSTY_V8_ARCHIVE']}\n"
                f"RUSTY_V8_SRC_BINDING_PATH={expected['RUSTY_V8_SRC_BINDING_PATH']}\n")

        with patch.object(V8, "upstream_shell", return_value="upstream shell"), patch.object(
            V8.subprocess, "run", side_effect=upstream
        ):
            V8.prepare(self.root, self.root, output)
        self.assertEqual(dict(line.split("=", 1) for line in output.read_text().splitlines()), expected)

    def test_prepare_rejects_existing_directory(self):
        output = self.root / "github-env"
        with patch.object(V8, "upstream_shell", return_value="upstream shell"), patch.object(
            V8.subprocess, "run"
        ) as run:
            with self.assertRaises(ValueError):
                V8.prepare(self.root, self.root, output)
            run.assert_not_called()
        self.assertFalse(output.exists())


class SourceActionTests(unittest.TestCase):
    def test_verified_source_body_and_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            reference = Path(tmp)
            action = reference / V8.ACTION
            action.parent.mkdir(parents=True)
            raw = b"name: fixture\n      run: |\n        echo controlled-source\n"
            action.write_bytes(raw)
            blob = hashlib.sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()
            with patch.object(V8, "ACTION_BLOB", blob), patch.object(
                V8.subprocess, "check_output", return_value=V8.COMMIT + "\n"
            ), patch.object(V8.subprocess, "run"):
                self.assertEqual(V8.upstream_shell(reference), "echo controlled-source\n")
                action.write_bytes(raw + b"        echo unexpected\n")
                with self.assertRaises(ValueError):
                    V8.upstream_shell(reference)
            with patch.object(V8.subprocess, "check_output", return_value="wrong\n"):
                with self.assertRaises(ValueError):
                    V8.upstream_shell(reference)


if __name__ == "__main__":
    unittest.main()

import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import importlib.util

SPEC = importlib.util.spec_from_file_location(
    "stage_native_candidate", Path(__file__).resolve().parents[1] / "stage_native_candidate.py"
)
m = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(m)


class StageQualificationTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.output = self.root / "native"
        self.job = self.root / "job"
        self.output.mkdir()
        self.job.mkdir()
        (self.output / "opentui.h").write_bytes(b"header")
        (self.output / "libopentui.a").write_bytes(b"archive")
        (self.output / "libopentui.so").write_bytes(b"not staged")
        header = patch.object(m, "ABI_HEADER", hashlib.sha256(b"header").hexdigest())
        header.start()
        self.addCleanup(header.stop)
        self.hash = hashlib.sha256(b"archive").hexdigest()

    def stage(self):
        return m.stage_qualified_outputs(
            self.output, self.job, "x86_64-unknown-linux-gnu", verified_archive_sha=self.hash
        )

    def test_only_verified_static_bytes_and_header(self):
        output, manifest = self.stage()
        self.assertEqual({p.name for p in output.iterdir()},
                         {"opentui.h", "libopentui.a", manifest.name})
        self.assertEqual((output / "libopentui.a").read_bytes(), b"archive")

    def test_refuses_stale_stage(self):
        self.stage()
        with self.assertRaises(FileExistsError):
            self.stage()

    def test_swapped_archive_leaves_no_accepted_stage(self):
        (self.output / "libopentui.a").write_bytes(b"swapped")
        with self.assertRaisesRegex(ValueError, "differs"):
            self.stage()
        self.assertFalse((self.job / "qualified-no-video").exists())

    def test_refuses_symbolic_archive(self):
        if os.name == "nt":
            archive = self.output / "libopentui.a"
            original = Path.is_symlink
            with patch.object(Path, "is_symlink", lambda path: path == archive or original(path)):
                with self.assertRaisesRegex(ValueError, "regular"):
                    self.stage()
            return
        (self.output / "libopentui.a").unlink()
        (self.output / "libopentui.a").symlink_to(self.output / "libopentui.so")
        with self.assertRaisesRegex(ValueError, "regular"):
            self.stage()


if __name__ == "__main__":
    unittest.main()

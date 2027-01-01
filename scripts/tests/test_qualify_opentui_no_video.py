import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location(
    "qualification", Path(__file__).resolve().parents[1] / "qualify-opentui-no-video.py"
)
Q = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(Q)


class NativeQualificationTest(unittest.TestCase):
    def test_archive_member_check(self):
        Q.check_members("video-shim.o\ncontext.o\n")
        for members in ("", "cache/ffmpeg/objects/a.o", r"cache\FFmpeg\objects\a.obj", "libavcodec.a"):
            with self.subTest(members=members), self.assertRaises(ValueError):
                Q.check_members(members)

    def test_digest_rejects_a_replacement(self):
        with tempfile.TemporaryDirectory() as path:
            archive = Path(path) / "candidate"
            archive.write_bytes(b"first")
            digest = Q.digest(archive)
            Q.verify(archive, digest)
            archive.write_bytes(b"second")
            with self.assertRaises(ValueError):
                Q.verify(archive, digest)

    def test_rust_source_patch_qualification_pins_upstream_and_patched_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            upstream = Path(directory) / "upstream"
            patch_file = root / "vendor/patches/opentui-no-video-0.9.19-rejentt.patch"
            patch_file.parent.mkdir(parents=True)
            patch_file.write_bytes(b"reviewed local patch")

            for name in ("opentui", "opentui-sys"):
                original = upstream / "packages/rust/crates" / name
                copied = root / "vendor/opentui-no-video-0.9.19/crates" / name
                (original / "src").mkdir(parents=True)
                (copied / "src").mkdir(parents=True)
                (original / "LICENSE").write_bytes(b"MIT terms")
                (copied / "LICENSE").write_bytes(b"MIT terms")
                (original / "src/lib.rs").write_bytes(b"pub fn source() {}\n")
                (copied / "src/lib.rs").write_bytes(b"pub fn source() {}\n")

            source = upstream / "packages/rust/crates/opentui/src/host.rs"
            copied = root / "vendor/opentui-no-video-0.9.19/crates/opentui/src/host.rs"
            source.write_bytes(b"upstream host\n")
            copied.write_bytes(b"reviewed host patch\n")
            upstream_digest = Q.digest(source)
            patched_digest = Q.digest(copied)
            approved = {"opentui/src/host.rs": (upstream_digest, patched_digest)}

            with patch.object(Q, "PATCHED_RUST_SOURCES", approved), patch.object(
                Q, "REJENTT_PATCH_SHA256", Q.digest(patch_file)
            ):
                Q.verify_rust_sources(root, upstream)
                copied.write_bytes(b"unreviewed host patch\n")
                with self.assertRaises(ValueError):
                    Q.verify_rust_sources(root, upstream)


    def test_windows_uses_git_bash_not_path(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(
            os.environ, {"ProgramFiles": directory}
        ):
            with self.assertRaises(FileNotFoundError):
                Q.prepare_shell("Windows")
            binary = Path(directory, "Git", "bin", "bash.exe")
            binary.parent.mkdir(parents=True)
            binary.touch()
            self.assertEqual(Q.prepare_shell("Windows"), binary)
        self.assertEqual(Q.prepare_shell("Linux"), "bash")

    def test_download_resume_keeps_digest_and_retry_limit(self):
        with tempfile.TemporaryDirectory() as path:
            destination = Path(path) / "zig.zip"
            expected = "bef57ec7f53a6d40beb640a780a639c83bc29ac8a9816f1fc6c5c6dcd93c4721"
            attempts = []

            def simulated_curl(args):
                self.assertEqual(args[args.index("--continue-at") + 1], "-")
                self.assertEqual(args[args.index("--output") + 1], destination)
                attempts.append(args)
                with destination.open("ab") as data:
                    data.write(b"abc" if len(attempts) == 1 else b"def")
                if len(attempts) == 1:
                    raise subprocess.CalledProcessError(28, args)

            with patch.object(Q, "run", simulated_curl):
                Q.download("https://example.test/zig.zip", destination, expected, attempts=2)
            self.assertEqual(len(attempts), 2)
            self.assertEqual(destination.read_bytes(), b"abcdef")

            timeout = subprocess.CalledProcessError(28, ["curl"])
            with patch.object(Q, "run", side_effect=timeout) as curl, self.assertRaises(
                subprocess.CalledProcessError
            ):
                Q.download("https://example.test/zig.zip", destination, expected, attempts=6)
            self.assertEqual(curl.call_count, 6)

if __name__ == "__main__":
    unittest.main()

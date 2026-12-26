"""Validate the narrow local CI ZIP contract without running archive contents."""

import hashlib
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
import warnings
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "portable_zip_verifier.py"


class PortableZipVerificationTest(unittest.TestCase):
    def setUp(self):
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        self.root = Path(home.name)
        self.archive = self.root / "local test.zip"

    def members(self, target):
        suffix = ".exe" if target == "windows" else ""
        members = {
            "LICENSE": b"license",
            "NOTICE": b"source notice",
            "notices/RUST-THIRD-PARTY.txt": b"Rust notice fixture",
            "SOURCE_COMMIT": b"a" * 40 + b"\n",
            "VERSION": b"rejentt 0.1.0\n",
            "notices/crossterm/LICENSE": b"license",
            "notices/models-dev/LICENSE": b"license",
            "notices/models-dev/metadata.json": b"{}",
            f"bin/rejentt{suffix}": b"not a program",
            f"bin/rejentt-tui{suffix}": b"not a program",
        }
        if target == "windows":
            members["bin/rejentt-command-runner.exe"] = b"not a program"
            members["bin/rejentt-windows-sandbox-setup.exe"] = b"not a program"
            members["notices/windows-sandbox/LICENSE"] = b"license"
            members["notices/windows-sandbox/MXC-LICENSE-MIT"] = b"MXC license"
            members["notices/windows-sandbox/UPSTREAM.md"] = b"source notice"
        return members

    def write_zip(self, members, extras=()):
        with warnings.catch_warnings(), ZipFile(self.archive, "w") as bundle:
            warnings.simplefilter("ignore", UserWarning)
            for name, value in (*members.items(), *extras):
                bundle.writestr(name, value)

    def verify(self, target, digest=None):
        if digest is None:
            digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        return subprocess.run(
            [sys.executable, str(SCRIPT), str(self.archive), "--expected-sha256", digest, "--target", target],
            cwd=self.root, capture_output=True, text=True, timeout=10, check=False,
        )

    def assert_refused(self, target, message, digest=None):
        result = self.verify(target, digest)
        self.assertEqual(result.returncode, 1, result)
        self.assertIn(message, result.stderr)
        self.assertFalse(result.stdout)

    def test_native_macos_notices_require_the_complete_layout(self):
        members = self.members("macos")
        del members["notices/crossterm/LICENSE"]
        sys.path.insert(0, str(SCRIPT.parent))
        try:
            from opentui_notices import NATIVE_NOTICE_FILES
        finally:
            sys.path.pop(0)
        members.update(dict.fromkeys(NATIVE_NOTICE_FILES, b"fixture"))
        self.write_zip(members)
        result = self.verify("macos")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.write_zip(members | {"notices/crossterm/LICENSE": b"mixed"})
        self.assertNotEqual(self.verify("macos").returncode, 0)
        del members["notices/opentui/LICENSE"]
        self.write_zip(members)
        self.assertNotEqual(self.verify("macos").returncode, 0)

    def test_each_layout_checks_but_does_not_extract_or_execute(self):
        for target in ("macos", "windows"):
            with self.subTest(target=target):
                self.write_zip(self.members(target))
                result = self.verify(target)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("layout verified before extraction", result.stdout)
                self.assertEqual(list(self.root.iterdir()), [self.archive])

    def test_bad_digest_is_rejected_before_zip_parsing(self):
        self.archive.write_bytes(b"not a ZIP")
        self.assert_refused("windows", "SHA-256 mismatch", digest="0" * 64)

    def test_bad_member_crc_is_rejected_after_a_matching_digest(self):
        entries = self.members("windows")
        original = b"ordinary stored CRC fixture A"
        entries["bin/rejentt.exe"] = original
        self.write_zip(entries)
        data = self.archive.read_bytes()
        self.assertEqual(data.count(original), 1)
        # Model an internally damaged member independently of the archive digest.
        self.archive.write_bytes(data.replace(original, b"ordinary stored CRC fixture B"))
        self.assert_refused("windows", "Bad CRC-32")

    def test_rust_notice_member_is_bounded_and_checked(self):
        entries = self.members("windows")
        entries["notices/RUST-THIRD-PARTY.txt"] = b"x" * (32 * 1024 * 1024 + 1)
        self.write_zip(entries)
        self.assert_refused("windows", "invalid ZIP member: notices/RUST-THIRD-PARTY.txt")
        entries["notices/RUST-THIRD-PARTY.txt"] = b"original Rust notice A"
        self.write_zip(entries)
        original_digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        self.archive.write_bytes(self.archive.read_bytes().replace(b"original Rust notice A", b"original Rust notice B"))
        self.assert_refused("windows", "SHA-256 mismatch", digest=original_digest)
        self.assert_refused("windows", "Bad CRC-32")

    def test_require_target_layout_and_exact_members(self):
        entries = self.members("macos")
        self.write_zip(entries)
        self.assert_refused("windows", "unexpected, duplicate or missing")
        self.write_zip(entries, extras=(("LICENSE", b"duplicate"),))
        self.assert_refused("macos", "unexpected, duplicate or missing")
        self.write_zip(entries, extras=(("unexpected.txt", b"additional"),))
        self.assert_refused("macos", "unexpected, duplicate or missing")
        del entries["LICENSE"]
        self.write_zip(entries)
        self.assert_refused("macos", "unexpected, duplicate or missing")
        for target in ("macos", "windows"):
            with self.subTest(target=target):
                entries = self.members(target)
                del entries["NOTICE"]
                self.write_zip(entries)
                self.assert_refused(target, "unexpected, duplicate or missing")
                entries = self.members(target)
                del entries["notices/RUST-THIRD-PARTY.txt"]
                self.write_zip(entries)
                self.assert_refused(target, "unexpected, duplicate or missing")

    def test_reject_noncanonical_member_types_and_versions(self):
        entries = self.members("windows")
        del entries["bin/rejentt.exe"]
        link = ZipInfo("bin/rejentt.exe")
        link.create_system = 3
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        self.write_zip(entries, extras=((link, b"other file"),))
        self.assert_refused("windows", "invalid ZIP member")
        compressed = ZipInfo("bin/rejentt.exe")
        compressed.compress_type = ZIP_DEFLATED
        self.write_zip(entries, extras=((compressed, b"compressed content"),))
        self.assert_refused("windows", "invalid ZIP member")
        entries["bin/rejentt.exe"] = b"not a program"
        entries["VERSION"] = b"unknown release\n"
        self.write_zip(entries)
        self.assert_refused("windows", "invalid VERSION")

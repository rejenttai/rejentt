import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from verify_clean_task_state import CLEAR, capture_roots, verify, workspace_identity


class CleanTaskStateTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.TemporaryDirectory()
        self.addCleanup(self.root.cleanup)
        self.home = Path(self.root.name) / "home"
        self.workspace = Path(self.root.name) / "workspace"
        self.home.mkdir()
        self.workspace.mkdir()
        self.original_roots = capture_roots(self.home, self.workspace)
        directory = self.home
        for component in (".config", "rejentt", "sessions"):
            directory /= component
            directory.mkdir(mode=0o700)
            if os.name == "posix":
                directory.chmod(0o700)
        volume, index = workspace_identity(self.workspace)
        stem = f"workspace-{volume:016x}-{index:016x}"
        self.marker = directory / f"{stem}.process-workspace"
        self.lock = directory / f"{stem}.process-workspace-lock"
        self.marker.write_bytes(CLEAR)
        self.lock.write_bytes(b"")
        if os.name == "posix":
            self.marker.chmod(0o600)
            self.lock.chmod(0o600)

    def test_exact_cleared_owned_marker(self):
        verify(self.home, self.workspace, self.original_roots)
        self.assertTrue(self.lock.is_file())

    def test_rejects_pending(self):
        self.marker.write_bytes(b"REJENTT_WORKSPACE_PROCESS_PENDING_V1 bad\n")
        with self.assertRaises(RuntimeError):
            verify(self.home, self.workspace, self.original_roots)

    def test_wrong_identity_fails(self):
        self.marker.rename(self.marker.with_name("workspace-0000000000000000-0000000000000000.process-workspace"))
        with self.assertRaises(RuntimeError):
            verify(self.home, self.workspace, self.original_roots)

    def test_extra_settings_and_workspace_writes_fail(self):
        unexpected = self.home / ".config/rejentt/config.toml"
        unexpected.write_text("unexpected")
        with self.assertRaises(RuntimeError):
            verify(self.home, self.workspace, self.original_roots)
        unexpected.unlink()
        (self.workspace / "unexpected").touch()
        with self.assertRaises(RuntimeError):
            verify(self.home, self.workspace, self.original_roots)

    @unittest.skipIf(os.name == "nt", "Windows symlink creation may require elevation")
    def test_link_rejected(self):
        target = Path(self.root.name) / "outside-marker"
        self.marker.rename(target)
        self.marker.symlink_to(target)
        with self.assertRaises(RuntimeError):
            verify(self.home, self.workspace, self.original_roots)

    def test_hard_link_rejected(self):
        target = Path(self.root.name) / "outside-marker"
        os.link(self.marker, target)
        with self.assertRaises(RuntimeError):
            verify(self.home, self.workspace, self.original_roots)

    def test_replaced_workspace_rejected_even_if_new_marker_matches(self):
        old = self.workspace.with_name("original-workspace")
        self.workspace.rename(old)
        self.workspace.mkdir()
        volume, index = workspace_identity(self.workspace)
        stem = f"workspace-{volume:016x}-{index:016x}"
        self.marker.rename(self.marker.with_name(f"{stem}.process-workspace"))
        self.lock.rename(self.lock.with_name(f"{stem}.process-workspace-lock"))
        with self.assertRaisesRegex(RuntimeError, "root identity changed"):
            verify(self.home, self.workspace, self.original_roots)

    def test_replaced_home_rejected(self):
        old = self.home.with_name("original-home")
        self.home.rename(old)
        self.home.mkdir()
        (old / ".config").rename(self.home / ".config")
        with self.assertRaisesRegex(RuntimeError, "root identity changed"):
            verify(self.home, self.workspace, self.original_roots)

    @unittest.skipIf(os.name == "nt", "Windows symlink creation may require elevation")
    def test_root_symlink_rejected_before_traversal(self):
        old = self.home.with_name("original-home")
        self.home.rename(old)
        self.home.symlink_to(old, target_is_directory=True)
        with self.assertRaisesRegex(RuntimeError, "unexpected link or type"):
            verify(self.home, self.workspace, self.original_roots)

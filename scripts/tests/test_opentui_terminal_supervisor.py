"""Test that the real PTY harness accepts restoration and rejects a mode leak."""
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import unittest

if os.name == "nt":
    raise unittest.SkipTest("the Unix supervisor needs a real Unix PTY")

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root))
spec = importlib.util.spec_from_file_location("terminal_smoke", root / "smoke-opentui-entrypoint.py")
smoke = importlib.util.module_from_spec(spec)
spec.loader.exec_module(smoke)


class TerminalSupervisorTest(unittest.TestCase):
    def exercise(self, code, inherited=()):
        with tempfile.TemporaryDirectory() as directory:
            with smoke.native_terminal(sys.executable, ["-I", "-c", code], directory,
                                       dict(os.environ), inherited) as fd:
                smoke.read_until(fd, bytearray(), b"fixture checkpoint", timeout=3)

    def test_no_op_child_exits_without_losing_the_controlling_terminal(self):
        self.exercise("import os; assert os.isatty(0); assert os.tcgetpgrp(0) == os.getpgrp(); "
                      "print('fixture checkpoint', flush=True)")

    def test_drains_and_accepts_a_restored_mode(self):
        self.exercise("import os, termios; original = termios.tcgetattr(0); "
                      "mode = termios.tcgetattr(0); mode[3] ^= termios.ECHO; "
                      "termios.tcsetattr(0, termios.TCSANOW, mode); "
                      "print('fixture checkpoint', flush=True); os.write(1, b'x'*250000); "
                      "termios.tcsetattr(0, termios.TCSANOW, original)")

    def test_fails_if_child_leaves_the_virtual_terminal_mode_changed(self):
        with self.assertRaisesRegex(AssertionError, "did not restore terminal mode"):
            self.exercise("import termios; mode = termios.tcgetattr(0); "
                          "mode[3] ^= termios.ECHO; termios.tcsetattr(0, termios.TCSANOW, mode); "
                          "print('fixture checkpoint', flush=True)")

    def test_preserves_caller_owned_descriptors(self):
        reader, writer = os.pipe()
        try:
            self.exercise(f"import os; os.write({writer}, b'fd passed'); "
                          "print('fixture checkpoint', flush=True)", (writer,))
            os.set_blocking(reader, False)
            self.assertEqual(os.read(reader, 9), b"fd passed")
        finally:
            os.close(reader)
            os.close(writer)

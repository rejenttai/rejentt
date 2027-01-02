"""Keep the Unix PTY frame parser compatible with native OpenTUI startup probes."""

import importlib.util
from pathlib import Path
import sys
from unittest import TestCase


SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
try:
    SPEC = importlib.util.spec_from_file_location("smoke_tui_pty", SCRIPTS / "smoke-tui-pty.py")
    SMOKE = importlib.util.module_from_spec(SPEC)
    SPEC.loader.exec_module(SMOKE)
finally:
    sys.path.pop(0)
from tui_terminal_screen import StatusScreen


class StatusRowTests(TestCase):
    def test_fragmented_opentui_string_probes_do_not_hide_the_rendered_frame(self):
        screen = SMOKE.StatusRow(16, rows=(2,))
        screen.feed(b"\x1b]10;?")
        self.assertEqual(screen.rows[2], b" " * 16)
        screen.feed(b"\x07\x1bP+q4d")
        self.assertEqual(screen.rows[2], b" " * 16)
        screen.feed(b"73\x1b\\\x1b_Gi=1,s=1;AAAA\x1b\\\x1b[2;1HOK")
        self.assertEqual(screen.rows[2][:2], b"OK")

    def test_unterminated_control_string_is_retained_until_a_bounded_limit(self):
        screen = SMOKE.StatusRow(16, rows=(2,))
        screen.feed(b"\x1bP+q4d73")
        self.assertEqual(screen.pending, b"\x1bP+q4d73")

        with self.assertRaisesRegex(RuntimeError, "terminal control string exceeded"):
            screen.feed(b"x" * screen.max_control_string)

    def test_complete_control_string_is_bounded_in_one_chunk_and_across_chunks(self):
        screen = SMOKE.StatusRow(16, rows=(2,))
        with self.assertRaisesRegex(RuntimeError, "terminal control string exceeded"):
            screen.feed(b"\x1bP" + b"x" * screen.max_control_string + b"\x1b\\")

        screen = SMOKE.StatusRow(16, rows=(2,))
        screen.feed(b"\x1b]" + b"x" * (screen.max_control_string - 2))
        with self.assertRaisesRegex(RuntimeError, "terminal control string exceeded"):
            screen.feed(b"\x07")

    def test_raw_synthetic_marker_is_checked_inside_control_strings(self):
        screen = SMOKE.StatusRow(16, rows=(2,))
        with self.assertRaisesRegex(RuntimeError, "raw task data was displayed"):
            screen.feed(b"\x1b]0;SYNTHETIC_ONLY payload\x07")


class StatusScreenTests(TestCase):
    def test_fragmented_dcs_and_apc_probes_leave_the_next_frame_visible(self):
        screen = StatusScreen(16, 3)
        screen.feed(b"\x1bP+q4d73")
        self.assertEqual(screen.pending, "\x1bP+q4d73")
        screen.feed("\x1b\\\x1b_Gi=1,s=1;AAAA\x1b\\\x1b[2;1HOK".encode())
        self.assertEqual(screen.row_text(2), "OK")

    def test_bell_does_not_terminate_dcs_before_its_st_terminator(self):
        screen = StatusScreen(16, 3)
        screen.feed(b"\x1bPprivate\x07payload")
        self.assertEqual(screen.row_text(1), "")
        screen.feed(b"still-private\x1b\\\x1b[2;1HOK")
        self.assertEqual(screen.row_text(1), "")
        self.assertEqual(screen.row_text(2), "OK")

    def test_cursor_skips_keep_unicode_cells_and_character_erases(self):
        screen = StatusScreen(12, 3)
        screen.feed("\x1b[2;1Hก้xy".encode())
        screen.feed(b"\x1b[2;1H\x1b[1C\x1b[1X")
        self.assertEqual(screen.row_text(2), "ก้ y")

    def test_complete_and_unterminated_control_strings_stay_bounded(self):
        screen = StatusScreen(16, 3)
        with self.assertRaisesRegex(AssertionError, "control string exceeded"):
            screen.feed(("\x1bP" + "x" * screen.max_control_string + "\x1b\\").encode())

        screen = StatusScreen(16, 3)
        with self.assertRaisesRegex(AssertionError, "unbounded console control"):
            screen.feed(("\x1bP" + "x" * screen.max_control_string).encode())


if __name__ == "__main__":
    import unittest

    unittest.main()

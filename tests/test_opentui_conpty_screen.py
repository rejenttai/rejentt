"""Replay real ConPTY cursor deltas without requiring Windows in unit CI."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest


spec = importlib.util.spec_from_file_location(
    "conpty", Path(__file__).resolve().parents[1] / "scripts" / "smoke-tui-conpty.py"
)
conpty = importlib.util.module_from_spec(spec)
spec.loader.exec_module(conpty)


class StatusScreenTests(unittest.TestCase):
    def test_console_can_paint_several_rows_without_cursor_moves_or_newlines(self):
        output = conpty.Output(80, 24, replay_screen=True)
        composer = b"  Write a draft...".ljust(80)
        footer = b"  Scripted preview - Esc to exit".ljust(80)
        output.chunks.put_nowait(b"\x1b[?1049h\x1b[19;1H" + composer + b" " * 160)
        output.chunks.put_nowait(b"\x1b[38;5;248m" + footer + b"\x1b[20;7H")
        output.expect(b"preview", also_visible=b"Write a draft...")
        self.assertIn("Write a draft...", output.screen.text_tail()[0])

    def test_chat_denial_matches_across_real_soft_wraps_but_still_requires_failed_exit(self):
        for cols in (32, 80):
            for status in (1, 0):
                with self.subTest(cols=cols, status=status):
                    output = conpty.Output(cols, 24, replay_screen=True)
                    output.chunks.put_nowait(b'\x1b[HError:\x1b[1CCustom { kind: Unsupported, error: "'
                                             b'interactive workspace operations are ')
                    output.chunks.put_nowait(b'unavailable on this platform; use rejentt-tui" }\r\n')
                    output.chunks.put_nowait(None)
                    console = SimpleNamespace(output=output, wait=lambda timeout: status)

                    def require_unsupported_chat_denial():
                        console.output.expect(
                            b"interactive workspace operations are unavailable on this platform",
                            allow_wrap=True,
                        )
                        exit_code = console.wait(5000)
                        if exit_code in (None, 0):
                            raise AssertionError("accepted unsupported interactive workspace chat")

                    if status:
                        require_unsupported_chat_denial()
                    else:
                        with self.assertRaisesRegex(AssertionError, "accepted unsupported"):
                            require_unsupported_chat_denial()

    def test_wrapped_match_rejects_hard_boundaries_and_repainted_wraps(self):
        for boundary in (b"\r\n", b"\x1b[2;1H"):
            screen = conpty.StatusScreen(4, 3)
            screen.feed(b"abcd" + boundary + b"efgh")
            self.assertIsNone(screen.find_fresh("cdef", 0, allow_wrap=True))
        screen = conpty.StatusScreen(4, 3)
        screen.feed(b"abcdefgh")
        self.assertIsNone(screen.find_fresh("cdef", 0))  # ordinary UI markers stay row-local
        rev = screen.find_fresh("cdef", 0, allow_wrap=True)
        self.assertIsNotNone(rev)
        self.assertIsNone(screen.find_fresh("cdef", rev, allow_wrap=True))
        screen.feed(b"\x1b[1;4Hd")  # same visible text, but old row linkage is stale
        self.assertIsNone(screen.find_fresh("cdef", 0, allow_wrap=True))

    def test_linefeed_at_the_bottom_scrolls_the_console_region(self):
        screen = conpty.StatusScreen(20, 3)
        screen.feed(b"top\r\nline two\r\nline three\r\nline four")
        self.assertEqual(screen.text_tail(), ["line two", "line three", "line four"])

    def test_cancelled_retains_an_unchanged_cell_across_fragmented_csi(self):
        screen = conpty.StatusScreen(80, 24)
        screen.feed(b"\x1b[23;11Hrunning")
        running = screen.find_fresh("running", 0)
        self.assertIsNotNone(running)
        screen.feed(b"\x1b[23;11Hca\x1b[1")
        self.assertIsNone(screen.find_fresh("cancelled", running))
        screen.feed(b"Ccelled\x1b[1C\xc2\xb7 Esc exits")
        cancelled = screen.find_fresh("cancelled", running)
        self.assertIsNotNone(cancelled)
        self.assertIsNone(screen.find_fresh("cancelled", cancelled))
        self.assertIsNone(screen.find_fresh("running", running))

    def test_draft_fragmented_by_style_and_frame_boundaries_matches_visible_text(self):
        output = conpty.Output(32, 9, replay_screen=True)
        output.chunks.put_nowait(b"\x1b[7;6Hse\x1b[?2026h")
        output.chunks.put_nowait(b"\x1b[?2026l\x1b[m\x1b[38;5;254mconddraft")
        output.expect(b"seconddraft")
        with self.assertRaisesRegex(AssertionError, "did not show"):
            output.expect(b"seconddraft", timeout=0)

    def test_combining_mark_is_kept_with_its_terminal_cell(self):
        output = conpty.Output(32, 9, replay_screen=True)
        output.chunks.put_nowait("\x1b[8;5HQLก".encode("utf-8"))
        output.chunks.put_nowait("\x1b[38;5;254m้R".encode("utf-8"))
        output.expect("QLก้R".encode("utf-8"))

    def test_raw_probe_keeps_diagnostic_bytes(self):
        output = conpty.Output(32, 9, replay_screen=True)
        output.chunks.put_nowait(b"base:0000:1:00000000\r\nbase-probe-done")
        self.assertIn(b"base:0000:1:00000000", output.expect(b"base-probe-done", raw=True))

    def test_cursor_movement_does_not_join_text_from_different_cells(self):
        screen = conpty.StatusScreen(32, 9)
        screen.feed(b"\x1b[2;1Hca\x1b[3;1Hncelled")
        self.assertIsNone(screen.find_fresh("cancelled", 0))


if __name__ == "__main__":
    unittest.main()

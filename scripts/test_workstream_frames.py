"""PTY framing decoder regressions; no network, terminal, build or credentials."""
import os
from pathlib import Path
import runpy
import unittest

Counter = runpy.run_path(str(Path(__file__).with_name("measure-workstream-frames.py")))["Counter"]


class FrameCounterTests(unittest.TestCase):
    def test_split_queries_and_multiple_frames_per_read(self):
        r, w = os.pipe()
        try:
            c = Counter()
            for ch in b"\x1b[?2026$p":
                c.feed(bytes([ch]), 0, w)
            self.assertEqual(os.read(r, 32), b"\x1b[?2026;2$y")
            for i, ch in enumerate(b"\x1b[?2026hdata\x1b[?2026l"):
                c.feed(bytes([ch]), i, w)
            c.feed(b"\x1b[?2026h1\x1b[?2026l\x1b[?2026h2\x1b[?2026l", 31, w)
            self.assertEqual(len(c.frames), 3)
            self.assertEqual(c.frames[-2:], [31, 31])
            self.assertFalse(c.unbalanced or c.open)
            c.feed(b"\x1b[?2026l", 32, w)
            self.assertTrue(c.unbalanced)
        finally:
            os.close(r)
            os.close(w)


if __name__ == "__main__":
    unittest.main()

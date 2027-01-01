"""PTY framing decoder regressions; no network, terminal, build or credentials."""
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "measure-workstream-frames.py"
module = runpy.run_path(str(SCRIPT))
Counter = module["Counter"]
FrameScreen = module["FrameScreen"]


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


    def test_split_osc_metadata_does_not_become_visible_text(self):
        class Screen:
            rows = {}
            data = bytearray()
            def feed(self, data):
                self.data.extend(data)
        screen = Screen()
        wrapped = FrameScreen(screen)
        for ch in b"A\x1b]22;default\x1b\\B\x1b]0;Public event 00001: native frame qualification\x07C":
            wrapped.feed(bytes([ch]))
        self.assertEqual(screen.data, b"ABC")

    @unittest.skipUnless(os.name == "posix", "native PTY evidence requires Unix")
    def test_settlement_only_renderer_cannot_qualify(self):
        self.check_fixture(False)

    @unittest.skipUnless(os.name == "posix", "native PTY evidence requires Unix")
    def test_incremental_cursor_patches_qualify_in_both_windows(self):
        self.check_fixture(True)

    def check_fixture(self, live):
        # The same fixture renders the final text and outcome in both modes.
        # Only the live mode emits numbered updates while the pipe is active.
        fixture = r"""
import json, os, select, sys, termios, tty

before = termios.tcgetattr(0)
tty.setraw(0)
live = LIVE_MODE
fd = int(sys.argv[-1])
def frame(body):
    os.write(1, b"\x1b[?2026h" + body + b"\x1b[?2026l")
try:
    os.write(1, b"\x1b[?1049h")
    frame(b"\x1b[2;1HLive events (read-only)")
    data = b""
    last = 0
    while True:
        if not select.select([fd], [], [], 10)[0]:
            raise RuntimeError("stream stalled")
        chunk = os.read(fd, 65536)
        if not chunk:
            raise RuntimeError("ended before outcome")
        data += chunk
        while b"\n" in data:
            line, data = data.split(b"\n", 1)
            event = json.loads(line)
            if event["type"] == "task_outcome":
                frame(b"\x1b[4;1HPublic event %05d: native frame qualification"
                      % last + b"\x1b[3;1HOutcome: succeeded")
                if not select.select([0], [], [], 10)[0]:
                    raise RuntimeError("missing quit")
                os.read(0, 1)
                sys.exit(0)
            last = event["sequence"]
            if live:
                if last == 1:
                    frame(b"\x1b[4;1HPublic event 00001: native frame qualification")
                else:
                    # Deliberately omit the unchanged prefix and suffix.
                    frame(b"\x1b[4;14H%05d" % last)
finally:
    termios.tcsetattr(0, termios.TCSANOW, before)
    os.write(1, b"\x1b[?1049l")
"""
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / "test-renderer"
            app.write_text("#!" + sys.executable + "\n"
                           + fixture.replace("LIVE_MODE", repr(live)))
            app.chmod(0o700)
            proc = subprocess.run(
                [sys.executable, "-B", str(SCRIPT), str(app),
                 "--seconds", "2", "--hz", "5"],
                capture_output=True, text=True, timeout=20,
            )
        self.assertEqual(proc.returncode, 0 if live else 1, proc.stderr)
        import json
        result = json.loads(proc.stdout)
        self.assertTrue(result["settled"])
        self.assertGreater(result["submitted_frames"], 0)
        self.assertEqual(result["live_progress_verified"], live)
        if live:
            self.assertTrue(all(result["pre_outcome_update_windows"]))
        else:
            self.assertEqual(result["pre_outcome_update_windows"], [None, None])
            self.assertIn("NOT QUALIFIED", proc.stderr)

class PairQualificationTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "paired runner requires Bash")
    def test_retain_all_trials_when_baseline_fails(self):
        for baseline_output in ("not-qualified-json", "malformed", "empty", "nonfinite"):
            with self.subTest(baseline_output=baseline_output):
                self.check_pair(baseline_output)

    def check_pair(self, baseline_output):
        with tempfile.TemporaryDirectory() as tmp:
            temp = Path(tmp)
            runner = temp / "measure-workstream-pair.sh"
            shutil.copyfile(SCRIPT.with_name(runner.name), runner)
            probe = temp / SCRIPT.name
            probe.write_text(r"""
import json, os, sys
from pathlib import Path
is_base = Path(sys.argv[1]).name == "base"
result = {
    "settled": True, "live_progress_verified": not is_base,
    "submitted_frames": 20, "submitted_fps": 15.0, "active_tree_cpu_ms": 30,
    "idle_tree_cpu_ms": 5, "sampled_peak_tree_rss_kib": 2000, "idle_tree_rss_kib": 1000,
}
if is_base and os.environ["BASELINE_OUTPUT"] != "not-qualified-json":
    if os.environ["BASELINE_OUTPUT"] == "malformed":
        print("not JSON")
    elif os.environ["BASELINE_OUTPUT"] == "nonfinite":
        print('{"submitted_fps": 1e999}')
else:
    print(json.dumps(result))
sys.exit(1 if is_base else 0)
""")
            for name in ("base", "candidate", "rustc"):
                executable = temp / name
                executable.write_text("#!/bin/sh\necho fixture\n")
                executable.chmod(0o700)
            proc = subprocess.run(
                ["bash", str(runner), str(temp / "base"), str(temp / "candidate"),
                 "a" * 40, "b" * 40],
                env={**os.environ, "PATH": str(temp) + os.pathsep + os.environ["PATH"],
                     "BASELINE_OUTPUT": baseline_output},
                capture_output=True, text=True, timeout=15,
            )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        records = [json.loads(line) for line in proc.stdout.splitlines()
                   if line.startswith("{")]
        self.assertEqual([r["workstream_pair_lane"] for r in records],
                         ["base", "candidate", "candidate", "base", "base", "candidate"])
        for r in records:
            is_base = r["workstream_pair_lane"] == "base"
            self.assertEqual(r["probe_exit_status"], int(is_base))
            self.assertEqual(r["qualified"], not is_base)
            if is_base and baseline_output != "not-qualified-json":
                self.assertIsNone(r["measurement"])
            else:
                self.assertTrue(r["measurement"]["settled"])
                self.assertEqual(r["measurement"]["live_progress_verified"], not is_base)
        self.assertIn("3 of 6 trials failed", proc.stderr)


if __name__ == "__main__":
    unittest.main()

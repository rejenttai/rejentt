#!/usr/bin/env python3
"""Measure native OpenTUI terminal submissions, not physical monitor refreshes.

Runs a paced synthetic public event stream in a private PTY and workspace.
Only paired synchronized-output delimiters count as frames. PTY read chunks,
input records and a final answer are never substituted for frames.
"""
import argparse
import json
import math
import os
from pathlib import Path
import re
import runpy
import select
import sys
import tempfile
import time
from contextlib import redirect_stdout

from statistics import median

SYNC = re.compile(rb"\x1b\[\?2026(?:h|l|\$p)")
CLOCK = time.monotonic
PUBLIC_UPDATE = re.compile(rb"Public event ([0-9]{5}): native frame qualification")


class FrameScreen:
    """Filter terminal OSC metadata before decoding visible ASCII cells."""

    osc_end = re.compile(rb"\x07|\x1b\\")
    def __init__(self, screen):
        self.screen = screen
        self.rows = screen.rows
        self.pending = b""

    def feed(self, data):
        data = self.pending + data
        self.pending = b""
        while data:
            marker = data.find(b"\x1b]")
            if marker < 0:
                # ESC may introduce an OSC split across PTY reads.
                if data.endswith(b"\x1b"):
                    self.pending = data[-1:]
                    data = data[:-1]
                self.screen.feed(data)
                return
            self.screen.feed(data[:marker])
            end = self.osc_end.search(data, marker + 2)
            if end is None:
                self.pending = data[marker:]
                if len(self.pending) > 4096:
                    raise RuntimeError("unterminated terminal OSC metadata")
                return
            data = data[end.end():]


class LiveProgress:
    """Require new visible numbered updates in each half before outcome submission."""

    def __init__(self, screen, start, seconds, count):
        self.screen = screen
        self.start = start
        self.seconds = seconds
        self.count = count
        self.highest = 0
        self.observed = [None, None]
        self.active = True

    def frame(self, now):
        elapsed = now - self.start
        if not self.active or not 0 <= elapsed < self.seconds:
            return
        number = max(
            (int(m[1]) for row in self.screen.rows.values()
             for m in PUBLIC_UPDATE.finditer(row)),
            default=0,
        )
        if number <= self.highest or number > self.count:
            return
        self.highest = number
        half = int(elapsed >= self.seconds / 2)
        # A late repaint of an early update cannot establish progress.
        if (number > self.count // 2) == bool(half):
            self.observed[half] = number

    @property
    def verified(self):
        return all(number is not None for number in self.observed)


class Counter:
    def __init__(self, screen=None):
        self.screen = screen
        self.progress = None
        self.tail = b""
        self.open = False
        self.frames = []
        self.unbalanced = False
        self.pending = bytearray()

    def feed(self, buf, now, fd):
        whole = self.tail + buf
        consumed = len(self.tail)
        for match in SYNC.finditer(whole):
            if match.end() <= len(self.tail):
                continue
            # Feed only the synchronized-frame payload into the existing ANSI
            # screen decoder; terminal queries outside frames are not display.
            if self.open and self.screen is not None:
                self.screen.feed(whole[consumed:match.end()])
            consumed = match.end()
            token = match[0]
            if token.endswith(b"p"):
                os.write(fd, b"\x1b[?2026;2$y")
            elif token.endswith(b"h"):
                self.unbalanced |= self.open
                self.open = True
            else:
                self.unbalanced |= not self.open
                if self.open:
                    self.frames.append(now)
                    if self.progress is not None:
                        self.progress.frame(now)
                self.open = False
        if self.open and self.screen is not None:
            self.screen.feed(whole[consumed:])
        self.tail = whole[-10:]
        self.pending.extend(buf)
        del self.pending[:-65536]


def read(fd, counter, timeout):
    if select.select([fd], [], [], max(0, timeout))[0]:
        buf = os.read(fd, 65536)
        if not buf:
            raise RuntimeError("terminal closed before settlement")
        counter.feed(buf, CLOCK(), fd)


def until(fd, counter, marker, deadline):
    while marker not in counter.pending:
        if CLOCK() >= deadline:
            raise RuntimeError("terminal did not display required marker: " + repr(marker))
        read(fd, counter, min(.05, deadline - CLOCK()))
    counter.pending.clear()
    return CLOCK()


def run(binary, seconds, hz):
    helpers = runpy.run_path(str(Path(__file__).with_name("smoke-opentui-entrypoint.py")))
    cpu_rss = runpy.run_path(str(Path(__file__).with_name("qualify-realtime-workstream.py")))["cpu_rss"]
    count = seconds * hz
    with tempfile.TemporaryDirectory(prefix="rejentt-native-frame-") as tmp:
        env = {"PATH": "/usr/bin:/bin", "HOME": tmp, "TERM": "xterm-256color",
               "LANG": "C.UTF-8", "COLORTERM": "truecolor"}
        infd, outfd = os.pipe()
        try:
            os.set_blocking(infd, False)
            os.set_blocking(outfd, False)
            screen = FrameScreen(runpy.run_path(str(Path(__file__).with_name("smoke-tui-pty.py")))["StatusRow"](
                140, rows=range(1, 45), track_box=True))
            c = Counter(screen)
            before = CLOCK()
            with helpers["native_terminal"](str(binary), ["--take-terminal", "--follow-events-fd",
                                            str(infd)], tmp, env, (infd,)) as fd:
                ready = until(fd, c, b"Live events (read-only)", before + 15)
                idle_begin = cpu_rss()
                while CLOCK() < ready + 2:
                    read(fd, c, min(.05, ready + 2 - CLOCK()))
                active_begin = cpu_rss()
                rss = [active_begin[1]] if active_begin else []
                active = CLOCK()
                c.frames.clear()
                c.progress = LiveProgress(screen, active, seconds, count)
                deadline = active + seconds + 30
                max_writer_lag = 0.0
                for n in range(1, count + 2):
                    scheduled = active + (n - 1) / hz
                    while CLOCK() < scheduled:
                        read(fd, c, min(.05, scheduled - CLOCK()))
                    if n <= count:
                        ev = {"type": "text_delta", "item_id": "public",
                              "text": f"Public event {n:05}: native frame qualification\n"}
                    else:
                        # The final outcome must never supply the live evidence.
                        c.progress.active = False
                        ident = "00000000-0000-4000-8000-000000000001"
                        ev = {"type": "task_outcome", "task_id": ident,
                              "turn_id": ident, "outcome": "succeeded"}
                    data = (json.dumps(dict(ev, version=1, sequence=n)) + "\n").encode()
                    while True:
                        if CLOCK() > deadline:
                            raise RuntimeError("stream failed to drain")
                        try:
                            if os.write(outfd, data) != len(data):
                                raise RuntimeError("short atomic pipe write")
                            break
                        except BlockingIOError:
                            read(fd, c, .005)
                    submitted = CLOCK()
                    max_writer_lag = max(max_writer_lag, submitted - scheduled)
                    read(fd, c, 0)
                    if n % hz == 0:
                        u = cpu_rss()
                        if u:
                            rss.append(u[1])
                done = until(fd, c, b"Outcome: succeeded", deadline)
                # A PTY read may end between the settlement marker and the
                # closing synchronized-update delimiter of its enclosing frame.
                while c.open and CLOCK() < deadline:
                    read(fd, c, min(.05, deadline - CLOCK()))
                end = cpu_rss()
                elapsed = max(done, c.frames[-1] if c.frames else done) - active
                frames = c.frames.copy()
                intervals = sorted(1000 * (b - a) for a, b in zip(frames, frames[1:]))
                valid = bool(frames) and not (c.unbalanced or c.open)
                os.write(fd, b"\x1b")
                until(fd, c, b"\x1b[?1049l", CLOCK() + 8)
            return {"public_events": count, "settled": True,
                    "live_progress_verified": c.progress.verified,
                    "pre_outcome_update_windows": c.progress.observed, "startup_ms": round((ready-before)*1000, 2),
                    "workload_ms": round(elapsed*1000, 2), "input_hz": hz,
                    "max_writer_schedule_lag_ms": round(max_writer_lag*1000, 2),
                    "settlement_to_visible_ms": round((done-submitted)*1000, 2),
                    "idle_tree_rss_kib": active_begin[1] if active_begin else None,
                    "end_tree_rss_kib": end[1] if end else None,
                    "submitted_frames": len(frames) if valid else None,
                    "submitted_fps": round(len(frames)/elapsed, 2) if valid else None,
                    "p50_frame_interval_ms": round(median(intervals), 2) if valid and intervals else None,
                    "p95_frame_interval_ms": round(intervals[math.ceil(.95*len(intervals))-1], 2) if valid and intervals else None,
                    "idle_tree_cpu_ms": active_begin[0]-idle_begin[0] if active_begin and idle_begin else None,
                    "active_tree_cpu_ms": end[0]-active_begin[0] if end and active_begin else None,
                    "sampled_peak_tree_rss_kib": max(rss) if rss else None}
        finally:
            os.close(infd)
            os.close(outfd)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("tui", type=Path)
    ap.add_argument("--seconds", type=int, default=15, choices=range(1, 301), metavar="1..300")
    ap.add_argument("--hz", type=int, default=30, choices=range(1, 121), metavar="1..120")
    a = ap.parse_args()
    with redirect_stdout(sys.stderr):
        result = run(a.tui.resolve(strict=True), a.seconds, a.hz)
    print(json.dumps(result))
    if not result["live_progress_verified"]:
        raise SystemExit("visible live updates missing before settlement; NOT QUALIFIED")

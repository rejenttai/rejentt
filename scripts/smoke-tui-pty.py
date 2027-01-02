"""Exercise the scripted TUI preview on a Unix PTY. Does not test Windows ConPTY."""
import argparse
import errno
import fcntl
import json
import os
from pathlib import Path
import pty
import re
import select
import shlex
import shutil
import signal
import struct
import subprocess
import sys
import termios
import threading
import tempfile
import time

from tui_loopback_fixture import OllamaFixture
from tui_terminal_screen import StatusScreen


def wait_for(fd, marker, timeout=12, screen=None):
    deadline = time.monotonic() + timeout
    seen = bytearray()
    while time.monotonic() < deadline:
        if not select.select([fd], [], [], max(0, deadline - time.monotonic()))[0]:
            break
        data = os.read(fd, 8192)
        if not data:
            break
        seen.extend(data)
        if screen is not None:
            screen.feed(data)
        if marker in seen:
            return bytes(seen)
        if len(seen) > 65536:
            raise RuntimeError("unexpected amount of terminal output")
    state = f"; screen={screen.rows!r}" if screen is not None else ""
    raise RuntimeError(
        f"missing terminal text {marker!r}; tail={bytes(seen[-240:])!r}{state}"
    )


def wait_for_screen(fd, screen, row, marker, timeout=8):
    deadline = time.monotonic() + timeout
    while marker not in screen.row_text(row):
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([fd], [], [], left)[0]:
            raise RuntimeError(
                f"missing visible row {row} text {marker!r}; "
                f"saw {screen.row_text(row)!r}; tail={screen.text_tail()!r}"
            )
        data = os.read(fd, 8192)
        if not data:
            raise RuntimeError("terminal closed before expected visible frame")
        screen.feed(data)


def wait_for_screen_text(fd, screen, marker, timeout=8):
    deadline = time.monotonic() + timeout
    while not any(marker in screen.row_text(row) for row in range(1, screen.rows + 1)):
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([fd], [], [], left)[0]:
            raise RuntimeError(
                f"missing visible text {marker!r}; screen={screen.text_tail()!r}"
            )
        data = os.read(fd, 8192)
        if not data:
            raise RuntimeError("terminal closed before expected visible text")
        screen.feed(data)


def assert_centered_overlay_keeps_chat_visible(screen, label):
    rows = [screen.row_text(row) for row in range(1, screen.rows + 1)]
    bounds = []
    for row in rows:
        left = row.find("╭")
        right = row.rfind("╮")
        if 0 < left < right < screen.cols - 1:
            bounds.append((left, right))
    if not bounds:
        raise RuntimeError(f"{label} overlay did not render inside the terminal viewport")
    left, right = min(bounds, key=lambda edges: edges[1] - edges[0])
    if abs(left - (screen.cols - right - 1)) > 2:
        raise RuntimeError(f"{label} overlay was not centered in the terminal viewport")
    visible = "\n".join(rows)
    if "draft" not in visible or "Manual model required" not in visible:
        raise RuntimeError(f"{label} overlay hid the composer or its status footer")


def assert_viewer_restored_paste_mode(master, slave, output, label):
    # OpenTUI owns bracketed paste for its input parser and must disable it
    # when the native application exits. Queue a marker behind its last write
    # so the assertion sees all terminal state changes.
    end = b"<end-of-viewer-pty-output>"
    if os.write(slave, end) != len(end):
        raise RuntimeError("could not mark the end of viewer output")
    output += wait_for(master, end, timeout=5)
    if output.count(b"\x1b[?2004h") != 1 or output.count(b"\x1b[?2004l") != 1:
        raise RuntimeError(f"{label} viewer did not restore bracketed-paste mode")


def linux_usage(pid):
    stat = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    ticks = int(stat[11]) + int(stat[12])
    status = Path(f"/proc/{pid}/status").read_text().splitlines()
    rss_kib = int(next(line for line in status if line.startswith("VmRSS:")).split()[1])
    return ticks, rss_kib


def report_linux_measurement(label, binary, pid, startup_ms):
    ticks_before, _ = linux_usage(pid)
    sample_start = time.monotonic()
    time.sleep(2)
    ticks_after, rss = linux_usage(pid)
    sample_seconds = time.monotonic() - sample_start
    print(
        f"{label}: first draw: {startup_ms:.1f} ms; idle RSS: {rss} KiB; "
        f"idle CPU: {ticks_after - ticks_before} ticks over {sample_seconds:.3f} s "
        f"at {os.sysconf('SC_CLK_TCK')} Hz; binary: {binary.stat().st_size} B"
    )


def measure_idle_live_view(binary):
    master, slave = pty.openpty()
    read_fd, write_fd = os.pipe()
    proc = None
    try:
        original = termios.tcgetattr(slave)
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
        os.set_blocking(read_fd, False)
        start = time.monotonic()
        proc = subprocess.Popen(
            [str(binary), "--take-terminal", "--follow-events-fd", str(read_fd)],
            stdin=slave, stdout=slave, stderr=slave, pass_fds=(read_fd,),
            start_new_session=True, env={**os.environ, "TERM": "xterm-256color"},
        )
        # Keep the write end open and empty: EOF would stop the live reader.
        screen = StatusScreen(80, 24)
        wait_for_screen(master, screen, 2, "Waiting for task activity")
        report_linux_measurement(
            "Live view, open idle pipe", binary, proc.pid, (time.monotonic() - start) * 1000,
        )
        os.write(master, b"\x1b")
        wait_for(master, b"\x1b[?1049l")
        if proc.wait(timeout=5) != 0 or termios.tcgetattr(slave) != original:
            raise RuntimeError("idle live measurement did not restore the terminal")
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        for fd in (master, slave, read_fd, write_fd):
            os.close(fd)


def launch(binary, slave, args=("--take-terminal",), extra_env=None, unset_env=()):
    environment = {**os.environ, "TERM": "xterm-256color"}
    for name in unset_env:
        environment.pop(name, None)
    if extra_env:
        environment.update(extra_env)
    return subprocess.Popen(
        [str(binary), *args],
        stdin=slave,
        stdout=slave,
        stderr=slave,
        start_new_session=True,
        env=environment,
    )


def smoke(binary, measure):
    master, slave = pty.openpty()
    before = termios.tcgetattr(slave)
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
    proc = None
    shell = None
    try:
        refused = subprocess.run(
            [str(binary), "--unsupported-mode"], stdin=slave, stdout=slave, stderr=subprocess.PIPE,
            start_new_session=True, timeout=5, check=False,
        )
        if (
            refused.returncode == 0
            or b"unsupported OpenTUI arguments" not in refused.stderr
            or select.select([master], [], [], 0)[0]
            or termios.tcgetattr(slave) != before
        ):
            raise RuntimeError("an unsupported TUI mode must not touch terminal mode or display")

        shell = subprocess.Popen(
            [str(binary)], stdin=slave, stdout=slave, stderr=slave,
            start_new_session=True, env={**os.environ, "TERM": "xterm-256color"},
        )
        wait_for(master, b"Write a draft...")
        os.write(master, b"\x03")
        wait_for(master, b"\x1b[?1049l")
        if shell.wait(timeout=5) != 0 or termios.tcgetattr(slave) != before:
            raise RuntimeError("the default native TUI did not restore the terminal")
        print("Unix PTY: default native TUI opens a draft and restores the terminal")

        start = time.monotonic()
        proc = launch(binary, slave)
        opening = wait_for(master, b"preview")
        if b"\x1b[?2004h" not in opening:
            raise RuntimeError("interactive preview did not enable bracketed paste")
        screen = StatusScreen(80, 24)
        screen.feed(opening)
        if screen.row_text(1) or not screen.row_text(2).startswith("  "):
            raise RuntimeError("wide preview did not retain its top and left margins")
        wait_for_screen(master, screen, 20, "Write a draft...")
        if measure:
            report_linux_measurement(
                "Scripted preview", binary, proc.pid, (time.monotonic() - start) * 1000,
            )

        os.write(master, b"draft")
        wait_for_screen(master, screen, 20, "draft")
        os.write(master, b"\x1b[D\x1b[DZ")
        wait_for_screen(master, screen, 20, "draZft")
        os.write(master, b"\r")
        wait_for_screen_text(master, screen, "This scripted sample")
        wait_for_screen(master, screen, 23, "Offline fixture complete")
        visible = " ".join(screen.text_tail())
        if "No" not in visible or "model or tool was called." not in visible:
            raise RuntimeError(f"scripted preview did not complete its offline fixture disclosure: {visible!r}")

        os.write(master, b"\x1b")
        closing = wait_for(master, b"\x1b[?1049l")
        if b"\x1b[?2004l" not in closing:
            raise RuntimeError("interactive preview did not disable bracketed paste")
        if proc.wait(timeout=5) != 0 or termios.tcgetattr(slave) != before:
            raise RuntimeError("TUI did not exit cleanly and restore the original terminal mode")
        print("Unix PTY: native composer edits a draft, streams the offline fixture and restores the terminal")
    except OSError as err:
        if err.errno == errno.EIO:
            raise RuntimeError("PTY closed before the expected fixture state") from err
        raise
    finally:
        if shell is not None and shell.poll() is None:
            shell.kill()
            shell.wait(timeout=5)
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        os.close(slave)
        os.close(master)


def smoke_compact(binary):
    master, slave = pty.openpty()
    proc = None
    try:
        before = termios.tcgetattr(slave)
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 9, 32, 0, 0))
        proc = launch(binary, slave)
        screen = StatusScreen(32, 9)
        wait_for_screen_text(master, screen, "Write a draft...")
        if "❯ Write a draft..." not in screen.row_text(7):
            raise RuntimeError("compact composer did not retain its centered input row")

        os.write(master, b"compact")
        wait_for_screen(master, screen, 7, "compact")
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 12, 32, 0, 0))
        proc.send_signal(signal.SIGWINCH)
        screen.resize(32, 12)
        screen.feed(wait_for(master, b"\x1b[?2026l"))
        if not any("compact" in screen.row_text(row) for row in range(1, 13)):
            raise RuntimeError("compact draft was not preserved across height resize")

        os.write(master, b" draft")
        wait_for_screen_text(master, screen, "compact draft")
        os.write(master, b"\r")
        wait_for_screen_text(master, screen, "This scripted sample")
        wait_for_screen_text(master, screen, "Offline fixture complete")

        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 9, 32, 0, 0))
        proc.send_signal(signal.SIGWINCH)
        screen.resize(32, 9)
        screen.feed(wait_for(master, b"\x1b[?2026l"))
        if "was called." not in " ".join(screen.text_tail()):
            raise RuntimeError(f"compact transcript lost its final reply rows during resize: {screen.text_tail()!r}")
        if "Offline fixture complete" not in screen.row_text(9):
            raise RuntimeError("compact status row did not remain visible after resize")

        os.write(master, b"\x1b")
        closing = wait_for(master, b"\x1b[?1049l")
        if b"\x1b[?2004l" not in closing:
            raise RuntimeError("compact preview did not disable bracketed paste")
        if proc.wait(timeout=5) != 0 or termios.tcgetattr(slave) != before:
            raise RuntimeError("compact preview did not restore the terminal")
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        os.close(slave)
        os.close(master)
    print("Unix PTY 32x9: draft and completed transcript survive a 9-to-12-to-9-row resize")


def smoke_short_preview_resize(binary):
    master, slave = pty.openpty()
    proc = None
    try:
        original = termios.tcgetattr(slave)
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 1, 32, 0, 0))
        proc = launch(binary, slave)
        screen = StatusScreen(32, 1)
        wait_for_screen_text(master, screen, "Write a draft...")
        os.write(master, b"tiny")
        wait_for_screen_text(master, screen, "tiny")

        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 2, 32, 0, 0))
        proc.send_signal(signal.SIGWINCH)
        screen.resize(32, 2)
        screen.feed(wait_for(master, b"\x1b[?2026l"))
        if "tiny" not in " ".join(screen.text_tail()):
            raise RuntimeError("one-row draft did not survive growth to two rows")
        os.write(master, b"y")
        wait_for_screen_text(master, screen, "tinyy")

        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 1, 32, 0, 0))
        proc.send_signal(signal.SIGWINCH)
        screen.resize(32, 1)
        screen.feed(wait_for(master, b"\x1b[?2026l"))
        if "tinyy" not in " ".join(screen.text_tail()):
            raise RuntimeError("edited draft did not survive return to one row")

        os.write(master, b"\x1b")
        wait_for(master, b"\x1b[?1049l")
        if proc.wait(timeout=5) != 0 or termios.tcgetattr(slave) != original:
            raise RuntimeError("short preview did not restore the terminal")
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        os.close(slave)
        os.close(master)
    print("Unix PTY: draft and caret survive one-to-two-row resize and back")


def smoke_event_capture(binary):
    master, slave = pty.openpty()
    original = termios.tcgetattr(slave)
    proc = None
    try:
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
        with tempfile.TemporaryDirectory() as directory:
            capture = Path(directory) / "events.jsonl"

            def args(fd, *, recover=False):
                command = [str(binary), "--take-terminal", "--view-events-fd", str(fd)]
                if recover:
                    command.append("--recover-incomplete-tail")
                return command

            def reject(fd, diagnostic, *, inherit=True):
                rejected = subprocess.run(
                    args(fd), stdin=slave, stdout=slave, stderr=subprocess.PIPE,
                    pass_fds=(fd,) if inherit else (), start_new_session=True,
                    timeout=5, check=False,
                )
                if (
                    rejected.returncode == 0
                    or diagnostic not in rejected.stderr
                    or select.select([master], [], [], 0)[0]
                    or termios.tcgetattr(slave) != original
                ):
                    raise RuntimeError("invalid event capture must not take over the terminal")

            # The existing interactive terminal descriptor must not be accepted
            # as a recording, even when the child inherits it explicitly.
            reject(slave, b"event capture must be a regular file")
            reject(0, b"expected event descriptor >= 3", inherit=False)
            read_end, write_end = os.pipe()
            try:
                reject(read_end, b"event capture must be a regular file")
            finally:
                os.close(read_end)
                os.close(write_end)

            capture.write_bytes(b"")
            with capture.open("r+b") as writable:
                reject(writable.fileno(), b"capture descriptor must be read-only")

            recovery_event = dict(
                version=1, sequence=1, type="text_delta", item_id="reply", text="RECOVERED-REPLY"
            )
            damaged = (json.dumps(recovery_event) + "\n").encode() + b'{"type":"task_model_usage_final"'
            capture.write_bytes(damaged)
            with capture.open("rb") as source:
                source.seek(1)
                fd = source.fileno()
                reject(fd, b"event record")
                if source.tell() != 1 or capture.read_bytes() != damaged:
                    raise RuntimeError("strict event capture rejection changed its input")
                for width, status, reply in (
                    (80, "Incomplete capture: no outcome recorded", "RECOVERED-REPLY"),
                    (9, "!", "RECOVERED"),
                ):
                    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, width, 0, 0))
                    proc = subprocess.Popen(
                        args(fd, recover=True), stdin=slave, stdout=slave, stderr=slave,
                        pass_fds=(fd,), start_new_session=True,
                        env={**os.environ, "TERM": "xterm-256color"},
                    )
                    output = wait_for(master, b"\x1b[?2026l")
                    screen = StatusScreen(width, 24)
                    screen.feed(output)
                    if status not in screen.row_text(2) or reply not in " ".join(screen.text_tail()):
                        raise RuntimeError(
                            f"recovery frame lost its status or reply: {screen.text_tail()!r}"
                        )
                    os.write(master, b"\x1b")
                    closing = wait_for(master, b"\x1b[?1049l")
                    output += closing
                    if (
                        proc.wait(timeout=5) != 0
                        or termios.tcgetattr(slave) != original
                        or source.tell() != 1
                        or capture.read_bytes() != damaged
                    ):
                        raise RuntimeError("recovery changed its input or did not restore the terminal")
                    assert_viewer_restored_paste_mode(master, slave, output, "recovered recorded")
                    proc = None
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
            print("Unix PTY: recovery shows the validated reply and marks its capture incomplete")

            events = [
                dict(version=1, sequence=1, type="text_delta", item_id="reply",
                     text="CAPTURED-REPLY\n   ~~~~text\n  CODE-LINE\n```\n ~~~~~\nAFTER-CODE"),
                dict(version=1, sequence=2, type="task_model_usage_final",
                     task_id="00000000-0000-4000-8000-000000000001",
                     turn_id="00000000-0000-4000-8000-000000000002", decision=1, attempt=1,
                     provider="groq", model="private-fixture-model", prompt_tokens=345,
                     completion_tokens=123, total_tokens=468),
                dict(version=1, sequence=3, type="task_model_usage_final",
                     task_id="00000000-0000-4000-8000-000000000001",
                     turn_id="00000000-0000-4000-8000-000000000002", decision=2, attempt=1,
                     provider="groq", model="private-fixture-model",
                     completion_tokens=0, total_tokens=12),
                dict(version=1, sequence=4, type="task_outcome",
                     task_id="00000000-0000-4000-8000-000000000001",
                     turn_id="00000000-0000-4000-8000-000000000002", outcome="succeeded"),
            ]
            payload = "".join(json.dumps(event) + "\n" for event in events)
            capture.write_text(payload, encoding="utf-8")
            with capture.open("rb") as source:
                source.seek(1)
                fd = source.fileno()
                proc = subprocess.Popen(
                    args(fd), stdin=slave, stdout=slave, stderr=slave, pass_fds=(fd,),
                    start_new_session=True, env={**os.environ, "TERM": "xterm-256color"},
                )
                output = wait_for(master, b"\x1b[?2026l")
                screen = StatusScreen(80, 24)
                screen.feed(output)
                if (
                    screen.row_text(1) != "Recorded events (read-only)"
                    or "Recorded outcome: succeeded" not in screen.row_text(2)
                    or "out 0 total 12" not in screen.row_text(2)
                    or screen.row_text(3) != "CAPTURED-REPLY"
                    or "~~~~text" not in " ".join(screen.text_tail())
                    or "CODE-LINE" not in " ".join(screen.text_tail())
                    or "AFTER-CODE" not in " ".join(screen.text_tail())
                ):
                    raise RuntimeError(f"recorded viewer lost its status, token report or reply: {screen.text_tail()!r}")
                if b"private-fixture-model" in output:
                    raise RuntimeError("recorded token report exposed model identity")
                print("Unix PTY 80x24: recorded viewer shows outcome, token report and literal reply text")
                os.write(master, b"\x1b")
                closing = wait_for(master, b"\x1b[?1049l")
                output += closing
                if (
                    proc.wait(timeout=5) != 0
                    or termios.tcgetattr(slave) != original
                    or source.tell() != 1
                    or capture.read_text(encoding="utf-8") != payload
                ):
                    raise RuntimeError("capture viewer altered its input or did not restore the terminal")
                assert_viewer_restored_paste_mode(master, slave, output, "recorded")
                proc = None

            events[0]["text"] = "\n".join(
                f"CAPTURE-ROW-{number:02d}" for number in range(1, 17)
            )
            payload = "".join(json.dumps(event) + "\n" for event in events)
            capture.write_text(payload, encoding="utf-8")
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 9, 32, 0, 0))
            with capture.open("rb") as source:
                source.seek(1)
                fd = source.fileno()
                proc = subprocess.Popen(
                    args(fd), stdin=slave, stdout=slave, stderr=slave, pass_fds=(fd,),
                    start_new_session=True, env={**os.environ, "TERM": "xterm-256color"},
                )
                output = wait_for(master, b"\x1b[?2026l")
                screen = StatusScreen(32, 9)
                screen.feed(output)
                if "CAPTURE-ROW-01" not in " ".join(screen.text_tail()):
                    raise RuntimeError("compact recorded view did not start at the top")
                os.write(master, b"\x1b[F")
                wait_for_screen_text(master, screen, "CAPTURE-ROW-16")
                os.write(master, b"\x1b[H")
                wait_for_screen_text(master, screen, "CAPTURE-ROW-01")
                os.write(master, b"\x03")
                closing = wait_for(master, b"\x1b[?1049l")
                output += closing
                if (
                    proc.wait(timeout=5) != 130
                    or termios.tcgetattr(slave) != original
                    or source.tell() != 1
                    or capture.read_text(encoding="utf-8") != payload
                ):
                    raise RuntimeError("paging the recorded viewer changed its input or terminal")
                assert_viewer_restored_paste_mode(master, slave, output, "paged recorded")
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        os.close(slave)
        os.close(master)
    print("Unix PTY: read-only event capture validates descriptors and preserves source bytes")
    print("Unix PTY 32x9: recorded view pages to both ends and restores terminal state")


class StatusRow:
    """Read selected rows, including cursor-positioned patches."""

    escape = re.compile(rb"\x1b\[([0-?]*)([ -/]*)([@-~])")
    max_control_string = 65536

    def __init__(self, width, rows=(2, 3), *, track_prompt_marker=False, track_foreground=False,
                 track_box=False):
        self.track_prompt_marker = track_prompt_marker
        self.track_box = track_box
        self.rows = {row: bytearray(b" " * width) for row in rows}
        self.foreground_rows = {row: [None] * width for row in self.rows} if track_foreground else {}
        self.foreground = None
        self.row, self.column = 1, 1
        self.saved_cursor = (1, 1)
        self.pending = b""
        self.recent = b""

    def feed(self, data):
        if b"SYNTHETIC_ONLY" in self.recent + data:
            raise RuntimeError("raw task data was displayed")
        self.recent = (self.recent + data)[-16:]
        data = self.pending + data
        self.pending = b""
        index = 0
        while index < len(data):
            byte = data[index]
            if byte == 27:
                if index + 1 == len(data):
                    self.pending = data[index:]
                    return
                introducer = data[index + 1]
                if introducer in b"]P_^X":
                    bell = data.find(b"\x07", index + 2) if introducer == ord("]") else -1
                    string_end = data.find(b"\x1b\\", index + 2)
                    if string_end >= 0 and (bell < 0 or string_end < bell):
                        if string_end + 2 - index > self.max_control_string:
                            raise RuntimeError("terminal control string exceeded its fixture limit")
                        index = string_end + 2
                        continue
                    if bell >= 0:
                        if bell + 1 - index > self.max_control_string:
                            raise RuntimeError("terminal control string exceeded its fixture limit")
                        index = bell + 1
                        continue
                    self.pending = data[index:]
                    if len(self.pending) > self.max_control_string:
                        raise RuntimeError("terminal control string exceeded its fixture limit")
                    return
                match = self.escape.match(data, index)
                if not match:
                    # A terminal read may end in the middle of a CSI.
                    self.pending = data[index:]
                    if len(self.pending) > 64:
                        raise RuntimeError("unexpected terminal control in ASCII fixture")
                    return
                params, _, final = match.groups()
                if final in (b"H", b"f", b"A", b"B", b"C", b"D", b"E", b"F", b"G", b"d") and re.fullmatch(
                    rb"[0-9;]*", params
                ):
                    values = [int(value or b"1") or 1 for value in params.split(b";")]
                    count = values[0]
                    if final in (b"H", b"f"):
                        self.row = count
                        self.column = values[1] if len(values) > 1 else 1
                    elif final == b"A":
                        self.row -= count
                    elif final == b"B":
                        self.row += count
                    elif final == b"C":
                        self.column += count
                    elif final == b"D":
                        self.column -= count
                    elif final == b"E":
                        self.row, self.column = self.row + count, 1
                    elif final == b"F":
                        self.row, self.column = self.row - count, 1
                    elif final == b"G":
                        self.column = count
                    else:
                        self.row = count
                elif final == b"s" and not params:
                    self.saved_cursor = (self.row, self.column)
                elif final == b"u" and not params:
                    self.row, self.column = self.saved_cursor
                elif (final == b"J" and params == b"2") or (final == b"h" and params == b"?1049"):
                    for cells in self.rows.values():
                        cells[:] = b" " * len(cells)
                    for colors in self.foreground_rows.values():
                        colors[:] = [None] * len(colors)
                elif final == b"K" and params in (b"", b"0", b"1", b"2"):
                    cells = self.rows.get(self.row)
                    start = 1 if params in (b"1", b"2") else self.column
                    end = len(cells) if cells is not None and params in (b"0", b"2") else self.column
                    if cells is not None:
                        for column in range(start, min(end, len(cells)) + 1):
                            cells[column - 1] = ord(" ")
                elif final == b"X" and re.fullmatch(rb"[0-9]*", params):
                    cells = self.rows.get(self.row)
                    count = int(params or b"1") or 1
                    if cells is not None:
                        for column in range(self.column, min(self.column + count - 1, len(cells)) + 1):
                            cells[column - 1] = ord(" ")
                elif final == b"m" and self.foreground_rows:
                    # Only the SGR commands emitted for this fixture's
                    # Ratatui/Crossterm indexed colors and resets.
                    if params in (b"", b"0", b"39", b"39;49"):
                        self.foreground = None
                    elif params.startswith(b"38;5;"):
                        self.foreground = int(params.split(b";", 3)[2])
                index = match.end()
                continue
            if self.track_prompt_marker and byte == 0xe2:
                marker = b"\xe2\x80\xba"  # one terminal cell, shown here as ASCII ">"
                tail = data[index:index + len(marker)]
                if marker.startswith(tail) and len(tail) < len(marker):
                    self.pending = tail
                    return
                if tail == marker:
                    byte = ord(">")
                    index += len(marker) - 1
            if self.track_box and byte == 0xe2:
                tail = data[index:index + 3]
                if len(tail) < 3 and any(prefix.startswith(tail) or tail.startswith(prefix)
                                         for prefix in (b"\xe2\x94", b"\xe2\x95")):
                    self.pending = data[index:]
                    return
                if len(tail) == 3 and tail[:2] in (b"\xe2\x94", b"\xe2\x95"):
                    # Box-drawing glyphs occupy one column, including when
                    # emitted in the same incremental patch as the label.
                    byte = ord("|")
                    index += 2
            if byte == 13:
                self.column = 1
            elif byte == 10:
                self.row += 1
            elif 32 <= byte <= 126:
                cells = self.rows.get(self.row)
                if cells is not None and 1 <= self.column <= len(cells):
                    cells[self.column - 1] = byte
                    if self.row in self.foreground_rows:
                        self.foreground_rows[self.row][self.column - 1] = self.foreground
                self.column += 1
            index += 1

    def wait_for(self, fd, expected, timeout=8, row=2, cursor=None, first_cell_colors=None,
                 *, contains=False):
        deadline = time.monotonic() + timeout
        cells = self.rows[row]
        while (expected not in cells if contains else cells.rstrip() != expected) or (
            cursor is not None and (self.row, self.column) != cursor
        ) or (
            first_cell_colors is not None
            and self.foreground_rows[row][:len(first_cell_colors)] != first_cell_colors
        ):
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([fd], [], [], left)[0]:
                colors = ""
                if first_cell_colors is not None:
                    actual = self.foreground_rows[row][:len(first_cell_colors)]
                    colors = f"; expected foreground {first_cell_colors}, saw {actual}"
                state = {index: bytes(value).rstrip() for index, value in self.rows.items()}
                raise RuntimeError(
                    f"wanted row {row}: {expected!r}, saw {cells!r}{colors}; screen={state!r}"
                )
            data = os.read(fd, 4096)
            if not data:
                raise RuntimeError("terminal closed before expected status")
            self.feed(data)



def smoke_diff_reply_styles(binary):
    """Check actual PTY foreground and literal diff markers in both viewers."""
    task = "00000000-0000-4000-8000-000000000001"

    def record(sequence, kind, **event):
        return (json.dumps(dict(version=1, sequence=sequence, type=kind, **event)) + "\n").encode()

    def reply(sequence, text):
        return record(sequence, "text_delta", item_id="diff-example", text=text)

    body = reply(1, "~~~diff\n@@ -1 +1 @@\n-old\n+new\n~~~")
    outcome = record(2, "task_outcome", task_id=task, turn_id=task, outcome="failed")
    env = {**os.environ, "TERM": "xterm-256color"}
    env.pop("NO_COLOR", None)

    for mode in ("recorded", "live"):
        master, slave = pty.openpty()
        proc = None
        try:
            original = termios.tcgetattr(slave)
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 9, 32, 0, 0))
            with tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "capture.jsonl"
                path.write_bytes(body + outcome)
                with path.open("rb") as capture:
                    read_fd, writer = os.pipe()
                    try:
                        os.set_blocking(read_fd, False)
                        fd = capture.fileno() if mode == "recorded" else read_fd
                        flag = "--view-events-fd" if mode == "recorded" else "--follow-events-fd"
                        proc = subprocess.Popen(
                            [str(binary), "--take-terminal", flag, str(fd)],
                            stdin=slave, stdout=slave, stderr=slave, pass_fds=(fd,),
                            start_new_session=True, env=env,
                        )
                        screen = StatusRow(32, rows=(2, 4, 5, 6, 9), track_foreground=True)
                        if mode == "live":
                            screen.wait_for(master, b"Waiting for task activity")
                            os.write(writer, body)
                            screen.wait_for(master, b"-old", row=5, first_cell_colors=[1] * 4)
                            screen.wait_for(master, b"+new", row=6, first_cell_colors=[2] * 4)
                            os.write(writer, outcome)
                        status = b"Recorded outcome: failed" if mode == "recorded" else b"Outcome: failed"
                        screen.wait_for(master, status, first_cell_colors=[254] * len(status))
                        screen.wait_for(master, b"-old", row=5, first_cell_colors=[1] * 4)
                        screen.wait_for(master, b"+new", row=6, first_cell_colors=[2] * 4)
                        screen.wait_for(master, b"Esc exit", row=9, contains=True)
                        os.write(master, b"d")
                        screen.wait_for(master, b"[Diff hidden]", row=4)
                        screen.wait_for(master, b"Esc exit", row=9, contains=True)
                        screen.wait_for(master, b"~~~", row=5)
                        screen.wait_for(master, b"", row=6)
                        screen.wait_for(master, status)
                        os.write(master, b"d")
                        screen.wait_for(master, b"Esc exit", row=9, contains=True)
                        screen.wait_for(master, b"-old", row=5, first_cell_colors=[1] * 4)
                        screen.wait_for(master, b"+new", row=6, first_cell_colors=[2] * 4)
                        os.write(master, b"\x1b")
                        wait_for(master, b"\x1b[?1049l")
                        if proc.wait(timeout=5) != 0 or termios.tcgetattr(slave) != original:
                            raise RuntimeError(f"{mode} diff viewer did not restore the terminal")
                    finally:
                        os.close(read_fd)
                        os.close(writer)
        finally:
            if proc is not None and proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            os.close(slave)
            os.close(master)
    print("Unix PTY: recorded and settled live diff lines retain markers and distinct foreground")


def smoke_live_final_token_report(binary, *, compact=False):
    """Drive the existing nonblocking-viewer pipe without a provider connection."""
    task, first, second = [
        f"00000000-0000-4000-8000-{index:012d}" for index in (1, 2, 3)
    ]
    master, slave = pty.openpty()
    read_fd, writer = os.pipe()
    proc = None
    sequence = 0
    width, status_row = (32, 2) if compact else (80, 2)
    inset = b""

    def expect(screen, status, full=b"", short=b""):
        wait_for_screen(master, screen, status_row, (inset + status).decode())
        usage = short if compact else full
        if usage:
            wait_for_screen(master, screen, status_row, usage.strip().decode())

    def send(event_type, turn, **fields):
        nonlocal sequence
        sequence += 1
        event = dict(version=1, sequence=sequence, type=event_type, task_id=task,
                     turn_id=turn, **fields)
        os.write(writer, (json.dumps(event) + "\n").encode())

    def usage(turn, decision, **counts):
        send("task_model_usage_final", turn, decision=decision, attempt=1,
             provider="groq", model="SYNTHETIC_ONLY", **counts)

    try:
        original = termios.tcgetattr(slave)
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, width, 0, 0))
        os.set_blocking(read_fd, False)
        proc = subprocess.Popen(
            [str(binary), "--take-terminal", "--follow-events-fd", str(read_fd)],
            stdin=slave, stdout=slave, stderr=slave, pass_fds=(read_fd,),
            start_new_session=True, env={**os.environ, "TERM": "xterm-256color"},
        )
        screen = StatusScreen(width, 24)
        expect(screen, b"Waiting for task activity")
        send("turn_started", first)
        expect(screen, b"Task running")
        usage(first, 1, prompt_tokens=18, completion_tokens=4, total_tokens=22)
        expect(screen, b"Running" if compact else b"Task running",
               b" | Last token report: in 18 out 4 total 22", b" | Last I:18 O:4 T:22")
        usage(first, 2, completion_tokens=0)
        expect(screen, b"Running" if compact else b"Task running",
               b" | Last token report: out 0", b" | Last O:0")
        # Model a wholly unsent start for the second turn. Activity is
        # visible immediately, but cannot carry or authorize usage.
        send("task_activity_recorded", second, activity_position=1, kind="file_read")
        expect(screen, b"Activity: file read")
        usage(first, 3, completion_tokens=99)
        send("turn_started", second)
        usage(second, 1, total_tokens=14)
        expect(screen, b"Activity: file read", b" | Last token report: total 14", b" | Last T:14")
        send("task_outcome", second, outcome="failed")
        expect(screen, b"Outcome: failed", b" | Last token report: total 14", b" | Last T:14")
        if not compact:
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 32, 0, 0))
            proc.send_signal(signal.SIGWINCH)
            screen.resize(32, 24)
            screen.feed(wait_for(master, b"\x1b[?2026l"))
            wait_for_screen(master, screen, status_row, "Outcome: failed | Last T:14")
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
            proc.send_signal(signal.SIGWINCH)
            screen.resize(80, 24)
            screen.feed(wait_for(master, b"\x1b[?2026l"))
            wait_for_screen(
                master,
                screen,
                status_row,
                "Outcome: failed | Last token report: total 14",
            )
        os.write(master, b"\x1b")
        wait_for(master, b"\x1b[?1049l")
        if proc.wait(timeout=5) != 0 or termios.tcgetattr(slave) != original:
            raise RuntimeError("live token report viewer did not restore the terminal")
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        for fd in (master, slave, read_fd, writer):
            os.close(fd)
    if compact:
        print("Unix PTY 32 columns: exact live token reports fit beside the shorter task status")
        return
    print("Unix PTY: live final token reports follow the observed turn and preserve separate outcome")
    print("Unix PTY: new activity without a start clears the prior live token report")


def check_fragmented_status_row():
    screen = StatusRow(32)
    screen.feed(b"\x1b[2;1HActivity received")
    screen.feed(b"\x1b[2;1HOu\x1b[2;4Hcome:\x1b[2;10Hsu\x1b[2;")
    screen.feed(b"13Hceeded")
    if screen.rows[2].rstrip() != b"Outcome: succeeded":
        raise RuntimeError("fixture failed to reconstruct a fragmented outcome repaint")

def relay_fixture_events(source, sink, result, outcomes=None):
    """Host owns CLI stdout. Viewer receives a best-effort separate pipe."""
    outcome = None
    viewer_lost = False
    try:
        with source:
            while line := source.readline(16 * 1024 + 1):
                if len(line) > 16 * 1024 or not line.endswith(b"\n"):
                    raise RuntimeError("unexpected test event frame size")
                event = json.loads(line)
                if event.get("type") == "task_outcome":
                    if outcome is not None:
                        raise RuntimeError("fixture emitted two outcomes")
                    outcome = event.get("outcome")
                    if outcomes is not None:
                        outcomes.append(event)
                if sink is not None:
                    try:
                        forwarded = os.write(sink, line)
                    except (BrokenPipeError, BlockingIOError):
                        forwarded = 0
                    if forwarded != len(line):
                        os.close(sink)
                        sink = None
                        viewer_lost = True
            result.append((outcome, viewer_lost))
    except Exception as error:
        result.append(error)
    finally:
        if sink is not None:
            os.close(sink)


def smoke_live_events(binary, cli):
    master, slave = pty.openpty()
    original = termios.tcgetattr(slave)
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 9, 32, 0, 0))

    def viewer(fd, stderr=slave):
        return subprocess.Popen(
            [str(binary), "--take-terminal", "--follow-events-fd", str(fd)],
            stdin=slave, stdout=slave, stderr=stderr, pass_fds=(fd,),
            start_new_session=True, env={**os.environ, "TERM": "xterm-256color"},
        )

    def reap(proc):
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)

    capture = producer = None
    try:
        fd, writer = os.pipe()
        try:
            refused = subprocess.run(
                [str(binary), "--take-terminal", "--follow-events-fd", str(fd)],
                stdin=slave, stdout=slave, stderr=subprocess.PIPE, pass_fds=(fd,),
                start_new_session=True, timeout=5, check=False,
            )
            if (
                refused.returncode == 0 or b"nonblocking read end" not in refused.stderr
                or termios.tcgetattr(slave) != original or select.select([master], [], [], 0)[0]
            ):
                raise RuntimeError("blocking pipe must be refused before terminal takeover")
            os.set_blocking(fd, False)
            capture = viewer(fd)
            output = wait_for(master, b"read-only")
            # Split inside the first UTF-8 scalar of a Thai grapheme, not just
            # between JSON tokens. The reader must retain the incomplete frame.
            grapheme = "ก้"
            marker = grapheme.encode("utf-8")
            frame = (
                json.dumps(
                    dict(version=1, sequence=1, type="text_delta", item_id="reply",
                         text=f"LIVE-REPLY {grapheme} 日"),
                    ensure_ascii=False,
                ) + "\n"
            ).encode("utf-8")
            split = frame.index(marker) + 1
            os.write(writer, frame[:split])
            time.sleep(0.1)
            if capture.poll() is not None:
                raise RuntimeError("split UTF-8 bytes stopped the live viewer")
            os.write(writer, frame[split:])
            output += wait_for(master, marker)

            # Also split at complete JSONL record boundaries. Wait for each
            # prefix to be rendered before sending the rest of the same item.
            clusters = [("ກ", "້"), ("👩", "\u200d💻"), ("ن", "ُ"), ("ש", "ָ")]
            for sequence, (prefix, suffix) in enumerate(clusters, 1):
                item_id = f"split-item-{sequence}"
                for index, text in enumerate((prefix, suffix)):
                    event = dict(
                        version=1, sequence=sequence * 2 + index,
                        type="text_delta", item_id=item_id, text=text,
                    )
                    os.write(writer, (json.dumps(event, ensure_ascii=False) + "\n").encode())
                    expected = prefix if index == 0 else prefix + suffix
                    output += wait_for(master, expected.encode("utf-8"))
            print("Unix PTY: live reply assembles graphemes across separate text records")
            # PTY bytes verify character preservation, not physical bidi layout.
            print("Unix PTY: live Arabic and Hebrew combining marks survive split records")
            os.write(writer, b'{"version":')
            time.sleep(0.1)
            os.write(master, b"\x1b")
            output += wait_for(master, b"\x1b[?1049l")
            if capture.wait(timeout=5) != 0 or termios.tcgetattr(slave) != original:
                raise RuntimeError("partial frame prevented safe Escape")
            assert_viewer_restored_paste_mode(master, slave, output, "live")
            print("Unix PTY: live viewer restores bracketed-paste mode")
        finally:
            reap(capture)
            os.close(fd)
            os.close(writer)

        fd, writer = os.pipe()
        try:
            os.set_blocking(fd, False)
            capture = viewer(fd)
            screen = StatusRow(32, rows=(2, 3, 4, 5, 6))
            screen.wait_for(master, b"Waiting for task activity")
            for sequence, fragment, expected, row in (
                (1, "   ~~~txt\n  CODE-LINE", b"  CODE-LINE", 4),
                (2, "\n ~~", b" ~~", 5),
                (3, "~\n", b" ~~~", 5),
            ):
                delta = dict(version=1, sequence=sequence, type="text_delta",
                             item_id="fence-reply", text=fragment)
                os.write(writer, (json.dumps(delta) + "\n").encode())
                screen.wait_for(master, expected, row=row)
            activity = dict(
                version=1, sequence=4, type="task_activity_recorded",
                task_id="00000000-0000-4000-8000-000000000001",
                turn_id="00000000-0000-4000-8000-000000000002",
                activity_position=1, kind="file_read",
            )
            os.write(writer, (json.dumps(activity) + "\n").encode())
            screen.wait_for(master, b"Activity: file read", cursor=(9, 32))
            screen.wait_for(master, b"[File read]", row=6)
            screen.wait_for(master, b"   ~~~txt", row=3)
            screen.wait_for(master, b"  CODE-LINE", row=4)
            os.write(master, b"\x1b")
            wait_for(master, b"\x1b[?1049l")
            if capture.wait(timeout=5) != 0 or termios.tcgetattr(slave) != original:
                raise RuntimeError("live fence view prevented terminal restoration")
            print("Unix PTY: split live code fence and separate activity keep their literal rows")
        finally:
            reap(capture)
            os.close(fd)
            os.close(writer)

        for omit_text in (False, True):
            fd, writer = os.pipe()
            try:
                os.set_blocking(fd, False)
                capture = viewer(fd, stderr=subprocess.PIPE)
                screen = StatusRow(32)
                screen.feed(wait_for(master, b"read-only"))
                if omit_text:
                    large = dict(version=1, sequence=1, type="text_delta", item_id="reply",
                                 text="a" * 4097)
                    os.write(writer, (json.dumps(large) + "\n").encode())
                    screen.wait_for(master, b"[More text omitted]", row=3)
                    sentinel = b"test_only_omitted_control"
                    invalid = dict(large, sequence=2, text=sentinel.decode() + "\a")
                    record = (json.dumps(invalid) + "\n").encode()
                    expected_error = b"unsafe or oversized event capture text"
                else:
                    os.write(writer, frame)
                    wait_for(master, b"LIVE-REPLY")
                    sentinel = b"test_only_unsupported_record"
                    record = b'{"version":1,"sequence":2,"type":"' + sentinel + b'"}\n'
                    expected_error = b"invalid event record"
                os.write(writer, record)
                terminal = wait_for(master, b"\x1b[?1049l")
                _, diagnostic = capture.communicate(timeout=5)
                # Check any bytes the child wrote after terminal restoration, too.
                while select.select([master], [], [], 0)[0]:
                    terminal += os.read(master, 4096)
                    if len(terminal) > 65536:
                        raise RuntimeError("unexpected output after live view failure")
                if (
                    capture.returncode != 1
                    or expected_error not in diagnostic
                    or sentinel in terminal
                    or sentinel in diagnostic
                    or termios.tcgetattr(slave) != original
                ):
                    raise RuntimeError("invalid live event did not fail safely after terminal takeover")
            finally:
                reap(capture)
                os.close(fd)
                os.close(writer)

        fd, writer = os.pipe()
        try:
            os.set_blocking(fd, False)
            capture = viewer(fd)
            screen = StatusRow(32)
            screen.feed(wait_for(master, b"read-only"))
            task_id = "00000000-0000-4000-8000-000000000001"
            for sequence, previous, current, expected in (
                (1, "pending", "running", b"Task running"),
                (2, "running", "succeeded", b"Awaiting task outcome"),
            ):
                transition = {"type": "task", "from": previous, "to": current}
                event = dict(
                    version=1, sequence=sequence, type="task_lifecycle_changed",
                    task_id=task_id, history_position=sequence, transition=transition,
                )
                os.write(writer, (json.dumps(event) + "\n").encode())
                screen.wait_for(master, expected)
            os.close(writer)
            writer = None
            screen.wait_for(master, b"Stream ended; outcome unknown")
            os.write(master, b"\x1b")
            wait_for(master, b"\x1b[?1049l")
            if capture.wait(timeout=5) != 0 or termios.tcgetattr(slave) != original:
                raise RuntimeError("stream EOF without outcome did not stay unknown")
        finally:
            reap(capture)
            os.close(fd)
            if writer is not None:
                os.close(writer)

        fd, writer = os.pipe()
        try:
            os.set_blocking(fd, False)
            capture = viewer(fd)
            screen = StatusRow(32, rows=(2, 3, 7, 8, 9))
            screen.feed(wait_for(master, b"read-only"))
            reply = dict(
                version=1, sequence=1, type="text_delta", item_id="fixture",
                text="\n".join(f"Reply {i:02d}" for i in range(1, 9)),
            )
            os.write(writer, (json.dumps(reply) + "\n").encode())
            screen.wait_for(master, b"Reply 03", row=3)
            screen.wait_for(master, b"Reply 08", row=8)
            os.write(master, b"\x1b[5~")
            screen.wait_for(master, b"Reply 01", row=3)
            screen.wait_for(master, b"Reply 06", row=8)
            screen.wait_for(master, b"End: latest d:hide Esc/^C", row=9)

            # The separate status row acknowledges receipt while the timeline
            # remains pinned to the same earlier rows.
            activity = dict(
                version=1, sequence=2, type="task_activity_recorded",
                task_id="00000000-0000-4000-8000-000000000001",
                turn_id="00000000-0000-4000-8000-000000000002",
                activity_position=1, kind="file_read",
            )
            os.write(writer, (json.dumps(activity) + "\n").encode())
            # Wait for the render's final cursor move too, so a fragmented
            # terminal write cannot hide a later viewport update in this frame.
            screen.wait_for(master, b"Activity: file read", cursor=(9, 32))
            if screen.rows[3].rstrip() != b"Reply 01" or screen.rows[8].rstrip() != b"Reply 06":
                raise RuntimeError("new activity moved the pinned live timeline")
            os.write(master, b"\x1b[6~")
            screen.wait_for(master, b"Reply 04", row=3)
            screen.wait_for(master, b"[File read]", row=8)
            os.write(master, b"\x1b[H")
            screen.wait_for(master, b"Reply 01", row=3)
            screen.wait_for(master, b"Reply 06", row=8)
            screen.wait_for(master, b"End: latest d:hide Esc/^C", row=9)
            os.write(master, b"\x1b[F")
            screen.wait_for(master, b"Reply 04", row=3)
            screen.wait_for(master, b"[File read]", row=8)
            screen.wait_for(master, b"Up/Down PgUp/Dn d:hide Esc/^C", row=9)

            tail = dict(reply, sequence=3, item_id="next", text="New reply")
            os.write(writer, (json.dumps(tail) + "\n").encode())
            screen.wait_for(master, b"Reply 05", row=3)
            screen.wait_for(master, b"New reply", row=8)
            print("Unix PTY: Home jumps to the start and End follows new live events")
            print("Unix PTY: pinned live scrolling shows End: latest and clears it at the tail")
            os.write(master, b"\x1b[A")
            screen.wait_for(master, b"Reply 04", row=3)
            screen.wait_for(master, b"[File read]", row=8)
            created = dict(activity, sequence=4, activity_position=4, kind="file_created",
                           tool_call_id="SYNTHETIC_ONLY")
            os.write(writer, (json.dumps(created) + "\n").encode())
            screen.wait_for(master, b"Activity received", cursor=(9, 32))
            if screen.rows[3].rstrip() != b"Reply 04" or screen.rows[8].rstrip() != b"[File read]":
                raise RuntimeError("new activity moved the live timeline after Up")
            os.write(master, b"\x1b[B")
            screen.wait_for(master, b"Reply 05", row=3)
            screen.wait_for(master, b"New reply", row=8)
            os.write(master, b"\x1b[B")
            screen.wait_for(master, b"Reply 06", row=3)
            screen.wait_for(master, b"[File created]", row=8)
            replaced = dict(created, sequence=5, activity_position=5, kind="text_replaced")
            os.write(writer, (json.dumps(replaced) + "\n").encode())
            screen.wait_for(master, b"Reply 07", row=3)
            screen.wait_for(master, b"[Text replaced]", row=8)
            screen.wait_for(master, b"Activity received")
            print("Unix PTY: Up pins the live timeline and Down resumes following at the tail")
            # Feed a typed process record through the real terminal path;
            # the raw bytes must not become a row before the neutral label.
            output = dict(
                version=1, sequence=6, type="process_output_delta", item_id="fixture-process",
                run_id="00000000-0000-4000-8000-000000000003", output_sequence=1,
                task_id=activity["task_id"], turn_id=activity["turn_id"], stream="stdout",
                bytes=list(b"SYNTHETIC_ONLY"),
            )
            finished = dict(activity, sequence=7, activity_position=6, kind="process_finished")
            os.write(writer, (json.dumps(output) + "\n" + json.dumps(finished) + "\n").encode())
            screen.wait_for(master, b"[Process finished]", row=8, cursor=(9, 32))
            screen.wait_for(master, b"[Text replaced]", row=7)
            large = dict(reply, sequence=8, item_id="oversized-reply", text="a" * 4097)
            os.write(writer, (json.dumps(large) + "\n").encode())
            screen.wait_for(master, b"[More text omitted]", row=8)
            os.write(master, b"\x1b[H")
            screen.wait_for(master, b"Reply 01", row=3, cursor=(9, 32))
            warning = dict(activity, sequence=9, activity_position=7, kind="action_failed",
                           tool_call_id="SYNTHETIC_ONLY")
            os.write(writer, (json.dumps(warning) + "\n").encode())
            screen.wait_for(master, b"Activity: action failed", row=2, cursor=(9, 32))
            if screen.rows[3].rstrip() != b"Reply 01" or screen.rows[8].rstrip() != b"Reply 06":
                raise RuntimeError("warning status moved the pinned live timeline")
            os.write(master, b"\x1b[F")
            screen.wait_for(master, b"[Action failed]", row=8)
            outcome = dict(
                version=1, sequence=10, type="task_outcome", outcome="succeeded",
                task_id=activity["task_id"], turn_id=activity["turn_id"],
            )
            os.write(writer, (json.dumps(outcome) + "\n").encode())
            screen.wait_for(master, b"Outcome: succeeded", row=2)
            screen.wait_for(master, b"[More text omitted]", row=7)
            print("Unix PTY: action warning remains visible while reading older rows")
            os.write(master, b"\x1b")
            wait_for(master, b"\x1b[?1049l")
            if capture.wait(timeout=5) != 0 or termios.tcgetattr(slave) != original:
                raise RuntimeError("paging the live timeline prevented terminal restoration")
        finally:
            reap(capture)
            os.close(fd)
            os.close(writer)

        fd, writer = os.pipe()
        try:
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 2, 32, 0, 0))
            os.set_blocking(fd, False)
            capture = viewer(fd)
            screen = StatusRow(32, rows=(1, 2, 3, 4))
            screen.wait_for(master, b"Waiting for task activity", row=1)
            reply = dict(version=1, sequence=1, type="text_delta", item_id="reply",
                         text="Two-row reply")
            result = dict(
                version=1, sequence=2, type="task_outcome", outcome="failed",
                task_id="00000000-0000-4000-8000-000000000001",
                turn_id="00000000-0000-4000-8000-000000000002",
            )
            os.write(writer, (json.dumps(reply) + "\n" + json.dumps(result) + "\n").encode())
            screen.wait_for(master, b"Outcome: failed", row=1, cursor=(2, 32))
            screen.wait_for(master, b"Two-row reply", row=2)

            # A detached fixture has no foreground process group to receive
            # the PTY's size-change notification. Deliver that signal to it.
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 4, 32, 0, 0))
            capture.send_signal(signal.SIGWINCH)
            screen.wait_for(master, b"Live events (read-only)", row=1, cursor=(4, 32))
            screen.wait_for(master, b"Outcome: failed", row=2)
            screen.wait_for(master, b"Two-row reply", row=3)
            screen.wait_for(master, b"Up/Down PgUp/Dn d:hide Esc/^C", row=4)

            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 2, 32, 0, 0))
            capture.send_signal(signal.SIGWINCH)
            screen.wait_for(master, b"Outcome: failed", row=1, cursor=(2, 32))
            screen.wait_for(master, b"Two-row reply", row=2)
            os.write(master, b"\x1b")
            wait_for(master, b"\x1b[?1049l")
            if capture.wait(timeout=5) != 0 or termios.tcgetattr(slave) != original:
                raise RuntimeError("two-row live view prevented terminal restoration")
        finally:
            reap(capture)
            os.close(fd)
            os.close(writer)
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 9, 32, 0, 0))

        fd, writer = os.pipe()
        try:
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 1, 12, 0, 0))
            os.set_blocking(fd, False)
            capture = viewer(fd)
            screen = StatusRow(12, rows=(1,))
            screen.wait_for(master, b"Waiting", row=1)
            identity = dict(
                task_id="00000000-0000-4000-8000-000000000001",
                turn_id="00000000-0000-4000-8000-000000000002",
            )
            activity = dict(
                version=1, sequence=1, type="task_activity_recorded",
                activity_position=1, kind="offline_cargo_test_finished", **identity,
            )
            os.write(writer, (json.dumps(activity) + "\n").encode())
            screen.wait_for(master, b"Test ended", row=1)
            warning = dict(activity, sequence=2, activity_position=2, kind="action_failed")
            os.write(writer, (json.dumps(warning) + "\n").encode())
            screen.wait_for(master, b"Action error", row=1)
            budget = dict(activity, sequence=3, activity_position=3, kind="budget_exhausted")
            os.write(writer, (json.dumps(budget) + "\n").encode())
            screen.wait_for(master, b"Budget limit", row=1)
            outcome = dict(version=1, sequence=4, type="task_outcome", outcome="failed", **identity)
            os.write(writer, (json.dumps(outcome) + "\n").encode())
            screen.wait_for(master, b"Failed", row=1)
            os.write(master, b"\x1b")
            wait_for(master, b"\x1b[?1049l")
            if capture.wait(timeout=5) != 0 or termios.tcgetattr(slave) != original:
                raise RuntimeError("the compact warning view did not restore the terminal")
            print("Unix PTY: 12-column warnings differ from the final outcome")
            print("Unix PTY: Cargo test completion stays distinct from the failed invocation")
        finally:
            reap(capture)
            os.close(fd)
            os.close(writer)
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 9, 32, 0, 0))

        # The terminal is only an observer; the CLI owns the real read and
        # sends the outcome for either the completion or provider failure.
        for second_reply, outcome, cli_status, marker in (
            (
                ("complete_task", {"result": "fixture completed"}),
                b"Outcome: succeeded", 0,
                "Unix PTY: real CLI loopback model read and outcome reached the live viewer",
            ),
            (
                None, b"Outcome: failed", 1,
                "Unix PTY: loopback provider failure reached the live viewer without raw diagnostics",
            ),
        ):
            replies = [("read_file", {"path": "SYNTHETIC_ONLY-local.txt"}), second_reply]
            with tempfile.TemporaryDirectory() as directory, OllamaFixture(replies) as model:
                root = Path(directory)
                workspace = root / "workspace"
                workspace.mkdir()
                sample = workspace / "SYNTHETIC_ONLY-local.txt"
                sample.write_text("SYNTHETIC_ONLY-content", encoding="utf-8")
                config = root / "rejentt"
                config.mkdir(mode=0o700)
                profile = config / "provider-profiles.json"
                with os.fdopen(os.open(profile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
                    json.dump({"version": 1, "profiles": [{
                        "id": "tui-fixture", "label": "Local fixture", "enabled": True,
                        "protocol": "ollama-chat", "endpoint": model.endpoint,
                    }]}, f)
                fd, writer = os.pipe()
                try:
                    os.set_blocking(fd, False)
                    capture = viewer(fd)
                    screen = StatusRow(32, rows=range(2, 9))
                    screen.feed(wait_for(master, b"read-only"))
                    producer = subprocess.Popen(
                        [str(cli), "task", "--no-config", "--provider", "tui-fixture",
                         "--model", "fixture-model", "--json", "--task-start-event",
                         "--task-outcome-events",
                         "--task-history-events", "--max-actions", "2", "--goal", "fixture read"],
                        stdin=subprocess.DEVNULL, stdout=writer, stderr=subprocess.DEVNULL,
                        cwd=workspace,
                        env={"HOME": directory, "XDG_CONFIG_HOME": directory, "PATH": os.defpath},
                    )
                finally:
                    os.close(fd)
                    os.close(writer)
                try:
                    # No response has been sent yet; the state must come
                    # from the CLI's initial running event, not its outcome.
                    screen.wait_for(master, b"Task running")
                    print("Unix PTY: CLI start event reached the live viewer before local provider reply")
                    model.step(1)
                    if producer.poll() is not None:
                        raise RuntimeError("provider task finished without the completion reply")
                    model.step(2)
                    screen.wait_for(master, b"[File read]", row=3)
                    screen.wait_for(master, outcome)
                    if second_reply is None:
                        screen.wait_for(master, b"[Action failed]", row=4)
                    if (
                        producer.wait(timeout=5) != cli_status
                        or list(workspace.iterdir()) != [sample]
                        or sample.read_text(encoding="utf-8") != "SYNTHETIC_ONLY-content"
                    ):
                        raise RuntimeError("local model fixture did not preserve the read-only boundary")
                    os.write(master, b"\x1b")
                    wait_for(master, b"\x1b[?1049l")
                    if capture.wait(timeout=5) != 0 or termios.tcgetattr(slave) != original:
                        raise RuntimeError("local model viewer did not restore the terminal")
                    print(marker)
                finally:
                    reap(capture)
                    reap(producer)

        # Standalone admission records must live outside the task workspace.
        # Give each real host invocation a sibling disposable home; paused
        # and resumed calls in the same case deliberately share that home.
        for detach_key, viewer_exit in ((None, 0), (b"\x1b", 0), (b"\x03", 130)):
            detach_early = detach_key is not None
            rows = 9 if detach_early else 11
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", rows, 32, 0, 0))
            with (tempfile.TemporaryDirectory() as directory,
                  tempfile.TemporaryDirectory() as home,
                  tempfile.TemporaryFile() as producer_stderr):
                Path(directory, "sample.txt").write_text("SYNTHETIC_ONLY", encoding="utf-8")
                if not detach_early:
                    listing = Path(directory, "SYNTHETIC_ONLY-existing")
                    listing.mkdir()
                    (listing / "SYNTHETIC_ONLY-entry").touch()
                producer = subprocess.Popen(
                    [str(cli), "task", "--no-config", "--json", "--task-outcome-events",
                     "--task-history-events", "--max-actions", "4" if detach_early else "10",
                     "--goal", "live event smoke"],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=producer_stderr,
                    cwd=directory, env={"HOME": home, "XDG_CONFIG_HOME": str(Path(home) / ".config"), "PATH": os.defpath},
                )
                fd, writer = os.pipe()
                try:
                    os.set_blocking(fd, False)
                    os.set_blocking(writer, False)
                    capture = viewer(fd)
                except OSError:
                    os.close(writer)
                    raise
                finally:
                    os.close(fd)
                result = []
                relay = threading.Thread(
                    target=relay_fixture_events, args=(producer.stdout, writer, result),
                    daemon=True,
                )
                relay.start()
                try:
                    screen = StatusRow(32, rows=range(2, rows))
                    screen.feed(wait_for(master, b"read-only"))
                    producer.stdin.write(b"read sample.txt\ncontinue\n")
                    producer.stdin.flush()
                    screen.wait_for(master, b"Activity: file read")
                    screen.wait_for(master, b"[File read]", row=3)
                    if producer.poll() is not None:
                        raise RuntimeError("activity was not displayed before the real CLI finished")
                    if detach_key is not None:
                        os.write(master, detach_key)
                        wait_for(master, b"\x1b[?1049l")
                        if capture.wait(timeout=5) != viewer_exit or termios.tcgetattr(slave) != original:
                            raise RuntimeError("live view failed to restore terminal on early exit")
                        if producer.poll() is not None:
                            raise RuntimeError("closing the viewer stopped the host-controlled task")
                        producer.stdin.write(b"read sample.txt\n")
                    else:
                        producer.stdin.write(
                            b"create SYNTHETIC_ONLY.txt SYNTHETIC_ONLY-OLD\n"
                            b"replace SYNTHETIC_ONLY.txt SYNTHETIC_ONLY-OLD => SYNTHETIC_ONLY-NEW\n"
                            b"search . SYNTHETIC_ONLY-NEW\n"
                            b"search-tree . SYNTHETIC_ONLY-NO-MATCH\n"
                            b"mkdir SYNTHETIC_ONLY-directory\n"
                            b"list SYNTHETIC_ONLY-existing\n"
                            b"continue\n"
                        )
                        producer.stdin.flush()
                        # The CLI publishes activity history when this turn
                        # closes, not after each individual workspace action.
                        screen.wait_for(master, b"[Turn changed]", row=4)
                        screen.wait_for(master, b"[File created]", row=5)
                        screen.wait_for(master, b"[Text replaced]", row=6)
                        screen.wait_for(master, b"[Text search]", row=7)
                        screen.wait_for(master, b"[Text search]", row=8)
                        screen.wait_for(master, b"[Directory created]", row=9)
                        screen.wait_for(master, b"[Directory listed]", row=10)
                        screen.wait_for(master, b"[File read]", row=3)
                    producer.stdin.write(b"complete finished\n")
                    producer.stdin.close()
                    if producer.wait(timeout=5) != 0:
                        raise RuntimeError("real CLI task failed")
                    relay.join(timeout=5)
                    if result != [("succeeded", detach_early)]:
                        raise RuntimeError(f"host did not drain the expected outcome: {result!r}")
                    if detach_key == b"\x03":
                        print("Unix PTY: Ctrl+C detaches live viewer and host task still succeeds")
                    if not detach_early:
                        screen.wait_for(master, b"Outcome: succeeded")
                        actual = Path(directory, "SYNTHETIC_ONLY.txt").read_text(encoding="utf-8")
                        if actual != "SYNTHETIC_ONLY-NEW":
                            raise RuntimeError("the real CLI did not replace the fixture content")
                        if not Path(directory, "SYNTHETIC_ONLY-directory").is_dir():
                            raise RuntimeError("the real CLI did not create the fixture directory")
                        os.write(master, b"\x1b")
                        wait_for(master, b"\x1b[?1049l")
                        if capture.wait(timeout=5) != 0 or termios.tcgetattr(slave) != original:
                            raise RuntimeError("live view failed to restore terminal")
                except BrokenPipeError as error:
                    # The disposable scripted producer has no user credentials;
                    # retain only a bounded diagnostic tail on premature exit.
                    producer_stderr.seek(0, os.SEEK_END)
                    producer_stderr.seek(max(0, producer_stderr.tell() - 4096))
                    diagnostic = producer_stderr.read(4096).decode("utf-8", "replace")
                    raise RuntimeError(
                        f"scripted live producer closed stdin (status {producer.poll()}): {diagnostic}"
                    ) from error
                finally:
                    reap(capture)
                    reap(producer)
                    relay.join(timeout=5)

        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as home:
            path = Path(directory, "SYNTHETIC_ONLY-existing.txt")
            path.write_text("original", encoding="utf-8")
            fd, writer = os.pipe()
            try:
                os.set_blocking(fd, False)
                capture = viewer(fd)
                screen = StatusRow(32, rows=(2, 3))
                screen.feed(wait_for(master, b"read-only"))
                result = subprocess.run(
                    [str(cli), "task", "--no-config", "--json", "--task-outcome-events",
                     "--task-history-events", "--max-actions", "2", "--goal", "expected local failure"],
                    input=b"replace SYNTHETIC_ONLY-existing.txt SYNTHETIC_ONLY-NO-MATCH => notwritten\n",
                    stdout=writer, stderr=subprocess.DEVNULL, cwd=directory,
                    env={"HOME": home, "XDG_CONFIG_HOME": str(Path(home) / ".config"), "PATH": os.defpath}, timeout=5, check=False,
                )
                if result.returncode != 1 or path.read_text(encoding="utf-8") != "original":
                    raise RuntimeError("the real CLI did not reproduce the expected safe action failure")
                screen.wait_for(master, b"[Action failed]", row=3)
                screen.wait_for(master, b"Outcome: failed")
                os.write(master, b"\x1b")
                wait_for(master, b"\x1b[?1049l")
                if capture.wait(timeout=5) != 0 or termios.tcgetattr(slave) != original:
                    raise RuntimeError("the failed action view did not restore the terminal")
            finally:
                reap(capture)
                os.close(fd)
                os.close(writer)

        # A host cancellation is an invocation outcome, unlike a key that
        # only detaches the read-only viewer.
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as home:
            fixture = Path(directory, "SYNTHETIC_ONLY-cancel.txt")
            fixture.write_text("unchanged", encoding="utf-8")
            unexpected = Path(directory, "SYNTHETIC_ONLY-unexpected.txt")
            fd, writer = os.pipe()
            try:
                os.set_blocking(fd, False)
                capture = viewer(fd)
                screen = StatusRow(32, rows=(2, 3))
                screen.wait_for(master, b"Waiting for task activity")
                result = subprocess.run(
                    [str(cli), "task", "--no-config", "--json", "--task-outcome-events",
                     "--task-history-events", "--max-actions", "4", "--goal", "host cancellation smoke"],
                    input=b"read SYNTHETIC_ONLY-cancel.txt\ncancel\n"
                          b"create SYNTHETIC_ONLY-unexpected.txt should-not-run\n",
                    stdout=writer, stderr=subprocess.DEVNULL, cwd=directory,
                    env={"HOME": home, "XDG_CONFIG_HOME": str(Path(home) / ".config"), "PATH": os.defpath}, timeout=5, check=False,
                )
                if result.returncode != 130:
                    raise RuntimeError("the host CLI did not report cancellation")
                os.close(writer)
                writer = None
                screen.wait_for(master, b"[File read]", row=3)
                screen.wait_for(master, b"Outcome: cancelled", cursor=(9, 32))
                os.write(master, b"\x1b")
                wait_for(master, b"\x1b[?1049l")
                if capture.wait(timeout=5) != 0 or termios.tcgetattr(slave) != original:
                    raise RuntimeError("viewing host cancellation did not restore the terminal")
                if fixture.read_text(encoding="utf-8") != "unchanged" or unexpected.exists():
                    raise RuntimeError("unexpected workspace changes after host cancellation")
                print("Unix PTY: live viewer shows the real host CLI cancellation")
            finally:
                reap(capture)
                os.close(fd)
                if writer is not None:
                    os.close(writer)

        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as home:
            Path(directory, "SYNTHETIC_ONLY-budget.txt").write_text("fixture", encoding="utf-8")
            fd, writer = os.pipe()
            try:
                os.set_blocking(fd, False)
                capture = viewer(fd)
                screen = StatusRow(32, rows=(2, 3, 4))
                screen.feed(wait_for(master, b"read-only"))
                result = subprocess.run(
                    [str(cli), "task", "--no-config", "--json", "--task-outcome-events",
                     "--task-history-events", "--max-actions", "1", "--goal", "budget smoke"],
                    input=b"read SYNTHETIC_ONLY-budget.txt\n",
                    stdout=writer, stderr=subprocess.DEVNULL, cwd=directory,
                    env={"HOME": home, "XDG_CONFIG_HOME": str(Path(home) / ".config"), "PATH": os.defpath}, timeout=5, check=False,
                )
                if result.returncode != 1:
                    raise RuntimeError("CLI did not stop after its single allowed action")
                screen.wait_for(master, b"[File read]", row=3)
                screen.wait_for(master, b"[Action budget exhausted]", row=4)
                screen.wait_for(master, b"Outcome: failed")
                os.write(master, b"\x1b")
                wait_for(master, b"\x1b[?1049l")
                if capture.wait(timeout=5) != 0 or termios.tcgetattr(slave) != original:
                    raise RuntimeError("the budget-limited view did not restore the terminal")
                print("Unix PTY: real CLI action budget is shown separately from its failed outcome")
            finally:
                reap(capture)
                os.close(fd)
                os.close(writer)

        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as home:
            fixture = Path(directory, "SYNTHETIC_ONLY-pause.txt")
            fixture.write_text("original", encoding="utf-8")
            checkpoint = Path(directory, "SYNTHETIC_ONLY-saved.json")
            fd, writer = os.pipe()
            try:
                os.set_blocking(fd, False)
                capture = viewer(fd)
                screen = StatusRow(32, rows=(2, 3))
                screen.wait_for(master, b"Waiting for task activity")
                result = subprocess.run(
                    [str(cli), "task", "--no-config", "--json", "--task-outcome-events",
                     "--task-history-events", "--max-actions", "3", "--goal", "saved pause smoke",
                     "--checkpoint-out", str(checkpoint)],
                    input=b"read SYNTHETIC_ONLY-pause.txt\ncontinue\n",
                    stdout=writer, stderr=subprocess.DEVNULL, cwd=directory,
                    env={"HOME": home, "XDG_CONFIG_HOME": str(Path(home) / ".config"), "PATH": os.defpath}, timeout=5, check=False,
                )
                if result.returncode != 0 or not checkpoint.is_file():
                    raise RuntimeError("the real CLI did not save the fixture pause")
                saved = checkpoint.read_bytes()
                os.close(writer)
                writer = None
                screen.wait_for(master, b"[File read]", row=3)
                screen.wait_for(master, b"Outcome: paused")
                os.write(master, b"\x1b")
                wait_for(master, b"\x1b[?1049l")
                if capture.wait(timeout=5) != 0 or termios.tcgetattr(slave) != original:
                    raise RuntimeError("the saved pause viewer did not restore the terminal")
                if checkpoint.read_bytes() != saved or fixture.read_text(encoding="utf-8") != "original":
                    raise RuntimeError("the read-only pause viewer modified the saved task or workspace")
                print("Unix PTY: live viewer shows the real CLI saved pause without resuming it")
            finally:
                reap(capture)
                os.close(fd)
                if writer is not None:
                    os.close(writer)

        # The host explicitly resumes a saved invocation; the viewer observes
        # the host stream (including saved history) and has no resume authority.
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as home:
            previous = Path(directory, "SYNTHETIC_ONLY-before.txt")
            created = Path(directory, "SYNTHETIC_ONLY-after.txt")
            checkpoint = Path(directory, "SYNTHETIC_ONLY-resume.json")
            common = [str(cli), "task", "--no-config", "--json", "--task-outcome-events",
                      "--task-history-events", "--max-actions", "3"]
            isolated = {"cwd": directory, "env": {"HOME": home, "XDG_CONFIG_HOME": str(Path(home) / ".config"), "PATH": os.defpath}}
            stopped = subprocess.run(
                [*common, "--goal", "resume live view fixture", "--checkpoint-out", str(checkpoint)],
                input=b"create SYNTHETIC_ONLY-before.txt original\ncontinue\n",
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5, check=True, **isolated,
            )
            paused = [event for line in stopped.stdout.splitlines()
                      if (event := json.loads(line)).get("type") == "task_outcome"]
            if len(paused) != 1 or paused[0].get("outcome") != "paused":
                raise RuntimeError("the explicit resume fixture did not produce one saved pause")
            if previous.read_text(encoding="utf-8") != "original" or created.exists():
                raise RuntimeError("the saved fixture effects did not match the expected pause")
            saved = checkpoint.read_bytes()
            previous.write_text("edited between invocations", encoding="utf-8")

            fd, writer = os.pipe()
            relay = None
            outcome_events = []
            relayed = []
            try:
                os.set_blocking(fd, False)
                os.set_blocking(writer, False)
                capture = viewer(fd)
                screen = StatusRow(32, rows=(2, 3, 4, 5, 6))
                screen.wait_for(master, b"Waiting for task activity")
                producer = subprocess.Popen(
                    [*common, "--resume", str(checkpoint)],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    **isolated,
                )
                relay = threading.Thread(
                    target=relay_fixture_events,
                    args=(producer.stdout, writer, relayed, outcome_events),
                    daemon=True,
                )
                relay.start()
                writer = None
                producer.stdin.write(b"read SYNTHETIC_ONLY-before.txt\n"
                                     b"create SYNTHETIC_ONLY-after.txt resumed\ncomplete done\n")
                producer.stdin.close()
                if producer.wait(timeout=5) != 0:
                    raise RuntimeError("the real CLI did not complete its explicit resume")
                relay.join(timeout=5)
                if relay.is_alive() or relayed != [("succeeded", False)] or len(outcome_events) != 1:
                    raise RuntimeError("the native viewer did not receive one real resumed outcome")
                outcome = outcome_events[0]
                if (outcome["task_id"] != paused[0]["task_id"]
                        or outcome["turn_id"] == paused[0]["turn_id"]):
                    raise RuntimeError("the resume did not keep the task and start a new turn")
                # The stream projects the earlier create as history, then
                # the new read and create. The unchanged prior file proves
                # that showing the history is not replaying the effects.
                screen.wait_for(master, b"[File created]", row=3)
                screen.wait_for(master, b"[Turn changed]", row=4)
                screen.wait_for(master, b"[File read]", row=5)
                screen.wait_for(master, b"[File created]", row=6)
                screen.wait_for(master, b"Outcome: succeeded")
                os.write(master, b"\x1b")
                wait_for(master, b"\x1b[?1049l")
                if capture.wait(timeout=5) != 0 or termios.tcgetattr(slave) != original:
                    raise RuntimeError("the resumed invocation viewer did not restore the terminal")
                if (checkpoint.read_bytes() != saved
                        or previous.read_text(encoding="utf-8") != "edited between invocations"
                        or created.read_text(encoding="utf-8") != "resumed"):
                    raise RuntimeError("explicit resume replayed a prior action or mutated the checkpoint")
                print("Unix PTY: explicit CLI resume separates the new activity turn without replay")
            finally:
                reap(capture)
                reap(producer)
                if relay is not None:
                    relay.join(timeout=5)
                os.close(fd)
                if writer is not None:
                    os.close(writer)
    finally:
        reap(capture)
        reap(producer)
        os.close(slave)
        os.close(master)
    print("Unix PTY: real CLI activity displayed before its outcome; EOF and partial-frame Escape verified")
    print("Unix PTY: typed file-read activity displayed without raw file contents")
    print("Unix PTY: real CLI file read appears in the live timeline body")
    print("Unix PTY: live timeline stays pinned through activity and follows again at the tail")
    print("Unix PTY: live file change events show fixed labels without their metadata")
    print("Unix PTY: process completion shows only a neutral timeline label")
    print("Unix PTY: synthetic process output stays hidden before completion and outcome")
    print("Unix PTY: live reply limit shown without losing the invocation outcome")
    print("Unix PTY: real CLI created and replaced a fixture file without exposing metadata")
    print("Unix PTY: real CLI text searches show fixed labels without exposing queries or matches")
    print("Unix PTY: real CLI directory activity shows fixed labels without exposing paths or entries")
    print("Unix PTY: real CLI failed action appears separately from the invocation outcome")
    print("Unix PTY: live task transition displayed without inferring an outcome")
    print("Unix PTY: split UTF-8 grapheme restored and displayed in the live reply")
    print("Unix PTY: host drained CLI events to successful outcome after viewer exited")
    print("Unix PTY: invalid live event rejected without echo; terminal restored")
    print("Unix PTY: omitted reply text still rejects terminal controls and restores the terminal")
    print("Unix PTY: two-row live view keeps the outcome and reply visible")
    print("Unix PTY: resizing the live view preserves the observed outcome and reply")


def stall_output(slave):
    # Model a host that no longer reads the PTY. Fill the queue through a
    # separate descriptor without changing flow control or inherited flags.
    writer = os.open(os.ttyname(slave), os.O_WRONLY | os.O_NOCTTY | os.O_NONBLOCK)
    try:
        # The driver can move queued bytes after the first EAGAIN. Allow
        # enough single-byte writes to fill the space it frees, still bounded.
        for size, attempts in ((4096, 512), (1, 65536)):
            for _ in range(attempts):
                try:
                    os.write(writer, b"x" * size)
                except BlockingIOError:
                    break
            else:
                raise RuntimeError("could not fill the terminal output queue within the budget")
    finally:
        os.close(writer)


def smoke_signal(binary, signum, active=False, stall=False):
    master, slave = pty.openpty()
    before = termios.tcgetattr(slave)
    before_flags = fcntl.fcntl(slave, fcntl.F_GETFL)
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
    proc = None
    try:
        # Keep a non-orphaned group for signals with a job-control stop
        # disposition; otherwise an unhandled stop may be silently ignored.
        if signum in (signal.SIGTSTP, signal.SIGTTIN, signal.SIGTTOU):
            command = [
                sys.executable,
                "-c",
                "import os, sys; os.setpgrp(); os.execv(sys.argv[1], sys.argv[1:])",
                str(binary),
                "--take-terminal",
            ]
            grouping = {}
        else:
            command = [str(binary), "--take-terminal"]
            grouping = {"start_new_session": True}
        proc = subprocess.Popen(
            command,
            stdin=slave, stdout=slave, stderr=slave,
            env={**os.environ, "TERM": "xterm-256color"},
            **grouping,
        )
        opening = wait_for(master, b"preview")
        if b"\x1b[?2004h" not in opening:
            raise RuntimeError("preview did not enable bracketed paste before shutdown")
        if active:
            os.write(master, b"stream until shutdown\r")
            wait_for(master, b"scripted")
        if stall:
            stall_output(slave)
        proc.send_signal(signum)
        if not stall:
            closing = wait_for(master, b"\x1b[?1049l")
            if b"\x1b[?2004l" not in closing:
                raise RuntimeError(f"{signum.name} left bracketed paste enabled")
        status = proc.wait(timeout=5)
        # A PTY driver may make room internally even without a master read.
        expected = {1, 128 + signum} if stall else {128 + signum}
        after = termios.tcgetattr(slave)
        if (
            sys.platform == "darwin"
            and after[3] == (before[3] | termios.PENDIN)
            and after[3] != before[3]
            and after[:3] == before[:3]
            and after[4:] == before[4:]
        ):
            # XNU sets transient PENDIN when ICANON is restored. FIONREAD
            # processes this pending-input state without changing TTY settings.
            pending = fcntl.ioctl(slave, termios.FIONREAD, struct.pack("i", 0))
            if struct.unpack("i", pending)[0] != 0:
                raise RuntimeError("unexpected input remained after terminal shutdown")
            after = termios.tcgetattr(slave)
        if status not in expected or after != before:
            raise RuntimeError(
                f"{signum.name} did not restore input (stall={stall}, exit={status}); "
                f"termios before={before!r}, after={after!r}"
            )
        if fcntl.fcntl(slave, fcntl.F_GETFL) != before_flags:
            raise RuntimeError("TUI changed the launcher's terminal descriptor flags")
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        os.close(slave)
        os.close(master)


def smoke_blocked_shutdown_signals(binary):
    master, slave = pty.openpty()
    try:
        before = termios.tcgetattr(slave)
        for signum in (
            signal.SIGHUP, signal.SIGINT, signal.SIGQUIT, signal.SIGTERM,
            signal.SIGTSTP, signal.SIGTTIN, signal.SIGTTOU,
        ):
            for args in ([], ["--take-terminal"]):
                previous = signal.pthread_sigmask(signal.SIG_BLOCK, {signum})
                try:
                    refused = subprocess.run(
                        [str(binary), *args], stdin=slave, stdout=slave,
                        stderr=subprocess.PIPE, start_new_session=True, timeout=5,
                        check=False,
                    )
                finally:
                    signal.pthread_sigmask(signal.SIG_SETMASK, previous)
                detail = f"launcher blocks required shutdown signal {int(signum)}".encode()
                if (
                    refused.returncode != 1
                    or detail not in refused.stderr
                    or select.select([master], [], [], 0)[0]
                    or termios.tcgetattr(slave) != before
                ):
                    raise RuntimeError(
                        f"did not refuse blocked {signum.name} before takeover for {args}"
                    )
    finally:
        os.close(slave)
        os.close(master)


def smoke_stalled_stderr(binary):
    read_fd, write_fd = os.pipe()
    try:
        os.set_blocking(write_fd, False)
        # Keep the reader open without draining it, and restore blocking mode
        # before launching the child so the original error path would hang.
        for size in (4096, 1):
            for _ in range(512):
                try:
                    os.write(write_fd, b"x" * size)
                except BlockingIOError:
                    break
            else:
                raise RuntimeError("could not fill the diagnostic pipe within the budget")
        os.set_blocking(write_fd, True)
        # Snapshot what the child actually inherits. Darwin can expose a
        # kernel bookkeeping flag set by the parent while prefilling the pipe.
        before = fcntl.fcntl(write_fd, fcntl.F_GETFL)
        if before & os.O_NONBLOCK:
            raise RuntimeError("the full diagnostic pipe must be blocking at launch")
        refused = subprocess.run(
            [str(binary)], stderr=write_fd, timeout=5, check=False,
        )
        after = fcntl.fcntl(write_fd, fcntl.F_GETFL)
        if refused.returncode != 1 or after != before:
            raise RuntimeError(
                f"unexpected diagnostic exit {refused.returncode}; "
                f"stderr flags before={before:#x}, after={after:#x}"
            )
        smoke_launcher_requires_viewer(binary, stderr=write_fd)
        if fcntl.fcntl(write_fd, fcntl.F_GETFL) != before:
            raise RuntimeError("launcher did not preserve the caller's stderr flags")
        print("Unix PTY: task launcher exits on setup failure with stalled diagnostics")
    finally:
        os.close(write_fd)
        os.close(read_fd)


def smoke_local_read(binary, measure=False):
    with tempfile.TemporaryDirectory() as directory:
        parent = Path(directory).resolve()
        root = parent / "workspace"
        root.mkdir()
        (root / "ok.txt").write_text("SYNTHETIC_ONLY", encoding="utf-8")
        suffix = "thai-clipboard.txt"
        pasted_path = f"ก้ {suffix}"
        (root / pasted_path).write_text("SYNTHETIC_ONLY", encoding="utf-8")
        outside = parent / "outside.txt"
        outside.write_text("SYNTHETIC_ONLY", encoding="utf-8")
        (root / "link.txt").symlink_to(outside)
        master, slave = pty.openpty()
        before = termios.tcgetattr(slave)
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
        proc = None
        try:
            start = time.monotonic() if measure else None
            proc = subprocess.Popen(
                [str(binary), "--take-terminal", "--read-local", str(root)],
                stdin=slave,
                stdout=slave,
                stderr=slave,
                start_new_session=True,
                env={**os.environ, "TERM": "xterm-256color"},
            )
            screen = StatusScreen(80, 24)
            wait_for_screen_text(master, screen, "Local read (read-only)")
            wait_for_screen_text(master, screen, "Workspace-relative file path")
            if start is not None:
                report_linux_measurement(
                    "Local read, idle composer", binary, proc.pid,
                    (time.monotonic() - start) * 1000,
                )

            # Pasting a newline must be rejected as one path and retain the draft.
            os.write(master, b"\x1b[200~ok.txt\nextra\x1b[201~\r")
            wait_for_screen_text(master, screen, "Enter one valid workspace-relative file path.")
            if "extra" not in " ".join(screen.text_tail()):
                raise RuntimeError("rejected multiline path was not retained in the composer")
            os.write(master, b"\x7f" * 32 + b"link.txt\r")
            wait_for_screen_text(master, screen, "Read failed")
            wait_for_screen_text(master, screen, "[Action failed]")
            if "SYNTHETIC_ONLY" in " ".join(screen.text_tail()):
                raise RuntimeError("outside symlink failure disclosed fixture file contents")

            # A denied path cannot block a subsequent workspace-relative read.
            os.write(master, b"ok.txt\r")
            wait_for_screen_text(master, screen, "Read completed")
            wait_for_screen_text(master, screen, "[File read]")
            if "SYNTHETIC_ONLY" in " ".join(screen.text_tail()):
                raise RuntimeError("local read exposed fixture contents instead of its event summary")
            os.write(master, b"missing.txt\r")
            wait_for_screen_text(master, screen, "Read failed")

            # Keep the prior failure visible while editing a pasted Thai path.
            os.write(master, b"\x1b[200~" + pasted_path.encode("utf-8") + b"\x1b[201~")
            wait_for_screen_text(master, screen, suffix)
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 9, 32, 0, 0))
            proc.send_signal(signal.SIGWINCH)
            screen.resize(32, 9)
            screen.feed(wait_for(master, b"\x1b[?2026l"))
            if suffix not in " ".join(screen.text_tail()) or "Read failed" not in " ".join(screen.text_tail()):
                raise RuntimeError("compact local composer lost its pasted name or previous result")
            os.write(master, b"\x1b[DZ")
            edited = pasted_path[:-1] + "Z" + pasted_path[-1:]
            wait_for_screen_text(master, screen, edited)
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
            proc.send_signal(signal.SIGWINCH)
            screen.resize(80, 24)
            screen.feed(wait_for(master, b"\x1b[?2026l"))
            if edited not in " ".join(screen.text_tail()) or "Read failed" not in " ".join(screen.text_tail()):
                raise RuntimeError("expanded local composer lost its caret edit or previous result")

            os.write(master, b"\x7f")
            wait_for_screen_text(master, screen, pasted_path)
            os.write(master, b"\r")
            wait_for_screen_text(master, screen, "Read completed")
            if "SYNTHETIC_ONLY" in " ".join(screen.text_tail()):
                raise RuntimeError("successful local read disclosed fixture file contents")
            os.write(master, b"\x1b")
            wait_for(master, b"\x1b[?1049l")
            if proc.wait(timeout=5) != 0 or termios.tcgetattr(slave) != before:
                raise RuntimeError("local read did not restore the terminal")
        finally:
            if proc is not None and proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            os.close(master)
            os.close(slave)
    print("Unix PTY: local read rejects multiline and outside-symlink paths, then recovers in workspace")
    print("Unix PTY: pasted Thai path, caret edits, and prior result survive resize until Enter")

def smoke_follow_launcher_output_options(binary):
    """Use a synthetic producer to verify opt-in wiring, not provider support."""
    script = Path(__file__).with_name("follow-cli-task.py")
    with tempfile.TemporaryDirectory() as directory:
        cli = Path(directory) / "fixture-cli"
        # Packaged smoke intentionally starts without interpreters on PATH.
        # Reuse the test runner's interpreter; the shell only quotes argv.
        producer_fixture = (
            "import json, os, sys, time\n"
            "from pathlib import Path\n"
            "args = sys.argv[1:]\n"
            "assert args[:7] == ['task', '--json', '--task-start-event', '--task-history-events',"
            " '--task-outcome-events', '--permission-mode', 'ask']\n"
            "assert args[7:11] == ['--provider', 'groq', '--model', 'fixture-model']\n"
            "assert args[11] == '--workspace' and args[13:17] == ['--max-actions', '4', '--goal', 'fixture']\n"
            "opts = args[17:]\n"
            "assert opts == json.loads(os.environ['EXPECTED_FLAGS'])\n"
            "task = '00000000-0000-4000-8000-000000000001'\n"
            "turn = '00000000-0000-4000-8000-000000000002'\n"
            "events = [dict(type='turn_started')]\n"
            "if '--task-model-usage-events' in opts:\n"
            "    events.append(dict(type='task_model_usage_final', decision=1, attempt=1,"
            " provider='groq', model='SYNTHETIC_ONLY', completion_tokens=0, total_tokens=12))\n"
            "if '--stream-text-jsonl' in opts:\n"
            "    events.append(dict(type='text_delta', item_id='fixture-reply', text='EARLY-FIXTURE-TEXT'))\n"
            "for sequence, event in enumerate(events, 1):\n"
            "    print(json.dumps(dict(version=1, sequence=sequence, task_id=task, turn_id=turn, **event)),"
            " flush=True)\n"
            "if '--stream-text-jsonl' in opts:\n"
            "    deadline = time.monotonic() + 15\n"
            "    while not (Path(args[12]) / 'shown').is_file():\n"
            "        assert time.monotonic() < deadline, 'viewer never showed the prefix'\n"
            "        time.sleep(0.01)\n"
            "print(json.dumps(dict(version=1, sequence=len(events) + 1, task_id=task,"
            " turn_id=turn, type='task_outcome', outcome='succeeded')), flush=True)\n"
        )
        cli.write_text(
            f'#!/bin/sh\nexec {shlex.quote(sys.executable)} -I -S -c {shlex.quote(producer_fixture)} "$@"\n',
            encoding="utf-8",
        )
        cli.chmod(0o700)
        runtime_path = Path(directory) / "empty-path"
        runtime_path.mkdir()
        for usage, stream in ((False, False), (True, False), (False, True), (True, True)):
            shown = Path(directory) / "shown"
            shown.unlink(missing_ok=True)
            master, slave = pty.openpty()
            proc = None
            try:
                original = termios.tcgetattr(slave)
                fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
                command = [sys.executable, str(script), "--cli", str(cli), "--tui", str(binary),
                           "--workspace", directory, "--provider", "groq", "--model",
                           "fixture-model", "--goal", "fixture"]
                options = [flag for enabled, flag in (
                    (usage, "--task-model-usage-events"), (stream, "--stream-text-jsonl")
                ) if enabled]
                command.extend(options)
                proc = subprocess.Popen(
                    command, stdin=slave, stdout=slave, stderr=slave,
                    start_new_session=True,
                    env={"HOME": directory, "PATH": str(runtime_path), "TERM": "xterm-256color",
                         "EXPECTED_FLAGS": json.dumps(options)},
                )
                screen = StatusScreen(80, 24)
                if stream:
                    # The producer waits for this receipt before it can emit an outcome.
                    screen.feed(wait_for(master, b"EARLY-FIXTURE-TEXT"))
                    shown.touch()
                wait_for_screen(master, screen, 2, "Outcome: succeeded")
                if usage:
                    wait_for_screen(master, screen, 2, "out 0 total 12")
                os.write(master, b"\x1b")
                wait_for(master, b"\x1b[?1049l")
                if proc.wait(timeout=5) != 0 or termios.tcgetattr(slave) != original:
                    raise RuntimeError("launcher output opt-ins did not preserve outcome or terminal")
            finally:
                if proc is not None and proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=5)
                os.close(slave)
                os.close(master)
    print("Unix PTY: launcher relays opt-in text before outcome and token reports only when requested")


def smoke_launcher_requires_viewer(binary, *, stderr=subprocess.PIPE):
    script = Path(__file__).with_name("follow-cli-task.py")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        cli = root / "cli-sentinel"
        marker = root / "started"
        cli.write_text('#!/bin/sh\nprintf started > "$HOME/started"\n')
        cli.chmod(0o700)
        master, slave = pty.openpty()
        try:
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 9, 32, 0, 0))
            before = termios.tcgetattr(slave)
            # The actual viewer refuses takeover when SIGQUIT is blocked.
            # The harmless CLI sentinel records whether it was ever started.
            previous = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGQUIT})
            try:
                refused = subprocess.run(
                    [sys.executable, "-B", str(script), "--cli", str(cli), "--tui", str(binary),
                     "--provider", "unused", "--model", "unused", "--workspace", directory,
                     "--goal", "This task must not start"],
                    stdin=slave, stdout=slave, stderr=stderr, start_new_session=True,
                    env={"HOME": directory, "PATH": os.defpath, "TERM": "xterm-256color"},
                    timeout=10, check=False,
                )
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, previous)
            if (
                refused.returncode != 1
                or (
                    stderr == subprocess.PIPE
                    and (
                        b"launcher blocks required shutdown signal" not in refused.stderr
                        or b"no CLI task was started" not in refused.stderr
                    )
                )
                or marker.exists()
                or select.select([master], [], [], 0)[0]
                or termios.tcgetattr(slave) != before
            ):
                raise RuntimeError("launcher did not refuse an unready viewer without starting a CLI")
        finally:
            os.close(slave)
            os.close(master)
    if stderr == subprocess.PIPE:
        print("Unix PTY: task launcher requires a ready viewer before starting the CLI")


def smoke_follow_launcher(binary, cli, *, detach_key=b"\x1b", hangup=False, provider_error=False):
    script = Path(__file__).with_name("follow-cli-task.py")
    replies = [None if provider_error else ("complete_task", {"result": "fixture completed"})]
    with tempfile.TemporaryDirectory() as directory, OllamaFixture(replies) as model:
        root = Path(directory)
        viewer_exit = root / "viewer-exit"
        launcher = [sys.executable, "-B", str(script)]
        if detach_key == b"\x03":
            # Observe the real viewer from its direct parent without wrapping
            # the viewer or changing which process owns terminal cleanup.
            probe = """
import pathlib, runpy, subprocess, sys, threading

destination = pathlib.Path(sys.argv.pop(1))
sys.argv.pop(0)

def record_viewer_exit(process):
    pending = destination.with_suffix(".pending")
    pending.write_text(str(process.wait()), encoding="ascii")
    pending.replace(destination)

class ObservedChild(subprocess.Popen):
    def __init__(self, command, *args, **kwargs):
        super().__init__(command, *args, **kwargs)
        if command[1:2] == ["--take-terminal"]:
            threading.Thread(target=record_viewer_exit, args=(self,), daemon=True).start()

subprocess.Popen = ObservedChild
runpy.run_path(sys.argv[0], run_name="__main__")
"""
            launcher = [sys.executable, "-B", "-c", probe, str(viewer_exit), str(script)]
        work = root / "work"
        work.mkdir()
        config = root / "rejentt"
        config.mkdir(mode=0o700)
        profile = config / "provider-profiles.json"
        with os.fdopen(os.open(profile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            json.dump({"version": 1, "profiles": [{
                "id": "tui-fixture", "label": "Local fixture", "enabled": True,
                "protocol": "ollama-chat", "endpoint": model.endpoint,
            }]}, f)
        master, slave = pty.openpty()
        original = termios.tcgetattr(slave)
        process = None
        try:
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 9, 32, 0, 0))
            process = subprocess.Popen(
                [*launcher, "--cli", str(cli), "--tui", str(binary),
                 "--provider", "tui-fixture", "--model", "fixture-model", "--workspace",
                 str(work), "--goal", "Complete the fixture", "--max-actions", "1"],
                stdin=slave, stdout=slave,
                stderr=subprocess.PIPE if provider_error else slave, start_new_session=True,
                env={"HOME": directory, "XDG_CONFIG_HOME": directory,
                     "PATH": os.defpath, "TERM": "xterm-256color"},
            )
            screen = StatusRow(32)
            screen.feed(wait_for(master, b"read-only"))
            screen.wait_for(master, b"Task running")
            if hangup:
                # Confirm the separate CLI connected before stopping only
                # the launcher. No reply is sent in this scenario.
                model.socket.settimeout(5)
                connection, _ = model.get_request()
                with connection:
                    connection.settimeout(5)
                    if not connection.recv(8192):
                        raise RuntimeError("fixture CLI did not send its request")
                    process.send_signal(signal.SIGHUP)
                    if process.wait(timeout=8) != 128 + signal.SIGHUP:
                        raise RuntimeError("launcher did not finish handled hangup cleanup")
                    try:
                        for _ in range(8):
                            if not connection.recv(8192):
                                break
                        else:
                            raise RuntimeError("hangup did not close the CLI connection")
                    except ConnectionResetError:
                        pass
                if termios.tcgetattr(slave) != original or list(work.iterdir()):
                    raise RuntimeError("hangup did not preserve the terminal and workspace")
            else:
                os.write(master, detach_key)
                wait_for(master, b"\x1b[?1049l")
                if detach_key == b"\x03":
                    deadline = time.monotonic() + 5
                    while not viewer_exit.exists() and process.poll() is None and time.monotonic() < deadline:
                        time.sleep(0.01)
                    if not viewer_exit.exists() or viewer_exit.read_text(encoding="ascii") != "130":
                        raise RuntimeError("viewer did not exit with Ctrl+C before the provider reply")
                if process.poll() is not None or termios.tcgetattr(slave) != original:
                    raise RuntimeError("launcher did not preserve the detached task or terminal")
                # Release the fixture only after the viewer has detached and
                # the launcher is still responsible for the pending CLI.
                model.step(1)
                if provider_error:
                    _, diagnostics = process.communicate(timeout=5)
                    expected = b"Rejentt CLI exited with status 1; use the CLI directly for diagnostics."
                    end = b"<detached-failure-output-end>"
                    if os.write(slave, end) != len(end):
                        raise RuntimeError("could not mark the detached launcher output")
                    tail = wait_for(master, end, timeout=5)
                    if (
                        process.returncode != 1
                        or diagnostics.splitlines() != [expected]
                        or b"SYNTHETIC_ONLY-provider-unavailable" in tail
                    ):
                        raise RuntimeError("launcher did not preserve failure without raw diagnostics")
                elif process.wait(timeout=5) != 0:
                    raise RuntimeError("launcher did not drain the detached task to a clean exit")
                if termios.tcgetattr(slave) != original or list(work.iterdir()):
                    raise RuntimeError("detached task changed the terminal or workspace")
        finally:
            if process is not None and process.poll() is None:
                process.terminate()
                process.wait(timeout=5)
            os.close(slave)
            os.close(master)
    if hangup:
        print("Unix PTY: task launcher closes the separate CLI connection on host hangup")
    elif provider_error:
        print("Unix PTY: task launcher returns the CLI failure after viewer exit without raw diagnostics")
    elif detach_key == b"\x03":
        print("Unix PTY: viewer Ctrl+C detaches while the task launcher drains the CLI successfully")
    else:
        print("Unix PTY: task launcher restores the terminal and drains the CLI after viewer exit")


def smoke_command_palette(binary):
    master, slave = pty.openpty()
    before = termios.tcgetattr(slave)
    process = None
    workspace = tempfile.TemporaryDirectory(prefix="rejentt-chat-pty-")
    try:
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
        process = launch(
            binary,
            slave,
            ("--take-terminal", "--chat", workspace.name),
            {"HOME": workspace.name, "XDG_CONFIG_HOME": workspace.name},
            unset_env=("REJENTT_CONFIG",),
        )
        screen = StatusScreen(80, 24)
        wait_for_screen(master, screen, 23, "Manual model required")
        os.write(master, b"draft")
        wait_for_screen(master, screen, 20, "draft")

        # Open the shared command dialog from the live runtime chat. The menu
        # must own input while leaving the underlying composer mounted.
        os.write(master, b"\x10")
        wait_for_screen(master, screen, 8, "Search commands")
        os.write(master, b"no-such-command-zq")
        wait_for_screen(master, screen, 10, "No results found")
        os.write(master, b"\r")
        os.write(master, b"x")
        wait_for_screen(master, screen, 8, "no-such-command-zqx")
        if "draftx" in screen.row_text(20):
            raise RuntimeError("command search input leaked into the suspended composer")

        # Escape closes the dialog and restores composer focus and its draft.
        os.write(master, b"\x1b")
        screen.feed(wait_for(master, b"\x1b[?2026l"))
        if "Search commands" in screen.row_text(8):
            raise RuntimeError("Escape did not close the command dialog")
        wait_for_screen_text(master, screen, "A native workspace for agent tasks")
        os.write(master, b"Y")
        wait_for_screen(master, screen, 20, "draftY")
        if "draftxY" in screen.row_text(20):
            raise RuntimeError("closing command search did not restore the original draft and focus")
        os.write(master, "ก้".encode("utf-8"))
        wait_for_screen(master, screen, 20, "draftYก้")
        os.write(master, b"\x7f")
        wait_for_screen(master, screen, 20, "draftY")
        os.write(master, b"\x0fsecond")
        wait_for_screen_text(master, screen, "second")
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 9, 32, 0, 0))
        process.send_signal(signal.SIGWINCH)
        screen.resize(32, 9)
        screen.feed(wait_for(master, b"\x1b[?2026l"))
        if "second" not in " ".join(screen.text_tail()):
            raise RuntimeError("multiline Thai composer did not survive compact resize")
        os.write(master, b"\x1b[DZ")
        wait_for_screen_text(master, screen, "seconZd")
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
        process.send_signal(signal.SIGWINCH)
        screen.resize(80, 24)
        screen.feed(wait_for(master, b"\x1b[?2026l"))
        if "draftY" not in " ".join(screen.text_tail()) or "seconZd" not in " ".join(screen.text_tail()):
            raise RuntimeError("multiline Thai draft or post-resize caret edit was lost")
        os.write(master, b"\x03")
        wait_for(master, b"\x1b[?1049l")
        if process.wait(timeout=5) != 0 or termios.tcgetattr(slave) != before:
            raise RuntimeError("command palette did not restore the terminal")
    finally:
        if process is not None and process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        workspace.cleanup()
        os.close(master)
        os.close(slave)
    print("Unix PTY: command dialog restores draft focus; Thai multiline draft and caret survive resize")


def smoke_configured_model_picker(binary):
    refused = subprocess.run(
        [str(binary), "--take-terminal", "--pick-model"], input=b"",
        capture_output=True, timeout=5, check=False,
    )
    if refused.returncode == 0 or refused.stdout or b"requires an interactive terminal" not in refused.stderr:
        raise RuntimeError("noninteractive model picker must refuse before taking over a terminal")
    for available in (False, True):
        with tempfile.TemporaryDirectory() as directory:
            master, slave = pty.openpty()
            process = None
            try:
                original = termios.tcgetattr(slave)
                fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 18, 80, 0, 0))
                settings = Path(directory) / "settings"
                environment = {
                    "HOME": directory,
                    "XDG_CONFIG_HOME": str(settings),
                    "TERM": "xterm-256color",
                }
                if available:
                    environment["OPENAI_API_KEY"] = "synthetic-picker-key-not-sent"
                process = subprocess.Popen(
                    [str(binary), "--take-terminal", "--pick-model"],
                    stdin=slave, stdout=slave, stderr=slave,
                    start_new_session=True, env=environment,
                )
                if available:
                    output = wait_for(master, b"\x1b[?2026l")
                    screen = StatusScreen(80, 18)
                    screen.feed(output)
                    if "OpenAI" not in " ".join(screen.text_tail()):
                        raise RuntimeError("configured picker did not show the available provider")
                    # The provider row selects its validated configured route.
                    os.write(master, b"\x1b[B\r")
                    # The receipt must follow restoration, not just coexist with it.
                    restored = wait_for(master, b"}\r\n")
                    close = restored.index(b"}\r\n") + 1
                    start = restored.rfind(b"{", 0, close)
                    screen_end = restored.find(b"\x1b[?1049l")
                    if screen_end < 0 or start <= screen_end:
                        raise RuntimeError("picker returned a route before restoring the terminal")
                    if json.loads(restored[start:close]) != {"model": "gpt-4.1", "provider": "openai"}:
                        raise RuntimeError("picker returned the wrong provider/model pair")
                    output += restored
                else:
                    output = wait_for(master, b"\x1b[?2026l")
                    screen = StatusScreen(80, 18)
                    screen.feed(output)
                    if "Connect a provider" not in " ".join(screen.text_tail()):
                        raise RuntimeError("empty model picker did not offer provider setup")
                    os.write(master, b"\x1b")
                    output += wait_for(master, b"\x1b[?1049l")
                    if b'"provider":' in output:
                        raise RuntimeError("empty picker returned a route")
                if process.wait(timeout=5) != 0:
                    raise RuntimeError("unexpected picker exit status")
                if termios.tcgetattr(slave) != original or settings.exists():
                    raise RuntimeError("picker changed the terminal or created settings")
                if b"synthetic-picker-key-not-sent" in output:
                    raise RuntimeError("picker disclosed a credential")
            finally:
                if process is not None and process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)
                os.close(master)
                os.close(slave)
    print("Unix PTY: configured picker returns the exact pair, with no settings writes")


SAVED_CHAT_FOOTER = b" ollama / fixture-model | Ask   Enter: send | Ctrl+O: newline | Esc: exit"
SELECTED_CHAT_FOOTER = b" openai / gpt-4.1 | Ask   Enter: send | Ctrl+O: newline | Esc: exit"


def smoke_chat_model_modal(binary, *, capture_dispatch=False):
    """Only the Rust test binary may submit after selecting a synthetic hosted route."""
    cases = ("palette", "slash") if capture_dispatch else ("cancel", "palette", "slash")
    for case in cases:
        choose = case != "cancel"
        with tempfile.TemporaryDirectory() as directory, OllamaFixture(
            [] if choose else [("complete_task", {"result": "fixture completed"})],
            port=11434,
            literal_goal=None if choose else "abXcd",
            expected_streaming=True,
        ) as fixture:
            root = Path(directory)
            config = root / "config.toml"
            saved = 'provider = "ollama"\nmodel = "fixture-model"\n'
            config.write_text(saved, encoding="utf-8")
            workspace = root / "workspace"
            workspace.mkdir()
            master, slave = pty.openpty()
            original = termios.tcgetattr(slave)
            process = None
            try:
                fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
                command = [str(binary), "--take-terminal", "--chat", str(workspace)]
                if capture_dispatch:
                    command = [str(binary), "--ignored", "--exact",
                               "local_read::terminal_tests::selected_session_dispatch_fixture", "--nocapture"]
                process = subprocess.Popen(
                    command, cwd=workspace if capture_dispatch else None,
                    stdin=slave, stdout=slave, stderr=subprocess.PIPE if capture_dispatch else slave,
                    start_new_session=True,
                    env={"HOME": directory, "XDG_CONFIG_HOME": directory, "REJENTT_CONFIG": str(config),
                         "PATH": os.defpath, "TERM": "xterm-256color",
                         "OPENAI_API_KEY": "synthetic-picker-not-for-network"},
                )
                screen = StatusRow(80, rows=(2, 3, 7, 9, 10, 11, 12, 22, 23), track_box=True)
                screen.wait_for(master, SAVED_CHAT_FOOTER, row=23)
                def wait_draft_at_caret():
                    deadline = time.monotonic() + 5
                    while b"abcd" not in bytes(screen.rows[22]) or (screen.row, screen.column) != (22, 6):
                        remaining = max(0, deadline - time.monotonic())
                        if not select.select([master], [], [], remaining)[0]:
                            raise RuntimeError(f"draft or caret missing: {screen.rows[22]!r}, col={screen.column}")
                        screen.feed(os.read(master, 4096))

                if case == "slash":
                    os.write(master, b"/model")
                    deadline = time.monotonic() + 5
                    while b"/model" not in bytes(screen.rows[22]):
                        if not select.select([master], [], [], max(0, deadline - time.monotonic()))[0]:
                            raise RuntimeError("literal /model did not reach the composer")
                        screen.feed(os.read(master, 4096))
                else:
                    os.write(master, b"abcd\x1b[D\x1b[D")
                    wait_draft_at_caret()
                    os.write(master, b"\x10m")
                    screen.feed(wait_for(master, b"Models"))
                os.write(master, b"\r")
                screen.feed(wait_for(master, b"Enter: choose"))
                os.write(master, b"gpt-4.1")
                screen.wait_for(master, b"> openai / gpt-4.1", row=9, contains=True)
                if b"Configured models" not in screen.rows[7] or b"Ask" not in screen.rows[23]:
                    raise RuntimeError("model picker replaced the chat instead of overlaying it")
                if case != "slash" and b"abcd" not in screen.rows[22]:
                    raise RuntimeError("model picker replaced the underlying draft")

                if choose:
                    # The Rust harness captures dispatch before any provider call.
                    # A legacy PTY reports both CRs from a single write as Press.
                    os.write(master, b"\r\r" if capture_dispatch else b"\r")
                    if capture_dispatch and select.select([process.stderr, fixture.socket], [], [], 0.30)[0]:
                        raise RuntimeError("prequeued Enter submitted the preserved draft")
                    screen.wait_for(master, SELECTED_CHAT_FOOTER, row=23)
                    if case == "palette":
                        wait_draft_at_caret()
                    if capture_dispatch:
                        # Enter after the selected route and caret are visible is intentional.
                        os.write(master, b"X\r")
                        screen.wait_for(master, b" Rejentt: No task outcome available.", row=3)
                        screen.wait_for(master, SELECTED_CHAT_FOOTER, row=23)
                else:
                    os.write(master, b"\x1b")
                    screen.wait_for(master, b"> m", row=11, contains=True)
                    screen.wait_for(master, b"> Models", row=12, contains=True)
                    os.write(master, b"\x1b")
                    screen.wait_for(master, SAVED_CHAT_FOOTER, row=23)
                    wait_draft_at_caret()
                    if select.select([fixture.socket], [], [], 0.15)[0]:
                        raise RuntimeError("cancelling the model menu queued a request before submit")
                    os.write(master, b"X\r")
                    fixture.step(1, expected_metadata_requests=1)
                    screen.wait_for(master, b" Rejentt: fixture completed", row=3)
                    screen.wait_for(master, SAVED_CHAT_FOOTER, row=23)
                    # The first reply replaced the welcome text. Switch without
                    # submitting again; the footer must still track the selection.
                    # Let the TUI consume the command before sending Enter. A
                    # combined PTY write can race the input loop after a streamed
                    # reply and leave the model picker unopened on macOS.
                    os.write(master, b"/model")
                    screen.wait_for(master, b"/model", row=22, contains=True)
                    os.write(master, b"\r")
                    wait_for(master, b"Enter: choose", screen=screen)
                    os.write(master, b"gpt-4.1")
                    screen.wait_for(master, b"> openai / gpt-4.1", row=9, contains=True)
                    os.write(master, b"\r")
                    screen.wait_for(master, SELECTED_CHAT_FOOTER, row=23)
                    screen.wait_for(master, b" Rejentt: fixture completed", row=3)
                if select.select([fixture.socket], [], [], 0.15)[0]:
                    raise RuntimeError("the model menu left an unexpected request queued")
                os.write(master, b"\x1b")
                wait_for(master, b"\x1b[?1049l")
                if (
                    process.wait(timeout=5) != 0
                    or termios.tcgetattr(slave) != original
                    or config.read_text(encoding="utf-8") != saved
                    or any(workspace.iterdir())
                    or fixture.request_count != int(not choose)
                    or (capture_dispatch and process.stderr.read() != case.encode() + b"\n")
                ):
                    raise RuntimeError("model menu changed saved settings, terminal or task scope")
            finally:
                if process is not None and process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)
                os.close(master)
                os.close(slave)
    if capture_dispatch:
        print("Unix PTY: queued Enter cannot submit the draft; intentional Enter reached the captured route once")
    else:
        print("Unix PTY: chat model modal keeps draft/caret and switches only the current session")


def smoke_first_connection(binary, cli):
    """Confirm once, check the CLI view and restart against owned loopback."""
    for local in (False, True):
        exercise_first_connection(binary, cli, local)
    print("Unix PTY: connection cancellation, resize, restart and environment removal verified")


def exercise_first_connection(binary, cli, local):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        workspace = root / "workspace"
        workspace.mkdir()
        config = root / "rejentt" / "config.toml"
        empty = b" No manual model selected. /connect or rejentt setup."
        marker = "SYNTHETIC_ONLY"
        cases = ("cancel", "save", "restart")
        if not local:
            cases += ("removed",)
        for case in cases:
            master, slave = pty.openpty()
            original = termios.tcgetattr(slave)
            process = None
            try:
                fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
                env = {"HOME": directory, "XDG_CONFIG_HOME": directory, "PATH": os.defpath,
                       "TERM": "xterm-256color"}
                if not local and case != "removed":
                    env["OPENAI_API_KEY"] = marker
                process = subprocess.Popen(
                    [str(binary), "--take-terminal", "--chat", str(workspace)],
                    stdin=slave, stdout=slave, stderr=slave, start_new_session=True, env=env,
                )
                screen = StatusRow(80, rows=(1, 2, 3, 4, 7, 9, 10, 11, 12, 22, 23), track_box=True)
                def wait_for_draft(text, column):
                    deadline = time.monotonic() + 5
                    while screen.rows[22].strip() != text or (screen.row, screen.column) != (22, column):
                        if not select.select([master], [], [], max(0, deadline - time.monotonic()))[0]:
                            raise RuntimeError("connect draft or caret not restored")
                        screen.feed(os.read(master, 4096))

                if case == "removed":
                    screen.wait_for(master, SELECTED_CHAT_FOOTER, row=23)
                    os.write(master, b"/model")
                    wait_for_draft(b"/model", 10)
                    os.write(master, b"\r")
                    screen.feed(wait_for(master, b"setup."))
                    os.write(master, b"\x1b")
                    # The footer is also visible behind the picker. Wait
                    # for the returned composer caret before pressing Esc
                    # again, so the terminal cannot decode the two as Alt+Esc.
                    screen.wait_for(master, SELECTED_CHAT_FOOTER, row=23, cursor=(22, 4))
                elif case == "restart":
                    screen.wait_for(master, SAVED_CHAT_FOOTER if local else SELECTED_CHAT_FOOTER, row=23)
                else:
                    screen.wait_for(master, empty, row=2, contains=True)
                    if case == "cancel":
                        os.write(master, b"abcd\x1b[D\x1b[D")
                        wait_for_draft(b"abcd", 6)
                        os.write(master, b"\x10connect")
                        screen.feed(wait_for(master, b"Connect"))
                    else:
                        os.write(master, b"/connect")
                        wait_for_draft(b"/connect", 12)
                    os.write(master, b"\r")
                    screen.feed(wait_for(master, b"Enter: choose"))
                    if b"Connect: required key" not in screen.rows[7] or not any(
                        empty in screen.rows[row] for row in (1, 2, 3, 4)
                    ):
                        raise RuntimeError("connection picker must be centered over the chat")
                    if local:
                        # Missing hosted configuration must keep the modal isolated.
                        os.write(master, b"openai")
                        screen.wait_for(master, b"> openai / OPENAI_API_KEY", row=9, contains=True)
                        os.write(master, b"\r")
                        screen.feed(wait_for(master, b"First default"))
                        os.write(master, b"gpt-4.1")
                        screen.wait_for(master, b"> openai / gpt-4.1", row=9, contains=True)
                        os.write(master, b"\r")
                        screen.wait_for(master, b"Set OPENAI_API_KEY before starting chat.", row=7, contains=True)
                        screen.wait_for(master, b"Enter: providers | Esc: cancel", row=9, contains=True)
                        os.write(master, b"\x1b[200~ignored-fixture\x1b[201~\r")
                        screen.feed(wait_for(master, b"Enter: choose"))
                        os.write(master, b"ollama")
                        screen.wait_for(master, b"> ollama / manual local model", row=9, contains=True)
                        os.write(master, b"\r")
                        screen.wait_for(master, b"No probe or download.", row=9, contains=True)
                        os.write(master, b"\x1b[200~fixture-model\x1b[201~")
                        screen.feed(wait_for(master, b"fixture-model"))
                    else:
                        os.write(master, b"openai")
                        screen.wait_for(master, b"> openai / OPENAI_API_KEY", row=9, contains=True)
                        os.write(master, b"\r")
                        screen.feed(wait_for(master, b"First default"))
                        os.write(master, b"gpt-4.1")
                        screen.wait_for(master, b"> openai / gpt-4.1", row=9, contains=True)
                    os.write(master, b"\r")
                    screen.wait_for(master, b"Y: save default | Esc: cancel", row=10, contains=True)
                    if case == "cancel":
                        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 5, 24, 0, 0))
                        process.send_signal(signal.SIGWINCH)
                        screen.wait_for(master, b"Widen to save. Esc: canc", row=1)
                        # Escape follows the denied key in the same input queue.
                        # Wait for the modal to close before resizing the PTY.
                        os.write(master, b"y\x1b")
                        screen.wait_for(master, b"> connect", row=2, contains=True)
                        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
                        process.send_signal(signal.SIGWINCH)
                    if config.exists():
                        raise RuntimeError("connection wrote settings before confirmation")
                    if case == "cancel":
                        screen.wait_for(master, b"> connect", row=11, contains=True)
                        screen.wait_for(master, b"> Connect", row=12, contains=True)
                        os.write(master, b"\x1b")
                        screen.wait_for(master, empty, row=2, contains=True)
                        wait_for_draft(b"abcd", 6)
                    else:
                        os.write(master, b"y")
                        screen.wait_for(
                            master,
                            b" Chat and CLI default saved. Not verified. Start a new chat to use it.",
                            row=3,
                        )
                        screen.wait_for(master, empty, row=2, contains=True)
                os.write(master, b"\x1b")
                screen.feed(wait_for(master, b"\x1b[?1049l"))
                if process.wait(timeout=5) != 0 or termios.tcgetattr(slave) != original or any(workspace.iterdir()):
                    raise RuntimeError("connection changed the workspace or left the terminal active")
                if case == "cancel":
                    # Core retains the chat under the normal Rejentt state
                    # directory even when setup is cancelled. Only that
                    # session state and the selected workspace may exist;
                    # connection settings must remain absent.
                    if config.exists() or set(root.iterdir()) != {workspace, config.parent}:
                        raise RuntimeError("cancelling setup changed the isolated home")
                elif marker in config.read_text(encoding="utf-8"):
                    raise RuntimeError("the saved default contained credential material")
                if case in ("restart", "removed"):
                    saved = config.read_bytes()
                    check = subprocess.run([str(cli), "setup", "--status", "--json"], env=env,
                                           cwd=workspace, capture_output=True, timeout=10, check=True)
                    if marker.encode() in check.stdout + check.stderr or config.read_bytes() != saved:
                        raise RuntimeError("status revealed the credential or changed the saved route")
                    status = json.loads(check.stdout)
                    expected = ("ollama", "fixture-model") if local else ("openai", "gpt-4.1")
                    readiness = status["provider_readiness"]
                    if ((status["provider"], status["model"]) != expected
                            or readiness["configured"] != (case != "removed")
                            or readiness["verification"] != "unknown"):
                        raise RuntimeError("CLI and composer disagree on route, readiness or evidence")
            finally:
                if process is not None and process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)
                os.close(master)
                os.close(slave)

        if local:
            exercise_saved_session(binary, root, config, workspace, override=False)


def smoke_bare_nested_connect(cli):
    """Check the provider information child and parent palette without credentials."""
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        work = root / "workspace"
        work.mkdir()
        master, slave = pty.openpty()
        original = termios.tcgetattr(slave)
        process = None
        try:
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
            process = subprocess.Popen(
                [str(cli)], cwd=work, stdin=slave, stdout=slave, stderr=slave,
                start_new_session=True,
                env={"HOME": directory, "XDG_CONFIG_HOME": directory, "PATH": os.defpath,
                     "TERM": "xterm-256color"},
            )
            screen = StatusScreen(80, 24)
            wait_for_screen_text(master, screen, "No model selected")
            os.write(master, b"draft")
            wait_for_screen_text(master, screen, "draft")
            os.write(master, b"\x10connect")
            wait_for_screen_text(master, screen, "Connect provider")
            # Opening the retained Core chat creates its empty session and lock
            # before the provider list opens. Snapshot that intentional startup
            # state so this fixture only rejects writes caused by the menu.
            home_before_connect = tuple(
                (path.relative_to(root).as_posix(), path.is_file(),
                 path.read_bytes() if path.is_file() else None)
                for path in sorted(root.rglob("*"))
            )
            os.write(master, b"\r")
            wait_for_screen_text(master, screen, "Search providers")
            wait_for_screen_text(master, screen, "OpenAI (openai)")
            assert_centered_overlay_keeps_chat_visible(screen, "provider list")
            os.write(master, b"\r")
            wait_for_screen_text(master, screen, "Connection information")
            wait_for_screen_text(master, screen, "No connection tested")
            assert_centered_overlay_keeps_chat_visible(screen, "provider information")
            os.write(master, b"\x1b")
            wait_for_screen_text(master, screen, "Search providers")
            if any("Connection information" in row for row in screen.text_tail()):
                raise RuntimeError("closing provider information did not restore the provider list")
            if not any("move" in row and "Enter select" in row for row in screen.text_tail()):
                raise RuntimeError("restored provider list lost its navigation footer")
            os.write(master, b"\x1b")
            wait_for_screen_text(master, screen, "Connect provider")
            os.write(master, b"\x1b")
            wait_for_screen_text(master, screen, "A native workspace for agent tasks")
            wait_for_screen_text(master, screen, "draft")
            os.write(master, b"X")
            wait_for_screen_text(master, screen, "draftX")
            os.write(master, b"\x03")
            wait_for(master, b"\x1b[?1049l")
            if (process.wait(timeout=5) != 0 or termios.tcgetattr(slave) != original
                    or tuple(
                        (path.relative_to(root).as_posix(), path.is_file(),
                         path.read_bytes() if path.is_file() else None)
                        for path in sorted(root.rglob("*"))
                    ) != home_before_connect
                    or any(work.iterdir())):
                raise RuntimeError("bare Connect changed the isolated home, workspace, or terminal")
        finally:
            if process is not None and process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            os.close(master)
            os.close(slave)
    print("Unix PTY: nested provider overlays are centered and preserve the composer; parent, draft and caret restore")


def smoke_chat_uses_saved_session_model(binary, *, bare=False):
    """Exercise a separate, explicit defaults override."""
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        config = root / "config.toml"
        config.write_text('provider = "ollama"\nmodel = "fixture-model"\n', encoding="utf-8")
        work = root / "workspace with spaces"
        work.mkdir()
        exercise_saved_session(binary, root, config, work, override=True, bare=bare)


def smoke_chat_reuses_core_conversation(binary):
    """The second TUI submission must receive the first exchange from Core."""
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        config = root / "config.toml"
        config.write_text('provider = "ollama"\nmodel = "fixture-model"\n', encoding="utf-8")
        work = root / "workspace"
        work.mkdir()
        first = "first synthetic conversation turn"
        second = "second synthetic conversation turn"
        with OllamaFixture(
            [
                ("complete_task", {"result": "first synthetic answer"}),
                ("complete_task", {"result": "second synthetic answer"}),
            ],
            port=11434,
            expected_streaming=True,
            expected_messages=[
                [first],
                [first, "first synthetic answer", second],
            ],
        ) as provider:
            master, slave = pty.openpty()
            original = termios.tcgetattr(slave)
            process = None
            try:
                fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
                process = subprocess.Popen(
                    [str(binary), "--take-terminal", "--chat", str(work)],
                    cwd=work,
                    stdin=slave,
                    stdout=slave,
                    stderr=slave,
                    start_new_session=True,
                    env={
                        "HOME": str(root),
                        "XDG_CONFIG_HOME": str(root),
                        "REJENTT_CONFIG": str(config),
                        "PATH": os.defpath,
                        "TERM": "xterm-256color",
                    },
                )
                screen = StatusRow(80, rows=(*range(2, 9), 21, 22, 23))
                screen.wait_for(master, SAVED_CHAT_FOOTER, row=23)
                for index, (goal, answer) in enumerate(
                    ((first, "first synthetic answer"), (second, "second synthetic answer")),
                    start=1,
                ):
                    # Completed exchanges remain above the active turn in the
                    # transcript, each followed by a blank separator row.
                    prompt_row = 2 + (index - 1) * 4
                    os.write(master, goal.encode())
                    screen.wait_for(master, b"   " + goal.encode(), row=22)
                    os.write(master, b"\r")
                    screen.wait_for(master, (" You: " + goal).encode(), row=prompt_row)
                    # The fixture counters are cumulative across both turns;
                    # the title request from the first turn remains counted.
                    provider.step(index, expected_metadata_requests=1)
                    # Ratatui may patch the response with cursor-positioned
                    # writes, so assert the rendered row instead of requiring
                    # the terminal byte stream to contain one contiguous span.
                    screen.wait_for(
                        master, (" Rejentt: " + answer).encode(), row=prompt_row + 1
                    )
                    # The authoritative completion state is rendered in the
                    # fixed composer status row, outside the scrolling transcript.
                    screen.wait_for(master, b" succeeded", row=21)
                    screen.wait_for(master, SAVED_CHAT_FOOTER, row=23)
                os.write(master, b"\x1b")
                wait_for(master, b"\x1b[?1049l")
                if process.wait(timeout=5) != 0 or termios.tcgetattr(slave) != original:
                    raise RuntimeError("persistent TUI chat did not restore the terminal")
            finally:
                if process is not None and process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
                os.close(master)
                os.close(slave)
    print("Unix PTY: second TUI turn reuses the saved Core conversation history")


def smoke_agent_question(binary):
    """Drive a provider question through the installed native chat and back to Core."""
    with tempfile.TemporaryDirectory(prefix="rejentt-agent-question-") as directory:
        root = Path(directory)
        config = root / "config.toml"
        config.write_text('provider = "ollama"\nmodel = "fixture-model"\n', encoding="utf-8")
        work = root / "workspace"
        work.mkdir()
        goal = "Ask which workspace label to use"
        with OllamaFixture(
            [
                ("ask_user", {
                    "question": "Which label should be used? 日本語",
                    "options": ["Short name", "Detailed name"],
                }),
                ("complete_task", {"result": "Question answered with Detailed name"}),
            ],
            port=11434,
            literal_goal=goal,
            expected_streaming=True,
            expected_messages=[(), ("Detailed name",)],
        ) as provider:
            master, slave = pty.openpty()
            original = termios.tcgetattr(slave)
            process = None
            try:
                fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
                process = subprocess.Popen(
                    [str(binary), "--take-terminal", "--chat", str(work)],
                    cwd=work,
                    stdin=slave,
                    stdout=slave,
                    stderr=slave,
                    start_new_session=True,
                    env={
                        "HOME": str(root),
                        "XDG_CONFIG_HOME": str(root),
                        "REJENTT_CONFIG": str(config),
                        "PATH": os.defpath,
                        "TERM": "xterm-256color",
                    },
                )
                screen = StatusScreen(80, 24)
                wait_for_screen_text(master, screen, "ollama / fixture-model")
                os.write(master, goal.encode())
                wait_for_screen_text(master, screen, goal)
                os.write(master, b"\r")
                provider.step(1)
                wait_for_screen_text(master, screen, "Agent question")
                wait_for_screen_text(master, screen, "Detailed name")
                os.write(master, b"\x1b[B\r")
                provider.step(2)
                wait_for_screen_text(master, screen, "Question answered with Detailed name")
                os.write(master, b"\x03")
                wait_for(master, b"\x1b[?1049l")
                if process.wait(timeout=5) != 0 or termios.tcgetattr(slave) != original:
                    raise RuntimeError("agent question did not restore the native terminal")
                if any(work.iterdir()):
                    raise RuntimeError("agent question changed the workspace without an action")
            finally:
                if process is not None and process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
                os.close(master)
                os.close(slave)
    print("Unix PTY: provider question accepts a suggestion, returns it to Core and restores the terminal")


def smoke_agent_question_cancel(binary):
    """Ctrl+C cancels the owning task while its native question form is open."""
    with tempfile.TemporaryDirectory(prefix="rejentt-agent-question-cancel-") as directory:
        root = Path(directory)
        config = root / "config.toml"
        config.write_text('provider = "ollama"\nmodel = "fixture-model"\n', encoding="utf-8")
        work = root / "workspace"
        work.mkdir()
        goal = "Cancel this owner question"
        with OllamaFixture(
            [("ask_user", {"question": "Continue?", "options": ["Yes", "No"]})],
            port=11434,
            literal_goal=goal,
            expected_streaming=True,
        ) as provider:
            master, slave = pty.openpty()
            original = termios.tcgetattr(slave)
            process = None
            try:
                fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
                process = subprocess.Popen(
                    [str(binary), "--take-terminal", "--chat", str(work)],
                    cwd=work,
                    stdin=slave,
                    stdout=slave,
                    stderr=slave,
                    start_new_session=True,
                    env={
                        "HOME": str(root),
                        "XDG_CONFIG_HOME": str(root),
                        "REJENTT_CONFIG": str(config),
                        "PATH": os.defpath,
                        "TERM": "xterm-256color",
                    },
                )
                screen = StatusScreen(80, 24)
                wait_for_screen_text(master, screen, "ollama / fixture-model")
                os.write(master, goal.encode())
                wait_for_screen_text(master, screen, goal)
                os.write(master, b"\r")
                provider.step(1)
                wait_for_screen_text(master, screen, "Agent question")
                os.write(master, b"\x03")
                wait_for_screen_text(master, screen, "Cancelling")
                wait_for_screen_text(master, screen, "Cancelled")
                os.write(master, b"\x03")
                wait_for(master, b"\x1b[?1049l")
                if process.wait(timeout=5) != 0 or termios.tcgetattr(slave) != original:
                    raise RuntimeError("question cancellation did not restore the native terminal")
                if any(work.iterdir()):
                    raise RuntimeError("cancelled question changed the workspace")
            finally:
                if process is not None and process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
                os.close(master)
                os.close(slave)
    print("Unix PTY: Ctrl+C cancels a pending agent question and restores the terminal")


def exercise_saved_session(binary, root, config, work, *, override, bare=False):
    """Exercise the production composer and task host against owned loopback."""
    goal = "Verify the native chat submission"
    saved = config.read_text(encoding="utf-8")
    env = {"HOME": str(root), "XDG_CONFIG_HOME": str(root), "PATH": os.defpath, "TERM": "xterm-256color"}
    if override:
        env["REJENTT_CONFIG"] = str(config)
    with OllamaFixture(
        [("complete_task", {"result": "fixture completed"})],
        port=11434,
        literal_goal=goal,
        expected_streaming=True,
    ) as provider:
        master, slave = pty.openpty()
        original = termios.tcgetattr(slave)
        process = None
        try:
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
            command = [str(binary)]
            if not bare:
                command.extend(["--take-terminal", "--chat", str(work)])
            process = subprocess.Popen(
                command, cwd=work,
                stdin=slave, stdout=slave, stderr=slave, start_new_session=True,
                env=env,
            )
            screen = StatusRow(80, rows=(2, 3, 4, 21, 22, 23))
            screen.wait_for(master, SAVED_CHAT_FOOTER, row=23)
            os.write(master, goal.encode())
            # Wait for a complete native draft frame, not an inter-key delay.
            screen.wait_for(master, b"   " + goal.encode(), row=22)
            if select.select([provider.socket], [], [], 0.15)[0]:
                raise RuntimeError("opening or editing the chat sent a request")
            os.write(master, b"\r")
            screen.wait_for(master, (" You: " + goal).encode(), row=2)
            try:
                provider.step(1, expected_metadata_requests=1)
            except RuntimeError as error:
                for _ in range(8):
                    if not select.select([master], [], [], 0)[0]:
                        break
                    screen.feed(os.read(master, 4096))
                observed = {
                    row: bytes(screen.rows[row]).strip().decode("utf-8", "replace")
                    for row in (2, 3, 4, 21, 22, 23)
                }
                raise RuntimeError(f"submitted native chat did not reach fixture: {observed}") from error
            screen.wait_for(master, b" Rejentt: fixture completed", row=3)
            screen.wait_for(master, SAVED_CHAT_FOOTER, row=23)
            os.write(master, b"\x1b")
            wait_for(master, b"\x1b[?1049l")
            if (
                process.wait(timeout=5) != 0
                or termios.tcgetattr(slave) != original
                or config.read_text(encoding="utf-8") != saved
                or any(work.iterdir())
            ):
                raise RuntimeError("native chat changed saved settings, terminal or workspace")
        finally:
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
            os.close(master)
            os.close(slave)
    if bare:
        print("Unix PTY: installed bare rejentt opens chat, submits on Enter, and restores terminal")
    else:
        print("Unix PTY: new chat uses the saved model and sends only on normal Enter")


def smoke_missing_chat_sibling(binary):
    """A separate CLI copy must not seek a TUI from PATH or the workspace."""
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        cli = root / "rejentt"
        shutil.copy2(binary, cli)
        master, slave = pty.openpty()
        original = termios.tcgetattr(slave)
        process = None
        try:
            process = subprocess.Popen(
                [str(cli)], cwd=root,
                stdin=slave, stdout=slave, stderr=slave,
                env={"HOME": str(root), "PATH": str(binary.parent), "TERM": "xterm-256color"},
            )
            output = wait_for(master, b"could not open interactive chat with the installed rejentt-tui")
            if process.wait(timeout=5) != 1 or b"\x1b[?1049h" in output:
                raise RuntimeError("missing sibling took over the terminal instead of failing")
            if termios.tcgetattr(slave) != original:
                raise RuntimeError("missing sibling changed the terminal mode")
        finally:
            if process is not None and process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            os.close(master)
            os.close(slave)
    print("Unix PTY: missing installed TUI fails without PATH lookup or terminal takeover")


def smoke_local_model_pilot(binary):
    """Submit a literal multiline draft to the real host with a synthetic local provider."""
    goal = "fixture alpha\nfixture beta"
    file_name = "SYNTHETIC_ONLY-local.txt"
    for case in ("read", "denied", "cancelled"):
        replies = [
            ("read_file", {"path": file_name}),
            ("complete_task", {"result": "fixture completed"}),
        ]
        if case == "denied":
            # A subsequent explicit submission must work, not reuse the denied action.
            replies.insert(0, ("create_file", {"path": "SYNTHETIC_ONLY-denied.txt", "contents": "no write"}))
        if case == "cancelled":
            # The cancelled turn may receive its one in-flight response. A
            # subsequent submission must get its own read and completion.
            replies = [replies[0], *replies]
        # Bind first: do not contact an Ollama service the user already runs.
        with OllamaFixture(replies, port=11434, literal_goal=goal) as model, tempfile.TemporaryDirectory() as directory:
            work = Path(directory) / "workspace"
            work.mkdir()
            document = work / file_name
            document.write_text("SYNTHETIC_ONLY-local-data", encoding="utf-8")
            master, slave = pty.openpty()
            original = termios.tcgetattr(slave)
            process = None
            try:
                fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
                process = subprocess.Popen(
                    [str(binary), "--ignored", "--exact", "local_model_composer_fixture", "--nocapture"],
                    stdin=slave, stdout=slave, stderr=slave, start_new_session=True,
                    pass_fds=(model.fileno(),),
                    env={"HOME": directory, "XDG_CONFIG_HOME": directory,
                         "PATH": os.defpath, "TERM": "xterm-256color",
                         "REJENTT_TUI_REDUCED_MOTION": "1",
                         "REJENTT_TUI_FIXTURE_WORKSPACE": str(work),
                         "REJENTT_TUI_FIXTURE_LISTENER_FD": str(model.fileno())},
                )
                screen = StatusRow(80, rows=range(2, 22))
                screen.feed(wait_for(master, b"Ollama."))
                # Correct a typo on the second line. The fixture checks the literal goal.
                os.write(master, b"fixture alpha\x0ffixture betX\x7fa")
                screen.feed(wait_for(master, b"lines)"))
                if select.select([model.socket], [], [], 0)[0]:
                    raise RuntimeError("editing a draft should not contact the provider")
                os.write(master, b"\r")
                screen.wait_for(master, b" running", row=21)
                if case == "cancelled":
                    if not select.select([model.socket], [], [], 4)[0]:
                        raise RuntimeError("provider request was not in flight before cancellation")
                    os.write(master, b"\x03")
                    screen.wait_for(master, b" cancelling", row=21)
                    model.step(1)
                    screen.wait_for(master, b" cancelled", row=21)
                    if select.select([model.socket], [], [], 0)[0]:
                        raise RuntimeError("a cancelled turn sent a follow-up provider request")
                    if any(b"[File read]" in row for row in screen.rows.values()):
                        raise RuntimeError("a cancelled turn reported that it read the file")
                else:
                    model.step(1)
                    if case == "denied":
                        screen.feed(wait_for(master, b"refused"))
                        if list(work.iterdir()) != [document]:
                            raise RuntimeError("the denied write changed the workspace")
                        if select.select([model.socket], [], [], 0)[0]:
                            raise RuntimeError("the denied action triggered another provider request")
                if case != "read":
                    # Use a distinct goal so an old turn's follow-up cannot
                    # accidentally satisfy the fixture for the new submission.
                    model.literal_goal = "fixture followup\nfixture fresh"
                    os.write(master, b"fixture followup\x0ffixture fresh")
                    screen.feed(wait_for(master, b"lines)"))
                    if select.select([model.socket], [], [], 0)[0]:
                        raise RuntimeError("editing the new draft contacted the provider")
                    os.write(master, b"\r")
                    screen.wait_for(master, b" running", row=21)
                model.step(2)
                if case != "read":
                    model.step(3)
                screen.feed(wait_for(master, b"[File"))
                screen.wait_for(master, b" succeeded", row=21)
                if list(work.iterdir()) != [document] or document.read_text(encoding="utf-8") != "SYNTHETIC_ONLY-local-data":
                    raise RuntimeError("read-only model task changed the workspace")
                os.write(master, b"\x1b")
                screen.feed(wait_for(master, b"\x1b[?1049l"))
                if process.wait(timeout=5) != 0 or termios.tcgetattr(slave) != original:
                    raise RuntimeError("local model pilot did not restore the terminal")
            finally:
                if process is not None and process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)
                os.close(master)
                os.close(slave)
    print("Unix PTY: local model composer edits a multiline draft, completes a read and starts fresh after refusal or cancellation")


def smoke_builtin_ollama_final_usage(binary, cli):
    """Exercise the two real binaries without starting or contacting an Ollama service."""
    script = Path(__file__).with_name("follow-cli-task.py")
    # Acquire the real built-in local port before starting the launcher.
    # If it is occupied, fail without ever contacting the existing listener.
    with OllamaFixture(
        [("complete_task", {"result": "fixture completed"})],
        port=11434,
        terminal_usage=(7, 0),
    ) as provider, tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        work = root / "workspace"
        work.mkdir()
        master, slave = pty.openpty()
        original = termios.tcgetattr(slave)
        process = None
        try:
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
            process = subprocess.Popen(
                [
                    sys.executable, "-B", str(script), "--cli", str(cli), "--tui", str(binary),
                    "--provider", "ollama", "--model", "fixture-model", "--workspace", str(work),
                    "--goal", "Complete the fixture", "--max-actions", "1",
                    "--task-model-usage-events",
                ],
                stdin=slave, stdout=slave, stderr=slave, start_new_session=True,
                env={"HOME": directory, "XDG_CONFIG_HOME": directory,
                     "PATH": os.defpath, "TERM": "xterm-256color"},
            )
            screen = StatusRow(80, rows=(3,))
            # The wide view leaves a one-cell inset and ends its draw by
            # moving the cursor to the lower-right cell inside that inset.
            # Require the frame-end cursor (one-based), not a partial status row.
            frame_end = (23, 79)
            screen.wait_for(master, b" Task running", row=3, cursor=frame_end)
            provider.step(1)
            expected = b" Outcome: succeeded | Last token report: in 7 out 0"
            screen.wait_for(master, expected, row=3, cursor=frame_end)
            os.write(master, b"\x1b")
            wait_for(master, b"\x1b[?1049l")
            if (
                process.wait(timeout=5) != 0
                or termios.tcgetattr(slave) != original
                or any(work.iterdir())
            ):
                raise RuntimeError("usage smoke did not preserve exit, terminal and workspace")
        finally:
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
            os.close(master)
            os.close(slave)
    print("Unix PTY: real CLI and viewer show Ollama input/output, no unreported total")


def check_model_pilot_not_exposed(binary):
    common = dict(capture_output=True, check=False, timeout=5)
    help_result = subprocess.run([str(binary), "--help"], **common)
    if help_result.returncode != 0 or b"--model-local-read" in help_result.stdout:
        raise RuntimeError("the production TUI must not advertise the fixture model mode")
    with tempfile.TemporaryDirectory() as directory:
        master, slave = pty.openpty()
        process = None
        try:
            fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
            process = subprocess.Popen(
                [str(binary), "--take-terminal", "--model-local-read", directory, "fixture-model"],
                stdin=slave, stdout=slave, stderr=slave, start_new_session=True,
                env={"PATH": os.defpath, "TERM": "xterm-256color"},
            )
            code = process.wait(timeout=5)
            output = bytearray()
            while select.select([master], [], [], 0)[0]:
                output.extend(os.read(master, 4096))
            if code == 0 or b"\x1b[?1049h" in output:
                raise RuntimeError("the production TUI must reject the fixture mode before terminal takeover")
        finally:
            if process is not None and process.poll() is None:
                process.kill()
                process.wait(timeout=5)
            os.close(master)
            os.close(slave)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--measure-linux", action="store_true", help="read local Linux /proc metrics")
    parser.add_argument("--cli-binary", type=Path, help="exercise real CLI live event delivery")
    parser.add_argument(
        "--builtin-ollama-usage-only",
        action="store_true",
        help="only test local Ollama usage with a synthetic fixture; needs a free port 11434",
    )
    parser.add_argument("--local-model-pilot-only", action="store_true",
                        help="exercise the local composer in its Rust test binary; requires a free loopback port 11434")
    parser.add_argument("--overlay-only", action="store_true",
                        help="exercise only the bare chat overlay without any provider")
    args = parser.parse_args()
    if args.overlay_only:
        if not args.cli_binary or args.measure_linux or args.local_model_pilot_only or args.builtin_ollama_usage_only:
            parser.error("--overlay-only needs --cli-binary and cannot be combined with other modes")
        smoke_bare_nested_connect(args.cli_binary.resolve(strict=True))
        return
    if args.local_model_pilot_only:
        if args.builtin_ollama_usage_only or args.measure_linux or args.cli_binary:
            parser.error("--local-model-pilot-only runs just the local model pilot")
        smoke_local_model_pilot(args.binary.resolve(strict=True))
        smoke_chat_model_modal(args.binary.resolve(strict=True), capture_dispatch=True)
        return
    if args.builtin_ollama_usage_only:
        if not args.cli_binary or args.measure_linux:
            parser.error("--builtin-ollama-usage-only needs --cli-binary and no --measure-linux")
        smoke_builtin_ollama_final_usage(
            args.binary.resolve(strict=True), args.cli_binary.resolve(strict=True),
        )
        return
    if args.measure_linux and sys.platform != "linux":
        parser.error("--measure-linux requires Linux /proc")
    binary = args.binary.resolve(strict=True)
    check_model_pilot_not_exposed(binary)
    smoke(binary, args.measure_linux)
    if args.measure_linux:
        measure_idle_live_view(binary)
    smoke_compact(binary)
    smoke_command_palette(binary)
    smoke_configured_model_picker(binary)
    smoke_local_read(binary, args.measure_linux)
    smoke_short_preview_resize(binary)
    smoke_event_capture(binary)
    smoke_diff_reply_styles(binary)
    smoke_live_final_token_report(binary)
    smoke_live_final_token_report(binary, compact=True)
    smoke_follow_launcher_output_options(binary)
    if args.cli_binary:
        smoke_chat_uses_saved_session_model(binary)
        smoke_chat_uses_saved_session_model(args.cli_binary.resolve(strict=True), bare=True)
        smoke_chat_reuses_core_conversation(binary)
        smoke_agent_question(binary)
        smoke_agent_question_cancel(binary)
        smoke_bare_nested_connect(args.cli_binary.resolve(strict=True))
        smoke_missing_chat_sibling(args.cli_binary.resolve(strict=True))
        smoke_chat_model_modal(binary)
        smoke_first_connection(binary, args.cli_binary.resolve(strict=True))
        check_fragmented_status_row()
        cli = args.cli_binary.resolve(strict=True)
        smoke_live_events(binary, cli)
        smoke_launcher_requires_viewer(binary)
        smoke_follow_launcher(binary, cli)
        smoke_follow_launcher(binary, cli, detach_key=b"\x03")
        smoke_follow_launcher(binary, cli, hangup=True)
        smoke_follow_launcher(binary, cli, provider_error=True)
    smoke_blocked_shutdown_signals(binary)
    smoke_stalled_stderr(binary)
    smoke_signal(binary, signal.SIGTERM)
    smoke_signal(binary, signal.SIGTERM, active=True)
    smoke_signal(binary, signal.SIGTERM, stall=True)
    smoke_signal(binary, signal.SIGINT)
    smoke_signal(binary, signal.SIGHUP)
    for signum in (signal.SIGTSTP, signal.SIGTTIN, signal.SIGTTOU):
        smoke_signal(binary, signum, active=True)
    smoke_signal(binary, signal.SIGQUIT)
    print("Unix PTY: caught shutdown signals disable bracketed paste when display is writable")


if __name__ == "__main__":
    main()

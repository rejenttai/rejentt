#!/usr/bin/env python3
"""Drive a long conversation and a large result through the installed Unix TUI.

Uses the same credential-free local Ollama fixture and terminal restoration
checks as smoke-opentui-entrypoint.py. Never targets a user's model or chat.
"""
import argparse
from contextlib import redirect_stdout
import errno
import hashlib
import json
import os
from pathlib import Path
import runpy
import select
from statistics import median
import threading
import sys
import tempfile
import termios
from time import monotonic

from tui_loopback_fixture import OllamaFixture
from tui_terminal_screen import StatusScreen


def cpu_rss():
    """Current app tree only, not the PTY supervisor, provider fixture or build."""
    if not sys.platform.startswith("linux"):
        return None
    # Read a single /proc inventory. The supervisor is this harness's
    # only direct child; fixture traffic is served synchronously in-process.
    # Some CI kernels omit /proc/PID/task/TID/children entirely.
    processes = {}
    for root in Path("/proc").iterdir():
        if not root.name.isdecimal():
            continue
        try:
            stat = (root / "stat").read_text().rsplit(")", 1)[1].split()
            processes[int(root.name)] = (int(stat[1]), int(stat[11]) + int(stat[12]),
                                         int(stat[21]))
        except (OSError, IndexError, ValueError):
            continue
    supervisors = [pid for pid, data in processes.items() if data[0] == os.getpid()]
    if len(supervisors) != 1:
        return None
    todo = supervisors[:]
    seen = set(todo)
    ticks = rss = 0
    while todo:
        parent = todo.pop()
        for pid, (ppid, cpu, resident) in processes.items():
            if ppid == parent and pid not in seen:
                ticks += cpu
                rss += resident
                seen.add(pid)
                todo.append(pid)
    if len(seen) <= 1 or rss <= 0:
        return None
    return (1000 * ticks / os.sysconf("SC_CLK_TCK"),
            rss * os.sysconf("SC_PAGE_SIZE") // 1024)


def marker(i):
    # Distinct, compact marker; cannot appear in the user goal, old reply or model ID.
    return f"settled-{hashlib.sha256(str(i).encode()).hexdigest()[:12]}"


def marker_text(marker):
    return marker if isinstance(marker, str) else marker.decode("utf-8")


def check(binary, mode, turns, size, helpers):
    native_terminal, _ = helpers
    screen = StatusScreen(140, 44)

    def read_until(fd, data, marker, timeout=12):
        raw_marker = isinstance(marker, bytes) and marker.startswith(b"\x1b")
        start = len(data)
        text = marker_text(marker)
        after_revision = screen.revision

        def reached():
            if raw_marker:
                return marker in data[start:]
            return screen.find_fresh(text, after_revision, allow_wrap=True) is not None

        deadline = monotonic() + timeout
        while not reached() and monotonic() < deadline:
            remaining = deadline - monotonic()
            if not select.select([fd], [], [], remaining)[0]:
                break
            try:
                chunk = os.read(fd, 65536)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                break
            if not chunk:
                break
            data.extend(chunk)
            screen.feed(chunk)
            if len(data) > 2 * 1024 * 1024:
                raise RuntimeError("unexpected PTY output volume")
        if not reached():
            raise AssertionError(
                f"missing visible {marker!r}; terminal rows={screen.text_tail()!r}"
            )

    def visible(marker):
        text = marker_text(marker)
        return any(
            text in "".join(cell[0] for cell in line)
            for line in screen.rendered_lines(allow_wrap=True)
        )

    count = turns if mode in ("long", "scroll") else 1
    prefix = "native qualification line\n"
    payload = (prefix * (1 + size // len(prefix)))[:size] + "\n" if mode == "large" else ""
    replies = [("complete_task", {"result": payload + marker(i)}) for i in range(count)]
    samples, rss, worst_latency = [], [], 0.0
    # Bind first: if another service owns the port, do not connect the product.
    with OllamaFixture(replies, port=11434, terminal_usage=(150, 12), expected_streaming=True) as provider:
        with tempfile.TemporaryDirectory(prefix="rejentt-workstream-") as tmp:
            root = Path(tmp)
            workspace, home = root / "workspace", root / "home"
            workspace.mkdir(mode=0o700)
            home.mkdir(mode=0o700)
            config = root / "fixture.toml"
            config.write_text('provider = "ollama"\nmodel = "fixture-model"\n')
            env = {"PATH": "/usr/bin:/bin", "HOME": str(home),
                   "XDG_CONFIG_HOME": str(home / ".config"), "REJENTT_CONFIG": str(config),
                   "TERM": "xterm-256color", "COLORTERM": "truecolor", "LANG": "C.UTF-8"}
            if mode == "stream":
                env["REJENTT_OLLAMA_STREAM"] = "1"
            # The fixture owns admission and runs in this process. Inherit its
            # bound listener in the supervisor so child teardown cannot race a
            # replacement service, matching the normal native smoke protocol.
            start = monotonic()
            with native_terminal(str(binary), [], str(workspace), env, (provider.fileno(),)) as fd:
                data = bytearray()
                read_until(fd, data, b"fixture-model")
                startup_ms = (monotonic() - start) * 1000
                first_usage = cpu_rss()
                if first_usage:
                    rss.append(first_usage[1])
                started = monotonic()
                for i in range(count):
                    goal = f"Run qualification turn number {i + 1}."
                    provider.literal_goal = goal
                    data.clear()
                    os.write(fd, goal.encode())
                    read_until(fd, data, goal.encode())
                    data.clear()
                    begin = monotonic()
                    os.write(fd, b"\r")
                    try:
                        if mode == "stream":
                            def observe_before_settlement():
                                read_until(fd, data, marker(i).encode(), timeout=3)
                                if visible("Worked for"):
                                    raise RuntimeError("premature settlement")
                                termios.tcsetwinsize(fd, (32, 90))
                                screen.resize(90, 32)
                                data.clear()
                            provider.after_stream_item = observe_before_settlement
                        provider.step(i + 1)
                        # Ordinary native turns can also display provisional output.
                        # Require authoritative settlement before the next submission.
                        read_until(fd, data, b"Worked for")
                        if not visible(marker(i)):
                            read_until(fd, data, marker(i).encode())
                    except (AssertionError, RuntimeError) as cause:
                        raise RuntimeError(
                            f"{mode}: public result tail not verified on turn {i + 1}; "
                            f"{provider.request_count} task requests accepted: {cause}"
                        ) from cause
                    elapsed = (monotonic() - begin) * 1000
                    worst_latency = max(worst_latency, elapsed)
                    samples.append(elapsed)
                    usage = cpu_rss()
                    if usage:
                        rss.append(usage[1])
                wall_ms = (monotonic() - started) * 1000
                end_usage = cpu_rss()
                if mode == "scroll":
                    # Read historical rows via *ordinary* PageUp/PageDown. Each
                    # match checks the emulated terminal's current visible cells,
                    # not a PTY byte delta that may omit cells moved by scrolling.
                    # Settle before scrolling, then shrink to force many seams.
                    termios.tcsetwinsize(fd, (20, 92))
                    screen.resize(92, 20)
                    draft = b"unsent-scroll-draft"
                    os.write(fd, draft)
                    read_until(fd, bytearray(), draft)
                    for key, expected in ((b"\x1b[5~", marker(0)), (b"\x1b[6~", marker(count - 1))):
                        until = monotonic() + 20
                        frames = bytearray()
                        while not visible(expected) and monotonic() < until:
                            os.write(fd, key)
                            # Render/flush one key at a time; no flood of key
                            # input while the terminal is applying new geometry.
                            if select.select([fd], [], [], 0.1)[0]:
                                chunk = os.read(fd, 65536)
                                if not chunk:
                                    raise RuntimeError("PTY closed during history traversal")
                                frames.extend(chunk)
                                screen.feed(chunk)
                                if len(frames) > 2 * 1024 * 1024:
                                    raise RuntimeError("unexpected history traversal volume")
                        if not visible(expected):
                            observed = [
                                index for index in range(count)
                                if visible(marker(index))
                            ]
                            raise RuntimeError(
                                "continuous scroll did not reach row "
                                f"{expected} after key {key.hex()} "
                                f"({len(frames)} terminal bytes captured; "
                                f"observed rows {observed})"
                            )
                if provider.request_count != count:
                    raise AssertionError("provider request count differs from completed turns")
                os.write(fd, b"\x03")
                read_until(fd, bytearray(), b"\x1b[?1049l")
            return {
                "case": mode, "turns_verified": count,
                "verified_tail_bytes": len(marker(count - 1).encode()),
                "last_result_bytes": len((payload + marker(count - 1)).encode()),
                "provider_requests": provider.request_count, "first_frame_ms": round(startup_ms, 2),
                "workload_ms": round(wall_ms, 2), "median_submit_to_tail_ms": round(median(samples), 2),
                "max_submit_to_tail_ms": round(worst_latency, 2),
                "sampled_peak_tree_rss_kib": max(rss, default=None),
                "tree_cpu_ms": round(end_usage[0] - first_usage[0], 2)
                if end_usage and first_usage and end_usage[0] >= first_usage[0] else None,
            }


def follow(binary, helpers):
    """Continue past a finite capture's limits while a real reader is scrolled up."""
    native_terminal, read_until = helpers
    with tempfile.TemporaryDirectory(prefix="rejentt-live-window-") as tmp:
        root = Path(tmp)
        workspace, home = root / "workspace", root / "home"
        workspace.mkdir(mode=0o700)
        home.mkdir(mode=0o700)
        env = {"PATH": "/usr/bin:/bin", "HOME": str(home), "TERM": "xterm-256color",
               "LANG": "C.UTF-8", "COLORTERM": "truecolor"}
        read_fd, write_fd = os.pipe()
        os.set_blocking(read_fd, False)
        release = threading.Event()
        errors = []
        count = 1152

        def producer():
            try:
                with os.fdopen(write_fd, "wb", buffering=0) as out:
                    for sequence in range(1, count + 1):
                        # The first Home must pin this old page before more
                        # data is written. No sleep/race against rendering.
                        if sequence == 66 and not release.wait(12):
                            raise TimeoutError("did not pin the first page")
                        markers = {1: "VISIBLE-HISTORY-ANCHOR", 65: "PIN-THIS-SNAPSHOT",
                                   count: "LATEST-LIVE-TAIL"}
                        text = markers.get(sequence, f"line-{sequence:04} public note abcdefghijklmnop") + "\n"
                        event = {"type": "text_delta", "item_id": "public", "text": text}
                        out.write((json.dumps(dict(version=1, sequence=sequence, **event)) + "\n").encode())
                    ident = "00000000-0000-4000-8000-000000000001"
                    event = {"version": 1, "sequence": count + 1, "type": "task_outcome",
                             "task_id": ident, "turn_id": ident, "outcome": "succeeded"}
                    out.write((json.dumps(event) + "\n").encode())
            except (OSError, ValueError) as error:
                errors.append(str(error))

        writer = None
        try:
            started = monotonic()
            args = ["--take-terminal", "--follow-events-fd", str(read_fd)]
            with native_terminal(str(binary.with_name("rejentt-tui")), args, str(workspace),
                                 env, (read_fd,)) as fd:
                # We own no other reader; process teardown unblocks a writer
                # even if an assertion fails while its pipe is under pressure.
                os.close(read_fd)
                read_fd = None
                read_until(fd, bytearray(), b"Live events (read-only)")
                writer = threading.Thread(target=producer, daemon=True)
                writer.start()
                read_until(fd, bytearray(), b"PIN-THIS-SNAPSHOT")
                os.write(fd, b"\x1b[H")
                pinned = bytearray()
                read_until(fd, pinned, b"Reading earlier content")
                read_until(fd, pinned, b"VISIBLE-HISTORY-ANCHOR")
                release.set()
                settled = bytearray()
                read_until(fd, settled, b"Outcome: succeeded", timeout=20)
                assert b"LATEST-LIVE-TAIL" not in settled, "incoming data replaced the pinned page"
                os.write(fd, b"\x1b[F")
                live = bytearray()
                read_until(fd, live, b"LATEST-LIVE-TAIL")
                # OpenTUI may reuse cells shared by the old/new headings.
                # Reconcile cursor-positioned patches, not contiguous ANSI bytes.
                status_row = runpy.run_path(str(Path(__file__).with_name("smoke-tui-pty.py")))["StatusRow"]
                heading = status_row(140, rows=(1,))
                for segment in (pinned, settled, live):
                    heading.feed(bytes(segment).replace("·".encode(), b"."))
                heading.wait_for(fd, b"Earlier content outside window", row=1, contains=True)
                os.write(fd, b"\x1b")
                read_until(fd, bytearray(), b"\x1b[?1049l")
            if errors:
                raise RuntimeError("live producer failed: " + errors[0])
        finally:
            release.set()
            if read_fd is not None:
                os.close(read_fd)
            if writer is None:
                os.close(write_fd)
            else:
                writer.join(timeout=3)
                if writer.is_alive():
                    raise RuntimeError("live producer did not stop")
        return {"case": "follow", "accepted_records": count + 1,
                "tail_and_outcome_verified": True, "pinned_page_preserved": True,
                "workload_ms": round((monotonic() - started) * 1000, 2)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="installed rejentt adjacent to its native TUI")
    parser.add_argument("--case", choices=("all", "long", "large", "stream", "follow", "scroll"), default="all")
    parser.add_argument("--turns", type=int, default=40)
    parser.add_argument("--size", type=int, default=18 * 1024, help="bytes before large-result sentinel")
    args = parser.parse_args()
    if not 1 <= args.turns <= 128 or not 1 <= args.size <= 256 * 1024:
        parser.error("choose 1–128 turns and a 1–262144 byte fixture")
    if args.case == "scroll" and args.turns < 24:
        parser.error("scroll qualification requires at least 24 turns")
    module = runpy.run_path(str(Path(__file__).with_name("smoke-opentui-entrypoint.py")))
    helpers = module["native_terminal"], module["read_until"]
    cases = ("long", "large", "stream", "follow", "scroll") if args.case == "all" else (args.case,)
    results, passed = [], True
    for case in cases:
        try:
            with redirect_stdout(sys.stderr):
                binary = args.binary.resolve(strict=True)
                results.append(follow(binary, helpers) if case == "follow" else
                               check(binary, case, max(24, args.turns) if case == "scroll" else args.turns,
                                     args.size, helpers))
        except (AssertionError, RuntimeError, OSError) as error:
            results.append({"case": case, "error": str(error)})
            passed = False
    print(json.dumps({"fixture": "isolated-native-workstream", "tty": "140x44", "results": results}, indent=2))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())

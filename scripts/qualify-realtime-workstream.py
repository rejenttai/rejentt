#!/usr/bin/env python3
"""Drive a long conversation and a large result through the installed Unix TUI.

Uses the same credential-free local Ollama fixture and terminal restoration
checks as smoke-opentui-entrypoint.py. Never targets a user's model or chat.
"""
import argparse
from contextlib import redirect_stdout
import hashlib
import json
import os
from pathlib import Path
import runpy
import re
import select
from statistics import median
import threading
import sys
import tempfile
import termios
from time import monotonic

from tui_loopback_fixture import OllamaFixture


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


def screen_contains(screen, expected):
    return any(expected in bytes(cells) for cells in screen.rows.values())


TITLE_CONTROL = re.compile(rb"\x1b\](?:0|2);([^\x1b\x07]*)(?:\x07|\x1b\\)")
WORKING_TITLE = "Rejentt · Working".encode()
WORKED_NOTE = re.compile(rb"^\s*Worked for [0-9]+\.[0-9]s\s*$")


def current_turn_ended(data):
    """A complete current-turn Working → Idle title transition.

    The runtime-owned optional title changes to Idle only after the current
    worker finishes. Decode complete OSC controls from *this submission's*
    retained bytes; a prior title or a split control cannot be a settlement.
    """
    working = ended = False
    for title in TITLE_CONTROL.finditer(data):
        text = title[1]
        if text.endswith(WORKING_TITLE):
            working, ended = True, False
        elif text == b"Rejentt" and working:
            ended = True
    return ended


def current_result_has_worked_note(screen, expected):
    """Associate a worked note with the unique current result, not history.

    Runtime chat appends the note after the verified result, with a blank
    transcript row. Allow blank trailing rows, but never another intervening
    nonblank message or a note above the current result.
    """
    for row, cells in sorted(screen.rows.items()):
        if expected not in bytes(cells):
            continue
        for offset in range(1, 4):
            following = screen.rows.get(row + offset)
            if following is None:
                break
            text = bytes(following).strip()
            if text:
                if WORKED_NOTE.fullmatch(text):
                    return True
                break
    return False


def read_until_screen_state(fd, screen, predicate, description, timeout=12, data=None):
    deadline = monotonic() + timeout
    while not predicate():
        left = deadline - monotonic()
        if left <= 0 or not select.select([fd], [], [], left)[0]:
            state = {row: bytes(cells).rstrip() for row, cells in screen.rows.items()}
            raise RuntimeError(f"terminal screen did not show {description}: {state!r}")
        chunk = os.read(fd, 65536)
        if not chunk:
            raise RuntimeError("PTY closed before expected screen text")
        if data is not None:
            data.extend(chunk)
            if len(data) > 2 * 1024 * 1024:
                raise RuntimeError("unexpected per-turn PTY output volume")
        screen.feed(chunk)


def read_screen_until(fd, screen, expected, timeout=12, data=None):
    read_until_screen_state(fd, screen, lambda: screen_contains(screen, expected),
                            repr(expected), timeout, data)


def read_turn_settlement(fd, screen, expected, data, timeout=12):
    # The screen may contain a worked note from any earlier conversation
    # turn, or the current provisional body. Neither alone is sufficient.
    # Require fresh runtime-owned settlement of this submission AND the note
    # associated with the current unique result in reconstructed cells.
    read_until_screen_state(
        fd, screen,
        lambda: current_turn_ended(data)
        and current_result_has_worked_note(screen, expected),
        f"settled result {expected!r} and current-turn Idle title",
        timeout, data,
    )


def check_settlement_decoder(status_row):
    """Deterministic preflight of the actual consumer's settlement contract."""
    old, current = marker(0).encode(), marker(1).encode()
    screen = status_row(140, rows=range(1, 45))
    screen.feed(b"\x1b[2;1H" + old + b"\x1b[4;1HWorked for 0.2s")
    screen.feed(b"\x1b[7;1H" + current)
    if not screen_contains(screen, b"Worked for"):
        raise RuntimeError("settlement regression fixture lost the earlier worked note")
    if current_result_has_worked_note(screen, current):
        raise RuntimeError("earlier worked note qualified a provisional current result")

    working = b"\x1b]0;" + "⠋ Rejentt · Working".encode() + b"\x07"
    idle = b"\x1b]2;Rejentt\x1b\\"
    for data in (b"", idle, idle + working, working + idle[:-1]):
        if current_turn_ended(data):
            raise RuntimeError("absent, prior, or partial terminal title qualified settlement")
    data = bytearray(working + idle[:-1])
    if current_turn_ended(data):
        raise RuntimeError("split terminal control qualified before its terminator")
    data.extend(idle[-1:])
    if not current_turn_ended(data):
        raise RuntimeError("complete fresh Working to Idle transition was not recognized")
    if current_result_has_worked_note(screen, current):
        raise RuntimeError("title completion alone qualified the current result")
    if current_turn_ended(data + working):
        raise RuntimeError("a following Working title did not revoke stale Idle settlement")

    # Reconstruct an actual cursor-positioned patch; the renderer need not
    # write the full literal "Worked for" in a single PTY read.
    screen.feed(b"\x1b[9;1HWorked ")
    screen.feed(b"\x1b[9;8Hfor 0.3s")
    if not current_result_has_worked_note(screen, current):
        raise RuntimeError("fresh adjacent worked note was not reconstructed")
    if current_turn_ended(working):
        raise RuntimeError("visible note without fresh Idle qualified settlement")
    screen.feed(b"\x1b[8;1Hintervening nonblank row")
    if current_result_has_worked_note(screen, current):
        raise RuntimeError("worked note qualified a different intervening message")


def check(binary, mode, turns, size, helpers):
    native_terminal, read_until, status_row = helpers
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
                   "TERM": "xterm-256color", "COLORTERM": "truecolor", "LANG": "C.UTF-8",
                   "REJENTT_TUI_TITLE_ANIMATION": "1"}
            if mode == "stream":
                env["REJENTT_OLLAMA_STREAM"] = "1"
            # The fixture owns admission and runs in this process. Inherit its
            # bound listener in the supervisor so child teardown cannot race a
            # replacement service, matching the normal native smoke protocol.
            start = monotonic()
            with native_terminal(str(binary), [], str(workspace), env, (provider.fileno(),)) as fd:
                data = bytearray()
                screen = status_row(140, rows=range(1, 45))
                read_until(fd, data, b"fixture-model", screen=screen)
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
                    read_until(fd, data, goal.encode(), screen=screen)
                    data.clear()
                    begin = monotonic()
                    os.write(fd, b"\r")
                    try:
                        if mode == "stream":
                            def observe_before_settlement():
                                nonlocal screen
                                read_screen_until(
                                    fd, screen, marker(i).encode(), timeout=3, data=data,
                                )
                                if (current_turn_ended(data)
                                        or current_result_has_worked_note(screen, marker(i).encode())):
                                    raise RuntimeError("premature settlement")
                                termios.tcsetwinsize(fd, (32, 90))
                                screen = status_row(90, rows=range(1, 33))
                            provider.after_stream_item = observe_before_settlement
                        provider.step(i + 1)
                        # Ordinary native turns can also display provisional output.
                        # Require authoritative settlement before the next submission.
                        read_turn_settlement(fd, screen, marker(i).encode(), data)
                    except (AssertionError, RuntimeError) as cause:
                        raise RuntimeError(
                            f"{mode}: public result tail not verified on turn {i + 1}; "
                            f"{provider.request_count} task requests accepted; "
                            f"{type(cause).__name__}: {cause}"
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
                    # match uses fresh PTY output, never a cached startup frame.
                    # Settle before scrolling, then shrink to force many seams.
                    termios.tcsetwinsize(fd, (20, 92))
                    screen = status_row(92, rows=range(1, 21))
                    draft = b"unsent-scroll-draft"
                    os.write(fd, draft)
                    read_until(fd, bytearray(), draft, screen=screen)
                    for key, expected in ((b"\x1b[5~", marker(0)), (b"\x1b[6~", marker(count - 1))):
                        until = monotonic() + 20
                        frames = bytearray()
                        while not screen_contains(screen, expected.encode()) and monotonic() < until:
                            os.write(fd, key)
                            # Render/flush one key at a time; no flood of key
                            # input while the terminal is applying new geometry.
                            if select.select([fd], [], [], 0.1)[0]:
                                chunk = os.read(fd, 65536)
                                if not chunk:
                                    raise RuntimeError("PTY closed during history traversal")
                                frames.extend(chunk)
                                if len(frames) > 2 * 1024 * 1024:
                                    raise RuntimeError("unexpected history traversal volume")
                                screen.feed(chunk)
                        if not screen_contains(screen, expected.encode()):
                            raise RuntimeError(
                                f"continuous scroll key {key.hex()} did not reach {expected}; "
                                f"received {len(frames)} terminal bytes; "
                                f"last frame bytes={bytes(frames[-256:]).hex()}"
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
    native_terminal, read_until, status_row = helpers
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
    parser.add_argument("binary", type=Path, nargs="?", help="installed rejentt adjacent to its native TUI")
    parser.add_argument("--self-test", action="store_true", help="run deterministic settlement decoder regressions only")
    parser.add_argument("--case", choices=("all", "long", "large", "stream", "follow", "scroll"), default="all")
    parser.add_argument("--turns", type=int, default=40)
    parser.add_argument("--size", type=int, default=18 * 1024, help="bytes before large-result sentinel")
    args = parser.parse_args()
    if args.binary is None and not args.self_test:
        parser.error("an installed rejentt binary is required unless --self-test is selected")
    if not 1 <= args.turns <= 128 or not 1 <= args.size <= 256 * 1024:
        parser.error("choose 1–128 turns and a 1–262144 byte fixture")
    if args.case == "scroll" and args.turns < 24:
        parser.error("scroll qualification requires at least 24 turns")
    module = runpy.run_path(str(Path(__file__).with_name("smoke-opentui-entrypoint.py")))
    pty_module = runpy.run_path(str(Path(__file__).with_name("smoke-tui-pty.py")))
    helpers = module["native_terminal"], module["read_until"], pty_module["StatusRow"]
    check_settlement_decoder(pty_module["StatusRow"])
    if args.self_test:
        print("PASS: current-turn settlement decoder regressions")
        return 0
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

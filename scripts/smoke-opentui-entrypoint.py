#!/usr/bin/env python3
"""Exercise installed rejentt in a disposable native Unix PTY."""
from contextlib import contextmanager
import errno
import json
import os
from pathlib import Path
import pty
import re
import signal
import select
import subprocess
import sys
import tempfile
import termios
import time

from tui_loopback_fixture import OllamaFixture


def read_until(fd, data, marker, timeout=12, screen=None):
    end = time.monotonic() + timeout
    while marker not in data and time.monotonic() < end:
        if not select.select([fd], [], [], max(0, end - time.monotonic()))[0]:
            break
        try:
            chunk = os.read(fd, 65536)
        except OSError as exc:
            if exc.errno != errno.EIO:  # Some Unix PTYs report EIO at EOF.
                raise
            break
        if not chunk:
            break
        data.extend(chunk)
        if screen is not None:
            screen.feed(chunk)
        assert len(data) <= 2 * 1024 * 1024, "unexpected PTY output volume"
    observed = bytes(data)
    found = marker in observed
    assert found, (
        f"missing {marker!r} (snapshot_match={found}, bytes={len(observed)}): "
        f"{observed[-1000:]!r}"
    )


def wait_for_provider(fd, data, listener, timeout):
    """Keep draining terminal frames while observing provider admission."""
    deadline = time.monotonic() + timeout
    while True:
        remaining = max(0, deadline - time.monotonic())
        ready, _, _ = select.select([listener, fd], [], [], remaining)
        if listener in ready:
            return True
        if fd in ready:
            try:
                chunk = os.read(fd, 65536)
            except OSError as exc:
                if exc.errno != errno.EIO:
                    raise
                chunk = b""
            assert chunk, f"PTY exited before provider admission: {bytes(data[-1000:])!r}"
            data.extend(chunk)
            assert len(data) <= 2 * 1024 * 1024, "unexpected PTY output volume"
        if time.monotonic() >= deadline:
            return False


# Keep the session leader alive while checking termios after Rejentt exits:
# macOS revokes the controlling terminal when the session leader exits.
PTY_SUPERVISOR = """
import fcntl
import subprocess
import sys
import termios

fcntl.ioctl(0, termios.TIOCSCTTY, 0)
before = termios.tcgetattr(0)
descriptors = tuple(map(int, sys.argv[1].split(","))) if sys.argv[1] else ()
code = subprocess.call(sys.argv[2:], pass_fds=descriptors)
if code != 0:
    print(f"PTY: app exit status {code}", file=sys.stderr, flush=True)
    sys.exit(1)
if termios.tcgetattr(0) != before:
    print("PTY: app did not restore terminal mode", file=sys.stderr, flush=True)
    sys.exit(85)
print("PTY: app exited 0 and terminal mode was restored", flush=True)
"""


def sample_mac_exit(child):
    if sys.platform != "darwin":
        return
    try:
        result = subprocess.run(
            ["/usr/bin/sample", str(child.pid), "1", "10"],
            capture_output=True, timeout=4, check=False, text=True, errors="replace",
        )
    except (OSError, subprocess.TimeoutExpired):
        print("PTY: macOS exit sample unavailable", flush=True)
        return
    # Only emit bounded stack symbol names, not runner paths or arguments.
    in_graph = False
    count = 0
    for line in result.stdout.splitlines():
        if line.strip() == "Call graph:":
            in_graph = True
            continue
        if in_graph and line and not line[0].isspace():
            break
        if not in_graph:
            continue
        frame = re.search(r"\b([A-Za-z_][A-Za-z0-9_.:$]{0,159}) \(in [^)]+\)", line)
        if frame and count < 40:
            count += 1
            print(f"PTY: exit stack {frame[1]}", flush=True)
    if not count:
        print(f"PTY: macOS exit sample had no frames (status {result.returncode})", flush=True)


def wait_terminal_exit(child, fd, timeout=5):
    deadline = time.monotonic() + timeout
    remaining_bytes = 2 * 1024 * 1024
    while child.poll() is None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            sample_mac_exit(child)
            raise AssertionError("OpenTUI restored the screen but did not exit")
        if not select.select([fd], [], [], min(0.05, remaining))[0]:
            continue
        try:
            output = os.read(fd, 65536)
        except OSError as exc:
            if exc.errno != errno.EIO:
                raise
            output = b""
        if not output:
            time.sleep(min(0.02, remaining))
        remaining_bytes -= len(output)
        assert remaining_bytes >= 0, "unexpected PTY output while exiting"
    if child.returncode == 85:
        raise AssertionError("OpenTUI did not restore terminal mode")
    assert child.returncode == 0, f"OpenTUI supervisor failed (status {child.returncode})"


@contextmanager
def native_terminal(binary, args, workspace, env, inherited=()):
    mode = args[1] if args[:1] == ["--take-terminal"] and len(args) > 1 else "(default)"
    print(f"PTY: opening {Path(binary).name} {mode}", flush=True)
    fd, slave = pty.openpty()
    child = None
    try:
        termios.tcsetwinsize(slave, (44, 140))
        child = subprocess.Popen(
            [sys.executable, "-I", "-c", PTY_SUPERVISOR, ",".join(map(str, inherited)), binary, *args],
            stdin=slave, stdout=slave, stderr=slave, pass_fds=tuple(inherited),
            start_new_session=True, cwd=workspace, env=env,
        )
        print("PTY: child started; waiting for the terminal transcript", flush=True)
        yield fd
        wait_terminal_exit(child, fd)
        print("PASS: application exited 0 and restored all terminal settings", flush=True)
    finally:
        running = child is not None and child.poll() is None
        try:
            if running:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        finally:
            os.close(slave)
            os.close(fd)
        if running:
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                print("PTY: child did not reap after kill and PTY close", flush=True)


def smoke_viewers(binary, workspace, env):
    no_checkpoint = subprocess.run(
        [binary, "--inspect-checkpoint", "missing.json"],
        cwd=workspace, env=env, capture_output=True, timeout=10,
    )
    assert no_checkpoint.returncode != 0 and not no_checkpoint.stdout
    assert b"read a bounded regular checkpoint" in no_checkpoint.stderr
    assert b"\x1b" not in no_checkpoint.stderr

    event = (json.dumps({
        "version": 1, "sequence": 1, "type": "text_delta",
        "item_id": "example", "text": "Recorded viewer fixture\n```diff\n- old\n+ new\n```\n",
    }) + "\n").encode()
    capture = Path(workspace) / "capture.jsonl"
    capture.write_bytes(event)
    with capture.open("rb") as source:
        args = ["--take-terminal", "--view-events-fd", str(source.fileno())]
        with native_terminal(binary, args, workspace, env, (source.fileno(),)) as fd:
            data = bytearray()
            read_until(fd, data, b"Recorded events (read-only)")
            read_until(fd, data, b"Recorded viewer fixture")
            os.write(fd, b"d")
            read_until(fd, data, b"[Diff hidden]")
            os.write(fd, b"\x1b")
            read_until(fd, data, b"\x1b[?1049l")
        assert source.tell() == 0
    assert capture.read_bytes() == event

    event_in, event_out = os.pipe()
    ready_in, ready_out = os.pipe()
    try:
        os.set_blocking(event_in, False)
        os.set_blocking(ready_out, False)
        args = ["--take-terminal", "--follow-events-fd", str(event_in),
                "--ready-fd", str(ready_out)]
        with native_terminal(binary, args, workspace, env, (event_in, ready_out)) as fd:
            data = bytearray()
            read_until(fd, data, b"Live events (read-only)")
            assert select.select([ready_in], [], [], 5)[0] and os.read(ready_in, 1) == b"R"
            live_event = event.replace(b"Recorded viewer fixture", b"Live viewer fixture")
            os.write(event_out, live_event)
            os.close(event_out)
            event_out = None
            read_until(fd, data, b"Live viewer fixture")
            os.write(fd, b"\x1b")
            read_until(fd, data, b"\x1b[?1049l")
    finally:
        for descriptor in (event_in, event_out, ready_in, ready_out):
            if descriptor is not None:
                os.close(descriptor)
    print("PASS: recorded/live OpenTUI viewers, caller readiness and restoration")


def smoke_local_read(binary, workspace, env):
    path = Path(workspace) / "fixture.txt"
    secret = b"local-read-fixture-not-for-display"
    path.write_bytes(secret)
    with native_terminal(binary, ["--take-terminal", "--read-local", workspace], workspace, env) as fd:
        data = bytearray()
        read_until(fd, data, b"Local read (read-only)")
        os.write(fd, b"fixture.txt\r")
        # The incremental renderer may reuse the initial "Read" cells.
        read_until(fd, data, b" completed")
        read_until(fd, data, b"[File read]")
        assert secret not in data
        os.write(fd, b"\x1b")
        read_until(fd, data, b"\x1b[?1049l")
    assert path.read_bytes() == secret
    print("PASS: local read via native OpenTUI, no file mutation or content disclosure")


def smoke_companion(binary, workspace, env):
    companion = str(Path(binary).with_name("rejentt-tui"))
    with native_terminal(companion, ["--take-terminal"], workspace, env) as fd:
        data = bytearray()
        read_until(fd, data, b"Scripted preview")
        os.write(fd, b"test preview\r")
        read_until(fd, data, b"Offline fixture")
        read_until(fd, data, b"No model or tool was called.")
        os.write(fd, b"\x1b")
        read_until(fd, data, b"\x1b[?1049l")
    with native_terminal(companion, ["--take-terminal", "--pick-model"], workspace, env) as fd:
        data = bytearray()
        read_until(fd, data, b"Search models")
        os.write(fd, b"\x1b")
        read_until(fd, data, b"\x1b[?1049l")
    with native_terminal(companion, ["--take-terminal", "--chat", workspace], workspace, env) as fd:
        data = bytearray()
        read_until(fd, data, b"Ctrl+P")
        read_until(fd, data, b"Recent sessions")
        read_until(fd, data, b"No saved sessions in this workspace")
        os.write(fd, b"/sessions\r")
        read_until(fd, data, b"No saved sessions are available in this workspace.")
        os.write(fd, b"\x1b")
        time.sleep(0.15)  # Let the palette dismissal render before the next key.
        os.write(fd, b"\x03")
        read_until(fd, data, b"\x1b[?1049l")
    print("PASS: standalone OpenTUI preview, model picker, workspace home and empty session picker")


def smoke_model_composer(binary, workspace, env):
    # Bind the built-in loopback address before running the normal CLI.
    # If occupied, fail without contacting the process already on that port.
    # The child retains the bound descriptor even if this driver dies.
    workspace = Path(workspace)
    config = workspace / "model-config.toml"
    settings = 'provider = "ollama"\nmodel = "fixture-model"\n'
    config.write_text(settings, encoding="utf-8")
    env = dict(env, REJENTT_CONFIG=str(config))
    document = workspace / "model-input.txt"
    document.write_bytes(b"disposable read fixture")
    original_files = set(workspace.iterdir())
    denied_name = "model-should-not-write.txt"
    complete = ("complete_task", {"result": "Native model fixture succeeded"})
    read = ("read_file", {"path": document.name})
    write = ("create_file", {"path": denied_name, "contents": "must not be written"})
    for case, replies in (
        ("read", [read, complete]),
        ("denied", [write, read, complete]),
        ("cancelled", [read, read, complete]),
    ):
        with OllamaFixture(replies, port=11434, expected_streaming=True) as provider:
            with native_terminal(binary, [], str(workspace), env, (provider.fileno(),)) as fd:
                data = bytearray()
                read_until(fd, data, b"fixture-model")

                def draft_and_submit(first, second):
                    provider.literal_goal = first + "\n" + second
                    data.clear()
                    # Shift+Enter inserts the newline; backspace fixes the typo.
                    os.write(fd, first.encode() + b"\x1b[13;2u" + second[:-1].encode()
                             + b"X\x7f" + second[-1:].encode())
                    read_until(fd, data, second.encode())
                    assert not wait_for_provider(fd, data, provider.socket, 0.15), \
                        "editing contacted the provider"
                    data.clear()
                    os.write(fd, b"\r")
                    assert wait_for_provider(fd, data, provider.socket, 5), \
                        f"submission did not contact the configured fixture: {bytes(data[-1000:])!r}"

                draft_and_submit("fixture alpha", "fixture beta")
                if case == "cancelled":
                    def cancel_provider_request():
                        os.write(fd, b"\x1b")
                        read_until(fd, data, b"Cancelling", timeout=3)

                    provider.cancel_before_reply = cancel_provider_request
                provider.step(1)
                if case != "read":
                    terminal = b"Cancelled" if case == "cancelled" else b"Failed"
                    read_until(fd, data, terminal)
                    assert set(workspace.iterdir()) == original_files
                    assert not select.select([provider.socket], [], [], 0.15)[0]
                    draft_and_submit("fixture followup", "fixture fresh")
                    provider.step(2)
                if case == "read":
                    # The next provider reply is deliberately withheld: these are
                    # live Runtime-owned widgets, not a rebuild from final history.
                    read_until(fd, data, b"read_file")
                    read_until(fd, data, b"Ctrl+Shift+D details")
                    detail = f"{document.stat().st_size} bytes read".encode()
                    assert detail not in data, "collapsed tool details already visible"
                    os.write(fd, b"\x1b[100;6u")  # Ctrl+Shift+D in CSI-u.
                    read_until(fd, data, detail)
                    assert b"disposable read fixture" not in data, "file contents disclosed"
                    assert b"Thinking summary" not in data, "unsupported summary fabricated"
                provider.step(2 if case == "read" else 3)
                read_until(fd, data, complete[1]["result"].encode())
                assert config.read_text(encoding="utf-8") == settings
                assert document.read_bytes() == b"disposable read fixture"
                assert set(workspace.iterdir()) == original_files
                os.write(fd, b"\x03")
                read_until(fd, data, b"\x1b[?1049l")
    print("PASS: native OpenTUI multiline model submission, workspace write denial, cancellation and fresh submission")


def smoke_monochrome(binary, workspace, env):
    # Exercise the real installed entry point, not merely the theme resolver.
    # Keep truecolor capability advertised: the explicit opt-out must win.
    plain = {**env, "NO_COLOR": "1", "REJENTT_TUI_REDUCED_MOTION": "1"}
    with native_terminal(binary, [], workspace, plain) as fd:
        data = bytearray()
        read_until(fd, data, b"Ctrl+P")
        os.write(fd, b"plaindraft")
        read_until(fd, data, b"plaindraft")
        os.write(fd, b"\x03")
        read_until(fd, data, b"\x1b[?1049l")
        sgr = re.findall(rb"\x1b\[([0-9;:]*)m", data)
        # Default colors (39/49), inverse, bold and reset are still valid.
        for sequence in sgr:
            fields = {int(n) for n in re.split(rb"[;:]", sequence) if n}
            color = set(range(30, 39)) | set(range(40, 49)) | set(range(90, 98)) | set(range(100, 108))
            assert fields.isdisjoint(color), f"NO_COLOR emitted a color SGR: {sequence!r}"
    print("PASS: NO_COLOR kept terminal-default colors on a truecolor PTY")


def main():
    binary = str(Path(sys.argv[1]).resolve(strict=True))
    with tempfile.TemporaryDirectory(prefix="rejentt-pty-") as root:
        root = Path(root)
        workspace = root / "workspace"
        home = root / "home"
        config_home = home / ".config"
        workspace.mkdir(mode=0o700)
        config_home.mkdir(parents=True, mode=0o700)
        env = {
            "PATH": "/usr/bin:/bin",
            "TERM": "xterm-256color",
            "COLORTERM": "truecolor",
            "LANG": "C.UTF-8",
            "HOME": str(home),
            "XDG_CONFIG_HOME": str(config_home),
        }
        result = subprocess.run(
            [binary, "--help"], cwd=workspace, env=env, capture_output=True, timeout=10
        )
        assert result.returncode == 0 and b"usage:" in result.stdout.lower()
        print("PASS: headless CLI help", flush=True)
        with native_terminal(binary, [], workspace, env) as fd:
            data = bytearray()
            read_until(fd, data, b"\x1b[?1049h")
            read_until(fd, data, b"Ctrl+P")
            os.write(fd, b"OpenTUI draft")
            read_until(fd, data, b"OpenTUI draft")
            os.write(fd, b"\x03")
            read_until(fd, data, b"\x1b[?1049l")
            print("PTY: bare rejentt restored the alternate screen", flush=True)
        smoke_monochrome(binary, workspace, env)
        smoke_viewers(binary, workspace, env)
        smoke_local_read(binary, workspace, env)
        smoke_companion(binary, workspace, env)
        smoke_model_composer(binary, workspace, env)
    print("PASS: bare rejentt opened OpenTUI, echoed a draft, and restored the terminal")


if __name__ == "__main__":
    main()

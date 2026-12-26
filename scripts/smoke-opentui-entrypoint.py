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


def read_until(fd, data, marker, timeout=12):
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
        assert len(data) <= 2 * 1024 * 1024, "unexpected PTY output volume"
    assert marker in data, f"missing {marker!r}: {bytes(data[-1000:])!r}"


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
def native_terminal(binary, args, workspace, env, inherited=(), on_spawn=None):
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
        if on_spawn is not None:
            on_spawn(child.pid)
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
        os.write(fd, b"\x03")
        read_until(fd, data, b"\x1b[?1049l")
    print("PASS: standalone OpenTUI preview, model picker, and explicit workspace chat")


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
    # Retained checkpoints use a separate private user-state location; workspace
    # mutation assertions remain exact.
    state_root = tempfile.TemporaryDirectory(prefix="rejentt-retained-state-")
    env = dict(env, HOME=state_root.name, XDG_CONFIG_HOME=state_root.name)
    for case, replies in (
        ("read", [read, complete, ("complete_task", {"result": "Native retained followup succeeded"})]),
        ("denied", [write, read, complete]),
        ("cancelled", [read, read, complete]),
    ):
        with OllamaFixture(replies, port=11434) as provider:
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
                    assert not select.select([provider.socket], [], [], 0.15)[0], \
                        "editing contacted the provider"
                    data.clear()
                    os.write(fd, b"\r")
                    assert select.select([provider.socket], [], [], 5)[0], \
                        "submission did not contact the configured fixture"

                draft_and_submit("fixture alpha", "fixture beta")
                if case == "cancelled":
                    def cancel_provider_request():
                        os.write(fd, b"\x1b")
                        read_until(fd, data, b"Cancelling", timeout=3)

                    provider.cancel_before_reply = cancel_provider_request
                provider.step(1)
                if case != "read":
                    # The shared runtime now supplies an authoritative failed
                    # terminal outcome on this denied write. An unavailable
                    # result is not proof that the denied task actually ended.
                    read_until(fd, data, b"Cancelled" if case == "cancelled" else b"Failed")
                    assert b"Task result unavailable" not in data
                    assert set(workspace.iterdir()) == original_files
                    assert not select.select([provider.socket], [], [], 0.15)[0]
                    draft_and_submit("fixture followup", "fixture fresh")
                    # Current multiline input is now inside a JSON projection of
                    # retained exchanges. Require the decoded literal JSON, not
                    # an unescaped newline in the provider message.
                    provider.literal_goal = "fixture followup\\nfixture fresh"
                    provider.step(2)
                provider.step(2 if case == "read" else 3)
                read_until(fd, data, complete[1]["result"].encode())
                if case == "read":
                    draft_and_submit("fixture retained", "fixture second")
                    provider.literal_goal = "fixture retained\\nfixture second"
                    provider.expected_messages = [[], [], [
                        "fixture alpha", "fixture beta",
                        complete[1]["result"], "fixture retained", "fixture second",
                    ]]
                    provider.step(3)
                    read_until(fd, data, b"Native retained followup succeeded")
                    checkpoints = list(Path(state_root.name).glob("**/sessions/*.json"))
                    assert len(checkpoints) == 1, "retained turns must share one stored chat"
                    # Checkpoint codec shape may change; require canonical
                    # exchanges in the same private checkpoint, not UI text.
                    checkpoint = checkpoints[0].read_text(encoding="utf-8")
                    for value in ("fixture alpha", "fixture beta", complete[1]["result"],
                                  "fixture retained", "fixture second", "Native retained followup succeeded"):
                        assert value in checkpoint, "missing retained canonical exchange"
                assert config.read_text(encoding="utf-8") == settings
                assert document.read_bytes() == b"disposable read fixture"
                assert set(workspace.iterdir()) == original_files
                os.write(fd, b"\x03")
                read_until(fd, data, b"\x1b[?1049l")
    state_root.cleanup()
    print("PASS: native OpenTUI multiline model submission, retained Core conversation, workspace write denial, cancellation and fresh submission")


def smoke_background_lifetime(binary, workspace, env):
    """Real native retained process scope, exact approval and idle transitions."""
    with tempfile.TemporaryDirectory(prefix="rejentt-background-workspace-") as work,             tempfile.TemporaryDirectory(prefix="rejentt-background-state-") as state:
        work = Path(work)
        state = Path(state)
        config = work / "model-config.toml"
        config.write_text('provider = "ollama"\nmodel = "fixture-model"\n', encoding="utf-8")
        env = dict(env, REJENTT_CONFIG=str(config), HOME=str(state), XDG_CONFIG_HOME=str(state))

        def command(cmd):
            return ("exec_command", {
                "cmd": cmd, "shell": "/bin/sh", "login": False, "tty": False,
                "yield_time_ms": 250,
            })

        def complete(text):
            return ("complete_task", {"result": text})

        replies = [
            command("read v; printf 'done:%s' \"$v\""),
            complete("Background retained first"),
            ("write_stdin", {"session_id": 1000, "chars": "approved\n", "yield_time_ms": 1000}),
            complete("Background collected first"),
            command("sh collect.sh"),
            complete("Background retained collect"),
            command("sh stop.sh"),
            complete("Background retained second"),
            command("sh plan.sh"),
            complete("Background retained third"),
        ]
        # Keep exact approval previews within the existing bound, using
        # disposable, known fixture scripts rather than weakening review.
        (work / "collect.sh").write_text("sleep 1; printf remaining-collect-tail\n")
        (work / "stop.sh").write_text("sleep 1; echo stop-tail; sleep 8; touch stopped-effect.txt\n")
        (work / "plan.sh").write_text("sleep 8; printf late > plan-effect.txt\n")
        expected = [(), (), ("Live session process state", "1000: Running"),
                    ("done:approved", "stdin_write_queued"), (), (), (), (), (), ()]

        with OllamaFixture(replies, port=11434, expected_messages=expected) as provider:
            with native_terminal(binary, [], str(work), env, (provider.fileno(),)) as fd:
                data = bytearray()
                read_until(fd, data, b"fixture-model")

                def menu(command_text, search_prompt, query=None):
                    data.clear()
                    os.write(fd, command_text.encode() + b"\r")
                    read_until(fd, data, search_prompt)
                    if query is not None:
                        data.clear()
                        os.write(fd, query.encode())
                        read_until(fd, data, query.encode())
                        os.write(fd, b"\r")
                        # Give the native input callback opportunity to apply
                        # the choice before issuing the next composer action.
                        time.sleep(0.2)

                def await_provider_or_approval(required_preview=None):
                    deadline = time.monotonic() + 8
                    approved = False
                    data.clear()
                    while time.monotonic() < deadline:
                        ready, _, _ = select.select([provider.socket, fd], [], [], 0.1)
                        if provider.socket in ready:
                            if required_preview is not None:
                                assert approved, "cross-turn stdin was not freshly approved"
                            return
                        if fd in ready:
                            chunk = os.read(fd, 65536)
                            if not chunk:
                                break
                            data.extend(chunk)
                            assert len(data) <= 2 * 1024 * 1024
                            if b"Approve this action?" in data:
                                # Type only after the full exact request is rendered.
                                if required_preview is not None:
                                    read_until(fd, data, required_preview)
                                os.write(fd, b"approve\r")
                                approved = True
                                data.clear()
                    raise AssertionError(f"expected provider request or approval: {bytes(data[-1000:])!r}")

                def wait_marker_clear(marker):
                    deadline = time.monotonic() + 5
                    while time.monotonic() < deadline:
                        if "CLEAR_V1" in marker.read_text(encoding="utf-8"):
                            return
                        if select.select([fd], [], [], 0.05)[0]:
                            data.extend(os.read(fd, 65536))
                    raise AssertionError(f"process marker remained pending: {bytes(data[-1000:])!r}")

                def read_verified_cleanup():
                    # Native rendering emits individual styled words at
                    # coordinates; an earlier collected/exited result may
                    # also be re-rendered while a new stop is being applied.
                    deadline = time.monotonic() + 10
                    while time.monotonic() < deadline:
                        plain = re.sub(rb"\x1b\[[0-?]*[ -/]*[@-~]", b"", data)
                        if re.search(rb"Process\s*stopped\s*\xc2\xb7\s*process\s*group\s*cleanup\s*verified", plain):
                            return
                        if select.select([fd], [], [], 0.1)[0]:
                            data.extend(os.read(fd, 65536))
                        assert len(data) <= 2 * 1024 * 1024
                    raise AssertionError(f"missing verified stop: {bytes(plain[-500:])!r}")

                def submit(goal, first_step, final_text, pending, approval_preview=None):
                    data.clear()
                    os.write(fd, goal.encode() + b"\r")
                    if not select.select([provider.socket], [], [], 5)[0]:
                        while select.select([fd], [], [], 0.05)[0]:
                            data.extend(os.read(fd, 65536))
                            if len(data) > 2 * 1024 * 1024:
                                break
                        raise AssertionError(f"native submission not admitted: {bytes(data[-3000:])!r}")
                    provider.step(first_step)
                    await_provider_or_approval(approval_preview)
                    provider.step(first_step + 1)
                    data.clear()
                    read_until(fd, data, final_text.encode())
                    # The actual retained host must have durably committed this reply.
                    end = time.monotonic() + 5
                    while time.monotonic() < end:
                        checkpoints = list(state.glob("**/sessions/*.json"))
                        if len(checkpoints) == 1 and final_text in checkpoints[0].read_text(encoding="utf-8"):
                            marker = checkpoints[0].with_suffix(".process-lifetime")
                            expected_marker = ("PENDING" if pending else "CLEAR") + "_V1"
                            if marker.is_file() and expected_marker in marker.read_text(encoding="utf-8"):
                                return marker
                        time.sleep(0.05)
                    raise AssertionError("native background checkpoint/lifetime marker did not match")

                menu("/mode", b"Search modes")
                # Plan is selected at launch; Build is the preceding row.
                os.write(fd, b"\x1b[A")
                time.sleep(0.15)
                os.write(fd, b"\r")
                time.sleep(0.2)
                # Explicit Untrusted/Ask requests each ordinary effect; this
                # is separate from the Full Access sandbox selection.
                menu("/permissions", b"Search permissions")
                os.write(fd, b"\x1b[A")
                time.sleep(0.15)
                os.write(fd, b"\r")
                time.sleep(0.2)
                menu("/sandbox", b"Search sandbox scopes")
                # The disclosed Full Access choice is the last row. Wait for
                # the native warning to be rendered before selecting it.
                data.clear()
                os.write(fd, b"\x1b[F")
                read_until(fd, data, b"changes, or this session closes.")
                time.sleep(0.2)
                os.write(fd, b"\r")
                time.sleep(0.2)
                marker = submit("start background first", 1, "Background retained first", True)
                menu("/background", b"Search background processes")
                read_until(fd, data, b"Stop #1000")
                os.write(fd, b"\x1b")
                time.sleep(0.15)
                submit("collect background first", 3, "Background collected first", False,
                       b"Input to retained process #1000")
                wait_marker_clear(marker)

                submit("start background collect", 5, "Background retained collect", True)
                time.sleep(1.2)
                menu("/background", b"Search background processes")
                read_until(fd, data, b"Collect #1001")
                data.clear()
                os.write(fd, b"\r")
                read_until(fd, data, b"remaining-collect-tail")
                read_until(fd, data, b"No retained processes")
                wait_marker_clear(marker)
                os.write(fd, b"\x1b")
                time.sleep(0.15)

                submit("start background second", 7, "Background retained second", True)
                time.sleep(1.2)
                menu("/background", b"Search background processes")
                read_until(fd, data, b"Stop #1002")
                data.clear()
                os.write(fd, b"\r")
                read_verified_cleanup()
                read_until(fd, data, b"stop-tail")
                read_until(fd, data, b"No retained processes")
                wait_marker_clear(marker)
                os.write(fd, b"\x1b")
                time.sleep(0.15)

                submit("start background third", 9, "Background retained third", True)
                menu("/mode", b"Search modes")
                data.clear()
                os.write(fd, b"\x1b[B")
                time.sleep(0.15)
                os.write(fd, b"\r")
                read_verified_cleanup()
                wait_marker_clear(marker)
                # Wait past both actual delayed writes, proving selection did
                # not simply hide the old process row.
                time.sleep(8.2)
                assert not (work / "stopped-effect.txt").exists()
                assert not (work / "plan-effect.txt").exists()
                menu("/background", b"No retained processes")
                os.write(fd, b"\x1b")
                time.sleep(0.15)
                data.clear()
                os.write(fd, b"\x03")
                read_until(fd, data, b"\x1b[?1049l")
    print("PASS: actual retained native background list, fresh approval, Collect/Stop remaining output, Plan cleanup, durable marker and terminal restoration")



def validate_managed_observation(request_index, request):
    """Never complete a test turn without its actual successful native effect."""
    if request_index == 0:
        return
    if request_index != 1:
        raise ValueError("unexpected managed fixture turn")
    marker = "Prior workspace observations (JSON):\n"
    prompts = [
        item.get("content") or "" for item in request["messages"]
        if marker in (item.get("content") or "")
    ]
    if len(prompts) != 1:
        raise ValueError("missing exact native observation prompt")
    observations = json.loads(prompts[0].split(marker, 1)[1].splitlines()[0])
    if len(observations) != 1:
        raise ValueError("expected exactly one executed action")
    result = observations[0]["result"]
    if (result.get("profile") != "sandboxed_exec_command_v1"
            or result.get("outcome") != {"exited": 0}
            or result.get("cleanup_confirmed") is not True
            or "MANAGED_RENDERER_OWNER_DENIED" not in json.dumps(result)):
        raise ValueError("native managed owner denial/cleanup not established")


def smoke_managed_owner_denial(binary, helper_mode):
    """Run the actual release candidate launcher and renderer in a native PTY."""
    assert sys.platform.startswith("linux") and helper_mode in ("bundled", "system")
    with (tempfile.TemporaryDirectory(prefix="rejentt-managed-pty-") as work,
          tempfile.TemporaryDirectory(prefix="rejentt-managed-owner-") as home):
        work = Path(work)
        home = Path(home)
        owner = home / "config/rejentt"
        owner.mkdir(mode=0o700, parents=True)
        owner.parent.chmod(0o700)
        rules = owner / "rules"
        rules.mkdir(mode=0o700)
        settings = owner / "config.toml"
        settings.write_text(
            'provider = "ollama"\nmodel = "fixture-model"\n'
            '[features.network_proxy]\nenabled = true\n', encoding="utf-8",
        )
        settings.chmod(0o600)
        rule = rules / "owner.rules"
        rule.write_text(
            'prefix_rule(pattern = ["/usr/bin/python3"], decision = "allow")\n'
            'network_rule(host = "127.0.0.1", protocol = "http", decision = "allow")\n',
            encoding="utf-8",
        )
        rule.chmod(0o600)
        (work / "managed-probe.py").write_text(
            r'''import os, socket, urllib.parse
proxy = urllib.parse.urlsplit(os.environ["HTTP_PROXY"])
with socket.create_connection((proxy.hostname, proxy.port), timeout=20) as conn:
    conn.sendall(b"CONNECT owner-review.invalid:443 HTTP/1.1\r\nHost: owner-review.invalid:443\r\nConnection: close\r\n\r\n")
    data = b""
    while not data.endswith(b"\r\n\r\n") and len(data) < 8192:
        byte = conn.recv(1)
        if not byte:
            break
        data += byte
    assert data.split()[1] == b"403", data
with open("managed-proof.txt", "x") as proof:
    proof.write("denied")
print("MANAGED_RENDERER_OWNER_DENIED")
''', encoding="utf-8",
        )
        env = {
            "PATH": "/usr/bin:/bin",
            "TERM": "xterm-256color",
            "COLORTERM": "truecolor",
            "LANG": "C.UTF-8",
            "HOME": str(home),
            "XDG_CONFIG_HOME": str(owner.parent),
        }
        if helper_mode == "bundled":
            env["REJENTT_FORCE_BUNDLED_BWRAP"] = "1"
        complete = "Managed native result checked"
        replies = [
            ("exec_command", {
                "executable": "/usr/bin/python3",
                "argv": ["managed-probe.py"],
                "workdir": str(work),
            }),
            ("complete_task", {"result": complete}),
        ]
        with OllamaFixture(replies, port=11434,
                           validate_task_request=validate_managed_observation) as provider:
            with native_terminal(binary, [], str(work), env, (provider.fileno(),)) as fd:
                data = bytearray()
                read_until(fd, data, b"fixture-model")

                def menu(command, prompt):
                    data.clear()
                    os.write(fd, command + b"\r")
                    read_until(fd, data, prompt)

                # The existing menus own mode selection. At launch Plan is
                # selected; Build is preceding. Build defaults are Workspace
                # and On request. Select the Restricted network row explicitly.
                menu(b"/mode", b"Search modes")
                os.write(fd, b"\x1b[A")
                time.sleep(0.15)
                os.write(fd, b"\r")
                time.sleep(0.2)
                menu(b"/network", b"Search network policies")
                os.write(fd, b"\x1b[B")
                time.sleep(0.15)
                os.write(fd, b"\r")
                time.sleep(0.2)
                goal = "Verify release managed renderer"
                provider.literal_goal = goal
                data.clear()
                os.write(fd, goal.encode() + b"\r")
                provider.step(1)
                # Observe the actual dialog and its complete destination/request
                # identity, rather than assuming a command has reached the owner.
                data.clear()
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline:
                    if select.select([fd], [], [], 0.1)[0]:
                        data.extend(os.read(fd, 65536))
                    assert len(data) <= 2 * 1024 * 1024, "unexpected PTY output"
                    plain = re.sub(rb"\x1b\[[0-?]*[ -/]*[@-~]", b"", data)
                    if (b"Approve one network attempt?" in plain
                            and b"HTTPS CONNECT owner-review.invalid:443" in plain
                            and re.search(rb"Request:\s*[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", plain)
                            and b"One attempt only; policy unchanged." in plain):
                        break
                else:
                    raise AssertionError(f"missing exact typed network review: {bytes(data[-1500:])!r}")
                assert not (work / "managed-proof.txt").exists(), "effect preceded owner response"
                assert not select.select([provider.socket], [], [], 0.1)[0], "task advanced without reply"
                os.write(fd, b"\x1b")  # Existing typed menu dismissal denies exactly one attempt.
                provider.step(2)
                data.clear()
                read_until(fd, data, complete.encode())
                assert (work / "managed-proof.txt").read_text(encoding="utf-8") == "denied"
                end = time.monotonic() + 5
                while time.monotonic() < end:
                    checkpoints = list(home.glob("**/sessions/*.json"))
                    if len(checkpoints) == 1 and complete in checkpoints[0].read_text(encoding="utf-8"):
                        marker = checkpoints[0].with_suffix(".process-lifetime")
                        if marker.is_file() and "CLEAR_V1" in marker.read_text(encoding="utf-8"):
                            break
                    time.sleep(0.05)
                else:
                    raise AssertionError("native renderer task result/cleanup was not durably committed")
                assert provider.request_count == 2
                os.write(fd, b"\x03")
                read_until(fd, data, b"\x1b[?1049l")
    print(f"PASS: actual release managed OpenTUI ({helper_mode}) exact owner denial, cleanup and terminal restoration")


def main():
    binary = str(Path(sys.argv[1]).resolve(strict=True))
    if len(sys.argv) == 4 and sys.argv[2] == "--managed-only":
        smoke_managed_owner_denial(binary, sys.argv[3])
        return
    if len(sys.argv) != 2:
        raise SystemExit("usage: smoke-opentui-entrypoint.py BINARY [--managed-only bundled|system]")
    # Local reads use the shared task host, whose durable admission state
    # must remain outside the workspace even for read-only invocations.
    with (tempfile.TemporaryDirectory(prefix="rejentt-pty-") as workspace,
          tempfile.TemporaryDirectory(prefix="rejentt-pty-home-") as home):
        env = {
            "PATH": "/usr/bin:/bin",
            "TERM": "xterm-256color",
            "COLORTERM": "truecolor",
            "LANG": "C.UTF-8",
            "HOME": home,
            "XDG_CONFIG_HOME": str(Path(home) / ".config"),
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
        smoke_viewers(binary, workspace, env)
        smoke_local_read(binary, workspace, env)
        smoke_companion(binary, workspace, env)
        smoke_model_composer(binary, workspace, env)
        smoke_background_lifetime(binary, workspace, env)
    print("PASS: bare rejentt opened OpenTUI, echoed a draft, and restored the terminal")


if __name__ == "__main__":
    main()

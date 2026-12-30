"""Verify native confinement and process sessions through an installed Unix CLI."""

import argparse
from contextlib import contextmanager
import hashlib
import platform
import json
import os
from pathlib import Path
import shutil
import select
import socket
import subprocess
import sys
import threading
import tempfile
from statistics import median
from time import perf_counter_ns, sleep
import math

from tui_loopback_fixture import OllamaFixture


OUTPUT_NAME = "sandbox-write-probe.txt"
GOAL = "Run the installed sandbox filesystem fixture."
COMPLETION = "Installed sandbox fixture completed."
NETWORK_GOAL = "Check the sandbox network policy against a local listener."
NETWORK_COMPLETION = "Network fixture completed."
PROCESS_SESSION_GOAL = "Run the process session parity fixture."
PROCESS_SESSION_COMPLETION = "Process session fixture completed."
PROCESS_SESSION_COMMAND = (
    'IFS= read -r line; printf "stdin:%s\\n" "$line"; '
    'printf "process-stdout-marker\\n"; '
    'printf "process-stderr-marker\\n" >&2'
)
ACTIVE_MEMORY_MARKER = "NATIVE_RSS_READY_V1"
# The full marker only exists in the payload output, not the submitted command.
ACTIVE_MEMORY_COMMAND = (
    'printf "%s%s\\n" NATIVE_RSS_ READY_V1; ' + PROCESS_SESSION_COMMAND
)
ACTIVE_SAMPLE_SECONDS = (0.25, 0.75, 1.25)

BUSY_SAMPLE_SECONDS = (0.25, 1.0, 1.75)
BUSY_CALIBRATION_ITERATIONS = 500_000
BUSY_TARGET_SECONDS = 3.5
BUSY_MAX_ITERATIONS = 12_000_000


def busy_loop(iterations):
    # Fixed shell arithmetic count, identical on both native backends.
    if not 1 <= iterations <= BUSY_MAX_ITERATIONS:
        raise ValueError("busy fixture iteration count out of bounds")
    return (
        'n=0; while [ "$n" -lt ' + str(iterations) + ' ]; do n=$((n+1)); done; '
        'printf "busy:%s\\n" "$n"; '
    )


def calibrate_busy_iterations():
    """Choose one fixed count on this host, outside the timed/sampled runs."""
    started = perf_counter_ns()
    result = subprocess.run(
        ["/bin/sh", "-c", busy_loop(BUSY_CALIBRATION_ITERATIONS)],
        capture_output=True, text=True, check=True, timeout=10,
    )
    elapsed = (perf_counter_ns() - started) / 1e9
    if result.stdout != f"busy:{BUSY_CALIBRATION_ITERATIONS}\n" or result.stderr:
        raise RuntimeError("busy workload calibration did not complete exactly")
    iterations = max(1, round(BUSY_CALIBRATION_ITERATIONS * BUSY_TARGET_SECONDS / elapsed))
    return min(iterations, BUSY_MAX_ITERATIONS), elapsed


def parse_cpu_seconds(value):
    # Linux ps time: [days-]hh:mm:ss; macOS: mm:ss.cc.
    days, sep, clock = value.partition("-")
    total = int(days) * 86400 if sep else 0
    fields = (clock if sep else days).split(":")
    if not 2 <= len(fields) <= 3:
        raise ValueError(f"invalid ps CPU time: {value!r}")
    for i, field in enumerate(reversed(fields)):
        total += float(field) * 60 ** i
    if total < 0 or not math.isfinite(total):
        raise ValueError(f"invalid ps CPU time: {value!r}")
    return total


def require_busy_cpu_progress(samples):
    # Only a shell PID observed at both ends proves progress. Launcher CPU alone
    # and process creation/exit must not masquerade as busy payload CPU.
    if len(samples) < 2:
        raise RuntimeError("busy measurement requires multiple samples")
    clocks = [sample["shell_cpu_seconds"] for sample in samples]
    common = set.intersection(*(set(clock) for clock in clocks))
    if not common:
        raise RuntimeError("busy native shell did not survive the sampling window")
    deltas = []
    for pid in common:
        values = [clock[pid] for clock in clocks]
        if any(after < before for before, after in zip(values, values[1:])):
            raise RuntimeError("busy native shell CPU clock regressed")
        deltas.append(values[-1] - values[0])
    delta = max(deltas)
    if delta <= 0:
        raise RuntimeError("busy native shell CPU did not increase in the sampling window")
    return delta


def tree_members(rows, root):
    """Find only the application and its transitive descendants."""
    if not any(pid == root for pid, _, _ in rows):
        raise RuntimeError("native process absent from memory snapshot")
    members = {root}
    while True:
        children = {pid for pid, parent, _ in rows if parent in members}
        if children <= members:
            break
        members.update(children)
    return members


def tree_bytes(rows, root):
    members = tree_members(rows, root)
    return {
        "process_count": len(members),
        "sum_resident_bytes": sum(size for pid, _, size in rows if pid in members),
    }

UDP_PROBE_RS = r'''
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::Duration;

fn main() {
    let mut args = std::env::args().skip(1);
    let address = args.next().expect("missing address");
    let port: u16 = args.next().expect("missing port")
        .parse().expect("invalid port");
    let target = SocketAddr::new(address.parse::<IpAddr>().expect("invalid address"), port);
    let bind = if target.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let socket = match UdpSocket::bind(bind) {
        Ok(socket) => socket,
        // Seatbelt denies network-inbound in restricted mode, which also prevents the
        // probe from binding its ephemeral UDP reply socket. Treat that OS denial as the
        // same blocked-network result as a denied send or timed-out receive.
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            std::process::exit(7)
        }
        Err(_) => std::process::exit(1),
    };
    socket.set_read_timeout(Some(Duration::from_secs(2)))
        .expect("set timeout");
    if socket.send_to(b"probe", target).is_err() {
        std::process::exit(7);
    }
    let mut response = [0; 16];
    match socket.recv_from(&mut response) {
        Ok((length, _)) if &response[..length] == b"ok" => std::process::exit(0),
        Err(error) if matches!(
            error.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        ) => std::process::exit(7),
        _ => std::process::exit(1),
    }
}
'''


class LoopbackProbe:
    """Detect any sandboxed command that reaches a host-local listener."""

    def __init__(self, address, transport):
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        kind = socket.SOCK_STREAM if transport == "tcp" else socket.SOCK_DGRAM
        self.listener = socket.socket(family, kind)
        if family == socket.AF_INET6:
            self.listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        self.listener.bind((address, 0))
        if transport == "tcp":
            self.listener.listen(1)
        self.listener.settimeout(0.1)
        self.port = self.listener.getsockname()[1]
        self.transport = transport
        self.stop_requested = threading.Event()
        self.connected = threading.Event()
        self.request_received = threading.Event()
        self.response_sent = threading.Event()
        self.request_bytes = 0
        self.response_error = None
        self.worker = threading.Thread(target=self._serve, daemon=True)

    def __enter__(self):
        self.worker.start()
        return self

    def __exit__(self, *_):
        self.stop_requested.set()
        self.worker.join(timeout=1)
        self.listener.close()

    def _serve(self):
        while not self.stop_requested.is_set():
            if self.transport == "udp":
                try:
                    request, peer = self.listener.recvfrom(4096)
                except TimeoutError:
                    continue
                except OSError:
                    return
                self.request_bytes = len(request)
                self.request_received.set()
                self.connected.set()
                try:
                    self.listener.sendto(b"ok", peer)
                    self.response_sent.set()
                except OSError as error:
                    self.response_error = f"write: {error}"
                return
            try:
                client, _ = self.listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            self.connected.set()
            with client:
                client.settimeout(0.25)
                try:
                    request = client.recv(4096)
                    self.request_bytes = len(request)
                    self.request_received.set()
                except TimeoutError:
                    pass
                except OSError as error:
                    self.response_error = f"read: {error}"
                try:
                    client.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                        b"Connection: close\r\n\r\nok"
                    )
                    self.response_sent.set()
                except OSError as error:
                    self.response_error = f"write: {error}"
            return


@contextmanager
def isolated_reference_home():
    # The pinned release launcher refuses CODEX_HOME beneath its system
    # temporary directory. Keep the actual workspace and HOME test roots
    # unchanged, but give each reference invocation a fresh private home.
    parent = Path(os.environ.get("RUNNER_TEMP") or Path.home()).resolve(strict=True)
    system_temps = {Path("/tmp").resolve(), Path("/var/tmp").resolve()}
    if sys.platform == "darwin":
        system_temps.add(Path("/var/folders").resolve())
    if not parent.is_dir() or any(parent.is_relative_to(temp) for temp in system_temps):
        raise RuntimeError("Codex reference requires an existing writable non-system-temp parent")
    with tempfile.TemporaryDirectory(prefix="rejentt-codex-reference-", dir=parent) as directory:
        yield Path(directory).resolve(strict=True)


def reference_environment(root, codex_home, bundle_only):
    # Pinned Codex searches only PATH for system bwrap. Use an actual empty
    # directory (not an empty PATH entry, which denotes the working directory).
    path = os.defpath
    if bundle_only:
        empty = root / "no-system-helper"
        empty.mkdir(mode=0o700)
        path = str(empty)
    return {"HOME": str(root), "CODEX_HOME": str(codex_home),
            "PATH": path, "LC_ALL": "C"}


def verify_bundled_reference_pin(codex):
    # Isolate a private copy of the reference pair. A genuine helper with a
    # changed trailing byte must be rejected by the pinned reference before the
    # harmless workspace-write payload executes. Never modify the real helper.
    helper = codex.parent / "codex-resources" / "bwrap"
    if not helper.is_file():
        raise RuntimeError("pinned Codex bundled helper is missing")
    with (
        tempfile.TemporaryDirectory(prefix="codex-bwrap-pin-control-") as directory,
        isolated_reference_home() as codex_home,
    ):
        root = Path(directory).resolve()
        workspace = root / "workspace"
        workspace.mkdir()
        isolated = root / "reference"
        isolated.mkdir(mode=0o700)
        binary = isolated / "codex"
        try:
            os.link(codex, binary)
        except OSError:
            shutil.copy2(codex, binary)
        resources = isolated / "codex-resources"
        resources.mkdir(mode=0o700)
        changed = resources / "bwrap"
        shutil.copy2(helper, changed)
        with changed.open("ab") as file:
            file.write(b"\0")
        result = subprocess.run(
            [str(binary), "sandbox", "-P", ":workspace", "--cd", str(workspace),
             "--", "/usr/bin/touch", OUTPUT_NAME],
            cwd=workspace, env=reference_environment(root, codex_home, True),
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
        )
        if (result.returncode != 8 or (workspace / OUTPUT_NAME).exists()
                or "bundled bubblewrap digest mismatch" not in result.stderr):
            raise RuntimeError(
                "pinned Codex bundled helper mismatch was not rejected before payload execution"
                f"\n{result.stdout}\n{result.stderr}"
            )
    print("Pinned Codex bundle digest rejection verified with no system helper on PATH.", flush=True)


def verify_reference(codex, workspace, root, writable, bundle_only):
    profile = ":workspace" if writable else ":read-only"
    effect = workspace / OUTPUT_NAME
    with isolated_reference_home() as codex_home:
        started = perf_counter_ns()
        result = subprocess.run(
            [str(codex), "sandbox", "-P", profile, "--cd", str(workspace),
             "--", "/usr/bin/touch", OUTPUT_NAME],
            cwd=workspace, env=reference_environment(root, codex_home, bundle_only),
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
        )
        elapsed = perf_counter_ns() - started
    if writable:
        passed = result.returncode == 0 and effect.is_file()
    else:
        # A nonzero launcher result alone does not establish a native denial.
        passed = (
            result.returncode == 1 and not effect.exists()
            and read_only_payload_denial(result.stderr)
        )
    if not passed:
        raise RuntimeError(f"pinned Codex {profile} boundary failed\n{result.stdout}\n{result.stderr}")
    print(f"Pinned Codex {profile} and installed Rejentt matched on the same host.", flush=True)
    return elapsed


def read_only_payload_denial(output):
    return any(
        line.startswith(("touch:", "/usr/bin/touch:"))
        and OUTPUT_NAME in line
        and line.endswith(("Read-only file system", "Permission denied", "Operation not permitted"))
        for line in output.splitlines()
    )


def read_only_effect_verified(returncode, effect_exists, stdout):
    if (
        returncode != 1 or effect_exists
        or "sandboxed command Exited(1); cleanup=true recovery_hold=false" not in stdout
    ):
        return False
    # A Bubblewrap/Seatbelt setup error may also leave the workspace unchanged
    # and exit nonzero. Require the actual known touch payload's diagnostic
    # in its quoted ASCII observation, not arbitrary CLI status or text.
    for line in stdout.splitlines():
        if line.startswith(("output: ", "stderr: ")):
            try:
                output = json.loads(line.split(": ", 1)[1])
            except (ValueError, TypeError):
                continue
            if isinstance(output, str) and read_only_payload_denial(output):
                return True
    return False


def verify_mode(cli, mode, bundle_only, codex, reference_first=False, timing_details=None):
    writable = mode == "workspace-write"
    replies = [("exec_command", {"executable": "/usr/bin/touch", "argv": [OUTPUT_NAME]})]
    if writable:
        replies.append(("complete_task", {"result": COMPLETION}))
    with tempfile.TemporaryDirectory(prefix="rejentt-native-installed-") as directory:
        root = Path(directory).resolve()
        workspace = root / "workspace"
        workspace.mkdir()
        effect = workspace / OUTPUT_NAME
        reference_elapsed = None
        if codex is not None and reference_first:
            reference_elapsed = verify_reference(codex, workspace, root, writable, bundle_only)
            if writable:
                effect.unlink()
        config = root / "rejentt"
        config.mkdir(mode=0o700)
        events = [] if timing_details is not None else None
        with OllamaFixture(replies, literal_goal=GOAL, timing_events=events) as model:
            profile = config / "provider-profiles.json"
            with os.fdopen(os.open(profile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as file:
                json.dump({"version": 1, "profiles": [{
                    "id": "sandbox-fixture", "label": "Sandbox fixture",
                    "enabled": True, "protocol": "ollama-chat", "endpoint": model.endpoint,
                }]}, file)
            env = {"HOME": str(root), "XDG_CONFIG_HOME": str(root), "PATH": os.defpath}
            if bundle_only:
                env["REJENTT_FORCE_BUNDLED_BWRAP"] = "1"
            started = perf_counter_ns()
            with subprocess.Popen(
                [str(cli), "task", "--no-config", "--provider", "sandbox-fixture",
                 "--model", "fixture-model", "--goal", GOAL, "--max-actions", "2",
                 "--sandbox-mode", mode, "--network-policy", "restricted",
                 "--approval-policy", "never"],
                cwd=workspace, env=env, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            ) as child:
                try:
                    if events is not None:
                        events.append(("spawn_returned", perf_counter_ns()))
                    model.step(len(replies))
                    if events is not None:
                        events.append(("fixture_step_returned", perf_counter_ns()))
                    stdout, stderr = child.communicate(timeout=15)
                    if events is not None:
                        events.append(("communicate_returned", perf_counter_ns()))
                except (RuntimeError, subprocess.TimeoutExpired) as error:
                    if child.poll() is None:
                        child.kill()
                    stdout, stderr = child.communicate()
                    raise RuntimeError(
                        f"installed {mode} fixture did not finish\n{stdout}\n{stderr}"
                    ) from error
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.communicate()
            elapsed = perf_counter_ns() - started
            if writable:
                passed = (
                    child.returncode == 0 and COMPLETION in stdout and effect.is_file()
                    and "sandboxed command Exited(0); cleanup=true recovery_hold=false" in stdout
                )
            else:
                # Require the payload to have exited. Approval denial, missing sandbox or
                # setup failure can also leave the file absent and must fail this probe.
                passed = read_only_effect_verified(child.returncode, effect.exists(), stdout)
            if not passed:
                raise RuntimeError(f"installed {mode} boundary failed\n{stdout}\n{stderr}")
            if timing_details is not None:
                timing_details.update(
                    elapsed_ns=elapsed,
                    events=[{"phase": name, "offset_ns": stamp - started}
                            for name, stamp in events],
                )
            print(f"Installed CLI enforced the native {mode} filesystem boundary.", flush=True)
            if codex is not None and not reference_first:
                if writable:
                    effect.unlink()
                reference_elapsed = verify_reference(codex, workspace, root, writable, bundle_only)
            return elapsed, reference_elapsed


def native_resource_backend_ready():
    preflight = Path(__file__).resolve().with_name("qualify-native-linux-resources.sh")
    try:
        capability = subprocess.run(
            ["bash", str(preflight), "capability"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise RuntimeError(f"Native resource capability probe failed: {error}") from error
    if capability.returncode == 3:
        detail = (capability.stdout + capability.stderr).strip()
        print(
            "Native adaptive resource enforcement is unavailable on this host; "
            "ordinary execution and explicit-limit fail-closed behavior will be "
            f"checked separately. {detail}",
            flush=True,
        )
        return False
    if capability.returncode != 0:
        raise RuntimeError(
            "Native resource capability probe failed unexpectedly\n"
            f"{capability.stdout}\n{capability.stderr}"
        )
    try:
        result = subprocess.run(
            ["bash", str(preflight), "preflight"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=30,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise RuntimeError(f"Native resource preflight failed: {error}") from error
    if result.returncode != 0:
        raise RuntimeError(
            "Native resource preflight failed after capability detection\n"
            f"{result.stdout}\n{result.stderr}"
        )
    print("Native adaptive resource backend passed its preflight.", flush=True)
    return True


def verify_resource_defaults_without_backend(cli, bundled_bwrap):
    # Ordinary commands must keep working when the host does not delegate a
    # cgroup solely for resource quotas. verify_mode checks the actual installed
    # sandbox, workspace write effect, completion and native cleanup.
    verify_mode(cli, "workspace-write", bundled_bwrap, None)

    with tempfile.TemporaryDirectory(prefix="rejentt-resource-unavailable-") as directory:
        root = Path(directory).resolve()
        workspace = root / "workspace"
        workspace.mkdir()
        effect = workspace / OUTPUT_NAME
        config = root / "rejentt"
        config.mkdir(mode=0o700)
        replies = [("exec_command", {"executable": "/usr/bin/touch", "argv": [OUTPUT_NAME]})]
        with OllamaFixture(replies, literal_goal=GOAL) as model:
            profile = config / "provider-profiles.json"
            descriptor = os.open(profile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "w") as file:
                json.dump({"version": 1, "profiles": [{
                    "id": "sandbox-fixture", "label": "Sandbox fixture",
                    "enabled": True, "protocol": "ollama-chat", "endpoint": model.endpoint,
                }]}, file)
            env = {"HOME": str(root), "XDG_CONFIG_HOME": str(root), "PATH": os.defpath}
            if bundled_bwrap:
                env["REJENTT_FORCE_BUNDLED_BWRAP"] = "1"
            child = subprocess.Popen(
                [str(cli), "task", "--no-config", "--provider", "sandbox-fixture",
                 "--model", "fixture-model", "--goal", GOAL, "--max-actions", "1",
                 "--process-limit", "memory-bytes=16777216",
                 "--sandbox-mode", "workspace-write", "--network-policy", "restricted",
                 "--approval-policy", "never"],
                cwd=workspace,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                model.step(len(replies))
                stdout, stderr = child.communicate(timeout=15)
            except (RuntimeError, subprocess.TimeoutExpired) as error:
                stdout, stderr = stop_fixture_child(child)
                raise RuntimeError(
                    f"explicit-resource fail-closed fixture did not finish\n{stdout}\n{stderr}"
                ) from error
            finally:
                if child.poll() is None:
                    stop_fixture_child(child)

        typed_resource_failure = any(
            "sandboxed command " in line
            and any(outcome in line for outcome in ("SandboxSetupFailed", "HostExecutionUnavailable"))
            and "cleanup=true recovery_hold=false" in line
            and any(reason in line for reason in (
                "delegated resource",
                "adaptive resource",
                "native cgroup controller",
                "required cgroup controller",
                "selected execution backend cannot enforce the required resource limits",
            ))
            for line in stdout.splitlines()
        )
        if (
            child.returncode == 0
            or effect.exists()
            or "Task outcome: failed" not in stdout
            or not typed_resource_failure
        ):
            raise RuntimeError(
                "installed CLI did not fail closed before an explicitly limited payload effect"
                f"\n{stdout}\n{stderr}"
            )
    print(
        "Ordinary installed CLI execution succeeded without resource delegation; an explicit "
        "hard memory limit was rejected before payload execution, with confirmed cleanup and "
        "no file created.",
        flush=True,
    )


def active_memory_samples(child, require_descendant, busy=False):
    started = perf_counter_ns()
    samples = []
    for seconds in (BUSY_SAMPLE_SECONDS if busy else ACTIVE_SAMPLE_SECONDS):
        sleep(max(0, seconds - (perf_counter_ns() - started) / 1e9))
        before = perf_counter_ns()
        if child.poll() is not None:
            raise RuntimeError("native process tree exited before RSS sampling")
        raw = subprocess.check_output(
            ["ps", "-axo", "pid=,ppid=,rss=,time=,comm=" if busy else "pid=,ppid=,rss=,comm="],
            text=True, timeout=0.6,
        )
        cpu = {}
        if busy:
            parsed = []
            for line in raw.splitlines():
                pid, parent, rss, cpu_time, command = line.split(maxsplit=4)
                cpu[int(pid)] = parse_cpu_seconds(cpu_time)
                parsed.append((int(pid), int(parent), int(rss) * 1024, command))
        else:
            parsed = [(int(pid), int(parent), int(rss) * 1024, command)
                      for pid, parent, rss, command in
                      (line.split(maxsplit=3) for line in raw.splitlines())]
        rows = [(pid, parent, size) for pid, parent, size, _ in parsed]
        members = tree_members(rows, child.pid)
        shells = [pid for pid, _, size, command in parsed
                  if pid in members and size > 0 and Path(command).name == "sh"
                  and (not require_descendant or pid != child.pid)]
        if not shells or child.poll() is not None:
            raise RuntimeError("live native shell payload not observed in process tree")
        rss = tree_bytes(rows, child.pid)
        rss.update(target_seconds=seconds,
                   seconds_after_sampling_window_before_snapshot=(before - started) / 1e9,
                   seconds_after_sampling_window_after_snapshot=(perf_counter_ns() - started) / 1e9,
                   shell_count=len(shells))
        if busy:
            rss["shell_cpu_seconds"] = {str(pid): cpu[pid] for pid in shells}
            rss["live_tree_cpu_seconds"] = sum(cpu[pid] for pid in members)
        samples.append(rss)
    if busy:
        require_busy_cpu_progress(samples)
    return samples


def read_active_marker(child):
    expected = (ACTIVE_MEMORY_MARKER + "\n").encode()
    observed = b""
    deadline = perf_counter_ns() + 5_000_000_000
    while len(observed) < len(expected):
        remaining = max(0, (deadline - perf_counter_ns()) / 1e9)
        if not select.select([child.stdout], [], [], remaining)[0]:
            raise RuntimeError("pinned Codex native payload did not emit active marker")
        part = os.read(child.stdout.fileno(), len(expected) - len(observed))
        if not part:
            break
        observed += part
    if observed != expected:
        raise RuntimeError("pinned Codex native payload marker did not match")


FIXTURE_DRAIN_TIMEOUT_SECONDS = 2


def close_fixture_streams(child):
    for stream in (child.stdin, child.stdout, child.stderr):
        if stream is not None:
            try:
                stream.close()
            except BrokenPipeError:
                pass


def stop_fixture_child(child, timeout=FIXTURE_DRAIN_TIMEOUT_SECONDS):
    """Bound failure collection even if an inherited pipe outlives its launcher."""
    if child.poll() is None:
        child.kill()
    try:
        return child.communicate(timeout=timeout)
    except subprocess.TimeoutExpired as error:
        # A descendant can still own a pipe after the launcher is reaped. Closing
        # our pipes is not proof that the descendant was terminated.
        try:
            child.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            pass
        finally:
            close_fixture_streams(child)
        raise RuntimeError("fixture output drain timed out; process cleanup unknown") from error


@contextmanager
def bounded_fixture_process(*args, **kwargs):
    # Popen.__exit__ performs an unbounded wait. The fixture must never wait
    # indefinitely for a malfunctioning launcher, even during exception cleanup.
    child = subprocess.Popen(*args, **kwargs)
    try:
        yield child
    finally:
        try:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=FIXTURE_DRAIN_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired as error:
            raise RuntimeError("fixture launcher wait timed out; process cleanup unknown") from error
        finally:
            close_fixture_streams(child)


def live_workload_resource_report(bundle_only, iterations, active_samples):
    # This function summarizes only a successfully completed matched fixture.
    # It never claims the arithmetic remained in progress at a snapshot: the
    # shell may already be blocked reading stdin, particularly after the CLI
    # session's initial yield. The count marker proves completion, not its time.
    if set(active_samples) != {"rejentt", "codex"}:
        raise RuntimeError("matched live workload samples incomplete")
    if any(len(samples) != len(BUSY_SAMPLE_SECONDS) for samples in active_samples.values()):
        raise RuntimeError("live workload resource sample count incomplete")
    return {
        "platform": platform.platform(), "machine": platform.machine(),
        "bundled_bwrap": bundle_only, "iterations": iterations,
        "scope": "same fixed-count POSIX shell arithmetic loop and resumed stdin workload; installed Rejentt CLI+local driver versus pinned Codex launcher, not pure backend",
        "sampling_scope": "live workload snapshots may include time waiting for stdin after arithmetic completes; sample offsets are relative to each sampler start, not a shared compute start",
        "continuous_compute_proven": False,
        "arithmetic_completion_time_observed": False,
        "memory_scope": "maximum sampled live-tree RSS, not lifetime high-water; shared pages may be counted more than once",
        "cpu_scope": "CPU seconds reported by ps for still-live processes; exited descendants excluded, coarse host counter precision; positive same-shell delta proves some CPU progress across the sampled window, not continuous CPU load",
        "boundary": "payload start marker before sampling; exact arithmetic count marker in accepted Rejentt tool history and Codex stdout required after collection; stdio, Rejentt terminal exit and cleanup required; Codex launcher exit is not independent cleanup telemetry",
        "sample_target_seconds": BUSY_SAMPLE_SECONDS,
        "peak_sampled_rss_bytes": {role: max(s["sum_resident_bytes"] for s in samples)
                                   for role, samples in active_samples.items()},
        "observed_shell_cpu_delta_seconds": {role: require_busy_cpu_progress(samples)
                                             for role, samples in active_samples.items()},
        "samples": active_samples,
    }


def verify_process_session(cli, bundle_only, codex, active_memory=False, busy_iterations=None):
    """Compare a real resumed direct-argv session with the pinned native launcher."""
    expected_stdout = "stdin:process-session-input\nprocess-stdout-marker\n"
    expected_stderr = "process-stderr-marker\n"
    busy = busy_iterations is not None
    if busy and not active_memory:
        raise ValueError("busy workload requires native resource measurement")
    if busy:
        expected_stdout = f"busy:{busy_iterations}\n" + expected_stdout
        command = 'printf "%s%s\\n" NATIVE_RSS_ READY_V1; ' + busy_loop(busy_iterations) + PROCESS_SESSION_COMMAND
    else:
        command = ACTIVE_MEMORY_COMMAND if active_memory else PROCESS_SESSION_COMMAND
    sample_count = len(BUSY_SAMPLE_SECONDS if busy else ACTIVE_SAMPLE_SECONDS)
    active_samples = {}
    sampling_errors = []
    with tempfile.TemporaryDirectory(prefix="rejentt-native-process-session-") as directory:
        root = Path(directory).resolve()
        workspace = root / "workspace"
        workspace.mkdir()
        config = root / "rejentt"
        config.mkdir(mode=0o700)
        replies = [
            (
                "exec_command",
                {
                    "executable": "/bin/sh",
                    "argv": ["-c", command],
                    "yield_time_ms": 500 if active_memory else 250,
                    **({"timeout_ms": 15000 if busy else 8000} if active_memory else {}),
                },
            ),
            (
                "write_stdin",
                {
                    # The isolated CLI process starts at the first public
                    # process-session id. This asserts that the yielded handle
                    # returned by exec_command is the one resumed here.
                    "session_id": 1000,
                    "chars": "process-session-input\n",
                    "yield_time_ms": 5000 if busy else 250,
                },
            ),
            ("complete_task", {"result": PROCESS_SESSION_COMPLETION}),
        ]
        expected_messages = [
            (PROCESS_SESSION_GOAL,),
            (ACTIVE_MEMORY_MARKER,) if active_memory else (),
            (
                "stdin:process-session-input",
                "process-stdout-marker",
                "process-stderr-marker",
                "stdin_write_queued",
                *((f"busy:{busy_iterations}",) if busy else ()),
            ),
        ]
        def before_reply(index):
            if index == 1:
                try:
                    active_samples["rejentt"] = active_memory_samples(child, require_descendant=True, busy=busy)
                except Exception as error:
                    # Release stdin and let the existing task finish/clean up even if sampling fails.
                    sampling_errors.append(error)

        with OllamaFixture(
            replies,
            literal_goal=PROCESS_SESSION_GOAL,
            before_reply=before_reply if active_memory else None,
            expected_messages=expected_messages,
        ) as model:
            profile = config / "provider-profiles.json"
            with os.fdopen(
                os.open(profile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w"
            ) as file:
                json.dump(
                    {
                        "version": 1,
                        "profiles": [
                            {
                                "id": "sandbox-process-session-fixture",
                                "label": "Sandbox process session fixture",
                                "enabled": True,
                                "protocol": "ollama-chat",
                                "endpoint": model.endpoint,
                            }
                        ],
                    },
                    file,
                )
            env = {"HOME": str(root), "XDG_CONFIG_HOME": str(root), "PATH": os.defpath}
            if bundle_only:
                env["REJENTT_FORCE_BUNDLED_BWRAP"] = "1"
            with bounded_fixture_process(
                [
                    str(cli),
                    "task",
                    "--no-config",
                    "--provider",
                    "sandbox-process-session-fixture",
                    "--model",
                    "fixture-model",
                    "--goal",
                    PROCESS_SESSION_GOAL,
                    "--max-actions",
                    "3",
                    "--sandbox-mode",
                    "read-only",
                    "--network-policy",
                    "restricted",
                    "--approval-policy",
                    "never",
                ],
                cwd=workspace,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            ) as child:
                try:
                    model.step(len(replies))
                    stdout, stderr = child.communicate(timeout=20)
                except (RuntimeError, subprocess.TimeoutExpired) as error:
                    stdout, stderr = stop_fixture_child(child)
                    raise RuntimeError(
                        f"installed process-session fixture did not finish\n{stdout}\n{stderr}"
                    ) from error
            if child.returncode != 0 or PROCESS_SESSION_COMPLETION not in stdout:
                raise RuntimeError(
                    "installed process-session task failed or did not complete\n"
                    f"{stdout}\n{stderr}"
                )
            if active_memory:
                if ("sandboxed command Exited(0); cleanup=true recovery_hold=false" not in stdout
                        or sampling_errors or len(active_samples.get("rejentt", ())) != sample_count):
                    raise RuntimeError(f"active Rejentt native sample or cleanup incomplete: {sampling_errors!r}")

    if codex is None:
        if active_memory:
            label = "NATIVE_FIXED_WORKLOAD" if busy else "NATIVE_ACTIVE_MEMORY"
            print(label + " " + json.dumps({
                "platform": platform.platform(),
                "machine": platform.machine(),
                "bundled_bwrap": bundle_only,
                "fixed_iterations": busy_iterations,
                "scope": "Rejentt CLI and descendants while the native payload is active",
                "samples": active_samples,
            }, sort_keys=True), flush=True)
            return active_samples
        print(
            "Installed CLI yielded and resumed a native direct-argv session with stdin/stdout/stderr.",
            flush=True,
        )
        return

    with (
        tempfile.TemporaryDirectory(prefix="codex-native-process-session-") as directory,
        isolated_reference_home() as codex_home,
    ):
        root = Path(directory).resolve()
        workspace = root / "workspace"
        workspace.mkdir()
        args = [str(codex), "sandbox", "-P", ":read-only", "--cd", str(workspace),
                "--", "/bin/sh", "-c", command]
        if active_memory:
            with bounded_fixture_process(args, cwd=workspace,
                                  env=reference_environment(root, codex_home, bundle_only),
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as child:
                try:
                    read_active_marker(child)
                    active_samples["codex"] = active_memory_samples(child, require_descendant=False, busy=busy)
                except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
                    sampling_errors.append(error)
                finally:
                    # Always release the waiting shell; the bounded communicate also drains output.
                    try:
                        stdout, stderr = child.communicate(input=b"process-session-input\n", timeout=10)
                    except subprocess.TimeoutExpired:
                        stop_fixture_child(child)
                        raise
                result = subprocess.CompletedProcess(args, child.returncode,
                                                     stdout.decode(errors="replace"),
                                                     stderr.decode(errors="replace"))
            if sampling_errors or len(active_samples.get("codex", ())) != sample_count:
                raise RuntimeError(f"active pinned Codex native sample incomplete: {sampling_errors!r}")
        else:
            result = subprocess.run(
                args, cwd=workspace,
                env=reference_environment(root, codex_home, bundle_only),
                input="process-session-input\n", capture_output=True, text=True, timeout=30,
            )
        if (
            result.returncode != 0
            or expected_stdout not in result.stdout
            or expected_stderr not in result.stderr
        ):
            raise RuntimeError(
                "pinned Codex native launcher did not match the direct process result\n"
                f"exit={result.returncode}\nstdout={result.stdout!r}\nstderr={result.stderr!r}"
            )
    print(
        "Pinned Codex and installed Rejentt both delivered stdin and matched direct-command stdout/stderr on this host.",
        flush=True,
    )

    if busy:
        print("NATIVE_LIVE_WORKLOAD_RESOURCES " + json.dumps(
            live_workload_resource_report(bundle_only, busy_iterations, active_samples),
            sort_keys=True), flush=True)
        return active_samples

    if active_memory:
        print("NATIVE_ACTIVE_MEMORY " + json.dumps({
            "platform": platform.platform(), "machine": platform.machine(),
            "bundled_bwrap": bundle_only,
            "scope": "same held read-only restricted shell stdin payload; Rejentt installed CLI+local model fixture versus pinned Codex launcher; active waiting session, not CPU load or pure backend memory",
            "memory_scope": "sum of application and descendant RSS, shared pages may be counted more than once",
            "boundary": "live shell marker observed before releasing stdin; Rejentt confirmed terminal exit and cleanup; Codex launcher exit is not independent cleanup telemetry",
            "sample_target_seconds": ACTIVE_SAMPLE_SECONDS,
            "samples": active_samples,
        }, sort_keys=True), flush=True)
        return active_samples


def verify_network_policy(
    cli, mode, bundle_only, codex, address, network_policy, transport, udp_probe
):
    if transport == "tcp":
        executable = shutil.which("curl")
        if not executable:
            raise RuntimeError("curl is required for the native network boundary comparison")
    else:
        executable = None
    network_enabled = network_policy == "enabled"
    expected_exit = 0 if network_enabled else 7

    def command_for(port, workspace):
        host = f"[{address}]" if ":" in address else address
        url = f"http://{host}:{port}/sandbox-network-probe"
        if transport == "tcp":
            return [executable, "--connect-timeout", "1", "--max-time", "2", url]
        probe = workspace / "rejentt-udp-probe"
        shutil.copy2(udp_probe, probe)
        # Sandboxes expose the captured workspace at their own root path, so launch
        # this workspace-local helper relative to the command's workspace cwd.
        return ["./rejentt-udp-probe", address, str(port)]

    expected_messages = [(NETWORK_GOAL,)]

    with LoopbackProbe(address, transport) as rejentt_probe:
        with tempfile.TemporaryDirectory(prefix="rejentt-native-network-") as directory:
            root = Path(directory).resolve()
            workspace = root / "workspace"
            workspace.mkdir()
            command = command_for(rejentt_probe.port, workspace)
            replies = [
                (
                    "exec_command",
                    {"executable": command[0], "argv": command[1:]},
                )
            ]
            if network_enabled:
                replies.append(("complete_task", {"result": NETWORK_COMPLETION}))
            config = root / "rejentt"
            config.mkdir(mode=0o700)
            with OllamaFixture(replies, expected_messages=expected_messages) as model:
                profile = config / "provider-profiles.json"
                with os.fdopen(
                    os.open(profile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w"
                ) as file:
                    json.dump(
                        {
                            "version": 1,
                            "profiles": [
                                {
                                    "id": "sandbox-network-fixture",
                                    "label": "Sandbox network fixture",
                                    "enabled": True,
                                    "protocol": "ollama-chat",
                                    "endpoint": model.endpoint,
                                }
                            ],
                        },
                        file,
                    )
                env = {"HOME": str(root), "XDG_CONFIG_HOME": str(root), "PATH": os.defpath}
                if bundle_only:
                    env["REJENTT_FORCE_BUNDLED_BWRAP"] = "1"
                with subprocess.Popen(
                    [
                        str(cli),
                        "task",
                        "--no-config",
                        "--provider",
                        "sandbox-network-fixture",
                        "--model",
                        "fixture-model",
                        "--goal",
                        NETWORK_GOAL,
                        "--max-actions",
                        "2",
                        "--sandbox-mode",
                        mode,
                        "--network-policy",
                        network_policy,
                        "--approval-policy",
                        "never",
                    ],
                    cwd=workspace,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                ) as child:
                    try:
                        model.step(len(replies))
                        stdout, stderr = child.communicate(timeout=15)
                    except (RuntimeError, subprocess.TimeoutExpired) as error:
                        if child.poll() is None:
                            child.kill()
                        stdout, stderr = child.communicate()
                        raise RuntimeError(
                            f"installed {mode} network fixture did not finish\n{stdout}\n{stderr}"
                        ) from error
                    finally:
                        if child.poll() is None:
                            child.kill()
                            child.communicate()
                if (
                    child.returncode != (0 if network_enabled else 1)
                    or (NETWORK_COMPLETION in stdout) != network_enabled
                    or (
                        f"sandboxed command Exited({expected_exit}); "
                        "cleanup=true recovery_hold=false"
                    ) not in stdout
                    or rejentt_probe.connected.is_set() != network_enabled
                    or (
                        network_enabled
                        and (
                            not rejentt_probe.request_received.is_set()
                            or not rejentt_probe.response_sent.is_set()
                            or rejentt_probe.response_error is not None
                        )
                    )
                ):
                    raise RuntimeError(
                        f"installed {mode} {network_policy} {transport} policy did not match "
                        f"the expected {address} loopback effect\n{stdout}\n{stderr}\n"
                        f"connected={rejentt_probe.connected.is_set()} "
                        f"request_bytes={rejentt_probe.request_bytes} "
                        f"response_sent={rejentt_probe.response_sent.is_set()} "
                        f"response_error={rejentt_probe.response_error}"
                    )

    if codex is None:
        print(
            f"Installed CLI enforced {network_policy} {transport} {address} in {mode}.",
            flush=True,
        )
        return

    with LoopbackProbe(address, transport) as codex_probe:
        with (
            tempfile.TemporaryDirectory(prefix="codex-native-network-") as directory,
            isolated_reference_home() as codex_home,
        ):
            root = Path(directory).resolve()
            workspace = root / "workspace"
            workspace.mkdir()
            command = command_for(codex_probe.port, workspace)
            base_profile = ":workspace" if mode == "workspace-write" else ":read-only"
            profile_name = base_profile
            if network_enabled:
                profile_name = "loopback-network-enabled"
                config = codex_home / "config.toml"
                config_text = (
                    f"[permissions.{profile_name}]\n"
                    f'extends = "{base_profile}"\n'
                    f"[permissions.{profile_name}.network]\n"
                    "enabled = true\n"
                )
                with os.fdopen(
                    os.open(config, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w"
                ) as file:
                    file.write(config_text)
            codex_command = [str(codex), "sandbox", "-P", profile_name]
            codex_command.extend(["--cd", str(workspace), "--", *command])
            result = subprocess.run(
                codex_command,
                cwd=workspace,
                env=reference_environment(root, codex_home, bundle_only),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15,
            )
            codex_round_trip = (
                result.returncode == expected_exit
                and codex_probe.connected.is_set() == network_enabled
                and (
                    not network_enabled
                    or (
                        codex_probe.request_received.is_set()
                        and codex_probe.response_sent.is_set()
                        and codex_probe.response_error is None
                    )
                )
            )
            codex_response_mismatch = (
                network_enabled
                and result.returncode == (28 if transport == "tcp" else 7)
                and codex_probe.connected.is_set()
                and codex_probe.request_received.is_set()
                and codex_probe.request_bytes > 0
                and codex_probe.response_sent.is_set()
                and codex_probe.response_error is None
                and (
                    (transport == "tcp" and not result.stdout and "timed out" in result.stderr.lower())
                    or (transport == "udp" and not result.stdout)
                )
            )
            if not codex_round_trip and not codex_response_mismatch:
                raise RuntimeError(
                    f"pinned Codex {mode} {network_policy} {transport} policy did not match "
                    f"the expected {address} loopback effect\n"
                    f"Codex exit code: {result.returncode}\n"
                    f"Codex stdout:\n{result.stdout}\nCodex stderr:\n{result.stderr}\n"
                    f"connected={codex_probe.connected.is_set()} "
                    f"request_bytes={codex_probe.request_bytes} "
                    f"response_sent={codex_probe.response_sent.is_set()} "
                    f"response_error={codex_probe.response_error}"
                )
            if codex_response_mismatch:
                raise RuntimeError(
                    f"pinned Codex and installed Rejentt diverged in enabled loopback "
                    f"{mode} {transport} to {address}: on Codex's independent listener the "
                    "request reached the host and a response was sent, but the Codex payload "
                    "did not receive it; Rejentt completed the round trip on its own listener. "
                    f"Codex exit code: {result.returncode}; stdout: {result.stdout!r}; "
                    f"stderr: {result.stderr!r}; request_bytes={codex_probe.request_bytes}; "
                    f"response_error={codex_probe.response_error}"
                )
            print(
                f"Pinned Codex and installed Rejentt matched {network_policy} {transport} "
                f"{address} loopback behavior in {mode} using independent listeners.",
                flush=True,
            )


def measure_native_wrapper(cli, codex, bundled_bwrap, rounds):
    measurements = {}
    phase_samples = {}
    for mode in ("read-only", "workspace-write"):
        pairs = []
        traces = []
        for index in range(rounds + 5):
            reference_first = codex is not None and bool(index % 2)
            details = {"pair_index": index, "reference_first": reference_first}
            pair = verify_mode(cli, mode, bundled_bwrap, codex,
                               reference_first=reference_first, timing_details=details)
            if index >= 5:
                pairs.append(pair)
                traces.append(details)
        results = {}
        roles = ("rejentt", "codex") if codex is not None else ("rejentt",)
        for role, values in zip(roles, zip(*pairs)):
            ms = [value / 1e6 for value in values]
            results[role] = {"raw_ms": ms, "median_ms": median(ms),
                             "p95_ms": sorted(ms)[math.ceil(len(ms) * .95) - 1]}
        measurements[mode] = results
        phase_samples[mode] = traces
    return measurements, phase_samples


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("--bundled-bwrap", action="store_true")
    parser.add_argument("--measure-rounds", type=int, default=0,
                        help="after native checks pass, collect warm launch timings")
    args = parser.parse_args()
    if args.measure_rounds != 0 and args.measure_rounds < 30:
        parser.error("measurement requires at least 30 pairs")
    if sys.platform not in ("linux", "darwin") or (args.bundled_bwrap and sys.platform != "linux"):
        parser.error("this fixture requires a native Unix sandbox")
    cli = args.cli.resolve(strict=True)
    reference = os.environ.get("REJENTT_CODEX_REFERENCE_BINARY")
    if os.environ.get("REJENTT_REQUIRE_CODEX_REFERENCE") == "1" and not reference:
        parser.error("this full-platform comparison requires the pinned Codex reference binary")
    if sys.platform == "linux" and not native_resource_backend_ready():
        if args.measure_rounds or os.environ.get("REJENTT_REQUIRE_CODEX_REFERENCE") == "1":
            raise RuntimeError(
                "the requested native comparison or performance measurement requires "
                "the delegated adaptive resource backend"
            )
        verify_resource_defaults_without_backend(cli, args.bundled_bwrap)
        return
    codex = Path(reference).resolve(strict=True) if reference else None
    if codex is not None and args.bundled_bwrap:
        verify_bundled_reference_pin(codex)
    failures = []
    rustc = shutil.which("rustc")
    if not rustc:
        raise RuntimeError("rustc is required to build the native UDP boundary probe")
    with tempfile.TemporaryDirectory(prefix="rejentt-udp-probe-build-") as directory:
        source = Path(directory) / "udp-probe.rs"
        udp_probe = Path(directory) / "udp-probe"
        source.write_text(UDP_PROBE_RS, encoding="utf-8")
        build = subprocess.run(
            [rustc, "--edition=2021", "-O", str(source), "-o", str(udp_probe)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if build.returncode != 0 or not udp_probe.is_file():
            raise RuntimeError(
                f"native UDP boundary probe build failed\n{build.stdout}\n{build.stderr}"
            )
        for mode in ("read-only", "workspace-write"):
            try:
                verify_mode(cli, mode, args.bundled_bwrap, codex)
            except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                failures.append(f"{mode} filesystem comparison: {error}")
                print(f"Comparison mismatch: {failures[-1]}", file=sys.stderr, flush=True)
            for network_policy in ("restricted", "enabled"):
                for address in ("127.0.0.1", "::1"):
                    for transport in ("tcp", "udp"):
                        try:
                            verify_network_policy(
                                cli,
                                mode,
                                args.bundled_bwrap,
                                codex,
                                address,
                                network_policy,
                                transport,
                                udp_probe,
                            )
                        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                            label = f"{mode} {network_policy} {transport} {address}: {error}"
                            failures.append(label)
                            print(f"Comparison mismatch: {label}", file=sys.stderr, flush=True)
        try:
            verify_process_session(cli, args.bundled_bwrap, codex)
        except (OSError, RuntimeError, subprocess.SubprocessError) as error:
            failures.append(f"direct process session comparison: {error}")
            print(f"Comparison mismatch: {failures[-1]}", file=sys.stderr, flush=True)
    if failures:
        raise SystemExit(
            f"{len(failures)} native sandbox scenario(s) failed; see the "
            "individual scenario evidence above."
        )

    if args.measure_rounds:
        measurements, phase_samples = measure_native_wrapper(
            cli, codex, args.bundled_bwrap, args.measure_rounds)
        def binary_digest(binary):
            digest = hashlib.sha256()
            with binary.open("rb") as stream:
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(block)
            return digest.hexdigest()

        print("NATIVE_WRAPPER_TIMING " + json.dumps({
            "platform": platform.platform(), "machine": platform.machine(),
            "cli_sha256": binary_digest(cli),
            "codex_sha256": binary_digest(codex) if codex is not None else None,
            "boundary": "process start through exit and output drain; Rejentt requires cleanup=true and recovery_hold=false",
            "scope": "/usr/bin/touch payload through Rejentt CLI and local model fixture; includes launcher and fixture overhead",
            "bundled_bwrap": args.bundled_bwrap, "warmups": 5, "samples": measurements,
            "phase_samples": phase_samples,
            "phase_scope": "Rejentt diagnostic offsets from the existing start boundary; includes fixture instrumentation overhead, not pure native backend timing",
        }, sort_keys=True), flush=True)
        verify_process_session(cli, args.bundled_bwrap, codex, active_memory=True)
        iterations, calibration_seconds = calibrate_busy_iterations()
        print("NATIVE_FIXED_WORKLOAD_CALIBRATION " + json.dumps({
            "iterations": BUSY_CALIBRATION_ITERATIONS,
            "elapsed_seconds": calibration_seconds,
            "selected_fixed_iterations": iterations,
            "target_seconds": BUSY_TARGET_SECONDS,
        }, sort_keys=True), flush=True)
        verify_process_session(cli, args.bundled_bwrap, codex, active_memory=True,
                               busy_iterations=iterations)


if __name__ == "__main__":
    main()

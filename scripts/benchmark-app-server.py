#!/usr/bin/env python3
"""Measure the standalone release App Server's actual initialize-only protocol."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import queue
import shutil
from statistics import median
import subprocess
import tempfile
import threading
from time import perf_counter_ns, sleep


# Same protocol as tests/app_server.rs: no task capability or provider request.
INITIALIZE = b'{"version":1,"request_id":42,"method":"initialize","optional_capabilities":[]}\n'
READY = {"request_id": 42, "status": "ok", "version": 1, "capabilities": []}
REINITIALIZE = b'{"version":1,"request_id":2,"method":"initialize"}\n'
ALREADY_INITIALIZED = {"request_id": 2, "status": "error", "code": "already_initialized"}


def tree_members(rows, root):
    """Find only the application and its transitive descendants."""
    if not any(pid == root for pid, _, _ in rows):
        raise RuntimeError("ready App Server absent from memory snapshot")
    members = {root}
    while True:
        children = {pid for pid, parent, _ in rows if parent in members}
        if children <= members:
            break
        members.update(children)
    return members


def tree_bytes(rows, root):
    members = tree_members(rows, root)
    return {"process_count": len(members),
            "sum_resident_bytes": sum(size for pid, _, size in rows if pid in members)}


def memory_snapshot(pid):
    if os.name == "nt":
        pwsh = shutil.which("pwsh")
        if not pwsh:
            raise RuntimeError("PowerShell is required for Windows process memory evidence")
        raw = subprocess.check_output(
            [pwsh, "-NoProfile", "-NonInteractive", "-Command",
             "@(Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,WorkingSetSize) | ConvertTo-Json -Compress"],
            text=True, timeout=15,
        )
        rows = [(int(entry["ProcessId"]), int(entry["ParentProcessId"]), int(entry["WorkingSetSize"] or 0))
                for entry in json.loads(raw)]
    else:
        raw = subprocess.check_output(["ps", "-axo", "pid=,ppid=,rss="], text=True, timeout=5)
        rows = [(int(pid), int(parent), int(rss) * 1024)
                for pid, parent, rss in (line.split() for line in raw.splitlines())]
    return tree_bytes(rows, pid)


def response(child, expected):
    result = queue.Queue(maxsize=1)

    def read():
        try:
            frame = child.stdout.readline(4097)
            if not frame.endswith(b"\n") or len(frame) > 4096:
                raise RuntimeError("missing or oversized App Server response")
            result.put(json.loads(frame))
        except Exception as error:
            result.put(error)

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    value = result.get(timeout=10)
    if isinstance(value, Exception):
        raise value
    if value != expected:
        raise RuntimeError(f"unexpected App Server response: {value!r}")


def sample(binary, memory=False):
    with tempfile.TemporaryDirectory(prefix="rejentt-app-server-benchmark-") as temporary:
        env = {name: os.environ[name] for name in ("SystemRoot", "WINDIR") if name in os.environ}
        env.update(HOME=temporary, USERPROFILE=temporary, XDG_CONFIG_HOME=temporary,
                   APPDATA=temporary, LOCALAPPDATA=temporary, TMPDIR=temporary, TEMP=temporary, TMP=temporary)
        start = perf_counter_ns()
        with subprocess.Popen([str(binary)], cwd=temporary, env=env, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            try:
                child.stdin.write(INITIALIZE)
                child.stdin.flush()
                response(child, READY)
                ready = perf_counter_ns()
                memory_samples = []
                if memory:
                    for seconds in (1, 5, 10):
                        sleep(max(0, seconds - (perf_counter_ns() - ready) / 1e9))
                        sampled_at = perf_counter_ns()
                        rss = memory_snapshot(child.pid)
                        rss["seconds_after_ready"] = (sampled_at - ready) / 1e9
                        memory_samples.append(rss)
                    # Confirm the original persistent protocol remains live after idle samples.
                    child.stdin.write(REINITIALIZE)
                    child.stdin.flush()
                    response(child, ALREADY_INITIALIZED)
                child.stdin.close()
                child.stdin = None
                stdout, stderr = child.communicate(timeout=10)
                if child.returncode != 0 or stdout or stderr:
                    raise RuntimeError("App Server exited abnormally or emitted unexpected trailing output")
                return (ready - start) / 1e6, memory_samples
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=5)


def binary_sha256(binary):
    digest = hashlib.sha256()
    with binary.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--samples", type=int, default=50)
    args = parser.parse_args()
    if args.samples < 30:
        parser.error("at least 30 samples required")
    binary = args.binary.resolve(strict=True)
    timings = []
    for index in range(args.samples + 5):
        ms, _ = sample(binary)
        if index >= 5:
            timings.append(ms)
    _, rss = sample(binary, memory=True)
    digest = binary_sha256(binary)
    print("APP_SERVER_METRICS " + json.dumps({
        "commit": args.commit, "binary_bytes": binary.stat().st_size, "binary_sha256": digest,
        "platform": platform.platform(), "machine": platform.machine(),
        "scope": "standalone release App Server binary, not an installed package member; initialize-only, zero provider requests",
        "startup_boundary": "before spawn to validated correlated initialize response",
        "warmups": 5, "startup_raw_ms": timings, "startup_median_ms": median(timings),
        "startup_p95_ms": sorted(timings)[math.ceil(len(timings) * .95) - 1],
        "memory_scope": "idle ready process tree RSS/Windows working set; shared pages may be counted more than once",
        "ready_memory_samples": rss,
    }, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()

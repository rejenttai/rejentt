#!/usr/bin/env python3
"""Same-runner Linux x64 release size and no-provider PTY comparison."""
import argparse
from contextlib import redirect_stdout
import io
import json
import math
import os
from pathlib import Path
import platform
import runpy
from statistics import median
import tempfile
import subprocess
from time import perf_counter_ns, sleep


def process_tree_rss(supervisor):
    # Exclude the Python PTY supervisor; count only its live descendants.
    rows = subprocess.check_output(["ps", "-axo", "pid=,ppid=,rss="], text=True)
    processes = [tuple(map(int, line.split())) for line in rows.splitlines()]
    descendants = {supervisor}
    while True:
        children = {pid for pid, parent, _ in processes if parent in descendants}
        if children <= descendants:
            break
        descendants.update(children)
    values = {pid: rss * 1024 for pid, _, rss in processes if pid in descendants and pid != supervisor}
    if not values:
        raise RuntimeError("no application process found at ready state")
    return {"process_count": len(values), "sum_rss_bytes": sum(values.values())}


def summarize(values):
    return {"median": median(values), "p95": sorted(values)[math.ceil(len(values) * .95) - 1]}


def sample(binary, terminal, read_until, memory=False):
    with tempfile.TemporaryDirectory(prefix="rejentt-bundle-bench-") as workspace:
        env = {
            "PATH": "/usr/bin:/bin",
            "TERM": "xterm-256color",
            "COLORTERM": "truecolor",
            "LANG": "C.UTF-8",
            "HOME": workspace,
            "XDG_CONFIG_HOME": workspace,
        }
        draft = b"Rejentt offline benchmark draft"
        # Reuse the shipped-terminal test's PTY supervisor and restoration checks.
        # Its progress formatting is outside the measured terminal path.
        output = io.StringIO()
        with redirect_stdout(output):
            started = perf_counter_ns()
            child = []
            with terminal(str(binary), [], workspace, env, on_spawn=child.append) as fd:
                data = bytearray()
                read_until(fd, data, b"\x1b[?1049h")
                read_until(fd, data, b"Ctrl+P")
                startup = perf_counter_ns() - started
                rss = []
                if memory:
                    for delay in (1, 4, 5):
                        sleep(delay)
                        rss.append(process_tree_rss(child[0]))
                data.clear()
                before_input = perf_counter_ns()
                os.write(fd, draft)
                read_until(fd, data, draft)
                input_time = perf_counter_ns() - before_input
                os.write(fd, b"\x03")
                read_until(fd, data, b"\x1b[?1049l")
        return startup, input_time, rss


def main():
    if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        raise SystemExit("This comparison requires Linux x86-64.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stock", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--stock-sha", required=True)
    parser.add_argument("--candidate-sha", required=True)
    parser.add_argument("--samples", type=int, default=8)
    parser.add_argument("--memory", action="store_true", help="separate ready-state process-tree RSS at 1, 5, 10 seconds")
    args = parser.parse_args()
    if args.samples < 2:
        parser.error("at least two samples are required")

    pty = runpy.run_path(str(Path(__file__).with_name("smoke-opentui-entrypoint.py")))
    bundles = {"stock": args.stock.resolve(strict=True), "no_video": args.candidate.resolve(strict=True)}
    roles = tuple(bundles)
    samples = {role: [] for role in roles}
    for round_no in range(args.samples + 1):
        order = roles if round_no % 2 == 0 else roles[::-1]
        for role in order:
            result = sample(bundles[role] / "rejentt", pty["native_terminal"], pty["read_until"])
            if round_no != 0:
                samples[role].append(result)

    evidence = {
        "scope": f"Linux x86_64, require same Rust and release profile; {args.samples} warm PTY samples per build, alternating order",
        "units": "milliseconds and bytes",
        "stock_commit": args.stock_sha,
        "no_video_commit": args.candidate_sha,
        "startup_boundary": "before PTY spawn to alternate screen and rendered Ctrl+P marker",
        "input_boundary": "before writing unsubmitted draft to its rendered echo",
        "provider_requests": 0,
    }
    for role, directory in bundles.items():
        startup, input_time = ([round(value / 1e6, 3) for value in bucket]
                               for bucket in list(zip(*samples[role]))[:2])
        evidence[role] = {
            "binary_bytes": {
                name: (directory / name).stat().st_size
                for name in ("rejentt", "rejentt-tui", "rejentt-sandbox-runner")
            },
            "startup_ms": startup,
            "startup_ms_median": median(startup),
            "startup_ms_p95": summarize(startup)["p95"],
            "draft_echo_ms": input_time,
            "draft_echo_ms_median": median(input_time),
            "draft_echo_ms_p95": summarize(input_time)["p95"],
        }
        if args.memory:
            _, _, rss = sample(directory / "rejentt", pty["native_terminal"], pty["read_until"], memory=True)
            evidence[role]["ready_state_memory"] = {
                "seconds_after_ready": [1, 5, 10], "samples": rss,
                "scope": "sum descendant RSS; shared pages may be counted more than once; supervisor excluded",
            }
    print(json.dumps(evidence, sort_keys=True))


if __name__ == "__main__":
    main()

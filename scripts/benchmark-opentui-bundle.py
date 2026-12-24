#!/usr/bin/env python3
"""Same-runner Linux x64 release size and no-provider PTY comparison."""
import argparse
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import platform
import runpy
from statistics import median
import tempfile
from time import perf_counter_ns


def sample(binary, terminal, read_until):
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
            with terminal(str(binary), [], workspace, env) as fd:
                data = bytearray()
                read_until(fd, data, b"\x1b[?1049h")
                read_until(fd, data, b"Ctrl+P")
                startup = perf_counter_ns() - started
                data.clear()
                before_input = perf_counter_ns()
                os.write(fd, draft)
                read_until(fd, data, draft)
                input_time = perf_counter_ns() - before_input
                os.write(fd, b"\x03")
                read_until(fd, data, b"\x1b[?1049l")
        return startup, input_time


def main():
    if (platform.system(), platform.machine()) != ("Linux", "x86_64"):
        raise SystemExit("This comparison requires Linux x86-64.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stock", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--stock-sha", required=True)
    parser.add_argument("--candidate-sha", required=True)
    args = parser.parse_args()

    pty = runpy.run_path(str(Path(__file__).with_name("smoke-opentui-entrypoint.py")))
    bundles = {"stock": args.stock.resolve(strict=True), "no_video": args.candidate.resolve(strict=True)}
    roles = tuple(bundles)
    samples = {role: [] for role in roles}
    for round_no in range(9):
        order = roles if round_no % 2 == 0 else roles[::-1]
        for role in order:
            result = sample(bundles[role] / "rejentt", pty["native_terminal"], pty["read_until"])
            if round_no != 0:
                samples[role].append(result)

    evidence = {
        "scope": "Ubuntu Linux x86_64, same Rust and release profile; 8 warm PTY samples per build, alternating order",
        "units": "milliseconds and bytes",
        "stock_commit": args.stock_sha,
        "no_video_commit": args.candidate_sha,
        "startup_boundary": "before PTY spawn to alternate screen and rendered Ctrl+P marker",
        "input_boundary": "before writing unsubmitted draft to its rendered echo",
        "provider_requests": 0,
    }
    for role, directory in bundles.items():
        startup, input_time = ([round(value / 1e6, 3) for value in bucket] for bucket in zip(*samples[role]))
        evidence[role] = {
            "binary_bytes": {
                name: (directory / name).stat().st_size
                for name in ("rejentt", "rejentt-tui", "rejentt-sandbox-runner")
            },
            "startup_ms": startup,
            "startup_ms_median": median(startup),
            "draft_echo_ms": input_time,
            "draft_echo_ms_median": median(input_time),
        }
    print(json.dumps(evidence, sort_keys=True))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Compare unique locked Cargo package identities for the actual bundle build graphs."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess


# Explicitly disable Cargo color; also tolerate ANSI SGR styling from captured
# historical tree output. Never count the tree's repeated-node/proc-macro markers.
SGR = re.compile(r"\x1b\[[0-9;:]*m")
PACKAGE = re.compile(r"(\S+) v(\S+)(?: \((.+)\))?")


def normalize_tree(output, checkout):
    checkout = checkout.resolve()
    packages = set()
    for raw in output.splitlines():
        line = SGR.sub("", raw).strip()
        if not line:
            continue
        while line.endswith((" (*)", " (proc-macro)")):
            line = line.rsplit(" (", 1)[0]
        match = PACKAGE.fullmatch(line)
        if not match:
            raise ValueError(f"unexpected cargo tree package line: {raw!r}")
        name, version, source = match.groups()
        if source and Path(source).is_absolute():
            # Retain path package identity, but make it independent of the
            # stock/candidate checkout location. Do not collapse distinct
            # package sources with the same name and version.
            try:
                source = "path:" + Path(source).resolve().relative_to(checkout).as_posix()
            except ValueError as exc:
                raise ValueError(f"package path outside compared checkout: {source}") from exc
        identity = f"{name} v{version}"
        if source:
            identity += f" ({source})"
        packages.add(identity)
    if not packages:
        raise ValueError("empty Cargo package inventory")
    return packages


def inventory(checkout, target, graph, edges):
    if graph == "cli":
        manifest = "Cargo.toml"
        package = "rejentt"
        # Exact release CLI/runner build from build-opentui-bundle.sh.
        features = ["--no-default-features", "--features", "opentui-launcher"]
    elif graph == "renderer":
        manifest = "examples/opentui-shell/Cargo.toml"
        package = "rejentt-opentui-shell"
        features = ["--features", "runtime-host"]
    else:
        raise ValueError(f"unknown bundle graph: {graph}")
    command = [
        "cargo", "tree", "--locked", "--offline", "--color", "never",
        "--manifest-path", str(checkout / manifest), "--package", package,
        "--target", target, *features, "--edges", edges, "--prefix", "none",
        "--format", "{p}",
    ]
    return normalize_tree(
        subprocess.check_output(command, text=True, env={**os.environ, "CARGO_TERM_COLOR": "never"}),
        checkout,
    )


def compare(stock, candidate):
    return {
        "stock_unique_packages": len(stock),
        "candidate_unique_packages": len(candidate),
        "stock_only": sorted(stock - candidate),
        "candidate_only": sorted(candidate - stock),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stock", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--target", required=True)
    args = parser.parse_args()
    checkouts = [args.stock.resolve(strict=True), args.candidate.resolve(strict=True)]
    report = {
        "scope": "Unique Cargo tree package display identities (name, version, source) including root; not linked libraries or binary bytes",
        "target": args.target,
        "stock_commit": subprocess.check_output(["git", "-C", str(checkouts[0]), "rev-parse", "HEAD"], text=True).strip(),
        "candidate_commit": subprocess.check_output(["git", "-C", str(checkouts[1]), "rev-parse", "HEAD"], text=True).strip(),
    }
    for graph in ("cli", "renderer"):
        normal = [inventory(path, args.target, graph, "normal") for path in checkouts]
        full = [inventory(path, args.target, graph, "normal,build") for path in checkouts]
        if any(not subset <= all_packages for subset, all_packages in zip(normal, full)):
            raise RuntimeError("normal Cargo packages missing from normal/build graph")
        report[graph] = {
            "normal": compare(*normal),
            "normal_and_build": compare(*full),
            "build_only": compare(*(all_packages - subset for all_packages, subset in zip(full, normal))),
        }
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()

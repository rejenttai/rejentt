"""Verify the headless and native renderer dependency graphs for this host."""
import os
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[1]


def packages(manifest, package, *feature_args):
    graph = subprocess.run(
        [
            "cargo",
            "tree",
            "--locked",
            "--manifest-path",
            str(ROOT / manifest),
            "--package",
            package,
            "--edges",
            "normal,build",
            "--prefix",
            "none",
            "--format",
            "{p}",
            "--color",
            "never",
            *feature_args,
        ],
        check=True,
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    ).stdout
    return {line.split(maxsplit=1)[0] for line in graph.splitlines() if line.strip()}


def main():
    def removed_graph(name):
        return name == "ratatui" or name.startswith("ratatui-")

    def windows_input(name):
        return name == "crossterm" or name.startswith("crossterm_")

    no_video_packages = {"rejentt-opentui-no-video", "rejentt-opentui-sys-no-video"}

    def stock_native(name):
        return name == "opentui" or name.startswith("opentui-")

    def native(name):
        return stock_native(name) or name in no_video_packages

    for features in ((), ("--all-features",)):
        cli = packages("Cargo.toml", "rejentt", *features)
        if "rejentt" not in cli or any(removed_graph(n) or windows_input(n) or native(n) for n in cli):
            raise SystemExit("The root CLI and App Server must stay renderer-free")

    shell = packages("examples/opentui-shell/Cargo.toml", "rejentt-opentui-shell",
                     "--features", "runtime-host")
    if not no_video_packages <= shell or any(removed_graph(n) or stock_native(n) for n in shell):
        raise SystemExit("The TUI companion must use only the local no-video OpenTUI graph, without Ratatui")
    if "rejentt-network-proxy" in shell:
        raise SystemExit("The ordinary native renderer must not link the explicit qualification proxy graph")
    if (os.name == "nt") != ("crossterm" in shell):
        raise SystemExit("Only the Windows companion may link the Crossterm keyboard decoder")
    print("CLI is renderer-free; companion uses local no-video OpenTUI and only Windows uses the input decoder.")


if __name__ == "__main__":
    main()

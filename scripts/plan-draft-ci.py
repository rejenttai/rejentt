#!/usr/bin/env python3
"""Select advisory Draft PR checks from a verified incremental Git diff."""
import re
import subprocess
import sys


FULL = "full"
DOCS = {"README.md", "CONTRIBUTING.md", "DEVELOPMENT.md"}
LINUX = {
    "crates/rejentt-sandbox/src/linux.rs",
    "crates/rejentt-sandbox/src/linux_exec.rs",
    "crates/rejentt-sandbox/src/linux_metadata.rs",
    "src/tools/process/host/linux_spawn_parent.rs",
}
WINDOWS = {"src/tools/process/host/windows.rs"}


def classify(paths):
    groups = set()
    for path in paths:
        if path in DOCS or (path.startswith("docs/") and path.endswith(".md")
                            and path != "docs/third-party-licenses.md"):
            groups.add("docs")
        elif path in LINUX or (path.startswith("crates/rejentt-sandbox/src/linux/")
                              and path.endswith(".rs")):
            groups.add("linux")
        elif path in WINDOWS or (path.endswith(".rs") and path.startswith((
            "src/tools/process/host/windows/",
            "crates/rejentt-sandbox/vendor/windows/rejentt-windows-sandbox/src/",
            "crates/rejentt-sandbox/vendor/windows/rejentt-windows-mxc-sandbox/src/",
        ))):
            groups.add("windows")
        else:
            return FULL
    if groups == {"docs"}:
        return "draft-docs"
    groups.discard("docs")
    if groups == {"linux"}:
        return "draft-linux"
    if groups == {"windows"}:
        return "draft-windows"
    return FULL


def git(*args):
    return subprocess.check_output(["git", *args], stderr=subprocess.DEVNULL)


def select(before, head, base):
    if not all(re.fullmatch(r"[0-9a-f]{40}", sha) for sha in (before, head, base)):
        return FULL
    try:
        # Only admit the exact PR merge checkout and a non-rewritten head delta.
        parents = git("rev-list", "--parents", "-n", "1", "HEAD").decode().split()
        if parents[1:] != [base, head] or before == head:
            return FULL
        git("merge-base", "--is-ancestor", before, head)
        changed = git("diff", "--name-only", "--no-renames", "-z", before, head)
        paths = [p.decode("utf-8") for p in changed.split(b"\0") if p]
    except (subprocess.CalledProcessError, OSError, UnicodeError):
        return FULL
    scope = classify(paths)
    if scope == "draft-docs":
        # The docs-only advisory gate must perform a real check, not a no-op.
        subprocess.run(["git", "diff", "--check", before, head], check=True)
    return scope


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("usage: plan-draft-ci.py BEFORE HEAD BASE")
    print(select(*sys.argv[1:]))

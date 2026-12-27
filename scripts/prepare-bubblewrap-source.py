"""Prepare the bundled helper's standalone Cargo sources using the product lock."""

import argparse
from pathlib import Path
import re
import shutil
import subprocess


# Cargo's generated lockfile has one [[package]] block per identity. Dependency
# strings may become unqualified when unrelated workspace packages are removed;
# name, version, source and checksum must still match the committed lock.
def package_identities(path):
    identities = set()
    for block in path.read_text(encoding="utf-8").split("\n[[package]]\n")[1:]:
        fields = dict(re.findall(r'^(name|version|source|checksum) = "([^"\n]+)"$', block, re.M))
        if not {"name", "version"} <= fields.keys():
            raise ValueError("invalid Cargo.lock package identity")
        identity = tuple(fields.get(key, "") for key in ("name", "version", "source", "checksum"))
        if identity in identities:
            raise ValueError("duplicate Cargo.lock package identity")
        identities.add(identity)
    if not identities:
        raise ValueError("empty Cargo.lock package list")
    return identities


def prepare(root_lock, source_dir):
    original = package_identities(root_lock)
    helper_versions = [version for name, version, source, checksum in original
                       if name == "rejentt-bwrap" and not source and not checksum]
    if len(helper_versions) != 1 or not re.fullmatch(r"[0-9A-Za-z.+-]+", helper_versions[0]):
        raise ValueError("expected one pinned workspace helper version")
    manifest = source_dir / "Cargo.toml"
    text = manifest.read_text(encoding="utf-8")
    if text.count("version.workspace = true") != 1 or re.search(r"^\[workspace(?:\.|\])", text, re.M):
        raise ValueError("unexpected bundled helper manifest structure")
    with manifest.open("a", encoding="utf-8") as output:
        output.write(f'\n[workspace]\n[workspace.package]\nversion = "{helper_versions[0]}"\n')
    lock = source_dir / "Cargo.lock"
    shutil.copyfile(root_lock, lock)
    args = ["cargo", "metadata", "--format-version", "1", "--offline", "--manifest-path", str(manifest)]
    # Cargo prunes unrelated workspace packages offline; we reject every
    # selected package that was not in the original lock at the same checksum.
    subprocess.run(args, cwd=source_dir, stdout=subprocess.DEVNULL, check=True)
    selected = package_identities(lock)
    if not selected <= original or not any(p[0] == "rejentt-bwrap" for p in selected):
        raise ValueError("standalone helper dependency identity differs from the product lock")
    subprocess.run([*args, "--locked"], cwd=source_dir, stdout=subprocess.DEVNULL, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workspace_lock", type=Path)
    parser.add_argument("helper_source_dir", type=Path)
    args = parser.parse_args()
    try:
        prepare(args.workspace_lock.resolve(), args.helper_source_dir.resolve())
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"cannot prepare locked Bubblewrap source: {error}\n")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Verify localized Rama backports and retain registry package identity checks.

The actual build graph is audited separately by cargo-deny. A path patch does
not carry a registry identity, so fail conservatively if a Rama advisory appears
or an exact upstream release is yanked; an applicable-advisory review is then
required. This never waives a dependency advisory in the actual build graph.
"""
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import subprocess
import tarfile
import tempfile
import tomllib
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parent.parent
VERSION = "0.3.0-alpha.4"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
PACKAGES = {
    "rama-dns": "e340fef2799277e204260b17af01bc23604712092eacd6defe40167f304baed8",
    "rama-http": "453d60af031e23af2d48995e41b17023f6150044738680508b63671f8d7417dd",
    "rama-http-headers": "9d74fe0cd9bd4440827dc6dc0f504cf66065396532e798891dee2c1b740b2285",
}
LICENSES = {
    "LICENSE-APACHE": "95bd3988beee069fa2848f648dab43cc6e0b2add2ad6bcb17360caf749802bcc",
    "LICENSE-MIT": "1fa7e078de3f9165a1c6742359307711e91652f035dc37a32376ca0023483e63",
}
ARCHIVE_LIMIT = 4 * 1024 * 1024
UNPACKED_LIMIT = 8 * 1024 * 1024
ADVISORY_REPOSITORY = "https://github.com/RustSec/advisory-db.git"


def download(url, limit):
    with urlopen(url, timeout=30) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise SystemExit(f"upstream data exceeds limit: {url}")
    return data


def verify_package(name, checksum, archive):
    if hashlib.sha256(archive).hexdigest() != checksum:
        raise SystemExit(f"upstream {name} archive checksum mismatch")
    # Original Cargo.lock is not used by Product and is not redistributed.
    # All other original package files are retained exactly except the
    # explicitly recorded dependency manifest and source patch.
    prefix = f"{name}-{VERSION}"
    expected = {}
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as package:
        total = 0
        for member in package:
            relative = PurePosixPath(member.name).relative_to(prefix)
            if member.isdir():
                continue
            if not member.isfile() or relative.is_absolute() or ".." in relative.parts:
                raise SystemExit(f"unexpected archive path: {member.name}")
            total += member.size
            if total > UNPACKED_LIMIT:
                raise SystemExit(f"upstream {name} unpacked files exceed limit")
            if relative.as_posix() not in {"Cargo.lock"}:
                if relative.as_posix() in expected:
                    raise SystemExit(f"duplicate archive path: {member.name}")
                expected[relative.as_posix()] = package.extractfile(member).read()
    patch = ROOT / "vendor" / "patches" / f"{prefix}-dependency-security.patch"
    vendor = ROOT / "vendor" / "rama-alpha4" / name
    with tempfile.TemporaryDirectory() as scratch:
        scratch = Path(scratch)
        for relative, data in expected.items():
            target = scratch / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        subprocess.run(
            ["git", "apply", "--whitespace=error", str(patch)], cwd=scratch, check=True
        )
        files = {
            f.relative_to(vendor).as_posix(): f
            for f in vendor.rglob("*") if f.is_file() or f.is_symlink()
        }
        patched = {
            f.relative_to(scratch).as_posix(): f
            for f in scratch.rglob("*") if f.is_file() or f.is_symlink()
        }
        if files.keys() != patched.keys():
            raise SystemExit(f"unexpected vendor {name} paths: {sorted(files.keys() ^ patched.keys())}")
        for relative, path in files.items():
            if path.is_symlink() or patched[relative].is_symlink() or path.read_bytes() != patched[relative].read_bytes():
                raise SystemExit(f"vendored {name} differs from archive + patch: {relative}")
    print(f"Verified {prefix} archived source and dependency-security patch")


def verify_index(name, checksum, local_index=None):
    url = f"https://index.crates.io/{name[:2]}/{name[2:4]}/{name}"
    data = (local_index / name).read_bytes() if local_index else download(url, 2 * 1024 * 1024)
    entries = [json.loads(line) for line in data.splitlines()]
    matches = [item for item in entries if item["vers"] == VERSION]
    if len(matches) != 1 or matches[0]["cksum"] != checksum or matches[0]["yanked"]:
        raise SystemExit(f"registry identity removed, mismatched or yanked: {name} {VERSION}")


def verify_lock():
    manifest = tomllib.loads((ROOT / "Cargo.toml").read_text())
    patches = manifest["patch"]["crates-io"]
    lock = tomllib.loads((ROOT / "Cargo.lock").read_text())["package"]
    for name in PACKAGES:
        if patches.get(name) != {"path": f"vendor/rama-alpha4/{name}"}:
            raise SystemExit(f"unexpected Rama path patch: {name}")
        entries = [item for item in lock if item["name"] == name]
        if len(entries) != 1 or entries[0]["version"] != VERSION or "source" in entries[0]:
            raise SystemExit(f"unexpected locked Rama package: {name}")
    for name in ("hickory-proto", "hickory-net", "hickory-resolver"):
        entries = [item for item in lock if item["name"] == name]
        if len(entries) != 1 or entries[0]["version"] != "0.26.4" or entries[0].get("source") != REGISTRY:
            raise SystemExit(f"unexpected locked Hickory package: {name}")
    print("Verified actual locked Rama patches and official Hickory 0.26.4 registry identities")


def verify_advisories(database):
    commit = subprocess.check_output(
        ["git", "-C", str(database), "rev-parse", "HEAD"], text=True
    ).strip()
    if len(commit) != 40 or not (database / "crates").is_dir():
        raise SystemExit("invalid RustSec database checkout")
    for name in PACKAGES:
        # The exact upstream package identity must remain visible even though
        # Cargo uses a path patch. Any published record needs independent
        # applicability review; don't infer it is fixed by our backport.
        records = sorted((database / "crates" / name).glob("RUSTSEC-*.md"))
        if records:
            raise SystemExit(f"direct upstream Rama advisory requires review: {name}: {[x.name for x in records]}")
    print(f"No direct Rama package advisories in RustSec database {commit}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archives", type=Path, help="local crate archive directory (checksums still verified)")
    parser.add_argument("--advisory-db", type=Path, help="trusted local RustSec checkout, for offline verification")
    parser.add_argument("--index", type=Path, help="trusted local crates.io sparse-index responses, for offline verification")
    args = parser.parse_args()
    for name, checksum in PACKAGES.items():
        prefix = f"{name}-{VERSION}"
        archive = ((args.archives / f"{prefix}.crate").read_bytes() if args.archives else
                   download(f"https://static.crates.io/crates/{name}/{prefix}.crate", ARCHIVE_LIMIT))
        verify_package(name, checksum, archive)
        verify_index(name, checksum, args.index)
    for filename, checksum in LICENSES.items():
        path = ROOT / "vendor" / "rama-alpha4" / filename
        if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != checksum:
            raise SystemExit(f"upstream license mismatch: {filename}")
    verify_lock()
    if args.advisory_db:
        verify_advisories(args.advisory_db)
    else:
        with tempfile.TemporaryDirectory() as scratch:
            database = Path(scratch) / "advisory-db"
            subprocess.run(
                ["git", "clone", "--depth=1", "--quiet", ADVISORY_REPOSITORY, str(database)],
                check=True,
            )
            verify_advisories(database)


if __name__ == "__main__":
    main()

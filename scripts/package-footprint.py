"""Emit file bytes and SHA-256 of a verified disposable package and its installed payload."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import tarfile
from zipfile import ZipFile


def measure(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return {"bytes": path.stat().st_size, "sha256": digest.hexdigest()}


def evidence(archive, prefix, revision, installed):
    if archive.name.endswith(".zip"):
        with ZipFile(archive) as package:
            names = [item.filename for item in package.infolist() if not item.is_dir()]
        encoding = "ZIP"
    else:
        with tarfile.open(archive, "r:gz") as package:
            names = [item.name for item in package.getmembers() if item.isfile()]
        encoding = "tar.gz"
    if len(names) != len(set(names)):
        raise ValueError("duplicate archive members")
    members = {}
    for name in sorted(names):
        path = prefix / name
        if not path.resolve(strict=True).is_relative_to(prefix.resolve(strict=True)) or not path.is_file():
            raise ValueError(f"invalid package member {name}")
        members[name] = measure(path)
    if (prefix / "SOURCE_COMMIT").read_text().strip() != revision:
        raise ValueError("installed checkout revision mismatch")
    return {
        "commit": revision, "platform": platform.platform(), "machine": platform.machine(),
        "archive_format": encoding, "archive": measure(archive),
        "payload_kind": "installed" if installed else "verified staging (not installation)",
        "payload_file_bytes": sum(member["bytes"] for member in members.values()),
        "members": members, "payload_file_count": len(members),
        "scope": "archive members only; excludes unrelated sentinel and filesystem block allocation",
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("prefix", type=Path)
    parser.add_argument("revision")
    parser.add_argument("--installed", action="store_true")
    args = parser.parse_args()
    print("PACKAGE_FOOTPRINT " + json.dumps(evidence(args.archive, args.prefix, args.revision, args.installed), sort_keys=True))

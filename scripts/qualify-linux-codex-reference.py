"""Seal and verify the same-run, exact-source Linux reference artifact."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

COMMIT = "68d847b07bcc38a7ca8cbf623f74bb0abefcf962"
LOCK_BLOB = "84246a1b2a1b873f33b18a6eb3e83644cd301254"
FILES = ("codex", "codex-resources/bwrap")
IDENTITY = ("GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "RUNNER_OS",
            "RUNNER_ARCH", "RUNNER_ENVIRONMENT", "ImageOS", "ImageVersion")


def digest(path):
    with path.open("rb") as src:
        sha = hashlib.sha256()
        for data in iter(lambda: src.read(1024 * 1024), b""):
            sha.update(data)
        return sha.hexdigest()


def context(profile):
    metadata = {key: os.environ[key] for key in IDENTITY}
    if not all(metadata.values()) or metadata["RUNNER_OS"] != "Linux" or metadata["RUNNER_ARCH"] != "X64" or metadata["RUNNER_ENVIRONMENT"] != "github-hosted":
        raise ValueError("expected exact hosted Linux x64 runner identity")
    return {**metadata, "profile": profile, "source_commit": COMMIT, "lock_blob": LOCK_BLOB,
            "rust_toolchain": "1.99.1"}


def checked_files(root):
    expected = {*FILES, "Cargo.lock"}
    for entry in root.rglob("*"):
        if entry.is_symlink():
            raise ValueError("symlink in reference artifact")
    actual = {str(path.relative_to(root)) for path in root.rglob("*") if path.is_file()}
    if actual - {"manifest.json"} != expected:
        raise ValueError("unexpected or absent reference artifact file")
    lock = (root / "Cargo.lock").read_bytes()
    blob = hashlib.sha1(f"blob {len(lock)}\0".encode() + lock).hexdigest()
    if blob != LOCK_BLOB:
        raise ValueError("reference lock differs from pinned source")
    return {name: digest(root / name) for name in sorted(expected)}


def seal(root, profile, source):
    head = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
    if head != COMMIT:
        raise ValueError("reference source commit differs")
    subprocess.run(["git", "-C", str(source), "diff", "--exit-code", "HEAD"], check=True)
    rustc = subprocess.check_output(["rustc", "-vV"], cwd=source / "codex-rs", text=True)
    if "release: 1.99.1\n" not in rustc or "host: x86_64-unknown-linux-gnu\n" not in rustc:
        raise ValueError("reference compiler differs from pinned toolchain/target")
    if (root / "Cargo.lock").read_bytes() != (source / "codex-rs/Cargo.lock").read_bytes():
        raise ValueError("artifact lock differs from exact source")
    manifest = root / "manifest.json"
    manifest.write_text(json.dumps({**context(profile), "rustc": rustc, "files": checked_files(root)},
                                   sort_keys=True) + "\n", encoding="utf-8")
    print(digest(manifest))


def verify(root, profile, expected_digest):
    manifest = root / "manifest.json"
    if manifest.is_symlink() or digest(manifest) != expected_digest:
        raise ValueError("reference manifest digest differs from same-run build output")
    metadata = json.loads(manifest.read_text(encoding="utf-8"))
    if any(metadata.get(key) != value for key, value in context(profile).items()):
        raise ValueError("reference source/run/runner image/profile differs")
    rustc = metadata.get("rustc", "")
    if "release: 1.99.1\n" not in rustc or "host: x86_64-unknown-linux-gnu\n" not in rustc:
        raise ValueError("reference compiler identity differs")
    if checked_files(root) != metadata.get("files"):
        raise ValueError("reference artifact checksum differs")
    for name in FILES:
        (root / name).chmod(0o755)


def verify_download(download_root, profile, expected_digest):
    # Pinned download-artifact v4 extracts an ID-only download (without
    # merge-multiple) below its artifact name, not directly into path.
    metadata = context(profile)
    run_id = metadata["GITHUB_RUN_ID"]
    attempt = metadata["GITHUB_RUN_ATTEMPT"]
    if not all(value.isascii() and value.isdecimal() for value in (run_id, attempt)):
        raise ValueError("invalid reference run identity")
    artifact = download_root / f"codex-linux-reference-{run_id}-{attempt}"
    if (download_root.is_symlink() or not download_root.is_dir()
            or artifact.is_symlink() or not artifact.is_dir()
            or set(download_root.iterdir()) != {artifact}):
        raise ValueError("missing or unexpected same-run reference artifact directory")
    verify(artifact, profile, expected_digest)
    return artifact


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("seal", "verify", "verify-download"))
    parser.add_argument("root", type=Path)
    parser.add_argument("profile", choices=("debug", "release"))
    parser.add_argument("identity")
    args = parser.parse_args()
    if args.mode == "seal":
        seal(args.root, args.profile, Path(args.identity))
    elif args.mode == "verify":
        verify(args.root, args.profile, args.identity)
    else:
        print(verify_download(args.root, args.profile, args.identity))

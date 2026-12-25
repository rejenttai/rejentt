"""Run the pinned Codex V8 setup action and recheck its exact GNU artifacts."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from textwrap import dedent

COMMIT = "68d847b07bcc38a7ca8cbf623f74bb0abefcf962"
ACTION = ".github/actions/setup-rusty-v8/action.yml"
ACTION_BLOB = "fc4c858ac76d2d6fbfff4232bc49d56c1951d7bc"
TARGET = "x86_64-unknown-linux-gnu"
PREFIX = f"rusty_v8_ptrcomp_sandbox_release_{TARGET}"
CHECKSUMS = f"{PREFIX}.sha256"
ARCHIVE = f"lib{PREFIX}.a.gz"
BINDING = f"src_binding_ptrcomp_sandbox_release_{TARGET}.rs"
MANIFEST_SHA256 = "1ec730635970ab1c0e8f4764ea113ad29d69d7f8d4c2ae69f3d766434a759350"


def digest(path):
    with path.open("rb") as source:
        sha = hashlib.sha256()
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            sha.update(chunk)
        return sha.hexdigest()


def upstream_shell(reference):
    head = subprocess.check_output(["git", "-C", str(reference), "rev-parse", "HEAD"],
                                   text=True).strip()
    if head != COMMIT:
        raise ValueError("unexpected Codex reference commit")
    subprocess.run(["git", "-C", str(reference), "diff", "--exit-code", "HEAD"], check=True)
    raw = (reference / ACTION).read_bytes()
    blob = hashlib.sha1(f"blob {len(raw)}\0".encode() + raw).hexdigest()
    if blob != ACTION_BLOB:
        raise ValueError("upstream V8 action differs from exact source pin")
    # The pinned, verified composite action has one shell step. Execute its
    # literal body unchanged, with GITHUB_WORKSPACE pointing to its own repo.
    lines = raw.decode().splitlines(keepends=True)
    starts = [i for i, line in enumerate(lines) if line == "      run: |\n"]
    if len(starts) != 1:
        raise ValueError("expected exactly one pinned setup action shell block")
    body = lines[starts[0] + 1:]
    if not body or any(line.strip() and not line.startswith("        ") for line in body):
        raise ValueError("unexpected pinned setup action structure")
    return dedent("".join(body))


def verify_assets(directory):
    paths = {name: directory / name for name in (CHECKSUMS, ARCHIVE, BINDING)}
    if directory.is_symlink() or any(path.is_symlink() or not path.is_file()
                                    for path in paths.values()):
        raise ValueError("missing or nonregular exact V8 artifact")
    if digest(paths[CHECKSUMS]) != MANIFEST_SHA256:
        raise ValueError("V8 checksum manifest differs from pinned source")
    entries = {}
    for line in paths[CHECKSUMS].read_text(encoding="ascii").splitlines():
        sha, name = line.split("  ", 1)
        if name in entries or name not in (ARCHIVE, BINDING):
            raise ValueError("unexpected V8 checksum manifest entry")
        entries[name] = sha
    if set(entries) != {ARCHIVE, BINDING}:
        raise ValueError("V8 checksum manifest lacks exact archive and bindings")
    for name, sha in entries.items():
        if digest(paths[name]) != sha:
            raise ValueError(f"V8 artifact checksum differs: {name}")
    return {"RUSTY_V8_ARCHIVE": str(paths[ARCHIVE]),
            "RUSTY_V8_SRC_BINDING_PATH": str(paths[BINDING]),
            "RUSTY_V8_ARCHIVE_SHA256": entries[ARCHIVE]}


def prepare(reference, runner_temp, github_env):
    shell = upstream_shell(reference)
    directory = runner_temp / "rusty_v8"
    # Do not permit a previously staged or externally supplied artifact.
    if directory.exists() or directory.is_symlink():
        raise ValueError("expected fresh V8 artifact directory")
    with tempfile.TemporaryDirectory(dir=runner_temp) as tmp:
        output = Path(tmp) / "environment"
        subprocess.run(["bash", "-c", shell], check=True, env={
            **os.environ, "TARGET": TARGET, "GITHUB_WORKSPACE": str(reference),
            "RUNNER_TEMP": str(runner_temp), "GITHUB_ENV": str(output),
        })
        expected = verify_assets(directory)
        pairs = output.read_text(encoding="utf-8").splitlines()
        actual = dict(line.split("=", 1) for line in pairs)
        upstream = {key: expected[key] for key in ("RUSTY_V8_ARCHIVE", "RUSTY_V8_SRC_BINDING_PATH")}
        if len(pairs) != 2 or actual != upstream:
            raise ValueError("unexpected pinned V8 action environment")
        with github_env.open("a", encoding="utf-8") as destination:
            for key, value in expected.items():
                destination.write(f"{key}={value}\n")
    print(f"Verified pinned Codex V8 archive and bindings, manifest SHA-256 {MANIFEST_SHA256}")


def verify(runner_temp):
    expected = verify_assets(runner_temp / "rusty_v8")
    if any(os.environ.get(key) != value for key, value in expected.items()):
        raise ValueError("reference build did not inherit exact verified V8 inputs")
    # The pinned fork's build.rs allows explicit download skipping, alternate
    # binding URLs, mirrors and from-source builds; docs/trybuild early exits
    # depend on variable presence, including empty values. None is an admitted
    # full CLI reference build.
    alternate = ("RUSTY_V8_MIRROR", "RUSTY_V8_MIRROR_TAG", "RUSTY_V8_MIRROR_FALLBACK",
                 "RUSTY_V8_SRC_BINDING_URL", "RUSTY_V8_SKIP_DOWNLOAD", "V8_FROM_SOURCE",
                 "V8_FORCE_DEBUG")
    if any(os.environ.get(key) for key in alternate) or any(
        key in os.environ for key in ("DOCS_RS", "DENO_TRYBUILD")
    ):
        raise ValueError("unexpected alternate V8 source or build configuration")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "prepare":
        prepare(Path(sys.argv[2]), Path(os.environ["RUNNER_TEMP"]), Path(os.environ["GITHUB_ENV"]))
    elif sys.argv[1:] == ["verify"]:
        verify(Path(os.environ["RUNNER_TEMP"]))
    else:
        raise SystemExit("usage: prepare-linux-codex-v8.py prepare REFERENCE | verify")

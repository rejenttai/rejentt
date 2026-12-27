"""Ephemeral same-job staging for already qualified native build outputs.

Call only from the pinned source qualification process after the no-video
probe. Deliberately has no standalone CLI or prebuilt artifact override.
This is not distribution approval.
"""
import hashlib
import re
import shutil
from pathlib import Path

TARGET_FILES = {
    "x86_64-unknown-linux-gnu": "libopentui.a",
    "aarch64-apple-darwin": "libopentui.a",
    "x86_64-pc-windows-msvc": "opentui-static.lib",
}
ABI_HEADER = "3a394e63d1dc6a8faa2a92f37c4075ab56ac1e8a04fbcbab7cd9e6f5c44569bc"


def sha256(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def stage_qualified_outputs(build_output, job_dir, rust_target, *, verified_archive_sha):
    """Copy only verified bytes, and produce a per-job manifest, never a committed pin."""
    if not re.fullmatch("[0-9a-f]{64}", verified_archive_sha):
        raise ValueError("the qualified archive digest is missing or invalid")
    name = TARGET_FILES[rust_target]
    build_output = Path(build_output)
    job_dir = Path(job_dir)
    if build_output.is_symlink() or not build_output.is_dir():
        raise ValueError("expected an actual native build directory")

    inputs = {"opentui.h": ABI_HEADER, name: verified_archive_sha}
    for filename in inputs:
        source = build_output / filename
        if source.is_symlink() or not source.is_file():
            raise ValueError(f"expected a regular build output: {filename}")

    stage = job_dir / "qualified-no-video"
    stage.mkdir(mode=0o700)  # Refuse stale output instead of reusing it.
    try:
        for filename, expected in inputs.items():
            destination = stage / filename
            with (build_output / filename).open("rb") as source, destination.open("xb") as output:
                shutil.copyfileobj(source, output)
            if sha256(destination) != expected:
                raise ValueError(f"staged {filename} differs from the qualified build")
        manifest = stage / "job-native-inputs.tsv"
        with manifest.open("x", encoding="ascii", newline="\n") as output:
            output.write(f"{rust_target}\t{name}\t{verified_archive_sha}\n")
        return stage, manifest
    except BaseException:
        shutil.rmtree(stage)
        raise

#!/usr/bin/env python3
"""Qualify pinned no-video native and Rust builds; never distribute a digest or binary."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import sys
import subprocess
import tarfile
import tempfile
import zipfile


SOURCE = "56d37916b2f37f72271c2b557e18b9221ef5dabd"
SOURCE_SHA256 = "6adee6f3303ed61a967eef9e1774d6227c91fcbe9fe994c85f0236d4b5e16162"
REJENTT_PATCH_SHA256 = "619ab30ade554a369be26c7658820d5769d84dbcf73e00f6d2f82f1f854b89e5"
PATCHED_RUST_SOURCES = {
    "opentui/src/host.rs": (
        "2c59394d9598a9c3e7bc510e3fe4075de2a7cff6605b98facb63aaaac9df0fe1",
        "0e0d211abe1baffef6d003694a5d7cd44b2ae073cef6b548f09fbf063a7f7d80",
    ),
    "opentui/src/term/mod.rs": (
        "cc8b6cf2d4ec8889016a2b6eecd148c5fb0b8f11c437b487fe4183dd86fc350c",
        "a907d2ace3e670735e6d66ee9ffa9dc9469e3f25fe53b65931b1ccac08680574",
    ),
    "opentui/src/term/unix.rs": (
        "bf6381670faf797894db482aa445d43d2e1a0326f97d479c0d4248699447891d",
        "9ae01fcd3832a87d1a6a8813fc2acf869e9e5b1b54a569376d05b0dd652abad8",
    ),
    "opentui/src/term/windows.rs": (
        "75916054f15cbde316d8d806e1d72d5d7e7fdf70911608c48aec1531882b7e65",
        "21e3207cb4435a5492a7948410f040d46938fa8b130b2c58faa83868837b4b8c",
    ),
    "opentui/src/widget/editor.rs": (
        "be4a8a7f3032a47f561ebc25bb4feb99f957ba7a74b285182cae36a4e801b52a",
        "9780a0c2b0fc94350d552f7e1148e7fabed1c7a5755d487755d956b8aeb771c3",
    ),
}
VENDORED_ZIG_DEPS = "69281e20e77844d767d63052d2a7f4d729e18c656a4cca770deaef86463afeab"
HEADER = "3a394e63d1dc6a8faa2a92f37c4075ab56ac1e8a04fbcbab7cd9e6f5c44569bc"
ZIG_VERSION = "0.17.1"
# Official https://ziglang.org/download/index.json (0.17.1).
TARGETS = {
    ("Linux", "x86_64"): (
        "x86_64-linux", "x86_64-linux-gnu.2.17", "libopentui.a",
        "3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a",
    ),
    ("Darwin", "aarch64"): (
        "aarch64-macos", "aarch64-macos.13.0", "libopentui.a",
        "75f1bc7a1e9852f17ec9a0c1895f767c4ec56d46bc8a834920eece1d0359dd8d",
    ),
    ("Windows", "x86_64"): (
        "x86_64-windows", "x86_64-windows-gnu", "opentui-static.lib",
        "b03f477a1943673e02aca0f570e8030dffd536ce1f45cbc4d3326ec31159562e",
    ),
}
PROBE = r"""
#include "video-shim.h"
#include <stdio.h>
#include <string.h>

int main(void) {
    char error[128] = {0};
    otv_decoder *decoder = NULL;
    const otv_limits limits = {0};
    otv_info info = {0};
    int status = otv_open("no-video-fixture.mp4", &limits, &decoder, &info, error, sizeof error);
    if (status != OTV_ERROR || decoder != NULL ||
        strcmp(error, "video decoding is unavailable on this target") != 0) {
        return 1;
    }
    puts(error);
    return 0;
}
"""


def run(args, *, cwd=None, capture=False, env=None, label=None, timeout=780):
    if label:
        print(f"Inspecting {label}", flush=True)
    return subprocess.run(
        [str(a) for a in args], cwd=cwd, check=True, text=True, env=env,
        stdout=subprocess.PIPE if capture else None,
        timeout=timeout,
    ).stdout


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def verify(path, expected):
    actual = digest(path)
    if actual != expected:
        raise ValueError(f"{path.name}: expected SHA-256 {expected}, got {actual}")


def download(url, destination, expected, *, attempts=3):
    for attempt in range(attempts):
        try:
            run([
                "curl", "--fail", "--silent", "--show-error", "--location",
                "--proto", "=https", "--proto-redir", "=https", "--continue-at", "-",
                "--connect-timeout", 20, "--max-time", 180, "--output", destination, url,
            ])
        except subprocess.CalledProcessError:
            if attempt == attempts - 1:
                raise
        else:
            verify(destination, expected)
            return


def check_members(listing):
    members = listing.splitlines()
    if not members:
        raise ValueError("empty or unreadable static archive")
    for name in members:
        if re.search(r"(^|[/\\])(?:ffmpeg|libavcodec|libavformat|libavutil|libswscale|libswresample)(?:[/\\.]|$)",
                     name, re.IGNORECASE):
            raise ValueError(f"unexpected FFmpeg member: {name}")


def prepare_shell(host):
    if host != "Windows":
        return "bash"
    # On hosted Windows, PATH can resolve bash.exe to the WSL launcher.
    git_bash = Path(os.environ["ProgramFiles"], "Git", "bin", "bash.exe")
    if not git_bash.is_file():
        raise FileNotFoundError("Git for Windows Bash is required to prepare Zig dependencies")
    return git_bash


RUST_TARGETS = {
    "Linux": "x86_64-unknown-linux-gnu",
    "Darwin": "aarch64-apple-darwin",
    "Windows": "x86_64-pc-windows-msvc",
}
FFMPEG_SYMBOL = re.compile(r"\b_?(?:avcodec_|avformat_|av_frame_|av_packet_|avfilter_|sws_|swr_)\w+")
ZLIB_SYMBOL = re.compile(r"\b_?(?:zlibVersion|deflateInit2?_|inflateInit2?_|deflate|inflate|gzopen)\b")
FFMPEG_LIBRARY = re.compile(r"\b(?:lib)?(?:avcodec|avformat|avutil|avfilter|avdevice|swscale|swresample)(?:[-.0-9]|\b)", re.I)


def check_linkage(path, host, *, symbols=False):
    if symbols:
        command = ["llvm-objdump", "--syms", path] if host == "Windows" else ["nm", path]
        if FFMPEG_SYMBOL.search(run(command, capture=True, label="symbol inventory")):
            raise ValueError(f"unexpected FFmpeg symbol in {path.name}")
    if host == "Windows":
        command = ["llvm-objdump", "-p", path]
    elif host == "Darwin":
        command = ["otool", "-L", path]
    else:
        command = ["readelf", "-d", path]
    report = run(command, capture=True, label="dynamic dependency inventory")
    if FFMPEG_LIBRARY.search(report) or re.search(r"\b(?:lib)?opentui[.-](?:so|dylib|dll)", report, re.I):
        raise ValueError(f"unexpected dynamically linked library in {path.name}")
    print(report.strip())


def verify_rust_sources(root, upstream):
    vendor = root / "vendor" / "opentui-no-video-0.9.19" / "crates"
    patch = root / "vendor" / "patches" / "opentui-no-video-0.9.19-rejentt.patch"
    verify(patch, REJENTT_PATCH_SHA256)
    for name in ("opentui", "opentui-sys"):
        original = upstream / "packages" / "rust" / "crates" / name
        source_files = {p.relative_to(original) for p in (original / "src").rglob("*") if p.is_file()}
        copied = vendor / name
        if {p.relative_to(copied) for p in (copied / "src").rglob("*") if p.is_file()} != source_files:
            raise ValueError(f"{name}: vendored source inventory differs from upstream")
        for rel in source_files | {Path("LICENSE")}:
            key = f"{name}/{rel.as_posix()}"
            if key in PATCHED_RUST_SOURCES:
                original_sha256, patched_sha256 = PATCHED_RUST_SOURCES[key]
                verify(original / rel, original_sha256)
                verify(copied / rel, patched_sha256)
            else:
                verify(copied / rel, digest(original / rel))


def qualify_rust(root, work, stage, host):
    target = RUST_TARGETS[host]
    manifest = root / "examples" / "opentui-shell" / "Cargo.toml"
    target_dir = work / "cargo-target"
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir),
               REJENTT_OPENTUI_NO_VIDEO_DIR=str(stage), CARGO_BUILD_JOBS="4")
    cargo = ["cargo", "+1.94.1"]
    args = ["--locked", "--target", target]
    renderer = [*args, "--manifest-path", manifest, "--features", "runtime-host"]
    run([*cargo, "test", *renderer], cwd=root, env=env)
    run([*cargo, "build", *renderer], cwd=root, env=env)
    run([*cargo, "build", *args, "--no-default-features", "--features",
         "opentui-launcher", "--bin", "rejentt", "--bin", "rejentt-sandbox-runner"], cwd=root, env=env)
    built = target_dir / target / "debug"
    pair = work / "paired"
    pair.mkdir()
    ext = ".exe" if host == "Windows" else ""
    cli, tui = pair / f"rejentt{ext}", pair / f"rejentt-tui{ext}"
    shutil.copy2(built / f"rejentt{ext}", cli)
    shutil.copy2(built / f"rejentt-opentui-shell{ext}", tui)
    if host != "Windows":
        run(["strip", "-S" if host == "Darwin" else "--strip-debug", tui])
        if host == "Darwin":
            run(["codesign", "--force", "--sign", "-", tui])
            run(["codesign", "--verify", tui])
    check_linkage(tui, host, symbols=host != "Windows")
    print(json.dumps({"target": target, "cli_bytes": cli.stat().st_size, "tui_bytes": tui.stat().st_size,
                      "scope": "stripped debug when supported; private binary pair, not a release bundle"}))
    run([cli, "--help"], cwd=pair)
    run([tui, "--help"], cwd=pair)
    if host == "Windows":
        run([*cargo, "build", *renderer, "--example", "tui_windows_key_probe"], cwd=root, env=env)
        run([sys.executable, "-u", root / "scripts/smoke-tui-conpty.py", tui,
             "--opentui-preview", "--keyboard-probe",
             built / "examples/tui_windows_key_probe.exe"], cwd=pair)
    else:
        run([sys.executable, "-u", root / "scripts/smoke-opentui-entrypoint.py", cli], cwd=pair, timeout=120)
        env["REJENTT_TEST_PAIRED_CLI"] = str(cli)
        run([*cargo, "test", *renderer, "--test", "checkpoint", "--", "--ignored"], cwd=root, env=env)


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--rust", action="store_true", help="also build and test the Rust companion in this job")
    mode.add_argument("--stage-native", type=Path, metavar="STAGE_DIR",
                      help="build and stage native inputs beneath this disposable directory")
    mode.add_argument("--inspect-binary", type=Path, metavar="BINARY",
                      help="check the linked Rejentt companion for forbidden dynamic dependencies")
    options = parser.parse_args()
    host = platform.system()
    if host == "Windows":
        llvm = Path(os.environ["ProgramFiles"], "LLVM", "bin")
        if llvm.is_dir():
            os.environ["PATH"] = str(llvm) + os.pathsep + os.environ.get("PATH", "")
    if options.inspect_binary:
        check_linkage(options.inspect_binary, host, symbols=host != "Windows")
        return
    arch = {"AMD64": "x86_64", "arm64": "aarch64"}.get(platform.machine(), platform.machine())
    zig_host, target, archive_name, zig_sha = TARGETS[host, arch]
    suffix = ".zip" if host == "Windows" else ".tar.xz"
    zig_file = f"zig-{zig_host}-{ZIG_VERSION}{suffix}"
    with tempfile.TemporaryDirectory(prefix="opentui-no-video-") as work:
        work = Path(work).resolve()
        source_tar = work / "source.tar.gz"
        download(
            f"https://codeload.github.com/anomalyco/opentui/tar.gz/{SOURCE}",
            source_tar, SOURCE_SHA256,
        )
        with tarfile.open(source_tar) as src:
            src.extractall(work, filter="data")
        upstream = work / f"opentui-{SOURCE}"
        native = upstream / "packages" / "native"
        verify(native / "src" / "vendor" / "zig-deps.tar.gz", VENDORED_ZIG_DEPS)
        if (upstream / ".zig-version").read_text().strip() != ZIG_VERSION:
            raise ValueError("upstream Zig version does not match the reviewed pin")
        zig_tar = work / zig_file
        # The Windows ZIP is about 100 MB. Keep the verified endpoint and digest;
        # allow more bounded resume attempts on slow Windows-hosted runners.
        download(
            f"https://ziglang.org/download/{ZIG_VERSION}/{zig_file}",
            zig_tar, zig_sha, attempts={"Windows": 6, "Linux": 5}.get(host, 3),
        )
        if host == "Windows":
            with zipfile.ZipFile(zig_tar) as package:
                package.extractall(work)
        else:
            with tarfile.open(zig_tar) as package:
                package.extractall(work, filter="data")
        zig = work / f"zig-{zig_host}-{ZIG_VERSION}" / ("zig.exe" if host == "Windows" else "zig")
        if run([zig, "version"], capture=True).strip() != ZIG_VERSION:
            raise ValueError("wrong Zig executable version")
        run([prepare_shell(host), "scripts/prepare-zig-deps.sh"], cwd=native)
        # Separate fresh caches, target and output for each runner.
        os.environ["ZIG_GLOBAL_CACHE_DIR"] = str(work / "zig-cache")
        sdk = []
        sdk_cc = []
        if host == "Darwin":
            sdkroot = run(["xcrun", "--sdk", "macosx", "--show-sdk-path"], capture=True).strip()
            if not sdkroot or not Path(sdkroot).is_dir():
                raise ValueError("no macOS SDK")
            sdk = [f"-Dmacos-sdk={sdkroot}"]
            sdk_cc = ["-isysroot", sdkroot]
        run([zig, "build", "-Dvideo=false", "-Doptimize=ReleaseFast",
             f"-Dlibrary-target={target}", *sdk, "-j4", "--summary", "failures"], cwd=native)
        output = native / "lib" / zig_host
        archive = output / archive_name
        header = output / "opentui.h"
        verify(header, HEADER)
        archive_sha = digest(archive)
        archiver = [zig, "ar"] if host == "Windows" else ["ar"]
        check_members(run([*archiver, "t", archive], capture=True))
        if options.rust or options.stage_native:
            symbols = ["llvm-nm"] if host == "Windows" else ["nm"]
            listing = run([*symbols, archive], capture=True, label="native archive symbols")
            if FFMPEG_SYMBOL.search(listing):
                raise ValueError("unexpected FFmpeg symbol in the static archive")
            if ZLIB_SYMBOL.search(listing):
                raise ValueError("unexpected zlib symbol; native notices must be reassessed")
        probe_c = work / "video-unavailable.c"
        probe_c.write_text(PROBE, encoding="utf-8")
        probe = work / ("video-unavailable.exe" if host == "Windows" else "video-unavailable")
        if host == "Windows":
            compiler = [zig, "cc", "-target", target]
            system_libs = []
        elif host == "Darwin":
            compiler = ["cc", "-arch", "arm64", *sdk_cc]
            system_libs = []
        else:
            compiler = ["cc"]
            system_libs = ["-lm", "-ldl", "-pthread"]
        run([*compiler, "-I", native / "src", probe_c, archive, *system_libs, "-o", probe])
        if run([probe], capture=True).strip() != "video decoding is unavailable on this target":
            raise ValueError("no-video probe did not return the expected diagnostic")
        verify(archive, archive_sha)
        print(json.dumps({
            "kind": "native-no-video-candidate", "source": SOURCE, "zig": ZIG_VERSION,
            "target": target, "archive_sha256": digest(archive), "header_sha256": digest(header),
            "archive_bytes": archive.stat().st_size, "video_unavailable_probe": "pass",
            "scope": "native probe only; no Rust, PTY, package, or distribution acceptance",
        }, sort_keys=True))
        if options.rust or options.stage_native:
            from stage_native_candidate import stage_qualified_outputs
            root = Path(__file__).resolve().parents[1]
            verify_rust_sources(root, upstream)
            stage, _ = stage_qualified_outputs(output, options.stage_native or work,
                                                RUST_TARGETS[host], verified_archive_sha=archive_sha)
            if options.rust:
                qualify_rust(root, work, stage, host)
            else:
                # Shipping callers must not build a package without the reviewed
                # notice set generated from this verified source.
                from opentui_no_video_notices import extract_notices
                extract_notices(upstream, stage / "notices", source_commit=SOURCE,
                                target=RUST_TARGETS[host])



if __name__ == "__main__":
    main()

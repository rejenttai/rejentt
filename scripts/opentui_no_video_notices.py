"""Copy pinned upstream notices; not a link inventory or distribution approval."""

import hashlib
import json
from pathlib import Path
import re
import shutil

SOURCE = "56d37916b2f37f72271c2b557e18b9221ef5dabd"
NATIVE = "packages/native/"
TARGETS = {"x86_64-unknown-linux-gnu", "aarch64-apple-darwin", "x86_64-pc-windows-msvc"}
# The caller extracts verified zig-deps.tar.gz with upstream's prepare script.
COMMON = {
    "LICENSE": "LICENSE",
    "LICENSE-WUFFS": NATIVE + "src/vendor/wuffs/LICENSE",
    "LICENSE-STB": NATIVE + "src/vendor/stb/LICENSE",
    "LICENSE-LCMS2": NATIVE + "src/vendor/lcms2/LICENSE",
    "LICENSE-LIBWEBP": NATIVE + "src/vendor/libwebp/COPYING",
    "AUTHORS-LIBWEBP": NATIVE + "src/vendor/libwebp/AUTHORS",
    "PATENTS-LIBWEBP": NATIVE + "src/vendor/libwebp/PATENTS",
    "LICENSE-YOGA": NATIVE + "THIRD_PARTY_LICENSES/YOGA",
    "LICENSE-ZIG": NATIVE + "THIRD_PARTY_LICENSES/ZIG",
    "LICENSE-LLVM": NATIVE + "THIRD_PARTY_LICENSES/LLVM",
    "LICENSE-GHOSTTY": NATIVE + "zig-deps/ghostty/LICENSE",
    "LICENSE-UUCODE": NATIVE + "zig-deps/uucode-opentui/LICENSE.md",
    "LICENSE-MINIAUDIO": NATIVE + "src/vendor/miniaudio/miniaudio.h",
}
WINDOWS = {
    "LICENSE-MINGW-W64": NATIVE + "THIRD_PARTY_LICENSES/MINGW-W64",
    "LICENSE-GDTOA": NATIVE + "THIRD_PARTY_LICENSES/GDTOA",
}


def _read_pinned(root, relative):
    source = root
    for part in Path(relative).parts:
        source /= part
        if source.is_symlink():
            raise ValueError(f"refusing symlink in pinned notice path: {relative}")
    if not source.is_file():
        raise ValueError(f"missing pinned notice: {relative}")
    return source.read_bytes()


def _miniaudio_mit0(header):
    # Copy the MIT-0 alternative verbatim, not the public-domain alternative
    # or the rest of the audio header. Keep original line endings.
    pattern = rb"(?m)^ALTERNATIVE 2 - MIT No Attribution\r?\n=+\r?\n(.*?)(?=^\*/\s*\Z)"
    matches = re.findall(pattern, header, re.S | re.M)
    if len(matches) != 1 or b"Copyright 2025 David Reid" not in matches[0]:
        raise ValueError("pinned miniaudio MIT-0 clause not found")
    return matches[0]


def extract_notices(upstream, destination, *, source_commit, target, confirmed=None):
    """Create a fresh notice directory from a previously verified source tree.

    confirmed maps a notice filename to the caller's target-specific evidence
    reference (e.g. an archive member or link-map record). Unattested notices
    are explicitly conservative extras, not claims of linkage. This helper
    does not verify that evidence, assert inventory completeness, or approve
    licenses. The caller must separately verify source and prepared archives.
    """
    if source_commit != SOURCE or target not in TARGETS:
        raise ValueError("unreviewed OpenTUI source commit or native target")
    upstream, destination = Path(upstream), Path(destination)
    paths = dict(COMMON)
    if target.endswith("-windows-msvc"):
        paths.update(WINDOWS)
    # Both imported trees currently share the same exact upstream notice.
    if _read_pinned(upstream, NATIVE + "zig-deps/uucode-ghostty/LICENSE.md") != _read_pinned(upstream, COMMON["LICENSE-UUCODE"]):
        raise ValueError("uucode variants no longer share the same notice")
    confirmed = dict(confirmed or {})
    if confirmed.keys() - paths.keys() or any(
        not isinstance(value, str) or not value.strip() for value in confirmed.values()
    ):
        raise ValueError("unrecognized notice or missing linkage evidence")
    items, payloads = [], {}
    for name, relative in sorted(paths.items()):
        raw = _read_pinned(upstream, relative)
        payload = _miniaudio_mit0(raw) if name == "LICENSE-MINIAUDIO" else raw
        payloads[name] = payload
        items.append({
            "file": name,
            "source_path": relative,
            "source_sha256": hashlib.sha256(raw).hexdigest(),
            "notice_sha256": hashlib.sha256(payload).hexdigest(),
            "selection": "MIT-0 clause" if name == "LICENSE-MINIAUDIO" else "complete upstream notice",
            "classification": "confirmed" if name in confirmed else "conservative-extra",
            "evidence": confirmed.get(name),
        })
    report = {
        "source_commit": SOURCE,
        "target": target,
        "scope": "notice candidates only; no distribution approval",
        "notes": [
            "Audit actual link closure and completeness, including platform runtimes.",
            "FFmpeg and zlib omitted from this candidate set; independently verify absence or add applicable notices.",
            "Wuffs notice is retained conservatively; its presence does not claim linkage.",
        ],
        "notices": items,
    }
    destination.mkdir()  # Reject existing or stale output.
    try:
        for name, payload in payloads.items():
            (destination / name).write_bytes(payload)
        (destination / "NOTICE-INVENTORY.json").write_text(
            json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8", newline="\n"
        )
    except BaseException:
        shutil.rmtree(destination)
        raise
    return report

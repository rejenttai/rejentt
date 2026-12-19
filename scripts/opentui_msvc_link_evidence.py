"""Sanitized MSVC public-map evidence, with optional exact input binding."""
import hashlib
import json
from pathlib import Path, PureWindowsPath
import re
import shutil
import subprocess
import tempfile


SYMBOLS = ("YGNodeNewWithConfig", "YGNodeFree", "WebPGetInfo", "cmsOpenProfileFromMem")


def pe_text_bounds(binary):
    """Read the preferred base and file-backed executable .text address range."""
    with binary.open("rb") as stream:
        dos = stream.read(64)
        if len(dos) != 64 or dos[:2] != b"MZ":
            raise ValueError("invalid DOS header")
        stream.seek(int.from_bytes(dos[60:64], "little"))
        header = stream.read(24)
        if len(header) != 24 or header[:6] != b"PE\0\0\x64\x86":
            raise ValueError("expected PE x64")
        count = int.from_bytes(header[6:8], "little")
        size = int.from_bytes(header[20:22], "little")
        opt = stream.read(size)
        if len(opt) != size or size < 32 or opt[:2] != b"\x0b\x02" or not 1 <= count <= 96:
            raise ValueError("invalid PE32+ optional header")
        base = int.from_bytes(opt[24:32], "little")
        ranges = []
        for _ in range(count):
            section = stream.read(40)
            if len(section) != 40:
                raise ValueError("truncated PE section")
            if section[:8] != b".text\0\0\0":
                continue
            virtual_size, rva, raw_size, raw, *_ = (
                int.from_bytes(section[i:i + 4], "little") for i in range(8, 40, 4)
            )
            flags = int.from_bytes(section[36:40], "little")
            if raw and raw_size and virtual_size and flags & 0x20000000 and raw + raw_size <= binary.stat().st_size:
                ranges.append((base + rva, base + rva + min(virtual_size, raw_size)))
        if len(ranges) != 1:
            raise ValueError("expected one executable, file-backed .text section")
        return (base, *ranges[0])


def msvc_public_diagnostics(text, binary, *, archive_sha256, trusted_path=None):
    """Classify map row evidence only, without exposing owner names or paths."""
    base, start, end = pe_text_bounds(binary)
    diagnostics = {name: {"public_rows": 0, "live_unique_text": False, "owner_format": "unverified"}
                   for name in SYMBOLS}
    preferred = re.findall(r"(?mi)^\s*Preferred load address is ([0-9a-f]+)\s*$", text)
    if len(preferred) != 1 or int(preferred[0], 16) != base:
        return diagnostics
    headings = list(re.finditer(r"(?mi)^\s*Address\s+Publics by Value\s+Rva\+Base\s+Lib:Object\s*$", text))
    if len(headings) != 1:
        return diagnostics
    publics = re.split(r"(?mi)^\s*(?:entry point at\b|Static symbols\b|Exports\b)", text[headings[0].end():], maxsplit=1)[0]
    rows = {}
    addresses = {}
    for line in publics.splitlines():
        row = re.fullmatch(r"\s*([0-9a-fA-F]{4}):([0-9a-fA-F]{8,16})\s+(\S+)\s+([0-9a-fA-F]{8,16})\s+(.*?)\s*", line)
        if not row:
            continue
        segment, _, name, value, tail = row.groups()
        address = int(value, 16)
        addresses[address] = addresses.get(address, 0) + 1
        if name in diagnostics:
            rows.setdefault(name, []).append((segment, address, tail))
    for name, record in diagnostics.items():
        matches = rows.get(name, [])
        record["public_rows"] = len(matches)
        if len(matches) != 1:
            continue
        segment, address, tail = matches[0]
        function = tail.split(maxsplit=1)
        if (segment == "0000" or not start <= address < end or addresses[address] != 1
                or len(function) != 2 or function[0] != "f" or function[1].split()[0] == "i"):
            continue
        owner = function[1]
        record["live_unique_text"] = True
        trusted_name = "rejentt_opentui_novideo_" + archive_sha256
        if re.search(r"(?:^|[\\/])" + re.escape(trusted_name) + r"(?:\.lib)?:[^:]+$", owner, flags=re.I):
            record["owner_format"] = "pinned-archive-name-sha"
        elif re.fullmatch(r"(?:[A-Za-z]:[\\/]|\\\\).+\.(?:lib|rlib):.+", owner, flags=re.I):
            record["owner_format"] = "absolute-archive-member"
        elif re.fullmatch(r"[^:/\\]+\.(?:lib|rlib):.+", owner, flags=re.I):
            record["owner_format"] = "archive-basename-member"
        else:
            record["owner_format"] = "other"
        if trusted_path is not None:
            provenance = trusted_path(owner, name)
            if provenance:
                record["member_sha256"] = provenance
    return diagnostics


def actual_archive_input(trace, owner):
    """Recognize ordinary quoted Rust Debug arguments, never shell syntax."""
    raw, separator, member = owner.rpartition(":")
    label = PureWindowsPath(raw)
    if not separator or not label.name:
        return None
    quoted = r'"(?:[^"\\\r\n]|\\.)*"'
    command = trace.strip()
    if not re.fullmatch(quoted + rf'(?:[ \t]+{quoted})+', command):
        return None
    try:
        program, *args = [json.loads(entry) for entry in re.findall(quoted, command)]
    except ValueError:
        return None
    if PureWindowsPath(program).name.casefold() not in {"link.exe", "lld-link.exe"}:
        return None
    if any(arg.startswith("@") for arg in args):
        return None
    candidates = []
    for arg in args:
        # Count ambiguous positional and explicitly named default-library inputs,
        # even if a candidate is relative or outside the qualification target.
        defaultlib = arg.casefold().startswith("/defaultlib:")
        path = PureWindowsPath(arg.partition(":")[2] if defaultlib else arg)
        if path.suffix.casefold() not in {".lib", ".rlib"} and not (defaultlib and not path.suffix):
            continue
        if label.is_absolute():
            match = label == path
        else:
            match = (label == PureWindowsPath(label.name)
                     and label.name.casefold() in {path.name.casefold(), path.stem.casefold()})
        if match:
            candidates.append((path, defaultlib))
    if len(candidates) != 1:
        return None
    path, defaultlib = candidates[0]
    if defaultlib or not path.is_absolute():
        return None
    return str(path), member


def verified_member(owner, symbol, *, native_archive, target_dir, archive_sha256, trace=None):
    """Bind an actual archive to unique, exact native object bytes."""
    actual = actual_archive_input(trace, owner) if trace else None
    raw_path, sep, obj = owner.rpartition(":")
    if actual is not None:
        raw_path, obj = actual
    if not sep or not re.fullmatch(r"[A-Za-z0-9_.+-]+\.(?:o|obj)", obj, flags=re.I):
        return None
    try:
        path = Path(raw_path)
        if not path.is_absolute():
            return None
        path = path.resolve(strict=True)
        root = target_dir.resolve(strict=True)
        if not path.is_relative_to(root):
            return None
        direct = path.name.lower() == f"rejentt_opentui_novideo_{archive_sha256}.lib"
        bundled = actual is not None and re.fullmatch(
            r"librejentt_opentui_sys_no_video-[a-f0-9]{16}\.rlib", path.name.lower())
        if not direct and not bundled:
            return None
        ar, nm = shutil.which("llvm-ar"), shutil.which("llvm-nm")
        if not ar or not nm:
            return None

        def tool(exe, *args):
            return subprocess.check_output([exe, *map(str, args)], stderr=subprocess.DEVNULL, timeout=45)

        if direct:
            with path.open("rb") as source:
                if hashlib.file_digest(source, "sha256").hexdigest() != archive_sha256:
                    return None
        for archive in (path, native_archive):
            if tool(ar, "t", archive).decode("utf-8").splitlines().count(obj) != 1:
                return None
        member = tool(ar, "p", path, obj)
        if not member or member != tool(ar, "p", native_archive, obj):
            return None
        with tempfile.TemporaryDirectory() as tmp:
            extracted = Path(tmp) / "candidate.obj"
            extracted.write_bytes(member)
            names = [line.split()[:2] for line in tool(nm, "-P", "--defined-only", extracted).decode("utf-8").splitlines()]
        if [pair for pair in names if pair and pair[0] == symbol] != [[symbol, "T"]]:
            return None
        return hashlib.sha256(member).hexdigest()
    except (OSError, ValueError, subprocess.SubprocessError):
        return None

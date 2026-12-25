#!/usr/bin/env python3
"""Collect original notices for the actual locked Cargo bundle build graphs.

This is conservative source inventory (including build dependencies), not proof
of linker retention or complete redistribution obligations. Native asset notices
remain separate. Never fetch sources or change dependency resolution here.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tarfile

# tomllib and hashlib.file_digest are both required by the build-time collector.
if sys.version_info < (3, 11):
    raise SystemExit("Binary bundle packaging requires Python 3.11 or newer; select a supported build-host Python interpreter on PATH.")

import tomllib

MIB = 1024 * 1024
MAX_ARCHIVE = 256 * MIB
MAX_NOTICE = 2 * MIB
MAX_REPORT = 32 * MIB
PACKAGE = re.compile(r"([\w-]+) v([\w.+-]+)(?: \((.+)\))?")
NOTICE_NAME = re.compile(
    r"(?:licen[cs]e|copying|copyright|notice|unlicense|patents|authors|legal|third[-_ ]party(?:[-_ ]notices?)?)(?:$|[-_. ].*)",
    re.IGNORECASE,
)


def is_notice_path(relative):
    path = PurePosixPath(relative)
    return NOTICE_NAME.fullmatch(path.name) or any(
        part.lower() in ("licenses", "licences", "third_party_notices") for part in path.parts[:-1]
    )


def git_read(root, *args):
    # Do not let a caller redirect the notice source to an unrelated checkout.
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    return subprocess.check_output(["git", "--no-replace-objects", "-C", str(root), *args], env=env)


def locked_packages(root, manifest):
    lock = manifest.with_name("Cargo.lock")
    committed = git_read(root, "show", f"HEAD:{lock.relative_to(root).as_posix()}")
    # The Windows checkout may apply Git text EOL conversion. Only
    # CRLF/LF conversion is tolerated; actual lock content must be identical.
    if lock.read_bytes().replace(b"\r\n", b"\n") != committed.replace(b"\r\n", b"\n"):
        raise ValueError("bundle lock differs from the committed source")
    return tomllib.loads(committed.decode("utf-8"))["package"]


def graph_specs(layout, target):
    if layout == "opentui":
        specs = [
            ("cli", "Cargo.toml", "rejentt", ["--no-default-features", "--features", "opentui-launcher"]),
            ("renderer", "examples/opentui-shell/Cargo.toml", "rejentt-opentui-shell", ["--features", "runtime-host"]),
        ]
    else:
        # Both compatibility executables (and Linux runner) are built together.
        specs = [("cli-tui", "Cargo.toml", "rejentt", ["--features", "tui"])]
    if "-linux-" in target:
        specs.append(("bubblewrap", "Cargo.toml", "rejentt-bwrap", []))
    if "-windows-" in target:
        specs.append(("windows-helpers", "Cargo.toml", "rejentt-windows-sandbox", []))
    return specs


def cargo_tree(root, manifest, package, flags, target):
    return subprocess.check_output([
        "cargo", "tree", "--locked", "--offline", "--color", "never",
        "--manifest-path", str(manifest), "--package", package,
        "--target", target, *flags, "--edges", "normal,build",
        "--prefix", "none", "--format", "{p}",
    ], cwd=root, text=True, encoding="utf-8")


def resolve_tree(output, root, lock):
    identities = set()
    for raw in output.splitlines():
        line = raw.strip()
        if not line:
            continue
        while line.endswith((" (*)", " (proc-macro)")):
            line = line.rsplit(" (", 1)[0]
        match = PACKAGE.fullmatch(line)
        if not match:
            raise ValueError(f"unexpected Cargo package display: {raw!r}")
        name, version, detail = match.groups()
        candidates = [p for p in lock if (p["name"], p["version"]) == (name, version)]
        if detail and Path(detail).is_absolute():
            path = Path(detail).resolve().relative_to(root)
            matches = [p for p in candidates if "source" not in p]
            source = "path:" + path.as_posix()
        elif detail:
            # Cargo abbreviates the git revision in its display; the full
            # commitment comes only from the exact lock identity.
            url, sep, short = detail.rpartition("#")
            matches = [p for p in candidates if sep and re.fullmatch(r"[a-f0-9]{7,40}", short)
                       and p.get("source", "").startswith("git+") and "#" in p["source"]
                       and (p["source"].rsplit("#", 1)[0] == f"git+{url}"
                            or ("?" not in url and p["source"].split("?", 1)[0] == f"git+{url}"))
                       and p["source"].rsplit("#", 1)[1].startswith(short)]
            source = matches[0]["source"] if len(matches) == 1 else None
        else:
            matches = [p for p in candidates if p.get("source", "").startswith("registry+")]
            source = matches[0]["source"] if len(matches) == 1 else None
        if len(matches) != 1 or not source:
            raise ValueError(f"ambiguous or unlocked Cargo package: {raw!r}")
        checksum = matches[0].get("checksum", "")
        if source.startswith("registry+") and not re.fullmatch(r"[a-f0-9]{64}", checksum):
            raise ValueError(f"missing lock checksum: {name} {version}")
        identities.add((name, version, source, checksum))
    if not identities:
        raise ValueError("empty Cargo graph")
    return identities


def declared_file(metadata):
    value = metadata.get("license-file")
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("unsupported inherited registry license-file")
    path = PurePosixPath(value.replace("\\", "/"))
    if path.is_absolute() or not path.parts or ".." in path.parts:
        raise ValueError("license-file escapes the package")
    return path.as_posix()


def supplement_inventory(root):
    # The reviewed manifest and original upstream texts are tracked source,
    # not files discovered from the user's workspace or fetched at packaging.
    records = json.loads(git_read(root, "show", "HEAD:vendor/registry-notices/manifest.json"))
    if not isinstance(records, list) or len(records) > 100:
        raise ValueError("invalid supplemental notice inventory")
    result = {}
    for record in records:
        identity = tuple(record[k] for k in ("name", "version", "source", "lock_sha256"))
        if identity in result or not re.fullmatch(r"[a-f0-9]{64}", identity[3]):
            raise ValueError("duplicate or invalid supplemental package identity")
        result[identity] = record
    return result


def apply_supplement(root, record, metadata, members, read):
    vcs = json.loads(read(".cargo_vcs_info.json")) if ".cargo_vcs_info.json" in members else None
    if record["archive_repository"] != metadata.get("repository") or record["archive_vcs"] != vcs:
        raise ValueError("supplemental published source provenance changed")
    result = {}
    witnesses = record["witnesses"]
    for witness in witnesses:
        if hashlib.sha256(read(witness["archive_path"])).hexdigest() != witness["sha256"]:
            raise ValueError("supplemental source witness mismatch")
    if record["notices"]:
        url, revision = record["upstream_repository"], record["upstream_revision"]
        if not re.fullmatch(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", url) or not re.fullmatch(r"[a-f0-9]{40}", revision):
            raise ValueError("invalid supplemental pinned upstream identity")
        git = (vcs or {}).get("git", {})
        clean = git.get("sha1") == revision and not git.get("dirty", False)
        if not clean:
            # Missing/dirty VCS metadata is not silently trusted. These
            # reviewed entries have byte-identical entire Rust source sets.
            actual_sources = {p for p, item in members.items() if item.isfile() and p.endswith(".rs")}
            if not actual_sources or {w["archive_path"] for w in witnesses} != actual_sources:
                raise ValueError("supplemental source equivalence is incomplete")
        elif metadata.get("repository") is not None and metadata["repository"].rstrip("/").lower() != url.lower():
            raise ValueError("supplemental upstream repository differs from published metadata")
        elif metadata.get("repository") is None and not witnesses:
            raise ValueError("missing supplemental repository source witness")
        for notice in record["notices"]:
            digest, path = notice["sha256"], notice["upstream_path"]
            parsed = PurePosixPath(path)
            if not re.fullmatch(r"[a-f0-9]{64}", digest) or parsed.is_absolute() or ".." in parsed.parts:
                raise ValueError("invalid supplemental notice identity")
            data = git_read(root, "show", f"HEAD:vendor/registry-notices/{digest}.txt")
            if not 0 < len(data) <= MAX_NOTICE or hashlib.sha256(data).hexdigest() != digest:
                raise ValueError("supplemental original notice content mismatch")
            result[f"upstream:{url}@{revision}/{path}"] = data
    for header in record["headers"]:
        length = header["bytes"]
        if not isinstance(length, int) or not 0 < length <= 65536:
            raise ValueError("invalid supplemental source header length")
        data = read(header["archive_path"])[:length]
        if len(data) != length or hashlib.sha256(data).hexdigest() != header["sha256"]:
            raise ValueError("supplemental source header mismatch")
        result[f"archive-header:{header['archive_path']}"] = data
    related = record.get("related_notices", [])
    if related:
        # Separate referenced/embedded upstream terms from original package
        # notices. They require a verified archive witness and do not clear
        # an unresolved original package notice.
        if not witnesses or not record.get("unresolved"):
            raise ValueError("related notice requires source witness and unresolved original notice")
        for notice in related:
            url, revision = notice["upstream_repository"], notice["upstream_revision"]
            digest, path = notice["sha256"], notice["upstream_path"]
            parsed = PurePosixPath(path)
            if (not re.fullmatch(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", url)
                    or not re.fullmatch(r"[a-f0-9]{40}", revision)
                    or not re.fullmatch(r"[a-f0-9]{64}", digest)
                    or not path or parsed.is_absolute() or ".." in parsed.parts):
                raise ValueError("invalid related upstream notice identity")
            key = f"related-upstream:{url}@{revision}/{path}"
            if key in result:
                raise ValueError("duplicate related upstream notice identity")
            data = git_read(root, "show", f"HEAD:vendor/registry-notices/{digest}.txt")
            if not 0 < len(data) <= MAX_NOTICE or hashlib.sha256(data).hexdigest() != digest:
                raise ValueError("related upstream notice content mismatch")
            result[key] = data
    return result


def registry_notices(cache, identity, root=None, supplements=None):
    name, version, _, checksum = identity
    basename = f"{name}-{version}"
    candidates = sorted(cache.glob(f"registry/cache/*/{basename}.crate"))
    for archive in candidates:
        with archive.open("rb") as source:
            size = os.fstat(source.fileno()).st_size
            if not 0 < size <= MAX_ARCHIVE or hashlib.file_digest(source, "sha256").hexdigest() != checksum:
                continue
            source.seek(0)
            with tarfile.open(fileobj=source, mode="r:gz") as package:
                members = {}
                for item in package.getmembers():
                    path = PurePosixPath(item.name)
                    if (path.is_absolute() or ".." in path.parts or not path.parts
                            or path.parts[0] != basename):
                        raise ValueError(f"noncanonical locked archive path: {basename}")
                    relative = PurePosixPath(*path.parts[1:]).as_posix()
                    if relative in members:
                        raise ValueError(f"duplicate locked archive member: {basename}")
                    members[relative] = item

                def read(relative):
                    member = members[relative]
                    if not member.isfile() or not 0 <= member.size <= MAX_NOTICE:
                        raise ValueError(f"invalid locked notice member: {basename}/{relative}")
                    return package.extractfile(member).read()

                metadata = tomllib.loads(read("Cargo.toml").decode("utf-8"))["package"]
                if (metadata["name"], metadata["version"]) != (name, version):
                    raise ValueError(f"locked package manifest identity differs: {basename}")
                explicit = declared_file(metadata)
                # Directory names like LICENSES are not notices; include all
                # recognized regular files and explicit nonstandard metadata.
                selected = {p for p, item in members.items() if not item.isdir() and
                            is_notice_path(p)}
                if explicit is not None:
                    if explicit not in members:
                        raise ValueError(f"declared license file missing: {basename}/{explicit}")
                    selected.add(explicit)
                notices = {p: read(p) for p in sorted(selected)}
                record = (supplements or {}).get(identity)
                if record is not None:
                    notices.update(apply_supplement(root, record, metadata, members, read))
                return metadata.get("license"), notices
    raise ValueError(f"no checksum-matching locked registry archive: {basename}")


def tracked_notices(root, revision, directory, *, recurse):
    records = git_read(root, "ls-tree", "-r", "-z", revision, "--", directory).split(b"\0")
    result = {}
    prefix = "" if directory == "." else directory.rstrip("/") + "/"
    for record in records:
        if not record:
            continue
        info, raw = record.split(b"\t", 1)
        mode, kind, _ = info.split()
        path = raw.decode("utf-8")
        if not path.startswith(prefix):
            raise ValueError("unexpected tracked notice path")
        relative = path[len(prefix):]
        if (not recurse and "/" in relative) or not is_notice_path(relative):
            continue
        if kind != b"blob" or mode not in (b"100644", b"100755"):
            raise ValueError(f"tracked notice is not an ordinary file: {path}")
        content = git_read(root, "show", f"{revision}:{path}")
        # A source tree may retain an empty historical NOTICE. It does not
        # establish any license coverage; include only nonempty original texts.
        if len(content) > MAX_NOTICE:
            raise ValueError(f"tracked notice exceeds limit: {path}")
        if content:
            result[relative] = content
    return result


def git_notices(cache, source):
    revision = source.rsplit("#", 1)[1]
    if not re.fullmatch(r"[a-f0-9]{40}", revision):
        raise ValueError("git dependency is not pinned to a full revision")
    # Current lock has the pinned MXC source. Use its retained Git object,
    # not an unverified worktree file or a freshly downloaded branch.
    for checkout in sorted(cache.glob("git/checkouts/*/*")):
        try:
            if git_read(checkout, "rev-parse", "--verify", "HEAD").decode().strip() != revision:
                continue
        except (OSError, subprocess.CalledProcessError):
            continue
        return tracked_notices(checkout, revision, ".", recurse=True)
    raise ValueError("pinned git dependency checkout unavailable")


def render_report(root, target, layout, packages, cache, supplements=None):
    output = bytearray(
        b"Rejentt locked Cargo dependency notices v1\n"
        b"Conservative normal+build graph; not a linker map or complete legal clearance.\n"
        b"Native/asset notices and adapted source attribution are separate.\n"
        b"No standalone notice file is not evidence of no notice obligation.\n"
        + (json.dumps({"target": target, "layout": layout}, sort_keys=True) + "\n").encode()
    )

    def add(data):
        if len(output) + len(data) > MAX_REPORT:
            raise ValueError("Rust notice report exceeds the fixed package limit")
        output.extend(data)

    for identity, graphs in sorted(packages.items()):
        name, version, source, checksum = identity
        license_expression = None
        if source.startswith("registry+"):
            license_expression, notices = registry_notices(cache, identity, root, supplements)
        elif source.startswith("git+"):
            notices = git_notices(cache, source)
        elif source.startswith("path:"):
            path = source.removeprefix("path:")
            # Product root is not every nested workspace crate. Each selected
            # path package has its own entry; existing native notices remain.
            notices = tracked_notices(root, "HEAD", path, recurse=path != ".")
        else:
            raise ValueError(f"unsupported package source: {source}")
        add(b"\nPACKAGE " + (json.dumps({
            "name": name, "version": version, "source": source, "lock_sha256": checksum or None,
            "declared_registry_license": license_expression, "graphs": sorted(graphs),
            "notice_count": len(notices),
        }, sort_keys=True) + "\n").encode())
        if not notices:
            add(b"No standalone recognized notice file collected; review source obligations.\n")
        record = (supplements or {}).get(identity)
        if record and record.get("unresolved"):
            add(b"UNRESOLVED: " + record["unresolved"].encode("utf-8") + b"\n")
        for path, data in sorted(notices.items()):
            add(("FILE " + json.dumps({"path": path, "bytes": len(data),
                 "sha256": hashlib.sha256(data).hexdigest()}, sort_keys=True) + "\n").encode())
            add(data)  # Original bytes, including line endings and copyright.
            add(b"\nEND FILE\n")
    return bytes(output)


def collect(root, layout, target, cache):
    packages = {}
    for graph, relative, package, flags in graph_specs(layout, target):
        manifest = root / relative
        lock = locked_packages(root, manifest)
        selected = resolve_tree(cargo_tree(root, manifest, package, flags, target), root, lock)
        if not any(p[0] == package and p[2].startswith("path:") for p in selected):
            raise ValueError(f"Cargo graph did not contain its requested package: {graph}")
        for identity in selected:
            packages.setdefault(identity, set()).add(graph)
    return render_report(root, target, layout, packages, cache, supplement_inventory(root))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--layout", required=True, choices=("compatibility", "opentui"))
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    cache = Path(os.environ.get("CARGO_HOME", str(Path.home() / ".cargo"))).resolve()
    try:
        host = subprocess.check_output(["rustc", "-vV"], cwd=root, text=True)
        match = re.search(r"^host: ([\w-]+)$", host, re.M)
        if not match or not any(part in match[1] for part in ("-linux-", "-apple-darwin", "-windows-")):
            raise ValueError("expected a native supported Rust bundle target")
        data = collect(root, args.layout, match[1], cache)
        with args.output.open("xb") as output:
            output.write(data)
        print(f"Rust notice inventory: {len(data)} bytes, SHA-256 {hashlib.sha256(data).hexdigest()}")
    except (OSError, ValueError, KeyError, tarfile.TarError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"cannot collect locked Rust notices: {error}\n")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Restore OpenTUI's published identities for the advisory-only Cargo check.

Do not compile or distribute this disposable CI view. The separate full Cargo
Audit examines the actual, licensed no-video dependencies before this runs.
"""
from pathlib import Path
import tomllib

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "examples/opentui-shell/Cargo.toml"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
VERSION = "0.9.19"
# The downstream validator uses this exact sha2 build dependency. The optional
# reviewed network qualification introduces the older registry version, so
# Cargo disambiguates the existing build edge by its version in that lock.
SHA2_BUILD_VERSION = "0.11.3"
SHA2_CHECKSUMS = {
    "0.11.3": "820083d430c52864bf834423fc988cbcf61685d6f9d22a765a64e3f6cfe3521c",
    "0.10.9": "a7507d819769d01a365ab707794a4084392c824f54a7a6a7862f8c3d0892b283",
}
CHECKSUMS = {
    "opentui": "7f8fdb610b5c425c1332ddf24d6b00a45298ec836697b60806db16a57b130e22",
    "opentui-sys": "b565ab1572985c135937c225450ba08de2dea70049be2853d9a0c12214bcc011",
}


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError("locked OpenTUI registry view no longer matches the reviewed inputs")
    return text.replace(old, new)


def sha2_build_edge(contents):
    packages = [package for package in tomllib.loads(contents)["package"] if package["name"] == "sha2"]
    versions = {package["version"] for package in packages}
    if (
        len(packages) != len(versions)
        or SHA2_BUILD_VERSION not in versions
        or not versions <= SHA2_CHECKSUMS.keys()
        or any(
            package.get("source") != REGISTRY
            or package.get("checksum") != SHA2_CHECKSUMS[package["version"]]
            for package in packages
        )
    ):
        raise ValueError("locked OpenTUI sha2 build edge no longer matches the reviewed inputs")
    return f"sha2 {SHA2_BUILD_VERSION}" if len(packages) > 1 else "sha2"


def restore_registry_view(cargo, contents):
    build_edge = sha2_build_edge(contents)
    cargo = replace_once(
        cargo,
        'opentui = { package = "rejentt-opentui-no-video", '
        'path = "../../vendor/opentui-no-video-0.9.19/crates/opentui", version = "=0.9.19" }',
        'opentui = "=0.9.19"',
    )
    for name, checksum in CHECKSUMS.items():
        package = f"rejentt-{name}-no-video"
        stanza = f'[[package]]\nname = "{package}"\nversion = "{VERSION}"\n'
        identity = (
            f'[[package]]\nname = "{name}"\nversion = "{VERSION}"\n'
            f'source = "{REGISTRY}"\nchecksum = "{checksum}"\n'
        )
        # The downstream no-video input validator adds one build dependency;
        # the published FFI package has no dependencies.
        if name == "opentui-sys":
            stanza += f'dependencies = [\n "{build_edge}",\n]\n'
        contents = replace_once(contents, stanza, identity)
        contents = replace_once(contents, f' "{package}",', f' "{name}",')
    return cargo, contents


def main():
    lock = MANIFEST.with_name("Cargo.lock")
    cargo, contents = restore_registry_view(
        MANIFEST.read_text(encoding="utf-8"),
        lock.read_text(encoding="utf-8"),
    )
    MANIFEST.write_text(cargo, encoding="utf-8", newline="\n")
    lock.write_text(contents, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()

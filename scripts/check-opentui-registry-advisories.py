#!/usr/bin/env python3
"""Restore OpenTUI's published identities for the advisory-only Cargo check.

Do not compile or distribute this disposable CI view. The separate full Cargo
Audit examines the actual, licensed no-video dependencies before this runs.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "examples/opentui-shell/Cargo.toml"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
VERSION = "0.9.19"
CHECKSUMS = {
    "opentui": "7f8fdb610b5c425c1332ddf24d6b00a45298ec836697b60806db16a57b130e22",
    "opentui-sys": "b565ab1572985c135937c225450ba08de2dea70049be2853d9a0c12214bcc011",
}


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError("locked OpenTUI registry view no longer matches the reviewed inputs")
    return text.replace(old, new)


def main():
    lock = MANIFEST.with_name("Cargo.lock")
    cargo = replace_once(
        MANIFEST.read_text(encoding="utf-8"),
        'opentui = { package = "rejentt-opentui-no-video", '
        'path = "../../vendor/opentui-no-video-0.9.19/crates/opentui", version = "=0.9.19" }',
        'opentui = "=0.9.19"',
    )
    contents = lock.read_text(encoding="utf-8")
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
            stanza += 'dependencies = [\n "sha2",\n]\n'
        contents = replace_once(contents, stanza, identity)
        contents = replace_once(contents, f' "{package}",', f' "{name}",')
    MANIFEST.write_text(cargo, encoding="utf-8", newline="\n")
    lock.write_text(contents, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()

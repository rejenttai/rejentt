#!/usr/bin/env bash
# Qualify an extracted candidate bundle without changing the default launcher,
# installing system packages, or invoking a provider.
set -euo pipefail

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
stage="$(mktemp -d)"
trap 'rm -rf -- "$stage"' EXIT
export CARGO_TARGET_DIR="$stage/target"
rustc --version
cargo --version
bash "$root/scripts/build-opentui-bundle.sh" "$stage/bundle" debug
mkdir "$stage/extracted"
cp "$root/LICENSE" "$stage/bundle/"
tar -czf "$stage/candidate.tar.gz" -C "$stage/bundle" .
tar -xzf "$stage/candidate.tar.gz" -C "$stage/extracted"
test -f "$stage/extracted/notices/opentui/LICENSE"
python3 "$root/scripts/smoke-opentui-entrypoint.py" "$stage/extracted/rejentt"
printf '%s\n' 'OpenTUI tests, static linkage and extracted candidate bundle PTY passed.'

#!/usr/bin/env bash
# Pair-only actual release PTY qualification using the same pinned no-video
# renderer and ordinary managed Runtime feature, never the linked fixture.
set -euo pipefail
if [[ $# != 0 || "$(uname -s)/$(uname -m)" != Linux/x86_64 ]]; then
  echo 'Managed release OpenTUI qualification requires Linux x86-64 and no arguments.' >&2
  exit 2
fi
: "${CARGO_TARGET_DIR:?managed release target required}"
: "${GITHUB_SHA:?exact source revision required}"
: "${REJENTT_BWRAP_SHA256:?release helper digest required}"
: "${REJENTT_REAL_SANDBOX:?strict native qualification required}"
[[ "$REJENTT_REAL_SANDBOX" == 1 ]]
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$root"
test "$(git --no-replace-objects rev-parse HEAD)" = "$GITHUB_SHA"
test "$(sha256sum "$CARGO_TARGET_DIR/release/rejentt-bwrap" | cut -d' ' -f1)" = "$REJENTT_BWRAP_SHA256"
# Reuse only the exact same verified release candidate target; trust neither a
# stale fixture binary nor a different helper from the ordinary bundle.
(cd "$CARGO_TARGET_DIR/release"; sha256sum --check "$CARGO_TARGET_DIR/release-images.sha256")
stage="$(mktemp -d)"
trap 'rm -rf -- "$stage"' EXIT
python3 -u scripts/qualify-opentui-no-video.py --stage-native "$stage"
export REJENTT_OPENTUI_NO_VIDEO_DIR="$stage/qualified-no-video"
manifest="$root/examples/opentui-shell/Cargo.toml"
for graph in renderer cli; do
  if [[ "$graph" == renderer ]]; then
    graph_manifest="$manifest"
    features=managed-network-runtime
  else
    graph_manifest="$root/Cargo.toml"
    features=managed-network-runtime,opentui-launcher,app-server
  fi
  packages="$(cargo +1.94.1 tree --locked --manifest-path "$graph_manifest" --no-default-features --features "$features" -e normal --prefix none --format '{p}')"
  if grep -Eq '^(ratatui(-[^ ]+)?|crossterm) v' <<<"$packages"; then
    echo "Unexpected compatibility renderer in managed $graph graph." >&2
    exit 1
  fi
done
cargo +1.94.1 build --locked --release --manifest-path "$manifest" \
  --no-default-features --features managed-network-runtime --bin rejentt-opentui-shell
cargo +1.94.1 build --locked --release --no-default-features \
  --features managed-network-runtime,opentui-launcher,app-server --bin rejentt --bin rejentt-sandbox-runner
python3 scripts/qualify-opentui-no-video.py --inspect-binary "$CARGO_TARGET_DIR/release/rejentt-opentui-shell"
printf 'Managed release OpenTUI candidate source: %s\n' "$GITHUB_SHA"
for mode in bundled system; do
  install_dir="$stage/$mode"
  mkdir -m 0700 "$install_dir"
  install -m 0755 "$CARGO_TARGET_DIR/release/rejentt" "$install_dir/rejentt"
  install -m 0755 "$CARGO_TARGET_DIR/release/rejentt-opentui-shell" "$install_dir/rejentt-tui"
  install -m 0755 "$CARGO_TARGET_DIR/release/rejentt-sandbox-runner" "$install_dir/rejentt-sandbox-runner"
  strip --strip-debug "$install_dir/rejentt" "$install_dir/rejentt-tui" "$install_dir/rejentt-sandbox-runner"
  if [[ "$mode" == bundled ]]; then
    install -m 0755 "$CARGO_TARGET_DIR/release/rejentt-bwrap" "$install_dir/rejentt-bwrap"
    test "$(sha256sum "$install_dir/rejentt-bwrap" | cut -d' ' -f1)" = "$REJENTT_BWRAP_SHA256"
  else
    test ! -e "$install_dir/rejentt-bwrap"
    test -x /usr/bin/bwrap
  fi
  (cd "$install_dir"; sha256sum -- rejentt* ) | tee "$stage/$mode-images.sha256"
  python3 -B scripts/smoke-opentui-entrypoint.py "$install_dir/rejentt" --managed-only "$mode"
  (cd "$install_dir"; sha256sum --check "$stage/$mode-images.sha256")
done

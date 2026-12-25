#!/usr/bin/env bash
# Build the ordinary CLI and native terminal companion with pinned static OpenTUI.
set -euo pipefail
if [[ $# != 2 || ( "$2" != debug && "$2" != release ) ]]; then
  echo 'Usage: build-opentui-bundle.sh NEW_OUTPUT_DIR debug|release' >&2
  exit 2
fi
case "$(uname -s)/$(uname -m)" in
  Linux/x86_64)
    platform=linux-x64
    ;;
  Darwin/arm64)
    platform=darwin-arm64
    ;;
  *)
    echo 'OpenTUI bundle inputs are pinned for Linux x86-64 and macOS ARM64.' >&2
    exit 1
    ;;
esac

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
out="$1"
profile="$2"
# Only explicit combined Linux debug qualification may exercise the controlled
# linked evaluator. Never select this feature for a distributed binary.
if [[ "${REJENTT_QUALIFY_LINKED_APPROVAL:-0}" == 1 && ( "$platform" != linux-x64 || "$profile" != debug ) ]]; then
  echo 'Linked approval qualification requires a Linux debug bundle.' >&2
  exit 2
fi
if [[ -e "$out" || -L "$out" ]]; then
  echo 'Choose a new output directory.' >&2
  exit 2
fi
stage="$(mktemp -d)"
trap 'rm -rf -- "$stage"' EXIT
python3 -u "$root/scripts/qualify-opentui-no-video.py" --stage-native "$stage"
export REJENTT_OPENTUI_NO_VIDEO_DIR="$stage/qualified-no-video"

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/target}"
CARGO_TARGET_DIR="$(mkdir -p -- "$CARGO_TARGET_DIR" && cd -- "$CARGO_TARGET_DIR" && pwd -P)"
manifest="$root/examples/opentui-shell/Cargo.toml"
cargo_profile=release
if [[ "$profile" == debug ]]; then
  cargo_profile=dev
fi
if [[ "$platform" == linux-x64 ]]; then
  cargo build --locked --manifest-path "$root/Cargo.toml" -p rejentt-bwrap --bin rejentt-bwrap --profile "$cargo_profile"
  export REJENTT_BWRAP_SHA256="$(sha256sum "$CARGO_TARGET_DIR/$profile/rejentt-bwrap" | cut -d' ' -f1)"
fi
# Do not allow the compatibility renderer to slip into either packaged executable.
for graph in renderer cli; do
  if [[ "$graph" == renderer ]]; then
    graph_manifest="$manifest"
    feature=runtime-host
  else
    graph_manifest="$root/Cargo.toml"
    feature=opentui-launcher
  fi
  packages="$(cargo tree --locked --manifest-path "$graph_manifest"     --no-default-features --features "$feature" -e normal --prefix none --format '{p}')"
  if grep -Eq '^(ratatui(-[^ ]+)?|crossterm) v' <<<"$packages"; then
    echo "Unexpected compatibility renderer in the $graph dependency graph." >&2
    exit 1
  fi
done
# macOS ships Bash 3.2, which treats an empty array as unbound under set -u.
cargo_profile=release
if [[ "$profile" == debug ]]; then
  cargo_profile=dev
  cargo test --locked --manifest-path "$manifest" --features runtime-host
  if [[ "${REJENTT_CLIPPY_OPENTUI:-0}" == 1 ]]; then
    cargo clippy --locked --manifest-path "$manifest" --all-targets --features runtime-host -- -D warnings
  fi
  if [[ "${REJENTT_QUALIFY_LINKED_APPROVAL:-0}" == 1 ]]; then
    # Reuse the same verified native stage, but isolate all linked fixture
    # artifacts from the ordinary target used to package the executable.
    REJENTT_TEST_PINNED_BWRAP="$CARGO_TARGET_DIR/debug/rejentt-bwrap" \
      CARGO_TARGET_DIR="$stage/linked-approval-target" \
      bash "$root/scripts/verify-linked-opentui-approval.sh"
  fi
fi
if [[ -z "${REJENTT_OPENTUI_LINK_EVIDENCE:-}" ]]; then
  cargo build --locked --manifest-path "$manifest" --features runtime-host --profile "$cargo_profile"
fi
# The sandbox-runner is Linux-only; other platforms use their native
# backend, not the non-Linux exit-126 compatibility stub.
if [[ "$platform" == linux-x64 ]]; then
  cargo build --locked --manifest-path "$root/Cargo.toml" \
    --no-default-features --features opentui-launcher --bin rejentt --bin rejentt-sandbox-runner --profile "$cargo_profile"
else
  cargo build --locked --manifest-path "$root/Cargo.toml" \
    --no-default-features --features opentui-launcher --bin rejentt --profile "$cargo_profile"
fi
if [[ "$profile" == debug ]]; then
  REJENTT_TEST_PAIRED_CLI="$CARGO_TARGET_DIR/debug/rejentt" \
    cargo test --locked --manifest-path "$manifest" --features runtime-host --test checkpoint -- --ignored
fi
if [[ -n "${REJENTT_OPENTUI_LINK_EVIDENCE:-}" ]]; then
  map="$stage/renderer.map"
  archive=libopentui.a
  if [[ "$platform" == linux-x64 ]]; then
    # The existing attribution parser requires the GNU ld retained ranges.
    # Rust 1.94 can default to LLD, whose map has a different layout. Link
    # the exact packaged renderer with BFD, not a separate evidence binary.
    cargo rustc --locked --manifest-path "$manifest" --features runtime-host --profile "$cargo_profile" \
      --bin rejentt-opentui-shell -- -C linker-features=-lld -C link-arg=-fuse-ld=bfd -C "link-arg=-Wl,-Map,$map"
  else
    cargo rustc --locked --manifest-path "$manifest" --features runtime-host --profile "$cargo_profile" \
      --bin rejentt-opentui-shell -- -C "link-arg=-Wl,-map,$map"
  fi
fi
python3 "$root/scripts/qualify-opentui-no-video.py" \
  --inspect-binary "$CARGO_TARGET_DIR/$profile/rejentt-opentui-shell"
mkdir -- "$out"
mkdir -p "$out/notices/opentui"
cp "$CARGO_TARGET_DIR/$profile/rejentt-opentui-shell" "$out/rejentt-tui"
cp "$CARGO_TARGET_DIR/$profile/rejentt" "$out/"
if [[ "$platform" == linux-x64 ]]; then
  cp "$CARGO_TARGET_DIR/$profile/rejentt-sandbox-runner" "$CARGO_TARGET_DIR/$profile/rejentt-bwrap" "$out/"
fi
cp "$REJENTT_OPENTUI_NO_VIDEO_DIR"/notices/* "$out/notices/opentui/"
if [[ "$platform" == darwin-arm64 ]]; then
  for binary in rejentt rejentt-tui; do
    strip -S "$out/$binary"
    # Apple silicon requires the signature to cover the stripped executable.
    codesign --force --sign - "$out/$binary"
    codesign --verify "$out/$binary"
  done
else
  strip --strip-debug "$out/rejentt" "$out/rejentt-tui" "$out/rejentt-sandbox-runner"
fi
if [[ -n "${REJENTT_OPENTUI_LINK_EVIDENCE:-}" ]]; then
  map_inspector_flags=()
  if [[ "$platform" == darwin-arm64 ]]; then
    map_inspector_flags+=(--experimental-darwin-witnesses)
  fi
  ( set -o noclobber
    python3 "$root/scripts/opentui_elf_link_evidence.py" "${map_inspector_flags[@]}" --link-map "$map" \
      --archive "$REJENTT_OPENTUI_NO_VIDEO_DIR/$archive" --link-cwd "$root/examples/opentui-shell" \
      --binary "$CARGO_TARGET_DIR/$profile/rejentt-opentui-shell" --packaged-binary "$out/rejentt-tui" \
      > "$REJENTT_OPENTUI_LINK_EVIDENCE" )
fi

#!/usr/bin/env bash
# Strict release-profile opt-in native qualification. These staged binaries
# are not distribution/default builds and no fixture-only host grant is linked.
set -euo pipefail
if [[ $# != 1 || "$(uname -s)" != Linux ]]; then
  echo 'Usage on Linux: verify-installed-managed-runtime.sh PINNED_RELEASE_BWRAP' >&2
  exit 2
fi
: "${CARGO_TARGET_DIR:?separate managed release target required}"
: "${GITHUB_SHA:?exact source revision required}"
: "${REJENTT_BWRAP_SHA256:?release helper digest required}"
: "${REJENTT_REAL_SANDBOX:?strict native qualification required}"
[[ "$REJENTT_REAL_SANDBOX" == 1 ]]
[[ "$CARGO_TARGET_DIR" == /* && ! -e "$CARGO_TARGET_DIR" && ! -L "$CARGO_TARGET_DIR" ]]
[[ "$REJENTT_BWRAP_SHA256" =~ ^[a-f0-9]{64}$ ]]
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$root"
test "$(git --no-replace-objects rev-parse HEAD)" = "$GITHUB_SHA"
test "$(sha256sum "$1" | cut -d' ' -f1)" = "$REJENTT_BWRAP_SHA256"
test -x /usr/bin/bwrap
system_bwrap="$(readlink -f /usr/bin/bwrap)"
test -x "$system_bwrap"
# The fixture host PATH and fixed lookup include both system directories.
# Reject distinct candidates rather than attributing an unknown selection.
if [[ -e /bin/bwrap || -L /bin/bwrap ]]; then
  test "$(readlink -f /bin/bwrap)" = "$system_bwrap"
fi
"$system_bwrap" --version
sha256sum "$system_bwrap"
rustc +1.94.1 -Vv
printf 'Managed release candidate source: %s\n' "$GITHUB_SHA"
mkdir -p "$CARGO_TARGET_DIR/release"
install -m 0755 "$1" "$CARGO_TARGET_DIR/release/rejentt-bwrap"
features=(--no-default-features --features managed-network-runtime,app-server)
cargo +1.94.1 build --release --locked "${features[@]}" \
  --bin rejentt --bin rejentt-app-server --bin rejentt-sandbox-runner
# Capture before running tests; Cargo must not silently substitute other images.
(
  cd "$CARGO_TARGET_DIR/release"
  sha256sum rejentt rejentt-app-server rejentt-sandbox-runner rejentt-bwrap
) | tee "$CARGO_TARGET_DIR/release-images.sha256"
verify_images() {
  (cd "$CARGO_TARGET_DIR/release"; sha256sum --check "$CARGO_TARGET_DIR/release-images.sha256")
}

unset REJENTT_TEST_MANAGED_BWRAP_MODE
bash scripts/verify-native-test.sh cargo +1.94.1 test --release --locked "${features[@]}" \
  --test full_access_cli -- ordinary_managed_cli_missing_installed_runner_never_falls_back --exact --nocapture
verify_images
for mode in bundled system; do
  printf 'Managed release candidate helper: %s\n' "$mode"
  export REJENTT_TEST_MANAGED_BWRAP_MODE="$mode"
  bash scripts/verify-native-test.sh cargo +1.94.1 test --release --locked "${features[@]}" \
    --test full_access_cli -- ordinary_managed_cli_installed_runner_enforces_owner_policy --ignored --exact --nocapture
  verify_images
  bash scripts/verify-native-test.sh cargo +1.94.1 test --release --locked "${features[@]}" \
    --test app_server -- ordinary_managed_app_server_retains_native_owner_denial_across_turns --ignored --exact --nocapture
  verify_images
done
printf '%s\n' 'Release-profile managed candidate native CLI and App Server passed forced bundled and system-only paths.'

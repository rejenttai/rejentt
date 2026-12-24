#!/usr/bin/env bash
# Test-only matched native Seatbelt reference. Never alters host network/policy.
set -euo pipefail
[[ "${RUNNER_OS:?}" == macOS ]]
[[ "${CODEX_REFERENCE_COMMIT:?}" == 68d847b07bcc38a7ca8cbf623f74bb0abefcf962 ]]
product=$(pwd -P)
reference="$RUNNER_TEMP/codex-native-reference"
patch_relative=tests/fixtures/codex_reference/macos-managed-same-port.patch
source_relative=codex-rs/sandboxing/src/seatbelt_network_tests.rs
patch="$product/$patch_relative"
test "$(git hash-object --no-filters "$patch")" = "$(git rev-parse "HEAD:$patch_relative")"
# Reuse the exact reference checkout and target for later ordinary reference
# build, but leave it pristine even if this observational test fails.
if [[ ! -d "$reference/.git" ]]; then
    git init "$reference"
    git -C "$reference" fetch --no-tags --depth=1 https://github.com/openai/codex.git "$CODEX_REFERENCE_COMMIT"
    git -C "$reference" checkout --detach FETCH_HEAD
fi
test "$(git -C "$reference" rev-parse HEAD)" = "$CODEX_REFERENCE_COMMIT"
test -z "$(git -C "$reference" status --porcelain --untracked-files=all)"
test "$(git -C "$reference" rev-parse "HEAD:$source_relative")" = 00974402a9562dbcab68938f364fd7bb663c480a
test "$(git -C "$reference" hash-object --no-filters "$reference/$source_relative")" = 00974402a9562dbcab68938f364fd7bb663c480a
cleanup() {
    local result=$?
    trap - EXIT
    if ! git -C "$reference" restore --source=HEAD -- "$source_relative" ||
        [[ -n "$(git -C "$reference" status --porcelain --untracked-files=all)" ]]; then
        printf '%s\n' 'Pinned reference checkout cleanup failed' >&2
        exit 1
    fi
    exit "$result"
}
git -C "$reference" apply --check "$patch"
trap cleanup EXIT
git -C "$reference" apply "$patch"
test "$(git -C "$reference" status --porcelain --untracked-files=all)" = " M $source_relative"
printf 'Pinned Codex commit %s, original test blob %s, test-only overlay SHA-256 %s\n' "$CODEX_REFERENCE_COMMIT" 00974402a9562dbcab68938f364fd7bb663c480a "$(shasum -a 256 "$patch" | cut -d ' ' -f1)" | tee -a "$GITHUB_STEP_SUMMARY"
artifacts="$RUNNER_TEMP/codex-macos-managed-reference-artifacts.jsonl"
(
    cd "$reference/codex-rs"
    CARGO_TARGET_DIR="$RUNNER_TEMP/codex-native-target" cargo test --locked -p codex-sandboxing --lib --no-run --message-format=json > "$artifacts"
)
REJENTT_CODEX_MAC_REFERENCE_TEST_BINARY=$(python3 - "$artifacts" <<'PY'
import json
import sys
from pathlib import Path
items = set()
for line in Path(sys.argv[1]).read_text().splitlines():
    item = json.loads(line)
    if (item.get('reason') == 'compiler-artifact'
            and item.get('target', {}).get('name') == 'codex_sandboxing'
            and item.get('profile', {}).get('test') and item.get('executable')):
        items.add(item['executable'])
if len(items) != 1:
    raise SystemExit(f'expected one exact reference test executable, got {len(items)}')
print(items.pop())
PY
)
test -x "$REJENTT_CODEX_MAC_REFERENCE_TEST_BINARY"
export REJENTT_CODEX_MAC_REFERENCE_TEST_BINARY
export CARGO_TARGET_DIR="$RUNNER_TEMP/macos-managed-route-target"
bash scripts/verify-native-test.sh cargo test --locked --features explicit-proxy-host-fixture --test native_macos_managed_proxy_fixture -- macos_reference_listener_effect_matches_outcome --exact
bash scripts/verify-native-test.sh cargo test --locked --features explicit-proxy-host-fixture --test native_macos_managed_proxy_fixture -- native_macos_pinned_reference_same_port_tcp --exact --ignored --nocapture

#!/usr/bin/env bash
# Controlled linked Core-to-native-renderer qualification only. No native
# process, network dial or production capability is exercised or installed.
set -euo pipefail
if [[ $# != 0 || "$(uname -s)/$(uname -m)" != Linux/x86_64 ]]; then
  echo 'Linked approval qualification requires Linux x86-64 and no arguments.' >&2
  exit 2
fi
: "${REJENTT_OPENTUI_NO_VIDEO_DIR:?verified OpenTUI stage required}"
: "${CARGO_TARGET_DIR:?isolated qualification target required}"
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
manifest="$root/examples/opentui-shell/Cargo.toml"
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
cargo +1.94.1 test --locked --manifest-path "$manifest" --features linked-approval-fixture -- --test-threads=1
# Full suite success alone does not establish that the opt-in tests ran.
# Demand exact linked Core-origin native UI and bounded relay cases without skips.
for test_name in \
  linked_core_request_uses_complete_native_dialog_and_exact_one_shot \
  linked_core_owner_relay_full_disconnect_and_cancel_all_deny \
  linked_core_request_is_denied_by_stale_scope_or_terminal_disconnection; do
  bash "$root/scripts/verify-native-test.sh" \
    cargo +1.94.1 test --locked --manifest-path "$manifest" \
    --features linked-approval-fixture --bin rejentt-opentui-shell \
    "runtime_chat::tests::linked_network_presentation::$test_name" -- --exact
done

#!/usr/bin/env bash
# Verify that explicit external-sandbox execution inherits a caller-owned Linux
# filesystem boundary. The outer Bubblewrap process is the enforcement authority.
set -euo pipefail

if [[ "$(uname -s)" != Linux ]]; then
  printf '%s\n' 'A Linux host is required for this boundary check.' >&2
  exit 1
fi

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
artifacts="$(mktemp)"
outside_path=""
outside_marker_created=0
cleanup() {
  rm -f -- "$artifacts"
  if [[ "$outside_marker_created" == 1 ]]; then
    rm -f -- "$outside_path"
  fi
}
trap cleanup EXIT

cd "$root"
if [[ -n "${REJENTT_EXTERNAL_SANDBOX_BWRAP:-}" ]]; then
  bwrap_path="$REJENTT_EXTERNAL_SANDBOX_BWRAP"
  if [[ "$bwrap_path" != /* ]]; then
    bwrap_path="$root/$bwrap_path"
  fi
  if [[ ! -x "$bwrap_path" ]]; then
    printf 'Configured Bubblewrap helper is not executable: %s\n' "$bwrap_path" >&2
    exit 1
  fi
else
  bwrap_path="$root/target/debug/rejentt-bwrap"
  if [[ ! -x "$bwrap_path" ]]; then
    if command -v bwrap >/dev/null 2>&1; then
      bwrap_path="$(command -v bwrap)"
    else
      cargo build --locked -p rejentt-bwrap --bin rejentt-bwrap
    fi
  fi
fi

cargo test --locked --lib external_sandbox_payload_inherits_callers_outer_filesystem_boundary \
  --no-run --message-format=json >"$artifacts"
test_binary="$(python3 - "$artifacts" <<'PYTHON'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as artifacts:
    for line in artifacts:
        artifact = json.loads(line)
        target = artifact.get("target", {})
        executable = artifact.get("executable")
        if (
            artifact.get("reason") == "compiler-artifact"
            and target.get("name") == "rejentt"
            and "lib" in target.get("kind", [])
            and target.get("test") is True
            and executable
        ):
            print(executable)
            break
    else:
        raise SystemExit("Cargo did not produce the Rejentt library test executable")
PYTHON
)"

outside_path="$HOME/.rejentt-external-sandbox-outside-${GITHUB_RUN_ID:-local-$$}"
if [[ -e "$outside_path" ]]; then
  printf '%s\n' 'Refusing to overwrite an existing external-sandbox probe path.' >&2
  exit 1
fi
# Confirm the native runner user can write here before Bubblewrap makes its root read-only.
touch "$outside_path"
outside_marker_created=1
rm -- "$outside_path"
outside_marker_created=0

"$bwrap_path" \
  --ro-bind / / \
  --tmpfs /tmp \
  --proc /proc \
  --dev /dev \
  --setenv TMPDIR /tmp \
  --setenv REJENTT_EXTERNAL_SANDBOX_OUTSIDE_PATH "$outside_path" \
  -- "$test_binary" \
  --ignored \
  --exact tools::process::host::tests::external_sandbox_payload_inherits_callers_outer_filesystem_boundary \
  --nocapture

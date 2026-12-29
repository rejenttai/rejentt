#!/usr/bin/env bash
set -euo pipefail

if [[ "$#" -eq 0 ]]; then
  echo "usage: verify-native-test.sh COMMAND [ARG ...]" >&2
  exit 2
fi

set +e
test_output="$("$@" 2>&1)"
test_status=$?
set -e

printf '%s\n' "$test_output"
if [[ "$test_status" -ne 0 ]]; then
  exit "$test_status"
fi
# libtest can report a successful test when an opt-in fixture returns early.
# The fixture gates identify that condition with SKIP (often on the same
# line as libtest's test name under --nocapture). It is not evidence.
if grep -Eq '(^|[[:space:]])SKIP [^:]+:' <<< "$test_output"; then
  echo "::error::native test fixture reported a skip" >&2
  exit 1
fi
if ! grep -Eq '^test result: ok\. 1 passed; 0 failed; 0 ignored;' <<< "$test_output"; then
  echo "::error::native test command did not run exactly one test successfully" >&2
  exit 1
fi

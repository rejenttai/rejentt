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
if ! grep -Eq '^test result: ok\. 1 passed; 0 failed; 0 ignored;' <<< "$test_output"; then
  echo "::error::native test command did not run exactly one test successfully" >&2
  exit 1
fi

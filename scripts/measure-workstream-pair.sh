#!/usr/bin/env bash
# Compare qualified native bundles on one host with a bounded alternating run.
set -euo pipefail
if [[ $# != 4 ]]; then
  echo 'Usage: measure-workstream-pair.sh BASE_TUI CANDIDATE_TUI BASE_SHA CANDIDATE_SHA' >&2
  exit 2
fi
base="$1"
candidate="$2"
base_sha="$3"
candidate_sha="$4"
if [[ ! -x "$base" || ! -x "$candidate" || ! "$base_sha" =~ ^[0-9a-f]{40}$ || ! "$candidate_sha" =~ ^[0-9a-f]{40}$ || "$base_sha" == "$candidate_sha" ]]; then
  echo 'Expected two distinct revisions and executable qualified bundles.' >&2
  exit 2
fi
root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
printf 'workstream_pair base=%s candidate=%s rust=%s platform=%s\n' "$base_sha" "$candidate_sha" "$(rustc -V)" "$(uname -sm)"
failures=0
for trial in 1 2 3; do
  order=(base candidate)
  if [[ "$trial" == 2 ]]; then order=(candidate base); fi
  for lane in "${order[@]}"; do
    if [[ "$lane" == base ]]; then binary="$base"; sha="$base_sha"; else binary="$candidate"; sha="$candidate_sha"; fi
    status=0
    result="$(python3 -B "$root/measure-workstream-frames.py" "$binary" --seconds 30 --hz 30)" || status=$?
    if ! LABEL="$lane" TRIAL="$trial" REVISION="$sha" RESULT="$result" PROBE_EXIT="$status" python3 -B - <<'PYTHON'
import json
import math
import os

probe_exit = int(os.environ["PROBE_EXIT"])

def finite_float(token):
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("nonfinite JSON metric")
    return value

try:
    result = json.loads(os.environ["RESULT"], parse_float=finite_float,
                        parse_constant=finite_float)
    if not isinstance(result, dict):
        result = None
except (ValueError, TypeError):
    result = None

required = ("submitted_frames", "submitted_fps", "active_tree_cpu_ms",
            "idle_tree_cpu_ms", "sampled_peak_tree_rss_kib", "idle_tree_rss_kib")

def valid_metric(value):
    return (type(value) is int and value >= 0
            or type(value) is float and math.isfinite(value) and value >= 0)

qualified = (
    probe_exit == 0 and result is not None
    and result.get("settled") is True and result.get("live_progress_verified") is True
    and all(valid_metric(result.get(k)) for k in required)
    and type(result["submitted_frames"]) is int and result["submitted_frames"] > 0
    and result["submitted_fps"] > 0
)
print(json.dumps({"workstream_pair_lane": os.environ["LABEL"],
                  "trial": int(os.environ["TRIAL"]),
                  "revision": os.environ["REVISION"], "probe_exit_status": probe_exit,
                  "qualified": qualified, "measurement": result}))
if not qualified:
    raise SystemExit("native frame/resource measurements unavailable; trial NOT QUALIFIED")
PYTHON
    then
      failures=$((failures + 1))
    fi
  done
done
if (( failures > 0 )); then
  echo "workstream pair NOT QUALIFIED: $failures of 6 trials failed" >&2
  exit 1
fi

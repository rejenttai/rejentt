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
for trial in 1 2 3; do
  order=(base candidate)
  if [[ "$trial" == 2 ]]; then order=(candidate base); fi
  for lane in "${order[@]}"; do
    if [[ "$lane" == base ]]; then binary="$base"; sha="$base_sha"; else binary="$candidate"; sha="$candidate_sha"; fi
    result="$(python3 -B "$root/measure-workstream-frames.py" "$binary" --seconds 30 --hz 30)"
    LABEL="$lane" TRIAL="$trial" REVISION="$sha" RESULT="$result" python3 -B - <<'PYTHON'
import json
import os
result = json.loads(os.environ["RESULT"])
required = ("submitted_frames", "submitted_fps", "active_tree_cpu_ms",
            "idle_tree_cpu_ms", "sampled_peak_tree_rss_kib", "idle_tree_rss_kib")
print(json.dumps({"workstream_pair_lane": os.environ["LABEL"],
                  "trial": int(os.environ["TRIAL"]),
                  "revision": os.environ["REVISION"], "measurement": result}))
if not result.get("settled") or not result.get("live_progress_verified") or any(result.get(k) is None for k in required) or not result["submitted_frames"]:
    raise SystemExit("native frame/resource measurements unavailable; pair NOT QUALIFIED")
PYTHON
  done
done

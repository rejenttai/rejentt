# Qualifying sustained native agent presentation

To exercise the installed terminal UI, place the matching native companion next
to the CLI and run on a Unix PTY-capable host:

```sh
python3 scripts/qualify-realtime-workstream.py /path/to/rejentt
```

This local test requires port 11434 to be free. It binds a disposable loopback
Ollama protocol fixture **before** launching Rejentt, never connects to an
existing model, inherits no credentials, and uses a new workspace, home and
config for each case. It does not contact a production inference provider.
The supported `complete_task` result is delivered through the regular host,
provider and native presentation paths; terminal restoration and exit must
also succeed.

The long case verifies a different final result on each of 40 submitted turns
without restarting. The large case returns a single result over 18 KiB and checks
its unique tail reaches the terminal. A provider request alone is not a pass.
The stream case opts in to Ollama NDJSON and withholds its terminal record
until the public, typed answer is visible in the PTY. It resizes before
releasing that record and then requires the real host completion marker;
rendering an already-settled result does not pass. Select `--case long`,
`--case large` or `--case stream` to isolate one case. The fixture's own bounded
workload settings are not product capacity promises.

Capture its JSON alongside the actual Git SHA, build profile, terminal size
and host. Compare equivalent builds on the same host. Timings include local
provider transport. Linux RSS is sampled at completed-turn boundaries; CPU
is the difference in live app-tree process ticks, excluding the PTY driver
and the local provider. A missing measurement is null, not zero. These checks
do not establish sustained-stream frame rate, Windows ConPTY behavior,
remote-model speed, or correctness of arbitrary concurrent tools. Keep the
existing render/golden, protocol-stream, native PTY, recovery and platform
checks in the qualification set.


The default also verifies a read-only live event pipe beyond the finite
capture import limits. The native terminal pins an earlier page while a
producer sends 1,153 ordered records, including a final outcome. The status
must settle without replacing that page. End must reveal the latest reply
tail and the rolling-window notice. No provider is contacted by this case;
run it separately with `--case follow`.

## Native submission cadence (Unix PTY)

Run the paced benchmark on the installed companion next to the CLI. For
example, compare identical builds of the base and candidate on the same host:

```sh
python3 scripts/measure-workstream-frames.py /path/to/rejentt-tui --seconds 60 --hz 30
```

This drives the read-only native viewer through the production event parser,
using a private pipe of public synthetic events. It times the first visible
heading, a two-second idle window, and a paced stream through verified final
settlement and restoration of the terminal. The probe emulates a terminal
that supports synchronized output, and counts completed DEC 2026 submission
pairs (not bytes, input events, timer ticks, or PTY reads). One read can
contain more than one frame or only part of one. Unsupported or malformed
framing leaves the frame fields null. A synchronized settlement frame alone
does not qualify: the probe reconstructs visible ASCII cells, including
cursor-positioned updates, and requires fresh numbered public updates during
both halves of the active interval before submitting the outcome. A stale
repaint, terminal metadata, or post-outcome output cannot satisfy those
checks. Reported intervals are observed at the
PTY reader; scheduler delay and batched reads affect them. The foreground
may coalesce updates. This does not measure monitor refresh, dropped physical
frames, provider speed, or the latency of an individual model token. Process
tree CPU/RSS measurements use Linux /proc when available, exclude the driver
and sample active RSS once per second. Run several trials with equivalent
load, terminal dimensions, toolchain/build flags and sample count. No secrets
or model network traffic are required. Run the other cases above for actual
owner-session lifecycle and full interactive coverage.


### Opt-in paired Linux release qualification

For a same-host release-profile comparison, manually dispatch **Verify** with
`full_platforms=true` and `measure_workstream_performance=true`. The optional
Linux step compares with the audited Product baseline
`570693fdd7e887f69aed9c5f02af93ae21890bfd` (not a caller-supplied revision).
It verifies that the baseline is an ancestor within a bounded public history
fetch, builds its qualified release bundle separately from the candidate, and runs three
alternating 30-second trials per binary with the identical candidate harness
and measured 30 Hz event schedule. It records both revisions, compiler,
platform, native frame cadence, latency and resource samples. Unavailable
frame/resource measurements fail this optional qualification instead of
becoming a performance pass. A failed trial does not abort the remaining
trials: each observation records its lane, revision, trial, probe exit status,
qualification decision, and returned measurement (null if no valid result).
The overall comparison fails after all six trials if any trial is unqualified.
A baseline that cannot demonstrate sustained live updates is a documented
behavioral limitation, not a valid performance comparison with the candidate. Do not interpret higher submission count alone
as lower latency or power consumption, and do not compare these public event
feed trials directly to a remote-provider inference workload. Ordinary PR
checks and main pushes do not run the optional baseline build or trials.

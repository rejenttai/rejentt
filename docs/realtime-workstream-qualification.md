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

The first case verifies a different final result on each of 40 submitted turns
without restarting. The second returns a single result over 18 KiB and checks
its unique tail reaches the terminal. A provider request alone is not a pass.
`--case long` or `--case large` isolates either case. The fixture's own bounded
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

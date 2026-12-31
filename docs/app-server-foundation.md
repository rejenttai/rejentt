# Local App Server owner session

The optional Rust binary now supports an explicitly launched, persistent local
owner session over inherited stdin/stdout. It has no listener, server daemon,
new executor or shell of its own. It passes turns to the same retained
`ChatSession`, Core, Runtime, Brain, Harness and Tools as the native frontend.

## Launch and trust boundary

```sh
cargo build --locked --no-default-features --features app-server --bin rejentt-app-server
target/debug/rejentt-app-server --stdio --workspace /absolute/workspace \
  --provider ollama --model <installed-model> --permission read
```

The process launcher is the trusted local host. It captures the workspace,
selects the existing built-in or configured bound provider/model route, and
sets the permission **before** accepting wire requests. These arguments are
not a remote authentication mechanism. Keep the two inherited pipes private
to the authorized client; do not proxy them across an unauthenticated
socket. Initialization and capabilities never establish identity or grant
permission. Wire clients cannot change workspace, model, endpoint, keys,
sandbox, network policy, or approval policy.

The default `read` mode stays read-only; `ask` and `auto` use the existing
host-selected Build approval and native workspace sandbox policies and
require negotiated approval delivery. `full` is an explicit launcher
selection of **danger-full-access**: unrestricted host-user filesystem and
network privileges, without the native isolation boundary. Select this only
after the user has chosen Full Access. The launcher creates a fresh existing
exact-turn proof bound to workspace, route, goal and permission; wire fields
cannot create or restore a grant. The Runtime still validates it before
admission. No additional interactive prompt is inserted in Full mode.
Full Access cleanup confirms only the existing process-group boundary,
not arbitrary escaped descendants.

The stdio owner path has a single attached writer-locked thread and one
active turn per server. Other trusted local clients can use separate server
processes; existing session locks and workspace lifetime controls remain
authoritative across them. Ordinary operations do not need a network
listener. The host's saved chat storage supplies durable identity and existing
checkpoint recovery, not retained process ownership. Existing unconfirmed
cleanup prevents unsafe re-admission.

## JSON-RPC 2.0 transport (session protocol v1)

One UTF-8 JSON object per LF-delimited frame; inbound limit 65,536 bytes.
A bounded reader, controller/worker mailbox and sole writer allow approval
and interrupt requests while a model or tool runs. JSON-RPC request IDs are
integer or bounded string, returned exactly in responses. A request requires
an ID; this local protocol does not accept client batches or fire-and-forget
mutation notifications. Unknown fields or duplicate authority fields fail
validation. Stdout is reserved for protocol frames.

The first request must be `initialize`:

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"version":1,"required_capabilities":["rejentt.session-rpc.v1"],"optional_capabilities":["rejentt.live-events.v1","rejentt.approval.v1","rejentt.task-history.v1"]}}
```

The reply advertises only mutually selected delivery capabilities. Unknown
required capabilities and unsupported version fail; unknown optional
capabilities are ignored. Initialize once per connection. The local session
methods require `rejentt.session-rpc.v1`; its optional capabilities do not
grant execution.

| Method | Params | Result |
|---|---|---|
| `thread/start` | empty object | New durable thread ID and attachment epoch |
| `thread/list` | `limit` (1–64) | Recent validated saved IDs/titles in the captured workspace |
| `thread/resume` | `thread_id` | Reopen saved thread in the captured workspace; new attachment epoch on a newly attached thread |
| `thread/read` | `thread_id`, optional `after` | Idle thread checkpoint page by task creation order; bounded user goal and canonical final answer, latest turn identity/state, no raw tool output |
| `thread/history` | `thread_id`, `task_id`, `limit` (1–32), optional opaque `cursor` | Existing metadata-only TaskSession history projection, acknowledged lifecycle/activity positions and `has_more`; requires history capability |
| `turn/start` | `thread_id`, `text` | Invocation UUID for one accepted worker; actual task/turn admission follows the shared event contract |
| `turn/interrupt` | `thread_id`, `invocation_id` | Cancellation requested, not cancellation confirmed |
| `approval/response` | `thread_id`, `invocation_id`, `approval_id`, `approve` | One matching pending action decision; no persistent grant |
| `event/read` | `thread_id`, `epoch`, `after`, `limit` (1–64) | Bounded transient presentation replay; requires live-events capability |
| `thread/close` | `thread_id` | Idle attachment closed; checkpoint remains resumable |

`event` notifications carry `thread_id`, `epoch`, a monotonic attachment
`sequence`, `invocation_id` and the existing typed `StreamEnvelope`. Only
an opted-in owner presentation connection receives these. The event
sequence inside the envelope is the existing invocation-local sequence, not
the attachment replay sequence or TaskSession history positions. Tool
progress, bounded authorized output/excerpts, public provider reasoning
summaries and provisional answers are that shared contract; unsupported
provider capabilities are not synthesized. Final replies use the actual
Runtime result, not assistant-generated tool status.

`approval/request` identifies one exact action by thread, invocation, task,
turn and approval UUID. Complete escaped intent is presented only to the
negotiated owner approval channel; oversized intent is declined rather than
asking for approval of a clipped action. The Runtime independently owns
policy enforcement and the one-use grant. A missing, stale, mismatched,
duplicate or timed-out response does not authorize. Cancelling or dropping
the connection denies the outstanding prompt.

`turn/settled` identifies the actual invocation and contains its result
or categorical host fault, whether a task was bound/admitted, whether the
checkpoint was saved, its event-delivery status, the existing terminal
outcome envelope (when observed) and canonical final message (when
available). A successful RPC acceptance is never evidence of a successful
tool effect or completed turn.

## Retention, disconnect and reattachment

Transient replay retains at most 512 records and 1 MiB per open attachment;
a page is limited to 64 records and 128 KiB. Reads start after the
acknowledged attachment sequence, not after a provider call ID. A sequence
older than the retained range, wrong epoch or expired opaque history cursor
returns an explicit error rather than silently skipping. The history
projection is the existing independent bounded persisted metadata history;
its cursor handles are local to the attachment and capped at 64, not
authorization tokens.

On EOF/write failure/backpressure, admission closes, outstanding approval is
declined, active Runtime work is cancelled and the worker is drained before
exit. A stalled peer cannot force unbounded queue growth. A failed or
unknown terminal result is not a cleanup confirmation; existing recovery
holds and checkpoint recovery apply. Reconnecting means a new local owner
process reopens the saved thread by stable ID after verified cleanup/lock
release. It starts a new transient epoch, never replays old tool effects and
never restores permission grants or sensitive transient output from a saved
checkpoint. Thread reads/history require an idle attached writer, so they
cannot race live mutation. One live worker may stream interleaved underlying
tool/approval/progress events through the correlated envelope.

No remote/WebSocket server is provided. A durable reconnectable multi-client
service needs an authenticated local socket or separately authenticated
transport, host-issued actor binding/revocation, per-connection capability
and output scope, and a connection-independent supervised runtime lifetime.
Do not simply expose these owner pipes over HTTP or WebSocket. Background
process ownership across a disconnected App Server is not enabled: the
existing background API requires explicit lifetime/close controls and
per-process cleanup evidence. A follow-up can expose those shared controls
after actual native background and shutdown qualification; no duplicate
runtime or permissive fallback is needed.

Reference, not copied protocol: [Codex App Server transport at pinned
revision](https://github.com/openai/codex/blob/68d847b07bcc38a7ca8cbf623f74bb0abefcf962/codex-rs/app-server-transport/src/transport/stdio.rs),
[message processing](https://github.com/openai/codex/blob/68d847b07bcc38a7ca8cbf623f74bb0abefcf962/codex-rs/app-server/src/message_processor.rs),
and [typed client](https://github.com/openai/codex/blob/68d847b07bcc38a7ca8cbf623f74bb0abefcf962/codex-rs/app-server-client/src/lib.rs).
The transport pattern of scoped correlation, bounded messaging, independent
read/write workers and connection cancellation informs this implementation.
It is Rejentt's versioned JSON-RPC contract, not wire-compatible Codex or a
claim of complete native provider/platform interoperability.

## Legacy initialization probe


Without arguments, Rejentt's App Server remains an explicitly built Rust child probe, not a
service, a required CLI dependency, or an execution engine. This probe performs
one initialization exchange and exits. It is not included in the CLI/TUI
packages and has no network listener, task access, provider access, or mutation
commands.

## Contract and transport

- The client writes one UTF-8 JSON object followed by LF on stdin. The payload
  bound is 4,096 bytes before LF. The server reads at most one extra byte to
  distinguish a valid boundary frame from overflow.
- The required request fields are a numeric `request_id`, a protocol
  `version`, and `method: "initialize"`. The two capability arrays are
  optional. The server returns a response on stdout and exits; EOF before any
  frame sends no response. Stdout is reserved for protocol data.
- Initialization reuses the neutral in-process frontend version. It grants no
  authority, and the result has an empty capability list because this transport
  does not implement any task operation yet. Required capabilities are rejected;
  optional capabilities do not enable anything.
- Errors are fixed codes. The server correlates valid envelopes by numeric
  request ID; malformed, oversize, and truncated frames have a null request ID.
  It neither echoes input nor attempts to recover the stream after an error.
- JSON lines keep the initial local exchange small and directly inspectable
  without an HTTP stack. This is a provisional handshake format, not a
  multi-client, stable public API. Task snapshots and metadata history are later
  work and must reuse the existing host-authorized projections.

## Run and verify

```sh
printf '%s\n' '{"request_id":1,"version":1,"method":"initialize"}' |
  cargo run --locked --no-default-features --features app-server --bin rejentt-app-server
cargo test --locked --no-default-features --features app-server --bin rejentt-app-server --test app_server
```

Direct CLI and TUI builds remain independently usable. No JavaScript runtime or
GUI is needed for the probe. The feature is opt-in and adds no dependencies.

## Separate read-only process fixture

`cargo test --locked --no-default-features --features app-server --test app_server_snapshot_fixture`
runs a non-installed child with its own synthetic TaskSession over the same
bounded frame transport. The host, not the request, binds a single task.
The fixture projects its real lifecycle snapshot without returning goals or
other tasks. It rejects a supplied task identifier, unsupported version, or
mutation request. This fixture does not enable a snapshot method on the
production handshake probe and does not read an existing workspace or session.

`cargo test --locked --no-default-features --features app-server --test app_server_history_fixture`
reads two bounded pages through the existing history projection in another
non-installed child. It keeps the acknowledgement cursor in that child and
checks ordered metadata with no gaps or duplicate positions across pages. The
fixture cannot select another task, accept a wire cursor or page size, or
modify state. These fixtures remain separate from the local owner-session transport.

### Run the local probe example from source

Build the optional probe and the example together, then run the example
in the same Cargo output directory:

```sh
cargo build --locked --no-default-features --features app-server --bin rejentt-app-server --example app_server_probe
cargo run --locked --no-default-features --features app-server --example app_server_probe
```

The example only launches the trusted, co-built probe next to Cargo's
`examples` directory. It takes no arguments, does not search `PATH`, and
does not install the probe. Success requires one correlated initialize
reply with no task capabilities, stdout EOF, and a successful child
exit. It does not start a session, run a task, or open a network port.

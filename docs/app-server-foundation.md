# Local App Server owner session

The optional Rust binary now supports an explicitly launched, persistent local
owner session over inherited stdin/stdout. This default build has no listener, server daemon,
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
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"version":1,"required_capabilities":["rejentt.session-rpc.v1"],"optional_capabilities":["rejentt.live-events.v2","rejentt.approval.v1","rejentt.task-history.v2"]}}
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
| `task/activities` | `thread_id`, `task_id`, optional `after`, `limit` | Owner-only retained settlement metadata page; requires `rejentt.retained-activity-pages.v1` |
| `turn/result` | `thread_id`, `task_id`, `turn_id`, optional `after`, `limit_bytes` | Owner-only canonical successful final answer page for the idle attached session; requires `rejentt.turn-result-pages.v1` |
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

`rejentt.live-events.v1` keeps the version 1 event schema. It omits the
provider-exposed `awaiting_user` progress frame and strips Agent question
details from tool settlements. `rejentt.live-events.v2` carries those values
and uses StreamEnvelope version 2. Clients can request both; the server
prefers v2 while retaining v1 for older attachments. The v1 projection keeps
its invocation-local sequence contiguous after omitted frames.

`rejentt.task-history.v1` keeps the version 1 activity enum and skips Agent
question activity records while acknowledging their activity position, so a
legacy cursor can continue. `rejentt.task-history.v2` includes the new
`agent_question` activity kind. TaskSession checkpoint version 5 stores that
category and continues to read the supported earlier checkpoint versions.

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
available). The inline message is a bounded preview, marked `truncated` when
clipped. An attached owner can read a larger answer from its canonical
TaskSession outcome using `turn/result`, including after resuming a saved
thread. Use the same thread/task/final-turn IDs, start at offset zero, and pass
the returned `next` unchanged until it is null. Offsets reference UTF-8
source bytes, not the length of displayed text: terminal controls are omitted.
A page reads at most 65,024 source bytes; clients can request a smaller
budget of at least four bytes. Only final answers from succeeded tasks are
eligible, not intermediate outcomes, private reasoning or raw tool output.
Viewer/controller grants do not receive this capability.

A successful RPC acceptance is never evidence of a successful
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

## Optional authenticated local WebSocket

Build with `cargo build --locked --no-default-features --features app-server-websocket --bin rejentt-app-server`.
The optional feature adds an RFC 6455 transport to the same binary and session
controller. It does not start a daemon, enable networking on the ordinary CLI
or change a tool’s sandbox/network authority. There is no public bind,
browser Origin support, reverse-proxy deployment or network discovery.

A **trusted local launcher** spawns `rejentt-app-server --websocket --port 0`
with the same workspace, provider, model and permission arguments as stdio.
Pass private inherited pipes as stdin and stdout, never a terminal, log,
shared FIFO, proxy or user-visible console. The launcher is responsible for
choosing and retaining exclusive control of both endpoints (on Windows,
including their ACLs). On macOS both handles must be anonymous pipes, not named
FIFOs; their reported Unix mode is not an access policy. The first stdout
line contains the loopback URL, owner
actor ID and ephemeral owner token. Send that token as `Authorization: Bearer`
on the upgrade, never in URLs, logs or protocol initialization. The listener
uses IPv4 loopback only; `--port` is optional and defaults to a host-assigned
port. Each upgrade must use the exact advertised Host and root path with no
Origin; text frames only. This protocol is for local native clients, not an
HTTP API. The bootstrap pipe is a host lifetime handle: EOF or input revokes
admission and triggers cleanup, regardless of network clients.

After upgrade, send the normal JSON-RPC `initialize` as one WebSocket text
message. Request `rejentt.supervised-local-session.v1` for the methods below.
Every connection independently negotiates capabilities. Negotiation is not
authorization: the server checks a host-issued actor's current grant during
dispatch, replay and delivery.

| Methods | Scope and lifetime |
| --- | --- |
| `client/grant`, `client/revoke` | Owner issues or revokes a viewer/controller credential for one retained thread. Delegate credentials expire after eight hours. No delegated credential can issue another, grant approval, or increase host permission. |
| `thread/attach`, `thread/detach` | Reattach to the retained in-process session, or explicitly detach the originating peer before closing its socket. A detached turn remains attributable to its actor and revocable. Unexpected originating disconnect cancels an attached turn. |
| `turn/start`, `turn/interrupt` | Owner or scoped controller; one live invocation per thread. A controller can request ordinary tool effects under the launcher's immutable authority, not just view status. Delegate execution never owns a retained process. |
| `background/list`, `background/close` | Owner only, idle attached thread. Inventory and terminal settlements use host process IDs and output-free metadata. Omit `process_id` to close the retained set; distinguish actual cleanup confirmation from errors or an outstanding hold. |
| `server/shutdown` | Owner only. Cancel supervised workers and close retained processes; a request acknowledgement is not cleanup confirmation. The launcher must check actual process exit status. |

A viewer receives scoped metadata only. Tool output, answer/summary text,
approval intent and tool details are not delegated. Only a negotiated owner
connection receives a pending approval, which is denied if its designated
recipient disconnects. Live replay is bounded per retained thread and epoch;
history cursors are scoped to an attachment. A slow peer is disconnected
instead of allowing unbounded buffers. The service bounds connections
(including pending handshakes), actors and retained threads. Closing a thread
releases its writer lock and revokes its scoped credentials.

Background support is explicit and owner-only, using the existing Runtime
process table, retention policy and cleanup evidence. Closing the WebSocket is
not the same as closing the launching host's service. Restarting the service
invalidates credentials and transient epochs. A new owner can resume durable
checkpoint metadata; it cannot adopt an unproven process or replay a tool
effect. A lost host with unresolved process ownership remains a recovery hold;
neither restart nor ordinary cleanup claims arbitrary descendants were
reaped after a host crash. The stdio transport still cancels on disconnect.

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

### Retained workstream details

After an authorized resume, an owner can read `task/activities` for a task
in the attached, idle thread. Negotiate `rejentt.session-rpc.v1` and
`rejentt.retained-activity-pages.v1` on the new connection. Neither the old
epoch nor a stored activity identity is a grant. Viewers and controllers
cannot negotiate or invoke the owner read.

The zero-based `after` offset indexes immutable recorded activities.
Request 1–32 entries. Each entry carries its authoritative turn and position,
optional invocation/tool-call identities, kind, and typed numeric/Boolean
facts where retained (for example, process success and output-byte count).
A null `next` ends the page sequence. Missing facts are unavailable, not zero.
This projection uses the existing TaskSession checkpoint; it adds no store,
background capture, or permission inheritance. Raw stdout, stderr, diffs,
extension results, paths, diagnostics, and private reasoning are **not**
archived or recovered by this method. Restoring a session does not reexecute
a tool. Final answer pages remain a separate owner-authorized read.

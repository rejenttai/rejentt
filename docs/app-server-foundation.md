# Local App Server

Rejentt's opt-in App Server is a persistent stdio frontend to the existing
host-owned Runtime. It does not create a second task engine, authorization
path, or process backend. The frontend negotiates available protocol methods;
the host process selects the workspace, model default, approval mode, sandbox,
and network policy before it accepts requests.

## Runtime route

The host binds the server to its current working directory. A client cannot
choose a workspace path, provider, approval mode, or sandbox policy in a
request. `thread/start` loads the same saved model default as a fresh native
session and creates the existing retained `ChatSession`. `turn/start` runs a
message through the shared CLI session host, Brain, Harness, Core, Tools,
TaskSession and native process backend.

The host may select `--sandbox-mode read-only|workspace-write`,
`--network-policy restricted|enabled`, and `--approval-policy` using the
canonical `untrusted`, `on-request`, `granular[:CATEGORIES]`, or `never`
values. Defaults are read-only filesystem access, restricted networking, and
the per-user saved approval policy. Full Access is not exposed: it requires a
separate one-use host authorization that this transport does not provide.
Permission prompts are relayed through `approval/requested` and
`approval/respond`; the frontend can answer one exact request but cannot
change the selected policy.

The server supports `initialize`, `thread/start`, `turn/start`,
`turn/interrupt`, and `approval/respond`. Task execution must be explicitly
negotiated with `rejentt.task-execution.v1`. Turns stream bounded metadata on
`turn/event` and finish with `turn/completed`. The server allows one active
turn, retains the thread's chat context across completed turns, denies pending
approvals on disconnect, and waits for cancellation and process cleanup before
exiting.

`exec_command`, `write_stdin`, PTY, input/output, yield/resume, timeout,
cancellation, resources, and cleanup remain the existing shared process
contract. The App Server does not implement these operations itself; the model
uses the registered tools and the same TaskSession authorization and native
backend as the other frontends.

## Transport

- The client writes UTF-8 JSON objects, one per LF-terminated frame. Each
  request is bounded to 4,096 bytes. EOF cleanly detaches and cancels an active
  turn. Stdout carries protocol messages; stderr carries fixed host errors.
- Requests use `request_id` and `method`. Initialization selects protocol
  version and capabilities. The task-execution capability must be requested;
  an unrequested method returns a fixed error.
- The server uses local child-process stdio, not a network listener. The
  handshake and capability negotiation do not authenticate a remote actor.
  Authorization comes from the trusted process that launched the server and
  from the existing per-action host permission gate.
- The transport is a bounded local protocol, not a claim of full Codex App
  Server schema compatibility. It currently accepts one text message per
  turn and does not expose local or remote image transport, history paging, or
  task snapshots.

## Build and verify

```sh
cargo build --locked --no-default-features --features app-server --bin rejentt-app-server
cargo test --locked --no-default-features --features app-server --test app_server
cargo test --locked --no-default-features --features app-server --test app_server_snapshot_fixture
cargo test --locked --no-default-features --features app-server --test app_server_history_fixture
```

The App Server test uses an isolated local Ollama-compatible fixture and
exercises a real `exec_command` under the host-selected read-only policy,
relays an untrusted-mode approval, resumes the yielded process with
`write_stdin`, and checks that verified cleanup reaches the retained task
Runtime. It must fail if native sandbox setup or process execution fails; an
unavailable sandbox is not a successful result. Native macOS and Windows
App Server runs remain part of platform acceptance.

`cargo build --locked --no-default-features --features app-server --bin
rejentt-app-server --example app_server_probe` builds an optional, co-located
client example. That example requests no task capabilities and verifies a
single initialize response before closing stdin. It tests handshake behavior;
it does not disable task execution in the server.

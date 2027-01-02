# Headless frontend boundary

This document describes the in-process metadata slice and the proposed wider frontend boundary. No terminal renderer or server dependency is required to exercise the current slice.

## Existing evidence

- [CLI contract](CLI_REFERENCE.md) and [task-history reader](../src/cli/task_history.rs): the saved-checkpoint reader provides bounded metadata pages with opaque cursors. Reading a page does not resume a task. A client must not derive a cursor from its local line count.
- [Task entry path](../src/cli/task.rs): opt-in history and typed outcome events are distinct from provider text. Saved pause is not terminal success even if the process exits zero. Persist a cursor only after the client processes the corresponding history prefix; text preview is not authoritative history.
- [CLI integration tests](../tests/cli.rs): `task_history_recovers_disconnected_stdout_from_saved_pause_without_replay` covers saved checkpoint recovery after disconnection, not live attachment or recovery of unsaved output. `task_history_reports_opt_in_cursor_errors_without_replaying_effects` separately covers malformed and mismatched cursor recovery without mutation. The read-only command can report an unusable cursor with the opt-in `--cursor-errors json` record. Rebuild by reading without `--after`; resuming is a separate, explicit operation. The same record is available on `task --resume` only when explicitly requested with `--cursor-errors json` and `--task-history-after`; the recovery hint still means read-only history.
- [Workspace operations](../src/core/lifecycle/session/workspace.rs): rendering, connection metadata and declared client capabilities do not confer permission to mutate a workspace. Route mutations and approval through the existing authority, not a renderer-specific policy.

- [Headless delivery fixture](../src/streaming/tests/projection.rs): two mock consumers of the same in-memory task reach the same metadata view when one receives an activity record but loses its acknowledgement. De-duplicate by task, history kind and position, not by the transport sequence. This verifies read-only metadata recovery, not a live transport or approval capability.

## Ordered turn input (in-process)

[Codex's pinned App Server schema](https://github.com/openai/codex/blob/fad661242b21a739d24407d9053c4a2b91d2768b/codex-rs/app-server-protocol/src/protocol/v2/turn.rs#L181) separates a thread identifier from an ordered list of tagged user input items. Its [input variants](https://github.com/openai/codex/blob/fad661242b21a739d24407d9053c4a2b91d2768b/codex-rs/app-server-protocol/src/protocol/v2/turn.rs#L483) distinguish text, remote image references and local image references. [OpenCode's pinned request preparation](https://github.com/anomalyco/opencode/blob/42a9d6469963350eb9ffc5994b06d4e76bff5e26/packages/core/src/session/model-request.ts#L157-L205) checks selected model capabilities against the adapter. These are design references, not compatible protocols or evidence of provider parity.

Rejentt's [input contract](../src/contracts/thread_input.rs) likewise represents ordered parts separately from identity and routing. The existing model session host executes exactly one text part unchanged within its current validation limits. It rejects a local image, a remote image, or a multi-part submission as a whole before starting a task; it never opens a local path, downloads an image, or inserts a replacement message. No new App Server route, uploader, storage, media transport, or consumer-specific runtime is provided here.

The [catalog capability check](../src/catalog_data.rs) is shared by host callers rather than owned by a renderer. The explicit typed entry rejects incompatibility with the text-and-tool driver. Untyped compatibility wrappers still validate text shape but keep their existing model admission behavior until callers can preserve the draft and offer reselection. Missing metadata does not itself reject a typed text submission or imply media support. A listed capability does not grant connection access, bypass route validation, or make an unsupported input executable. Existing session/connection owners assign identity and authorize dispatch independently; this slice does not implement retained thread creation or cross-surface resume. It is a text-only prerequisite for [bounded workspace references and attachment admission](https://github.com/rejenttai/rejentt/issues/1008), not its implementation. The rejected image fields are input descriptions only; they assign no file identity, permission, or durable record.

## In-process metadata negotiation

The [frontend module](../src/frontend.rs) accepts an explicit protocol version and lists of required and optional capability names. `rejentt.task-history.v1` keeps its existing bounded metadata projection; `rejentt.task-history.v2` adds provider-exposed Agent question activity. Version 1 clients skip that new activity kind while advancing its independent history position. `rejentt.task-snapshot.v1` provides a compact current view. Unknown optional names are ignored; unsupported versions and unknown required names return typed errors. A host must authorize task reads independently before passing a session and task into this API. Neither the selected version nor the capability grants task access, execution or approvals. The [headless fixture](../tests/headless_frontend.rs) checks both history versions, cursor expiry and unchanged task state. CLI behavior is unchanged; a wire protocol and other commands are not defined here.

A snapshot contains session ID, task ID, task state, and a cursor at the end of both histories from the same read. It also exposes the newest created turn's ID and state, or no turn if none has been created. A pending newest turn does not replace an older running turn, and a terminal turn does not mean its task is terminal. Use the task state for task status and the newest turn only for display, not to select a turn for a command. A running snapshot alone does not prove a saved pause; the CLI's typed invocation outcome carries that evidence when checkpoint publication succeeds.

In particular, a turn can succeed and the task can still fail its required
completion checks. Render the task badge from the snapshot's `state`, not
`latest_turn`. The [headless fixture](../tests/headless_frontend.rs) restores
two checkpoints with the same successful turn outcome and different task
outcomes: passing verification yields `TaskState::Succeeded`; failed
verification yields `TaskState::Failed`. The snapshot reports the stored
state; it does not run checks or expose their evidence.

A partial JSONL write can leave bytes from an unfinished record on the old
writer. The headless fixture discards that fragment, starts a fresh writer,
and requests a page from the last acknowledged position in the same live
session. The emitter starts a new delivery sequence, not new history. A
broken writer does not cancel the task; the fixture observes cancellation
only after the host separately changes task state. This is an in-process
fixture, not a guarantee of remote delivery or exactly-once processing.

Even a complete JSONL frame can be visible to the receiver before a flush
fails. The [flush-failure fixture](../tests/headless_frontend.rs) shows that
the producer's acknowledged cursor still stops at the last successfully
flushed record. Reconnect from that cursor; the receiver may see the complete
frame again with a different delivery sequence. De-duplicate it by task,
history kind and position, not by delivery sequence or the presence of a
newline. Re-reading the metadata does not rerun the underlying action.

For an activity indicator, a snapshot also reports counts of turns in the
pending and running lifecycle states. These counts come from the same
authoritative view as the cursor, not from the newest turn, history paging
or a separate store. A task may have multiple running turns, or none while
the task itself is running. Counts do not establish that a worker or provider
request is alive, confirm a saved pause, or identify a turn to command.

Handle read failures by their typed variants, not the display text. For
`FrontendHistoryError::History(TaskHistoryReadError::ExpiredCursor)`,
explicitly reset a current-state view with a fresh snapshot of the same task
before following newer metadata, if the snapshot capability was negotiated.
A missing task is different: either read can fail because the task is not
in the supplied session. A new cursor cannot fix that; the host must supply
the correct authorized session and task.

Older history is a separate read from the start; the snapshot cursor does
not acknowledge skipped records, replay actions, or restore unsaved output.
When switching tasks, retain cursors per task. A cursor from another task
in the same session is rejected even when their history positions match.
Negotiate the history capability separately if the client needs that
follow-up read.

A prepared history page contains the records available to that bounded read.
A delivered page with `has_more: false` means it exhausted the backlog seen
when it was prepared, not that the host finished the task. On the next poll,
prepare a fresh page from the last acknowledged cursor. For example, if the
host cancels after the earlier page was prepared, that page acknowledges only
what it delivered. Later pages return unread lifecycle records in order, so
the cancellation may not fit on the first page. Use `has_more` to decide
whether to read another bounded page now or continue from the acknowledged
cursor on a later poll. Read the task snapshot separately for current status.

Run the [headless task-view example](../examples/headless_task_view.rs) with `cargo run --locked --offline --example headless_task_view` after dependencies are cached. It demonstrates a typed expired cursor after an in-memory checkpoint restore, a fresh current-state baseline, and bounded pages of newer lifecycle metadata as JSONL. The host in this example advances a synthetic task without a model or tools; the observer only reads. This is not a live network or TUI integration.

## Smallest client spike (proposed)

Start with a headless test consuming real Rejentt JSON/JSONL, not an invented event bus. Feed a saved pause, detach, read two bounded history pages, reject a stale cursor without writing, then resume the same task and verify that completed work does not repeat. Assert typed outcomes, same task ID, monotonic positions, and no private provider or tool data in history. Treat disconnection and explicit cancellation as distinct conditions. A current-state viewer can cap its page budget and refresh from the authoritative snapshot when backlog remains. The headless fixture exercises that choice in a live in-memory session: skipped records remain separately readable, and the viewer follows only newer records from the fresh baseline. This is not an acknowledgement of the skipped history or a transport backpressure guarantee. No remote transport, action replay or new on-disk store.

| Component | Owns | Must not own |
| --- | --- | --- |
| TaskSession and Tools | Task identity, checkpoint, lifecycle, validated effects | Presentation state or transport retries |
| Headless adapter | Typed command/result translation, bounded delivery, cursor acknowledgements | Checkpoint authority, approval decisions, provider routing |
| Renderer | Input, viewport, ephemeral text and accessibility | Execution, persistence of authoritative task outcomes |

First acceptance gate: the focused headless fixture must pass with no terminal, network, renderer dependency or changes to existing CLI defaults. Treat approvals and cancellation as existing runtime commands to expose in a later slice, not as inferred actions on disconnect.

The [local owner App Server](app-server-foundation.md) now exposes a bounded, explicitly launched JSON-RPC session using this shared Runtime; its inherited private pipes are owner-bound by launch, not independently authenticated. The optional local WebSocket transport separately authenticates the actor and scopes each peer; it does not expose a remote service. Any future remote transport must associate client info, negotiated version/capabilities and authenticated actor separately. The [pinned upstream initialize schema](https://github.com/openai/codex/blob/fad661242b21a739d24407d9053c4a2b91d2768b/codex-rs/app-server-protocol/schema/json/v1/InitializeParams.json) illustrates the first two fields as a pattern, not a protocol to adopt or a mechanism that authenticates callers.

## Verify a renderer on each terminal

Once a renderer exists, run the same offline smoke scenario on each target
before making a support claim. Record the commit, OS and architecture,
terminal and shell, test method, and pass, fail or not-run for each step.

| Target | What to exercise |
| --- | --- |
| Linux | Run in a Linux terminal or pseudo-terminal and verify interaction and restoration. |
| macOS | Run the same scenario in a native macOS terminal or pseudo-terminal; Linux results do not establish macOS behavior. |
| Windows | Exercise the renderer in a native Windows console or ConPTY session. Report WSL results separately as Linux evidence. |

1. Open the renderer, type and edit multiline text containing Unicode, then
   resize the terminal while rendering output.
2. Run a local scripted task with no provider credentials. Distinguish a saved
   pause, successful completion and explicit cancellation; do not infer task
   completion from the latest turn or from a disconnected view.
3. Exit normally, then repeat with an interrupt. Confirm the invoking shell
   gets back normal input, echo and its usual screen buffer.

Compile checks and headless tests are useful preflight checks, not evidence
of terminal interaction. Where the host cannot run a workspace operation,
record it as unsupported or not run rather than substituting a mock and
claiming native support. This checklist does not change the
[current platform support](../README.md#platform-support).

## Renderer reuse, measurement, rollback

The [pinned upstream TUI manifest](https://github.com/openai/codex/blob/fad661242b21a739d24407d9053c4a2b91d2768b/codex-rs/tui/Cargo.toml) couples Ratatui/crossterm and rendering to protocol/client, login, model, and sandbox crates. Inspect widget/rendering modules for selective reuse; do not import the entire crate or adopt the upstream runtime. The pinned [license](https://github.com/openai/codex/blob/fad661242b21a739d24407d9053c4a2b91d2768b/LICENSE) and [NOTICE](https://github.com/openai/codex/blob/fad661242b21a739d24407d9053c4a2b91d2768b/NOTICE) apply to any reuse; review each candidate file and transitive dependency before copying. No source is copied by this note.

Later compare startup latency, p50/p95 frame time, idle RSS/CPU and binary size on the same host, terminal and replay trace, including 10,000 history rows, streaming updates, resize and Unicode. Record raw measurements and confirm terminal restoration after panic and disconnect before selecting a renderer. Keep the renderer optional; if adopting upstream widgets requires importing its execution stack, try a smaller selection rather than moving runtime logic. Use the [renderer-free CLI fallback](opentui-cutover.md#keep-a-headless-cli) without changing source or user state. Existing checkpoint files, CLI flags, provider routing and permission paths remain owned by Rejentt rather than the renderer.

## Live workstream presentation

A provider's selected action is a proposal. A tool row starts when the host
admits an operation, not when an assistant writes a command or predicts its
result. The shared dispatcher observes the real approval prompt (when one is
needed), dispatch and result. It carries session, task, turn and invocation
identities; a provider call ID is optional. Two calls to the same tool therefore
remain distinct. Elapsed time is observed, not a forecast. No percentage is
shown when the tool does not report a total.

The retained interactive chat can subscribe to bounded output and detail after
the host validates its workspace and access. This is not a new permission and
metadata-only clients do not inherit it. When supervised pipes are observable,
their chunks and process run IDs retain their actual provenance. A continuation
may have its own invocation and the same run ID. The final observation replaces
a transient preview. A yielded run is not a success; an interrupted presentation
alone does not prove cancellation, process exit or cleanup. Git inspections that
require all-or-nothing output do not reveal speculative partial results.

The native transcript updates entries in place. Ctrl+Shift+D toggles the
available details, including provider-designated public summaries where offered.
Native pipe chunks retain their source sequence across transport parts; settlement
can supply paged, verified patch hunks, captured output, and extension results.
These are host observations, not a read-back of arbitrary workspace files.
A capture limit, a missing part, an expired detail and an unsuccessful tool
are different conditions; none is repaired by inferring missing text. Output is untrusted display data, never an
instruction or an execution result inferred from answer text. The retained
checkpoint includes typed activity and optional invocation correlation, not pipe
contents, patch excerpts, reasoning summaries or approval grants. Restored
sessions show only what was retained. The Runtime caller can inspect the
bounded original typed results in `GoalTurnResult::observations()` while it owns
that result. Supervised process polling retains its existing owner, output
and cleanup rules; a terminal read is not a durable raw-output archive.
Canonical successful assistant answers remain under the TaskSession result
contract; the negotiated App Server owner can page them by exact task and
turn identity. The durable metadata replay is not a raw detail API.
For summary eligibility and tests see the
[provider streaming contract](provider-streaming-evaluation.md).

The design follows the active/committed transcript distinction in
[Codex](https://github.com/openai/codex/blob/68d847b/codex-rs/tui/src/history_cell/mod.rs)
and typed tool parts in [OpenCode](https://github.com/anomalyco/opencode/blob/v1.3.3/packages/opencode/src/cli/cmd/tui/routes/session/index.tsx).
Rendering and frame tests use the existing Rust [OpenTUI test surface](https://github.com/anomalyco/opentui/blob/v0.9.19/packages/rust/crates/opentui/src/testing.rs).
These are references, not added execution or rendering dependencies.

Hosts that install registered extensions can use
`run_observed_approved_extension_turn` with their existing registry and
approval gate. The native chat does not install a registry, synthesize an
extension response, or grant a missing tool merely to demonstrate the UI.
Interleaved presentation can distinguish concurrent invocations; it does not
change the admitted turn's dispatch scheduling. The retained interactive host
also preserves existing platform limits: Windows captures a native workspace
identity for retained chat, while unavailable file mutations and sandbox
capabilities still return their existing typed errors.

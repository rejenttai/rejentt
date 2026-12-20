# Native sandbox parity matrix

Reference: [OpenAI Codex](https://github.com/openai/codex/tree/68d847b07bcc38a7ca8cbf623f74bb0abefcf962) at commit `68d847b07bcc38a7ca8cbf623f74bb0abefcf962`.
This matrix covers Codex behavior in the sandbox and the affected Rejentt
Runtime, Core, Brain, Harness, Tools, session, and frontend paths needed to
select and enforce it. It does not replace unrelated Rejentt architecture.
Source inspection is not native execution evidence.

| Area | Pinned Codex behavior | Rejentt state | Acceptance evidence |
| --- | --- | --- | --- |
| Runtime connection | The shared Codex execution path carries approval, sandbox, network, resource, and process-lifecycle decisions to one OS backend. Approval policy is independent from sandbox selection. | Rejentt's existing Core/Harness/Tools authorization and process supervisor dispatch `exec_command` to `rejentt-sandbox`. Approval, sandbox, network, and resource policies are separate. Full Access requires trusted explicit selection; missing or failed sandbox setup cannot run the payload outside confinement. The affected CLI/TUI handoff is wired through shared policy; complete App Server and end-to-end parity evidence remains open. | Exercise each entry point through the same command path. Prove the selected approval and sandbox policy reaches the OS backend unchanged, including authorized escalation, and that failures are typed and no fallback runs. |
| Command and session contract | The pinned `exec_command` accepts shell, working directory, PTY selection, yield time, output-token budget, shell, and login options. Long-running commands return session identifiers and `write_stdin` streams output, accepts input, and polls or resumes sessions. | Rejentt supports synchronous shell or literal direct argv, working directory, shell/login, an optional wall timeout and optional PTY output through the native sandbox. Windows Full Access has no PTY supervisor. Yield/resume, persistent sessions and `write_stdin` remain open. | Exercise ordinary pipes and PTY commands through the shared sandbox path. Verify session IDs are task-bound, stdin and output streaming work, yield/resume preserves process state, and cancellation or session teardown confirms process-tree cleanup on all supported backends. |
| Linux | The pinned launcher selects compatible system Bubblewrap or its bundled helper, builds namespace/filesystem/network policy, drops capabilities and applies syscall restrictions. The default sandbox does not require systemd or cgroup resource control. | Adapted Linux `exec_command` and existing contained-run entry points share system-first, bundled-second selection. Rejentt builds pinned Bubblewrap source as `rejentt-bwrap`; packaged images are SHA-256 checked, copied to sealed memfd and retained through launch. Workspace/cwd mounts are descriptor-pinned; protected metadata and external hardlink aliases are read-only; new hardlinks are denied. Exact-head native probes and package smoke passed in run 50631981661. The installed package matched pinned Codex `:read-only` and `:workspace` filesystem effects on the same host; this comparison does not establish session or network parity. | On an exact head, force both system and bundled helper paths where supported. Require actual payload start, allowed and denied filesystem/network/syscall effects, protected-path and descendant checks, cleanup, timeout and cancellation. A setup failure or unavailable result fails the check. |
| macOS | The pinned launcher applies the native Seatbelt filesystem and network profile for the selected mode. | Adapted `exec_command` uses `/usr/bin/sandbox-exec`, Codex-derived policy fragments, an empty child environment and a private per-run temporary root. Path-based workspace and captured-path checks still need mutation-race review. Exact-head native probes and package smoke passed in run 50631981661. The installed package matched pinned Codex `:read-only` and `:workspace` filesystem effects on the same host; this comparison does not establish session or network parity. | On macOS, require actual payload start and allowed/denied filesystem and network effects, protected paths, child inheritance, timeout/cancellation and cleanup on the exact head. |
| Windows backend selection | The pinned implementation supports native restricted-token execution and can explicitly select MXC ProcessContainer when the host probe and policy permit it. Explicit selection is strict; backend failure does not fall back. | Rejentt's adapted native elevated sandbox is integrated and exercised. The pinned MXC adapter source is present in the vendor snapshot but is not built or selectable. Native teardown passed filesystem/network/cancellation/cleanup and post-cleanup host-state checks in exact-head full-platform run 50631981661, but a prior required PR run failed with a residual sandbox LSA logon after the 30-second drain; the differing outcomes remain unexplained. | On a disposable supported Windows runner, verify each selectable backend against the same filesystem/network cases, record availability and host prerequisites, and prove a selected backend failure does not launch through another backend. Verify session drain and complete host cleanup on the exact head. |
| Modes and policy | Read-only and workspace-write control filesystem access; network restrictions are independent; Full Access is explicit; external sandbox represents a caller-provided outer boundary. | Read-only, workspace-write, explicitly authorized danger-full-access and an explicit external-sandbox selection share the task policy and process authorization gate. The TUI exposes network as a separate session selection and carries it through the same command arguments; it refuses restricted networking with Full Access because that mode has no network enforcement. External mode directly launches only after explicit selection; it does not create or verify an outer boundary, and it is not an automatic fallback. | Verify read-only, workspace-write, explicit Full Access, independent network choices and external-sandbox behavior end-to-end. Demonstrate that selection is trusted host state, no model request can select it, and its payload remains confined by an actual caller-owned boundary. A direct host run without such a boundary is not a pass. |
| Resource and process lifetime | The reference command contract supports yield/resume, interactive sessions, cancellation, and reference output handling. It does not impose mandatory cgroup or systemd prerequisites for ordinary sandboxed commands. | General `exec_command` runs synchronously with bounded output capture, optional wall timeout, and one-shot PTY output. Rejentt's separate host-selected CPU, memory, or process limits are not default requirements. Persistent sessions and interactive stdin are not implemented. | Compare timeout, output, yield/resume, session lifetime, cancellation, process-tree termination and cleanup against the pinned source. Keep optional stricter host-selected resource controls separate from the reference defaults. |
| Packaging and license | Codex supports a compatible system helper and pinned bundled components on supported platforms. | Linux bundles the adapted Bubblewrap source, executable, digest and notices. No Codex installation or runtime dependency is used. Linux/macOS/Windows package acceptance is not yet closed. | Install and execute each supported native package without Codex installed. Verify helper identity, tamper rejection, runtime prerequisites, dependency pins, Apache-2.0 notices and Bubblewrap LGPL source/license obligations. |

All general command backends use the narrower of the host and request wall
limits and enforce the host output cap when selected. A selected CPU, memory
or process count cap currently requires an enforcing backend. General
commands fail before launch when that control is unavailable. The fixed
offline Cargo profile retains its own resource controls.

## Verification evidence and remaining gaps

The latest verification below ran on exact PR head
`9c6bb8a8b103895e1966bc876ee8b18312e603e3`.

Required PR Verify
[50631936492](https://github.com/rejenttai/rejentt/actions/runs/50631936492)
passed audit, analysis, coverage, MSRV, install rehearsal, and exact-head native
Linux and Windows checks. Linux native system/bundled Bubblewrap and external
boundary checks passed. Windows filesystem/network, cancellation, cleanup,
post-cleanup host-state, TUI and package checks passed. The earlier required PR
run [50628784278](https://github.com/rejenttai/rejentt/actions/runs/50628784278)
still records a failed-closed Windows cleanup case: after cancellation, an
interactive `RejenttSandboxOff` LSA logon (`type 2`, session 0) remained through
the bounded drain and emergency retry. The passing current run does not explain
that differing outcome.

Exact-head full-platform Verify with the pinned Codex comparison
[50631981661](https://github.com/rejenttai/rejentt/actions/runs/50631981661)
passed native checks and package smoke on Linux, macOS and Windows. Linux
system/bundled Bubblewrap, filesystem/network, caller-owned external-boundary,
release-profile and extracted-package checks passed. macOS Seatbelt
filesystem/network and extracted-package checks passed. Windows
filesystem/network/cancellation/cleanup, post-cleanup host-state and extracted
ZIP checks passed. The built pinned Codex CLI and extracted Rejentt package
matched `:read-only` and `:workspace` filesystem effects on the same Linux and
macOS hosts. The run did not compare network, process sessions, resource
defaults, or Windows MXC behavior. This pass does not erase the earlier failed
required Windows cleanup case.

The successful comparison above is limited to filesystem effects for
`:read-only` and `:workspace` on Linux and macOS. Earlier local checks
(`cargo fmt --all -- --check`, `git diff --check`, and
`cargo test --all-targets --features tui --locked`) passed on implementation
head `cf5219a3437227a2cda7bade856e25de7ead606e`; they do not exercise native
Windows. Full local Windows-target checking is unavailable because
`x86_64-w64-mingw32-gcc` is missing.

The process-handle ordering change affects the unified Windows session backend;
the failing native fixture uses the elevated capture runner. It therefore does
not establish that the handle-order change fixed the LSA cleanup failure.

Persistent process sessions, stdin and yield/resume; selectable Windows MXC
behavior; strict external-boundary coverage on supported hosts; broader matched-
host Codex network/resource/process comparison; packaging and license review;
and final independent review remain open. A skipped fixture, unavailable
backend, stale-head result, or one passing runner does not close an acceptance
item.

## Fixed completion point

This work is complete only when all of the following hold on one exact PR
head:

1. The source and dependency map for the adapted backends, host prerequisites,
   and license obligations is recorded above or in the migration note.
2. The actual shared Runtime/Core/Brain/Harness/Tools execution path and
   applicable CLI, TUI, and App Server entry points preserve one host-owned
   authorization boundary. Approval, sandbox, network, resource, and process
   lifecycle decisions reach one selected native backend without a duplicate
   dispatcher or unrestricted fallback.
3. Native exact-head Linux, macOS, and Windows runs prove allowed and denied
   filesystem/network effects, process and PTY behavior, persistent session
   input/output, cancellation, timeout, and cleanup. A setup failure or
   unavailable result remains a failure.
4. Matched-host runs compare the pinned Codex implementation and Rejentt on
   equivalent hosts for the same selected modes, inputs, and defaults. The
   comparison covers filesystem and network effects, process lifetime,
   interactive sessions, output/yield behavior, cancellation, and resource
   defaults; mismatches are resolved or listed as explicit unsupported cases.
5. Standalone package and license checks pass, required exact-head CI is green,
   and independent review is complete.

An unavailable backend, setup failure, skipped test, source-only comparison, or
older-head result leaves the corresponding item open. The PR stays Draft until
the fixed list passes. Runtime changes remain limited to affected components
needed for integrated behavior; they do not replace unrelated Rejentt
architecture.

The upstream paths used for comparison are `codex-rs/sandboxing`,
`codex-rs/linux-sandbox`, `codex-rs/bwrap`,
`codex-rs/windows-sandbox-rs`, `codex-rs/mxc-sandbox`, and the adjacent
platform policy sources. Rejentt's public permission and execution contract
remains the authority boundary; the adapter translates its selected sandbox
policy for the OS backend.

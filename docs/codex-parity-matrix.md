# Native sandbox parity matrix

Reference: [OpenAI Codex](https://github.com/openai/codex/tree/68d847b07bcc38a7ca8cbf623f74bb0abefcf962) at commit `68d847b07bcc38a7ca8cbf623f74bb0abefcf962`.
This matrix covers Codex behavior in the sandbox and the affected Rejentt
Runtime, Core, Brain, Harness, Tools, session, and frontend paths needed to
select and enforce it. It does not replace unrelated Rejentt architecture.
Source inspection is not native execution evidence.

| Area | Pinned Codex behavior | Rejentt state | Acceptance evidence |
| --- | --- | --- | --- |
| Runtime connection | The shared Codex execution path carries approval, sandbox, network, resource, and process-lifecycle decisions to one OS backend. Approval policy is independent from sandbox selection. | Rejentt's existing Core/Harness/Tools authorization and process supervisor dispatch `exec_command` to `rejentt-sandbox`. Approval, sandbox, network, and resource policies are separate. Full Access requires trusted explicit selection; missing or failed sandbox setup cannot run the payload outside confinement. The affected CLI/TUI handoff is wired through shared policy; complete App Server and end-to-end parity evidence remains open. | Exercise each entry point through the same command path. Prove the selected approval and sandbox policy reaches the OS backend unchanged, including authorized escalation, and that failures are typed and no fallback runs. |
| Command and session contract | The pinned `exec_command` accepts shell, working directory, PTY selection, yield time, output-token budget, shell, and login options. Long-running commands return session identifiers and `write_stdin` streams output, accepts input, and polls or resumes sessions. | Rejentt currently supports synchronous shell or literal direct-argv execution, working directory, shell/login, and an optional wall timeout. It has no `tty`, yield/resume, persistent `exec_command` session, or `write_stdin` operation. | Exercise ordinary pipes and PTY commands through the shared sandbox path. Verify session IDs are task-bound, stdin and output streaming work, yield/resume preserves process state, and cancellation or session teardown confirms process-tree cleanup on all supported backends. |
| Linux | The pinned launcher selects compatible system Bubblewrap or its bundled helper, builds namespace/filesystem/network policy, drops capabilities and applies syscall restrictions. The default sandbox does not require systemd or cgroup resource control. | Adapted Linux `exec_command` and existing contained-run entry points share system-first, bundled-second selection. Rejentt builds pinned Bubblewrap source as `rejentt-bwrap`; packaged images are SHA-256 checked, copied to sealed memfd and retained through launch. Workspace/cwd mounts are descriptor-pinned; protected metadata and external hardlink aliases are read-only; new hardlinks are denied. | On an exact head, force both system and bundled helper paths where supported. Require actual payload start, allowed and denied filesystem/network/syscall effects, protected-path and descendant checks, cleanup, timeout and cancellation. A setup failure or unavailable result fails the check. |
| macOS | The pinned launcher applies the native Seatbelt filesystem and network profile for the selected mode. | Adapted `exec_command` uses `/usr/bin/sandbox-exec`, Codex-derived policy fragments, an empty child environment and a private per-run temporary root. Path-based workspace and captured-path checks still need mutation-race review. | On macOS, require actual payload start and allowed/denied filesystem and network effects, protected paths, child inheritance, timeout/cancellation and cleanup on the exact head. |
| Windows backend selection | The pinned implementation supports native restricted-token execution and can explicitly select MXC ProcessContainer when the host probe and policy permit it. Explicit selection is strict; backend failure does not fall back. | Rejentt's adapted native elevated sandbox is integrated and exercised. The pinned MXC adapter source is present in the vendor snapshot but is not built or selectable, so MXC parity is missing. | On a disposable supported Windows runner, verify each selectable backend against the same filesystem/network cases, record availability and host prerequisites, and prove a selected backend failure does not launch through another backend. |
| Modes and policy | Read-only and workspace-write control filesystem access; network restrictions are independent; Full Access is explicit; external sandbox represents a caller-provided outer boundary. | Read-only, workspace-write and explicitly authorized danger-full-access are present. External-sandbox is not represented. Approval is separate from sandbox selection. | Verify read-only, workspace-write, explicit Full Access and external-sandbox behavior. External-sandbox must be tied to a trusted caller-owned boundary and cannot mean ordinary host execution. |
| Resource and process lifetime | The reference command contract supports yield/resume, interactive sessions, cancellation, and reference output handling. It does not impose mandatory cgroup or systemd prerequisites for ordinary sandboxed commands. | General `exec_command` runs synchronously with a bounded output capture and optional wall timeout. Rejentt's separate host-selected CPU, memory, or process limits are not default requirements. Persistent sessions and PTY are not implemented. | Compare timeout, output, yield/resume, session lifetime, cancellation, process-tree termination and cleanup against the pinned source. Keep optional stricter host-selected resource controls separate from the reference defaults. |
| Packaging and license | Codex supports a compatible system helper and pinned bundled components on supported platforms. | Linux bundles the adapted Bubblewrap source, executable, digest and notices. No Codex installation or runtime dependency is used. Linux/macOS/Windows package acceptance is not yet closed. | Install and execute each supported native package without Codex installed. Verify helper identity, tamper rejection, runtime prerequisites, dependency pins, Apache-2.0 notices and Bubblewrap LGPL source/license obligations. |

## Verification evidence and remaining gaps

At exact head `5da7ff219a820ec9b390430970553954004292dc`, manual full-platform
Verify run [50564357465](https://github.com/rejenttai/rejentt/actions/runs/50564357465)
passed the native macOS Seatbelt filesystem/network fixture and failed the
Linux and Windows native fixtures. Linux Bubblewrap failed before payload
execution with `bwrap: setting up uid map: Permission denied`; this is not an
unavailable or skipped pass, and no host policy was changed. The Windows run
proved read-only and workspace-write effects and a host loopback control, then
failed its enabled network probe. Its output identified the online sandbox
account, but the test listener had already closed: it had a 3-second lifetime
while sandbox setup took about 24 seconds. The restricted-network assertion
used the same invalid listener lifetime, so neither network result counts as
boundary evidence. Cleanup retry and host-state removal passed.

The next Windows test revision keeps the listener open for the duration of each
sandbox probe and closes it only after the process returns. This provides a
valid opportunity to observe both an allowed connection and a denied one.

Matched-host execution comparison against pinned Codex, external-sandbox mode,
Windows MXC selection, interactive PTY and persistent command sessions, complete
standalone package/license verification, and independent review remain open.
Exact-head native boundary evidence must also cover the current commit; no result
from another head closes these items.

## Fixed completion point

This work is complete only when all of the following hold on one exact PR
head:

1. The source and dependency map for the implemented Linux/macOS backends,
   Windows source and license obligations is recorded above or in the migration
   note.
2. The actual shared Runtime/Core/Brain/Harness/Tools execution path and
   applicable CLI, TUI, and App Server entry points preserve one host-owned
   authorization boundary. Approval, sandbox, network, resource, and process
   lifecycle decisions reach one selected native backend without a duplicate
   dispatcher or unrestricted fallback.
3. Native exact-head Linux, macOS, and Windows runs prove allowed and denied
   filesystem/network effects, pipe and PTY process behavior, persistent session
   input/output, cancellation, timeout, and cleanup. A setup failure or
   unavailable result remains a failure.
4. Matched-host runs compare the pinned Codex implementation and Rejentt for
   the same selected modes, inputs, defaults, and filesystem/network effects;
   differences are resolved or retained as explicit unsupported cases.
5. Standalone package and license checks pass, required exact-head CI is green,
   and independent review is complete.

An unavailable backend, setup failure, skipped test, source-only comparison, or
older-head result leaves the corresponding item open. The PR stays Draft until
the fixed list passes. Runtime changes are limited to affected components
needed to provide the integrated behavior; they do not replace unrelated
Rejentt architecture.

The upstream paths used for comparison are `codex-rs/sandboxing`,
`codex-rs/linux-sandbox`, `codex-rs/bwrap`,
`codex-rs/windows-sandbox-rs`, `codex-rs/mxc-sandbox`, and the adjacent
platform policy sources. Rejentt's public permission and execution contract
remains the authority boundary; the adapter only translates its selected
sandbox policy for the OS backend.

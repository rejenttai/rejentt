# Native sandbox parity matrix

Reference: [OpenAI Codex](https://github.com/openai/codex/tree/68d847b07bcc38a7ca8cbf623f74bb0abefcf962) at commit `68d847b07bcc38a7ca8cbf623f74bb0abefcf962`.
This matrix covers Codex behavior in the sandbox and the affected Rejentt
Runtime, Core, Brain, Harness, Tools, session, and frontend paths needed to
select and enforce it. It does not replace unrelated Rejentt architecture.
Source inspection is not native execution evidence.

| Area | Pinned Codex behavior | Rejentt state | Acceptance evidence |
| --- | --- | --- | --- |
| Runtime connection | The shared Codex execution path carries approval, sandbox, network, resource, and process-lifecycle decisions to one OS backend. Approval policy is independent from sandbox selection. | Rejentt's existing Core/Harness/Tools authorization and process supervisor dispatch `exec_command` to `rejentt-sandbox`. Approval, sandbox, network, and resource policies are separate. Full Access requires trusted explicit selection; missing or failed sandbox setup cannot run the payload outside confinement. The affected CLI/TUI handoff is wired through shared policy; complete App Server and end-to-end parity evidence remains open. | Exercise each entry point through the same command path. Prove the selected approval and sandbox policy reaches the OS backend unchanged, including authorized escalation, and that failures are typed and no fallback runs. |
| Command and session contract | The pinned `exec_command` accepts shell, working directory, PTY selection, yield time, output-token budget, shell, and login options. Long-running commands return session identifiers and `write_stdin` streams output, accepts input, and polls or resumes sessions. | The shared Runtime returns task/turn/generation-bound session IDs and routes `write_stdin` to the process transport started by `exec_command`. Unix pipe and private-PTY transport tests pass locally. Native Windows session plumbing is present. Exact-head tests through Linux/macOS/Windows sandboxed backends and Windows PTY parity remain open. | Exercise ordinary pipes and PTY commands through each shared sandbox path. Verify session IDs are task-bound, stdin and output streaming work, yield/resume preserves process state, and cancellation or session teardown confirms process-tree cleanup on all supported backends. A Full Access-only test is not native-sandbox evidence. |
| Linux | The pinned launcher selects compatible system Bubblewrap or its bundled helper, builds namespace/filesystem/network policy, drops capabilities and applies syscall restrictions. The default sandbox does not require systemd or cgroup resource control. | Adapted `exec_command` and existing contained-run entry points share system-first, bundled-second selection. Rejentt builds pinned Bubblewrap source as `rejentt-bwrap`; packaged images are SHA-256 checked, copied to sealed memfd and retained through launch. Workspace/cwd mounts are descriptor-pinned; protected metadata and external hardlink aliases are read-only; new hardlinks are denied. At exact head `708984f`, native Linux filesystem/network, system/bundled helper, release-profile and package checks passed in full-platform run [50715646822](https://github.com/rejenttai/rejentt/actions/runs/50715646822). The direct Linux Codex comparison is from an earlier head and does not establish exact-head parity. | Add exact-head matched-host comparison and process-session, resource-default, timeout, cancellation and recovery evidence. A setup failure or unavailable result fails the check. |
| macOS | The pinned launcher applies the native Seatbelt filesystem and network profile for the selected mode. | Adapted `exec_command` uses `/usr/bin/sandbox-exec`, Codex-derived policy fragments, an empty child environment and a private per-run temporary root. At exact head `708984f`, native Seatbelt filesystem/network checks and package smoke passed. The same full-platform run matched allowed and denied filesystem/network effects against pinned Codex. Exact-host captured-path replacement and broader process/resource semantics remain open. | Complete captured-path mutation review, then extend matched-host checks to process sessions, resource defaults, timeout, cancellation and recovery. |
| Windows backend selection | The pinned implementation supports native restricted-token execution and can explicitly select MXC ProcessContainer when the host probe and policy permit it. Explicit selection is strict; backend failure does not fall back. | Rejentt integrates its adapted native Windows sandbox. The pinned MXC adapter source is present in the vendor snapshot but is not built or selectable. Exact-head native filesystem/network, timeout, cancellation, cleanup retry, package and host-state checks passed in full-platform run [50715646822](https://github.com/rejenttai/rejentt/actions/runs/50715646822). A Verify attempt at the same head observed an LSA session after controller crash; later same-head runs passed, so deterministic crash cleanup remains open. | Implement and verify selectable MXC where supported; prove a selected backend failure cannot launch through another backend. Resolve and repeat the controller-crash cleanup case. |
| Modes and policy | Read-only and workspace-write control filesystem access; network restrictions are independent; Full Access is explicit; external sandbox represents a caller-provided outer boundary. | Read-only, workspace-write, explicitly authorized danger-full-access and an explicit external-sandbox selection share the task policy and process authorization gate. The TUI exposes network as a separate session selection and carries it through the same command arguments; it refuses restricted networking with Full Access because that mode has no network enforcement. External mode directly launches only after explicit selection; it does not create or verify an outer boundary, and it is not an automatic fallback. | Verify read-only, workspace-write, explicit Full Access, independent network choices and external-sandbox behavior end-to-end. Demonstrate that selection is trusted host state, no model request can select it, and its payload remains confined by an actual caller-owned boundary. A direct host run without such a boundary is not a pass. |
| Resource and process lifetime | The reference command contract supports yield/resume, interactive sessions, cancellation, and reference output handling. It does not impose mandatory cgroup or systemd prerequisites for ordinary sandboxed commands. | General `exec_command` can yield, retain bounded output, accept later stdin, and resume through `write_stdin`. Existing host-selected CPU, memory, or process limits stay separate and are not default requirements. Local pipe/PTY lifecycle tests pass; native sandbox cancellation, timeout, resource and cleanup comparison at the exact PR head remains open. | Compare timeout, output, yield/resume, session lifetime, cancellation, process-tree termination and cleanup against the pinned source. Keep optional stricter host-selected resource controls separate from the reference defaults. |
| Packaging and license | Codex supports a compatible system helper and pinned bundled components on supported platforms. | Linux bundles the adapted Bubblewrap source, executable, digest and notices. No Codex installation or runtime dependency is used. Linux/macOS/Windows package acceptance is not yet closed. | Install and execute each supported native package without Codex installed. Verify helper identity, tamper rejection, runtime prerequisites, dependency pins, Apache-2.0 notices and Bubblewrap LGPL source/license obligations. |

All general command backends use the narrower of the host and request wall
limits and enforce the host output cap when selected. A selected CPU, memory
or process count cap currently requires an enforcing backend. General
commands fail before launch when that control is unavailable. The fixed
offline Cargo profile retains its own resource controls.

## Verification evidence and remaining gaps

At exact head `708984f7ac31cc41aff391221aaf055da5d99667`, PR Verify
[50715619048](https://github.com/rejenttai/rejentt/actions/runs/50715619048)
and full-platform Verify
[50715646822](https://github.com/rejenttai/rejentt/actions/runs/50715646822)
completed successfully. Linux native filesystem/network, system/bundled helper,
release-profile and package checks passed, but the direct Linux Codex comparison
is from an earlier head. macOS native checks and the exact-head pinned-Codex
filesystem/network effects comparison passed. Windows native execution,
cancellation, cleanup retry, package and host-state checks passed in the
full-platform run. The first Verify attempt on this head observed a leftover
LSA session after controller crash; a same-head rerun passed, so deterministic
crash cleanup remains unresolved.

Exact-head native sandbox session/stdin/yield-resume evidence, selectable Windows MXC behavior, strict
external-boundary evidence on supported hosts, exact-head Linux/Windows matched-
host comparison, broader resource/process comparison, complete macOS path-
mutation review, final package/notice review, independent review, and the
Windows controller-crash cleanup variance remain open. A skipped fixture,
unavailable backend, source-only comparison, or older-head result does not
close an acceptance item.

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

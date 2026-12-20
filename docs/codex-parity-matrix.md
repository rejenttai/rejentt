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
| Linux | The pinned launcher selects compatible system Bubblewrap or its bundled helper, builds namespace/filesystem/network policy, drops capabilities and applies syscall restrictions. The default sandbox does not require systemd or cgroup resource control. | Adapted `exec_command` and existing contained-run entry points share system-first, bundled-second selection. Rejentt builds pinned Bubblewrap source as `rejentt-bwrap`; packaged images are SHA-256 checked, copied to sealed memfd and retained through launch. Workspace/cwd mounts are descriptor-pinned; protected metadata and external hardlink aliases are read-only; new hardlinks are denied. Exact-head native filesystem/network checks, system-helper selection, and release-profile bundled-helper checks passed in PR Verify run 50674456576 and full-platform run 50674855846. The installed Linux package smoke passed. On that exact head, the extracted package matched pinned Codex read-only and workspace-write filesystem effects, plus restricted/enabled TCP and UDP loopback behavior over IPv4 and IPv6, using independent listeners. | Extend matched-host checks to process sessions, resource defaults, timeout, cancellation and recovery. A setup failure or unavailable result fails the check. |
| macOS | The pinned launcher applies the native Seatbelt filesystem and network profile for the selected mode. | Adapted `exec_command` uses `/usr/bin/sandbox-exec`, Codex-derived policy fragments, an empty child environment and a private per-run temporary root. Exact-head native Seatbelt filesystem/network checks and extracted package smoke passed in full-platform run 50674855846. On that exact head, installed Rejentt matched pinned Codex read-only and workspace-write filesystem effects, plus restricted/enabled TCP and UDP loopback behavior over IPv4 and IPv6, using independent listeners. Path-based workspace and captured-path checks still need mutation-race review. | Extend matched-host checks to process sessions, resource defaults, timeout, cancellation and recovery. |
| Windows backend selection | The pinned implementation supports native restricted-token execution and can explicitly select MXC ProcessContainer when the host probe and policy permit it. Explicit selection is strict; backend failure does not fall back. | Rejentt integrates its adapted native Windows sandbox. The pinned MXC adapter source is present in the vendor snapshot but is not built or selectable. Native filesystem/network/cancellation/cleanup and post-cleanup host-state checks passed in both exact-head PR Verify run 50674456576 and full-platform run 50674855846. Windows package smoke passed in both runs. An older required PR head had a residual sandbox LSA logon after the 30-second drain; its difference from current passes is unexplained. | Implement and verify selectable MXC where supported; prove a selected backend failure cannot launch through another backend. Verify session drain and complete host cleanup on the exact head. |
| Modes and policy | Read-only and workspace-write control filesystem access; network restrictions are independent; Full Access is explicit; external sandbox represents a caller-provided outer boundary. | Read-only, workspace-write, explicitly authorized danger-full-access and an explicit external-sandbox selection share the task policy and process authorization gate. The TUI exposes network as a separate session selection and carries it through the same command arguments; it refuses restricted networking with Full Access because that mode has no network enforcement. External mode directly launches only after explicit selection; it does not create or verify an outer boundary, and it is not an automatic fallback. | Verify read-only, workspace-write, explicit Full Access, independent network choices and external-sandbox behavior end-to-end. Demonstrate that selection is trusted host state, no model request can select it, and its payload remains confined by an actual caller-owned boundary. A direct host run without such a boundary is not a pass. |
| Resource and process lifetime | The reference command contract supports yield/resume, interactive sessions, cancellation, and reference output handling. It does not impose mandatory cgroup or systemd prerequisites for ordinary sandboxed commands. | General `exec_command` runs synchronously with bounded output capture, optional wall timeout, and one-shot PTY output. Rejentt's separate host-selected CPU, memory, or process limits are not default requirements. Persistent sessions and interactive stdin are not implemented. | Compare timeout, output, yield/resume, session lifetime, cancellation, process-tree termination and cleanup against the pinned source. Keep optional stricter host-selected resource controls separate from the reference defaults. |
| Packaging and license | Codex supports a compatible system helper and pinned bundled components on supported platforms. | Linux bundles the adapted Bubblewrap source, executable, digest and notices. No Codex installation or runtime dependency is used. Linux/macOS/Windows package acceptance is not yet closed. | Install and execute each supported native package without Codex installed. Verify helper identity, tamper rejection, runtime prerequisites, dependency pins, Apache-2.0 notices and Bubblewrap LGPL source/license obligations. |

All general command backends use the narrower of the host and request wall
limits and enforce the host output cap when selected. A selected CPU, memory
or process count cap currently requires an enforcing backend. General
commands fail before launch when that control is unavailable. The fixed
offline Cargo profile retains its own resource controls.

## Verification evidence and remaining gaps

The latest completed full-platform verification before the current-head run was
against implementation head `bbb5823f990a727dd9fa94fcaf1ea5e30e940309`:

Required PR Verify
[50635818576](https://github.com/rejenttai/rejentt/actions/runs/50635818576)
passed Linux and Windows checks. The native Windows sandbox, cancellation,
cleanup and post-cleanup host-state probe passed initially and on a same-head
Windows rerun. Full-platform Verify and Codex comparison
[50636666524](https://github.com/rejenttai/rejentt/actions/runs/50636666524)
completed successfully on Linux, macOS and Windows. It included native
filesystem/network checks and package smoke. The extracted Rejentt package
matched the built pinned Codex CLI at commit
`68d847b07bcc38a7ca8cbf623f74bb0abefcf962` for `:read-only` and `:workspace`
filesystem effects on the same Linux and macOS hosts. It did not compare
network, process sessions, resource defaults or Windows MXC behavior.

The current-head dependency and license audit
[50635818676](https://github.com/rejenttai/rejentt/actions/runs/50635818676)
passed for the configured locked Cargo graph. That result does not establish
notice completeness or legal clearance for each distribution artifact.

At exact head `0cef92249754af6deb3795c63a1cbfb36dc5e525`, PR Verify
[50674456576](https://github.com/rejenttai/rejentt/actions/runs/50674456576)
completed successfully on Linux and Windows. It passed Linux native filesystem
and network checks with system and bundled Bubblewrap selection, release-profile
bundled-helper checks, Windows native filesystem/network/cancellation/cleanup
and cleanup-retry checks, and the Windows package smoke. It did not run macOS
or the pinned-Codex comparisons.

Full-platform Verify
[50674855846](https://github.com/rejenttai/rejentt/actions/runs/50674855846)
completed successfully on the same exact head. Linux passed native filesystem
and network checks with system and bundled Bubblewrap selection, release-profile
bundled-helper checks, package smoke, and a comparison against the built pinned
Codex CLI. The comparison matched read-only and workspace-write filesystem
effects and restricted/enabled TCP and UDP loopback behavior over IPv4 and IPv6
with independent listeners. macOS passed native Seatbelt checks and package
smoke, and matched the same filesystem and loopback cases against pinned Codex.
Windows passed native filesystem/network, cancellation, cleanup, cleanup-retry,
post-cleanup host-state and package checks. Platform-specific skipped steps are
not counted as passes. Session/yield-resume, broader resource/process comparison,
selectable MXC, strict external-boundary evidence across supported hosts, final
license/package review, and independent review remain open.

An older full-platform run
[50634615101](https://github.com/rejenttai/rejentt/actions/runs/50634615101)
at head `6d3d9420eae97860043a444676b74d3b8a4c0dba` failed closed when a
`RejenttSandboxOff` LSA logon remained beyond the 30-second drain. A required
PR run [50634573571](https://github.com/rejenttai/rejentt/actions/runs/50634573571)
passed cleanup on that older head. Current-head passes do not explain the older
failure; the runtime Windows code was unchanged between those heads, with the
later head adding test-only process diagnostics.

Persistent process sessions, stdin and yield/resume; selectable Windows MXC
behavior; strict external-boundary coverage on supported hosts; broader
matched-host Codex network/resource/process comparison; final package and notice
review; and independent review remain open. The process-session and App Server
integration criteria are not passed by the current one-shot command and
handshake tests. A skipped fixture, unavailable backend, source-only comparison,
or older-head result does not close an acceptance item.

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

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
| Linux | The pinned launcher selects compatible system Bubblewrap or its bundled helper, builds namespace/filesystem/network policy, drops capabilities and applies syscall restrictions. The default sandbox does not require systemd or cgroup resource control. | Adapted Linux `exec_command` and existing contained-run entry points share system-first, bundled-second selection. Rejentt builds pinned Bubblewrap source as `rejentt-bwrap`; packaged images are SHA-256 checked, copied to sealed memfd and retained through launch. Workspace/cwd mounts are descriptor-pinned; protected metadata and external hardlink aliases are read-only; new hardlinks are denied. | On an exact head, force both system and bundled helper paths where supported. Require actual payload start, allowed and denied filesystem/network/syscall effects, protected-path and descendant checks, cleanup, timeout and cancellation. A setup failure or unavailable result fails the check. |
| macOS | The pinned launcher applies the native Seatbelt filesystem and network profile for the selected mode. | Adapted `exec_command` uses `/usr/bin/sandbox-exec`, Codex-derived policy fragments, an empty child environment and a private per-run temporary root. Path-based workspace and captured-path checks still need mutation-race review. | On macOS, require actual payload start and allowed/denied filesystem and network effects, protected paths, child inheritance, timeout/cancellation and cleanup on the exact head. |
| Windows backend selection | The pinned implementation supports native restricted-token execution and can explicitly select MXC ProcessContainer when the host probe and policy permit it. Explicit selection is strict; backend failure does not fall back. | Rejentt's adapted native elevated sandbox is integrated and exercised. The pinned MXC adapter source is present in the vendor snapshot but is not built or selectable. Native teardown remains intermittent: Windows still reported a sandbox LSA logon after the 30-second deadline on two runs of `3fe9c9c`. | On a disposable supported Windows runner, verify each selectable backend against the same filesystem/network cases, record availability and host prerequisites, and prove a selected backend failure does not launch through another backend. Verify session drain and complete host cleanup on the exact head. |
| Modes and policy | Read-only and workspace-write control filesystem access; network restrictions are independent; Full Access is explicit; external sandbox represents a caller-provided outer boundary. | Read-only, workspace-write, explicitly authorized danger-full-access and an explicit external-sandbox selection now share the task policy and process authorization gate. External mode directly launches only after that selection; it does not create or verify an outer boundary, and it is not an automatic fallback. The CLI help, Brain instruction, tool schema, TUI scope menu and parity documentation describe this responsibility. | Verify read-only, workspace-write, explicit Full Access and external-sandbox behavior end-to-end. Demonstrate that selection is trusted host state, no model request can select it, and its payload remains confined by an actual caller-owned boundary. A direct host run without such a boundary is not a pass. |
| Resource and process lifetime | The reference command contract supports yield/resume, interactive sessions, cancellation, and reference output handling. It does not impose mandatory cgroup or systemd prerequisites for ordinary sandboxed commands. | General `exec_command` runs synchronously with a bounded output capture and optional wall timeout. Rejentt's separate host-selected CPU, memory, or process limits are not default requirements. Persistent sessions and PTY are not implemented. | Compare timeout, output, yield/resume, session lifetime, cancellation, process-tree termination and cleanup against the pinned source. Keep optional stricter host-selected resource controls separate from the reference defaults. |
| Packaging and license | Codex supports a compatible system helper and pinned bundled components on supported platforms. | Linux bundles the adapted Bubblewrap source, executable, digest and notices. No Codex installation or runtime dependency is used. Linux/macOS/Windows package acceptance is not yet closed. | Install and execute each supported native package without Codex installed. Verify helper identity, tamper rejection, runtime prerequisites, dependency pins, Apache-2.0 notices and Bubblewrap LGPL source/license obligations. |

All general command backends use the narrower of the host and request wall
limits and enforce the host output cap when selected. A selected CPU, memory
or process count cap currently requires an enforcing backend. General
commands fail before launch when that control is unavailable. The fixed
offline Cargo profile retains its own resource controls.

## Verification evidence and remaining gaps

### Current exact-head evidence

At PR head `c84229db557b3b3c81175252934d503e84a4a0bc`, required PR checks
passed in [run 50617088485](https://github.com/rejenttai/rejentt/actions/runs/50617088485).
The manual full-platform run
[50617092071](https://github.com/rejenttai/rejentt/actions/runs/50617092071)
also passed on native Linux, macOS, and Windows:

- Linux passed the read-only and workspace-write filesystem probes, restricted
  network probe, forced bundled and system Bubblewrap selection, release-profile
  probes, and a caller-owned outer Bubblewrap fixture that denied a host-home
  write while allowing a workspace write.
- macOS passed native Seatbelt filesystem and network probes and the extracted
  package/native PTY smoke check.
- Windows passed native filesystem and network probes, ConPTY output, sandbox
  cleanup retry and post-cleanup host-state verification, and the extracted ZIP
  smoke check.
- Linux and macOS built the pinned Codex commit on the same runners and passed
  the read-only/workspace-write filesystem effect comparison in the installed
  package probes. This comparison does not cover network, resources, process
  lifetime, sessions, or Windows.

These are real native results for this head. They do not prove persistent
process sessions, stdin or yield/resume; Windows MXC selection; cross-platform
external-boundary behavior; broader Codex network/resource/process parity; all
distribution license obligations; or independent review.

At exact head `aef0971545ea732681a549609ab8ebffe15b0eb8`, full-platform
Verify run [50575896901](https://github.com/rejenttai/rejentt/actions/runs/50575896901)
passed native Linux and macOS. Its Windows filesystem/network probes completed,
but cleanup failed twice because LSA still reported an interactive logon
session (`logon type 2`, `session 0`) after Codex's five-second drain deadline.
The emergency retry found the same session, and post-test host-state verification
found remaining installation state. An earlier head had passed Windows with
the same code, so teardown was intermittent.

At exact head `3fe9c9cea75236a8ca26b2acfc7a8c8b27cc5106`, Linux and macOS
passed in full-platform Verify
[50577669528](https://github.com/rejenttai/rejentt/actions/runs/50577669528).
Windows passed the first attempt but failed on retry and in PR Verify
[50577653475](https://github.com/rejenttai/rejentt/actions/runs/50577653475).
Both failures had successful boundary probes and a sandbox logon remaining
after the 30-second cleanup deadline and emergency retry. The native fixture
records the disposable sandbox accounts' logon IDs after each scenario to
identify when a retained logon first appears. Cleanup still returns before
removing protections if the drain fails. No host security policy was changed.

On `95408c84fe0434d6daf505c5031ea6c1b72f993d`, the Windows native fixture
and post-cleanup host-state check passed on two runners in
[PR Verify](https://github.com/rejenttai/rejentt/actions/runs/50580086444) and
[full-platform Verify](https://github.com/rejenttai/rejentt/actions/runs/50580126710).
That change added diagnostics without changing teardown behavior. These passes
do not establish the cause of the earlier failures.

On `eb37dab6b0acc299b74f32b306215b5ab1daf52e`, all three platforms passed
[full-platform Verify](https://github.com/rejenttai/rejentt/actions/runs/50581360212).
The Windows fixture confirmed that a running sandbox payload stopped after its
controller was forcibly terminated. The runner also verified that temporary
accounts, firewall rules, WFP filters, and fixture files were absent after cleanup.

Manual Verify with `full_platforms: true` and `compare_codex_unix: true`
builds the pinned Codex CLI from source on the same Linux and macOS runners
used by the installed Rejentt CLI probes. The Linux reference also builds
the upstream bundled Bubblewrap helper from the same commit. It compares a write attempt in
read-only and workspace-write modes in the same fixture workspace. It checks
that each payload ran and that the observed filesystem effect matches the
policy. This comparison covers those Unix filesystem cases. Windows and
network, resource, and process lifetime comparisons still need evidence.

The first comparison run at `ae2c9e8` did not verify parity. The Linux
reference launcher lacked its bundled helper, and macOS failed to fetch the
pinned V8 dependency. The workflow now builds the Linux reference helper
beside the Codex binary and uses system Git for Cargo's reference fetches.

The full-platform Linux run exercises system helper selection using a
root-owned installation of the pinned Bubblewrap build on the disposable
runner. It runs both native fixtures from a directory without a bundled
helper. Separate fixtures force the verified bundled helper. The system test
covers selection and policy enforcement with this helper version.

Matched-host Codex comparison beyond the tested Unix filesystem cases, external
boundary semantics beyond the tested Linux caller-owned fixture, Windows MXC
selection, persistent command sessions, broader package/license obligations,
and independent review remain open. The matrix above distinguishes exact-head
results from historical evidence; an older-head result does not close a current
acceptance item.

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

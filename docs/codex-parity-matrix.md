# Native sandbox parity matrix

Reference: [OpenAI Codex](https://github.com/openai/codex/tree/68d847b07bcc38a7ca8cbf623f74bb0abefcf962) at commit `68d847b07bcc38a7ca8cbf623f74bb0abefcf962`.
This matrix covers Codex behavior in the sandbox and the affected Rejentt
Runtime, Core, Brain, Harness, Tools, session, and frontend paths needed to
select and enforce it. It does not replace unrelated Rejentt architecture.
Source inspection is not native execution evidence.

| Area | Pinned Codex behavior | Rejentt state | Acceptance evidence |
| --- | --- | --- | --- |
| Runtime connection | The shared Codex execution path carries approval, sandbox, network, resource, and process-lifecycle decisions to one OS backend. Approval policy is independent from sandbox selection. | Rejentt's existing Core/Harness/Tools authorization and process supervisor dispatch `exec_command` to `rejentt-sandbox`. Approval, sandbox, network, and resource policies are separate. Full Access requires trusted explicit selection; missing or failed sandbox setup cannot run the payload outside confinement. CLI and TUI use the shared policy. The optional App Server currently exposes only initialization and has no task or process operation to route through the sandbox. | Exercise each existing execution entry point through the same command path. The App Server's initialization-only contract grants no task capability, so sandbox execution is not applicable there; adding a new process API is outside this migration. |
| Command and session contract | The pinned `exec_command` accepts shell, working directory, PTY selection, yield time, output-token budget, shell, and login options. Long-running commands return session identifiers and `write_stdin` streams output, accepts input, and polls or resumes sessions. | The shared Runtime returns task/turn/generation-bound session IDs and routes `write_stdin` to the process transport started by `exec_command`. Native Linux and macOS sandboxed session tests passed on exact head `bea75104ea69a89504c91810554ad4cdad0ddd33`. The Windows native suite passed session, PTY, cancellation and controller-crash probes on the same-head rerun; the first attempt failed while draining an LSA session. | Exercise ordinary pipes and PTY commands through each shared sandbox path. Verify session IDs are task-bound, stdin and output streaming work, yield/resume preserves process state, and cancellation or session teardown confirms process-tree cleanup on all supported backends. A Full Access-only test is not native-sandbox evidence. |
| Linux | The pinned launcher selects compatible system Bubblewrap or its bundled helper, builds namespace/filesystem/network policy, drops capabilities and applies syscall restrictions. The default sandbox does not require systemd or cgroup resource control. | Adapted `exec_command` and existing contained-run entry points share system-first, bundled-second selection. Rejentt builds pinned Bubblewrap source as `rejentt-bwrap`; packaged images are SHA-256 checked, copied to sealed memfd and retained through launch. Workspace/cwd mounts are descriptor-pinned; protected metadata and external hardlink aliases are read-only; new hardlinks are denied. At exact head `bea75104ea69a89504c91810554ad4cdad0ddd33`, full-platform run [50746850868](https://github.com/rejenttai/rejentt/actions/runs/50746850868) passed native filesystem/network, process-session, helper-selection, release-profile and package checks. The job built pinned Codex and passed the installed same-host filesystem/network comparison. | Extend matched-host checks to process lifetime, output/yield, resource defaults, timeout, cancellation and recovery. A setup failure or unavailable result fails the check. |
| macOS | The pinned launcher applies the native Seatbelt filesystem and network profile for the selected mode. | Adapted `exec_command` uses `/usr/bin/sandbox-exec`, Codex-derived policy fragments, an empty child environment and a private per-run temporary root. At exact head `bea75104ea69a89504c91810554ad4cdad0ddd33`, native Seatbelt filesystem/network and process-session checks, package smoke, and the same-host pinned-Codex filesystem/network effects comparison passed in full-platform run [50746850868](https://github.com/rejenttai/rejentt/actions/runs/50746850868). Exact-host captured-path replacement and broader process/resource semantics remain open. | Complete captured-path mutation review, then extend matched-host checks to process sessions, resource defaults, timeout, cancellation and recovery. |
| Windows backend selection and configuration | The pinned source keeps configured `windows.sandbox` mode separate from local MXC rollout selection. `elevated`, `unelevated`, and `mxc` are supported; `windows.allow_mxc = false` vetoes both explicit and automatic MXC selection. Automatic MXC preference also requires rollout eligibility and a successful native PSEC probe. The restricted-token path rejects filesystem or managed-network policies it cannot enforce; elevated and MXC setup/launch failures do not retry through a weaker backend. | Rejentt exposes strict `auto`, `mxc`, `elevated`, and `unelevated` task choices plus a host-selected `--windows-allow-mxc false` opt-out. `auto` preselects MXC or a ready compatible elevated backend for restricted networking; with networking enabled it selects restricted-token when the resolved filesystem profile is compatible, then MXC or elevated if needed. It checks elevated filesystem compatibility before selection and never retries after backend setup/launch failure. The per-task opt-out has the same enforcement effect as Codex's config veto; Rejentt does not depend on Codex's rollout feature gate. The new path-symbol traversal and mode-validation regressions and native CI fixture are present; exact-head native MXC and matched-host Codex evidence are pending. Earlier backend checks at parent head `bea75104ea69a89504c91810554ad4cdad0ddd33` in [50746850868](https://github.com/rejenttai/rejentt/actions/runs/50746850868) do not prove this revision. | Prove each mode, opt-out, backend selection and fail-closed result on Windows CI, then test filesystem/network boundaries, PTY and pipe sessions, timeout, cancellation, cleanup, crash recovery and host-state restoration. |
| Modes and policy | Read-only and workspace-write control filesystem access; network restrictions are independent; Full Access is explicit; external sandbox represents a caller-provided outer boundary. | Read-only, workspace-write, explicitly authorized danger-full-access and an explicit external-sandbox selection share the task policy and process authorization gate. The TUI exposes network as a separate session selection and carries it through the same command arguments; it refuses restricted networking with Full Access because that mode has no network enforcement. External mode directly launches only after explicit selection; it does not create or verify an outer boundary, and it is not an automatic fallback. | Verify read-only, workspace-write, explicit Full Access, independent network choices and external-sandbox behavior end-to-end. Demonstrate that selection is trusted host state, no model request can select it, and its payload remains confined by an actual caller-owned boundary. A direct host run without such a boundary is not a pass. |
| Resource and process lifetime | The reference command contract supports yield/resume, interactive sessions, cancellation, and bounded output retention. It does not impose mandatory cgroup or systemd prerequisites for ordinary sandboxed commands. | General `exec_command` can yield, retain at most 1 MiB and 50,000 pending chunks per process, accept later stdin, and resume through `write_stdin`. Reaching the retention cap marks output truncated and does not terminate the child. Existing host-selected CPU, memory, or process limits stay separate and are not default requirements. Native sandbox cancellation, timeout, resource and cleanup comparisons remain open on the current head. | Compare timeout, output, yield/resume, session lifetime, cancellation, process-tree termination and cleanup against the pinned source. Keep optional stricter host-selected resource controls separate from the reference defaults. |
| Packaging and license | Codex supports a compatible system helper and pinned bundled components on supported platforms. | Linux bundles the adapted Bubblewrap source, executable, digest and notices. No Codex installation or runtime dependency is used. Linux/macOS/Windows package acceptance is not yet closed. | Install and execute each supported native package without Codex installed. Verify helper identity, tamper rejection, runtime prerequisites, dependency pins, Apache-2.0 notices and Bubblewrap LGPL source/license obligations. |

All general command backends use the narrower of the host and request wall
limits and bound captured output when an output cap is selected; the child
continues running after captured output reaches that cap. A selected CPU, memory
or process count cap currently requires an enforcing backend. General
commands fail before launch when that control is unavailable. The fixed
offline Cargo profile retains its own resource controls.

## Verification evidence and remaining gaps

At exact head `bea75104ea69a89504c91810554ad4cdad0ddd33`, PR checks passed,
including the MSRV job after a same-head rerun. Full-platform Verify
[50746850868](https://github.com/rejenttai/rejentt/actions/runs/50746850868)
completed successfully after its failed Windows job was rerun. Linux and macOS
built pinned Codex and passed installed native filesystem/network comparisons.
Native Linux helper, session and package checks passed; macOS native session and
package checks passed. Windows native filesystem/network, session, timeout,
cancellation, controller-crash and cleanup-retry probes passed on the rerun,
including the workflow's post-cleanup host-state assertions. The first Windows
attempt left an LSA session after controller crash, so the intermittent cleanup
failure is still unresolved rather than counted as a pass.

Exact-head matched-host process and resource comparisons, strict
external-boundary coverage on supported hosts, complete macOS path-mutation
verification, final package/notice review, independent review, and Windows
controller-crash cleanup plus WFP-state restoration remain open. A skipped
fixture, unavailable backend, source-only comparison, or older-head result does
not close an acceptance item. The App Server currently exposes no task or
process operation, so there is no existing sandbox execution path to integrate
there; this PR does not add a new App Server API.

Current PR head `b95a1059f0774289304a313df8f9edf13a94c3bc` has exact-head PR
checks in progress. Audit, Coverage, MSRV, and Ubuntu install rehearsal passed;
CodeQL and PR Verify are still running. Full-platform Linux, macOS, and Windows
qualification with pinned Codex references is in progress in
[run 50867272511](https://github.com/rejenttai/rejentt/actions/runs/50867272511),
including the temporary Windows 11 native MXC check. No full-platform pass or
final parity claim is made yet. The previous Windows 11 attempt observed a WFP
inventory change after cleanup; the deadline mismatch is fixed, and the WFP
host-state comparison remains enabled.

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

# Native sandbox parity matrix

Reference: [OpenAI Codex](https://github.com/openai/codex/tree/68d847b07bcc38a7ca8cbf623f74bb0abefcf962) at commit `68d847b07bcc38a7ca8cbf623f74bb0abefcf962`.
This matrix covers Codex behavior in the sandbox and the affected Rejentt
Runtime, Core, Brain, Harness, Tools, session, and frontend paths needed to
select and enforce it. It does not replace unrelated Rejentt architecture.
Source inspection is not native execution evidence.

| Area | Pinned Codex behavior | Rejentt state | Acceptance evidence |
| --- | --- | --- | --- |
| Runtime connection | The shared Codex execution path carries approval, sandbox, network, resource, and process-lifecycle decisions to one OS backend. Approval policy is independent from sandbox selection. | Rejentt's existing Core/Harness/Tools authorization and process supervisor dispatch `exec_command` to `rejentt-sandbox`. Approval, sandbox, network, and resource policies are separate. Full Access requires trusted explicit selection; missing or failed sandbox setup cannot run the payload outside confinement. CLI and TUI use the shared policy. The optional App Server currently exposes only initialization and has no task or process operation to route through the sandbox. | Exercise each existing execution entry point through the same command path. The App Server's initialization-only contract grants no task capability, so sandbox execution is not applicable there; adding a new process API is outside this migration. |
| Command and session contract | The pinned `exec_command` accepts shell, working directory, PTY selection, yield time, output-token budget, shell, and login options. Long-running commands return session identifiers and `write_stdin` streams output, accepts input, and polls or resumes sessions. | The shared Runtime returns task/turn/generation-bound session IDs and routes `write_stdin` to the process transport started by `exec_command`. Native Linux/macOS/Windows session and PTY checks passed on exact head `0635127d5c7cb23ba74c788ccb766502dd51cde4` in full-platform run [50901111363](https://github.com/rejenttai/rejentt/actions/runs/50901111363). Windows also passed cancellation and controller-crash probes. | The native session contract passed. Matched-host Codex process-lifecycle comparison remains open; current same-host Codex comparison covers filesystem and network effects. |
| Linux | The pinned launcher selects compatible system Bubblewrap or its bundled helper, builds namespace/filesystem/network policy, drops capabilities and applies syscall restrictions. The default sandbox does not require systemd or cgroup resource control. | Adapted `exec_command` and existing contained-run entry points share system-first, bundled-second selection. Rejentt builds pinned Bubblewrap source as `rejentt-bwrap`; packaged images are SHA-256 checked, copied to sealed memfd and retained through launch. Workspace/cwd mounts are descriptor-pinned; protected metadata and external hardlink aliases are read-only; new hardlinks are denied. At exact head `0635127d5c7cb23ba74c788ccb766502dd51cde4`, full-platform run [50901111363](https://github.com/rejenttai/rejentt/actions/runs/50901111363) passed native filesystem/network, process-session, helper-selection, release-profile and package checks and same-host pinned-Codex filesystem/network comparisons. | Extend matched-host checks to process lifetime, output/yield, resource defaults, timeout, cancellation and recovery. A setup failure or unavailable result fails the check. |
| macOS | The pinned launcher applies the native Seatbelt filesystem and network profile for the selected mode. | Adapted `exec_command` uses `/usr/bin/sandbox-exec`, Codex-derived policy fragments, an empty child environment and a private per-run temporary root. Exact-head full-platform run [50901111363](https://github.com/rejenttai/rejentt/actions/runs/50901111363) passed native Seatbelt filesystem/network and process-session checks, package smoke, and same-host pinned-Codex filesystem/network effects. Native tests also passed captured-path replacement, symlink-race, hardlink, and protected-path rename checks. | Extend matched-host checks to process sessions, resource defaults, timeout, cancellation and recovery. |
| Windows backend selection and configuration | The pinned source keeps configured `windows.sandbox` mode separate from local MXC rollout selection. `elevated`, `unelevated`, and `mxc` are supported; `windows.allow_mxc = false` vetoes both explicit and automatic MXC selection. Automatic MXC preference also requires rollout eligibility and a successful native PSEC probe. The restricted-token path rejects filesystem or managed-network policies it cannot enforce; elevated and MXC setup/launch failures do not retry through a weaker backend. | Rejentt supports strict `auto`, `mxc`, `elevated`, and `unelevated` task choices, plus Codex-compatible per-user `[windows] sandbox` and `allow_mxc` settings. Task flags override those preferences; `auto` checks native availability and resolved policy compatibility, and never retries after setup or launch failure. The native MXC path uses `mxc_sdk::v1::probe`; explicit MXC is unavailable when the host probe or host-selected opt-out fails. Rejentt's automatic mode is its host-compatibility policy and does not reproduce Codex's server-side `prefer_mxc` rollout gate. Exact-head full run `50901111363` built pinned Codex and passed native MXC filesystem/network/session/lifecycle/crash checks and WFP cleanup. PR run `50901083758` passed on rerun after one initial WFP inventory-churn failure. | Test the supported backend modes, opt-out, configuration precedence, and fail-closed results on additional Windows versions and privilege levels. |
| Modes and policy | Read-only and workspace-write control filesystem access; network restrictions are independent; Full Access is explicit; external sandbox represents a caller-provided outer boundary. | Read-only, workspace-write, explicitly authorized danger-full-access and an explicit external-sandbox selection share the task policy and process authorization gate. The TUI exposes network as a separate session selection and carries it through the same command arguments; it refuses restricted networking with Full Access because that mode has no network enforcement. External mode directly launches only after explicit selection; it does not create or verify an outer boundary, and it is not an automatic fallback. | Exact-head Linux full-platform run passed the external sandbox's caller-owned boundary check. Broader external-boundary evidence on macOS and Windows remains open. |
| Resource and process lifetime | The reference command contract supports yield/resume, interactive sessions, cancellation, and bounded output retention. It does not impose mandatory cgroup or systemd prerequisites for ordinary sandboxed commands. | General `exec_command` can yield, retain at most 1 MiB and 50,000 pending chunks per process, accept later stdin, and resume through `write_stdin`. Reaching the retention cap marks output truncated and does not terminate the child. Existing host-selected CPU, memory, or process limits stay separate and are not default requirements. Exact-head native sessions, timeout, cancellation, output-limit and cleanup checks passed on applicable platforms. | Matched-host Codex comparisons for output, yield/resume, session lifetime, cancellation, process-tree termination and resource defaults remain open; keep optional stricter host-selected resource controls separate from the reference defaults. |
| Packaging and license | Codex supports a compatible system helper and pinned bundled components on supported platforms. | Linux bundles the adapted Bubblewrap source, executable, digest and notices. No Codex installation or runtime dependency is used. | Exact-head Linux/macOS/Windows package smoke tests and locked dependency checks passed in full-platform run `50901111363`. Final independent review of notices, dependency pins, and Bubblewrap LGPL source obligations remains open. |

All general command backends use the narrower of the host and request wall
limits and bound captured output when an output cap is selected; the child
continues running after captured output reaches that cap. A selected CPU, memory
or process count cap currently requires an enforcing backend. General
commands fail before launch when that control is unavailable. The fixed
offline Cargo profile retains its own resource controls.

## Verification evidence and remaining gaps

Exact-head full-platform run
[50901111363](https://github.com/rejenttai/rejentt/actions/runs/50901111363)
passed on `0635127d5c7cb23ba74c788ccb766502dd51cde4`. Linux, macOS and Windows
all built the pinned Codex reference and passed native platform checks and
same-host filesystem/network comparisons. macOS additionally passed native
workspace-path replacement and symlink-race checks. Windows additionally
passed the native MXC fixture, controller-crash probe, and post-run account,
ACL, firewall and WFP state checks.

PR-triggered run
[50901083758](https://github.com/rejenttai/rejentt/actions/runs/50901083758)
passed after rerunning the failed Windows job. Its first attempt passed the
native MXC fixture but failed the WFP host-inventory assertion during object
churn. The full-platform run and PR rerun on that exact head both passed the
before/after WFP assertion. The initial failure remains recorded.

Matched-host process/resource parity, broader external-boundary scenarios,
matched approval and escalation behavior, final package/notice review, and
independent human review remain open. A
skipped fixture, unavailable backend, source-only comparison, or older-head
result does not close an acceptance item. The App Server currently exposes no
task or process operation, so there is no existing sandbox execution path to
integrate there; this PR does not add a new App Server API.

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

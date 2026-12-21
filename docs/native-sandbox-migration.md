# Native sandbox migration

## Objective and scope

Adapt the pinned Codex native sandbox mechanisms into Rejentt's existing
`crates/rejentt-sandbox` and keep the adapted code Rejentt-owned. Update the
affected shared Runtime, Core, Brain, Harness, Tools, process/session and
frontend paths so the selected sandbox policy reaches the native backend from
the real execution entry points.

This work adapts the components needed for sandbox parity and does not replace
unrelated Rejentt architecture or import Codex's agent runtime, CLI, account or
API. It does not require upstream synchronization. Approval, sandbox mode,
network policy and resource policy remain separate decisions carried through
the shared execution contract.

The host-owned authorization decision remains authoritative. Missing controls
or setup failure fail closed before payload execution. Full Access requires
trusted explicit selection and cannot be selected by model output or used as an
automatic fallback. No Host Security Policy changes are authorized by this
migration.

## Fixed acceptance endpoint

The PR is ready for independent review only when every row is evidenced on one
exact head. Runtime changes cover the affected execution path needed for
Codex-compatible process and sandbox behavior; unrelated Rejentt capabilities
remain outside this migration.

| Checkpoint | Required result |
| --- | --- |
| Reference and provenance | Pin Codex commit `68d847b07bcc38a7ca8cbf623f74bb0abefcf962`; record adapted source paths, helper/dependency versions, host prerequisites, license duties, and deliberate differences. |
| Integrated authorization and execution | Trace the actual Brain/Harness/Core/Tools path through the shared Runtime and existing execution entry points. Prove approval remains separate from sandbox, network, and resource policy; scoped authorization, escalation/retry, interactive PTY and persistent process/session lifecycle, output, timeout, cancellation and cleanup reach one selected backend. No frontend-owned authorization, duplicate dispatcher, or unrestricted fallback. The optional App Server currently exposes initialization only and has no task or process operation, so sandbox execution is not applicable there; this migration does not introduce a new App Server API. |
| Linux | Rejentt adapts Bubblewrap selection and launch policy, filesystem and network policy, helper compatibility, seccomp rules, and bundled Bubblewrap build. General `exec_command` and contained-run share one resolver. The helper is opened without following symlinks, checked against its build-time SHA-256 pin, copied to sealed memfd, and retained through process creation. Exact-head full-platform run `50901111363` passed native system/bundled helper selection, filesystem/network boundaries, process-session checks, release-profile/package smoke, and same-host pinned-Codex filesystem/network comparisons. |
| macOS | Rejentt adapts the pinned Seatbelt policy fragments for `/usr/bin/sandbox-exec`; each run clears the child environment and receives a private temporary root. The exact-head native fixture also checks captured workspace replacement and symlink races, hardlink denial, and protected-path rename behavior. Full-platform run `50901111363` passed native filesystem/network and process-session checks, an extracted package/PTY smoke test, and same-host pinned-Codex filesystem/network comparisons. |
| Windows | Shared `exec_command` selects among MXC, elevated, and restricted-token backends before payload launch. Automatic selection checks native availability and policy compatibility; setup or launch failure does not retry through weaker isolation. Exact-head full-platform run `50901111363` built pinned Codex for Windows, passed native MXC filesystem, network, session, timeout, cancellation, output-limit and crash-recovery checks, matched Codex's read-only/workspace-write and restricted TCP host-loopback effects, and passed post-run account, ACL, firewall, and WFP state verification. PR run `50901083758` first failed its WFP inventory check during transient object churn, then passed when the failed job was rerun on the same head. No developer machine or Host Security Policy has been changed. |
| Comparative parity | Exact-head same-host Codex comparisons passed for read-only/workspace-write filesystem effects on all three platforms. Linux/macOS also matched restricted/enabled TCP/UDP loopback effects; Windows matched restricted TCP host-loopback denial. Windows enabled-network/UDP and broader process, approval/escalation, output-limit, timeout and resource-default comparisons remain open. |
| Regression, dependency and license | Exact-head locked builds, platform package smoke tests, dependency checks and bundled notices passed in full-platform run `50901111363`. A separate final source/dependency/license review remains open. |
| Final review | Full-platform run `50901111363` and the rerun of PR-triggered run `50901083758` passed at exact head `0635127d5c7cb23ba74c788ccb766502dd51cde4`; the first PR attempt failed once on transient WFP inventory churn. Independent review remains open. `SandboxUnavailable`, setup failure, skipped fixtures, or older-head results are not passes. Keep the Product PR Draft until all required evidence and review are complete. |

## Capability comparison matrix

This matrix separates source-level alignment from matched-host evidence. A row is
not accepted by source inspection or a green generic build alone.

| Capability | Pinned Codex baseline | Rejentt adaptation | Evidence status at head `0635127d5c7cb23ba74c788ccb766502dd51cde4` |
| --- | --- | --- | --- |
| Host detection and backend selection | Linux selects system or bundled Bubblewrap from host capability; macOS uses Seatbelt; Windows resolves configured `mxc`, `elevated`, or `unelevated` backends and probes availability. | Rejentt selects before spawn, honors per-task choices over user config, and fails closed on explicit backend/setup failure. It does not require MXC on every Windows host. | Native backends and pinned Codex builds passed on the three matched GitHub-hosted platforms in exact-head full run `50901111363`; the rerun of PR Verify `50901083758` also passed. Its first WFP check failed once on transient inventory churn. |
| Filesystem policy | The pinned implementation applies each platform's read-only/workspace-write rules and protected-path handling at the OS boundary. | Adapted Bubblewrap, Seatbelt, and MXC policy runs through the shared execution contract; captured workspace identity and protected paths are checked in the launch path. | Exact-head native allow/deny effects and same-host Codex comparisons passed on Linux, macOS, and Windows in run `50901111363`. macOS also passed captured-path replacement and symlink-race checks. |
| Network policy | Codex's platform backend enforces the resolved network mode, including native process-container filtering on Windows. | Rejentt carries network policy separately from approval and sandbox selection; backend selection fails if the chosen backend cannot enforce it. | In exact-head run `50901111363`, Linux/macOS matched Codex restricted/enabled TCP/UDP loopback behavior in read-only and workspace-write; Windows matched restricted TCP host-loopback denial. Windows enabled-network and UDP parity remain open. WFP state matched after cleanup in the full-platform run and the PR rerun; one earlier PR attempt failed on transient inventory churn. |
| Process, PTY, and sessions | The reference command path supports direct argv, interactive I/O and persistent process control under its selected sandbox. | One shared process-session path carries stdin, PTY, yield/resume, timeout, cancellation, process-tree cleanup, bounded output and sandbox evidence. | Native Linux/macOS/Windows session and PTY checks passed on exact head. Windows additionally passed timeout, cancellation, output-cap, descendant-termination and controller-crash checks. Matched Codex lifecycle parity beyond tested filesystem/network effects remains open. |
| Approval and authorization | Codex separates approval modes/rules from sandbox selection and resolves scoped requests before execution. | Host-owned authorization remains the sole execution authority; approval, sandbox, network and resource decisions are separate. Frontends relay the shared contract. | Existing regression tests passed in the full-platform run. Matched-host approval and escalation/retry behavior has not yet been established end to end. |
| Resource and cancellation behavior | The pinned process contract defines timeout, output, yield/resume and termination semantics without requiring unrelated host services. | Rejentt retains selected host resource policy and process cleanup while avoiding mandatory systemd/cgroup prerequisites on the parity path. | Native session, timeout and cancellation regressions passed. Matched Codex output-limit, timeout and resource-exhaustion scenarios remain open. |
| Failure and cleanup | Backend availability and launch failures remain typed outcomes; an unavailable backend is not successful execution. | Explicit failures do not fall back to a weaker backend; Windows test cleanup removes only newly observed, unreferenced WFP registrations and exact-name sandbox firewall rules, then checks full post-cleanup state. | Full-platform run `50901111363` and the same-head rerun of PR Verify `50901083758` passed native Windows cleanup and before/after host-state checks. The first PR attempt failed once due WFP inventory churn; the check remains fail-closed. |
| Package and license | Codex source is Apache-2.0; Bubblewrap and other dependencies retain their own required notices/source duties. | Adapted source and helper notices are included in standalone platform bundles; Codex runtime installation is not required. | Linux/macOS/Windows package smoke tests and locked dependency checks passed in exact-head full run `50901111363`; final independent license/dependency review remains open. |

OpenCode is not used as a native sandbox parity reference. Its [security document at commit
`13761bd53ec34aa971ced34d2ca9cbfefc1de9bb`](https://github.com/anomalyco/opencode/blob/13761bd53ec34aa971ced34d2ca9cbfefc1de9bb/SECURITY.md)
says the agent is not sandboxed and that its permission prompts are a UX
feature rather than security isolation.

## Pinned source and adaptation

The source baseline is OpenAI Codex commit
[`68d847b07bcc38a7ca8cbf623f74bb0abefcf962`](https://github.com/openai/codex/tree/68d847b07bcc38a7ca8cbf623f74bb0abefcf962).
The relevant source areas are `codex-rs/sandboxing`,
`codex-rs/linux-sandbox`, `codex-rs/bwrap`,
`codex-rs/windows-sandbox-rs`, `codex-rs/mxc-sandbox`, and the platform policy
files. Codex is Apache-2.0. The source archive and each platform bundle carry
the upstream attribution in [NOTICE](../NOTICE). The pinned Bubblewrap source retains its LGPL
license and must ship with the corresponding source and notices.

| Platform | Adaptation and remaining gap |
| --- | --- |
| Linux | Rejentt adapts Bubblewrap selection and launch policy, filesystem and network policy, helper compatibility, seccomp rules, and bundled Bubblewrap build. The general `exec_command` path and existing contained-run entry point share one resolver. The bundled helper is opened without following symlinks, checked against a build-time SHA-256 pin, copied to sealed memfd and retained across process creation. Descriptor-pinned workspace/cwd mounts and protected metadata/hardlink handling are Rejentt's integration with its existing process supervisor. Exact-head full-platform run `50901111363` passed native system/bundled helper, filesystem/network boundary, release-profile/package checks, and same-host pinned-Codex filesystem/network comparisons. |
| macOS | Rejentt adapts the pinned Seatbelt base, filesystem, platform-default and network policy fragments for `/usr/bin/sandbox-exec`. The child environment is cleared and each run receives a private temporary root. Exact-head full-platform run `50901111363` passed native Seatbelt, package, path-mutation, process-session, and same-host pinned-Codex filesystem/network effect comparisons. |
| Windows | The shared `exec_command` path can choose MXC, elevated, or restricted-token execution before spawn when that backend can enforce the selected filesystem and network policy. Explicit choices do not retry through another backend, and a backend setting combined with Full Access or external sandbox mode is rejected. MXC translates workspace-root symbols through the shared scoped-path resolver, so an absolute, traversal or cross-drive subpath cannot grant access beyond a captured root. Exact-head full-platform run `50901111363` passed native MXC, read-only/workspace-write and restricted TCP-loopback comparison with pinned Codex, process lifecycle/crash checks, and post-run host-state verification. The first PR attempt `50901083758` failed WFP inventory verification once; the same-head rerun passed. No developer machine or Host Security Policy has been changed. |

## Verification evidence and open acceptance

Exact-head full-platform run
[50901111363](https://github.com/rejenttai/rejentt/actions/runs/50901111363)
passed native Linux, macOS and Windows checks, platform package smoke tests,
and same-host pinned-Codex filesystem/network comparisons. Windows built the
pinned Codex executable, matched read-only/workspace-write filesystem effects
and restricted TCP host-loopback denial, passed session/lifecycle/crash-recovery probes, and restored captured
account, ACL, firewall and WFP state. macOS passed native Seatbelt path-mutation
and process-session checks. Linux passed system/bundled Bubblewrap selection,
filesystem/network/process checks and extracted-package smoke.

PR-triggered run
[50901083758](https://github.com/rejenttai/rejentt/actions/runs/50901083758)
on the same head passed after rerunning the failed Windows job. Its first
attempt passed the native MXC fixture but failed the WFP before/after inventory
check during object churn. Full-platform and rerun checks on the same exact
head both passed. The verifier still fails closed, and the isolated initial
failure remains noted rather than treated as success.

Open acceptance evidence includes matched-host process and resource-default
comparisons, broader external-boundary scenarios, matched approval/escalation behavior, final independent
package/license review, and independent human review. The WFP verifier
normalizes ephemeral object handles, checks provider/sublayer/context
references, and removes only newly observed unreferenced registrations and
exact-name sandbox firewall rules on the temporary runner. One full-platform
run passed complete post-cleanup state verification; one PR-triggered run on
the same head failed on WFP inventory churn, so reproducibility remains open.
The
App Server currently exposes initialization only and has no task or process
operation, so there is no existing sandbox execution route to connect; this PR
does not create one. A skipped fixture, unavailable backend, setup failure, or
stale-head result does not pass its acceptance criterion.

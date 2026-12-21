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
| Linux | Rejentt adapts Bubblewrap selection and launch policy, filesystem and network policy, helper compatibility, seccomp rules, and bundled Bubblewrap build. The general `exec_command` path and existing contained-run entry point share one resolver. The bundled helper is opened without following symlinks, checked against a build-time SHA-256 pin, copied to sealed memfd and retained across process creation. Descriptor-pinned workspace/cwd mounts and protected metadata/hardlink handling are Rejentt integration with its existing process supervisor. Parent-head system/bundled helper, native filesystem/network boundary, release-profile, package and pinned-Codex comparisons passed in full-platform run 50746850868. The current head's full-platform result is pending. |
| macOS | Rejentt adapts the pinned Seatbelt base, filesystem, platform-default and network policy fragments for `/usr/bin/sandbox-exec`. The child environment is cleared and each run receives a private temporary root. Parent-head native Seatbelt, installed-package and pinned-Codex filesystem/network comparisons passed in full-platform run 50746850868. The current head also pins workspace/cwd identity through directory descriptors and checks it in the child immediately before `sandbox-exec`; exact-head native race and process/resource verification is pending. |
| Windows | The shared Windows `exec_command` path selects among MXC, the elevated sandbox, and the restricted-token backend before payload launch. Automatic selection considers native availability and whether the resolved filesystem and network policy are enforceable; it never retries through a weaker backend after setup or launch failure. Explicit backend selection is strict and applies only to managed read-only or workspace-write mode. The shared process-session manager carries pipes, PTY, stdin, yield/resume, timeout, cancellation and cleanup. A portable policy regression materializes `:project_roots` only beneath host-captured workspace roots; an invalid subpath fails before launch. Parent-head evidence from run 50746850868 does not establish this revision. The current head extends the crash-probe deadline beyond readiness; native Windows and pinned-Codex results are pending. No developer machine or Host Security Policy has been changed. |
| Comparative parity | Run pinned Codex and Rejentt with equivalent host, modes, defaults and inputs; verify actual payload effects and report all mismatches and unsupported cases. Source comparison alone is insufficient. |
| Regression, dependency and license | Existing authorization, execution outcome, cleanup/recovery and selected stricter Rejentt policies remain regression anchors. The adapter pins the MXC source and records its MIT license; the Windows bundle now includes that license notice. Exact-head dependency, MSRV, bundle and license checks remain open. |
| Final review | Required exact-head CI is green and independent review is complete. `SandboxUnavailable`, setup failure, skipped fixtures, or results from an older head are not passes. Keep the Product PR Draft until then. |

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
| Linux | Rejentt adapts Bubblewrap selection and launch policy, filesystem and network policy, helper compatibility, seccomp rules, and bundled Bubblewrap build. The general `exec_command` path and existing contained-run entry point share one resolver. The bundled helper is opened without following symlinks, checked against a build-time SHA-256 pin, copied to sealed memfd and retained across process creation. Descriptor-pinned workspace/cwd mounts and protected metadata/hardlink handling are Rejentt's integration with its existing process supervisor. Exact-head system/bundled helper, native filesystem/network boundary, release-profile and package checks passed in full-platform run 50746850868. Direct pinned-Codex comparison is not exact-head evidence.  |
| macOS | Rejentt adapts the pinned Seatbelt base, filesystem, platform-default and network policy fragments for `/usr/bin/sandbox-exec`. The child environment is cleared and each run receives a private temporary root. Exact-head native Seatbelt and package checks passed in full-platform run 50746850868. The installed package matched pinned Codex allowed and denied filesystem/network effects in that run. Existing captured-path replacement and broader process/resource checks remain open.  |
| Windows | The shared `exec_command` path can choose MXC, elevated, or restricted-token execution before spawn when that backend can enforce the selected filesystem and network policy. Explicit choices do not retry through another backend, and a backend setting combined with Full Access or external sandbox mode is rejected. MXC translates workspace-root symbols through the shared scoped-path resolver, so an absolute, traversal or cross-drive subpath cannot grant access beyond a captured root. New exact-head native Windows and matched-host Codex evidence is pending; parent-head evidence from run 50746850868 does not establish this revision. No developer machine or Host Security Policy has been changed. |

## Verification evidence and open acceptance

At parent head `bea75104ea69a89504c91810554ad4cdad0ddd33`, full-platform Verify
[50746850868](https://github.com/rejenttai/rejentt/actions/runs/50746850868)
completed successfully after a failed Windows job was rerun on that same head. Full-platform verification exercised native Linux
Bubblewrap, macOS Seatbelt and Windows sandbox paths. macOS allowed/denied
filesystem and network effects matched the pinned Codex comparison. Linux native
filesystem/network, system and bundled helper selection, release-profile and
package checks passed, but the direct Linux Codex comparison is from an older
head and is not exact-head evidence. Windows native execution, cancellation,
cleanup retry, package and host-state checks passed in the full-platform run.
The first Windows Verify attempt at this head observed a leftover LSA session
after controller crash; a same-head rerun passed. This remains unresolved
lifecycle variance, not a closed crash-recovery case. Changes after that head
integrate the MXC SDK into the shared command and session path; portable policy
tests pass, but no exact-head native MXC CI evidence exists yet.

The current PR head is
`b95a1059f0774289304a313df8f9edf13a94c3bc`. Exact-head PR checks are in
progress: Audit, Coverage, MSRV, and Ubuntu install rehearsal passed; CodeQL
and PR Verify are still running. Full-platform Linux, macOS and Windows
verification with pinned Codex references is running in
[50867272511](https://github.com/rejenttai/rejentt/actions/runs/50867272511),
including native Windows 11 MXC execution and host-state checks. No full
platform or final parity pass is claimed yet.

Open acceptance evidence includes exact-head matched-host process and resource
comparisons, strict external-boundary coverage on supported hosts, complete
macOS path-mutation verification, Windows crash-cleanup and WFP host-state
restoration, final package and notice review, and independent review. The
App Server currently exposes initialization only and has no task or process
operation, so there is no existing sandbox execution route to connect; this PR
does not create one. A skipped fixture, unavailable backend, setup failure, or
stale-head result does not pass its acceptance criterion.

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
| Windows | The shared Windows `exec_command` path selects among MXC, the elevated sandbox, and the restricted-token backend before payload launch. Automatic selection checks native availability and whether the resolved filesystem and network policy are enforceable; it never retries after setup or launch failure. Explicit selection supports the Codex-compatible `mxc`, `elevated`, and `unelevated` config values, with per-task flags overriding the ordinary user config. The shared process-session manager carries pipes, PTY, stdin, yield/resume, timeout, cancellation and cleanup. The native MXC fixture passed at parent head `cb1dcd7c19f7a92e9850028df622c73f04c4461c`, but the final WFP inventory check failed; this does not prove host-state restoration. The current patch adds category-only WFP diagnostics without exposing raw host policy or relaxing the check. No developer machine or Host Security Policy has been changed. |
| Comparative parity | Run pinned Codex and Rejentt with equivalent host, modes, defaults and inputs; verify actual payload effects and report all mismatches and unsupported cases. Source comparison alone is insufficient. |
| Regression, dependency and license | Existing authorization, execution outcome, cleanup/recovery and selected stricter Rejentt policies remain regression anchors. The adapter pins the MXC source and records its MIT license; the Windows bundle now includes that license notice. Exact-head dependency, MSRV, bundle and license checks remain open. |
| Final review | Required exact-head CI is green and independent review is complete. `SandboxUnavailable`, setup failure, skipped fixtures, or results from an older head are not passes. Keep the Product PR Draft until then. |

## Capability comparison matrix

This matrix separates source-level alignment from matched-host evidence. A row is
not accepted by source inspection or a green generic build alone.

| Capability | Pinned Codex baseline | Rejentt adaptation | Evidence status at head `f6f4bae` |
| --- | --- | --- | --- |
| Host detection and backend selection | Linux selects system or bundled Bubblewrap from host capability; macOS uses Seatbelt; Windows resolves configured `mxc`, `elevated`, or `unelevated` backends and probes availability. | Rejentt selects before spawn, honors per-task choices over user config, and fails closed on explicit backend/setup failure. It does not require MXC on every Windows host. | Windows configuration tests passed. Full-platform run `50885961243` built the pinned Codex source on Linux, macOS, and Windows and ran the selected native backends; repeat on the final head is pending. |
| Filesystem policy | The pinned implementation applies each platform's read-only/workspace-write rules and protected-path handling at the OS boundary. | Adapted Bubblewrap, Seatbelt, and MXC policy runs through the shared execution contract; captured workspace identity and protected paths are checked in the launch path. | Native filesystem allow/deny effects and matched Codex comparisons passed on all three platforms in run `50885961243`; exact final-head rerun is pending. |
| Network policy | Codex's platform backend enforces the resolved network mode, including native process-container filtering on Windows. | Rejentt carries network policy separately from approval and sandbox selection; backend selection fails if the chosen backend cannot enforce it. | TCP/UDP loopback effects matched Codex for read-only and workspace-write on Linux, macOS, and Windows in run `50885961243`. The PR-triggered Windows host-state check also exposed intermittent WFP inventory churn, so final cleanup verification remains open. |
| Process, PTY, and sessions | The reference command path supports direct argv, interactive I/O and persistent process control under its selected sandbox. | One shared process-session path carries stdin, PTY, yield/resume, timeout, cancellation, process-tree cleanup, bounded output and sandbox evidence. | Native Linux/macOS/Windows process-session and PTY checks passed in run `50885961243`. Matched Codex lifecycle parity beyond the tested filesystem/network command cases remains open. |
| Approval and authorization | Codex separates approval modes/rules from sandbox selection and resolves scoped requests before execution. | Host-owned authorization remains the sole execution authority; approval, sandbox, network and resource decisions are separate. Frontends relay the shared contract. | Existing regression tests passed in the full-platform run. Matched-host approval and escalation/retry behavior has not yet been established end to end. |
| Resource and cancellation behavior | The pinned process contract defines timeout, output, yield/resume and termination semantics without requiring unrelated host services. | Rejentt retains selected host resource policy and process cleanup while avoiding mandatory systemd/cgroup prerequisites on the parity path. | Native session, timeout and cancellation regressions passed. Matched Codex output-limit, timeout and resource-exhaustion scenarios remain open. |
| Failure and cleanup | Backend availability and launch failures remain typed outcomes; an unavailable backend is not successful execution. | Explicit failures do not fall back to a weaker backend; Windows test cleanup is restricted to newly observed, unreferenced WFP provider, sublayer and context objects plus newly added firewall rules with exact sandbox-source names, then verifies post-cleanup policy. | Exact-head PR run `50895756706` at `85b326d` passed the native MXC fixture and WFP host-state cleanup. Run `50897754147` at `edab4f4` found additional provider-context and firewall-state drift. The current patch adds reference-checked cleanup for those cases; exact-head native validation is pending. |
| Package and license | Codex source is Apache-2.0; Bubblewrap and other dependencies retain their own required notices/source duties. | Adapted source and helper notices are included in standalone platform bundles; Codex runtime installation is not required. | Linux/macOS/Windows package smoke tests and locked dependency checks passed in run `50885961243`; final independent license and dependency review is open. |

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
| Linux | Rejentt adapts Bubblewrap selection and launch policy, filesystem and network policy, helper compatibility, seccomp rules, and bundled Bubblewrap build. The general `exec_command` path and existing contained-run entry point share one resolver. The bundled helper is opened without following symlinks, checked against a build-time SHA-256 pin, copied to sealed memfd and retained across process creation. Descriptor-pinned workspace/cwd mounts and protected metadata/hardlink handling are Rejentt's integration with its existing process supervisor. Full-platform run `50885961243` passed native system/bundled helper, filesystem/network boundary, release-profile/package checks, and same-host pinned-Codex effect comparisons. Final-head rerun remains pending. |
| macOS | Rejentt adapts the pinned Seatbelt base, filesystem, platform-default and network policy fragments for `/usr/bin/sandbox-exec`. The child environment is cleared and each run receives a private temporary root. Full-platform run `50885961243` passed native Seatbelt, package, and same-host pinned-Codex filesystem/network effect comparisons. Final-head rerun and broader process/resource checks remain open. |
| Windows | The shared `exec_command` path can choose MXC, elevated, or restricted-token execution before spawn when that backend can enforce the selected filesystem and network policy. Explicit choices do not retry through another backend, and a backend setting combined with Full Access or external sandbox mode is rejected. MXC translates workspace-root symbols through the shared scoped-path resolver, so an absolute, traversal or cross-drive subpath cannot grant access beyond a captured root. Full-platform run `50885961243` passed native MXC and matched-host Codex effects on the earlier head. Exact-head PR run `50895756706` at `85b326d` passed native MXC and post-run host-state verification. The subsequent head exposed intermittent context and firewall drift; the final-head cleanup check is pending. No developer machine or Host Security Policy has been changed. |

## Verification evidence and open acceptance

Full-platform run
[50885961243](https://github.com/rejenttai/rejentt/actions/runs/50885961243)
passed actual native Linux, macOS and Windows checks and same-host Codex
filesystem/network comparisons on `f6f4bae`. A PR-triggered Windows run on that
same head exposed intermittent WFP identity churn and failed host-state
verification; it is not counted as a pass. At `85b326d`, PR Verify
[50895756706](https://github.com/rejenttai/rejentt/actions/runs/50895756706)
passed the native Windows MXC fixture and host-state cleanup. Full-platform
verification with pinned Codex comparisons is running in
[50895791702](https://github.com/rejenttai/rejentt/actions/runs/50895791702).

Open acceptance evidence includes exact-head matched-host process and resource
comparisons, strict external-boundary coverage on supported hosts, Windows WFP
semantic cleanup after the latest verifier change, matched approval and
escalation behavior, final package and notice review, and independent review.
The current verifier normalizes transient WFP object handles and checks
provider, sublayer and context references. Cleanup is limited to newly
observed, unreferenced provider/sublayer/context objects and newly added
firewall rules with exact names from the sandbox source on the temporary
runner, then requires the complete semantic WFP policy and separately captured
account, ACL and firewall state to match the initial snapshot. The exact-head
Windows native fixture and cleanup passed at `85b326d`; later runs found
additional context and firewall drift, so the latest cleanup changes still
need exact-head Windows validation. The
App Server currently exposes initialization only and has no task or process
operation, so there is no existing sandbox execution route to connect; this PR
does not create one. A skipped fixture, unavailable backend, setup failure, or
stale-head result does not pass its acceptance criterion.

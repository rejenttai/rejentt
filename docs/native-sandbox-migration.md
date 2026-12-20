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
exact head. This is the complete target for this work; a general Runtime parity
rewrite is out of scope.

| Checkpoint | Required result |
| --- | --- |
| Reference and provenance | Pin Codex commit `68d847b07bcc38a7ca8cbf623f74bb0abefcf962`; record adapted source paths, helper/dependency versions, host prerequisites, license duties, and deliberate differences. |
| Integrated authorization and execution | Trace the actual Brain/Harness/Core/Tools path through the shared Runtime and applicable CLI/TUI/App Server entry points. Prove approval remains separate from sandbox, network, and resource policy; scoped authorization, escalation/retry, interactive PTY and persistent process/session lifecycle, output, timeout, cancellation and cleanup reach one selected backend. No frontend-owned authorization, duplicate dispatcher, or unrestricted fallback. |
| Linux | Native exact-head allowed/denied filesystem, protected-path, network, process/syscall and descendant behavior; cancellation/timeout cleanup; system and bundled Bubblewrap selection; extracted standalone package without Codex. |
| macOS | Native exact-head allowed/denied filesystem and network behavior, protected paths, child inheritance, cancellation/timeout cleanup and standalone package. |
| Windows | Native exact-head filesystem/network sandbox boundary against every supported selectable backend, including provisioning/identity/ACL/firewall lifecycle, cancellation/timeout and cleanup. Job Object process-lifecycle tests alone are insufficient. No Host Security Policy change. |
| Comparative parity | Run pinned Codex and Rejentt with equivalent host, modes, defaults and inputs; verify actual payload effects and report all mismatches and unsupported cases. Source comparison alone is insufficient. |
| Regression, dependency and license | Existing authorization, execution outcome, cleanup/recovery and selected stricter Rejentt policies remain covered. Locked dependencies and MSRV pass. Apache-2.0, Bubblewrap LGPL source/license obligations, notices and package contents are verified. |
| Final review | Required exact-head CI is green and independent review is complete. `SandboxUnavailable`, setup failure, skipped fixtures, or results from an older head are not passes. Keep the Product PR Draft until then. |

## Pinned source and adaptation

The source baseline is OpenAI Codex commit
[`68d847b07bcc38a7ca8cbf623f74bb0abefcf962`](https://github.com/openai/codex/tree/68d847b07bcc38a7ca8cbf623f74bb0abefcf962).
The relevant source areas are `codex-rs/sandboxing`,
`codex-rs/linux-sandbox`, `codex-rs/bwrap`,
`codex-rs/windows-sandbox-rs`, `codex-rs/mxc-sandbox`, and the platform policy
files. Codex is Apache-2.0. The pinned Bubblewrap source retains its LGPL
license and must ship with the corresponding source and notices.

| Platform | Adaptation and remaining gap |
| --- | --- |
| Linux | Rejentt adapts Bubblewrap selection and launch policy, filesystem and network policy, helper compatibility, seccomp rules, and bundled Bubblewrap build. The general `exec_command` path and existing contained-run entry point share one resolver. The bundled helper is opened without following symlinks, checked against a build-time SHA-256 pin, copied to sealed memfd and retained across process creation. Descriptor-pinned workspace/cwd mounts and protected metadata/hardlink handling are Rejentt's integration with its existing process supervisor. Exact-head forced-bundle native tests must still pass. Interactive PTY and persistent command sessions are not yet integrated. |
| macOS | Rejentt adapts the pinned Seatbelt base, filesystem, platform-default and network policy fragments for `/usr/bin/sandbox-exec`. The child environment is cleared and each run receives a private temporary root. Existing path-based workspace and captured-path checks still need exact-host race review. Prior macOS fixtures are older-head evidence and do not close this checkpoint. Interactive PTY and persistent command sessions are not yet integrated. |
| Windows | Rejentt's adapted `windows-sandbox-rs` native runner is integrated with temporary sandbox identities, workspace ACLs and network identity/firewall enforcement. The pinned `mxc-sandbox` source snapshot is present but is not built or selectable, so MXC parity remains open. Prior runs found a fixture-lifetime issue in network probes; exact-head runs must prove allowed and denied network effects and cleanup. No developer machine or Host Security Policy has been changed. Interactive PTY and persistent command sessions are not yet integrated. |

## Verification evidence and open acceptance

At exact head `5da7ff219a820ec9b390430970553954004292dc`, manual full-platform
Verify run [50564357465](https://github.com/rejenttai/rejentt/actions/runs/50564357465)
passed native macOS Seatbelt filesystem/network checks and failed Linux and
Windows native fixtures. Linux Bubblewrap failed before payload execution with
`bwrap: setting up uid map: Permission denied`; no host policy was changed.
Windows proved read-only and workspace-write effects and a host loopback control,
but failed its enabled loopback probe. The report showed the sandbox process
identity and `ConnectionRefused`; however, the test server had closed after
3 seconds while sandbox setup took about 24 seconds. The restricted probe used
the same short listener lifetime. Neither network result is boundary evidence.
The emergency cleanup retry and host-state removal passed.

The next Windows test revision keeps the loopback server alive throughout each
native probe and stops it after the sandbox process returns. A new exact-head
full-platform run is required to verify the corrected allowed and denied
network checks.

Matched-host execution comparison against pinned Codex, external-sandbox mode,
Windows MXC selection, interactive PTY and persistent command sessions, final
standalone package/license verification and independent review remain open.
The PR remains Draft. Do not close a criterion using older-head evidence, source
inspection, a skipped fixture or an unavailable backend.

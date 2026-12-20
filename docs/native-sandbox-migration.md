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
files. Codex is Apache-2.0. The source archive and each platform bundle carry
the upstream attribution in [NOTICE](../NOTICE). The pinned Bubblewrap source retains its LGPL
license and must ship with the corresponding source and notices.

| Platform | Adaptation and remaining gap |
| --- | --- |
| Linux | Rejentt adapts Bubblewrap selection and launch policy, filesystem and network policy, helper compatibility, seccomp rules, and bundled Bubblewrap build. The general `exec_command` path and existing contained-run entry point share one resolver. The bundled helper is opened without following symlinks, checked against a build-time SHA-256 pin, copied to sealed memfd and retained across process creation. Descriptor-pinned workspace/cwd mounts and protected metadata/hardlink handling are Rejentt's integration with its existing process supervisor. Exact-head forced-bundle native tests must still pass. One-shot PTY output is supported; persistent command sessions and interactive stdin are not yet integrated. |
| macOS | Rejentt adapts the pinned Seatbelt base, filesystem, platform-default and network policy fragments for `/usr/bin/sandbox-exec`. The child environment is cleared and each run receives a private temporary root. Existing path-based workspace and captured-path checks still need exact-host race review. Prior macOS fixtures are older-head evidence and do not close this checkpoint. One-shot PTY output is supported; persistent command sessions and interactive stdin are not yet integrated. |
| Windows | Rejentt's adapted `windows-sandbox-rs` native runner is integrated with temporary sandbox identities, workspace ACLs and network identity/firewall enforcement. The pinned `mxc-sandbox` source snapshot is present but is not built or selectable. Native cleanup remains intermittent even with a 30-second LSA drain wait. One-shot PTY output is supported; persistent command sessions and interactive stdin are not yet integrated. No developer machine or Host Security Policy has been changed. |

## Verification evidence and open acceptance

Current PR head: `8257e5a0d5ad831297103f44dcce62017cbd987e`.

- PR Verify [50624765588](https://github.com/rejenttai/rejentt/actions/runs/50624765588)
  has passed audit, coverage, MSRV, analysis, local-install rehearsal and its
  Linux native job. One Windows sandbox attempt ran actual filesystem, network,
  timeout, cancellation and recovery probes, then failed cleanup. The process
  trace showed no remaining sandbox-account process but an interactive LSA
  logon (`logon type 2`, `session 0`) after cancellation. The same session
  remained after the bounded drain and emergency retry. The same-head rerun
  failed with the same residual logon. Cleanup correctly stopped before removing
  accounts, ACL state, firewall rules or WFP filters. The failure is repeatable
  in both attempts of the required Windows job.
- Exact-head full-platform Verify
  [50624772262](https://github.com/rejenttai/rejentt/actions/runs/50624772262)
  passed on Linux, macOS and Windows. Linux passed native filesystem/network
  probes, system and bundled Bubblewrap selection, release-profile probes, the
  caller-owned external-boundary fixture, and the installed-package comparison
  against the pinned Codex filesystem behavior. macOS passed native Seatbelt
  filesystem/network probes and the installed-package comparison. Windows
  passed native filesystem/network/cancellation/cleanup, post-cleanup host-state
  checks and the extracted ZIP smoke test. A separate disposable runner passed,
  but that does not erase the repeated failure in the required PR job.
- Local root TUI tests and the OpenTUI runtime-host suite (104 tests), plus
  OpenTUI Clippy with warnings denied, passed on the immediately preceding
  implementation. Formatting and `git diff --check` pass on the current head.
  A minimal Windows API cross-check passed. A full local Windows-target check
  cannot run here because `x86_64-w64-mingw32-gcc` is unavailable.

The current native Windows failure remains unresolved. Persistent command
sessions, stdin and yield/resume; selectable Windows MXC behavior; strict
external-boundary coverage on supported hosts; broader matched-host Codex
network/resource/process comparison; and final independent review remain open.
The PR remains Draft. A skipped fixture, unavailable backend, stale-head result,
or one passing runner does not close an acceptance item.

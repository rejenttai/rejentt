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
| Linux | Rejentt adapts Bubblewrap selection and launch policy, filesystem and network policy, helper compatibility, seccomp rules, and bundled Bubblewrap build. The general `exec_command` path and existing contained-run entry point share one resolver. The bundled helper is opened without following symlinks, checked against a build-time SHA-256 pin, copied to sealed memfd and retained across process creation. Descriptor-pinned workspace/cwd mounts and protected metadata/hardlink handling are Rejentt's integration with its existing process supervisor. Exact-head system/bundled helper, native boundary and package checks passed in run 50631981661. The installed package matched pinned Codex `:read-only` and `:workspace` filesystem effects on the same host. One-shot PTY output is supported; persistent command sessions and interactive stdin are not yet integrated. |
| macOS | Rejentt adapts the pinned Seatbelt base, filesystem, platform-default and network policy fragments for `/usr/bin/sandbox-exec`. The child environment is cleared and each run receives a private temporary root. Existing path-based workspace and captured-path checks still need exact-host race review. Exact-head native Seatbelt and package checks passed in run 50631981661; the installed package matched pinned Codex `:read-only` and `:workspace` filesystem effects on the same host. One-shot PTY output is supported; persistent command sessions and interactive stdin are not yet integrated. |
| Windows | Rejentt's adapted `windows-sandbox-rs` native runner is integrated with temporary sandbox identities, workspace ACLs and network identity/firewall enforcement. The pinned `mxc-sandbox` source snapshot is present but is not built or selectable. Native filesystem/network/cancellation/cleanup, post-cleanup host-state and ZIP package checks passed in exact-head full-platform run 50631981661. An earlier required PR run failed with a residual LSA logon after cancellation; the differing outcomes remain unexplained. One-shot PTY output is supported; persistent command sessions and interactive stdin are not yet integrated. No developer machine or Host Security Policy has been changed. |

## Verification evidence and open acceptance

The latest verification below ran on exact PR head
`9c6bb8a8b103895e1966bc876ee8b18312e603e3`.

- Required PR Verify
  [50631936492](https://github.com/rejenttai/rejentt/actions/runs/50631936492)
  passed audit, analysis, coverage, MSRV, install rehearsal, and exact-head
  native Linux and Windows checks. Linux native system/bundled Bubblewrap and
  external-boundary checks passed. Windows filesystem/network, cancellation,
  cleanup, post-cleanup host-state, TUI and package checks passed. An earlier
  required run [50628784278](https://github.com/rejenttai/rejentt/actions/runs/50628784278)
  still records a failed-closed Windows cleanup case with an LSA logon
  remaining after cancellation and the bounded retry; the passing run does not
  explain the different result.
- Exact-head full-platform Verify and comparison
  [50631981661](https://github.com/rejenttai/rejentt/actions/runs/50631981661)
  passed native checks and package smoke on all three platforms. Linux system
  and bundled Bubblewrap, filesystem/network, caller-owned external-boundary,
  release-profile and extracted-package checks passed. macOS Seatbelt
  filesystem/network and extracted-package checks passed. Windows
  filesystem/network/cancellation/cleanup, post-cleanup host-state and ZIP
  checks passed. The built pinned Codex CLI and extracted Rejentt package
  matched `:read-only` and `:workspace` filesystem effects on the same Linux
  and macOS hosts. No network, session, resource or Windows MXC parity is
  established by that comparison.
- `cargo fmt --all -- --check`, `git diff --check`, and
  `cargo test --all-targets --features tui --locked` passed locally on the
  implementation head. They do not compile or exercise the native Windows
  backend. Full local Windows-target checking is unavailable because
  `x86_64-w64-mingw32-gcc` is missing.

The process-handle ordering change in this head affects the unified Windows
session backend. The failing native fixture uses the elevated capture runner,
so the native failure is not evidence that the handle-order change fixed it.

Persistent command sessions, stdin and yield/resume; selectable Windows MXC
behavior; strict external-boundary coverage on supported hosts; broader
matched-host Codex network/resource/process comparison; packaging and license
review; independent review; and explanation of the differing Windows cleanup
outcomes remain open. The PR remains Draft. A skipped fixture, unavailable
backend, stale-head result, or one passing runner does not close an acceptance
item.

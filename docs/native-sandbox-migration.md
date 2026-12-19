# Native sandbox migration

## Objective and scope

Adapt the pinned Codex native sandbox mechanisms into Rejentt's existing
`crates/rejentt-sandbox` and keep the adapted code Rejentt-owned. The bounded
runtime change is only the existing `exec_command` handoff needed to carry the
selected sandbox policy through Rejentt authorization and process supervision
to the native backend.

This work does not replace Rejentt's Runtime, Core, Brain, Harness, general
process/session system, or frontend architecture. It does not import Codex's
agent runtime, CLI, account, API, or require upstream synchronization. Approval,
sandbox mode, and any stricter Rejentt resource controls remain separate
policies.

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
| Single execution handoff | From the existing authorized `exec_command` entry point, prove the selected sandbox mode, workspace, filesystem policy and network policy reach one native backend. Prove setup errors cannot execute outside confinement and no duplicate dispatcher or authority was added. |
| Linux | Native exact-head allowed/denied filesystem, protected-path, network, process/syscall and descendant behavior; cancellation/timeout cleanup; system and bundled Bubblewrap selection; extracted standalone package without Codex. |
| macOS | Native exact-head allowed/denied filesystem and network behavior, protected paths, child inheritance, cancellation/timeout cleanup and standalone package. |
| Windows | Implement and run a native filesystem/network sandbox boundary against the selected modes. Job Object process-lifecycle tests alone are insufficient. Any required host policy change remains prohibited. |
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
| Linux | Rejentt adapts Bubblewrap selection and launch policy, filesystem and network policy, helper compatibility, seccomp rules, and bundled Bubblewrap build. The general `exec_command` path and existing contained-run entry point share one resolver. The bundled helper is opened without following symlinks, checked against a build-time SHA-256 pin, copied to sealed memfd and retained across process creation. Descriptor-pinned workspace/cwd mounts and protected metadata/hardlink handling are Rejentt's integration with its existing process supervisor. Exact-head forced-bundle native tests must still pass. |
| macOS | Rejentt adapts the pinned Seatbelt base, filesystem, platform-default and network policy fragments for `/usr/bin/sandbox-exec`. The child environment is cleared and each run receives a private temporary root. Existing path-based workspace and captured-path checks still need exact-host race review. Prior macOS fixtures are older-head evidence and do not close this checkpoint. |
| Windows | The pinned implementation uses `windows-sandbox-rs` and `mxc-sandbox` with process identity, filesystem ACL, network enforcement and setup/provisioning components. Rejentt currently has Job Object lifecycle supervision but no Windows workspace filesystem/network backend. Codex's setup source includes privileged setup and firewall integration; do not invoke that setup or change host policy without authorization. The Windows sandbox checkpoint remains open until an allowed implementation and native test path are established. |

## Verification evidence and open acceptance

At `95dd67aa4beff0657c1d35a4870d2b1d0b8b29f8`, the native macOS Seatbelt
filesystem/network fixture passed, while the extracted-package PTY rehearsal
failed because its cancellation assertion rejected retained Core chat state.
The assertion was corrected to allow the expected session directory while
requiring connection settings to remain absent. The Ubuntu package rehearsal
passed at `a2b672304de900755737b03754ee4da2e3ab7015` after that correction.

At `a2b672304de900755737b03754ee4da2e3ab7015`, the Linux native filesystem
fixture staged and launched the pinned bundled Bubblewrap helper, but Bubblewrap
failed before payload start with `bwrap: setting up uid map: Permission denied`.
This is a failure, not `SandboxUnavailable` or a pass. No host security setting
was changed. The available development host is not qualified for the documented
Linux fixture: its system Bubblewrap is older than the supported 0.10.0 baseline
and the required offline toolchain/registry roots are not provisioned. No
authorized Linux host endpoint was available in this run.

The normal Verify matrix's Windows checks exercise process and terminal
lifecycle, not sandbox confinement. Its macOS job is paused by repository CI
policy; use the manual full-platform Verify workflow for native macOS evidence.
No Windows filesystem/network boundary pass or matched-host comparison against
the pinned Codex execution has been recorded. Keep each such item open until it
passes on one exact PR head; never convert unavailable, setup-failed or skipped
fixtures into passes.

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
| Linux | Rejentt adapts Bubblewrap selection and launch policy, filesystem and network policy, helper compatibility, seccomp rules, and bundled Bubblewrap build. The general `exec_command` path and existing contained-run entry point share one resolver. The bundled helper is opened without following symlinks, checked against a build-time SHA-256 pin, copied to sealed memfd and retained across process creation. Descriptor-pinned workspace/cwd mounts and protected metadata/hardlink handling are Rejentt integration with its existing process supervisor. Exact-head system/bundled helper, native boundary and package checks passed in full-platform run 50636666524. The installed package matched pinned Codex `:read-only` and `:workspace` filesystem effects on the same Linux host. Network boundary tests passed for Rejentt but were not compared with Codex. One-shot PTY output is supported; persistent command sessions and interactive stdin are not yet integrated. |
| macOS | Rejentt adapts the pinned Seatbelt base, filesystem, platform-default and network policy fragments for `/usr/bin/sandbox-exec`. The child environment is cleared and each run receives a private temporary root. Existing path-based workspace and captured-path checks still need exact-host race review. Exact-head native Seatbelt and package checks passed in full-platform run 50636666524; the installed package matched pinned Codex `:read-only` and `:workspace` filesystem effects on the same macOS host. Network boundary tests passed for Rejentt but were not compared with Codex. One-shot PTY output is supported; persistent command sessions and interactive stdin are not yet integrated. |
| Windows | Rejentt adapts and integrates the native Windows sandbox runner with temporary sandbox identities, workspace ACLs and network identity/firewall enforcement. The pinned `mxc-sandbox` source snapshot is present but is not built or selectable. Native filesystem/network/cancellation/cleanup, post-cleanup host-state and ZIP package checks passed on implementation head `bbb5823` in full-platform run 50636666524, and the same-head Windows probe passed in PR Verify run 50635818576 and its Windows rerun. An older head still has an unexplained cleanup failure. One-shot PTY output is supported; persistent command sessions and interactive stdin are not yet integrated. No developer machine or Host Security Policy has been changed. |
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

The latest completed full-platform verification ran against implementation head
`bbb5823f990a727dd9fa94fcaf1ea5e30e940309`:

- Full-platform Verify and Codex comparison
  [50636666524](https://github.com/rejenttai/rejentt/actions/runs/50636666524)
  completed successfully on Linux, macOS and Windows. Native boundary and
  package checks ran on all three platforms. The built Codex CLI at commit
  `68d847b07bcc38a7ca8cbf623f74bb0abefcf962` and the extracted Rejentt package
  matched `:read-only` and `:workspace` filesystem effects on the same Linux
  and macOS hosts. This comparison does not establish parity for network,
  resources, process sessions or Windows MXC.
- Required PR Verify
  [50635818576](https://github.com/rejenttai/rejentt/actions/runs/50635818576)
  passed Linux checks and native Windows sandbox, cancellation, cleanup,
  post-cleanup host-state and package checks. The Windows native probe passed
  again when the Windows job was rerun at the same head. The full-platform
  Windows job also passed. These current-head runs improve repeatability but
  do not explain the earlier cleanup failure.
- The current-head dependency and license audit
  [50635818676](https://github.com/rejenttai/rejentt/actions/runs/50635818676)
  passed for the configured locked Cargo graph. That check does not provide
  legal clearance for each possible distribution artifact.
- A prior full-platform run
  [50634615101](https://github.com/rejenttai/rejentt/actions/runs/50634615101)
  at older head `6d3d9420eae97860043a444676b74d3b8a4c0dba` failed closed because a
  `RejenttSandboxOff` LSA logon remained beyond the 30-second cleanup drain.
  Required PR Verify
  [50634573571](https://github.com/rejenttai/rejentt/actions/runs/50634573571)
  passed on that older head. No runtime Windows code changed between that
  older failure and `bbb5823`; the later head adds test-only diagnostics. The
  different cleanup result remains unexplained.

The native source integration is not yet complete. Persistent command sessions,
stdin and yield/resume; selectable Windows MXC behavior; strict external-boundary
coverage on supported hosts; broader matched-host Codex network/resource/process
comparison; final package and notice review; and independent review remain open.
The product PR remains Draft. A skipped fixture, unavailable backend, setup
failure, or stale-head result does not pass its acceptance criterion.

# Native Sandbox migration

## Scope

Rejentt adapts the native sandbox source pinned at
[OpenAI Codex commit `68d847b07bcc38a7ca8cbf623f74bb0abefcf962`](https://github.com/openai/codex/tree/68d847b07bcc38a7ca8cbf623f74bb0abefcf962)
inside `crates/rejentt-sandbox`. The migration covers OS enforcement and only
the adapter work required for Rejentt's existing Runtime to invoke, supervise,
and clean up a sandboxed process.

Rejentt retains its own Runtime, authorization, approval, resource policy,
process/session ownership, and frontend behavior. Codex Runtime, execution
policy, agent, App Server, and managed proxy behavior are outside this
migration. No product build, install, or CI run requires Codex. The pinned
source informs the security and capability baseline; the acceptance target
is Rejentt’s supported native sandbox contract, not identical implementation,
architecture, defaults, or every observable behavior.

## Retained native components

| Platform | Native mechanism | Required behavior |
| --- | --- | --- |
| Linux | Bubblewrap, selected from a compatible system helper or the standalone bundled helper | Filesystem and network boundaries, protected workspace paths, process containment, resource limits, cancellation, and cleanup |
| macOS | Seatbelt through the platform helper | Filesystem and network boundaries, protected paths, process supervision, cancellation, and temporary-state cleanup |
| Windows | Supported MXC and restricted-token backends | Filesystem and network boundaries, backend selection, process lifetime, cancellation, and owned identity/ACL/firewall/WFP cleanup |

Missing or failed required enforcement stops the payload. Sandbox setup never
falls back to unrestricted execution. Linux does not require systemd or
cgroups for the native sandbox path. This migration does not change Host
Security Policy.

At the migration checkpoint, the general native command path did not provide a managed proxy. Rejentt's
separate, first-party Linux `managed_connect_read_only_exec` fixed profile
retains its original exact DNS-host-and-TCP-port approval, read-only sandbox,
confined broker, and per-run cleanup through the same Runtime. No other fixed
profile gains this route; scoped LAN, arbitrary restricted egress and broad
egress on these profiles remain unsupported. The broker does not implement
credential brokerage or saved network rules. Its extra host prerequisites and
strict end-to-end fixture are documented in [the fixed-profile contract](offline-cargo-profile.md)
and [the real-host fixture inventory](real-sandbox-fixtures.md).

For subsequent optional scoped TCP policies and their distinct prerequisites, see [the current process execution contract](process-execution-safety.md). Historical migration evidence does not establish their native behavior.

## Source and dependency record

The pinned Codex source is used as migration input, not as a build-time,
runtime, API, synchronization, or CI dependency. Rejentt's adaptations and
vendored component revisions are recorded in the source files and
[`third-party-licenses.md`](third-party-licenses.md). The root
[`NOTICE`](../NOTICE), Bubblewrap `COPYING`, Windows component notices, and
package source inventory must ship with the relevant source or artifact.

The removed migration additions include the Rama-based managed proxy,
credential brokerage, SigV4, JWT/MITM transport, and their external transport
fixtures. Starlark and Codex-derived execution-policy crates are also removed.
The remaining unreachable feature-gated source fragments are removed;
unsupported owner network-controller declarations still fail closed. The
existing Rejentt authorization behavior remains the regression baseline.

## Historical qualification checkpoints

Evidence must match one exact Product PR head. A compile, skipped fixture,
unavailable backend, or setup failure is not a native sandbox pass.

| Requirement | Historical evidence | Status at earlier checkpoint |
| --- | --- | --- |
| Linux filesystem, network, and process session | On `core-01` as the ordinary `krypper-dev` account, the exact worktree test binary passed strict filesystem/workspace, restricted-network, and yield/resume fixtures using the trusted system Bubblewrap 0.9.0. The separately built and SHA-pinned Rejentt Bubblewrap binary was also exercised directly; this host rejected its user-namespace setup (`setting up uid map: Permission denied`). No host security setting was changed. | Local worktree evidence passed for system Bubblewrap; historical [Linux native job](https://github.com/rejenttai/rejentt/actions/runs/51969301525/job/160680499404) passed at `5fc178f6`; bundled-helper host compatibility and final-head CI remain pending |
| macOS Seatbelt | Source and host fixture are present. At the earlier checkpoint the worktree had no exact-head native macOS result; the path-mutation race window still needs native qualification. | Pending |
| Windows MXC and restricted-token | Source and disposable-runner host-state checks are present. Historical [Windows 11 native qualification](https://github.com/rejenttai/rejentt/actions/runs/51964087543/job/160663918126) passed at `25660652`; ordinary Windows was canceled during the separate renderer build. The later [Win11 job](https://github.com/rejenttai/rejentt/actions/runs/51969301525/job/160680499364) at `5fc178f6` passed the actual integrated MXC fixture and owned cleanup but failed unchanged-host WFP equality (same count, differing semantic hash); [ordinary Windows](https://github.com/rejenttai/rejentt/actions/runs/51969301525/job/160680499445) failed a separate ConPTY assertion. None is final-head evidence. | Pending |
| Cancellation, descendant containment, resource limits, crash cleanup, and recovery | The core-01 native fixture verified process yield/resume and cleanup. The native host path supports wall-time and output bounds and rejects unsupported CPU-ms, RAM, or process-count requirements before launch. Native lifecycle fixtures cover timeout, cancellation, output and process-session behavior, but still require final-head execution. The separate pre-existing Linux offline-Cargo cgroup profile is not a universal native execution prerequisite; its local fixture stopped before payload launch with `SandboxUnavailable` because no writable delegated user-manager subtree was available. No host policy or cgroup state was changed; no quota pass is claimed. | Pending provisioned exact-head resource and lifecycle qualification |
| Standalone packaging, source attribution, and licenses | Bubblewrap source and notices are retained. The final package/license audit must pass after dependency cleanup. | Pending |
| Reference-informed security baseline | Earlier Linux comparison evidence exists on a prior revision; those results are historical only. Use targeted reference investigation or matched-host comparisons if material security or capability uncertainty remains. | Not a blanket 1:1 gate; record applicable verified differences and limitations |
| Independent review | Proxy and execution-policy packages and their unreachable guarded source are removed. Verify preservation of existing Rejentt Runtime behavior. | Pending final-head review |

These rows preserve earlier observations; a pending status in this historical
table is not a live status. On revision `424839ec3313529a7e311976e8acb27b2d81d259`,
[full native verification](https://github.com/rejenttai/rejentt/actions/runs/52044647553)
passed for Linux, macOS, Windows Server and Windows 11 MXC, including strict
WFP host-state equality and release-package checks. Two opt-in fixed-profile
CONNECT fixtures also passed on a provisioned Linux host at that revision;
the optional hosted CONNECT job was skipped, not passed. The fixtures tested
HTTP CONNECT authorization, isolation, cancellation and cleanup, not TLS or
application-data transfer. At this historical migration checkpoint, the App Server was an initialization-only probe;
its synthetic fixtures are not production task-execution qualification.

GitHub checks are tied to the exact PR head that ran them. Consult the
[delivery record](https://github.com/rejenttai/rejentt/pull/1023) and its
[current checks](https://github.com/rejenttai/rejentt/pull/1023/checks) before
using historical results for acceptance. The criteria below preserve the original
migration scope; their historical checkbox states are not a live work tracker.

## Subsequent delivered capabilities (2026-12-30)

At [main `b68736f`](https://github.com/rejenttai/rejentt/commit/b68736f627323209d4d95e7c82622676e7bf8302),
the original migration is merged. Subsequent changes added optional Linux
aggregate resource enforcement, managed Windows MXC and direct restricted-token
memory/process ceilings, flexible ordinary resource defaults, and the Linux
scoped TCP route (CONNECT, optional bounded HTTP forward and SOCKS5 TCP). See the [current execution contract](process-execution-safety.md)
and [fixture inventory](real-sandbox-fixtures.md) for actual prerequisites,
unsupported controls and verification. The scoped broker has distinct lifecycle
and Landlock prerequisites; those are not universal sandbox prerequisites.

The [scoped TCP delivery](https://github.com/rejenttai/rejentt/pull/1035) records
six native fixtures passed at its reviewed head, including the
[Ubuntu 26.04 qualification](https://github.com/rejenttai/rejentt/actions/runs/52748177122/job/163258521501).
The later [HTTP/SOCKS delivery](https://github.com/rejenttai/rejentt/pull/1042)
recorded seven passing native Linux fixtures at head
`a996c006e3d315c078a1030620bb018428a0d9db` in its
[exact-head native job](https://github.com/rejenttai/rejentt/actions/runs/52789236669/job/163401325659).
These are bounded TCP protocols; neither delivery establishes arbitrary networking,
macOS/Windows scoped routes, or complete transactional workspace support.

## Original migration completion criteria (historical)

- [ ] Keep only native sandbox implementation and necessary Runtime invocation,
  supervision, resource, cancellation, and cleanup integration.
- [ ] Verify removal of inactive legacy source fragments and unsupported
  dependency chains while preserving Rejentt's baseline authorization and
  sandbox profiles.
- [ ] Pass actual allowed and denied filesystem, network, process, and cleanup
  effects on Linux, macOS, and Windows against Rejentt's supported contract
  and reference-informed security baseline. Record material differences and
  limitations; targeted comparisons are needed only to resolve material
  uncertainty, not as a blanket 1:1 requirement.
- [ ] Pass standalone package, dependency, license, attribution, and notice
  checks without a Codex installation or build.
- [ ] Pass exact-head required CI and complete independent security,
  correctness, architecture, dependency, performance, and license review.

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
migration. No product build, install, or ordinary CI run requires Codex.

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

Only deny-all and namespace-local isolated-loopback network profiles are
implemented in the native execution contract. Scoped LAN, restricted egress,
and broad egress remain rejected before payload launch. This migration adds no
managed proxy or credential brokerage. Approval, sandbox mode, network policy,
and resource policy remain separate host-owned decisions.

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
Their old feature-gated source fragments are inactive and are not Cargo
features; completing their deletion remains a merge blocker. The existing
Rejentt authorization behavior remains the regression baseline.

## Qualification status

Evidence must match one exact Product PR head. A compile, skipped fixture,
unavailable backend, or setup failure is not a native sandbox pass.

| Requirement | Current evidence | Status |
| --- | --- | --- |
| Linux filesystem, network, and process session | On `core-01` as the ordinary `krypper-dev` account, the exact worktree test binary passed strict filesystem/workspace, restricted-network, and yield/resume fixtures using the trusted system Bubblewrap 0.9.0. The separately built and SHA-pinned Rejentt Bubblewrap binary was also exercised directly; this host rejected its user-namespace setup (`setting up uid map: Permission denied`). No host security setting was changed. | Local worktree evidence passed for system Bubblewrap; bundled-helper host compatibility and exact-head native CI remain pending |
| macOS Seatbelt | Source and host fixture are present. The current worktree has no exact-head native macOS result; the path-mutation race window still needs native qualification. | Pending |
| Windows MXC and restricted-token | Source and disposable-runner host-state checks are present. The latest published Win11 run stopped at pre-effect WFP snapshot admission; it did not execute the native fixture. | Pending |
| Cancellation, descendant containment, resource limits, crash cleanup, and recovery | The core-01 native fixture verified process yield/resume and cleanup. The actual offline-Cargo resource fixture was invoked, then stopped before payload launch with `SandboxUnavailable`: this account is outside a writable delegated user-manager cgroup subtree. This host result is not a resource-control pass; no host policy or cgroup state was changed. | Pending provisioned exact-head resource and lifecycle qualification |
| Standalone packaging, source attribution, and licenses | Bubblewrap source and notices are retained. The final package/license audit must pass after dependency cleanup. | Pending |
| Matched pinned-Codex comparisons | Earlier Linux comparison evidence exists on a prior revision. No matched-host macOS or Windows comparison exists for this exact cleanup revision. | Pending |
| Independent review | Proxy and execution-policy packages are removed. Inactive fragments remain behind legacy cfg values; exact-head review must decide whether they can be deleted without changing Rejentt's baseline Runtime behavior. | Pending source cleanup and final-head review |

GitHub checks are tied to the exact PR head that ran them. Recheck the PR's
current head before treating any earlier result as acceptance evidence. Keep
the PR in Draft until these items pass on the final head.

## Completion criteria

- [ ] Keep only native sandbox implementation and necessary Runtime invocation,
  supervision, resource, cancellation, and cleanup integration.
- [ ] Remove inactive legacy source fragments and unsupported dependency chains
  while preserving Rejentt's baseline authorization and sandbox profiles.
- [ ] Pass actual allowed and denied filesystem, network, process, and cleanup
  effects on Linux, macOS, and Windows; compare with the pinned source on
  matched supported hosts.
- [ ] Pass standalone package, dependency, license, attribution, and notice
  checks without a Codex installation or build.
- [ ] Pass exact-head required CI and complete independent security,
  correctness, architecture, dependency, performance, and license review.

# Native sandbox backend migration

Status: Linux and macOS native `exec_command` backends are implemented and have
strict runner-level boundary evidence. Windows filesystem/network sandboxing,
full Codex execution parity, and overall runtime security acceptance are not
complete.

## Objective

Adopt and adapt established native sandbox source within the existing Rust
workspace crate `crates/rejentt-sandbox`, maintaining the adapted implementation
independently. Deliver one cohesive migration. The product must remain standalone
without another agent CLI, model account, API or mandatory upstream synchronization.
The existing backend remains authoritative until replacement behavior and security
are verified. Abandoning this proposal must leave existing execution unchanged.

## Contract

- Preserve Tools authorization, task/turn/workspace binding, host-owned policy,
  validated execution contracts, typed outcomes and isolation evidence.
- Keep one shared sandbox interface; do not add another runtime, dispatcher or
  grant authority. Adapt actual source instead of recreating its mechanisms.
- Inventory the pinned source, dependency closure, platform helpers, unsafe
  assumptions and applicable licenses. Retain required copyright, notices,
  modification notices and corresponding-source distribution obligations.
- Support compatible system and bundled helpers and native OS mechanisms.
  Negotiate host capabilities against the selected policy. Missing required
  controls must fail closed before payload execution, never fall back to
  unrestricted host execution.
- Preserve Rejentt authorization, execution contracts, resource budgets,
  bounded output, cancellation, process-tree supervision, cleanup/recovery holds
  and existing compatible execution profiles. `danger-full-access` remains
  separate.
- Retain existing enforcement and regression tests until equivalent or stronger
  replacement behavior has been demonstrated. Remove superseded fixed-profile
  internals after that evidence passes; do not keep a permanent duplicate backend.

## Acceptance

| Area | Required evidence |
| --- | --- |
| Host flexibility | Matched reference scenarios for capability detection, backend selection, initialization, helper version compatibility, system/bundled helper paths and typed failures. |
| Linux | Native allowed and denied filesystem, network/IPC, syscall and descendant effects with the required controls and resource supervision. |
| macOS | Native allowed and denied effects, policy/path handling, child inheritance, network restrictions, cancellation and cleanup. |
| Windows | Native allowed and denied effects, path alias handling, process lifetime, network restrictions, helper trust and cleanup. |
| Existing profiles | Regression coverage for authorization, workspace boundaries, network policy, resource ceilings, cancellation and recovery. |
| Distribution | Standalone installation, runner identity, locked dependencies, MSRV, licensing, packaging, binary footprint and startup/resource regressions. |

Compare behavior against a pinned reference revision on equivalent hosts and
policies; record matched, better, mismatched, partial and unavailable cases.
Retain stronger existing security requirements. Source inspection, compilation,
an ignored test, or a test that returns success after unavailable/setup failure
does not establish runtime confinement. Strict host fixtures must require actual
payload execution, expected permitted/denied effects, applied controls and cleanup.
Do not change host security settings merely to make tests pass.

Require exact-head CI, independent review and actual native verification before
accepting migration. Document actual commands, environments, outcomes and
limitations. Use manual full-platform qualification where required by existing
policy. No release, version bump or host-privilege changes are implied.

## Full execution parity

The reference baseline covers the complete applicable execution path, including
permission, approval, resource and process behavior, rather than only isolation
primitives. Match defaults, configuration semantics and observable outcomes using
the pinned source and compatible dependency versions, then maintain the adapted
implementation independently.

- Separate approval policy from sandbox policy. Match untrusted, on-request,
  granular and never approval behavior, command rules, scoped permission
  requests, approved escalation and retry. Never equate no approval prompts with
  unrestricted access.
- Match read-only, workspace-write, explicitly authorized `danger-full-access` and
  external-sandbox semantics; writable roots, protected paths, filesystem and
  network permissions; general shell/direct argv, interactive PTY, background
  sessions, yield/resume and cancellation. Preserve one trusted authorization
  boundary.
- Match applicable timeout, output buffering/truncation, session and process
  lifetime behavior. Keep approval, sandbox and resource policies independent.
  Do not make systemd, cgroups, Landlock or extra CPU/RAM/PID ceilings mandatory
  on the parity path unless the pinned reference or a binding security policy
  requires them. Preserve stricter host-owned settings as separate policy where
  selected. If a binding safety requirement conflicts with reference behavior,
  record the exact discrepancy and obtain a decision; no path may fall back to
  unrestricted execution.
- Match native host selection, supported helper versions and platform
  prerequisites. Verify allowed and denied effects, interactive and long-running
  commands, resource exhaustion, failure, cancellation and recovery against the
  pinned reference on comparable hosts. Classify every mismatch or missing
  observation; source-only or compile-only evidence is insufficient.
- Keep the existing backend until replacement acceptance. No host security
  changes, release or merge are implied by this draft.

## Integrated runtime migration

Deliver the complete shared execution path, not only a sandbox backend. Update
affected existing runtime components and contracts to match applicable reference
behavior. Legacy fixed profile shapes, numeric limits and caller interfaces are
not immutable; preserve verified security outcomes and explicit authority.

| Existing boundary | Required integration |
| --- | --- |
| Core and session lifecycle | Task/turn ownership, effective permission state, session lifetime, cancellation and recovery. |
| Brain and Harness | Actual tool schemas, command decisions, execution orchestration, approved retries and process observations. |
| Tools and policy | General shell/direct argv, approval rules, scoped grants, policy resolution, workspace identity and effect-boundary authorization. |
| Process management | PTY and pipe I/O, buffering/streaming, yield/resume, background sessions, timeouts, resource policies and process-tree cleanup. |
| Sandbox and OS helpers | Validated policy translation, native enforcement, typed outcomes and actual isolation evidence. |
| CLI, TUI and App Server | Shared permission settings, approval prompts, output/status and lifecycle interactions where applicable; no separate execution or authorization engine. |

Trace the actual callers and adapt relevant pinned reference source and contracts
where needed. Preserve a single trusted authority and existing component ownership;
do not import a competing agent runtime. Replace superseded fixed-profile internals
or migrate them to compatible presets after regression verification. No model
self-approval, silent policy downgrade or unrestricted fallback. Resolve conflicts
with mandatory safety requirements explicitly. Update affected configuration,
migration, request/result/event contracts, documentation, build/install and tests.

Verify through actual supported entry points down to OS effects: permission
defaults, commands, approvals, terminal sessions, outputs, denied operations,
timeouts, cancellation, recovery, and comparable host behavior. Test necessary
compatibility migrations and rollback. Keep unrelated model/provider, context,
conversation and UI design changes out of scope. Frontends must consume the
shared runtime rather than implement enforcement. All required integration
belongs in this draft; documentation, backend-only tests and deferred mandatory
integration are not completion. If native hosts are unavailable, continue
independent implementation and verification, but keep affected claims open.

## Pinned source review

The pinned technical reference is OpenAI Codex commit
[`68d847b07bcc38a7ca8cbf623f74bb0abefcf962`](https://github.com/openai/codex/tree/68d847b07bcc38a7ca8cbf623f74bb0abefcf962).
This change adapts executable discovery, host replacement checks, Bubblewrap
launch policy and seccomp rules from the pinned Linux source, and Seatbelt
filesystem/network policy from the pinned macOS source. Both backends use the
existing dispatcher, TaskSession authorization and process supervisor; neither
depends on the Codex runtime or CLI. Windows filesystem/network sandboxing is
not implemented and returns a typed unavailable outcome.

| Platform | Codex source inspected | Integration finding |
| --- | --- | --- |
| Linux | `codex-rs/sandboxing`, `codex-rs/linux-sandbox`, `codex-rs/bwrap` | The manager transforms Codex permission and network types and launches a separate helper. The helper includes its own mounts, namespace setup, syscall policy, proxy stack and bundled Bubblewrap sealing. It is not a standalone library. Rejentt adapts general `exec_command` launch arguments, trusted system-helper capability selection, descriptor-pinned workspace/cwd mounts, protected metadata and the general seccomp deny policy inside the existing dispatcher and supervisor. Cancellation and timeout also target the PID-namespace session from Bubblewrap's private child-PID status. `rejentt-bwrap` builds the pinned Bubblewrap sources and the existing contained-run entry point and general `exec_command` path now share system-first, bundled-second resolution. Linux bundles include the helper, digest, source and notices; native debug/release fixtures and the extracted-package task smoke force the packaged helper. Exact-head results remain pending. Complete Codex path grants/alias handling, interactive process-session mechanisms and exact bundled-helper CI evidence remain open. |
| macOS | `codex-rs/sandboxing/src/seatbelt.rs` and adjacent SBPL policies | Rejentt adapts base, filesystem, platform-default and network rules into its existing launch path; it uses a private per-run temporary root and an empty child environment, then records applied evidence only after the in-profile payload marker. Strict native filesystem/network tests passed on macOS 15 at implementation head `0fef821` in [full-platform run 50470266207](https://github.com/rejenttai/rejentt/actions/runs/50470266207). Captured workspace path validation is still path-based and races remain; full Codex permission roots, managed-proxy behavior and interactive session/resource semantics remain open. |
| Windows | `codex-rs/mxc-sandbox`, `codex-rs/windows-sandbox-rs` | The source includes a large Windows helper library, setup/provisioning code, account and ACL management, service/elevated execution paths, process and network controls, and an MXC SDK dependency. It is not a self-contained restricted-token adapter. Its setup and host-side effects need a separate authority and lifecycle design before Product integration. |

The Codex repository is Apache-2.0. The pinned Windows dependency is
`mxc-sdk` from Microsoft MXC commit
[`d666552e8d88074f337ac522973341221f5f15cb`](https://github.com/microsoft/mxc/tree/d666552e8d88074f337ac522973341221f5f15cb),
whose `LICENSE.md` at that commit is MIT. Future source adoption needs a complete
transitive license and notice inventory, retained copyright and modification
notices, and any required corresponding-source packaging. The inspected
`codex-sandboxing` and `codex-linux-sandbox` manifests also depend on multiple
Codex-internal crates; the Windows source imports Codex process, PTY, path and
telemetry crates. Dependency closure and standalone packaging have not been
established.

## Verification recorded

- Full-platform run [50470266207](https://github.com/rejenttai/rejentt/actions/runs/50470266207) passed on exact head `0fef821a4e3fc9a02305d07eb6adb59dcfeb83e1` for Linux, macOS 15 and Windows. Linux executed and passed the native Bubblewrap filesystem/workspace and restricted-network fixtures, plus confirmed Full Access public HTTPS egress. The macOS Seatbelt fixture passed after actual payload start, filesystem/network assertions, timeout cleanup, sibling temporary-file denial and parent-environment exclusion. Windows Full Access process lifecycle, confirmation, pseudoconsole and package checks passed; this run does not provide Windows filesystem/network sandbox evidence.
- The general Linux launch builder checks the same required system-Bubblewrap
  options as the pinned launcher (`--as-pid-1`, namespace, seccomp and native
  FD mounts). Its seccomp unit test compares every denied syscall and socket
  family in the adopted network policy. These source and unit checks do not
  establish Bubblewrap runtime behavior or Rejentt sandbox confinement.
- At head `a944cad8f81b53c9607cdf3695d358510ff21ab9`, native Linux filesystem/workspace and restricted-network fixtures passed and native macOS Seatbelt filesystem/network passed in the full-platform [Verify run 50502479484](https://github.com/rejenttai/rejentt/actions/runs/50502479484). The Linux run used the trusted system helper; the release-bundle Bubblewrap work in the current draft changes is not included in that evidence. The run failed later in the existing Linux and macOS chat PTY smoke, so its overall Verify result is failure.
- The current draft adds forced-bundled Bubblewrap boundary checks to debug and release profiles and distributes the helper with its source and notices. No exact-head result exists for those changes yet. Windows filesystem/network sandboxing remains unimplemented; Windows process lifecycle/package checks do not establish Windows sandbox confinement.
- A separate local-host Bubblewrap namespace preflight inside a transient, bounded systemd
  service failed while configuring isolated loopback with
  `RTM_NEWADDR: Operation not permitted`. No persistent Host security setting
  was changed. A subsequent bounded test-service launch was rejected before
  executing its command because the Host could not create the mount namespace
  (`Operation not supported`). No transient service remains. A current-head
  native fixture also returned `OutcomeUnknown` after the Host denied uid-map
  setup (`Permission denied`); another run failed at `RTM_NEWADDR` before a
  command exit. These Host restrictions block local runtime verification; they
  do not establish that the implementation passes its security boundary.
- Focused checks passed for the Linux command builder, required helper
  feature selection, seccomp policy translation, namespace failure typing,
  metadata-symlink denial, nested metadata descriptor pinning, hardlink alias
  detection, hardlink syscall denial, spawn-gate enforcement and separation from
  the Full-Access result contract. The local-host `OutcomeUnknown` results above
  remain failures for that local host only; the passing runner fixtures are
  separate exact-head native evidence.
- The ordinary PR Verify matrix selects Linux and Windows while macOS CI is
  paused. It does not enable `REJENTT_REAL_SANDBOX`; only the explicit
  `full_platforms: true` manual run above force-runs the ignored native boundary
  fixtures. Neither the manual run nor ordinary CI compares behavior directly
  with the pinned Codex executable.

The migration remains incomplete. Continue adapting source into the existing
dispatcher, preserve Rejentt authority and execution contracts, close dependency
and licensing obligations, implement Windows filesystem/network sandboxing,
and complete differential and end-to-end session evidence. No
unsupported-platform result, setup failure, skipped fixture, static source
inspection or compile-only result may satisfy those runtime acceptance gates.

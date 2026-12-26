# Native sandbox migration

## Objective and safety contract

Adapt the pinned Codex native sandbox into Rejentt's existing sandbox crate
and shared execution path. The source remains Rejentt-owned after adaptation;
the shipped product does not depend on a Codex installation, runtime, CLI, or
API. Runtime changes are limited to the process/session behavior needed to
connect that sandbox to existing Rejentt entry points.

The host-owned authorization decision remains authoritative. Approval,
sandbox mode, network policy, and resource policy are separate decisions.
Missing required enforcement or setup failure stops the payload before spawn.
Full Access requires trusted explicit selection and is never a fallback.
This work does not change Host Security Policy.

## Scope and qualification

This migration covers native Linux Bubblewrap, macOS Seatbelt and Windows
sandbox backends, plus the integration needed to authorize, launch, supervise
and clean up a sandboxed process. Rejentt owns Runtime behavior, execution
policy, App Server, agent behavior and managed proxy design independently.
Existing supported profiles and host-owned controls remain part of regression
verification.

Verify and manual full-platform qualification run against Rejentt's own
fixtures and installed binaries. They require no Codex checkout. The Linux,
macOS and Windows matched native comparisons are recorded under
[Verify run 51909512690](https://github.com/rejenttai/rejentt/actions/runs/51909512690/job/160496435347)
and [Verify run 51914132880](https://github.com/rejenttai/rejentt/actions/runs/51914132880).
Those runs also recorded separate managed proxy failures. The opt-in
performance measurements run with Rejentt alone.

## Dependency review

The native sandbox crate's normal dependency graph across all target platforms
contains none of Starlark, Rama, AWS credentials, SigV4, OpenTelemetry, JWT or
Rustls. The product graph still has two separate adoption paths:

- Starlark is reached through the default `rejentt-execpolicy` dependency.
  The drafted host rule loader and authorization logic consume its decisions.
  Removing the parser requires restoring or preserving existing host admission
  behavior and verifying that unsupported rules cannot grant authority.
- Rama, AWS credentials and SigV4, OpenTelemetry, JWT, MITM, credential
  brokerage and the AWS-LC TLS provider come from the opt-in managed proxy
  crate. The stock product uses Ring for its TLS provider. The opt-in proxy
  and its fixture graph still participate in workspace verification and audit.
  This graph is distinct from the existing managed CONNECT profile in the
  sandbox crate. Dependency cleanup must preserve that profile and its denial
  behavior.

These findings describe the current graph. Dependency removal is pending.

## Pinned source and adaptation map

The reference is [OpenAI Codex](https://github.com/openai/codex/tree/68d847b07bcc38a7ca8cbf623f74bb0abefcf962)
at commit `68d847b07bcc38a7ca8cbf623f74bb0abefcf962`.
The main source areas are `codex-rs/sandboxing`,
`codex-rs/linux-sandbox`, `codex-rs/bwrap`,
`codex-rs/windows-sandbox-rs`, `codex-rs/mxc-sandbox`, the adjacent
platform policy files, and `codex-rs/core/src/unified_exec` for process and
session contracts.

The requested OpenCode comparison uses the pinned [model request preparation](https://github.com/anomalyco/opencode/blob/42a9d6469963350eb9ffc5994b06d4e76bff5e26/packages/core/src/session/model-request.ts), [shell permission scanner](https://github.com/anomalyco/opencode/blob/42a9d6469963350eb9ffc5994b06d4e76bff5e26/packages/core/src/shell/permissions.ts), [permission policy](https://github.com/anomalyco/opencode/blob/42a9d6469963350eb9ffc5994b06d4e76bff5e26/packages/core/src/permission/policy.ts), and [shell tool](https://github.com/anomalyco/opencode/blob/42a9d6469963350eb9ffc5994b06d4e76bff5e26/packages/core/src/tool/plugin/shell.ts).
Those paths prepare model requests, scan commands and file targets, and apply
application-level permission rules. They do not define the native OS sandbox
backend targeted here, so they are recorded as an adjacent authorization and
request-contract comparison rather than an implementation source.

| Source area | Rejentt integration | Dependency and license duty |
| --- | --- | --- |
| Linux Bubblewrap selection and launcher | Existing `rejentt-sandbox` resolver, filesystem/network policy, descriptor-pinned workspace and cwd, and bundled helper launch | Pinned Bubblewrap source is bundled with its required LGPL source and notices. Helper digest validation is part of packaging and launch. |
| macOS Seatbelt policy | Existing native `/usr/bin/sandbox-exec` launch path with Codex-derived policy fragments and a private temporary root | Uses the platform helper; Codex-derived source attribution remains in the project notices. |
| Windows backend selection and MXC | Existing shared process path selects MXC, elevated, or restricted-token execution before spawn | MXC and platform dependencies remain pinned and licensed by their own notices. MXC is selected only when permitted, present, and compatible with the resolved policy. |
| Unified process/session behavior | Existing Rejentt process-session registry, process supervisor, Runtime authorization, Harness observation projection, and CLI/TUI output | No Codex runtime dependency is introduced. Session output defaults and truncation follow the pinned source contract. |

Codex source is Apache-2.0. Upstream attribution is in [NOTICE](../NOTICE).
Each external component keeps its own license requirements. The Bubblewrap
source obligation is not satisfied by shipping only a compiled helper.

## Integrated behavior

The existing Brain/Harness/Core/Tools path carries the approved command and
selected sandbox policy to the native process boundary. CLI and TUI use that
path; neither frontend owns sandbox or authorization decisions. TUI session
chat and the persistent stdio App Server use that same task host on Linux,
macOS, and Windows. The App Server negotiates task execution explicitly,
creates a host-bound retained chat thread, and routes turns through the shared
Runtime. It relays host permission requests, cancellation, stream events, and
completion. Its `--sandbox-mode`, `--network-policy`, and optional
`--approval-policy` values are selected by the trusted host process; requests
cannot supply a workspace path or change any of those policies. App Server
Full Access remains unavailable because the separate one-use host
authorization flow is not exposed by this transport. The pinned Codex
[thread](https://github.com/openai/codex/blob/68d847b07bcc38a7ca8cbf623f74bb0abefcf962/codex-rs/app-server-protocol/src/protocol/v2/thread.rs)
and [turn](https://github.com/openai/codex/blob/68d847b07bcc38a7ca8cbf623f74bb0abefcf962/codex-rs/app-server-protocol/src/protocol/v2/turn.rs)
contracts accept client policy overrides within their resolved host requirements.
Rejentt deliberately retains its narrower launch-host boundary. Enabling Full
Access in this transport would require an explicitly approved launch-owner
consent contract bound to the workspace and session, fresh per-turn proof and
revocation on disconnect or scope change; an ordinary approval reply or client
request field cannot substitute for it. This is a portability/authority
limitation, not verified Full Access parity.

The shared process session supports direct argv or shell commands, PTY,
stdin, yield/resume, cancellation, timeout, bounded output, process cleanup,
and recovery evidence. The pinned defaults are a 10-second initial exec yield,
250-millisecond non-empty `write_stdin` yield, 5-to-300-second bounds for
empty polls, a 10-second Windows initial-yield floor, 10,000 output tokens,
and a 64-session cap. Resumable output uses a 1 MiB stable head/tail byte cap
and one combined model-facing token budget. The separate stream fields remain
available to trusted Rejentt callers. There is no arbitrary chunk-count cap.

Retained CLI/TUI chat and App Server use session-owned background processes
through the existing Runtime/TaskSession registry for compatible Build access.
The initiating task, turn, permission generation and executed profile remain
immutable; a later turn requires fresh host-selected authority for the bounded
interaction. No checkpoint recreates a process handle or grant. Plan,
read-only or caller-owned external sandbox, changed/incompatible host policy
or workspace, and connection changes do not inherit a wider grant; the host
must close and collect the old processes before incompatible admission.
Uncertain cleanup retains the original evidence and blocks new incompatible
work. Completed results remain available until collected within the existing
bounded registry. This is the session-wide ownership contract, not a grant
that persists unconditionally across tasks. The managed-network background path is available only in the opt-in Linux
`managed-network-runtime` candidate, with native qualification evidence
recorded by exact revision; it is not selected in default distributed builds.

Linux can select a compatible system or bundled Bubblewrap helper; the
ordinary sandbox does not require systemd or cgroups. macOS uses the native
Seatbelt policy. Windows supports `auto`, `mxc`, `elevated`, and `unelevated`
selection and Codex-compatible per-user `sandbox` and `allow_mxc` settings.
Explicit backend setup or launch failure does not retry through weaker
isolation. A restricted-token backend that cannot apply a requested policy
returns a failure before running the command. Codex may resolve `prefer_mxc`
from server-provided feature state; Rejentt does not ingest that state, so its
`auto` choice uses local backend availability and the selected host policy.
This remains a documented selection difference; it does not turn MXC into a
universal requirement or permit a weaker fallback.

## Fixed completion point

Every applicable row must pass on one exact PR head. A successful build,
source inspection, skipped fixture, ignored fixture, unavailable backend, or
setup failure is not a pass.

| Checkpoint | Required result |
| --- | --- |
| Provenance and license | Pin the reference commit; retain adapted-source attribution, locked component versions, bundled source, notices, and package license obligations. Complete independent dependency/license review. |
| Authorization and integration | Exercise the actual shared process path from existing CLI/TUI entry points through host-owned authorization and selected OS enforcement. Preserve independent approval, sandbox, network, and resource decisions. |
| Linux | Pass native system and bundled Bubblewrap selection, filesystem/network allow and deny effects, process sessions, packaging, and same-host pinned-Codex comparisons. |
| macOS | Pass native Seatbelt filesystem/network effects, process sessions, path replacement and symlink-race checks, packaging, and same-host pinned-Codex comparisons. |
| Windows | Pass supported native backend availability/selection checks, filesystem/network effects, process sessions and recovery, same-host pinned-Codex comparisons, and pre/post account, ACL, firewall, and WFP state checks on an isolated CI runner. |
| Session and policy parity | Verify input/output, yield/resume, cancellation, timeout, cleanup, token truncation, approval separation, and relevant resource defaults. Record matched-host process or approval differences that lack an equivalent source contract as explicit gaps. |
| Delivery and review | Required exact-head CI and package checks pass, and an independent reviewer completes review. Keep the Draft PR unmerged until these conditions are met. |

The exact-head run IDs and job outcomes are kept with the
[Draft PR checks](https://github.com/rejenttai/rejentt/pull/1023), where each
revision's evidence can be checked against its actual commit. Native Windows
provisioning is limited to disposable CI runners and verifies cleanup after
success and failure. It does not modify a developer machine or Host Security
Policy.

## Known evidence boundaries

Matched-host filesystem and network comparisons cover only the native
platform/mode/transport combinations that actually run. Process lifecycle,
output/yield, cancellation, resource defaults, and approval/escalation need
their own equivalent tests before being described as matched Codex behavior.
The App Server process path has a matched-host Linux exercise through the real
stdio protocol, host approval relay, retained process session, stdin resume,
and native Bubblewrap. Native Windows App Server execution and background
cross-turn fixtures also passed on a disposable Windows 11 CI runner with
strict host-state checks; record the tested revision below. Exact-head and
matched comparisons are not interchangeable. macOS App Server qualification
remains required. External-sandbox claims are limited to scenarios with a real
caller-owned outer boundary. A green check that omitted any applicable native
fixture leaves that acceptance item open.

### Linux explicit proxy native qualification checkpoint

The qualification-only Cargo feature `explicit-proxy-host-fixture` exercises the
existing general Bubblewrap launcher with a canonical descriptor-pinned
`rejentt-sandbox-runner` mounted read-only. The runner verifies its image,
the private loopback namespace and existing security-state requirements before
the exclusive listener handoff, closes all inherited non-standard descriptors,
and installs the explicit socket-family filter before literal argv execution.
The strict fixture transfers the isolated listener to a host-owned local echo
endpoint and checks actual bytes, denied direct access to the host endpoint,
denied standalone Unix sockets, read-only workspace and descriptor cleanup.

On a suitable native Linux runner:

```sh
cargo test --locked --features explicit-proxy-host-fixture --test native_explicit_proxy_fixture
cargo test --locked --features explicit-proxy-host-fixture --test native_explicit_proxy_fixture -- --ignored --nocapture
```

The second command must pass with actual payload evidence; unavailable host,
setup failure, or an ignored-only test run is not qualification. This local
echo test is not an attribution or HTTP/SOCKS policy test. The echo fixture is not the production Runtime route and cannot grant saved
network rules. The separate opt-in Linux candidate uses the shared host-owned
Runtime route; see the exact managed frontend observations in the [parity
matrix](codex-parity-matrix.md). The default distributed Runtime still refuses
managed-controller admission.

The same qualification-only feature also exercises the scoped managed HTTP and
SOCKS transport with two independently owned private listener handoffs. The
trusted runner sends both listeners before waiting; the host acknowledges only
after the complete execution-scoped bridge has activated, including attribution.
The original single-listener echo fixture remains unchanged. The additional
strict native test uses actual HTTP and SOCKS allow/deny requests to disposable
loopback origins using the actual saved-rule parser and proxy policy compiler.
It checks controller deny precedence, fail-closed prompt-only rules, both
protocols' execution attribution records, direct host access denial, descriptor closure, read-only workspace and owner shutdown.

```sh
cargo test --locked --features explicit-proxy-host-fixture --test native_managed_proxy_fixture
cargo test --locked --features explicit-proxy-host-fixture --test native_managed_proxy_fixture -- --ignored --exact native_managed_http_socks_routes_enforce_policy_and_attribution --nocapture
```

The ordinary feature test also runs the same saved-rule request script through
the complete host-owned HTTP/SOCKS bridge on loopback, with fully drained HTTP
request headers and bounded response shutdown. It verifies policy/attribution
and host transport cleanup without claiming native namespace isolation.

The adapted proxy is an optional dependency of the explicit qualification
feature; the ordinary product link excludes it and the production policy
selector does not activate managed routes.
A managed fixture pass does not establish actual TaskSession/frontend
authorization, policy attachment or other native platform parity.

### macOS managed proxy strict qualification checkpoint

The pinned source, Codex `68d847b07bcc38a7ca8cbf623f74bb0abefcf962`
`codex-rs/network-proxy/src/proxy.rs` (portable loopback port projection)
and `codex-rs/sandboxing/src/seatbelt.rs::build_seatbelt_network_policy`,
uses narrow `(allow network-outbound (remote ip "localhost:<port>"))`
rules with the local TLS trust service. It does not describe a TCP-only or
IPv4-only rule. The staged Rejentt profile starts from these port rules and
adds a TCP4 restriction, default deny and existing protected paths without granting
general local bind, inbound, Unix sockets or network access. The native
qualification below tests whether those restrictions actually hold; no
production Runtime permission selects this staged route.

The qualification-only `macos-host-fixture` proxy feature reuses the existing
execution-scoped host relay and exact listener plan; macOS does not have the
Linux private network namespace handoff. It binds two actual host-owned IPv4
loopback relay listeners, grants only their port rules, rewrites managed proxy
aliases (including the generated macOS Git SSH fallback) and keeps execution
attribution tokens exclusively host-side. Because the relay is on the shared
host network, an unsandboxed process with access to the host listener can
connect to it and borrow its attribution. This route
does not establish peer process identity; the trusted-host assumption and
potential cross-protocol/address-family access require explicit qualification,
not weaker permissions or a production grant.

Run the following on an authorized native macOS CI runner after coordinating
the existing root qualification feature and optional dependency:

```sh
REJENTT_REAL_SANDBOX=1 cargo test --locked \
  --features explicit-proxy-host-fixture --test native_macos_managed_proxy_fixture -- \
  native_macos_managed_http_socks_policy_and_isolation --exact --ignored --nocapture
```

The strict test compiles saved network rules through the shared evaluator and
controller policy, then drives actual HTTP and SOCKS allowed/denied traffic
through the scoped relay, verifies denial attribution, exact startup marker, read-only and
workspace-write protected metadata/hardlinks, and process-group/relay cleanup.
It deliberately places live alternate IPv4 and IPv6 TCP and IPv4/IPv6 UDP
canaries at the exact granted port numbers and attempts direct origin,
ingress, TEST-NET access and local binding. Only explicit OS denial and no canary effects count as
success. A failure is a genuine native discrepancy or setup limitation to
investigate; these tests must not be skipped or relaxed to enable the route.
Linux compilation is not native macOS evidence. Production managed routing
remains disabled pending qualification and host ownership guarantees.

### Shared workspace lifetime qualification boundary

Retained App Server/native TUI and standalone CLI coordinate admissions by the
verified workspace filesystem identity under the existing private host-home
settings convention, independently of XDG history/profile roots. Unknown or
unverified process lifetimes remain held across restart; recovered records do
not restore process handles or grants. Legacy pending records compare saved
physical workspace identity, including a renamed directory. The private state
and transaction lock must be physically disjoint from the workspace, including
symlink/bind-mount aliases. A workspace covering the host home/private state
is refused for model task admission including Plan; use a project subdirectory.
The manually invoked `show`/`list` commands are unchanged. HOME-wide model Plan
would require an explicit separate design decision for private state/read
exclusion. Explicit alternate host homes are isolated authority contexts; an
undiscovered pending record in an older custom configuration root is not proven
clean. Full Access is unconfined and does not promise tamper resistance. Native
platform and matched reference qualification of this lifetime path remains
required; successful local lifecycle/wire regressions alone do not prove it.

### Observed qualification checkpoint (2026-12-25)

These are measured observations, not final acceptance. The original product
Drafts remain unmerged; the coordinated temporary branch includes the no-video
OpenTUI candidate. The PR Verify run for head
`4bf2b3b2619100782316d6aeccebdf587867f1ba` checked out synthetic merge
`553942f4464e54a9ecf131bd923b8856f87bf8cb`, not a standalone head checkout.
The matched manual run checked out
`e5c5f0c65f40c8262182e7957d98d1306cd80993`.

| Area | Observed evidence | Outstanding |
| --- | --- | --- |
| Linux and session ownership | [PR Linux job](https://github.com/rejenttai/rejentt/actions/runs/51685974629/job/159772696263): actual native sandbox and App Server retained background tests passed; overall job failed the Python workflow-planner fixture. | Re-run corrected planner on final head; complete matched native and timing evidence. |
| Windows | [PR Windows 11 job](https://github.com/rejenttai/rejentt/actions/runs/51685974629/job/159772630234): actual App Server native and cross-turn background, integrated MXC, strict managed offline transport and host-state cleanup passed. | Final manual exact-head, supported backend and matched comparison coverage. |
| Windows matched reference | [Historical combined run](https://github.com/rejenttai/rejentt/actions/runs/51678349768/job/159747391795): candidate strict managed fixture passed, pinned Core elevated reference did not satisfy the same stricter isolation test; reference transport-only and cleanup/host checks passed. | Repeat and record as a source behavior difference, not a passed strict reference or a reason to weaken the candidate. |
| macOS | [Exact coordinated native job](https://github.com/rejenttai/rejentt/actions/runs/51686079314/job/159772942568): ordinary Seatbelt filesystem/network, process session, Darwin address-record regression and actual pinned reference observation passed. Reference and candidate both connected to canonical and alternate local IPv4 listeners at granted ports in both modes; strict canonical-only isolation failed. | Keep staged managed route unavailable; further supported native enforcement or explicit acceptance of the capability limitation is required. This is not a failure of all macOS sandbox functionality. |
| Dependency and standalone package | [Exact combined Audit](https://github.com/rejenttai/rejentt/actions/runs/51686139305) and [installation/paired performance](https://github.com/rejenttai/rejentt/actions/runs/51686202406) passed. Stock isolated audit still rejects its OpenTUI license metadata; no waiver. | Final coordinated exact-head checks, native package proof and independent license/architecture review. |

The measured paired Linux x86_64 release builds used the same host and
50 alternating warm PTY samples with zero provider calls. Stock to coordinated
candidate: CLI 21,454,664 to 37,652,216 bytes; TUI 29,684,640 to 42,336,880
bytes; startup median 23.964 to 25.1335 ms; draft echo median 17.337 to
17.347 ms; ready-state aggregate RSS 10,829,824 to 13,512,704 bytes. The
candidate archive was 21,598,691 bytes. Combined runtime and renderer changes
are not a renderer-only size comparison. Resource and native wrapper overhead
qualification is still required; do not infer final platform parity from these
observations.

### Managed owner admission boundary (staged)

The linked qualification build shares the existing Runtime action dispatch,
process registry, and exact-task/turn host approval channel. The CLI terminal
adapter services the typed owner queue on the calling host thread; the App
Server relay acknowledges one outstanding typed event through its existing
pending map; the paired OpenTUI qualification uses the existing bounded
renderer worker channel and typed dialog. The ordinary controller selector is available only in the separate opt-in
`managed-network-runtime` candidate, excluded from default and distribution
builds. A model action, environment flag, renderer message, or serialized
reply cannot create a managed authority. No-channel, wrong identity, expired,
cancelled, superseded, and disconnected attempts remain denied. The ordinary
configuration path in default builds continues to refuse managed controller
selection. The candidate uses the same host-owned policy and authorization
route, not the qualification-only entry. Linux launch independently requires
the installed sibling runner pin and rejects workspace mount aliases.

Default task admission refuses a declared private owner controller even
when model defaults are bypassed with `--no-config`. This option does not
override the owner authorization path. In the opt-in candidate and the
qualification loader, an absent controller or a validated disabled controller
with no saved network rules selects no managed route. Invalid configuration,
unsupported platforms, and unavailable enforcement fail closed without
ordinary-process fallback. The opt-in Linux controller path distinguishes a
missing direct config from an unsafe existing authority source using
no-follow, descriptor-anchored traversal. An unreadable, aliased, nonprivate,
oversized or non-UTF-8 authority source produces typed refusal. A declared
controller must match the initial validated text at its qualified reread;
changing enabled to disabled during admission does not grant ordinary fallback.
Private unrelated malformed settings retain the ordinary no-authority behavior.
The default/distribution loaders are unchanged. If an owner
controller change causes refusal between retained preflight and the task
policy recheck, the host settles the earlier background lifetime before
rolling back the unadmitted turn, retains actual cleanup evidence and holds
further admission when cleanup is unconfirmed.

Before enabling a production route:

- Obtain exact-head native managed-route/cleanup verification, including the
  actual runner and proxy, matched reference behavior, negative direct
  networking tests, owner reply attribution and bounded cancellation. Native
  results from another head, an unavailable host, or compile-only tests are
  not activation evidence. Qualify Linux, macOS, and Windows independently;
  an unverified backend must fail closed.
- Load the controller and command rules only from the existing host-resolved,
  private owner settings path. Reject unsafe storage, unsupported controller
  options, an unsupported backend, or missing verified enforcement. Do not
  infer authority from a model-provided request, an environment variable, the
  renderer, or a qualification fixture entry.
- Preflight retained background authority before admitting a new task using
  the existing owner controller loader and background-policy comparison. At
  task installation, recheck the exact controller and workspace; semantic
  mismatch between preflight and install revokes the old route and retains
  settlement evidence. Do not combine normal and managed policy installation
  or transfer old generations, approvals, or native process handles.
- Bind the existing shared action gate and host reviewer to each actual
  admitted task/turn, preserving per-attempt identity, bounded deadlines,
  cancellation and cleanup on turn end. Use the same CLI, TUI and App Server
  path; owner callbacks must not dispatch/reenter the process/session or
  mutate workspace state while a process poll holds its interaction lease.

The managed transport can be linked without the echo qualification entry.
The 2026-12-26 exact opt-in Linux candidate passed managed frontend tests with
installed development binaries; normal release packaging passed separately.
This does not establish release-profile managed enforcement. Production feature
selection must occur only after the relevant native backend and installed
package have passed those checks. macOS and Windows managed routes remain
fail-closed at this checkpoint. See the [parity matrix](codex-parity-matrix.md)
for exact revisions, observed stronger and mismatched native effects, and
remaining qualification. The linked qualification build is not a supported
production configuration.

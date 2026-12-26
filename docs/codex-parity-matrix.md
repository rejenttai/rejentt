# Native sandbox parity matrix

Reference: [OpenAI Codex](https://github.com/openai/codex/tree/68d847b07bcc38a7ca8cbf623f74bb0abefcf962) at commit `68d847b07bcc38a7ca8cbf623f74bb0abefcf962`.
This matrix covers the sandbox and the Rejentt Runtime paths required to
select, authorize, launch, and supervise a process in it. Source inspection is
not native execution evidence.

| Area | Pinned Codex behavior | Rejentt adaptation | Evidence required for acceptance |
| --- | --- | --- | --- |
| Runtime and authority | One execution path resolves approval, sandbox, network, resource, and process decisions before reaching the OS backend. An explicit prefix `allow` can bypass managed sandboxing only when every lowered segment has an explicit matching allow rule; heuristic approval does not grant that bypass. Trusted project rules load only under explicit user trust. | The existing Core/Harness/Tools path owns authorization, and `rejentt-sandbox` enforces the selected policy unless the shared gate grants one exact host-process request from a trusted user or explicitly trusted project rule. That request has no Rejentt-managed filesystem or network confinement; the explicit resource policy remains active. The one-shot grant remains task/turn/workspace-bound and is rechecked at spawn. CLI, TUI and the persistent stdio App Server use the same host task path. The App Server negotiates task execution explicitly; sandbox, network and approval remain host-selected. Saved network rules compile into a source-derived exact-host static decision. On Linux the opt-in `managed-network-runtime` candidate loads only private host-owned controller and rule configuration through the same Runtime path; unsupported/default builds and unavailable enforcement fail closed. Static configured decisions are not grants. The candidate is not selected by the default distributed builds. | Exercise rule and no-rule requests through CLI, TUI and App Server execution entry points. Confirm that unmatched segments, prompt approval, heuristics, sandbox setup failure, replay and stale grants cannot select the host path. Verify the Windows TUI session path on a native console and retain exact-head native process evidence for each frontend. |
| Command and session contract | `exec_command` accepts shell or direct argv, working directory, PTY, yield time, and `max_output_tokens`. Initial yield defaults to 10 seconds. `write_stdin` defaults to 250 ms; empty polls are bounded from 5 to 300 seconds. Windows initial yield has a 10-second floor. The session table uses a soft limit of 64 with LRU eviction and protects recently used sessions; contention can temporarily exceed the limit. | The shared task-bound process session carries stdin, PTY, yield/resume, cancellation, timeout, sandbox evidence, and output through the selected backend. Rejentt uses the same yield defaults and numerical session limit, but atomically reserves a slot before spawning and rejects at the hard limit rather than evicting retained results. Failed, cancelled, or denied launches release their reservation. The hard limit preserves the existing verified result-retention behavior; identical eviction parity is not established and any change must preserve that contract. Stdin writes use bounded nonblocking queue admission; the result explicitly says whether the bytes were queued so backpressure never blocks a yield or masquerades as successful delivery. | Native session tests must pass on Linux, macOS, and Windows. `SandboxUnavailable`, setup failure, skipped, ignored, or older-head results are not passes. Matched-host lifecycle comparison remains separate from source-derived unit tests. |
| Output | Codex retains a combined ordered stream with a 1 MiB stable head/tail byte cap. `max_output_tokens` defaults to 10,000 and truncates the combined model-facing result on UTF-8 boundaries. | Resumable sessions retain bounded ordered output from both pipes, expose one model-facing output field, preserve separate stream fields for trusted Rejentt callers, and enforce the token budget across the combined result. There is no pending-chunk-count cap. | Exercise combined stdout/stderr output, truncation, zero and explicit token budgets, UTF-8 boundaries, and output across resumed polls. Include native process/session evidence. |
| Linux | The launcher selects a compatible system Bubblewrap or its bundled helper and applies native filesystem, network, namespace, and syscall policy. Ordinary sandboxing does not require systemd or cgroups. | The shared resolver selects system or bundled Bubblewrap before spawn. The pinned helper is bundled, digest-checked, opened without following symlinks, and retained through launch. Workspace and current-directory descriptors are pinned. | On the exact head, run native system and bundled helper checks, filesystem and network allow/deny tests, process session checks, and same-host pinned-Codex effect comparisons. |
| macOS | The launcher applies the native Seatbelt filesystem and network profile for the selected mode. | The shared execution path builds a Codex-derived Seatbelt profile, clears the child environment, and uses a private per-run temporary root. | On the exact head, run native filesystem, network, session, and path-mutation checks and compare equivalent effects with pinned Codex on the same host. |
| Windows backend selection | The pinned source supports configured `mxc`, `elevated`, and `unelevated` backends. MXC selection also observes `allow_mxc`, resolved rollout eligibility, and native availability. A backend unable to enforce the resolved policy fails closed; explicit setup or launch failure does not retry through weaker isolation. | Rejentt supports `auto`, `mxc`, `elevated`, and `unelevated`, with per-user `[windows] sandbox` and `allow_mxc` settings. Task selection takes precedence. MXC probing and policy capability checks happen before spawn. MXC is not a universal prerequisite. Rejentt does not ingest Codex's server-resolved `prefer_mxc` feature state; its `auto` policy uses local availability and the selected host policy. | Verify each available native backend and configuration precedence on the matched host. Explicit backend failure, native availability failure, and cleanup failure must remain failures. Full-platform CI includes a disposable Windows 11 native MXC fixture with before/after host-state checks. |
| Modes and policy | Read-only and workspace-write govern filesystem effects; network policy is independent. Full Access is explicit. An explicit command allow may request bypass of the managed sandbox for the exact command, subject to all-segment matching. External sandbox means a caller-provided outer boundary. | The task snapshot remains unchanged. A trusted user or explicitly trusted project rule can grant one exact host-process invocation without Rejentt-managed filesystem or network confinement; resource controls still apply, later actions keep their task policy, and caller-owned external confinement remains in force. Approval prompts and heuristic allows do not grant the rule bypass. | Test allowed and denied filesystem/network effects on all supported native platforms. Verify exact-match, mixed-segment, replay, stale-policy, setup-failure and external-boundary cases. |
| Resource and lifecycle | The process contract supports yield/resume, input, output, timeout, cancellation, and cleanup without mandatory host services unrelated to the selected sandbox. The pinned source separates interactive execution without an implicit wall deadline from one-shot execution with its own timeout. | Rejentt keeps its host-owned resource and recovery policy while the sandbox path adds no mandatory systemd/cgroup prerequisite. Backend capability failures remain typed and fail closed. | Run exact-head native process, PTY, cancellation, timeout, and cleanup tests. Compare output/yield, lifetime, cancellation, and resource defaults with pinned Codex where an equivalent host fixture exists. |
| Packaging and license | Codex source and each bundled dependency retain their respective license obligations. | Rejentt packages its adapted backends and required notices without depending on an installed Codex runtime. Bundled Bubblewrap retains its source and LGPL obligations. | Check locked builds, standalone package smoke, source provenance, notices, and dependency licenses. Independent license/dependency review is recorded separately from CI. |

The current exact-head run and its actual job outcomes are linked from the
[Draft PR checks](https://github.com/rejenttai/rejentt/pull/1023). A green
generic build does not prove native confinement. Only tests that actually run
and pass count as evidence.

## Observed qualification, 2026-12-26

These are terminal observations for Runtime `0753b82f8b1fbbfbc4dda94109179d5b1198117e`,
renderer `46f61adbcaf6ffe56449fbd833c384e1865f635a` and the combined tree
`141f9cd61ac71a8ae05ff2a629c3d6754dd059f4`. They do not qualify a later revision.

| Exact evidence | Observed result and limits |
| --- | --- |
| [Runtime Verify](https://github.com/rejenttai/rejentt/actions/runs/51845914581) and [full-platform comparison](https://github.com/rejenttai/rejentt/actions/runs/51846066047) | Verify succeeded on one retry after a pre-effect Windows WFP host-state instability; Linux and ordinary Windows succeeded. Windows 11 actual App Server/MXC/offline effects and owned cleanup/host-state checks succeeded. Full qualification failed strict macOS isolation and the pinned Windows managed comparison. Runtime-only stock renderer Audit failed its existing LGPL dependency policy. |
| [Combined Linux](https://github.com/rejenttai/rejentt/actions/runs/51849097846/job/160317311763) | Installed candidate CLI and App Server managed owner-policy tests succeeded. The digest-qualified development TUI executed its dedicated native owner-denial test, 1/1 with zero ignored. Extracted release PTY exercised retained background work, fresh approval, Collect/Stop, Plan cleanup and terminal restoration separately. Actual system and bundled Bubblewrap filesystem/network/direct I/O comparisons matched pinned Codex. This is not release-profile managed-route qualification. |
| [Combined Windows 11](https://github.com/rejenttai/rejentt/actions/runs/51849097846/job/160297481792) | Actual candidate App Server, MXC, strict offline direct TCP/UDP/DNS denial, cleanup and unchanged-host state succeeded. The pinned Core reference connected alternate IPv4/IPv6 TCP and accepted inbound connection; observed UDP/DNS effects were false. Strict matched gate failed. Candidate offline isolation is stronger in these observed effects, but production route identity and live filter lifetime proof remain missing and managed admission stays fail-closed. |
| [Combined macOS](https://github.com/rejenttai/rejentt/actions/runs/51849097846/job/160317311845) | Ordinary Seatbelt filesystem/network and process-session tests, corrected positive listener fixture, and pinned reference characterization succeeded. Candidate and reference connected to alternate IPv4 same-port TCP in read-only and workspace-write profiles; an unscoped peer borrowed execution attribution and literal IPv4 sandbox-exec policy was rejected. Strict managed verification failed; production admission stays fail-closed. Later App Server and renderer checks, ordinary matched-reference comparison, release package and performance were SKIPPED after the strict failures; no final combined macOS evidence for them. |
| [Combined Windows](https://github.com/rejenttai/rejentt/actions/runs/51849097846/job/160317311779) | Actual native no-video renderer ConPTY streaming, Ctrl+C, resize, editable draft and Thai grapheme/caret, shared session and exact terminal restoration succeeded. Extracted package and App Server initialize smoke passed. This is not a managed-network production route test. |
| [Combined Audit](https://github.com/rejenttai/rejentt/actions/runs/51849139111) and [installed comparison](https://github.com/rejenttai/rejentt/actions/runs/51849179943) | All three audit groups and standalone install rehearsal succeeded without an OpenTUI LGPL exception. Original fxhash/debugserver-types notice identities remain unresolved; technical Audit is not distribution-rights clearance. |

The same-host Linux wrapper timing uses 30 alternating measured pairs after
five warmups. Codex → Rejentt median/p95 milliseconds: read-only
49.313927/50.690449 → 19.442297/22.293646; workspace-write
57.429709/58.522337 → 21.823865/23.686690. Earlier read-tail regression is
retained below. Rejentt includes CLI, local model driver and cleanup, while
Codex measures its launcher; this is not pure backend overhead. Held-input
process-tree RSS was 84,893,696 → 18,386,944 B. Sampled live-workload maximum
RSS was 84,799,488 → 18,747,392 B; 2,910,397 iterations and coarse same-shell
CPU delta 1 → 2 s establish some CPU progression, not continuous compute or
lifetime peak.

Same-host stock → combined release build with 50 alternating warm PTY samples:
CLI 21,454,664 → 36,699,872 B, TUI 29,684,640 → 41,343,256 B, startup median
25.2055 → 26.2525 ms (p95 26.127 → 27.57 ms), draft echo 17.42 → 17.431 ms,
ready idle RSS 10,825,728 → 13,348,864 B. Linux tar.gz 21,500,678 B and Windows
ZIP 67,500,028 B passed extraction; combined macOS package was not verified.
Standalone App Server initialize-only Linux 33,653,568 B, startup
median/p95 1.866847/1.942483 ms, idle RSS 7,110,656 B; Windows 24,052,224 B,
11.1356/11.9387 ms, idle working set 8,626,176 B. These server metrics do not
measure provider requests or a complete user workload. No release or merge
readiness follows from the passed subset.

## Observed qualification, 2026-12-25 (prior heads)

The runtime-only head `9fc1acb6d4e126e8d1409691b618fed721380bad` and
paired no-video integration head `effb90f7c4be8c667ce88b7d6367101d7fc7f146`
were tested separately. These observations do not qualify a later revision.

| Exact evidence | Observed result and limits |
| --- | --- |
| [Runtime Verify](https://github.com/rejenttai/rejentt/actions/runs/51754274854) | Ordinary Linux and Windows passed. Native Windows 11 failed the strict WFP host-state verification after actual App Server execution; the preceding head's pass is not a pass on this head. Isolated OpenTUI 0.9.18 Audit failed. |
| [Paired Linux](https://github.com/rejenttai/rejentt/actions/runs/51754378680/job/160025653007) | Passed actual App Server 17/17, native bundled Bubblewrap filesystem/network/process sessions and explicit proxy fixture, and extracted CLI/TUI package. Both bundled and distribution Bubblewrap 0.6.1 (without bundled fallback) matched pinned Codex read/write filesystem, 16 TCP/UDP IPv4/IPv6 loopback effects and direct process stdin/stdout/stderr on the same host. The reference fixture home correction resolved the prior distribution comparison failure. |
| [Paired native Windows 11](https://github.com/rejenttai/rejentt/actions/runs/51754378680/job/159994455307) | Rejentt candidate integrated execution, managed transport fixture, cleanup and host-state checks passed. Pinned Codex strict comparison failed: alternate same-port IPv4/IPv6 connections and local bind/inbound were possible. Reference cleanup and host verification passed. The stricter Rejentt effect is retained; this is not a matched strict comparison pass. |
| [Paired macOS](https://github.com/rejenttai/rejentt/actions/runs/51754378680/job/160025653027) | Native Seatbelt managed transport strict qualification failed: both candidate and pinned reference permitted alternate same-port IPv4 TCP in read and write profiles. Native managed production authorization is still refused. Later packaging/metrics did not execute in this job. |
| [Paired Windows package](https://github.com/rejenttai/rejentt/actions/runs/51754378680/job/160025653033) | Passed actual installed ConPTY stream/cancel/resize/caret restoration, release sandbox and extracted no-video ZIP smoke. Archive 64,037,478 B; SHA-256 `34d7b61708c2681a48cf9f6dfa7bd0f360661486c037e477f190bb6e5b49f312`. CLI 29,722,624 B; TUI 31,473,152 B. This does not prove final retained MSVC attribution mapping. |
| [Paired Audit](https://github.com/rejenttai/rejentt/actions/runs/51754510279) and [installed package](https://github.com/rejenttai/rejentt/actions/runs/51754594461) | Both passed, including original source rebuild and license audit; no OpenTUI LGPL exception. Linux archive 21,595,852 B; SHA-256 `6e5e620d0d6ef7ed6ebf3ddb25e695c4fd3d045aa1d68db34eedf902d6ed682e`. Passing these historical checks does not prove complete linked-source attribution or release legal approval. |

Linux x86_64 release native-wrapper measurements from the paired full run used
30 alternating measured pairs after five warm-ups per profile. Median/p95
milliseconds, pinned Codex → Rejentt: read-only 41.962/43.029 → 17.841/18.503;
workspace-write 48.655/49.796 → 19.353/35.478. One Rejentt write sample was
232.626 ms, with delays before the first fixture request and after the last
fixture reply; independent phase review did not establish a reproducible
Runtime defect. Rejentt measures CLI plus local model driver and cleanup,
while Codex measures its launcher. This is not pure backend overhead.

Same-host stock → paired package renderer comparison: CLI 21,454,664 →
37,655,016 B; TUI 29,684,640 → 42,335,408 B; warm ready startup median
22.098 → 23.2435 ms; draft echo median 17.290 → 17.2895 ms; ready idle RSS
10,792,960 → 13,778,944 B. The standalone App Server's 50 measured initialize
requests yielded Linux median/p95 1.556/1.612 ms and idle ready RSS 7,270,400 B;
Windows median/p95 12.628/14.150 ms and idle working set 8,613,888 B. These
are one-process initialize-only measurements, no provider calls or installed
App Server package membership. They do not establish active memory or equivalent
workload latency. Independent reviews identified further authority and package
notice corrections; new exact-head qualification and active-session evidence
remain required. The aggregate full run failed; no merge or release is implied.

## Observed qualification at `f9970b0`

The [ordinary Verify run](https://github.com/rejenttai/rejentt/actions/runs/51337849759)
and [full-platform run](https://github.com/rejenttai/rejentt/actions/runs/51341443793)
passed on `f9970b013dd2d661dc8249569907305b9ed8a61f` (2026-12-23).
Audit, MSRV, Coverage, CodeQL and Ubuntu install rehearsal also passed.
These are observations of that revision, not qualification of a later head.

| Platform / scenario | Observed result |
| --- | --- |
| Ubuntu 22.04 | [Native](https://github.com/rejenttai/rejentt/actions/runs/51341443793/job/158613571328) filesystem, network, process session, App Server and installed package passed. Same-host pinned Codex matched read-only/workspace-write effects, 16 TCP/UDP IPv4/IPv6 loopback scenarios and direct-command stdin/stdout/stderr. |
| macOS 15 | [Native](https://github.com/rejenttai/rejentt/actions/runs/51341443793/job/158613571396) Seatbelt filesystem, network, process session, App Server and installed package passed. The same matched-reference filesystem, 16 network, and direct-command I/O scenarios passed. |
| Windows Server | [Native](https://github.com/rejenttai/rejentt/actions/runs/51341443793/job/158613571265) unelevated process session, Full Access lifecycle, native TUI pseudoconsole and portable ZIP checks passed. This is not Windows 11 MXC evidence. |
| Windows 11 ARM64 (x64 emulation) | [Native](https://github.com/rejenttai/rejentt/actions/runs/51341443793/job/158613465701) MXC, App Server and host-state cleanup passed; the pinned comparison included UDP and yielded process stdin/stdout/stderr. The earlier failed cleanup and App Server runs remain historical failures, not passes. |
| Lifecycle review regressions | Linux CI passed cancelled approval wait, late approval after interrupt, completed-result retention and bounded-descriptor scan. The [Codex review](https://github.com/rejenttai/rejentt/pull/1023#issuecomment-8006723471) reported no major findings at this head; this is not independent human approval. |

### Local binary and startup baseline

Both revisions built on the same Linux x86_64 cloud host with Rust 1.89.0,
`cargo build --release --locked --features app-server,tui` and the four
explicit binary targets below. The base was
`ed4338470bea1c79133647486bababdd6172684e`; the candidate was the exact
`f9970b0` revision above. Default release profile, unstripped bytes:

| Binary | Base bytes | Candidate bytes | Change |
| --- | ---: | ---: | ---: |
| rejentt | 21,032,088 | 35,114,880 | +66.96% |
| rejentt-tui | 17,636,984 | 31,969,664 | +81.26% |
| rejentt-app-server | 625,328 | 31,086,136 | +4,871.17% |
| rejentt-sandbox-runner | 854,744 | 849,944 | -0.56% |

The base App Server was a one-shot handshake probe; the candidate implements
persistent task execution using the existing Runtime. Its footprint is not an
equal-feature regression comparison. CLI/TUI grew with the integrated process
and command-policy implementation; the renderer-free Linux normal/build
Cargo graph grew from 145 to 324 distinct formatted package entries. The
pinned Starlark parser and its dependencies account for part of that increase.
No parser or policy component was removed simply to improve this statistic.

Warm-cache startup was measured with alternating revisions, five warm-ups
and 50 subprocess invocations per revision; peak RSS was measured with
10 per-revision invocations using `wait4` from a small native launcher:

| Operation | Base median / p95 (ms) | Candidate median / p95 (ms) | Median peak RSS (KiB) base → candidate |
| --- | ---: | ---: | ---: |
| CLI `--version` | 0.843 / 1.141 | 1.073 / 1.388 | 2,806 → 5,620 |
| App Server initialize and EOF | 0.713 / 0.838 | 1.163 / 1.345 | 1,348 → 6,708 |

This measures short startup/handshake only, not resident interactive or
sandboxed execution overhead. The cloud host did not have libcap development
files; these local binary builds did not qualify the separate bundled
Bubblewrap helper. The complete installed-package tests are the hosted runs
above. Owner-managed host bundled-helper compatibility, equivalent process-launch and
steady-state resource measurements, and final combined package footprint
still require evidence. No host security setting was changed.

Source provenance checks at this revision found the upstream Bubblewrap
COPYING and seven retained C/header build inputs byte-identical to the pinned
upstream tree; the Windows vendored Apache license and pinned Microsoft MXC
MIT license also match their upstream sources. The portable bundle checks
exercise source/notice inclusion, but these checks are not legal clearance or
proof of a reproducible standalone helper source build. The historical `f9970b0` audit included an isolated OpenTUI example
`opentui-sys` 0.9.18 exception. That exception was removed on `5c27770` and
[Audit on `e2b626f`](https://github.com/rejenttai/rejentt/actions/runs/51431970024/job/158926939301)
failed on the unchanged upstream license declaration. OpenTUI migration is a
separate dependency workstream; do not restore the exception, weaken checks,
or duplicate that migration here.

## Follow-up evidence after `f9970b0`

- [`e2b626f` ordinary Verify](https://github.com/rejenttai/rejentt/actions/runs/51431969613/attempts/2)
  passed on attempt 2, including [native Windows 11 MXC/App Server and host-state
  cleanup](https://github.com/rejenttai/rejentt/actions/runs/51431969613/job/158937787262).
  Attempt 1 passed native process execution but failed strict WFP restoration:
  three new MXC registrations and changes to non-MXC provider contexts and filters
  were observed. The cleanup planner declined ambiguous deletion. The unchanged-head
  retry does not erase the failure or establish its cause. A future recurrence
  requires isolating the idle host inventory and reference/lifecycle phases, not
  weakening the final semantic fingerprint. [The same WFP failure recurred on
  `a5e1ece`](https://github.com/rejenttai/rejentt/actions/runs/51625374607/job/159571212367),
  despite both native execution fixtures and temporary cleanup passing. The
  diagnostic-only checkpoint steps observe one idle interval and post-App-Server
  and post-integrated execution points on the disposable runner; they report
  sanitized semantic multiset deltas and cannot change the baseline or final
  gate. Local PowerShell syntax and synthetic multiset/baseline/temporary-file
  tests passed; real Windows checkpoint output is still required. Ordinary
  Verify omitted the full macOS and pinned reference qualification.
- [Ubuntu install rehearsal](https://github.com/rejenttai/rejentt/actions/runs/51431969616)
  on `e2b626f` verified the installed bundle, locked standalone Bubblewrap source
  rebuild and version. The previous same-host comparisons forced Rejentt's bundled
  helper but did not establish that the pinned Codex reference selected its bundled
  helper. Bundled-to-bundled qualification requires the reference helper built first,
  its digest pinned at CLI compilation, and actual selection evidence under a
  controlled lookup path. Bundled availability on the owner-managed host is not established.
- Follow-up local Rust 1.89 regressions demonstrated that a FIFO at the installed
  helper name blocked before file-type validation and that two queued polls could
  return the same terminal result twice. The nonblocking open and interaction-lock
  recheck passed their regressions without weakening inode verification, authority,
  or output retention. A separate descriptor invariant ensures the sealed helper
  remains above the fixed child `dup2` destinations; the bundled helper focused
  suite passed 5/5 and the process session suite passed 15/15. These are local
  regression results, not new native qualification.
- The unchanged pinned network-proxy `domain_matcher.rs` and `policy.rs` compiled
  in an isolated Rust 1.89 fixture with already locked `anyhow` and `url` versions.
  Thirteen tested exact configured-host vectors matched the source evaluation and
  the adapted policy tests (33/33 passed). `CompiledNetworkDomains` retains literal
  grammar, numeric denial equivalence, scoped address handling and deny precedence;
  it does not start a proxy, evaluate DNS results, grant network access or replace
  the runtime's fail-closed loader. The entire pinned managed proxy cannot be used
  unchanged on Rust 1.89: all nine Rama alpha.4 target/direct framework crates
  declare Rust 1.91, and the pinned nonoptional AWS dependency chain selects
  `aws-smithy-types` 1.9.0 (Rust 1.94.1). This is a lower bound for the complete
  pinned graph, not a measured minimum compiler for a final Rejentt feature closure.
  No new dependency version was introduced by the static evaluator slice.
  The approved shared source-build minimum is now Rust 1.94.1 (existing
  editions retained). In an isolated workspace derived from the pinned Codex
  lock, Cargo 1.94.1 resolved 388 packages, including 381 registry packages and
  seven original path packages, without selecting different versions or
  checksums. The highest declared requirement was `aws-smithy-types` 1.9.0:
  Rust 1.94.1. The original source required a newer standard-library API
  (`Vec::push_mut` in model-facing ID binding); the existing stable push/index
  semantics enabled a locked offline check of the original proxy library and
  binaries on Rust 1.94.1. The Product's focused first-party all-target check
  with App Server and TUI features also passed on Linux at this compiler with
  the existing locks. This establishes compiler compatibility for these
  measured slices, not the final integrated proxy dependency closure,
  enforcement or native cross-platform acceptance. Source builders and CI
  require the higher compiler; already-built binaries do not.

The base-to-`e2b626f` root lock grew from 249 to 496 package-version entries.
The current Linux normal/build graph selects 324 entries; the exact hosted
release build compiled 357 entries including build helpers/proc macros, 161
not present in the base lock. These counts describe different scopes, not linked
bytes. The pinned Starlark parser closure accounts for 106 new lock entries
(99 were observed compiling in the release run); keep the parser and security
behavior. PowerShell grammar is a potential Unix-only compile-graph reduction
only after verifying all real callers and keeping cross-host tests. URL remains
needed by the pinned static evaluator's numeric host normalization. No component
was removed based solely on counts. Steady-state and installed payload/actual
execution overhead remain distinct measurements to complete.

## Linux release measurements on the `a5e1ece` tree

Measured locally on Debian 13 x86_64 with Rust 1.89.0, same host and
`cargo build --release --locked --features app-server,tui` for the four
explicit binaries. Base `ed4338470bea1c79133647486bababdd6172684e` and
candidate tree `f80470adea722d81823f194beae1e859e2afa047` (remote
`a5e1ece80b336d10ba74191c28c107141f9e154e`) were rebuilt, with no host security
policy change. Comparable unpinned binary bytes:

| Binary | Base bytes | Candidate bytes |
| --- | ---: | ---: |
| rejentt | 21,019,720 | 35,105,200 |
| rejentt-tui | 17,624,600 | 31,933,696 |
| rejentt-app-server | 625,328 | 31,066,176 |
| rejentt-sandbox-runner | 854,752 | 850,456 |

The bundled helper was subsequently built from retained source with libcap 2.75
headers extracted into a temporary build directory from the Debian package;
no system installation was performed. Its digest was pinned for a second
candidate build. The helper is 516,928 bytes and dynamically uses libcap.so.2.
The two checkout-specific Linux packaging scripts actually verified checksums,
extraction, isolated-prefix installation, no-model Quickstart, terminal smoke,
uninstall, and the candidate's standalone locked helper source rebuild/version.
Local package metadata uses the tested checkout object ID (candidate local
commit `6b3e40a`, identical tree to remote `a5e1ece`); no release artifact was
published. The packages exclude the separately built App Server.

| Package data | Base | Candidate |
| --- | ---: | ---: |
| gzip archive bytes | 11,738,333 | 20,043,065 |
| sum of installed payload file bytes | 39,512,775 | 68,643,248 |
| payload files | 9 | 25 |

For the unpinned builds, a small native wait4 launcher measured 50 warm,
interleaved invocations per revision after five warm-ups. Peak RSS uses
`wait4`, not cumulative child statistics or the Python process's inherited
high-water value.

| Operation | Base median / p95 ms | Candidate median / p95 ms | Median peak RSS KiB (base / candidate) |
| --- | ---: | ---: | ---: |
| CLI --version | 0.8325 / 1.0312 | 1.0442 / 1.4964 | 2708 / 5526 |
| App Server initialize and EOF | 0.7852 / 1.0009 | 1.3057 / 1.8048 | 1326 / 6390 |

The initialized persistent candidate App Server measured `/proc` RSS 6368 KiB,
PSS 5606–5614 KiB, two threads at 1, 5 and 10 seconds while stdin remained open;
EOF exited 0. The base handshake process exited immediately, so it has no
comparable idle server measurement. A separate actual idle scripted TUI
preview in a 120-column by 32-row PTY at 1.5 seconds measured RSS/PSS 3504/2793
KiB (base) and 6792/6079 KiB (candidate), one thread each; both exited 0 and
restored the alternate screen. This is a preview measurement, not live model
chat or the separate OpenTUI renderer migration. The same controlled loopback
provider fixture ran a real Full Access `/bin/echo` through the CLI and required the
payload, exit/cleanup and final task result; 30 iterations after two warm-ups.
Median/p95 time from the first provider response to the next request served
was 1.8844/2.6550 ms; direct echo in the same temporary workspace/env was
0.6712/0.7823 ms, with median paired difference 1.2503 ms (includes dispatch,
process supervision, provider loopback, not pure sandbox latency). A separate
10-iteration real Full Access stdin/yield/resume fixture confirmed stdin and
both streams in the next model observation: median yield-to-next-request
252.9374 ms (requested 250 ms), resume-to-next-request 1.4067 ms. The base has
no equivalent persistent process-session interface. Neither Full Access
measurement establishes native sandbox overhead.

The pinned candidate native attempt on this cloud host failed before payload
execution: Bubblewrap could not create the NETLINK_ROUTE socket. A previously
permissive read-only fixture actually reported a false PASS on this same
pre-payload failure. The focused correction recognizes the exact upstream
startup diagnostic only when the complete private status stream lacks an
exit record; the anti-spoof regression retains a real payload exit if an
exit record exists. The new fixture requires the controlled touch payload's
actual denial in the quoted observation and rejects unrelated setup errors.
The old fixture failed four regression assertions; the patched Python tests
passed 3/3 (also independently re-run). The Rust startup/anti-spoof tests
passed 2/2. A real rebuilt debug CLI with the bundled digest then returned
`SandboxUnavailable` and the strict fixture rejected qualification on this
unchanged host. Native Linux performance is BLOCKED here, not a measured pass.
Earlier qualification receipts are retained historically; the stricter
read-only evidence requirement must run on the next exact head across the
applicable native hosts.

## Managed transport, compiler and coordinated renderer checkpoint

The shared source-builder MSRV is now Rust 1.94.1 (existing editions
unchanged). The pinned managed-proxy dependency closure requires this exact
floor through `aws-smithy-types` 1.9.0. The original isolated proxy graph
contained 388 resolved packages. It now uses the source-derived Rama alpha.4
Hickory/Jiff security backports, with exact upstream registry provenance and
policy-checked package-specific licenses. No general license exception,
LGPL exception, advisory suppression or higher compiler was used.

- On exact Product revision `3acdafe2285d91db6e1470b31b24a5e8b08d8209`,
  [Audit](https://github.com/rejenttai/rejentt/actions/runs/51645233499)
  passed the workspace and explicit proxy advisory, license, bans and sources
  checks plus the original Rama registry identity check. The isolated
  renderer audit still failed on the prior OpenTUI 0.9.18 LGPL metadata.
  That failure remains open until coordinated renderer integration, not an exemption.
- The exact preceding revision `20a25615c8e5cd26628dfa91f7c85025fb01c3cb`
  [Verify](https://github.com/rejenttai/rejentt/actions/runs/51641939849)
  completed Ubuntu, ordinary Windows and native Windows 11 successfully.
  App Server and integrated native fixtures ran once and passed. Idle WFP
  objects were 1,257; all four added phase checkpoints and the after-integrated
  snapshot remained at the identical temporary MXC-only delta of one provider
  and two sublayers. The final strict host-state restoration gate passed.
  Earlier mixed foreign WFP drift remains unexplained; do not generalize this
  result to later heads.
- General explicit Linux transport is still qualification-only. The trusted
  mounted runner and one private listener fixture require exact namespace,
  image and descriptor evidence; the local native attempt failed before
  payload at NETLINK_ROUTE. The dormant macOS narrow loopback-port policy and
  Windows exact preprovisioned identity fixture do not establish actual
  managed-proxy egress. The Windows admission fixture passed its separate
  native step on `3acdafe`; integrated native verification was still pending.
- Local follow-up tree `976bbde8c671241a9e87cdeb6d4f61ff0b3fff90` builds
  the actual source-derived host-side bridge with scoped attribution,
  pinned listening-socket ownership, bounded explicit connections and
  cancellation/drain. Rust 1.94.1 proxy tests passed 398/398 plus 3/3
  dependency-backport tests, including four actual controlled HTTP/SOCKS
  allow/deny, attribution, foreign handoff, cached callback, UDP refusal and
  live relay cleanup tests. Stable 1.101.0 strict Clippy passed. The boxed
  internal denial-response correction preserves the actual Rama wire response.
  The local permissions package passed 66/66 tests and stable strict Clippy
  after removing two demonstrably unused private projections. Windows-only
  test binaries were not run on Linux. The complete shared Runtime still
  rejects saved network rules; the bridge is not a production grant or a
  native cross-namespace proxy proof.
- Existing renderer Draft [#1024](https://github.com/rejenttai/rejentt/pull/1024)
  on `46f61adbcaf6ffe56449fbd833c384e1865f635a` passed its six ordinary
  workflows and [no-video native qualification](https://github.com/rejenttai/rejentt/actions/runs/51641130292)
  on Linux, Windows and macOS. macOS actually exercised the native archive,
  no-video probe, renderer/checkpoint tests and packaged PTY restoration on
  attempt 2; the initial cancellation is not a pass. The source-built native
  archive was 31,987,080 bytes on aarch64 macOS. This number measures the
  archive, not installed product footprint.
  An exact local combined tree resolves the shared manifests, lock and audit
  rules while preserving the renderer graph. Its root locked Rust1.94.1
  all-feature/all-target check passed. Complete combined native, standalone
  package/license and release performance measurements are still pending.
- Session-level background process ownership is being integrated through
  the existing host-owned task authority. Retain original process ownership
  and require a fresh bounded host authorization for interactions in later
  compatible Build turns. Plan, lowered access, incompatible policy or
  connection changes require actual cleanup/drain before switching.
  Unconfirmed cleanup must retain the original result/evidence and block
  incompatible admission. Frontend activation and complete native multi-session
  evidence remain open.

The earlier measurements remain historical for their exact trees and
toolchain; a fresh same-host release comparison of the integrated renderer,
runtime, transport, startup/RSS and execution overhead is still required.

## Qualification checkpoint after `6ff13c5`

The latest observed ordinary Linux [installation rehearsal](https://github.com/rejenttai/rejentt/actions/runs/51672120222/job/159726799818)
actually passed on `6ff13c5c5f7c3f894c3416f26db9d2e8729b5581`: isolated
PATH Quickstart, real PTY task execution and cleared private workspace
admission state. The stock-renderer tar.gz measured 18,932,292 bytes; this
is not the final no-video or same-host performance result. Coverage passed
on that revision. The combined renderer/runtime candidate
`506467659340240131dd861c6c2cf128981b29b3`
passed its [dependency and license audit](https://github.com/rejenttai/rejentt/actions/runs/51672298166).
The isolated stock renderer still failed license audit on LGPL; no exception
is allowed. Its integrated native verification and measurements remain open.

The earlier exact-tree [Windows native qualification](https://github.com/rejenttai/rejentt/actions/runs/51668387507/job/159714383256)
ran both ordinary and Background App Server native tests, the integrated
pinned reference test, and host-state restoration successfully. It nonetheless
failed the strict offline managed proxy fixture: traffic to alternate
loopback addresses at permitted ports and an inbound listener effect were
observed. The pinned Codex port-complement rule alone does not establish
canonical-address or client-only ingress isolation. The staged dedicated
client fixture now requests account-scoped canonical IPv4/TCP connect rules,
listen and inbound blocks, transactionally managed with its existing WFP
cleanup. The marker distinguishes this explicit qualification scope from
ordinary inherited proxy settings. Production managed routing remains
fail closed. The unchanged native positive and negative effect tests must
pass, with exact account and host state restoration, before any activation.
A source-level WFP type check is not Windows native effect evidence.

Local Rust 1.94.1 targeted tests on the pre-WFP candidate passed for the
actual controlled granular approval effect and pre-spawn slot capacity
(7/7), ordinary session and work-mode behavior (37/37), and managed-route
owner/drain logic (6/6). The unchanged architecture suite passed 53/53.
These tests establish source regression evidence, not complete native
network, frontend, matched-platform, or production parity.

### Subsequent controlled and same-host results

The [combined installation/measurement run](https://github.com/rejenttai/rejentt/actions/runs/51672375751/job/159727663305)
completed successfully on `506467659340240131dd861c6c2cf128981b29b3`.
On that same Linux x86_64 runner and release toolchain Rust 1.101.0, the
stock reference `f8ee92f4712dc998aa552d45d8412830010099de` and combined
candidate each performed 50 alternating warm PTY starts and draft-echo
measurements, with no provider requests.

| Metric | Stock reference | Combined candidate |
| --- | ---: | ---: |
| CLI bytes | 21,454,664 | 37,733,944 |
| TUI bytes | 29,684,640 | 42,382,624 |
| Runner bytes | 866,656 | 867,688 |
| Startup median / p95 (ms) | 17.940 / 18.463 | 18.863 / 19.527 |
| Draft echo median / p95 (ms) | 17.401 / 17.626 | 17.420 / 17.594 |
| Ready-state descendant RSS (bytes) | 10,850,304 | 13,438,976 |

Combined archive: 21,640,905 bytes; payload files: 81,764,049 bytes.
This comparison changes both Runtime and renderer. The headless CLI does not
link OpenTUI; its size growth cannot be attributed to the renderer. Shared
execution-policy Starlark, tree-sitter command grammars, and process/PTY
transport are newly linked groups. The optional managed proxy is not in the
release link. Per-component measured link attribution, matched native wrap
overhead and active memory remain open. Do not equate lock counts or
ANSI-inflated dependency inventory line counts with linked packages.

The exact prior root [Windows native job](https://github.com/rejenttai/rejentt/actions/runs/51672120095/job/159726800246)
passed actual native App Server and integrated MXC, but failed strict host state
verification: the idle observation before product execution already showed
semantic WFP drift. The new staged capture waits for an exact unchanged
pre-effect WFP window (at least 60 seconds inside 180 seconds), checks the
full host snapshot, and refuses execution if the immediate pre-effect
checkpoint differs. No post-effect baseline replacement, normalization or
weakening of restoration. The observed environment drift is not a product
cleanup pass; native effect and restoration evidence remain required.

The source-derived proxy test now exercises actual local HTTP and SOCKS wire
forwarding using the explicit exact-literal allow and independent review
precedence: deny, approve, deny again, verify no unapproved origin contact,
exact execution attribution and shutdown. This passed along with the locked
proxy suite (402/402 units and 3/3 backports). It is controlled proxy-level
positive evidence, not native TaskSession positive public-destination proof.
The Product's staged snapshot does not yet admit review-domain overlays; the
production selector remains fail closed. Real public-destination forwarding
with an owner-authorized reachable origin and complete native evidence remains
open.

The qualification-only neutral host approval request uses a bounded
one-shot exact identity. A controlled CLI private PTY regression exercises
real evaluator-to-prompt approval/rejection, expired or cancelled ownership,
disconnect and stale/wrong request challenges. The ordinary prompt behavior
remains unchanged. It does not enable production CLI dispatch or assert real
TUI/App Server network approval integration.

### Native follow-up and local footprint diagnostic

The [exact combined full run](https://github.com/rejenttai/rejentt/actions/runs/51674726867)
on `95c86bd977b87ed9e64f2311f872e50da504db7a` exercised the native
Linux bundled Bubblewrap filesystem, restricted network and resumed process
checks successfully, including the former cleanup failure. The native
managed handoff step, its exact shared TaskSession/retained route/approval
checks and trusted system Bubblewrap selection also passed. Its subsequent
renderer-independent host test failed because a replaced workspace identity
was rejected before execution; this is not a full job pass.

The same run's native macOS filesystem, network and process checks passed.
Its strict managed fixture completed real HTTP and SOCKS policy traffic but
failed actual same-port alternate IPv6 TCP and IPv4/IPv6 UDP canaries.
Ordinary Seatbelt behavior and explicit local bind/unlisted destination
refusal do not establish the narrower managed routing contract. No production
managed authorization is enabled. Strict peer attribution and canonical
address isolation are independently outstanding.

The repeat [same-host release installation measurement](https://github.com/rejenttai/rejentt/actions/runs/51674962913/job/159736170950)
passed on `95c86bd`. Compared with the same pinned stock reference, CLI bytes
21,454,664 to 37,652,216, TUI bytes 29,684,640 to 42,336,800; median startup
22.9905 to 24.124 ms, median draft echo unchanged 17.351 ms, and idle ready
RSS 10,772,480 to 13,750,272 bytes. Archive 21,598,096 bytes, payload file
bytes 81,636,497. These within-run observations span Runtime and renderer
changes; they are not a pure renderer comparison or active-runtime footprint.

A local Linux Rust 1.94.1 release headless CLI built from combined tree
`a10316fd0afbf24a4dcf95cc6e5584e4d32e3a29` measured 35,225,248 bytes with
canonical debug stripping vs 28,830,352 bytes with all symbols stripped.
All 30 allocated sections retained identical content hashes and addresses;
both copies executed the same controlled CLI file mutation successfully.
Fifty alternating `--version` starts measured medians 3.327 and 3.314 ms.
The 6,394,896-byte file-size opportunity removes local symbolic diagnostics
without removing execution code; canonical packaging still uses debug-only
stripping. Any separate symbol/debug artifact policy must preserve provenance,
pre-strip static/no-video evidence, crash diagnosis and exact packaged native
regression checks. No stripping or build-profile change is part of this work.

### Matched package inventory and native follow-up

The [coordinated release install and inventory run](https://github.com/rejenttai/rejentt/actions/runs/51678466402/job/159747794539)
passed for combined commit `6782ac1f04feab239536f30e9644aad0efeb1ad4` on
the same Linux x86_64 host and Rust 1.101.0 as stock reference
`f8ee92f4712dc998aa552d45d8412830010099de`. Fifty paired PTY samples
were collected with no provider requests.

| Metric | Stock | Combined |
| --- | ---: | ---: |
| Headless CLI bytes | 21,454,664 | 37,652,216 |
| TUI bytes | 29,684,640 | 42,336,800 |
| Sandbox runner bytes | 866,656 | 867,688 |
| Startup median / p95 (ms) | 22.322 / 23.026 | 23.2325 / 24.086 |
| Draft echo median / p95 (ms) | 17.2885 / 17.331 | 17.291 / 17.342 |
| Ready-state descendant RSS (bytes) | 10,711,040 | 13,496,320 |
| CLI unique normal / build-only / union packages | 141 / 4 / 145 | 316 / 8 / 324 |
| Renderer unique normal / build-only / union packages | 150 / 4 / 154 | 325 / 8 / 333 |

The package inventory counts distinct Cargo name/version/source display
identities including the root, not linked libraries or bytes. The paired
archive is 21,598,008 bytes (SHA-256
`15d77ec2b3c4c470f412670352acf0260808e3077f5bef192cc1ff4d1fd1704f`),
payload 81,636,497 bytes over 38 files. Candidate CLI ELF .text grew from
8,124,870 to 12,696,790 bytes, .rodata from 7,703,716 to 10,325,332, and
.symtab + .strtab from 3,315,118 to 9,251,158 bytes. The biggest candidate
symbols include tree-sitter parse tables (630,150 and 424,866 bytes),
not OpenTUI; the stock renderer's FFmpeg-sized symbols are absent from the
no-video candidate inventory and its .bss went from 2,062,924 to 5,640
bytes. Sized names can overlap and section file payload does not include
padding. The comparisons are combined Runtime and renderer changes, not a
pure renderer-only saving or active-process memory result. No new stripping
or dependency removal is inferred solely from these observations.

The [combined native follow-up](https://github.com/rejenttai/rejentt/actions/runs/51678349768)
at that same commit passed its Linux native filesystem, restricted network,
process, strict explicit proxy and trusted-system Bubblewrap steps, including
the shared no-video runtime verification. These individual completed steps
are not a final full-platform pass. The Mac runner cancelled before
execution; the subsequent combined candidate
`f1c3d2f86eb45098207b1cc97d70231b56a181a4` has a separate
[full qualification run](https://github.com/rejenttai/rejentt/actions/runs/51680601997).
Neither cancelled nor pending checks count as native success.

### Exact migration scope and boundary audit

Complete local Git numstat against merge-base
`ed4338470bea1c79133647486bababdd6172684e`, for Runtime
`dcd24aeb3ae36a5c7c2fb7e52ae379421299fe8e` and combined
`45c26dd4bd5ab3c3bfa3fa11f2540def0362c185`:

| Classification | Runtime files / + / − | Combined files / + / − |
| --- | ---: | ---: |
| Vendored dependencies, patches and notices | 363 / 74,367 / 0 | 468 / 125,063 / 0 |
| Adapted Codex Windows source and notices | 219 / 62,468 / 0 | 219 / 62,468 / 0 |
| Codex-derived crates/adapters (non-test files) | 83 / 33,395 / 0 | 83 / 33,395 / 0 |
| Mixed adapted/first-party sandbox enforcement | 21 / 4,952 / 145 | 21 / 4,952 / 145 |
| Dedicated test/fixture files | 94 / 24,934 / 586 | 108 / 25,928 / 1,668 |
| Generated Cargo lockfiles | 2 / 10,110 / 869 | 2 / 11,419 / 934 |
| First-party documentation/build/CI/manifests | 51 / 6,957 / 317 | 71 / 9,983 / 676 |
| Product/frontend source (mixed adapted portions) | 106 / 34,929 / 2,420 | 131 / 37,826 / 9,417 |
| **Total** | **939 / 252,112 / 4,337** | **1,103 / 311,034 / 12,840** |

These mutually exclusive path/provenance categories count changed files and
textual diff additions/deletions, not linked executable bytes. Embedded tests
remain in their source category; mixed adaptations are not a claim that every
line is original upstream or original Product code. Full Git data avoids the
300-file compare endpoint limit. The combined tree does not introduce competing
Core/Harness/Tools/Contracts/App Server implementations; those paths are
identical to Runtime, and two Brain files change only a feature name.
[Runtime architecture checks](https://github.com/rejenttai/rejentt/actions/runs/51794112980/job/160122039580)
passed 53/53, zero ignored. OpenTUI and App Server retain the shared ChatSession;
Core validates workspace identity/revision, consumes host authorization, and
creates immutable session ownership/final spawn gate before Tools dispatch.
OS-specific implementations and fixed offline/external/native/full profiles have
distinct contracts, not demonstrated redundant runtimes. No safe duplicate
deletion established by this audit. Managed route remains explicitly
test/qualification-gated; native production transport and strict isolation
remain pending.

### Later exact-head regression and measured performance evidence

Runtime `dcd24aeb3ae36a5c7c2fb7e52ae379421299fe8e`
[Verify](https://github.com/rejenttai/rejentt/actions/runs/51794112997) passed Linux,
ordinary Windows and Windows 11 native integrated execution, strict cleanup and
unchanged host state. Native Windows filesystem/network/cleanup executed 1/1
(346.34s); actual restricted scratch effect, ambient temp denial, forced
controller termination, App Server native effects and candidate offline managed
route passed. Its pinned Core comparison was skipped in ordinary PR Verify;
this result alone is not matched reference qualification. MSRV, Coverage,
CodeQL and install passed; isolated Audit rejected stock OpenTUI 0.9.18 LGPL.
No waiver.

The earlier combined `596801975504088d977abd5aeab1ad5b8af6e77f`
[full native run](https://github.com/rejenttai/rejentt/actions/runs/51788746699)
had a successful [Linux job](https://github.com/rejenttai/rejentt/actions/runs/51788746699/job/160127799927)
on x86_64 with Ubuntu 22.04, Linux 6.8.0 and glibc 2.35. System and bundled
Bubblewrap passed matched pinned-reference filesystem, 16 TCP/UDP IPv4/IPv6
network cases and direct command stdin/stdout/stderr. Overall full qualification
failed: the old Windows TEMP fixture failed (subsequently corrected and passed
on the Runtime head above); the Windows pinned managed route permitted alternate
endpoints and local bind/inbound while the candidate strict offline fixture
passed; macOS pinned and candidate same-port alternate IPv4 could connect, with
some alternate positive controls unavailable. Those unmet conditions are not
parity and production managed capability remains fail-closed.

The Linux run's existing bundled release wrapper timing measured 30 pairs per
mode with 5 warmups:

| Metric | Codex (ms) | Rejentt (ms) |
| --- | ---: | ---: |
| Read-only median / p95 | 40.069 / 41.177 | 19.032 / 19.573 |
| Workspace-write median / p95 | 44.803 / 46.228 | 20.588 / 21.829 |

The boundary is process start to exit/output drain, comparing pinned Codex
launcher with Rejentt CLI and local model fixture rather than isolated backend
cost. Rejentt additionally verified cleanup and no recovery hold; reference
launcher exit is not independent cleanup evidence. The native active waiting
read-only stdin fixture measured three process-tree RSS samples at 0.25, 0.75 and
1.25 seconds after marker: Codex 4 processes / 85,078,016 bytes; Rejentt 3 /
18,485,248 bytes. Shared pages may be counted twice; this is not CPU stress or
true high-water RSS. Release App Server initialization-only 1.512 ms median,
1.612 ms p95 and one idle process 7,446,528 bytes RSS at 1/5/10s. Archive
21,811,374 B (SHA-256
`1c524fc759cbd51abd4d45b5351d83c51894456e60805953a26b43900e1638c3`).

A local same-profile Rust 1.94.1 Linux CLI release build removed the unused
non-Windows production PowerShell grammar only, changing 35,279,912 to
34,173,368 bytes (−3.136%). Windows normal and non-Windows explicit parity
tests retain the exact grammar; no safety classification change. Independent
classifier/approval 81/81 passed on both trees. The dependency review retained
Starlark and the pinned optional proxy dependencies: source traces show actual
policy evaluator, proxy transport and credential references; no demonstrated
safe additional deletion. A separate opt-in bounded fixed-count workload now samples actual process-tree
RSS and CPU progression during the live session using equivalent payloads, with
exact completion and cleanup required. Samples can include stdin waiting; a
positive same-shell CPU delta proves some CPU progression, not continuous busy
execution, and sampled maximum RSS is not lifetime peak memory. Native
measurements for that extension and exact full-package measurements after the
change remain pending. The combined `45c26dd4bd5ab3c3bfa3fa11f2540def0362c185`
[Audit](https://github.com/rejenttai/rejentt/actions/runs/51803132642) passed all
advisories, bans, licenses and sources checks; its
[full native/performance run](https://github.com/rejenttai/rejentt/actions/runs/51803083438)
and [same-host installed comparison](https://github.com/rejenttai/rejentt/actions/runs/51803191026)
are separately required. No original-notice or distribution clearance is
implied by technical Audit alone.

### Follow-up qualification controls and notice attribution

The ordinary automated and native qualification paths remain distinct. A
source review found that exported Windows automatic elevated capture, session,
credential and wrapper argument APIs accepted managed proxy flags or SID values
before setup. The focused guard rejects unowned managed routing before account,
environment and desktop preparation; the explicitly owned preprovisioned
qualification route retains its negative SID controls. Source review and local
Windows MSVC-target `cargo check --tests` (including the fixture feature and
ordinary selection, using the existing `blake3/pure` feature only on the check
command line due to unavailable `ml64.exe`) passed; native execution of the new
exact tests is still required. Production support is **not** established by
this change. The existing preprovisioned admission snapshot is not proof of
live WFP filter identity, conditions, action and exclusion through actual
cleanup. It must remain fail-closed without trusted live verification and a
lease that protects the route over its entire process lifetime.

The macOS positive-control accept now waits within the existing bounded window
for the exact connected peer. A separate native-only literal IPv4 rule and
unscoped-peer ownership experiment cannot replace the original strict gate.
Both Rust 1.94.1 Linux builds executed 5/5 portable fixture checks; 6 native /
child cases were ignored on Linux and are not qualification evidence. Both the
strict and literal-profile experiments still require an actual macOS runner.
No host security settings, production activation or isolation requirements were
changed. Alternatives requiring system extension entitlement, deployment or a
separate VM are not silently substituted for native command execution.

The notice collector preserves four verified related historical upstream
notice texts (Rust dual-license terms and the Microsoft DAP/Node license
texts) separately from the two original package notices. Both locked archive
checksums, source witnesses and related upstream bytes were independently
verified; 11/11 collector tests ran on each tree, and the two-crate reports were
byte-identical (16,788 bytes, SHA-256
`491c9edac6d2ded92f67dee3b6f302f9b8304720593e7d71a1ea7f19b8ec228c`). Original
standalone fxhash and debugserver-types notices remain unresolved, not inferred
from authorship metadata or related terms. No new license exceptions or
release-rights clearance; verify the exact full graph and packaged notices.

## Remaining acceptance evidence

Acceptance requires one exact PR head with all applicable native Linux,
macOS, and Windows checks passed, matched-host pinned-Codex comparisons for
filesystem and network effects, and verified cleanup. It also requires
matched process/session and approval behavior where the source exposes an
equivalent observable contract, final packaging and license checks, and
independent human review. Broader external-boundary claims must stay limited
to hosts where a real outer sandbox was exercised.

The Windows 11 test runs only on a temporary CI runner. It checks account,
ACL, firewall, and WFP state before and after the fixture, including failure
cleanup. No developer machine or Host Security Policy is modified. An
unavailable backend, setup failure, skipped check, ignored fixture, or
source-only comparison leaves its acceptance item open.

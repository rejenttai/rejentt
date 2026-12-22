# Native sandbox parity matrix

Reference: [OpenAI Codex](https://github.com/openai/codex/tree/68d847b07bcc38a7ca8cbf623f74bb0abefcf962) at commit `68d847b07bcc38a7ca8cbf623f74bb0abefcf962`.
This matrix covers the sandbox and the Rejentt Runtime paths required to
select, authorize, launch, and supervise a process in it. Source inspection is
not native execution evidence.

| Area | Pinned Codex behavior | Rejentt adaptation | Evidence required for acceptance |
| --- | --- | --- | --- |
| Runtime and authority | One execution path resolves approval, sandbox, network, resource, and process decisions before reaching the OS backend. Approval does not select or weaken a sandbox. | The existing Core/Harness/Tools path owns authorization, and `rejentt-sandbox` enforces the selected policy. CLI and TUI use that path. The current App Server exposes no task or process operation, so this migration does not add one. | Exercise each existing task execution entry point. A build or App Server initialization handshake does not prove process execution. |
| Command and session contract | `exec_command` accepts shell or direct argv, working directory, PTY, yield time, and `max_output_tokens`. Initial yield defaults to 10 seconds. `write_stdin` defaults to 250 ms; empty polls are bounded from 5 to 300 seconds. Windows initial yield has a 10-second floor. Sessions are capped at 64. | The shared task-bound process session carries stdin, PTY, yield/resume, cancellation, timeout, sandbox evidence, and output through the selected backend. Rejentt uses the same defaults and session cap. | Native session tests must pass on Linux, macOS, and Windows. `SandboxUnavailable`, setup failure, skipped, ignored, or older-head results are not passes. Matched-host lifecycle comparison remains separate from source-derived unit tests. |
| Output | Codex retains a combined ordered stream with a 1 MiB stable head/tail byte cap. `max_output_tokens` defaults to 10,000 and truncates the combined model-facing result on UTF-8 boundaries. | Resumable sessions retain bounded ordered output from both pipes, expose one model-facing output field, preserve separate stream fields for trusted Rejentt callers, and enforce the token budget across the combined result. There is no pending-chunk-count cap. | Exercise combined stdout/stderr output, truncation, zero and explicit token budgets, UTF-8 boundaries, and output across resumed polls. Include native process/session evidence. |
| Linux | The launcher selects a compatible system Bubblewrap or its bundled helper and applies native filesystem, network, namespace, and syscall policy. Ordinary sandboxing does not require systemd or cgroups. | The shared resolver selects system or bundled Bubblewrap before spawn. The pinned helper is bundled, digest-checked, opened without following symlinks, and retained through launch. Workspace and current-directory descriptors are pinned. | On the exact head, run native system and bundled helper checks, filesystem and network allow/deny tests, process session checks, and same-host pinned-Codex effect comparisons. |
| macOS | The launcher applies the native Seatbelt filesystem and network profile for the selected mode. | The shared execution path builds a Codex-derived Seatbelt profile, clears the child environment, and uses a private per-run temporary root. | On the exact head, run native filesystem, network, session, and path-mutation checks and compare equivalent effects with pinned Codex on the same host. |
| Windows backend selection | The pinned source supports configured `mxc`, `elevated`, and `unelevated` backends. MXC selection also observes `allow_mxc`, resolved rollout eligibility, and native availability. A backend unable to enforce the resolved policy fails closed; explicit setup or launch failure does not retry through weaker isolation. | Rejentt supports `auto`, `mxc`, `elevated`, and `unelevated`, with per-user `[windows] sandbox` and `allow_mxc` settings. Task selection takes precedence. MXC probing and policy capability checks happen before spawn. MXC is not a universal prerequisite. Rejentt does not ingest Codex's server-resolved `prefer_mxc` feature state; its `auto` policy uses local availability and the selected host policy. | Verify each available native backend and configuration precedence on the matched host. Explicit backend failure, native availability failure, and cleanup failure must remain failures. Full-platform CI includes a disposable Windows 11 native MXC fixture with before/after host-state checks. |
| Modes and policy | Read-only and workspace-write govern filesystem effects; network policy is independent. Full Access is explicit. External sandbox means a caller-provided outer boundary. | The host-selected permission contract remains authoritative. Approval, sandbox, network, and resource policies stay separate. Full Access requires trusted explicit selection. External sandbox is explicit and never a fallback. | Test allowed and denied filesystem/network effects on all supported native platforms. Test external-boundary behavior only where a real caller-owned boundary exists. |
| Resource and lifecycle | The process contract supports yield/resume, input, output, timeout, cancellation, and cleanup without mandatory host services unrelated to the selected sandbox. | Rejentt keeps its host-owned resource and recovery policy while the sandbox path adds no mandatory systemd/cgroup prerequisite. Backend capability failures remain typed and fail closed. | Run exact-head native process, PTY, cancellation, timeout, and cleanup tests. Compare output/yield, lifetime, cancellation, and resource defaults with pinned Codex where an equivalent host fixture exists. |
| Packaging and license | Codex source and each bundled dependency retain their respective license obligations. | Rejentt packages its adapted backends and required notices without depending on an installed Codex runtime. Bundled Bubblewrap retains its source and LGPL obligations. | Check locked builds, standalone package smoke, source provenance, notices, and dependency licenses. Independent license/dependency review is recorded separately from CI. |

The current exact-head run and its actual job outcomes are linked from the
[Draft PR checks](https://github.com/rejenttai/rejentt/pull/1023). A green
generic build does not prove native confinement. Only tests that actually run
and pass count as evidence.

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

OpenCode is not used as a native sandbox parity reference. Its
[`SECURITY.md` at commit `13761bd53ec34aa971ced34d2ca9cbfefc1de9bb`](https://github.com/anomalyco/opencode/blob/13761bd53ec34aa971ced34d2ca9cbfefc1de9bb/SECURITY.md)
states that OpenCode does not provide sandbox isolation and describes its
permission prompts as a user experience feature.

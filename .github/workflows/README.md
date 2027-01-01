# CI verification strategy

Status: local planner and gate tests pass; new revisions still require exact-head GitHub Actions evidence and independent review. The required check remains `verify` for a review-ready pull request.

## Architecture

`Verify` is the blocking PR gate and the comprehensive post-merge workflow. Its existing `plan-platforms` job is the sole authority for selecting platform, native MXC, OpenTUI, and release-profile checks. `verify` remains the aggregate gate and rejects failed, cancelled, missing, or unexpectedly skipped selected jobs. The planner records intentionally unselected work as `NOT_RUN`; it does not call it a pass.

For pull requests, the planner checks out the exact GitHub merge revision and uses the event's base and head commits. It requires the merge commit to have those exact parents and compares the exact base tree with the actual tested merge tree. This excludes base-only updates already in the tested base while retaining changes introduced by the merge. The planner uses the declared local Cargo graph (including target-conditional and optional path dependencies) to record affected packages and their transitive consumers. Missing Cargo metadata or ownership widens verification rather than silently narrowing it. The planner parses additions, modifications, deletions, and both sides of renames. Invalid revisions, unavailable commit trees, malformed diff records, or unknown paths select the broad fallback. A two-commit checkout provides both parent trees without transferring the full repository history.

The mapping accounts for modules and their integration boundaries:

| Change impact | Blocking PR selection |
| --- | --- |
| Markdown product documentation only | Planner and patch checks; no product platform, MXC, TUI, or release-profile jobs |
| Non-authority CLI, providers, and streaming | Linux and Windows plus TUI integration and previews; no Windows MXC or release-profile bundle when unrelated |
| App Server and shared execution contracts, Core, Harness and Tools | Broad native verification, TUI and release checks (these are execution and authorization boundaries) |
| OpenTUI source, tests, or packaging | Linux and Windows, OpenTUI tests and previews, and release bundles |
| Linux-only sandbox implementation | Linux tests, TUI integration, and release-profile sandbox checks |
| Windows-only sandbox implementation | Windows tests, TUI preview, native MXC/WFP qualification, and Windows release bundle |
| Shared sandbox, workspace safety, permissions, dependencies, Cargo inputs, workflow/policy files, or unknown impact | Broad Linux and Windows verification; native MXC, OpenTUI, and release-profile checks |

Documentation accompanying one known component preserves that component’s selection. Changes spanning different code components use the broad full scope. Full means Linux and Windows, native MXC, TUI and release checks (with macOS tracked under the current pause), not a partial plan. The aggregate requires a known scope, a unique valid platform array and matching expanded matrix, and exact scope-specific check requirements. Only an explicitly valid docs plan (or separately identified Draft advisory) may select no product platforms. A platform-specific sandbox change does not silently claim native verification on the paused macOS runner. The summary identifies macOS as `NOT_RUN`. Windows MXC continues to run on the supported Windows 11 ARM64 runner with its existing host-state capture, native assertions, cleanup, and unchanged-host verification. The planner and step-outcome checker have offline regression tests in `tests/test_ci_impact_plan.py`, `tests/test_ci_step_selection.py`, and `tests/test_verify_platform_plan.py`.

Draft PRs use the separate `verify-draft` aggregate. They run formatting, whitespace, and planner/gate regressions without product platform or native checks. Moving a PR to Ready for Review and each later head update rerun the blocking gate against the current exact base/head pair. Superseded runs are cancelled only within the same PR.

Main pushes keep broad post-merge verification: Linux and Windows, native MXC, TUI, and release-profile checks. The existing macOS pause remains in effect for ordinary PR and main runs. A manual run with `full_platforms: true` runs Linux, macOS, and Windows plus the release qualification checks; it publishes the separate `verify-manual` check and cannot satisfy the PR's `verify` status. The existing independent MSRV, Coverage, CodeQL, Audit, and installation workflows keep their current triggers and check identities. All current workflow definitions are registered in [the CI inventory](../ci-workflows.json) with a responsible area, tier and selection contract; Verify fails on missing or unregistered definitions, including in Draft. Register future verification workflows explicitly before changing their coverage. Operational or explicit qualification triggers are not automatically enabled by the inventory. This is inventory validation, not a claim that independent checks already use the shared selector. Completion signals and targeted runner recovery remain unchanged.

## Performance and cache policy

Linux and Windows platform jobs remain parallel and keep the repository's existing Cargo registry/build-artifact cache and key. Baseline run [52101120169](https://github.com/rejenttai/rejentt/actions/runs/52101120169) took about 50 minutes on the Windows platform job, 28 minutes on native MXC, and 19 minutes on Linux, for about 98 runner minutes across those jobs. The OpenTUI preview and release-bundle steps took about 18 and 24 minutes on Windows. These are one-run measurements, not guarantees.

This change leaves the verified cache in place because available evidence shows a cache hit and does not establish that a new cache layer would improve either compilation time or total runner consumption. Cargo compilation remains in existing platform jobs; no additional build system or test sharding is introduced. CI-policy, dependency, sandbox, and uncertain changes retain the expensive checks. Non-authority CLI, provider, and streaming changes retain TUI integration checks but omit unrelated release-profile bundles. The shared execution and App Server paths retain native and release checks. Actual exact-head PR and manual-run timings should be recorded here after Actions evidence is available; local unit-test timing is not a CI performance result.

In the already-observed [ready PR run 52126512329](https://github.com/rejenttai/rejentt/actions/runs/52126512329), Windows took about 31m24s, native MXC 29m16s and Linux 23m29s. The Windows [job log](https://github.com/rejenttai/rejentt/actions/runs/52126512329/job/161183321586) attributes about 11m16s to debug/MSRV preview and 14m to release bundle verification. Debug and release are different Cargo profiles; do not reuse their binaries across profiles. Windows now qualifies the pinned no-video native archive once per selected bundle-build invocation, using a fresh private stage, with archive/header/notice digests checked before and after each Rust profile build. Both Rust profiles remain independently compiled and linked, with separate preview and release smoke-test outcomes. The previous run qualified the same pinned native inputs twice (about 6m31s and 5m46s); this is the measured opportunity, not a claimed speedup. The new pipeline requires actual Windows CI. No prebuilt archive, previous-run output, or test evidence is reused. The [full-platform run 52126556369](https://github.com/rejenttai/rejentt/actions/runs/52126556369) had successful platform jobs but a failing manual aggregate due to missing unverified-platform output wiring. Those are historical measurements, not evidence that the current head passes or is faster.

OpenCode's [affected test workflow](https://github.com/anomalyco/opencode/blob/dev/.github/workflows/check-test.yml) and [Rust client workflow](https://github.com/anomalyco/opencode/blob/dev/.github/workflows/check-cli-rs.yml) separate fast PR checks from wider integration jobs. The same principle applies here without introducing another build tool or deferring affected trust-boundary checks. Compare like-for-like workloads and cache states before adopting artifact sharing, splitting or sharding.

## Codex mechanisms reviewed

The implementation reuses the relevant architecture patterns from OpenAI Codex while retaining Rejentt's Cargo workflow and security gates:

- [Blocking CI](https://github.com/openai/codex/blob/b78f3a1653d39a37b975a8a8c1a0b9e7a6ff1b4e/.github/workflows/blocking-ci.yml) and [post-merge CI](https://github.com/openai/codex/blob/b78f3a1653d39a37b975a8a8c1a0b9e7a6ff1b4e/.github/workflows/postmerge-ci.yml) keep blocking and broader verification entrypoints distinct.
- [Rust CI change detection](https://github.com/openai/codex/blob/b78f3a1653d39a37b975a8a8c1a0b9e7a6ff1b4e/.github/workflows/rust-ci.yml) selects downstream checks from changed areas and aggregates relevant jobs.
- [Full Rust CI](https://github.com/openai/codex/blob/b78f3a1653d39a37b975a8a8c1a0b9e7a6ff1b4e/.github/workflows/rust-ci-full.yml) retains broad platform and release coverage. Rejentt keeps its existing cache and parallel Cargo jobs because current measurements do not support adding a second compiler cache or shards.

## Independent installation verification

The Ubuntu local installation rehearsal retains its existing PR and manual
triggers and its existing aggregate check name, `rehearse-local-install`.
It separates candidate compilation from actual installation verification.
The build job publishes an immutable same-run archive with the exact source
revision, archive SHA-256, and OS/architecture/libc/toolchain fingerprint.
The installation job downloads by the producer's artifact ID, verifies
these inputs, restores the executable bundle, and executes the unchanged
installation smoke script. It fetches locked Cargo sources on its own runner
because the notice audit and standalone helper rebuild require them.
The optional paired stock comparison remains on the build runner so the
comparison is not split across different hosts. The aggregate rejects any
missing, failed or skipped required child job.

This is an initial independently retryable lane, not cross-commit reuse:
a new PR head still requires the applicable existing checks. A failed
installation job can be retried within the same workflow run without
intentionally rebuilding the candidate, provided the producing artifact and
its outputs remain available and compatible. Expired or mismatching inputs
fail closed. Native hosted verification and a targeted rerun demonstration
are required before claiming success or a measured saving.

The intended next stage is automatic job-level impact selection on every
PR and head update, with a single dependency registry, transitive impact
closure, complete per-job input identities, trusted evidence provenance,
and conservative fallback for unknown inputs. New jobs must register their
inputs and prerequisites rather than requiring per-PR manual selection.
This stage does not change current merge protection, license/security
requirements or full-platform release qualification.

## Required delivery evidence

The aggregate passes only when planning succeeds and every selected job succeeds. The exact PR head must also complete the existing required workflows and receive independent review under repository policy. Manual and post-merge runs are separate evidence and cannot replace a PR-head result. This PR remains subject to existing branch protection; it does not change repository permissions, policy, approvals, or merge state.

## Explicit Linux resource qualification

The manual **Native resource qualification** workflow runs from reviewed `main`,
with separate exact candidate commit and tree inputs and a closed suite choice.
It uses the trusted workflow revision's test wrapper and a separate candidate
checkout (credentials are not persisted). The default invocation is unchanged;
this selection is not an arbitrary test command, feature or environment input.

| Suite | Exact fixture contract |
| --- | --- |
| `generic-resources` (default) | Five named generic resource fixtures: aggregate CPU, memory and process count, composed output and time ceilings, and actual resume/cancellation/cleanup. |
| `aggregate-cpu-late-attach` | One sandbox-crate fixture: earlier real members exhaust the aggregate CPU budget, late payload admission is denied, a racing late member is revoked and cleanup is confirmed. No Bubblewrap or Product runner is required by this fixture. |
| `bounded-stage-export` | Two feature-gated Product fixtures: disposable copied-workspace effects/setup denial and detached artifact export only after confirmed cleanup, with unsupported and cancelled stages rejected and original source bytes unchanged. This is not host promotion/rollback or production enablement. |

Each requires exactly one successful test and rejects a fixture's explicit
`SKIP` diagnostic, even if libtest otherwise reports success. It checks for
native cleanup receipts, units and cgroups and validates the candidate revision
and tracked tree before and after each fixture.

The disposable GitHub-hosted Ubuntu 24.04 runner must already provide the
required non-root delegated systemd user manager and controllers. After the
initial read-only host preflight, the reviewed workflow provisions the same
two fixed distribution packages (`bubblewrap` and `libcap-dev`) already used
by Verify, only for suites that need Bubblewrap, before checking out the
candidate. This is an ephemeral CI build/runtime prerequisite, not a change
to Host Security Policy: no sysctl, namespace, AppArmor, cgroup, delegation,
or user execution privilege settings are modified. Neither the direct CPU
suite nor any candidate code is run with sudo. The candidate's unprivileged
run repeats host and cleanup checks and must actually enforce the controls.
Local reproduction does not install packages.

Generic resources requires either compatible trusted system Bubblewrap or
the existing bundled-helper build prerequisites. Bounded-stage export specifically requires
the trusted system `/usr/bin/bwrap` with FD binds and sized tmpfs support,
`/usr/bin/gcc`, a compatible Landlock ABI, rootless namespace support, the
installed Rust 1.94.1 sysroot and populated Cargo registry. The harness derives
the paths after compiling the feature-gated tests; it does not download a
separate toolchain or modify host policy to accommodate a missing prerequisite.
Actual payload checks, not the initial preflight, establish confinement.

For local reproduction on an already provisioned compatible host use the same
trusted script with `run CANDIDATE SHA TREE [SUITE]` (omitting the suite selects
`generic-resources`). The host scope, exact paths and feature flags are resolved
by the script; do not substitute a gate that permits skipped results. Dispatch
only reviewed, maintainer-authorized candidate revisions; the candidate's build
and test code executes on this runner. This job provides separate
candidate-specific evidence and does not replace required Verify, independent
review or other native platform/qualification evidence. Runner capability is
not established by adding this workflow; only actual completed fixture results
establish it. Scoped networking requires separate positive route evidence and
is not included in these suites.

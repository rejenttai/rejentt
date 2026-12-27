# CI verification strategy

Status: implemented in PR #1028; local planner and gate tests pass. Exact-head GitHub Actions evidence and independent review are pending. The required check remains `verify` for a review-ready pull request.

## Architecture

`Verify` is the blocking PR gate and the comprehensive post-merge workflow. Its existing `plan-platforms` job is the sole authority for selecting platform, native MXC, OpenTUI, and release-profile checks. `verify` remains the aggregate gate and rejects failed, cancelled, missing, or unexpectedly skipped selected jobs. The planner records intentionally unselected work as `NOT_RUN`; it does not call it a pass.

For pull requests, the planner checks out the exact GitHub merge revision and uses the event's base and head commits. It requires the merge commit to have those exact parents and compares the two exact trees. A stale PR branch can include base-only paths and broaden the selected checks; it cannot hide a path changed in the head tree. The planner parses additions, modifications, deletions, and both sides of renames. Invalid revisions, unavailable commit trees, malformed diff records, or unknown paths select the broad fallback. A two-commit checkout provides both parent trees without transferring the full repository history.

The mapping accounts for modules and their integration boundaries:

| Change impact | Blocking PR selection |
| --- | --- |
| Markdown product documentation only | Planner and patch checks; no product platform, MXC, TUI, or release-profile jobs |
| CLI, provider, or shared runtime | Linux and Windows plus TUI integration and previews; no Windows MXC or release-profile bundle when unrelated |
| App Server | Linux and Windows platform checks; no Windows MXC, TUI preview, or release-profile bundle when unrelated |
| OpenTUI source, tests, or packaging | Linux and Windows, OpenTUI tests and previews, and release bundles |
| Linux-only sandbox implementation | Linux tests, TUI integration, and release-profile sandbox checks |
| Windows-only sandbox implementation | Windows tests, TUI preview, native MXC/WFP qualification, and Windows release bundle |
| Shared sandbox, workspace safety, permissions, dependencies, Cargo inputs, workflow/policy files, or unknown impact | Broad Linux and Windows verification; native MXC, OpenTUI, and release-profile checks |

Mixed changes take the union of affected requirements. A platform-specific sandbox change does not silently claim native verification on the paused macOS runner. The summary identifies macOS as `NOT_RUN`. Windows MXC continues to run on the supported Windows 11 ARM64 runner with its existing host-state capture, native assertions, cleanup, and unchanged-host verification. The planner and step-outcome checker have offline regression tests in `tests/test_ci_impact_plan.py`, `tests/test_ci_step_selection.py`, and `tests/test_verify_platform_plan.py`.

Draft PRs use the separate `verify-draft` aggregate. They run formatting, whitespace, and planner/gate regressions without product platform or native checks. Moving a PR to Ready for Review and each later head update rerun the blocking gate against the current exact base/head pair. Superseded runs are cancelled only within the same PR.

Main pushes keep broad post-merge verification: Linux and Windows, native MXC, TUI, and release-profile checks. The existing macOS pause remains in effect for ordinary PR and main runs. A manual run with `full_platforms: true` runs Linux, macOS, and Windows plus the release qualification checks; it publishes the separate `verify-manual` check and cannot satisfy the PR's `verify` status. The existing independent MSRV, Coverage, CodeQL, Audit, and installation workflows keep their current triggers and check identities. Completion signals and targeted runner recovery remain unchanged.

## Performance and cache policy

Linux and Windows platform jobs remain parallel and keep the repository's existing Cargo registry/build-artifact cache and key. Baseline run [52101120169](https://github.com/rejenttai/rejentt/actions/runs/52101120169) took about 50 minutes on the Windows platform job, 28 minutes on native MXC, and 19 minutes on Linux, for about 98 runner minutes across those jobs. The OpenTUI preview and release-bundle steps took about 18 and 24 minutes on Windows. These are one-run measurements, not guarantees.

This change leaves the verified cache in place because available evidence shows a cache hit and does not establish that a new cache layer would improve either compilation time or total runner consumption. Cargo compilation remains in existing platform jobs; no additional build system or test sharding is introduced. CI-policy, dependency, sandbox, and uncertain changes retain the expensive checks. CLI, provider, and runtime changes retain TUI integration checks but omit unrelated release-profile bundles. App Server changes omit both. Actual exact-head PR and manual-run timings should be recorded here after Actions evidence is available; local unit-test timing is not a CI performance result.

## Codex mechanisms reviewed

The implementation reuses the relevant architecture patterns from OpenAI Codex while retaining Rejentt's Cargo workflow and security gates:

- [Blocking CI](https://github.com/openai/codex/blob/b78f3a1653d39a37b975a8a8c1a0b9e7a6ff1b4e/.github/workflows/blocking-ci.yml) and [post-merge CI](https://github.com/openai/codex/blob/b78f3a1653d39a37b975a8a8c1a0b9e7a6ff1b4e/.github/workflows/postmerge-ci.yml) keep blocking and broader verification entrypoints distinct.
- [Rust CI change detection](https://github.com/openai/codex/blob/b78f3a1653d39a37b975a8a8c1a0b9e7a6ff1b4e/.github/workflows/rust-ci.yml) selects downstream checks from changed areas and aggregates relevant jobs.
- [Full Rust CI](https://github.com/openai/codex/blob/b78f3a1653d39a37b975a8a8c1a0b9e7a6ff1b4e/.github/workflows/rust-ci-full.yml) retains broad platform and release coverage. Rejentt keeps its existing cache and parallel Cargo jobs because current measurements do not support adding a second compiler cache or shards.

## Required delivery evidence

The aggregate passes only when planning succeeds and every selected job succeeds. The exact PR head must also complete the existing required workflows and receive independent review under repository policy. Manual and post-merge runs are separate evidence and cannot replace a PR-head result. This PR remains subject to existing branch protection; it does not change repository permissions, policy, approvals, or merge state.

# CI verification strategy (proposal)

Status: proposed; current workflow and required checks remain authoritative until an implemented, independently reviewed change is merged.

## Objective

Shorten pull-request feedback by separating change-sensitive blocking verification from broad post-merge verification and explicit release qualification. Retain Cargo, existing native security fixtures, platform support, required check identities, and the existing exact-revision delivery contract. Do not change branch protection, host security policy, release authorization, or product behavior.

## Observed baseline

The 2026-12-27 Verify run [52101120169](https://github.com/rejenttai/rejentt/actions/runs/52101120169) spent approximately 50 minutes on Windows platform verification, 28 minutes on Windows native MXC, and 19 minutes on Linux. The Windows minimum-toolchain OpenTUI preview and release-bundle checks occupied approximately 18 and 24 minutes respectively. These are single-run observations, not performance guarantees. The native MXC host-state stability observation is a correctness requirement, not an idle delay to remove.

Review-ready PRs and main pushes currently select Linux and Windows; drafts receive advisory checks. macOS is temporarily paused for ordinary CI; manual full qualification includes it.

## Proposed implementation

1. Extend the existing Verify planner rather than adding a competing authority. Use a deterministic, locally testable changed-path classifier based on trusted base/head revisions and their merge base. Handle additions, deletions, renames (both paths), cross-module dependencies, changes to build scripts, lockfiles, CI policy, tests, native helpers and unknown paths conservatively. Missing history, invalid inputs, ambiguous or unsupported changes must select broad verification, not a permissive subset. Never trust PR labels or agent assertions as proof of scope.
2. Keep the existing required aggregate check and exact-head semantics. Draft checks remain advisory. For review-ready PRs, select the relevant fast checks and any affected native, integration, security, MSRV, packaging or compatibility checks. Start conservatively with a narrowly demonstrated documentation-only category; expand only with dependency and regression evidence. For shared runtime, sandbox, permission, build, dependency, workflow or unknown impact retain broad pre-merge verification. Do not defer an affected required security or release-integrity check simply because it is slow.
3. Separate expensive preview, release-profile and cross-platform qualification from the ordinary fast path where demonstrably unrelated. Preserve the original test bodies, toolchain pins and assertions. Run broad regression and applicable native/package verification on main, with failures visible on the exact merged revision; retain explicit full-platform qualification before release. Keep the existing temporary macOS policy and managed CONNECT qualification. Evaluate parallel jobs and compatible Cargo caches against measured critical-path time and total runner minutes before adding duplication.
4. Reconcile the Verify aggregate, Coverage, MSRV, CodeQL, Audit, installation checks, completion signals, runner recovery, documentation and existing release workflows together. Keep required check names and configured protections intact. Selected jobs must actually succeed; missing, cancelled, failed or unexpectedly skipped results block acceptance. Deliberately unselected checks are reported as NOT_RUN with reasons and are not represented as passes. Retain separation of draft, PR, main and manual qualification evidence; a post-merge or manual run must not satisfy a different PR head. Do not introduce a new mandatory approval, service, build system, or dependency.

## Acceptance and verification

- Exercise real classifier/planner and gate logic offline with documentation-only, TUI, CLI, provider, app-server, runtime, sandbox, dependency, workflow, mixed changes, deletion, rename, invalid/missing diff and unknown path cases. Verify conservative fallbacks and relevant test selection; do not treat path matching alone as a dependency proof.
- Exercise selected-job success, failure, missing, cancellation, unexpected skip, planner failure, draft, ready-for-review transition, new head, main push and manual qualification. Preserve exact-head completion signaling and recovery behavior.
- Verify affected native security fixtures, including actual denial, cancellation, cleanup and unchanged host state. Keep Windows WFP observation and cleanup assertions unchanged; preserve applicable Linux and macOS native checks.
- Compare representative CI runs at known revisions, including warm/cold cache differences, critical-path duration and total runner usage. Report actual commands, checks, revisions, outcomes and remaining limitations; do not promise a speedup from design alone.
- Update contributor documentation to describe the implemented policy only after it is verified. Retain the existing exact-head required CI and independent review before protected merge. Keep this proposal as a draft until implementation and evidence are complete.

## Rollback

Retain the current full selection as the conservative fallback; revert the scoped workflow change through the normal reviewed path if coverage, signaling or reliability regresses. Do not bypass protections or weaken native tests to accelerate delivery.

No workflow behavior has changed in this proposal.

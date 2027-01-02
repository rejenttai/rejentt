# CI verification strategy

Status: the full automatic run for `aa893aade8324166964d3a86c4c7e152f401f0e2`
passed across Linux, macOS and Windows. Draft PR #1063 remains open while
post-fix cross-revision measurement, shared build-artifact provenance and
independent review remain pending. The required check remains `verify` for a
review-ready pull request.

## Architecture

`Verify` keeps the stable `verify` aggregate gate and owns the platform matrix.
The shared [CI inventory](../ci-workflows.json) registers every workflow, job,
runner, toolchain, input, dependency and stable check identity. Both the
existing `plan-draft-ci.py` planner and the evidence adapter validate this
inventory. An unregistered workflow/job, missing input declaration, unresolved
matrix check name, invalid dependency or cycle fails the planner contract.
For every automatic impact job, the registry check identity must match the
workflow's actual explicit or default GitHub display name, including every
matrix dimension. A name drift fails contract validation before evidence can
be reused.
The contract also reads the Verify aggregate's explicit `needs` list and
requires every registered Verify job to be represented there. Every multi-job
workflow declares one aggregate gate that preserves the workflow's trigger and
depends on all registered sibling jobs; a new job cannot silently bypass a
stable gate.
Every registered job declares whether it uses shared build cache, requires a
fresh build, or produces no build output. A cached job must use the shared
input/environment key, and direct Cargo build/test commands cannot be silently
registered as having no build cache policy.
Reusable impact jobs must use the shared evidence-check action, and manual
Verify jobs must register their authorization input. Duplicate registry keys
fail validation.

For pull requests, Verify checks out the exact base/head merge. It reads both
parents and the actual Git tree diff, including additions, deletions and both
sides of renames. The inventory graph maps changes to job inputs and closes
impact over declared dependencies. Verify uses that graph to select required
suite and native jobs. Each platform and MSRV/Audit suite lane can declare
additional included or excluded input globs. For a code change, each registered
platform lane checks its own exact evidence so missing or incompatible evidence
cannot be hidden by a change-only matrix; a lane with compatible evidence skips
its build and test steps. Shared code and contracts still reach every consumer,
while platform-specific changes execute the matching runner lane when its input
fingerprint changes. Its existing component planner decides which TUI and
release-profile checks apply inside a selected platform job. The registry
selects native qualification jobs from their declared inputs. The full Cargo
manifests, lockfiles, feature configuration, source, fixtures,
scripts, vendored inputs and CI workflow/action files are registered as inputs.
Unknown paths, malformed diffs or missing history widen the plan to full
verification. Existing product documentation files are listed individually as
non-verification inputs. A new documentation or fixture path remains unknown
until a job declares it. Third-party license changes remain inputs to Audit,
release packaging and installation.

Each job lane gets a fingerprint over tracked input blob identities and modes,
shared workflow/action code, runner contract, toolchain, matrix values and
fingerprints of declared prerequisite outputs. Reuse also requires the same
repository, workflow, event type, exact check identity, successful job result,
authenticated workflow-run source SHA, exact tested checkout SHA, attempt
provenance and a compatible GitHub-hosted runner image and installed compiler.
The evidence service independently retrieves the origin Git commit/tree, checks
the authenticated source and event, reproduces the origin PR merge tree at the
current base, and hashes its declared inputs. Changed bases, missing Git objects,
unreproducible merge trees or incomplete API trees cause fresh execution. This
assumes trusted same-repository workflow authors; fork receipts remain excluded.
Evidence is stored as immutable versioned attempt and success receipts. A
newer failed attempt invalidates an older success. Before an automatically
reusable job starts verification effects, the record action publishes and
independently confirms one immutable, exact-input discovery index per run,
job and lane. The index is never evidence of successful verification; it
locates matching runs without scanning unrelated workflow history capped at
1,000 results. A later retry discovers the same immutable index without
overwriting it. Its verified 60-day retention covers GitHub's documented
30-day rerun window and the 30-day receipt validity window. The evidence
service authenticates matching run identity and attempt bounds (at most 50
reruns), then requests exact registered attempt and success names. Missing,
expired, mismatching, malformed, incompatible or unavailable evidence schedules
fresh execution; a newer known missing attempt receipt, orphan receipt,
ambiguous inventory or invalidated result prohibits reuse. An unavailable
index admission API or insufficient configured index retention fails the
record action before verification effects instead of manufacturing receipts.
The repository-owner trust boundary includes retention and administrator
deletion: read-only workflow tokens cannot delete indexes, but deliberate
administrative deletion can erase evidence of an entire attempt, so this
mechanism is not a tamper-proof audit ledger against administrators.
Build-output consumers verify that referenced artifacts still exist
in the trusted producer run before reuse. An unavailable artifact therefore
causes a producer rebuild and dependent verification, not a skipped pass.

The runtime report distinguishes executed work from validated reused evidence.
Ordinary reusable Verify lanes are admitted for evidence validation even if the
PR diff does not affect them. Missing evidence executes the relevant job rather
than permitting the aggregate to accept an unqualified skip. Dynamic native
host lanes outside registered input scope remain explicitly unaffected, and
failed commands remain failed. Windows MXC and
delegated-cgroup scoped-network checks run only when their registered source
inputs are affected, and they acquire fresh host state on every selected run
because WFP, systemd delegation and cgroup capabilities are dynamic. Their
recorded prior results cannot replace current host admission assertions.

## Workflow coverage

| Workflow | Incremental behavior | Authorization and stable checks |
| --- | --- | --- |
| Verify | Registry-driven core, model/Python, repository-integrity, TUI runtime, release/package and platform-native jobs; planner emits only native host lanes affected by registered inputs; native WFP and cgroup checks run fresh when affected; aggregate `verify` remains authoritative. | Required `verify` identity, ordinary platform evidence checks for every PR, and manual release qualification remain. |
| MSRV, Coverage, CodeQL, Audit | Each job validates the shared graph and reuses only compatible job evidence. MSRV and Audit gates inspect every registered dependency result. Audit and CodeQL evidence expires after 24 hours. | Existing `msrv`, `coverage`, CodeQL and `audit` identities remain; scheduled security runs remain enabled. |
| Ubuntu installation | Build and test are separate jobs. The test fingerprint includes the exact immutable candidate artifact from the build job. | The `rehearse-local-install` aggregate checks every registered dependency result. |
| OpenTUI and native resource qualification | Registered with exact matrix/input contracts. OpenTUI records each explicitly admitted lane. Native resource suites keep their reviewed workflow inputs and candidate checks. | Manual and narrowly scoped qualification triggers remain explicit; they are not made automatic by the inventory. |
| Runner recovery and completion signal | Recovery remains a one-time API-verified retry for a proven, unstarted runner failure. Completion reports only exact-head registered checks. | Recovery keeps its trusted default-branch code and write permission boundary; post-merge and PR signals stay separate. |

## Inventory-to-implementation coverage

The registry currently validates 10 workflow files, 30 declared jobs and 55
expanded job instances. Its exact workflow/job inventory rejects unregistered
jobs. The input globs and dependencies are the planner contract; changed paths
that match no declared verification input trigger conservative full
verification.

| Registered job | Current implementation |
| --- | --- |
| `verify.yml::plan-platforms` | Runs for each Verify event, checks the registry and exact PR merge diff, and emits matrix and native-selection outputs. |
| `verify.yml::verify-platforms` (Linux, macOS, Windows) | Formatting, all-target compilation and platform-applicable Clippy checks, with one fingerprinted receipt per lane. |
| `verify.yml::verify-platform-tests` (Linux, macOS) | General Rust targets and documentation examples run independently from compilation; Linux prepares and pins its bundled Bubblewrap helper for host tests. |
| `verify.yml::verify-app-server` (Linux, macOS, Windows) | Optional WebSocket App Server integration, build and handshake checks run independently on each platform with per-lane evidence. |
| `verify.yml::verify-native-adapters` (Linux, macOS, Windows) | Independent sandbox, PTY and MXC adapter suites retain per-lane evidence; host-specific positive qualification remains fresh in the native job. |
| `verify.yml::verify-platform-native` (Linux, macOS, Windows) | Runs only directly affected native host lanes; exact attempt and success receipts are recorded, and host assertions run fresh for each selected lane. |
| `verify.yml::verify-integrity` | Independently records and reuses exact patch whitespace, pinned upstream license hash and completion-signal evidence. |
| `verify.yml::verify-model-catalog` | Independently retries the pinned/offline model catalog and Python helper suite, including snapshot-only changes that do not need the platform compile matrix. |
| `verify.yml::verify-tui-contract` (Linux, macOS, Windows) | Independent renderer-free host and opt-in dependency contract tests. |
| `verify.yml::build-tui-debug` (Linux, Windows) | Independent debug producer runs existing companion tests and captures the exact debug bundle, including the Windows keyboard probe. |
| `verify.yml::verify-tui-runtime` (Linux, macOS, Windows) | Linux real-time runtime and Windows installed console smoke consume verified immutable debug bundles; the macOS lane retains its independent headless compile without unnecessary producer/consumer division. |
| `verify.yml::build-release-package` (Linux, macOS, Windows) | Independent producer of the exact release bundle and applicable native fixture executable, with a bounded checksummed immutable archive. |
| `verify.yml::verify-release-package` (Linux, macOS, Windows) | Independent consumer admits only an authenticated successful producer lane and verifies its archive identity, fingerprint, runner environment and checksum. Package/native smoke and explicit full-platform checks retain their original assertions. |
| `verify.yml::verify-scoped-network-native` | Runs when its registered Linux/native inputs are affected; performs fresh host qualification and never reuses host evidence. |
| `verify.yml::verify-windows-native-mxc` | Runs when registered Windows/native inputs are affected; preserves the existing exact WFP and cleanup assertions and always performs fresh host qualification. |
| `verify.yml::qualify-managed-connect` | Explicit manual qualification remains outside automatic PR selection. |
| `verify.yml::verify` | Always evaluates selected job results and remains the required aggregate check. |
| `msrv.yml::msrv-suites` | Five independently retryable MSRV suite lanes record exact runner and input evidence. |
| `msrv.yml::msrv` | Always verifies that every MSRV suite passed or reused compatible evidence. |
| `coverage.yml::coverage` | Shared evidence check and receipt cover the current whole coverage job. |
| `codeql.yml::analyze` | Shared evidence check and receipt; security evidence expires after 24 hours. |
| `audit.yml::audit-suites` | Root and OpenTUI dependency/license suites run and retry independently; evidence expires after 24 hours. |
| `audit.yml::audit` | Preserves the existing audit check identity and requires both registered audit suites. |
| `ubuntu-local-install.yml::build-install-candidate` | Independently reusable build evidence carries the immutable archive ID, digest, source and environment identity. |
| `ubuntu-local-install.yml::test-install-candidate` | Separate test evidence binds to the exact build artifact; test-only changes can retain a valid producer. |
| `ubuntu-local-install.yml::rehearse-local-install` | Always checks both producer and consumer results under the existing stable gate. |
| `opentui-no-video-qualification.yml::native-candidate` (Linux, macOS, Windows) | Explicitly admitted qualification lanes record results; automatic path impact does not authorize them. |
| `native-resource-qualification.yml::linux-resource` | Manual candidate/suite qualification keeps its reviewed revision and suite inputs. |
| `verify-runner-recovery.yml::recover` | Operational, authenticated single-retry policy; not reused as product verification evidence. |
| `ci-completion-signal.yml::signal` | Operational completion reporting over exact registered check identities. |

This checkpoint does not yet satisfy every acceptance item. MSRV has five
independently evidenced suite lanes. Verify separates formatting, all-target
compilation and Clippy; general Rust tests and documentation examples; App
Server checks; model/Python; integrity; TUI runtime; release/package; and
native host suites. Immutable candidate archives now separate the installation, release and Linux/Windows debug TUI build/test paths. The release producer can reuse a prior successful archive without copying it again, and the consumer binds its own evidence to that exact artifact ID and checksum. Native resource qualification remains a separately authorized fresh build; host-coupled lifecycle and cleanup assertions remain in one retry unit. GitHub Cargo cache objects are acceleration hints, not authoritative build evidence. A mismatched producer/consumer environment fails closed and requires a compatible producer attempt. Hosted transfer overhead, targeted retry and post-fix cross-commit behavior still require qualification; no unsupported performance claim is made. The PR stays Draft until applicable requirements and independent review are complete.

Draft and ready PRs use the same exact change-impact plan and stable required
check identities. MSRV, Coverage, CodeQL, installation and Audit admit their ordinary verification lanes on PR events and validate compatible evidence before deciding whether execution is necessary. Existing explicitly admitted comparison runs require fresh qualification. Missing revisions or unknown inputs select the conservative full plan.
Moving a PR to Ready for Review and changing its base or head recomputes the
exact diff. Release-profile and native resource qualification remain
comprehensive and preserve their existing manual authorization.

The 19 current Cargo target cache steps use a fingerprint of every tracked
file except paths explicitly classified as non-verification inputs, plus the
hosted runner image, compiler, Python and installed Linux package fingerprints.
Linux build prerequisites are installed before either cache or evidence
identity is computed. Cache archives are restored only after the evidence
lookup decides that the job must execute. New and unknown tracked inputs
therefore invalidate the key automatically. Every shared Cargo cache uses the
same registry-declared path set, so identical keys always describe compatible
archive contents. Jobs on a compatible runner can
restore the same cache, and source or environment changes select a different
cache key. A cache hit only supplies build files; it never grants verification
evidence or a PASS. The installation build is split from installation testing,
and failed jobs can be rerun without intentionally rebuilding a compatible
producer artifact. Evidence retention is 30 days by default; security audit
and CodeQL evidence uses a 24-hour limit. Runner-image, compiler, Python and
installed Linux package changes invalidate
both evidence reuse and the exact Cargo cache key.

## Verification status and measurement

The local planner fixture `docs/third-party-licenses.md` uses a full-run
baseline of 48 automatic verification job instances. With compatible prior
receipts, the registry plan executes 21 jobs, reuses 22, and marks 5 unaffected
jobs (56.25% fewer executed job instances in the deterministic fixture; not measured hosted runner savings). The planner
test covers changed source, deletion, rename, missing evidence, dependency
propagation, failed attempts, artifact expiry/tampering, matrix selection and
unknown-input fallback. Verify-gate tests also reject missing, extra, failed or
unexpectedly skipped registered job results. For hosted context, the full
automatic full-plan run on `668e968fef95f6b4ab63ff4ca6b24b40b2cd07ab`
completed 37 runner jobs and consumed 193.75 runner-minutes. Its automatic
workflow runs were Verify `53248326666`, MSRV `53248326662`, Coverage
`53248326762`, CodeQL `53248326669`, Audit `53248326664`, and Ubuntu install
`53248326715`; OpenTUI no-video `53248326663` was correctly skipped. The
cross-revision run for head `2d713182f1f99afe6b6d774f75be8d3dc03be095`
completed successfully with 37 runner jobs and 146.95 runner-minutes, a 24.2%
reduction in summed runner duration against that baseline. Seventeen exact
receipts were reused across Verify, MSRV, Coverage, CodeQL, Audit and
installation. The run also exposed TUI/release matrix check-name drift; this
revision fixes that mapping and makes the registry reject future drift. The
24.2% result records behavior before that fix and is not the final measurement.

The exact-head full run for `aa893aade8324166964d3a86c4c7e152f401f0e2`
succeeded across all automatic workflows. It completed 39 positive-duration
job executions and used 186.27 summed runner-minutes, including one targeted
MSRV OpenTUI retry and its successful aggregate rerun. The first OpenTUI
attempt timed out before contacting its local provider fixture; the retry
passed the native multiline submission, provider, cancellation and terminal
restoration checks. The code-changing commit updated the shared CI planner and
registry, so its prior receipts were invalidated and no cross-revision reuse
was expected on this run. Verify `53255797253`, MSRV `53255797229`, Coverage
`53255797238`, CodeQL `53255797145`, Audit `53255797176`, and Ubuntu install
`53255797262` succeeded. OpenTUI no-video `53255797254` remained correctly
skipped without manual authorization.

At this revision, `python3 -B tests/test_ci_evidence.py` passed 10 tests,
`python3 -B -m unittest discover -s tests -p 'test_*.py'` passed 306 root
workflow tests, and `python3 -B -m unittest discover -s scripts/tests` passed
46 tests with 1 existing conditional skip. The Rust workspace passed
`cargo +1.94.1 test --all-targets --locked --offline`. The hosted total above
is a full-plan baseline, not a measured reduction.

Draft runs execute automatic verification but do not grant release or manual
native qualification authorization. The measured pre-fix cross-revision run
confirms reuse and a runner-minute reduction. The corrected check-name mapping
passed exact-head hosted verification. Complete shared build-artifact
provenance, post-fix cross-revision runner-minute measurement and independent
exact-head review remain pending. These results are not claimed as completed
product CI qualification.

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

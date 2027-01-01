# Contributing

Rejentt is a local-first Rust CLI and in-process agent runtime. Keep changes
focused on a user-visible problem and preserve the existing workspace, task,
provider, and permission boundaries.

## Before changing code

- Check the current product behavior, open issues and pull requests, and the
  relevant development notes for existing or overlapping functionality.
- Describe the user outcome, current behavior, and an acceptance condition that
  can be checked independently.
- Prefer a small change with focused regression coverage. Keep unverified
  behavior and limitations explicit in the pull request.
- Do not include API keys, tokens, prompts containing private data, or raw
  provider responses in source, tests, screenshots, or logs.

## Toolchain and validation

The minimum supported Rust version is `1.94.1` (`Cargo.toml` is the source of
truth). Before opening a pull request that changes Rust code, run:

```sh
cargo fmt --all -- --check
cargo check --all-targets --locked
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked
```

The required GitHub checks are the final evidence for the exact pull request
head. Verify uses the exact base/head diff and a shared registry of workflow
jobs, source/build inputs, prerequisites, matrix lanes and stable check names.
The planner executes directly or transitively affected jobs, or jobs without
compatible prior evidence. It reuses a job only when its input fingerprint,
runner, toolchain, provenance and successful check all validate. Deletions,
renames, base changes, dependency changes and unknown inputs are handled from
the tested merge tree; uncertainty expands verification. Non-draft source
changes include Linux, macOS and Windows. Explicit product documentation
changes can skip product runners; third-party license changes still select
Audit and release/install verification. The planner records the scope and
reason in the CI summary. See the [CI verification strategy](.github/workflows/README.md)
for workflow coverage and limits. Manual release and native resource
qualification remain explicitly authorized operations. Selected Linux and
macOS jobs run all-target tests and documentation examples. Windows compiles
all Rust targets, runs focused TUI tests, and executes native pseudoconsole and
extracted-bundle smoke checks; it does not run the full all-target test suite,
Clippy, or documentation examples. Catalog
Catalog
changes also need the offline catalog check:

```sh
cargo run --locked --example generate_model_catalog -- --check
```

For changes to public Rust API documentation, test examples and check the
generated reference for all workspace crates, including the sandbox crate.
From the repository root in a POSIX shell:

```sh
cargo test --workspace --doc --locked
RUSTDOCFLAGS='-D rustdoc::broken_intra_doc_links -D rustdoc::private_intra_doc_links' cargo doc --workspace --locked --lib --no-deps
```

Add `--offline` to both commands if the locked dependencies are already
cached. This builds a local reference; it does not publish documentation
or replace the required GitHub checks.

Host-only sandbox fixtures are intentionally ignored in ordinary test runs.
Run them only on a provisioned Linux host after checking the requirements in
[`docs/real-sandbox-fixtures.md`](docs/real-sandbox-fixtures.md), and report
which fixtures actually ran. Do not treat ignored tests or a local mock as
host-containment evidence. Live provider checks require explicit credentials;
never put those credentials or private request content in a pull request.

## Product version identity

The root `Cargo.toml` workspace package version is the canonical product
version. Both first-party Cargo packages inherit it; keep their `Cargo.lock`
entries in sync without updating unrelated dependency versions. The private
sandbox path dependency has an exact version constraint for the dependency
audit; the bundle tests check it against the workspace source. The CLI and
TUI report the full package version, including any pre-release suffix.
Bundle metadata records the built CLI version. Protocol and schema versions
remain separate.

Choose a release version explicitly and change it through a reviewed pull
request. Merging a version change does not create a tag or publish a release.

## Local dev pre-release preflight

Use a clean checkout of the selected, reviewed revision. At the checkout
root, run the following with Git, Cargo and Python 3.10 or later, substituting
the explicitly selected dev version and full commit SHA:

```sh
python3 scripts/preflight-dev-prerelease.py --version 0.0.0-dev.1 --revision FULL_COMMIT_SHA
```

The preflight rejects a dirty checkout, a mismatching HEAD, and a version
that differs from either Cargo workspace package. Success prints JSON
with the version, revision and proposed tag. It does not verify review or
CI, build artifacts, reserve a version in a registry, create a tag or publish.

## Local source archive dry run

On Linux, generate a source archive from a committed revision using Bash,
Git and gzip, then verify it with Python 3. Run the whole
block from the checkout root. Each run creates a private staging directory
and uses the full commit ID when recording evidence.

```sh
commit="$(git rev-parse --verify HEAD)" &&
  stage="$(mktemp -d)" &&
  archive_name="rejentt-$commit.tar.gz" &&
  bash scripts/build-source-archive.sh "$commit" > "$stage/$archive_name.partial" &&
  mv -- "$stage/$archive_name.partial" "$stage/$archive_name" &&
  python3 scripts/release_checksums.py --write "$stage" "$archive_name" &&
  python3 scripts/release_checksums.py --verify "$stage" "$archive_name"
```

If any command fails, stop and start again with a fresh directory. Discard
any `.partial` file from the failed run without checksumming or installing it.

The verifier uses Python 3 and does not require `sha256sum`. Supply the same
complete list of artifact basenames used to write `SHA256SUMS`. Verification
is read-only and exits
nonzero if the selected set or any digest differs. Use a trusted manifest;
this check establishes byte integrity, not publisher identity.

The archive uses the committed Git tree, not staged, modified or untracked
files. It ignores local Git replacement refs, omits checkout metadata and
preserves tracked license files. Run the helper from a Rejentt Git checkout
without repository overrides such as `GIT_DIR` or `GIT_WORK_TREE`.
The helper fixes the gzip compression level, ignores ambient `GZIP` options,
and omits the filename and timestamp from the gzip header. Compare repeated
builds with the same Git/gzip versions and archive attributes. A checksum verifies the
archive bytes, not the origin of an untrusted archive. This is a local source
artifact, not a signed release, a binary package or a registry publication.
Review the archive contents before sharing it.

Do not share the staging directory between runs or change its artifacts
during verification. The helper checksums only the completed artifact
basenames you pass to it; it does not discover or publish files. With
`--write`, a failed generation leaves any existing list intact. The list
records file contents, not who built or published them.

### Smoke-test a local install without a model

Only continue after the archive and checksum block succeeds and you have
reviewed the archive. Keep `stage`, `archive_name` and `commit` from that run.
This installs a debug build into a disposable directory, not into your usual
Cargo bin path. Add `--offline` to `cargo install` if the locked dependencies
are cached.

```sh
(
  set -eu
  archive="$stage/$archive_name"
  pilot="$(mktemp -d)"
  printf 'Pilot directory: %s\n' "$pilot"
  mkdir "$pilot/home" "$pilot/workspace"
  tar -xzf "$archive" -C "$pilot"
  cd "$pilot/rejentt-$commit"
  cargo install --path . --root "$pilot/install" --locked --debug
  cd "$pilot/workspace"
  run_rejentt() {
    env -i HOME="$pilot/home" PATH=/usr/bin:/bin "$pilot/install/bin/rejentt" "$@"
  }
  run_rejentt --version
  printf '%s\n' 'complete smoke check' |
    run_rejentt task --no-config --goal "Check the local install" --max-actions 1 > "$pilot/complete.log"
  grep -Fx 'Task outcome: succeeded' "$pilot/complete.log"

  printf '%s\n' 'create first.txt before pause' 'continue' |
    run_rejentt task --no-config --goal "Check pause and resume" --max-actions 3 \
      --checkpoint-out "$pilot/checkpoint.json" > "$pilot/pause.log"
  grep -Fx 'Task outcome: paused (still running)' "$pilot/pause.log"
  test -s "$pilot/checkpoint.json"
  test "$(cat first.txt)" = 'before pause'
  printf '%s' 'edited between runs' > first.txt

  printf '%s\n' 'create second.txt after resume' 'complete resume check' |
    run_rejentt task --no-config --resume "$pilot/checkpoint.json" --max-actions 2 > "$pilot/resume.log"
  grep -Fx 'Task outcome: succeeded' "$pilot/resume.log"
  test "$(cat first.txt)" = 'edited between runs'
  test "$(cat second.txt)" = 'after resume'
)
```

The resume check verifies that the earlier write does not replace the edited
file, and that a new action still runs. A zero exit code alone does not
distinguish a saved pause from success, so the smoke test checks both outcomes.
It leaves the temporary directory for inspection. This checks a caller-directed
local install only, not a release package or live provider compatibility.

To exercise a prebuilt package without Cargo on the runtime PATH, follow the
[local Linux binary bundle smoke test](docs/local-cli-binary-smoke.md).

### Build and test the OpenTUI bundle locally

Use the [OpenTUI build and usage guide](docs/opentui-cutover.md) for the
pinned native bundle commands and supported targets. Keep the built CLI,
terminal companion and bundled notices together. Use an empty output
directory path and the disposable install guides in the README; do not
overwrite an existing installation.

To verify the runtime contract separately, run
`cargo test --locked --features interactive-host --test frontend_host`.
Debug Unix bundle builds also verify a saved checkpoint can be inspected
through the companion and resumed explicitly through the CLI without replay
or a settings change. The Linux Verify job repeats the resume through a
separately built renderer-free CLI. No release is created by these checks.

## CI queue and recovery

The shared [CI inventory](.github/ci-workflows.json) is the verification
contract. Every workflow and job declares inputs, runner, toolchain,
dependencies, selection policy and stable check name. Verify rejects new or
changed registrations that are missing, malformed or cyclic. A changed input
runs its direct and dependent checks; unchanged work needs trusted compatible
evidence or it executes. Unknown paths or unavailable evidence widen execution.

Source changes select the Verify suite and native jobs whose registered inputs
match, plus their dependent checks. Each platform lane checks exact evidence on
non-documentation changes; a changed lane executes its checks, while unchanged
lanes reuse compatible evidence or execute when evidence is unavailable.
Core platform qualification and TUI/release packaging use separate retryable
matrix jobs, sharing the per-platform Cargo cache.
Shared source, contracts and build inputs still reach every consumer.
Documentation changes have no product-platform
impact; license files, workflows, fixtures, dependency manifests, configuration
and build scripts retain their registered consumers. MSRV, Coverage, CodeQL,
Audit and installation use the same evidence service. Audit and CodeQL evidence
is limited to 24 hours. Native Windows MXC/WFP and Linux scoped-network checks
run only when registered source inputs are affected. Every selected run
reacquires host security state and
delegated cgroup capabilities because those inputs change independently of the
source revision.

Draft and ready PRs run the same impact-selected automatic checks under the
same stable required names. MSRV, Coverage, CodeQL and installation run when
their inputs change; Audit is considered on each PR, and its suites execute,
reuse evidence or remain unaffected according to their registered inputs.
Ready-for-review, base changes and later head updates re-plan against the exact
current merge. The `rehearse-local-install` aggregate and existing required
checks keep their stable names. Main pushes retain all-platform, native, TUI
and release checks.
Comprehensive release and candidate-specific native resource workflows remain
explicitly authorized.

The `Verify runner recovery` workflow requests one targeted retry only for a
proven, isolated runner admission failure on the current same-repository head.
It does not run pull-request code with write permission, change a failed gate,
or retry a started test. A missing, cancelled, skipped selected job or
unavailable artifact is never a pass. Review the exact job result and summary
before reporting completion. The standard macOS ARM64 image remains pinned to
`macos-15`.

Each workflow cancels superseded runs only within the same pull request. Main pushes, scheduled runs and manual runs retain independent evidence. A queued job with no setup steps has not demonstrated a code or test failure. Inspect the job status and logs before retrying; if GitHub reports cancellation or a runner provisioning failure, rerun only the affected job and its dependent gate on the same revision once, then reassess. Do not repeatedly retry an unchanged failing test or count missing, cancelled, or skipped selected platform verification as a pass. For runs that actually selected macOS (including older full-matrix runs), the default-branch `Verify runner recovery` workflow automatically requests one targeted retry on the first failed Verify attempt when the current same-repository PR or main revision has an isolated macOS cancellation with no setup steps, Linux and Windows succeeded, and the final gate failed. It does not execute PR code with write permissions, change a check result, retry a started test, or retry a superseded revision. A no-step cancellation is a suspected allocation failure, not proof of the provider's internal cause. After the retry limit, inspect the run manually. Persistent runner allocation problems should be investigated via GitHub Actions status/support rather than bypassing the selected required checks.

On a trusted current `main` push only, the recovery workflow also permits one targeted Windows MXC rerun when the first Verify attempt conclusively stopped at the dedicated pre-effect WFP stability-timeout step. It checks the authenticated attempt-one job and step metadata, requires all other selected jobs to have succeeded (or the expected optional CONNECT job to be skipped), and requires native execution and cleanup not to have started. Other snapshot errors, native execution failures, post-execution equality failures, unknown metadata, PR runs and manual qualification runs do not enter this recovery path. The admitted baseline, native fixture and strict final WFP equality remain mandatory; a retry is not a pass. Preflight transition diagnostics report bounded category/owner counts and fingerprint prefixes, not raw policy data. If a second attempt fails, investigate the reported evidence rather than retrying indefinitely.

## Pull requests

Independent review follows the [code review guidelines](AGENTS.md#code-review-guidelines). These guidelines do not replace required CI or repository protections.

- Link every pull request to its issue or issues and keep each one independently
  reviewable.
- Explain what changed, how it was verified, and what the evidence does not
  establish.
- Separate offline tests, live-provider results, host-only results, and
  unverified behavior.
- Wait for the required checks and independent review before merging. Close an
  issue only after its full acceptance criteria are satisfied or its remaining
  work has been transferred to a tracked follow-up.

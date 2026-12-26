# Third-party licensing and attribution

Rejentt's own source is offered under Apache-2.0; see the root [LICENSE](../LICENSE) and the package's `Cargo.toml` license field. This declaration does **not** relicense third-party components or upstream data.

## Checked-in upstream data

- `snapshots/models-dev/api.json` is a vendored snapshot of [models.dev](https://models.dev), used as offline model metadata. The upstream MIT copyright and permission notice is preserved verbatim at [`snapshots/models-dev/LICENSE`](../snapshots/models-dev/LICENSE); [`metadata.json`](../snapshots/models-dev/metadata.json) records provenance and checksum. Keep these files together when distributing the snapshot.
- The MIT terms apply to the upstream snapshot, not automatically to Rejentt's original Rust code. Apache-2.0 and MIT can coexist with their respective notices retained.

## Linux Bubblewrap helper

`crates/rejentt-bwrap` adapts OpenAI Codex's `codex-rs/bwrap` package at commit
`68d847b07bcc38a7ca8cbf623f74bb0abefcf962` (Apache-2.0) and builds the vendored Bubblewrap
0.11.2 C sources from `codex-rs/vendor/bubblewrap` at Git tree
`709a9d2d381455d74fd04838a8e708e59dd7f10c`. Those C files remain under LGPL-2.0-or-later with
their original notices and complete `COPYING` text retained. The Linux package must include the
helper, its SHA-256 manifest, the source files, and their license/provenance notices. The build
uses libcap development files through pkg-config and links libcap; confirm the target runtime's
libcap availability when preparing a distribution. Cargo's license audit allows this LGPL term
only for the exact `rejentt-bwrap` workspace package version.

## Codex execution policy source

`crates/rejentt-sandbox/vendor/windows/rejentt-absolute-path`,
`crates/rejentt-execpolicy-rules`, and
`crates/rejentt-execpolicy` adapt the corresponding Apache-2.0 Rust source from
[OpenAI Codex commit `68d847b07bcc38a7ca8cbf623f74bb0abefcf962`](https://github.com/openai/codex/tree/68d847b07bcc38a7ca8cbf623f74bb0abefcf962).
The original policy engine and Starlark parser are retained with local crate
names and integrated into Rejentt's host-owned authorization path. The exact saved-network
selector compiler and static decision are adapted from Codex `network-proxy/src/domain_matcher.rs`,
`policy.rs` and `runtime.rs`. The embedded transport source in
`crates/rejentt-network-proxy` adapts the corresponding pinned proxy library,
network-policy types and TLS-provider utility, reusing existing Rejentt path
helpers. The source-derived saved-policy adapter maps
`core/src/config/network_proxy_spec.rs::with_exec_policy_network_rules` to
`src/saved_rules.rs`, retaining controller denials and failing closed on
invalid batches. The adapted library is an optional dependency of `managed-proxy-transport`;
the explicit `explicit-proxy-host-fixture` qualification feature exercises
controlled native routes, while the opt-in Linux `managed-network-runtime`
candidate uses the existing shared host-owned controller path. Default
distribution builds do not select managed transport. Linking the feature
alone does not grant network access or qualify an unsupported platform.
See its
[provenance, license and verification record](../crates/rejentt-network-proxy/UPSTREAM.md).
The Linux explicit proxy bootstrap and corresponding staged seccomp mode in
`crates/rejentt-sandbox/src/explicit_proxy_route.rs` and `seccomp.rs` adapt
the pinned Codex `linux-sandbox/src/proxy_routing.rs` and `seccomp.rs`,
retaining private descriptor ownership and Rejentt's existing syscall guards.
This stage does not activate managed-network access until the trusted runner
and native isolation are qualified.
The source is modified; Rejentt does not link to or require Codex at runtime. The root
[`NOTICE`](../NOTICE) preserves the upstream project attribution. Keep Apache-2.0
terms and the source attribution with redistributed source or binaries.

## Localized Rama dependency security backports

The internal network proxy uses version-specific local copies of
`rama-dns`, `rama-http`, and `rama-http-headers` 0.3.0-alpha.4 with
upstream dependency compatibility migrations. Original registry archives,
MIT OR Apache-2.0 notices, exact package identities, source changes, and
the official patched Hickory/Jiff dependency graph are documented in
[`vendor/rama-alpha4/UPSTREAM.md`](../vendor/rama-alpha4/UPSTREAM.md).
The actual graph's license and advisory checks remain active; a separate
source and original registry-identity verification guards the local patches.
The backports do not relabel a vulnerable dependency or suppress an advisory.

## Rust dependencies

The root Cargo workspace builds the renderer-free CLI and App Server.
The OpenTUI companion has its own manifest and lockfile under
`examples/opentui-shell`. Its Windows build uses the vendored Crossterm
keyboard decoder, not a second renderer. Each crate retains its own license.
The companion uses local source-only OpenTUI 0.9.19 Rust bindings and a
matching native archive built from the pinned upstream source with
`-Dvideo=false`. The bundle build collects separate, target-specific native
notices from those sources and keeps them with the binaries. See the
[vendor provenance](../vendor/opentui-no-video-0.9.19/README.md).

`deny.toml` defines the automated dependency policy. The CI check examines the locked graph with all features, development dependencies, and the Linux, macOS, and Windows targets listed there. It rejects unknown licenses, dependency sources, advisories, yanked crates, and wildcard requirements. The current policy accepts Apache-2.0, BSD-3-Clause, CDLA-Permissive-2.0, ISC, MIT, Unicode-3.0, and Unlicense terms. Duplicate dependency versions are warnings so compatibility-driven pairs remain visible for review.

The isolated [`examples/opentui-shell`](../examples/opentui-shell/Cargo.toml)
companion has a separately locked and audited dependency graph. A local
CLI/TUI bundle includes `rejentt-tui` built with the ordinary `runtime-host`
feature, alongside `rejentt` and the applicable native sandbox helpers. The
bundle builder uses the pinned OpenTUI 0.9.19 source-only Rust bindings and a
matching, verified native archive built with `-Dvideo=false`, not the stock
FFmpeg-enabled release archive. It checks native archive members, symbols and
the no-video behavior, checks the linked executable, and retains the
target-specific native notices with the bundle.

The stock published OpenTUI FFI package declares compound MIT and LGPL-2.1-or-later
licensing for its release contents. The disposable registry audit view restores
that exact 0.9.19 registry identity for advisory and yank checks only; it is
never built or packaged. The actual no-video path crates and all-features
dependency graph are audited separately with the unchanged license policy.
There is no OpenTUI LGPL waiver. Preserve the native notices and dependency
inventory for every intended distribution. These are local qualification
bundles, not approval to publish a release.

The license decision relies on crate-supplied metadata when available; the check cannot verify that metadata against every license or notice in the package contents. It also does not verify project-code ownership, contributor authorization, every bundled source file's notice, or the notice bundle for a specific distribution. Do not treat a passing check as legal clearance.

Crates.io publication is intentionally disabled in `Cargo.toml` (`publish = false`). There is no automated release workflow because no release artifact or distribution policy has been approved. Revisit release automation after the intended artifacts, signing, and notice bundle are defined and reviewed.

The Linux coverage workflow reports line coverage for all Cargo targets on pull requests and pushes to `main`. It is report-only: no threshold is enforced until a stable baseline and target are reviewed. The report does not include doctests or branch coverage.

### Temporary Crossterm 0.29.0 Windows input backport

- **Base and license:** [Crossterm 0.29.0 from crates.io](https://static.crates.io/crates/crossterm/crossterm-0.29.0.crate), upstream revision `36d95b26a26e64b0f8c12edfe11f410a6d56a812`, SHA-256 `d8b9f2e4c67f833b660cdb0a3523065869fb35570177239812ed4c905aeff87b`. The original [MIT notice](../vendor/crossterm-0.29.0/LICENSE) is preserved with the vendored source.
- **Local changes:** Only the [Windows keyboard input patch](../vendor/patches/crossterm-0.29.0-windows-input.patch) modifies the retained upstream files. Completed Alt text uses the parser-side technique described in [the Crossterm compatibility patch](https://github.com/openai-oss-forks/crossterm/pull/21); see also [upstream issue #1185](https://github.com/crossterm-rs/crossterm/issues/1185). For AltGr text the local patch looks at one queued Win32 record after a fresh left Ctrl press. An adjacent, already-queued right Alt press is treated as a pair irrespective of polling cadence. Unknown or separately observed modifiers retain Ctrl and Alt. Win32 records contain no hardware timestamp or synthetic flag, so identical queued records cannot distinguish every deliberate chord from AltGr. If the ambiguous pair produces literal lowercase `c`, the original modifiers are preserved for the TUI cancellation chord. An AltGr layout producing that same literal character with identical records also takes the shortcut path; other AltGr text, including `ç` from the same virtual key, stays text. Ordinary UTF-16 key-up pairs do not emit another press. No Git fork is used as a dependency.
- **Auditing and removal:** Audit runs for checkout attribute changes as well as dependency and vendor changes, checks the actual graph, verifies vendored bytes against the published package plus the patch, and checks the same locked registry version for advisories and yanks with unchanged rules. When a crates.io release passes the same native Windows and Unix regression tests, remove the path override, regenerate the lock for the published version, and remove the vendored source, patch, and temporary audit checks together.

### Inventory dependencies for a local CLI/TUI release rehearsal

Start from a clean, trusted checkout. Set `REJENTT_INVENTORY_TARGET` to the
target you intend to build, or leave it unset for Linux x86-64. The examples
below match the targets checked by [the dependency audit](../deny.toml):

- Linux x86-64: `x86_64-unknown-linux-gnu`
- macOS Intel: `x86_64-apple-darwin`
- macOS Apple Silicon: `aarch64-apple-darwin`
- Windows x86-64 MSVC: `x86_64-pc-windows-msvc`

If needed, cache the locked packages for both workspaces first with
`cargo fetch --locked --target <target>` and
`cargo fetch --locked --manifest-path examples/opentui-shell/Cargo.toml --target <target>`,
replacing `<target>` with the value above. The inventory writes nothing into
the checkout. It compares the
renderer-free CLI graph with the native companion graph, without development-only
edges. Cargo can resolve these graphs from the same host; this is not a
cross-compiled build or proof a binary works on the selected target.

```sh
(
  set -eu
  report="$(mktemp -d)"
  printf 'Release dependency inventory: %s\n' "$report"
  target="${REJENTT_INVENTORY_TARGET:-x86_64-unknown-linux-gnu}"
  {
    printf 'Target: %s\n' "$target"
    git rev-parse --verify HEAD
    cargo --version
    rustc --version
    shasum -a 256 Cargo.lock examples/opentui-shell/Cargo.lock
  } > "$report/build-inputs.txt"

  inventory() {
    name="$1"
    manifest="$2"
    shift 2
    cargo tree --locked --offline --manifest-path "$manifest" --target "$target" \
      --no-default-features --edges normal,build --prefix none \
      --format '{p} | {l}' "$@" > "$report/$name.tree"
    sed 's/ (\*)$//' "$report/$name.tree" | LC_ALL=C sort -u > "$report/$name.txt"
    test -s "$report/$name.txt"
  }

  inventory cli Cargo.toml --features opentui-launcher
  inventory tui examples/opentui-shell/Cargo.toml --features runtime-host
  if grep -Eq '^(ratatui([_-][^ ]+)?|crossterm([_-][^ ]+)?|opentui(-[^ ]+)?|rejentt-opentui(-[^ ]+)?) v' "$report/cli.txt"; then
    printf '%s\n' 'Unexpected TUI dependency in the renderer-free CLI inventory.' >&2
    exit 1
  fi
  grep -E '^rejentt-opentui-no-video v' "$report/tui.txt"
  grep -E '^rejentt-opentui-sys-no-video v' "$report/tui.txt"
  if grep -Eq '^(ratatui([_-][^ ]+)?|opentui(-[^ ]+)?) v' "$report/tui.txt"; then
    printf '%s\n' 'Unexpected stock OpenTUI or Ratatui dependency in the TUI inventory.' >&2
    exit 1
  fi
)
```

If the run fails, do not use its reports. Absolute paths for workspace
packages are local to the checkout. The inventory records declared Cargo
licenses, not the final linked contents, license texts, or notice coverage
of any shipped artifact. It does not include checked-in assets such as the
models.dev snapshot, and is not a complete software bill of materials (SBOM)
or a substitute for the existing dependency audit. Review missing or ambiguous
declarations and gather the actual package and asset notices before releasing.

## Bundle Cargo source notices

The local Linux and portable ZIP packaging smokes now generate the fixed
`notices/RUST-THIRD-PARTY.txt` member using Python 3.11+ and the same locked
Cargo target and feature graphs as the bundled executables and helper builds.
The collector includes normal and build dependencies conservatively, verifies
registry archives against the committed lock checksum, and records original
recursive license/notice texts (including declared registry license files),
source identities and content hashes. Pinned git and selected tracked path
notices are taken from their source trees. Existing native and asset notices
remain separate. The package verifiers require this file within a fixed size
limit, and the smokes compare extracted bytes with the generated report. No
network retrieval or dependency change is performed by the collector.
Earlier local rehearsal archives without this required member are refused by
the current verifier; this is not a released archive compatibility claim.

The report is not evidence that every graph dependency is retained in a binary,
that all obligations are captured by named files, or that a release is legally
cleared. Source-header and embedded-code obligations and any missing or ambiguous
notice texts still require release review.

The reviewed `vendor/registry-notices/manifest.json` records exact lock
identities for observed missing notices, upstream pinned repository revisions,
original notice SHA-256 values, and published registry archive VCS fields. Where
VCS metadata is absent or dirty, supplemental license texts require verified
byte-identical Rust source witnesses (manifest publication differences are
recorded in the supplemental README). The report verifies these bytes and
provenance from the committed inventory offline, and distinguishes incomplete
source-header-only or unresolved cases. This is not a claim that all embedded
source notices or any unsettled release obligations have been resolved.

## Distribution checklist

- [x] Root Apache-2.0 license text present and package metadata declared.
- [x] Vendored models.dev MIT license retained at its source location.
- [x] README identifies the project license and third-party exception.
- [x] Automated license, advisory, dependency-source, wildcard, and duplicate-version checks cover the configured locked Cargo graph.
- [ ] Inspect bundled source/asset notices and retain required notices in each intended release artifact.
- [ ] Verify ownership or contributor authorization for all project code before release.
- [ ] Review third-party notice and redistribution obligations for each intended release artifact.

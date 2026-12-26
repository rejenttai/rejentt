# Upstream provenance

Adapted from [OpenAI Codex](https://github.com/openai/codex/tree/68d847b07bcc38a7ca8cbf623f74bb0abefcf962) (Apache-2.0), commit
`68d847b07bcc38a7ca8cbf623f74bb0abefcf962`. Original project attribution is
retained in the root NOTICE.

- `src/` corresponds to `codex-rs/network-proxy/src/`; the standalone
  executable, unused CLI arguments/Clap dependency and its standalone CLI tests are omitted. Tracing subscriber is test-only. Rejentt retains a
  single host-owned runtime.
- `src/policy_types.rs` and `src/rustls_provider.rs` correspond to
  `codex-rs/network-policy-types/src/lib.rs` and
  `codex-rs/utils/rustls-provider/src/lib.rs`. Reuse the existing Rejentt
  path URI, absolute path, and model-facing ID utilities rather than duplicating
  them. Product-only proxy environment markers are renamed.
- Persistent MITM CA lookup is fail-closed until the trusted Rejentt host can
  supply a private state directory; no Codex or workspace home lookup is
  allowed. Tests use an isolated temporary directory. The saved-domain
  enforcement path does not enable MITM or credential brokerage.
- `src/saved_rules.rs` adapts
  `codex-rs/core/src/config/network_proxy_spec.rs::with_exec_policy_network_rules`,
  preserving existing controller denial precedence and rejecting an invalid
  batch rather than continuing with weakened policy. It never starts a route.
- Every modified upstream Rust file bears a prominent change notice; unchanged
  upstream files retain their original contents.
- The source-derived TLS-provider initializer installs a process-global
  AWS-LC rustls provider if none is already present. The existing Product HTTP
  client uses its own explicit ring provider and is not changed by the
  source adaptation. The original source-only adoption added AWS-LC alongside
  ring, not a package version upgrade. Explicit qualification builds now link
  the transport; the ordinary Product runtime still excludes it. Before
  production activation, verify the global-provider interaction and existing
  HTTP/TLS behavior independently of the controlled fixtures.
- This is an internal transport source adoption only. It does not authorize
  network routes, relax existing restrictions, or expose a new user-facing
  interface. The Windows-only upstream stable-ingress fixture is retained as a test target with Rejentt crate aliases and a minimized inherited host environment; it requires Windows native verification. Native enforced routing and shared-runtime ownership remain
  required before enabling saved-domain rules.

## Compiler, dependency, and license evidence

The complete source-equivalent proxy fixture was resolved against the pinned
upstream lock: all 381 registry package versions and checksums were identical,
and the maximum declared Rust requirement was `aws-smithy-types` 1.9.0
(Rust 1.94.1). The pinned Rama 0.3.0-alpha.4 family requires 1.91 and the
mandatory AWS Smithy runtime/http/async packages require 1.91.1. A locked
offline Linux build on Rust 1.94.1 succeeded after the already-adapted
model-facing ID utility's equivalent `Vec::push`/index replacement for
`Vec::push_mut`.

At the original source-only adoption checkpoint, the embedded Rejentt library
reused existing compatible Product dependencies: its Cargo lock retained all
496 prior package IDs and added 141 (including this workspace crate), with no
existing package removed or upgraded. New Rama and mandatory AWS package
versions remained pinned to the upstream selection. The complete workspace
metadata reported no declared MSRV above 1.94.1; the isolated renderer lock was
unchanged at that checkpoint. These are historical dependency measurements,
not a claim about the current qualification lock or linked executable size.

The current root manifest exposes the optional proxy only through
`explicit-proxy-host-fixture` for Linux and macOS qualification. The ordinary
Product build does not link it or activate saved-domain routes. A separate
renderer qualification graph, when coordinated with the native companion,
must retain the same approved transport dependencies, without changing its
ordinary shipped graph. Transport tests and controlled linked Core approval
tests are not proof of a production native managed-route grant.

The pinned upstream license is retained verbatim in `LICENSE`
(SHA-256 `d17f227e4df5da1600391338865ce0f3055211760a36688f816941d58232d8dc`).
The two exact Zlib packages required by the new graph are approved as
package-specific entries in the Product license policy: Rama HTTP uses `const_format` 0.2.35, which uses
`const_format_proc_macros` 0.2.34. Both original crates contain
`LICENSE-ZLIB.md` (copyright 2020 Matias Rodriguez) and have verified package
SHA-256 values matching the lock:

- `const_format`: `7faa7469a93a566e9ccc1c73fe783b4a65c274c5ace346038dca9c39fe0030ad`
- `const_format_proc_macros`: `1d57c2eccfb16dbac1f4e61e206105db5820c9d26c3c472bc17c774259ef7744`

Preserve origin, mark altered source and retain the original notice when
redistributing source. Original notices are retained under `notices/`.
The approved entries are limited to these exact versions; no other Zlib
package is approved by this decision. The proxy package has its own locked
dependency audit in addition to the all-features Product audit, including the
optional qualification link. With cargo-deny 0.22.2 and the original exact
locked proxy graph, the original policy
rejected both Zlib packages (exit 4); the approved two version-specific
entries pass license, bans and source checks (exit 0). No global license
allowlist or existing exception was changed.

## Local verification and limitations

- Rust 1.94.1 locked offline Linux library check; actual loopback HTTP/SOCKS
  allow and deny, restricted-target/private address recheck, pre-approval DNS
  non-disclosure, and connection shutdown/drop/cancellation tests passed.
- The source fixture's 392 library tests reported 384 passing and 8 DNS-related
  failures. The adapted library's 394 tests reported 386 passing and the
  identical 8 failures, caused by the cloud resolver returning restricted
  local addresses where the reference tests expect public ones. The follow-up
  changes only these eight DNS-dependent fixtures: a task-local test-only
  resolver supplies a synthetic public address at the original
  `host_blocked_with_lookup` boundary, checks the expected hostname and that
  DNS policy was actually exercised, and leaves the existing request/decision/
  denial/audit assertions intact. Production still uses the original resolver.
  The complete adapted Linux suite then passed all 394 library tests; the
  Windows integration test target contained zero tests on Linux (not counted
  as a native pass). No test was skipped or weakened, and no host/DNS policy
  was changed. Native CI qualification remains required.
- The two additional saved-domain compilation tests passed: a stored allow
  cannot erase an existing controller deny; malformed or constraint-invalid
  batches are rejected. The compiler does not enable networking.
- Package-local formatting and Clippy with warnings denied passed on Rust
  1.94.1. The relevant upstream async-lock Clippy configuration is retained.
  Current locked rustls 0.23.49 deprecates the pinned TLS config builder calls;
  narrowly scoped allowances preserve the original provider/version behavior
  rather than changing it to silence a warning.
- Full-platform builds and the Windows-only stable ingress fixture still
  require native CI. Tests against localhost listeners establish proxy
  transport behavior, not OS sandbox confinement.


## Dependency-security follow-up

The original locked proxy graph later failed the current RustSec audit.
See [localized Rama dependency backports](../../vendor/rama-alpha4/UPSTREAM.md)
for the exact upstream compatibility changes, archive checksums, official
patched Hickory packages, maintained timestamp dependencies, actual audit
results and controlled loopback/DNS regression checks. The earlier compiler
and footprint figures above describe the original fixture, not the final
remediated dependency graph. Native sandbox qualification still remains open.

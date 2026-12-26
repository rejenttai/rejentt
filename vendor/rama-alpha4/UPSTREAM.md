# Localized Rama alpha.4 dependency security backports

These are the original registry packages of [Rama](https://github.com/plabayo/rama),
`0.3.0-alpha.4`, based on upstream commit
`4733273a10a791762e2b7727850032b0c9b8536d`. All three original archives were
verified against their published crates.io checksums, and all retained files
match the original bytes plus the respective
`vendor/patches/*-dependency-security.patch`. The nested original Cargo.lock
files are omitted because the Product's workspace lock is the build authority.
The original license choices (MIT OR Apache-2.0) and upstream license texts
from that revision are preserved here. The original manifests and VCS records
remain as provenance; the normalized manifests and explicitly marked source
files are modified. These are **local path patches**, not new upstream releases,
not a change to any vulnerable Hickory package's identity or license metadata.

| Original crate | Published SHA-256 |
| --- | --- |
| rama-dns | e340fef2799277e204260b17af01bc23604712092eacd6defe40167f304baed8 |
| rama-http | 453d60af031e23af2d48995e41b17023f6150044738680508b63671f8d7417dd |
| rama-http-headers | 9d74fe0cd9bd4440827dc6dc0f504cf66065396532e798891dee2c1b740b2285 |

## Why localize the backports

The upstream pinned alpha.4 proxy closure contains Hickory 0.25.2
(`rama-dns` requires `hickory-resolver ^0.25`) and unmaintained chrono
(`rama-http`, `rama-http-headers` and the pinned proxy). In the exact
RustSec database revision `bc59f0e1a3b483937cc168f612e1fee83e0216ec`, the
unmodified closure produces 17 vulnerability findings and one unmaintained
dependency finding. Neither a compatible 0.25.x fix for all the DNS advisories
nor a maintained chrono release is available. The first published Rama family
release that moves to Hickory 0.26 and Jiff is 0.3.0-rc1; it requires Rust 1.96.
The owner-authorized Product toolchain floor is Rust 1.94.1.

- `rama-dns/src/hickory.rs`: backport the official Hickory migration
  [Rama commit d8ff199a](https://github.com/plabayo/rama/commit/d8ff199a47ec0e034fbf0b8617d8c21890004cf2),
  retaining the alpha.4 DNS interface and exact absolute-name behavior rather
  than importing the later DNS subsystem redesign. Resolver construction is
  fallible in Hickory 0.26; the existing infallible public builder stores an
  error state and lookups return that error rather than panic or silently
  switch nameservers. The new lock uses the official registry
  Hickory resolver, proto and net 0.26.4 (Rust 1.88) instead of 0.25.2.
- `rama-http` and `rama-http-headers`: backport the relevant source from
  [Rama commit 3bc53326](https://github.com/plabayo/rama/commit/3bc53326ad24b747eec1d7ec416f2ad95f0b4f7f),
  retaining the alpha.4 transport API and error types. Only the four files
  that used chrono are modified. This uses maintained registry Jiff 0.2.46
  (Rust 1.70) and retains the upstream migration's RFC850 timezone correction
  and fractional timestamp support. The date constructor uses Jiff's fallible
  civil date-time constructor so malformed calendar values remain errors.
- The adapted Codex proxy itself uses the already present `time` crate for
  AWS signing dates and fixed millisecond UTC audit timestamps; the proxy retains
  the complete existing network permission, request and transport contracts.

The new Product lock changes only the three explicitly patched Rama package
sources and affected dependencies. It uses no Hickory 0.25. The pinned
Windows MXC SDK still has a pre-existing chrono dependency in its Windows
graph; the managed proxy no longer depends on chrono. This is not a claim
that chrono is absent from the complete Windows lock.

## Verification

- Exact original archive checksums and patched contents verified.
- Official Cargo metadata on Rust 1.94.1 resolved patched Hickory 0.26.4 and
  Jiff 0.2.46; no higher declared MSRV in the graph. Locked offline Linux
  proxy compile passed.
- Same cargo-deny 0.22.2, same RustSec DB revision above, the coordinating branch policy including the owner-approved, version-specific
  Zlib package allowances, actual patched workspace graph:
  `cargo-deny --workspace --all-features --locked --offline check all`:
  **advisories ok, bans ok, licenses ok, sources ok**. Duplicate-version warnings
  remain visible. The allowances are owned by the coordinating branch, not
  this dependency backport. The final combined checkout must repeat the audit.
  No advisory was ignored or license relabeled. The separate isolated OpenTUI license audit is still its existing
  scope; this dependency patch cannot resolve that gate.
- The three original upstream Rama package identities have no direct record
  in that RustSec database and are not yanked; the source verification step
  checks that conservative condition anew on every Audit. Actual dependency
  graph audit remains separate. Missing, changed, yanked upstream packages or
  any direct Rama advisory cause the verifier to fail pending review.
- Original alpha.4 baseline with controlled loopback DNS and date-format
  tests passed 2/2. Patched dependencies passed 3/3 corresponding integration
  tests (actual A/AAAA/TXT responses and absolute DNS names, invalid explicit
  resolver fails closed, date formats/fractional seconds and invalid calendar
  input). No external DNS server needed, and no host policy modified.
- Patched proxy Linux suite passed 394/394 library tests. Windows-only
  integration target ran zero tests on Linux; native macOS/Windows and
  sandbox-level verification remain necessary.

Before distributing a future linked proxy executable, carry these source
licenses and the root project attribution into the actual package notice
inventory and verify the selected Cargo/native graph. The workspace-only
transport library still grants no network access.

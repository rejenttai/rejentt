# OpenTUI v0.9.19 no-video qualification inputs

These two local packages preserve the original MIT Rust sources and both
upstream `LICENSE` files from OpenTUI v0.9.19. The bundle builder compares
those files byte-for-byte with the SHA-256-verified upstream source at
`56d37916b2f37f72271c2b557e18b9221ef5dabd`. The two distinct, nonpublishable
source-only path crates do not override upstream registry package metadata.

The compound license declared by the upstream stock FFI package includes the
stock native binary with FFmpeg. The new package uses Rust source here and
the same build's verified native archive with `-Dvideo=false`. The license
of the Rust source is not a substitute for the native attribution inventory
produced alongside each bundle.

Source and licensing provenance:
https://github.com/anomalyco/opentui/blob/56d37916b2f37f72271c2b557e18b9221ef5dabd/packages/rust/crates/opentui-sys/README.md

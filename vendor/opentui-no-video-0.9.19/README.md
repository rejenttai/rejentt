# OpenTUI v0.9.19 no-video qualification inputs

These two local packages preserve the MIT Rust sources and both upstream
`LICENSE` files from OpenTUI v0.9.19. The bundle builder compares the sources
byte-for-byte with the SHA-256-verified upstream revision
`56d37916b2f37f72271c2b557e18b9221ef5dabd`, except for five explicitly
qualified Rejentt patches to `opentui/src/host.rs`, `opentui/src/term/mod.rs`,
`opentui/src/term/unix.rs`, `opentui/src/term/windows.rs`, and
`opentui/src/widget/editor.rs`. The Windows decoder preserves the committed
Unicode character from an Alt-code key-up while continuing to ignore ordinary
key-up text. The shared editor reanchors the caret after each Unicode insertion
at the document end, so a composed character delivered in one input batch does
not leave the caret before the grapheme and make Backspace remove its prefix.
The Windows input behavior follows the record
handling in the separately licensed Crossterm 0.29.0 source; no Crossterm
runtime dependency is introduced into the native OpenTUI host.
The OpenTUI patch is recorded in
`vendor/patches/opentui-no-video-0.9.19-rejentt.patch`; qualification verifies
both the upstream and patched file hashes and the patch hash. It installs
shutdown signal handlers before terminal takeover, handles additional Unix
shutdown signals, and exposes the signal that ended a local session so the
application can return the conventional exit status. The two distinct,
nonpublishable source-only path crates do not override upstream registry
package metadata.

The compound license declared by the upstream stock FFI package includes the
stock native binary with FFmpeg. The new package uses Rust source here and
the same build's verified native archive with `-Dvideo=false`. The license
of the Rust source is not a substitute for the native attribution inventory
produced alongside each bundle.

Source and licensing provenance:
https://github.com/anomalyco/opentui/blob/56d37916b2f37f72271c2b557e18b9221ef5dabd/packages/rust/crates/opentui-sys/README.md

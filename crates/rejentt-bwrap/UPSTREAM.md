# Bubblewrap source provenance

This crate adapts OpenAI Codex's `codex-rs/bwrap` package from Codex commit
`68d847b07bcc38a7ca8cbf623f74bb0abefcf962` (Apache-2.0). The vendored Bubblewrap 0.11.2
implementation comes from `codex-rs/vendor/bubblewrap` at Git tree
`709a9d2d381455d74fd04838a8e708e59dd7f10c` and is licensed LGPL-2.0-or-later. The complete
upstream `COPYING` text and file-level copyright and SPDX notices are retained.

The Bubblewrap C implementation is unchanged. Rejentt adapted the Codex Cargo build and argv
wrapper to use this workspace package, identify the binary as `rejentt-bwrap`, and report the
upstream version with Rejentt provenance. The package must be distributed with the matching
Bubblewrap source and license text.

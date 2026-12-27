# Supplemental locked Rust notices

The normal archive collector preserves original package notices. The actual Linux compatibility and OpenTUI bundle graphs additionally showed these 21 locked registry package identities with absent notices (or, for tree-sitter, only the embedded Unicode license). This reviewed inventory does not change any Cargo package's declared license or dependency audit configuration. Each entry binds the package/version/registry source and SHA-256 of the original `.crate`, plus its exact published VCS and repository metadata where present. Text objects are the original upstream files, named by SHA-256. URLs are the repository at `upstream_revision` and `upstream_path`, not mutable branches. Packaged FILE records preserve the exact upstream URL/path and bytes. No network retrieval occurs during packaging. Related upstream terms (referenced licenses or embedded-source notices) use separately scoped `related-upstream:` FILE paths and require an archive source witness and an unresolved original-package statement. Their inclusion does not resolve that statement.

- Clean VCS entries use the exact published revision. `pagable_derive` has no repository field; its published revision matches `pagable` and its `src/lib.rs` is byte-identical to the recorded official source path at that revision.
- `allocative_derive` has no VCS record. All three Rust source files match the official allocative repository at the recorded revision; `Cargo.toml.orig` differs only in the repository URL (the upstream revision points to Buck2). Version and source license declaration are preserved, and both original license files and the archive's copyright header are recorded. The registry's Apache-2.0 declaration is not replaced.
- `static_interner` has a dirty VCS record. Its sole Rust source file matches the official Buck2 revision byte-for-byte; `Cargo.toml.orig` differs only by publication version (source 0.1.2, package 0.1.3). Both original root license texts and its actual archive header are recorded.
- `display_container` has no VCS record. The official gazebo release-preparation commit `e867865433b6ca061f347ea4275e03faf8f8389c` (2023-06-05) matches its sole Rust source file byte-for-byte; the original manifest differs only in publication version (source 0.8.1, package 0.9.0). Both original root licenses match the recorded text objects.
- `lock_free_hashtable` has no VCS record. All six published Rust sources, including the stress example, and the original manifest match official Buck2 commit `48ae5c61c93c808e0831b27104d3bc7262f06bd4` on 2026-05-22, before publication; both original root license files match.
- `strong_hash` and `strong_hash_derive` have no VCS records. All four and one Rust source files respectively, plus their original manifests, match official Buck2 commits `af3200de22dadb3a87c6ef19ad87e4c3ee877179` and `e70bc31b87465f74ded2feacf2937b32597b3659` on 2026-05-17, before their registry publication. The root MIT and Apache license files match the original text objects.
- `fxhash` remains unresolved for complete authentic license text: both Rust source files and its original manifest exactly match [the official commit before publication](https://github.com/cbreeden/fxhash/tree/537570af68de22d2f4bbdd5bee5d6e07268e6f42). The complete Git tree has no standalone license. Its published source copyright and license-reference header and the referenced Rust Project Apache-2.0/MIT license texts at immutable Rust 1.19.0 commit [`0ade3394`](https://github.com/rust-lang/rust/tree/0ade339411587887bf01bcfa2e9ae4414c8900d4) are retained separately as related upstream terms, not original fxhash-specific license files. The Rust compiler's unrelated third-party COPYRIGHT inventory is not incorporated; the fxhash archive's actual 2015 copyright header remains verbatim. This is not full clearance.
- `debugserver-types` remains unresolved for its own MIT license: the [exact published source tree](https://github.com/Marwes/debugserver-types/tree/d444f163123af5b4fbce7375d1afead7e9b8a224) has no standalone license. Its embedded schema (archive SHA-256 `732f72c4b2fea24a0cbf1129f6a572a143384fa51b7eb315f6152095170ee833`) matches [Microsoft DAP schema](https://github.com/microsoft/debug-adapter-protocol/blob/4102c794ea44a36ec7153dfa3cc1609f1a0e792d/debugAdapterProtocol.json) and [Node debug protocol schema](https://github.com/microsoft/vscode-debugadapter-node/blob/4672359e8d27a78f88a4ff944ffa19a2d3ad10c1/debugProtocol.json) modulo CRLF/LF only (upstream SHA-256 `60b8cb58487d1198e70c2bda40f191ae4eebb812925c0f4270d1df01c2818ab9`). [DAP License.txt](https://github.com/microsoft/debug-adapter-protocol/blob/4102c794ea44a36ec7153dfa3cc1609f1a0e792d/License.txt) declares documentation CC Attribution 3.0 US and code MIT; [Node License.txt](https://github.com/microsoft/vscode-debugadapter-node/blob/4672359e8d27a78f88a4ff944ffa19a2d3ad10c1/License.txt) declares MIT. Both immutable Microsoft notice texts are now retained under explicitly related-upstream report keys, guarded by the original embedded schema's archive hash, not a substitute for the missing original crate notice. The published package manifest identifies Markus Westerlind as author and declares MIT; this is author metadata, not proof of copyright ownership. Review the embedded schema's descriptive documentation obligations before release.

A 2026-12-26 recheck of all five published registry archives for each of
`fxhash` and `debugserver-types` (including yanked versions), with archive
SHA-256 verified against registry identity, found no standalone original
license/copyright file or additional source copyright notice. The open
[fxhash license request](https://github.com/cbreeden/fxhash/issues/9) and
[debugserver-types license request](https://github.com/Marwes/debugserver-types/issues/5)
contained no authenticated rights-holder clarification at that time.
The original inventory below preserves records from an earlier migration
dependency review. The current product `Cargo.lock` and normal/build graphs do
not contain `starlark`, `starlark_map`, `debugserver-types`, or `fxhash`, and
the product has no active Starlark policy parser or Codex execution-policy
dependency. `bundle-rust-notices.py` only emits supplemental records that match
the exact current package graph, so these historical records are not included
in current product package notices. Their original source and notice evidence
remain here for provenance; the old unresolved license questions do not
describe an active product dependency.

Windows does retain the pinned MXC SDK's mandatory `native-tls` provider and
its `ureq` native-TLS feature. Rejentt's provider transport separately uses
`rustls` with `ring` and WebPKI roots. Both are present in the Windows graph
because the two consumers have distinct requirements; removing either would
change a supported transport contract. Non-Windows builds do not include the
Windows MXC SDK dependency.

The inventory is limited to observed missing notice identities. It is not a complete legal assessment, a substitute for existing audit checks, or evidence for every linked symbol or source-header obligation. New or changed package identities require separate review; review release rights and notices before any distribution.

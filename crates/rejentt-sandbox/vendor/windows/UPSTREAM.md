# Windows sandbox source provenance

This source snapshot comes from OpenAI Codex commit
[`68d847b07bcc38a7ca8cbf623f74bb0abefcf962`](https://github.com/openai/codex/tree/68d847b07bcc38a7ca8cbf623f74bb0abefcf962):

- `codex-windows-sandbox/` from `codex-rs/windows-sandbox-rs/`
- `codex-mxc-sandbox/` from `codex-rs/mxc-sandbox/`
- `LICENSE` from the Codex repository root

The upstream code is Apache-2.0. The source and notices are retained as the
basis for the independently maintained adaptation in this repository. This is
a source snapshot, not an integrated or verified Rejentt Windows backend. This
subtree does not include the Codex CLI or provider runtime. Rejentt must package
any required sandbox helpers with its own distribution and request Windows
setup elevation explicitly.

Current source adaptations remove Codex telemetry initialization and emission,
and remove the telemetry-only `codex-utils-string` dependency from the Windows
sandbox crate. Command-preview truncation remains local and respects UTF-8
boundaries. The Codex protocol and process/PTY utility dependencies are still
present in the imported source and have not yet been replaced by Rejentt-owned
contracts. ACL parsing, provisioning metadata comparison, and the token test
helper now use a checked ACL/ACE view that validates the returned ACE extent
and embedded SID before typed reads or SID comparisons; malformed entries fail
closed instead of being dereferenced unchecked.

The adaptation must preserve Rejentt's authorization and process contract,
select only a verified native backend, and fail closed if provisioning or
cleanup cannot be confirmed. CI setup is permitted only on its disposable
Windows runner and must restore its pre-run security state after normal,
failure, cancellation, and crash cases.

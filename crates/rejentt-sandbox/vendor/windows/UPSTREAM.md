# Windows sandbox source provenance

This source snapshot comes from OpenAI Codex commit
[`68d847b07bcc38a7ca8cbf623f74bb0abefcf962`](https://github.com/openai/codex/tree/68d847b07bcc38a7ca8cbf623f74bb0abefcf962):

- `rejentt-windows-sandbox/` adapted from `codex-rs/windows-sandbox-rs/`
- `codex-mxc-sandbox/` from `codex-rs/mxc-sandbox/`
- `rejentt-absolute-path/`, `rejentt-model-facing-id/`, `rejentt-path-uri/`,
  `rejentt-pty/`, and `rejentt-sandbox-permissions/` adapted from the
  corresponding Codex utility crates
- `LICENSE` from the Codex repository root

The upstream code is Apache-2.0. The source and notices are retained as the
basis for the independently maintained adaptation in this repository. This is
a source snapshot, not an integrated or verified Rejentt Windows backend. This
subtree does not include the Codex CLI or provider runtime. Rejentt must package
any required sandbox helpers with its own distribution and request Windows
setup elevation explicitly.

Current source adaptations remove Codex telemetry initialization and emission,
replace the Codex protocol types used by this crate with local sandbox contracts,
and remove direct dependencies on Codex process and CLI crates. The PTY and
permission utilities are locally named packages adapted from the pinned source.
Product helper names, provisioning names, Windows account/group/service names,
registry keys, named pipes, and stable WFP GUIDs use a separate Rejentt identity
namespace. Workspace-write profiles also protect `.rejentt` while retaining the
upstream `.codex` carveout. Runtime ACL refresh is limited to Rejentt runtime
locations. ACL parsing, provisioning metadata comparison, and the token test
helper use a checked ACL/ACE view that validates the returned ACE extent and
embedded SID before typed reads or SID comparisons; malformed entries fail
closed instead of being dereferenced unchecked.

Local package dependencies are version-pinned. Tokio is advanced to 1.53.3 to
include the upstream `AsyncFd` I/O-safety fix; Windows sandbox timestamp
formatting uses `time` 0.3.55 instead of the unmaintained pinned `chrono` crate.
The license audit allows BSD-2-Clause and MPL-2.0 only for the exact transitive
utility packages required by this source snapshot, without changing the general
license allowlist.

This Windows package is now a local library dependency of `rejentt-sandbox`,
but it is not yet wired into the shared `exec_command` authorization and process
supervision path. No Windows native boundary, lifecycle, package-install, or
Codex parity claim has been verified on this source revision.

The adaptation must preserve Rejentt's authorization and process contract,
select only a verified native backend, and fail closed if provisioning or
cleanup cannot be confirmed. CI setup is permitted only on its disposable
Windows runner and must restore its pre-run security state after normal,
failure, cancellation, and crash cases.

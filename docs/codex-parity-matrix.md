# Native Sandbox capability comparison

This comparison is limited to the sandbox source pinned at
[OpenAI Codex commit `68d847b07bcc38a7ca8cbf623f74bb0abefcf962`](https://github.com/openai/codex/tree/68d847b07bcc38a7ca8cbf623f74bb0abefcf962).
It does not claim parity for Codex Runtime, approvals, execution policy,
network proxy, App Server, or agent behavior.

| Capability | Pinned Codex reference | Rejentt implementation | Acceptance evidence |
| --- | --- | --- | --- |
| Linux backend selection | System Bubblewrap and supported bundled helper selection | System-first and standalone bundled Bubblewrap selection in `rejentt-sandbox` | Three strict local worktree fixtures passed through the trusted system Bubblewrap 0.9.0 on `core-01`; the pinned bundled helper was denied user-namespace setup by this host; exact-head CI pending |
| Linux filesystem | Read-only and workspace-write profiles with protected paths | Native Bubblewrap rules and workspace identity checks | Strict local worktree filesystem/workspace fixture passed on `core-01`; exact-head native CI pending |
| Linux network | Restricted and explicitly enabled sandbox profiles | Native namespace policy selected by the host Runtime | Strict local worktree restricted-network fixture passed on `core-01`; broader IPv4/IPv6 comparisons remain historical evidence and exact-head CI is pending |
| macOS backend and boundaries | Seatbelt policy source | Native Seatbelt policy in the existing sandbox crate | Exact-head filesystem, network, process, path-mutation, and matched-reference evidence pending |
| Windows backend selection | Supported MXC and restricted-token paths with fail-closed explicit selection | Native MXC and restricted-token adapters | Exact-head native Windows and matched-reference evidence pending; latest published Win11 run ended during pre-effect WFP admission |
| Process lifetime and cleanup | Platform-native child/process containment | Existing Rejentt process owner plus sandbox backend supervision | Strict local Linux yield/resume fixture passed and confirmed cleanup; full platform cancellation, descendant, crash, and recovery evidence pending |
| Failure behavior | Setup and backend failure do not silently become unrestricted execution | Sandbox launch errors remain typed and fail closed | Must pass exact-head failure and regression checks |
| Distribution | Codex reference includes its own runtime/package components | Rejentt package includes only Rejentt binaries, required sandbox helpers, source, and notices | Standalone packaging and dependency/license audit pending final cleanup |

Rejentt intentionally preserves its own host authorization and Runtime
architecture. A result marked pending is not an accepted equivalence claim.
See the [migration record](native-sandbox-migration.md) for the current
qualification checklist and exact evidence status.

# Native Sandbox capability comparison

This comparison is limited to the sandbox source pinned at
[OpenAI Codex commit `68d847b07bcc38a7ca8cbf623f74bb0abefcf962`](https://github.com/openai/codex/tree/68d847b07bcc38a7ca8cbf623f74bb0abefcf962).
It does not claim parity for Codex Runtime, approvals, execution policy,
network proxy, App Server, or agent behavior. The reference informs
Rejentt’s security and capability baseline, not identical architecture,
defaults, or every observable behavior. Acceptance requires independent
exact-head native verification of the supported Rejentt sandbox contract.
Targeted matched-host comparisons are appropriate to resolve material
uncertainty, but repeated blanket 1:1 comparison is not a gate.

| Capability | Pinned Codex reference | Rejentt implementation | Historical evidence / required verification |
| --- | --- | --- | --- |
| Linux backend selection | System Bubblewrap and supported bundled helper selection | System-first and standalone bundled Bubblewrap selection in `rejentt-sandbox` | Three strict local worktree fixtures passed through the trusted system Bubblewrap 0.9.0 on `core-01`; the pinned bundled helper was denied user-namespace setup by this host; exact-head CI pending |
| Linux filesystem | Read-only and workspace-write profiles with protected paths | Native Bubblewrap rules and workspace identity checks | Strict local worktree filesystem/workspace fixture passed on `core-01`; exact-head native CI pending; historical [Linux native job](https://github.com/rejenttai/rejentt/actions/runs/51969301525/job/160680499404) passed at `5fc178f6` |
| Linux network | Restricted and explicitly enabled sandbox profiles | Native namespace policy selected by the host Runtime | Strict local worktree restricted-network fixture passed on `core-01`; broader IPv4/IPv6 comparisons remain historical evidence and exact-head CI is pending |
| Rejentt fixed Linux managed CONNECT | First-party capability, not the Codex proxy | Exact host-and-port one-shot approval, confined broker and read-only payload; independent of general exec networking | Provisioned Linux strict routing and live cancellation fixtures required; ordinary native or broker unit passes do not establish this evidence |
| macOS backend and boundaries | Seatbelt policy source | Native Seatbelt policy in the existing sandbox crate | Exact-head filesystem, network, process, and path-mutation evidence pending |
| Windows backend selection | Supported MXC and restricted-token paths with fail-closed explicit selection | Native MXC and restricted-token adapters | Exact-head native Windows evidence pending; historical [Windows 11 native job](https://github.com/rejenttai/rejentt/actions/runs/51964087543/job/160663918126) passed at `25660652`; the later [Win11 job](https://github.com/rejenttai/rejentt/actions/runs/51969301525/job/160680499364) at `5fc178f6` passed the native fixture and owned cleanup, but failed host-state equality; final-head evidence pending |
| Process lifetime and cleanup | Platform-native child/process containment | Existing Rejentt process owner plus sandbox backend supervision | Strict local Linux yield/resume fixture passed and confirmed cleanup; full platform cancellation, descendant, crash, and recovery evidence pending |
| Failure behavior | Setup and backend failure do not silently become unrestricted execution | Sandbox launch errors remain typed and fail closed | Must pass exact-head failure and regression checks |
| Distribution | Codex reference includes its own runtime/package components | Rejentt package includes only Rejentt binaries, required sandbox helpers, source, and notices | Standalone packaging and dependency/license audit pending final cleanup |

Rejentt intentionally preserves its own host authorization and Runtime
architecture. The table preserves earlier observations and requirements, not
live PR status. A result marked pending is not verified acceptance evidence.
See the [migration record](native-sandbox-migration.md) for the dated evidence
and qualification checklist and the [delivery record](https://github.com/rejenttai/rejentt/pull/1023)
for the latest exact-head evidence and checks. The no-argument App Server initialization probe does not expose task execution. The separately launched [local owner session](app-server-foundation.md) uses shared Runtime admission; this historical sandbox parity matrix does not qualify the newer transport.

# Windows sandbox source provenance

This source snapshot comes from OpenAI Codex commit
[`68d847b07bcc38a7ca8cbf623f74bb0abefcf962`](https://github.com/openai/codex/tree/68d847b07bcc38a7ca8cbf623f74bb0abefcf962):

- `rejentt-windows-sandbox/` adapted from `codex-rs/windows-sandbox-rs/`
- `rejentt-windows-mxc-sandbox/` adapted from `codex-rs/mxc-sandbox/`
- `rejentt-absolute-path/`, `rejentt-model-facing-id/`, `rejentt-path-uri/`,
  `rejentt-pty/`, and `rejentt-sandbox-permissions/` adapted from the
  corresponding Codex utility crates
- `LICENSE` from the Codex repository root

The upstream code is Apache-2.0. The source and notices are retained as the
basis for the independently maintained Rejentt adaptation in this repository.
The MXC SDK dependency is pinned separately in the MXC adapter manifest to
Microsoft/MXC revision `d666552e8d88074f337ac522973341221f5f15cb` and is
licensed under MIT; its license is retained at
`rejentt-windows-mxc-sandbox/LICENSE-MIT` and included with Windows bundles.
This subtree does not include the Codex CLI or provider runtime. Rejentt packages
the required sandbox helpers with its own distribution and requests Windows
setup elevation explicitly.

Current source adaptations remove Codex telemetry initialization and emission,
replace the Codex protocol types used by this crate with local sandbox contracts,
and remove direct dependencies on Codex process and CLI crates. The PTY and
permission utilities are locally named packages adapted from the pinned source.
The Rejentt PTY adaptation additionally disarms the exact owned terminator only
after the leader exit and host-confirmed complete cleanup, avoiding a retired
process-group signal when buffered results are later collected and dropped.
Process-driver stdout and stderr use bounded single-consumer queues for the
host-attached pipe, restricted-token and elevated runner backends. Producers
apply backpressure until the Runtime collectors drain output; only the
existing capture budget omits bytes in successful session results.
The synchronous pipe and Unix PTY attachment adapters schedule transport work
on the existing process-owned multi-thread Tokio runtime even when invoked
from a different Tokio runtime. A synchronous wait on a caller's current-thread
runtime otherwise prevents its output and exit driver from progressing.
Asynchronous attachment still uses its caller-owned runtime. This avoids
false unknown cleanup on a real retained process without waiving any native
cleanup proof.
Product helper names, provisioning names, Windows account/group/service names,
registry keys, named pipes, and stable WFP GUIDs use a separate Rejentt identity
namespace. Workspace-write profiles also protect `.rejentt` while retaining the
upstream `.codex` carveout. Runtime ACL refresh is limited to Rejentt runtime
locations. ACL parsing, provisioning metadata comparison, and the token test
helper use a checked ACL/ACE view that validates the returned ACE extent and
embedded SID before typed reads or SID comparisons; malformed entries fail
closed instead of being dereferenced unchecked.
The dedicated managed-proxy qualification account uses an explicit provisioning
scope and marker, with transactional account-scoped WFP filters for canonical
IPv4/TCP destinations, approved port complement, listen and new inbound flows.
This is narrower than the pinned source's port-only loopback complement after
native disposable-runner tests demonstrated alternate-address and inbound effects.
Ordinary inherited proxy settings remain unchanged; the strict qualification
scope is not a production managed grant. Native effect and host cleanup evidence
remain required.
The offline local account name is shortened to fit the 20-character limit
enforced by Windows local-user provisioning APIs.
Sandbox teardown retains the upstream process and logon checks but extends the
LSA logon drain deadline from five to thirty seconds. Recent disposable-runner
evidence found interactive sandbox logon sessions remaining after five seconds;
cleanup keeps accounts disabled and protections installed during that wait. If
the deadline expires, preparation fails before protection removal and attempts
to restore the original account flags. The 30-second deadline did not eliminate
the teardown failures on disposable runners. See the parity matrix for run
results.
The capture adapter treats a cancellation monitor failure after the runner's
startup acknowledgement as an unknown outcome of an already started
command. It requests explicit process tree cleanup and waits for runner
shutdown. The capture side closes both pipe endpoints before draining the
runner so the endpoints cannot retain client state across teardown.
After a spawn request may have been delivered, a lost acknowledgement is
an unknown launch outcome. Only an authenticated rejection before payload
launch can enter the credential refresh and retry path.
The kernel null-device ACL path is corrected to the Windows device namespace
syntax so its capability grant and authenticated cleanup can open the same
object.
Workspace paths resolved from native handles remove the extended-length prefix
for drive and UNC paths after identity validation, because `cmd.exe` rejects
that form as a working directory.
The elevated capture adapter records sandbox startup from the returned runner
transport because `spawn_runner_transport` already consumes the runner's
`SpawnReady` handshake; awaiting a duplicate acknowledgement would incorrectly
classify a launched and confined payload as a setup failure. The adapted
one-shot runner transport retains its process handle through payload completion,
waits for the runner to exit after its exit frame, and terminates it with a
bounded wait if it remains alive. The result combines payload-tree and runner
shutdown evidence before reporting cleanup as confirmed.

Local package dependencies are version-pinned. Tokio is advanced to 1.53.3 to
include the upstream `AsyncFd` I/O-safety fix; Windows sandbox timestamp
formatting uses `time` 0.3.55 instead of the unmaintained pinned `chrono` crate.
The license audit allows BSD-2-Clause and MPL-2.0 only for the exact transitive
utility packages required by this source snapshot, without changing the general
license allowlist.
The adapted PTY package also attaches output streams to a private terminal
for Rejentt's existing Unix process supervisor. The Windows capture path
passes the requested terminal flag to the source runner's ConPTY branch.

The adapted Windows MXC package is wired into Rejentt's shared `exec_command`
process boundary. The product authorization gate encloses the in-process SDK
launch; the package maps native pipe and PTY lifecycle into the shared process
session manager. The Windows package and its pinned MIT SDK dependency are
linked into Rejentt's own binaries, not exposed as a permission-bearing helper.
Native MXC enforcement still requires exact-head disposable Windows CI evidence.
The Windows portable ZIP smoke test includes Rejentt's command runner and
provenance and license notices.

The native MXC boundary fixture is configured to run only on a disposable
Windows CI runner. It exercises filesystem and network effects, pipe and PTY
sessions, output limits, timeout, cancellation, descendant termination, and
controller crash recovery. The test requires exactly one executed pass and
confirms cleanup through the ProcessContainer process result and removal of its
isolated fixture directory. The workflow compares local account identities and
flags, the runner temporary-directory ACL, Windows Firewall profiles and rules,
and a WFP state snapshot before and after the probe; drift fails the job. The
adapter does not provision Rejentt accounts or install persistent firewall/WFP
rules. Compilation and package smoke checks do not establish native
confinement; the exact-head CI result must still supply the native evidence and
any remaining parity gaps.

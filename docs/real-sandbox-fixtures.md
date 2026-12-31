# Gated real-sandbox host fixtures

> Ordinary CI does **not** claim host-level confinement. These fixtures are local host evidence
> only, and they are opt-in twice over. This document states exactly what they verify and what
> remains unproven by required GitHub Verify.

## Why they are separated

Required CI (`cargo test --all-targets --locked`) runs on a generic runner with no
`/usr/bin/bwrap`, no delegated cgroup v2 subtree and no user systemd manager. A green CI run
therefore proves the request/authorization/dispatch contracts and typed failures, never that a
child process was actually namespace-isolated. Mixing both kinds of evidence in one suite is what
lets a green check be misread as confinement.

Ordinary sandboxed execution has no resource-specific cgroup or systemd prerequisite. The exact
native resource qualification remains responsible for proving explicit hard-resource enforcement
on a provisioned systemd 254+ host. A run that explicitly requests native comparison or performance
measurements fails if that backend is unavailable, rather than passing without those results.

PR 11 puts the real-sandbox evidence in `src/tools/process/host_fixtures/`, one fixture per
boundary, behind a second gate on top of `#[ignore]`.

The general macOS Seatbelt `exec_command` fixture is separate from the Linux-only
Bubblewrap/Cargo fixture requirements below. It runs on native macOS with
`REJENTT_REAL_SANDBOX=1` and checks payload start, allowed and denied filesystem
effects, sibling temporary-file denial, parent-environment exclusion, network
policy and process cleanup.

## The two gates

1. `#[ignore]` — ordinary `cargo test` never runs them.
2. `REJENTT_REAL_SANDBOX=1` — the fixture returns early and prints one `SKIP` line unless the
   operator sets exactly `1`. Presence of the variable is not enough.

Setting the gate is a claim about the host, so the gate then probes every prerequisite and
**fails** when one is missing rather than skipping:

| Prerequisite | Probe |
| --- | --- |
| Linux | `cfg!(target_os = "linux")` |
| Not root | `geteuid() != 0` |
| Bubblewrap | `/usr/bin/bwrap` exists |
| Unified cgroup v2 | `/sys/fs/cgroup/cgroup.controllers` is readable |
| User systemd manager | `/run/user/<uid>/systemd/private` exists |

The existence check does not validate Bubblewrap's version or option support. The fixed command
requires Bubblewrap 0.10.0 or a compatible build that accepts all options it uses, including
`--ro-bind-fd`. The product readiness probe runs the exact command before starting Cargo and fails
setup if the installed build rejects an option; ordinary CI does not establish host compatibility.

`REJENTT_TEST_TOOLCHAIN` and `REJENTT_TEST_REGISTRY` must also point at preprovisioned
directories; `OfflineCargoPolicy::new` validates that `bin/cargo` and `bin/rustc` are real ELF
executables. The toolchain must also supply any native compiler/linker needed by a fixture
workspace (for example, `cc`) under its `bin/` directory, or that executable must be available
in `/usr/bin` or `/bin`, which are the only system directories in the sandbox's fixed `PATH`.
Host-only `PATH` entries are not forwarded into the sandbox, and the gate does not probe linker
availability. These variables configure the test harness only. They are never product request
fields and are never forwarded into the sandbox.

The isolated-loopback profile launches stock `/usr/bin/bwrap --unshare-net` directly,
with no-new-privileges set before exec. Bubblewrap configures loopback in its new network
namespace. The inner runner then verifies a different namespace from the supervisor's
captured device/inode identity, only `lo` up with `127.0.0.1` and `::1`, no usable default
routes, a non-root identity, NNP, active seccomp filtering, and empty effective/permitted/inheritable capabilities.
Verification is read-only and completes before Landlock status, acknowledgement, or payload.
Linux's unreachable IPv6 `::/0` null route with `RTF_REJECT` is allowed.

The fixture checks the network namespace that the stock Bubblewrap launch creates;
it requires only loopback and no usable default route before the runner acknowledges
the setup or starts the payload. Host policy must permit the stock rootless Bubblewrap
operation and IPv6 loopback; preserve host protections when diagnosing failures.

## Running them

Build both Product binaries first so the fixed sibling runner is available beside the main
application binary:

```bash
cargo build --bins --locked
```

Runner discovery first opens the immediate sibling using `O_NOFOLLOW` and validates an
executable ELF file. Only a missing sibling permits fallback: Cargo's `deps/` layout uses
its parent profile directory; Cargo 1.100's exact
`<profile>/build/rejentt/<16 lowercase hex>/out/rejentt-<same hash>` layout uses
`<profile>/rejentt-sandbox-runner`. A present invalid sibling is terminal. No environment,
`PATH`, directory enumeration or general ancestor search supplies the runner. A separately
configured Cargo build directory is unsupported and fails closed; use the default build
directory for these fixtures. Building the binaries first is still required.


```bash
REJENTT_REAL_SANDBOX=1 \
REJENTT_TEST_TOOLCHAIN=/opt/rust-toolchain \
REJENTT_TEST_REGISTRY=/opt/cargo-registry \
cargo test --locked --offline --lib real_ -- --ignored --nocapture --test-threads=1
```

`--test-threads=1` is required: the supervisor holds one exclusive host lease, so concurrent
invocations would contend for the same host resource.

## What each fixture proves

| Fixture | Boundary |
| --- | --- |
| `real_sandbox_host_reports_supported_prerequisites` | The host really provides all five required host primitives (printed per run); Landlock support is optional and is reported per run. |
| `real_sandbox_isolation_blocks_host_paths_and_namespaces` | A workspace symlink to an outside canary is unreadable and unwritable; `/home` and `/run/user` are absent; cwd is `/workspace`; `NSpid` has a single entry; host-side create-new canaries confirm all three mount sources are writable before launch; `/proc/self/fd` is inspected and writes through mount source descriptors 200–202 are denied. |
| `real_sandbox_environment_and_network_carry_no_host_secrets` | Parent-provided `GITHUB_TOKEN` and a per-run secret canary are absent inside; a live host loopback listener is unreachable inside and still reachable outside. |
| `real_sandbox_cleanup_releases_state_for_the_next_run` | Cleanup is confirmed, no recovery hold is raised, and an immediately following run is not degraded. |
| `real_sandbox_captured_workspace_path_swap_uses_pinned_root_or_fails_closed` | Replaces the captured workspace pathname with a symlink to a distinct canary root before launch; execution uses the captured directory or fails before tests, and the outside canary remains unchanged. |
| `real_sandbox_caller_crash_retains_and_recovers_execution_lease` | Kills the Product test caller after its selected payload starts; observes that the selected payload exits while the transient systemd service remains active and its cgroup remains populated; verifies the durable receipt and service/cgroup identity; a new call reports unknown with cleanup unconfirmed and a recovery hold without stopping that service; then a fresh call succeeds after the fixture-owned service is stopped and its cgroup is empty. |
| `real_git_status_uses_the_fixed_profile_and_ignores_hostile_repository_configuration` | Runs benign status and the repository fsmonitor case through TaskSession's exact one-shot grant and shared `exec_command` spawn gate with a task policy that otherwise allows workspace writes and network. Requires actual successful status output, reported read-only/network, Landlock, seccomp and CPU/memory/process controls, no fsmonitor marker, and confirmed cleanup. The Git action itself has no network request; actual egress denial is exercised by the generic native exec fixture. Linux only; native evidence is host and revision specific. |
| `real_git_status_required_clean_filter_fails_closed_and_confirms_cleanup` | After an ordinary Git positive control establishes that required clean conversion is invoked, runs the fixed native status operation and requires a real nonzero exit, no conversion marker or partial status output, unchanged tracked content and index, applied read-only/network, Landlock, seccomp and resource controls, and confirmed cleanup. Unavailable setup does not qualify. The positive control alone establishes the conversion premise, not native confinement. |
| `real_sandboxed_exec_enforces_filesystem_modes_and_workspace_metadata` | Runs actual generic `exec_command` payloads and requires an attempted write to fail under read-only mode, a write to succeed under workspace-write mode, protected metadata and external hardlink canaries to remain unchanged, and cleanup to be confirmed. |
| `real_sandboxed_exec_enforces_restricted_network` | Runs an actual socket payload and requires socket creation to fail under restricted network policy, with cleanup confirmed. |
| `real_offline_cargo_behavior_is_preserved_through_the_harness` | The registered profile still runs through `WorkspacePlan` and Harness with a literal filter: the selected test executes, the unrelated test is filtered. |
| `real_sandbox_syscall_filter_covers_cargo_payload_and_descendant` | After checking the host does not already return `EPERM` for the probes, Cargo and an exec'd test descendant can call `getpid` and use `AF_UNIX`; `io_uring_enter` and `AF_VSOCK` socket calls return `EPERM`; x86_64 also checks tagged x32 and reserved syscall handling. Cargo succeeds and the supervisor confirms cleanup. |
| `real_sandbox_landlock_limits_writes_and_reaches_descendants` | Requires a supported Landlock ABI. Confirms the writable Bubblewrap `/tmp` tmpfs is Landlock-restricted, profile scratch directories remain writable, an unlisted `/tmp` path is denied, descendants inherit the denial, subprocesses can redirect output to the private `/dev/null`, and result evidence reports `applied`. |
| `real_sandbox_limits_and_cancellation_stay_bounded` | Zero matches, nonzero exit, wall timeout, output ceiling, CPU/memory/process ceilings and cancellation all return their typed outcome with confirmed cleanup. |
| `real_linux_generic_exec_uses_host_resources_without_automatic_quotas` | Measures peak RSS while touching 1056 MiB in an ordinary sandboxed command, compares median direct/sandboxed invocation latency, then keeps five independently owned process sessions live together; workloads complete without applied hard resource controls. |
| `real_offline_read_only_exec_preserves_nested_cwd_and_confinement` | Exercises the exact permission prompt, one-shot grant and Harness dispatch. Direct Cargo requests launch with cwd `crates/member` and `.` (workspace root), covering both the nested-cwd FD 207 mount and the root route; the payload verifies workspace visibility, workspace-relative parents, FD hygiene, no-new-privileges, empty effective capabilities, PID namespace state, hidden host paths, offline network, read-only workspace, and seccomp denial in an exec descendant. |
| `real_offline_read_only_exec_limits_cancellation_and_cleanup` | Runs a permitted direct Cargo argv that exceeds the output ceiling, then authorizes one exact request and cancels its held policy during execution; checks the typed outcomes, confirmed cleanup and no recovery hold. |
| `real_bounded_workspace_writes_are_disposable_and_setup_fails_closed` | Exercises the distinct exact one-shot approval and Harness dispatch. A Cargo test reads the copied source, proves the lower source mount is unreadable, writes and reads a private copy file, and confirms an out-of-scope `/tmp` write is denied. The host workspace stays unchanged, applied evidence includes the snapshot and Landlock controls, and an over-quota snapshot fails before payload execution with confirmed cleanup and no recovery hold. |
| `real_managed_connect_routes_one_public_destination_and_blocks_bypass` | Requires working host IPv4 and IPv6 routes to `example.com:443`. Uses the exact one-shot destination grant, confirms a distinct network namespace, verifies one HTTP CONNECT reaches the public endpoint, rejects a different hostname and port, clears proxy variables, and checks direct IPv4/IPv6 TCP plus DNS/UDP bypass attempts fail. Separately checks applied payload Landlock, broker seccomp, broker no-filesystem-access Landlock, proxy setup evidence and confirmed cgroup cleanup after Cargo and its test descendant exit. It sends no TLS or application request bytes and establishes evidence only for the tested host and kernel. |
| `real_isolated_loopback_is_namespace_local_and_has_no_external_route` | Uses the exact isolated-loopback one-shot grant and direct Cargo argv. Compares observed payload UID/GID against an offline-profile run and the invoking non-root host user. An exec descendant repeats confinement assertions. Namespace-creation probes fork single-thread children so libtest threading cannot produce a misleading `EINVAL`; user-namespace denial accepts `EPERM` or the `ENOSPC` from Bubblewrap's namespace-local limit. The payload proves its network namespace differs from the host; IPv4/IPv6 TCP and UDP work on namespace-local loopback; IPv4/IPv6 host TCP and UDP canaries are unreachable inside but reachable before and after outside; a workspace pathname Unix socket is reachable on the host but denied in the payload; datagram and raw AF_UNIX socket pairs are denied, and a host pathname datagram canary that is reachable by `sendto` and by a redirected pair end receives nothing from the payload, including through an allowed seqpacket pair; no AF_UNIX socket descriptor reaches the payload; only `lo` is present; usable IPv4/IPv6 default routes are absent; NNP is set; CapEff, CapPrm and CapInh are zero; and further user, network, mount, PID, IPC, UTS or cgroup namespace creation plus joining the current network namespace are denied. This is evidence for only the host and kernel where it runs. |
| `real_macos_sandboxed_exec_enforces_filesystem_and_network_modes` | Native macOS Seatbelt boundary. Requires `REJENTT_REAL_SANDBOX=1` and a parent-only `REJENTT_TEST_PARENT_SENTINEL`. Proves the payload starts; read-only writes and sibling temporary-file reads are denied; workspace writes are allowed while protected metadata and external aliases stay protected; the parent sentinel is absent inside; restricted networking denies external access while enabled mode permits the fixture's loopback connection; and cleanup is confirmed. |

For fixed Git status qualification on provisioned Linux, build the sibling runner
as described above. Run each strict test separately so the wrapper verifies that
exactly one native test actually executed and passed:

```bash
REJENTT_REAL_SANDBOX=1 bash scripts/verify-native-test.sh \
  cargo test --locked --offline --lib \
  tools::process::tests::real_git_status_uses_the_fixed_profile_and_ignores_hostile_repository_configuration \
  -- --ignored --exact --nocapture --test-threads=1

REJENTT_REAL_SANDBOX=1 bash scripts/verify-native-test.sh \
  cargo test --locked --offline --lib \
  tools::process::tests::real_git_status_required_clean_filter_fails_closed_and_confirms_cleanup \
  -- --ignored --exact --nocapture --test-threads=1
```

The second fixture's expected *process* result is nonzero, while the fixture's
assertions must pass. Neither the ordinary Git positive control nor the
host-independent fail-closed regression substitutes for these native runs.

Run the ordinary resource-unrestricted qualification separately on a provisioned Linux host:

```bash
REJENTT_REAL_SANDBOX=1 bash scripts/verify-native-test.sh \
  cargo test --locked --offline --lib \
  tools::process::host::linux_resource_tests::real_linux_generic_exec_uses_host_resources_without_automatic_quotas \
  -- --ignored --exact --nocapture --test-threads=1
```

Run the macOS fixture alone on native macOS:

```bash
REJENTT_REAL_SANDBOX=1 \
REJENTT_TEST_PARENT_SENTINEL=must-not-reach-sandbox-payload \
cargo test --locked --lib \
  tools::process::host::tests::real_macos_sandboxed_exec_enforces_filesystem_and_network_modes \
  -- --ignored --exact --show-output --test-threads=1
```

The current exact-head native macOS result is recorded in [the migration verification record](native-sandbox-migration.md#verification-recorded). A generic macOS build or a normal test run that leaves this ignored fixture untouched is not native sandbox evidence.


The C3 fixtures require the same host prerequisites and pinned toolchain/registry above, with the
locked `libc` 0.2.191 crate available in the offline registry. The confinement fixture also needs
a reachable host loopback canary and a host ptrace baseline that does not already return `EPERM`;
otherwise it cannot attribute the denial to the sandbox policy. Run only these fixtures with:

```bash
REJENTT_REAL_SANDBOX=1 \
REJENTT_TEST_TOOLCHAIN=/opt/rust-toolchain \
REJENTT_TEST_REGISTRY=/opt/cargo-registry \
cargo test --locked --lib real_offline_read_only_exec -- --ignored --nocapture --test-threads=1
```

The isolated-loopback fixture additionally requires rootless user+network namespace creation,
IPv4 and IPv6 loopback support, and reachable host TCP/UDP loopback sockets for its canaries. It
fails after opt-in if any required setup or behavior is unavailable; ordinary CI does not run it.
Run it alone with:

```bash
REJENTT_REAL_SANDBOX=1 \
REJENTT_TEST_TOOLCHAIN=/opt/rust-toolchain \
REJENTT_TEST_REGISTRY=/opt/cargo-registry \
cargo test --locked --offline --lib real_isolated_loopback -- --ignored --nocapture --test-threads=1
```

The managed-CONNECT fixture also requires public IPv4 and IPv6 connectivity from the host to
`example.com:443` so it can establish a working baseline before checking the isolated payload.
The test only opens and closes an HTTP CONNECT tunnel; it sends no TLS handshake or application
request bytes. Host firewall or DNS policy that prevents this baseline makes the fixture
inconclusive rather than evidence that the sandbox blocked the route. A second fixture waits for
a real successful tunnel before cancelling through the output observer
and requiring confirmed cleanup. Both fixtures fail if explicitly run without the opt-in.
Build the sibling runner first as described above, then run both tests serially:

```bash
REJENTT_REAL_SANDBOX=1 \
REJENTT_TEST_TOOLCHAIN=/opt/rust-toolchain \
REJENTT_TEST_REGISTRY=/opt/cargo-registry \
cargo test --offline --locked --lib real_managed_connect -- --ignored --nocapture --test-threads=1
```

The optional manual Verify input `qualify_managed_connect` runs both strict tests at the
selected commit with Rust 1.94.1. It does not provision host security controls. Hosts without
compatible `/usr/bin/bwrap`, delegated cgroup v2, a user systemd manager, supported Landlock,
or the required network connectivity cannot qualify. A successful general native Bubblewrap
job (including with the bundled helper) is separate evidence: the original fixed-profile
authorization checks the system helper path. Do not claim bundled fixed-profile support.

These results describe the one provisioned host, kernel and Bubblewrap build where they ran.
Ordinary CI checks the typed request, authorization, generated command and failure handling; it
does not run payload-controlled code or prove host namespace, seccomp, descriptor or filesystem
enforcement. No C4 umbrella completion is claimed by these C3 fixtures.

The caller-crash fixture requires an isolated run with no pre-existing cleanup receipt and no
concurrent Rejentt sandbox execution. The retained cleanup state is the durable receipt plus the
active transient systemd unit and cgroup; that state lets a later caller detect uncertain cleanup
after the original caller dies. The fixture validates the receipt's UUID, systemd unit and cgroup
against systemd before stopping only that fixture-owned unit. It leaves the receipt for Product's
normal recovery path to reconcile.

Nothing in this module grants authority, adds a profile, changes the CLI, or weakens the fixed
policy. A failing fixture is a host or product regression, never something to skip.

## What is still unproven

Ordinary CI cannot establish: Bubblewrap flag semantics, in-payload namespace behaviour,
`pre_exec` cgroup attachment, seccomp descriptor propagation and kernel enforcement, Landlock
write enforcement, ambient descriptor hygiene beyond the explicit mount-source probes, or
delegated-subtree checks. The caller-crash fixture covers payload termination and receipt-based
recovery holds for its tested caller/service path on the host where it ran; other crash points
and host configurations remain unproven. The
Landlock fixture specifically requires a supported ABI; its absence does not make the optional
control report `applied`. macOS and Windows behaviour is unknown; Linux architectures outside the
fixed profile fail before workspace code can launch.

The fixed syscall filter is defense in depth alongside the private namespaces, read-only mounts,
offline or isolated network namespace and cgroup limits. It denies a small immutable set of sensitive calls
and the vsock domain; the isolated-loopback and managed-CONNECT payload variants deny new pathname-capable
`socket(AF_UNIX, ...)` sockets while allowing only stream and seqpacket `socketpair(AF_UNIX, ...)`
communication. The managed broker receives its control socket before a separate filter is installed
and cannot create new Unix sockets. These filters do not replace filesystem confinement or make
arbitrary syscalls safe.
Ordinary CI evaluates the generated BPF policy and Bubblewrap command construction, but cannot establish
that the host Bubblewrap version accepts the descriptor or that the kernel enforces the filter.

### Draft-only disposable workspace profile

The disposable profile is not enabled for ordinary Product calls. On a compatible Linux host,
the fixture-only feature plus both exact environment opt-ins stage the same typed approval,
TaskSession gate, Bubblewrap command, trusted runner and cgroup supervisor for the behavioral
test. The host also needs a working Landlock ABI supported by the runner (currently 3 through 12)
and Bubblewrap support for pinned FD binds and sized tmpfs mounts. It must permit rootless user
and network namespaces and Bubblewrap's loopback setup; the generic prerequisite probe does not
check those capabilities. The kernel must report mount identity for pinned descriptors; the copy
rejects entries outside the captured lower mount. The generated payload links through
`/usr/bin/gcc` because the sandbox omits host `/etc/alternatives`; provision GCC at that path.
No deployment is implied by building the test fixture.

```bash
git rev-parse HEAD
cargo build --bins --locked
# Populate the local registry and compile the gated harness before offline execution.
cargo test --locked --no-run --lib --features bounded-workspace-host-fixture
REJENTT_REAL_SANDBOX=1 \
REJENTT_REAL_BOUNDED_WORKSPACE=1 \
REJENTT_TEST_TOOLCHAIN=/opt/rust-toolchain \
REJENTT_TEST_REGISTRY=/opt/cargo-registry \
cargo test --locked --offline --lib --features bounded-workspace-host-fixture \
  real_bounded_workspace -- --ignored --nocapture --test-threads=1
```

Record the printed commit SHA with the host run and confirm the log checks out that same SHA
before using the fixture result as evidence for a revision.

The fixture checks nested cwd, temporary writes and next-run freshness, unchanged source files,
denied reads/listing at the lower mount, scratch-only writes outside the snapshot, memory and
swap controls, clean teardown, and denial before payload on copy quota or cwd validation errors.
A `SKIP`, a failed host prerequisite, or ordinary CI is not evidence that these controls work on a
real host.

### Draft-only detached staging export

The strict detached-stage export fixture uses the same bounded-copy backend
and explicit host spawn gate. It exercises a fixture-only artifact consumer,
not a Runtime or model-facing promotion operation. Before the existing runner
ACK, the trusted runner transfers one pinned private tmpfs directory descriptor
on a distinct one-shot workspace channel and closes that channel; the host
captures a bounded content baseline while the payload is still blocked.
After a successful payload and confirmed outer cgroup cleanup, the host may
compare the retained stage to that baseline. It discards the artifact on a
cancelled/failed run, unconfirmed cleanup, or unsupported change anywhere in
the stage. This adds no default profile or user-selectable permission.

The fixture requires the same compatible host as disposable workspace tests
above, including a separately captured root, supported Landlock, sized tmpfs
mounts and GCC. Run in the already prepared, non-root delegated user scope:

```bash
cargo build --locked --offline --bin rejentt-sandbox-runner
REJENTT_REAL_SANDBOX=1 \
REJENTT_REAL_BOUNDED_WORKSPACE=1 \
REJENTT_TEST_TOOLCHAIN=/opt/rust-toolchain \
REJENTT_TEST_REGISTRY=/opt/cargo-registry \
bash scripts/verify-native-test.sh cargo test --locked --offline --lib \
  --features bounded-workspace-host-fixture \
  tools::process::host_fixtures::bounded_workspace::real_bounded_workspace_exports_only_after_confirmed_cleanup \
  -- --ignored --exact --nocapture --test-threads=1
```

The test requires actual payload output, no inherited workspace handoff
descriptor, applied bounded-copy/Landlock/cleanup controls, and original host
files unchanged. It verifies an allowed text edit plus new text file, denial
of the entire artifact when a changed symlink is present, and cancellation
after the payload has changed its private staging tree. Every run must confirm
cleanup without a recovery hold. Missing opt-ins or prerequisites are failure,
not a native pass. Record the exact source commit and tree and actual result.

Export supports at most 256 changed paths, 1 MiB per text file and 16 MiB
of exported text. New contents and both versions of a replaced file must be
valid UTF-8 without NUL bytes. Ordinary stage scanning retains the existing
copy limits.
New directories and ordinary new text files are candidates for the existing
host-owned safe creation and umask policy, never a request to copy stage mode
bits. Deletion, rename, changed links, protected metadata, unsupported
mode changes and binary updates fail closed. A candidate is not an approval,
a host write, a durable journal, a transactional commit or rollback proof.
Rejentt does not currently enable this export fixture through normal Runtime
execution. macOS/Windows export is not implemented.

### Draft-only source-bound text promotion and explicit rollback

The detached staging artifact now retains a bounded snapshot of the original
source descriptor, including per-entry object/mount identity, content
digest, permissions, link counts and timestamps. The initial stage must
match the captured source contents and the existing copy normalization
before runner ACK. The original source is rechecked after confirmed cleanup
before an artifact can be returned. The strict native fixture above also
changes the original file from the trusted host while the payload runs and
requires the artifact to be discarded while preserving that concurrent edit.
A successful export remains a candidate, not permission to apply it.

The separate fixture-only host promotion path uses the shared TaskSession
workspace identity and managed revision fence. The explicit trusted host
selects an exact, owned non-clone permit for the staged artifact or an exact
rollback journal. It checks the original task/turn/session, current writable
permission generation, cancellation/cleanup state, expiry, and workspace
revision at the effect boundary. A live process lease on the same captured
workspace forbids mutation. The model Tools registry and the normal Runtime
do not expose this fixture path.

The bounded Linux host effect supports **existing regular UTF-8 file
replacements and new regular UTF-8 files or directories**. It rejects
the whole candidate before applying if any entry is a deletion, rename,
protected path, unsupported mode,
hardlink, nontext file, extended attribute/ACL, or unsupported owner/group.
An explicitly selected private recovery directory must be disjoint from the
workspace, owned by the invoking user with mode 0700, and suitable for an
atomic descriptor-relative same-filesystem exchange. There is no ordinary
rename fallback. A versioned bounded journal records the exact root/parent
mount identities, original and staged fingerprints and the operation state
before each exchange or no-replace move. Durability failures or ambiguous physical states
yield a recovery hold. The fixture writes its journal using the existing
descriptor-relative atomic replacement and fsync primitives; production
still needs to bind that journal to the existing host durable admission
and release contract.

The original inode is retained in the private recovery directory. Explicit
rollback is a separate trusted operation and rechecks every target and
backup before exchanging back. A crash-like interruption after the exchange
but before its receipt is reconciled from actual identities and fingerprints,
not blindly replayed. Retained original/replacement artifacts are never
automatically deleted by the fixture. An arbitrary non-cooperating host
writer cannot be excluded by the in-process fence; if such a writer changes
the displaced inode in the final exchange interval, the fixture preserves
the changed bytes privately and reports recovery hold, without attempting
an unsafe automatic rollback. This is not all-or-nothing multi-file
atomicity or a guarantee that direct host readers cannot observe partial
promotion.

A version-2 fixture journal supports additions with the same retained
recovery and authorization path. Its parent binding references either an
exact captured directory or an earlier staged directory identity. New
regular files and directories are first created privately with normal host
umask, fsynced, recorded, and moved using Linux `RENAME_NOREPLACE`. An
unexpected destination cannot be overwritten. Unsupported inherited ACLs
or special permission modes are rejected. Explicit reverse-order rollback
only moves an exact added object into an absent private destination; a
created directory must be empty after rolling back its planned children.
If a concurrent direct writer adds a child in the final move interval,
the child stays intact in the retained directory and the operation reports
recovery hold. No recursive deletion or automatic retry is permitted. A
partial rollback may be observable; full multi-file atomicity is not
claimed.

Run the host effect and existing TaskSession authorization regressions on
Linux, with the fixture feature explicitly selected:

```bash
cargo test --locked --lib --features bounded-workspace-host-fixture \
  tools::workspace_safety::promotion -- --nocapture --test-threads=1
```

These tests exercise real files and a retained child, durable intent
interruption, exchange and rollback, stale owner/generation/revision,
unsupported permissions/modes, protected metadata, journal/recovery
directory substitution, and a direct write through an already-open
original descriptor at the final exchange interval. Additional tests
cover nested addition/rollback, no-clobber races, concurrent user children,
created-parent replacement and interruption before an applied receipt.
They do not substitute for the strict native detached-stage fixture.
Deletions/renames, other platforms, production journal ownership and
reconciliation, explicit release/finalization and general-purpose
transactional Runtime activation remain pending.

## Generic optional TCP scope qualification (Linux)

Use the exact candidate revision, Rust 1.94.1 and build the sibling runner:
`cargo build --locked --bin rejentt-sandbox-runner`. The same non-root
Bubblewrap, IPv4/IPv6 loopback and native namespace requirements apply.
Scoped CONNECT additionally needs a delegated cgroup v2 user systemd manager
with systemd 254+ `DelegateSubgroup` support for mandatory broker/descendant
containment and confirmed cleanup, plus an enabled Landlock ABI supported by
the runner (currently ABI 3 through 12) for the broker's no-filesystem-access
policy; this lifecycle cgroup does not require the
optional CPU, memory, or pids controllers for network-only fixtures. The
separate insufficient-process-budget fixture requires the delegated pids
controller and is `NOT_RUN`, not passed, when that controller is unavailable.
The public-route fixture requires host DNS, but not public TCP egress: a
permitted route may return 502 when its upstream is unreachable; 403 means the
policy denied it and fails qualification. Native tests use isolated
controlled local echo services; no private user data. Never change host
security policy to make them pass.

Run each separately with `REJENTT_REAL_SANDBOX=1 cargo test --locked --lib EXACT_NAME -- --ignored --exact --nocapture --test-threads=1` in the authorized
delegated user scope when required:

- `tools::process::host::linux_resource_tests::network_tests::real_linux_generic_isolated_loopback_distinguishes_host_and_private_listeners`: private v4/v6 TCP allowed, host-local/raw/UDP/pathname socket denied, no broker.
- `tools::process::host::linux_resource_tests::network_tests::real_linux_generic_scoped_connect_enforces_domains_ports_local_and_raw_denials`: exact domain/IP/CIDR/port ACL, explicit local byte relay, deny precedence, clearing proxy does not re-enable direct egress, no direct DNS/UDP; actual receipts cleaned.
- `tools::process::host::linux_resource_tests::network_tests::real_linux_generic_http_and_socks_use_only_the_authorized_native_route`: explicitly selected HTTP-forward and SOCKS5 use the same native finite route, an unselected CONNECT request and out-of-scope SOCKS port are denied, direct host-loopback access fails, and native cleanup is confirmed.
- `tools::process::host::linux_resource_tests::network_tests::real_linux_generic_scoped_connect_retains_tunnel_until_owner_cancels`: actual live broker and payload share the mandatory lifecycle cgroup, compose private listener, resume active tunnel, cancel, and verify peer EOF/reset plus cgroup/receipt deletion without selecting a pids limit.
- `tools::process::host::linux_resource_tests::network_tests::real_linux_generic_scoped_connect_hard_budget_never_acknowledges_unusable_broker`: when the delegated pids controller is available, an insufficient actual native process limit produces a kernel PID event, no payload marker/ACK, and confirmed cleanup. Otherwise report `NOT_RUN`; do not count it as a pass.
- `tools::process::host::linux_resource_tests::network_tests::real_linux_scoped_generation_revocation_before_ack_settles_broker_and_helper`: actual native readiness reached then trusted host changes the same task policy before ACK; no payload marker, confirmed cleanup and no route applied claim.

- `tools::process::host::linux_resource_tests::network_tests::real_linux_stale_scoped_authority_before_dns_denies_payload_and_cleans_broker`: stale task authority denies startup before DNS or payload execution, with the original broker cleanup obligation settled.

Require actual outcomes and all assertions; ignored/unavailable tests do not
count as passes. Record exact SHA/tree, prerequisites, outcomes and unchanged
host policy/cleanup. The code alone is not a native qualification result.

Historical qualification: [scoped TCP PR](https://github.com/rejenttai/rejentt/pull/1035)
head `f5f6ca8e024aa4e9a8f50923413ad88b49353e9d` passed all six selected
fixtures in the [Ubuntu 26.04 native job](https://github.com/rejenttai/rejentt/actions/runs/52748177122/job/163258521501).
[HTTP/SOCKS PR #1042](https://github.com/rejenttai/rejentt/pull/1042) head
`a996c006e3d315c078a1030620bb018428a0d9db` passed all seven selected fixtures in its
[Linux native job](https://github.com/rejenttai/rejentt/actions/runs/52789236669/job/163401325659).
The runner OS image is a qualification environment, not a Product minimum OS
version. Re-run applicable fixtures on the actual candidate; earlier results
are not substitutes for exact-head evidence.

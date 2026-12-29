# Durable workspace admission record

The local chat and standalone task hosts share the existing workspace
admission record and private-file transaction lock keyed by the captured
workspace filesystem identity. This remains the only durable workspace
owner claim. Per-owner process lifetime records retain their existing
separate native-process details; a workspace record is not proof of process
cleanup or authority to restart a process.

Ordinary current hosts claim a V2 record containing the owner and an empty
promotion reference, then release it only after the existing process
settlement and checkpoint checks. Historical V1 interrupted claims are
still readable as owner evidence, but are not live V2 claims and cannot
be cleared by a new host. Older software encountering V2 fails closed.
Malformed, oversized or unrecognized records are not interpreted as clear.
A resumed chat remains readable but no prior authority is restored.

The V2 record also represents an unresolved promotion as either:

- Prepared: the exact operation is durably named before private recovery
  state is created.
- Bound: the exact operation and captured owner-private recovery directory
  identity are durably recorded.

Both states block ordinary admission or release, even when native process
cleanup is otherwise confirmed. The fixture transitions use the existing
owner lock, exact expected owner/record comparison and private-file
persistence. The fixture binds only an actual private, same-filesystem and
disjoint directory at a deterministic operation-derived owner-state path;
no production path creates or activates a promotion through this record.

The regression tests include real subprocess exit between the owner claim,
Prepared and Bound records and subsequent resume/foreign admission denial.
The retained recovery data is not automatically deleted. They do not prove
production promotion, recovery authorization, mount identity or journal
reconciliation. Those remain required before enabling transactional
workspace execution. There is no automatic clearing of an unresolved
promotion or historical process owner.

### Inactive native-run recovery qualification

The test-only candidate extends the existing per-owner process-lifetime
record under the same exact workspace owner lock. It names the chat,
task, turn, policy generation, run UUID and proposed backend before any
fixture preparation, binds the exact private receipt identity, and
retains a fixture-only cleanup acknowledgement before deleting the
fixture receipt. Wrong run, owner, generation, receipt identity, unknown
outcome, and missing receipt are not proof. A real test child settles
through the shared process registry; the actual test-host process then
exits between protocol phases. The original and foreign chats remain
blocked after restart, including after the fixture acknowledgement.

A separate Linux sandbox-crate test exercises the *existing* per-run
ExecutionLease receipt and registry lock: a simulated manager absence
answer can produce a test-only tombstone retained across real owner
process exit. Current production admission rejects that unknown format
and does not consume it. This is receipt ordering evidence, **not** a real
systemd/cgroup qualification or native cleanup acknowledgement.

Neither candidate format is accepted by production. Neither fixture
authorizes recovery, restores a grant or creates a second workspace
admission lock. Production integration must reserve the exact native
run identity before *all* preparation (including Linux metadata masks),
bind the actual backend/cleanup identities, preserve authoritative
terminal evidence until acknowledgement, and qualify each supported
backend. Do not infer cleanup from missing receipts or reused PIDs.
Never require cgroups for ordinary Bubblewrap as a side effect of this
work; unqualified routes and historical pending records remain held.

The in-memory launch identity prerequisite now reserves the run UUID at the
existing Core authorization decision and carries it with the task/turn and
policy generation through the existing process launch record. Linux and macOS
select this ID before metadata or private-directory preparation, and Windows
and ordinary host session transport use the same ID. It gives streaming and
retained polls a single host-selected identity; it is not yet a persisted
reservation, backend receipt, or cleanup proof. A retained owner may have
multiple live runs across completed turns, so the existing per-owner detail
record must retain a bounded set of exact pending runs rather than overwrite one
run with the next. No restart hold is released by this prerequisite.

The ordinary owner-marker transitions now validate the existing detail before
replacing it and validate the current workspace claim under its existing lock.
For a live owner, a known generic pending record remains pending on successive
submissions. A clean checkpoint cannot clear unknown or future detail bytes,
a pending record without the current live claim, or an unresolved promotion.
This preserves the existing ordinary pending/clear path without adding a new
native proof or recognizing the inactive format in production.

The inactive fixture extends the same per-owner detail to a bounded set of
64 unique run UUIDs, with exact task/turn, nonzero policy generation, backend,
and ordered per-run reservation, receipt binding and acknowledgement. Its
test-only live adapter retains earlier entries during the next submission;
a test-only Core observer captures the actual host-owned reservation before
the existing Full Access host runner prepares a child. One retained child and
one current child can coexist. Only the exact terminal result and original
receipt identity acknowledge their own run, without replacing the other
record. Even when both fixtures acknowledge, an ordinary save and restart
must not interpret the fixture record as real cleanup authority. This proves
the multi-run record/order and live process transport, not native isolation
or native crash reconciliation. Production remains fail-closed until the
actual backend receipt integration and qualification are complete.

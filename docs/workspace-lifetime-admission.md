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

## Integrated host fixture (not production activation)

The integration branch binds the existing one-shot TaskSession promotion
permit's operation UUID to Prepared, the exact owner-private recovery
directory to Bound, and the same operation identifier to the journal.
An existing owner claim and a live writable TaskSession are both required.
The same identity-keyed owner lock remains held while the existing
revision/permission fence performs the bounded synchronous effect.
Each durable receipt and atomic move rechecks the bound owner/directory;
the journal is written descriptor-relative, fsynced and atomically
replaced. A rollback request must match the exact durable journal bytes
and obtains its own live authorization. Substituted operations and
journal bytes are denied.

Real test-process interruption before Bound and after exchange before
the Applied receipt leaves the owner claim unresolved and retained data
intact. An interrupted staged receipt prevents the host exchange. A
successful explicit live rollback still does not clear Bound: production
finalization must separately confirm retained artifacts and native
cleanup before the existing owner claim can be released. Historical or
restarted tasks never acquire a recovery grant from the journal alone.

The detached-stage runner's exact native qualification, production
authorization/admission across frontends, restart process-settlement
proof, explicit owner-approved recovery and retained-object
finalization remain required. No public mode or execution tool
activates this integration fixture.

### Bounded deletion fixture

The Linux host fixture additionally accepts an explicit descriptive deletion
candidate for a captured regular, single-link, bounded UTF-8 source. The
existing host-owned permit and journal are unchanged. Before moving the
original, persist the exact before fingerprint and durable staged intent.
Descriptor-relative `RENAME_NOREPLACE` then relocates that inode into the
same-filesystem private recovery directory; explicit rollback uses the same
no-overwrite operation in reverse. Uncertain identity or durability, direct
writes through a retained descriptor, or a recreated original name leave a
recovery hold rather than discarding data or replaying automatically.

This is not production activation. No noncooperating writer quiescence is
claimed: a race can move a different object into recovery, so readback must
hold the operation for explicit reconciliation rather than imply atomic
compare-and-delete. The stage exporter still rejects deletions and renames:
the removed path's stage manifest alone cannot establish its original UTF-8
content. Native export of deletion candidates, trusted production authority,
explicit finalization and cross-platform recovery qualification remain open.

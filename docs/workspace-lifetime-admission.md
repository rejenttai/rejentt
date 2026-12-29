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

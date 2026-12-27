# Rejentt native Windows MXC backend

This crate contains Rejentt's independently maintained adaptation of the
Windows MXC policy adapter from the pinned Codex source. It translates
Rejentt's canonical permission profile into Microsoft MXC ProcessContainer
requests and adapts native pipe and PTY processes to Rejentt's shared process
session contract. The existing host authorization gate launches the installed Rejentt CLI
wrapper. Wrapper-only launch data is scrubbed before the SDK builds the
workload environment. A local, single-instance control pipe binds the status
exchange to that wrapper's kernel PID and a one-time per-launch credential.

The wrapper cannot start SDK setup until its assigned Job is non-breakaway
and the host acknowledges the connection. Controls remain Requested until
the SDK returns its native child and the host verifies the child in that Job.
Workload output is not evidence. A wrapper failure before native startup is
not a payload exit, and cleanup of an admitted run requires kernel evidence
that the Job is empty. A missing or conflicting terminal receipt is not
treated as successful execution.

The adapter rejects permission profiles that the native backend cannot
represent. It maps Rejentt's current restricted network policy to deny-all and
enabled policy to allow-all. It does not silently select an unrestricted
execution path when MXC is unavailable or request-specific policy fails.

Filesystem translation preserves explicit denies and read-only carveouts,
expands volume-root grants using the canonical Rejentt permission resolver,
and rejects ambiguous aliases when it cannot prove the effective access.
Windows execution requires a working ProcessContainer security environment;
portable policy tests do not establish native enforcement.

This package has no dependency on the Codex executable, CLI, or runtime. Shared
runtime integration preserves the host authorization gate, output limits,
timeout, cancellation, PTY resizing, and process cleanup checks. Portable
policy tests do not establish native Windows enforcement; disposable Windows
CI must prove the native security boundaries and lifecycle.

The source provenance and applicable licenses are recorded in the parent
Windows vendor directory.

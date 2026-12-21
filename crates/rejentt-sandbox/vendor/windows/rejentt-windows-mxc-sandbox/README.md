# Rejentt native Windows MXC backend

This crate contains Rejentt's independently maintained adaptation of the
Windows MXC policy adapter from the pinned Codex source. It translates
Rejentt's canonical permission profile into Microsoft MXC ProcessContainer
requests and adapts native pipe and PTY processes to Rejentt's shared process
session contract. The host calls the backend in-process through its existing
authorization gate. Permission data is not transported through workload
arguments or environment variables.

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

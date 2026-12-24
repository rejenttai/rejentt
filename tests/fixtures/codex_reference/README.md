# Pinned Codex native Windows managed-proxy reference fixture

This test-only overlay applies to OpenAI Codex commit
`68d847b07bcc38a7ca8cbf623f74bb0abefcf962` (Apache-2.0; see the repository NOTICE).
It adds a Core integration fixture and does not change the reference production
implementation, dependencies, permission profiles, or enforcement rules.

Both Product and reference use the read-only profile, a fresh scoped HTTP/SOCKS
proxy, owner-controlled network endpoints and an actual elevated sandbox child.
The reference invokes its existing Core entry point, including its automatic
native setup; Product tests the explicit preprovisioned route. The reference Core
API cannot submit an arbitrary restricting SID, so its missing/revoked route
test is Core admission evidence, not native stale-SID evidence.

The overlay is applied only to a verified temporary reference checkout in the
full-platform Windows qualification. Its native run, owned cleanup and exact
external host-state comparison must all succeed. A skipped, unavailable or
non-equivalent case is not parity evidence.

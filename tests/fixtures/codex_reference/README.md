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

## macOS managed same-port TCP observation

`macos-managed-same-port.patch` adds only one ignored qualification test to
pinned `codex-rs/sandboxing/src/seatbelt_network_tests.rs` (original blob
`00974402a9562dbcab68938f364fd7bb663c480a`). It uses the actual pinned
`create_seatbelt_command_args` with two client-only managed loopback ports and
both legacy filesystem modes; no policy text or implementation is replaced.
The Product-owned fixture uses the same TCP probe and same alternate-address
listener preparation as strict Product qualification, on the same native host.
The reference must connect at canonical IPv4 on both ports; each alternate
connection or explicit denial is recorded and independently verified against
owned listener queues. This observational result does not qualify native
managed policy, prove HTTP/SOCKS forwarding, or waive the separate strict
Product gate. Missing reference execution or inconclusive socket errors fail
this reference check; the strict Product gate runs independently. The exact
reference checkout is restored after the test-only overlay build/run.

# Native sandbox parity matrix

Reference: [OpenAI Codex](https://github.com/openai/codex/tree/68d847b07bcc38a7ca8cbf623f74bb0abefcf962) at commit `68d847b07bcc38a7ca8cbf623f74bb0abefcf962`.
This matrix is limited to sandbox behavior and the existing `exec_command`
integration needed to select and enforce that behavior. It does not set a goal
to replace Rejentt's general Runtime, Brain, Harness, session system, or
frontends. Source inspection is not native execution evidence.

| Area | Pinned Codex behavior | Rejentt state | Acceptance evidence |
| --- | --- | --- | --- |
| Runtime connection | The existing command request selects a sandbox policy, then one platform backend enforces it. Approval and sandbox mode are independent. | Existing Rejentt authorization and process supervisor dispatch `exec_command` to `rejentt-sandbox`; Full Access requires trusted explicit selection. Missing or failed sandbox setup cannot run the payload outside confinement. | Exercise the same existing command path with each supported sandbox mode. Prove the selected filesystem/network policy reaches the OS backend unchanged, failures are typed and no fallback runs. |
| Linux | The pinned launcher selects compatible system Bubblewrap or its bundled helper, builds namespace/filesystem/network policy, drops capabilities and applies syscall restrictions. The default sandbox does not require systemd or cgroup resource control. | Adapted Linux `exec_command` and existing contained-run entry points share system-first, bundled-second selection. Rejentt builds pinned Bubblewrap source as `rejentt-bwrap`; packaged images are SHA-256 checked, copied to sealed memfd and retained through launch. Workspace/cwd mounts are descriptor-pinned; protected metadata and external hardlink aliases are read-only; new hardlinks are denied. | On an exact head, force both system and bundled helper paths where supported. Require actual payload start, allowed and denied filesystem/network/syscall effects, protected-path and descendant checks, cleanup, timeout and cancellation. A setup failure or unavailable result fails the check. |
| macOS | The pinned launcher applies the native Seatbelt filesystem and network profile for the selected mode. | Adapted `exec_command` uses `/usr/bin/sandbox-exec`, Codex-derived policy fragments, an empty child environment and a private per-run temporary root. Path-based workspace and captured-path checks still have mutation-race risk. | On macOS, require actual payload start and allowed/denied filesystem and network effects, protected paths, child inheritance, timeout/cancellation and cleanup on the exact head. |
| Windows | The pinned implementation uses `windows-sandbox-rs` and its native process, filesystem and network controls. Its setup includes privileged host integration. | Rejentt has Windows process lifecycle supervision only; workspace filesystem/network sandboxing is not implemented. | A Windows sandbox pass requires a real backend and native boundary checks against equivalent Codex modes. Process lifecycle tests or `SandboxUnavailable` do not count. Do not change host security policy to obtain a pass. |
| Modes and policy | Read-only and workspace-write control filesystem access; network restrictions are independent; Full Access is explicit; external sandbox assumes a caller-provided outer boundary. | Read-only, workspace-write and explicitly authorized danger-full-access are present. External-sandbox is not exposed. Approval is separate from sandbox selection. | Verify read-only, workspace-write, explicit Full Access and external-sandbox effects. External-sandbox must verify and report a caller-owned boundary; it cannot mean ordinary host execution. |
| Packaging and license | Codex supports a compatible system helper and pinned bundled components on supported platforms. | Linux bundles the adapted Bubblewrap source, executable, digest and notices. No Codex installation or runtime dependency is used. Linux/macOS/Windows package acceptance is not yet closed. | Install and execute each supported native package without Codex installed. Verify helper identity, tamper rejection, runtime prerequisites, dependency pins, Apache-2.0 notices and Bubblewrap LGPL source/license obligations. |

## Verification evidence and remaining gaps

At exact head `3ac5b212baf218b861cc078ea5c52dedc810348f`, manual full-platform
Verify run [50517260720](https://github.com/rejenttai/rejentt/actions/runs/50517260720)
passed the native macOS Seatbelt filesystem/network fixture, including workspace
path replacement and post-start cancellation, and passed the extracted CLI/TUI
archive plus native PTY smoke. The aggregate run failed because the Linux
fixture did not pass.

The forced-bundled Linux native filesystem fixture staged and selected
Bubblewrap, then failed before payload execution with
`bwrap: setting up uid map: Permission denied`; it reported `OutcomeUnknown`
with no payload output. This remains a failure, not a skipped or unavailable
pass, and no host policy was changed.

The exact-head Windows Verify job passed its existing Full Access process and
terminal lifecycle, packaging, and UI checks. Windows filesystem/network
confinement is not implemented, so those checks do not establish sandbox
boundaries. The normal PR Verify gate is failed on Linux; its macOS leg is
omitted by the repository CI pause. The separate manual run's macOS leg passed.

Windows sandbox confinement, a packaged macOS sandbox invocation, matched-host
execution comparison against pinned Codex, complete standalone package/license
verification, and independent review remain open. No result from another head
closes these items.

## Fixed completion point

This work is complete only when all of the following hold on one exact PR
head:

1. The source and dependency map for the implemented Linux/macOS backends,
   Windows source and license obligations is recorded above or in the migration
   note.
2. The existing authorized `exec_command` path carries sandbox mode separately
   from approval and reaches the selected native backend on Linux, macOS and
   Windows. Each supported mode has allowed/denied boundary tests that prove
   the payload actually started.
3. Cancellation, timeout, child cleanup and setup-failure behavior pass without
   unconfined fallback. Selected stricter Rejentt resource controls remain
   explicit policy and are not added as prerequisites to Codex's default
   sandbox path.
4. Matched-host runs compare the pinned Codex implementation and Rejentt for
   the same selected modes, inputs and filesystem/network effects; differences
   are resolved or retained as explicit unsupported cases.
5. Standalone package and license checks pass, required exact-head CI is green,
   and independent review is complete.

An unavailable backend, setup failure, skipped test, source-only comparison, or
older-head result leaves the corresponding item open. The PR stays Draft until
the fixed list passes; this list does not expand into a general Runtime rewrite.

The upstream paths used for comparison are `codex-rs/sandboxing`,
`codex-rs/linux-sandbox`, `codex-rs/bwrap`,
`codex-rs/windows-sandbox-rs`, `codex-rs/mxc-sandbox`, and the adjacent
platform policy sources. Rejentt's public permission and execution contract
remains the authority boundary; the adapter only translates its selected
sandbox policy for the OS backend.

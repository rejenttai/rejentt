# Native OpenTUI bundle

The terminal companion uses pinned OpenTUI, built separately from the
renderer-free CLI and App Server. The existing session, provider and approval
interfaces remain in the Rejentt host. The bundle installs the companion
under the executable name `rejentt-tui`.

## Build a local bundle

Use the native host and a **new** output directory. The build scripts download and verify the pinned OpenTUI v0.9.19 source and
Zig bootstrap toolchain, build the native library with `-Dvideo=false`,
check the generated header and archive before linking, and retain notices.
A builder needs Rust 1.94.1 or later, Python 3.12 or later, Git, and the platform's standard
build tools (including libcap development headers on Linux, LLVM tools and Git Bash on Windows). The installed
binaries do not need Zig, Python or a compiler.
These are local builds, not a release.

| Host | Debug build |
| --- | --- |
| Linux x86-64 or macOS ARM64 | `bash scripts/build-opentui-bundle.sh /path/to/new-output debug` |
| Windows x64 MSVC | `rustup toolchain install 1.94.1-x86_64-pc-windows-msvc --profile minimal`, then `./scripts/build-opentui-windows-bundle.ps1 -OutputDirectory C:\path\to\new-output` |

Keep the executables and notice files together. Follow the
[disposable install instructions](local-cli-binary-smoke.md) to test a local
archive rather than modifying an existing installation.

## Open the terminal

- **Linux and macOS:** Run installed `rejentt` without arguments in an
  interactive terminal. It launches the installed sibling only, never a
  different executable from PATH. Use `rejentt-tui --take-terminal` for the
  offline preview, or `--take-terminal --pick-model` to inspect available
  model choices without connecting to a provider.
- **Windows:** Run installed `rejentt-tui.exe --take-terminal` for the offline
  preview. The integration candidate also routes explicit workspace chat through the shared native command host and the existing Win32 keyboard decoder. Native Windows chat verification is pending. The standalone model picker, descriptor-relative local-read and event viewers remain unavailable on Windows. The screen is rendered by OpenTUI.

On Linux and macOS, the companion also supports bounded read-only workflows:

- `rejentt-tui --inspect-checkpoint FILE` prints saved task identity and state
  without taking over the terminal or resuming execution.
- `rejentt-tui --take-terminal --view-events-fd FD` opens a recorded capture;
  `--recover-incomplete-tail` is explicit.
- `rejentt-tui --take-terminal --follow-events-fd FD` follows a caller-owned
  nonblocking pipe and supports the optional `--ready-fd FD` handshake.
  Closing the viewer does not cancel its producer. Press `d` to fold complete
  diff fences without altering the original capture.
- `rejentt-tui --take-terminal --read-local WORKSPACE` reads an explicitly
  submitted relative path via the existing bounded local host, without a
  provider or write authorization.

## Keep a headless CLI

An ordinary `cargo build --release --locked` builds the renderer-free CLI.
Explicit CLI commands also remain available in the bundle; redirected input
does not start the TUI. Saved checkpoints and per-user settings are not
owned by the renderer and do not require a migration when switching
between terminal and headless commands.

## Integration verification limits

The native no-video companion and native sandbox are separately qualified on
prior revisions. Combined exact-revision verification is required before
accepting the cutover. The companion now creates a retained ChatSession
through the same host used by App Server, from the exact captured workspace
capability. Subsequent submissions retain canonical task history, use the
existing connection-bound context projection, and keep native approval,
reasoning and Full Access proof checks. A changed or unverified connection
cannot receive earlier exchanges: select the original connection or restart
the companion to begin an empty thread. The native renderer still has no
thread list/resume or generated-title consumer; the durable first-message
title fallback is available without issuing a separate metadata request.

The retained host uses the shared Runtime's session-owned background process
registry for compatible Build access. The process's initiating task, turn,
permission generation and executed profile remain immutable; interactions
from a later turn require fresh host-selected authorization. Completed results
remain available until collected. Before incompatible access, Plan, changed
connection or workspace, the host must close and collect the old processes;
uncertain cleanup blocks new incompatible work. No checkpoint restores a
process handle or grant. Same-turn yield and resume remain available. The
controlled managed-network route is qualification-only; this session lifetime
contract does not establish complete Codex or all-platform parity.

Linux loopback PTY verifies same-connection history, stored canonical
exchanges, rejected writes, cancellation and fresh submissions. This is
not full retained-chat parity across every provider, permission or native
platform. In particular, native catalog profile and Full Access execution,
macOS/Windows qualification, and a dedicated new-thread/resume UX remain
to be verified. Do not infer acceptance from a successful compiler,
dependency graph, preview or loopback test alone.

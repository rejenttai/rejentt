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
build tools (including LLVM tools and Git Bash on Windows). The installed
binaries do not need Zig, Python or a compiler.
These are local builds, not a release.

| Host | Debug build |
| --- | --- |
| Linux x86-64 or macOS ARM64 | `bash scripts/build-opentui-bundle.sh /path/to/new-output debug` |
| Windows x64 MSVC | `rustup toolchain install 1.94.1-x86_64-pc-windows-msvc --profile minimal`, then `./scripts/build-opentui-windows-bundle.ps1 -OutputDirectory C:\path\to\new-output` |

Keep the executables and notice files together. Follow the
[disposable install instructions](local-cli-binary-smoke.md) to test a local
archive rather than modifying an existing installation.

## Terminal appearance

The native companion keeps RejenttDark on color terminals. Set a nonempty
`NO_COLOR` before starting it to use the terminal’s default foreground and
background, including Markdown, overlays and tool activity. Monochrome
command lists use reverse video to indicate the selected row. The composer
also marks the selected text range with reverse video. OpenTUI 0.9.19 does
not expose the same selection bounds on single-line search inputs or on
selected transcript text: these selections still copy normally, but their
color-only highlight is not visible in monochrome. `TERM=dumb`,
`mono` and `monochrome` also opt out of colors. This does not make a
non-interactive output stream a terminal.

Set `REJENTT_TUI_REDUCED_MOTION=1` for a non-animated working indicator.
Color and motion preferences are independent of permissions and never
change which tasks may run. A viewport resize updates layout in place.

## Open the terminal

- **Linux and macOS:** Run installed `rejentt` without arguments in an
  interactive terminal. It launches the installed sibling only, never a
  different executable from PATH. Use `rejentt-tui --take-terminal` for the
  offline preview, or `--take-terminal --pick-model` to inspect available
  model choices without connecting to a provider. Interactive chat opens on a
  workspace home screen with the captured workspace, selected model, and
  recent validated chats. Use `Ctrl+P` → **Recent sessions** or `/sessions`
  to resume a saved chat; `/new` returns to the home screen. Resume revalidates
  the workspace and does not restore process handles or permission grants.
- **Windows:** Run installed `rejentt.exe` without arguments to open the shared
  native workspace chat in the same console. The installed TUI also supports
  `rejentt-tui.exe --take-terminal --chat WORKSPACE` and
  `rejentt-tui.exe --take-terminal --pick-model`. Run
  `rejentt-tui.exe --take-terminal` without a mode for the offline preview.
  Workspace reads and process execution use the existing Windows TaskSession
  and host authorization paths. Workspace file mutations, MCP stdio, and the
  read-only event and local-read modes remain unavailable on Windows. Input
  uses the existing verified Win32 keyboard decoder; the screen is rendered by
  OpenTUI.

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

### Long workspace chats

The native workspace chat keeps a recent window of transcript widgets rather
than refusing further submissions after a fixed number of turns. When the
history hint appears, ordinary **Page Up/Down** or wheel scrolling approaching
a window edge loads the adjacent authorized transcript range. Up to three
adjacent ranges are mounted in the rolling archive, preserving the visible
widget anchor across range changes. **Ctrl+Page Up/Down** remains available to
navigate by explicit pages. Menu and approval input retain priority. At
admission the existing session provides a read-only view of its committed
history backed by shared immutable records. While a model invocation owns the
mutable session, scrolling past the live window reaches that view without
waiting for the worker lock or reparenting active output widgets. Only one
transcript surface is visible; the live surface continues receiving its own
updates. Settlement refreshes the archive boundary for the same session and
epoch without resetting the selected history position. The ordinary forward
scroll seam returns to the first mounted live row; starting a submission
returns to the live page without resubmitting anything from history. The
archive view is discarded on owner/epoch mismatch, authority reset or session
change. This is bounded rolling rendering, not an unbounded widget tree or a
new history store.

Pages draw prompts, canonical replies, retained activity summaries and
terminal states from the workspace-validated session. Their working size
adapts to the viewport; one larger authorized reply may occupy its own page.
Paging is presentation-only: it does not change stored results, the host's
capture/retention limits, authorization, or which details the host saved.

The authorized local observer receives sanitized process output incrementally.
A transport frame is bounded; its size is not a lifetime output limit. Long
captured process results, verified patch hunks and extension results can span
multiple owner-only frames before the single authoritative settlement.
Read/list operations remain metadata-only. Promotion to a saved checkpoint,
replay of raw tool bytes, and fetching arbitrary paths are not implied:
restoration still exposes only what the host retained for that session.

Within the same live owner session, paging the transcript does not by itself
discard authorized tool detail. The private in-memory cache matches dispatch
UUIDs to Core task/turn activity records. Reopening a retained item restores
its output page. This cache is bounded by both total bytes and entry count;
when it expires, or after changing sessions/restarting, only the retained
metadata remains. It stores neither reasoning text nor execution handles.
A resumed App Server owner can negotiate `rejentt.retained-activity-pages.v1`
and read bounded typed settlement facts through `task/activities`. An attached
viewer/controller does not acquire this authority; raw output and private
diagnostics remain live-only. See the [App Server contract](app-server-foundation.md).


Private diagnostics and unsaved live-only details are not reconstructed.

For a turn with many tool or summary rows, **Alt+Up/Down** or the row
navigator browses older/newer activity; settlement still updates the original
invocation, even off screen. **Ctrl+Shift+D** expands available details;
**Alt+Left/Right** or the detail navigator pages within the open output.
The visible page never grants access to additional private output. Elapsed
values prefixed by `~` advance from an observed active host event, then stop
at yield, cancellation, disconnect or actual terminal settlement.

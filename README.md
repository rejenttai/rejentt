<h1 align="center">R E J E N T T</h1>

<p align="center">
  <strong>Local-first AI agent CLI &amp; embedded execution runtime</strong>
</p>

<p align="center">
  Built in Rust · Open Source · Workspace-oriented
</p>

<p align="center">
  <a href="https://www.rust-lang.org/"><img alt="Language: Rust" src="https://img.shields.io/badge/language-Rust-B7410E?logo=rust&amp;logoColor=white"></a>
  <a href="LICENSE"><img alt="License: Apache 2.0" src="https://img.shields.io/badge/license-Apache%202.0-2563EB"></a>
  <a href="#platform-support"><img alt="Status: In development" src="https://img.shields.io/badge/status-in%20development-64748B"></a>
  <a href="https://github.com/sponsors/BomThatchakorn"><img alt="Sponsor Rejentt on GitHub" src="https://img.shields.io/badge/Sponsor-Rejentt-ea4aaa?logo=githubsponsors&amp;logoColor=white"></a>
</p>

<p align="center">
  <a href="#quick-start">Getting Started</a> ·
  <a href="#core-capabilities">Capabilities</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="#support-rejentt">Community</a>
</p>

---

## What is Rejentt?

**Harness Anything.** Our long-term vision is an open-source AI agent that can adapt to many kinds of work.

Rejentt is a local-first command-line application with an embedded, in-process agent task runtime. It brings workspace operations, model-assisted decisions, and user-controlled execution together in one Rust application.

Use it to inspect a workspace, work with files, run bounded task turns, or connect to supported AI model providers. Local workspace operations do not require a hosted model; using a hosted provider requires network access and may send task data to that provider.

`rejentt` and `rejentt-tui` are the command names. The Rust package and sandbox crate use the same Rejentt identity.

Rejentt is in active development. The capabilities below describe the current product, not a promise of future functionality.

## Core capabilities

| Capability | What you can do today |
| --- | --- |
| **Agent execution** | Run caller-directed or model-selected task actions with an explicit action budget. |
| **Workspace tools** | List, read, create, search, and perform supported file edits within bounded task workspaces. |
| **Model connectivity** | Browse an offline model catalog, configure supported providers, and opt in to automatic model routing. |
| **Permission controls** | Select approval and sandbox policy independently, with explicit authorization for `danger-full-access` host execution. |
| **General process execution** | Run authorized commands and resume task-owned process sessions through the native sandbox; ordinary commands inherit OS resource limits, while trusted policy can select supported hard controls. |
| **Scoped networking** | On supported Linux hosts, select private TCP loopback or finite host-authorized TCP destinations through HTTP CONNECT, optional single-request HTTP forward (GET/HEAD without a body), and SOCKS5 no-auth TCP CONNECT. The scoped broker has additional containment prerequisites; these modes do not authorize arbitrary networking or proxy credentials. |
| **Task continuity** | Save and resume at supported checkpoint boundaries and inspect saved task history. |
| **Events and integration** | Export structured task events as JSONL and use supported provider text previews. The internal MCP stdio transport is not available through the CLI or TUI. |

See the [CLI and runtime reference](docs/CLI_REFERENCE.md) for scope, prerequisites, and limitations.

## Quick start

### 1. Get Rejentt CLI

Rejentt is in development. There is no public installer, package-manager
release, or downloadable release bundle yet.

**Already have a trusted local CLI/TUI test bundle?** With Python 3, a trusted
checkout and a SHA-256 obtained separately from the archive, follow one of
the local installation guides:

| Platform tested in CI | Local installation guide |
| --- | --- |
| Ubuntu 24.04 x86_64 | [Install the Linux tarball](docs/local-cli-binary-smoke.md#install-a-verified-local-bundle-into-a-new-directory) |
| macOS 15 arm64 | [Install the macOS ZIP](docs/local-cli-binary-smoke.md#install-a-local-test-zip-on-macos) |
| Native Windows x64 | [Install the Windows ZIP](docs/local-cli-binary-smoke.md#install-a-local-test-zip-on-windows-x64) |

The commands install into a new folder without changing `PATH` or
downloading files. The local guides do not promise other architectures,
in-place upgrades, signing, or full platform parity. See how to
[remove a local test bundle](docs/local-cli-binary-smoke.md#remove-a-local-test-bundle-installation)
after your trial.

**No test bundle?** Install Rust 1.94.1 or later as described in
[CONTRIBUTING.md](CONTRIBUTING.md), then build from source:

```sh
git clone https://github.com/rejenttai/rejentt.git
cd rejentt
cargo build --release --locked
```

### 2. Open the CLI

From the bundle directory created by the local installer, without changing `PATH`:

| Platform | Command |
| --- | --- |
| Linux or macOS | `./bin/rejentt --version` |
| Windows PowerShell | `.\bin\rejentt.exe --version` |

From a source checkout after building:

| Platform | Command |
| --- | --- |
| Linux or macOS | `./target/release/rejentt --version` |
| Windows PowerShell | `.\target\release\rejentt.exe --version` |

If Rejentt is already on your `PATH`, run `rejentt --version`.

On Linux x86-64 and macOS ARM64, the normal local test bundle uses OpenTUI.
Run `./bin/rejentt` from the installed CLI/TUI bundle
directory to open interactive chat. From another workspace, use the full path
to the executable in your installation prefix. With the example prefixes
in the guides above:

| Platform | Open interactive chat from your workspace |
| --- | --- |
| Linux | `"$HOME/rejentt-local/bin/rejentt"` |
| macOS | `"$HOME/rejentt-tests/local/bin/rejentt"` |
| Windows PowerShell | `& "$HOME\rejentt-local\bin\rejentt.exe"` |

If the installed executable is already on your `PATH`, type `rejentt` from
your workspace instead. Keep the executable and its `rejentt-tui` companion
in the same directory. The default source build above is CLI-only.
On native Windows x64, the installed CLI launches its sibling OpenTUI
executable in the same console. `& "$HOME\rejentt-local\bin\rejentt-tui.exe" --take-terminal`
continues to open the offline preview. Use an explicit CLI command for
redirected or scripted runs.

### 3. Run your first task without an API key

Use the command that matches your installation and current directory. If you
chose a different installation prefix, substitute that path:

| How you opened Rejentt | Command |
| --- | --- |
| On `PATH` | `rejentt task --no-config --goal "Try Rejentt" --max-actions 1` |
| Linux or macOS, from the bundle directory | `./bin/rejentt task --no-config --goal "Try Rejentt" --max-actions 1` |
| Linux, from another workspace | `"$HOME/rejentt-local/bin/rejentt" task --no-config --goal "Try Rejentt" --max-actions 1` |
| macOS, from another workspace | `"$HOME/rejentt-tests/local/bin/rejentt" task --no-config --goal "Try Rejentt" --max-actions 1` |
| Windows test bundle (PowerShell) | `.\bin\rejentt.exe task --no-config --goal "Try Rejentt" --max-actions 1` |
| Linux or macOS source build | `./target/release/rejentt task --no-config --goal "Try Rejentt" --max-actions 1` |
| Windows source build (PowerShell) | `.\target\release\rejentt.exe task --no-config --goal "Try Rejentt" --max-actions 1` |

At the action prompt, enter `complete Hello from Rejentt`. You should see
`Task outcome: succeeded`. This example makes no model request and does not edit
the workspace. The caller supplies the action; Rejentt does not interpret the
goal as a model prompt in this mode.

### 4. Connect a model (optional)

Native Windows can run the caller-directed example above, but its workspace
backend cannot run model-directed tasks. On Windows, use the Linux workflow
inside WSL2 for the model-directed task.

Use the same executable to run `setup` (for example, `./bin/rejentt setup` from
an extracted Linux or macOS bundle). Select a supported provider and model.
Then follow the [model-backed task instructions](docs/CLI_REFERENCE.md).
If you are using a bundle, replace `cargo run -- task` in the linked examples
with `./bin/rejentt task` from the bundle directory, or `rejentt task` if it is on
`PATH`. Keep all task arguments and provider environment settings. When working
from a different directory, use the absolute path to the bundle executable
(or use `PATH`). Keep credentials local and check the provider's data handling
before sending workspace context.

## Commands at a glance

The examples below assume the executable is on your PATH.

| Command | Purpose |
| --- | --- |
| `rejentt list [path]` | List entries in a workspace directory |
| `rejentt show <path>` | Display a UTF-8 file |
| `rejentt write <path> <text>` | Create a new file |
| `rejentt task --goal <goal> --max-actions <n>` | Run a bounded task |
| `rejentt models` | Browse the offline catalog; refresh and show provenance explicitly |
| `rejentt context --goal <goal>` | Show bounded offline repository context, or an opt-in Rust module map |
| `rejentt setup` | Choose a provider, model, and approval policy for this user |

On Linux, atomic file creation requires the workspace filesystem to support
`O_TMPFILE` and the host to expose `/proc/self/fd`. If either capability is
unavailable, file creation fails closed without a visible temporary-file
fallback; read-only workspace operations remain available.

## Platform support

Rejentt is in development. This table describes what has been exercised, not
which platforms have a published installer or full feature parity.

| Platform | Runtime and terminal evidence | Build and bundle evidence |
| --- | --- | --- |
| **Linux** | Workspace operations are available. Atomic file creation requires a workspace filesystem with `O_TMPFILE` and accessible `/proc/self/fd`; it fails closed without a visible fallback when either is unavailable. The Linux-only [sandbox profiles](docs/offline-cargo-profile.md) include fixed offline Cargo testing and bounded direct-argv read-only execution; required confinement controls fail closed. General `exec_command` uses the requested read-only or workspace-write Bubblewrap policy. Strict native filesystem/workspace and restricted-network fixtures passed on Ubuntu in earlier runs. Optional scoped TCP (CONNECT, explicitly selected HTTP forward and SOCKS5 TCP) and isolated loopback have separate [native qualification](docs/real-sandbox-fixtures.md#generic-optional-tcp-scope-qualification-linux). The scoped broker currently needs delegated cgroup v2/user systemd for lifecycle containment and supported Landlock; ordinary execution and private loopback alone do not require those broker-specific controls. The explicit full-platform [Verify workflow](.github/workflows/verify.yml) also runs the Full Access public HTTPS canary; judge its result against the exact head and actual job outcome. [`danger-full-access`](docs/process-execution-safety.md#danger-full-access-command-execution) runs direct argv and `exec_command` shell actions as the current OS user without Rejentt sandboxing, workspace boundaries, or egress restrictions. | The [Verify workflow](.github/workflows/verify.yml) runs all-target tests and documentation examples and smoke-tests an extracted CLI/TUI tarball. The [local bundle guide](docs/local-cli-binary-smoke.md) describes the disposable install check; neither establishes compatibility across Linux distributions. |
| **macOS** | Workspace operations are available. The Linux-only Cargo sandbox profile is unavailable. General `exec_command` uses the requested read-only or workspace-write Seatbelt policy. The strict native filesystem/network fixture passed on macOS 15 at implementation head `1aca2f3`, including environment and temporary-directory isolation checks. Separately confirmed [`danger-full-access`](docs/process-execution-safety.md#danger-full-access-command-execution) CLI and TUI direct-argv/`exec_command` actions run without Rejentt sandboxing. The TUI preview and read-only event viewers have macOS 15 ARM64 native pseudo-terminal tests. Non-draft source changes select the macOS matrix lane alongside Linux and Windows; unchanged work can use only compatible exact-input evidence. | The [Verify workflow](.github/workflows/verify.yml) runs the extracted CLI/TUI ZIP smoke test in its selected native macOS job. This is a disposable test bundle, not a published installer. |
| **Native Windows** | The installed CLI/TUI bundle opens the shared native workspace chat in a Windows console or ConPTY. General `exec_command` can select read-only or workspace-write through the native Windows sandbox when setup succeeds. File mutations and the Linux-specific Cargo profile remain unavailable. Managed MXC and direct restricted-token execution support optional aggregate committed-memory and active-process ceilings; aggregate CPU and elevated-path hard resource controls remain unsupported. Separately selected Full Access uses a Job Object for process cleanup. | [Verify](.github/workflows/verify.yml) tests native filesystem and network enforcement and teardown on disposable Windows runners, and exercises the installed bundle in ConPTY. The [parity matrix](docs/codex-parity-matrix.md) records the current limits of that evidence. |

On native Windows, `TaskSession::new_in_workspace` captures the selected
directory for process authorization. Independent file tools still report
that Windows operations are unavailable when they require unsupported
descriptor-relative access.

The bundles above are disposable test artifacts, not signed distributions.
CI exercised installation into new folders on the targets listed in Quick
start; upgrades and public distribution have not been verified. Use WSL2 for
the Linux workflow on Windows; WSL2 is not evidence of native Windows support.

## Execution and permissions

`on-request` is the default approval policy. Approval, sandbox scope, and network access are independent settings. Workspace restrictions, provider routing, credential handling, and process authorization are documented in the [CLI reference](docs/CLI_REFERENCE.md).

**`danger-full-access` runs commands as the current OS user.** The CLI requires `--sandbox-mode danger-full-access`; the TUI requires selecting its disclosed Danger Full Access scope. Approval policy remains separate, and Full Access is never a default or an automatic fallback. Rejentt applies no filesystem or network confinement in this mode. `external-sandbox` is a separate explicit selection for a caller that has already established an outer boundary; Rejentt does not create or verify that boundary and never selects this mode as a fallback. The TUI labels this caller responsibility in the Sandbox menu. Read-only and workspace-write instead use the selected native Bubblewrap, Seatbelt, or Windows sandbox. `exec_command` can yield a task-bound process session that the shared Runtime resumes through `write_stdin`. The [parity matrix](docs/codex-parity-matrix.md) describes the source contract; use the current exact-head workflow result for native verification status.

<details>
<summary>Provider configuration, credentials, routing, and Cloudflare setup</summary>

Run `rejentt setup` from any directory to choose a provider, search the offline model catalog, review the selection, and save your default model. On later runs, press Enter to keep the saved provider, model, or credential; model choices show names and IDs. Credential input is hidden. Saved provider values are encrypted in the per-user config file with a key stored in the system credential vault; if that vault is locked or unavailable, Rejentt fails closed and does not use a plaintext copy. Existing plaintext credential files require explicit consent in `rejentt setup` before migration. Environment variables override saved credentials. Use `rejentt setup --status` or `rejentt setup --status --json` to inspect routing/readiness without showing credential values. Automatic routing is opt-in with `rejentt setup --routing-mode automatic`; cross-provider data transfer and bounded fallback require separate flags. Set the per-user approval policy with `rejentt setup --approval-policy on-request|untrusted|granular[:CATEGORIES]|never`; the default is `on-request`. The old `--permission-mode ask|risk-based` spelling remains a migration alias. Sandbox policy is selected independently with the task-level `--sandbox-mode` flag. `danger-full-access` runs only when trusted host code explicitly selects it, through the CLI flag or disclosed TUI scope; approval policy does not enable it. The registered direct-argv and shell-command actions then run with the current OS user's filesystem and network access without a Rejentt sandbox, workspace boundary, or egress restriction. `rejentt setup --reset` removes local settings, including the approval policy, stored credentials and routing evidence.

For a temporary Cloudflare Workers AI or AI Gateway setup that keeps credentials only in the current shell, source the Bash helper from the repository root:

```sh
source scripts/cloudflare-workers-ai-env.sh
```

It prompts for the account ID, a hidden API token, and an optional AI Gateway ID, then exports them in the current shell. Use `--provider cloudflare` for Workers AI or `--provider cloudflare-ai-gateway` for Gateway routing. The token remains available to child processes until you run `unset CLOUDFLARE_API_TOKEN CLOUDFLARE_ACCOUNT_ID CLOUDFLARE_AI_GATEWAY_ID` or close that shell.

</details>

## Documentation

- [CLI and runtime reference](docs/CLI_REFERENCE.md) — commands, model providers, checkpoints, streaming, and safety constraints
- [Context model evaluation](docs/context-model-evaluation.md) — offline preflight and opt-in same-model comparison runner
- [Model routing evaluation](docs/model-routing-evaluation.md) — offline preflight and opt-in manual/automatic route comparison
- [Provider routing migration](docs/provider-routing-migration.md) — compatibility, automatic routing setup, and rollback
- [Safe impact analysis](docs/safe-impact-analysis.md) — bounded multi-file plan review and revision checks
- [Changelog](CHANGELOG.md) — notable user-visible changes
- [Development guide](DEVELOPMENT.md) — code layout, architectural boundaries, and migration notes
- [Documentation directory](docs/) — focused technical guides

## Support Rejentt

Rejentt is an independent open-source project. You can help make it better by:

- Trying the current CLI and sharing reproducible feedback.
- Reporting bugs and proposing improvements through [GitHub Issues](https://github.com/rejenttai/rejentt/issues).
- Contributing code, tests, and documentation.
- Starring the [repository](https://github.com/rejenttai/rejentt) and sharing it with others.

### Financial support

Support Rejentt through [GitHub Sponsors](https://github.com/sponsors/BomThatchakorn). Sponsorships are received through the project maintainer's account, `@BomThatchakorn`, to help sustain independent open-source development, testing, infrastructure, and AI model experimentation.

Monthly and one-time sponsorship options are available through the Sponsors page. Sponsorship is voluntary and does not imply a commitment to specific features, delivery dates, or support services.

### Sponsors & supporters

Thank you to everyone who supports Rejentt, financially or through contributions, feedback, and community participation.

Visit the [GitHub Sponsors profile](https://github.com/sponsors/BomThatchakorn) for public sponsor recognition and current sponsorship options. Sponsor names or logos may be acknowledged here with their consent and appropriate attribution; private sponsorships will not be disclosed.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the Rust toolchain, validation commands, and pull request guidance.

## License

Rejentt is licensed under the [Apache License, Version 2.0](LICENSE).

Third-party components and vendored data retain their own licenses. In particular, the checked-in [models.dev snapshot](snapshots/models-dev/) is MIT-licensed; its upstream copyright and license notice are preserved in [`snapshots/models-dev/LICENSE`](snapshots/models-dev/LICENSE). See [third-party licensing notes](docs/third-party-licenses.md) for review scope and limitations.

---

<p align="center">
  <strong>Created by Bom Thatchakorn</strong><br>
  <a href="https://github.com/rejenttai">RejenttAI</a> · Origin: Thailand 🇹🇭
</p>

For the optional local App Server, see [owner-authorized stdio and authenticated loopback WebSocket](docs/app-server-foundation.md). The ordinary CLI and stdio builds do not include the WebSocket transport or start a listener.

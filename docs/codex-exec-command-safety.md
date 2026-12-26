# Codex command-safety source

Rejentt adapts the following command-classification implementation from [OpenAI Codex commit `68d847b07bcc38a7ca8cbf623f74bb0abefcf962`](https://github.com/openai/codex/tree/68d847b07bcc38a7ca8cbf623f74bb0abefcf962), licensed under Apache-2.0:

```text
OpenAI Codex
Copyright 2025 OpenAI
```

- `codex-rs/shell-command/src/bash.rs`
- `codex-rs/shell-command/src/command_safety/is_dangerous_command.rs`
- `codex-rs/shell-command/src/command_safety/windows_dangerous_commands.rs`
- `codex-rs/shell-command/src/command_safety/powershell_tree_sitter.rs`
- `codex-rs/shell-command/src/command_safety/powershell_tree_sitter_tests.rs` and its `fixtures/powershell_lowering.json` parser regression corpus

The adapted sources use Rejentt's existing shell-selection code and feed only the existing host-owned action permission gate. Heuristic classification cannot grant execution, select a backend, or alter sandbox policy. A rule loaded from the user's private rules directory is an explicit host authorization; only an explicit `allow` rule that matches every lowered command segment can authorize a one-request bypass of Rejentt's managed sandbox. The grant remains bound to the exact task, turn, command, workspace identity and revision, is consumed once, and is rechecked at spawn. A host prompt approval and heuristic `allow` do not set that bypass. An argv that cannot be represented to the classifier is treated as requiring review.

The host-owned command-rule path also adapts the pinned Codex `execpolicy-rules`, `execpolicy` Starlark parser, and shared absolute-path source. A user may place `*.rules` files in `~/.config/rejentt/rules` (or `$XDG_CONFIG_HOME/rejentt/rules`). Prefix rules use Codex syntax:

```starlark
prefix_rule(pattern = ["cargo", "test"], decision = "allow")
prefix_rule(pattern = ["rm", "-f"], decision = "prompt")
prefix_rule(pattern = ["mkfs"], decision = "forbidden")
```

The shared Runtime loads sorted regular user rule files before the model turn and evaluates every lowered command segment with Codex's host-executable resolution. Invalid rule files fail the task before a process can start. An explicit `allow` skips the command prompt and authorizes only the matching command request to use Rejentt's host process path without Rejentt-managed filesystem or network confinement; a later command or a command with an unmatched segment keeps its selected policy. The selected resource policy still applies through the host runner. Caller-owned outer confinement in `external-sandbox` remains in force. Explicit rule prompts follow the `rules` approval category; dangerous-command fallback follows `sandbox_approval`. `forbidden` denies the command. Network rules currently fail closed because Rejentt's network authorization path has not yet been integrated with the upstream network-rule evaluator.

Project rules under a project's `.codex/rules/*.rules` are included only after a private per-user config explicitly marks the matching project path as trusted with `[projects."/absolute/project/path"].trust_level = "trusted"`. The loader checks the exact task workspace first, then its nearest root from the configured `project_root_markers` (default `.git`), matching the pinned Codex lookup precedence. Project entries with no trust level or `untrusted` do not load project rules, and project files cannot set their own trust. Rules load from the project root toward the task workspace; malformed rules or symlinked project rule directories fail the task before a process starts.

The direct grammar and helper dependencies follow the pinned Codex lockfile versions: `tree-sitter` 0.25.10, `tree-sitter-bash` 0.25.1, `tree-sitter-powershell` 0.26.4, `once_cell` 1.21.4, `regex` 1.12.3, `shlex` 1.3.0, and `url` 2.5.9. Their package licenses are included in Cargo's dependency audit; the root Apache-2.0 license remains applicable to Rejentt's own code and notices.

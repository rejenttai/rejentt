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

The adapted sources use Rejentt's existing shell-selection code and feed only the existing host-owned action permission gate. The classifier cannot grant execution, select a backend, authorize a sandbox mode, or alter sandbox policy. An argv that cannot be represented to the classifier is treated as requiring review.

The direct grammar and helper dependencies follow the pinned Codex lockfile versions: `tree-sitter` 0.25.10, `tree-sitter-bash` 0.25.1, `tree-sitter-powershell` 0.26.4, `once_cell` 1.21.4, `regex` 1.12.3, `shlex` 1.3.0, and `url` 2.5.9. Their package licenses are included in Cargo's dependency audit; the root Apache-2.0 license remains applicable to Rejentt's own code and notices.

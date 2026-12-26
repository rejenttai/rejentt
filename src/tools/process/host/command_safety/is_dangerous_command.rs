// Adapted from OpenAI Codex commit 68d847b07bcc38a7ca8cbf623f74bb0abefcf962.
// Apache-2.0; see repository LICENSE and docs/codex-exec-command-safety.md.

use super::bash::{parse_shell_lc_literal_commands, parse_shell_lc_plain_commands};
#[cfg(any(windows, test))]
#[path = "windows_dangerous_commands.rs"]
mod windows_dangerous_commands;

/// The platform whose command semantics should be used for safety checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DangerousCommandPlatform {
    /// POSIX command and path semantics.
    Posix,
    /// Windows command and path semantics.
    #[cfg(any(windows, test))]
    Windows,
}

impl DangerousCommandPlatform {
    /// Returns the platform where the classifier is running.
    pub fn host() -> Self {
        #[cfg(any(windows, test))]
        {
            if cfg!(windows) {
                Self::Windows
            } else {
                Self::Posix
            }
        }
        #[cfg(not(any(windows, test)))]
        {
            Self::Posix
        }
    }
}

/// Identifies the dangerous-command rule matched by a command invocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DangerousCommandMatch {
    /// An `rm` invocation includes the force option.
    ForcedRm,
    /// Another dangerous-command rule matched.
    #[cfg(any(windows, test))]
    Other,
    /// The bounded classifier could not establish a rule match before its limit.
    WrapperLimit,
}

const MAX_DANGEROUS_COMMAND_WRAPPER_DEPTH: usize = 8;

/// Returns the dangerous-command rule matched by an already-tokenized command.
pub fn dangerous_command_match(command: &[String]) -> Option<DangerousCommandMatch> {
    dangerous_command_match_for_platform(command, DangerousCommandPlatform::host())
}

/// Returns the dangerous-command rule matched using the target platform's semantics.
pub fn dangerous_command_match_for_platform(
    command: &[String],
    platform: DangerousCommandPlatform,
) -> Option<DangerousCommandMatch> {
    dangerous_command_match_with_depth(command, /*wrapper_depth*/ 0, platform)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ExecPolicyCommandOrigin {
    Generic,
    #[cfg(any(windows, test))]
    PowerShellLiteral,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ExecPolicyCommands {
    pub(crate) commands: Vec<Vec<String>>,
    pub(crate) origin: ExecPolicyCommandOrigin,
}

/// Lower a command the same way the pinned Codex exec-policy evaluator does:
/// plain POSIX shell command sequences and independent PowerShell statements
/// are checked individually; all other invocations remain one argv.
pub(crate) fn exec_policy_commands(
    command: &[String],
    platform: DangerousCommandPlatform,
) -> Option<ExecPolicyCommands> {
    if command.is_empty() {
        return None;
    }
    // The pinned Codex evaluator first lowers literal POSIX shell commands on
    // every host, then tries the Windows-specific PowerShell parser.
    if let Some(commands) = parse_shell_lc_plain_commands(command) {
        if !commands.is_empty() {
            return Some(ExecPolicyCommands {
                commands,
                origin: ExecPolicyCommandOrigin::Generic,
            });
        }
    }
    #[cfg(not(any(windows, test)))]
    let _ = platform;
    #[cfg(any(windows, test))]
    if platform == DangerousCommandPlatform::Windows {
        if let Some(commands) = windows_dangerous_commands::shell_invocation_commands(command) {
            if !commands.is_empty() {
                return Some(ExecPolicyCommands {
                    commands,
                    origin: ExecPolicyCommandOrigin::PowerShellLiteral,
                });
            }
        }
    }
    Some(ExecPolicyCommands {
        commands: vec![command.to_vec()],
        origin: ExecPolicyCommandOrigin::Generic,
    })
}

/// Keep an actual dangerous match separate from unclassified shell syntax.
pub(crate) fn command_approval_risk_with_origin(
    command: &[String],
    platform: DangerousCommandPlatform,
    origin: ExecPolicyCommandOrigin,
) -> crate::tools::permission_policy::ExecCommandRisk {
    use crate::tools::permission_policy::ExecCommandRisk;
    let matched = match origin {
        ExecPolicyCommandOrigin::Generic if platform == DangerousCommandPlatform::host() => {
            dangerous_command_match(command)
        }
        ExecPolicyCommandOrigin::Generic => dangerous_command_match_for_platform(command, platform),
        #[cfg(any(windows, test))]
        ExecPolicyCommandOrigin::PowerShellLiteral => {
            dangerous_powershell_literal_words_match(command, platform)
        }
    };
    match matched {
        Some(DangerousCommandMatch::WrapperLimit) => return ExecCommandRisk::Unclassified,
        Some(_) => return ExecCommandRisk::Dangerous,
        None => {}
    }
    let unclassified = match origin {
        ExecPolicyCommandOrigin::Generic => shell_invocation_is_unclassified(command, platform),
        #[cfg(any(windows, test))]
        ExecPolicyCommandOrigin::PowerShellLiteral => false,
    };
    if unclassified {
        ExecCommandRisk::Unclassified
    } else {
        ExecCommandRisk::Ordinary
    }
}

/// Return the PowerShell-specific rule matched by a strictly lowered literal command.
#[cfg(any(windows, test))]
pub(crate) fn dangerous_powershell_literal_words_match(
    command: &[String],
    platform: DangerousCommandPlatform,
) -> Option<DangerousCommandMatch> {
    if platform == DangerousCommandPlatform::Windows
        && windows_dangerous_commands::is_dangerous_powershell_literal_words(command)
    {
        Some(DangerousCommandMatch::Other)
    } else {
        None
    }
}

/// Return whether the shell syntax could not be fully classified by the pinned literal parsers.
/// A missing dangerous-command match is not proof that a dynamic command is safe, so callers must
/// keep this result separate from the dangerous match itself.
pub(crate) fn shell_invocation_is_unclassified(
    command: &[String],
    platform: DangerousCommandPlatform,
) -> bool {
    command_is_unclassified(command, 0, platform)
}

fn command_is_unclassified(
    command: &[String],
    wrapper_depth: usize,
    platform: DangerousCommandPlatform,
) -> bool {
    if wrapper_depth > MAX_DANGEROUS_COMMAND_WRAPPER_DEPTH {
        return true;
    }
    let Some(executable) = command.first() else {
        return true;
    };
    let Some(executable) = executable_name_lookup_key(executable, platform) else {
        return true;
    };

    match executable.as_str() {
        "sudo" => {
            let nested = &command[1..];
            if nested
                .first()
                .is_some_and(|argument| argument.starts_with('-'))
            {
                return true;
            }
            return command_is_unclassified(nested, wrapper_depth + 1, platform);
        }
        "env" => {
            let mut command_index = 1;
            while let Some(argument) = command.get(command_index) {
                if argument == "--" {
                    command_index += 1;
                    break;
                }
                if matches!(argument.as_str(), "-i" | "--ignore-environment")
                    || argument
                        .split_once('=')
                        .is_some_and(|(name, _)| !name.is_empty() && !name.starts_with('-'))
                {
                    command_index += 1;
                    continue;
                }
                if argument.starts_with('-') {
                    return true;
                }
                break;
            }
            if command_index == command.len() {
                return false;
            }
            return command_is_unclassified(&command[command_index..], wrapper_depth + 1, platform);
        }
        "trap" => {
            let action_index = if command.get(1).is_some_and(|argument| argument == "--") {
                2
            } else {
                1
            };
            let Some(action) = command.get(action_index) else {
                return false;
            };
            let shell_command = vec!["sh".to_owned(), "-c".to_owned(), action.clone()];
            return command_is_unclassified(&shell_command, wrapper_depth + 1, platform);
        }
        _ => {}
    }

    let lowered = match platform {
        DangerousCommandPlatform::Posix if super::super::shell::is_posix_shell(&command[0]) => {
            if let Some(commands) = parse_shell_lc_plain_commands(command) {
                commands
            } else {
                let Some(analysis) = super::bash::parse_shell_lc_commands_for_safety(command)
                else {
                    return true;
                };
                if analysis.has_dynamic_command_name {
                    return true;
                }
                for command in analysis.commands {
                    if command.has_dynamic_arguments
                        && command.argv.first().is_some_and(|executable| {
                            shell_command_needs_literal_arguments(executable, platform)
                        })
                    {
                        return true;
                    }
                    if command_is_unclassified(&command.argv, wrapper_depth + 1, platform) {
                        return true;
                    }
                }
                return false;
            }
        }
        #[cfg(any(windows, test))]
        DangerousCommandPlatform::Windows
            if windows_dangerous_commands::is_shell_executable(&executable) =>
        {
            let Some(commands) = windows_dangerous_commands::shell_invocation_commands(command)
            else {
                return true;
            };
            commands
        }
        _ => return false,
    };
    lowered
        .iter()
        .any(|command| command_is_unclassified(command, wrapper_depth + 1, platform))
}

fn shell_command_needs_literal_arguments(
    executable: &str,
    platform: DangerousCommandPlatform,
) -> bool {
    let Some(executable) = executable_name_lookup_key(executable, platform) else {
        return true;
    };
    match platform {
        DangerousCommandPlatform::Posix => matches!(
            executable.as_str(),
            "rm" | "sudo"
                | "doas"
                | "su"
                | "env"
                | "trap"
                | "sh"
                | "bash"
                | "zsh"
                | "dash"
                | "ash"
                | "fish"
                | "ksh"
                | "mksh"
                | "csh"
                | "tcsh"
                | "eval"
                | "exec"
                | "command"
                | "source"
                | "xargs"
                | "python"
                | "python2"
                | "python3"
                | "perl"
                | "ruby"
                | "node"
        ),
        #[cfg(any(windows, test))]
        DangerousCommandPlatform::Windows => {
            matches!(
                executable.as_str(),
                "cmd" | "powershell" | "pwsh" | "sudo" | "rm"
            )
        }
    }
}

fn dangerous_command_match_with_depth(
    command: &[String],
    wrapper_depth: usize,
    platform: DangerousCommandPlatform,
) -> Option<DangerousCommandMatch> {
    if wrapper_depth > MAX_DANGEROUS_COMMAND_WRAPPER_DEPTH {
        return Some(DangerousCommandMatch::WrapperLimit);
    }

    if let Some(dangerous_match) =
        dangerous_command_match_for_exec(command, wrapper_depth, platform)
    {
        return Some(dangerous_match);
    }

    // Support shell scripts where any literal command might be dangerous,
    // including commands nested in control flow or substitutions.
    if let Some(dangerous_match) = parse_shell_lc_literal_commands(command).and_then(|commands| {
        commands.iter().find_map(|command| {
            dangerous_command_match_with_depth(command, wrapper_depth + 1, platform)
        })
    }) {
        return Some(dangerous_match);
    }

    #[cfg(any(windows, test))]
    if platform == DangerousCommandPlatform::Windows
        && windows_dangerous_commands::is_dangerous_command_windows(command)
    {
        return Some(DangerousCommandMatch::Other);
    }

    None
}

/// Returns the PowerShell-specific rule matched using the target platform's semantics.
#[cfg(test)]
pub fn dangerous_powershell_words_match(
    command: &[String],
    platform: DangerousCommandPlatform,
) -> Option<DangerousCommandMatch> {
    if platform == DangerousCommandPlatform::Windows {
        windows_dangerous_commands::is_dangerous_powershell_words(command)
            .then_some(DangerousCommandMatch::Other)
    } else {
        None
    }
}

fn executable_name_lookup_key(raw: &str, platform: DangerousCommandPlatform) -> Option<String> {
    match platform {
        DangerousCommandPlatform::Posix => raw
            .rsplit('/')
            .next()
            .filter(|name| !name.is_empty())
            .map(str::to_owned),
        #[cfg(any(windows, test))]
        DangerousCommandPlatform::Windows => {
            let name = raw
                .rsplit(['/', '\\'])
                .next()
                .filter(|name| !name.is_empty())?;
            let name = match name.as_bytes() {
                [drive, b':', ..] if drive.is_ascii_alphabetic() => &name[2..],
                _ => name,
            };
            let name = name.to_ascii_lowercase();
            for suffix in [".exe", ".cmd", ".bat", ".com"] {
                if let Some(stripped) = name.strip_suffix(suffix) {
                    return Some(stripped.to_string());
                }
            }
            (!name.is_empty()).then_some(name)
        }
    }
}

fn dangerous_command_match_for_exec(
    command: &[String],
    wrapper_depth: usize,
    platform: DangerousCommandPlatform,
) -> Option<DangerousCommandMatch> {
    let cmd0 = command
        .first()
        .and_then(|command| executable_name_lookup_key(command, platform));

    match cmd0.as_deref() {
        Some("rm") if rm_args_include_force_option(&command[1..]) => {
            Some(DangerousCommandMatch::ForcedRm)
        }

        // For sudo <cmd>, simply check <cmd>.
        Some("sudo") => {
            dangerous_command_match_with_depth(&command[1..], wrapper_depth + 1, platform)
        }

        // Skip environment assignments before checking the command run by env.
        Some("env") => dangerous_command_match_for_env(command, wrapper_depth, platform),

        // A trap action is shell source stored in the first operand.
        Some("trap") => dangerous_command_match_for_trap(command, wrapper_depth, platform),

        // ── anything else ─────────────────────────────────────────────────
        _ => None,
    }
}

fn dangerous_command_match_for_env(
    command: &[String],
    wrapper_depth: usize,
    platform: DangerousCommandPlatform,
) -> Option<DangerousCommandMatch> {
    let mut command_index = 1;
    while let Some(argument) = command.get(command_index) {
        if argument == "--" {
            command_index += 1;
            break;
        }
        if matches!(argument.as_str(), "-i" | "--ignore-environment")
            || argument
                .split_once('=')
                .is_some_and(|(name, _)| !name.is_empty() && !name.starts_with('-'))
        {
            command_index += 1;
            continue;
        }
        break;
    }
    dangerous_command_match_with_depth(&command[command_index..], wrapper_depth + 1, platform)
}

fn dangerous_command_match_for_trap(
    command: &[String],
    wrapper_depth: usize,
    platform: DangerousCommandPlatform,
) -> Option<DangerousCommandMatch> {
    let mut action_index = 1;
    if command
        .get(action_index)
        .is_some_and(|argument| argument == "--")
    {
        action_index += 1;
    }
    let action = command
        .get(action_index)
        .filter(|action| !action.starts_with('-'))?;
    let shell_command = vec!["sh".to_string(), "-c".to_string(), action.clone()];
    dangerous_command_match_with_depth(&shell_command, wrapper_depth + 1, platform)
}

fn rm_args_include_force_option(args: &[String]) -> bool {
    args.iter()
        .take_while(|arg| arg.as_str() != "--")
        .any(|arg| {
            arg == "--force"
                || arg
                    .strip_prefix('-')
                    .is_some_and(|flags| !flags.starts_with('-') && flags.contains('f'))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn vec_str(items: &[&str]) -> Vec<String> {
        items.iter().map(std::string::ToString::to_string).collect()
    }

    #[test]
    fn rm_rf_is_dangerous() {
        assert_eq!(
            dangerous_command_match(&vec_str(&["rm", "-rf", "/"])),
            Some(DangerousCommandMatch::ForcedRm)
        );
    }

    #[test]
    fn rm_f_is_dangerous() {
        assert_eq!(
            dangerous_command_match(&vec_str(&["rm", "-f", "/"])),
            Some(DangerousCommandMatch::ForcedRm)
        );
    }

    #[test]
    fn forced_rm_variants_are_dangerous() {
        for command in [
            vec_str(&["/bin/rm", "-fr", "/tmp/example"]),
            vec_str(&["rm", "-r", "-f", "/tmp/example"]),
            vec_str(&["rm", "--force", "/tmp/example"]),
            vec_str(&["rm", "/tmp/example", "-f"]),
            vec_str(&["sudo", "rm", "-rf", "/tmp/example"]),
            vec_str(&["env", "TARGET=/tmp/example", "rm", "-rf", "/tmp/example"]),
        ] {
            assert_eq!(
                dangerous_command_match(&command),
                Some(DangerousCommandMatch::ForcedRm),
                "{command:?}"
            );
        }
    }

    #[test]
    fn classification_limit_never_qualifies_for_dangerous_review_exception() {
        let command = std::iter::repeat_n("env", MAX_DANGEROUS_COMMAND_WRAPPER_DEPTH + 1)
            .chain(["printf", "ok"])
            .map(str::to_owned)
            .collect::<Vec<_>>();
        assert_eq!(
            command_approval_risk_with_origin(
                &command,
                DangerousCommandPlatform::Posix,
                ExecPolicyCommandOrigin::Generic,
            ),
            crate::tools::permission_policy::ExecCommandRisk::Unclassified,
        );
    }

    #[test]
    fn deeply_nested_command_wrappers_fail_closed() {
        for (depth, expected) in [
            (
                MAX_DANGEROUS_COMMAND_WRAPPER_DEPTH,
                DangerousCommandMatch::ForcedRm,
            ),
            (
                MAX_DANGEROUS_COMMAND_WRAPPER_DEPTH + 1,
                DangerousCommandMatch::WrapperLimit,
            ),
        ] {
            let command = std::iter::repeat_n("env", depth)
                .chain(["rm", "-rf", "/tmp/example"])
                .map(str::to_owned)
                .collect::<Vec<_>>();

            assert_eq!(dangerous_command_match(&command), Some(expected));
        }
    }

    #[test]
    fn forced_rm_in_complex_shell_syntax_is_dangerous() {
        for script in [
            "printf x | rm -rf /tmp/example",
            "if test -d /tmp/example; then rm --force /tmp/example; fi",
            "rm -rf \"$TARGET\" >/dev/null",
            "for target in /tmp/a /tmp/b; do rm -r -f \"$target\"; done",
            "echo \"$(rm -rf /tmp/example)\"",
            "bash -c 'rm -rf /tmp/example'",
            "trap 'rm -rf /tmp/example' EXIT",
            "for a in '-C5a25KeRr' '--' '--json' '--bogus'; do HOME=$(mktemp -d) MDE_URL=http://127.0.0.1:1 MDE_TOKEN=x node cli/mde.cjs ls \"$a\" >/tmp/mde-review-out 2>/tmp/mde-review-err; code=$?; printf '%s\\t%s\\t%s\\n' \"$a\" \"$code\" \"$(tr '\\n' ' ' </tmp/mde-review-err)\"; rm -rf \"$HOME\"; done",
        ] {
            let command = vec_str(&["bash", "-lc", script]);
            assert_eq!(
                dangerous_command_match(&command),
                Some(DangerousCommandMatch::ForcedRm),
                "{script}"
            );
        }
    }

    #[test]
    fn non_forced_or_non_literal_rm_is_not_dangerous() {
        for command in [
            vec_str(&["rm", "-r", "/tmp/example"]),
            vec_str(&["rm", "--", "-f"]),
            vec_str(&["bash", "-lc", "echo 'rm -rf /tmp/example'"]),
            vec_str(&["bash", "-lc", "cmd=rm; $cmd -rf /tmp/example"]),
            vec_str(&["bash", "-lc", "if then rm -rf /tmp/example"]),
            vec_str(&["env", "TARGET=/tmp/example", "rm", "-r", "/tmp/example"]),
            vec_str(&["bash", "-lc", "trap 'echo rm -rf /tmp/example' EXIT"]),
        ] {
            assert_eq!(dangerous_command_match(&command), None, "{command:?}");
        }
    }

    #[test]
    fn direct_powershell_words_return_other_match_on_windows() {
        let command = vec_str(&["Remove-Item", "test", "-Force"]);

        if cfg!(windows) {
            assert_eq!(
                dangerous_powershell_words_match(&command, DangerousCommandPlatform::host()),
                Some(DangerousCommandMatch::Other)
            );
        } else {
            assert_eq!(
                dangerous_powershell_words_match(&command, DangerousCommandPlatform::host()),
                None
            );
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn posix_host_keeps_powershell_invocation_as_generic_argv() {
        let command = vec_str(&["pwsh", "-Command", "Get-Location"]);
        let lowered = exec_policy_commands(&command, DangerousCommandPlatform::host())
            .expect("non-empty command has policy argv");
        assert_eq!(lowered.origin, ExecPolicyCommandOrigin::Generic);
        assert_eq!(lowered.commands, vec![command]);
        assert_eq!(
            command_approval_risk_with_origin(
                &lowered.commands[0],
                DangerousCommandPlatform::host(),
                lowered.origin,
            ),
            crate::tools::permission_policy::ExecCommandRisk::Ordinary
        );
    }

    #[test]
    fn exec_policy_lowering_uses_codex_shell_order_and_preserves_powershell_heuristics() {
        let bash = vec_str(&["bash", "-lc", "printf ok && rm -f /tmp/example"]);
        let lowered = exec_policy_commands(&bash, DangerousCommandPlatform::Windows)
            .expect("non-empty command has policy argv");
        assert_eq!(lowered.origin, ExecPolicyCommandOrigin::Generic);
        assert_eq!(
            lowered.commands,
            vec![
                vec_str(&["printf", "ok"]),
                vec_str(&["rm", "-f", "/tmp/example"])
            ]
        );

        let powershell = vec_str(&["pwsh.exe", "-Command", "Remove-Item -Force target"]);
        let lowered = exec_policy_commands(&powershell, DangerousCommandPlatform::Windows)
            .expect("non-empty command has policy argv");
        assert_eq!(lowered.origin, ExecPolicyCommandOrigin::PowerShellLiteral);
        assert_eq!(
            lowered.commands,
            vec![vec_str(&["Remove-Item", "-Force", "target"])]
        );
        assert_eq!(
            command_approval_risk_with_origin(
                &lowered.commands[0],
                DangerousCommandPlatform::Windows,
                lowered.origin,
            ),
            crate::tools::permission_policy::ExecCommandRisk::Dangerous
        );
    }

    #[test]
    fn dynamic_shell_words_are_unclassified_even_without_a_dangerous_literal_match() {
        let command = vec_str(&["bash", "-lc", "cmd=rm; $cmd -rf /tmp/example"]);
        assert_eq!(dangerous_command_match(&command), None);
        assert!(shell_invocation_is_unclassified(
            &command,
            DangerousCommandPlatform::Posix
        ));

        let literal = vec_str(&["bash", "-lc", "printf ok"]);
        assert!(!shell_invocation_is_unclassified(
            &literal,
            DangerousCommandPlatform::Posix
        ));

        let wrapped_dynamic = vec_str(&["env", "bash", "-lc", "cmd=rm; $cmd -rf /tmp/example"]);
        assert_eq!(dangerous_command_match(&wrapped_dynamic), None);
        assert!(shell_invocation_is_unclassified(
            &wrapped_dynamic,
            DangerousCommandPlatform::Posix
        ));

        let env_option = vec_str(&["env", "-u", "PATH", "rm", "-rf", "/tmp/example"]);
        assert!(shell_invocation_is_unclassified(
            &env_option,
            DangerousCommandPlatform::Posix
        ));

        let dynamic_rm_arguments = vec_str(&["bash", "-lc", "rm \"$targets\""]);
        assert!(shell_invocation_is_unclassified(
            &dynamic_rm_arguments,
            DangerousCommandPlatform::Posix
        ));

        let literal_control_flow =
            vec_str(&["sh", "-c", "sleep 30 & echo $! > '/tmp/child.pid'; wait"]);
        assert!(!shell_invocation_is_unclassified(
            &literal_control_flow,
            DangerousCommandPlatform::Posix
        ));
    }
}

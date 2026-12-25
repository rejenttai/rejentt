use crate::agent_loop::WorkspaceAction;
use crate::tools::permission_policy::{SandboxMode, TaskExecutionPolicy};
use std::fs::OpenOptions;
use std::io::{self, Read, Write};

trait ReadWrite: Read + Write {}

impl<T: Read + Write> ReadWrite for T {}

pub(crate) struct OfflinePermissionPrompter {
    enabled: bool,
}

#[cfg(all(
    any(test, feature = "linked-managed-runtime-qualification"),
    target_os = "linux",
    feature = "explicit-proxy-host-fixture"
))]
mod network_approval;
#[cfg(all(test, target_os = "linux", feature = "explicit-proxy-host-fixture"))]
pub(crate) use network_approval::NetworkApprovalHostTurn;
#[cfg(all(target_os = "linux", feature = "linked-managed-runtime-qualification"))]
pub(crate) use network_approval::{NetworkApprovalOwnerPump, NetworkOwnerHandler};

impl OfflinePermissionPrompter {
    pub(crate) fn new(enabled: bool) -> Self {
        Self { enabled }
    }

    pub(super) fn confirm(
        &mut self,
        action: &WorkspaceAction,
        policy: TaskExecutionPolicy,
    ) -> io::Result<bool> {
        if !self.enabled {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "the frontend has no approval channel",
            ));
        }
        #[cfg(unix)]
        {
            let mut terminal = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
            confirm_task_action_with_terminal(Some(&mut terminal), action, policy)
        }
        #[cfg(windows)]
        {
            use std::io::IsTerminal;
            let input = io::stdin();
            let output = io::stderr();
            if !input.is_terminal() || !output.is_terminal() {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "no controlling terminal is available",
                ));
            }
            let mut terminal = TerminalPair { input, output };
            confirm_task_action_with_terminal(Some(&mut terminal), action, policy)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = (action, policy);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "interactive approval is unsupported on this platform",
            ))
        }
    }
}

#[cfg(windows)]
struct TerminalPair<R, W> {
    input: R,
    output: W,
}

#[cfg(windows)]
impl<R: Read, W> Read for TerminalPair<R, W> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.input.read(buffer)
    }
}

#[cfg(windows)]
impl<R, W: Write> Write for TerminalPair<R, W> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.output.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

fn write_direct_argv_intent(
    terminal: &mut dyn ReadWrite,
    executable: &str,
    arguments: &[String],
    working_directory: &str,
) -> io::Result<()> {
    writeln!(terminal, "Executable: {executable}")?;
    writeln!(terminal, "Arguments (passed directly, one item per line):")?;
    for (index, argument) in arguments.iter().enumerate() {
        writeln!(
            terminal,
            "  [{index}] \"{}\"",
            escape_terminal_argument(argument)
        )?;
    }
    writeln!(
        terminal,
        "Workspace-relative working directory: \"{}\"",
        escape_terminal_argument(working_directory)
    )
}

fn confirm_task_action_with_terminal(
    terminal: Option<&mut dyn ReadWrite>,
    action: &WorkspaceAction,
    policy: TaskExecutionPolicy,
) -> io::Result<bool> {
    let Some(terminal) = terminal else {
        return Err(io::Error::new(
            io::ErrorKind::NotConnected,
            "no controlling terminal is available",
        ));
    };
    match action {
        WorkspaceAction::OfflineReadOnlyExec { request } => {
            use crate::tools::process::SandboxExecutable;
            let executable = match request.executable() {
                SandboxExecutable::Cargo => "cargo",
                SandboxExecutable::Rustc => "rustc",
            };
            if let Some(destination) = request.managed_connect() {
                writeln!(
                    terminal,
                    "Approve one sandboxed process action with this exact managed TCP destination?"
                )?;
                writeln!(
                    terminal,
                    "Only HTTP CONNECT to {}:{} is routed; direct egress and every other destination are denied.",
                    destination.hostname(),
                    destination.port()
                )?;
            } else if request.network() == rejentt_sandbox::NetworkRequirement::IsolatedLoopback {
                writeln!(
                    terminal,
                    "Approve one sandboxed process action with isolated IPv4/IPv6 loopback only?"
                )?;
                writeln!(
                    terminal,
                    "External network access is unavailable; the host loopback is isolated."
                )?;
            } else {
                writeln!(terminal, "Approve one sandboxed offline process action?")?;
            }
            write_direct_argv_intent(
                terminal,
                executable,
                request.arguments(),
                request.working_directory(),
            )?;
        }
        WorkspaceAction::OfflineBoundedWorkspaceExec { request } => {
            let requirements = request.requirements();
            let executable = match requirements.executable() {
                crate::SandboxExecutable::Cargo => "cargo",
                crate::SandboxExecutable::Rustc => "rustc",
            };
            writeln!(
                terminal,
                "Approve one offline process in a temporary workspace copy?"
            )?;
            writeln!(terminal, "The action can write to the temporary copy, not the original workspace. The copy is discarded; there is no network access.")?;
            write_direct_argv_intent(
                terminal,
                executable,
                requirements.arguments(),
                requirements.working_directory(),
            )?;
        }
        WorkspaceAction::OfflineCargoTest { test_filter } => {
            writeln!(
                terminal,
                "Approve one fixed sandboxed offline Cargo test action?"
            )?;
            match test_filter {
                Some(filter) => writeln!(
                    terminal,
                    "Exact test filter: \"{}\"",
                    escape_terminal_argument(filter)
                )?,
                None => writeln!(terminal, "Exact test filter: none")?,
            }
        }
        WorkspaceAction::ExecCommand { request } => {
            if policy.sandbox == SandboxMode::DangerFullAccess {
                writeln!(terminal, "Approve one danger-full-access host command?")?;
                writeln!(terminal, "This command is not confined by Rejentt's native sandbox; the separate task-level confirmation has already been completed.")?;
            } else {
                writeln!(
                    terminal,
                    "Approve one command under the selected native sandbox?"
                )?;
                writeln!(
                    terminal,
                    "Filesystem: {}; network: {}.",
                    policy.sandbox.as_str(),
                    policy.network.as_str()
                )?;
            }
            writeln!(terminal, "{}", request.approval_summary().escape_debug())?;
        }
        WorkspaceAction::WriteStdin {
            session_id, chars, ..
        } => {
            writeln!(terminal, "Approve input to process session {session_id}?")?;
            writeln!(terminal, "Input: {}", escape_terminal_argument(chars))?;
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "action is not an offline process profile request",
            ));
        }
    }
    write!(terminal, "Type yes to approve this action only: ")?;
    terminal.flush()?;
    let mut answer = Vec::with_capacity(4);
    let mut byte = [0_u8; 1];
    while answer.len() < 16 {
        match terminal.read(&mut byte)? {
            0 => break,
            _ if byte[0] == b'\n' => break,
            _ if byte[0] == b'\r' => continue,
            _ => answer.push(byte[0]),
        }
    }
    Ok(answer.eq_ignore_ascii_case(b"yes"))
}

#[cfg(test)]
fn confirm_offline_profile_action_with_terminal(
    terminal: Option<&mut dyn ReadWrite>,
    action: &WorkspaceAction,
) -> io::Result<bool> {
    confirm_task_action_with_terminal(terminal, action, TaskExecutionPolicy::default())
}

fn escape_terminal_argument(value: &str) -> String {
    value.escape_debug().to_string()
}

#[cfg(test)]
mod offline_profile_prompt_tests {
    use super::confirm_offline_profile_action_with_terminal;
    use crate::agent_loop::WorkspaceAction;
    use crate::tools::process::{OfflineReadOnlyExecRequest, SandboxExecutable};
    use std::io::{self, Cursor, Read, Write};

    struct ScriptedTerminal {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl Read for ScriptedTerminal {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.input.read(buffer)
        }
    }

    impl Write for ScriptedTerminal {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.output.extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn direct_argv_prompt_shows_each_escaped_argument_and_requires_exact_yes() {
        let request = OfflineReadOnlyExecRequest::new(
            SandboxExecutable::Cargo,
            vec!["test".to_owned(), "line\"quote\\slash".to_owned()],
            "crates/example",
        )
        .expect("valid direct-argv fixture");
        let action = WorkspaceAction::OfflineReadOnlyExec { request };
        let mut terminal = ScriptedTerminal {
            input: Cursor::new(b"yes\n".to_vec()),
            output: Vec::new(),
        };

        assert!(
            confirm_offline_profile_action_with_terminal(Some(&mut terminal), &action).unwrap()
        );
        let prompt = String::from_utf8(terminal.output).unwrap();
        assert!(prompt.contains("Executable: cargo"));
        assert!(prompt.contains("[0] \"test\""));
        assert!(prompt.contains(r#"line\"quote\\slash"#));
        assert!(prompt.contains("Workspace-relative working directory: \"crates/example\""));
        assert!(!prompt.contains(r#"line"quote\slash"#));
    }

    #[test]
    fn bounded_workspace_prompt_distinguishes_copy_writes_and_exact_arguments() {
        let action = WorkspaceAction::OfflineBoundedWorkspaceExec {
            request: crate::OfflineBoundedWorkspaceExecRequest::new(
                SandboxExecutable::Cargo,
                vec!["check".into()],
                "nested/project",
            )
            .unwrap(),
        };
        let mut terminal = ScriptedTerminal {
            input: Cursor::new(b"yes\n".to_vec()),
            output: Vec::new(),
        };
        assert!(
            confirm_offline_profile_action_with_terminal(Some(&mut terminal), &action).unwrap()
        );
        let prompt = String::from_utf8(terminal.output).unwrap();
        for detail in [
            "temporary copy, not the original",
            "discarded",
            "no network",
            "nested/project",
            "check",
        ] {
            assert!(prompt.contains(detail), "missing {detail}");
        }
    }

    #[test]
    fn isolated_loopback_prompt_names_scope_and_denies_external_network() {
        let request = OfflineReadOnlyExecRequest::new_isolated_loopback(
            SandboxExecutable::Cargo,
            vec!["check".to_owned()],
            ".",
        )
        .expect("valid isolated-loopback request");
        let action = WorkspaceAction::OfflineReadOnlyExec { request };
        let mut terminal = ScriptedTerminal {
            input: Cursor::new(b"yes\n".to_vec()),
            output: Vec::new(),
        };

        assert!(
            confirm_offline_profile_action_with_terminal(Some(&mut terminal), &action).unwrap()
        );
        let prompt = String::from_utf8(terminal.output).unwrap();
        assert!(prompt.contains("isolated IPv4/IPv6 loopback only"));
        assert!(prompt.contains("External network access is unavailable"));
        assert!(prompt.contains("host loopback is isolated"));
    }

    #[test]
    fn unavailable_terminal_and_decline_do_not_approve_an_action() {
        let action = WorkspaceAction::OfflineCargoTest {
            test_filter: Some("exact_case".to_owned()),
        };
        assert!(confirm_offline_profile_action_with_terminal(None, &action).is_err());
        let mut terminal = ScriptedTerminal {
            input: Cursor::new(b"no\n".to_vec()),
            output: Vec::new(),
        };
        assert!(
            !confirm_offline_profile_action_with_terminal(Some(&mut terminal), &action).unwrap()
        );
        assert!(String::from_utf8(terminal.output)
            .unwrap()
            .contains("Exact test filter: \"exact_case\""));
    }
}

#[cfg(test)]
mod sandboxed_command_prompt_tests {
    use super::confirm_task_action_with_terminal;
    use crate::agent_loop::WorkspaceAction;
    use crate::tools::permission_policy::{ApprovalPolicy, TaskExecutionPolicy};
    use crate::tools::process::HostProcessRequest;
    use std::io::{self, Cursor, Read, Write};

    struct ScriptedTerminal {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }

    impl Read for ScriptedTerminal {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.input.read(buffer)
        }
    }

    impl Write for ScriptedTerminal {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.output.extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn sandboxed_exec_prompt_discloses_command_and_selected_policy_before_one_shot_approval() {
        let request = HostProcessRequest::new_shell(
            "cargo test --lib".into(),
            Some("crates/example".into()),
            Some("sh".into()),
            Some(false),
        )
        .unwrap();
        let action = WorkspaceAction::ExecCommand { request };
        let mut terminal = ScriptedTerminal {
            input: Cursor::new(b"yes\n".to_vec()),
            output: Vec::new(),
        };

        assert!(confirm_task_action_with_terminal(
            Some(&mut terminal),
            &action,
            TaskExecutionPolicy::for_approval(ApprovalPolicy::OnRequest),
        )
        .unwrap());
        let prompt = String::from_utf8(terminal.output).unwrap();
        assert!(prompt.contains("workspace-write; network: restricted"));
        assert!(prompt.contains("cargo test --lib"));
        assert!(prompt.contains("crates/example"));
        assert!(prompt.contains("Type yes to approve this action only"));
    }

    #[test]
    fn sandboxed_exec_without_a_terminal_cannot_be_approved() {
        let action = WorkspaceAction::ExecCommand {
            request: HostProcessRequest::new_shell("true".into(), None, None, None).unwrap(),
        };
        assert!(confirm_task_action_with_terminal(
            None,
            &action,
            TaskExecutionPolicy::for_approval(ApprovalPolicy::OnRequest),
        )
        .is_err());
    }
}

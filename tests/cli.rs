#[path = "cli/commands.rs"]
mod commands;
#[path = "cli/context.rs"]
mod context;
#[path = "cli/task_actions.rs"]
mod task_actions;
#[path = "cli/task_checkpoints.rs"]
mod task_checkpoints;
#[path = "cli/task_configuration.rs"]
mod task_configuration;
#[path = "cli/task_events.rs"]
mod task_events;
#[path = "cli/task_history.rs"]
mod task_history;
#[path = "../src/test_support.rs"]
mod test_support;
#[path = "cli/workspace_commands.rs"]
mod workspace_commands;
use std::fs;
use std::io::{Read, Write};
use std::ops::{Deref, DerefMut};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};
use test_support::TempDir;

const MAX_FILE_SIZE: usize = 1024 * 1024;
const MAX_TASK_ACTION_LINE_BYTES: usize = MAX_FILE_SIZE + 4096;

struct TestCommand {
    command: Command,
    _config_root: TempDir,
}

impl Deref for TestCommand {
    type Target = Command;

    fn deref(&self) -> &Self::Target {
        &self.command
    }
}

impl DerefMut for TestCommand {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.command
    }
}

fn command(cwd: Option<&Path>, args: &[&str]) -> TestCommand {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rejentt"));
    if let Some(directory) = cwd {
        command.current_dir(directory);
    }
    // Keep every test independent of a configuration file on the machine that
    // runs it; tests that exercise configuration set their own path afterward.
    let isolated_config_root = TempDir::with_prefix("rejentt-cli-test-config-");
    command.env(
        "REJENTT_CONFIG",
        isolated_config_root.path().join("config.toml"),
    );
    command.env(
        "XDG_CONFIG_HOME",
        isolated_config_root.path().join("xdg-config"),
    );
    command.env("HOME", isolated_config_root.path().join("home"));
    command.env("USERPROFILE", isolated_config_root.path().join("home"));
    command.args(args);
    TestCommand {
        command,
        _config_root: isolated_config_root,
    }
}

fn run(cwd: Option<&Path>, args: &[&str]) -> Output {
    command(cwd, args).output().expect("run Rejentt")
}

fn run_with_input(cwd: &Path, args: &[&str], input: &[u8]) -> Output {
    run_with_input_inner(cwd, args, input, false)
}

fn run_with_input_allowing_early_close(cwd: &Path, args: &[&str], input: &[u8]) -> Output {
    run_with_input_inner(cwd, args, input, true)
}

fn run_with_input_inner(
    cwd: &Path,
    args: &[&str],
    input: &[u8],
    allow_broken_pipe: bool,
) -> Output {
    let mut command = command(Some(cwd), args);
    let mut child: Child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start Rejentt");
    let write = child.stdin.take().expect("piped stdin").write_all(input);
    match write {
        Ok(()) => {}
        Err(error) if allow_broken_pipe && error.kind() == std::io::ErrorKind::BrokenPipe => {}
        Err(error) => panic!("write test input to {args:?}: {error}"),
    }
    child.wait_with_output().expect("wait for Rejentt")
}

fn run_with_input_before_deadline(cwd: &Path, args: &[&str], input: &[u8]) -> Output {
    let mut command = command(Some(cwd), args);
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start bounded Rejentt process");
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(input)
        .expect("write test input");

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if child.try_wait().expect("poll Rejentt process").is_some() {
            return child
                .wait_with_output()
                .expect("collect bounded Rejentt output");
        }
        if Instant::now() >= deadline {
            child.kill().expect("terminate timed-out Rejentt process");
            let status = child.wait().expect("reap timed-out Rejentt process");
            panic!("Rejentt process exceeded its 10-second limit: {status}");
        }
        thread::sleep(Duration::from_millis(10));
    }
}

struct KillOnDrop {
    child: Child,
    // Interactive children use the private config and HOME throughout
    // durable process admission and settlement, not just at spawn.
    _config_root: TempDir,
}

impl KillOnDrop {
    fn spawn(test_command: TestCommand) -> std::io::Result<Self> {
        let TestCommand {
            mut command,
            _config_root,
        } = test_command;
        let child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        Ok(Self {
            child,
            _config_root,
        })
    }
}

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        // The owned config root is dropped only after the child is reaped.
    }
}

#[derive(Clone, Copy)]
enum TaskCliStream {
    Stdout,
    Stderr,
}

enum TaskCliOutput {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
}

fn read_task_cli_until_prompt(
    receiver: &Receiver<TaskCliOutput>,
    stdout: &mut Vec<u8>,
    stderr: &mut Vec<u8>,
    action: usize,
    expected_output_lines: usize,
) {
    let prompt = format!("action {action}/6> ");
    while !stderr.ends_with(prompt.as_bytes())
        || stdout.iter().filter(|byte| **byte == b'\n').count() < expected_output_lines
    {
        let message = receiver
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or_else(|cause| {
                panic!("receive CLI output before the next action prompt: {cause}; stdout: {:?}; stderr: {:?}",
                    String::from_utf8_lossy(&stdout[stdout.len().saturating_sub(4096)..]),
                    String::from_utf8_lossy(&stderr[stderr.len().saturating_sub(4096)..]))
            });
        match message {
            TaskCliOutput::Stdout(bytes) => stdout.extend(bytes),
            TaskCliOutput::Stderr(bytes) => stderr.extend(bytes),
        }
    }

    let expected_prompts = (1..=action)
        .map(|number| format!("action {number}/6> "))
        .collect::<String>();
    assert_eq!(String::from_utf8_lossy(stderr), expected_prompts);
}

fn read_task_cli_until_stdout_contains(
    receiver: &Receiver<TaskCliOutput>,
    stdout: &mut Vec<u8>,
    stderr: &mut Vec<u8>,
    expected: &str,
) {
    while !String::from_utf8_lossy(stdout).contains(expected) {
        let message = receiver
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or_else(|cause| {
                panic!(
                    "receive expected CLI output: {cause}; stdout: {:?}; stderr: {:?}",
                    String::from_utf8_lossy(&stdout[stdout.len().saturating_sub(4096)..]),
                    String::from_utf8_lossy(&stderr[stderr.len().saturating_sub(4096)..])
                )
            });
        match message {
            TaskCliOutput::Stdout(bytes) => stdout.extend(bytes),
            TaskCliOutput::Stderr(bytes) => stderr.extend(bytes),
        }
    }
}

fn spawn_task_cli_output_readers(
    child: &mut Child,
) -> (Receiver<TaskCliOutput>, Vec<thread::JoinHandle<()>>) {
    let streams: [(TaskCliStream, Box<dyn Read + Send>); 2] = [
        (
            TaskCliStream::Stdout,
            Box::new(child.stdout.take().expect("piped stdout")),
        ),
        (
            TaskCliStream::Stderr,
            Box::new(child.stderr.take().expect("piped stderr")),
        ),
    ];
    let (sender, receiver) = mpsc::channel();
    let mut reader_threads = Vec::new();
    for (stream, mut pipe) in streams {
        let sender = sender.clone();
        reader_threads.push(thread::spawn(move || {
            let mut buffer = [0_u8; 512];
            loop {
                match pipe.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(length) => {
                        let message = match stream {
                            TaskCliStream::Stdout => {
                                TaskCliOutput::Stdout(buffer[..length].to_vec())
                            }
                            TaskCliStream::Stderr => {
                                TaskCliOutput::Stderr(buffer[..length].to_vec())
                            }
                        };
                        if sender.send(message).is_err() {
                            break;
                        }
                    }
                }
            }
        }));
    }
    drop(sender);
    (receiver, reader_threads)
}

fn stdout(output: &Output) -> &str {
    std::str::from_utf8(&output.stdout).expect("UTF-8 stdout")
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

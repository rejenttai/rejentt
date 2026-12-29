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
    _config_root: TempDir,
}

impl TestCommand {
    fn spawn_live(mut self) -> std::io::Result<KillOnDrop> {
        let child = self
            .command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        Ok(KillOnDrop {
            child,
            _config_root: self._config_root,
        })
    }
}

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if thread::panicking() {
            eprintln!(
                "live CLI child status at panic: {:?}",
                self.child.try_wait()
            );
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        // The isolated owner configuration stays available until the child
        // has been reaped. Dropping it earlier races its authority checks.
    }
}

#[test]
fn live_command_retains_isolated_configuration_until_reaped() {
    let workspace = TempDir::new();
    let command = command(
        Some(workspace.path()),
        &[
            "task",
            "--no-config",
            "--goal",
            "live fixture lifetime",
            "--max-actions",
            "6",
        ],
    );
    let config_root = command._config_root.path().to_owned();
    let mut live = command.spawn_live().expect("start live Rejentt");
    let mut input = live.child.stdin.take().expect("piped stdin");
    let (receiver, readers) = spawn_task_cli_output_readers(&mut live.child);
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    read_task_cli_until_prompt(&receiver, &mut stdout, &mut stderr, 1, 0);
    let markers: Vec<_> = fs::read_dir(config_root.join("home/.config/rejentt/sessions"))
        .expect("live child acquired its workspace lifetime")
        .map(|entry| entry.expect("read lifetime entry").path())
        .filter(|path| {
            path.extension()
                .is_some_and(|ext| ext == "process-workspace")
        })
        .collect();
    assert_eq!(markers.len(), 1);
    let marker = &markers[0];
    // The standalone host holds the exact live V2 owner record with no
    // unresolved promotion. Do not accept legacy, malformed, or partial
    // markers, and keep the same ownership through the live action.
    let pending = fs::read_to_string(marker).unwrap();
    let owner = pending
        .strip_prefix("REJENTT_WORKSPACE_PROCESS_PENDING_V2 ")
        .and_then(|record| record.strip_suffix(" none\n"))
        .and_then(|owner| uuid::Uuid::parse_str(owner).ok())
        .expect("canonical V2 workspace owner with no promotion");
    assert!(!owner.is_nil());
    assert_eq!(
        pending,
        format!("REJENTT_WORKSPACE_PROCESS_PENDING_V2 {owner} none\n")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let root = fs::metadata(workspace.path()).unwrap();
        assert_eq!(
            marker.file_name().unwrap(),
            std::ffi::OsStr::new(&format!(
                "workspace-{:016x}-{:016x}.process-workspace",
                root.dev(),
                root.ino()
            ))
        );
    }
    input.write_all(b"create first.txt marker\n").unwrap();
    input.flush().unwrap();
    read_task_cli_until_prompt(&receiver, &mut stdout, &mut stderr, 2, 2);
    assert_eq!(
        fs::read_to_string(workspace.path().join("first.txt")).unwrap(),
        "marker"
    );
    assert_eq!(fs::read_to_string(marker).unwrap(), pending);
    input.write_all(b"complete done\n").unwrap();
    drop(input);
    let status = live.child.wait().expect("reap live Rejentt");
    for message in receiver {
        match message {
            TaskCliOutput::Stdout(bytes) => stdout.extend(bytes),
            TaskCliOutput::Stderr(bytes) => stderr.extend(bytes),
        }
    }
    for reader in readers {
        reader.join().expect("join CLI output reader");
    }
    assert!(status.success(), "{}", String::from_utf8_lossy(&stderr));
    assert_eq!(
        fs::read_to_string(marker).unwrap(),
        "REJENTT_PROCESS_LIFETIME_CLEAR_V1\n"
    );
    drop(live);
    assert!(!config_root.exists());
}

fn output_tail(bytes: &[u8]) -> String {
    String::from_utf8_lossy(&bytes[bytes.len().saturating_sub(4096)..]).into_owned()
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
            .unwrap_or_else(|error| {
                panic!(
                    "receive CLI output before action {action} prompt: {error}; stdout tail: {:?}; stderr tail: {:?}",
                    output_tail(stdout),
                    output_tail(stderr)
                )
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
            .unwrap_or_else(|error| {
                panic!(
                    "receive expected CLI output {expected:?}: {error}; stdout tail: {:?}; stderr tail: {:?}",
                    output_tail(stdout),
                    output_tail(stderr)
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

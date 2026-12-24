use super::{
    options, read_repository_context_json, run_task_with_endpoint, run_task_with_selection_loader,
    runner, stream_text_preflight_error, RepositoryContextReadError, TaskCancellationSignal,
    TaskHost,
};
use crate::task_lifecycle::{TaskSession, TaskState, TurnActivitySummary, TurnOutcome, TurnState};
#[cfg(target_os = "linux")]
use crate::test_support::{lock_environment, RestoreEnvironmentVariable};
use serde_json::{json, Value};
use std::cell::Cell;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Cursor, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::thread::{self, JoinHandle};

#[path = "task_tests/context.rs"]
mod context;
#[path = "task_tests/task_cli.rs"]
mod task_cli;
#[path = "task_tests/text_stream.rs"]
mod text_stream;
#[path = "task_tests/verified.rs"]
mod verified;

struct TempWorkspace {
    root: PathBuf,
    _directory: crate::test_support::TempDir,
    workspace: PathBuf,
}

impl TempWorkspace {
    fn new() -> Self {
        let root = crate::test_support::TempDir::with_prefix("rejentt-verified-cli-");
        let workspace = root.path().join("workspace");
        fs::create_dir_all(&workspace).expect("create fixture workspace");
        Self {
            root: root.path().to_path_buf(),
            _directory: root,
            workspace: workspace.to_path_buf(),
        }
    }

    fn path(&self) -> &Path {
        &self.workspace
    }
}

#[cfg(target_os = "linux")]
fn create_offline_profile_roots(base: &Path) -> (PathBuf, PathBuf) {
    let toolchain = base.join("trusted-toolchain");
    fs::create_dir_all(toolchain.join("bin")).expect("create toolchain bin");
    for executable in ["cargo", "rustc"] {
        fs::write(toolchain.join("bin").join(executable), b"\x7fELF")
            .expect("create ELF identity fixture");
    }
    let registry = base.join("trusted-registry");
    fs::create_dir_all(&registry).expect("create offline registry");
    (toolchain, registry)
}

fn model_tool(name: &str, arguments: Value) -> String {
    json!({
        "message": {
            "role": "assistant",
            "tool_calls": [{"function": {"name": name, "arguments": arguments}}]
        }
    })
    .to_string()
}

fn model_tools(calls: Vec<(&str, Value)>) -> String {
    json!({
        "message": {
            "role": "assistant",
            "tool_calls": calls
                .into_iter()
                .map(|(name, arguments)| json!({"function": {"name": name, "arguments": arguments}}))
                .collect::<Vec<_>>()
        }
    })
    .to_string()
}

fn model_text(content: &str) -> String {
    json!({"message":{"role":"assistant","content":content}}).to_string()
}

fn mock_server(responses: Vec<String>) -> (SocketAddr, JoinHandle<Vec<Vec<u8>>>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind local model fixture");
    let address = listener.local_addr().expect("read model fixture address");
    let handle = thread::spawn(move || {
        responses
            .into_iter()
            .map(|body| {
                let (mut stream, _) = listener.accept().expect("accept model request");
                let request = read_request(&mut stream);
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .expect("write model fixture response");
                request
            })
            .collect()
    });
    (address, handle)
}

fn read_request(stream: &mut TcpStream) -> Vec<u8> {
    let mut request = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let count = stream.read(&mut chunk).expect("read model request");
        if count == 0 {
            break;
        }
        request.extend_from_slice(&chunk[..count]);
        let Some(header_end) = request.windows(4).position(|bytes| bytes == b"\r\n\r\n") else {
            continue;
        };
        let headers = String::from_utf8_lossy(&request[..header_end]);
        let content_length = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .expect("model request content length");
        if request.len() >= header_end + 4 + content_length {
            break;
        }
    }
    request
}

fn verified_args(workspace: &Path, max_actions: &str, file: &str) -> Vec<OsString> {
    let mut args = vec![
        "--goal",
        "Create the requested output",
        "--max-actions",
        max_actions,
        "--workspace",
    ]
    .into_iter()
    .map(OsString::from)
    .collect::<Vec<_>>();
    args.push(workspace.as_os_str().to_owned());
    args.extend(
        [
            "--model",
            "fixture-model",
            "--verified",
            "--verify-file",
            file,
        ]
        .into_iter()
        .map(OsString::from),
    );
    args
}

fn run(args: &[OsString], input: &str, address: SocketAddr) -> (i32, String, String) {
    // Unlike the explicit environment/CWD fixtures, these helper callers
    // do not hold the process-state lock while they run their task.
    let _environment = crate::test_support::lock_environment();
    let mut input = Cursor::new(input.as_bytes().to_vec());
    let mut output = Vec::new();
    let mut error = Vec::new();
    let code = run_task_with_endpoint(args, &mut input, &mut output, &mut error, address)
        .expect("run verified CLI fixture");
    (
        code,
        String::from_utf8(output).expect("CLI output UTF-8"),
        String::from_utf8(error).expect("CLI error UTF-8"),
    )
}

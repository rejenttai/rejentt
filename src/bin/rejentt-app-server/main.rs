mod initialization;
mod protocol;
mod session;
mod wire;

use protocol::{ErrorCode, Reply};
use std::io;
use std::process::ExitCode;

fn main() -> ExitCode {
    entry()
}

pub fn entry() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if !args.is_empty() {
        #[cfg(feature = "app-server-websocket")]
        if args.first().is_some_and(|arg| arg == "--websocket") {
            return match session::serve_websocket(&args[1..]) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => {
                    eprintln!("App Server local WebSocket service failed");
                    ExitCode::FAILURE
                }
            };
        }
        return if args.first().is_some_and(|arg| arg == "--stdio") {
            match session::serve(&args[1..]) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => {
                    eprintln!("App Server local session failed");
                    ExitCode::FAILURE
                }
            }
        } else {
            eprintln!("Use --stdio with an explicit host workspace and model route");
            ExitCode::FAILURE
        };
    }
    match exchange(io::stdin().lock(), io::stdout().lock()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            eprintln!("App Server handshake I/O failed");
            ExitCode::FAILURE
        }
    }
}

fn exchange(input: impl io::BufRead, output: impl io::Write) -> io::Result<()> {
    let reply = match wire::read_request(input)? {
        wire::Frame::Eof => return Ok(()),
        wire::Frame::Oversized => Reply::error(None, ErrorCode::FrameTooLarge),
        wire::Frame::Truncated => Reply::error(None, ErrorCode::TruncatedFrame),
        wire::Frame::Complete(bytes) => protocol::initialize(&bytes),
    };
    wire::write_reply(output, &reply)
}

mod initialization;
mod protocol;
mod runtime;
mod wire;

use std::process::ExitCode;

fn main() -> ExitCode {
    entry()
}

pub fn entry() -> ExitCode {
    runtime::entry(std::env::args().skip(1))
}

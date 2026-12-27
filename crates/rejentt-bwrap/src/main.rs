// Modified by Rejentt: adapted from OpenAI Codex commit 68d847b07bcc38a7ca8cbf623f74bb0abefcf962 (Apache-2.0).
//! Codex-derived entry point for the vendored Bubblewrap sources.
//!
//! The argv conversion follows OpenAI Codex `codex-rs/bwrap/src/main.rs` at commit
//! `68d847b07bcc38a7ca8cbf623f74bb0abefcf962` (Apache-2.0), with Rejentt package identity.

#[cfg(all(target_os = "linux", bwrap_available))]
fn main() {
    use std::{ffi::CString, os::raw::c_char, os::unix::ffi::OsStrExt};

    unsafe extern "C" {
        fn bwrap_main(argc: libc::c_int, argv: *const *const c_char) -> libc::c_int;
    }

    let cstrings = std::env::args_os()
        .map(|arg| {
            CString::new(arg.as_os_str().as_bytes())
                .unwrap_or_else(|error| panic!("failed to convert argv to CString: {error}"))
        })
        .collect::<Vec<_>>();
    let mut argv = cstrings
        .iter()
        .map(|arg| arg.as_c_str().as_ptr())
        .collect::<Vec<*const c_char>>();
    argv.push(std::ptr::null());

    // SAFETY: argv is null-terminated and all pointers remain valid for the call.
    let status = unsafe { bwrap_main(cstrings.len() as libc::c_int, argv.as_ptr()) };
    std::process::exit(status);
}

#[cfg(all(target_os = "linux", not(bwrap_available)))]
fn main() {
    panic!("bundled Bubblewrap is unavailable in this Rejentt build");
}

#[cfg(not(target_os = "linux"))]
fn main() {
    panic!("rejentt-bwrap is supported only on Linux");
}

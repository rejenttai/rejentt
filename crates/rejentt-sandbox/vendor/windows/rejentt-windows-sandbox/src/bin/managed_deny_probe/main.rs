// Keep the ACL probe independent of test-harness startup, which writes REJENTT_HOME.
#[cfg(target_os = "windows")]
mod win;

#[cfg(target_os = "windows")]
fn main() {
    win::main();
}

#[cfg(not(target_os = "windows"))]
fn main() {
    panic!("rejentt-windows-managed-deny-probe is Windows-only");
}

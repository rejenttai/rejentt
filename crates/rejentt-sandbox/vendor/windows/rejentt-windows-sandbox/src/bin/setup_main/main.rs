#[cfg(target_os = "windows")]
fn main() -> anyhow::Result<()> {
    rejentt_windows_sandbox::setup_helper_main()
}

#[cfg(not(target_os = "windows"))]
fn main() {
    panic!("rejentt-windows-sandbox-setup is Windows-only");
}

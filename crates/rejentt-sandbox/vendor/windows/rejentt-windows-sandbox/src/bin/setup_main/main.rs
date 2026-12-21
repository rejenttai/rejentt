// Modified by Rejentt: adapted from OpenAI Codex commit 68d847b07bcc38a7ca8cbf623f74bb0abefcf962 (Apache-2.0).
#[cfg(target_os = "windows")]
fn main() -> anyhow::Result<()> {
    rejentt_windows_sandbox::setup_helper_main()
}

#[cfg(not(target_os = "windows"))]
fn main() {
    panic!("rejentt-windows-sandbox-setup is Windows-only");
}

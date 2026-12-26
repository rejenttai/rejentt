#![cfg(windows)]

use std::process::Command;

#[test]
fn explicit_danger_full_access_selection_does_not_require_a_second_console_prompt() {
    let output = Command::new(env!("CARGO_BIN_EXE_rejentt"))
        .args([
            "task",
            "--no-config",
            "--provider",
            "ollama",
            "--model",
            "llama3",
            "--goal",
            "print a harmless line",
            "--max-actions",
            "1",
            "--sandbox-mode",
            "danger-full-access",
        ])
        .output()
        .expect("start Rejentt CLI");

    let output = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !output.contains("no controlling terminal is available"),
        "an explicit trusted-host sandbox selection must not be rejected for lacking a second prompt: {output}"
    );
}

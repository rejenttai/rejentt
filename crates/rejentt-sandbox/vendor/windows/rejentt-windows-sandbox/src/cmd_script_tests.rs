#![cfg(test)]

use super::cmd_script_command_line;

#[test]
fn preserves_quotes_in_the_hash_command() {
    let argv = [
        r"C:\Windows\System32\CMD.EXE",
        "/C",
        r#"certutil -hashfile "C:\New folder\long name.pftrace" SHA256"#,
    ]
    .map(str::to_owned);
    assert_eq!(
        cmd_script_command_line(&argv).as_deref(),
        Some(
            r#""C:\Windows\System32\CMD.EXE" /s /c "certutil -hashfile "C:\New folder\long name.pftrace" SHA256""#
        )
    );
}

#[test]
fn preserves_autorun_disable_and_quoted_redirection() {
    let argv = [
        r"C:\Windows\System32\CMD.EXE",
        "/D",
        "/C",
        r#"echo native-temp>"%TEMP%\ambient-allowed.txt""#,
    ]
    .map(str::to_owned);
    assert_eq!(
        cmd_script_command_line(&argv).as_deref(),
        Some(
            r#""C:\Windows\System32\CMD.EXE" /d /s /c "echo native-temp>"%TEMP%\ambient-allowed.txt"""#
        )
    );
    let unsupported = ["cmd.exe", "/v:on", "/c", "echo hello"].map(str::to_owned);
    assert_eq!(cmd_script_command_line(&unsupported), None);
}

#[test]
fn preserves_guarded_temp_write_and_readback_script() {
    let script = r#"if /i "%TEMP%"=="C:\Owned fixture\safe-temp" (echo native-temp>"%TEMP%\ambient-allowed.txt"&&set TEMP&&type "%TEMP%\ambient-allowed.txt") else (set TEMP&exit /b 42)"#;
    let argv = ["cmd.exe", "/d", "/c", script].map(str::to_owned);
    assert_eq!(
        cmd_script_command_line(&argv).as_deref(),
        Some(
            r#""cmd.exe" /d /s /c "if /i "%TEMP%"=="C:\Owned fixture\safe-temp" (echo native-temp>"%TEMP%\ambient-allowed.txt"&&set TEMP&&type "%TEMP%\ambient-allowed.txt") else (set TEMP&exit /b 42)""#
        )
    );
}

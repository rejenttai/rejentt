#![cfg(all(
    target_os = "linux",
    feature = "managed-proxy-transport",
    not(feature = "explicit-proxy-host-fixture")
))]

// The managed-only runner recognizes the authenticated inner entry but cannot
// execute outside its mounted native namespace; the echo fixture is absent.
#[test]
fn managed_only_runner_rejects_untrusted_native_and_omits_echo_entry() {
    use std::process::Command;
    let runner = env!("CARGO_BIN_EXE_rejentt-sandbox-runner");
    let malformed = Command::new(runner)
        .env_clear()
        .arg("--rejentt-managed-proxy-inner-v1")
        .output()
        .unwrap();
    assert_eq!(malformed.status.code(), Some(125));
    assert!(String::from_utf8_lossy(&malformed.stderr)
        .starts_with("native proxy route refused before payload: invalid native proxy route"));
    assert!(malformed.stdout.is_empty());

    use std::os::unix::fs::MetadataExt;
    let namespace = std::fs::metadata("/proc/self/ns/net").unwrap();
    let image = std::fs::metadata(runner).unwrap();
    let managed = Command::new(runner)
        .env_clear()
        .args([
            "--rejentt-managed-proxy-inner-v1",
            &format!("{}:{}", namespace.dev(), namespace.ino()),
            &format!("{}:{}", image.dev(), image.ino()),
            "read-only",
            "2",
            "--",
            "/bin/echo",
            "INVALID_PAYLOAD_RAN",
        ])
        .output()
        .unwrap();
    assert_eq!(managed.status.code(), Some(125));
    assert!(String::from_utf8_lossy(&managed.stderr)
        .starts_with("native proxy route refused before payload: invalid native proxy route"));
    assert!(managed.stdout.is_empty());

    let echo = Command::new(runner)
        .env_clear()
        .arg("--rejentt-explicit-proxy-inner-fixture-v1")
        .output()
        .unwrap();
    assert!(!echo.status.success());
    assert!(!String::from_utf8_lossy(&echo.stderr)
        .contains("native proxy route refused before payload:"));
    assert!(!String::from_utf8_lossy(&echo.stdout).contains("REJENTT_EXPLICIT_PROXY_FIXTURE_PORT"));
}

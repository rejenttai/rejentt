use super::{build_macos_exec_arguments, ExecFilesystemAccess, ExecNetworkAccess};
use std::ffi::OsString;
use std::path::Path;

fn arguments(filesystem: ExecFilesystemAccess, network: ExecNetworkAccess) -> Vec<OsString> {
    build_macos_exec_arguments(
        [
            OsString::from("/bin/sh"),
            OsString::from("-c"),
            OsString::from("true"),
        ],
        Path::new("/tmp/workspace"),
        Path::new("/var/folders/rejentt/T"),
        filesystem,
        network,
        9,
    )
    .expect("valid Seatbelt command")
}

fn profile(arguments: &[OsString]) -> &str {
    arguments[1].to_str().expect("SBPL is UTF-8")
}

#[test]
fn read_only_profile_grants_workspace_reads_but_denies_workspace_writes_and_ip_network() {
    let arguments = arguments(
        ExecFilesystemAccess::ReadOnly,
        ExecNetworkAccess::Restricted,
    );
    let profile = profile(&arguments);

    assert!(profile.contains("(deny default)"));
    assert!(profile.contains("(allow file-read* (subpath (param \"WORKSPACE\")))"));
    assert!(profile.contains("(allow file-write* (subpath (param \"TEMP_DIR\")))"));
    assert!(profile.contains("(allow file-read* (subpath (param \"TEMP_DIR\")))"));
    assert!(!profile.contains("(subpath \"/private/tmp\")"));
    assert!(!profile.contains("(subpath \"/private/var/tmp\")"));
    assert!(profile.contains("(allow file-write-data (literal \"/dev/fd/9\"))"));
    assert!(profile.contains("(deny system-fcntl (fcntl-command 80 110))"));
    assert!(profile.contains("(allow system-socket"));
    assert!(!profile.contains("(allow file-write* (require-all (subpath (param \"WORKSPACE\"))"));
    assert!(!profile.contains("(allow network-outbound)"));
    assert!(arguments
        .windows(2)
        .any(|pair| { pair == [OsString::from("--"), OsString::from("/bin/sh")] }));
}

#[test]
fn workspace_write_profile_excludes_protected_metadata_entries_and_ancestors() {
    let arguments = arguments(
        ExecFilesystemAccess::WorkspaceWrite,
        ExecNetworkAccess::Restricted,
    );
    let profile = profile(&arguments);

    assert!(profile.contains("(allow file-write*"));
    assert!(profile.contains("(require-not (literal (param \"PROTECTED_0\")))"));
    assert!(profile.contains("(require-not (subpath (param \"PROTECTED_0\")))"));
    assert!(profile.contains("(deny file-write-unlink (require-all (literal (param \"WORKSPACE\")) (vnode-type DIRECTORY)))"));
    for (index, metadata) in [".git", ".agents", ".codex", ".rejentt", ".aws"]
        .iter()
        .enumerate()
    {
        assert!(arguments.iter().any(|argument| {
            argument == &OsString::from(format!("-DPROTECTED_{index}=/tmp/workspace/{metadata}"))
        }));
    }
}

#[test]
fn enabled_network_policy_adds_codex_network_rules_without_widening_filesystem_grants() {
    let arguments = arguments(
        ExecFilesystemAccess::WorkspaceWrite,
        ExecNetworkAccess::Enabled,
    );
    let profile = profile(&arguments);

    assert!(profile.contains("(allow network-outbound)"));
    assert!(profile.contains("(allow network-inbound)"));
    assert!(profile.contains("(allow system-socket"));
    assert!(profile.contains("(require-not (subpath (param \"PROTECTED_0\")))"));
    assert!(!profile.contains("file-write-link"));
}

#[test]
fn workspace_write_profile_excludes_captured_hardlink_aliases() {
    let arguments = super::build_macos_exec_arguments_with_protected_paths(
        [OsString::from("/bin/true")],
        Path::new("/tmp/workspace"),
        Path::new("/var/folders/rejentt/T"),
        ExecFilesystemAccess::WorkspaceWrite,
        ExecNetworkAccess::Restricted,
        9,
        &[Path::new("/tmp/workspace/linked-canary.txt").to_path_buf()],
    )
    .expect("valid protected workspace entry");
    let profile = profile(&arguments);

    assert!(arguments.iter().any(|argument| {
        argument == &OsString::from("-DPROTECTED_PATH_0=/tmp/workspace/linked-canary.txt")
    }));
    assert!(profile.contains("(require-not (literal (param \"PROTECTED_PATH_0\")))"));
    assert!(profile.contains("(require-not (subpath (param \"PROTECTED_PATH_0\")))"));

    assert!(super::build_macos_exec_arguments_with_protected_paths(
        [OsString::from("/bin/true")],
        Path::new("/tmp/workspace"),
        Path::new("/var/folders/rejentt/T"),
        ExecFilesystemAccess::WorkspaceWrite,
        ExecNetworkAccess::Restricted,
        9,
        &[Path::new("/tmp/outside.txt").to_path_buf()],
    )
    .is_err());
}

#[test]
fn workspace_write_profile_prevents_renaming_protected_ancestors() {
    let protected = Path::new("/tmp/workspace/nested/.codex/config.toml").to_path_buf();
    let arguments = super::build_macos_exec_arguments_with_protected_paths(
        [OsString::from("/bin/true")],
        Path::new("/tmp/workspace"),
        Path::new("/var/folders/rejentt/T"),
        ExecFilesystemAccess::WorkspaceWrite,
        ExecNetworkAccess::Restricted,
        9,
        &[protected],
    )
    .expect("valid protected metadata path");
    let profile = profile(&arguments);

    for (index, ancestor) in ["/tmp/workspace", "/tmp/workspace/nested"]
        .iter()
        .enumerate()
    {
        let parameter = format!("-DPROTECTED_ANCESTOR_{index}={ancestor}");
        assert!(arguments
            .iter()
            .any(|argument| argument == &OsString::from(&parameter)));
        let deny = format!(
            "(deny file-write-unlink (require-all (vnode-type DIRECTORY) (literal (param \"PROTECTED_ANCESTOR_{index}\"))))"
        );
        let deny_position = profile.find(&deny).expect("protected ancestor deny");
        let allow_position = profile
            .rfind("(allow file-write*")
            .expect("workspace write allowance");
        assert!(
            deny_position > allow_position,
            "protected ancestor deny must follow broad workspace allowance"
        );
    }
}

#[test]
fn invalid_paths_payloads_and_status_descriptors_are_rejected_before_launch() {
    let payload = [OsString::from("/bin/true")];
    for (workspace, status_fd) in [
        (Path::new("relative"), 9),
        (Path::new("/tmp/bad\npath"), 9),
        (Path::new("/tmp/workspace/../outside"), 9),
        (Path::new("/tmp/workspace"), 0),
    ] {
        assert!(build_macos_exec_arguments(
            payload.clone(),
            workspace,
            Path::new("/var/folders/rejentt/T"),
            ExecFilesystemAccess::ReadOnly,
            ExecNetworkAccess::Restricted,
            status_fd,
        )
        .is_err());
    }
    assert!(build_macos_exec_arguments(
        std::iter::empty(),
        Path::new("/tmp/workspace"),
        Path::new("/var/folders/rejentt/T"),
        ExecFilesystemAccess::ReadOnly,
        ExecNetworkAccess::Restricted,
        9,
    )
    .is_err());
}

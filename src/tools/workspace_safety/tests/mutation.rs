#[cfg(target_os = "linux")]
use super::super::create::reconcile_unnamed_link_error;
#[cfg(target_os = "linux")]
use super::super::syscalls::{create_unnamed_file_at, fstat_file, link_unnamed_file_at, sync_file};
use super::super::{
    apply_patch_file_at, create_directory_at, create_text_file_at, read_text_file_at,
    replace_text_file_at,
    types::{CliError, DirHandle, WorkspaceRoot},
};
use super::temp_dir;
use std::ffi::OsStr;
use std::fs;
#[cfg(target_os = "linux")]
use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};
use std::thread;

fn workspace_root(path: &Path) -> WorkspaceRoot {
    WorkspaceRoot {
        descriptor: DirHandle::from_file(fs::File::open(path).unwrap()),
        path: fs::canonicalize(path).unwrap(),
    }
}

#[test]
fn mutations_reject_protected_metadata_but_preserve_normal_paths() {
    let directory = temp_dir("rejentt-mutation-policy-");
    let path = directory.path();
    fs::create_dir_all(path.join(".git/hooks")).unwrap();
    fs::create_dir_all(path.join(".rejentt/skills")).unwrap();
    fs::create_dir_all(path.join("nested/.rejentt/skills")).unwrap();
    fs::create_dir_all(path.join(".gitignore")).unwrap();
    fs::create_dir_all(path.join(".codex/rules")).unwrap();
    fs::create_dir_all(path.join("nested/.codex/rules")).unwrap();
    fs::write(path.join(".codex/rules/default.rules"), "protected\n").unwrap();
    fs::write(
        path.join("nested/.codex/rules/default.rules"),
        "protected\n",
    )
    .unwrap();
    fs::write(path.join(".git/config"), "protected\n").unwrap();
    fs::write(path.join(".git/hooks/pre-commit"), "protected\n").unwrap();
    fs::write(path.join(".rejentt/skills/example.json"), "protected\n").unwrap();
    fs::write(path.join("nested/.rejentt/skills/beta.json"), "protected\n").unwrap();
    symlink(".git", path.join("git-alias")).unwrap();
    symlink(".rejentt", path.join("rejentt-alias")).unwrap();
    symlink(".codex", path.join("codex-alias")).unwrap();
    let root = workspace_root(path);

    let protected_files = [
        ".git/config",
        ".git/hooks/pre-commit",
        ".rejentt/skills/example.json",
        "nested/.rejentt/skills/beta.json",
        ".codex/rules/default.rules",
        "nested/.codex/rules/default.rules",
    ];
    for protected in protected_files {
        let contents = fs::read_to_string(path.join(protected)).unwrap();
        let error = create_text_file_at(&root, OsStr::new(protected), "overwrite")
            .expect_err("metadata files cannot be created or replaced");
        assert!(matches!(&error, CliError::WorkspaceMetadataMutationDenied));
        assert_eq!(
            error.message(),
            "workspace metadata paths cannot be modified"
        );
        assert!(
            matches!(
                create_directory_at(&root, OsStr::new(protected)),
                Err(CliError::WorkspaceMetadataMutationDenied)
            ),
            "metadata paths cannot become directories: {protected}"
        );
        assert!(
            matches!(
                replace_text_file_at(&root, OsStr::new(protected), "protected", "changed"),
                Err(CliError::WorkspaceMetadataMutationDenied)
            ),
            "metadata paths cannot be replaced: {protected}"
        );
        let patch =
            format!("--- a/{protected}\n+++ b/{protected}\n@@ -1 +1 @@\n-protected\n+changed\n");
        assert!(
            matches!(
                apply_patch_file_at(&root, OsStr::new(protected), &patch),
                Err(CliError::WorkspaceMetadataMutationDenied)
            ),
            "metadata paths cannot be patched: {protected}"
        );
        assert_eq!(fs::read_to_string(path.join(protected)).unwrap(), contents);
    }

    for target in [
        ".git/new.txt",
        ".git/hooks/new.txt",
        ".rejentt/skills/new.json",
        "nested/.rejentt/skills/new.json",
        ".codex/rules/new.rules",
        "nested/.codex/rules/new.rules",
        ".codex/new",
    ] {
        assert!(matches!(
            create_text_file_at(&root, OsStr::new(target), "new"),
            Err(CliError::WorkspaceMetadataMutationDenied)
        ));
        assert!(matches!(
            create_directory_at(&root, OsStr::new(target)),
            Err(CliError::WorkspaceMetadataMutationDenied)
        ));
    }

    for alias in [
        "git-alias/config",
        "git-alias/hooks/pre-commit",
        "codex-alias/rules/default.rules",
    ] {
        assert!(create_text_file_at(&root, OsStr::new(alias), "overwrite").is_err());
        assert!(create_directory_at(&root, OsStr::new(alias)).is_err());
        assert!(replace_text_file_at(&root, OsStr::new(alias), "protected", "changed").is_err());
        let patch = format!("--- a/{alias}\n+++ b/{alias}\n@@ -1 +1 @@\n-protected\n+changed\n");
        assert!(apply_patch_file_at(&root, OsStr::new(alias), &patch).is_err());
    }
    assert!(create_text_file_at(&root, OsStr::new("rejentt-alias/new.json"), "new").is_err());
    assert!(create_text_file_at(&root, OsStr::new("git-alias/new.json"), "new").is_err());
    assert!(create_directory_at(&root, OsStr::new("rejentt-alias/new-dir")).is_err());
    assert!(create_directory_at(&root, OsStr::new("git-alias/new-dir")).is_err());
    assert!(create_text_file_at(&root, OsStr::new("codex-alias/rules/new.rules"), "new").is_err());
    assert!(create_directory_at(&root, OsStr::new("codex-alias/rules/new-dir")).is_err());

    for protected_case in [
        ".REJENTT/skills/example.json",
        "nested/.REJENTT/skills/beta.json",
        ".CODEX/rules/default.rules",
        "nested/.CoDeX/rules/default.rules",
    ] {
        assert!(matches!(
            create_text_file_at(&root, OsStr::new(protected_case), "overwrite"),
            Err(CliError::WorkspaceMetadataMutationDenied)
        ));
    }

    assert_eq!(
        read_text_file_at(&root, OsStr::new(".git/config")).unwrap(),
        "protected\n"
    );
    create_text_file_at(&root, OsStr::new(".gitignore/x.git"), "allowed").unwrap();
    assert_eq!(
        fs::read_to_string(PathBuf::from(&path).join(".gitignore/x.git")).unwrap(),
        "allowed"
    );
    create_text_file_at(&root, OsStr::new("normal.txt"), "allowed").unwrap();
}

#[test]
fn a_workspace_captured_inside_codex_metadata_cannot_write_relative_paths() {
    let directory = temp_dir("rejentt-mutation-root-");
    let path = directory.path().join(".codex/rules");
    fs::create_dir_all(&path).unwrap();
    fs::write(path.join("default.rules"), "protected\n").unwrap();
    let root = workspace_root(&path);
    assert!(matches!(
        create_text_file_at(&root, OsStr::new("new.rules"), "new"),
        Err(CliError::WorkspaceMetadataMutationDenied)
    ));
    assert!(matches!(
        create_directory_at(&root, OsStr::new("new-dir")),
        Err(CliError::WorkspaceMetadataMutationDenied)
    ));
    assert!(matches!(
        replace_text_file_at(&root, OsStr::new("default.rules"), "protected", "changed"),
        Err(CliError::WorkspaceMetadataMutationDenied)
    ));
    assert!(matches!(
        apply_patch_file_at(
            &root,
            OsStr::new("default.rules"),
            "--- a/default.rules\n+++ b/default.rules\n@@ -1 +1 @@\n-protected\n+changed\n"
        ),
        Err(CliError::WorkspaceMetadataMutationDenied)
    ));
    assert_eq!(
        read_text_file_at(&root, OsStr::new("default.rules")).unwrap(),
        "protected\n"
    );
}

#[test]
fn file_addition_is_atomic_and_never_clobbers_an_existing_target() {
    let directory = temp_dir("rejentt-atomic-add-");
    let root = workspace_root(directory.path());
    let target = directory.path().join("created.txt");

    create_text_file_at(&root, OsStr::new("created.txt"), "complete contents").unwrap();
    assert_eq!(fs::read_to_string(&target).unwrap(), "complete contents");

    let error = create_text_file_at(&root, OsStr::new("created.txt"), "replacement")
        .expect_err("file additions must not replace an existing target");
    assert_eq!(error.message(), "file already exists");
    assert_eq!(fs::read_to_string(target).unwrap(), "complete contents");
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
}

#[test]
fn concurrent_file_additions_publish_one_complete_winner() {
    let directory = temp_dir("rejentt-atomic-add-race-");
    let root_path = directory.path().to_path_buf();
    let barrier = Arc::new(Barrier::new(3));
    let launch = |contents: String| {
        let root_path = root_path.clone();
        let barrier = Arc::clone(&barrier);
        thread::spawn(move || {
            let root = workspace_root(&root_path);
            barrier.wait();
            let result = create_text_file_at(&root, OsStr::new("raced.txt"), &contents)
                .map_err(|error| error.message().to_owned());
            (contents, result)
        })
    };

    let first = launch("first".repeat(32 * 1024));
    let second = launch("second".repeat(32 * 1024));
    barrier.wait();
    let (first_contents, first_result) = first.join().unwrap();
    let (second_contents, second_result) = second.join().unwrap();

    let published = match (first_result, second_result) {
        (Ok(()), Err(error)) if error == "file already exists" => first_contents,
        (Err(error), Ok(())) if error == "file already exists" => second_contents,
        results => panic!("expected one successful no-clobber publication: {results:?}"),
    };
    assert_eq!(
        fs::read_to_string(root_path.join("raced.txt")).unwrap(),
        published
    );
    assert_eq!(fs::read_dir(root_path).unwrap().count(), 1);
}

#[cfg(target_os = "linux")]
#[test]
fn ambiguous_link_error_reconciles_a_published_staged_inode() {
    let directory = temp_dir("rejentt-atomic-add-ambiguous-");
    let root = workspace_root(directory.path());
    let target_name = OsStr::new("published.txt");
    let contents = b"published before the simulated transport error";
    let mut staged = create_unnamed_file_at(&root.descriptor, 0o600).unwrap();
    staged.write_all(contents).unwrap();
    sync_file(&staged).unwrap();
    let staged_status = fstat_file(&staged).unwrap();

    let injected_error = link_unnamed_file_at(&staged, &root.descriptor, target_name)
        .and_then(|()| -> std::io::Result<()> { Err(std::io::Error::from_raw_os_error(libc::EIO)) })
        .expect_err("the test injects an error after the real link succeeds");
    let reconciled = reconcile_unnamed_link_error(
        &injected_error,
        &root.descriptor,
        target_name,
        &staged_status,
    );

    assert!(matches!(
        reconciled,
        CliError::WorkspaceMutationCommittedButUnverified
    ));
    assert_eq!(
        fs::read(directory.path().join(target_name)).unwrap(),
        contents
    );

    let unknown_target = OsStr::new("unknown.txt");
    let unknown = reconcile_unnamed_link_error(
        &std::io::Error::from_raw_os_error(libc::EIO),
        &root.descriptor,
        unknown_target,
        &staged_status,
    );
    assert!(matches!(unknown, CliError::WorkspaceMutationOutcomeUnknown));
}

const MAX_GIT_STATUS_ENTRIES: usize = 4_096;

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub(crate) struct GitStatusSnapshot {
    pub(crate) branch_oid: Option<String>,
    pub(crate) branch_name: Option<String>,
    pub(crate) entries: Vec<GitStatusEntry>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub(crate) struct GitStatusEntry {
    pub(crate) index_status: char,
    pub(crate) worktree_status: char,
    pub(crate) path: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum GitStatusParseError {
    MissingTerminator,
    MissingBranchMetadata,
    DuplicateBranchMetadata,
    MalformedRecord,
    TooManyEntries,
}

pub(crate) fn parse_porcelain_v2(output: &[u8]) -> Result<GitStatusSnapshot, GitStatusParseError> {
    if output.is_empty() || output.last() != Some(&0) {
        return Err(GitStatusParseError::MissingTerminator);
    }

    let mut branch_oid = None;
    let mut branch_name = None;
    let mut stash_header_seen = false;
    let mut entries = Vec::new();
    for record in output[..output.len() - 1].split(|byte| *byte == 0) {
        if record.is_empty() {
            return Err(GitStatusParseError::MalformedRecord);
        }
        if let Some(value) = record.strip_prefix(b"# branch.oid ") {
            if value.is_empty() {
                return Err(GitStatusParseError::MalformedRecord);
            }
            if branch_oid.replace(decode_utf8(value)?).is_some() {
                return Err(GitStatusParseError::DuplicateBranchMetadata);
            }
            continue;
        }
        if let Some(value) = record.strip_prefix(b"# branch.head ") {
            if value.is_empty() {
                return Err(GitStatusParseError::MalformedRecord);
            }
            if branch_name.replace(decode_utf8(value)?).is_some() {
                return Err(GitStatusParseError::DuplicateBranchMetadata);
            }
            continue;
        }
        // Git can emit this optional count when status.showStash is configured.
        // It has no effect on the branch or worktree snapshot.
        if let Some(value) = record.strip_prefix(b"# stash ") {
            if stash_header_seen || value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
                return Err(GitStatusParseError::MalformedRecord);
            }
            stash_header_seen = true;
            continue;
        }
        if record.starts_with(b"# branch.upstream ") || record.starts_with(b"# branch.ab ") {
            continue;
        }

        let entry = if let Some(path) = record.strip_prefix(b"? ") {
            if path.is_empty() {
                return Err(GitStatusParseError::MalformedRecord);
            }
            GitStatusEntry {
                index_status: '?',
                worktree_status: '?',
                path: decode_utf8(path)?,
            }
        } else if record.starts_with(b"1 ") {
            let fields = split_ordinary_record(record)?;
            let status = fields[1];
            if status.len() != 2 || !valid_status_byte(status[0]) || !valid_status_byte(status[1]) {
                return Err(GitStatusParseError::MalformedRecord);
            }
            GitStatusEntry {
                index_status: status[0] as char,
                worktree_status: status[1] as char,
                path: decode_utf8(fields[8])?,
            }
        } else if record.starts_with(b"u ") {
            let fields = split_unmerged_record(record)?;
            let status = fields[1];
            if status.len() != 2 || !valid_status_byte(status[0]) || !valid_status_byte(status[1]) {
                return Err(GitStatusParseError::MalformedRecord);
            }
            GitStatusEntry {
                index_status: status[0] as char,
                worktree_status: status[1] as char,
                path: decode_utf8(fields[10])?,
            }
        } else {
            return Err(GitStatusParseError::MalformedRecord);
        };

        if entries.len() == MAX_GIT_STATUS_ENTRIES {
            return Err(GitStatusParseError::TooManyEntries);
        }
        entries.push(entry);
    }

    if branch_oid.is_none() || branch_name.is_none() {
        return Err(GitStatusParseError::MissingBranchMetadata);
    }
    Ok(GitStatusSnapshot {
        branch_oid,
        branch_name,
        entries,
    })
}

fn split_ordinary_record(record: &[u8]) -> Result<[&[u8]; 9], GitStatusParseError> {
    let mut fields = [&[][..]; 9];
    let mut remaining = record;
    for field in fields.iter_mut().take(8) {
        let Some(separator) = remaining.iter().position(|byte| *byte == b' ') else {
            return Err(GitStatusParseError::MalformedRecord);
        };
        *field = &remaining[..separator];
        remaining = &remaining[separator + 1..];
    }
    if remaining.is_empty() {
        return Err(GitStatusParseError::MalformedRecord);
    }
    fields[8] = remaining;
    Ok(fields)
}

fn split_unmerged_record(record: &[u8]) -> Result<[&[u8]; 11], GitStatusParseError> {
    let mut fields = [&[][..]; 11];
    let mut remaining = record;
    for field in fields.iter_mut().take(10) {
        let Some(separator) = remaining.iter().position(|byte| *byte == b' ') else {
            return Err(GitStatusParseError::MalformedRecord);
        };
        *field = &remaining[..separator];
        remaining = &remaining[separator + 1..];
    }
    if remaining.is_empty() {
        return Err(GitStatusParseError::MalformedRecord);
    }
    fields[10] = remaining;
    Ok(fields)
}

fn valid_status_byte(value: u8) -> bool {
    matches!(value, b'.' | b'A' | b'M' | b'D' | b'R' | b'C' | b'T' | b'U')
}

fn decode_utf8(value: &[u8]) -> Result<String, GitStatusParseError> {
    std::str::from_utf8(value)
        .map(str::to_owned)
        .map_err(|_| GitStatusParseError::MalformedRecord)
}

#[cfg(test)]
mod tests {
    use super::{parse_porcelain_v2, GitStatusParseError};

    // This is ordinary host Git output, not evidence of the native sandbox's
    // authorization, containment, or linked-worktree support. Use the exact
    // status arguments apart from substituting the fixture's host worktree
    // path for the runner's /workspace mount.
    #[cfg(target_os = "linux")]
    fn fixture_git(
        home: &std::path::Path,
        cwd: &std::path::Path,
        args: &[&str],
    ) -> std::process::Output {
        std::process::Command::new("/usr/bin/git")
            .env_clear()
            .env("HOME", home)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .current_dir(cwd)
            .args(args)
            .output()
            .expect("run fixture Git command")
    }

    #[cfg(target_os = "linux")]
    fn fixture_snapshot(home: &std::path::Path, cwd: &std::path::Path) -> super::GitStatusSnapshot {
        let worktree = format!("core.worktree={}", cwd.display());
        let args = rejentt_sandbox::runner_contract::GIT_STATUS_ARGUMENTS
            .iter()
            .map(|&arg| {
                if arg == "core.worktree=/workspace" {
                    worktree.as_str()
                } else {
                    arg
                }
            })
            .collect::<Vec<_>>();
        let output = fixture_git(home, cwd, &args);
        assert!(
            output.status.success(),
            "fixture Git status failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        parse_porcelain_v2(&output.stdout).expect("parse actual porcelain v2 output")
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn parses_actual_git_status_for_clean_conflict_and_linked_worktree() {
        use crate::test_support::TempDir;
        use std::fs;

        let root = TempDir::with_prefix("rejentt-git-porcelain-");
        let repository = root.path().join("repo");
        let linked = root.path().join("linked");
        fs::create_dir(&repository).unwrap();
        let run = |args: &[&str]| {
            let output = fixture_git(root.path(), &repository, args);
            assert!(
                output.status.success(),
                "fixture Git command failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        };
        run(&["init", "-q", "-b", "main", "--template="]);
        run(&["config", "user.name", "Rejentt test"]);
        run(&["config", "user.email", "rejentt-test@example.invalid"]);
        fs::write(repository.join("conflict.txt"), "base\n").unwrap();
        fs::write(repository.join("staged.txt"), "base\n").unwrap();
        fs::write(repository.join("unstaged.txt"), "base\n").unwrap();
        run(&["add", "."]);
        run(&["commit", "-qm", "base"]);

        let clean = fixture_snapshot(root.path(), &repository);
        assert_eq!(clean.branch_name.as_deref(), Some("main"));
        assert!(clean.entries.is_empty());

        run(&["worktree", "add", "-qb", "linked", linked.to_str().unwrap()]);
        fs::write(linked.join("unstaged.txt"), "linked edit\n").unwrap();
        let linked_status = fixture_snapshot(root.path(), &linked);
        assert_eq!(linked_status.branch_name.as_deref(), Some("linked"));
        assert_eq!(linked_status.branch_oid, clean.branch_oid);
        assert_eq!(linked_status.entries.len(), 1);
        assert_eq!(linked_status.entries[0].path, "unstaged.txt");
        assert_eq!(linked_status.entries[0].index_status, '.');
        assert_eq!(linked_status.entries[0].worktree_status, 'M');
        assert!(fixture_snapshot(root.path(), &repository)
            .entries
            .is_empty());

        run(&["checkout", "-qb", "side"]);
        fs::write(repository.join("conflict.txt"), "side\n").unwrap();
        run(&["commit", "-qam", "side edit"]);
        run(&["checkout", "-q", "main"]);
        fs::write(repository.join("conflict.txt"), "main\n").unwrap();
        run(&["commit", "-qam", "main edit"]);
        let conflict = fixture_git(root.path(), &repository, &["merge", "--no-edit", "side"]);
        assert_eq!(
            conflict.status.code(),
            Some(1),
            "fixture must produce a merge conflict"
        );
        fs::write(repository.join("staged.txt"), "staged edit\n").unwrap();
        run(&["add", "staged.txt"]);
        fs::write(repository.join("unstaged.txt"), "unstaged edit\n").unwrap();
        fs::write(repository.join("new file.txt"), "new\n").unwrap();
        let index_before = fs::read(repository.join(".git/index")).unwrap();
        let status = fixture_snapshot(root.path(), &repository);
        assert_eq!(status.branch_name.as_deref(), Some("main"));
        assert_eq!(status.entries.len(), 4);
        for (path, index, worktree) in [
            ("conflict.txt", 'U', 'U'),
            ("staged.txt", 'M', '.'),
            ("unstaged.txt", '.', 'M'),
            ("new file.txt", '?', '?'),
        ] {
            let entry = status
                .entries
                .iter()
                .find(|entry| entry.path == path)
                .unwrap();
            assert_eq!(
                (entry.index_status, entry.worktree_status),
                (index, worktree)
            );
        }
        assert_eq!(
            fs::read(repository.join(".git/index")).unwrap(),
            index_before
        );
    }

    #[test]
    fn rejects_non_utf8_path_records_without_substituting_filenames() {
        let headers = b"# branch.oid (initial)\0# branch.head main\0";
        for record in [
            b"? bad\xff\0".as_slice(),
            b"1 .M N... 100644 100644 100644 0000 0000 bad\xfe\0",
            b"u UU N... 100644 100644 100644 100644 0000 0000 0000 bad\xff\0",
        ] {
            assert_eq!(
                parse_porcelain_v2(&[headers.as_slice(), record].concat()),
                Err(GitStatusParseError::MalformedRecord)
            );
        }
    }

    #[test]
    fn ignores_one_numeric_stash_header_without_changing_the_snapshot() {
        let headers = b"# branch.oid (initial)\0# branch.head main\0";
        let tracked = b"? new.txt\0";
        let with_header = |stash: &[u8]| [headers.as_slice(), stash, tracked].concat();
        let expected = parse_porcelain_v2(&with_header(b"")).unwrap();

        assert_eq!(
            parse_porcelain_v2(&with_header(b"# stash 12\0")),
            Ok(expected)
        );
        for malformed in [
            b"# stash \0".as_slice(),
            b"# stash -1\0",
            b"# stash 1a\0",
            b"# stash 1\0# stash 2\0",
        ] {
            assert_eq!(
                parse_porcelain_v2(&with_header(malformed)),
                Err(GitStatusParseError::MalformedRecord)
            );
        }
    }

    #[test]
    fn preserves_staged_unstaged_and_untracked_state_with_newline_paths() {
        let output = b"# branch.oid 0123456789012345678901234567890123456789\0\
# branch.head main\0\
1 A. N... 100644 100644 100644 0123456789012345678901234567890123456789 0000000000000000000000000000000000000000 staged.txt\0\
1 .M N... 100644 100644 100644 0123456789012345678901234567890123456789 0123456789012345678901234567890123456789 dirty\nname.txt\0\
? new\nfile.txt\0";

        let status = parse_porcelain_v2(output).expect("valid porcelain v2 output");

        assert_eq!(
            status.branch_oid.as_deref(),
            Some("0123456789012345678901234567890123456789")
        );
        assert_eq!(status.branch_name.as_deref(), Some("main"));
        assert_eq!(status.entries.len(), 3);
        assert_eq!(status.entries[0].index_status, 'A');
        assert_eq!(status.entries[0].worktree_status, '.');
        assert_eq!(status.entries[0].path, "staged.txt");
        assert_eq!(status.entries[1].index_status, '.');
        assert_eq!(status.entries[1].worktree_status, 'M');
        assert_eq!(status.entries[1].path, "dirty\nname.txt");
        assert_eq!(status.entries[2].index_status, '?');
        assert_eq!(status.entries[2].worktree_status, '?');
        assert_eq!(status.entries[2].path, "new\nfile.txt");
    }

    #[test]
    fn rejects_incomplete_or_unrecognized_porcelain_records() {
        assert!(parse_porcelain_v2(b"# branch.head main").is_err());
        assert!(parse_porcelain_v2(b"! unknown\0").is_err());
        assert!(parse_porcelain_v2(b"# branch.oid \0# branch.head main\0").is_err());
        assert!(parse_porcelain_v2(b"# branch.oid abc\0# branch.head main\0? \0").is_err());
        assert_eq!(
            parse_porcelain_v2(b"\0"),
            Err(GitStatusParseError::MalformedRecord)
        );
    }

    #[test]
    fn preserves_type_changes_and_unmerged_paths() {
        let output = b"# branch.oid 0123456789012345678901234567890123456789\0\
# branch.head main\0\
1 T. N... 100644 100755 100755 0123456789012345678901234567890123456789 0000000000000000000000000000000000000000 mode-change\0\
u UU N... 100644 100644 100644 100644 0123456789012345678901234567890123456789 0123456789012345678901234567890123456789 0123456789012345678901234567890123456789 conflict file.txt\0";

        let status = parse_porcelain_v2(output).expect("valid type-change and unmerged records");

        assert_eq!(status.entries.len(), 2);
        assert_eq!(status.entries[0].index_status, 'T');
        assert_eq!(status.entries[0].path, "mode-change");
        assert_eq!(status.entries[1].index_status, 'U');
        assert_eq!(status.entries[1].worktree_status, 'U');
        assert_eq!(status.entries[1].path, "conflict file.txt");
    }
}

use super::super::read::capture_workspace_root_at;
use super::*;
use rejentt_sandbox::capture_workspace_source_snapshot;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

struct Fixture {
    _base: tempfile::TempDir,
    root_path: PathBuf,
    backup_path: PathBuf,
    root: WorkspaceRoot,
    backup: WorkspaceRoot,
}

impl Fixture {
    fn new() -> Self {
        let base = tempfile::tempdir().unwrap();
        let root_path = base.path().join("workspace");
        let backup_path = base.path().join("private-recovery");
        fs::create_dir(&root_path).unwrap();
        fs::create_dir(&backup_path).unwrap();
        fs::set_permissions(&backup_path, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(root_path.join("nested")).unwrap();
        fs::write(root_path.join("nested/first"), "original first").unwrap();
        fs::write(root_path.join("second"), "original second").unwrap();
        let root = capture_workspace_root_at(&root_path).unwrap();
        let backup = capture_workspace_root_at(&backup_path).unwrap();
        Self {
            _base: base,
            root_path,
            backup_path,
            root,
            backup,
        }
    }

    fn artifact(&self) -> WorkspaceStageArtifact {
        WorkspaceStageArtifact {
            source: capture_workspace_source_snapshot(&self.root.process_descriptor().unwrap())
                .unwrap(),
            changes: vec![
                WorkspaceStageChange::ReplaceText {
                    path: "nested/first".into(),
                    before_sha256: digest(b"original first"),
                    contents: "updated first".into(),
                },
                WorkspaceStageChange::ReplaceText {
                    path: "second".into(),
                    before_sha256: digest(b"original second"),
                    contents: "updated second".into(),
                },
            ],
        }
    }

    // Explicit fixture sink: real descriptor-relative private file,
    // fsync, and the existing same-directory atomic replacement helper.
    // Production must use the existing host-owned durable admission path.
    fn write_journal(&self, bytes: &[u8]) -> io::Result<()> {
        persist_fixture_journal_bytes(&self.backup, bytes)
    }

    fn journal(&self) -> Vec<u8> {
        fs::read(self.backup_path.join("journal.json")).unwrap()
    }

    fn text(&self, path: &str) -> String {
        fs::read_to_string(self.root_path.join(path)).unwrap()
    }

    fn backup_text(&self, entry: &Entry) -> String {
        fs::read_to_string(self.backup_path.join(&entry.backup)).unwrap()
    }
}

#[test]
fn real_batch_exchange_retains_original_inodes_and_explicit_rollback_restores_them() {
    let f = Fixture::new();
    let first = fs::metadata(f.root_path.join("nested/first")).unwrap();
    let second = fs::metadata(f.root_path.join("second")).unwrap();
    let artifact = f.artifact();
    let (outcome, record) = apply(&f.root, &f.backup, &artifact, |bytes| {
        f.write_journal(bytes)
    })
    .unwrap();
    assert_eq!(outcome, PromotionOutcome::AppliedRetained);
    assert_eq!(f.text("nested/first"), "updated first");
    assert_eq!(f.text("second"), "updated second");
    assert_eq!(f.backup_text(&record.entries[0]), "original first");
    assert_eq!(f.backup_text(&record.entries[1]), "original second");
    assert_eq!(
        fs::metadata(f.backup_path.join(&record.entries[0].backup))
            .unwrap()
            .ino(),
        first.ino()
    );
    assert_eq!(
        fs::metadata(f.backup_path.join(&record.entries[1].backup))
            .unwrap()
            .ino(),
        second.ino()
    );
    assert!(record
        .entries
        .iter()
        .enumerate()
        .all(|(index, _)| inspect(&f.root, &f.backup, &record, index) == ObservedState::Applied));

    let (outcome, record) = rollback(&f.root, &f.backup, &f.journal(), |bytes| {
        f.write_journal(bytes)
    })
    .unwrap();
    assert_eq!(outcome, PromotionOutcome::RestoredRetained);
    assert_eq!(f.text("nested/first"), "original first");
    assert_eq!(f.text("second"), "original second");
    assert_eq!(
        fs::metadata(f.root_path.join("nested/first"))
            .unwrap()
            .ino(),
        first.ino()
    );
    assert_eq!(
        fs::metadata(f.root_path.join("second")).unwrap().ino(),
        second.ino()
    );
    assert!(record
        .entries
        .iter()
        .enumerate()
        .all(|(index, _)| inspect(&f.root, &f.backup, &record, index) == ObservedState::Restored));
    assert_eq!(f.backup_text(&record.entries[0]), "updated first");
}

#[test]
fn source_conflicts_hardlinks_and_conflicting_additions_fail_before_first_effect() {
    for case in 0..3 {
        let f = Fixture::new();
        if case == 1 {
            fs::hard_link(f.root_path.join("second"), f.root_path.join("alias")).unwrap();
        }
        let mut artifact = f.artifact();
        if case == 0 {
            fs::write(f.root_path.join("second"), "concurrent source edit").unwrap();
        }
        if case == 2 {
            artifact.changes.push(WorkspaceStageChange::CreateText {
                path: "second".into(),
                contents: "conflicting".into(),
            });
        }
        assert!(apply(&f.root, &f.backup, &artifact, |bytes| f
            .write_journal(bytes))
        .is_err());
        assert_eq!(f.text("nested/first"), "original first");
        assert_eq!(
            f.text("second"),
            if case == 0 {
                "concurrent source edit"
            } else {
                "original second"
            }
        );
        assert!(fs::read_dir(&f.backup_path).unwrap().next().is_none());
    }
}

#[test]
fn journal_failure_before_first_intent_or_before_exchange_cannot_mutate_source() {
    for fail_stage in [false, true] {
        let f = Fixture::new();
        let artifact = f.artifact();
        let mut failed = false;
        let result = apply(&f.root, &f.backup, &artifact, |bytes| {
            let record = Journal::decode(bytes, &f.root, &f.backup)?;
            if failed
                || (!fail_stage && record.entries[0].state == IntentState::Pending)
                || (fail_stage && record.entries[0].state == IntentState::Staged)
            {
                failed = true;
                return Err(io::Error::other("simulated journal failure"));
            }
            f.write_journal(bytes)
        });
        if fail_stage {
            assert_eq!(result.unwrap().0, PromotionOutcome::RecoveryHold);
            let (status, _) = rollback(&f.root, &f.backup, &f.journal(), |bytes| {
                f.write_journal(bytes)
            })
            .unwrap();
            assert_eq!(status, PromotionOutcome::RecoveryHold);
        } else {
            assert!(result.is_err());
        }
        assert_eq!(f.text("nested/first"), "original first");
        assert_eq!(f.text("second"), "original second");
    }
}

#[test]
fn explicit_recovery_recognizes_exchange_before_applied_journal_write() {
    let f = Fixture::new();
    let artifact = f.artifact();
    let mut failed = false;
    let (status, _) = apply(&f.root, &f.backup, &artifact, |bytes| {
        let record = Journal::decode(bytes, &f.root, &f.backup)?;
        if failed || record.entries[0].state == IntentState::Applied {
            failed = true;
            return Err(io::Error::other("simulated interrupted receipt write"));
        }
        f.write_journal(bytes)
    })
    .unwrap();
    assert_eq!(status, PromotionOutcome::RecoveryHold);
    assert_eq!(f.text("nested/first"), "updated first");
    assert_eq!(f.text("second"), "original second");
    let persisted = Journal::decode(&f.journal(), &f.root, &f.backup).unwrap();
    assert_eq!(persisted.entries[0].state, IntentState::Staged);
    assert_eq!(
        inspect(&f.root, &f.backup, &persisted, 0),
        ObservedState::Applied
    );
    let (status, _) = rollback(&f.root, &f.backup, &f.journal(), |bytes| {
        f.write_journal(bytes)
    })
    .unwrap();
    assert_eq!(status, PromotionOutcome::RestoredRetained);
    assert_eq!(f.text("nested/first"), "original first");
    assert_eq!(f.text("second"), "original second");
}

#[test]
fn direct_write_through_open_fd_in_exchange_gap_is_retained_and_never_replayed() {
    let f = Fixture::new();
    let artifact = f.artifact();
    let mut noncooperative = fs::OpenOptions::new()
        .write(true)
        .open(f.root_path.join("nested/first"))
        .unwrap();
    let (status, record) = apply_with_exchange(
        &f.root,
        &f.backup,
        &artifact,
        |bytes| f.write_journal(bytes),
        |action, left, left_name, right, right_name| {
            // This writer ignores flock. Its last-minute data is the actual
            // displaced inode and must still exist after the exchange.
            noncooperative.set_len(0).unwrap();
            noncooperative
                .write_all(b"user edit in exchange gap")
                .unwrap();
            noncooperative.sync_all().unwrap();
            action.execute(left, left_name, right, right_name)
        },
    )
    .unwrap();
    assert_eq!(status, PromotionOutcome::RecoveryHold);
    assert_eq!(f.text("nested/first"), "updated first");
    assert_eq!(
        f.backup_text(&record.entries[0]),
        "user edit in exchange gap"
    );
    assert_eq!(f.text("second"), "original second");
    let (status, _) = rollback(&f.root, &f.backup, &f.journal(), |bytes| {
        f.write_journal(bytes)
    })
    .unwrap();
    assert_eq!(status, PromotionOutcome::RecoveryHold);
    assert_eq!(
        f.backup_text(&record.entries[0]),
        "user edit in exchange gap"
    );
}

#[test]
fn rollback_rejects_user_edits_or_parent_replacement_without_destroying_original() {
    for replace_parent in [false, true] {
        let f = Fixture::new();
        let artifact = f.artifact();
        let (status, record) = apply(&f.root, &f.backup, &artifact, |bytes| {
            f.write_journal(bytes)
        })
        .unwrap();
        assert_eq!(status, PromotionOutcome::AppliedRetained);
        if replace_parent {
            fs::rename(f.root_path.join("nested"), f.root_path.join("former")).unwrap();
            fs::create_dir(f.root_path.join("nested")).unwrap();
            fs::rename(
                f.root_path.join("former/first"),
                f.root_path.join("nested/first"),
            )
            .unwrap();
        } else {
            fs::write(f.root_path.join("nested/first"), "new user edit").unwrap();
        }
        let (status, _) = rollback(&f.root, &f.backup, &f.journal(), |bytes| {
            f.write_journal(bytes)
        })
        .unwrap();
        assert_eq!(status, PromotionOutcome::RecoveryHold);
        assert_eq!(
            f.text("nested/first"),
            if replace_parent {
                "updated first"
            } else {
                "new user edit"
            }
        );
        assert_eq!(f.backup_text(&record.entries[0]), "original first");
        assert_eq!(f.text("second"), "updated second");
    }
}

#[test]
fn recovery_root_or_journal_substitution_is_rejected() {
    let f = Fixture::new();
    let artifact = f.artifact();
    let (status, record) = apply(&f.root, &f.backup, &artifact, |bytes| {
        f.write_journal(bytes)
    })
    .unwrap();
    assert_eq!(status, PromotionOutcome::AppliedRetained);
    let mut malformed: Journal = Journal::decode(&f.journal(), &f.root, &f.backup).unwrap();
    malformed.entries[0].backup = "../redirected".into();
    assert!(Journal::decode(&malformed.encode().unwrap(), &f.root, &f.backup).is_err());
    fs::set_permissions(&f.backup_path, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(rollback(&f.root, &f.backup, &f.journal(), |bytes| f
        .write_journal(bytes))
    .is_err());
    assert_eq!(f.backup_text(&record.entries[0]), "original first");
    assert_eq!(f.text("nested/first"), "updated first");
}

#[test]
fn protected_metadata_and_extended_attributes_are_not_silently_normalized() {
    use std::os::fd::AsRawFd;

    for case in 0..2 {
        let f = Fixture::new();
        let path = f.root_path.join("second");
        if case == 0 {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o4755)).unwrap();
        } else {
            let file = fs::File::open(&path).unwrap();
            // SAFETY: file is owned, the attribute name is NUL terminated,
            // and the fixed one-byte value remains live for this call.
            assert_eq!(
                unsafe {
                    libc::fsetxattr(
                        file.as_raw_fd(),
                        c"user.rejentt-fixture".as_ptr(),
                        b"x".as_ptr().cast(),
                        1,
                        0,
                    )
                },
                0,
                "fixture requires an actual writable user xattr"
            );
        }
        let artifact = f.artifact();
        assert!(apply(&f.root, &f.backup, &artifact, |bytes| f
            .write_journal(bytes))
        .is_err());
        assert_eq!(f.text("nested/first"), "original first");
        assert_eq!(f.text("second"), "original second");
        assert!(fs::read_dir(&f.backup_path).unwrap().next().is_none());
    }
    let f = Fixture::new();
    let nested = f.root_path.join("inside");
    fs::create_dir(&nested).unwrap();
    fs::set_permissions(&nested, fs::Permissions::from_mode(0o700)).unwrap();
    let nested_backup = capture_workspace_root_at(&nested).unwrap();
    let artifact = f.artifact();
    assert!(apply(&f.root, &nested_backup, &artifact, |bytes| f
        .write_journal(bytes))
    .is_err());
    assert_eq!(f.text("nested/first"), "original first");
}

fn running_session(
    f: &Fixture,
    policy: crate::tools::permission_policy::TaskExecutionPolicy,
) -> (crate::task_lifecycle::TaskSession, Uuid, Uuid) {
    use crate::task_lifecycle::{TaskSession, TaskState, TurnState};
    let mut session = TaskSession::new_in_workspace(&f.root_path).unwrap();
    let task_id = session.create_task("trusted transaction fixture").id();
    let turn_id = {
        let task = session.get_task_mut(task_id).unwrap();
        task.transition(TaskState::Running).unwrap();
        let turn = task.create_turn().unwrap();
        task.transition_turn(turn, TurnState::Running).unwrap();
        turn
    };
    session.set_task_execution_policy(task_id, policy).unwrap();
    (session, task_id, turn_id)
}

#[test]
fn shared_task_authority_applies_exact_stage_then_separately_authorizes_rollback() {
    use crate::tools::permission_policy::{ApprovalPolicy, TaskExecutionPolicy};
    let _environment = crate::test_support::lock_environment();
    let f = Fixture::new();
    let (session, task, turn) = running_session(
        &f,
        TaskExecutionPolicy::for_approval(ApprovalPolicy::OnRequest),
    );
    let mut artifact = f.artifact();
    artifact.changes.extend([
        WorkspaceStageChange::CreateDirectory {
            path: "authorized-dir".into(),
        },
        WorkspaceStageChange::CreateText {
            path: "authorized-dir/new".into(),
            contents: "authorized creation".into(),
        },
    ]);
    let permit = session
        .authorize_workspace_promotion_fixture(
            task,
            turn,
            WorkspacePromotionFixtureIntent::Apply(artifact),
        )
        .unwrap();
    let outcome = session
        .execute_workspace_promotion_fixture(
            permit,
            &f.backup,
            |bytes| f.write_journal(bytes),
            || Ok(()),
        )
        .unwrap();
    assert_eq!(outcome, PromotionOutcome::AppliedRetained);
    assert_eq!(f.text("nested/first"), "updated first");
    assert_eq!(f.text("second"), "updated second");
    assert_eq!(f.text("authorized-dir/new"), "authorized creation");

    let rollback = session
        .authorize_workspace_promotion_fixture(
            task,
            turn,
            WorkspacePromotionFixtureIntent::Rollback(f.journal()),
        )
        .unwrap();
    let outcome = session
        .execute_workspace_promotion_fixture(
            rollback,
            &f.backup,
            |bytes| f.write_journal(bytes),
            || Ok(()),
        )
        .unwrap();
    assert_eq!(outcome, PromotionOutcome::RestoredRetained);
    assert_eq!(f.text("nested/first"), "original first");
    assert_eq!(f.text("second"), "original second");
    assert!(!f.root_path.join("authorized-dir").exists());
}

#[test]
fn shared_task_authority_denies_wrong_owner_stale_revision_generation_and_cancellation() {
    use crate::tools::permission_policy::{ApprovalPolicy, TaskExecutionPolicy};
    use std::sync::atomic::Ordering;
    let _environment = crate::test_support::lock_environment();
    for case in 0..4 {
        let f = Fixture::new();
        let writable = TaskExecutionPolicy::for_approval(ApprovalPolicy::OnRequest);
        let (session, task, turn) = running_session(&f, writable);
        let permit = session
            .authorize_workspace_promotion_fixture(
                task,
                turn,
                WorkspacePromotionFixtureIntent::Apply(f.artifact()),
            )
            .unwrap();
        let result = match case {
            0 => {
                let (foreign, _, _) = running_session(&f, writable);
                foreign.execute_workspace_promotion_fixture(
                    permit,
                    &f.backup,
                    |bytes| f.write_journal(bytes),
                    || Ok(()),
                )
            }
            1 => {
                session
                    .create_workspace_file(
                        task,
                        turn,
                        Path::new("managed-edit"),
                        "updated revision",
                    )
                    .unwrap();
                session.execute_workspace_promotion_fixture(
                    permit,
                    &f.backup,
                    |bytes| f.write_journal(bytes),
                    || Ok(()),
                )
            }
            2 => {
                session
                    .set_task_execution_policy(
                        task,
                        TaskExecutionPolicy::for_approval(ApprovalPolicy::Never),
                    )
                    .unwrap();
                session.execute_workspace_promotion_fixture(
                    permit,
                    &f.backup,
                    |bytes| f.write_journal(bytes),
                    || Ok(()),
                )
            }
            3 => {
                session
                    .task_cancellation_flag(task)
                    .unwrap()
                    .store(true, Ordering::SeqCst);
                session.execute_workspace_promotion_fixture(
                    permit,
                    &f.backup,
                    |bytes| f.write_journal(bytes),
                    || Ok(()),
                )
            }
            _ => unreachable!(),
        };
        assert!(result.is_err(), "stale authority case {case}");
        assert_eq!(f.text("nested/first"), "original first");
        assert_eq!(f.text("second"), "original second");
        assert!(fs::read_dir(&f.backup_path).unwrap().next().is_none());
    }
}

#[test]
fn shared_task_authority_rejects_unsupported_modes_and_live_descendants() {
    use crate::tools::permission_policy::{ApprovalPolicy, SandboxMode, TaskExecutionPolicy};
    use crate::tools::process::HostProcessRequest;
    let _environment = crate::test_support::lock_environment();
    let f = Fixture::new();
    let writable = TaskExecutionPolicy::for_approval(ApprovalPolicy::OnRequest);
    for mode in [
        SandboxMode::ReadOnly,
        SandboxMode::ExternalSandbox,
        SandboxMode::DangerFullAccess,
    ] {
        let selected = if mode == SandboxMode::DangerFullAccess {
            TaskExecutionPolicy::danger_full_access(ApprovalPolicy::OnRequest)
        } else {
            TaskExecutionPolicy {
                sandbox: mode,
                ..writable
            }
        };
        let (session, task, turn) = running_session(&f, selected);
        assert!(session
            .authorize_workspace_promotion_fixture(
                task,
                turn,
                WorkspacePromotionFixtureIntent::Apply(f.artifact()),
            )
            .is_err());
    }

    // A real retained child in a second TaskSession sharing this workspace
    // owns the existing process lease. No competing workspace lock is used.
    let (mut runner, runner_task, runner_turn) = running_session(
        &f,
        TaskExecutionPolicy::danger_full_access(ApprovalPolicy::OnRequest),
    );
    runner.close_processes_on_retained_turn_end();
    let request = HostProcessRequest::new(
        "/bin/sh".into(),
        vec!["-c".into(), "printf live; IFS= read -r input".into()],
        f.root_path.to_string_lossy().into_owned(),
    )
    .unwrap()
    .with_yield_time_ms(200);
    let running = runner
        .run_exec_command(runner_task, runner_turn, &request)
        .unwrap();
    assert_eq!(
        running.outcome,
        crate::ProcessOutcome::Running,
        "{running:?}"
    );
    assert!(!running.cleanup_confirmed);
    let (session, task, turn) = running_session(&f, writable);
    let permit = session
        .authorize_workspace_promotion_fixture(
            task,
            turn,
            WorkspacePromotionFixtureIntent::Apply(f.artifact()),
        )
        .unwrap();
    let result = session.execute_workspace_promotion_fixture(
        permit,
        &f.backup,
        |bytes| f.write_journal(bytes),
        || Ok(()),
    );
    // Settle the real child even if the fixture detects a regression.
    let cleanup = runner.settle_retained_turn_processes(runner_task, runner_turn);
    assert!(
        result.is_err(),
        "live workspace descendant must fence promotion"
    );
    assert!(cleanup.is_ok());
    assert!(!runner.unresolved_retained_process_lifetime());
    assert_eq!(f.text("nested/first"), "original first");
    assert_eq!(f.text("second"), "original second");
    assert!(fs::read_dir(&f.backup_path).unwrap().next().is_none());
}

#[test]
fn real_mixed_additions_and_replacements_rollback_in_reverse_parent_order() {
    let f = Fixture::new();
    let mut artifact = f.artifact();
    artifact.changes.extend([
        WorkspaceStageChange::CreateDirectory {
            path: "newdir".into(),
        },
        WorkspaceStageChange::CreateDirectory {
            path: "newdir/child".into(),
        },
        WorkspaceStageChange::CreateText {
            path: "newdir/child/file".into(),
            contents: "new nested".into(),
        },
        WorkspaceStageChange::CreateText {
            path: "rootfile".into(),
            contents: "new root".into(),
        },
    ]);
    let (outcome, record) = apply(&f.root, &f.backup, &artifact, |bytes| {
        f.write_journal(bytes)
    })
    .unwrap();
    assert_eq!(outcome, PromotionOutcome::AppliedRetained);
    assert_eq!(f.text("newdir/child/file"), "new nested");
    assert_eq!(f.text("rootfile"), "new root");
    assert!((0..record.entries.len())
        .all(|i| inspect(&f.root, &f.backup, &record, i) == ObservedState::Applied));
    let (outcome, record) = rollback(&f.root, &f.backup, &f.journal(), |bytes| {
        f.write_journal(bytes)
    })
    .unwrap();
    assert_eq!(outcome, PromotionOutcome::RestoredRetained);
    assert_eq!(f.text("nested/first"), "original first");
    assert_eq!(f.text("second"), "original second");
    assert!(!f.root_path.join("newdir").exists());
    assert!(!f.root_path.join("rootfile").exists());
    assert_eq!(f.backup_text(&record.entries[4]), "new nested");
    assert_eq!(f.backup_text(&record.entries[5]), "new root");
    assert!((0..record.entries.len())
        .all(|i| inspect(&f.root, &f.backup, &record, i) == ObservedState::Restored));
}

#[test]
fn atomic_addition_never_clobbers_concurrent_creation() {
    let f = Fixture::new();
    let mut artifact = f.artifact();
    artifact.changes = vec![WorkspaceStageChange::CreateText {
        path: "new".into(),
        contents: "candidate".into(),
    }];
    let (outcome, record) = apply_with_exchange(
        &f.root,
        &f.backup,
        &artifact,
        |bytes| f.write_journal(bytes),
        |action, left, left_name, right, right_name| {
            fs::write(f.root_path.join("new"), "concurrent user creation").unwrap();
            action.execute(left, left_name, right, right_name)
        },
    )
    .unwrap();
    assert_eq!(outcome, PromotionOutcome::RecoveryHold);
    assert_eq!(f.text("new"), "concurrent user creation");
    assert_eq!(f.backup_text(&record.entries[0]), "candidate");
}

#[test]
fn rollback_preserves_unplanned_children_and_racing_directory_edits() {
    for race in [false, true] {
        let f = Fixture::new();
        let mut artifact = f.artifact();
        artifact.changes = vec![
            WorkspaceStageChange::CreateDirectory {
                path: "newdir".into(),
            },
            WorkspaceStageChange::CreateText {
                path: "newdir/child".into(),
                contents: "candidate".into(),
            },
        ];
        let (outcome, _) = apply(&f.root, &f.backup, &artifact, |bytes| {
            f.write_journal(bytes)
        })
        .unwrap();
        assert_eq!(outcome, PromotionOutcome::AppliedRetained);
        if !race {
            fs::write(f.root_path.join("newdir/user"), "user data").unwrap();
        }
        let (outcome, record) = rollback_with_exchange(
            &f.root,
            &f.backup,
            &f.journal(),
            |bytes| f.write_journal(bytes),
            |action, left, left_name, right, right_name| {
                if race && left_name == OsStr::new("newdir") {
                    fs::write(f.root_path.join("newdir/user"), "user data").unwrap();
                }
                action.execute(left, left_name, right, right_name)
            },
        )
        .unwrap();
        assert_eq!(outcome, PromotionOutcome::RecoveryHold);
        let retained_user = if race {
            f.backup_path.join(&record.entries[0].backup).join("user")
        } else {
            f.root_path.join("newdir/user")
        };
        assert_eq!(fs::read_to_string(retained_user).unwrap(), "user data");
        assert_eq!(f.backup_text(&record.entries[1]), "candidate");
    }
}

#[test]
fn addition_after_rename_before_receipt_is_reconciled_without_replay() {
    let f = Fixture::new();
    let mut artifact = f.artifact();
    artifact.changes = vec![WorkspaceStageChange::CreateText {
        path: "new".into(),
        contents: "candidate".into(),
    }];
    let mut failed = false;
    let (outcome, _) = apply(&f.root, &f.backup, &artifact, |bytes| {
        let record = Journal::decode(bytes, &f.root, &f.backup)?;
        if failed || record.entries[0].state == IntentState::Applied {
            failed = true;
            return Err(io::Error::other("interrupted receipt"));
        }
        f.write_journal(bytes)
    })
    .unwrap();
    assert_eq!(outcome, PromotionOutcome::RecoveryHold);
    assert_eq!(f.text("new"), "candidate");
    let record = Journal::decode(&f.journal(), &f.root, &f.backup).unwrap();
    assert_eq!(record.entries[0].state, IntentState::Staged);
    assert_eq!(
        inspect(&f.root, &f.backup, &record, 0),
        ObservedState::Applied
    );
    let (outcome, record) = rollback(&f.root, &f.backup, &f.journal(), |bytes| {
        f.write_journal(bytes)
    })
    .unwrap();
    assert_eq!(outcome, PromotionOutcome::RestoredRetained);
    assert!(!f.root_path.join("new").exists());
    assert_eq!(f.backup_text(&record.entries[0]), "candidate");
}

#[test]
fn substituted_created_parent_stops_recovery_before_mutation() {
    let f = Fixture::new();
    let mut artifact = f.artifact();
    artifact.changes = vec![
        WorkspaceStageChange::CreateDirectory {
            path: "newdir".into(),
        },
        WorkspaceStageChange::CreateText {
            path: "newdir/child".into(),
            contents: "candidate".into(),
        },
    ];
    let (outcome, _) = apply(&f.root, &f.backup, &artifact, |bytes| {
        f.write_journal(bytes)
    })
    .unwrap();
    assert_eq!(outcome, PromotionOutcome::AppliedRetained);
    fs::rename(f.root_path.join("newdir"), f.root_path.join("original-dir")).unwrap();
    fs::create_dir(f.root_path.join("newdir")).unwrap();
    fs::rename(
        f.root_path.join("original-dir/child"),
        f.root_path.join("newdir/child"),
    )
    .unwrap();
    let (outcome, _) = rollback(&f.root, &f.backup, &f.journal(), |bytes| {
        f.write_journal(bytes)
    })
    .unwrap();
    assert_eq!(outcome, PromotionOutcome::RecoveryHold);
    assert_eq!(f.text("newdir/child"), "candidate");
    assert!(f.root_path.join("original-dir").is_dir());
}

#[test]
fn unsupported_inherited_directory_metadata_rejects_creation_before_effect() {
    let f = Fixture::new();
    fs::set_permissions(
        f.root_path.join("nested"),
        fs::Permissions::from_mode(0o2775),
    )
    .unwrap();
    let mut artifact = f.artifact();
    artifact.changes = vec![WorkspaceStageChange::CreateText {
        path: "nested/new".into(),
        contents: "candidate".into(),
    }];
    assert!(apply(&f.root, &f.backup, &artifact, |bytes| f
        .write_journal(bytes))
    .is_err());
    assert!(!f.root_path.join("nested/new").exists());
    assert!(fs::read_dir(&f.backup_path).unwrap().next().is_none());
}

#[test]
fn rollback_rejects_special_mode_acquired_by_retained_original_or_replacement() {
    for special in [0o4000, 0o2000, 0o1000] {
        for retained in [false, true] {
            let f = Fixture::new();
            let artifact = f.artifact();
            let (status, record) = apply(&f.root, &f.backup, &artifact, |bytes| {
                f.write_journal(bytes)
            })
            .unwrap();
            assert_eq!(status, PromotionOutcome::AppliedRetained);
            let path = if retained {
                f.backup_path.join(&record.entries[0].backup)
            } else {
                f.root_path.join("nested/first")
            };
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode | special)).unwrap();
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & special,
                special
            );
            let (status, _) = rollback(&f.root, &f.backup, &f.journal(), |bytes| {
                f.write_journal(bytes)
            })
            .unwrap();
            assert_eq!(status, PromotionOutcome::RecoveryHold);
            assert_eq!(f.text("nested/first"), "updated first");
            assert_eq!(f.text("second"), "updated second");
            assert_eq!(f.backup_text(&record.entries[0]), "original first");
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & special,
                special
            );
        }
    }
}

#[test]
fn rollback_rejects_special_mode_acquired_by_created_directory() {
    for special in [0o2000, 0o1000] {
        let f = Fixture::new();
        let mut artifact = f.artifact();
        artifact.changes = vec![
            WorkspaceStageChange::CreateDirectory {
                path: "newdir".into(),
            },
            WorkspaceStageChange::CreateText {
                path: "newdir/new".into(),
                contents: "candidate".into(),
            },
        ];
        let (outcome, _) = apply(&f.root, &f.backup, &artifact, |bytes| {
            f.write_journal(bytes)
        })
        .unwrap();
        assert_eq!(outcome, PromotionOutcome::AppliedRetained);
        let path = f.root_path.join("newdir");
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode | special)).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & special,
            special
        );
        let (outcome, _) = rollback(&f.root, &f.backup, &f.journal(), |bytes| {
            f.write_journal(bytes)
        })
        .unwrap();
        assert_eq!(outcome, PromotionOutcome::RecoveryHold);
        assert_eq!(f.text("newdir/new"), "candidate");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & special,
            special
        );
    }
}

fn deletion(f: &Fixture) -> WorkspaceStageArtifact {
    let mut a = f.artifact();
    a.changes = vec![WorkspaceStageChange::DeleteText {
        path: "nested/first".into(),
        before_sha256: digest(b"original first"),
    }];
    a
}

#[test]
fn deletion_relocates_exact_inode_and_rolls_back_without_overwrite() {
    let f = Fixture::new();
    let path = f.root_path.join("nested/first");
    let original = fs::metadata(&path).unwrap();
    let (outcome, record) =
        apply(&f.root, &f.backup, &deletion(&f), |b| f.write_journal(b)).unwrap();
    assert_eq!(outcome, PromotionOutcome::AppliedRetained);
    assert!(!path.exists());
    let retained = f.backup_path.join(&record.entries[0].backup);
    assert_eq!(fs::metadata(&retained).unwrap().ino(), original.ino());
    assert_eq!(fs::read_to_string(&retained).unwrap(), "original first");
    let (outcome, _) = rollback(&f.root, &f.backup, &f.journal(), |b| f.write_journal(b)).unwrap();
    assert_eq!(outcome, PromotionOutcome::RestoredRetained);
    assert_eq!(fs::metadata(&path).unwrap().ino(), original.ino());
    assert_eq!(f.text("nested/first"), "original first");
    assert!(!retained.exists());
    let (outcome, _) = rollback(&f.root, &f.backup, &f.journal(), |b| f.write_journal(b)).unwrap();
    assert_eq!(outcome, PromotionOutcome::RestoredRetained);
}

#[test]
fn deletion_recovery_holds_concurrent_recreation_and_changed_backup() {
    for changed_backup in [false, true] {
        let f = Fixture::new();
        let (outcome, record) =
            apply(&f.root, &f.backup, &deletion(&f), |b| f.write_journal(b)).unwrap();
        assert_eq!(outcome, PromotionOutcome::AppliedRetained);
        let retained = f.backup_path.join(&record.entries[0].backup);
        let path = f.root_path.join("nested/first");
        if changed_backup {
            fs::write(&retained, "concurrently edited original").unwrap();
        } else {
            fs::write(&path, "concurrent new file").unwrap();
        }
        let journal = f.journal();
        let (outcome, _) = rollback(&f.root, &f.backup, &journal, |b| f.write_journal(b)).unwrap();
        assert_eq!(outcome, PromotionOutcome::RecoveryHold);
        assert_eq!(f.journal(), journal);
        if changed_backup {
            assert!(!path.exists());
            assert_eq!(
                fs::read_to_string(&retained).unwrap(),
                "concurrently edited original"
            );
        } else {
            assert_eq!(fs::read_to_string(&path).unwrap(), "concurrent new file");
            assert_eq!(fs::read_to_string(&retained).unwrap(), "original first");
        }
    }
}

#[test]
fn deletion_denies_changed_baseline_before_effect() {
    let f = Fixture::new();
    let artifact = deletion(&f);
    fs::write(f.root_path.join("nested/first"), "user changed source").unwrap();
    assert!(apply(&f.root, &f.backup, &artifact, |b| f.write_journal(b)).is_err());
    assert_eq!(f.text("nested/first"), "user changed source");
    assert_eq!(fs::read_dir(&f.backup_path).unwrap().count(), 0);
}

#[test]
fn deletion_after_move_before_receipt_is_recoverable_only_by_explicit_rollback() {
    let f = Fixture::new();
    let mut failed = false;
    let (status, record) = apply(&f.root, &f.backup, &deletion(&f), |bytes| {
        let journal = Journal::decode(bytes, &f.root, &f.backup)?;
        if failed || journal.entries[0].state == IntentState::Applied {
            failed = true;
            return Err(io::Error::other("interrupted deletion receipt"));
        }
        f.write_journal(bytes)
    })
    .unwrap();
    assert_eq!(status, PromotionOutcome::RecoveryHold);
    assert!(!f.root_path.join("nested/first").exists());
    assert_eq!(f.backup_text(&record.entries[0]), "original first");
    let persisted = Journal::decode(&f.journal(), &f.root, &f.backup).unwrap();
    assert_eq!(persisted.entries[0].state, IntentState::Staged);
    assert_eq!(
        inspect(&f.root, &f.backup, &persisted, 0),
        ObservedState::Applied
    );
    let (status, _) = rollback(&f.root, &f.backup, &f.journal(), |b| f.write_journal(b)).unwrap();
    assert_eq!(status, PromotionOutcome::RestoredRetained);
    assert_eq!(f.text("nested/first"), "original first");
}

#[test]
fn deletion_direct_writer_race_retains_actual_inode_and_does_not_replay() {
    let f = Fixture::new();
    let path = f.root_path.join("nested/first");
    let mut writer = fs::OpenOptions::new().write(true).open(&path).unwrap();
    let (status, record) = apply_with_operation(
        &f.root,
        &f.backup,
        &deletion(&f),
        Uuid::new_v4(),
        |b| f.write_journal(b),
        |action, left, left_name, right, right_name| {
            writer.set_len(0).unwrap();
            writer.write_all(b"racing user edit").unwrap();
            writer.sync_all().unwrap();
            action.execute(left, left_name, right, right_name)
        },
    )
    .unwrap();
    assert_eq!(status, PromotionOutcome::RecoveryHold);
    assert!(!path.exists());
    assert_eq!(f.backup_text(&record.entries[0]), "racing user edit");
    let (status, _) = rollback(&f.root, &f.backup, &f.journal(), |b| f.write_journal(b)).unwrap();
    assert_eq!(status, PromotionOutcome::RecoveryHold);
    assert_eq!(f.backup_text(&record.entries[0]), "racing user edit");
}

#[test]
fn deletion_rollback_does_not_clobber_path_created_in_rename_gap() {
    let f = Fixture::new();
    let (_, record) = apply(&f.root, &f.backup, &deletion(&f), |b| f.write_journal(b)).unwrap();
    let path = f.root_path.join("nested/first");
    let (status, _) = rollback_with_exchange(
        &f.root,
        &f.backup,
        &f.journal(),
        |b| f.write_journal(b),
        |action, left, left_name, right, right_name| {
            fs::write(&path, "racing user recreation").unwrap();
            action.execute(left, left_name, right, right_name)
        },
    )
    .unwrap();
    assert_eq!(status, PromotionOutcome::RecoveryHold);
    assert_eq!(f.text("nested/first"), "racing user recreation");
    assert_eq!(f.backup_text(&record.entries[0]), "original first");
}

#[test]
fn deletion_denies_unsupported_source_and_wrong_digest() {
    for case in 0..3 {
        let f = Fixture::new();
        let path = f.root_path.join("nested/first");
        let digest_value = match case {
            0 => {
                fs::hard_link(&path, f.root_path.join("alias")).unwrap();
                digest(b"original first")
            }
            1 => {
                fs::write(&path, [0xff]).unwrap();
                digest(&[0xff])
            }
            _ => digest(b"wrong digest"),
        };
        let mut a = f.artifact();
        a.changes = vec![WorkspaceStageChange::DeleteText {
            path: "nested/first".into(),
            before_sha256: digest_value,
        }];
        let bytes = fs::read(&path).unwrap();
        assert!(apply(&f.root, &f.backup, &a, |b| f.write_journal(b)).is_err());
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert_eq!(fs::read_dir(&f.backup_path).unwrap().count(), 0);
    }
}

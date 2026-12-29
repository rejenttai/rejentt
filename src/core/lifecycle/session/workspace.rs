//! Workspace reads, searches, guidance and writes owned by a task session.

use super::super::errors::{
    WorkspaceCreateDirectoryError, WorkspaceGuidanceReadError, WorkspaceListError,
    WorkspaceReadError, WorkspaceReplaceError, WorkspaceSearchError, WorkspaceSearchLocation,
    WorkspaceWriteError,
};
use super::TaskSession;
use crate::core::task::{Task, TurnState, WorkspaceRevisionFence};
use crate::tools::{
    apply_patch_file_at_with_revision, create_directory_at, create_text_file_at,
    list_task_directory_names_at, read_project_guidance_at, read_root_agents_md_at,
    read_text_file_at, replace_text_file_at_with_revision, search_text_files_at,
    search_tree_text_files_advisory_at, search_tree_text_files_at, AdvisorySearchOmissions,
    FileIdentity, PatchEvidence, WorkspaceRoot,
};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLockReadGuard, RwLockWriteGuard};
use uuid::Uuid;

impl TaskSession {
    pub(super) fn running_workspace_task(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
    ) -> Result<&Task, WorkspaceReadError> {
        if self.recovered_process_cleanup_pending {
            return Err(WorkspaceReadError::File {
                message: "previous process lifetime could not be reconciled after restart".into(),
            });
        }
        let task = self
            .get_task(task_id)
            .ok_or(WorkspaceReadError::TaskNotFound { task_id })?;
        let turn = match task.get_turn(turn_id) {
            Some(turn) => turn,
            None => {
                let owner_task_id = self
                    .tasks
                    .iter()
                    .find(|candidate| candidate.get_turn(turn_id).is_some())
                    .map(Task::id);
                return match owner_task_id {
                    Some(owner_task_id) => Err(WorkspaceReadError::ForeignTurn {
                        task_id,
                        turn_id,
                        owner_task_id,
                    }),
                    None => Err(WorkspaceReadError::TurnNotFound { task_id, turn_id }),
                };
            }
        };
        if turn.state() != TurnState::Running {
            return Err(WorkspaceReadError::TurnNotRunning {
                turn_id,
                state: turn.state(),
            });
        }
        Ok(task)
    }

    /// Returns the exact captured workspace root for trusted in-crate preflight checks.
    pub(crate) fn task_workspace_root(
        &self,
        task_id: Uuid,
    ) -> Result<&WorkspaceRoot, &'static str> {
        let task = self.get_task(task_id).ok_or("task not found")?;
        task.workspace_root
            .as_ref()
            .map(Arc::as_ref)
            .map_err(|_| "task workspace is unavailable")
    }

    pub(crate) fn read_root_project_guidance(
        &self,
        task_id: Uuid,
    ) -> Result<Option<String>, WorkspaceGuidanceReadError> {
        let task = self
            .get_task(task_id)
            .ok_or(WorkspaceGuidanceReadError::WorkspaceUnavailable)?;
        let root = task
            .workspace_root
            .as_ref()
            .map_err(|_| WorkspaceGuidanceReadError::WorkspaceUnavailable)?;
        let _snapshot = capture_workspace_read_snapshot(task)
            .map_err(|_| WorkspaceGuidanceReadError::WorkspaceUnavailable)?;
        read_root_agents_md_at(root).map_err(Into::into)
    }

    pub(crate) fn read_project_guidance_for_targets(
        &self,
        task_id: Uuid,
        targets: &[PathBuf],
    ) -> Result<Option<String>, WorkspaceGuidanceReadError> {
        let task = self
            .get_task(task_id)
            .ok_or(WorkspaceGuidanceReadError::WorkspaceUnavailable)?;
        let root = task
            .workspace_root
            .as_ref()
            .map_err(|_| WorkspaceGuidanceReadError::WorkspaceUnavailable)?;
        let _snapshot = capture_workspace_read_snapshot(task)
            .map_err(|_| WorkspaceGuidanceReadError::WorkspaceUnavailable)?;
        read_project_guidance_at(root, targets).map_err(Into::into)
    }

    /// Checks task ownership and running-turn state without performing a workspace operation.
    pub(crate) fn validate_running_turn(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
    ) -> Result<(), WorkspaceReadError> {
        self.running_workspace_task(task_id, turn_id).map(|_| ())
    }

    /// Captures the current managed revision for an approved registered extension effect.
    pub(crate) fn extension_workspace_snapshot(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
    ) -> Result<(FileIdentity, u64), WorkspaceReadError> {
        let task = self.running_workspace_task(task_id, turn_id)?;
        let snapshot = capture_workspace_read_snapshot(task)?;
        Ok((snapshot.identity, snapshot.revision))
    }

    /// Runs one effect only while the captured workspace identity and revision are still current.
    /// The read lease stays held for the full synchronous effect, excluding managed writers.
    pub(crate) fn with_extension_workspace_snapshot<T>(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        expected_identity: FileIdentity,
        expected_revision: u64,
        effect: impl FnOnce() -> T,
    ) -> Result<Option<T>, WorkspaceReadError> {
        let task = self.running_workspace_task(task_id, turn_id)?;
        let snapshot = capture_workspace_read_snapshot(task)?;
        if snapshot.identity != expected_identity || snapshot.revision != expected_revision {
            return Ok(None);
        }
        Ok(Some(effect()))
    }

    /// Reads one UTF-8 file for a currently running turn owned by this session.
    ///
    /// The relative path is resolved from this task's creation directory and follows the same
    /// workspace boundary, symlink, regular-file, and 1 MiB policies as the `show` command.
    /// This operation borrows the session immutably and does not change lifecycle state or history.
    pub fn read_workspace_file(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        path: &Path,
    ) -> Result<String, WorkspaceReadError> {
        let task = self.running_workspace_task(task_id, turn_id)?;
        let root = task
            .workspace_root
            .as_ref()
            .map_err(|error| WorkspaceReadError::File {
                message: format!("task workspace could not be resolved: {}", error.message()),
            })?;
        let _snapshot = capture_workspace_read_snapshot(task)?;
        read_text_file_at(root, path.as_os_str()).map_err(|error| WorkspaceReadError::File {
            message: error.message().to_owned(),
        })
    }

    /// Lists immediate filesystem-native entry names for a currently running owned turn.
    ///
    /// The relative path is resolved from this task's creation directory and follows the same
    /// workspace boundary, symlink, missing-path, and directory policies as the `list` command.
    /// Names use the same deterministic order as `list` and can be used directly as path
    /// components. At most 1,024 immediate names are returned; larger directories fail without a
    /// partial result. This operation borrows the session immutably and does not change lifecycle
    /// state or history.
    pub fn list_workspace_directory(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        path: &Path,
    ) -> Result<Vec<OsString>, WorkspaceListError> {
        let task = self
            .running_workspace_task(task_id, turn_id)
            .map_err(WorkspaceListError::from)?;
        let root = task
            .workspace_root
            .as_ref()
            .map_err(|error| WorkspaceListError::Directory {
                message: format!("task workspace could not be resolved: {}", error.message()),
            })?;
        let _snapshot = capture_workspace_read_snapshot(task)?;
        list_task_directory_names_at(root, path.as_os_str()).map_err(|error| {
            WorkspaceListError::Directory {
                message: error.message().to_owned(),
            }
        })
    }

    /// Searches immediate regular UTF-8 files in one workspace directory for a literal query.
    ///
    /// Paths are relative to the task's captured workspace. Entry symlinks and non-regular files
    /// are skipped; directory traversal is not recursive. Queries, total bytes scanned, and
    /// returned file-line locations are bounded to 4 KiB, 16 MiB, and 10,000 locations. Each
    /// file remains limited to 1 MiB, and directories use the existing 1,024-entry limit. Query
    /// and file contents are not retained in task activity history.
    pub fn search_workspace_text(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        directory: &Path,
        query: &str,
    ) -> Result<Vec<WorkspaceSearchLocation>, WorkspaceSearchError> {
        let task = self
            .running_workspace_task(task_id, turn_id)
            .map_err(WorkspaceSearchError::from)?;
        let root = task
            .workspace_root
            .as_ref()
            .map_err(|error| WorkspaceSearchError::Search {
                message: format!("task workspace could not be resolved: {}", error.message()),
            })?;
        let _snapshot = capture_workspace_read_snapshot(task)?;
        workspace_search_locations(search_text_files_at(root, directory.as_os_str(), query))
    }

    /// Creates exactly one directory for a currently running turn owned by this session.
    ///
    /// The relative path is resolved from this task's captured workspace. Its parent must already
    /// exist; symlink components, escaping paths, and existing targets are rejected. Creation uses
    /// the process umask and does not change lifecycle state or history.
    pub fn create_workspace_directory(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        path: &Path,
    ) -> Result<(), WorkspaceCreateDirectoryError> {
        let task = self
            .running_workspace_task(task_id, turn_id)
            .map_err(WorkspaceCreateDirectoryError::from)?;
        let root = task.workspace_root.as_ref().map_err(|error| {
            WorkspaceCreateDirectoryError::Directory {
                message: format!("task workspace could not be resolved: {}", error.message()),
            }
        })?;
        let _mutation = begin_managed_workspace_mutation(
            &task.workspace_revision,
            root,
            self.task_sandbox_mode(task_id)
                == Some(crate::tools::permission_policy::SandboxMode::DangerFullAccess),
        )
        .map_err(|message| WorkspaceCreateDirectoryError::Directory {
            message: message.into(),
        })?;
        create_directory_at(root, path.as_os_str()).map_err(|error| {
            WorkspaceCreateDirectoryError::Directory {
                message: error.message().to_owned(),
            }
        })
    }

    /// Searches regular UTF-8 files recursively under one workspace directory for a literal query.
    ///
    /// Paths are relative to the task's captured workspace. Entry symlinks and non-regular files
    /// are skipped; hidden entries are included. Queries, files, cumulative bytes, locations,
    /// traversal depth, and directory entries are bounded to 4 KiB, 1 MiB, 16 MiB, 10,000,
    /// 16 levels, and 4,096 entries. Query and file contents are not retained in activity history.
    pub fn search_workspace_tree_text(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        directory: &Path,
        query: &str,
    ) -> Result<Vec<WorkspaceSearchLocation>, WorkspaceSearchError> {
        let task = self
            .running_workspace_task(task_id, turn_id)
            .map_err(WorkspaceSearchError::from)?;
        let root = task
            .workspace_root
            .as_ref()
            .map_err(|error| WorkspaceSearchError::Search {
                message: format!("task workspace could not be resolved: {}", error.message()),
            })?;
        let _snapshot = capture_workspace_read_snapshot(task)?;
        workspace_search_locations(search_tree_text_files_at(
            root,
            directory.as_os_str(),
            query,
        ))
    }

    /// Advisory workspace search for an existing authorized running turn.
    /// This does not change the strict native search contract.
    pub(crate) fn search_advisory_workspace_locations(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        query: &str,
    ) -> Result<(Vec<WorkspaceSearchLocation>, AdvisorySearchOmissions), WorkspaceSearchError> {
        let task = self
            .running_workspace_task(task_id, turn_id)
            .map_err(WorkspaceSearchError::from)?;
        let root = task
            .workspace_root
            .as_ref()
            .map_err(|error| WorkspaceSearchError::Search {
                message: format!("task workspace could not be resolved: {}", error.message()),
            })?;
        let _snapshot = capture_workspace_read_snapshot(task)?;
        let result = search_tree_text_files_advisory_at(root, Path::new(".").as_os_str(), query);
        let (locations, omissions) = result.map_err(|error| WorkspaceSearchError::Search {
            message: error.message().to_owned(),
        })?;
        Ok((workspace_search_locations(Ok(locations))?, omissions))
    }

    /// Creates one UTF-8 file for a currently running turn owned by this session.
    ///
    /// The relative path is resolved from this task's creation directory and follows the same
    /// workspace boundary, symlink, parent-directory, create-only, and 1 MiB policies as the
    /// `write` command. This operation borrows the session immutably and does not change lifecycle
    /// state or history.
    pub fn create_workspace_file(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        path: &Path,
        text: &str,
    ) -> Result<(), WorkspaceWriteError> {
        let task = self
            .running_workspace_task(task_id, turn_id)
            .map_err(WorkspaceWriteError::from)?;
        let root = task
            .workspace_root
            .as_ref()
            .map_err(|error| WorkspaceWriteError::File {
                message: format!("task workspace could not be resolved: {}", error.message()),
            })?;
        let _mutation = begin_managed_workspace_mutation(
            &task.workspace_revision,
            root,
            self.task_sandbox_mode(task_id)
                == Some(crate::tools::permission_policy::SandboxMode::DangerFullAccess),
        )
        .map_err(|message| WorkspaceWriteError::File {
            message: message.into(),
        })?;
        create_text_file_at(root, path.as_os_str(), text).map_err(|error| {
            WorkspaceWriteError::File {
                message: error.message().to_owned(),
            }
        })
    }

    /// Replaces one unique exact text match in an existing UTF-8 file for a running task turn.
    ///
    /// The path is resolved beneath the task's captured workspace. Symlink path components,
    /// non-regular files, missing parents, and content over 1 MiB are rejected. The replacement
    /// is staged beside the original and committed with an atomic rename; this operation does not
    /// change lifecycle state or retain either text value in task history. Returns the resulting
    /// file size in bytes.
    pub fn replace_workspace_text(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        path: &Path,
        match_text: &str,
        replacement_text: &str,
    ) -> Result<usize, WorkspaceReplaceError> {
        self.replace_workspace_text_with_revision(
            task_id,
            turn_id,
            path,
            match_text,
            replacement_text,
            None,
        )
    }

    pub(crate) fn replace_workspace_text_with_revision(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        path: &Path,
        match_text: &str,
        replacement_text: &str,
        expected_revision: Option<&str>,
    ) -> Result<usize, WorkspaceReplaceError> {
        let task = self
            .running_workspace_task(task_id, turn_id)
            .map_err(WorkspaceReplaceError::from)?;
        let root = task
            .workspace_root
            .as_ref()
            .map_err(|error| WorkspaceReplaceError::File {
                message: format!("task workspace could not be resolved: {}", error.message()),
            })?;
        let _mutation = begin_managed_workspace_mutation(
            &task.workspace_revision,
            root,
            self.task_sandbox_mode(task_id)
                == Some(crate::tools::permission_policy::SandboxMode::DangerFullAccess),
        )
        .map_err(|message| WorkspaceReplaceError::File {
            message: message.into(),
        })?;
        replace_text_file_at_with_revision(
            root,
            path.as_os_str(),
            match_text,
            replacement_text,
            expected_revision,
        )
        .map_err(|error| WorkspaceReplaceError::File {
            message: error.message().to_owned(),
        })
    }

    /// Applies one context-checked unified diff to an existing UTF-8 file in a running task.
    ///
    /// The patch is resolved beneath the task's captured workspace. It preserves the file's line
    /// endings and supported permission bits, and succeeds only after atomic replacement and
    /// exact readback verification.
    pub(crate) fn apply_workspace_patch_with_revision(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        path: &Path,
        patch: &str,
        expected_revision: Option<&str>,
    ) -> Result<PatchEvidence, WorkspaceReplaceError> {
        let task = self
            .running_workspace_task(task_id, turn_id)
            .map_err(WorkspaceReplaceError::from)?;
        let root = task
            .workspace_root
            .as_ref()
            .map_err(|error| WorkspaceReplaceError::File {
                message: format!("task workspace could not be resolved: {}", error.message()),
            })?;
        let _mutation = begin_managed_workspace_mutation(
            &task.workspace_revision,
            root,
            self.task_sandbox_mode(task_id)
                == Some(crate::tools::permission_policy::SandboxMode::DangerFullAccess),
        )
        .map_err(|message| WorkspaceReplaceError::File {
            message: message.into(),
        })?;
        apply_patch_file_at_with_revision(root, path.as_os_str(), patch, expected_revision).map_err(
            |error| WorkspaceReplaceError::File {
                message: error.message().to_owned(),
            },
        )
    }
}

// Strict host fixture only. A production transactional mode must still bind
// its durable recovery marker to the existing host admission/release path
// and obtain explicit promotion authorization through the shared Runtime.
#[cfg(all(test, target_os = "linux", feature = "bounded-workspace-host-fixture"))]
pub(crate) struct WorkspacePromotionFixturePermit {
    session: Uuid,
    task: Uuid,
    turn: Uuid,
    workspace: FileIdentity,
    revision: u64,
    generation: u64,
    expires_at: std::time::Instant,
    intent: crate::tools::WorkspacePromotionFixtureIntent,
    operation: Uuid,
}

#[cfg(all(test, target_os = "linux", feature = "bounded-workspace-host-fixture"))]
impl WorkspacePromotionFixturePermit {
    pub(crate) fn operation(&self) -> Uuid {
        self.operation
    }
}

#[cfg(all(test, target_os = "linux", feature = "bounded-workspace-host-fixture"))]
impl TaskSession {
    /// The strict fixture's trusted host makes a separate promotion decision
    /// by passing an immutable artifact or exact rollback journal. This
    /// non-clone permit is consumed by value; no parallel grant map exists.
    pub(crate) fn authorize_workspace_promotion_fixture(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
        intent: crate::tools::WorkspacePromotionFixtureIntent,
    ) -> std::io::Result<WorkspacePromotionFixturePermit> {
        use crate::tools::permission_policy::SandboxMode;
        use std::sync::atomic::Ordering;
        let task = self
            .running_workspace_task(task_id, turn_id)
            .map_err(std::io::Error::other)?;
        let root = task
            .workspace_root
            .as_ref()
            .map_err(|_| std::io::Error::other("workspace is unavailable"))?;
        let workspace = capture_workspace_read_snapshot(task).map_err(std::io::Error::other)?;
        if let crate::tools::WorkspacePromotionFixtureIntent::Apply(artifact) = &intent {
            artifact
                .source
                .verify_current(&root.process_descriptor()?)?;
        }
        let snapshots = self
            .permission_modes
            .lock()
            .map_err(|_| std::io::Error::other("task permission state is unavailable"))?;
        let snapshot = snapshots
            .get(&task_id)
            .ok_or_else(|| std::io::Error::other("task execution policy is unavailable"))?;
        if snapshot.policy.sandbox != SandboxMode::WorkspaceWrite
            || snapshot.task_cancellation.load(Ordering::SeqCst)
            || snapshot.active_host_cancellation.is_some()
            || snapshot.host_process_recovery_hold
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "workspace promotion fixture requires a live writable task with settled process state",
            ));
        }
        Ok(WorkspacePromotionFixturePermit {
            session: self.id(),
            task: task_id,
            turn: turn_id,
            workspace: workspace.identity,
            revision: workspace.revision,
            generation: snapshot.generation,
            expires_at: std::time::Instant::now()
                .checked_add(std::time::Duration::from_secs(60))
                .ok_or_else(|| {
                    std::io::Error::other("workspace promotion expiry is unavailable")
                })?,
            operation: intent.operation_id()?,
            intent,
        })
    }

    pub(crate) fn execute_workspace_promotion_fixture(
        &self,
        permit: WorkspacePromotionFixturePermit,
        backup: &WorkspaceRoot,
        write_journal: impl FnMut(&[u8]) -> std::io::Result<()>,
        mut verify_host_binding: impl FnMut() -> std::io::Result<()>,
    ) -> std::io::Result<crate::tools::PromotionOutcome> {
        use crate::tools::permission_policy::SandboxMode;
        use std::sync::atomic::Ordering;
        let denied = || {
            std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "workspace promotion fixture authorization changed",
            )
        };
        if permit.session != self.id() || std::time::Instant::now() >= permit.expires_at {
            return Err(denied());
        }
        let task = self
            .running_workspace_task(permit.task, permit.turn)
            .map_err(std::io::Error::other)?;
        let root = task
            .workspace_root
            .as_ref()
            .map_err(|_| std::io::Error::other("workspace is unavailable"))?;
        if root.identity()? != permit.workspace
            || !super::workspace_revision_fence_is_registered_for_root(
                &task.workspace_revision,
                root,
            )
        {
            return Err(denied());
        }
        // The existing write lease refuses any live process lease across
        // tasks/sessions sharing this captured workspace, and compares the
        // exact authorized revision before advancing it.
        let _mutation = task
            .workspace_revision
            .begin_mutation_at_revision(permit.revision)
            .map_err(|_| denied())?;
        crate::tools::owner_settings::authority::verify_writable_workspace_owner_authority(root)
            .map_err(std::io::Error::other)?;
        // Same lock ordering as the existing execution authority: revision
        // first, permission snapshot second. Keep the generation current
        // for the synchronous bounded effect; the cancellation token is
        // additionally checked at every atomic filesystem exchange.
        let snapshots = self.permission_modes.lock().map_err(|_| denied())?;
        let snapshot = snapshots.get(&permit.task).ok_or_else(denied)?;
        if snapshot.generation != permit.generation
            || snapshot.policy.sandbox != SandboxMode::WorkspaceWrite
            || snapshot.task_cancellation.load(Ordering::SeqCst)
            || snapshot.active_host_cancellation.is_some()
            || snapshot.host_process_recovery_hold
        {
            return Err(denied());
        }
        crate::tools::execute_workspace_promotion_fixture(
            root,
            backup,
            permit.intent,
            permit.operation,
            write_journal,
            || {
                if snapshot.task_cancellation.load(Ordering::SeqCst)
                    || std::time::Instant::now() >= permit.expires_at
                {
                    Err(denied())
                } else {
                    verify_host_binding()
                }
            },
        )
    }
}

struct WorkspaceReadSnapshot<'a> {
    _lease: RwLockReadGuard<'a, ()>,
    identity: FileIdentity,
    revision: u64,
}

fn capture_workspace_read_snapshot(
    task: &Task,
) -> Result<WorkspaceReadSnapshot<'_>, WorkspaceReadError> {
    let root = task
        .workspace_root
        .as_ref()
        .map_err(|error| WorkspaceReadError::File {
            message: error.message().to_owned(),
        })?;
    if !super::workspace_revision_fence_is_registered_for_root(&task.workspace_revision, root) {
        return Err(WorkspaceReadError::File {
            message: "workspace revision state is unavailable".into(),
        });
    }
    let (lease, revision) =
        task.workspace_revision
            .begin_read()
            .map_err(|_| WorkspaceReadError::File {
                message: "workspace revision state is unavailable".into(),
            })?;
    let identity = root.identity().map_err(|error| WorkspaceReadError::File {
        message: error.to_string(),
    })?;
    Ok(WorkspaceReadSnapshot {
        _lease: lease,
        identity,
        revision,
    })
}

fn workspace_search_locations(
    result: Result<Vec<(PathBuf, usize)>, crate::tools::CliError>,
) -> Result<Vec<WorkspaceSearchLocation>, WorkspaceSearchError> {
    result
        .map(|matches| {
            matches
                .into_iter()
                .map(|(path, line)| WorkspaceSearchLocation { path, line })
                .collect()
        })
        .map_err(|error| WorkspaceSearchError::Search {
            message: error.message().to_owned(),
        })
}

fn begin_managed_workspace_mutation<'a>(
    revision: &'a Arc<WorkspaceRevisionFence>,
    root: &WorkspaceRoot,
    owner_full_access: bool,
) -> Result<RwLockWriteGuard<'a, ()>, &'static str> {
    if !super::workspace_revision_fence_is_registered_for_root(revision, root) {
        return Err("workspace revision state is unavailable");
    }
    let lease = revision
        .begin_mutation()
        .map_err(|_| "workspace revision state is unavailable")?;
    if !owner_full_access {
        crate::tools::owner_settings::authority::verify_writable_workspace_owner_authority(root)?;
    }
    Ok(lease)
}

#[cfg(test)]
mod tests {
    use super::TaskSession;
    use crate::core::lifecycle::WorkspaceReadError;
    use crate::core::task::{TaskState, TurnState};
    use uuid::Uuid;

    #[cfg(unix)]
    #[test]
    fn managed_workspace_reads_wait_for_the_shared_mutation_lease() {
        use std::path::Path;
        use std::sync::{mpsc, Arc};
        use std::thread;
        use std::time::Duration;

        // A separate session for the same captured root must share the existing
        // fence. While its writer is between managed changes, no workspace
        // read surface may observe that intermediate state.
        let workspace = tempfile::tempdir().unwrap();
        std::fs::write(workspace.path().join("note.txt"), "before").unwrap();
        std::fs::write(workspace.path().join("AGENTS.md"), "before").unwrap();
        let mut writer = TaskSession::new_in_workspace(workspace.path()).unwrap();
        let writer_id = writer.create_task("writer").id();
        let revision = Arc::clone(&writer.get_task(writer_id).unwrap().workspace_revision);

        for read_kind in 0..7 {
            let mut reader = TaskSession::new_in_workspace(workspace.path()).unwrap();
            let (task_id, turn_id) = {
                let task = reader.create_task("reader");
                task.transition(TaskState::Running).unwrap();
                let turn_id = task.create_turn().unwrap();
                task.transition_turn(turn_id, TurnState::Running).unwrap();
                (task.id(), turn_id)
            };
            let reader_revision = &reader.get_task(task_id).unwrap().workspace_revision;
            assert!(Arc::ptr_eq(&revision, reader_revision));

            let mutation = revision.begin_mutation().unwrap();
            std::fs::write(workspace.path().join("note.txt"), "intermediate").unwrap();
            std::fs::write(workspace.path().join("AGENTS.md"), "intermediate").unwrap();
            let marker = workspace.path().join("complete.txt");
            if marker.exists() {
                std::fs::remove_file(&marker).unwrap();
            }
            let hook = revision.pause_next_read_for_test();
            let (sender, receiver) = mpsc::sync_channel(1);
            let read = thread::spawn(move || {
                let complete = match read_kind {
                    0 => {
                        reader
                            .read_workspace_file(task_id, turn_id, Path::new("note.txt"))
                            .unwrap()
                            == "completed"
                    }
                    1 => reader
                        .list_workspace_directory(task_id, turn_id, Path::new("."))
                        .unwrap()
                        .iter()
                        .any(|name| name == "complete.txt"),
                    2 => !reader
                        .search_workspace_text(task_id, turn_id, Path::new("."), "completed")
                        .unwrap()
                        .is_empty(),
                    3 => !reader
                        .search_workspace_tree_text(task_id, turn_id, Path::new("."), "completed")
                        .unwrap()
                        .is_empty(),
                    4 => !reader
                        .search_advisory_workspace_locations(task_id, turn_id, "completed")
                        .unwrap()
                        .0
                        .is_empty(),
                    5 => reader
                        .read_root_project_guidance(task_id)
                        .unwrap()
                        .is_some_and(|guidance| guidance.contains("completed")),
                    6 => reader
                        .read_project_guidance_for_targets(task_id, &[Path::new("note.txt").into()])
                        .unwrap()
                        .is_some_and(|guidance| guidance.contains("completed")),
                    _ => unreachable!(),
                };
                sender.send(complete).unwrap();
            });
            let reached = hook.wait_until_read_attempted();
            hook.allow_read();
            let blocked = matches!(
                receiver.recv_timeout(Duration::from_millis(50)),
                Err(mpsc::RecvTimeoutError::Timeout)
            );
            std::fs::write(workspace.path().join("note.txt"), "completed").unwrap();
            std::fs::write(workspace.path().join("AGENTS.md"), "completed").unwrap();
            std::fs::write(marker, "completed").unwrap();
            drop(mutation);
            assert!(
                reached.is_ok(),
                "read {read_kind} did not request the workspace lease"
            );
            assert!(
                blocked,
                "read {read_kind} returned during the managed write"
            );
            assert!(receiver.recv_timeout(Duration::from_secs(5)).unwrap());
            read.join().unwrap();
        }
    }

    #[test]
    fn confined_writable_tasks_refuse_owner_settings_in_the_workspace() {
        use crate::test_support::{lock_environment, RestoreEnvironmentVariable};
        use crate::tools::permission_policy::{ApprovalPolicy, SandboxMode, TaskExecutionPolicy};

        let _lock = lock_environment();
        let base = tempfile::tempdir().unwrap();
        let workspace = base.path().join("workspace");
        std::fs::create_dir(&workspace).unwrap();
        let _config_home =
            RestoreEnvironmentVariable::set("XDG_CONFIG_HOME", workspace.join("absent"));
        let mut session = TaskSession::new_in_workspace(&workspace).unwrap();
        let (task_id, turn_id) = {
            let task = session.create_task("bounded workspace");
            task.transition(TaskState::Running).unwrap();
            let turn_id = task.create_turn().unwrap();
            task.transition_turn(turn_id, TurnState::Running).unwrap();
            (task.id(), turn_id)
        };
        let writable = TaskExecutionPolicy::for_approval(ApprovalPolicy::OnRequest);
        let message = "owner settings must be outside the writable task workspace";
        assert_eq!(
            session.set_task_execution_policy(task_id, writable),
            Err(message)
        );
        let error = session
            .set_task_execution_policy_for_host(task_id, writable)
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(error.to_string(), message);
        assert!(session.task_cancellation_flag(task_id).is_none());
        let missing_task = session
            .set_task_execution_policy_for_host(Uuid::new_v4(), writable)
            .unwrap_err();
        assert_eq!(missing_task.kind(), std::io::ErrorKind::Other);
        assert_eq!(missing_task.to_string(), "task not found");
        assert!(session
            .set_task_execution_policy(
                task_id,
                TaskExecutionPolicy {
                    sandbox: SandboxMode::ExternalSandbox,
                    ..writable
                },
            )
            .is_err());
        assert!(session
            .create_workspace_directory(task_id, turn_id, std::path::Path::new("absent"))
            .is_err());
        assert!(!workspace.join("absent").exists());
        session
            .set_task_execution_policy(task_id, TaskExecutionPolicy::default())
            .unwrap();
        session
            .set_task_execution_policy(
                task_id,
                TaskExecutionPolicy::danger_full_access(ApprovalPolicy::OnRequest),
            )
            .unwrap();

        // Separate owner settings and workspace retain the ordinary confined mode.
        let _other_home =
            RestoreEnvironmentVariable::set("XDG_CONFIG_HOME", base.path().join("owner"));
        session
            .set_task_execution_policy(task_id, writable)
            .unwrap();
    }

    #[test]
    fn writable_parent_cannot_create_rules_for_a_separately_trusted_descendant() {
        use crate::test_support::{lock_environment, RestoreEnvironmentVariable};
        use crate::tools::permission_policy::{ApprovalPolicy, TaskExecutionPolicy};

        let _lock = lock_environment();
        let base = tempfile::tempdir().unwrap();
        let workspace = base.path().join("workspace");
        let nested = workspace.join("nested");
        let config_home = base.path().join("owner");
        let settings = config_home.join("rejentt");
        std::fs::create_dir_all(&settings).unwrap();
        std::fs::create_dir(&workspace).unwrap();
        let _config_home = RestoreEnvironmentVariable::set("XDG_CONFIG_HOME", config_home);
        let config = settings.join("config.toml");
        let write_trust = |project: &std::path::Path| {
            let key = toml::Value::String(project.to_string_lossy().into_owned()).to_string();
            std::fs::write(
                &config,
                format!("[projects.{key}]\ntrust_level = \"trusted\"\n"),
            )
            .unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&settings, std::fs::Permissions::from_mode(0o700))
                    .unwrap();
                std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
        };
        // The configured descendant does not have to exist yet.
        write_trust(&nested);
        let writable = TaskExecutionPolicy::for_approval(ApprovalPolicy::OnRequest);
        let mut parent = TaskSession::new_in_workspace(&workspace).unwrap();
        let parent_task = parent.create_task("writable parent").id();
        assert!(parent
            .set_task_execution_policy(parent_task, writable)
            .is_err());
        parent
            .set_task_execution_policy(parent_task, TaskExecutionPolicy::default())
            .unwrap();
        parent
            .set_task_execution_policy(
                parent_task,
                TaskExecutionPolicy::danger_full_access(ApprovalPolicy::OnRequest),
            )
            .unwrap();

        std::fs::create_dir(&nested).unwrap();
        assert!(parent
            .set_task_execution_policy(parent_task, writable)
            .is_err());
        let mut child = TaskSession::new_in_workspace(&nested).unwrap();
        let child_task = child.create_task("independently trusted child").id();
        child
            .set_task_execution_policy(child_task, writable)
            .unwrap();

        write_trust(&workspace);
        parent
            .set_task_execution_policy(parent_task, writable)
            .unwrap();
        // A trusted enclosing root remains applicable to nested work, but its
        // own policy source is outside the nested writable workspace.
        child
            .set_task_execution_policy(child_task, writable)
            .unwrap();
    }

    #[test]
    fn validate_running_turn_preserves_task_and_turn_ownership_errors() {
        let mut session = TaskSession::new();
        let (task_id, running_turn_id, pending_turn_id) = {
            let task = session.create_task("Primary task");
            task.transition(TaskState::Running).unwrap();
            let running_turn_id = task.create_turn().unwrap();
            task.transition_turn(running_turn_id, TurnState::Running)
                .unwrap();
            let pending_turn_id = task.create_turn().unwrap();
            (task.id(), running_turn_id, pending_turn_id)
        };
        let (owner_task_id, foreign_turn_id) = {
            let task = session.create_task("Turn owner");
            task.transition(TaskState::Running).unwrap();
            let turn_id = task.create_turn().unwrap();
            task.transition_turn(turn_id, TurnState::Running).unwrap();
            (task.id(), turn_id)
        };
        let missing_task_id = Uuid::new_v4();
        let missing_turn_id = Uuid::new_v4();

        assert!(matches!(
            session.validate_running_turn(missing_task_id, running_turn_id),
            Err(WorkspaceReadError::TaskNotFound { task_id }) if task_id == missing_task_id
        ));
        assert!(matches!(
            session.validate_running_turn(task_id, foreign_turn_id),
            Err(WorkspaceReadError::ForeignTurn {
                task_id: requested_task_id,
                turn_id,
                owner_task_id: actual_owner_task_id,
            }) if requested_task_id == task_id
                && turn_id == foreign_turn_id
                && actual_owner_task_id == owner_task_id
        ));
        assert!(matches!(
            session.validate_running_turn(task_id, missing_turn_id),
            Err(WorkspaceReadError::TurnNotFound {
                task_id: actual_task_id,
                turn_id,
            }) if actual_task_id == task_id && turn_id == missing_turn_id
        ));
        assert!(matches!(
            session.validate_running_turn(task_id, pending_turn_id),
            Err(WorkspaceReadError::TurnNotRunning {
                turn_id,
                state: TurnState::Pending,
            }) if turn_id == pending_turn_id
        ));
        assert_eq!(
            session.validate_running_turn(task_id, running_turn_id),
            Ok(())
        );
    }
}

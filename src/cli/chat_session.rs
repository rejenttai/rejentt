//! Own one actual Core TaskSession for the lifetime of a local chat.
//!
//! Checkpoints use the existing validated lifecycle codec and private-file
//! primitives. This is not a model context store or a second task executor.

use super::settings::{
    ensure_private_permissions_with_source, open_private_file, persist_private_file,
    persist_private_file_with, user_settings_paths, CredentialFileLock,
};
use crate::task_lifecycle::{TaskSession, TaskState, TurnState};
use std::cell::Cell;
use std::io::{self, BufReader, Read};
use std::path::{Path, PathBuf};
#[cfg(feature = "interactive-host")]
use std::sync::Arc;
use std::time::SystemTime;
use uuid::Uuid;

const NEW_CHAT: &str = "New chat";
const MAX_TITLE_CHARS: usize = 80;
const PROCESS_LIFETIME_PENDING: &[u8] = b"REJENTT_PROCESS_LIFETIME_PENDING_V1
";
const PROCESS_LIFETIME_CLEAR: &[u8] = b"REJENTT_PROCESS_LIFETIME_CLEAR_V1
";

/// Read-only metadata from a validated, saved thread in the selected workspace.
pub struct ChatSessionSummary {
    pub thread_id: Uuid,
    pub title: String,
    pub updated_at: Option<SystemTime>,
}

pub struct ChatSessionList {
    pub sessions: Vec<ChatSessionSummary>,
    /// Invalid, unreadable or mismatched snapshots are not selectable.
    pub skipped: usize,
}

/// Metadata for a live host-owned process. No command or input is exposed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChatBackgroundProcess {
    pub process_id: i32,
    pub run_id: Uuid,
    pub origin_task_id: Uuid,
    pub origin_turn_id: Uuid,
    pub profile: crate::ProcessExecutionProfile,
    pub exited: bool,
    pub cleanup_confirmed: bool,
    pub interaction_allowed: bool,
}

pub struct ChatSession {
    session: TaskSession,
    background_settlements: Vec<crate::ProcessResult>,
    // Only the live host that successfully wrote the workspace admission
    // marker may clear it, after verified process settlement and checkpoint.
    workspace_claimed: Cell<bool>,
    workspace_state: PathBuf,
    path: PathBuf,
    // One writer for the entire open/resume lifetime; never share a live chat
    // across independent host processes.
    _lock: CredentialFileLock,
}

impl ChatSession {
    /// Create and save an empty chat with a stable thread identity.
    pub fn new(workspace: &Path) -> io::Result<Self> {
        let session = TaskSession::new_in_workspace(workspace).map_err(io::Error::other)?;
        Self::create_with_workspace_state(
            session,
            &session_directory()?,
            &workspace_state_directory()?,
        )
    }

    /// Reopen a saved chat only in its original validated workspace.
    /// No saved action or permission grant is executed or restored here.
    pub fn resume(id: Uuid, workspace: &Path) -> io::Result<Self> {
        Self::resume_with_workspace_state(
            id,
            workspace,
            &session_directory()?,
            &workspace_state_directory()?,
        )
    }

    /// List saved threads in the selected workspace without taking writer locks.
    /// Entries are snapshots, not proof that a thread can be opened right now.
    pub fn list(workspace: &Path) -> io::Result<ChatSessionList> {
        Self::list_at(workspace, &session_directory()?)
    }

    /// The public chat identifier is the existing Core session ID, not a task ID.
    /// Internal execution tasks keep their own lifecycle identities.
    pub fn thread_id(&self) -> Uuid {
        self.session.id()
    }

    /// A saved model-generated title, or the first-message fallback.
    pub fn title(&self) -> String {
        saved_title(&self.path)
            .ok()
            .flatten()
            .unwrap_or_else(|| session_title(&self.session))
    }

    /// Save a manual title. A pending generated result cannot overwrite it.
    pub fn rename(&mut self, title: &str) -> io::Result<()> {
        let title = title.trim();
        validate_title(title)?;
        persist_private_file(
            &self.path.with_extension("title"),
            title.as_bytes(),
            "thread title",
        )
        .map_err(io::Error::other)
    }

    /// Apply only a result belonging to this exact thread and first task.
    /// A completed title is never overwritten by a late duplicate.
    pub fn apply_generated_title(
        &mut self,
        result: super::GeneratedThreadTitle,
    ) -> io::Result<bool> {
        if result.thread_id != self.thread_id()
            || self.session.list_tasks()[0].id() != result.first_task_id
            || saved_title(&self.path)?.is_some()
        {
            return Ok(false);
        }
        self.rename(&result.title)?;
        Ok(true)
    }

    pub(super) fn compaction_path(&self) -> PathBuf {
        self.path.with_extension("summary")
    }

    pub(super) fn has_first_submission(&self) -> bool {
        self.session.list_tasks()[0].state() != TaskState::Pending
    }

    pub fn session(&self) -> &TaskSession {
        &self.session
    }

    /// Only the trusted retained host can list native process handles bound
    /// to this live chat. No authority or handle is restored from disk.
    pub fn background_processes(&self) -> io::Result<Vec<ChatBackgroundProcess>> {
        self.session
            .retained_background_entries()
            .map_err(io::Error::other)
            .map(|entries| {
                entries
                    .into_iter()
                    .map(|entry| ChatBackgroundProcess {
                        process_id: entry.process_id,
                        run_id: entry.run_id,
                        origin_task_id: entry.owner.task_id,
                        origin_turn_id: entry.owner.turn_id,
                        profile: entry.profile,
                        exited: entry.exited,
                        cleanup_confirmed: entry.cleanup_confirmed,
                        interaction_allowed: entry.interaction_allowed,
                    })
                    .collect()
            })
    }

    /// True only for unconfirmed cleanup or historical recovery, not for
    /// an authorized live background process still under the selected policy.
    pub fn background_cleanup_pending(&self) -> bool {
        self.session.retained_process_cleanup_pending()
    }

    /// Explicit host close under the existing runtime cleanup contract.
    /// The trusted local caller receives actual bounded terminal evidence.
    pub fn close_background_processes(
        &mut self,
        process_id: Option<i32>,
    ) -> io::Result<Vec<crate::ProcessResult>> {
        if process_id.is_some_and(|id| id <= 0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid background process ID",
            ));
        }
        if self.session.list_tasks().iter().any(|task| {
            task.turns()
                .iter()
                .any(|turn| turn.state() == TurnState::Running)
        }) {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "background controls require a quiescent retained host",
            ));
        }
        self.session
            .close_retained_background(process_id)
            .map_err(io::Error::other)
    }

    /// Trusted host shutdown or panic recovery. Settle both retained earlier
    /// process lifetimes and any actual current admitted task, then persist
    /// only verified cleanup. No process authority can be restored from disk.
    pub fn recover_after_host_failure(&mut self) -> io::Result<()> {
        let cleanup = self.session.close_retained_background(None).map(|results| {
            self.background_settlements.extend(results);
        });
        let tasks = self.session.list_tasks();
        let active = tasks.last().is_some_and(|task| {
            task.state() == TaskState::Running
                || task
                    .turns()
                    .iter()
                    .any(|turn| matches!(turn.state(), TurnState::Pending | TurnState::Running))
        });
        let count = tasks.len();
        if active {
            self.finalize_failed_submission(count.saturating_sub(1), false)?;
        } else {
            self.save()?;
        }
        cleanup.map_err(io::Error::other)?;
        if self.background_cleanup_pending() {
            return Err(io::Error::other(ChatProcessCleanupPending));
        }
        Ok(())
    }

    /// Retained host only: collect actual results from implicit transition
    /// cleanup. Never send old command output to a changed model connection.
    pub fn take_background_settlements(&mut self) -> Vec<crate::ProcessResult> {
        std::mem::take(&mut self.background_settlements)
    }

    pub(super) fn prepare_background_policy(
        &mut self,
        policy: crate::tools::permission_policy::TaskExecutionPolicy,
        allow: bool,
    ) -> io::Result<()> {
        if !self.background_settlements.is_empty() {
            return Err(io::Error::other(
                "collect retained background cleanup evidence before starting another task",
            ));
        }
        let results = {
            if let Some(paths) = user_settings_paths() {
                crate::tools::owner_settings::authority::read_unqualified_command_config(
                    &paths.model,
                )?;
            }
            self.session
                .prepare_retained_background_access(policy, allow)
        };
        self.background_settlements = results.map_err(io::Error::other)?;
        if self.session.retained_process_cleanup_pending() {
            return Err(io::Error::other(ChatProcessCleanupPending));
        }
        Ok(())
    }

    // An owner-controller refusal is a policy transition even if the new
    // turn was never delivered. Keep normal unadmitted transport failures
    // distinct: they do not revoke a previously compatible background.
    pub(super) fn settle_unadmitted_owner_refusal(
        &mut self,
        cause: Option<&io::Error>,
    ) -> io::Result<()> {
        if cause
            .is_some_and(crate::tools::owner_settings::authority::is_unqualified_network_controller)
        {
            self.close_background_for_transition()?;
        }
        Ok(())
    }

    pub(super) fn close_background_for_transition(&mut self) -> io::Result<()> {
        // A retained host must collect any previous transition's real terminal
        // results first. Do not overwrite or silently discard evidence.
        if !self.background_settlements.is_empty() {
            return Err(io::Error::other(
                "collect retained background cleanup evidence before another transition",
            ));
        }
        self.background_settlements = self
            .session
            .close_retained_background(None)
            .map_err(io::Error::other)?;
        if self.session.retained_process_cleanup_pending() {
            return Err(io::Error::other(ChatProcessCleanupPending));
        }
        // At an idle preflight failure the history is already quiescent.
        // Commit verified cleanup before clearing its durable marker.
        if !self.background_settlements.is_empty()
            && !self.session.list_tasks().iter().any(|task| {
                task.turns()
                    .iter()
                    .any(|turn| turn.state() == TurnState::Running)
            })
        {
            self.save()?;
        }
        Ok(())
    }

    /// Save quiescent lifecycle state atomically. The private file is
    /// record-bounded rather than limited to a single transport checkpoint.
    pub fn save(&self) -> io::Result<()> {
        persist_private_file_with(&self.path, "chat session", |file| {
            self.session.export_chat_checkpoint(file)
        })
        .map_err(io::Error::other)?;
        // Clear only after the quiescent snapshot is durably committed and
        // every exact native lifetime is verified. A crash between writes
        // leaves the conservative pending marker in place.
        if !self.session.unresolved_retained_process_lifetime() {
            match std::fs::symlink_metadata(self.process_lifetime_path()) {
                Ok(_) => persist_private_file(
                    &self.process_lifetime_path(),
                    PROCESS_LIFETIME_CLEAR,
                    "chat process lifetime",
                )
                .map_err(io::Error::other)?,
                Err(cause) if cause.kind() == io::ErrorKind::NotFound => {}
                Err(cause) => return Err(cause),
            }
            if self.workspace_claimed.get() {
                release_workspace_lifetime(&self.workspace_lifetime_path()?, self.thread_id())?;
                self.workspace_claimed.set(false);
            }
        }
        Ok(())
    }

    fn process_lifetime_path(&self) -> PathBuf {
        self.path.with_extension("process-lifetime")
    }

    fn workspace_root(&self) -> io::Result<&crate::tools::WorkspaceRoot> {
        let task = self
            .session
            .list_tasks()
            .first()
            .ok_or_else(|| io::Error::other("missing chat task"))?;
        self.session
            .task_workspace_root(task.id())
            .map_err(io::Error::other)
    }

    fn workspace_lifetime_path(&self) -> io::Result<PathBuf> {
        workspace_lifetime_path(&self.workspace_state, self.workspace_root()?.identity()?)
    }

    // Integration fixture only: one actual live TaskSession permit is
    // bound to the existing durable owner claim before any promotion
    // effect. There is no production caller or restart recovery grant.
    #[cfg(all(test, target_os = "linux", feature = "bounded-workspace-host-fixture"))]
    fn execute_bound_workspace_promotion_fixture(
        &self,
        task: Uuid,
        turn: Uuid,
        intent: crate::tools::WorkspacePromotionFixtureIntent,
        mut before_journal_write: impl FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<crate::tools::PromotionOutcome> {
        use crate::tools::WorkspacePromotionFixtureIntent;
        use std::os::unix::fs::DirBuilderExt;
        let denied = || io::Error::other(ChatProcessCleanupPending);
        // Never reacquire a recovered/foreign owner mark. The existing
        // live claim and the live writable task are both necessary.
        if !self.workspace_claimed.get() || self.background_cleanup_pending() {
            return Err(denied());
        }
        let owner = self.thread_id();
        let root = self.workspace_root()?;
        let marker = self.workspace_lifetime_path()?;
        let applying = matches!(&intent, WorkspacePromotionFixtureIntent::Apply(_));
        let record = read_workspace_lifetime(&marker)?;
        let previous_operation = match (applying, record) {
            (
                true,
                WorkspaceLifetimeRecord::Pending {
                    owner: recorded,
                    promotion: PromotionReference::None,
                },
            ) if owner == recorded => None,
            (
                false,
                WorkspaceLifetimeRecord::Pending {
                    owner: recorded,
                    promotion: PromotionReference::Bound { operation, .. },
                },
            ) if owner == recorded => Some(operation),
            _ => return Err(denied()),
        };
        // Rollback may only use the exact durable journal, not arbitrary
        // supplied bytes. Its recorded operation is not authorization.
        let rollback_bytes = match &intent {
            WorkspacePromotionFixtureIntent::Rollback(bytes) => Some(bytes.clone()),
            _ => None,
        };
        let permit = self
            .session
            .authorize_workspace_promotion_fixture(task, turn, intent)?;
        let operation = permit.operation();
        if previous_operation.is_some_and(|expected| expected != operation) {
            return Err(denied());
        }
        let directory = marker
            .parent()
            .ok_or_else(denied)?
            .join(format!("workspace-promotion-{operation}"));
        if applying {
            verify_private_state_outside_workspace(root, &directory)?;
            prepare_workspace_promotion_marker(&marker, owner, operation)?;
            // Atomic creation, never accept or overwrite an existing path.
            // The subsequent Bound write fsyncs the same parent.
            std::fs::DirBuilder::new().mode(0o700).create(&directory)?;
            bind_workspace_promotion_marker(&marker, owner, operation, root)?;
        }

        // Hold this same owner lock across the synchronous existing
        // mutation lease and every durable receipt. No release or different
        // owner admission can race a journal write.
        let _lock = workspace_lifetime_lock(&marker)?;
        let backup = crate::tools::capture_workspace_root_at(&directory)
            .map_err(|cause| io::Error::other(cause.message().to_owned()))?;
        let bound = WorkspaceLifetimeRecord::Pending {
            owner,
            promotion: PromotionReference::Bound {
                operation,
                directory: backup.identity()?,
            },
        };
        if read_workspace_lifetime(&marker)? != bound {
            return Err(denied());
        }
        if let Some(bytes) = rollback_bytes {
            let durable = crate::tools::read_bound_workspace_promotion_fixture_journal(
                root, &backup, operation,
            )?;
            if bytes != durable {
                return Err(denied());
            }
        }
        let verify_binding = || {
            if read_workspace_lifetime(&marker)? != bound {
                return Err(denied());
            }
            let current = crate::tools::capture_workspace_root_at(&directory)
                .map_err(|cause| io::Error::other(cause.message().to_owned()))?;
            if current.identity()? != backup.identity()? {
                return Err(denied());
            }
            Ok(())
        };
        self.session.execute_workspace_promotion_fixture(
            permit,
            &backup,
            |bytes| {
                verify_binding()?;
                before_journal_write(bytes)?;
                verify_binding()?;
                crate::tools::persist_bound_workspace_promotion_fixture_journal(
                    root, &backup, operation, bytes,
                )
            },
            verify_binding,
        )
    }

    // Write-ahead lifetime marker before any retained task admission. The
    // existing private-file transaction lock now serializes same-workspace
    // claims across host processes as well as the individual chat writer.
    // The durable claim is written first: even a crash between the two
    // markers cannot permit a different thread to acquire stale authority.
    fn mark_process_lifetime_pending(&self) -> io::Result<()> {
        claim_workspace_lifetime(
            &self.path,
            &self.workspace_state,
            self.workspace_root()?,
            self.thread_id(),
            self.workspace_claimed.get(),
        )?;
        self.workspace_claimed.set(true);
        persist_private_file(
            &self.process_lifetime_path(),
            PROCESS_LIFETIME_PENDING,
            "chat process lifetime",
        )
        .map_err(io::Error::other)
    }

    pub(super) fn session_mut(&mut self) -> &mut TaskSession {
        &mut self.session
    }

    /// Admit one submission through the existing task runner. A task that
    /// failed before reaching a terminal state requires explicit recovery.
    pub(super) fn begin_submission(&mut self, goal: &str) -> io::Result<(Uuid, Uuid)> {
        if goal.trim().is_empty()
            || goal.len() > 4096
            || goal.chars().any(|ch| {
                (ch.is_control() && !matches!(ch, '\n' | '\t'))
                    || matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a bounded chat message",
            ));
        }
        if self.session.retained_process_cleanup_pending() {
            return Err(io::Error::other(ChatProcessCleanupPending));
        }
        let initial = self.session.list_tasks().len() == 1
            && self.session.list_tasks()[0].state() == TaskState::Pending;
        if !initial
            && self
                .session
                .list_tasks()
                .iter()
                .any(|task| matches!(task.state(), TaskState::Pending | TaskState::Running))
        {
            return Err(io::Error::other(
                "chat has unfinished work; recover it before a new submission",
            ));
        }
        self.mark_process_lifetime_pending()?;
        let task_id = if initial {
            self.session.list_tasks()[0].id()
        } else {
            self.session.create_task(goal).id()
        };
        let task = self
            .session
            .get_task_mut(task_id)
            .ok_or_else(|| io::Error::other("chat task disappeared"))?;
        if initial && !task.set_pending_description(goal.to_owned()) {
            return Err(io::Error::other("initial chat task cannot be named"));
        }
        task.transition(TaskState::Running)
            .map_err(io::Error::other)?;
        let turn_id = task.create_turn().map_err(io::Error::other)?;
        task.transition_turn(turn_id, TurnState::Running)
            .map_err(io::Error::other)?;
        Ok((task_id, turn_id))
    }

    // The read-only retained runner is synchronous. Recover only the task
    // admitted by that invocation, not earlier unfinished work. Keep any
    // recorded terminal outcomes and activity; never retry an action.
    pub(super) fn finalize_failed_submission(
        &mut self,
        previous_count: usize,
        first_submission: bool,
    ) -> io::Result<()> {
        let tasks = self.session.list_tasks();
        let newly_admitted = tasks.len() == previous_count.saturating_add(1)
            || (first_submission
                && tasks.len() == previous_count
                && tasks.len() == 1
                && tasks[0].state() != TaskState::Pending);
        if !newly_admitted {
            return Ok(());
        }
        let task = tasks
            .last()
            .ok_or_else(|| io::Error::other("missing chat task"))?;
        let task_id = task.id();
        let active_turns: Vec<_> = task
            .turns()
            .iter()
            .filter(|turn| matches!(turn.state(), TurnState::Pending | TurnState::Running))
            .map(|turn| (turn.id(), turn.state()))
            .collect();
        // A host error may bypass the normal Harness completion seam.
        // Settle admitted task processes before recording recovery, preserving
        // terminal process metadata through the same lifecycle codec.
        for (turn_id, state) in active_turns {
            if state == TurnState::Running {
                let results = self
                    .session
                    .settle_retained_turn_processes(task_id, turn_id)
                    .map_err(io::Error::other)?;
                let activity: Vec<_> = results
                    .into_iter()
                    .map(|result| {
                        crate::contracts::goal_turn::summarize_observation(
                            &crate::contracts::goal_turn::WorkspaceObservation::ProcessFinished {
                                result,
                            },
                        )
                    })
                    .collect();
                self.session
                    .complete_turn_with_activity(
                        task_id,
                        turn_id,
                        crate::task_lifecycle::TurnOutcome::Failure {
                            detail: "Chat host stopped before turn completion".into(),
                        },
                        &activity,
                    )
                    .map_err(io::Error::other)?;
            } else {
                self.session
                    .get_task_mut(task_id)
                    .ok_or_else(|| io::Error::other("missing chat task"))?
                    .transition_turn(turn_id, TurnState::Cancelled)
                    .map_err(io::Error::other)?;
            }
        }
        let task = self
            .session
            .get_task_mut(task_id)
            .ok_or_else(|| io::Error::other("missing chat task"))?;
        if task.state() == TaskState::Pending {
            task.cancel().map_err(io::Error::other)?;
        } else if task.state() == TaskState::Running {
            task.transition(TaskState::Failed)
                .map_err(io::Error::other)?;
        }
        self.save()
    }

    #[cfg(test)]
    fn create_at(workspace: &Path, directory: &Path) -> io::Result<Self> {
        let session = TaskSession::new_in_workspace(workspace).map_err(io::Error::other)?;
        Self::create_with_session(session, directory)
    }

    #[cfg(feature = "interactive-host")]
    pub(super) fn from_captured_workspace(
        root: Arc<crate::tools::WorkspaceRoot>,
    ) -> io::Result<Self> {
        Self::create_with_workspace_state(
            TaskSession::with_workspace_root(root),
            &session_directory()?,
            &workspace_state_directory()?,
        )
    }

    #[cfg(test)]
    pub(super) fn create_with_session(session: TaskSession, directory: &Path) -> io::Result<Self> {
        Self::create_with_workspace_state(session, directory, directory)
    }

    fn create_with_workspace_state(
        mut session: TaskSession,
        directory: &Path,
        workspace_state: &Path,
    ) -> io::Result<Self> {
        session.close_processes_on_retained_turn_end();
        let task = session.create_task(NEW_CHAT).id();
        let root = session
            .task_workspace_root(task)
            .map_err(io::Error::other)?;
        verify_private_state_outside_workspace(root, directory)?;
        verify_private_state_outside_workspace(root, workspace_state)?;
        let path = session_path(directory, session.id());
        let lock = acquire_lock(&path, session.id())?;
        match std::fs::symlink_metadata(&path) {
            Err(cause) if cause.kind() == io::ErrorKind::NotFound => {}
            Err(cause) => return Err(cause),
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "chat session already exists",
                ));
            }
        }
        let chat = Self {
            session,
            background_settlements: Vec::new(),
            workspace_claimed: Cell::new(false),
            workspace_state: workspace_state.to_path_buf(),
            path,
            _lock: lock,
        };
        chat.save()?;
        Ok(chat)
    }

    #[cfg(test)]
    fn resume_at(id: Uuid, workspace: &Path, directory: &Path) -> io::Result<Self> {
        Self::resume_with_workspace_state(id, workspace, directory, directory)
    }

    fn resume_with_workspace_state(
        id: Uuid,
        workspace: &Path,
        directory: &Path,
        workspace_state: &Path,
    ) -> io::Result<Self> {
        let captured = crate::tools::capture_workspace_root_at(workspace)
            .map_err(|cause| io::Error::other(cause.message().to_owned()))?;
        verify_private_state_outside_workspace(&captured, directory)?;
        verify_private_state_outside_workspace(&captured, workspace_state)?;
        let path = session_path(directory, id);
        let lock = acquire_lock(&path, id)?;
        let (mut session, _) = read_saved_session(&path, id, workspace)?;
        session.close_processes_on_retained_turn_end();
        let root = session
            .task_workspace_root(session.list_tasks()[0].id())
            .map_err(io::Error::other)?;
        let workspace_marker = workspace_lifetime_path(workspace_state, root.identity()?)?;
        let legacy_marker = workspace_lifetime_path(directory, root.identity()?)?;
        let interrupted_claim =
            [&workspace_marker, &legacy_marker]
                .iter()
                .any(|marker| match read_workspace_lifetime(marker) {
                    Ok(record) => record.owner() == Some(id),
                    Err(_) => true,
                });
        if interrupted_claim
            || process_lifetime_pending(&path.with_extension("process-lifetime")).unwrap_or(true)
        {
            // Invalid, inaccessible or pending marker: the historical chat is
            // still readable, but admission remains blocked. No process from
            // another host instance can be reauthorized or claimed stopped.
            session.mark_recovered_process_cleanup_pending();
        }
        Ok(Self {
            session,
            background_settlements: Vec::new(),
            workspace_claimed: Cell::new(false),
            workspace_state: workspace_state.to_path_buf(),
            path,
            _lock: lock,
        })
    }
    pub(super) fn verify_connection(
        &self,
        source: &crate::brain::ModelDecisionSource,
    ) -> io::Result<()> {
        let tag = source
            .chat_connection(self.thread_id())
            .ok_or_else(connection_refused)?;
        let path = self.path.with_extension("connection");
        if !self.has_first_submission() {
            // No historical text exists yet. A refused first admission can
            // leave a binding, but a later initial attempt may replace it.
            return persist_private_file(&path, tag.as_ref(), "chat connection")
                .map_err(io::Error::other);
        }
        let file = open_private_file(&path).map_err(|_| connection_refused())?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(connection_refused());
        }
        ensure_private_permissions_with_source(&path, &metadata, "chat connection")
            .map_err(io::Error::other)?;
        let mut saved = Vec::new();
        file.take(33).read_to_end(&mut saved)?;
        if saved != tag.as_ref() {
            return Err(connection_refused());
        }
        Ok(())
    }

    pub(super) fn restore_unadmitted(
        &mut self,
        previous_count: usize,
        first_submission: bool,
    ) -> io::Result<()> {
        self.session
            .rollback_unadmitted_chat(previous_count, first_submission, NEW_CHAT)
            .map_err(io::Error::other)?;
        self.save()
    }

    fn list_at(workspace: &Path, directory: &Path) -> io::Result<ChatSessionList> {
        let mut result = ChatSessionList {
            sessions: Vec::new(),
            skipped: 0,
        };
        let entries = match std::fs::read_dir(directory) {
            Ok(entries) => entries,
            Err(cause) if cause.kind() == io::ErrorKind::NotFound => return Ok(result),
            Err(cause) => return Err(cause),
        };
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
                continue;
            }
            let Some(id) = path
                .file_stem()
                .and_then(|name| name.to_str())
                .and_then(|name| Uuid::parse_str(name).ok())
            else {
                result.skipped += 1;
                continue;
            };
            match read_saved_session(&path, id, workspace) {
                Ok((session, updated_at)) => result.sessions.push(ChatSessionSummary {
                    thread_id: id,
                    title: saved_title(&path)
                        .ok()
                        .flatten()
                        .unwrap_or_else(|| session_title(&session)),
                    updated_at,
                }),
                Err(_) => result.skipped += 1,
            }
        }
        result.sessions.sort_by(|left, right| {
            right
                .updated_at
                .cmp(&left.updated_at)
                .then_with(|| left.thread_id.cmp(&right.thread_id))
        });
        Ok(result)
    }
}

// Standalone CLI tasks (including the pinned non-chat frontend route) use
// exactly the same workspace lifetime transaction as the retained hosts.
// No checkpoint, process handle, authorization or owner is restored on resume.
pub(super) struct StandaloneWorkspaceLifetime {
    marker: PathBuf,
    owner: Uuid,
}

impl StandaloneWorkspaceLifetime {
    pub(super) fn acquire(session: &mut TaskSession, task: Uuid) -> io::Result<Self> {
        Self::acquire_at(
            session,
            task,
            &session_directory()?,
            &workspace_state_directory()?,
        )
    }

    pub(super) fn acquire_at(
        session: &mut TaskSession,
        task: Uuid,
        directory: &Path,
        workspace_state: &Path,
    ) -> io::Result<Self> {
        let owner = session.id();
        let path = session_path(directory, owner);
        let root = session
            .task_workspace_root(task)
            .map_err(io::Error::other)?;
        let marker = claim_workspace_lifetime(&path, workspace_state, root, owner, false)?;
        session.close_processes_on_retained_turn_end();
        Ok(Self { marker, owner })
    }

    pub(super) fn settle(self, session: &TaskSession) -> io::Result<()> {
        // The normal Harness reports terminal evidence. Also drain on any
        // host/I/O failure that interrupted it before normal completion.
        for task in session.list_tasks() {
            for turn in task.turns() {
                session
                    .settle_retained_turn_processes(task.id(), turn.id())
                    .map_err(io::Error::other)?;
            }
        }
        if session.unresolved_retained_process_lifetime() {
            return Err(io::Error::other(ChatProcessCleanupPending));
        }
        release_workspace_lifetime(&self.marker, self.owner)
    }
}

fn claim_workspace_lifetime(
    chat: &Path,
    workspace_state: &Path,
    root: &crate::tools::WorkspaceRoot,
    owner: Uuid,
    already_claimed: bool,
) -> io::Result<PathBuf> {
    let directory = chat
        .parent()
        .ok_or_else(|| io::Error::other("missing chat state directory"))?;
    verify_private_state_outside_workspace(root, directory)?;
    verify_private_state_outside_workspace(root, workspace_state)?;
    let marker = workspace_lifetime_path(workspace_state, root.identity()?)?;
    let _lock = workspace_lifetime_lock(&marker)?;
    verify_private_state_outside_workspace(root, workspace_state)?;
    let recorded = read_workspace_lifetime(&marker)?;
    match recorded {
        WorkspaceLifetimeRecord::Clear if !already_claimed => {}
        WorkspaceLifetimeRecord::Pending {
            owner: recorded,
            promotion: PromotionReference::None,
        } if already_claimed && recorded == owner => return Ok(marker),
        _ => return Err(io::Error::other(ChatProcessCleanupPending)),
    }
    {
        reject_legacy_workspace_lifetime(chat, directory, root.identity()?)?;
        if workspace_state != directory {
            let legacy_marker = workspace_lifetime_path(directory, root.identity()?)?;
            if read_workspace_lifetime_owner(&legacy_marker)?.is_some() {
                return Err(io::Error::other(ChatProcessCleanupPending));
            }
            reject_legacy_workspace_lifetime(chat, workspace_state, root.identity()?)?;
        }
        write_workspace_lifetime(
            &marker,
            WorkspaceLifetimeRecord::Pending {
                owner,
                promotion: PromotionReference::None,
            },
        )?;
    }
    Ok(marker)
}

fn release_workspace_lifetime(marker: &Path, owner: Uuid) -> io::Result<()> {
    let _lock = workspace_lifetime_lock(marker)?;
    // Native process settlement remains the existing caller obligation.
    // Even verified process cleanup cannot release an unresolved promotion.
    if read_workspace_lifetime(marker)?
        != (WorkspaceLifetimeRecord::Pending {
            owner,
            promotion: PromotionReference::None,
        })
    {
        return Err(io::Error::other(ChatProcessCleanupPending));
    }
    write_workspace_lifetime(marker, WorkspaceLifetimeRecord::Clear)
}

fn workspace_lifetime_path(
    directory: &Path,
    identity: crate::tools::FileIdentity,
) -> io::Result<PathBuf> {
    Ok(directory.join(format!(
        "workspace-{:016x}-{:016x}.process-workspace",
        identity.volume, identity.file
    )))
}

fn workspace_lifetime_lock(marker: &Path) -> io::Result<CredentialFileLock> {
    let lock_name = marker.with_extension("process-workspace-lock");
    let file_name = lock_name
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| io::Error::other("invalid workspace lifetime lock"))?;
    CredentialFileLock::try_acquire_named(marker, file_name, "workspace process lifetime lock")
        .map_err(io::Error::other)?
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "workspace process admission is busy",
            )
        })
}

// One identity-keyed durable admission record. Historical V1 is ownership
// evidence, never proof of a live claim. Process details remain in the
// existing per-owner native lifetime record; no second workspace lock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PromotionReference {
    None,
    Prepared {
        operation: Uuid,
    },
    Bound {
        operation: Uuid,
        directory: crate::tools::FileIdentity,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WorkspaceLifetimeRecord {
    Clear,
    LegacyPending {
        owner: Uuid,
    },
    Pending {
        owner: Uuid,
        promotion: PromotionReference,
    },
}

const WORKSPACE_LIFETIME_V1: &str = "REJENTT_WORKSPACE_PROCESS_PENDING_V1 ";
const WORKSPACE_LIFETIME_V2: &str = "REJENTT_WORKSPACE_PROCESS_PENDING_V2 ";
const MAX_WORKSPACE_LIFETIME_BYTES: usize = 256;

impl WorkspaceLifetimeRecord {
    fn owner(self) -> Option<Uuid> {
        match self {
            Self::Clear => None,
            Self::LegacyPending { owner } | Self::Pending { owner, .. } => Some(owner),
        }
    }

    fn encode(self) -> Vec<u8> {
        match self {
            Self::Clear => PROCESS_LIFETIME_CLEAR.to_vec(),
            Self::LegacyPending { owner } => {
                format!("{WORKSPACE_LIFETIME_V1}{owner}\n").into_bytes()
            }
            Self::Pending { owner, promotion } => {
                let suffix = match promotion {
                    PromotionReference::None => "none".to_owned(),
                    PromotionReference::Prepared { operation } => format!("prepared {operation}"),
                    PromotionReference::Bound {
                        operation,
                        directory,
                    } => format!(
                        "bound {operation} {:016x} {:016x}",
                        directory.volume, directory.file
                    ),
                };
                format!("{WORKSPACE_LIFETIME_V2}{owner} {suffix}\n").into_bytes()
            }
        }
    }

    fn decode(bytes: &[u8]) -> io::Result<Self> {
        let denied = || io::Error::other(ChatProcessCleanupPending);
        fn uuid(value: &str) -> Option<Uuid> {
            let id = Uuid::parse_str(value).ok()?;
            (id.to_string() == value).then_some(id)
        }
        fn identity(value: &str) -> Option<u64> {
            let parsed = u64::from_str_radix(value, 16).ok()?;
            (format!("{parsed:016x}") == value).then_some(parsed)
        }
        if bytes.len() > MAX_WORKSPACE_LIFETIME_BYTES {
            return Err(denied());
        }
        if bytes == PROCESS_LIFETIME_CLEAR {
            return Ok(Self::Clear);
        }
        let line = std::str::from_utf8(bytes)
            .map_err(|_| denied())?
            .strip_suffix('\n')
            .ok_or_else(denied)?;
        if let Some(owner) = line.strip_prefix(WORKSPACE_LIFETIME_V1) {
            return Ok(Self::LegacyPending {
                owner: uuid(owner).ok_or_else(denied)?,
            });
        }
        let body = line
            .strip_prefix(WORKSPACE_LIFETIME_V2)
            .ok_or_else(denied)?;
        let fields: Vec<_> = body.split(' ').collect();
        let (owner, promotion) = match fields.as_slice() {
            [owner, "none"] => (*owner, PromotionReference::None),
            [owner, "prepared", operation] => (
                *owner,
                PromotionReference::Prepared {
                    operation: uuid(operation).ok_or_else(denied)?,
                },
            ),
            [owner, "bound", operation, device, inode] => (
                *owner,
                PromotionReference::Bound {
                    operation: uuid(operation).ok_or_else(denied)?,
                    directory: crate::tools::FileIdentity {
                        volume: identity(device).ok_or_else(denied)?,
                        file: identity(inode).ok_or_else(denied)?,
                    },
                },
            ),
            _ => return Err(denied()),
        };
        Ok(Self::Pending {
            owner: uuid(owner).ok_or_else(denied)?,
            promotion,
        })
    }
}

fn write_workspace_lifetime(marker: &Path, record: WorkspaceLifetimeRecord) -> io::Result<()> {
    persist_private_file(marker, &record.encode(), "workspace process lifetime")
        .map_err(io::Error::other)
}

fn read_workspace_lifetime_owner(marker: &Path) -> io::Result<Option<Uuid>> {
    Ok(read_workspace_lifetime(marker)?.owner())
}

fn read_workspace_lifetime(marker: &Path) -> io::Result<WorkspaceLifetimeRecord> {
    let path_metadata = match std::fs::symlink_metadata(marker) {
        Ok(metadata) => metadata,
        Err(cause) if cause.kind() == io::ErrorKind::NotFound => {
            return Ok(WorkspaceLifetimeRecord::Clear)
        }
        Err(cause) => return Err(cause),
    };
    if !path_metadata.file_type().is_file() {
        return Err(io::Error::other(ChatProcessCleanupPending));
    }
    let file = open_private_file(marker)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::other(ChatProcessCleanupPending));
    }
    ensure_private_permissions_with_source(marker, &metadata, "workspace process lifetime")
        .map_err(io::Error::other)?;
    let mut contents = Vec::new();
    // Detect an overlong file rather than accepting its valid prefix.
    file.take((MAX_WORKSPACE_LIFETIME_BYTES + 1) as u64)
        .read_to_end(&mut contents)?;
    WorkspaceLifetimeRecord::decode(&contents)
}

// Fixture-only CAS transition. Production requires actual trusted Runtime
// authorization and verified process settlement before any promotion effect.
#[cfg(test)]
fn prepare_workspace_promotion_marker(
    marker: &Path,
    owner: Uuid,
    operation: Uuid,
) -> io::Result<()> {
    let _lock = workspace_lifetime_lock(marker)?;
    if read_workspace_lifetime(marker)?
        != (WorkspaceLifetimeRecord::Pending {
            owner,
            promotion: PromotionReference::None,
        })
    {
        return Err(io::Error::other(ChatProcessCleanupPending));
    }
    write_workspace_lifetime(
        marker,
        WorkspaceLifetimeRecord::Pending {
            owner,
            promotion: PromotionReference::Prepared { operation },
        },
    )
}

// Bind only an actual owner-private, disjoint recovery directory. This
// fixture uses an operation-derived owner-state location. It cannot clear
// a reference or authorize a promotion. A production recovery must also
// revalidate the journal and mount identity at the effect boundary.
#[cfg(all(test, unix))]
fn bind_workspace_promotion_marker(
    marker: &Path,
    owner: Uuid,
    operation: Uuid,
    workspace: &crate::tools::WorkspaceRoot,
) -> io::Result<crate::tools::FileIdentity> {
    use std::os::unix::fs::MetadataExt;
    let _lock = workspace_lifetime_lock(marker)?;
    if read_workspace_lifetime(marker)?
        != (WorkspaceLifetimeRecord::Pending {
            owner,
            promotion: PromotionReference::Prepared { operation },
        })
    {
        return Err(io::Error::other(ChatProcessCleanupPending));
    }
    let directory = marker
        .parent()
        .ok_or_else(|| io::Error::other(ChatProcessCleanupPending))?
        .join(format!("workspace-promotion-{operation}"));
    verify_private_state_outside_workspace(workspace, &directory)?;
    let file = crate::tools::owner_settings::private_files::open_private_directory(&directory)?;
    let metadata = file.metadata()?;
    let user = crate::tools::owner_settings::private_files::current_user_id();
    let identity = crate::tools::FileIdentity {
        volume: metadata.dev(),
        file: metadata.ino(),
    };
    if metadata.uid() != user
        || metadata.mode() & 0o7777 != 0o700
        || identity.volume != workspace.identity()?.volume
    {
        return Err(io::Error::other(ChatProcessCleanupPending));
    }
    let captured = crate::tools::capture_workspace_root_at(&directory)
        .map_err(|cause| io::Error::other(cause.message().to_owned()))?;
    if captured.identity()? != identity {
        return Err(io::Error::other(ChatProcessCleanupPending));
    }
    write_workspace_lifetime(
        marker,
        WorkspaceLifetimeRecord::Pending {
            owner,
            promotion: PromotionReference::Bound {
                operation,
                directory: identity,
            },
        },
    )?;
    Ok(identity)
}

fn reject_legacy_workspace_lifetime(
    chat: &Path,
    directory: &Path,
    identity: crate::tools::FileIdentity,
) -> io::Result<()> {
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(cause) if cause.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(cause) => return Err(cause),
    };
    for entry in entries {
        let path = entry?.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("process-lifetime") {
            continue;
        }
        if matches!(process_lifetime_pending(&path), Ok(false)) {
            continue;
        }
        let checkpoint = path.with_extension("json");
        if checkpoint == chat {
            return Err(io::Error::other(ChatProcessCleanupPending));
        }
        let id = checkpoint
            .file_stem()
            .and_then(|name| name.to_str())
            .and_then(|name| Uuid::parse_str(name).ok())
            .ok_or_else(|| io::Error::other(ChatProcessCleanupPending))?;
        let saved = read_saved_workspace_identity(&checkpoint, id);
        // A renamed workspace retains its file identity. Only an actually
        // different verified identity can be ignored, irrespective of path.
        if !matches!(saved, Ok(saved_identity) if saved_identity != identity) {
            return Err(io::Error::other(ChatProcessCleanupPending));
        }
    }
    Ok(())
}

fn read_saved_workspace_identity(path: &Path, id: Uuid) -> io::Result<crate::tools::FileIdentity> {
    let file = open_private_file(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::other(ChatProcessCleanupPending));
    }
    ensure_private_permissions_with_source(path, &metadata, "chat session")
        .map_err(io::Error::other)?;
    TaskSession::chat_checkpoint_workspace_identity(BufReader::new(file), id)
}

fn verify_private_state_outside_workspace(
    root: &crate::tools::WorkspaceRoot,
    directory: &Path,
) -> io::Result<()> {
    let denied = || {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "private process lifetime state must be outside the task workspace",
        )
    };
    if !directory.is_absolute()
        || directory
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(denied());
    }
    let identity = root.identity()?;
    let live = crate::tools::capture_workspace_root_at(root.path())
        .map_err(|cause| io::Error::other(cause.message().to_owned()))?;
    if live.identity()? != identity || directory.starts_with(root.path()) {
        return Err(denied());
    }
    let projected = resolve_private_state_path(root, directory, 0)?;
    if crate::tools::process::paths_overlap_with_mounts(root.path(), &projected)
        .map_err(io::Error::other)?
    {
        return Err(denied());
    }
    Ok(())
}

// Resolve every existing directory/link hop before accepting the final path.
// Canonicalizing the final path alone would miss an outside alias that enters
// the workspace through one link and exits again through another, leaving a
// model-writable intermediate link controlling the private state path.
fn resolve_private_state_path(
    root: &crate::tools::WorkspaceRoot,
    directory: &Path,
    depth: usize,
) -> io::Result<PathBuf> {
    use std::path::Component;
    let denied = || {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "private process lifetime state must be outside the task workspace",
        )
    };
    if depth > 32 || !directory.is_absolute() {
        return Err(denied());
    }
    let identity = root.identity()?;
    let mut resolved = PathBuf::new();
    for component in directory.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => resolved.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !resolved.pop() {
                    return Err(denied());
                }
            }
            Component::Normal(name) => {
                let next = resolved.join(name);
                if next.starts_with(root.path()) {
                    return Err(denied());
                }
                let metadata = match std::fs::symlink_metadata(&next) {
                    Ok(metadata) => metadata,
                    Err(cause) if cause.kind() == io::ErrorKind::NotFound => {
                        resolved = next;
                        continue;
                    }
                    Err(cause) => return Err(cause),
                };
                if is_state_path_link(&metadata) {
                    // A bind-mounted workspace subdirectory can have a
                    // different identity from the root; do not follow links
                    // from an aliased writable directory either.
                    if !root.path().starts_with(&resolved)
                        && crate::tools::process::paths_overlap_with_mounts(root.path(), &resolved)
                            .map_err(io::Error::other)?
                    {
                        return Err(denied());
                    }
                    let target = std::fs::read_link(&next)?;
                    let target = if target.is_absolute() {
                        target
                    } else {
                        resolved.join(target)
                    };
                    resolved = resolve_private_state_path(root, &target, depth + 1)?;
                } else {
                    let captured = crate::tools::capture_workspace_root_at(&next)
                        .map_err(|cause| io::Error::other(cause.message().to_owned()))?;
                    if captured.identity()? == identity {
                        return Err(denied());
                    }
                    resolved = captured.path().to_owned();
                }
            }
        }
        if resolved.starts_with(root.path()) {
            return Err(denied());
        }
    }
    Ok(resolved)
}

fn is_state_path_link(metadata: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // Includes junctions and other reparse-point directory aliases. If
        // Windows cannot identify their target with read_link, fail closed.
        metadata.file_attributes() & 0x400 != 0 || metadata.file_type().is_symlink()
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

fn process_lifetime_pending(path: &Path) -> io::Result<bool> {
    let path_metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(cause) if cause.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(cause) => return Err(cause),
    };
    if !path_metadata.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid process lifetime marker",
        ));
    }
    let file = open_private_file(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid process lifetime marker",
        ));
    }
    ensure_private_permissions_with_source(path, &metadata, "chat process lifetime")
        .map_err(io::Error::other)?;
    let mut marker = Vec::new();
    file.take((PROCESS_LIFETIME_PENDING.len() + 1) as u64)
        .read_to_end(&mut marker)?;
    if marker == PROCESS_LIFETIME_PENDING {
        Ok(true)
    } else if marker == PROCESS_LIFETIME_CLEAR {
        Ok(false)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid process lifetime marker",
        ))
    }
}

fn read_saved_session(
    path: &Path,
    id: Uuid,
    workspace: &Path,
) -> io::Result<(TaskSession, Option<SystemTime>)> {
    let file = open_private_file(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular chat checkpoint",
        ));
    }
    ensure_private_permissions_with_source(path, &metadata, "chat session")
        .map_err(io::Error::other)?;
    let session = TaskSession::restore_chat_checkpoint(BufReader::new(file), workspace)?;
    if session.id() != id || session.list_tasks().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "chat checkpoint identity does not match",
        ));
    }
    Ok((session, metadata.modified().ok()))
}

/// Admission is blocked because prior process cleanup could not be proven.
#[derive(Debug)]
pub struct ChatProcessCleanupPending;
impl std::fmt::Display for ChatProcessCleanupPending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("chat has unconfirmed process cleanup; recover it before a new submission")
    }
}
impl std::error::Error for ChatProcessCleanupPending {}

/// The retained conversation is bound to a different or unverifiable connection.
#[derive(Debug)]
pub struct ChatConnectionRefused;

impl std::fmt::Display for ChatConnectionRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("chat history cannot be sent to this connection; select its original connection or start a new thread")
    }
}
impl std::error::Error for ChatConnectionRefused {}

fn connection_refused() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, ChatConnectionRefused)
}

fn saved_title(path: &Path) -> io::Result<Option<String>> {
    let path = path.with_extension("title");
    let file = match open_private_file(&path) {
        Ok(file) => file,
        Err(cause) if cause.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(cause) => return Err(cause),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::other("invalid thread title file"));
    }
    ensure_private_permissions_with_source(&path, &metadata, "thread title")
        .map_err(io::Error::other)?;
    let mut title = String::new();
    file.take(1025).read_to_string(&mut title)?;
    validate_title(&title)?;
    Ok(Some(title))
}

fn validate_title(title: &str) -> io::Result<()> {
    if title.trim().is_empty()
        || title.chars().count() > 36
        || title.chars().any(|ch| {
            ch.is_control() || matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
    {
        return Err(io::Error::other("invalid thread title"));
    }
    Ok(())
}

fn session_title(session: &TaskSession) -> String {
    title_from_first_message(session.list_tasks()[0].description())
}

fn session_directory() -> io::Result<PathBuf> {
    user_settings_paths()
        .map(|paths| paths.model.with_file_name("sessions"))
        .ok_or_else(|| io::Error::other("user session directory is unavailable"))
}

// Keep native lifetime coordination stable across XDG configuration roots
// belonging to the same existing host home. Per-chat history remains under
// its selected settings root; no process authority is stored or restored.
fn workspace_state_directory() -> io::Result<PathBuf> {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
    super::config::ordinary_config_path(None, home)
        .map(|path| path.with_file_name("sessions"))
        .ok_or_else(|| io::Error::other("host private workspace lifetime directory is unavailable"))
}

fn session_path(directory: &Path, id: Uuid) -> PathBuf {
    directory.join(format!("{id}.json"))
}

fn acquire_lock(path: &Path, id: Uuid) -> io::Result<CredentialFileLock> {
    CredentialFileLock::try_acquire_named(path, &format!("{id}.lock"), "chat session lock")
        .map_err(io::Error::other)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::WouldBlock, "chat is already open"))
}

fn title_from_first_message(message: &str) -> String {
    let normalized = message
        .lines()
        .find(|line| !line.trim().is_empty())
        .unwrap_or(NEW_CHAT)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let mut chars = normalized.chars().filter(|ch| {
        !ch.is_control() && !matches!(ch, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    });
    let mut title: String = chars.by_ref().take(MAX_TITLE_CHARS).collect();
    if chars.next().is_some() {
        title.push('…');
    }
    if title.is_empty() {
        NEW_CHAT.to_owned()
    } else {
        title
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;
    use crate::task_lifecycle::TurnOutcome;
    use crate::task_lifecycle::MAX_TASK_SESSION_CHECKPOINT_BYTES;
    use crate::test_support::TempDir;

    fn finish(chat: &mut ChatSession, task_id: Uuid, turn_id: Uuid) {
        chat.session_mut()
            .complete_turn(
                task_id,
                turn_id,
                TurnOutcome::Success {
                    result: "fixture reply".into(),
                },
            )
            .unwrap();
        chat.session_mut()
            .get_task_mut(task_id)
            .unwrap()
            .transition(TaskState::Succeeded)
            .unwrap();
    }

    #[test]
    fn new_chat_has_real_ids_and_resume_preserves_identity_and_first_title() {
        let workspace = TempDir::with_prefix("rejentt-chat-workspace-");
        let state = TempDir::with_prefix("rejentt-chat-state-");
        let directory = state.path().join("sessions");
        let mut chat = ChatSession::create_at(workspace.path(), &directory).unwrap();
        let id = chat.thread_id();
        assert_eq!(id, chat.session().id());
        let first_task = chat.session().list_tasks()[0].id();
        assert_eq!(chat.title(), NEW_CHAT);
        let (first, first_turn) = chat.begin_submission("Fix parser\nMore details").unwrap();
        assert_eq!(first, first_task);
        assert_ne!(first, id);
        assert_eq!(chat.title(), "Fix parser");
        assert!(chat.begin_submission("not concurrent").is_err());
        assert!(chat.save().is_err());
        finish(&mut chat, first, first_turn);
        chat.save().unwrap();
        assert!(ChatSession::resume_at(id, workspace.path(), &directory).is_err());
        drop(chat);
        let mut chat = ChatSession::resume_at(id, workspace.path(), &directory).unwrap();
        assert_eq!(chat.thread_id(), id);
        assert_eq!(chat.session().list_tasks()[0].id(), first_task);
        assert_eq!(chat.title(), "Fix parser");
        let (second, second_turn) = chat.begin_submission("Follow up").unwrap();
        assert_ne!(second, first);
        assert_ne!(second_turn, first_turn);
        assert_eq!(chat.thread_id(), id);
        assert_eq!(chat.title(), "Fix parser");
        finish(&mut chat, second, second_turn);
        chat.save().unwrap();
        drop(chat);
        let chat = ChatSession::resume_at(id, workspace.path(), &directory).unwrap();
        assert_eq!(chat.session().list_tasks().len(), 2);
        let other = ChatSession::create_at(workspace.path(), &directory).unwrap();
        assert_ne!(other.thread_id(), id);
        assert_ne!(other.session().list_tasks()[0].id(), first_task);
        assert_eq!(other.title(), NEW_CHAT);
        let listed = ChatSession::list_at(workspace.path(), &directory).unwrap();
        assert_eq!(listed.sessions.len(), 2);
        assert_eq!(listed.skipped, 0);
        assert!(listed
            .sessions
            .iter()
            .any(|entry| { entry.thread_id == id && entry.title == "Fix parser" }));
    }

    #[test]
    fn failed_admission_recovers_without_replaying_or_touching_other_work() {
        let workspace = TempDir::with_prefix("rejentt-chat-workspace-");
        let state = TempDir::with_prefix("rejentt-chat-state-");
        let directory = state.path().join("sessions");
        let mut chat = ChatSession::create_at(workspace.path(), &directory).unwrap();
        let id = chat.thread_id();
        let (task, turn) = chat.begin_submission("Read a file").unwrap();
        chat.finalize_failed_submission(1, false).unwrap();
        assert_eq!(
            chat.session().get_task(task).unwrap().state(),
            TaskState::Running
        );
        chat.finalize_failed_submission(1, true).unwrap();
        let failed = chat.session().get_task(task).unwrap();
        assert_eq!(failed.state(), TaskState::Failed);
        assert_eq!(failed.get_turn(turn).unwrap().state(), TurnState::Failed);
        drop(chat);
        let mut chat = ChatSession::resume_at(id, workspace.path(), &directory).unwrap();
        let (next, _) = chat.begin_submission("Try another read").unwrap();
        assert_ne!(next, task);
        assert_eq!(chat.thread_id(), id);
    }

    #[cfg(unix)]
    #[test]
    fn lost_host_recovers_retained_and_current_native_processes_before_clearing_marker() {
        use crate::tools::permission_policy::{ApprovalPolicy, TaskExecutionPolicy};
        let workspace = TempDir::with_prefix("rejentt-chat-lost-host-workspace-");
        let state = TempDir::with_prefix("rejentt-chat-lost-host-state-");
        let directory = state.path().join("sessions");
        let mut chat = ChatSession::create_at(workspace.path(), &directory).unwrap();
        let id = chat.thread_id();
        let policy = TaskExecutionPolicy::danger_full_access(ApprovalPolicy::OnRequest);
        chat.prepare_background_policy(policy, true).unwrap();
        let (first, first_turn) = chat.begin_submission("Background fixture").unwrap();
        let launch = |chat: &mut ChatSession, task, turn, filename: &str| {
            let session = chat.session_mut();
            session.set_task_execution_policy(task, policy).unwrap();
            let request = crate::tools::process::HostProcessRequest::new_shell(
                format!("sleep 2; printf late > {filename}"),
                None,
                Some("/bin/sh".into()),
                Some(false),
            )
            .unwrap()
            .with_yield_time_ms(100);
            // This local recovery fixture explicitly selects the actual
            // Full Access native host profile, which has no managed grant.
            let result = session.run_exec_command(task, turn, &request).unwrap();
            assert_eq!(result.outcome, crate::ProcessOutcome::Running);
        };
        launch(&mut chat, first, first_turn, "first-late.txt");
        assert!(chat
            .session()
            .retain_completed_turn_processes(first, first_turn)
            .unwrap());
        finish(&mut chat, first, first_turn);
        chat.save().unwrap();
        assert_eq!(chat.background_processes().unwrap().len(), 1);
        let mut other_chat = ChatSession::create_at(workspace.path(), &directory).unwrap();
        assert!(other_chat
            .begin_submission("Must not bypass retained process")
            .is_err());
        let (second, second_turn) = chat
            .begin_submission("Current interrupted fixture")
            .unwrap();
        launch(&mut chat, second, second_turn, "second-late.txt");
        assert!(process_lifetime_pending(&chat.process_lifetime_path()).unwrap());
        chat.recover_after_host_failure().unwrap();
        let earlier = chat.take_background_settlements();
        assert_eq!(earlier.len(), 1);
        assert!(earlier[0].cleanup_confirmed);
        assert_eq!(earlier[0].outcome, crate::ProcessOutcome::Cancelled);
        assert_eq!(
            chat.session().get_task(first).unwrap().state(),
            TaskState::Succeeded
        );
        assert_eq!(
            chat.session().get_task(second).unwrap().state(),
            TaskState::Failed
        );
        assert!(!chat.background_cleanup_pending());
        assert!(chat.background_processes().unwrap().is_empty());
        assert!(!process_lifetime_pending(&chat.process_lifetime_path()).unwrap());
        std::thread::sleep(std::time::Duration::from_millis(2100));
        assert!(!workspace.path().join("first-late.txt").exists());
        assert!(!workspace.path().join("second-late.txt").exists());
        let (other_task, other_turn) = other_chat
            .begin_submission("After verified native cleanup")
            .unwrap();
        finish(&mut other_chat, other_task, other_turn);
        other_chat.save().unwrap();
        drop(chat);
        let mut restored = ChatSession::resume_at(id, workspace.path(), &directory).unwrap();
        assert!(restored.begin_submission("New authorized task").is_ok());
    }

    #[test]
    fn host_rejected_initial_boundary_does_not_retain_or_replay_the_draft() {
        use crate::cli::{run_chat_session_message_events, LocalReadCancellation};
        use crate::frontend::session_model::SessionModelRoute;
        use crate::streaming::StreamEvent;

        let workspace = TempDir::with_prefix("rejentt-chat-workspace-");
        let state = TempDir::with_prefix("rejentt-chat-state-");
        let directory = state.path().join("sessions");
        let mut chat = ChatSession::create_at(workspace.path(), &directory).unwrap();
        let thread_id = chat.thread_id();
        let task_id = chat.session().list_tasks()[0].id();
        let route = SessionModelRoute {
            provider: "ollama".into(),
            model: "fixture-model".into(),
            connection_binding: None,
        };
        let mut offered = 0;
        let result = run_chat_session_message_events(
            &mut chat,
            &route,
            "refused private draft",
            &LocalReadCancellation::default(),
            &mut |frame| {
                assert!(matches!(frame.event, StreamEvent::TurnStarted { .. }));
                offered += 1;
                Err(io::ErrorKind::BrokenPipe.into())
            },
        );
        assert!(result.is_err());
        assert_eq!(offered, 1);
        assert_eq!(chat.title(), NEW_CHAT);
        assert_eq!(chat.session().list_tasks()[0].id(), task_id);
        assert_eq!(chat.session().list_tasks()[0].state(), TaskState::Pending);
        chat.save().unwrap();
        drop(chat);
        let chat = ChatSession::resume_at(thread_id, workspace.path(), &directory).unwrap();
        let context = super::super::chat_context::prepare(chat.session(), &route, "retry").unwrap();
        assert_eq!(context.goal, "retry");
    }

    #[cfg(all(target_os = "linux", feature = "bounded-workspace-host-fixture"))]
    fn bound_promotion_artifact(chat: &ChatSession) -> rejentt_sandbox::WorkspaceStageArtifact {
        rejentt_sandbox::WorkspaceStageArtifact {
            source: rejentt_sandbox::capture_workspace_source_snapshot(
                &chat.workspace_root().unwrap().process_descriptor().unwrap(),
            )
            .unwrap(),
            changes: vec![rejentt_sandbox::WorkspaceStageChange::ReplaceText {
                path: "file".into(),
                before_sha256: ring::digest::digest(&ring::digest::SHA256, b"original")
                    .as_ref()
                    .try_into()
                    .unwrap(),
                contents: "candidate".into(),
            }],
        }
    }

    #[cfg(all(target_os = "linux", feature = "bounded-workspace-host-fixture"))]
    #[test]
    fn bound_journal_live_owner_exact_operation_and_explicit_rollback() {
        use crate::tools::permission_policy::{ApprovalPolicy, TaskExecutionPolicy};
        use crate::tools::{PromotionOutcome, WorkspacePromotionFixtureIntent};
        let _environment = crate::test_support::lock_environment();
        let workspace = TempDir::with_prefix("rejentt-live-bound-promotion-");
        let state = TempDir::with_prefix("rejentt-live-bound-state-");
        let directory = state.path().join("sessions");
        std::fs::write(workspace.path().join("file"), "original").unwrap();
        let mut chat = ChatSession::create_at(workspace.path(), &directory).unwrap();
        let (task, turn) = chat.begin_submission("Explicit trusted promotion").unwrap();
        chat.session()
            .set_task_execution_policy(
                task,
                TaskExecutionPolicy::for_approval(ApprovalPolicy::OnRequest),
            )
            .unwrap();
        let artifact = bound_promotion_artifact(&chat);
        let outcome = chat
            .execute_bound_workspace_promotion_fixture(
                task,
                turn,
                WorkspacePromotionFixtureIntent::Apply(artifact),
                |_| Ok(()),
            )
            .unwrap();
        assert_eq!(outcome, PromotionOutcome::AppliedRetained);
        let marker = chat.workspace_lifetime_path().unwrap();
        let record = read_workspace_lifetime(&marker).unwrap();
        let WorkspaceLifetimeRecord::Pending {
            owner,
            promotion:
                PromotionReference::Bound {
                    operation,
                    directory: identity,
                },
        } = record
        else {
            panic!("unbound journal");
        };
        assert_eq!(owner, chat.thread_id());
        let recovery = directory.join(format!("workspace-promotion-{operation}"));
        let backup = crate::tools::capture_workspace_root_at(&recovery).unwrap();
        assert_eq!(backup.identity().unwrap(), identity);
        let durable = crate::tools::read_bound_workspace_promotion_fixture_journal(
            chat.workspace_root().unwrap(),
            &backup,
            operation,
        )
        .unwrap();
        assert!(
            crate::tools::read_bound_workspace_promotion_fixture_journal(
                chat.workspace_root().unwrap(),
                &backup,
                Uuid::new_v4()
            )
            .is_err()
        );
        assert_eq!(
            std::fs::read_to_string(workspace.path().join("file")).unwrap(),
            "candidate"
        );
        // A valid JSON document with substituted operation or altered bytes
        // cannot acquire this marker's rollback authority.
        for alter_operation in [false, true] {
            let mut altered: serde_json::Value = serde_json::from_slice(&durable).unwrap();
            if alter_operation {
                altered["operation_id"] = serde_json::Value::String(Uuid::new_v4().to_string());
            } else {
                altered["entries"][0]["state"] = serde_json::Value::String("unknown".into());
            }
            assert!(chat
                .execute_bound_workspace_promotion_fixture(
                    task,
                    turn,
                    WorkspacePromotionFixtureIntent::Rollback(
                        serde_json::to_vec(&altered).unwrap()
                    ),
                    |_| Ok(())
                )
                .is_err());
            assert_eq!(
                std::fs::read_to_string(workspace.path().join("file")).unwrap(),
                "candidate"
            );
        }
        let outcome = chat
            .execute_bound_workspace_promotion_fixture(
                task,
                turn,
                WorkspacePromotionFixtureIntent::Rollback(durable),
                |_| Ok(()),
            )
            .unwrap();
        assert_eq!(outcome, PromotionOutcome::RestoredRetained);
        assert_eq!(
            std::fs::read_to_string(workspace.path().join("file")).unwrap(),
            "original"
        );
        finish(&mut chat, task, turn);
        assert!(chat.save().is_err());
        assert_eq!(read_workspace_lifetime(&marker).unwrap(), record);
        assert!(recovery.join("journal.json").is_file());
    }

    #[cfg(all(target_os = "linux", feature = "bounded-workspace-host-fixture"))]
    #[test]
    fn bound_journal_deletion_uses_live_owner_and_explicit_rollback() {
        use crate::tools::permission_policy::{ApprovalPolicy, TaskExecutionPolicy};
        use crate::tools::{PromotionOutcome, WorkspacePromotionFixtureIntent};
        let _environment = crate::test_support::lock_environment();
        let workspace = TempDir::with_prefix("rejentt-live-bound-deletion-");
        let state = TempDir::with_prefix("rejentt-live-bound-state-");
        let directory = state.path().join("sessions");
        let path = workspace.path().join("file");
        std::fs::write(&path, "original").unwrap();
        let mut chat = ChatSession::create_at(workspace.path(), &directory).unwrap();
        let (task, turn) = chat.begin_submission("Explicit trusted deletion").unwrap();
        chat.session()
            .set_task_execution_policy(
                task,
                TaskExecutionPolicy::for_approval(ApprovalPolicy::OnRequest),
            )
            .unwrap();
        let mut artifact = bound_promotion_artifact(&chat);
        artifact.changes = vec![rejentt_sandbox::WorkspaceStageChange::DeleteText {
            path: "file".into(),
            before_sha256: ring::digest::digest(&ring::digest::SHA256, b"original")
                .as_ref()
                .try_into()
                .unwrap(),
        }];
        assert_eq!(
            chat.execute_bound_workspace_promotion_fixture(
                task,
                turn,
                WorkspacePromotionFixtureIntent::Apply(artifact),
                |_| Ok(())
            )
            .unwrap(),
            PromotionOutcome::AppliedRetained
        );
        assert!(!path.exists());
        let marker = chat.workspace_lifetime_path().unwrap();
        let record = read_workspace_lifetime(&marker).unwrap();
        let WorkspaceLifetimeRecord::Pending {
            owner,
            promotion:
                PromotionReference::Bound {
                    operation,
                    directory: identity,
                },
        } = record
        else {
            panic!("unbound deletion journal");
        };
        assert_eq!(owner, chat.thread_id());
        let recovery = directory.join(format!("workspace-promotion-{operation}"));
        let backup = crate::tools::capture_workspace_root_at(&recovery).unwrap();
        assert_eq!(backup.identity().unwrap(), identity);
        let durable = crate::tools::read_bound_workspace_promotion_fixture_journal(
            chat.workspace_root().unwrap(),
            &backup,
            operation,
        )
        .unwrap();
        assert_eq!(
            chat.execute_bound_workspace_promotion_fixture(
                task,
                turn,
                WorkspacePromotionFixtureIntent::Rollback(durable),
                |_| Ok(())
            )
            .unwrap(),
            PromotionOutcome::RestoredRetained
        );
        assert_eq!(std::fs::read_to_string(path).unwrap(), "original");
        finish(&mut chat, task, turn);
        assert!(chat.save().is_err());
        assert_eq!(read_workspace_lifetime(&marker).unwrap(), record);
    }

    #[cfg(all(target_os = "linux", feature = "bounded-workspace-host-fixture"))]
    #[test]
    fn bound_journal_pre_exchange_failure_keeps_original_and_unresolved_claim() {
        use crate::tools::permission_policy::{ApprovalPolicy, TaskExecutionPolicy};
        use crate::tools::{PromotionOutcome, WorkspacePromotionFixtureIntent};
        let _environment = crate::test_support::lock_environment();
        let workspace = TempDir::with_prefix("rejentt-pre-exchange-");
        let state = TempDir::with_prefix("rejentt-pre-exchange-state-");
        let directory = state.path().join("sessions");
        std::fs::write(workspace.path().join("file"), "original").unwrap();
        let mut chat = ChatSession::create_at(workspace.path(), &directory).unwrap();
        let (task, turn) = chat
            .begin_submission("Interrupted pre-exchange write")
            .unwrap();
        chat.session()
            .set_task_execution_policy(
                task,
                TaskExecutionPolicy::for_approval(ApprovalPolicy::OnRequest),
            )
            .unwrap();
        let artifact = bound_promotion_artifact(&chat);
        let mut writes = 0;
        let outcome = chat
            .execute_bound_workspace_promotion_fixture(
                task,
                turn,
                WorkspacePromotionFixtureIntent::Apply(artifact),
                |_| {
                    writes += 1;
                    if writes >= 2 {
                        return Err(io::Error::other("interrupted staged receipt"));
                    }
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(outcome, PromotionOutcome::RecoveryHold);
        let marker = chat.workspace_lifetime_path().unwrap();
        let record = read_workspace_lifetime(&marker).unwrap();
        let WorkspaceLifetimeRecord::Pending {
            owner,
            promotion: PromotionReference::Bound { operation, .. },
        } = record
        else {
            panic!("unbound journal");
        };
        assert_eq!(owner, chat.thread_id());
        let recovery = directory.join(format!("workspace-promotion-{operation}"));
        let backup = crate::tools::capture_workspace_root_at(&recovery).unwrap();
        let durable = crate::tools::read_bound_workspace_promotion_fixture_journal(
            chat.workspace_root().unwrap(),
            &backup,
            operation,
        )
        .unwrap();
        let journal: serde_json::Value = serde_json::from_slice(&durable).unwrap();
        assert_eq!(journal["entries"][0]["state"], "pending");
        let retained = journal["entries"][0]["backup"].as_str().unwrap();
        assert_eq!(
            std::fs::read_to_string(recovery.join(retained)).unwrap(),
            "candidate"
        );
        assert_eq!(
            std::fs::read_to_string(workspace.path().join("file")).unwrap(),
            "original"
        );
        assert!(release_workspace_lifetime(&marker, owner).is_err());
        finish(&mut chat, task, turn);
        assert!(chat.save().is_err());
        assert_eq!(read_workspace_lifetime(&marker).unwrap(), record);
    }

    #[cfg(all(target_os = "linux", feature = "bounded-workspace-host-fixture"))]
    #[test]
    fn bound_journal_actual_exit_after_exchange_preserves_original_and_denies_restart() {
        use crate::tools::permission_policy::{ApprovalPolicy, TaskExecutionPolicy};
        use crate::tools::WorkspacePromotionFixtureIntent;
        const CHILD: &str = "REJENTT_TEST_BOUND_JOURNAL_CHILD";
        const WORKSPACE: &str = "REJENTT_TEST_BOUND_JOURNAL_WORKSPACE";
        const STATE: &str = "REJENTT_TEST_BOUND_JOURNAL_STATE";
        const OWNER: &str = "REJENTT_TEST_BOUND_JOURNAL_OWNER";
        if std::env::var_os(CHILD).is_some() {
            let workspace = PathBuf::from(std::env::var_os(WORKSPACE).unwrap());
            let directory = PathBuf::from(std::env::var_os(STATE).unwrap());
            let owner = Uuid::parse_str(&std::env::var(OWNER).unwrap()).unwrap();
            let mut chat = ChatSession::resume_at(owner, &workspace, &directory).unwrap();
            let (task, turn) = chat
                .begin_submission("Crash before applied receipt")
                .unwrap();
            chat.session()
                .set_task_execution_policy(
                    task,
                    TaskExecutionPolicy::for_approval(ApprovalPolicy::OnRequest),
                )
                .unwrap();
            let artifact = bound_promotion_artifact(&chat);
            let mut count = 0;
            let _ = chat.execute_bound_workspace_promotion_fixture(
                task,
                turn,
                WorkspacePromotionFixtureIntent::Apply(artifact),
                |_| {
                    count += 1;
                    if count == 3 {
                        std::process::exit(42);
                    }
                    Ok(())
                },
            );
            panic!("fixture failed to exit after exchange");
        }
        let _environment = crate::test_support::lock_environment();
        let workspace = TempDir::with_prefix("rejentt-crash-bound-promotion-");
        let state = TempDir::with_prefix("rejentt-crash-bound-state-");
        let directory = state.path().join("sessions");
        std::fs::write(workspace.path().join("file"), "original").unwrap();
        let chat = ChatSession::create_at(workspace.path(), &directory).unwrap();
        let owner = chat.thread_id();
        let marker = chat.workspace_lifetime_path().unwrap();
        drop(chat);
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "cli::chat_session::tests::bound_journal_actual_exit_after_exchange_preserves_original_and_denies_restart", "--nocapture"])
            .env(CHILD, "1").env(WORKSPACE, workspace.path()).env(STATE, &directory).env(OWNER, owner.to_string()).output().unwrap();
        assert_eq!(result.status.code(), Some(42), "{result:?}");
        let record = read_workspace_lifetime(&marker).unwrap();
        let WorkspaceLifetimeRecord::Pending {
            owner: actual,
            promotion:
                PromotionReference::Bound {
                    operation,
                    directory: identity,
                },
        } = record
        else {
            panic!("unbound journal");
        };
        assert_eq!(actual, owner);
        let recovery = directory.join(format!("workspace-promotion-{operation}"));
        let backup = crate::tools::capture_workspace_root_at(&recovery).unwrap();
        assert_eq!(backup.identity().unwrap(), identity);
        let root = crate::tools::capture_workspace_root_at(workspace.path()).unwrap();
        let durable =
            crate::tools::read_bound_workspace_promotion_fixture_journal(&root, &backup, operation)
                .unwrap();
        let journal: serde_json::Value = serde_json::from_slice(&durable).unwrap();
        assert_eq!(journal["entries"][0]["state"], "staged");
        let retained = journal["entries"][0]["backup"].as_str().unwrap();
        assert_eq!(
            std::fs::read_to_string(recovery.join(retained)).unwrap(),
            "original"
        );
        assert_eq!(
            std::fs::read_to_string(workspace.path().join("file")).unwrap(),
            "candidate"
        );
        let mut restored = ChatSession::resume_at(owner, workspace.path(), &directory).unwrap();
        assert!(restored.background_cleanup_pending());
        assert!(restored.recover_after_host_failure().is_err());
        assert!(restored.begin_submission("No restored permit").is_err());
        let mut foreign = ChatSession::create_at(workspace.path(), &directory).unwrap();
        assert!(foreign.begin_submission("No foreign permit").is_err());
        assert!(release_workspace_lifetime(&marker, owner).is_err());
        assert_eq!(read_workspace_lifetime(&marker).unwrap(), record);
        assert_eq!(
            std::fs::read_to_string(recovery.join(retained)).unwrap(),
            "original"
        );
    }

    #[test]
    fn workspace_lifetime_v2_codec_is_bounded_and_strict() {
        let owner = Uuid::new_v4();
        let operation = Uuid::new_v4();
        for record in [
            WorkspaceLifetimeRecord::Clear,
            WorkspaceLifetimeRecord::LegacyPending { owner },
            WorkspaceLifetimeRecord::Pending {
                owner,
                promotion: PromotionReference::None,
            },
            WorkspaceLifetimeRecord::Pending {
                owner,
                promotion: PromotionReference::Prepared { operation },
            },
            WorkspaceLifetimeRecord::Pending {
                owner,
                promotion: PromotionReference::Bound {
                    operation,
                    directory: crate::tools::FileIdentity { volume: 1, file: 2 },
                },
            },
        ] {
            assert_eq!(
                WorkspaceLifetimeRecord::decode(&record.encode()).unwrap(),
                record
            );
            let mut extra = record.encode();
            extra.extend_from_slice(b"trailing");
            assert!(WorkspaceLifetimeRecord::decode(&extra).is_err());
        }
        for malformed in [
            format!("{WORKSPACE_LIFETIME_V2}{owner} unknown\n"),
            format!("{WORKSPACE_LIFETIME_V2}{owner} prepared\n"),
            format!("{WORKSPACE_LIFETIME_V2}{owner} bound {operation} 1 2\n"),
            format!("{WORKSPACE_LIFETIME_V2}{owner}  none\n"),
            format!("{WORKSPACE_LIFETIME_V2}{owner} none"),
            format!("REJENTT_WORKSPACE_PROCESS_PENDING_V3 {owner} none\n"),
        ] {
            assert!(WorkspaceLifetimeRecord::decode(malformed.as_bytes()).is_err());
        }
        assert!(
            WorkspaceLifetimeRecord::decode(&[b'a'; MAX_WORKSPACE_LIFETIME_BYTES + 1]).is_err()
        );
    }

    #[test]
    fn unresolved_promotion_blocks_live_save_and_never_releases_legacy_or_foreign_owner() {
        let workspace = TempDir::with_prefix("rejentt-promotion-claim-");
        let state = TempDir::with_prefix("rejentt-promotion-state-");
        let directory = state.path().join("sessions");
        let mut chat = ChatSession::create_at(workspace.path(), &directory).unwrap();
        let owner = chat.thread_id();
        let (task, turn) = chat.begin_submission("Prepare trusted promotion").unwrap();
        let marker = chat.workspace_lifetime_path().unwrap();
        let operation = Uuid::new_v4();
        assert!(prepare_workspace_promotion_marker(&marker, Uuid::new_v4(), operation).is_err());
        prepare_workspace_promotion_marker(&marker, owner, operation).unwrap();
        assert!(prepare_workspace_promotion_marker(&marker, owner, Uuid::new_v4()).is_err());
        finish(&mut chat, task, turn);
        assert!(chat.save().is_err());
        assert!(release_workspace_lifetime(&marker, owner).is_err());
        assert_eq!(
            read_workspace_lifetime(&marker).unwrap(),
            WorkspaceLifetimeRecord::Pending {
                owner,
                promotion: PromotionReference::Prepared { operation }
            }
        );
        let mut foreign = ChatSession::create_at(workspace.path(), &directory).unwrap();
        assert!(foreign
            .begin_submission("Cannot cross unresolved promotion")
            .is_err());
        drop(chat);
        let mut resumed = ChatSession::resume_at(owner, workspace.path(), &directory).unwrap();
        assert!(resumed.background_cleanup_pending());
        assert!(resumed.recover_after_host_failure().is_err());
        assert!(resumed
            .begin_submission("Cannot restore old grant")
            .is_err());

        // V1 owner is readable, but not a live V2 claim.
        write_workspace_lifetime(&marker, WorkspaceLifetimeRecord::LegacyPending { owner })
            .unwrap();
        assert_eq!(read_workspace_lifetime_owner(&marker).unwrap(), Some(owner));
        assert!(release_workspace_lifetime(&marker, owner).is_err());
    }

    #[test]
    fn malformed_or_overlong_workspace_claim_blocks_resume_even_without_process_record() {
        let workspace = TempDir::with_prefix("rejentt-invalid-owner-");
        let state = TempDir::with_prefix("rejentt-invalid-owner-state-");
        let directory = state.path().join("sessions");
        let chat = ChatSession::create_at(workspace.path(), &directory).unwrap();
        let owner = chat.thread_id();
        let marker = chat.workspace_lifetime_path().unwrap();
        assert!(!chat.process_lifetime_path().exists());
        let mut invalid = WorkspaceLifetimeRecord::Pending {
            owner,
            promotion: PromotionReference::None,
        }
        .encode();
        invalid.resize(MAX_WORKSPACE_LIFETIME_BYTES + 1, b' ');
        persist_private_file(&marker, &invalid, "workspace process lifetime").unwrap();
        drop(chat);
        let mut resumed = ChatSession::resume_at(owner, workspace.path(), &directory).unwrap();
        assert!(resumed.background_cleanup_pending());
        assert!(resumed
            .begin_submission("No malformed record fallback")
            .is_err());
        assert!(release_workspace_lifetime(&marker, owner).is_err());
        assert_eq!(std::fs::read(marker).unwrap(), invalid);
    }

    #[cfg(unix)]
    #[test]
    fn workspace_promotion_marker_rejects_invalid_binding_and_survives_process_exit() {
        use std::os::unix::fs::PermissionsExt;
        const CHILD_MODE: &str = "REJENTT_TEST_PROMOTION_MARKER_CHILD";
        const CHILD_WORKSPACE: &str = "REJENTT_TEST_PROMOTION_MARKER_WORKSPACE";
        const CHILD_STATE: &str = "REJENTT_TEST_PROMOTION_MARKER_STATE";
        const CHILD_OWNER: &str = "REJENTT_TEST_PROMOTION_MARKER_OWNER";
        const CHILD_OPERATION: &str = "REJENTT_TEST_PROMOTION_MARKER_OPERATION";
        if let Ok(mode) = std::env::var(CHILD_MODE) {
            let workspace = PathBuf::from(std::env::var_os(CHILD_WORKSPACE).unwrap());
            let directory = PathBuf::from(std::env::var_os(CHILD_STATE).unwrap());
            let owner = Uuid::parse_str(&std::env::var(CHILD_OWNER).unwrap()).unwrap();
            let operation = Uuid::parse_str(&std::env::var(CHILD_OPERATION).unwrap()).unwrap();
            let mut chat = ChatSession::resume_at(owner, &workspace, &directory).unwrap();
            chat.begin_submission("Interrupted marker fixture").unwrap();
            let marker = chat.workspace_lifetime_path().unwrap();
            if mode == "claim" {
                std::process::exit(41);
            }
            prepare_workspace_promotion_marker(&marker, owner, operation).unwrap();
            if mode == "prepared" {
                std::process::exit(41);
            }
            let recovery = directory.join(format!("workspace-promotion-{operation}"));
            let root = chat.workspace_root().unwrap();
            assert!(bind_workspace_promotion_marker(&marker, owner, operation, root).is_err());
            std::os::unix::fs::symlink(&workspace, &recovery).unwrap();
            assert!(bind_workspace_promotion_marker(&marker, owner, operation, root).is_err());
            std::fs::remove_file(&recovery).unwrap();
            std::fs::create_dir(&recovery).unwrap();
            std::fs::set_permissions(&recovery, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(bind_workspace_promotion_marker(&marker, owner, operation, root).is_err());
            std::fs::set_permissions(&recovery, std::fs::Permissions::from_mode(0o700)).unwrap();
            if mode == "created" {
                std::process::exit(41);
            }
            assert!(bind_workspace_promotion_marker(&marker, owner, Uuid::new_v4(), root).is_err());
            bind_workspace_promotion_marker(&marker, owner, operation, root).unwrap();
            std::fs::write(recovery.join("retained-original"), "user data").unwrap();
            std::process::exit(41);
        }
        for mode in ["claim", "prepared", "created", "bound"] {
            let workspace = TempDir::with_prefix("rejentt-exit-marker-workspace-");
            let state = TempDir::with_prefix("rejentt-exit-marker-state-");
            let directory = state.path().join("sessions");
            let chat = ChatSession::create_at(workspace.path(), &directory).unwrap();
            let owner = chat.thread_id();
            let marker = chat.workspace_lifetime_path().unwrap();
            let operation = Uuid::new_v4();
            drop(chat);
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "cli::chat_session::tests::workspace_promotion_marker_rejects_invalid_binding_and_survives_process_exit", "--nocapture"])
                .env(CHILD_MODE, mode).env(CHILD_WORKSPACE, workspace.path())
                .env(CHILD_STATE, &directory).env(CHILD_OWNER, owner.to_string())
                .env(CHILD_OPERATION, operation.to_string()).output().unwrap();
            assert_eq!(result.status.code(), Some(41), "{mode}: {result:?}");
            let record = read_workspace_lifetime(&marker).unwrap();
            match (mode, record) {
                (
                    "claim",
                    WorkspaceLifetimeRecord::Pending {
                        owner: actual,
                        promotion: PromotionReference::None,
                    },
                ) => assert_eq!(actual, owner),
                (
                    "prepared" | "created",
                    WorkspaceLifetimeRecord::Pending {
                        owner: actual,
                        promotion:
                            PromotionReference::Prepared {
                                operation: actual_operation,
                            },
                    },
                ) => {
                    assert_eq!(actual, owner);
                    assert_eq!(actual_operation, operation);
                }
                (
                    "bound",
                    WorkspaceLifetimeRecord::Pending {
                        owner: actual,
                        promotion:
                            PromotionReference::Bound {
                                operation: actual_operation,
                                directory: identity,
                            },
                    },
                ) => {
                    assert_eq!(actual, owner);
                    assert_eq!(actual_operation, operation);
                    let recovery = directory.join(format!("workspace-promotion-{operation}"));
                    let captured = crate::tools::capture_workspace_root_at(&recovery).unwrap();
                    assert_eq!(captured.identity().unwrap(), identity);
                    assert_eq!(
                        std::fs::read_to_string(recovery.join("retained-original")).unwrap(),
                        "user data"
                    );
                }
                _ => panic!("unexpected persisted state: {record:?}"),
            }
            if mode == "created" {
                assert!(directory
                    .join(format!("workspace-promotion-{operation}"))
                    .is_dir());
            }
            let mut resumed = ChatSession::resume_at(owner, workspace.path(), &directory).unwrap();
            assert!(resumed.background_cleanup_pending());
            assert!(resumed.recover_after_host_failure().is_err());
            assert!(resumed.begin_submission("No prior authority").is_err());
            let mut foreign = ChatSession::create_at(workspace.path(), &directory).unwrap();
            assert!(foreign.begin_submission("No foreign authority").is_err());
            if mode != "claim" {
                assert!(release_workspace_lifetime(&marker, owner).is_err());
            }
            assert_eq!(read_workspace_lifetime(&marker).unwrap(), record);
        }
    }

    #[test]
    fn workspace_admission_survives_restart_and_never_reuses_an_unknown_claim() {
        let workspace = TempDir::with_prefix("rejentt-workspace-claim-");
        let other = TempDir::with_prefix("rejentt-other-workspace-claim-");
        let state = TempDir::with_prefix("rejentt-workspace-claim-state-");
        let directory = state.path().join("sessions");
        let first = ChatSession::create_at(workspace.path(), &directory).unwrap();
        let id = first.thread_id();
        // Simulate a crash after the workspace write-ahead record, before
        // even the individual chat marker is persisted.
        let marker = first.workspace_lifetime_path().unwrap();
        let contents = format!("REJENTT_WORKSPACE_PROCESS_PENDING_V1 {id}\n");
        persist_private_file(&marker, contents.as_bytes(), "workspace process lifetime").unwrap();
        drop(first);
        let mut different_chat = ChatSession::create_at(workspace.path(), &directory).unwrap();
        assert!(different_chat
            .begin_submission("Do not bypass unknown cleanup")
            .is_err());
        let mut original = ChatSession::resume_at(id, workspace.path(), &directory).unwrap();
        assert!(original.background_cleanup_pending());
        assert!(original.recover_after_host_failure().is_err());
        assert_eq!(read_workspace_lifetime_owner(&marker).unwrap(), Some(id));
        assert!(original.begin_submission("No old grant").is_err());
        let mut unrelated = ChatSession::create_at(other.path(), &directory).unwrap();
        assert!(unrelated
            .begin_submission("Allowed different workspace")
            .is_ok());
    }

    #[test]
    fn atomic_workspace_claim_blocks_other_live_chat_until_verified_save() {
        let workspace = TempDir::with_prefix("rejentt-live-workspace-claim-");
        let state = TempDir::with_prefix("rejentt-live-workspace-claim-state-");
        let directory = state.path().join("sessions");
        let mut first = ChatSession::create_at(workspace.path(), &directory).unwrap();
        let mut second = ChatSession::create_at(workspace.path(), &directory).unwrap();
        let (task, turn) = first.begin_submission("First task").unwrap();
        assert!(second.begin_submission("Concurrent task").is_err());
        finish(&mut first, task, turn);
        first.save().unwrap();
        assert_eq!(
            read_workspace_lifetime_owner(&first.workspace_lifetime_path().unwrap()).unwrap(),
            None
        );
        assert!(second.begin_submission("After verified completion").is_ok());
    }

    #[test]
    fn private_lifetime_state_inside_workspace_is_refused_before_admission() {
        let workspace = TempDir::with_prefix("rejentt-overlap-workspace-");
        let outside = TempDir::with_prefix("rejentt-overlap-outside-");
        let inside = workspace.path().join("config/sessions");
        assert!(ChatSession::create_at(workspace.path(), &inside).is_err());
        assert!(!inside.exists());
        let root = crate::tools::capture_workspace_root_at(workspace.path()).unwrap();
        assert!(verify_private_state_outside_workspace(&root, &inside).is_err());
        assert!(
            verify_private_state_outside_workspace(&root, &outside.path().join("sessions")).is_ok()
        );
        #[cfg(unix)]
        {
            let alias = outside.path().join("alias");
            std::os::unix::fs::symlink(workspace.path(), &alias).unwrap();
            assert!(
                verify_private_state_outside_workspace(&root, &alias.join("config/sessions"))
                    .is_err()
            );
            let inside_link = workspace.path().join("outside-link");
            std::os::unix::fs::symlink(outside.path(), &inside_link).unwrap();
            assert!(
                verify_private_state_outside_workspace(&root, &inside_link.join("sessions"))
                    .is_err()
            );
        }
    }

    #[test]
    fn previous_custom_root_workspace_claim_is_not_silently_lost_on_migration() {
        let workspace = TempDir::with_prefix("rejentt-custom-claim-workspace-");
        let custom = TempDir::with_prefix("rejentt-custom-claim-state-");
        let owner_home = TempDir::with_prefix("rejentt-stable-claim-state-");
        let custom_directory = custom.path().join("sessions");
        let stable_directory = owner_home.path().join("sessions");
        let previous = ChatSession::create_at(workspace.path(), &custom_directory).unwrap();
        let old_id = previous.thread_id();
        let old_marker = previous.workspace_lifetime_path().unwrap();
        // Old implementation crashed after its workspace claim but before
        // the per-thread marker. Moving the state root cannot clear it.
        persist_private_file(
            &old_marker,
            format!("REJENTT_WORKSPACE_PROCESS_PENDING_V1 {old_id}\n").as_bytes(),
            "workspace process lifetime",
        )
        .unwrap();
        drop(previous);
        let session = TaskSession::new_in_workspace(workspace.path()).unwrap();
        let mut fresh =
            ChatSession::create_with_workspace_state(session, &custom_directory, &stable_directory)
                .unwrap();
        assert!(fresh
            .begin_submission("Refuse prior custom-root process claim")
            .is_err());
        let original = ChatSession::resume_with_workspace_state(
            old_id,
            workspace.path(),
            &custom_directory,
            &stable_directory,
        )
        .unwrap();
        assert!(original.background_cleanup_pending());
        assert_eq!(
            read_workspace_lifetime_owner(&old_marker).unwrap(),
            Some(old_id)
        );
    }

    #[test]
    fn legacy_pending_workspace_rename_does_not_erase_native_identity() {
        let root = TempDir::with_prefix("rejentt-renamed-workspace-");
        let before = root.path().join("before");
        let after = root.path().join("after");
        let unrelated = root.path().join("unrelated");
        std::fs::create_dir(&before).unwrap();
        std::fs::create_dir(&unrelated).unwrap();
        let state = TempDir::with_prefix("rejentt-renamed-workspace-state-");
        let directory = state.path().join("sessions");
        let old = ChatSession::create_at(&before, &directory).unwrap();
        persist_private_file(
            &old.process_lifetime_path(),
            PROCESS_LIFETIME_PENDING,
            "chat process lifetime",
        )
        .unwrap();
        drop(old);
        std::fs::rename(&before, &after).unwrap();
        let mut renamed = ChatSession::create_at(&after, &directory).unwrap();
        assert!(renamed
            .begin_submission("Do not bypass renamed workspace")
            .is_err());
        let mut other = ChatSession::create_at(&unrelated, &directory).unwrap();
        assert!(other
            .begin_submission("Other actual identity is allowed")
            .is_ok());
    }

    #[test]
    fn legacy_thread_pending_marker_blocks_only_matching_workspace() {
        let workspace = TempDir::with_prefix("rejentt-legacy-workspace-claim-");
        let other = TempDir::with_prefix("rejentt-legacy-other-workspace-");
        let state = TempDir::with_prefix("rejentt-legacy-workspace-state-");
        let directory = state.path().join("sessions");
        let old = ChatSession::create_at(workspace.path(), &directory).unwrap();
        persist_private_file(
            &old.process_lifetime_path(),
            PROCESS_LIFETIME_PENDING,
            "chat process lifetime",
        )
        .unwrap();
        drop(old);
        let mut blocked = ChatSession::create_at(workspace.path(), &directory).unwrap();
        assert!(blocked.begin_submission("Same workspace denied").is_err());
        let mut allowed = ChatSession::create_at(other.path(), &directory).unwrap();
        assert!(allowed.begin_submission("Other workspace allowed").is_ok());
    }

    #[test]
    fn crash_before_checkpoint_after_lifetime_marker_blocks_fresh_admission() {
        let workspace = TempDir::with_prefix("rejentt-chat-workspace-");
        let state = TempDir::with_prefix("rejentt-chat-state-");
        let directory = state.path().join("sessions");
        let chat = ChatSession::create_at(workspace.path(), &directory).unwrap();
        let id = chat.thread_id();
        chat.mark_process_lifetime_pending().unwrap();
        assert!(process_lifetime_pending(&chat.process_lifetime_path()).unwrap());
        // Simulate restart after the write-ahead record, before a new private
        // history checkpoint. No process handles or permissions are restored.
        drop(chat);
        let mut recovered = ChatSession::resume_at(id, workspace.path(), &directory).unwrap();
        assert_eq!(recovered.session().list_tasks().len(), 1);
        assert!(recovered.session().retained_process_cleanup_pending());
        let error = recovered.begin_submission("must not start").unwrap_err();
        assert!(error
            .get_ref()
            .is_some_and(|cause| cause.is::<ChatProcessCleanupPending>()));
        recovered.save().unwrap();
        assert!(process_lifetime_pending(&recovered.process_lifetime_path()).unwrap());
        drop(recovered);
        let mut again = ChatSession::resume_at(id, workspace.path(), &directory).unwrap();
        assert!(again.begin_submission("still blocked").is_err());
    }

    #[test]
    fn clean_checkpoint_clears_only_previously_marked_lifetime() {
        let workspace = TempDir::with_prefix("rejentt-chat-workspace-");
        let state = TempDir::with_prefix("rejentt-chat-state-");
        let directory = state.path().join("sessions");
        let chat = ChatSession::create_at(workspace.path(), &directory).unwrap();
        let id = chat.thread_id();
        chat.mark_process_lifetime_pending().unwrap();
        chat.save().unwrap(); // no task admitted or process launched
        assert!(!process_lifetime_pending(&chat.process_lifetime_path()).unwrap());
        drop(chat);
        let mut recovered = ChatSession::resume_at(id, workspace.path(), &directory).unwrap();
        assert!(!recovered.session().retained_process_cleanup_pending());
        assert!(recovered.begin_submission("clean admission").is_ok());
    }

    #[test]
    fn retained_chat_rejects_known_incompatible_model_before_admission() {
        let workspace = TempDir::with_prefix("rejentt-chat-workspace-");
        let state = TempDir::with_prefix("rejentt-chat-state-");
        let mut chat =
            ChatSession::create_at(workspace.path(), &state.path().join("sessions")).unwrap();
        let route = crate::frontend::session_model::SessionModelRoute {
            provider: "gemini".into(),
            model: "gemini-3.1-flash-tts-preview".into(),
            connection_binding: None,
        };
        let cancellation = crate::cli::LocalReadCancellation::default();
        let result = crate::cli::run_chat_session_message_events(
            &mut chat,
            &route,
            "read a fixture",
            &cancellation,
            &mut |_| panic!("an incompatible model must not admit a retained turn"),
        );
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::InvalidInput);
        assert!(!cancellation.task_was_bound());
        assert_eq!(chat.session().list_tasks()[0].state(), TaskState::Pending);
    }

    #[test]
    fn cancellation_in_initial_boundary_records_cancelled_turn_and_terminal_event() {
        use crate::streaming::{StreamEvent, TaskInvocationOutcome};
        let workspace = TempDir::with_prefix("rejentt-chat-workspace-");
        let state = TempDir::with_prefix("rejentt-chat-state-");
        let mut chat =
            ChatSession::create_at(workspace.path(), &state.path().join("sessions")).unwrap();
        let route = crate::frontend::session_model::SessionModelRoute {
            provider: "ollama".into(),
            model: "fixture-model".into(),
            connection_binding: None,
        };
        let cancellation = crate::cli::LocalReadCancellation::default();
        let mut cancelled_events = 0;
        let result = crate::cli::run_chat_session_message_events(
            &mut chat,
            &route,
            "read a fixture",
            &cancellation,
            &mut |frame| {
                match frame.event {
                    StreamEvent::TurnStarted { .. } => cancellation.request(),
                    StreamEvent::TaskOutcome {
                        outcome: TaskInvocationOutcome::Cancelled,
                        ..
                    } => cancelled_events += 1,
                    _ => {}
                }
                Ok(())
            },
        );
        assert!(result.is_ok(), "{:?}", result.err());
        assert_eq!(cancelled_events, 1);
        let task = &chat.session().list_tasks()[0];
        assert_eq!(task.state(), TaskState::Cancelled);
    }

    #[test]
    fn retained_chat_refuses_a_different_connection_even_with_the_same_model() {
        use crate::brain::ModelProvider;
        use crate::cli::model_selection::prepare_model_source;
        use std::net::SocketAddr;

        let workspace = TempDir::with_prefix("rejentt-chat-workspace-");
        let state = TempDir::with_prefix("rejentt-chat-state-");
        let directory = state.path().join("sessions");
        let mut chat = ChatSession::create_at(workspace.path(), &directory).unwrap();
        let source = |port, model: &str| {
            prepare_model_source(
                Some(model.into()),
                Some(ModelProvider::Ollama),
                1,
                SocketAddr::from(([127, 0, 0, 1], port)),
            )
            .unwrap()
            .unwrap()
        };
        chat.verify_connection(&source(11434, "first-model"))
            .unwrap();
        let (task, turn) = chat.begin_submission("Original history").unwrap();
        finish(&mut chat, task, turn);
        chat.save().unwrap();
        let thread_id = chat.thread_id();
        drop(chat);
        let mut chat = ChatSession::resume_at(thread_id, workspace.path(), &directory).unwrap();
        assert_eq!(
            chat.verify_connection(&source(11435, "first-model"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
        chat.verify_connection(&source(11434, "another-model"))
            .unwrap();
        let route = crate::frontend::session_model::SessionModelRoute {
            provider: "ollama".into(),
            model: "fixture-model".into(),
            connection_binding: None,
        };
        std::fs::remove_file(chat.path.with_extension("connection")).unwrap();
        let error = crate::cli::run_chat_session_message_events(
            &mut chat,
            &route,
            "do not transfer this",
            &crate::cli::LocalReadCancellation::default(),
            &mut |_| panic!("unbound retained history must fail before admission"),
        )
        .err()
        .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(chat.session().list_tasks().len(), 1);
        assert_eq!(
            chat.session().list_tasks()[0].description(),
            "Original history"
        );
    }

    #[test]
    fn rejected_follow_up_preserves_live_history_even_above_checkpoint_limit() {
        let workspace = TempDir::with_prefix("rejentt-chat-workspace-");
        let state = TempDir::with_prefix("rejentt-chat-state-");
        let directory = state.path().join("sessions");
        let mut chat = ChatSession::create_at(workspace.path(), &directory).unwrap();
        let (task_id, turn_id) = chat.begin_submission("First").unwrap();
        chat.session_mut()
            .complete_turn(
                task_id,
                turn_id,
                TurnOutcome::Success {
                    result: "x".repeat(MAX_TASK_SESSION_CHECKPOINT_BYTES),
                },
            )
            .unwrap();
        chat.session_mut()
            .get_task_mut(task_id)
            .unwrap()
            .transition(TaskState::Succeeded)
            .unwrap();
        assert!(chat.session().export_checkpoint().is_err());
        chat.save().unwrap();
        let thread_id = chat.thread_id();
        assert!(
            std::fs::metadata(&chat.path).unwrap().len() > MAX_TASK_SESSION_CHECKPOINT_BYTES as u64
        );
        drop(chat);
        let mut chat = ChatSession::resume_at(thread_id, workspace.path(), &directory).unwrap();
        let epoch = chat.session().history_epoch();
        let (rejected, _) = chat.begin_submission("Refused follow-up").unwrap();
        chat.restore_unadmitted(1, false).unwrap();
        assert_eq!(chat.session().history_epoch(), epoch);
        assert!(chat.session().get_task(rejected).is_none());
        assert_eq!(chat.session().list_tasks()[0].id(), task_id);
        assert!(matches!(
            chat.session()
                .get_task(task_id)
                .unwrap()
                .get_turn(turn_id)
                .unwrap()
                .outcome(),
            Some(TurnOutcome::Success { result }) if result.len() == MAX_TASK_SESSION_CHECKPOINT_BYTES
        ));
        assert!(chat.begin_submission("Continue").is_ok());
    }

    #[test]
    fn manual_title_fences_generated_results_and_survives_resume() {
        let workspace = TempDir::with_prefix("rejentt-chat-workspace-");
        let state = TempDir::with_prefix("rejentt-chat-state-");
        let directory = state.path().join("sessions");
        let mut chat = ChatSession::create_at(workspace.path(), &directory).unwrap();
        let id = chat.thread_id();
        let (task, turn) = chat.begin_submission("Original topic").unwrap();
        finish(&mut chat, task, turn);
        chat.save().unwrap();
        chat.rename("My chosen title").unwrap();
        assert!(!chat
            .apply_generated_title(crate::cli::GeneratedThreadTitle {
                thread_id: id,
                first_task_id: task,
                title: "Late automatic title".into(),
            })
            .unwrap());
        assert!(chat.rename("bad\nname").is_err());
        drop(chat);
        let chat = ChatSession::resume_at(id, workspace.path(), &directory).unwrap();
        assert_eq!(chat.title(), "My chosen title");
    }

    #[test]
    fn legacy_chat_migrates_and_truncated_records_are_rejected() {
        let workspace = TempDir::with_prefix("rejentt-chat-workspace-");
        let state = TempDir::with_prefix("rejentt-chat-state-");
        let directory = state.path().join("sessions");
        let mut chat = ChatSession::create_at(workspace.path(), &directory).unwrap();
        let id = chat.thread_id();
        let (task, turn) = chat.begin_submission("First").unwrap();
        finish(&mut chat, task, turn);
        // Emulate a genuinely clean legacy snapshot from before the
        // write-ahead marker existed, not a crashed new-format admission.
        chat.save().unwrap();
        std::fs::remove_file(chat.process_lifetime_path()).unwrap();
        let legacy = chat.session().export_checkpoint().unwrap();
        persist_private_file(&chat.path, &legacy, "chat session").unwrap();
        let path = chat.path.clone();
        drop(chat);

        let mut chat = ChatSession::resume_at(id, workspace.path(), &directory).unwrap();
        assert_eq!(chat.session().list_tasks()[0].id(), task);
        let (next, next_turn) = chat.begin_submission("Second").unwrap();
        finish(&mut chat, next, next_turn);
        chat.save().unwrap();
        drop(chat);

        let bytes = std::fs::read(&path).unwrap();
        let last_record = bytes[..bytes.len() - 1]
            .iter()
            .rposition(|byte| *byte == b'\n')
            .unwrap();
        persist_private_file(&path, &bytes[..=last_record], "chat session").unwrap();
        assert!(ChatSession::resume_at(id, workspace.path(), &directory).is_err());

        persist_private_file(&path, &bytes, "chat session").unwrap();
        let chat = ChatSession::resume_at(id, workspace.path(), &directory).unwrap();
        assert_eq!(chat.session().list_tasks().len(), 2);
        assert_eq!(chat.session().list_tasks()[1].id(), next);
    }

    #[test]
    fn a_different_workspace_cannot_resume_a_saved_chat() {
        let workspace = TempDir::with_prefix("rejentt-chat-workspace-");
        let other = TempDir::with_prefix("rejentt-chat-other-");
        let state = TempDir::with_prefix("rejentt-chat-state-");
        let directory = state.path().join("sessions");
        let chat = ChatSession::create_at(workspace.path(), &directory).unwrap();
        let id = chat.thread_id();
        drop(chat);
        assert!(ChatSession::resume_at(id, other.path(), &directory).is_err());
    }
}

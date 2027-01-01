use super::*;
use crate::tools::{encode_workspace_path, FileIdentity, WorkspaceRoot};
use serde::de::{IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::{self, BufRead, Read};
use std::sync::Arc;

mod validation;

use validation::validate_task_checkpoint;

/// Maximum encoded size accepted for a TaskSession checkpoint.
pub const MAX_TASK_SESSION_CHECKPOINT_BYTES: usize = 1024 * 1024;

// A private chat file consists of individually bounded records, not one
// bounded transport checkpoint. The legacy checkpoint API stays unchanged.
const CHAT_CHECKPOINT_MAGIC: &[u8] = b"REJENTT_CHAT_V1\n";
const MAX_CHAT_RECORD_BYTES: usize = 16 * 1024 * 1024;

const TASK_SESSION_CHECKPOINT_VERSION: u32 = 4;
const MIN_SUPPORTED_TASK_SESSION_CHECKPOINT_VERSION: u32 = 1;
const CHAT_CHECKPOINT_VERSION: u32 = 4;
const MIN_SUPPORTED_CHAT_CHECKPOINT_VERSION: u32 = 3;

/// A checkpoint could not be exported or did not describe a valid restorable session.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TaskSessionCheckpointError {
    /// A legacy transport checkpoint cannot safely represent uncertain live
    /// retained process lifetime. Use the private chat history format.
    ProcessCleanupPending,
    /// Checkpoints are only safe when no task-owned turn is currently running.
    RunningTurn { task_id: Uuid, turn_id: Uuid },
    /// A workspace root could not be resolved or duplicated.
    WorkspaceUnavailable { task_id: Option<Uuid> },
    /// A task workspace does not match the checkpoint's workspace binding.
    WorkspaceMismatch { task_id: Uuid },
    /// The checkpoint exceeds [`MAX_TASK_SESSION_CHECKPOINT_BYTES`].
    TooLarge,
    /// The checkpoint uses an unsupported wire format version.
    UnsupportedVersion { version: u32 },
    /// The checkpoint is malformed, has duplicate identifiers, or has inconsistent history.
    InvalidCheckpoint,
}

impl fmt::Display for TaskSessionCheckpointError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProcessCleanupPending => formatter.write_str("cannot export a transferable checkpoint while retained process cleanup is unresolved"),
            Self::RunningTurn { task_id, turn_id } => write!(
                formatter,
                "cannot checkpoint task '{task_id}' while turn '{turn_id}' is running"
            ),
            Self::WorkspaceUnavailable {
                task_id: Some(task_id),
            } => write!(
                formatter,
                "cannot checkpoint task '{task_id}' because its workspace is unavailable"
            ),
            Self::WorkspaceUnavailable { task_id: None } => {
                formatter.write_str("cannot resolve the current workspace for checkpoint restore")
            }
            Self::WorkspaceMismatch { task_id } => write!(
                formatter,
                "workspace binding for task '{task_id}' does not match the checkpoint"
            ),
            Self::TooLarge => write!(
                formatter,
                "TaskSession checkpoint exceeds {MAX_TASK_SESSION_CHECKPOINT_BYTES} bytes"
            ),
            Self::UnsupportedVersion { version } => {
                write!(
                    formatter,
                    "unsupported TaskSession checkpoint version {version}"
                )
            }
            Self::InvalidCheckpoint => formatter.write_str("invalid TaskSession checkpoint"),
        }
    }
}

impl std::error::Error for TaskSessionCheckpointError {}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckpointSession {
    version: u32,
    session_id: String,
    tasks: Vec<CheckpointTask>,
}

struct CheckpointVersion(u32);

impl<'de> Deserialize<'de> for CheckpointVersion {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct CheckpointVersionVisitor;

        impl<'de> Visitor<'de> for CheckpointVersionVisitor {
            type Value = CheckpointVersion;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a checkpoint object with one version field")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut version = None;
                while let Some(key) = map.next_key::<String>()? {
                    if key == "version" {
                        if version.is_some() {
                            return Err(serde::de::Error::duplicate_field("version"));
                        }
                        version = Some(map.next_value::<u32>()?);
                    } else {
                        let _: IgnoredAny = map.next_value()?;
                    }
                }
                version
                    .map(CheckpointVersion)
                    .ok_or_else(|| serde::de::Error::missing_field("version"))
            }
        }

        deserializer.deserialize_map(CheckpointVersionVisitor)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChatCheckpointHeader {
    version: u32,
    session_id: String,
    task_count: usize,
    // Marker only. Old clean private snapshots omit this field; a marked
    // snapshot never restores native handles or permission capabilities.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    unresolved_process_lifetime: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckpointTask {
    id: String,
    description: String,
    workspace_path: Vec<u8>,
    workspace_device: u64,
    workspace_inode: u64,
    state: CheckpointTaskState,
    events: Vec<CheckpointTaskEvent>,
    history: Vec<CheckpointTaskHistoryEvent>,
    activity_history: Vec<CheckpointTaskActivityEvent>,
    turns: Vec<CheckpointTurn>,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CheckpointTaskState {
    Pending,
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

impl From<TaskState> for CheckpointTaskState {
    fn from(state: TaskState) -> Self {
        match state {
            TaskState::Pending => Self::Pending,
            TaskState::Running => Self::Running,
            TaskState::Succeeded => Self::Succeeded,
            TaskState::Failed => Self::Failed,
            TaskState::Cancelled => Self::Cancelled,
        }
    }
}

impl From<CheckpointTaskState> for TaskState {
    fn from(state: CheckpointTaskState) -> Self {
        match state {
            CheckpointTaskState::Pending => Self::Pending,
            CheckpointTaskState::Running => Self::Running,
            CheckpointTaskState::Succeeded => Self::Succeeded,
            CheckpointTaskState::Failed => Self::Failed,
            CheckpointTaskState::Cancelled => Self::Cancelled,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckpointTaskEvent {
    task_id: String,
    sequence: u64,
    previous_state: CheckpointTaskState,
    new_state: CheckpointTaskState,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckpointTaskHistoryEvent {
    task_id: String,
    sequence: u64,
    transition: CheckpointTaskHistoryTransition,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum CheckpointTaskHistoryTransition {
    Task {
        previous_state: CheckpointTaskState,
        new_state: CheckpointTaskState,
    },
    TurnCreated {
        turn_id: String,
        initial_state: CheckpointTurnState,
    },
    Turn {
        turn_id: String,
        previous_state: CheckpointTurnState,
        new_state: CheckpointTurnState,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckpointTaskActivityEvent {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    invocation_id: Option<String>,
    task_id: String,
    turn_id: String,
    sequence: u64,
    summary: CheckpointActivitySummary,
    #[serde(default)]
    tool_call_id: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckpointTurn {
    id: String,
    task_id: String,
    state: CheckpointTurnState,
    outcome: Option<CheckpointTurnOutcome>,
    events: Vec<CheckpointTurnEvent>,
    activity_history: Vec<CheckpointActivitySummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    decision_usage: Option<crate::core::usage::DecisionUsage>,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CheckpointTurnState {
    Pending,
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

impl From<TurnState> for CheckpointTurnState {
    fn from(state: TurnState) -> Self {
        match state {
            TurnState::Pending => Self::Pending,
            TurnState::Running => Self::Running,
            TurnState::Succeeded => Self::Succeeded,
            TurnState::Failed => Self::Failed,
            TurnState::Cancelled => Self::Cancelled,
        }
    }
}

impl From<CheckpointTurnState> for TurnState {
    fn from(state: CheckpointTurnState) -> Self {
        match state {
            CheckpointTurnState::Pending => Self::Pending,
            CheckpointTurnState::Running => Self::Running,
            CheckpointTurnState::Succeeded => Self::Succeeded,
            CheckpointTurnState::Failed => Self::Failed,
            CheckpointTurnState::Cancelled => Self::Cancelled,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckpointTurnEvent {
    task_id: String,
    turn_id: String,
    sequence: u64,
    previous_state: CheckpointTurnState,
    new_state: CheckpointTurnState,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum CheckpointTurnOutcome {
    Success { result: String },
    Failure { detail: String },
}

impl From<&TurnOutcome> for CheckpointTurnOutcome {
    fn from(outcome: &TurnOutcome) -> Self {
        match outcome {
            TurnOutcome::Success { result } => Self::Success {
                result: result.clone(),
            },
            TurnOutcome::Failure { detail } => Self::Failure {
                detail: detail.clone(),
            },
        }
    }
}

impl From<CheckpointTurnOutcome> for TurnOutcome {
    fn from(outcome: CheckpointTurnOutcome) -> Self {
        match outcome {
            CheckpointTurnOutcome::Success { result } => Self::Success { result },
            CheckpointTurnOutcome::Failure { detail } => Self::Failure { detail },
        }
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CheckpointActivityAction {
    GitStatus,
    OfflineCargoTest,
    OfflineReadOnlyExec,
    OfflineBoundedWorkspaceExec,
    #[serde(alias = "full_access_host_process")]
    ExecCommand,
    ReadFile,
    ReadRange,
    ListDirectory,
    CreateDirectory,
    CreateFile,
    ReplaceText,
    SearchText,
    SearchTreeText,
    Unsupported,
}

impl From<TurnActivityAction> for CheckpointActivityAction {
    fn from(action: TurnActivityAction) -> Self {
        match action {
            TurnActivityAction::GitStatus => Self::GitStatus,
            TurnActivityAction::OfflineCargoTest => Self::OfflineCargoTest,
            TurnActivityAction::OfflineReadOnlyExec => Self::OfflineReadOnlyExec,
            TurnActivityAction::OfflineBoundedWorkspaceExec => Self::OfflineBoundedWorkspaceExec,
            TurnActivityAction::ExecCommand => Self::ExecCommand,
            TurnActivityAction::ReadFile => Self::ReadFile,
            TurnActivityAction::ReadRange => Self::ReadRange,
            TurnActivityAction::ListDirectory => Self::ListDirectory,
            TurnActivityAction::CreateDirectory => Self::CreateDirectory,
            TurnActivityAction::CreateFile => Self::CreateFile,
            TurnActivityAction::ReplaceText => Self::ReplaceText,
            TurnActivityAction::SearchText => Self::SearchText,
            TurnActivityAction::SearchTreeText => Self::SearchTreeText,
            TurnActivityAction::Unsupported => Self::Unsupported,
        }
    }
}

impl From<CheckpointActivityAction> for TurnActivityAction {
    fn from(action: CheckpointActivityAction) -> Self {
        match action {
            CheckpointActivityAction::GitStatus => Self::GitStatus,
            CheckpointActivityAction::OfflineCargoTest => Self::OfflineCargoTest,
            CheckpointActivityAction::OfflineReadOnlyExec => Self::OfflineReadOnlyExec,
            CheckpointActivityAction::OfflineBoundedWorkspaceExec => {
                Self::OfflineBoundedWorkspaceExec
            }
            CheckpointActivityAction::ExecCommand => Self::ExecCommand,
            CheckpointActivityAction::ReadFile => Self::ReadFile,
            CheckpointActivityAction::ReadRange => Self::ReadRange,
            CheckpointActivityAction::ListDirectory => Self::ListDirectory,
            CheckpointActivityAction::CreateDirectory => Self::CreateDirectory,
            CheckpointActivityAction::CreateFile => Self::CreateFile,
            CheckpointActivityAction::ReplaceText => Self::ReplaceText,
            CheckpointActivityAction::SearchText => Self::SearchText,
            CheckpointActivityAction::SearchTreeText => Self::SearchTreeText,
            CheckpointActivityAction::Unsupported => Self::Unsupported,
        }
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum CheckpointActivitySummary {
    ProcessFinished {
        succeeded: bool,
        output_bytes: usize,
    },
    OfflineCargoTestFinished {
        filter_hash: Option<[u8; 32]>,
        passed: bool,
        retry_any_filter: bool,
    },
    OfflineReadOnlyExecFinished {
        succeeded: bool,
        output_bytes: usize,
    },
    FileRead {
        bytes_read: usize,
    },
    FileRangeRead {
        start_line: usize,
        end_line: usize,
        bytes_returned: usize,
    },
    DirectoryCreated,
    FileCreated {
        bytes_written: usize,
    },
    TextReplaced {
        bytes_written: usize,
    },
    DirectoryListed {
        entry_count: usize,
    },
    TextSearched {
        location_count: usize,
    },
    TreeTextSearched {
        location_count: usize,
    },
    Completed,
    ExtensionCompleted,
    AgentQuestion,
    Continued,
    BudgetExhausted {
        actions: usize,
    },
    Cancelled,
    ActionFailed {
        action: CheckpointActivityAction,
    },
}

impl From<TurnActivitySummary> for CheckpointActivitySummary {
    fn from(summary: TurnActivitySummary) -> Self {
        match summary {
            TurnActivitySummary::ProcessFinished {
                succeeded,
                output_bytes,
            } => Self::ProcessFinished {
                succeeded,
                output_bytes,
            },
            TurnActivitySummary::OfflineCargoTestFinished {
                filter_hash,
                passed,
                retry_any_filter,
            } => Self::OfflineCargoTestFinished {
                filter_hash,
                passed,
                retry_any_filter,
            },
            TurnActivitySummary::OfflineReadOnlyExecFinished {
                succeeded,
                output_bytes,
            } => Self::OfflineReadOnlyExecFinished {
                succeeded,
                output_bytes,
            },
            TurnActivitySummary::FileRead { bytes_read } => Self::FileRead { bytes_read },
            TurnActivitySummary::FileRangeRead {
                start_line,
                end_line,
                bytes_returned,
            } => Self::FileRangeRead {
                start_line,
                end_line,
                bytes_returned,
            },
            TurnActivitySummary::DirectoryCreated => Self::DirectoryCreated,
            TurnActivitySummary::FileCreated { bytes_written } => {
                Self::FileCreated { bytes_written }
            }
            TurnActivitySummary::TextReplaced { bytes_written } => {
                Self::TextReplaced { bytes_written }
            }
            TurnActivitySummary::DirectoryListed { entry_count } => {
                Self::DirectoryListed { entry_count }
            }
            TurnActivitySummary::TextSearched { location_count } => {
                Self::TextSearched { location_count }
            }
            TurnActivitySummary::TreeTextSearched { location_count } => {
                Self::TreeTextSearched { location_count }
            }
            TurnActivitySummary::Completed => Self::Completed,
            TurnActivitySummary::ExtensionCompleted => Self::ExtensionCompleted,
            TurnActivitySummary::AgentQuestion => Self::AgentQuestion,
            TurnActivitySummary::Continued => Self::Continued,
            TurnActivitySummary::BudgetExhausted { actions } => Self::BudgetExhausted { actions },
            TurnActivitySummary::Cancelled => Self::Cancelled,
            TurnActivitySummary::ActionFailed { action } => Self::ActionFailed {
                action: action.into(),
            },
        }
    }
}

impl From<CheckpointActivitySummary> for TurnActivitySummary {
    fn from(summary: CheckpointActivitySummary) -> Self {
        match summary {
            CheckpointActivitySummary::ProcessFinished {
                succeeded,
                output_bytes,
            } => Self::ProcessFinished {
                succeeded,
                output_bytes,
            },
            CheckpointActivitySummary::OfflineCargoTestFinished {
                filter_hash,
                passed,
                retry_any_filter,
            } => Self::OfflineCargoTestFinished {
                filter_hash,
                passed,
                retry_any_filter,
            },
            CheckpointActivitySummary::OfflineReadOnlyExecFinished {
                succeeded,
                output_bytes,
            } => Self::OfflineReadOnlyExecFinished {
                succeeded,
                output_bytes,
            },
            CheckpointActivitySummary::FileRead { bytes_read } => Self::FileRead { bytes_read },
            CheckpointActivitySummary::FileRangeRead {
                start_line,
                end_line,
                bytes_returned,
            } => Self::FileRangeRead {
                start_line,
                end_line,
                bytes_returned,
            },
            CheckpointActivitySummary::DirectoryCreated => Self::DirectoryCreated,
            CheckpointActivitySummary::FileCreated { bytes_written } => {
                Self::FileCreated { bytes_written }
            }
            CheckpointActivitySummary::TextReplaced { bytes_written } => {
                Self::TextReplaced { bytes_written }
            }
            CheckpointActivitySummary::DirectoryListed { entry_count } => {
                Self::DirectoryListed { entry_count }
            }
            CheckpointActivitySummary::TextSearched { location_count } => {
                Self::TextSearched { location_count }
            }
            CheckpointActivitySummary::TreeTextSearched { location_count } => {
                Self::TreeTextSearched { location_count }
            }
            CheckpointActivitySummary::Completed => Self::Completed,
            CheckpointActivitySummary::ExtensionCompleted => Self::ExtensionCompleted,
            CheckpointActivitySummary::AgentQuestion => Self::AgentQuestion,
            CheckpointActivitySummary::Continued => Self::Continued,
            CheckpointActivitySummary::BudgetExhausted { actions } => {
                Self::BudgetExhausted { actions }
            }
            CheckpointActivitySummary::Cancelled => Self::Cancelled,
            CheckpointActivitySummary::ActionFailed { action } => Self::ActionFailed {
                action: action.into(),
            },
        }
    }
}

struct CheckpointOutput {
    bytes: Vec<u8>,
    exceeded_limit: bool,
    limit: usize,
}

impl CheckpointOutput {
    fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::new(),
            exceeded_limit: false,
            limit,
        }
    }
}

impl io::Write for CheckpointOutput {
    fn write(&mut self, chunk: &[u8]) -> io::Result<usize> {
        let remaining = self.limit - self.bytes.len();
        if chunk.len() > remaining {
            self.exceeded_limit = true;
            return Err(io::Error::other("checkpoint exceeds output limit"));
        }
        let needed = self.bytes.len() + chunk.len();
        if needed > self.bytes.capacity() {
            let next_capacity = needed.max(self.bytes.capacity().saturating_mul(2).min(self.limit));
            self.bytes.reserve_exact(next_capacity - self.bytes.len());
        }
        self.bytes.extend_from_slice(chunk);
        Ok(chunk.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn serialize_checkpoint(
    checkpoint: &CheckpointSession,
) -> Result<Vec<u8>, TaskSessionCheckpointError> {
    let mut output = CheckpointOutput::new(MAX_TASK_SESSION_CHECKPOINT_BYTES);
    serde_json::to_writer(&mut output, checkpoint).map_err(|_| {
        if output.exceeded_limit {
            TaskSessionCheckpointError::TooLarge
        } else {
            TaskSessionCheckpointError::InvalidCheckpoint
        }
    })?;
    Ok(output.bytes)
}

impl TaskSession {
    /// Exports a versioned checkpoint at a safe boundary.
    ///
    /// The returned JSON bytes contain task and turn lifecycle data, outcomes, workspace
    /// bindings, and metadata-only activity summaries. They do not include workspace action
    /// inputs or observations. The caller decides whether and where to store the bytes. Export
    /// fails while any turn is running, when tasks are bound to different workspaces, or when the
    /// encoded checkpoint exceeds 1 MiB. Restore the bytes from the same current directory, or
    /// use [`Self::restore_checkpoint_in_workspace`] to supply the captured workspace explicitly.
    pub fn export_checkpoint(&self) -> Result<Vec<u8>, TaskSessionCheckpointError> {
        if self.unresolved_retained_process_lifetime() {
            return Err(TaskSessionCheckpointError::ProcessCleanupPending);
        }
        if checkpoint_text_size(self).is_none_or(|size| size > MAX_TASK_SESSION_CHECKPOINT_BYTES) {
            return Err(TaskSessionCheckpointError::TooLarge);
        }
        let checkpoint = CheckpointSession {
            version: TASK_SESSION_CHECKPOINT_VERSION,
            session_id: self.id.to_string(),
            tasks: self
                .checkpoint_tasks(false)
                .collect::<Result<Vec<_>, _>>()?,
        };
        serialize_checkpoint(&checkpoint)
    }

    fn checkpoint_tasks(
        &self,
        private_usage: bool,
    ) -> impl Iterator<Item = Result<CheckpointTask, TaskSessionCheckpointError>> + '_ {
        let mut workspace_path: Option<Vec<u8>> = None;
        let mut workspace_identity: Option<FileIdentity> = None;
        self.tasks.iter().map(move |task| {
            let workspace_root = task.workspace_root.as_ref().map_err(|_| {
                TaskSessionCheckpointError::WorkspaceUnavailable {
                    task_id: Some(task.id),
                }
            })?;
            let task_workspace_identity = workspace_root.identity().map_err(|_| {
                TaskSessionCheckpointError::WorkspaceUnavailable {
                    task_id: Some(task.id),
                }
            })?;
            let task_workspace_path = encode_workspace_path(workspace_root.path().as_os_str());
            if workspace_path
                .as_deref()
                .is_some_and(|path| path != task_workspace_path.as_slice())
                || workspace_identity.is_some_and(|identity| identity != task_workspace_identity)
            {
                return Err(TaskSessionCheckpointError::WorkspaceMismatch { task_id: task.id });
            }
            workspace_path.get_or_insert(task_workspace_path);
            workspace_identity.get_or_insert(task_workspace_identity);
            checkpoint_task(task, task_workspace_identity, private_usage)
        })
    }

    /// Stream a private chat snapshot with independently bounded task records.
    /// The caller must commit the resulting file atomically.
    pub(crate) fn export_chat_checkpoint(&self, mut writer: impl io::Write) -> io::Result<()> {
        writer.write_all(CHAT_CHECKPOINT_MAGIC)?;
        let header = ChatCheckpointHeader {
            version: CHAT_CHECKPOINT_VERSION,
            session_id: self.id.to_string(),
            task_count: self.tasks.len(),
            unresolved_process_lifetime: self.unresolved_retained_process_lifetime(),
        };
        write_chat_record(&mut writer, &header)?;
        for task in self.checkpoint_tasks(true) {
            write_chat_record(&mut writer, &task.map_err(io::Error::other)?)?;
        }
        Ok(())
    }

    /// Restore a private chat snapshot or a legacy bounded JSON checkpoint.
    /// Both formats pass the same workspace and lifecycle validation.
    pub(crate) fn restore_chat_checkpoint(
        mut reader: impl BufRead,
        workspace: &WorkspaceRoot,
    ) -> io::Result<Self> {
        if reader.fill_buf()?.first() != Some(&b'R') {
            let mut bytes = Vec::new();
            reader
                .take((MAX_TASK_SESSION_CHECKPOINT_BYTES + 1) as u64)
                .read_to_end(&mut bytes)?;
            if bytes.len() > MAX_TASK_SESSION_CHECKPOINT_BYTES {
                return Err(io::Error::other(TaskSessionCheckpointError::TooLarge));
            }
            let checkpoint = decode_portable_checkpoint(&bytes).map_err(io::Error::other)?;
            return Self::restore_decoded_checkpoint_in_root(checkpoint, Some(workspace))
                .map_err(io::Error::other);
        }

        let mut magic = [0; CHAT_CHECKPOINT_MAGIC.len()];
        reader.read_exact(&mut magic)?;
        if magic.as_slice() != CHAT_CHECKPOINT_MAGIC {
            return Err(invalid_chat_record());
        }
        let header: ChatCheckpointHeader =
            read_chat_record(&mut reader)?.ok_or_else(invalid_chat_record)?;
        if !(MIN_SUPPORTED_CHAT_CHECKPOINT_VERSION..=CHAT_CHECKPOINT_VERSION)
            .contains(&header.version)
        {
            return Err(invalid_chat_record());
        }
        let mut tasks = Vec::new();
        for _ in 0..header.task_count {
            tasks.push(read_chat_record(&mut reader)?.ok_or_else(invalid_chat_record)?);
        }
        if !reader.fill_buf()?.is_empty() {
            return Err(invalid_chat_record());
        }
        let checkpoint = CheckpointSession {
            version: header.version,
            session_id: header.session_id,
            tasks,
        };
        let mut session = Self::restore_decoded_checkpoint_in_root(checkpoint, Some(workspace))
            .map_err(io::Error::other)?;
        if header.unresolved_process_lifetime {
            session.mark_recovered_process_cleanup_pending();
        }
        Ok(session)
    }

    /// Read only the validated record binding needed to distinguish a legacy
    /// pending process lifetime from an unrelated workspace. A workspace rename
    /// changes its saved path but never proves a different physical identity.
    pub(crate) fn chat_checkpoint_workspace_identity(
        mut reader: impl BufRead,
        expected_session: Uuid,
    ) -> io::Result<FileIdentity> {
        let (session_id, version, tasks) = if reader.fill_buf()?.first() == Some(&b'R') {
            let mut magic = [0; CHAT_CHECKPOINT_MAGIC.len()];
            reader.read_exact(&mut magic)?;
            if magic.as_slice() != CHAT_CHECKPOINT_MAGIC {
                return Err(invalid_chat_record());
            }
            let header: ChatCheckpointHeader =
                read_chat_record(&mut reader)?.ok_or_else(invalid_chat_record)?;
            if !(MIN_SUPPORTED_CHAT_CHECKPOINT_VERSION..=CHAT_CHECKPOINT_VERSION)
                .contains(&header.version)
            {
                return Err(invalid_chat_record());
            }
            let mut identity = None;
            for _ in 0..header.task_count {
                let task: CheckpointTask =
                    read_chat_record(&mut reader)?.ok_or_else(invalid_chat_record)?;
                let current = FileIdentity {
                    volume: task.workspace_device,
                    file: task.workspace_inode,
                };
                if identity.is_some_and(|id| id != current) {
                    return Err(invalid_chat_record());
                }
                identity = Some(current);
            }
            if !reader.fill_buf()?.is_empty()
                || Uuid::parse_str(&header.session_id).ok() != Some(expected_session)
            {
                return Err(invalid_chat_record());
            }
            return identity.ok_or_else(invalid_chat_record);
        } else {
            let mut bytes = Vec::new();
            reader
                .take((MAX_TASK_SESSION_CHECKPOINT_BYTES + 1) as u64)
                .read_to_end(&mut bytes)?;
            if bytes.len() > MAX_TASK_SESSION_CHECKPOINT_BYTES {
                return Err(invalid_chat_record());
            }
            let checkpoint =
                decode_portable_checkpoint(&bytes).map_err(|_| invalid_chat_record())?;
            (checkpoint.session_id, checkpoint.version, checkpoint.tasks)
        };
        if Uuid::parse_str(&session_id).ok() != Some(expected_session)
            || !(MIN_SUPPORTED_TASK_SESSION_CHECKPOINT_VERSION..=TASK_SESSION_CHECKPOINT_VERSION)
                .contains(&version)
        {
            return Err(invalid_chat_record());
        }
        let mut identity = None;
        for task in tasks {
            let current = FileIdentity {
                volume: task.workspace_device,
                file: task.workspace_inode,
            };
            if identity.is_some_and(|id| id != current) {
                return Err(invalid_chat_record());
            }
            identity = Some(current);
        }
        identity.ok_or_else(invalid_chat_record)
    }

    /// Restores a checkpoint only when every task remains bound to the current directory.
    ///
    /// The version, encoded size, identifiers, workspace bindings, lifecycle histories, outcomes,
    /// and metadata-only activity are validated before the session is returned. Restore only
    /// rebuilds in-memory state; it never repeats a workspace action. A running task with no
    /// running turn can be restored and continued with a newly created turn.
    pub fn restore_checkpoint(bytes: &[u8]) -> Result<Self, TaskSessionCheckpointError> {
        Self::restore_checkpoint_for_workspace(bytes, None)
    }

    /// Restores a checkpoint against an explicitly supplied workspace path.
    ///
    /// The supplied path must resolve to the checkpoint's recorded canonical path and device/inode
    /// identity. This method does not change the process current directory. It rebuilds in-memory
    /// state only and never repeats a workspace action.
    pub fn restore_checkpoint_in_workspace(
        bytes: &[u8],
        workspace_path: impl AsRef<Path>,
    ) -> Result<Self, TaskSessionCheckpointError> {
        Self::restore_checkpoint_for_workspace(bytes, Some(workspace_path.as_ref()))
    }

    fn restore_checkpoint_for_workspace(
        bytes: &[u8],
        workspace_path: Option<&Path>,
    ) -> Result<Self, TaskSessionCheckpointError> {
        if bytes.len() > MAX_TASK_SESSION_CHECKPOINT_BYTES {
            return Err(TaskSessionCheckpointError::TooLarge);
        }
        Self::restore_decoded_checkpoint(decode_portable_checkpoint(bytes)?, workspace_path)
    }

    fn restore_decoded_checkpoint(
        checkpoint: CheckpointSession,
        workspace_path: Option<&Path>,
    ) -> Result<Self, TaskSessionCheckpointError> {
        if checkpoint.version < MIN_SUPPORTED_TASK_SESSION_CHECKPOINT_VERSION
            || checkpoint.version > TASK_SESSION_CHECKPOINT_VERSION
        {
            return Err(TaskSessionCheckpointError::UnsupportedVersion {
                version: checkpoint.version,
            });
        }

        let current_workspace =
            match workspace_path {
                Some(workspace_path) => {
                    Some(capture_workspace_root_at(workspace_path).map_err(|_| {
                        TaskSessionCheckpointError::WorkspaceUnavailable { task_id: None }
                    })?)
                }
                None if checkpoint.tasks.is_empty() => None,
                None => Some(capture_workspace_root().map_err(|_| {
                    TaskSessionCheckpointError::WorkspaceUnavailable { task_id: None }
                })?),
            };
        Self::restore_decoded_checkpoint_in_root(checkpoint, current_workspace.as_ref())
    }

    fn restore_decoded_checkpoint_in_root(
        checkpoint: CheckpointSession,
        current_workspace: Option<&WorkspaceRoot>,
    ) -> Result<Self, TaskSessionCheckpointError> {
        if checkpoint.version < MIN_SUPPORTED_TASK_SESSION_CHECKPOINT_VERSION
            || checkpoint.version > TASK_SESSION_CHECKPOINT_VERSION
        {
            return Err(TaskSessionCheckpointError::UnsupportedVersion {
                version: checkpoint.version,
            });
        }

        let mut identifiers = HashSet::with_capacity(checkpoint.tasks.len() + 1);
        let session_id = claim_checkpoint_id(&checkpoint.session_id, &mut identifiers)?;
        let mut tasks = Vec::with_capacity(checkpoint.tasks.len());
        for checkpoint_task in checkpoint.tasks {
            let task_id = claim_checkpoint_id(&checkpoint_task.id, &mut identifiers)?;
            let Some(current_workspace) = current_workspace else {
                return Err(TaskSessionCheckpointError::WorkspaceUnavailable {
                    task_id: Some(task_id),
                });
            };
            if checkpoint_task.workspace_path
                != encode_workspace_path(current_workspace.path().as_os_str())
            {
                return Err(TaskSessionCheckpointError::WorkspaceMismatch { task_id });
            }
            let identity = current_workspace.identity().map_err(|_| {
                TaskSessionCheckpointError::WorkspaceUnavailable {
                    task_id: Some(task_id),
                }
            })?;
            let workspace_device = identity.volume;
            let workspace_inode = identity.file;
            if checkpoint_task.workspace_device != workspace_device
                || checkpoint_task.workspace_inode != workspace_inode
            {
                return Err(TaskSessionCheckpointError::WorkspaceMismatch { task_id });
            }
            let workspace_root = current_workspace.duplicate().map_err(|_| {
                TaskSessionCheckpointError::WorkspaceUnavailable {
                    task_id: Some(task_id),
                }
            })?;
            let workspace_revision =
                crate::core::task::WorkspaceRevisionFence::for_identity(FileIdentity {
                    volume: workspace_device,
                    file: workspace_inode,
                });
            let task = checkpoint_task.restore(
                task_id,
                workspace_root,
                workspace_revision,
                &mut identifiers,
            )?;
            validate_task_checkpoint(&task)?;
            tasks.push(task);
        }

        let restored_activity_positions = tasks
            .iter()
            .filter_map(|task| {
                task.activity_history()
                    .last()
                    .map(|event| (task.id(), event.sequence()))
            })
            .collect();
        Ok(Self {
            id: session_id,
            history_epoch: Uuid::new_v4(),
            workspace_root: current_workspace
                .map(|root| root.duplicate().map(Arc::new))
                .transpose()
                .map_err(|_| TaskSessionCheckpointError::WorkspaceUnavailable { task_id: None })?,
            tasks,
            restored_activity_positions,
            process_grants: Default::default(),
            permission_modes: Arc::new(std::sync::Mutex::default()),
            process_sessions: Default::default(),
            close_processes_on_turn_end: false,
            recovered_process_cleanup_pending: false,
            background_lifetime: None,
            background_policy: None,
            background_interaction: Default::default(),
            #[cfg(test)]
            test_process_results: Default::default(),
            #[cfg(test)]
            test_process_filters: Default::default(),
        })
    }
}

fn invalid_chat_record() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid private chat checkpoint record",
    )
}

fn write_chat_record(writer: &mut impl io::Write, value: &impl Serialize) -> io::Result<()> {
    let mut output = CheckpointOutput::new(MAX_CHAT_RECORD_BYTES);
    serde_json::to_writer(&mut output, value).map_err(|_| {
        if output.exceeded_limit {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "private chat record exceeds 16 MiB",
            )
        } else {
            invalid_chat_record()
        }
    })?;
    writer.write_all(&output.bytes)?;
    writer.write_all(b"\n")
}

fn read_chat_record<T: serde::de::DeserializeOwned>(
    reader: &mut impl BufRead,
) -> io::Result<Option<T>> {
    let mut line = Vec::new();
    let count = reader
        .take((MAX_CHAT_RECORD_BYTES + 2) as u64)
        .read_until(b'\n', &mut line)?;
    if count == 0 {
        return Ok(None);
    }
    if count > MAX_CHAT_RECORD_BYTES + 1 || line.pop() != Some(b'\n') {
        return Err(invalid_chat_record());
    }
    serde_json::from_slice(&line)
        .map(Some)
        .map_err(|_| invalid_chat_record())
}

// Numeric usage belongs to private owner chat records, not portable v4
// lifecycle checkpoints. Do not let an import assert provider-reported counts.
fn decode_portable_checkpoint(
    bytes: &[u8],
) -> Result<CheckpointSession, TaskSessionCheckpointError> {
    // Inspect only the version first, then deserialize the original bytes so
    // duplicate fields remain visible to the strict checkpoint structs.
    let version: CheckpointVersion =
        serde_json::from_slice(bytes).map_err(|_| TaskSessionCheckpointError::InvalidCheckpoint)?;
    let version = version.0;
    if !(MIN_SUPPORTED_TASK_SESSION_CHECKPOINT_VERSION..=TASK_SESSION_CHECKPOINT_VERSION)
        .contains(&version)
    {
        return Err(TaskSessionCheckpointError::UnsupportedVersion { version });
    }
    let checkpoint: CheckpointSession =
        serde_json::from_slice(bytes).map_err(|_| TaskSessionCheckpointError::InvalidCheckpoint)?;
    if checkpoint
        .tasks
        .iter()
        .flat_map(|t| &t.turns)
        .any(|turn| turn.decision_usage.is_some())
    {
        return Err(TaskSessionCheckpointError::InvalidCheckpoint);
    }
    Ok(checkpoint)
}

fn checkpoint_task(
    task: &Task,
    workspace_identity: FileIdentity,
    private_usage: bool,
) -> Result<CheckpointTask, TaskSessionCheckpointError> {
    validate_task_checkpoint(task)?;
    let workspace_root = task.workspace_root.as_ref().map_err(|_| {
        TaskSessionCheckpointError::WorkspaceUnavailable {
            task_id: Some(task.id),
        }
    })?;
    Ok(CheckpointTask {
        id: task.id.to_string(),
        description: task.description().to_owned(),
        workspace_path: encode_workspace_path(workspace_root.path().as_os_str()),
        workspace_device: workspace_identity.volume,
        workspace_inode: workspace_identity.file,
        state: task.state.into(),
        events: task
            .events
            .iter()
            .map(|event| CheckpointTaskEvent {
                task_id: event.task_id.to_string(),
                sequence: event.sequence,
                previous_state: event.previous_state.into(),
                new_state: event.new_state.into(),
            })
            .collect(),
        history: task
            .history
            .iter()
            .map(|event| CheckpointTaskHistoryEvent {
                task_id: event.task_id.to_string(),
                sequence: event.sequence,
                transition: event.transition.into(),
            })
            .collect(),
        activity_history: task
            .activity_history
            .iter()
            .map(|event| CheckpointTaskActivityEvent {
                invocation_id: event.invocation_id.map(|id| id.to_string()),
                task_id: event.task_id.to_string(),
                turn_id: event.turn_id.to_string(),
                sequence: event.sequence,
                summary: event.summary.into(),
                tool_call_id: event
                    .tool_call_id()
                    .map(|tool_call_id| tool_call_id.as_str().to_owned()),
            })
            .collect(),
        turns: task
            .turns
            .iter()
            .map(|turn| CheckpointTurn {
                id: turn.id.to_string(),
                task_id: turn.task_id.to_string(),
                state: turn.state.into(),
                outcome: turn.outcome.as_ref().map(CheckpointTurnOutcome::from),
                // Keep the schema of portable v3 checkpoints byte-compatible.
                decision_usage: if private_usage {
                    turn.decision_usage
                } else {
                    None
                },
                events: turn
                    .events
                    .iter()
                    .map(|event| CheckpointTurnEvent {
                        task_id: event.task_id.to_string(),
                        turn_id: event.turn_id.to_string(),
                        sequence: event.sequence,
                        previous_state: event.previous_state.into(),
                        new_state: event.new_state.into(),
                    })
                    .collect(),
                activity_history: turn
                    .activity_history
                    .iter()
                    .copied()
                    .map(CheckpointActivitySummary::from)
                    .collect(),
            })
            .collect(),
    })
}

impl From<TaskHistoryTransition> for CheckpointTaskHistoryTransition {
    fn from(transition: TaskHistoryTransition) -> Self {
        match transition {
            TaskHistoryTransition::Task {
                previous_state,
                new_state,
            } => Self::Task {
                previous_state: previous_state.into(),
                new_state: new_state.into(),
            },
            TaskHistoryTransition::TurnCreated {
                turn_id,
                initial_state,
            } => Self::TurnCreated {
                turn_id: turn_id.to_string(),
                initial_state: initial_state.into(),
            },
            TaskHistoryTransition::Turn {
                turn_id,
                previous_state,
                new_state,
            } => Self::Turn {
                turn_id: turn_id.to_string(),
                previous_state: previous_state.into(),
                new_state: new_state.into(),
            },
        }
    }
}

impl CheckpointTask {
    fn restore(
        self,
        task_id: Uuid,
        workspace_root: WorkspaceRoot,
        workspace_revision: Arc<crate::core::task::WorkspaceRevisionFence>,
        identifiers: &mut HashSet<Uuid>,
    ) -> Result<Task, TaskSessionCheckpointError> {
        let events = self
            .events
            .into_iter()
            .map(|event| {
                Ok(TaskEvent {
                    task_id: parse_checkpoint_id(&event.task_id)?,
                    sequence: event.sequence,
                    previous_state: event.previous_state.into(),
                    new_state: event.new_state.into(),
                })
            })
            .collect::<Result<Vec<_>, TaskSessionCheckpointError>>()?;
        let history = self
            .history
            .into_iter()
            .map(|event| {
                Ok(TaskHistoryEvent {
                    task_id: parse_checkpoint_id(&event.task_id)?,
                    sequence: event.sequence,
                    transition: restore_history_transition(event.transition)?,
                })
            })
            .collect::<Result<Vec<_>, TaskSessionCheckpointError>>()?;
        let activity_history = self
            .activity_history
            .into_iter()
            .map(|event| {
                let tool_call_id = event
                    .tool_call_id
                    .as_deref()
                    .map(crate::ToolCallId::parse)
                    .transpose()
                    .map_err(|_| TaskSessionCheckpointError::InvalidCheckpoint)?;
                Ok(TaskActivityEvent {
                    invocation_id: event
                        .invocation_id
                        .as_deref()
                        .map(parse_checkpoint_id)
                        .transpose()?,
                    task_id: parse_checkpoint_id(&event.task_id)?,
                    turn_id: parse_checkpoint_id(&event.turn_id)?,
                    sequence: event.sequence,
                    summary: event.summary.into(),
                    tool_call_id,
                })
            })
            .collect::<Result<Vec<_>, TaskSessionCheckpointError>>()?;
        let turns = self
            .turns
            .into_iter()
            .map(|turn| turn.restore(task_id, identifiers))
            .collect::<Result<Vec<_>, TaskSessionCheckpointError>>()?;

        Ok(Task {
            id: task_id,
            description: Arc::new(self.description),
            workspace_root: Ok(Arc::new(workspace_root)),
            workspace_revision,
            state: self.state.into(),
            events,
            history,
            activity_history: Arc::new(activity_history),
            turns: Arc::new(turns),
        })
    }
}

impl CheckpointTurn {
    fn restore(
        self,
        expected_task_id: Uuid,
        identifiers: &mut HashSet<Uuid>,
    ) -> Result<Turn, TaskSessionCheckpointError> {
        let id = claim_checkpoint_id(&self.id, identifiers)?;
        let task_id = parse_checkpoint_id(&self.task_id)?;
        if task_id != expected_task_id {
            return Err(TaskSessionCheckpointError::InvalidCheckpoint);
        }
        let events = self
            .events
            .into_iter()
            .map(|event| {
                Ok(TurnEvent {
                    task_id: parse_checkpoint_id(&event.task_id)?,
                    turn_id: parse_checkpoint_id(&event.turn_id)?,
                    sequence: event.sequence,
                    previous_state: event.previous_state.into(),
                    new_state: event.new_state.into(),
                })
            })
            .collect::<Result<Vec<_>, TaskSessionCheckpointError>>()?;

        Ok(Turn {
            id,
            task_id,
            state: self.state.into(),
            outcome: self.outcome.map(TurnOutcome::from),
            decision_usage: self.decision_usage,
            events,
            activity_history: self
                .activity_history
                .into_iter()
                .map(TurnActivitySummary::from)
                .collect(),
        })
    }
}

fn restore_history_transition(
    transition: CheckpointTaskHistoryTransition,
) -> Result<TaskHistoryTransition, TaskSessionCheckpointError> {
    match transition {
        CheckpointTaskHistoryTransition::Task {
            previous_state,
            new_state,
        } => Ok(TaskHistoryTransition::Task {
            previous_state: previous_state.into(),
            new_state: new_state.into(),
        }),
        CheckpointTaskHistoryTransition::TurnCreated {
            turn_id,
            initial_state,
        } => Ok(TaskHistoryTransition::TurnCreated {
            turn_id: parse_checkpoint_id(&turn_id)?,
            initial_state: initial_state.into(),
        }),
        CheckpointTaskHistoryTransition::Turn {
            turn_id,
            previous_state,
            new_state,
        } => Ok(TaskHistoryTransition::Turn {
            turn_id: parse_checkpoint_id(&turn_id)?,
            previous_state: previous_state.into(),
            new_state: new_state.into(),
        }),
    }
}

fn parse_checkpoint_id(value: &str) -> Result<Uuid, TaskSessionCheckpointError> {
    let id = Uuid::parse_str(value).map_err(|_| TaskSessionCheckpointError::InvalidCheckpoint)?;
    if id.is_nil() || id.to_string() != value {
        return Err(TaskSessionCheckpointError::InvalidCheckpoint);
    }
    Ok(id)
}

fn claim_checkpoint_id(
    value: &str,
    identifiers: &mut HashSet<Uuid>,
) -> Result<Uuid, TaskSessionCheckpointError> {
    let id = parse_checkpoint_id(value)?;
    if !identifiers.insert(id) {
        return Err(TaskSessionCheckpointError::InvalidCheckpoint);
    }
    Ok(id)
}

fn checkpoint_text_size(session: &TaskSession) -> Option<usize> {
    session.tasks.iter().try_fold(0_usize, |size, task| {
        let size = size.checked_add(task.description.len())?;
        task.turns.iter().try_fold(size, |size, turn| {
            let outcome_size = match turn.outcome.as_ref() {
                Some(TurnOutcome::Success { result }) => result.len(),
                Some(TurnOutcome::Failure { detail }) => detail.len(),
                None => 0,
            };
            size.checked_add(outcome_size)
        })
    })
}

#[cfg(test)]
#[path = "checkpoint_tests.rs"]
mod checkpoint_tests;

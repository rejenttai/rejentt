//! Compatibility facade for the relocated Core lifecycle implementation.

pub(crate) use crate::core::lifecycle::TaskCancellationBinding;
pub(crate) use crate::core::task::CorrelatedTurnActivity;

pub use crate::core::lifecycle::{
    Task, TaskActivityEvent, TaskActivityKind, TaskEvent, TaskHistoryEvent, TaskHistoryRecord,
    TaskHistoryTransition, TaskHistoryView, TaskSession, TaskSessionCheckpointError,
    TaskSessionSnapshot, TaskSessionWorkspaceError, TaskSessionWorkspaceErrorKind, TaskSnapshot,
    TaskState, TransitionError, Turn, TurnActivityAction, TurnActivitySummary, TurnCompletionError,
    TurnCreationError, TurnEvent, TurnOutcome, TurnSnapshot, TurnState, TurnTransitionError,
    WorkspaceCreateDirectoryError, WorkspaceGuidanceReadError, WorkspaceListError,
    WorkspaceReadError, WorkspaceReplaceError, WorkspaceSearchError, WorkspaceSearchLocation,
    WorkspaceWriteError, MAX_TASK_SESSION_CHECKPOINT_BYTES,
};

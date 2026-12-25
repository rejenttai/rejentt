//! Compatibility facade for the relocated Core lifecycle implementation.

#[cfg(all(target_os = "linux", feature = "linked-managed-runtime-qualification"))]
pub(crate) use crate::core::lifecycle::ApprovalRegistration;
#[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
pub(crate) use crate::core::lifecycle::CoreApprovalProbe;
#[cfg(all(
    any(test, feature = "linked-managed-runtime-qualification"),
    target_os = "linux",
    feature = "explicit-proxy-host-fixture"
))]
pub(crate) use crate::core::lifecycle::QualifiedExecAuthority;
pub(crate) use crate::core::task::CorrelatedTurnActivity;

pub use crate::core::lifecycle::{
    Task, TaskActivityEvent, TaskActivityKind, TaskEvent, TaskHistoryEvent, TaskHistoryTransition,
    TaskSession, TaskSessionCheckpointError, TaskSessionSnapshot, TaskSessionWorkspaceError,
    TaskSessionWorkspaceErrorKind, TaskSnapshot, TaskState, TransitionError, Turn,
    TurnActivityAction, TurnActivitySummary, TurnCompletionError, TurnCreationError, TurnEvent,
    TurnOutcome, TurnSnapshot, TurnState, TurnTransitionError, WorkspaceCreateDirectoryError,
    WorkspaceGuidanceReadError, WorkspaceListError, WorkspaceReadError, WorkspaceReplaceError,
    WorkspaceSearchError, WorkspaceSearchLocation, WorkspaceWriteError,
    MAX_TASK_SESSION_CHECKPOINT_BYTES,
};

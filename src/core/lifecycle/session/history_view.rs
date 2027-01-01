//! Immutable owner-session history for presentation while a task owns the
//! mutable runtime. Shares canonical committed records, not effect authority.
use super::TaskSession;
use crate::core::task::{TaskActivityEvent, TaskState, Turn};
use std::sync::Arc;
use uuid::Uuid;

/// A read-only point-in-time view scoped to the session and its current epoch.
/// This is not a checkpoint, a credential or an authorization to reattach.
/// Owners must discard it on detach, revocation or session change.
pub struct TaskHistoryView {
    session: Uuid,
    epoch: Uuid,
    records: Vec<TaskHistoryRecord>,
}

/// Only retained transcript data. Does not hold workspace, permission,
/// process, approval or execution state handles.
pub struct TaskHistoryRecord {
    id: Uuid,
    description: Arc<String>,
    state: TaskState,
    turns: Arc<Vec<Turn>>,
    activity: Arc<Vec<TaskActivityEvent>>,
}

impl TaskHistoryRecord {
    pub fn id(&self) -> Uuid {
        self.id
    }
    pub fn description(&self) -> &str {
        &self.description
    }
    pub fn state(&self) -> TaskState {
        self.state
    }
    pub fn turns(&self) -> &[Turn] {
        &self.turns
    }
    pub fn activity_history(&self) -> &[TaskActivityEvent] {
        &self.activity
    }
}

impl TaskHistoryView {
    pub fn id(&self) -> Uuid {
        self.session
    }
    pub fn history_epoch(&self) -> Uuid {
        self.epoch
    }
    pub fn list_tasks(&self) -> &[TaskHistoryRecord] {
        &self.records
    }
}

impl TaskSession {
    /// Capture the already retained transcript under the existing host's
    /// session lock. A capture copies three shared references per task, not
    /// prompts, outcomes or activity payloads; later mutations are copy-on-write.
    /// Keep one view per active owner and apply bounded presentation pages.
    pub fn committed_history_view(&self) -> TaskHistoryView {
        TaskHistoryView {
            session: self.id,
            epoch: self.history_epoch,
            records: self
                .tasks
                .iter()
                .map(|task| TaskHistoryRecord {
                    id: task.id,
                    description: Arc::clone(&task.description),
                    state: task.state,
                    turns: Arc::clone(&task.turns),
                    activity: Arc::clone(&task.activity_history),
                })
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::task::{TurnOutcome, TurnState};

    #[test]
    fn committed_view_shares_records_and_cannot_observe_later_mutation() {
        let mut session = TaskSession::new();
        let task = session.create_task("first");
        let task_id = task.id();
        task.transition(TaskState::Running).unwrap();
        let turn = task.create_turn().unwrap();
        task.transition_turn(turn, TurnState::Running).unwrap();
        let view = session.committed_history_view();
        assert_eq!(view.id(), session.id());
        assert_eq!(view.history_epoch(), session.history_epoch);
        let record = &view.list_tasks()[0];
        let canonical = session.get_task(task_id).unwrap();
        assert!(Arc::ptr_eq(&record.description, &canonical.description));
        assert!(Arc::ptr_eq(&record.turns, &canonical.turns));
        assert!(Arc::ptr_eq(&record.activity, &canonical.activity_history));
        session
            .complete_turn(
                task_id,
                turn,
                TurnOutcome::Success {
                    result: "later".into(),
                },
            )
            .unwrap();
        session.create_task("second");
        assert_eq!(view.list_tasks().len(), 1);
        assert_eq!(record.turns()[0].state(), TurnState::Running);
        assert!(record.turns()[0].outcome().is_none());
        let updated = session.committed_history_view();
        assert_eq!(updated.list_tasks().len(), 2);
        assert_eq!(
            updated.list_tasks()[0].turns()[0].outcome(),
            Some(&TurnOutcome::Success {
                result: "later".into()
            })
        );
    }
}

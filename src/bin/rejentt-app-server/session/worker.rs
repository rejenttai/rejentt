use super::{rpc, Connection, Host, Incoming};
use rejentt::{
    agent_loop::WorkspaceAction,
    cli::{
        run_chat_session_owner_presentation_events, ChatMessageTurn, ChatSession,
        LocalReadCancellation, TuiActionApproval,
    },
    streaming::StreamEnvelope,
};
use serde_json::{json, Value};
use std::{
    io,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use uuid::Uuid;

pub(super) struct Pending {
    pub id: Uuid,
    pub task_id: Uuid,
    pub turn_id: Uuid,
    pub intent: String,
    pub deadline: Instant,
    pub answer: mpsc::SyncSender<ApprovalDecision>,
}
pub(super) struct ApprovalDecision {
    approved: bool,
    recipient: Option<Connection>,
}
impl Pending {
    pub fn deny(self) {
        let _ = self.answer.try_send(ApprovalDecision {
            approved: false,
            recipient: None,
        });
    }
}
pub(super) struct Active {
    pub id: Uuid,
    cancellation: LocalReadCancellation,
    pub approval: Option<Pending>,
    worker: Option<thread::JoinHandle<()>>,
}
impl Active {
    pub fn cancel(&mut self) {
        self.cancellation.request();
        self.cancel_approval()
    }
    pub fn cancelled(&self) -> bool {
        self.cancellation.requested()
    }
    pub fn cancel_approval(&mut self) {
        if let Some(p) = self.approval.take() {
            p.deny();
        }
    }
    pub fn respond(
        &mut self,
        id: Uuid,
        approve: bool,
        recipient: Option<Connection>,
    ) -> Result<(), rpc::Fault> {
        if self.cancelled()
            || self
                .approval
                .as_ref()
                .is_none_or(|p| p.id != id || Instant::now() >= p.deadline)
        {
            return Err(rpc::Fault::State("approval_not_pending"));
        }
        self.approval
            .take()
            .ok_or(rpc::Fault::State("approval_not_pending"))?
            .answer
            .try_send(ApprovalDecision {
                approved: approve,
                recipient,
            })
            .map_err(|_| rpc::Fault::State("approval_expired"))
    }
    pub fn finished(&self) -> bool {
        self.worker
            .as_ref()
            .is_none_or(|thread| thread.is_finished())
    }
    pub fn join(&mut self) -> io::Result<()> {
        if let Some(worker) = self.worker.take() {
            worker
                .join()
                .map_err(|_| io::Error::other("session worker failed"))?
        }
        Ok(())
    }
}
pub(super) enum Observation {
    Event(Box<StreamEnvelope>),
    Approval(Pending),
    Settled {
        chat: Box<ChatSession>,
        settlement: Box<Settlement>,
    },
}
pub(super) struct Settlement {
    admitted: bool,
    task_bound: bool,
    fault: Option<&'static str>,
    recovery_confirmed: Option<bool>,
    cleanup_pending: bool,
    result: Option<ChatMessageTurn>,
    outcome: Option<StreamEnvelope>,
}
impl Settlement {
    pub fn message(self, thread: Uuid, invocation: Uuid) -> Value {
        let Some(result) = self.result else {
            return json!({"thread_id":thread,"invocation_id":invocation,"exit_code":null,
                "checkpoint_saved":false,"event_delivery_failed":null,"final_message":null,"admitted":self.admitted,"task_bound":self.task_bound,"fault":self.fault,"outcome":self.outcome,
                "recovery_confirmed":self.recovery_confirmed,"cleanup_pending":self.cleanup_pending});
        };
        let message = result.turn.final_message.map(|message| {
            let (text, clipped) = rpc::settlement_excerpt(&message.text);
            json!({
                "session_id":message.session_id,"task_id":message.task_id,"turn_id":message.turn_id,
                "text":text,"truncated":message.truncated || clipped
            })
        });
        json!({"thread_id":thread,"invocation_id":invocation,"exit_code":result.turn.exit_code,
            "checkpoint_saved":result.save_error.is_none(),"event_delivery_failed":result.turn.event_delivery_error.is_some(),
            "final_message":message,"admitted":self.admitted,"task_bound":self.task_bound,"fault":self.fault,"outcome":self.outcome,
                "recovery_confirmed":self.recovery_confirmed,"cleanup_pending":self.cleanup_pending})
    }
}

/// A complete bounded presentation of a single requested action. Do not
/// truncate an intent before permitting approval. Only the trusted local
/// owner's dedicated approval notification may receive the exact payload.
fn intent(action: &WorkspaceAction) -> Option<String> {
    let text = match action {
        WorkspaceAction::ExecCommand { request } => request.approval_summary(),
        WorkspaceAction::OfflineReadOnlyExec { request } => {
            let route = request
                .managed_connect()
                .map(|policy| {
                    format!(
                        "; CONNECT host {:?} port {}",
                        policy.hostname(),
                        policy.port()
                    )
                })
                .unwrap_or_default();
            format!(
                "Read-only {:?} argv {:?} workdir {:?}; network {:?}{route}",
                request.executable(),
                request.arguments(),
                request.working_directory(),
                request.network()
            )
        }
        WorkspaceAction::OfflineBoundedWorkspaceExec { request } => {
            let requirements = request.requirements();
            format!(
                "Temporary workspace offline {:?} argv {:?} workdir {:?}",
                requirements.executable(),
                requirements.arguments(),
                requirements.working_directory()
            )
        }
        WorkspaceAction::Extension { .. } | WorkspaceAction::Unsupported { .. } => return None,
        _ => format!("{action:?}"),
    };
    // Escaped representation ensures no newline/control/bidi ambiguity.
    let mut escaped = String::new();
    for ch in text.chars() {
        for visible in ch.escape_default() {
            escaped.push(visible)
        }
        if escaped.len() > 32 * 1024 {
            return None;
        }
    }
    Some(escaped)
}
fn approval_still_allowed(
    approved: bool,
    connection: &Connection,
    control: &LocalReadCancellation,
    deadline: Instant,
) -> bool {
    approved && connection.live() && !control.requested() && Instant::now() < deadline
}

pub(super) struct TurnLaunch {
    pub goal: String,
    pub live: bool,
    pub approval: bool,
    pub cancellation: LocalReadCancellation,
    pub authorization: Option<rejentt::cli::TuiFullAccessAuthorization>,
    pub connection: Connection,
    pub allow_background: bool,
}
pub(super) fn start(
    host: &Host,
    mut chat: ChatSession,
    launch: TurnLaunch,
    sender: mpsc::SyncSender<Incoming>,
) -> Active {
    let TurnLaunch {
        goal,
        live,
        approval,
        cancellation,
        authorization,
        connection,
        allow_background,
    } = launch;
    let id = Uuid::new_v4();
    let thread_id = chat.thread_id();
    let control = cancellation.clone();
    let workspace = host.workspace.clone();
    let route = host.route.clone();
    let access = host.access;
    let worker = thread::spawn(move || {
        let add_approval =
            |task_id: Uuid, turn_id: Uuid, action: &WorkspaceAction| -> Result<bool, ()> {
                let Some(intent) = intent(action) else {
                    return Ok(false);
                };
                if !connection.live() || control.requested() {
                    return Ok(false);
                }
                let (answer, response) = mpsc::sync_channel(1);
                let deadline = Instant::now() + Duration::from_secs(60);
                sender
                    .send(Incoming::Worker(
                        thread_id,
                        Observation::Approval(Pending {
                            id: Uuid::new_v4(),
                            task_id,
                            turn_id,
                            intent,
                            deadline,
                            answer,
                        }),
                    ))
                    .map_err(|_| ())?;
                loop {
                    if !connection.live() || control.requested() || Instant::now() >= deadline {
                        return Ok(false);
                    }
                    match response.recv_timeout(
                        deadline
                            .saturating_duration_since(Instant::now())
                            .min(Duration::from_millis(50)),
                    ) {
                        Ok(decision) => {
                            return Ok(approval_still_allowed(
                                decision.approved
                                    && decision.recipient.as_ref().is_none_or(Connection::live),
                                &connection,
                                &control,
                                deadline,
                            ))
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(false),
                    }
                }
            };
        let mut prompt = add_approval;
        let prompt = approval.then_some(&mut prompt as &mut TuiActionApproval<'_>);
        let mut outcome = None;
        let mut admitted = false;
        if !connection.live() {
            control.request();
        }
        let execution = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_chat_session_owner_presentation_events(
                &workspace,
                &mut chat,
                &route,
                &goal,
                access,
                &control,
                prompt,
                authorization,
                live,
                allow_background,
                &mut |event| {
                    if matches!(
                        event.event,
                        rejentt::streaming::StreamEvent::TaskOutcome { .. }
                    ) {
                        outcome = Some(event.clone());
                    }
                    // Existing Runtime delivery remains synchronous. The bounded
                    // mailbox applies backpressure; disconnect sets cancellation.
                    let starting = matches!(
                        event.event,
                        rejentt::streaming::StreamEvent::TurnStarted { .. }
                    );
                    sender
                        .send(Incoming::Worker(
                            thread_id,
                            Observation::Event(Box::new(event)),
                        ))
                        .map_err(|_| {
                            control.request();
                            io::Error::other("local delivery closed")
                        })?;
                    admitted |= starting;
                    Ok(())
                },
            )
        }));
        let (result, recovery_confirmed) = match execution {
            Ok(result) if result.is_ok() || !control.task_was_bound() => (result, None),
            Ok(result) => {
                let recovery = chat.recover_after_host_failure().is_ok();
                (result, Some(recovery))
            }
            Err(_) => {
                let recovery = chat.recover_after_host_failure().is_ok();
                (Err(io::Error::other("host worker failed")), Some(recovery))
            }
        };
        let fault = result.as_ref().err().map(|error| match error.kind() {
            io::ErrorKind::InvalidInput => "invalid_input",
            io::ErrorKind::PermissionDenied => "permission_denied",
            io::ErrorKind::Unsupported => "unsupported",
            io::ErrorKind::Interrupted => "interrupted",
            _ => "host_failed",
        });
        let settlement = Settlement {
            admitted,
            task_bound: control.task_was_bound(),
            fault,
            recovery_confirmed,
            cleanup_pending: chat.background_cleanup_pending(),
            result: result.ok(),
            outcome,
        };
        let _ = sender.send(Incoming::Worker(
            thread_id,
            Observation::Settled {
                chat: Box::new(chat),
                settlement: Box::new(settlement),
            },
        ));
    });
    Active {
        id,
        cancellation,
        approval: None,
        worker: Some(worker),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rejentt::{OfflineReadOnlyExecRequest, SandboxExecutable};

    #[test]
    fn pipe_revocation_is_authoritative_even_before_task_cancellation_arrives() {
        let connection = Connection::default();
        let control = LocalReadCancellation::default();
        let deadline = Instant::now() + Duration::from_secs(1);
        assert!(approval_still_allowed(
            true,
            &connection,
            &control,
            deadline
        ));
        connection.revoke();
        assert!(!control.requested());
        assert!(!approval_still_allowed(
            true,
            &connection,
            &control,
            deadline
        ));
    }
    #[test]
    fn expired_approval_cannot_be_granted() {
        let (answer, receiver) = mpsc::sync_channel(1);
        let id = Uuid::new_v4();
        let mut active = Active {
            id: Uuid::new_v4(),
            cancellation: LocalReadCancellation::default(),
            approval: Some(Pending {
                id,
                task_id: Uuid::new_v4(),
                turn_id: Uuid::new_v4(),
                intent: "bounded fixture".into(),
                deadline: Instant::now() - Duration::from_millis(1),
                answer,
            }),
            worker: None,
        };
        assert!(active.respond(id, true, None).is_err());
        assert!(matches!(
            receiver.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        active.cancel_approval();
        assert!(!receiver.recv().unwrap().approved);
    }

    #[test]
    fn exact_intent_distinguishes_denied_network_loopback_and_managed_connect() {
        let args = vec!["--version".to_owned()];
        let offline =
            OfflineReadOnlyExecRequest::new(SandboxExecutable::Cargo, args.clone(), ".").unwrap();
        let local = OfflineReadOnlyExecRequest::new_isolated_loopback(
            SandboxExecutable::Cargo,
            args.clone(),
            ".",
        )
        .unwrap();
        let managed = OfflineReadOnlyExecRequest::new_managed_connect(
            SandboxExecutable::Cargo,
            args.clone(),
            ".",
            "example.com",
            443,
        )
        .unwrap();
        let other = OfflineReadOnlyExecRequest::new_managed_connect(
            SandboxExecutable::Cargo,
            args,
            ".",
            "other.example.com",
            8443,
        )
        .unwrap();
        let preview = |request| intent(&WorkspaceAction::OfflineReadOnlyExec { request }).unwrap();
        let (offline, local, managed, other) = (
            preview(offline),
            preview(local),
            preview(managed),
            preview(other),
        );
        assert!(offline.contains("DenyAll"));
        assert!(local.contains("IsolatedLoopback"));
        assert!(
            managed.contains("example.com")
                && managed.contains("443")
                && !managed.contains("Offline")
        );
        assert!(other.contains("other.example.com") && other.contains("8443"));
        assert_ne!(managed, other);
    }
}

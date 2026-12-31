use super::super::{workspace_action_name, GoalTurnError, WorkspaceAction};
use super::TurnExtensions;
use crate::task_lifecycle::{TaskCancellationBinding, TaskSession};
use crate::tools::permission_policy::{
    classify_registered_operation, decide_exec_command_with_execution_policy,
    decide_with_execution_policy, EffectClass, ExecCommandRisk, PermissionDecision,
    TaskExecutionPolicy,
};
#[cfg(test)]
use crate::tools::permission_policy::{decide, PermissionMode};
use std::any::Any;
use std::io;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

const OFFLINE_PROCESS_APPROVAL_LIFETIME: Duration = Duration::from_secs(60);

/// Synchronous host confirmation for one exact task action. The action and both IDs are
/// borrowed only for this dispatch attempt; a successful answer is never retained or reused.
pub(crate) type PermissionPrompt<'a> =
    dyn FnMut(Uuid, Uuid, &WorkspaceAction) -> Result<bool, ()> + 'a;

/// Installs a host-owned interrupt handler for an authorized process action and returns an
/// opaque RAII guard that remains alive only until that action dispatch finishes.
pub(crate) type ProcessInterruptRegistrar<'a> =
    dyn FnMut(TaskCancellationBinding) -> io::Result<Box<dyn Any>> + 'a;

/// Host-owned per-turn action gate. The process capability flag describes whether the embedding
/// has provisioned the inputs used by the offline profiles; TaskSession remains the final grant
/// authority for each process request.
pub(crate) struct ActionPermissionGate<'a> {
    policy: TaskExecutionPolicy,
    /// Compatibility coverage for the superseded Rejentt approval presets.
    #[cfg(test)]
    legacy_mode: Option<PermissionMode>,
    offline_process_available: bool,
    workspace_reads_only: bool,
    auto_workspace_build: bool,
    workspace_build_prompt: Option<&'a mut PermissionPrompt<'a>>,
    workspace_build_uses_shared_prompt: bool,
    offline_policy: Option<&'a crate::OfflineCargoPolicy>,
    prompt: Option<&'a mut PermissionPrompt<'a>>,
    interrupt_registrar: Option<&'a mut ProcessInterruptRegistrar<'a>>,
    owner_wait: Option<&'a mut (dyn FnMut() -> std::ops::ControlFlow<()> + 'a)>,
}

impl<'a> ActionPermissionGate<'a> {
    #[cfg(test)]
    pub(crate) fn new(
        mode: PermissionMode,
        offline_process_available: bool,
        prompt: Option<&'a mut PermissionPrompt<'a>>,
    ) -> Self {
        let mut gate = Self::with_execution_policy(
            TaskExecutionPolicy::from_legacy_mode(mode),
            offline_process_available,
            prompt,
        );
        gate.legacy_mode = Some(mode);
        gate
    }

    /// Construct the action gate from the same independent approval, sandbox, network and
    /// resource policy installed in TaskSession and consumed by the process backend.
    pub(crate) fn with_execution_policy(
        policy: TaskExecutionPolicy,
        offline_process_available: bool,
        prompt: Option<&'a mut PermissionPrompt<'a>>,
    ) -> Self {
        Self {
            policy,
            #[cfg(test)]
            legacy_mode: None,
            offline_process_available,
            workspace_reads_only: false,
            auto_workspace_build: false,
            workspace_build_prompt: None,
            workspace_build_uses_shared_prompt: false,
            offline_policy: None,
            prompt,
            interrupt_registrar: None,
            owner_wait: None,
        }
    }

    /// Qualification-only host callback; not a model-supplied action field.
    /// Remains borrowed by this turn and is never retained with a yielded process.
    #[cfg(test)]
    pub(crate) fn with_owner_wait(
        mut self,
        hook: &'a mut (dyn FnMut() -> std::ops::ControlFlow<()> + 'a),
    ) -> Self {
        self.owner_wait = Some(hook);
        self
    }

    pub(super) fn owner_wait(&mut self) -> Option<&mut dyn FnMut() -> std::ops::ControlFlow<()>> {
        self.owner_wait
            .as_mut()
            .map(|hook| &mut **hook as &mut dyn FnMut() -> std::ops::ControlFlow<()>)
    }

    /// Apply only the new sandbox/network axes while preserving the legacy approval preset until
    /// the caller explicitly selects an approval policy.
    #[cfg(test)]
    pub(crate) fn with_execution_policy_preserving_legacy_approval(
        policy: TaskExecutionPolicy,
        legacy_mode: PermissionMode,
        offline_process_available: bool,
        prompt: Option<&'a mut PermissionPrompt<'a>>,
    ) -> Self {
        let mut gate = Self::with_execution_policy(policy, offline_process_available, prompt);
        gate.legacy_mode = Some(legacy_mode);
        gate
    }

    /// Build the CLI gate around a captured host policy. It forks that immutable template into a
    /// new one-shot grant only after each process action passes this gate.
    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn with_offline_policy(
        mode: PermissionMode,
        offline_policy: &'a crate::OfflineCargoPolicy,
        prompt: Option<&'a mut PermissionPrompt<'a>>,
    ) -> Self {
        let mut gate = Self::with_offline_execution_policy(
            TaskExecutionPolicy::from_legacy_mode(mode),
            offline_policy,
            prompt,
        );
        gate.legacy_mode = Some(mode);
        gate
    }

    /// Build a gate around the shared execution policy and captured offline profile.
    pub(crate) fn with_offline_execution_policy(
        policy: TaskExecutionPolicy,
        offline_policy: &'a crate::OfflineCargoPolicy,
        prompt: Option<&'a mut PermissionPrompt<'a>>,
    ) -> Self {
        let mut gate = Self::with_execution_policy(policy, true, prompt);
        gate.offline_policy = Some(offline_policy);
        gate
    }

    /// Further restrict an embedding to task control and registered workspace reads.
    /// This cannot grant capabilities or replace the selected permission mode.
    pub(crate) fn with_workspace_reads_only(mut self) -> Self {
        self.workspace_reads_only = true;
        self.auto_workspace_build = false;
        self.workspace_build_prompt = None;
        self.workspace_build_uses_shared_prompt = false;
        self
    }

    /// Keep the pinned workspace restriction, permitting only explicitly approved
    /// registered file mutations. Never enables process execution or extensions.
    #[cfg(test)]
    pub(crate) fn with_approved_workspace_build(
        mut self,
        prompt: &'a mut PermissionPrompt<'a>,
    ) -> Self {
        self.workspace_reads_only = true;
        self.auto_workspace_build = false;
        self.workspace_build_prompt = Some(prompt);
        self.workspace_build_uses_shared_prompt = false;
        self
    }

    /// Restrict workspace authority to approved build edits while routing
    /// process and edit approvals through one frontend-owned callback.
    pub(crate) fn with_approved_workspace_build_shared_prompt(mut self) -> Self {
        self.workspace_reads_only = true;
        self.auto_workspace_build = false;
        self.workspace_build_prompt = None;
        self.workspace_build_uses_shared_prompt = true;
        self
    }

    /// Allow the existing bounded file operations without the frontend
    /// approval prompt. Everything else retains pinned read-only limits.
    #[cfg(test)]
    pub(crate) fn with_auto_workspace_build(
        mut self,
        prompt: Option<&'a mut PermissionPrompt<'a>>,
    ) -> Self {
        self.workspace_reads_only = true;
        self.auto_workspace_build = true;
        self.workspace_build_prompt = prompt;
        self.workspace_build_uses_shared_prompt = false;
        self
    }

    /// Use the shared approval callback for higher-risk edits in the
    /// bounded automatic build lane.
    pub(crate) fn with_auto_workspace_build_shared_prompt(mut self) -> Self {
        self.workspace_reads_only = true;
        self.auto_workspace_build = true;
        self.workspace_build_prompt = None;
        self.workspace_build_uses_shared_prompt = true;
        self
    }

    pub(super) fn uses_workspace_build_approval(&self, action: &WorkspaceAction) -> bool {
        (self.workspace_build_prompt.is_some()
            || (self.workspace_build_uses_shared_prompt && self.prompt.is_some()))
            && matches!(
                crate::tools::registry::effect_class_for(workspace_action_name(action)),
                Some(crate::tools::registry::EffectClass::WorkspaceMutation)
            )
    }

    /// Implicit file reads are outside the read-only host's registered action policy.
    pub(super) fn allows_automatic_project_guidance(&self) -> bool {
        !self.workspace_reads_only
    }

    /// Attach the CLI's scoped signal handler. Embedders can continue to manage cancellation
    /// through `TaskSession` directly without installing process-global signal handlers.
    pub(crate) fn with_process_interrupt_registrar(
        mut self,
        registrar: &'a mut ProcessInterruptRegistrar<'a>,
    ) -> Self {
        self.interrupt_registrar = Some(registrar);
        self
    }

    #[cfg(test)]
    pub(super) fn authorize(
        &mut self,
        task_id: Uuid,
        turn_id: Uuid,
        action: &WorkspaceAction,
        _extensions: Option<&TurnExtensions<'_>>,
    ) -> Result<(), GoalTurnError> {
        self.authorize_decision(task_id, turn_id, action, &mut || {})
            .map(|_| ())
    }

    #[cfg(test)]
    pub(super) fn authorize_for_dispatch(
        &mut self,
        session: &TaskSession,
        task_id: Uuid,
        turn_id: Uuid,
        action: &WorkspaceAction,
        extensions: Option<&TurnExtensions<'_>>,
    ) -> Result<Option<Box<dyn Any>>, GoalTurnError> {
        self.authorize_for_dispatch_observed(
            session,
            task_id,
            turn_id,
            action,
            extensions,
            &mut || {},
        )
    }

    pub(super) fn authorize_for_dispatch_observed(
        &mut self,
        session: &TaskSession,
        task_id: Uuid,
        turn_id: Uuid,
        action: &WorkspaceAction,
        _extensions: Option<&TurnExtensions<'_>>,
        awaiting: &mut dyn FnMut(),
    ) -> Result<Option<Box<dyn Any>>, GoalTurnError> {
        if session
            .task_execution_policy(task_id)
            .is_some_and(|task_policy| task_policy != self.policy)
        {
            return Err(GoalTurnError::PermissionUnavailable {
                action: workspace_action_name(action),
            });
        }
        if matches!(action, WorkspaceAction::GitStatus) {
            // Git status has a host-defined, read-only request. TaskSession
            // mints its exact grant at dispatch; attach to the same task
            // cancellation token used by that grant without issuing another
            // grant or requiring a separate approval.
            self.authorize_decision(task_id, turn_id, action, awaiting)?;
            let operation = workspace_action_name(action);
            let Some(registrar) = self.interrupt_registrar.as_mut() else {
                return Ok(None);
            };
            let Some(cancellation) = session.task_cancellation_flag(task_id) else {
                return Err(GoalTurnError::PermissionUnavailable { action: operation });
            };
            let Some(cancellation_binding) =
                session.cancellation_binding_for_flag(task_id, Arc::clone(&cancellation))
            else {
                return Err(GoalTurnError::PermissionUnavailable { action: operation });
            };
            let registration = registrar(cancellation_binding)
                .map_err(|_| GoalTurnError::PermissionUnavailable { action: operation })?;
            if !session
                .task_cancellation_flag(task_id)
                .is_some_and(|current| Arc::ptr_eq(&current, &cancellation))
            {
                return Err(GoalTurnError::PermissionUnavailable { action: operation });
            }
            return Ok(Some(registration));
        }
        if let WorkspaceAction::ExecCommand { request } = action {
            if session.task_sandbox_mode(task_id)
                == Some(crate::tools::permission_policy::SandboxMode::DangerFullAccess)
            {
                return self
                    .authorize_decision(task_id, turn_id, action, awaiting)
                    .map(|_| None);
            }
            let operation = workspace_action_name(action);
            self.authorize_decision(task_id, turn_id, action, awaiting)?;
            session
                .authorize_exec_command_once(
                    task_id,
                    turn_id,
                    request.clone(),
                    OFFLINE_PROCESS_APPROVAL_LIFETIME,
                )
                .map_err(|_| GoalTurnError::PermissionUnavailable { action: operation })?;
            return self.register_interrupt_for_exec_command_grant(session, task_id, operation);
        }
        if let WorkspaceAction::WriteStdin {
            session_id,
            chars,
            yield_time_ms,
            max_output_tokens,
        } = action
        {
            let operation = workspace_action_name(action);
            if session.process_session_is_authorized(task_id, turn_id, *session_id) {
                // Same-turn actions retain their exact original authorization.
                return Ok(None);
            }
            if !session.background_interaction_available(task_id, turn_id, *session_id) {
                return Err(GoalTurnError::PermissionUnavailable { action: operation });
            }
            // The original native profile, workspace, generation and current
            // policy have matched above, with no additional grant or bypass.
            // Reference stdin review treats that retained baseline as
            // UseDefault, not a new sandbox escalation. Apply the selected
            // ordinary host decision: Untrusted still asks, while OnRequest,
            // Never and granular baseline authorization need no extra prompt.
            // Empty input only collects already-authorized process output.
            if !chars.is_empty() {
                match decide_exec_command_with_execution_policy(
                    self.policy.clone(),
                    ExecCommandRisk::Ordinary,
                ) {
                    PermissionDecision::Allow => {}
                    PermissionDecision::Deny => {
                        return Err(GoalTurnError::PermissionDenied { action: operation })
                    }
                    PermissionDecision::Ask => {
                        if chars.contains('\0') {
                            return Err(GoalTurnError::PermissionUnavailable { action: operation });
                        }
                        let prompt = self.prompt.as_deref_mut().ok_or(
                            GoalTurnError::PermissionPromptUnavailable { action: operation },
                        )?;
                        awaiting();
                        match prompt(task_id, turn_id, action) {
                            Ok(true) => {}
                            Ok(false) => {
                                return Err(GoalTurnError::PermissionDenied { action: operation })
                            }
                            Err(()) => {
                                return Err(GoalTurnError::PermissionPromptFailed {
                                    action: operation,
                                })
                            }
                        }
                    }
                }
            }
            session
                .authorize_background_interaction_once(
                    task_id,
                    turn_id,
                    *session_id,
                    chars,
                    *yield_time_ms,
                    *max_output_tokens,
                )
                .map_err(|_| GoalTurnError::PermissionUnavailable { action: operation })?;
            return Ok(None);
        }
        match action {
            WorkspaceAction::OfflineReadOnlyExec { request } => {
                let operation = workspace_action_name(action);
                let host_approved = self.authorize_decision(task_id, turn_id, action, awaiting)?;
                if !host_approved {
                    return Err(GoalTurnError::PermissionUnavailable { action: operation });
                }
                let authorization = if let Some(policy) = self.offline_policy {
                    let policy = policy
                        .fork_for_new_grant()
                        .map_err(|_| GoalTurnError::PermissionUnavailable { action: operation })?;
                    session.authorize_offline_read_only_exec_once(
                        task_id,
                        policy,
                        request.clone(),
                        OFFLINE_PROCESS_APPROVAL_LIFETIME,
                    )
                } else {
                    session.authorize_offline_read_only_exec_once_from_current_policy(
                        task_id,
                        request.clone(),
                        OFFLINE_PROCESS_APPROVAL_LIFETIME,
                    )
                };
                authorization
                    .map_err(|_| GoalTurnError::PermissionUnavailable { action: operation })?;
                self.register_interrupt_for_grant(session, task_id, operation)
            }
            WorkspaceAction::OfflineBoundedWorkspaceExec { request } => {
                let operation = workspace_action_name(action);
                let host_approved = self.authorize_decision(task_id, turn_id, action, awaiting)?;
                if !host_approved {
                    return Err(GoalTurnError::PermissionUnavailable { action: operation });
                }
                let authorization = if let Some(policy) = self.offline_policy {
                    let policy = policy
                        .fork_for_new_grant()
                        .map_err(|_| GoalTurnError::PermissionUnavailable { action: operation })?;
                    session.authorize_offline_bounded_workspace_exec_once(
                        task_id,
                        policy,
                        request.clone(),
                        OFFLINE_PROCESS_APPROVAL_LIFETIME,
                    )
                } else {
                    session.authorize_offline_bounded_workspace_exec_once_from_current_policy(
                        task_id,
                        request.clone(),
                        OFFLINE_PROCESS_APPROVAL_LIFETIME,
                    )
                };
                authorization
                    .map_err(|_| GoalTurnError::PermissionUnavailable { action: operation })?;
                self.register_interrupt_for_grant(session, task_id, operation)
            }
            WorkspaceAction::OfflineCargoTest { test_filter } => {
                self.authorize_decision(task_id, turn_id, action, awaiting)?;
                if let Some(policy) = self.offline_policy {
                    let policy = policy.fork_for_new_grant().map_err(|_| {
                        GoalTurnError::PermissionUnavailable {
                            action: "offline_cargo_test",
                        }
                    })?;
                    session
                        .authorize_offline_cargo_test_once(
                            task_id,
                            policy,
                            test_filter.as_deref(),
                            OFFLINE_PROCESS_APPROVAL_LIFETIME,
                        )
                        .map_err(|_| GoalTurnError::PermissionUnavailable {
                            action: "offline_cargo_test",
                        })?;
                }
                self.register_interrupt_for_grant(session, task_id, "offline_cargo_test")
            }
            _ => self
                .authorize_decision(task_id, turn_id, action, awaiting)
                .map(|_| None),
        }
    }

    fn register_interrupt_for_grant(
        &mut self,
        session: &TaskSession,
        task_id: Uuid,
        action: &'static str,
    ) -> Result<Option<Box<dyn Any>>, GoalTurnError> {
        let Some(registrar) = self.interrupt_registrar.as_mut() else {
            return Ok(None);
        };
        let Some(cancellation) = session.offline_process_grant_cancellation(task_id) else {
            let _ = session.revoke_offline_cargo_tests(task_id);
            return Err(GoalTurnError::PermissionUnavailable { action });
        };
        let Some(cancellation_binding) =
            session.cancellation_binding_for_flag(task_id, Arc::clone(&cancellation))
        else {
            let _ = session.revoke_offline_cargo_tests(task_id);
            return Err(GoalTurnError::PermissionUnavailable { action });
        };
        match registrar(cancellation_binding.clone()) {
            Ok(registration) => Ok(Some(registration)),
            Err(_) => {
                cancellation_binding.request();
                let _ = session.revoke_offline_cargo_tests(task_id);
                Err(GoalTurnError::PermissionUnavailable { action })
            }
        }
    }

    fn register_interrupt_for_exec_command_grant(
        &mut self,
        session: &TaskSession,
        task_id: Uuid,
        action: &'static str,
    ) -> Result<Option<Box<dyn Any>>, GoalTurnError> {
        let Some(registrar) = self.interrupt_registrar.as_mut() else {
            return Ok(None);
        };
        let Some(cancellation) = session.exec_command_grant_cancellation(task_id) else {
            session.revoke_exec_command_grant(task_id);
            return Err(GoalTurnError::PermissionUnavailable { action });
        };
        let Some(cancellation_binding) =
            session.cancellation_binding_for_flag(task_id, Arc::clone(&cancellation))
        else {
            session.revoke_exec_command_grant(task_id);
            return Err(GoalTurnError::PermissionUnavailable { action });
        };
        match registrar(cancellation_binding) {
            Ok(registration) => Ok(Some(registration)),
            Err(_) => {
                session.revoke_exec_command_grant(task_id);
                Err(GoalTurnError::PermissionUnavailable { action })
            }
        }
    }

    fn authorize_decision(
        &mut self,
        task_id: Uuid,
        turn_id: Uuid,
        action: &WorkspaceAction,
        awaiting: &mut dyn FnMut(),
    ) -> Result<bool, GoalTurnError> {
        use WorkspaceAction;

        // Unsupported actions are inert error reports handled by the dispatcher. Let them reach
        // that path so malformed input and provider failures retain their normal turn outcome.
        if matches!(action, WorkspaceAction::Unsupported { .. }) {
            return Ok(false);
        }

        let action_name = workspace_action_name(action);
        if self.workspace_reads_only
            && !matches!(
                action,
                WorkspaceAction::Complete { .. }
                    | WorkspaceAction::Continue
                    | WorkspaceAction::Cancel
                    | WorkspaceAction::ExecCommand { .. }
                    | WorkspaceAction::WriteStdin { .. }
            )
            && !matches!(
                crate::tools::registry::effect_class_for(action_name),
                Some(crate::tools::registry::EffectClass::ReadOnlyWorkspaceAccess)
            )
        {
            if matches!(
                crate::tools::registry::effect_class_for(action_name),
                Some(crate::tools::registry::EffectClass::WorkspaceMutation)
            ) {
                let auto_risk = self
                    .auto_workspace_build
                    .then(|| workspace_edit_risk(action));
                if auto_risk == Some(AutoWorkspaceEditRisk::Deny) {
                    return Err(GoalTurnError::PermissionDenied {
                        action: action_name,
                    });
                }
                match self.decide(classify_registered_operation(action_name)) {
                    PermissionDecision::Deny => {
                        return Err(GoalTurnError::PermissionDenied {
                            action: action_name,
                        });
                    }
                    PermissionDecision::Allow if auto_risk == Some(AutoWorkspaceEditRisk::Low) => {
                        return Ok(false);
                    }
                    PermissionDecision::Allow | PermissionDecision::Ask => {}
                }
                let prompt = self.workspace_build_prompt.as_deref_mut().or_else(|| {
                    self.workspace_build_uses_shared_prompt
                        .then_some(self.prompt.as_deref_mut())
                        .flatten()
                });
                if let Some(prompt) = prompt {
                    awaiting();
                    return match prompt(task_id, turn_id, action) {
                        Ok(true) => Ok(true),
                        Ok(false) => Err(GoalTurnError::PermissionDenied {
                            action: action_name,
                        }),
                        Err(()) => Err(GoalTurnError::PermissionPromptFailed {
                            action: action_name,
                        }),
                    };
                }
            }
            return Err(GoalTurnError::PermissionDenied {
                action: action_name,
            });
        }
        let effect = match action {
            WorkspaceAction::Complete { .. }
            | WorkspaceAction::Continue
            | WorkspaceAction::Cancel => EffectClass::TaskControl,
            WorkspaceAction::Extension { .. } => {
                // A generic action prompt does not expose the exact extension intent.
                return Err(GoalTurnError::PermissionPromptUnavailable {
                    action: "registered extension",
                });
            }
            WorkspaceAction::Unsupported { .. } => EffectClass::Unsupported,
            // The registry is the only source of effect classifications for executable tools.
            // An action without registered metadata is treated as risky and prompts in Ask or
            // fails closed when no trusted prompt channel exists.
            _ => classify_registered_operation(action_name),
        };

        if (matches!(
            effect,
            EffectClass::FixedOfflineProcess | EffectClass::SandboxedOfflineProcess
        ) || matches!(
            action,
            WorkspaceAction::OfflineReadOnlyExec { .. }
                | WorkspaceAction::OfflineBoundedWorkspaceExec { .. }
        )) && !self.offline_process_available
        {
            return Err(GoalTurnError::PermissionUnavailable {
                action: action_name,
            });
        }

        let decision = match action {
            WorkspaceAction::ExecCommand { request } => self.decide_exec_command(request),
            _ => self.decide_action(action, effect),
        };
        match decision {
            PermissionDecision::Allow => Ok(false),
            PermissionDecision::Deny => Err(GoalTurnError::PermissionDenied {
                action: action_name,
            }),
            PermissionDecision::Ask => {
                let prompt = self.prompt.as_deref_mut().ok_or(
                    GoalTurnError::PermissionPromptUnavailable {
                        action: action_name,
                    },
                )?;
                awaiting();
                match prompt(task_id, turn_id, action) {
                    Ok(true) => Ok(true),
                    Ok(false) => Err(GoalTurnError::PermissionDenied {
                        action: action_name,
                    }),
                    Err(()) => Err(GoalTurnError::PermissionPromptFailed {
                        action: action_name,
                    }),
                }
            }
        }
    }

    fn decide(&self, effect: EffectClass) -> PermissionDecision {
        #[cfg(test)]
        if let Some(mode) = self.legacy_mode {
            if effect == EffectClass::WorkspaceMutation
                && self.policy.sandbox == crate::tools::permission_policy::SandboxMode::ReadOnly
            {
                return PermissionDecision::Deny;
            }
            return match effect {
                EffectClass::ProcessExecution => decide(mode, effect),
                EffectClass::SandboxedOfflineProcess
                | EffectClass::SandboxEscalation
                | EffectClass::RulePrompt
                | EffectClass::SkillScript
                | EffectClass::PermissionRequest
                | EffectClass::McpElicitation => {
                    decide_with_execution_policy(self.policy.clone(), effect)
                }
                _ => decide(mode, effect),
            };
        }
        decide_with_execution_policy(self.policy.clone(), effect)
    }

    fn decide_action(&self, action: &WorkspaceAction, effect: EffectClass) -> PermissionDecision {
        #[cfg(test)]
        if self.legacy_mode.is_some() {
            return self.decide(effect);
        }

        if let WorkspaceAction::ExecCommand { request } = action {
            return self.decide_exec_command(request);
        }
        if matches!(action, WorkspaceAction::WriteStdin { .. }) {
            return decide_exec_command_with_execution_policy(
                self.policy.clone(),
                ExecCommandRisk::Unclassified,
            );
        }
        self.decide(effect)
    }

    fn decide_exec_command(
        &self,
        request: &crate::tools::process::HostProcessRequest,
    ) -> PermissionDecision {
        decide_exec_command_with_execution_policy(
            self.policy.clone(),
            request.command_approval_risk(),
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AutoWorkspaceEditRisk {
    Low,
    Ask,
    Deny,
}

/// Conservative automated edit lane: create small plain documents or
/// ordinary directories only. Rewrite and config/hidden edits use the exact
/// same approval channel as Ask. This is not the containment boundary: the
/// existing descriptor-bound executor still checks every path and effect.
fn workspace_edit_risk(action: &WorkspaceAction) -> AutoWorkspaceEditRisk {
    use std::path::Component;
    let (path, ordinary_create) = match action {
        WorkspaceAction::CreateDirectory { path } => (path, true),
        WorkspaceAction::CreateFile { path, contents } => {
            let extension = path.extension().and_then(|value| value.to_str());
            let plain = contents.len() <= 4096
                && contents
                    .chars()
                    .all(|ch| !ch.is_control() || matches!(ch, '\n' | '\r' | '\t'))
                && matches!(extension, Some("txt" | "md"));
            (path, plain)
        }
        WorkspaceAction::ReplaceText { path, .. } | WorkspaceAction::ApplyPatch { path, .. } => {
            (path, false)
        }
        _ => return AutoWorkspaceEditRisk::Deny,
    };
    let mut ordinary = ordinary_create;
    let mut components = 0;
    for component in path.components() {
        let Component::Normal(name) = component else {
            return AutoWorkspaceEditRisk::Deny;
        };
        components += 1;
        let Some(name) = name.to_str() else {
            ordinary = false;
            continue;
        };
        if name.contains('\0')
            || name.eq_ignore_ascii_case(".git")
            || name.eq_ignore_ascii_case(".rejentt")
        {
            return AutoWorkspaceEditRisk::Deny;
        }
        let folded = name.to_ascii_lowercase();
        if !name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
            || !name
                .bytes()
                .all(|value| value.is_ascii_alphanumeric() || matches!(value, b'.' | b'_' | b'-'))
            || [
                "agent",
                "claude",
                "copilot",
                "skill",
                "config",
                "credential",
                "hook",
                "secret",
                "policy",
                "prompt",
                "setting",
            ]
            .into_iter()
            .any(|pattern| folded.contains(pattern))
        {
            ordinary = false;
        }
    }
    if components == 0 {
        AutoWorkspaceEditRisk::Deny
    } else if ordinary {
        AutoWorkspaceEditRisk::Low
    } else {
        AutoWorkspaceEditRisk::Ask
    }
}

#[cfg(test)]
mod work_mode_tests {
    use super::*;
    use crate::tools::permission_policy::{ApprovalPolicy, NetworkPolicy, ProcessResourcePolicy};

    #[cfg(unix)]
    #[test]
    fn shared_dispatch_services_owner_wait_in_initial_exec_and_stdin() {
        use super::super::execute_with_extensions;
        use crate::contracts::goal_turn::WorkspaceObservation;
        use crate::core::task::{TaskState, TurnState};
        use crate::harness::execution::types::ActionExecution;
        use crate::tools::permission_policy::TaskExecutionPolicy;
        use std::cell::Cell;
        use std::ops::ControlFlow;

        // The actual host process is a silent sleep, authorized via the existing
        // exact command rule. This tests shared dispatch/transport only, not
        // managed native isolation or network permission.
        let workspace = tempfile::tempdir().unwrap();
        let mut session = TaskSession::new_in_workspace(workspace.path()).unwrap();
        let task_id = session.create_task("shared owner wait transport").id();
        let turn_id = {
            let task = session.get_task_mut(task_id).unwrap();
            task.transition(TaskState::Running).unwrap();
            let turn = task.create_turn().unwrap();
            task.transition_turn(turn, TurnState::Running).unwrap();
            turn
        };
        // The supervisor hook is independent of native namespace availability; this
        // fixture explicitly selects the host process profile instead of relying on
        // a command-rule sandbox bypass.
        let policy = TaskExecutionPolicy::danger_full_access(
            crate::tools::permission_policy::ApprovalPolicy::Never,
        );
        session
            .set_task_execution_policy(task_id, policy.clone())
            .unwrap();
        let request = crate::tools::process::HostProcessRequest::new_direct_argv(
            "/bin/sleep".into(),
            vec!["30".into()],
            Some(workspace.path().display().to_string()),
        )
        .unwrap()
        .with_yield_time_ms(250);
        let caller = std::thread::current().id();
        let calls = Cell::new(0);
        let cancel = Cell::new(false);
        let mut hook = || {
            assert_eq!(std::thread::current().id(), caller);
            calls.set(calls.get() + 1);
            if cancel.get() {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        };
        let mut gate = ActionPermissionGate::with_execution_policy(policy, false, None)
            .with_owner_wait(&mut hook);
        let action = WorkspaceAction::ExecCommand { request };
        let started = execute_with_extensions(
            &session,
            task_id,
            turn_id,
            &action,
            None,
            None,
            Some(&mut gate),
            None,
            false,
            &mut |_| {},
            None,
        )
        .unwrap();
        let ActionExecution::Observation(WorkspaceObservation::ProcessFinished { result }) =
            started
        else {
            panic!("expected yielding process from shared dispatch")
        };
        assert_eq!(result.outcome, crate::ProcessOutcome::Running, "{result:?}");
        assert!(result.stdout.is_empty() && result.stderr.is_empty());
        assert!(
            calls.get() > 0,
            "initial silent process must service owner hook"
        );
        cancel.set(true);
        let before = calls.get();
        let action = WorkspaceAction::WriteStdin {
            session_id: result.session_id.unwrap(),
            chars: String::new(),
            yield_time_ms: 5_000,
            max_output_tokens: None,
        };
        let ended = execute_with_extensions(
            &session,
            task_id,
            turn_id,
            &action,
            None,
            None,
            Some(&mut gate),
            None,
            false,
            &mut |_| {},
            None,
        )
        .unwrap();
        let ActionExecution::Failed {
            observation: WorkspaceObservation::ProcessFinished { result },
            ..
        } = ended
        else {
            panic!("expected cancelled process from shared dispatch")
        };
        assert_eq!(
            result.outcome,
            crate::ProcessOutcome::Cancelled,
            "{result:?}"
        );
        assert_eq!(calls.get(), before + 1);
        assert!(
            result.cleanup_confirmed && !result.recovery_hold,
            "{result:?}"
        );
    }

    #[cfg(unix)]
    #[cfg_attr(
        target_os = "linux",
        ignore = "native process session qualification requires delegated Linux cgroups and a compatible sandbox host"
    )]
    #[test]
    fn write_stdin_reuses_the_currently_authorized_process_session() {
        use crate::core::task::{TaskState, TurnState};
        use crate::tools::permission_policy::{NetworkPolicy, TaskExecutionPolicy};

        let workspace = tempfile::tempdir().expect("workspace fixture");
        let mut session =
            TaskSession::new_in_workspace(workspace.path()).expect("workspace session");
        let task_id = session.create_task("resume an authorized process").id();
        let turn_id = {
            let task = session.get_task_mut(task_id).expect("task");
            task.transition(TaskState::Running).expect("running task");
            let turn_id = task.create_turn().expect("turn");
            task.transition_turn(turn_id, TurnState::Running)
                .expect("running turn");
            turn_id
        };
        let mut policy = TaskExecutionPolicy::for_approval(ApprovalPolicy::Never);
        policy.network = NetworkPolicy::Enabled;
        session
            .set_task_execution_policy(task_id, policy.clone())
            .expect("install task policy");
        let request = crate::tools::process::HostProcessRequest::new(
            "/bin/sh".into(),
            vec![
                "-c".into(),
                "IFS= read -r line; printf 'authorized:%s\\n' \"$line\"".into(),
            ],
            workspace.path().display().to_string(),
        )
        .expect("process request")
        .with_yield_time_ms(250);
        session
            .authorize_exec_command_once(
                task_id,
                turn_id,
                request.clone(),
                OFFLINE_PROCESS_APPROVAL_LIFETIME,
            )
            .expect("grant exact process request");
        let started = session
            .run_exec_command(task_id, turn_id, &request)
            .expect("start authorized process");
        assert_eq!(
            started.outcome,
            crate::ProcessOutcome::Running,
            "{started:?}"
        );
        let process_id = started.session_id.expect("running process session");

        let action = WorkspaceAction::WriteStdin {
            session_id: process_id,
            chars: "authorized-session-input\n".into(),
            yield_time_ms: 2_000,
            max_output_tokens: None,
        };
        let mut gate = ActionPermissionGate::with_execution_policy(policy, true, None);
        let permission = gate.authorize_for_dispatch(&session, task_id, turn_id, &action, None);
        let resumed = session
            .write_stdin(
                task_id,
                turn_id,
                process_id,
                "authorized-session-input\n",
                2_000,
                None,
            )
            .expect("resume the active process so the fixture is cleaned up");

        assert!(
            permission.is_ok(),
            "active session was re-authorized: {permission:?}"
        );
        assert_eq!(
            resumed.outcome,
            crate::ProcessOutcome::Exited(0),
            "{resumed:?}"
        );
        assert_eq!(resumed.stdout, "authorized:authorized-session-input\n");
        assert!(resumed.cleanup_confirmed, "{resumed:?}");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn read_only_workspace_scope_keeps_exec_command_on_its_approval_and_sandbox_path() {
        use crate::core::task::{TaskState, TurnState};
        use crate::tools::permission_policy::{
            ApprovalPolicy, NetworkPolicy, ProcessResourcePolicy, SandboxMode,
        };

        let workspace = tempfile::tempdir().expect("workspace fixture");
        let mut session =
            TaskSession::new_in_workspace(workspace.path()).expect("workspace session");
        let task_id = session.create_task("read-only sandbox command").id();
        let turn_id = {
            let task = session.get_task_mut(task_id).expect("task");
            task.transition(TaskState::Running).expect("running task");
            let turn_id = task.create_turn().expect("turn");
            task.transition_turn(turn_id, TurnState::Running)
                .expect("running turn");
            turn_id
        };
        let policy = TaskExecutionPolicy {
            approval: ApprovalPolicy::UnlessTrusted,
            sandbox: SandboxMode::ReadOnly,
            windows_sandbox: crate::tools::permission_policy::WindowsSandboxMode::Automatic,
            windows_mxc_allowed: true,
            network: NetworkPolicy::Restricted,
            resources: ProcessResourcePolicy::ReferenceDefaults,
        };
        session
            .set_task_execution_policy(task_id, policy.clone())
            .expect("install read-only policy");
        let action = WorkspaceAction::ExecCommand {
            request: crate::tools::process::HostProcessRequest::new_shell(
                "true".into(),
                None,
                None,
                Some(false),
            )
            .expect("shell request"),
        };
        let prompt_calls = std::cell::Cell::new(0);
        let mut prompt = |_: Uuid, _: Uuid, _: &WorkspaceAction| {
            prompt_calls.set(prompt_calls.get() + 1);
            Ok(true)
        };
        let mut gate =
            ActionPermissionGate::with_execution_policy(policy, false, Some(&mut prompt))
                .with_workspace_reads_only();

        assert!(matches!(
            gate.authorize_for_dispatch(&session, task_id, turn_id, &action, None),
            Ok(None)
        ));
        assert_eq!(prompt_calls.get(), 1);
        assert!(session.exec_command_grant_cancellation(task_id).is_some());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn codex_dangerous_command_review_runs_before_full_access_dispatch() {
        use crate::core::task::{TaskState, TurnState};
        use crate::tools::permission_policy::{
            ApprovalPolicy, GranularApprovalPolicy, NetworkPolicy, ProcessResourcePolicy,
            SandboxMode,
        };

        let cases = [
            (ApprovalPolicy::UnlessTrusted, true, true),
            (ApprovalPolicy::OnRequest, true, true),
            (
                ApprovalPolicy::Granular(GranularApprovalPolicy {
                    sandbox_approval: true,
                    ..GranularApprovalPolicy::default()
                }),
                true,
                true,
            ),
            (
                ApprovalPolicy::Granular(GranularApprovalPolicy::default()),
                true,
                true,
            ),
            (ApprovalPolicy::Never, false, false),
        ];

        for (approval, expected_allow, expect_prompt) in cases {
            let workspace = tempfile::tempdir().expect("workspace fixture");
            let mut session =
                TaskSession::new_in_workspace(workspace.path()).expect("workspace session");
            let task_id = session.create_task("dangerous command review").id();
            let turn_id = {
                let task = session.get_task_mut(task_id).expect("task");
                task.transition(TaskState::Running).expect("running task");
                let turn_id = task.create_turn().expect("turn");
                task.transition_turn(turn_id, TurnState::Running)
                    .expect("running turn");
                turn_id
            };
            let policy = TaskExecutionPolicy {
                approval,
                sandbox: SandboxMode::DangerFullAccess,
                windows_sandbox: crate::tools::permission_policy::WindowsSandboxMode::Automatic,
                windows_mxc_allowed: true,
                network: NetworkPolicy::Enabled,
                resources: ProcessResourcePolicy::ReferenceDefaults,
            };
            session
                .set_task_execution_policy(task_id, policy.clone())
                .expect("install approval policy");
            let action = WorkspaceAction::ExecCommand {
                request: crate::tools::process::HostProcessRequest::new_shell(
                    "rm -f /tmp/rejentt-classifier-fixture".into(),
                    None,
                    Some("bash".into()),
                    Some(false),
                )
                .expect("shell request"),
            };
            let prompt_calls = std::cell::Cell::new(0);
            let mut prompt = |_: Uuid, _: Uuid, _: &WorkspaceAction| {
                prompt_calls.set(prompt_calls.get() + 1);
                Ok(true)
            };
            let mut gate =
                ActionPermissionGate::with_execution_policy(policy, false, Some(&mut prompt));

            let result = gate.authorize_for_dispatch(&session, task_id, turn_id, &action, None);

            assert_eq!(matches!(result, Ok(None)), expected_allow, "{approval:?}");
            assert_eq!(prompt_calls.get() == 1, expect_prompt, "{approval:?}");
            assert!(
                session.exec_command_grant_cancellation(task_id).is_none(),
                "full access uses its separately host-selected route"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn granular_dangerous_review_gates_actual_host_effect() {
        use crate::core::task::{TaskState, TurnState};
        use crate::tools::permission_policy::{ApprovalPolicy, GranularApprovalPolicy};

        for (approval, accept, expected_prompts, effect) in [
            (
                ApprovalPolicy::Granular(GranularApprovalPolicy::default()),
                false,
                1,
                false,
            ),
            (
                ApprovalPolicy::Granular(GranularApprovalPolicy::default()),
                true,
                1,
                true,
            ),
            (ApprovalPolicy::Never, true, 0, false),
        ] {
            let workspace = tempfile::tempdir().expect("workspace fixture");
            let marker = workspace.path().join("fixture");
            std::fs::write(&marker, "disposable fixture").unwrap();
            let mut session = TaskSession::new_in_workspace(workspace.path()).unwrap();
            let task_id = session.create_task("dangerous fixture review").id();
            let turn_id = {
                let task = session.get_task_mut(task_id).unwrap();
                task.transition(TaskState::Running).unwrap();
                let turn_id = task.create_turn().unwrap();
                task.transition_turn(turn_id, TurnState::Running).unwrap();
                turn_id
            };
            let policy = TaskExecutionPolicy::danger_full_access(approval);
            session
                .set_task_execution_policy(task_id, policy.clone())
                .unwrap();
            let request = crate::tools::process::HostProcessRequest::new(
                "rm".into(),
                vec!["-f".into(), "fixture".into()],
                workspace.path().to_string_lossy().into_owned(),
            )
            .unwrap();
            let action = WorkspaceAction::ExecCommand {
                request: request.clone(),
            };
            let calls = std::cell::Cell::new(0);
            let mut prompt = |_: Uuid, _: Uuid, _: &WorkspaceAction| {
                calls.set(calls.get() + 1);
                Ok(accept)
            };
            let mut gate = ActionPermissionGate::with_execution_policy(
                policy.clone(),
                false,
                Some(&mut prompt),
            );
            let authorization =
                gate.authorize_for_dispatch(&session, task_id, turn_id, &action, None);
            assert_eq!(authorization.is_ok(), effect, "{approval:?}");
            if authorization.is_ok() {
                let result = session
                    .run_exec_command(task_id, turn_id, &request)
                    .unwrap();
                assert_eq!(
                    result.outcome,
                    crate::ProcessOutcome::Exited(0),
                    "{result:?}"
                );
                assert!(result.cleanup_confirmed, "{result:?}");
            }
            assert_eq!(calls.get(), expected_prompts);
            assert_eq!(!marker.exists(), effect);
            assert_eq!(session.task_execution_policy(task_id), Some(policy));
        }
    }

    #[cfg(unix)]
    #[test]
    fn unclassified_shell_cannot_borrow_dangerous_review_exception() {
        use crate::tools::permission_policy::{ApprovalPolicy, GranularApprovalPolicy};
        let request = crate::tools::process::HostProcessRequest::new_shell(
            "cmd=printf; $cmd ok".into(),
            None,
            Some("bash".into()),
            Some(false),
        )
        .unwrap();
        assert_eq!(
            request.command_approval_risk(),
            ExecCommandRisk::Unclassified
        );
        let action = WorkspaceAction::ExecCommand {
            request: request.clone(),
        };
        let policy = TaskExecutionPolicy::danger_full_access(ApprovalPolicy::Granular(
            GranularApprovalPolicy::default(),
        ));
        let calls = std::cell::Cell::new(0);
        let mut prompt = |_: Uuid, _: Uuid, _: &WorkspaceAction| {
            calls.set(calls.get() + 1);
            Ok(true)
        };
        let mut gate =
            ActionPermissionGate::with_execution_policy(policy, false, Some(&mut prompt));
        assert_eq!(gate.decide_exec_command(&request), PermissionDecision::Deny);
        assert!(matches!(
            gate.authorize(Uuid::new_v4(), Uuid::new_v4(), &action, None),
            Err(GoalTurnError::PermissionDenied { .. })
        ));
        assert_eq!(calls.get(), 0);
    }

    #[test]
    fn plan_declines_mutation_and_keeps_reads() {
        let id = Uuid::new_v4();
        let mut gate =
            ActionPermissionGate::new(PermissionMode::Ask, false, None).with_workspace_reads_only();
        let path = "plan.txt".into();
        let read = WorkspaceAction::ReadFile { path };
        let write = WorkspaceAction::CreateFile {
            path: "plan.txt".into(),
            contents: "test".into(),
        };
        assert!(gate.authorize(id, id, &read, None).is_ok());
        assert!(matches!(
            gate.authorize(id, id, &write, None),
            Err(GoalTurnError::PermissionDenied { .. })
        ));
        assert!(!gate.allows_automatic_project_guidance());
    }

    #[test]
    fn shared_execution_policy_blocks_escalation_when_approval_is_never() {
        let task_id = Uuid::new_v4();
        let turn_id = Uuid::new_v4();
        let action = WorkspaceAction::OfflineCargoTest { test_filter: None };
        let policy = TaskExecutionPolicy {
            approval: ApprovalPolicy::Never,
            sandbox: crate::tools::permission_policy::SandboxMode::WorkspaceWrite,
            windows_sandbox: crate::tools::permission_policy::WindowsSandboxMode::Automatic,
            windows_mxc_allowed: true,
            network: NetworkPolicy::Restricted,
            resources: ProcessResourcePolicy::ReferenceDefaults,
        };
        let mut gate = ActionPermissionGate::with_execution_policy(policy, true, None);

        assert!(matches!(
            gate.authorize(task_id, turn_id, &action, None),
            Err(GoalTurnError::PermissionDenied { .. })
        ));
    }

    #[test]
    fn sandbox_override_preserves_the_saved_legacy_approval_profile() {
        let task_id = Uuid::new_v4();
        let turn_id = Uuid::new_v4();
        let action = WorkspaceAction::OfflineCargoTest { test_filter: None };
        let mut policy = TaskExecutionPolicy::from_legacy_mode(PermissionMode::RiskBased);
        policy.sandbox = crate::tools::permission_policy::SandboxMode::ReadOnly;
        policy.network = NetworkPolicy::Enabled;
        let mut gate = ActionPermissionGate::with_execution_policy_preserving_legacy_approval(
            policy,
            PermissionMode::RiskBased,
            true,
            None,
        );

        assert_eq!(gate.authorize(task_id, turn_id, &action, None), Ok(()));
    }

    #[test]
    fn build_requires_exact_approval_but_never_allows_processes() {
        let task_id = Uuid::new_v4();
        let turn_id = Uuid::new_v4();
        let allowed = WorkspaceAction::CreateDirectory {
            path: "approved".into(),
        };
        let denied = WorkspaceAction::CreateDirectory {
            path: "denied".into(),
        };
        let mut requests = Vec::new();
        let mut confirm = |task, turn, action: &WorkspaceAction| {
            assert_eq!((task, turn), (task_id, turn_id));
            requests.push(action.clone());
            Ok(action == &allowed && requests.len() == 1)
        };
        let mut gate = ActionPermissionGate::new(PermissionMode::Ask, false, None)
            .with_approved_workspace_build(&mut confirm);
        assert!(gate.authorize(task_id, turn_id, &allowed, None).is_ok());
        assert!(gate.authorize(task_id, turn_id, &allowed, None).is_err());
        assert!(gate.authorize(task_id, turn_id, &denied, None).is_err());
        assert!(gate
            .authorize(
                task_id,
                turn_id,
                &WorkspaceAction::OfflineCargoTest { test_filter: None },
                None
            )
            .is_err());
        assert!(!gate.allows_automatic_project_guidance());
        assert_eq!(requests, [allowed.clone(), allowed, denied]);
    }
    #[test]
    fn auto_workspace_build_only_allows_bounded_registered_file_effects() {
        let id = Uuid::new_v4();
        let mut gate = ActionPermissionGate::new(PermissionMode::Ask, false, None)
            .with_auto_workspace_build(None);
        let path = "file.txt".into();
        let write = WorkspaceAction::CreateFile {
            path,
            contents: "test".into(),
        };
        assert!(gate.authorize(id, id, &write, None).is_ok());
        assert!(gate
            .authorize(
                id,
                id,
                &WorkspaceAction::OfflineCargoTest { test_filter: None },
                None
            )
            .is_err());
        assert!(gate
            .authorize(
                id,
                id,
                &WorkspaceAction::Extension {
                    name: "not-granted".into(),
                    arguments: serde_json::Value::Null
                },
                None
            )
            .is_err());
        assert!(!gate.allows_automatic_project_guidance());
        assert!(gate
            .with_workspace_reads_only()
            .authorize(id, id, &write, None)
            .is_err());
    }
    #[test]
    fn auto_prompts_only_for_risky_workspace_edits_and_denies_outside() {
        let id = Uuid::new_v4();
        let mut requests = Vec::new();
        let mut confirm = |_, _, action: &WorkspaceAction| {
            requests.push(action.clone());
            Ok(true)
        };
        let mut gate = ActionPermissionGate::new(PermissionMode::Ask, false, None)
            .with_auto_workspace_build(Some(&mut confirm));
        let creation = |path: &str| WorkspaceAction::CreateFile {
            path: path.into(),
            contents: "note".into(),
        };
        assert!(gate.authorize(id, id, &creation("notes.txt"), None).is_ok());
        assert!(gate.authorize(id, id, &creation("AGENTS.md"), None).is_ok());
        assert!(gate.authorize(id, id, &creation(".env"), None).is_ok());
        assert!(gate
            .authorize(id, id, &creation("../outside.txt"), None)
            .is_err());
        assert!(gate
            .authorize(id, id, &creation(".git/config"), None)
            .is_err());
        assert_eq!(requests, [creation("AGENTS.md"), creation(".env")]);
    }
}

use super::super::{workspace_action_name, GoalTurnError, WorkspaceAction};
use super::TurnExtensions;
use crate::task_lifecycle::TaskSession;
use crate::tools::permission_policy::{
    classify_registered_operation, decide_exec_command_with_execution_policy,
    decide_with_execution_policy, EffectClass, ExecCommandRisk, PermissionDecision,
    TaskExecutionPolicy,
};
#[cfg(test)]
use crate::tools::permission_policy::{decide, PermissionMode};
use rejentt_execpolicy::{Decision as ExecPolicyDecision, MatchOptions, Policy, RuleMatch};
use std::any::Any;
use std::io;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

const OFFLINE_PROCESS_APPROVAL_LIFETIME: Duration = Duration::from_secs(60);

/// Synchronous host confirmation for one exact task action. The action and both IDs are
/// borrowed only for this dispatch attempt; a successful answer is never retained or reused.
pub(crate) type PermissionPrompt<'a> =
    dyn FnMut(Uuid, Uuid, &WorkspaceAction) -> Result<bool, ()> + 'a;

/// Installs a host-owned interrupt handler for one exact offline process grant and returns an
/// opaque RAII guard that remains alive only until that action dispatch finishes.
pub(crate) type ProcessInterruptRegistrar<'a> =
    dyn FnMut(Arc<AtomicBool>) -> io::Result<Box<dyn Any>> + 'a;

/// Host-owned per-turn action gate. The process capability flag describes whether the embedding
/// has provisioned the inputs used by the offline profiles; TaskSession remains the final grant
/// authority for each process request.
pub(crate) struct ActionPermissionGate<'a> {
    policy: TaskExecutionPolicy,
    /// Host-user command rules evaluated after the command reaches this shared gate. These rules
    /// can change approval only; TaskSession still applies the selected sandbox and resource policy.
    exec_policy: Option<Policy>,
    #[cfg(all(test, target_os = "linux", feature = "explicit-proxy-host-fixture"))]
    qualified_authority: Option<crate::task_lifecycle::QualifiedExecAuthority>,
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
            exec_policy: None,
            #[cfg(all(test, target_os = "linux", feature = "explicit-proxy-host-fixture"))]
            qualified_authority: None,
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
        }
    }

    pub(crate) fn with_exec_policy(mut self, policy: Policy) -> Self {
        self.exec_policy = Some(policy);
        #[cfg(all(test, target_os = "linux", feature = "explicit-proxy-host-fixture"))]
        {
            self.qualified_authority = None;
        }
        self
    }

    #[cfg(all(test, target_os = "linux", feature = "explicit-proxy-host-fixture"))]
    fn with_qualified_exec_policy(
        mut self,
        session: &TaskSession,
        task_id: Uuid,
        turn_id: Uuid,
    ) -> Result<Self, &'static str> {
        let (authority, policy) = session
            .task_qualified_network_rules(task_id, turn_id)
            .ok_or("managed command policy unavailable")?;
        self.exec_policy = Some(policy);
        self.qualified_authority = Some(authority);
        Ok(self)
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

    pub(super) fn authorize(
        &mut self,
        task_id: Uuid,
        turn_id: Uuid,
        action: &WorkspaceAction,
        _extensions: Option<&TurnExtensions<'_>>,
    ) -> Result<(), GoalTurnError> {
        self.authorize_decision(task_id, turn_id, action)
            .map(|_| ())
    }

    pub(super) fn authorize_for_dispatch(
        &mut self,
        session: &TaskSession,
        task_id: Uuid,
        turn_id: Uuid,
        action: &WorkspaceAction,
        extensions: Option<&TurnExtensions<'_>>,
    ) -> Result<Option<Box<dyn Any>>, GoalTurnError> {
        if session
            .task_execution_policy(task_id)
            .is_some_and(|task_policy| task_policy != self.policy)
        {
            return Err(GoalTurnError::PermissionUnavailable {
                action: workspace_action_name(action),
            });
        }
        #[cfg(all(
            not(test),
            target_os = "linux",
            feature = "explicit-proxy-host-fixture"
        ))]
        if session.task_qualified_managed_network_active(task_id) {
            return Err(GoalTurnError::PermissionUnavailable {
                action: workspace_action_name(action),
            });
        }
        #[cfg(all(test, target_os = "linux", feature = "explicit-proxy-host-fixture"))]
        if session.task_qualified_managed_network_active(task_id)
            && (matches!(action, WorkspaceAction::Extension { .. })
                || matches!(action, WorkspaceAction::OfflineReadOnlyExec { request } if request.network() == rejentt_sandbox::NetworkRequirement::RestrictedEgress))
        {
            return Err(GoalTurnError::PermissionUnavailable {
                action: workspace_action_name(action),
            });
        }
        #[cfg(all(test, target_os = "linux", feature = "explicit-proxy-host-fixture"))]
        if session
            .task_qualified_network_rules(task_id, turn_id)
            .map(|(authority, _)| authority)
            .as_ref()
            != self.qualified_authority.as_ref()
            && matches!(
                action,
                WorkspaceAction::ExecCommand { .. } | WorkspaceAction::WriteStdin { .. }
            )
        {
            return Err(GoalTurnError::PermissionUnavailable {
                action: workspace_action_name(action),
            });
        }
        if let WorkspaceAction::ExecCommand { request } = action {
            if session.task_sandbox_mode(task_id)
                == Some(crate::tools::permission_policy::SandboxMode::DangerFullAccess)
            {
                return self
                    .authorize(task_id, turn_id, action, extensions)
                    .map(|()| None);
            }
            let operation = workspace_action_name(action);
            let (_, sandbox_bypass) =
                self.authorize_decision_with_exec_policy(task_id, turn_id, action)?;
            #[cfg(all(test, target_os = "linux", feature = "explicit-proxy-host-fixture"))]
            if let Some(authority) = self.qualified_authority.as_ref() {
                session
                    .authorize_qualified_exec_command_once(
                        task_id,
                        turn_id,
                        request.clone(),
                        OFFLINE_PROCESS_APPROVAL_LIFETIME,
                        authority,
                    )
                    .map_err(|_| GoalTurnError::PermissionUnavailable { action: operation })?;
                return self.register_interrupt_for_exec_command_grant(session, task_id, operation);
            }
            session
                .authorize_exec_command_once(
                    task_id,
                    turn_id,
                    request.clone(),
                    sandbox_bypass,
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
                    self.policy,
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
            #[cfg(all(test, target_os = "linux", feature = "explicit-proxy-host-fixture"))]
            if let Some(authority) = self.qualified_authority.as_ref() {
                session
                    .authorize_qualified_background_interaction_once(
                        task_id,
                        turn_id,
                        *session_id,
                        chars,
                        *yield_time_ms,
                        *max_output_tokens,
                        authority,
                    )
                    .map_err(|_| GoalTurnError::PermissionUnavailable { action: operation })?;
                return Ok(None);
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
                let host_approved = self.authorize_decision(task_id, turn_id, action)?;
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
                let host_approved = self.authorize_decision(task_id, turn_id, action)?;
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
                self.authorize_decision(task_id, turn_id, action)?;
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
                .authorize(task_id, turn_id, action, extensions)
                .map(|()| None),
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
        match registrar(Arc::clone(&cancellation)) {
            Ok(registration) => Ok(Some(registration)),
            Err(_) => {
                cancellation.store(true, std::sync::atomic::Ordering::SeqCst);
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
        match registrar(Arc::clone(&cancellation)) {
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
    ) -> Result<bool, GoalTurnError> {
        self.authorize_decision_with_exec_policy(task_id, turn_id, action)
            .map(|(host_approved, _)| host_approved)
    }

    fn authorize_decision_with_exec_policy(
        &mut self,
        task_id: Uuid,
        turn_id: Uuid,
        action: &WorkspaceAction,
    ) -> Result<(bool, bool), GoalTurnError> {
        use WorkspaceAction;

        // Unsupported actions are inert error reports handled by the dispatcher. Let them reach
        // that path so malformed input and provider failures retain their normal turn outcome.
        if matches!(action, WorkspaceAction::Unsupported { .. }) {
            return Ok((false, false));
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
                        return Ok((false, false));
                    }
                    PermissionDecision::Allow | PermissionDecision::Ask => {}
                }
                let prompt = self.workspace_build_prompt.as_deref_mut().or_else(|| {
                    self.workspace_build_uses_shared_prompt
                        .then_some(self.prompt.as_deref_mut())
                        .flatten()
                });
                if let Some(prompt) = prompt {
                    return match prompt(task_id, turn_id, action) {
                        Ok(true) => Ok((true, false)),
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

        let (decision, sandbox_bypass) = match action {
            WorkspaceAction::ExecCommand { request } => {
                self.decide_exec_command_with_bypass(request)
            }
            _ => (self.decide_action(action, effect), false),
        };
        match decision {
            PermissionDecision::Allow => Ok((false, sandbox_bypass)),
            PermissionDecision::Deny => Err(GoalTurnError::PermissionDenied {
                action: action_name,
            }),
            PermissionDecision::Ask => {
                let prompt = self.prompt.as_deref_mut().ok_or(
                    GoalTurnError::PermissionPromptUnavailable {
                        action: action_name,
                    },
                )?;
                match prompt(task_id, turn_id, action) {
                    Ok(true) => Ok((true, false)),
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
                | EffectClass::McpElicitation => decide_with_execution_policy(self.policy, effect),
                _ => decide(mode, effect),
            };
        }
        decide_with_execution_policy(self.policy, effect)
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
                self.policy,
                ExecCommandRisk::Unclassified,
            );
        }
        self.decide(effect)
    }

    fn decide_exec_command(
        &self,
        request: &crate::tools::process::HostProcessRequest,
    ) -> PermissionDecision {
        self.decide_exec_command_with_bypass(request).0
    }

    fn decide_exec_command_with_bypass(
        &self,
        request: &crate::tools::process::HostProcessRequest,
    ) -> (PermissionDecision, bool) {
        let Some(exec_policy) = self.exec_policy.as_ref() else {
            return (
                decide_exec_command_with_execution_policy(
                    self.policy,
                    request.command_approval_risk(),
                ),
                false,
            );
        };
        let Some(commands) = request.exec_policy_argvs() else {
            return (
                decide_exec_command_with_execution_policy(
                    self.policy,
                    ExecCommandRisk::Unclassified,
                ),
                false,
            );
        };
        let fallback = |command: &[String]| {
            let risk = crate::tools::process::HostProcessRequest::exec_policy_command_approval_risk(
                command,
                commands.origin,
            );
            match decide_exec_command_with_execution_policy(self.policy, risk) {
                PermissionDecision::Allow => ExecPolicyDecision::Allow,
                PermissionDecision::Ask => ExecPolicyDecision::Prompt,
                PermissionDecision::Deny => ExecPolicyDecision::Forbidden,
            }
        };
        let evaluation = exec_policy.check_multiple_with_options(
            commands.commands.iter(),
            &fallback,
            &MatchOptions {
                resolve_host_executables: true,
            },
        );
        let sandbox_bypass = evaluation.decision == ExecPolicyDecision::Allow
            && commands.commands.iter().all(|command| {
                exec_policy
                    .matches_for_command_with_options(
                        command,
                        None,
                        &MatchOptions {
                            resolve_host_executables: true,
                        },
                    )
                    .iter()
                    .any(|rule_match| {
                        matches!(rule_match, RuleMatch::PrefixRuleMatch { decision, .. } if *decision == ExecPolicyDecision::Allow)
                    })
            });
        let decision = match evaluation.decision {
            ExecPolicyDecision::Allow => PermissionDecision::Allow,
            ExecPolicyDecision::Forbidden => PermissionDecision::Deny,
            ExecPolicyDecision::Prompt | ExecPolicyDecision::PromptUser => {
                let prompt_is_rule = evaluation.matched_rules.iter().any(|rule_match| {
                    matches!(rule_match, RuleMatch::PrefixRuleMatch { decision, .. } if *decision == evaluation.decision)
                });
                if prompt_is_rule {
                    // Both prompt kinds obey the configured approval policy.
                    // The callback is the trusted human interaction path.
                    decide_with_execution_policy(self.policy, EffectClass::RulePrompt)
                } else if evaluation.decision == ExecPolicyDecision::Prompt {
                    // The typed fallback already applied the current policy to each segment.
                    PermissionDecision::Ask
                } else {
                    // The current heuristic never emits PromptUser.
                    PermissionDecision::Deny
                }
            }
        };
        (decision, sandbox_bypass)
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
    fn write_stdin_reuses_the_currently_authorized_process_session() {
        use crate::core::task::{TaskState, TurnState};
        use crate::tools::permission_policy::TaskExecutionPolicy;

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
        let policy = TaskExecutionPolicy::for_approval(ApprovalPolicy::Never);
        session
            .set_task_execution_policy(task_id, policy)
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
                true,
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

    #[cfg(target_os = "linux")]
    #[test]
    fn prefix_allow_skips_prompt_and_creates_a_scoped_exec_grant() {
        use crate::core::task::{TaskState, TurnState};
        use crate::tools::permission_policy::{
            ApprovalPolicy, NetworkPolicy, ProcessResourcePolicy, SandboxMode,
        };

        let workspace = tempfile::tempdir().expect("workspace fixture");
        let mut session =
            TaskSession::new_in_workspace(workspace.path()).expect("workspace session");
        let task_id = session.create_task("sandboxed command authorization").id();
        let turn_id = {
            let task = session.get_task_mut(task_id).expect("task");
            task.transition(TaskState::Running).expect("running task");
            let turn_id = task.create_turn().expect("turn");
            task.transition_turn(turn_id, TurnState::Running)
                .expect("running turn");
            turn_id
        };
        let policy = TaskExecutionPolicy {
            approval: ApprovalPolicy::OnRequest,
            sandbox: SandboxMode::WorkspaceWrite,
            windows_sandbox: crate::tools::permission_policy::WindowsSandboxMode::Automatic,
            windows_mxc_allowed: true,
            network: NetworkPolicy::Restricted,
            resources: ProcessResourcePolicy::ReferenceDefaults,
        };
        session
            .set_task_execution_policy(task_id, policy)
            .expect("on-request policy");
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
        let mut exec_policy = Policy::empty();
        exec_policy
            .add_prefix_rule(&["true".into()], ExecPolicyDecision::Allow)
            .expect("valid prefix rule");
        let mut gate =
            ActionPermissionGate::with_execution_policy(policy, false, Some(&mut prompt))
                .with_exec_policy(exec_policy);

        let result = gate.authorize_for_dispatch(&session, task_id, turn_id, &action, None);

        assert!(matches!(result, Ok(None)));
        assert_eq!(prompt_calls.get(), 0);
        assert!(session.exec_command_grant_cancellation(task_id).is_some());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn codex_approval_modes_control_sandboxed_exec_before_one_shot_grant() {
        use crate::core::task::{TaskState, TurnState};
        use crate::tools::permission_policy::{
            ApprovalPolicy, GranularApprovalPolicy, NetworkPolicy, ProcessResourcePolicy,
            SandboxMode,
        };

        let cases = [
            (ApprovalPolicy::UnlessTrusted, true, true),
            (ApprovalPolicy::OnRequest, true, false),
            (
                ApprovalPolicy::Granular(GranularApprovalPolicy {
                    sandbox_approval: true,
                    ..GranularApprovalPolicy::default()
                }),
                true,
                false,
            ),
            (
                ApprovalPolicy::Granular(GranularApprovalPolicy::default()),
                true,
                false,
            ),
            (ApprovalPolicy::Never, true, false),
        ];

        for (approval, expected_allow, expect_prompt) in cases {
            let workspace = tempfile::tempdir().expect("workspace fixture");
            let mut session =
                TaskSession::new_in_workspace(workspace.path()).expect("workspace session");
            let task_id = session.create_task("approval policy command").id();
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
                sandbox: SandboxMode::WorkspaceWrite,
                windows_sandbox: crate::tools::permission_policy::WindowsSandboxMode::Automatic,
                windows_mxc_allowed: true,
                network: NetworkPolicy::Restricted,
                resources: ProcessResourcePolicy::ReferenceDefaults,
            };
            session
                .set_task_execution_policy(task_id, policy)
                .expect("install approval policy");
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
                ActionPermissionGate::with_execution_policy(policy, false, Some(&mut prompt));

            let result = gate.authorize_for_dispatch(&session, task_id, turn_id, &action, None);

            assert_eq!(matches!(result, Ok(None)), expected_allow, "{approval:?}");
            assert_eq!(prompt_calls.get() == 1, expect_prompt, "{approval:?}");
            assert_eq!(
                session.exec_command_grant_cancellation(task_id).is_some(),
                expected_allow,
                "only an allowed decision receives an exact sandbox grant: {approval:?}"
            );
        }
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
            .set_task_execution_policy(task_id, policy)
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
                .set_task_execution_policy(task_id, policy)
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
            session.set_task_execution_policy(task_id, policy).unwrap();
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
            let mut gate =
                ActionPermissionGate::with_execution_policy(policy, false, Some(&mut prompt));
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
        assert_eq!(
            gate.decide_exec_command_with_bypass(&request),
            (PermissionDecision::Deny, false)
        );
        assert!(matches!(
            gate.authorize(Uuid::new_v4(), Uuid::new_v4(), &action, None),
            Err(GoalTurnError::PermissionDenied { .. })
        ));
        assert_eq!(calls.get(), 0);
    }

    #[test]
    fn explicit_rule_prompts_obey_current_approval_policy() {
        use crate::tools::permission_policy::{
            ApprovalPolicy, GranularApprovalPolicy, NetworkPolicy, ProcessResourcePolicy,
            SandboxMode,
        };
        for rule in [
            ExecPolicyDecision::Prompt,
            ExecPolicyDecision::PromptUser,
            ExecPolicyDecision::Forbidden,
        ] {
            for (approval, enabled) in [
                (ApprovalPolicy::Never, false),
                (
                    ApprovalPolicy::Granular(GranularApprovalPolicy::default()),
                    false,
                ),
                (
                    ApprovalPolicy::Granular(GranularApprovalPolicy {
                        rules: true,
                        ..GranularApprovalPolicy::default()
                    }),
                    true,
                ),
            ] {
                let policy = TaskExecutionPolicy {
                    approval,
                    sandbox: SandboxMode::WorkspaceWrite,
                    windows_sandbox: crate::tools::permission_policy::WindowsSandboxMode::Automatic,
                    windows_mxc_allowed: true,
                    network: NetworkPolicy::Restricted,
                    resources: ProcessResourcePolicy::ReferenceDefaults,
                };
                let request = crate::tools::process::HostProcessRequest::new(
                    "printf".into(),
                    vec!["ok".into()],
                    std::env::temp_dir().to_string_lossy().into_owned(),
                )
                .unwrap();
                let action = WorkspaceAction::ExecCommand {
                    request: request.clone(),
                };
                let mut rules = Policy::empty();
                rules.add_prefix_rule(&["printf".into()], rule).unwrap();
                let calls = std::cell::Cell::new(0);
                let mut prompt = |_: Uuid, _: Uuid, _: &WorkspaceAction| {
                    calls.set(calls.get() + 1);
                    Ok(true)
                };
                let mut gate =
                    ActionPermissionGate::with_execution_policy(policy, false, Some(&mut prompt))
                        .with_exec_policy(rules);
                let expected = enabled && rule != ExecPolicyDecision::Forbidden;
                assert_eq!(
                    gate.decide_exec_command_with_bypass(&request),
                    (
                        if expected {
                            PermissionDecision::Ask
                        } else {
                            PermissionDecision::Deny
                        },
                        false
                    )
                );
                assert_eq!(
                    gate.authorize(Uuid::new_v4(), Uuid::new_v4(), &action, None)
                        .is_ok(),
                    expected
                );
                assert_eq!(calls.get(), usize::from(expected));
            }
        }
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
    fn codex_prefix_rules_control_approval_without_changing_sandbox_or_resources() {
        use crate::tools::permission_policy::{
            ApprovalPolicy, NetworkPolicy, ProcessResourcePolicy, SandboxMode,
        };
        use rejentt_execpolicy::{Decision, Policy};

        let task_policy = TaskExecutionPolicy {
            approval: ApprovalPolicy::OnRequest,
            sandbox: SandboxMode::WorkspaceWrite,
            windows_sandbox: crate::tools::permission_policy::WindowsSandboxMode::Automatic,
            windows_mxc_allowed: true,
            network: NetworkPolicy::Restricted,
            resources: ProcessResourcePolicy::ReferenceDefaults,
        };
        let action = WorkspaceAction::ExecCommand {
            request: crate::tools::process::HostProcessRequest::new(
                "printf".into(),
                vec!["ok".into()],
                std::env::temp_dir().to_string_lossy().into_owned(),
            )
            .expect("command request"),
        };
        let decisions = [
            (Decision::Allow, PermissionDecision::Allow, true),
            (Decision::Prompt, PermissionDecision::Ask, false),
            (Decision::Forbidden, PermissionDecision::Deny, false),
        ];
        for (rule_decision, expected, expected_sandbox_bypass) in decisions {
            let mut policy = Policy::empty();
            policy
                .add_prefix_rule(&["printf".into()], rule_decision)
                .expect("valid rule");
            let gate = ActionPermissionGate::with_execution_policy(task_policy, false, None)
                .with_exec_policy(policy);
            let (decision, sandbox_bypass) = gate.decide_exec_command_with_bypass(match &action {
                WorkspaceAction::ExecCommand { request } => request,
                _ => unreachable!("exec action"),
            });
            assert_eq!(decision, expected);
            assert_eq!(sandbox_bypass, expected_sandbox_bypass);
            assert_eq!(gate.policy.sandbox, SandboxMode::WorkspaceWrite);
            assert_eq!(gate.policy.network, NetworkPolicy::Restricted);
            assert_eq!(
                gate.policy.resources,
                ProcessResourcePolicy::ReferenceDefaults
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn every_lowered_command_segment_needs_an_explicit_allow_to_bypass() {
        use crate::tools::permission_policy::{
            ApprovalPolicy, NetworkPolicy, ProcessResourcePolicy, SandboxMode,
        };
        use rejentt_execpolicy::{Decision, Policy};

        let policy = TaskExecutionPolicy {
            approval: ApprovalPolicy::OnRequest,
            sandbox: SandboxMode::WorkspaceWrite,
            windows_sandbox: crate::tools::permission_policy::WindowsSandboxMode::Automatic,
            windows_mxc_allowed: true,
            network: NetworkPolicy::Restricted,
            resources: ProcessResourcePolicy::ReferenceDefaults,
        };
        let request = crate::tools::process::HostProcessRequest::new_shell(
            "printf ok && touch target".into(),
            None,
            Some("bash".into()),
            Some(false),
        )
        .expect("shell request");
        let commands = request.exec_policy_argvs().expect("policy argv");
        assert_eq!(commands.commands.len(), 2);

        let mut exec_policy = Policy::empty();
        exec_policy
            .add_prefix_rule(&commands.commands[0], Decision::Allow)
            .expect("first explicit allow");
        let gate = ActionPermissionGate::with_execution_policy(policy, false, None)
            .with_exec_policy(exec_policy);
        let (decision, sandbox_bypass) = gate.decide_exec_command_with_bypass(&request);
        assert_eq!(decision, PermissionDecision::Allow);
        assert!(
            !sandbox_bypass,
            "a heuristic allow for one segment is insufficient"
        );

        let mut exec_policy = Policy::empty();
        for command in commands.commands {
            exec_policy
                .add_prefix_rule(&command, Decision::Allow)
                .expect("explicit allow for every segment");
        }
        let gate = ActionPermissionGate::with_execution_policy(policy, false, None)
            .with_exec_policy(exec_policy);
        let (decision, sandbox_bypass) = gate.decide_exec_command_with_bypass(&request);
        assert_eq!(decision, PermissionDecision::Allow);
        assert!(sandbox_bypass);
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn explicit_execpolicy_allow_runs_one_exact_request_outside_the_managed_sandbox() {
        use crate::core::task::{TaskState, TurnState};
        use crate::tools::permission_policy::{
            ApprovalPolicy, NetworkPolicy, ProcessResourcePolicy, SandboxMode,
        };
        use rejentt_execpolicy::{Decision, Policy};

        let root = tempfile::tempdir().expect("temporary root");
        let workspace = root.path().join("workspace");
        std::fs::create_dir(&workspace).expect("workspace directory");
        let outside_marker = root.path().join("outside-managed-sandbox");
        #[cfg(unix)]
        let request = crate::tools::process::HostProcessRequest::new_direct_argv(
            "touch".into(),
            vec![outside_marker.to_string_lossy().into_owned()],
            Some(workspace.to_string_lossy().into_owned()),
        )
        .expect("direct process request");
        #[cfg(windows)]
        let request = {
            let path = outside_marker.to_string_lossy().replace('\'', "''");
            let script = format!("New-Item -ItemType File -Force -LiteralPath '{path}' | Out-Null");
            crate::tools::process::HostProcessRequest::new_direct_argv(
                "powershell.exe".into(),
                vec![
                    "-NoProfile".into(),
                    "-NonInteractive".into(),
                    "-Command".into(),
                    script,
                ],
                Some(workspace.to_string_lossy().into_owned()),
            )
            .expect("direct process request")
        };

        let mut session = TaskSession::new_in_workspace(&workspace).expect("workspace session");
        let task_id = session.create_task("explicit command rule bypass").id();
        let turn_id = {
            let task = session.get_task_mut(task_id).expect("task");
            task.transition(TaskState::Running).expect("running task");
            let turn_id = task.create_turn().expect("turn");
            task.transition_turn(turn_id, TurnState::Running)
                .expect("running turn");
            turn_id
        };
        let task_policy = TaskExecutionPolicy {
            approval: ApprovalPolicy::OnRequest,
            sandbox: SandboxMode::WorkspaceWrite,
            windows_sandbox: crate::tools::permission_policy::WindowsSandboxMode::Automatic,
            windows_mxc_allowed: true,
            network: NetworkPolicy::Restricted,
            resources: ProcessResourcePolicy::ReferenceDefaults,
        };
        session
            .set_task_execution_policy(task_id, task_policy)
            .expect("install task policy");
        let commands = request.exec_policy_argvs().expect("policy argv");
        let mut exec_policy = Policy::empty();
        for command in commands.commands {
            exec_policy
                .add_prefix_rule(&command, Decision::Allow)
                .expect("trusted explicit allow");
        }
        let action = WorkspaceAction::ExecCommand {
            request: request.clone(),
        };
        let mut gate = ActionPermissionGate::with_execution_policy(task_policy, false, None)
            .with_exec_policy(exec_policy);

        gate.authorize_for_dispatch(&session, task_id, turn_id, &action, None)
            .expect("the explicit host rule authorizes this exact request");
        let result = session
            .run_exec_command(task_id, turn_id, &request)
            .expect("run authorized process");

        assert_eq!(
            result.outcome,
            crate::ProcessOutcome::Exited(0),
            "{result:?}"
        );
        assert_eq!(
            result.profile,
            crate::ProcessExecutionProfile::DangerFullAccessExecCommandV1
        );
        assert!(outside_marker.is_file());
        assert_eq!(session.task_execution_policy(task_id), Some(task_policy));
        let replay = session
            .run_exec_command(task_id, turn_id, &request)
            .expect("replay is a typed denied result");
        assert_eq!(replay.outcome, crate::ProcessOutcome::Denied);
    }

    #[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
    fn managed_task_fixture(
        workspace: &std::path::Path,
        owner: &std::path::Path,
    ) -> (
        TaskSession,
        Uuid,
        Uuid,
        crate::tools::permission_policy::TaskExecutionPolicy,
        std::path::PathBuf,
    ) {
        use crate::core::task::{TaskState, TurnState};
        use crate::tools::permission_policy::{SandboxMode, TaskExecutionPolicy};
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(owner, fs::Permissions::from_mode(0o700)).unwrap();
        let mut session = TaskSession::new_in_workspace(workspace).unwrap();
        let task_id = session.create_task("qualified managed network").id();
        let turn_id = {
            let task = session.get_task_mut(task_id).unwrap();
            task.transition(TaskState::Running).unwrap();
            let turn_id = task.create_turn().unwrap();
            task.transition_turn(turn_id, TurnState::Running).unwrap();
            turn_id
        };
        let config = owner.join("config.toml");
        fs::write(&config, "[features.network_proxy]\nenabled = true\n").unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();
        let rules = owner.join("rules");
        fs::create_dir(&rules).unwrap();
        fs::set_permissions(&rules, fs::Permissions::from_mode(0o700)).unwrap();
        let rules_file = rules.join("owner.rules");
        fs::write(
            &rules_file,
            r#"prefix_rule(pattern = ["/usr/bin/python3"], decision = "allow")
network_rule(host = "127.0.0.1", protocol = "http", decision = "allow")
network_rule(host = "127.0.0.2", protocol = "http", decision = "deny")"#,
        )
        .unwrap();
        fs::set_permissions(&rules_file, fs::Permissions::from_mode(0o600)).unwrap();
        let policy = TaskExecutionPolicy {
            sandbox: SandboxMode::WorkspaceWrite,
            ..TaskExecutionPolicy::default()
        };
        (session, task_id, turn_id, policy, config)
    }

    #[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
    #[test]
    fn managed_task_approval_never_grants_bypass_and_policy_change_revokes_exact_grant() {
        use crate::tools::permission_policy::{NetworkPolicy, SandboxMode};
        let workspace = crate::test_support::TempDir::with_prefix("managed-task-workspace-");
        let owner = crate::test_support::TempDir::with_prefix("managed-task-owner-");
        let (session, task_id, turn_id, policy, config) =
            managed_task_fixture(workspace.path(), owner.path());
        let _rules = session
            .set_task_qualified_network_policy_from_owner_settings(task_id, policy, &config)
            .unwrap();
        assert!(session.task_qualified_managed_network_active(task_id));
        let request = crate::tools::process::HostProcessRequest::new_direct_argv(
            "/usr/bin/python3".into(),
            vec!["-c".into(), "print(42)".into()],
            Some(workspace.path().display().to_string()),
        )
        .unwrap();
        // Explicit caller bypass is rejected centrally, even if a command rule would allow it.
        assert!(session
            .authorize_exec_command_once(
                task_id,
                turn_id,
                request.clone(),
                true,
                std::time::Duration::from_secs(30)
            )
            .is_err());
        let mut gate = ActionPermissionGate::with_execution_policy(policy, false, None)
            .with_qualified_exec_policy(&session, task_id, turn_id)
            .unwrap();
        assert!(gate.decide_exec_command_with_bypass(&request).1);
        let extension = WorkspaceAction::Extension {
            name: "unenforced".into(),
            arguments: serde_json::json!({}),
        };
        assert!(gate
            .authorize_for_dispatch(&session, task_id, turn_id, &extension, None)
            .is_err());
        let fixed_connect = rejentt_sandbox::OfflineReadOnlyExecRequest::new_managed_connect(
            rejentt_sandbox::SandboxExecutable::Cargo,
            vec!["test".into(), "--offline".into(), "--locked".into()],
            ".",
            "example.com",
            443,
        )
        .unwrap();
        let fixed_action = WorkspaceAction::OfflineReadOnlyExec {
            request: fixed_connect.clone(),
        };
        assert!(gate
            .authorize_for_dispatch(&session, task_id, turn_id, &fixed_action, None)
            .is_err());
        let fixed_result = session
            .run_offline_read_only_exec(task_id, turn_id, &fixed_connect)
            .unwrap();
        assert_eq!(fixed_result.outcome, crate::ProcessOutcome::Denied);

        let action = WorkspaceAction::ExecCommand {
            request: request.clone(),
        };
        gate.authorize_for_dispatch(&session, task_id, turn_id, &action, None)
            .unwrap();
        let old = session.exec_command_grant_cancellation(task_id).unwrap();
        // Reinstalling an identical policy preserves the existing exact grant.
        session
            .set_task_qualified_network_policy_from_owner_settings(task_id, policy, &config)
            .unwrap();
        assert!(!old.load(std::sync::atomic::Ordering::SeqCst));
        assert!(session.exec_command_grant_cancellation(task_id).is_some());
        for sandbox in [SandboxMode::DangerFullAccess, SandboxMode::ExternalSandbox] {
            assert!(session
                .set_task_execution_policy(
                    task_id,
                    crate::tools::permission_policy::TaskExecutionPolicy { sandbox, ..policy }
                )
                .is_err());
        }
        assert!(session
            .set_task_execution_policy(
                task_id,
                crate::tools::permission_policy::TaskExecutionPolicy {
                    network: NetworkPolicy::Enabled,
                    ..policy
                }
            )
            .is_err());
        // Same ordinary execution profile, different managed traffic rule snapshot.
        std::fs::write(
            owner.path().join("rules/owner.rules"),
            r#"prefix_rule(pattern = ["/usr/bin/python3"], decision = "allow")
network_rule(host = "127.0.0.1", protocol = "http", decision = "deny")"#,
        )
        .unwrap();
        session
            .set_task_qualified_network_policy_from_owner_settings(task_id, policy, &config)
            .unwrap();
        assert!(old.load(std::sync::atomic::Ordering::SeqCst));
        assert!(session.exec_command_grant_cancellation(task_id).is_none());
        assert!(gate
            .authorize_for_dispatch(&session, task_id, turn_id, &action, None)
            .is_err());
        let result = session
            .run_exec_command(task_id, turn_id, &request)
            .unwrap();
        assert_eq!(result.outcome, crate::ProcessOutcome::Denied);
        let mut new_gate = ActionPermissionGate::with_execution_policy(policy, false, None)
            .with_qualified_exec_policy(&session, task_id, turn_id)
            .unwrap();
        new_gate
            .authorize_for_dispatch(&session, task_id, turn_id, &action, None)
            .unwrap();
        let current = session.exec_command_grant_cancellation(task_id).unwrap();
        std::fs::write(
            &config,
            "[features.network_proxy]\nenabled = true\nunknown = true\n",
        )
        .unwrap();
        assert!(session
            .set_task_qualified_network_policy_from_owner_settings(task_id, policy, &config)
            .is_err());
        assert!(current.load(std::sync::atomic::Ordering::SeqCst));
        assert!(session.task_qualified_managed_network_active(task_id));
        assert!(session.exec_command_grant_cancellation(task_id).is_none());
        assert!(new_gate
            .authorize_for_dispatch(&session, task_id, turn_id, &action, None)
            .is_err());
    }

    #[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
    #[test]
    fn qualified_gate_and_grant_are_bound_to_task_turn_and_exact_rule_snapshot() {
        use crate::core::task::{TaskState, TurnState};
        use crate::tools::permission_policy::{
            ProcessResourceLimits, ProcessResourcePolicy, TaskExecutionPolicy,
        };
        use std::os::unix::fs::PermissionsExt;
        let workspace = crate::test_support::TempDir::with_prefix("managed-cross-task-workspace-");
        let owner = crate::test_support::TempDir::with_prefix("managed-cross-task-owner-");
        let (mut session, first, first_turn, policy, config) =
            managed_task_fixture(workspace.path(), owner.path());
        session
            .set_task_qualified_network_policy_from_owner_settings(first, policy, &config)
            .unwrap();
        let authority = session
            .task_qualified_network_rules(first, first_turn)
            .unwrap()
            .0;
        let mut first_gate = ActionPermissionGate::with_execution_policy(policy, false, None)
            .with_qualified_exec_policy(&session, first, first_turn)
            .unwrap();
        let second = session.create_task("second managed policy").id();
        let task = session.get_task_mut(second).unwrap();
        task.transition(TaskState::Running).unwrap();
        let second_turn = task.create_turn().unwrap();
        task.transition_turn(second_turn, TurnState::Running)
            .unwrap();
        let second_owner = crate::test_support::TempDir::with_prefix("managed-cross-task-owner-b-");
        std::fs::set_permissions(second_owner.path(), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        let second_config = second_owner.path().join("config.toml");
        std::fs::write(&second_config, "[features.network_proxy]\nenabled = true\n").unwrap();
        std::fs::set_permissions(&second_config, std::fs::Permissions::from_mode(0o600)).unwrap();
        let rules = second_owner.path().join("rules");
        std::fs::create_dir(&rules).unwrap();
        std::fs::set_permissions(&rules, std::fs::Permissions::from_mode(0o700)).unwrap();
        let rules = rules.join("owner.rules");
        std::fs::write(
            &rules,
            r#"prefix_rule(pattern = ["/usr/bin/python3"], decision = "forbidden")
network_rule(host = "127.0.0.1", protocol = "http", decision = "deny")"#,
        )
        .unwrap();
        std::fs::set_permissions(&rules, std::fs::Permissions::from_mode(0o600)).unwrap();
        session
            .set_task_qualified_network_policy_from_owner_settings(second, policy, &second_config)
            .unwrap();
        let request = crate::tools::process::HostProcessRequest::new_direct_argv(
            "/usr/bin/python3".into(),
            vec!["-c".into(), "print(42)".into()],
            None,
        )
        .unwrap();
        let action = WorkspaceAction::ExecCommand {
            request: request.clone(),
        };
        assert!(first_gate
            .authorize_for_dispatch(&session, second, second_turn, &action, None)
            .is_err());
        assert!(session
            .authorize_qualified_exec_command_once(
                second,
                second_turn,
                request.clone(),
                Duration::from_secs(30),
                &authority
            )
            .is_err());
        let mut second_gate = ActionPermissionGate::with_execution_policy(policy, false, None)
            .with_qualified_exec_policy(&session, second, second_turn)
            .unwrap();
        assert!(second_gate
            .authorize_for_dispatch(&session, second, second_turn, &action, None)
            .is_err());
        assert!(session.exec_command_grant_cancellation(second).is_none());
        first_gate
            .authorize_for_dispatch(&session, first, first_turn, &action, None)
            .unwrap();
        let prior = session.exec_command_grant_cancellation(first).unwrap();
        let invalid = TaskExecutionPolicy {
            resources: ProcessResourcePolicy::HostSelected(ProcessResourceLimits {
                timeout_ms: Some(0),
                ..Default::default()
            }),
            ..policy
        };
        assert!(session
            .set_task_qualified_network_policy_from_owner_settings(first, invalid, &config)
            .is_err());
        assert!(prior.load(std::sync::atomic::Ordering::SeqCst));
        assert!(session.exec_command_grant_cancellation(first).is_none());
        assert!(first_gate
            .authorize_for_dispatch(&session, first, first_turn, &action, None)
            .is_err());
        assert_eq!(
            session
                .run_exec_command(first, first_turn, &request)
                .unwrap()
                .outcome,
            crate::ProcessOutcome::Denied
        );
    }

    #[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
    #[test]
    fn qualified_managed_background_retains_identity_and_requires_fresh_exact_current_approval() {
        use crate::core::task::{TaskState, TurnOutcome, TurnState};
        use crate::tools::permission_policy::ApprovalPolicy;
        use std::sync::atomic::AtomicBool;
        let workspace = crate::test_support::TempDir::with_prefix("managed-bg-workspace-");
        let owner = crate::test_support::TempDir::with_prefix("managed-bg-owner-");
        let (mut session, first, first_turn, mut policy, config) =
            managed_task_fixture(workspace.path(), owner.path());
        policy.approval = ApprovalPolicy::UnlessTrusted;
        session.close_processes_on_retained_turn_end();
        let controller = session
            .load_qualified_background_controller(policy, &config)
            .unwrap();
        assert!(session
            .prepare_qualified_retained_background_access(policy, true, controller)
            .unwrap()
            .is_empty());
        session
            .set_task_qualified_network_policy_from_owner_settings(first, policy, &config)
            .unwrap();
        let id = session.insert_controlled_managed_background_process(
            first,
            first_turn,
            Arc::new(AtomicBool::new(true)),
        );
        assert!(session
            .retain_completed_turn_processes(first, first_turn)
            .unwrap());
        session
            .complete_turn(
                first,
                first_turn,
                TurnOutcome::Success {
                    result: "retained".into(),
                },
            )
            .unwrap();
        session
            .get_task_mut(first)
            .unwrap()
            .transition(TaskState::Succeeded)
            .unwrap();
        // Rebuild from the same private config; fingerprint equality preserves original Arc/route.
        let controller = session
            .load_qualified_background_controller(policy, &config)
            .unwrap();
        assert!(session
            .prepare_qualified_retained_background_access(policy, true, controller)
            .unwrap()
            .is_empty());
        let next = session.create_task("collect managed background").id();
        let task = session.get_task_mut(next).unwrap();
        task.transition(TaskState::Running).unwrap();
        let next_turn = task.create_turn().unwrap();
        task.transition_turn(next_turn, TurnState::Running).unwrap();
        assert!(session.set_task_execution_policy(next, policy).is_err());
        session
            .set_task_qualified_network_policy_from_owner_settings(next, policy, &config)
            .unwrap();
        assert!(session.background_interaction_available(next, next_turn, id));
        assert!(!session.process_session_is_authorized(next, next_turn, id));
        assert_eq!(
            session
                .write_stdin(next, next_turn, id, "unapproved\n", 1000, None)
                .unwrap()
                .outcome,
            crate::ProcessOutcome::Denied
        );
        assert!(session
            .authorize_background_interaction_once(next, next_turn, id, "unapproved\n", 1000, None)
            .is_err());
        let collect = WorkspaceAction::WriteStdin {
            session_id: id,
            chars: String::new(),
            yield_time_ms: 100,
            max_output_tokens: None,
        };
        let calls = std::cell::Cell::new(0);
        let mut approve = |task, turn, action: &WorkspaceAction| {
            assert_eq!((task, turn), (next, next_turn));
            assert!(matches!(action,WorkspaceAction::WriteStdin{chars,..} if chars=="approved\n"));
            calls.set(calls.get() + 1);
            Ok(true)
        };
        let mut gate =
            ActionPermissionGate::with_execution_policy(policy, false, Some(&mut approve))
                .with_qualified_exec_policy(&session, next, next_turn)
                .unwrap();
        gate.authorize_for_dispatch(&session, next, next_turn, &collect, None)
            .unwrap();
        assert_eq!(
            calls.get(),
            0,
            "collecting already-authorized output must not prompt"
        );
        assert_eq!(
            session
                .write_stdin(next, next_turn, id, "", 100, None)
                .unwrap()
                .outcome,
            crate::ProcessOutcome::Running
        );
        let action = WorkspaceAction::WriteStdin {
            session_id: id,
            chars: "approved\n".into(),
            yield_time_ms: 1000,
            max_output_tokens: None,
        };
        gate.authorize_for_dispatch(&session, next, next_turn, &action, None)
            .unwrap();
        assert_eq!(calls.get(), 1);
        assert_eq!(
            session
                .write_stdin(next, next_turn, id, "changed\n", 1000, None)
                .unwrap()
                .outcome,
            crate::ProcessOutcome::Denied
        );
        assert_eq!(
            session
                .write_stdin(next, next_turn, id, "approved\n", 1000, None)
                .unwrap()
                .outcome,
            crate::ProcessOutcome::Denied
        );
        gate.authorize_for_dispatch(&session, next, next_turn, &action, None)
            .unwrap();
        assert_eq!(calls.get(), 2);
        let terminal = session
            .write_stdin(next, next_turn, id, "approved\n", 1000, None)
            .unwrap();
        assert_eq!(
            terminal.outcome,
            crate::ProcessOutcome::Exited(0),
            "{terminal:?}"
        );
        assert!(terminal.stdout.contains("accepted:approved"));
        assert!(terminal.cleanup_confirmed && !terminal.recovery_hold);
        assert!(session.retained_background_entries().unwrap().is_empty());
    }

    #[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
    #[test]
    fn qualified_managed_background_reload_between_preflight_and_task_install_revokes_origin() {
        use crate::core::task::{TaskState, TurnOutcome, TurnState};
        use std::sync::atomic::AtomicBool;
        let workspace = crate::test_support::TempDir::with_prefix("managed-bg-race-workspace-");
        let owner = crate::test_support::TempDir::with_prefix("managed-bg-race-owner-");
        let (mut session, first, first_turn, policy, config) =
            managed_task_fixture(workspace.path(), owner.path());
        session.close_processes_on_retained_turn_end();
        let controller = session
            .load_qualified_background_controller(policy, &config)
            .unwrap();
        session
            .prepare_qualified_retained_background_access(policy, true, controller)
            .unwrap();
        session
            .set_task_qualified_network_policy_from_owner_settings(first, policy, &config)
            .unwrap();
        let origin = session.task_cancellation_flag(first).unwrap();
        let id = session.insert_controlled_managed_background_process(
            first,
            first_turn,
            Arc::new(AtomicBool::new(true)),
        );
        assert!(session
            .retain_completed_turn_processes(first, first_turn)
            .unwrap());
        session
            .complete_turn(
                first,
                first_turn,
                TurnOutcome::Success {
                    result: "retained".into(),
                },
            )
            .unwrap();
        session
            .get_task_mut(first)
            .unwrap()
            .transition(TaskState::Succeeded)
            .unwrap();
        let controller = session
            .load_qualified_background_controller(policy, &config)
            .unwrap();
        assert!(session
            .prepare_qualified_retained_background_access(policy, true, controller)
            .unwrap()
            .is_empty());
        let next = session.create_task("new current task").id();
        let task = session.get_task_mut(next).unwrap();
        task.transition(TaskState::Running).unwrap();
        let next_turn = task.create_turn().unwrap();
        task.transition_turn(next_turn, TurnState::Running).unwrap();
        // Owner source changed after preflight but before current model authority.
        std::fs::write(
            &config,
            "[features.network_proxy]\nenabled = true\ndomains = { '1.1.1.1' = 'deny' }\n",
        )
        .unwrap();
        assert!(session
            .set_task_qualified_network_policy_from_owner_settings(next, policy, &config)
            .is_err());
        assert!(origin.load(std::sync::atomic::Ordering::SeqCst));
        assert!(!session.background_interaction_available(next, next_turn, id));
        let closed = session.close_retained_background(None).unwrap();
        assert_eq!(closed.len(), 1);
        assert_eq!(closed[0].outcome, crate::ProcessOutcome::Cancelled);
        assert!(closed[0].cleanup_confirmed && !closed[0].recovery_hold);
    }

    #[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
    #[test]
    #[ignore = "strict actual native Linux qualification through TaskSession; unavailable hosts must fail"]
    fn real_linux_managed_tasksession_loads_owner_policy_and_enforces_route() {
        run_native_managed_tasksession_route(false);
    }

    #[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
    #[test]
    #[ignore = "strict actual native Linux managed route retained across turns; unavailable hosts must fail"]
    fn real_linux_managed_tasksession_retains_route_across_build_turns() {
        run_native_managed_tasksession_route(true);
    }

    #[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
    fn run_native_managed_tasksession_route(cross_turn: bool) {
        use crate::core::task::{TaskState, TurnOutcome, TurnState};
        use std::io::{Read, Write};
        use std::net::{Ipv4Addr, TcpListener};
        use std::time::{Duration, Instant};
        let workspace = crate::test_support::TempDir::with_prefix("managed-task-native-workspace-");
        let owner = crate::test_support::TempDir::with_prefix("managed-task-native-owner-");
        let (mut session, mut task_id, mut turn_id, policy, config) =
            managed_task_fixture(workspace.path(), owner.path());
        if cross_turn {
            session.close_processes_on_retained_turn_end();
            let controller = session
                .load_qualified_background_controller(policy, &config)
                .unwrap();
            assert!(session
                .prepare_qualified_retained_background_access(policy, true, controller)
                .unwrap()
                .is_empty());
        }
        let _rules = session
            .set_task_qualified_network_policy_from_owner_settings(task_id, policy, &config)
            .unwrap();
        let allowed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let allowed_port = allowed.local_addr().unwrap().port();
        let denied = TcpListener::bind((Ipv4Addr::new(127, 0, 0, 2), 0)).unwrap();
        let denied_port = denied.local_addr().unwrap().port();
        let server = std::thread::spawn(move || -> std::io::Result<()> {
            allowed.set_nonblocking(true)?;
            let deadline = Instant::now() + Duration::from_secs(8);
            let mut stream = loop {
                match allowed.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(10))
                    }
                    Err(e) => return Err(e),
                }
            };
            stream.set_read_timeout(Some(Duration::from_secs(3)))?;
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") && header.len() < 8192 {
                let mut b = [0u8];
                stream.read_exact(&mut b)?;
                header.push(b[0]);
            }
            if !header.starts_with(b"GET /") || !header.ends_with(b"\r\n\r\n") {
                return Err(std::io::Error::other("unexpected HTTP request"));
            }
            stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            )?;
            stream.flush()?;
            stream.shutdown(std::net::Shutdown::Write)
        });
        let payload = r#"
import os,socket,sys,urllib.parse
assert sys.stdin.readline().strip()=="continue"
proxy=urllib.parse.urlsplit(os.environ["HTTP_PROXY"])
def request(ip, port):
    with socket.create_connection((proxy.hostname,proxy.port),timeout=3) as conn:
        conn.sendall(f"GET http://{ip}:{port}/ HTTP/1.1\r\nHost: {ip}:{port}\r\nConnection: close\r\n\r\n".encode())
        data=b""
        while True:
            b=conn.recv(4096)
            if not b: break
            data+=b
        return data
assert request("127.0.0.1",sys.argv[1]).endswith(b"ok")
assert request("127.0.0.2",sys.argv[2]).split()[1]==b"403"
try:
    direct=socket.create_connection(("127.0.0.2",int(sys.argv[2])),timeout=0.5)
except OSError: pass
else:
    direct.close()
    raise AssertionError("direct host network escaped")
assert not any("TOKEN" in k and "PROXY" in k for k in os.environ)
print("MANAGED_TASKSESSION_OK")
"#;
        let request = crate::tools::process::HostProcessRequest::new_direct_argv(
            "/usr/bin/python3".into(),
            vec![
                "-c".into(),
                format!("exec({payload:?})"),
                allowed_port.to_string(),
                denied_port.to_string(),
            ],
            Some(workspace.path().display().to_string()),
        )
        .unwrap()
        .with_yield_time_ms(250);
        let mut gate = ActionPermissionGate::with_execution_policy(policy, false, None)
            .with_qualified_exec_policy(&session, task_id, turn_id)
            .unwrap();
        gate.authorize_for_dispatch(
            &session,
            task_id,
            turn_id,
            &WorkspaceAction::ExecCommand {
                request: request.clone(),
            },
            None,
        )
        .unwrap();
        let started = session
            .run_exec_command(task_id, turn_id, &request)
            .unwrap();
        if started.outcome != crate::ProcessOutcome::Running {
            let _ = server.join().unwrap();
            panic!("expected running native managed session: {started:?}");
        }
        let process_id = started.session_id.unwrap();
        if cross_turn {
            assert!(session
                .retain_completed_turn_processes(task_id, turn_id)
                .unwrap());
            session
                .complete_turn(
                    task_id,
                    turn_id,
                    TurnOutcome::Success {
                        result: "retained".into(),
                    },
                )
                .unwrap();
            session
                .get_task_mut(task_id)
                .unwrap()
                .transition(TaskState::Succeeded)
                .unwrap();
            let controller = session
                .load_qualified_background_controller(policy, &config)
                .unwrap();
            assert!(session
                .prepare_qualified_retained_background_access(policy, true, controller)
                .unwrap()
                .is_empty());
            task_id = session.create_task("next native managed build").id();
            let task = session.get_task_mut(task_id).unwrap();
            task.transition(TaskState::Running).unwrap();
            turn_id = task.create_turn().unwrap();
            task.transition_turn(turn_id, TurnState::Running).unwrap();
            session
                .set_task_qualified_network_policy_from_owner_settings(task_id, policy, &config)
                .unwrap();
            assert!(session.background_interaction_available(task_id, turn_id, process_id));
            assert_eq!(
                session
                    .write_stdin(task_id, turn_id, process_id, "unapproved\n", 100, None)
                    .unwrap()
                    .outcome,
                crate::ProcessOutcome::Denied
            );
            gate = ActionPermissionGate::with_execution_policy(policy, false, None)
                .with_qualified_exec_policy(&session, task_id, turn_id)
                .unwrap();
        }
        let action = WorkspaceAction::WriteStdin {
            session_id: process_id,
            chars: "continue\n".into(),
            yield_time_ms: 5_000,
            max_output_tokens: None,
        };
        gate.authorize_for_dispatch(&session, task_id, turn_id, &action, None)
            .unwrap();
        let result = session
            .write_stdin(task_id, turn_id, process_id, "continue\n", 5_000, None)
            .unwrap();
        let origin = server.join().unwrap();
        assert_eq!(
            result.outcome,
            crate::ProcessOutcome::Exited(0),
            "{result:?}"
        );
        origin.unwrap();
        assert_eq!(
            result.profile,
            crate::ProcessExecutionProfile::SandboxedExecCommandV1
        );
        assert!(
            result.cleanup_confirmed && !result.recovery_hold,
            "{result:?}"
        );
        assert!(
            result.stdout.contains("MANAGED_TASKSESSION_OK"),
            "{result:?}"
        );
        denied.set_nonblocking(true).unwrap();
        assert_eq!(
            denied.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        assert_eq!(
            session
                .run_exec_command(task_id, turn_id, &request)
                .unwrap()
                .outcome,
            crate::ProcessOutcome::Denied
        );
    }

    #[test]
    fn granular_prefix_rule_prompts_follow_the_rules_category() {
        use crate::tools::permission_policy::{
            ApprovalPolicy, GranularApprovalPolicy, NetworkPolicy, ProcessResourcePolicy,
            SandboxMode,
        };
        use rejentt_execpolicy::{Decision, Policy};

        let action = WorkspaceAction::ExecCommand {
            request: crate::tools::process::HostProcessRequest::new(
                "printf".into(),
                vec!["ok".into()],
                std::env::temp_dir().to_string_lossy().into_owned(),
            )
            .expect("command request"),
        };
        for (rules_enabled, expected) in [
            (true, PermissionDecision::Ask),
            (false, PermissionDecision::Deny),
        ] {
            let policy = TaskExecutionPolicy {
                approval: ApprovalPolicy::Granular(GranularApprovalPolicy {
                    rules: rules_enabled,
                    ..GranularApprovalPolicy::default()
                }),
                sandbox: SandboxMode::WorkspaceWrite,
                windows_sandbox: crate::tools::permission_policy::WindowsSandboxMode::Automatic,
                windows_mxc_allowed: true,
                network: NetworkPolicy::Restricted,
                resources: ProcessResourcePolicy::ReferenceDefaults,
            };
            let mut exec_policy = Policy::empty();
            exec_policy
                .add_prefix_rule(&["printf".into()], Decision::Prompt)
                .expect("valid prefix rule");
            let gate = ActionPermissionGate::with_execution_policy(policy, false, None)
                .with_exec_policy(exec_policy);
            assert_eq!(
                gate.decide_action(&action, EffectClass::ProcessExecution),
                expected
            );
        }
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

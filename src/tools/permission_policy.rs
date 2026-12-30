//! Host-selected permissions for task effects.
//!
//! The mode is resolved by the CLI from per-user settings. Model output,
//! workspace files, provider settings, and checkpoints cannot select it.

/// The permission profile selected by a user for a task.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PermissionMode {
    /// Ask before effects that exceed bounded workspace authority.
    Ask,
    /// Automatically allow bounded workspace effects and the fixed offline process profile.
    RiskBased,
    /// Direct host process execution after a deliberate Full Access selection.
    FullAccess,
}

// The architecture guard does not inspect the enum's `#[default]` variant attribute.
#[allow(clippy::derivable_impls)]
impl Default for PermissionMode {
    fn default() -> Self {
        Self::Ask
    }
}

impl PermissionMode {
    /// Translate the superseded Rejentt preset into the reference approval
    /// model. New Runtime paths carry `ApprovalPolicy` directly.
    pub(crate) const fn approval_policy(self) -> ApprovalPolicy {
        match self {
            Self::Ask => ApprovalPolicy::OnRequest,
            Self::RiskBased => ApprovalPolicy::Granular(GranularApprovalPolicy {
                sandbox_approval: true,
                rules: true,
                skill_approval: true,
                request_permissions: true,
                mcp_elicitations: true,
            }),
            Self::FullAccess => ApprovalPolicy::OnRequest,
        }
    }

    /// Parse Rejentt's existing permission presets. The Full Access preset
    /// selects host execution; native sandbox selection remains independent.
    pub(crate) fn parse(value: &str) -> Result<Self, &'static str> {
        match value {
            "ask" => Ok(Self::Ask),
            "risk-based" => Ok(Self::RiskBased),
            "full-access" => Ok(Self::FullAccess),
            _ => Err("permission mode must be ask, risk-based, or full-access"),
        }
    }
}

/// Codex-compatible approval policy, kept independent from OS sandbox selection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ApprovalPolicy {
    UnlessTrusted,
    OnRequest,
    Granular(GranularApprovalPolicy),
    Never,
}

#[allow(clippy::derivable_impls)]
impl Default for ApprovalPolicy {
    fn default() -> Self {
        Self::OnRequest
    }
}

impl ApprovalPolicy {
    /// One representative value for each Codex approval-policy variant.
    pub(crate) const ALL: [Self; 4] = [
        Self::UnlessTrusted,
        Self::OnRequest,
        Self::Granular(GranularApprovalPolicy {
            sandbox_approval: true,
            rules: true,
            skill_approval: true,
            request_permissions: true,
            mcp_elicitations: true,
        }),
        Self::Never,
    ];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::UnlessTrusted => "untrusted",
            Self::OnRequest => "on-request",
            Self::Granular(_) => "granular",
            Self::Never => "never",
        }
    }

    /// Stable per-user/CLI representation, including all granular switches.
    pub(crate) fn setting_value(self) -> String {
        match self {
            Self::Granular(settings) => {
                let mut categories = Vec::new();
                if settings.mcp_elicitations {
                    categories.push("mcp_elicitations");
                }
                if settings.request_permissions {
                    categories.push("request_permissions");
                }
                if settings.rules {
                    categories.push("rules");
                }
                if settings.sandbox_approval {
                    categories.push("sandbox_approval");
                }
                if settings.skill_approval {
                    categories.push("skill_approval");
                }
                if categories.is_empty() {
                    "granular:none".to_owned()
                } else {
                    format!("granular:{}", categories.join(","))
                }
            }
            policy => policy.as_str().to_owned(),
        }
    }

    /// Preserve the old status field only where the previous setting has an
    /// exact migration alias. New policies return `None` instead of being
    /// misrepresented by a legacy approval preset.
    pub(crate) const fn legacy_permission_mode(self) -> Option<&'static str> {
        match self {
            Self::OnRequest => Some("ask"),
            Self::Granular(GranularApprovalPolicy {
                sandbox_approval: true,
                rules: true,
                skill_approval: true,
                request_permissions: true,
                mcp_elicitations: true,
            }) => Some("risk-based"),
            _ => None,
        }
    }

    pub(crate) fn parse(value: &str) -> Result<Self, &'static str> {
        match value {
            "untrusted" => Ok(Self::UnlessTrusted),
            "on-request" | "on-failure" => Ok(Self::OnRequest),
            "never" => Ok(Self::Never),
            "granular" => Ok(Self::ALL[2]),
            "granular:none" => Ok(Self::Granular(GranularApprovalPolicy::default())),
            _ => {
                let Some(categories) = value.strip_prefix("granular:") else {
                    return Err(
                        "approval policy must be untrusted, on-request, granular[:CATEGORIES], or never",
                    );
                };
                let mut policy = GranularApprovalPolicy::default();
                let mut seen = std::collections::HashSet::new();
                for category in categories.split(',') {
                    if !seen.insert(category) {
                        return Err("granular approval categories cannot be repeated");
                    }
                    match category {
                        "sandbox_approval" => policy.sandbox_approval = true,
                        "rules" => policy.rules = true,
                        "skill_approval" => policy.skill_approval = true,
                        "request_permissions" => policy.request_permissions = true,
                        "mcp_elicitations" => policy.mcp_elicitations = true,
                        _ => return Err("unknown granular approval category"),
                    }
                }
                Ok(Self::Granular(policy))
            }
        }
    }
}

/// Per-category prompts exposed by Codex's granular approval policy.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct GranularApprovalPolicy {
    pub(crate) sandbox_approval: bool,
    pub(crate) rules: bool,
    pub(crate) skill_approval: bool,
    pub(crate) request_permissions: bool,
    pub(crate) mcp_elicitations: bool,
}

/// Codex-compatible filesystem sandbox selection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SandboxMode {
    ReadOnly,
    WorkspaceWrite,
    /// The trusted caller asserts that an outer sandbox already contains the process.
    ExternalSandbox,
    DangerFullAccess,
}

#[allow(clippy::derivable_impls)]
impl Default for SandboxMode {
    fn default() -> Self {
        Self::ReadOnly
    }
}

impl SandboxMode {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read-only",
            Self::WorkspaceWrite => "workspace-write",
            Self::ExternalSandbox => "external-sandbox",
            Self::DangerFullAccess => "danger-full-access",
        }
    }

    pub(crate) fn parse(value: &str) -> Result<Self, &'static str> {
        match value {
            "read-only" => Ok(Self::ReadOnly),
            "workspace-write" => Ok(Self::WorkspaceWrite),
            "external-sandbox" => Ok(Self::ExternalSandbox),
            "danger-full-access" => Ok(Self::DangerFullAccess),
            _ => Err("sandbox mode must be read-only, workspace-write, external-sandbox, or danger-full-access"),
        }
    }
}

/// Windows native backend selection. `Automatic` selects a backend before spawning the payload
/// only when it can enforce the complete task policy; an explicit choice never falls back.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum WindowsSandboxMode {
    Automatic,
    Mxc,
    Elevated,
    Unelevated,
}

#[allow(clippy::derivable_impls)]
impl Default for WindowsSandboxMode {
    fn default() -> Self {
        Self::Automatic
    }
}

impl WindowsSandboxMode {
    pub(crate) fn parse(value: &str) -> Result<Self, &'static str> {
        match value {
            "auto" => Ok(Self::Automatic),
            "mxc" => Ok(Self::Mxc),
            "elevated" => Ok(Self::Elevated),
            "unelevated" => Ok(Self::Unelevated),
            _ => Err("Windows sandbox mode must be auto, mxc, elevated, or unelevated"),
        }
    }
}

/// Network reachability is selected separately from filesystem access.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum NetworkPolicy {
    Restricted,
    Enabled,
    IsolatedLoopback,
    Scoped(std::sync::Arc<rejentt_sandbox::ScopedTcpPolicy>),
}

#[allow(clippy::derivable_impls)]
impl Default for NetworkPolicy {
    fn default() -> Self {
        Self::Restricted
    }
}

impl NetworkPolicy {
    pub(crate) const fn as_str(&self) -> &'static str {
        match self {
            Self::Restricted => "restricted",
            Self::Enabled => "enabled",
            Self::IsolatedLoopback => "isolated-loopback",
            Self::Scoped(_) => "scoped",
        }
    }

    pub(crate) fn requires_native_scope(&self) -> bool {
        matches!(self, Self::IsolatedLoopback | Self::Scoped(_))
    }

    pub(crate) fn parse(value: &str) -> Result<Self, &'static str> {
        match value {
            "restricted" => Ok(Self::Restricted),
            "enabled" => Ok(Self::Enabled),
            "isolated-loopback" => Ok(Self::IsolatedLoopback),
            value if value.starts_with("scoped:") => {
                let policy =
                    rejentt_sandbox::ScopedTcpPolicy::parse(value["scoped:".len()..].split(';'))?;
                Ok(Self::Scoped(std::sync::Arc::new(policy)))
            }
            _ => Err(
                "network policy must be restricted, enabled, isolated-loopback, or scoped:RULES",
            ),
        }
    }
}

/// Optional host-selected limits. `None` leaves that resource governed by the selected
/// reference profile and the host's own policy; no additional cgroup requirement is implied.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ProcessResourceLimits {
    pub(crate) timeout_ms: Option<u64>,
    pub(crate) output_bytes: Option<usize>,
    pub(crate) cpu_ms: Option<u64>,
    pub(crate) memory_bytes: Option<u64>,
    pub(crate) process_count: Option<u64>,
}

impl ProcessResourceLimits {
    pub(crate) fn is_empty(self) -> bool {
        self == Self::default()
    }

    pub(crate) fn intersect(self, other: Self) -> Self {
        fn tighter<T: Ord + Copy>(left: Option<T>, right: Option<T>) -> Option<T> {
            match (left, right) {
                (Some(left), Some(right)) => Some(left.min(right)),
                (left, right) => left.or(right),
            }
        }
        Self {
            timeout_ms: tighter(self.timeout_ms, other.timeout_ms),
            output_bytes: tighter(self.output_bytes, other.output_bytes),
            cpu_ms: tighter(self.cpu_ms, other.cpu_ms),
            memory_bytes: tighter(self.memory_bytes, other.memory_bytes),
            process_count: tighter(self.process_count, other.process_count),
        }
    }

    pub(crate) fn validate(self) -> Result<(), &'static str> {
        if self.timeout_ms == Some(0)
            || self.output_bytes == Some(0)
            || self.cpu_ms == Some(0)
            || self.memory_bytes == Some(0)
            || self.process_count == Some(0)
        {
            return Err("explicit process resource limits must be greater than zero");
        }
        if self.timeout_ms.is_some_and(|ms| {
            std::time::Instant::now()
                .checked_add(std::time::Duration::from_millis(ms))
                .is_none()
        }) {
            return Err("explicit process timeout exceeds the supported clock range");
        }
        Ok(())
    }
}

/// Hard resource axes that the already-selected backend can establish.
/// This is a contract check, not proof of native setup or capability availability.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ProcessResourceSupport {
    pub(crate) cpu: bool,
    pub(crate) memory: bool,
    pub(crate) processes: bool,
}

/// Resource policy is independent from approval and sandbox policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProcessResourcePolicy {
    ReferenceDefaults,
    HostSelected(ProcessResourceLimits),
}

#[allow(clippy::derivable_impls)]
impl Default for ProcessResourcePolicy {
    fn default() -> Self {
        Self::ReferenceDefaults
    }
}

impl ProcessResourcePolicy {
    pub(crate) fn has_explicit_limits(self) -> bool {
        matches!(self, Self::HostSelected(limits) if !limits.is_empty())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn has_hard_limits(self) -> bool {
        matches!(self, Self::HostSelected(limits) if
            limits.cpu_ms.is_some()
                || limits.memory_bytes.is_some()
                || limits.process_count.is_some()
        )
    }

    /// Resolve one authorized resource envelope for the selected backend. A
    /// missing host value keeps the reference behavior; a model timeout can
    /// tighten but never enlarge the host ceiling. Output is always bounded
    /// by the backend ceiling. Native setup still has to prove every hard
    /// axis; unsupported axes are refused, never silently omitted.
    pub(crate) fn resolve(
        self,
        request_timeout: Option<std::time::Duration>,
        output_ceiling: usize,
        support: ProcessResourceSupport,
    ) -> Result<(Option<std::time::Duration>, usize, ProcessResourceLimits), &'static str> {
        let limits = match self {
            Self::ReferenceDefaults => ProcessResourceLimits::default(),
            Self::HostSelected(limits) => limits,
        };
        limits.validate()?;
        if (limits.cpu_ms.is_some() && !support.cpu)
            || (limits.memory_bytes.is_some() && !support.memory)
            || (limits.process_count.is_some() && !support.processes)
        {
            return Err("selected execution backend cannot enforce all required CPU, memory, or process-count limits");
        }
        let host_timeout = limits.timeout_ms.map(std::time::Duration::from_millis);
        let wall_limit = match (request_timeout, host_timeout) {
            (Some(requested), Some(host)) => Some(requested.min(host)),
            (requested, host) => requested.or(host),
        };
        if wall_limit
            .is_some_and(|timeout| std::time::Instant::now().checked_add(timeout).is_none())
        {
            return Err("effective process timeout exceeds the supported clock range");
        }
        Ok((
            wall_limit,
            limits
                .output_bytes
                .unwrap_or(output_ceiling)
                .min(output_ceiling),
            ProcessResourceLimits {
                timeout_ms: None,
                output_bytes: None,
                ..limits
            },
        ))
    }
}

/// The shared task policy presented to Runtime, Harness and the native backend.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct TaskExecutionPolicy {
    pub(crate) approval: ApprovalPolicy,
    pub(crate) sandbox: SandboxMode,
    pub(crate) windows_sandbox: WindowsSandboxMode,
    pub(crate) windows_mxc_allowed: bool,
    pub(crate) network: NetworkPolicy,
    pub(crate) resources: ProcessResourcePolicy,
}

impl Default for TaskExecutionPolicy {
    fn default() -> Self {
        Self {
            approval: ApprovalPolicy::OnRequest,
            sandbox: SandboxMode::ReadOnly,
            windows_sandbox: WindowsSandboxMode::Automatic,
            windows_mxc_allowed: true,
            network: NetworkPolicy::Restricted,
            resources: ProcessResourcePolicy::ReferenceDefaults,
        }
    }
}

impl TaskExecutionPolicy {
    /// The reference task preset: workspace-write, restricted network, and
    /// Codex-compatible default approval, with resources left at reference defaults.
    pub(crate) fn for_approval(approval: ApprovalPolicy) -> Self {
        Self {
            approval,
            sandbox: SandboxMode::WorkspaceWrite,
            windows_sandbox: WindowsSandboxMode::Automatic,
            windows_mxc_allowed: true,
            network: NetworkPolicy::Restricted,
            resources: ProcessResourcePolicy::ReferenceDefaults,
        }
    }

    #[cfg(test)]
    pub(crate) fn danger_full_access(approval: ApprovalPolicy) -> Self {
        Self {
            approval,
            sandbox: SandboxMode::DangerFullAccess,
            windows_sandbox: WindowsSandboxMode::Automatic,
            windows_mxc_allowed: true,
            network: NetworkPolicy::Enabled,
            resources: ProcessResourcePolicy::ReferenceDefaults,
        }
    }

    #[cfg(test)]
    pub(crate) fn from_legacy_mode(mode: PermissionMode) -> Self {
        let approval = mode.approval_policy();
        let sandbox = if mode == PermissionMode::FullAccess {
            SandboxMode::DangerFullAccess
        } else {
            SandboxMode::WorkspaceWrite
        };
        Self {
            approval,
            sandbox,
            windows_sandbox: WindowsSandboxMode::Automatic,
            windows_mxc_allowed: true,
            network: if sandbox == SandboxMode::DangerFullAccess {
                NetworkPolicy::Enabled
            } else {
                NetworkPolicy::Restricted
            },
            resources: ProcessResourcePolicy::ReferenceDefaults,
        }
    }

    /// Tighten the existing authorization snapshot with constraints supplied
    /// by a trusted host adapter. Neither absent axes nor larger ceilings may
    /// replace stricter constraints already selected by the host.
    pub(crate) fn with_resource_ceiling(
        mut self,
        ceiling: ProcessResourceLimits,
    ) -> Result<Self, &'static str> {
        ceiling.validate()?;
        let existing = match self.resources {
            ProcessResourcePolicy::ReferenceDefaults => ProcessResourceLimits::default(),
            ProcessResourcePolicy::HostSelected(limits) => limits,
        };
        existing.validate()?;
        let combined = existing.intersect(ceiling);
        self.resources = if combined.is_empty() {
            ProcessResourcePolicy::ReferenceDefaults
        } else {
            ProcessResourcePolicy::HostSelected(combined)
        };
        Ok(self)
    }

    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if self.network.requires_native_scope() {
            if !matches!(
                self.sandbox,
                SandboxMode::ReadOnly | SandboxMode::WorkspaceWrite
            ) {
                return Err(
                    "native scoped networking requires read-only or workspace-write sandbox mode",
                );
            }
            if !cfg!(target_os = "linux") {
                return Err("native scoped networking is unavailable on this platform");
            }
        }
        if let ProcessResourcePolicy::HostSelected(limits) = self.resources {
            limits.validate()?;
        }
        if self.windows_sandbox == WindowsSandboxMode::Mxc && !self.windows_mxc_allowed {
            return Err("MXC is disabled by the Windows sandbox policy");
        }
        if !self.windows_mxc_allowed && !cfg!(target_os = "windows") {
            return Err("Windows MXC policy options are only available on Windows");
        }
        if self.windows_sandbox != WindowsSandboxMode::Automatic {
            if !matches!(
                self.sandbox,
                SandboxMode::ReadOnly | SandboxMode::WorkspaceWrite
            ) {
                return Err(
                    "an explicit Windows backend requires read-only or workspace-write sandbox mode",
                );
            }
            if !cfg!(target_os = "windows") {
                return Err("explicit Windows backend selection is only available on Windows");
            }
        }
        if self.sandbox == SandboxMode::DangerFullAccess
            && self.network == NetworkPolicy::Restricted
        {
            return Err("danger-full-access has unrestricted networking in the reference policy");
        }
        Ok(())
    }
}

pub(crate) fn decide_with_execution_policy(
    policy: TaskExecutionPolicy,
    effect: EffectClass,
) -> PermissionDecision {
    match effect {
        EffectClass::Workspace | EffectClass::TaskControl => PermissionDecision::Allow,
        EffectClass::WorkspaceMutation if policy.sandbox == SandboxMode::ReadOnly => {
            PermissionDecision::Deny
        }
        EffectClass::WorkspaceMutation => sandboxed_effect_decision(policy.approval),
        // A process effect without its concrete argv/shell request cannot be evaluated against
        // Codex's dangerous-command rules. The dispatch gate must call the request-aware method.
        EffectClass::ProcessExecution => PermissionDecision::Deny,
        EffectClass::FixedOfflineProcess | EffectClass::SandboxedOfflineProcess => {
            granular_decision(policy.approval, |p| p.sandbox_approval)
        }
        EffectClass::SandboxEscalation => {
            granular_decision(policy.approval, |p| p.sandbox_approval)
        }
        EffectClass::RulePrompt => granular_decision(policy.approval, |p| p.rules),
        EffectClass::SkillScript => granular_decision(policy.approval, |p| p.skill_approval),
        EffectClass::PermissionRequest => {
            granular_decision(policy.approval, |p| p.request_permissions)
        }
        EffectClass::McpElicitation => granular_decision(policy.approval, |p| p.mcp_elicitations),
        EffectClass::ExternalOrUnclassified => unclassified_decision(policy.approval),
        EffectClass::Unsupported => PermissionDecision::Deny,
    }
}

/// Codex runs ordinary operations inside the selected sandbox without asking
/// under on-request, granular, or never. The pinned Codex `untrusted` policy
/// always asks; trust metadata is not an implicit approval rule.
fn sandboxed_effect_decision(approval: ApprovalPolicy) -> PermissionDecision {
    match approval {
        ApprovalPolicy::UnlessTrusted => PermissionDecision::Ask,
        ApprovalPolicy::OnRequest | ApprovalPolicy::Granular(_) | ApprovalPolicy::Never => {
            PermissionDecision::Allow
        }
    }
}

/// Host-classified command risk, distinct from sandbox escalation and rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ExecCommandRisk {
    Ordinary,
    Dangerous,
    Unclassified,
}

/// Evaluate a concrete command using the pinned Codex dangerous command
/// exception: review of an actual dangerous match is not sandbox escalation
/// and remains available under every granular configuration. A conservative
/// unclassified invocation is not proof of that exception; when the sandbox
/// approval channel is disabled, fail closed rather than allow it.
pub(crate) fn decide_exec_command_with_execution_policy(
    policy: TaskExecutionPolicy,
    risk: ExecCommandRisk,
) -> PermissionDecision {
    match (risk, policy.approval) {
        (ExecCommandRisk::Ordinary, approval) => sandboxed_effect_decision(approval),
        (_, ApprovalPolicy::Never) => PermissionDecision::Deny,
        (ExecCommandRisk::Unclassified, ApprovalPolicy::Granular(settings))
            if !settings.sandbox_approval =>
        {
            PermissionDecision::Deny
        }
        (ExecCommandRisk::Dangerous | ExecCommandRisk::Unclassified, _) => PermissionDecision::Ask,
    }
}

fn granular_decision(
    approval: ApprovalPolicy,
    category_enabled: impl FnOnce(GranularApprovalPolicy) -> bool,
) -> PermissionDecision {
    match approval {
        ApprovalPolicy::UnlessTrusted | ApprovalPolicy::OnRequest => PermissionDecision::Ask,
        ApprovalPolicy::Granular(policy) if category_enabled(policy) => PermissionDecision::Ask,
        ApprovalPolicy::Granular(_) | ApprovalPolicy::Never => PermissionDecision::Deny,
    }
}

/// Unknown or extension-defined effects have no Codex approval category that
/// can safely authorize them. On-request modes retain the host prompt; granular
/// and never policies reject them until a registered effect contract exists.
fn unclassified_decision(approval: ApprovalPolicy) -> PermissionDecision {
    match approval {
        ApprovalPolicy::UnlessTrusted | ApprovalPolicy::OnRequest => PermissionDecision::Ask,
        ApprovalPolicy::Granular(_) | ApprovalPolicy::Never => PermissionDecision::Deny,
    }
}

/// Risk class from the host-owned action vocabulary, never model descriptions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(dead_code)] // Pinned Codex categories enter as affected Runtime contracts are integrated.
pub(crate) enum EffectClass {
    Workspace,
    WorkspaceMutation,
    FixedOfflineProcess,
    SandboxedOfflineProcess,
    ProcessExecution,
    ExternalOrUnclassified,
    SandboxEscalation,
    RulePrompt,
    SkillScript,
    PermissionRequest,
    McpElicitation,
    TaskControl,
    Unsupported,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PermissionDecision {
    Allow,
    Ask,
    Deny,
}

/// Resolve registered CLI operations through the same host-owned registry metadata used by
/// provider tool declarations. Missing metadata is treated as a risky external effect.
pub(crate) fn classify_registered_operation(name: &str) -> EffectClass {
    use crate::tools::registry::EffectClass as RegisteredEffect;

    match crate::tools::registry::effect_class_for(name) {
        Some(RegisteredEffect::ReadOnlyWorkspaceAccess) => EffectClass::Workspace,
        Some(RegisteredEffect::WorkspaceMutation) => EffectClass::WorkspaceMutation,
        Some(RegisteredEffect::FixedSandboxedOfflineCargoTest) => EffectClass::FixedOfflineProcess,
        Some(
            RegisteredEffect::SandboxedOfflineReadOnlyExec
            | RegisteredEffect::SandboxedIsolatedLoopbackReadOnlyExec
            | RegisteredEffect::SandboxedManagedConnectReadOnlyExec,
        ) => EffectClass::SandboxedOfflineProcess,
        Some(RegisteredEffect::ExecCommand) => EffectClass::ProcessExecution,
        None => EffectClass::ExternalOrUnclassified,
    }
}

/// Decide whether the trusted host can dispatch an action under the selected mode.
#[cfg(test)]
pub(crate) fn decide(mode: PermissionMode, effect: EffectClass) -> PermissionDecision {
    match effect {
        EffectClass::Workspace
        | EffectClass::WorkspaceMutation
        | EffectClass::ProcessExecution
        | EffectClass::TaskControl => PermissionDecision::Allow,
        EffectClass::FixedOfflineProcess if mode == PermissionMode::RiskBased => {
            PermissionDecision::Allow
        }
        EffectClass::FixedOfflineProcess
        | EffectClass::SandboxedOfflineProcess
        | EffectClass::ExternalOrUnclassified => PermissionDecision::Ask,
        EffectClass::SandboxEscalation
        | EffectClass::RulePrompt
        | EffectClass::SkillScript
        | EffectClass::PermissionRequest
        | EffectClass::McpElicitation => PermissionDecision::Ask,
        EffectClass::Unsupported => PermissionDecision::Deny,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        classify_registered_operation, decide, ApprovalPolicy, EffectClass, GranularApprovalPolicy,
        NetworkPolicy, PermissionDecision, PermissionMode, ProcessResourcePolicy, SandboxMode,
        TaskExecutionPolicy,
    };

    #[test]
    fn native_scope_is_host_selected_and_cannot_be_combined_with_unverified_boundaries() {
        for network in [
            "isolated-loopback",
            "scoped:allow:example.com:443;deny:8.8.4.0/24:443",
        ] {
            let network = NetworkPolicy::parse(network).unwrap();
            assert!(network.requires_native_scope());
            for sandbox in [
                SandboxMode::ReadOnly,
                SandboxMode::WorkspaceWrite,
                SandboxMode::ExternalSandbox,
                SandboxMode::DangerFullAccess,
            ] {
                let policy = TaskExecutionPolicy {
                    network: network.clone(),
                    sandbox,
                    ..TaskExecutionPolicy::default()
                };
                assert_eq!(
                    policy.validate().is_ok(),
                    cfg!(target_os = "linux")
                        && matches!(sandbox, SandboxMode::ReadOnly | SandboxMode::WorkspaceWrite)
                );
            }
        }
        let protocols =
            NetworkPolicy::parse("scoped:allow:example.com:443;protocols:http,socks5").unwrap();
        let NetworkPolicy::Scoped(protocols) = protocols else {
            panic!("expected a scoped network policy");
        };
        assert!(!protocols.allows_http_connect());
        assert!(protocols.allows_http_forward());
        assert!(protocols.allows_socks5());
        assert!(NetworkPolicy::parse("scoped:allow:example.com:443;protocols:udp").is_err());
        assert!(NetworkPolicy::parse("scoped:deny:example.com:443").is_err());
        assert_eq!(
            TaskExecutionPolicy::default().network,
            NetworkPolicy::Restricted
        );
    }

    #[test]
    fn host_resource_ceilings_are_monotonic_and_do_not_change_permission_axes() {
        use super::ProcessResourceLimits;
        for sandbox in [
            SandboxMode::ReadOnly,
            SandboxMode::WorkspaceWrite,
            SandboxMode::ExternalSandbox,
            SandboxMode::DangerFullAccess,
        ] {
            for approval in ApprovalPolicy::ALL {
                for network in [NetworkPolicy::Restricted, NetworkPolicy::Enabled] {
                    let initial = TaskExecutionPolicy {
                        sandbox,
                        approval,
                        network,
                        ..Default::default()
                    };
                    let first = initial
                        .clone()
                        .with_resource_ceiling(ProcessResourceLimits {
                            timeout_ms: Some(200),
                            memory_bytes: Some(1000),
                            ..Default::default()
                        })
                        .unwrap();
                    let second = first
                        .with_resource_ceiling(ProcessResourceLimits {
                            timeout_ms: Some(1000),
                            output_bytes: Some(50),
                            memory_bytes: Some(500),
                            process_count: Some(3),
                            ..Default::default()
                        })
                        .unwrap();
                    assert_eq!(
                        second,
                        TaskExecutionPolicy {
                            resources: ProcessResourcePolicy::HostSelected(ProcessResourceLimits {
                                timeout_ms: Some(200),
                                output_bytes: Some(50),
                                memory_bytes: Some(500),
                                process_count: Some(3),
                                ..Default::default()
                            }),
                            ..initial.clone()
                        }
                    );
                    assert_eq!(
                        second
                            .clone()
                            .with_resource_ceiling(ProcessResourceLimits::default())
                            .unwrap(),
                        second
                    );
                }
            }
        }
    }

    #[test]
    fn effective_resource_contract_denies_unsupported_axes_and_preserves_tighter_bounds() {
        use super::{ProcessResourceLimits, ProcessResourceSupport};
        use std::time::Duration;
        let resources = ProcessResourcePolicy::HostSelected(ProcessResourceLimits {
            timeout_ms: Some(100),
            output_bytes: Some(20),
            cpu_ms: Some(9),
            memory_bytes: Some(500),
            process_count: Some(2),
        });
        let support = ProcessResourceSupport {
            cpu: true,
            memory: true,
            processes: true,
        };
        for rejected in [
            ProcessResourceSupport {
                cpu: false,
                ..support
            },
            ProcessResourceSupport {
                memory: false,
                ..support
            },
            ProcessResourceSupport {
                processes: false,
                ..support
            },
        ] {
            assert!(resources
                .resolve(Some(Duration::from_secs(1)), 10, rejected)
                .is_err());
        }
        let (wall, output, hard) = resources
            .resolve(Some(Duration::from_secs(1)), 10, support)
            .unwrap();
        assert_eq!(wall, Some(Duration::from_millis(100)));
        assert_eq!(output, 10);
        assert_eq!(
            hard,
            ProcessResourceLimits {
                cpu_ms: Some(9),
                memory_bytes: Some(500),
                process_count: Some(2),
                ..Default::default()
            }
        );
        assert_eq!(
            resources
                .resolve(Some(Duration::from_millis(1)), 100, support)
                .unwrap()
                .0,
            Some(Duration::from_millis(1))
        );
        assert!(ProcessResourcePolicy::HostSelected(ProcessResourceLimits {
            memory_bytes: Some(0),
            ..Default::default()
        })
        .resolve(None, 100, support)
        .is_err());
        assert_eq!(
            ProcessResourcePolicy::ReferenceDefaults
                .resolve(None, 100, ProcessResourceSupport::default())
                .unwrap(),
            (None, 100, ProcessResourceLimits::default())
        );
    }

    #[test]
    fn unclassified_shell_is_not_an_actual_dangerous_match() {
        use super::{decide_exec_command_with_execution_policy, ExecCommandRisk};
        let policy = TaskExecutionPolicy::danger_full_access(ApprovalPolicy::Granular(
            GranularApprovalPolicy::default(),
        ));
        assert_eq!(
            decide_exec_command_with_execution_policy(policy.clone(), ExecCommandRisk::Dangerous),
            PermissionDecision::Ask
        );
        assert_eq!(
            decide_exec_command_with_execution_policy(
                policy.clone(),
                ExecCommandRisk::Unclassified
            ),
            PermissionDecision::Deny
        );
        assert_eq!(
            decide_exec_command_with_execution_policy(policy, ExecCommandRisk::Ordinary),
            PermissionDecision::Allow
        );
    }

    #[test]
    fn codex_approval_sandbox_network_and_resource_policy_are_independent_axes() {
        let defaults = TaskExecutionPolicy::default();
        assert_eq!(defaults.approval, ApprovalPolicy::OnRequest);
        assert_eq!(defaults.sandbox, SandboxMode::ReadOnly);
        assert_eq!(defaults.network, NetworkPolicy::Restricted);
        assert_eq!(defaults.resources, ProcessResourcePolicy::ReferenceDefaults);
        assert_eq!(
            super::decide_with_execution_policy(defaults.clone(), EffectClass::WorkspaceMutation),
            PermissionDecision::Deny,
            "read-only policy must deny registered workspace mutations"
        );
        assert_eq!(
            super::decide_with_execution_policy(
                TaskExecutionPolicy {
                    sandbox: SandboxMode::WorkspaceWrite,
                    ..defaults
                },
                EffectClass::WorkspaceMutation
            ),
            PermissionDecision::Allow
        );

        assert_eq!(
            ApprovalPolicy::ALL,
            [
                ApprovalPolicy::UnlessTrusted,
                ApprovalPolicy::OnRequest,
                ApprovalPolicy::Granular(GranularApprovalPolicy {
                    sandbox_approval: true,
                    rules: true,
                    skill_approval: true,
                    request_permissions: true,
                    mcp_elicitations: true,
                }),
                ApprovalPolicy::Never,
            ]
        );
        assert!(
            ApprovalPolicy::parse("full-access").is_err(),
            "Full Access is selected on the sandbox axis, not as a fifth approval mode"
        );
        assert_eq!(
            PermissionMode::parse("full-access"),
            Ok(PermissionMode::FullAccess),
            "Rejentt's existing Full Access mode remains available"
        );
        assert_eq!(
            [
                SandboxMode::parse("read-only").unwrap(),
                SandboxMode::parse("workspace-write").unwrap(),
                SandboxMode::parse("external-sandbox").unwrap(),
                SandboxMode::parse("danger-full-access").unwrap(),
            ],
            [
                SandboxMode::ReadOnly,
                SandboxMode::WorkspaceWrite,
                SandboxMode::ExternalSandbox,
                SandboxMode::DangerFullAccess,
            ]
        );
        let policy = TaskExecutionPolicy {
            approval: ApprovalPolicy::Never,
            sandbox: SandboxMode::WorkspaceWrite,
            windows_sandbox: crate::tools::permission_policy::WindowsSandboxMode::Automatic,
            windows_mxc_allowed: true,
            network: NetworkPolicy::Restricted,
            resources: ProcessResourcePolicy::ReferenceDefaults,
        };
        assert_eq!(policy.approval, ApprovalPolicy::Never);
        assert_eq!(policy.sandbox, SandboxMode::WorkspaceWrite);
        assert_eq!(policy.network, NetworkPolicy::Restricted);
        assert_eq!(policy.resources, ProcessResourcePolicy::ReferenceDefaults);
        assert_eq!(
            ApprovalPolicy::parse("on-failure"),
            Ok(ApprovalPolicy::OnRequest)
        );
    }

    #[test]
    fn danger_full_access_is_selected_only_through_the_sandbox_axis() {
        let policy = TaskExecutionPolicy::danger_full_access(ApprovalPolicy::OnRequest);

        assert_eq!(policy.approval, ApprovalPolicy::OnRequest);
        assert_eq!(policy.sandbox, SandboxMode::DangerFullAccess);
        assert_eq!(policy.network, NetworkPolicy::Enabled);
        assert_eq!(policy.resources, ProcessResourcePolicy::ReferenceDefaults);
        assert_eq!(
            super::decide_exec_command_with_execution_policy(
                policy,
                super::ExecCommandRisk::Ordinary
            ),
            PermissionDecision::Allow,
            "the sandbox choice is enforced independently from command approval"
        );
        assert_eq!(
            super::decide_exec_command_with_execution_policy(
                TaskExecutionPolicy::danger_full_access(ApprovalPolicy::UnlessTrusted),
                super::ExecCommandRisk::Ordinary,
            ),
            PermissionDecision::Ask,
            "untrusted approval continues to prompt under full access"
        );
    }

    #[test]
    fn danger_full_access_matches_codex_command_sensitive_approval_rules() {
        let granular_all = ApprovalPolicy::Granular(GranularApprovalPolicy {
            sandbox_approval: true,
            rules: true,
            skill_approval: true,
            request_permissions: true,
            mcp_elicitations: true,
        });
        let cases = [
            (
                ApprovalPolicy::UnlessTrusted,
                PermissionDecision::Ask,
                PermissionDecision::Ask,
            ),
            (
                ApprovalPolicy::OnRequest,
                PermissionDecision::Allow,
                PermissionDecision::Ask,
            ),
            (
                granular_all,
                PermissionDecision::Allow,
                PermissionDecision::Ask,
            ),
            (
                ApprovalPolicy::Granular(GranularApprovalPolicy::default()),
                PermissionDecision::Allow,
                PermissionDecision::Ask,
            ),
            (
                ApprovalPolicy::Never,
                PermissionDecision::Allow,
                PermissionDecision::Deny,
            ),
        ];

        for (approval, safe_expected, dangerous_expected) in cases {
            let policy = TaskExecutionPolicy::danger_full_access(approval);
            assert_eq!(
                super::decide_exec_command_with_execution_policy(
                    policy.clone(),
                    super::ExecCommandRisk::Ordinary
                ),
                safe_expected,
                "the selected approval policy applies to an ordinary full-access command"
            );
            assert_eq!(
                super::decide_exec_command_with_execution_policy(
                    policy,
                    super::ExecCommandRisk::Dangerous
                ),
                dangerous_expected,
                "Codex asks to review dangerous commands and forbids them under never"
            );
        }
    }

    #[test]
    fn never_approval_does_not_escalate_workspace_sandbox_to_full_access() {
        let policy = TaskExecutionPolicy {
            approval: ApprovalPolicy::Never,
            sandbox: SandboxMode::WorkspaceWrite,
            ..TaskExecutionPolicy::default()
        };

        assert_eq!(
            super::decide_exec_command_with_execution_policy(
                policy.clone(),
                super::ExecCommandRisk::Ordinary
            ),
            PermissionDecision::Allow
        );
        assert_eq!(
            super::decide_exec_command_with_execution_policy(
                policy.clone(),
                super::ExecCommandRisk::Dangerous
            ),
            PermissionDecision::Deny,
            "never forbids a dangerous command without widening the sandbox"
        );
        assert_eq!(
            super::decide_with_execution_policy(policy, EffectClass::FixedOfflineProcess),
            PermissionDecision::Deny
        );
    }

    #[test]
    fn codex_approval_modes_apply_to_sandboxed_effects_and_escalations() {
        let sandbox = TaskExecutionPolicy {
            sandbox: SandboxMode::WorkspaceWrite,
            ..TaskExecutionPolicy::default()
        };
        let granular = ApprovalPolicy::Granular(GranularApprovalPolicy {
            sandbox_approval: true,
            ..GranularApprovalPolicy::default()
        });
        for approval in [ApprovalPolicy::OnRequest, granular, ApprovalPolicy::Never] {
            let policy = TaskExecutionPolicy {
                approval,
                ..sandbox.clone()
            };
            assert_eq!(
                super::decide_with_execution_policy(policy.clone(), EffectClass::WorkspaceMutation),
                PermissionDecision::Allow,
                "contained writes are decided by the workspace sandbox"
            );
            assert_eq!(
                super::decide_exec_command_with_execution_policy(
                    policy.clone(),
                    super::ExecCommandRisk::Ordinary
                ),
                PermissionDecision::Allow,
                "ordinary commands run under the selected workspace sandbox"
            );
            assert_eq!(
                super::decide_exec_command_with_execution_policy(
                    policy,
                    super::ExecCommandRisk::Dangerous
                ),
                if approval == ApprovalPolicy::Never {
                    PermissionDecision::Deny
                } else {
                    PermissionDecision::Ask
                },
                "dangerous commands require a prompt or are forbidden"
            );
        }
        let untrusted = TaskExecutionPolicy {
            approval: ApprovalPolicy::UnlessTrusted,
            ..sandbox.clone()
        };
        assert_eq!(
            super::decide_exec_command_with_execution_policy(
                untrusted.clone(),
                super::ExecCommandRisk::Ordinary
            ),
            PermissionDecision::Ask
        );
        assert_eq!(
            super::decide_with_execution_policy(untrusted, EffectClass::WorkspaceMutation),
            PermissionDecision::Ask,
            "the pinned untrusted policy prompts for workspace mutations too"
        );
        assert_eq!(
            super::decide_exec_command_with_execution_policy(
                TaskExecutionPolicy {
                    approval: ApprovalPolicy::Granular(GranularApprovalPolicy::default()),
                    ..sandbox.clone()
                },
                super::ExecCommandRisk::Ordinary,
            ),
            PermissionDecision::Allow,
            "ordinary contained commands do not need a sandbox override prompt"
        );
        assert_eq!(
            super::decide_with_execution_policy(sandbox.clone(), EffectClass::SandboxEscalation),
            PermissionDecision::Ask
        );
        assert_eq!(
            super::decide_with_execution_policy(
                TaskExecutionPolicy {
                    approval: ApprovalPolicy::Granular(GranularApprovalPolicy::default()),
                    ..sandbox.clone()
                },
                EffectClass::SandboxEscalation
            ),
            PermissionDecision::Deny
        );
        assert_eq!(
            super::decide_with_execution_policy(
                TaskExecutionPolicy {
                    approval: ApprovalPolicy::Never,
                    ..sandbox.clone()
                },
                EffectClass::SandboxEscalation
            ),
            PermissionDecision::Deny
        );
    }

    #[test]
    fn granular_approval_categories_parse_independently() {
        assert_eq!(
            ApprovalPolicy::parse("granular:sandbox_approval,mcp_elicitations"),
            Ok(ApprovalPolicy::Granular(GranularApprovalPolicy {
                sandbox_approval: true,
                rules: false,
                skill_approval: false,
                request_permissions: false,
                mcp_elicitations: true,
            }))
        );
        assert_eq!(
            ApprovalPolicy::parse("granular:none"),
            Ok(ApprovalPolicy::Granular(GranularApprovalPolicy::default()))
        );
        assert!(ApprovalPolicy::parse("granular:rules,rules").is_err());
        assert!(ApprovalPolicy::parse("granular:unknown").is_err());
    }

    #[test]
    fn granular_approval_categories_gate_their_matching_effects() {
        let sandbox = TaskExecutionPolicy {
            sandbox: SandboxMode::WorkspaceWrite,
            ..TaskExecutionPolicy::default()
        };
        let categories = [
            (
                GranularApprovalPolicy {
                    sandbox_approval: true,
                    ..GranularApprovalPolicy::default()
                },
                EffectClass::SandboxEscalation,
            ),
            (
                GranularApprovalPolicy {
                    rules: true,
                    ..GranularApprovalPolicy::default()
                },
                EffectClass::RulePrompt,
            ),
            (
                GranularApprovalPolicy {
                    skill_approval: true,
                    ..GranularApprovalPolicy::default()
                },
                EffectClass::SkillScript,
            ),
            (
                GranularApprovalPolicy {
                    request_permissions: true,
                    ..GranularApprovalPolicy::default()
                },
                EffectClass::PermissionRequest,
            ),
            (
                GranularApprovalPolicy {
                    mcp_elicitations: true,
                    ..GranularApprovalPolicy::default()
                },
                EffectClass::McpElicitation,
            ),
        ];
        let all_effects = [
            EffectClass::SandboxEscalation,
            EffectClass::RulePrompt,
            EffectClass::SkillScript,
            EffectClass::PermissionRequest,
            EffectClass::McpElicitation,
        ];

        for (settings, allowed_effect) in categories {
            let policy = TaskExecutionPolicy {
                approval: ApprovalPolicy::Granular(settings),
                ..sandbox.clone()
            };
            for effect in all_effects {
                assert_eq!(
                    super::decide_with_execution_policy(policy.clone(), effect),
                    if effect == allowed_effect {
                        PermissionDecision::Ask
                    } else {
                        PermissionDecision::Deny
                    },
                    "granular setting {settings:?} must gate {effect:?}"
                );
            }
        }

        for effect in all_effects {
            assert_eq!(
                super::decide_with_execution_policy(sandbox.clone(), effect),
                PermissionDecision::Ask,
                "on-request keeps the prompt available for {effect:?}"
            );
            assert_eq!(
                super::decide_with_execution_policy(
                    TaskExecutionPolicy {
                        approval: ApprovalPolicy::Never,
                        ..sandbox.clone()
                    },
                    effect
                ),
                PermissionDecision::Deny,
                "never rejects escalation-style effects for {effect:?}"
            );
        }
    }

    #[test]
    fn danger_full_access_cannot_claim_a_network_restriction_without_a_native_enforcer() {
        let policy = TaskExecutionPolicy {
            sandbox: SandboxMode::DangerFullAccess,
            network: NetworkPolicy::Restricted,
            ..TaskExecutionPolicy::default()
        };

        assert_eq!(
            policy.validate(),
            Err("danger-full-access has unrestricted networking in the reference policy")
        );
    }

    #[test]
    fn explicit_windows_backend_cannot_be_ignored_by_another_sandbox_mode() {
        for sandbox in [SandboxMode::DangerFullAccess, SandboxMode::ExternalSandbox] {
            let policy = TaskExecutionPolicy {
                sandbox,
                windows_sandbox: super::WindowsSandboxMode::Mxc,
                windows_mxc_allowed: true,
                network: if sandbox == SandboxMode::DangerFullAccess {
                    NetworkPolicy::Enabled
                } else {
                    NetworkPolicy::Restricted
                },
                ..TaskExecutionPolicy::default()
            };
            assert_eq!(
                policy.validate(),
                Err("an explicit Windows backend requires read-only or workspace-write sandbox mode")
            );
        }
    }

    #[test]
    fn explicit_windows_backend_is_platform_scoped() {
        let policy = TaskExecutionPolicy {
            windows_sandbox: super::WindowsSandboxMode::Mxc,
            windows_mxc_allowed: true,
            ..TaskExecutionPolicy::default()
        };
        assert_eq!(
            policy.validate(),
            if cfg!(target_os = "windows") {
                Ok(())
            } else {
                Err("explicit Windows backend selection is only available on Windows")
            }
        );
    }

    #[test]
    fn explicit_mxc_is_rejected_when_the_host_policy_disallows_it() {
        let policy = TaskExecutionPolicy {
            windows_sandbox: super::WindowsSandboxMode::Mxc,
            windows_mxc_allowed: false,
            ..TaskExecutionPolicy::default()
        };
        assert_eq!(
            policy.validate(),
            Err("MXC is disabled by the Windows sandbox policy")
        );
    }

    #[test]
    fn windows_mxc_opt_out_is_platform_scoped() {
        let policy = TaskExecutionPolicy {
            windows_mxc_allowed: false,
            ..TaskExecutionPolicy::default()
        };
        assert_eq!(
            policy.validate(),
            if cfg!(target_os = "windows") {
                Ok(())
            } else {
                Err("Windows MXC policy options are only available on Windows")
            }
        );
    }

    #[test]
    fn ask_and_risk_based_keep_workspace_effects_inside_existing_scope() {
        for mode in [PermissionMode::Ask, PermissionMode::RiskBased] {
            assert_eq!(
                decide(mode, EffectClass::Workspace),
                PermissionDecision::Allow
            );
            assert_eq!(
                decide(mode, EffectClass::TaskControl),
                PermissionDecision::Allow
            );
        }
    }

    #[test]
    fn ask_prompts_for_each_process_effect_while_risk_based_uses_only_the_fixed_profile() {
        assert_eq!(
            decide(PermissionMode::Ask, EffectClass::FixedOfflineProcess),
            PermissionDecision::Ask
        );
        assert_eq!(
            decide(PermissionMode::Ask, EffectClass::ExternalOrUnclassified),
            PermissionDecision::Ask
        );
        assert_eq!(
            decide(PermissionMode::RiskBased, EffectClass::FixedOfflineProcess),
            PermissionDecision::Allow
        );
        assert_eq!(
            decide(
                PermissionMode::RiskBased,
                EffectClass::ExternalOrUnclassified
            ),
            PermissionDecision::Ask
        );
    }

    #[test]
    fn registered_offline_process_tools_require_sandbox_approval_only() {
        for name in [
            "offline_read_only_exec",
            "isolated_loopback_read_only_exec",
            "managed_connect_read_only_exec",
        ] {
            let effect = classify_registered_operation(name);
            assert_eq!(effect, EffectClass::SandboxedOfflineProcess, "{name}");

            let workspace_write = TaskExecutionPolicy::for_approval(ApprovalPolicy::OnRequest);
            assert_eq!(
                super::decide_with_execution_policy(workspace_write, effect),
                PermissionDecision::Ask,
                "on-request prompts for the Rejentt offline process path ({name})"
            );

            let granular_with_sandbox_approval = TaskExecutionPolicy::for_approval(
                ApprovalPolicy::Granular(GranularApprovalPolicy {
                    sandbox_approval: true,
                    ..GranularApprovalPolicy::default()
                }),
            );
            assert_eq!(
                super::decide_with_execution_policy(granular_with_sandbox_approval, effect),
                PermissionDecision::Ask,
                "only sandbox_approval controls the Rejentt offline process path ({name})"
            );

            let granular_without_sandbox_approval = TaskExecutionPolicy::for_approval(
                ApprovalPolicy::Granular(GranularApprovalPolicy {
                    rules: true,
                    ..GranularApprovalPolicy::default()
                }),
            );
            assert_eq!(
                super::decide_with_execution_policy(granular_without_sandbox_approval, effect),
                PermissionDecision::Deny,
                "rules cannot authorize the Rejentt offline process path ({name})"
            );
        }
    }

    #[test]
    fn unclassified_effects_fail_closed_in_granular_and_never_modes() {
        let effect = EffectClass::ExternalOrUnclassified;
        let granular_rules_only = ApprovalPolicy::Granular(GranularApprovalPolicy {
            rules: true,
            ..GranularApprovalPolicy::default()
        });
        let policy = TaskExecutionPolicy::for_approval(granular_rules_only);
        assert_eq!(
            super::decide_with_execution_policy(policy, effect),
            PermissionDecision::Deny
        );
        assert_eq!(
            super::decide_with_execution_policy(
                TaskExecutionPolicy::for_approval(ApprovalPolicy::ALL[2]),
                effect
            ),
            PermissionDecision::Deny
        );
        assert_eq!(
            super::decide_with_execution_policy(
                TaskExecutionPolicy::for_approval(ApprovalPolicy::Never),
                effect
            ),
            PermissionDecision::Deny
        );
        assert_eq!(
            super::decide_with_execution_policy(
                TaskExecutionPolicy::for_approval(ApprovalPolicy::OnRequest),
                effect
            ),
            PermissionDecision::Ask
        );
    }

    #[test]
    fn danger_full_access_does_not_change_the_approval_axis() {
        let policy = TaskExecutionPolicy::danger_full_access(ApprovalPolicy::OnRequest);

        assert_eq!(
            super::decide_with_execution_policy(policy.clone(), EffectClass::Workspace),
            PermissionDecision::Allow
        );
        assert_eq!(
            super::decide_with_execution_policy(policy.clone(), EffectClass::TaskControl),
            PermissionDecision::Allow
        );
        assert_eq!(
            super::decide_with_execution_policy(policy.clone(), EffectClass::ProcessExecution),
            PermissionDecision::Deny,
            "a process effect without its exact command cannot bypass classification"
        );
        assert_eq!(
            super::decide_with_execution_policy(policy.clone(), EffectClass::FixedOfflineProcess),
            PermissionDecision::Ask
        );
        assert_eq!(
            super::decide_with_execution_policy(
                policy.clone(),
                EffectClass::ExternalOrUnclassified
            ),
            PermissionDecision::Ask
        );
        assert_eq!(
            super::decide_with_execution_policy(policy, EffectClass::Unsupported),
            PermissionDecision::Deny
        );
        assert_eq!(
            decide(PermissionMode::RiskBased, EffectClass::Unsupported),
            PermissionDecision::Deny
        );
    }

    #[test]
    fn full_access_remains_a_permission_mode_alias() {
        assert_eq!(
            PermissionMode::parse("full-access"),
            Ok(PermissionMode::FullAccess)
        );
        assert_eq!(PermissionMode::parse("ask"), Ok(PermissionMode::Ask));
        assert_eq!(
            PermissionMode::parse("risk-based"),
            Ok(PermissionMode::RiskBased)
        );
    }

    #[test]
    fn legacy_status_alias_is_emitted_only_for_exact_policy_mappings() {
        assert_eq!(
            ApprovalPolicy::OnRequest.legacy_permission_mode(),
            Some("ask")
        );
        assert_eq!(
            ApprovalPolicy::ALL[2].legacy_permission_mode(),
            Some("risk-based")
        );
        assert_eq!(ApprovalPolicy::UnlessTrusted.legacy_permission_mode(), None);
        assert_eq!(ApprovalPolicy::Never.legacy_permission_mode(), None);
        assert_eq!(
            ApprovalPolicy::Granular(GranularApprovalPolicy {
                rules: true,
                ..GranularApprovalPolicy::default()
            })
            .legacy_permission_mode(),
            None
        );
    }

    #[test]
    fn exec_command_uses_the_single_registered_process_effect() {
        assert_eq!(
            classify_registered_operation("exec_command"),
            EffectClass::ProcessExecution,
            "exec_command uses the common approval and selected sandbox policy"
        );
    }

    #[test]
    fn registered_cli_effects_share_the_tools_registry_and_unknowns_are_risky() {
        assert_eq!(
            classify_registered_operation("read_file"),
            EffectClass::Workspace
        );
        assert_eq!(
            classify_registered_operation("git_status"),
            EffectClass::Workspace
        );
        assert_eq!(
            classify_registered_operation("apply_patch"),
            EffectClass::WorkspaceMutation
        );
        assert_eq!(
            classify_registered_operation("offline_cargo_test"),
            EffectClass::FixedOfflineProcess
        );
        assert_eq!(
            classify_registered_operation("unknown_effect"),
            EffectClass::ExternalOrUnclassified
        );
        assert_eq!(
            classify_registered_operation("exec_command"),
            EffectClass::ProcessExecution
        );
    }

    #[test]
    fn danger_full_access_sandbox_does_not_change_offline_process_authorization() {
        let policy = TaskExecutionPolicy::danger_full_access(ApprovalPolicy::OnRequest);
        assert_eq!(
            classify_registered_operation("offline_cargo_test"),
            EffectClass::FixedOfflineProcess
        );
        assert_eq!(
            super::decide_with_execution_policy(policy.clone(), EffectClass::FixedOfflineProcess),
            PermissionDecision::Ask
        );
        assert_eq!(
            classify_registered_operation("offline_read_only_exec"),
            EffectClass::SandboxedOfflineProcess
        );
        assert_eq!(
            super::decide_with_execution_policy(
                policy,
                classify_registered_operation("offline_read_only_exec")
            ),
            PermissionDecision::Ask
        );
    }
}

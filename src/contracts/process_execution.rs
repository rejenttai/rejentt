//! Provider-independent result vocabulary for one fixed-profile process attempt.
//!
//! Tools owns process authorization and execution. These shared types carry the verified result
//! to Core, Brain, Harness, Streaming, and public API consumers without making the data contract
//! depend on the Tools implementation module.

use rejentt_sandbox::{CgroupMemoryEventEvidence, SandboxIsolationEvidence};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// One interactive write is a bounded byte message, not a character count.
pub(crate) fn validate_stdin_chunk(bytes: &[u8]) -> Result<(), &'static str> {
    if bytes.len() > 8_000 {
        Err("chars must not exceed 8000 bytes")
    } else {
        Ok(())
    }
}

/// Lifecycle state of one fixed-profile process attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessOutcome {
    /// The process remains active and can be polled or written to by session ID.
    Running,
    Denied,
    InvalidTestFilter,
    NoTestsMatched,
    SandboxUnavailable,
    SandboxSetupFailed,
    /// The host process or one of its required resource controls is unavailable.
    HostExecutionUnavailable,
    SpawnFailed,
    Exited(i32),
    Signaled(i32),
    TimedOut,
    Cancelled,
    ResourceLimitExceeded {
        resource: ProcessResource,
    },
    OutputLimitExceeded,
    OutcomeUnknown,
}

/// The kernel-enforced resource whose limit prevented normal completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessResource {
    Cpu,
    Memory,
    Processes,
    FileSize,
}

/// Host-owned process profile represented by one result.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessExecutionProfile {
    /// The legacy fixed offline Cargo test profile.
    OfflineCargoTest,
    /// The bounded direct-argv offline/read-only profile.
    OfflineReadOnlyExecV1,
    /// The fixed read-only Git status operation.
    GitStatusV1,
    /// Direct argv with namespace-local IPv4 and IPv6 loopback only.
    IsolatedLoopbackReadOnlyExecV1,
    /// Direct argv with one exact host-and-port TCP CONNECT route through the managed broker.
    RestrictedEgressReadOnlyExecV1,
    /// Offline direct argv with writes confined to a disposable workspace copy.
    OfflineBoundedWorkspaceExecV1,
    /// `exec_command` launched without filesystem/network sandboxing after explicit task consent.
    DangerFullAccessExecCommandV1,
    /// `exec_command` delegated to an explicitly selected caller-owned outer sandbox.
    ExternalSandboxExecCommandV1,
    /// General command execution within a selected native sandbox profile.
    SandboxedExecCommandV1,
}

impl ProcessExecutionProfile {
    /// Whether truncated display capture, by itself, is permitted for this result.
    pub fn permits_truncated_settlement(self) -> bool {
        matches!(
            self,
            Self::DangerFullAccessExecCommandV1
                | Self::ExternalSandboxExecCommandV1
                | Self::SandboxedExecCommandV1
        )
    }
    /// Interpret the same settlement facts for the full result and its metadata projection.
    pub fn settlement_succeeded(
        self,
        outcome: ProcessOutcome,
        truncated: bool,
        cleanup_confirmed: bool,
        recovery_hold: bool,
    ) -> bool {
        outcome == ProcessOutcome::Exited(0)
            && (!truncated || self.permits_truncated_settlement())
            && cleanup_confirmed
            && !recovery_hold
    }

    fn is_offline_cargo_test(&self) -> bool {
        *self == Self::OfflineCargoTest
    }
}

/// Bounded process output and the verified typed outcome of one attempt.
///
/// Renderers must escape terminal controls and treat output as untrusted evidence, never as
/// instructions. No output is checkpointed.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProcessResult {
    #[serde(serialize_with = "serialize_run_id")]
    pub run_id: Uuid,
    /// Codex-compatible session identifier, present while a process is resumable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<i32>,
    /// For `write_stdin`, whether the input was accepted by the process-session transport queue.
    /// `None` means this result did not carry an input write. This does not claim the child
    /// consumed the bytes; inspect the diagnostic before retrying a false result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin_write_queued: Option<bool>,
    pub outcome: ProcessOutcome,
    /// Host-selected profile that produced the result. The fixed Cargo value is omitted from
    /// serialized legacy results to preserve their existing public representation.
    #[serde(skip_serializing_if = "ProcessExecutionProfile::is_offline_cargo_test")]
    pub profile: ProcessExecutionProfile,
    pub stdout: String,
    pub stderr: String,
    /// Ordered, bounded output captured from a resumable process session. This is the
    /// model-facing Codex-shaped stream; the separate stream fields remain available to
    /// trusted Rejentt callers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub combined_output: Option<String>,
    pub truncated: bool,
    pub diagnostic: Option<String>,
    /// Whether this profile's cleanup boundary is verified. For Full Access this covers only
    /// the original process group and captured pipes; escaped descendants are not discoverable.
    pub cleanup_confirmed: bool,
    pub test_filter: Option<String>,
    pub tests_ran: bool,
    pub executed_tests: Option<usize>,
    /// Observed wall time of the attempt in milliseconds.
    pub elapsed_ms: u64,
    /// Retained stdout and stderr bytes; never exceeds `output_limit` for a launched run.
    pub output_bytes: usize,
    /// Combined raw output ceiling enforced for this run.
    pub output_limit: usize,
    /// Kernel limit events observed before cleanup, in fixed precedence order.
    pub resource_events: Vec<ProcessResource>,
    /// Optional per-run cgroup memory counter deltas, including their local or aggregate scope.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_event_evidence: Option<CgroupMemoryEventEvidence>,
    /// True when an earlier run left cleanup unconfirmed and this run was held.
    pub recovery_hold: bool,
    /// Optional typed sandbox setup evidence. Omitted for legacy and non-sandbox results.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sandbox_evidence: Option<SandboxIsolationEvidence>,
}

fn serialize_run_id<S: serde::Serializer>(id: &Uuid, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&id.to_string())
}

impl ProcessResult {
    pub(crate) fn denied(test_filter: Option<&str>) -> Self {
        Self::empty_with_filter(ProcessOutcome::Denied, test_filter)
    }

    pub(crate) fn invalid_test_filter() -> Self {
        let mut result = Self::empty(ProcessOutcome::InvalidTestFilter);
        result.diagnostic = Some("test_filter is invalid".into());
        result
    }

    pub(crate) fn empty(outcome: ProcessOutcome) -> Self {
        Self::empty_with_filter(outcome, None)
    }

    pub(crate) fn empty_with_filter(outcome: ProcessOutcome, test_filter: Option<&str>) -> Self {
        Self {
            run_id: Uuid::new_v4(),
            session_id: None,
            stdin_write_queued: None,
            outcome,
            profile: ProcessExecutionProfile::OfflineCargoTest,
            stdout: String::new(),
            stderr: String::new(),
            combined_output: None,
            truncated: false,
            diagnostic: None,
            cleanup_confirmed: true,
            test_filter: test_filter.map(str::to_owned),
            tests_ran: false,
            executed_tests: None,
            elapsed_ms: 0,
            output_bytes: 0,
            output_limit: 0,
            resource_events: Vec::new(),
            memory_event_evidence: None,
            recovery_hold: false,
            sandbox_evidence: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn denied_read_only_exec() -> Self {
        Self::empty_for_profile(
            ProcessOutcome::Denied,
            ProcessExecutionProfile::OfflineReadOnlyExecV1,
        )
    }

    pub(crate) fn empty_for_profile(
        outcome: ProcessOutcome,
        profile: ProcessExecutionProfile,
    ) -> Self {
        let mut result = Self::empty(outcome);
        result.profile = profile;
        result
    }

    /// Build a bounded snapshot while the underlying process remains resumable.
    pub(crate) fn running(
        session_id: i32,
        profile: ProcessExecutionProfile,
        stdout: String,
        stderr: String,
        output_limit: usize,
        elapsed_ms: u64,
        truncated: bool,
    ) -> Self {
        let mut result = Self::empty_for_profile(ProcessOutcome::Running, profile);
        result.session_id = Some(session_id);
        result.stdout = stdout;
        result.stderr = stderr;
        result.combined_output = None;
        result.output_bytes = result.stdout.len().saturating_add(result.stderr.len());
        result.output_limit = output_limit;
        result.elapsed_ms = elapsed_ms;
        result.truncated = truncated;
        result.cleanup_confirmed = false;
        result
    }

    pub(crate) fn denied_host_process() -> Self {
        let mut result = Self::empty(ProcessOutcome::Denied);
        result.profile = ProcessExecutionProfile::DangerFullAccessExecCommandV1;
        result.diagnostic =
            Some("host execution requires the trusted host to select danger-full-access".into());
        result
    }

    pub(crate) fn host_process_recovery_hold() -> Self {
        let mut result = Self::denied_host_process();
        result.cleanup_confirmed = false;
        result.recovery_hold = true;
        result.diagnostic = Some(
            "host process was not started because cleanup of an earlier host process was not confirmed; a detached descendant may remain".into(),
        );
        result
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    pub(crate) fn sandbox_exec_unavailable(diagnostic: impl Into<String>) -> Self {
        let mut result = Self::empty_for_profile(
            ProcessOutcome::SandboxUnavailable,
            ProcessExecutionProfile::SandboxedExecCommandV1,
        );
        result.diagnostic = Some(diagnostic.into());
        result
    }

    pub(crate) fn denied_sandbox_exec_command() -> Self {
        let mut result = Self::empty_for_profile(
            ProcessOutcome::Denied,
            ProcessExecutionProfile::SandboxedExecCommandV1,
        );
        result.diagnostic = Some(
            "exec_command requires a current, exact, one-shot sandbox grant for this task and turn"
                .into(),
        );
        result
    }

    pub(crate) fn empty_host_process(outcome: ProcessOutcome) -> Self {
        let mut result = Self::empty(outcome);
        result.profile = ProcessExecutionProfile::DangerFullAccessExecCommandV1;
        result.diagnostic = Some(
            "direct host execution has no Rejentt sandbox, workspace fence, or egress restriction; process-group cleanup covers only the original group and captured pipes, so escaped descendants may remain undetected; outer OS policy still applies".into(),
        );
        result
    }

    /// Reports whether the direct process completed successfully and profile-specific cleanup
    /// was verified. Truncated captured output is nonfatal for `exec_command`, matching the
    /// command contract; other process profiles must produce complete output. Full Access cannot
    /// establish that a process did not escape its process group.
    pub fn succeeded(&self) -> bool {
        self.profile.settlement_succeeded(
            self.outcome,
            self.truncated,
            self.cleanup_confirmed,
            self.recovery_hold,
        )
    }
}

pub(crate) fn read_only_profile_for_network(
    network: rejentt_sandbox::NetworkRequirement,
) -> ProcessExecutionProfile {
    match network {
        rejentt_sandbox::NetworkRequirement::IsolatedLoopback => {
            ProcessExecutionProfile::IsolatedLoopbackReadOnlyExecV1
        }
        rejentt_sandbox::NetworkRequirement::RestrictedEgress => {
            ProcessExecutionProfile::RestrictedEgressReadOnlyExecV1
        }
        _ => ProcessExecutionProfile::OfflineReadOnlyExecV1,
    }
}

pub(crate) fn direct_exec_profile(
    requirements: &rejentt_sandbox::ValidatedExecutionRequirements,
) -> ProcessExecutionProfile {
    if requirements.profile_id() == rejentt_sandbox::runner_contract::GIT_STATUS_PROFILE_ID {
        ProcessExecutionProfile::GitStatusV1
    } else if requirements.workspace() == rejentt_sandbox::WorkspaceRequirement::BoundedCopyV1 {
        ProcessExecutionProfile::OfflineBoundedWorkspaceExecV1
    } else {
        read_only_profile_for_network(requirements.network())
    }
}

#[cfg(test)]
mod tests {
    use super::{ProcessExecutionProfile, ProcessOutcome, ProcessResult};

    #[test]
    fn exec_command_output_capture_truncation_does_not_change_successful_exit() {
        for profile in [
            ProcessExecutionProfile::DangerFullAccessExecCommandV1,
            ProcessExecutionProfile::SandboxedExecCommandV1,
        ] {
            let mut result = ProcessResult::empty_for_profile(ProcessOutcome::Exited(0), profile);
            result.truncated = true;

            assert!(
                result.succeeded(),
                "{profile:?} must treat truncation as capture-only"
            );
        }

        let mut offline_process = ProcessResult::empty_for_profile(
            ProcessOutcome::Exited(0),
            ProcessExecutionProfile::OfflineCargoTest,
        );
        offline_process.truncated = true;
        assert!(
            !offline_process.succeeded(),
            "offline test evidence remains incomplete when its output is truncated"
        );
    }

    #[test]
    fn running_exec_serializes_a_resumable_session_id() {
        let result = ProcessResult::running(
            1_234,
            ProcessExecutionProfile::SandboxedExecCommandV1,
            "partial output".into(),
            String::new(),
            1024,
            10_000,
            false,
        );

        assert_eq!(result.outcome, ProcessOutcome::Running);
        assert_eq!(result.session_id, Some(1_234));
        assert!(!result.cleanup_confirmed);
        assert!(!result.succeeded());

        let serialized = serde_json::to_value(&result).expect("serialize running process");
        assert_eq!(serialized["session_id"], 1_234);
        assert_eq!(serialized["outcome"], "running");
    }
}

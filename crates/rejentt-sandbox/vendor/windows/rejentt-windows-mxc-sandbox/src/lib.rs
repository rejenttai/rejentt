//! Native Windows MXC helper. Policy conversion is portable; execution requires
//! a usable process security environment and never enters MXC's ACL fallbacks.

#[cfg(windows)]
mod availability;
#[cfg(windows)]
mod native;
#[cfg(any(windows, test))]
mod policy;
#[cfg(windows)]
mod windows;

use std::collections::HashMap;
#[cfg(windows)]
use std::path::Path;
use std::path::PathBuf;

#[cfg(windows)]
use anyhow::Result;
#[cfg(windows)]
use rejentt_absolute_path::AbsolutePathBuf;
use rejentt_sandbox_permissions::models::PermissionProfile;

#[derive(Debug)]
struct MxcCommand {
    permissions: PermissionProfile,
    sandbox_policy_cwd: PathBuf,
    workspace_roots: Vec<PathBuf>,
    command: Vec<String>,
    deny_read_paths: Vec<PathBuf>,
}

/// Host-authorized inputs for a native MXC launch. This value stays in the
/// Rejentt process and is never reconstructed from workload-controlled argv or
/// environment data.
#[derive(Debug)]
pub struct MxcSandboxSpec {
    pub permission_profile: PermissionProfile,
    pub sandbox_policy_cwd: PathBuf,
    pub workspace_roots: Vec<PathBuf>,
    pub command: Vec<String>,
    pub command_cwd: PathBuf,
    pub environment: HashMap<String, String>,
    pub deny_read_paths: Vec<PathBuf>,
    pub tty: bool,
}

/// Whether the executor can create a native MXC process security environment.
/// This deliberately excludes MXC's older AppContainer fallback backends.
pub fn is_available() -> bool {
    #[cfg(windows)]
    {
        availability::is_available()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Start a native MXC process directly from the trusted host execution path.
/// The returned process is adapted to Rejentt's shared process/session contract.
#[cfg(windows)]
pub fn spawn(spec: MxcSandboxSpec) -> Result<rejentt_pty::SpawnedProcess> {
    let tty = spec.tty;
    let request = windows::prepare_request(spec)?;
    native::spawn(request, tty)
}

/// Resolve configured symbols and snapshot deny globs for policy inspection.
/// Reuses MXC's resolution without adding native grants or protections.
#[cfg(windows)]
pub fn prepare_file_system_policy(
    policy: rejentt_sandbox_permissions::permissions::FileSystemSandboxPolicy,
    env: &HashMap<String, String>,
    policy_cwd: &AbsolutePathBuf,
    workspace_roots: &[AbsolutePathBuf],
    command_cwd: &Path,
) -> Result<rejentt_sandbox_permissions::permissions::FileSystemSandboxPolicy> {
    use rejentt_path_uri::PathUri;

    let env_entries = env
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>();
    let mut policy = policy::materialize_temporary_paths(policy, &env_entries)?;
    let denied = rejentt_windows_sandbox::resolve_windows_deny_read_paths(&policy, policy_cwd)
        .map_err(anyhow::Error::msg)?;
    policy = policy.with_expanded_deny_globs(denied);
    if policy.has_full_disk_write_access() {
        return Ok(policy);
    }
    let volumes = windows::volume_roots(policy_cwd.as_path(), command_cwd)?;
    let read_volumes = windows::implicit_read_roots(&volumes, policy_cwd.as_path(), command_cwd)?;
    let volumes = volumes
        .into_iter()
        .map(PathUri::from_host_native_path)
        .collect::<std::io::Result<Vec<_>>>()?;
    let workspace_roots = workspace_roots
        .iter()
        .map(|root| PathUri::from_host_native_path(root.as_path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    Ok(policy::materialize_volume_roots(
        policy,
        &volumes,
        &read_volumes,
        &workspace_roots,
    )?)
}

#[cfg(test)]
#[path = "policy_tests.rs"]
mod tests;

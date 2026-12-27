//! Native Windows MXC helper. Policy conversion is portable; execution requires
//! a usable process security environment and never enters MXC's ACL fallbacks.

#[cfg(windows)]
mod availability;
#[cfg(windows)]
mod native;
#[cfg(windows)]
mod receipt;
#[cfg(windows)]
pub use receipt::{MxcReceipt, MxcReceiptTracker};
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
use serde::{Deserialize, Serialize};

/// Internal entry point used when Rejentt relaunches itself as the native MXC
/// command wrapper.
pub const REJENTT_WINDOWS_MXC_ARG1: &str = "--__rejentt-windows-mxc";

#[derive(Debug, Deserialize, Serialize)]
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
}

/// Self-launch arguments for the MXC wrapper; its environment contains private launch metadata.
pub struct MxcLauncherInvocation {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub command_cwd: PathBuf,
    pub environment: HashMap<String, String>,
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

/// Build an internal MXC wrapper invocation from host-authorized launch state.
/// The wrapper inherits Rejentt's normal pipes or ConPTY handles; it then asks
/// MXC to spawn the workload with inherited stdio, matching the pinned source.
#[cfg(windows)]
pub fn create_launcher_invocation(
    spec: MxcSandboxSpec,
    tracker: &MxcReceiptTracker,
) -> Result<MxcLauncherInvocation> {
    use anyhow::Context;

    let MxcSandboxSpec {
        permission_profile,
        sandbox_policy_cwd,
        workspace_roots,
        command,
        command_cwd,
        mut environment,
        deny_read_paths,
    } = spec;
    for required in ["SystemDrive", "LOCALAPPDATA"] {
        let value = std::env::var(required)
            .ok()
            .filter(|value| !value.is_empty())
            .with_context(|| format!("native MXC requires a nonempty host {required} value"))?;
        environment.retain(|key, _| !key.eq_ignore_ascii_case(required));
        environment.insert(required.to_owned(), value);
    }
    let request = MxcCommand {
        permissions: permission_profile,
        sandbox_policy_cwd,
        workspace_roots,
        command,
        deny_read_paths,
    };
    let payload = serde_json::to_string(&(request, &tracker.endpoint))?;
    rejentt_windows_sandbox::environment_transport::encode(&payload, &mut environment)?;
    Ok(MxcLauncherInvocation {
        program: resolve_wrapper_executable()?,
        args: vec![REJENTT_WINDOWS_MXC_ARG1.to_owned()],
        command_cwd,
        environment,
    })
}

#[cfg(windows)]
fn resolve_wrapper_executable() -> Result<PathBuf> {
    use anyhow::Context;

    let current = std::env::current_exe().context("resolve the current Rejentt executable")?;
    let wrapper_name = "rejentt.exe";
    let mut candidates = vec![current.clone()];
    if let Some(parent) = current.parent() {
        candidates.push(parent.join(wrapper_name));
        if let Some(package_dir) = parent.parent() {
            candidates.push(package_dir.join(wrapper_name));
        }
    }
    for candidate in candidates {
        if candidate
            .file_name()
            .is_some_and(|name| name.eq_ignore_ascii_case(wrapper_name))
            && candidate.is_file()
        {
            return std::fs::canonicalize(candidate)
                .context("resolve the installed Rejentt CLI MXC wrapper");
        }
    }
    anyhow::bail!("the Rejentt CLI MXC wrapper is not installed beside this frontend")
}

/// Internal MXC command wrapper used by Rejentt's shared process session.
#[cfg(windows)]
pub fn run_main() -> ! {
    let mut environment = std::env::vars().collect::<HashMap<_, _>>();
    let (command, endpoint): (MxcCommand, receipt::Endpoint) =
        rejentt_windows_sandbox::environment_transport::decode_and_scrub(&mut environment)
            .and_then(|payload| {
                serde_json::from_str(&payload)
                    .map_err(|_| anyhow::anyhow!("invalid native MXC launcher request"))
            })
            .unwrap_or_else(|error| exit_with_error(1_000_001, error));
    let mut writer = receipt::Writer::connect(&endpoint)
        .unwrap_or_else(|error| exit_with_error(1_000_001, error));
    // Only the decoded workload environment reaches the SDK. The control
    // endpoint and its non-inheritable handle are not part of the payload.
    let request = (|| {
        anyhow::ensure!(
            is_available(),
            "native MXC is unavailable on this Windows build"
        );
        windows::prepare_request(command, environment)
    })()
    .unwrap_or_else(|error| {
        let _ = writer.rejected();
        exit_with_error(1_000_001, error)
    });
    let code = match native::launch(request, &mut writer) {
        Ok(code) => code,
        Err(error) => exit_with_error(error.exit_code(), error),
    };
    std::process::exit(code)
}

#[cfg(windows)]
fn exit_with_error(code: i32, error: impl std::fmt::Display) -> ! {
    windows::log_launch(format_args!("launch failed: {error}"));
    eprintln!("Rejentt MXC launcher: {error}");
    std::process::exit(code)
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

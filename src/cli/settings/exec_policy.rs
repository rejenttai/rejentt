//! Loads the user's Codex-compatible command rules for the shared task runtime.

use super::ensure_private_permissions_with_source;
#[cfg(not(windows))]
use super::open_private_file;
use crate::cli::config::{parse_config, MAX_CONFIG_BYTES};
use crate::tools::owner_settings::is_link;
use rejentt_execpolicy::{Policy, PolicyParser};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

const RULES_DIRECTORY: &str = "rules";
const RULES_EXTENSION: &str = "rules";

/// Loads user rules and, only after an explicit user trust decision, project
/// rules from the task workspace. This mirrors Codex's user/project policy
/// layers while keeping project files out of the authority path by default.
pub(in crate::cli) fn load_exec_policy_rules_for_workspace(
    config_path: &Path,
    workspace_path: Option<&Path>,
) -> io::Result<Policy> {
    let policy = load_policy(config_path, workspace_path, trusted_project_root)?;
    if !policy.network_rules().is_empty() {
        policy
            .validate_compiled_network_domains()
            .map_err(io::Error::other)?;
        return Err(io::Error::other(
            "network rules in command policy files are not supported by the current network authorization contract",
        ));
    }
    Ok(policy)
}

fn load_policy(
    config_path: &Path,
    workspace_path: Option<&Path>,
    project_root: impl FnOnce(&Path, &Path) -> io::Result<Option<PathBuf>>,
) -> io::Result<Policy> {
    let user_rules_dir = config_path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "config path has no parent"))?
        .join(RULES_DIRECTORY);
    let mut parser = PolicyParser::new();
    if let Some(paths) = load_rule_paths(&user_rules_dir, true)? {
        parse_rule_paths(&mut parser, paths, true)?;
    }
    if let Some(workspace_path) = workspace_path {
        if let Some(project_root) = project_root(config_path, workspace_path)? {
            let rules_dir = project_rule_directory(&project_root, workspace_path)?;
            if let Some(paths) = load_rule_paths(&rules_dir, false)? {
                parse_rule_paths(&mut parser, paths, false)?;
            }
        }
    }
    Ok(parser.build())
}

#[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
pub(crate) fn load_qualified_network_policy(
    config_path: &Path,
    workspace_path: Option<&Path>,
    execution: crate::tools::permission_policy::TaskExecutionPolicy,
    platform: rejentt_network_proxy::Platform,
) -> io::Result<(Policy, Option<rejentt_network_proxy::NetworkProxyConfig>)> {
    use crate::tools::permission_policy::{NetworkPolicy, SandboxMode};
    use rejentt_network_proxy::{compile_saved_domain_policy, NetworkProxyConstraints, Platform};

    // A private mode bit is insufficient when the task can mutate the same
    // user's settings directory. Resolve aliases and refuse physical overlap
    // with the entire owner config/rules root before reading any authority.
    if let Some(workspace) = workspace_path {
        let owner_root = config_path
            .parent()
            .ok_or_else(|| io::Error::other("network controller config has no parent"))?;
        // A final canonical path alone misses an outside -> workspace
        // chooser -> outside alias chain. Qualification conservatively
        // accepts only a direct, absolute owner directory path.
        if !owner_root.is_absolute()
            || owner_root
                .components()
                .any(|part| part == std::path::Component::ParentDir)
        {
            return Err(io::Error::other(
                "network controller settings path is not direct",
            ));
        }
        for ancestor in owner_root.ancestors() {
            if !fs::symlink_metadata(ancestor)?.file_type().is_dir() {
                return Err(io::Error::other(
                    "network controller settings path traverses an alias",
                ));
            }
        }
        crate::tools::owner_settings::verify_owner_settings_disjoint(workspace, owner_root)
            .map_err(|_| {
                io::Error::other("network controller settings root overlaps the task workspace")
            })?;
    }
    // Same ordinary owner settings path and permissions as the existing trust
    // source. No project or REJENTT_CONFIG override supplies controller authority.
    let (parsed, controller) = match open_private_file(config_path) {
        Ok(file) => {
            let metadata = file.metadata()?;
            use std::os::unix::fs::MetadataExt;
            if !metadata.is_file() || metadata.nlink() != 1 {
                return Err(io::Error::other(
                    "network controller is not an unaliased regular file",
                ));
            }
            ensure_private_permissions_with_source(config_path, &metadata, "user config")
                .map_err(|_| io::Error::other("unsafe network controller config"))?;
            let mut bytes = Vec::new();
            file.take(MAX_CONFIG_BYTES + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 > MAX_CONFIG_BYTES {
                return Err(io::Error::other("network controller config too large"));
            }
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| io::Error::other("invalid network controller config"))?;
            crate::cli::config::parse_qualified_network_controller(text)
                .map_err(|_| io::Error::other("invalid or unsupported network controller config"))?
        }
        Err(cause) if cause.kind() == io::ErrorKind::NotFound => (Default::default(), None),
        Err(cause) => return Err(cause),
    };
    if let Some(workspace) = workspace_path {
        if matches!(
            execution.sandbox,
            SandboxMode::WorkspaceWrite | SandboxMode::ExternalSandbox
        ) {
            verify_trusted_roots_for_writable_workspace(&parsed, workspace)?;
        }
    }
    let policy = load_policy(config_path, workspace_path, |_, workspace| {
        trusted_project_root_from_config(parsed, workspace)
    })?;
    policy
        .validate_compiled_network_domains()
        .map_err(io::Error::other)?;
    let Some(controller) = controller.filter(|config| config.enabled) else {
        if policy.network_rules().is_empty() {
            return Ok((policy, None));
        }
        return Err(io::Error::other(
            "network rules require an enabled trusted controller",
        ));
    };
    if workspace_path.is_none()
        || platform != Platform::Linux
        || execution.network != NetworkPolicy::Restricted
        || !matches!(
            execution.sandbox,
            SandboxMode::ReadOnly | SandboxMode::WorkspaceWrite
        )
    {
        return Err(io::Error::other(
            "managed network controller is not qualified for the selected native route",
        ));
    }
    let (allowed, denied) = policy.compiled_network_domains();
    let effective = compile_saved_domain_policy(
        controller,
        &NetworkProxyConstraints::default(),
        allowed,
        &denied,
        platform,
    )
    .map_err(io::Error::other)?;
    Ok((policy, Some(effective)))
}

fn load_rule_paths(directory: &Path, private: bool) -> io::Result<Option<Vec<PathBuf>>> {
    if !private {
        let Some(project_config_dir) = directory.parent() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "project rules path has no parent",
            ));
        };
        match fs::symlink_metadata(project_config_dir) {
            Ok(metadata) if metadata.file_type().is_dir() && !is_link(&metadata) => {}
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "project execution policy path '{}' is not a directory",
                        project_config_dir.display()
                    ),
                ));
            }
            Err(cause) if cause.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(cause) => return Err(cause),
        }
    }
    let directory_metadata = match fs::symlink_metadata(directory) {
        Ok(metadata) => metadata,
        Err(cause) if cause.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(cause) => return Err(cause),
    };
    if !directory_metadata.file_type().is_dir() || is_link(&directory_metadata) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "execution policy path '{}' is not a directory",
                directory.display()
            ),
        ));
    }
    if private {
        ensure_private_permissions_with_source(
            directory,
            &directory_metadata,
            "execution policy directory",
        )
        .map_err(|cause| {
            io::Error::other(format!("unsafe execution policy directory: {cause:?}"))
        })?;
    }
    let mut paths = collect_policy_paths(directory)?;
    paths.sort();
    Ok(Some(paths))
}

fn parse_rule_paths(
    parser: &mut PolicyParser,
    paths: Vec<PathBuf>,
    private: bool,
) -> io::Result<()> {
    for path in paths {
        let contents = read_rule_file(&path, private)?;
        let identifier = path.to_string_lossy();
        parser.parse(&identifier, &contents).map_err(|cause| {
            io::Error::other(format!(
                "invalid execution policy file '{}': {cause}",
                path.display()
            ))
        })?;
    }
    Ok(())
}

// Rules and the trust configuration are authority, not merely workspace text.
// Require a direct regular file with no hard-link aliases. This checks the
// opened object, not just a pathname snapshot.
fn open_authority_file(path: &Path) -> io::Result<fs::File> {
    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?
    };
    #[cfg(not(windows))]
    let file = open_private_file(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || is_link(&metadata) {
        return Err(io::Error::other(
            "execution policy authority is not a direct regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() != 1 {
            return Err(io::Error::other(
                "execution policy authority has hard-link aliases",
            ));
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        };
        let mut information = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
        // SAFETY: the file handle is live and the output is writable for this call.
        if unsafe {
            GetFileInformationByHandle(file.as_raw_handle().cast(), information.as_mut_ptr())
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a successful call initialized the entire output.
        if unsafe { information.assume_init() }.nNumberOfLinks != 1 {
            return Err(io::Error::other(
                "execution policy authority has hard-link aliases",
            ));
        }
    }
    #[cfg(not(any(unix, windows)))]
    return Err(io::Error::other(
        "execution policy authority alias verification is unavailable",
    ));
    #[cfg(any(unix, windows))]
    Ok(file)
}

fn read_rule_file(path: &Path, private: bool) -> io::Result<String> {
    let file = open_authority_file(path)?;
    let metadata = file.metadata()?;
    if private {
        ensure_private_permissions_with_source(path, &metadata, "execution policy file").map_err(
            |cause| io::Error::other(format!("unsafe execution policy file: {cause:?}")),
        )?;
    }
    let mut contents = String::new();
    let mut file = file;
    file.read_to_string(&mut contents)?;
    Ok(contents)
}

fn read_owner_trust_config(
    config_path: &Path,
) -> io::Result<Option<crate::cli::config::ParsedConfig>> {
    let file = match open_authority_file(config_path) {
        Ok(file) => file,
        // An unavailable or unsafe trust source cannot authorize project
        // rules; user rules and the selected sandbox remain usable.
        Err(_) => return Ok(None),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Ok(None);
    }
    if ensure_private_permissions_with_source(config_path, &metadata, "user config").is_err() {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    if file
        .take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return Ok(None);
    }
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Ok(None);
    }
    let Ok(text) = String::from_utf8(bytes) else {
        return Ok(None);
    };
    let Ok(parsed) = parse_config(&text) else {
        return Ok(None);
    };
    Ok(Some(parsed))
}

fn trusted_project_root(config_path: &Path, workspace_path: &Path) -> io::Result<Option<PathBuf>> {
    match read_owner_trust_config(config_path)? {
        Some(parsed) => trusted_project_root_from_config(parsed, workspace_path),
        None => Ok(None),
    }
}

fn verify_trusted_roots_for_writable_workspace(
    parsed: &crate::cli::config::ParsedConfig,
    workspace: &Path,
) -> io::Result<()> {
    for (path, trust) in &parsed.project_trust {
        if *trust == Some(true) {
            crate::tools::owner_settings::verify_no_trusted_descendant(workspace, path)?;
        }
    }
    Ok(())
}

/// Admit an exact extra writable root for a native runtime (for example a
/// workload temporary directory), not a symbolic or inherited temp path.
/// An ambient root cannot rely on the selected workspace's metadata masks.
#[cfg(any(windows, target_os = "macos", test))]
pub(crate) fn verify_ambient_writable_authority(
    root: &crate::tools::WorkspaceRoot,
) -> Result<(), &'static str> {
    let named = crate::tools::capture_workspace_root_at(root.path())
        .map_err(|_| "ambient writable directory is unavailable")?;
    if named
        .identity()
        .map_err(|_| "ambient directory identity is unavailable")?
        != root
            .identity()
            .map_err(|_| "ambient directory identity is unavailable")?
    {
        return Err("ambient writable directory no longer names its captured root");
    }
    let path = root.path();
    crate::tools::owner_settings::verify_current_owner_settings_disjoint(path)?;
    if let Some(paths) = super::user_settings_paths() {
        let parsed = read_owner_trust_config(&paths.model)
            .map_err(|_| "owner project trust source is unavailable")?;
        if let Some(parsed) = parsed {
            for (trusted, trust) in &parsed.project_trust {
                if *trust == Some(true) {
                    crate::tools::owner_settings::verify_ambient_trusted_authority(path, trusted)
                        .map_err(|_| "ambient writable directory overlaps trusted policy authority")?;
                }
            }
        }
    }
    Ok(())
}

/// Shared host effect admission. Use the same validated ordinary owner trust
/// settings as the command rule loader, not task/project-supplied settings.
pub(crate) fn verify_writable_workspace_owner_authority(
    workspace: &crate::tools::WorkspaceRoot,
) -> Result<(), &'static str> {
    verify_writable_workspace_owner_authority_with_native_metadata(workspace, false)
}

/// Windows ACL backends protect existing metadata objects, not absent paths.
/// MXC emits a readonly path for missing metadata, but first-creation native
/// enforcement has not yet been qualified. No native writable process may
/// supply its own rule source for the exact owner-trusted workspace.
#[cfg(windows)]
pub(crate) fn verify_windows_native_writable_workspace_authority(
    workspace: &crate::tools::WorkspaceRoot,
) -> Result<(), &'static str> {
    verify_writable_workspace_owner_authority_with_native_metadata(workspace, true)
}

fn verify_writable_workspace_owner_authority_with_native_metadata(
    workspace: &crate::tools::WorkspaceRoot,
    require_existing_native_metadata: bool,
) -> Result<(), &'static str> {
    let named = crate::tools::capture_workspace_root_at(workspace.path())
        .map_err(|_| "writable workspace path is unavailable")?;
    if named
        .identity()
        .map_err(|_| "workspace identity is unavailable")?
        != workspace
            .identity()
            .map_err(|_| "workspace identity is unavailable")?
    {
        return Err("writable workspace path no longer names the captured workspace");
    }
    let workspace = workspace.path();
    crate::tools::owner_settings::verify_current_owner_settings_disjoint(workspace)?;
    if let Some(paths) = super::user_settings_paths() {
        let parsed = read_owner_trust_config(&paths.model)
            .map_err(|_| "owner project trust source is unavailable")?;
        if let Some(parsed) = parsed {
            verify_trusted_roots_for_writable_workspace(&parsed, workspace)
                .map_err(|_| "a separately trusted project overlaps the writable task workspace")?;
            if require_existing_native_metadata {
                verify_trusted_windows_metadata_root(&parsed, workspace).map_err(|_| {
                    "Windows native workspace-write requires an existing direct .codex directory in the owner-trusted workspace; create it as the owner or select ReadOnly"
                })?;
            }
        }
    }
    Ok(())
}

fn verify_trusted_windows_metadata_root(
    parsed: &crate::cli::config::ParsedConfig,
    workspace: &Path,
) -> io::Result<()> {
    let workspace = fs::canonicalize(workspace)?;
    for (configured_path, trusted) in &parsed.project_trust {
        if *trusted != Some(true) {
            continue;
        }
        let configured_path = match fs::canonicalize(configured_path) {
            Ok(path) => path,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        if same_native_path(&workspace, &configured_path) {
            // Do not create filesystem objects on the owner's behalf. The
            // owner must supply a real non-reparse metadata directory before
            // legacy ACL-based or unqualified MXC first-creation execution.
            let metadata = fs::symlink_metadata(workspace.join(".codex"))?;
            if !metadata.is_dir() || is_link(&metadata) {
                return Err(io::Error::other(
                    "owner-trusted workspace metadata is not a direct directory",
                ));
            }
        }
    }
    Ok(())
}

fn trusted_project_root_from_config(
    parsed: crate::cli::config::ParsedConfig,
    workspace_path: &Path,
) -> io::Result<Option<PathBuf>> {
    if !parsed
        .project_trust
        .values()
        .any(|trust| *trust == Some(true))
    {
        return Ok(None);
    }

    let workspace = fs::canonicalize(workspace_path)?;
    let mut candidates = vec![workspace.clone()];
    let root_markers = parsed
        .project_root_markers
        .unwrap_or_else(|| vec![".git".to_owned()]);
    if let Some(repository_root) = repository_root(&workspace, &root_markers)? {
        if repository_root != workspace {
            candidates.push(repository_root);
        }
    }
    for candidate in candidates {
        for (configured_path, trust_level) in &parsed.project_trust {
            let configured_path = match fs::canonicalize(configured_path) {
                Ok(path) => path,
                Err(cause) if cause.kind() == io::ErrorKind::NotFound => continue,
                Err(cause) => return Err(cause),
            };
            if same_native_path(&candidate, &configured_path) {
                return Ok(if *trust_level == Some(true) {
                    Some(candidate)
                } else {
                    None
                });
            }
        }
    }
    Ok(None)
}

fn repository_root(workspace: &Path, markers: &[String]) -> io::Result<Option<PathBuf>> {
    if markers.is_empty() {
        return Ok(None);
    }
    for candidate in workspace.ancestors() {
        for marker in markers {
            let marker_path = candidate.join(marker);
            let Ok(metadata) = fs::metadata(&marker_path) else {
                continue;
            };
            if marker == ".git"
                && metadata.is_dir()
                && fs::metadata(marker_path.join("HEAD")).is_err()
            {
                continue;
            }
            return fs::canonicalize(candidate).map(Some);
        }
    }
    Ok(None)
}

#[cfg(windows)]
fn same_native_path(left: &Path, right: &Path) -> bool {
    left.to_string_lossy()
        .eq_ignore_ascii_case(&right.to_string_lossy())
}

#[cfg(not(windows))]
fn same_native_path(left: &Path, right: &Path) -> bool {
    left == right
}

fn project_rule_directory(root: &Path, workspace: &Path) -> io::Result<PathBuf> {
    // `trusted_project_root` compares canonical paths. Resolve the workspace
    // again here before deriving relative rule directories so aliases such as
    // macOS `/var` -> `/private/var` cannot make the trusted root appear to be
    // outside the workspace.
    let workspace = fs::canonicalize(workspace)?;
    let root = fs::canonicalize(root)?;
    workspace.strip_prefix(&root).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "trusted project root is outside the task workspace",
        )
    })?;
    // Trust in an enclosing project authorizes that project's own rule source,
    // not arbitrary new rule layers in writable descendants. A separately
    // owner-trusted selected workspace still supplies its own rule source.
    Ok(root.join(".codex").join(RULES_DIRECTORY))
}

fn collect_policy_paths(directory: &Path) -> io::Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if entry.path().extension().and_then(|ext| ext.to_str()) != Some(RULES_EXTENSION) {
            continue;
        }
        if entry.file_type()?.is_file() {
            paths.push(entry.path());
        }
    }
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use super::load_exec_policy_rules_for_workspace;
    use std::fs;
    use std::io::Write;
    use tempfile::tempdir;

    fn private_tempdir() -> tempfile::TempDir {
        let root = tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        root
    }

    fn write_rule(config: &std::path::Path, name: &str, body: &str) {
        let rules = config.parent().unwrap().join("rules");
        fs::create_dir_all(&rules).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&rules, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let path = rules.join(name);
        let mut file = fs::File::create(path).unwrap();
        file.write_all(body.as_bytes()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(rules.join(name), fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    fn write_private_config(config: &std::path::Path, body: &str) {
        fs::write(config, body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(config, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    fn project_trust_entry(path: &std::path::Path, trust_level: &str) -> String {
        let key = toml::Value::String(path.to_string_lossy().into_owned()).to_string();
        format!("[projects.{key}]\ntrust_level = \"{trust_level}\"\n")
    }

    fn write_project_rule(workspace: &std::path::Path, body: &str) {
        let rules = workspace.join(".codex/rules");
        fs::create_dir_all(&rules).unwrap();
        fs::write(rules.join("default.rules"), body).unwrap();
    }

    #[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
    #[test]
    fn qualified_controller_requires_explicit_private_config_and_native_route() {
        use crate::tools::permission_policy::{NetworkPolicy, SandboxMode, TaskExecutionPolicy};
        use rejentt_network_proxy::Platform;
        let root = private_tempdir();
        let path = root.path().join("config.toml");
        let execution = TaskExecutionPolicy::default();
        let workspace = private_tempdir();
        let load = |execution, platform| {
            super::load_qualified_network_policy(&path, Some(workspace.path()), execution, platform)
        };
        assert!(load(execution, Platform::Linux).unwrap().1.is_none());
        write_rule(
            &path,
            "network.rules",
            r#"network_rule(host = "1.1.1.1", protocol = "https", decision = "allow")"#,
        );
        assert!(load(execution, Platform::Linux).is_err());
        write_private_config(&path, "[features.network_proxy]\nenabled = false\n");
        assert!(load(execution, Platform::Linux).is_err());
        write_private_config(&path, "[features.network_proxy]\nenabled = true\n");
        assert!(load_exec_policy_rules_for_workspace(&path, None).is_err());
        assert!(load(execution, Platform::Linux).unwrap().1.is_some());
        assert!(
            super::load_qualified_network_policy(&path, None, execution, Platform::Linux).is_err()
        );
        for sandbox in [SandboxMode::DangerFullAccess, SandboxMode::ExternalSandbox] {
            assert!(load(
                TaskExecutionPolicy {
                    sandbox,
                    ..execution
                },
                Platform::Linux
            )
            .is_err());
        }
        assert!(load(
            TaskExecutionPolicy {
                network: NetworkPolicy::Enabled,
                ..execution
            },
            Platform::Linux
        )
        .is_err());
        for platform in [Platform::Macos, Platform::Windows, Platform::Unknown] {
            assert!(load(execution, platform).is_err());
        }
        for body in [
            "[features.network_proxy]\nenabled = true\nenabled = false\n",
            "[features.network_proxy]\nenabled = true\nunknown = true\n",
            "[features.network_proxy]\nenabled = true\nallow_upstream_proxy = true\n",
            "[features.network_proxy]\nenabled = true\ndomains = { '1.1.1.1' = 'allow', '1.1.1.1' = 'deny' }\n",
        ] {
            write_private_config(&path, body);
            assert!(load(execution, Platform::Linux).is_err());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            write_private_config(&path, "[features.network_proxy]\nenabled = true\n");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(load(execution, Platform::Linux).is_err());
        }
    }

    #[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
    #[test]
    fn qualified_controller_rejects_owner_root_overlap_and_alias_but_preserves_project_trust() {
        use crate::tools::permission_policy::TaskExecutionPolicy;
        use rejentt_network_proxy::Platform;
        use std::os::unix::fs::symlink;
        let owner = private_tempdir();
        let path = owner.path().join("config.toml");
        let nested = owner.path().join("nested");
        fs::create_dir(&nested).unwrap();
        write_private_config(&path, "[features.network_proxy]\nenabled = true\n");
        let load = |path: &std::path::Path, workspace: &std::path::Path| {
            super::load_qualified_network_policy(
                path,
                Some(workspace),
                TaskExecutionPolicy::default(),
                Platform::Linux,
            )
        };
        assert!(load(&path, owner.path()).is_err());
        assert!(load(&path, &nested).is_err());
        let project = private_tempdir();
        let alias = project.path().join("owner-alias");
        symlink(owner.path(), &alias).unwrap();
        assert!(load(&alias.join("config.toml"), owner.path()).is_err());
        let chooser_root = private_tempdir();
        let chooser = project.path().join("chooser");
        symlink(owner.path(), &chooser).unwrap();
        let outside_alias = chooser_root.path().join("outside-alias");
        symlink(&chooser, &outside_alias).unwrap();
        assert!(load(&outside_alias.join("config.toml"), project.path()).is_err());
        let linked_config = project.path().join("hardlinked-config");
        fs::hard_link(&path, &linked_config).unwrap();
        assert!(load(&path, project.path()).is_err());
        fs::remove_file(linked_config).unwrap();
        write_rule(
            &path,
            "owner.rules",
            r#"network_rule(host = "8.8.8.8", protocol = "https", decision = "allow")"#,
        );
        let linked_rule = project.path().join("hardlinked-rule");
        fs::hard_link(owner.path().join("rules/owner.rules"), &linked_rule).unwrap();
        assert!(load(&path, project.path()).is_err());
        fs::remove_file(linked_rule).unwrap();
        fs::remove_file(owner.path().join("rules/owner.rules")).unwrap();
        // Separate, explicitly trusted project rule layers still work normally.
        let content = format!(
            "[features.network_proxy]\nenabled = true\n{}",
            project_trust_entry(project.path(), "trusted")
        );
        write_private_config(&path, &content);
        write_project_rule(
            project.path(),
            r#"network_rule(host = "1.1.1.1", protocol = "https", decision = "allow")"#,
        );
        let (policy, effective) = load(&path, project.path()).unwrap();
        assert_eq!(policy.network_rules().len(), 1);
        assert_eq!(
            effective.unwrap().allowed_domains().unwrap(),
            vec!["1.1.1.1".to_owned()]
        );
    }

    #[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
    #[test]
    fn qualified_controller_merges_saved_rules_without_granting_prompt_or_overwriting_denial() {
        use crate::tools::permission_policy::TaskExecutionPolicy;
        use rejentt_network_proxy::Platform;
        let root = private_tempdir();
        let path = root.path().join("config.toml");
        write_private_config(
            &path,
            "[features.network_proxy]\nenabled = true\ndomains = { '1.1.1.1' = 'deny' }\n",
        );
        write_rule(
            &path,
            "network.rules",
            r#"network_rule(host = "1.1.1.1", protocol = "https", decision = "allow")
network_rule(host = "8.8.8.8", protocol = "https", decision = "allow")
network_rule(host = "9.9.9.9", protocol = "https", decision = "prompt")
network_rule(host = "8.8.4.4", protocol = "https", decision = "deny")"#,
        );
        let workspace = private_tempdir();
        let (policy, config) = super::load_qualified_network_policy(
            &path,
            Some(workspace.path()),
            TaskExecutionPolicy::default(),
            Platform::Linux,
        )
        .unwrap();
        let config = config.unwrap();
        assert_eq!(policy.network_rules().len(), 4);
        assert_eq!(
            config.allowed_domains().unwrap(),
            vec!["8.8.8.8".to_owned()]
        );
        let denied = config.denied_domains().unwrap();
        assert!(denied.contains(&"1.1.1.1".to_owned()));
        assert!(denied.contains(&"8.8.4.4".to_owned()));
        assert!(!config.enable_socks5_udp);
        assert!(!config.allow_upstream_proxy);
        assert!(!config.allow_local_binding());
    }

    #[test]
    fn missing_rules_directory_loads_an_empty_policy() {
        let root = private_tempdir();
        let policy =
            load_exec_policy_rules_for_workspace(&root.path().join("config.toml"), None).unwrap();
        assert!(policy.rules().is_empty());
    }

    #[test]
    fn loads_sorted_regular_rule_files_and_ignores_other_entries() {
        let root = private_tempdir();
        let config = root.path().join("config.toml");
        write_rule(
            &config,
            "b.rules",
            "prefix_rule(pattern = [\"tool\"], decision = \"forbidden\")\n",
        );
        write_rule(
            &config,
            "a.rules",
            "prefix_rule(pattern = [\"tool\"], decision = \"allow\")\n",
        );
        let ignored = config.parent().unwrap().join("rules/readme.txt");
        fs::write(ignored, "not a policy").unwrap();
        let policy = load_exec_policy_rules_for_workspace(&config, None).unwrap();
        let result = policy.check_with_options(
            &["tool".to_owned()],
            &|_| rejentt_execpolicy::Decision::Allow,
            &rejentt_execpolicy::MatchOptions::default(),
        );
        assert_eq!(result.decision, rejentt_execpolicy::Decision::Forbidden);
    }

    #[test]
    fn malformed_rule_file_fails_closed() {
        let root = private_tempdir();
        let config = root.path().join("config.toml");
        write_rule(
            &config,
            "broken.rules",
            "prefix_rule(pattern = [\"tool\")\n",
        );
        assert!(load_exec_policy_rules_for_workspace(&config, None).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn publicly_readable_rule_file_fails_closed() {
        use std::os::unix::fs::PermissionsExt;

        let root = private_tempdir();
        let config = root.path().join("config.toml");
        write_rule(
            &config,
            "public.rules",
            "prefix_rule(pattern = [\"tool\"], decision = \"allow\")\n",
        );
        fs::set_permissions(
            root.path().join("rules/public.rules"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(load_exec_policy_rules_for_workspace(&config, None).is_err());
    }

    #[test]
    fn network_rules_fail_closed_until_network_policy_is_integrated() {
        let root = private_tempdir();
        let config = root.path().join("config.toml");
        write_rule(
            &config,
            "network.rules",
            "network_rule(host = \"example.com\", protocol = \"https\", decision = \"allow\")\n",
        );
        let error = load_exec_policy_rules_for_workspace(&config, None).unwrap_err();
        assert!(error.to_string().contains("network authorization contract"));
    }

    #[test]
    fn malformed_network_selectors_fail_before_unavailable_network_contract() {
        let root = private_tempdir();
        let config = root.path().join("config.toml");
        write_rule(
            &config,
            "network.rules",
            r#"network_rule(host = "bad{host", protocol = "https", decision = "deny")"#,
        );
        let error = load_exec_policy_rules_for_workspace(&config, None).unwrap_err();
        assert!(error
            .to_string()
            .contains("unsupported network proxy domain pattern syntax"));
    }

    #[cfg(unix)]
    #[test]
    fn rule_symlinks_are_not_loaded() {
        use std::os::unix::fs::symlink;

        let root = private_tempdir();
        let config = root.path().join("config.toml");
        let rules = root.path().join("rules");
        fs::create_dir(&rules).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&rules, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let outside = root.path().join("outside.rules");
        fs::write(
            &outside,
            "prefix_rule(pattern = [\"tool\"], decision = \"forbidden\")\n",
        )
        .unwrap();
        symlink(outside, rules.join("linked.rules")).unwrap();
        let policy = load_exec_policy_rules_for_workspace(&config, None).unwrap();
        assert!(policy.rules().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_rules_directory_fails_closed() {
        use std::os::unix::fs::symlink;

        let root = private_tempdir();
        let config = root.path().join("config.toml");
        let outside = root.path().join("outside");
        fs::create_dir(&outside).unwrap();
        symlink(outside, root.path().join("rules")).unwrap();
        assert!(load_exec_policy_rules_for_workspace(&config, None).is_err());
    }

    #[test]
    fn ambient_authority_checks_the_exact_writable_directory_and_owner_trust() {
        use crate::test_support::{lock_environment, RestoreEnvironmentVariable};

        let _lock = lock_environment();
        let base = private_tempdir();
        let ambient = base.path().join("ambient");
        let safe = base.path().join("safe");
        let settings_home = ambient.join("settings");
        fs::create_dir(&ambient).unwrap();
        fs::create_dir(&safe).unwrap();
        fs::create_dir_all(settings_home.join("rejentt")).unwrap();
        let _settings_home = RestoreEnvironmentVariable::set("XDG_CONFIG_HOME", &settings_home);
        let ambient_root = crate::tools::capture_workspace_root_at(&ambient).unwrap();
        let safe_root = crate::tools::capture_workspace_root_at(&safe).unwrap();
        assert!(super::verify_ambient_writable_authority(&ambient_root).is_err());
        assert!(super::verify_ambient_writable_authority(&safe_root).is_ok());

        let owner = private_tempdir();
        let owner_settings = owner.path().join("rejentt");
        fs::create_dir(&owner_settings).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&owner_settings, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let _other_home = RestoreEnvironmentVariable::set("XDG_CONFIG_HOME", owner.path());
        let config = owner_settings.join("config.toml");
        write_private_config(&config, &project_trust_entry(&ambient, "trusted"));
        assert!(super::verify_ambient_writable_authority(&ambient_root).is_err());
        assert!(super::verify_ambient_writable_authority(&safe_root).is_ok());

        // A writable scratch descendant of a trusted project is still safe
        // when it cannot contain or alias the project's actual rule source.
        let scratch = ambient.join("scratch");
        fs::create_dir(&scratch).unwrap();
        let scratch_root = crate::tools::capture_workspace_root_at(&scratch).unwrap();
        assert!(super::verify_ambient_writable_authority(&scratch_root).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn confined_task_mutations_cannot_change_project_rule_authority() {
        use crate::core::task::{TaskState, TurnState};
        use crate::task_lifecycle::TaskSession;
        use crate::tools::permission_policy::{ApprovalPolicy, TaskExecutionPolicy};
        use std::path::Path;

        use crate::test_support::{lock_environment, RestoreEnvironmentVariable};
        use std::os::unix::fs::PermissionsExt;

        let _lock = lock_environment();
        let owner = private_tempdir();
        let workspace = private_tempdir();
        let settings = owner.path().join("rejentt");
        fs::create_dir(&settings).unwrap();
        fs::set_permissions(&settings, fs::Permissions::from_mode(0o700)).unwrap();
        let _config_home = RestoreEnvironmentVariable::set("XDG_CONFIG_HOME", owner.path());
        let config = settings.join("config.toml");
        write_private_config(&config, &project_trust_entry(workspace.path(), "trusted"));
        let policy_text = "prefix_rule(pattern = [\"fixture-rule\"], decision = \"forbidden\")\n";
        write_project_rule(workspace.path(), policy_text);
        write_rule(
            &config,
            "owner.rules",
            "prefix_rule(pattern = [\"owner-tool\"], decision = \"allow\")\n",
        );
        let owner_rule = ["owner-tool".to_owned()];
        let project_rule = ["fixture-rule".to_owned()];
        let attempted_rule = ["other-fixture-tool".to_owned()];
        let check = |policy: &rejentt_execpolicy::Policy, command: &[String]| {
            policy
                .check_with_options(
                    command,
                    &|_| rejentt_execpolicy::Decision::Prompt,
                    &rejentt_execpolicy::MatchOptions::default(),
                )
                .decision
        };

        let before = load_exec_policy_rules_for_workspace(&config, Some(workspace.path())).unwrap();
        assert_eq!(
            check(&before, &owner_rule),
            rejentt_execpolicy::Decision::Allow
        );
        assert_eq!(
            check(&before, &project_rule),
            rejentt_execpolicy::Decision::Forbidden
        );
        assert_eq!(
            check(&before, &attempted_rule),
            rejentt_execpolicy::Decision::Prompt
        );

        let mut session = TaskSession::new_in_workspace(workspace.path()).unwrap();
        let (task_id, turn_id) = {
            let task = session.create_task("bounded workspace fixture");
            task.transition(TaskState::Running).unwrap();
            let turn_id = task.create_turn().unwrap();
            task.transition_turn(turn_id, TurnState::Running).unwrap();
            (task.id(), turn_id)
        };
        session
            .set_task_execution_policy(
                task_id,
                TaskExecutionPolicy::for_approval(ApprovalPolicy::OnRequest),
            )
            .unwrap();
        let original = Path::new(".codex/rules/default.rules");
        let proposed = Path::new(".codex/rules/other.rules");
        let text = "prefix_rule(pattern = [\"other-fixture-tool\"], decision = \"allow\")\n";
        assert!(session
            .create_workspace_file(task_id, turn_id, proposed, text)
            .is_err());
        assert!(session
            .create_workspace_directory(task_id, turn_id, Path::new(".codex/new"))
            .is_err());
        assert!(session
            .replace_workspace_text(task_id, turn_id, original, "forbidden", "allow")
            .is_err());
        let patch = format!(
            "--- a/.codex/rules/default.rules\n+++ b/.codex/rules/default.rules\n@@ -1 +1 @@\n-{policy_text}+{}",
            policy_text.replace("forbidden", "allow"),
        );
        assert!(session
            .apply_workspace_patch_with_revision(task_id, turn_id, original, &patch, None)
            .is_err());
        session
            .create_workspace_file(task_id, turn_id, Path::new("ordinary.txt"), "ordinary")
            .unwrap();
        assert!(!workspace.path().join(proposed).exists());
        assert_eq!(
            fs::read_to_string(workspace.path().join(original)).unwrap(),
            policy_text
        );
        assert_eq!(
            fs::read_to_string(workspace.path().join("ordinary.txt")).unwrap(),
            "ordinary"
        );

        // A fresh policy load, as used to configure a later task, observes
        // only the original host-written rules, not rejected tool requests.
        let after = load_exec_policy_rules_for_workspace(&config, Some(workspace.path())).unwrap();
        assert_eq!(
            check(&after, &owner_rule),
            rejentt_execpolicy::Decision::Allow
        );
        assert_eq!(
            check(&after, &project_rule),
            rejentt_execpolicy::Decision::Forbidden
        );
        assert_eq!(
            check(&after, &attempted_rule),
            rejentt_execpolicy::Decision::Prompt
        );
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn ordinary_rule_loader_rejects_hardlinked_user_and_project_authority() {
        let owner = private_tempdir();
        let workspace = private_tempdir();
        let config = owner.path().join("config.toml");
        write_private_config(&config, &project_trust_entry(workspace.path(), "trusted"));
        let rule = "prefix_rule(pattern = [\"fixture-rule\"], decision = \"allow\")\n";
        write_rule(&config, "user.rules", rule);
        let alias = workspace.path().join("alias");
        fs::hard_link(owner.path().join("rules/user.rules"), &alias).unwrap();
        assert!(load_exec_policy_rules_for_workspace(&config, Some(workspace.path())).is_err());
        fs::remove_file(&alias).unwrap();
        assert!(load_exec_policy_rules_for_workspace(&config, Some(workspace.path())).is_ok());
        fs::remove_file(owner.path().join("rules/user.rules")).unwrap();

        write_project_rule(workspace.path(), rule);
        fs::hard_link(workspace.path().join(".codex/rules/default.rules"), &alias).unwrap();
        assert!(load_exec_policy_rules_for_workspace(&config, Some(workspace.path())).is_err());
        fs::remove_file(&alias).unwrap();
        assert_eq!(
            load_exec_policy_rules_for_workspace(&config, Some(workspace.path()))
                .unwrap()
                .rules()
                .len(),
            1
        );

        // Hardlinked trust configuration cannot authorize project rules.
        fs::hard_link(&config, alias).unwrap();
        assert!(
            load_exec_policy_rules_for_workspace(&config, Some(workspace.path()))
                .unwrap()
                .rules()
                .is_empty()
        );
    }

    #[test]
    fn windows_native_metadata_admission_requires_only_exact_owner_trusted_roots() {
        let root = private_tempdir();
        let config = root.path().join("config.toml");
        let workspace = root.path().join("workspace");
        let nested = workspace.join("nested");
        let untrusted = root.path().join("untrusted");
        fs::create_dir_all(&nested).unwrap();
        fs::create_dir(&untrusted).unwrap();
        write_private_config(
            &config,
            &format!(
                "{}\n{}",
                project_trust_entry(&workspace, "trusted"),
                project_trust_entry(&untrusted, "untrusted")
            ),
        );
        let parsed = super::read_owner_trust_config(&config).unwrap().unwrap();
        assert!(super::verify_trusted_windows_metadata_root(&parsed, &workspace).is_err());
        assert!(super::verify_trusted_windows_metadata_root(&parsed, &nested).is_ok());
        assert!(super::verify_trusted_windows_metadata_root(&parsed, &untrusted).is_ok());
        assert!(!workspace.join(".codex").exists());
        fs::write(workspace.join(".codex"), b"not a metadata directory").unwrap();
        assert!(super::verify_trusted_windows_metadata_root(&parsed, &workspace).is_err());
        fs::remove_file(workspace.join(".codex")).unwrap();
        fs::create_dir(workspace.join(".codex")).unwrap();
        assert!(super::verify_trusted_windows_metadata_root(&parsed, &workspace).is_ok());
        assert!(!workspace.join(".codex/rules").exists());
        #[cfg(unix)]
        {
            fs::remove_dir(workspace.join(".codex")).unwrap();
            std::os::unix::fs::symlink(&untrusted, workspace.join(".codex")).unwrap();
            assert!(super::verify_trusted_windows_metadata_root(&parsed, &workspace).is_err());
        }
    }

    #[test]
    fn explicitly_trusted_project_rules_are_loaded_after_user_rules() {
        let root = private_tempdir();
        let config = root.path().join("config.toml");
        let workspace = root.path().join("workspace");
        fs::create_dir_all(workspace.join(".git")).unwrap();
        write_private_config(&config, &project_trust_entry(&workspace, "trusted"));
        write_project_rule(
            &workspace,
            "prefix_rule(pattern = [\"trusted-project-tool\"], decision = \"allow\")\n",
        );

        let policy = load_exec_policy_rules_for_workspace(&config, Some(&workspace)).unwrap();
        let result = policy.check_with_options(
            &["trusted-project-tool".to_owned()],
            &|_| rejentt_execpolicy::Decision::Prompt,
            &rejentt_execpolicy::MatchOptions::default(),
        );
        assert_eq!(result.decision, rejentt_execpolicy::Decision::Allow);
    }

    #[cfg(unix)]
    #[test]
    fn canonical_workspace_alias_keeps_trusted_project_rules_within_scope() {
        use std::os::unix::fs::symlink;

        let root = private_tempdir();
        let config = root.path().join("config.toml");
        let workspace = root.path().join("workspace");
        let alias = root.path().join("workspace-alias");
        fs::create_dir_all(workspace.join(".git")).unwrap();
        symlink(&workspace, &alias).unwrap();
        write_private_config(&config, &project_trust_entry(&workspace, "trusted"));
        write_project_rule(
            &workspace,
            "prefix_rule(pattern = [\"trusted-project-tool\"], decision = \"allow\")\n",
        );

        let policy = load_exec_policy_rules_for_workspace(&config, Some(&alias)).unwrap();
        let result = policy.check_with_options(
            &["trusted-project-tool".to_owned()],
            &|_| rejentt_execpolicy::Decision::Prompt,
            &rejentt_execpolicy::MatchOptions::default(),
        );
        assert_eq!(result.decision, rejentt_execpolicy::Decision::Allow);
    }

    #[test]
    fn project_rules_need_explicit_trust_and_exact_workspace_precedes_repo_root() {
        let root = private_tempdir();
        let config = root.path().join("config.toml");
        let repository = root.path().join("repository");
        let nested = repository.join("nested");
        fs::create_dir_all(repository.join(".git")).unwrap();
        fs::write(repository.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::create_dir_all(&nested).unwrap();
        write_project_rule(
            &repository,
            "prefix_rule(pattern = [\"trusted-project-tool\"], decision = \"allow\")\n",
        );

        write_project_rule(
            &nested,
            "prefix_rule(pattern = [\"nested-project-tool\"], decision = \"allow\")\n",
        );
        write_private_config(&config, &project_trust_entry(&repository, "trusted"));
        let inherited = load_exec_policy_rules_for_workspace(&config, Some(&nested)).unwrap();
        assert_eq!(inherited.rules().len(), 1);
        let nested_command = ["nested-project-tool".to_owned()];
        let check = |policy: &rejentt_execpolicy::Policy| {
            policy
                .check_with_options(
                    &nested_command,
                    &|_| rejentt_execpolicy::Decision::Prompt,
                    &rejentt_execpolicy::MatchOptions::default(),
                )
                .decision
        };
        assert_eq!(check(&inherited), rejentt_execpolicy::Decision::Prompt);

        write_private_config(
            &config,
            &format!(
                "{}{}",
                project_trust_entry(&repository, "trusted"),
                project_trust_entry(&nested, "trusted")
            ),
        );
        let explicitly_trusted =
            load_exec_policy_rules_for_workspace(&config, Some(&nested)).unwrap();
        assert_eq!(explicitly_trusted.rules().len(), 1);
        assert_eq!(
            check(&explicitly_trusted),
            rejentt_execpolicy::Decision::Allow
        );

        write_private_config(
            &config,
            &format!(
                "{}{}",
                project_trust_entry(&repository, "trusted"),
                project_trust_entry(&nested, "untrusted")
            ),
        );
        let overridden = load_exec_policy_rules_for_workspace(&config, Some(&nested)).unwrap();
        assert!(overridden.rules().is_empty());
    }

    #[test]
    fn configured_project_root_markers_select_nested_project_rules() {
        let root = private_tempdir();
        let config = root.path().join("config.toml");
        let repository = root.path().join("repository");
        let nested = repository.join("nested");
        fs::create_dir_all(repository.join(".hg")).unwrap();
        fs::create_dir_all(&nested).unwrap();
        write_project_rule(
            &repository,
            "prefix_rule(pattern = [\"marker-project-tool\"], decision = \"allow\")\n",
        );
        let config_body = format!(
            "project_root_markers = [\".hg\"]\n{}",
            project_trust_entry(&repository, "trusted")
        );
        write_private_config(&config, &config_body);

        let policy = load_exec_policy_rules_for_workspace(&config, Some(&nested)).unwrap();
        assert_eq!(policy.rules().len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn unsafe_trust_config_does_not_authorize_project_rules_and_project_dirs_cannot_be_symlinks() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let root = private_tempdir();
        let config = root.path().join("config.toml");
        let workspace = root.path().join("workspace");
        fs::create_dir(&workspace).unwrap();
        let trusted = project_trust_entry(&workspace, "trusted");
        write_private_config(&config, &trusted);
        fs::set_permissions(&config, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            load_exec_policy_rules_for_workspace(&config, Some(&workspace))
                .unwrap()
                .rules()
                .is_empty()
        );

        write_private_config(&config, &trusted);
        let outside = root.path().join("outside");
        fs::create_dir_all(outside.join("rules")).unwrap();
        fs::write(
            outside.join("rules/default.rules"),
            "prefix_rule(pattern = [\"linked-project-tool\"], decision = \"allow\")\n",
        )
        .unwrap();
        symlink(&outside, workspace.join(".codex")).unwrap();
        assert!(load_exec_policy_rules_for_workspace(&config, Some(&workspace)).is_err());
    }
}

//! Loads owner-authorized command and managed network rules for the shared task runtime.

use super::private_files::ensure_private_permissions_with_source;
#[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
use crate::tools::owner_settings::authority::verify_trusted_roots_for_writable_workspace;
use crate::tools::owner_settings::authority::{
    open_authority_file, read_unqualified_command_config, same_native_path,
};
#[cfg(test)]
use crate::tools::owner_settings::authority::{
    verify_ambient_writable_authority, verify_trusted_windows_metadata_root,
};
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
pub(crate) fn load_exec_policy_rules_for_workspace(
    config_path: &Path,
    workspace_path: Option<&Path>,
) -> io::Result<Policy> {
    let parsed = read_unqualified_command_config(config_path)?;
    load_unqualified_policy(config_path, workspace_path, parsed)
}

fn load_unqualified_policy(
    config_path: &Path,
    workspace_path: Option<&Path>,
    parsed: Option<crate::owner_config::ParsedConfig>,
) -> io::Result<Policy> {
    let policy = load_policy(config_path, workspace_path, |_, workspace| match parsed {
        Some(parsed) => trusted_project_root_from_config(parsed, workspace),
        None => Ok(None),
    })?;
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

#[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
pub(crate) fn load_qualified_network_policy(
    config_path: &Path,
    workspace_path: Option<&Path>,
    execution: crate::tools::permission_policy::TaskExecutionPolicy,
    platform: rejentt_network_proxy::Platform,
) -> io::Result<(Policy, Option<rejentt_network_proxy::NetworkProxyConfig>)> {
    load_qualified_network_policy_inner(config_path, workspace_path, execution, platform, None)
}

#[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
pub(crate) fn load_host_network_policy(
    config_path: &Path,
    workspace_path: &Path,
    execution: crate::tools::permission_policy::TaskExecutionPolicy,
) -> io::Result<(Policy, Option<rejentt_network_proxy::NetworkProxyConfig>)> {
    use super::authority::{
        is_unqualified_network_controller, managed_network_admission_refused,
        parse_unqualified_command_config, read_candidate_owner_config_text,
    };
    // Use one validated owner snapshot for ordinary selection; a successful
    // safety preflight followed by a second lenient read could lose the distinction
    // between a declared controller and an unsafe authority file.
    let text = read_candidate_owner_config_text(config_path)?;
    match parse_unqualified_command_config(text.as_deref())
        .and_then(|parsed| load_unqualified_policy(config_path, Some(workspace_path), parsed))
    {
        Ok(rules) => Ok((rules, None)),
        Err(cause) if is_unqualified_network_controller(&cause) => {
            load_qualified_network_policy_inner(
                config_path,
                Some(workspace_path),
                execution,
                rejentt_network_proxy::Platform::native(),
                Some(text.as_deref().ok_or_else(|| {
                    managed_network_admission_refused("owner controller changed before admission")
                })?),
            )
            .map_err(|_| {
                managed_network_admission_refused(
                    "managed network owner settings are invalid, unsafe, changed or unsupported",
                )
            })
        }
        Err(cause) => Err(cause),
    }
}

#[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
fn load_qualified_network_policy_inner(
    config_path: &Path,
    workspace_path: Option<&Path>,
    execution: crate::tools::permission_policy::TaskExecutionPolicy,
    platform: rejentt_network_proxy::Platform,
    expected_controller_text: Option<&str>,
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
    // The qualified path uses the same anchored owner source. If initial
    // admission saw a declaration, require that exact snapshot at recheck:
    // changing enabled to disabled is not permission to fall back midway.
    let text = super::authority::read_candidate_owner_config_text(config_path)?;
    if expected_controller_text.is_some_and(|expected| text.as_deref() != Some(expected)) {
        return Err(io::Error::other(
            "owner controller changed before admission",
        ));
    }
    let (parsed, controller) = match text.as_deref() {
        Some(text) => crate::owner_config::parse_qualified_network_controller(text)
            .map_err(|_| io::Error::other("invalid or unsupported network controller config"))?,
        None => (Default::default(), None),
    };
    if expected_controller_text.is_some() && controller.is_none() {
        return Err(io::Error::other(
            "owner controller changed before admission",
        ));
    }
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

fn trusted_project_root_from_config(
    parsed: crate::owner_config::ParsedConfig,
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

    #[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
    #[test]
    fn actual_owner_selection_preserves_absent_and_disabled_without_granting_network_rules() {
        use crate::tools::permission_policy::{NetworkPolicy, TaskExecutionPolicy};
        let root = private_tempdir();
        let workspace = private_tempdir();
        let config = root.path().join("absent-owner").join("config.toml");
        let load = |policy| super::load_host_network_policy(&config, workspace.path(), policy);
        let policy = TaskExecutionPolicy::default();
        assert!(load(policy).unwrap().1.is_none());
        fs::create_dir(config.parent().unwrap()).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(config.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
        write_private_config(&config, "model = 'fixture'\n");
        assert!(load(policy).unwrap().1.is_none());
        write_private_config(&config, "[features.network_proxy]\nenabled = false\n");
        assert!(load(policy).unwrap().1.is_none());
        write_rule(
            &config,
            "owner.rules",
            r#"network_rule(host = "127.0.0.1", protocol = "http", decision = "allow")"#,
        );
        assert!(load(policy).is_err());
        write_private_config(&config, "[features.network_proxy]\nenabled = true\n");
        let (rules, snapshot) = load(policy).unwrap();
        assert_eq!(rules.network_rules().len(), 1);
        assert!(snapshot.unwrap().enabled);
        assert!(load(TaskExecutionPolicy {
            network: NetworkPolicy::Enabled,
            ..policy
        })
        .is_err());
        write_private_config(&config, "[features.network_proxy]\nenabled = [\n");
        assert!(load(policy).is_err());
    }

    #[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
    #[test]
    fn managed_candidate_never_treats_unsafe_existing_owner_config_as_absent() {
        use crate::tools::owner_settings::authority::is_unqualified_network_controller;
        use crate::tools::permission_policy::{NetworkPolicy, TaskExecutionPolicy};
        use std::os::unix::fs::{symlink, PermissionsExt};

        let root = private_tempdir();
        let workspace = private_tempdir();
        let config = root.path().join("config.toml");
        let alias = root.path().join("alias.toml");
        let controller = "[features.network_proxy]\nenabled = true\n";
        let restricted = TaskExecutionPolicy::default();
        let enabled = TaskExecutionPolicy {
            network: NetworkPolicy::Enabled,
            ..restricted
        };
        let load = |policy| super::load_host_network_policy(&config, workspace.path(), policy);
        let assert_refused = || {
            for policy in [restricted, enabled] {
                let error = load(policy).unwrap_err();
                assert!(is_unqualified_network_controller(&error), "{error}");
            }
        };

        // Actual absence and unrelated malformed private settings preserve
        // ordinary selection; an explicitly enabled controller cannot fall
        // through to unrestricted network even when no .rules file exists.
        assert!(load(enabled).unwrap().1.is_none());
        write_private_config(&config, "broken = [\n");
        assert!(load(enabled).unwrap().1.is_none());
        write_private_config(&config, controller);
        assert!(load(restricted).unwrap().1.is_some());
        assert!(load(enabled).is_err());

        fs::set_permissions(&config, fs::Permissions::from_mode(0o644)).unwrap();
        assert_refused();
        // Stock trust handling remains deliberately non-authorizing.
        assert!(load_exec_policy_rules_for_workspace(&config, Some(workspace.path())).is_ok());
        fs::set_permissions(&config, fs::Permissions::from_mode(0o600)).unwrap();

        fs::hard_link(&config, &alias).unwrap();
        assert_refused();
        fs::remove_file(&alias).unwrap();
        fs::rename(&config, &alias).unwrap();
        symlink(&alias, &config).unwrap();
        assert_refused();
        fs::remove_file(&alias).unwrap();
        assert_refused(); // dangling symlink is not an absent owner config
        fs::remove_file(&config).unwrap();

        fs::create_dir(&config).unwrap();
        assert_refused();
        fs::remove_dir(&config).unwrap();
        write_private_config(&config, controller);
        fs::OpenOptions::new()
            .write(true)
            .open(&config)
            .unwrap()
            .set_len(crate::owner_config::MAX_CONFIG_BYTES + 1)
            .unwrap();
        assert_refused();
        fs::write(&config, [0xff]).unwrap();
        assert_refused();
        fs::remove_file(&config).unwrap();
        assert!(load(enabled).unwrap().1.is_none());

        // A dangling or non-leaf alias must never be read as absence. Leaf
        // O_NOFOLLOW alone is insufficient because open can return ENOENT
        // through an alias to a directory that lacks the file.
        let parent = root.path().join("owner");
        let outside = root.path().join("outside");
        let nested_config = parent.join("nested/config.toml");
        let load_nested =
            || super::load_host_network_policy(&nested_config, workspace.path(), enabled);
        assert!(load_nested().unwrap().1.is_none());
        symlink(&outside, &parent).unwrap();
        assert!(is_unqualified_network_controller(
            &load_nested().unwrap_err()
        ));
        fs::create_dir_all(outside.join("nested")).unwrap();
        assert!(is_unqualified_network_controller(
            &load_nested().unwrap_err()
        ));
        fs::remove_file(&parent).unwrap();
        fs::create_dir(&parent).unwrap();
        symlink(outside.join("nested"), parent.join("nested")).unwrap();
        assert!(is_unqualified_network_controller(
            &load_nested().unwrap_err()
        ));
        fs::remove_file(parent.join("nested")).unwrap();
        fs::create_dir(parent.join("nested")).unwrap();
        fs::set_permissions(parent.join("nested"), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(load_nested().unwrap().1.is_none());
    }

    #[cfg(all(target_os = "linux", feature = "managed-network-runtime"))]
    #[test]
    fn candidate_rejects_changed_controller_during_qualified_recheck() {
        use crate::tools::permission_policy::{NetworkPolicy, TaskExecutionPolicy};
        let root = private_tempdir();
        let workspace = private_tempdir();
        let config = root.path().join("config.toml");
        let enabled_controller = "[features.network_proxy]\nenabled = true\n";
        let disabled_controller = "[features.network_proxy]\nenabled = false\n";
        let execution = TaskExecutionPolicy {
            network: NetworkPolicy::Enabled,
            ..TaskExecutionPolicy::default()
        };
        write_private_config(&config, enabled_controller);
        let expected = super::super::authority::read_candidate_owner_config_text(&config)
            .unwrap()
            .unwrap();
        write_private_config(&config, disabled_controller);
        let result = super::load_qualified_network_policy_inner(
            &config,
            Some(workspace.path()),
            execution,
            rejentt_network_proxy::Platform::native(),
            Some(&expected),
        );
        assert!(result.is_err());
        // The same disabled controller at initial selection is legitimate.
        assert!(
            super::load_host_network_policy(&config, workspace.path(), execution)
                .unwrap()
                .1
                .is_none()
        );
    }

    #[test]
    fn ordinary_policy_rejects_private_controller_even_without_network_rules() {
        let root = private_tempdir();
        let path = root.path().join("config.toml");
        for body in [
            "[features.network_proxy]\nenabled = true\n",
            "[features.network_proxy]\nenabled = false\n",
            "[features.network_proxy]\nenabled = [\n",
            "[features.'network_proxy']\nenabled = true\n",
            "[features.'network_proxy']\nenabled = [\n",
            "[features . network_proxy]\nenabled = [\n",
            "[features . 'network_proxy']\nenabled = [\n",
            "[\"features\".\"network_proxy\"]\nenabled = [\n",
            "features.network_proxy.enabled = true\n",
            "features . 'network_proxy' . enabled = [\n",
            "features.network_proxy.enabled = \"\"\"true\"\"\"\nbroken = [\n",
            "[features]\n'network_proxy'.enabled = [\n",
            "[windows]\n[features . network_proxy]\nenabled = [\n",
            "[features.network_proxy\n",
        ] {
            write_private_config(&path, body);
            let error = load_exec_policy_rules_for_workspace(&path, None).unwrap_err();
            assert!(
                error.to_string().contains("qualified native runtime"),
                "{error}"
            );
        }
        for body in [
            "# [features.network_proxy]\n",
            "broken = [\n",
            "features.network_proxy_other = [\n",
            "[windows]\nfeatures.network_proxy.enabled = [\n",
            "[projects.'/tmp/x']\nfeatures.network_proxy.enabled = [\n",
            "model = \"\"\"\n[features.network_proxy]\n\"\"\"\nbroken = [\n",
            "model = '''\n[features.network_proxy]\n'''\nbroken = [\n",
        ] {
            write_private_config(&path, body);
            assert!(load_exec_policy_rules_for_workspace(&path, None).is_ok());
        }
    }

    #[cfg(all(target_os = "linux", feature = "explicit-proxy-host-fixture"))]
    #[test]
    fn qualified_trust_projection_preserves_project_metadata_without_activating_route() {
        let root = private_tempdir();
        let config = root.path().join("config.toml");
        let workspace = private_tempdir();
        let body = format!(
            "[features.network_proxy]\nenabled = true\n{}",
            project_trust_entry(workspace.path(), "trusted")
        );
        write_private_config(&config, &body);
        let parsed = crate::tools::owner_settings::authority::read_owner_trust_config(&config)
            .unwrap()
            .unwrap();
        assert_eq!(
            parsed.project_trust.get(workspace.path()),
            Some(&Some(true))
        );
        assert!(load_exec_policy_rules_for_workspace(&config, Some(workspace.path())).is_err());

        write_private_config(&config, &format!("{body}\n[features.network_proxy]\n"));
        assert!(crate::tools::owner_settings::authority::read_owner_trust_config(&config).is_err());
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
        let parsed = crate::tools::owner_settings::authority::read_owner_trust_config(&config)
            .unwrap()
            .unwrap();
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

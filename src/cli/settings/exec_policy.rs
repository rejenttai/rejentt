//! Loads the user's Codex-compatible command rules for the shared task runtime.

use super::{ensure_private_permissions_with_source, open_private_file};
use rejentt_execpolicy::{Policy, PolicyParser};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

const RULES_DIRECTORY: &str = "rules";
const RULES_EXTENSION: &str = "rules";

pub(in crate::cli) fn load_exec_policy_rules(config_path: &Path) -> io::Result<Policy> {
    let rules_dir = config_path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "config path has no parent"))?
        .join(RULES_DIRECTORY);
    let directory_metadata = match fs::symlink_metadata(&rules_dir) {
        Ok(metadata) => metadata,
        Err(cause) if cause.kind() == io::ErrorKind::NotFound => return Ok(Policy::empty()),
        Err(cause) => return Err(cause),
    };
    if !directory_metadata.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "execution policy path '{}' is not a directory",
                rules_dir.display()
            ),
        ));
    }
    ensure_private_permissions_with_source(
        &rules_dir,
        &directory_metadata,
        "execution policy directory",
    )
    .map_err(|cause| io::Error::other(format!("unsafe execution policy directory: {cause:?}")))?;

    let mut policy_paths = collect_policy_paths(&rules_dir)?;
    policy_paths.sort();
    let mut parser = PolicyParser::new();
    for path in policy_paths {
        let contents = read_private_rule_file(&path)?;
        let identifier = path.to_string_lossy();
        parser.parse(&identifier, &contents).map_err(|cause| {
            io::Error::other(format!(
                "invalid execution policy file '{}': {cause}",
                path.display()
            ))
        })?;
    }
    let policy = parser.build();
    if !policy.network_rules().is_empty() {
        return Err(io::Error::other(
            "network rules in command policy files are not supported by the current network authorization contract",
        ));
    }
    Ok(policy)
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

fn read_private_rule_file(path: &Path) -> io::Result<String> {
    let file = open_private_file(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "execution policy path '{}' is not a regular file",
                path.display()
            ),
        ));
    }
    ensure_private_permissions_with_source(path, &metadata, "execution policy file")
        .map_err(|cause| io::Error::other(format!("unsafe execution policy file: {cause:?}")))?;
    let mut contents = String::new();
    let mut file = file;
    file.read_to_string(&mut contents)?;
    Ok(contents)
}

#[cfg(test)]
mod tests {
    use super::load_exec_policy_rules;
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

    #[test]
    fn missing_rules_directory_loads_an_empty_policy() {
        let root = private_tempdir();
        let policy = load_exec_policy_rules(&root.path().join("config.toml")).unwrap();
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
        let policy = load_exec_policy_rules(&config).unwrap();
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
        assert!(load_exec_policy_rules(&config).is_err());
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
        assert!(load_exec_policy_rules(&config).is_err());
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
        let error = load_exec_policy_rules(&config).unwrap_err();
        assert!(error.to_string().contains("network authorization contract"));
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
        let policy = load_exec_policy_rules(&config).unwrap();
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
        assert!(load_exec_policy_rules(&config).is_err());
    }
}

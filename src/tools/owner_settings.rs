//! The ordinary owner configuration path is shared by the loader and workspace effect gate.
//! A workspace must not supply writable authority to a later confined task.

pub(crate) mod authority;
pub(crate) mod exec_policy;
pub(crate) mod private_files;

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

pub(crate) fn ordinary_config_path(
    xdg_config_home: Option<OsString>,
    home: Option<OsString>,
) -> Option<PathBuf> {
    if let Some(base) = absolute_directory(xdg_config_home) {
        return Some(base.join("rejentt").join("config.toml"));
    }
    absolute_directory(home).map(|base| base.join(".config").join("rejentt").join("config.toml"))
}

/// Resolve only the ordinary owner configuration path, never a task override.
pub(crate) fn current_ordinary_config_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
    ordinary_config_path(std::env::var_os("XDG_CONFIG_HOME"), home)
}

fn absolute_directory(value: Option<OsString>) -> Option<PathBuf> {
    value
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

pub(crate) fn inside_codex_metadata(path: &Path) -> bool {
    path.components().any(|component| {
        matches!(component, Component::Normal(name)
            if name.to_str().is_some_and(|name| name.eq_ignore_ascii_case(".codex")))
    })
}

/// Check before an effect that grants writable authority to the entire workspace.
/// The settings directory may not exist yet; an admitted workspace must not be
/// able to create it either. A linked ancestor is followed only while proving
/// that every traversed location remains outside the workspace.
pub(crate) fn verify_current_owner_settings_disjoint(workspace: &Path) -> Result<(), &'static str> {
    if inside_codex_metadata(workspace) {
        return Err("workspace metadata paths cannot be modified");
    }
    #[cfg(target_os = "linux")]
    if super::process::contains_codex_mount_alias(workspace)
        .map_err(|_| "workspace metadata alias verification is unavailable")?
    {
        return Err("workspace metadata paths cannot be modified");
    }
    if let Some(config) = current_ordinary_config_path() {
        let owner = config
            .parent()
            .ok_or("owner settings path is unavailable")?;
        verify_owner_settings_disjoint(workspace, owner)
            .map_err(|_| "owner settings must be outside the writable task workspace")?;
    }
    Ok(())
}

fn path_has_prefix(path: &Path, prefix: &Path) -> bool {
    #[cfg(any(windows, target_os = "macos"))]
    {
        let mut actual = path.components();
        prefix.components().all(|expected| {
            actual.next().is_some_and(|component| {
                component.as_os_str().to_string_lossy().to_lowercase()
                    == expected.as_os_str().to_string_lossy().to_lowercase()
            })
        })
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        path.starts_with(prefix)
    }
}

fn intersects_workspace(path: &Path, workspace: &Path, allow_exact_root: bool) -> io::Result<()> {
    if path_has_prefix(path, workspace) && !(allow_exact_root && path_has_prefix(workspace, path)) {
        return Err(io::Error::other(
            "owner settings traverses the task workspace",
        ));
    }
    Ok(())
}

pub(crate) fn is_link(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

/// Resolve each ancestor, not just the final canonical pathname. A final
/// canonical path alone misses a linked selector inside the writable workspace.
/// Unavailable, ambiguous or unsupported source paths fail closed.
fn resolve_owner_directory(
    path: &Path,
    workspace: &Path,
    remaining_links: &mut usize,
    allow_exact_root: bool,
) -> io::Result<PathBuf> {
    if !path.is_absolute() || path.components().any(|part| part == Component::ParentDir) {
        return Err(io::Error::other("owner settings path is not direct"));
    }
    let Some(name) = path.file_name() else {
        return fs::canonicalize(path);
    };
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("owner settings path is invalid"))?;
    let parent = resolve_owner_directory(parent, workspace, remaining_links, allow_exact_root)?;
    let candidate = parent.join(name);
    intersects_workspace(&candidate, workspace, allow_exact_root)?;
    match fs::symlink_metadata(&candidate) {
        Ok(metadata) if is_link(&metadata) => {
            if super::process::paths_overlap_with_mounts(workspace, &candidate)
                .map_err(io::Error::other)?
            {
                return Err(io::Error::other(
                    "owner settings alias overlaps the task workspace",
                ));
            }
            *remaining_links = remaining_links
                .checked_sub(1)
                .ok_or_else(|| io::Error::other("owner settings path has too many aliases"))?;
            let target = fs::read_link(&candidate)?;
            let target = if target.is_absolute() {
                target
            } else {
                parent.join(target)
            };
            resolve_owner_directory(&target, workspace, remaining_links, allow_exact_root)
        }
        Ok(metadata) if metadata.is_dir() => {
            let physical = fs::canonicalize(&candidate)?;
            intersects_workspace(&physical, workspace, allow_exact_root)?;
            Ok(physical)
        }
        Ok(_) => Err(io::Error::other("owner settings path is not a directory")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(candidate),
        Err(error) => Err(error),
    }
}

pub(crate) fn verify_owner_settings_disjoint(workspace: &Path, owner: &Path) -> io::Result<()> {
    let workspace = fs::canonicalize(workspace)?;
    let owner = resolve_owner_directory(owner, &workspace, &mut 40, false)?;
    if path_has_prefix(&workspace, &owner)
        || super::process::paths_overlap_with_mounts(&workspace, &owner)
            .map_err(io::Error::other)?
    {
        return Err(io::Error::other(
            "owner settings overlaps the task workspace",
        ));
    }
    Ok(())
}

/// A writable parent cannot supply new policy files for another, separately
/// trusted descendant. The exact selected workspace remains admissible: the
/// native policy protects its own metadata root. A trusted enclosing project
/// remains a valid read-only rule source for the selected nested workspace.
pub(crate) fn verify_no_trusted_descendant(workspace: &Path, trusted: &Path) -> io::Result<()> {
    verify_trusted_source_for_writable_root(workspace, trusted, true)
}

/// Ambient writable roots must never borrow the selected workspace's native
/// metadata protection. Even an exact trusted root is unsafe as an ambient
/// root; a disjoint ordinary descendant of a trusted project remains usable.
#[cfg(any(windows, target_os = "macos", test))]
pub(crate) fn verify_ambient_trusted_authority(root: &Path, trusted: &Path) -> io::Result<()> {
    verify_trusted_source_for_writable_root(root, trusted, false)
}

fn verify_trusted_source_for_writable_root(
    workspace: &Path,
    trusted: &Path,
    allow_exact_root: bool,
) -> io::Result<()> {
    let workspace = fs::canonicalize(workspace)?;
    let trusted = resolve_owner_directory(trusted, &workspace, &mut 40, allow_exact_root)?;
    if path_has_prefix(&workspace, &trusted) {
        // An enclosing rule source outside the selected workspace is safe
        // only if it is not also exposed through a nested Linux mount.
        if !path_has_prefix(&trusted, &workspace)
            && super::process::paths_overlap_with_mounts(&workspace, &trusted.join(".codex"))
                .map_err(io::Error::other)?
        {
            return Err(io::Error::other(
                "trusted rule source overlaps the task workspace",
            ));
        }
        return Ok(());
    }
    if super::process::paths_overlap_with_mounts(&workspace, &trusted).map_err(io::Error::other)? {
        return Err(io::Error::other(
            "separately trusted project overlaps the task workspace",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_settings_disjointness_checks_missing_paths_as_well_as_existing_paths() {
        let base = tempfile::tempdir().unwrap();
        let workspace = base.path().join("workspace");
        fs::create_dir(&workspace).unwrap();
        assert!(
            verify_owner_settings_disjoint(&workspace, &workspace.join("absent/rejentt")).is_err()
        );
        assert!(verify_owner_settings_disjoint(&workspace, base.path()).is_err());
        assert!(
            verify_owner_settings_disjoint(&workspace, &base.path().join("owner/rejentt")).is_ok()
        );
        fs::create_dir(base.path().join("owner")).unwrap();
        assert!(verify_owner_settings_disjoint(&workspace, &base.path().join("owner")).is_ok());
    }

    #[test]
    fn an_independent_trust_selector_cannot_live_in_a_writable_ancestor() {
        let base = tempfile::tempdir().unwrap();
        let workspace = base.path().join("workspace");
        let nested = workspace.join("nested");
        fs::create_dir(&workspace).unwrap();
        assert!(verify_no_trusted_descendant(&workspace, &nested).is_err());
        fs::create_dir(&nested).unwrap();
        assert!(verify_no_trusted_descendant(&workspace, &nested).is_err());
        assert!(verify_no_trusted_descendant(&nested, &nested).is_ok());
        assert!(verify_no_trusted_descendant(&nested, &workspace).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let outside = base.path().join("outside");
            fs::create_dir(&outside).unwrap();
            let selector = workspace.join("selector");
            symlink(&outside, &selector).unwrap();
            let alias = base.path().join("alias");
            symlink(&selector, &alias).unwrap();
            assert!(verify_no_trusted_descendant(&workspace, &alias).is_err());
        }
    }

    #[test]
    fn ambient_writable_roots_cannot_share_exact_or_descendant_trust_authority() {
        let base = tempfile::tempdir().unwrap();
        let project = base.path().join("project");
        let nested = project.join("scratch");
        let other = base.path().join("other");
        fs::create_dir_all(&nested).unwrap();
        fs::create_dir(&other).unwrap();
        assert!(verify_ambient_trusted_authority(&project, &project).is_err());
        assert!(verify_ambient_trusted_authority(&project, &nested).is_err());
        assert!(verify_ambient_trusted_authority(&project, &project.join("absent")).is_err());
        assert!(verify_ambient_trusted_authority(&nested, &project).is_ok());
        assert!(verify_ambient_trusted_authority(&other, &project).is_ok());
        let metadata = project.join(".codex");
        fs::create_dir(&metadata).unwrap();
        assert!(verify_ambient_trusted_authority(&metadata, &project).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let selector = project.join("selector");
            symlink(&other, &selector).unwrap();
            let alias = base.path().join("ambient-selector");
            symlink(&selector, &alias).unwrap();
            assert!(verify_ambient_trusted_authority(&project, &alias).is_err());
        }
    }

    #[cfg(unix)]
    #[test]
    fn owner_settings_disjointness_rejects_alias_inside_workspace_even_if_final_target_is_outside()
    {
        use std::os::unix::fs::symlink;
        let base = tempfile::tempdir().unwrap();
        let workspace = base.path().join("workspace");
        let owner = base.path().join("owner");
        fs::create_dir(&workspace).unwrap();
        fs::create_dir(&owner).unwrap();
        symlink(&owner, workspace.join("selector")).unwrap();
        symlink(workspace.join("selector"), base.path().join("alias")).unwrap();
        assert!(verify_owner_settings_disjoint(&workspace, &base.path().join("alias")).is_err());
        symlink(&workspace, base.path().join("inside")).unwrap();
        assert!(
            verify_owner_settings_disjoint(&workspace, &base.path().join("inside/absent")).is_err()
        );
        symlink(&owner, base.path().join("outside")).unwrap();
        assert!(verify_owner_settings_disjoint(&workspace, &base.path().join("outside")).is_ok());
    }
}

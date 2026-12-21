// Modified by Rejentt: adapted from OpenAI Codex commit 68d847b07bcc38a7ca8cbf623f74bb0abefcf962 (Apache-2.0).
use rejentt_absolute_path::AbsolutePathBuf;
use schemars::JsonSchema;
use serde::Deserialize;
use serde::Serialize;
use std::collections::BTreeSet;
use std::path::Path;
use strum_macros::Display;
use ts_rs::TS;

/// Whether outbound network access is available to the sandboxed process.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Display, Default, JsonSchema, TS,
)]
#[serde(rename_all = "kebab-case")]
#[strum(serialize_all = "kebab-case")]
pub enum NetworkAccess {
    #[default]
    Restricted,
    Enabled,
}

impl NetworkAccess {
    pub fn is_enabled(self) -> bool {
        matches!(self, Self::Enabled)
    }
}

/// Legacy filesystem/network sandbox contract consumed by the adapted permission resolver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Display, JsonSchema, TS)]
#[strum(serialize_all = "kebab-case")]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum SandboxPolicy {
    #[serde(rename = "danger-full-access")]
    DangerFullAccess,
    #[serde(rename = "read-only")]
    ReadOnly {
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        network_access: bool,
    },
    #[serde(rename = "external-sandbox")]
    ExternalSandbox {
        #[serde(default)]
        network_access: NetworkAccess,
    },
    #[serde(rename = "workspace-write")]
    WorkspaceWrite {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        writable_roots: Vec<AbsolutePathBuf>,
        #[serde(default)]
        network_access: bool,
        #[serde(default)]
        exclude_tmpdir_env_var: bool,
        #[serde(default)]
        exclude_slash_tmp: bool,
    },
}

impl SandboxPolicy {
    /// Returns the Codex-compatible workspace-write defaults.
    pub fn new_workspace_write_policy() -> Self {
        Self::WorkspaceWrite {
            writable_roots: Vec::new(),
            network_access: false,
            exclude_tmpdir_env_var: false,
            exclude_slash_tmp: false,
        }
    }

    pub fn has_full_network_access(&self) -> bool {
        match self {
            Self::DangerFullAccess => true,
            Self::ExternalSandbox { network_access } => network_access.is_enabled(),
            Self::ReadOnly { network_access } | Self::WorkspaceWrite { network_access, .. } => {
                *network_access
            }
        }
    }

    /// Returns writable roots and the Codex-derived protected metadata carveouts for `cwd`.
    pub fn get_writable_roots_with_cwd(&self, cwd: &Path) -> Vec<WritableRoot> {
        match self {
            Self::DangerFullAccess | Self::ExternalSandbox { .. } | Self::ReadOnly { .. } => {
                Vec::new()
            }
            Self::WorkspaceWrite {
                writable_roots,
                exclude_tmpdir_env_var,
                exclude_slash_tmp,
                ..
            } => {
                let mut roots = writable_roots.clone();
                if let Ok(cwd) = AbsolutePathBuf::from_absolute_path(cwd) {
                    roots.push(cwd);
                }
                if cfg!(unix) && !exclude_slash_tmp {
                    if let Ok(path) = AbsolutePathBuf::from_absolute_path("/tmp") {
                        if path.as_path().is_dir() {
                            roots.push(path);
                        }
                    }
                }
                if !exclude_tmpdir_env_var {
                    if let Some(tmpdir) = std::env::var_os("TMPDIR").filter(|p| !p.is_empty()) {
                        if let Ok(path) = AbsolutePathBuf::from_absolute_path(tmpdir) {
                            roots.push(path);
                        }
                    }
                }
                let cwd_root = AbsolutePathBuf::from_absolute_path(cwd).ok();
                roots
                    .into_iter()
                    .map(|root| {
                        let protect_missing_dot_codex = cwd_root.as_ref() == Some(&root);
                        WritableRoot {
                            read_only_subpaths:
                                crate::permissions::default_read_only_subpaths_for_writable_root(
                                    &root,
                                    protect_missing_dot_codex,
                                ),
                            protected_metadata_names: Vec::new(),
                            protected_entries: BTreeSet::new(),
                            root,
                        }
                    })
                    .collect()
            }
        }
    }
}

/// Writable root and its protected descendant paths, used by filesystem enforcement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WritableRoot {
    pub root: AbsolutePathBuf,
    pub read_only_subpaths: Vec<AbsolutePathBuf>,
    pub protected_entries: BTreeSet<AbsolutePathBuf>,
    pub protected_metadata_names: Vec<String>,
}

impl WritableRoot {
    pub fn is_path_writable(&self, path: &Path) -> bool {
        if !path.starts_with(&self.root) {
            return false;
        }

        if self
            .read_only_subpaths
            .iter()
            .any(|subpath| path.starts_with(subpath))
        {
            return false;
        }

        !self
            .protected_entries
            .iter()
            .any(|entry| entry.as_path() == path)
            && !self.path_contains_protected_metadata_name(path)
    }

    fn path_contains_protected_metadata_name(&self, path: &Path) -> bool {
        let Ok(relative_path) = path.strip_prefix(&self.root) else {
            return false;
        };

        let Some(first_component) = relative_path.components().next() else {
            return false;
        };

        self.protected_metadata_names
            .iter()
            .any(|name| first_component.as_os_str() == std::ffi::OsStr::new(name))
    }
}

// Modified by Rejentt: adapted from OpenAI Codex commit 68d847b07bcc38a7ca8cbf623f74bb0abefcf962 (Apache-2.0).
use crate::path_normalization::canonical_path_key;
use crate::path_normalization::canonicalize_path;
use anyhow::Context;
use anyhow::Result;
use rand::RngCore;
use rand::SeedableRng;
use rand::rngs::SmallRng;
use serde::Deserialize;
use serde::Serialize;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::path::PathBuf;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CapSids {
    pub workspace: String,
    pub readonly: String,
    /// Per-workspace capability SIDs keyed by canonicalized CWD string.
    ///
    /// This is used to isolate workspaces from other workspace sandbox writes and to
    /// apply per-workspace denies (e.g. protect `CWD/.codex`)
    /// without permanently affecting other workspaces.
    #[serde(default)]
    pub workspace_by_cwd: HashMap<String, String>,
    /// Per-write-root capability SIDs keyed by canonicalized write-root path.
    ///
    /// These are included in a workspace-write token only when the root is
    /// currently allowed, so stale ACLs from earlier extra roots do not expand
    /// later workspace sandboxes.
    #[serde(default)]
    pub writable_root_by_path: HashMap<String, String>,
}

pub fn cap_sid_file(rejentt_home: &Path) -> PathBuf {
    rejentt_home.join("cap_sid")
}

/// Reads capability SIDs owned by one existing Rejentt home without creating or migrating it.
pub fn read_cap_sid_strings(rejentt_home: &Path) -> Result<Vec<String>> {
    let path = cap_sid_file(rejentt_home);
    let contents = match fs::read_to_string(&path) {
        Ok(contents) => contents,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(error).with_context(|| format!("read cap SID file {}", path.display()));
        }
    };
    let contents = contents.trim();
    if contents.is_empty() {
        return Ok(Vec::new());
    }
    if contents.starts_with('{') {
        let caps: CapSids = serde_json::from_str(contents)
            .with_context(|| format!("parse cap SID file {}", path.display()))?;
        let mut sids = vec![caps.workspace, caps.readonly];
        sids.extend(caps.workspace_by_cwd.into_values());
        sids.extend(caps.writable_root_by_path.into_values());
        sids.sort();
        sids.dedup();
        return Ok(sids);
    }
    Ok(vec![contents.to_owned()])
}

fn make_random_cap_sid_string() -> String {
    let mut rng = SmallRng::from_entropy();
    let a = rng.next_u32();
    let b = rng.next_u32();
    let c = rng.next_u32();
    let d = rng.next_u32();
    format!("S-1-5-21-{a}-{b}-{c}-{d}")
}

fn persist_caps(path: &Path, caps: &CapSids) -> Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).with_context(|| format!("create cap sid dir {}", dir.display()))?;
    }
    let json = serde_json::to_string(caps)?;
    fs::write(path, json).with_context(|| format!("write cap sid file {}", path.display()))?;
    Ok(())
}

pub fn load_or_create_cap_sids(rejentt_home: &Path) -> Result<CapSids> {
    let path = cap_sid_file(rejentt_home);
    if path.exists() {
        let txt = fs::read_to_string(&path)
            .with_context(|| format!("read cap sid file {}", path.display()))?;
        let t = txt.trim();
        if t.starts_with('{') && t.ends_with('}') {
            if let Ok(obj) = serde_json::from_str::<CapSids>(t) {
                return Ok(obj);
            }
        } else if !t.is_empty() {
            let caps = CapSids {
                workspace: t.to_string(),
                readonly: make_random_cap_sid_string(),
                workspace_by_cwd: HashMap::new(),
                writable_root_by_path: HashMap::new(),
            };
            persist_caps(&path, &caps)?;
            return Ok(caps);
        }
    }
    let caps = CapSids {
        workspace: make_random_cap_sid_string(),
        readonly: make_random_cap_sid_string(),
        workspace_by_cwd: HashMap::new(),
        writable_root_by_path: HashMap::new(),
    };
    persist_caps(&path, &caps)?;
    Ok(caps)
}

/// Returns the workspace-specific capability SID for `cwd`, creating and persisting it if missing.
pub fn workspace_cap_sid_for_cwd(rejentt_home: &Path, cwd: &Path) -> Result<String> {
    let path = cap_sid_file(rejentt_home);
    let mut caps = load_or_create_cap_sids(rejentt_home)?;
    let key = canonical_path_key(cwd);
    if let Some(sid) = caps.workspace_by_cwd.get(&key) {
        return Ok(sid.clone());
    }
    let sid = make_random_cap_sid_string();
    caps.workspace_by_cwd.insert(key, sid.clone());
    persist_caps(&path, &caps)?;
    Ok(sid)
}

/// Returns the capability SID for an additional writable root, creating and persisting it if missing.
pub fn writable_root_cap_sid_for_path(rejentt_home: &Path, root: &Path) -> Result<String> {
    let path = cap_sid_file(rejentt_home);
    let mut caps = load_or_create_cap_sids(rejentt_home)?;
    let key = canonical_path_key(root);
    if let Some(sid) = caps.writable_root_by_path.get(&key) {
        return Ok(sid.clone());
    }
    let sid = make_random_cap_sid_string();
    caps.writable_root_by_path.insert(key, sid.clone());
    persist_caps(&path, &caps)?;
    Ok(sid)
}

pub fn workspace_write_cap_sid_for_root(
    rejentt_home: &Path,
    cwd: &Path,
    root: &Path,
) -> Result<String> {
    if canonical_path_key(root) == canonical_path_key(cwd) {
        workspace_cap_sid_for_cwd(rejentt_home, cwd)
    } else {
        writable_root_cap_sid_for_path(rejentt_home, root)
    }
}

pub fn workspace_write_root_contains_path(root: &Path, path: &Path) -> bool {
    canonicalize_path(path).starts_with(canonicalize_path(root))
}

pub fn workspace_write_root_overlaps_path(root: &Path, path: &Path) -> bool {
    workspace_write_root_contains_path(root, path) || workspace_write_root_contains_path(path, root)
}

pub fn workspace_write_root_specificity(root: &Path) -> usize {
    canonicalize_path(root).components().count()
}

#[cfg(test)]
mod tests {
    use super::cap_sid_file;
    use super::load_or_create_cap_sids;
    use super::workspace_cap_sid_for_cwd;
    use super::workspace_write_cap_sid_for_root;
    use super::writable_root_cap_sid_for_path;
    use pretty_assertions::assert_eq;
    use std::path::PathBuf;

    #[test]
    fn equivalent_cwd_spellings_share_workspace_sid_key() {
        let temp = tempfile::tempdir().expect("tempdir");
        let rejentt_home = temp.path().join("rejentt-home");
        std::fs::create_dir_all(&rejentt_home).expect("create codex home");

        let workspace = temp.path().join("WorkspaceRoot");
        std::fs::create_dir_all(&workspace).expect("create workspace root");

        let canonical = dunce::canonicalize(&workspace).expect("canonical workspace root");
        let alt_spelling = PathBuf::from(
            canonical
                .to_string_lossy()
                .replace('\\', "/")
                .to_ascii_uppercase(),
        );

        let first_sid =
            workspace_cap_sid_for_cwd(&rejentt_home, canonical.as_path()).expect("first sid");
        let second_sid =
            workspace_cap_sid_for_cwd(&rejentt_home, alt_spelling.as_path()).expect("second sid");

        assert_eq!(first_sid, second_sid);

        let caps = load_or_create_cap_sids(&rejentt_home).expect("load caps");
        assert_eq!(caps.workspace_by_cwd.len(), 1);
    }

    #[test]
    fn write_roots_get_path_scoped_sids() {
        let temp = tempfile::tempdir().expect("tempdir");
        let rejentt_home = temp.path().join("rejentt-home");
        std::fs::create_dir_all(&rejentt_home).expect("create codex home");

        let workspace = temp.path().join("workspace");
        let extra_root = temp.path().join("extra-root");
        std::fs::create_dir_all(&workspace).expect("create workspace");
        std::fs::create_dir_all(&extra_root).expect("create extra root");

        let workspace_sid = workspace_write_cap_sid_for_root(&rejentt_home, &workspace, &workspace)
            .expect("workspace sid");
        let extra_sid = workspace_write_cap_sid_for_root(&rejentt_home, &workspace, &extra_root)
            .expect("extra root sid");

        assert_ne!(workspace_sid, extra_sid);
        assert_eq!(
            extra_sid,
            writable_root_cap_sid_for_path(&rejentt_home, &extra_root)
                .expect("extra root sid again")
        );

        let caps = load_or_create_cap_sids(&rejentt_home).expect("load caps");
        assert_eq!(caps.workspace_by_cwd.len(), 1);
        assert_eq!(caps.writable_root_by_path.len(), 1);
    }

    #[test]
    fn read_cap_sid_strings_is_read_only_and_returns_all_workspace_sids() {
        let temporary = tempfile::tempdir().expect("temporary home");
        let home = temporary.path().join("rejentt");
        std::fs::create_dir_all(&home).expect("create home");
        let file = cap_sid_file(&home);
        std::fs::write(
            &file,
            serde_json::json!({
                "workspace": "S-1-5-21-1-2-3-4",
                "readonly": "S-1-5-21-1-2-3-5",
                "workspace_by_cwd": { "workspace": "S-1-5-21-1-2-3-6" },
                "writable_root_by_path": { "root": "S-1-5-21-1-2-3-7" }
            })
            .to_string(),
        )
        .expect("write cap SID fixture");

        let sids = super::read_cap_sid_strings(&home).expect("read all cap SIDs");
        assert_eq!(
            sids,
            [
                "S-1-5-21-1-2-3-4",
                "S-1-5-21-1-2-3-5",
                "S-1-5-21-1-2-3-6",
                "S-1-5-21-1-2-3-7"
            ]
        );
        assert_eq!(
            std::fs::read_to_string(file).expect("cap SID file remains unchanged"),
            serde_json::json!({
                "workspace": "S-1-5-21-1-2-3-4",
                "readonly": "S-1-5-21-1-2-3-5",
                "workspace_by_cwd": { "workspace": "S-1-5-21-1-2-3-6" },
                "writable_root_by_path": { "root": "S-1-5-21-1-2-3-7" }
            })
            .to_string()
        );
    }

    #[test]
    fn read_cap_sid_strings_accepts_legacy_sid_without_migrating_it() {
        let temporary = tempfile::tempdir().expect("temporary home");
        let home = temporary.path().join("rejentt");
        std::fs::create_dir_all(&home).expect("create home");
        let file = cap_sid_file(&home);
        std::fs::write(&file, "S-1-5-21-1-2-3-4\n").expect("write legacy SID");

        assert_eq!(
            super::read_cap_sid_strings(&home).expect("read legacy SID"),
            ["S-1-5-21-1-2-3-4"]
        );
        assert_eq!(
            std::fs::read_to_string(file).expect("legacy SID remains unchanged"),
            "S-1-5-21-1-2-3-4\n"
        );
    }
}

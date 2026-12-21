// Modified by Rejentt: adapted from OpenAI Codex commit 68d847b07bcc38a7ca8cbf623f74bb0abefcf962 (Apache-2.0).
//! Stops sandbox work under the setup lock before removing its resources and protections.

use std::os::windows::io::BorrowedHandle;
use std::path::Path;

use anyhow::Result;
use anyhow::anyhow;
use anyhow::ensure;
use windows::Win32::System::Com::COINIT_MULTITHREADED;
use windows::Win32::System::Com::CoInitializeEx;
use windows::Win32::System::Com::CoUninitialize;

use crate::LocalSid;
use crate::setup::OFFLINE_USERNAME;
use crate::setup::ONLINE_USERNAME;

mod firewall;
mod principals;
mod processes;
mod retained_logons;

/// Removes machine-wide legacy sandbox resources without reading or changing Codex home.
pub fn clean_up_legacy_windows_sandbox() -> Result<()> {
    ensure!(
        crate::setup::is_elevated()?,
        "sandbox cleanup requires administrator privileges"
    );
    let _setup_lock = crate::setup_mutex::acquire_sandbox_setup_lock(/*timeout_ms*/ 5_000)?;
    // Retire the previous owner so future setup can use a different user or home.
    crate::runtime_ownership::remove_installation()?;
    unsafe {
        CoInitializeEx(/*pvreserved*/ None, COINIT_MULTITHREADED).ok()?
    };
    // No home or desktop callback: retain all user files, including sandbox caches and ACLs.
    let result = clean_up_packaged_windows_sandbox(
        /*rejentt_home*/ None,
        |message| eprintln!("{message}"),
        || Ok(()),
    );
    unsafe { CoUninitialize() };
    result
}

/// Removes sandbox resources created for one authenticated packaged installation.
/// Keep a supplied home and its ancestors pinned until `clean_up_desktop` starts.
/// That callback removes user-owned desktop files while the sandbox accounts remain disabled.
/// `report` must remain usable after the home and its log files have been removed.
pub fn clean_up_packaged_windows_sandbox(
    rejentt_home: Option<&Path>,
    report: impl Fn(&str),
    clean_up_desktop: impl FnOnce() -> Result<()>,
) -> Result<()> {
    prepare_packaged_windows_sandbox_cleanup()?.finish(rejentt_home, report, clean_up_desktop)
}

/// Holds the setup lock after sandbox accounts are disabled, their processes
/// have exited, and all logon tokens except explicitly retained private cleanup
/// tokens have been released.
///
/// Keep this guard on the thread that acquired the setup lock. Callers must not
/// re-enable the accounts or create new sandbox logons before `finish`.
///
/// Dropping the guard only releases the lock. It does not re-enable accounts,
/// remove protections, or undo work performed between the two phases.
#[must_use = "finish cleanup or leave the sandbox accounts disabled with their protections intact"]
pub struct PreparedWindowsSandboxCleanup {
    _setup_lock: crate::setup_mutex::SandboxSetupLock,
    users: principals::DisabledSandboxUsers,
    _retained_logons: retained_logons::RetainedLogons,
}

/// Disables sandbox accounts and waits for their processes and logon tokens to exit.
///
/// No resources or protections are removed here. On failure, restoration of the
/// original account flags is attempted before the setup lock is released; any
/// restoration failure is included in the returned error.
pub fn prepare_packaged_windows_sandbox_cleanup() -> Result<PreparedWindowsSandboxCleanup> {
    prepare_packaged_windows_sandbox_cleanup_with_retained_tokens(&[])
}

/// Retains only the trusted runtime finalizer's login tokens while stopping sandbox work.
/// These must be fresh, private logins used only by that SYSTEM cleanup process, never
/// runner tokens or logins shared with sandbox commands. Ordinary processes are still stopped.
/// The returned guard pins their identities until native cleanup finishes.
pub fn prepare_packaged_windows_sandbox_cleanup_with_retained_tokens(
    tokens: &[BorrowedHandle<'_>],
) -> Result<PreparedWindowsSandboxCleanup> {
    let setup_lock = crate::setup_mutex::acquire_sandbox_setup_lock(/*timeout_ms*/ 5_000)?;
    let mut errors = Vec::new();
    let mut users = principals::DisabledSandboxUsers::default();
    let mut retained = retained_logons::RetainedLogons::default();
    if let Err(error) = users.disable().and_then(|()| {
        retained = retained_logons::RetainedLogons::capture(tokens, &users)?;
        processes::stop(&users, &retained)
    }) {
        errors.push(format!("{error:#}"));
        // No network protections have been removed, so failed preparation can restore these flags.
        if let Err(error) = users.restore() {
            errors.push(format!("{error:#}"));
        }
        return Err(anyhow!(errors.join("; ")));
    }

    Ok(PreparedWindowsSandboxCleanup {
        _setup_lock: setup_lock,
        users,
        _retained_logons: retained,
    })
}

impl PreparedWindowsSandboxCleanup {
    /// Removes resources while retaining the setup lock and disabled accounts.
    ///
    /// Keep a supplied home and its ancestors pinned until `clean_up_desktop`
    /// starts. Independent cleanup steps continue after an error, as in
    /// `clean_up_packaged_windows_sandbox`. Retrying keeps the original account
    /// identities; it must not adopt replacement accounts created between attempts.
    /// `report` records each cleanup outcome without relying on files in the home.
    pub fn finish(
        &self,
        rejentt_home: Option<&Path>,
        report: impl Fn(&str),
        clean_up_desktop: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        self.users.validate_current()?;
        let mut errors = Vec::new();

        if let Some(rejentt_home) = rejentt_home {
            match crate::cap::read_cap_sid_strings(rejentt_home) {
                Ok(cap_sids) => {
                    for sid in cap_sids {
                        if !is_rejentt_capability_sid(&sid) {
                            let message = format!(
                                "remove null-device ACL for Rejentt capability SID: rejected malformed SID {sid:?}"
                            );
                            report(&message);
                            errors.push(message);
                            continue;
                        }
                        match LocalSid::from_string(&sid) {
                            Ok(sid) => {
                                match unsafe { crate::acl::revoke_null_device_access(sid.as_ptr()) }
                                {
                                    Ok(true) => report("removed null-device capability ACL"),
                                    Ok(false) => {
                                        report("null-device capability ACL was already absent")
                                    }
                                    Err(error) => {
                                        let message = format!(
                                            "remove null-device capability ACL: failed, {error:#}"
                                        );
                                        report(&message);
                                        errors.push(message);
                                    }
                                }
                            }
                            Err(error) => {
                                let message = format!(
                                    "remove null-device capability ACL: invalid SID {sid:?}: {error:#}"
                                );
                                report(&message);
                                errors.push(message);
                            }
                        }
                    }
                }
                Err(error) => {
                    let message = format!("read Rejentt capability SIDs for cleanup: {error:#}");
                    report(&message);
                    errors.push(message);
                }
            }
            if let Err(error) = crate::logging::release_setup_log() {
                errors.push(format!("release setup log: {error:#}"));
            }
            for (directory, path) in [
                (".sandbox", crate::setup::sandbox_dir(rejentt_home)),
                (
                    ".sandbox-secrets",
                    crate::setup::sandbox_secrets_dir(rejentt_home),
                ),
                (".sandbox-bin", crate::setup::sandbox_bin_dir(rejentt_home)),
            ] {
                match std::fs::remove_dir_all(path) {
                    Ok(()) => report(&format!("removed {directory}")),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        report(&format!("skipping {directory}: not found"));
                    }
                    Err(error) => {
                        let message = format!("remove {directory}: failed, {error}");
                        report(&message);
                        errors.push(message);
                    }
                }
            }
        } else {
            report("skipping sandbox directories: no pinned home");
        }

        if let Err(error) = clean_up_desktop() {
            errors.push(format!("{error:#}"));
        }

        for (operation, result) in [
            ("remove WFP filters", crate::wfp::remove_wfp_filters()),
            ("remove firewall rules", firewall::cleanup_firewall_rules()),
            (
                "remove hidden-user entries",
                crate::hide_users::unhide_sandbox_users(&[OFFLINE_USERNAME, ONLINE_USERNAME]),
            ),
        ] {
            match result {
                Ok(()) => report(&format!("{operation}: completed")),
                Err(error) => {
                    let message = format!("{operation}: failed, {error:#}");
                    report(&message);
                    errors.push(message);
                }
            }
        }
        if let Err(error) = self.users.remove_users(&self._retained_logons, &report) {
            errors.push(format!("{error:#}"));
        }
        // Retry home permission cleanup with the same group; retained runtime users
        // and their group are removed by the finalizer after their profiles unload.
        if errors.is_empty()
            && !self
                .users
                .sids()
                .any(|sid| self._retained_logons.contains_sid(sid))
        {
            match principals::remove_sandbox_principal("RejenttSandboxUsers") {
                Ok(()) => report("remove sandbox group: completed"),
                Err(error) => {
                    report(&format!("remove sandbox group: failed, {error:#}"));
                    errors.push(format!("{error:#}"));
                }
            }
        } else {
            report("retaining sandbox group until cleanup finishes");
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(anyhow!(errors.join("; ")))
        }
    }
}

#[cfg(test)]
mod capability_sid_tests {
    #[test]
    fn cleanup_accepts_only_generated_domain_capability_sids() {
        for sid in ["S-1-5-21-1-2-3-4", "S-1-5-21-4294967295-0-17-2"] {
            assert!(super::is_rejentt_capability_sid(sid), "{sid}");
        }
        for sid in [
            "S-1-1-0",
            "S-1-5-32-544",
            "S-1-15-3-1024-1",
            "S-1-5-21-1-2-3",
            "S-1-5-21-1-2-3-four",
            "S-1-5-21-1-2-3-4-5",
        ] {
            assert!(!super::is_rejentt_capability_sid(sid), "{sid}");
        }
    }
}

fn is_rejentt_capability_sid(sid: &str) -> bool {
    let parts = sid.split('-').collect::<Vec<_>>();
    parts.len() == 8
        && parts[..4] == ["S", "1", "5", "21"]
        && parts[4..].iter().all(|part| {
            part.parse::<u32>()
                .is_ok_and(|value| value.to_string() == *part)
        })
}

//! Host-level execution lease and cleanup recovery state.

use super::process::bounded_host;
use crate::host::{effective_uid, host_command};
use crate::{SandboxOutcome, SandboxRunResult};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};
use uuid::Uuid;

static ACTIVE: Mutex<()> = Mutex::new(());
static UNCERTAIN_CLEANUP: AtomicBool = AtomicBool::new(false);

const CURRENT_LEASE_NAME: &str = "rejentt-offline-cargo.lock";
const CURRENT_RECEIPT_NAME: &str = "rejentt-offline-cargo.receipt";

// One host-wide lease survives caller crashes. A later process must establish that the
// previous unit and its cgroup are empty before it may run another profile.
pub(super) struct HostLease {
    _lock: File,
    receipt: PathBuf,
}

#[derive(Debug)]
pub(super) enum HostLeaseError {
    Unavailable(io::Error),
    CleanupUnconfirmed(io::Error),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PreviousUnitState {
    NotLoaded,
    Stopped,
}

impl HostLease {
    pub(super) fn acquire() -> Result<Self, HostLeaseError> {
        let uid = effective_uid();
        let directory = PathBuf::from(format!("/run/user/{uid}"));
        Self::acquire_in(&directory, |unit| {
            bounded_host(host_command("/usr/bin/systemctl").args([
                "--user",
                "show",
                unit,
                "--property=LoadState,ActiveState",
            ]))
        })
    }

    fn acquire_in(
        directory: &Path,
        query_state: impl Fn(&str) -> io::Result<String>,
    ) -> Result<Self, HostLeaseError> {
        let uid = effective_uid();
        let metadata = fs::symlink_metadata(directory).map_err(HostLeaseError::Unavailable)?;
        if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o022 != 0 {
            return Err(HostLeaseError::Unavailable(io::Error::other(
                "untrusted runtime directory",
            )));
        }
        let lease = Self {
            _lock: acquire_lease_file(directory, uid)?,
            receipt: directory.join(CURRENT_RECEIPT_NAME),
        };
        lease.recover_previous(&query_state)?;
        Ok(lease)
    }

    fn recover_previous(
        &self,
        query_state: &impl Fn(&str) -> io::Result<String>,
    ) -> Result<(), HostLeaseError> {
        self.recover_previous_for_unit(query_state, None)
    }

    fn recover_previous_for_unit(
        &self,
        query_state: &impl Fn(&str) -> io::Result<String>,
        expected_unit: Option<&str>,
    ) -> Result<(), HostLeaseError> {
        let uid = effective_uid();
        let mut previous = String::new();
        let receipt = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&self.receipt)
        {
            Ok(mut receipt) => {
                let metadata = receipt
                    .metadata()
                    .map_err(HostLeaseError::CleanupUnconfirmed)?;
                if !metadata.is_file()
                    || metadata.uid() != uid
                    || metadata.nlink() != 1
                    || metadata.len() > 4096
                {
                    return Err(HostLeaseError::CleanupUnconfirmed(io::Error::other(
                        "untrusted cleanup receipt",
                    )));
                }
                (&mut receipt)
                    .take(4097)
                    .read_to_string(&mut previous)
                    .map_err(HostLeaseError::CleanupUnconfirmed)?;
                receipt
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound && expected_unit.is_none() => {
                return Ok(());
            }
            Err(error) => return Err(HostLeaseError::CleanupUnconfirmed(error)),
        };
        if previous.is_empty() {
            return Err(HostLeaseError::CleanupUnconfirmed(io::Error::other(
                "incomplete cleanup receipt",
            )));
        }

        let mut lines = previous.lines();
        let unit = lines.next().unwrap_or("");
        if expected_unit.map_or_else(|| !is_managed_unit_name(unit), |expected| unit != expected) {
            return Err(HostLeaseError::CleanupUnconfirmed(io::Error::other(
                "unconfirmed execution lease",
            )));
        }
        let group = lines.next();
        if lines.next().is_some() {
            return Err(HostLeaseError::CleanupUnconfirmed(io::Error::other(
                "invalid cleanup receipt",
            )));
        }

        let state = query_state(unit).map_err(HostLeaseError::CleanupUnconfirmed)?;
        if expected_unit.is_some() {
            let (state, manager_group) =
                parse_execution_unit_state(&state).map_err(HostLeaseError::CleanupUnconfirmed)?;
            match group {
                None if state != PreviousUnitState::NotLoaded || !manager_group.is_empty() => {
                    return Err(HostLeaseError::CleanupUnconfirmed(io::Error::other(
                        "previous execution has no confirmed cgroup identity",
                    )));
                }
                Some(recorded) if !manager_group.is_empty() => {
                    let manager_path = Path::new(manager_group)
                        .strip_prefix("/")
                        .map(|path| Path::new("/sys/fs/cgroup").join(path));
                    if state == PreviousUnitState::NotLoaded
                        || !manager_path.is_ok_and(|path| {
                            valid_execution_group(&path, unit) && path == Path::new(recorded)
                        })
                    {
                        return Err(HostLeaseError::CleanupUnconfirmed(io::Error::other(
                            "manager cgroup differs from execution cleanup receipt",
                        )));
                    }
                }
                _ => {}
            }
        } else {
            parse_previous_unit_state(&state).map_err(HostLeaseError::CleanupUnconfirmed)?;
        }
        if let Some(group) = group {
            let group = Path::new(group);
            if !group.starts_with("/sys/fs/cgroup")
                || group.file_name().and_then(|s| s.to_str()) != Some(unit)
                || group
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Err(HostLeaseError::CleanupUnconfirmed(io::Error::other(
                    "untrusted cleanup identity",
                )));
            }
            let group_exists = if expected_unit.is_some() {
                if !valid_execution_group(group, unit) {
                    return Err(HostLeaseError::CleanupUnconfirmed(io::Error::other(
                        "untrusted per-execution cleanup identity",
                    )));
                }
                group
                    .try_exists()
                    .map_err(HostLeaseError::CleanupUnconfirmed)?
            } else {
                group.exists()
            };
            if group_exists
                && !fs::read_to_string(group.join("cgroup.events"))
                    .map_err(HostLeaseError::CleanupUnconfirmed)?
                    .lines()
                    .any(|l| l == "populated 0")
            {
                return Err(HostLeaseError::CleanupUnconfirmed(io::Error::other(
                    "previous cgroup is not empty",
                )));
            }
        }
        drop(receipt);
        clear_receipt_at(&self.receipt).map_err(HostLeaseError::CleanupUnconfirmed)
    }
    pub(super) fn record(&mut self, text: &str) -> io::Result<()> {
        if text.is_empty() {
            return Err(io::Error::other("cleanup receipt cannot be empty"));
        }
        record_at(&self.receipt, text)
    }

    pub(super) fn clear_receipt(&mut self) -> io::Result<()> {
        clear_receipt_at(&self.receipt)
    }
}

const EXECUTION_REGISTRY: &str = "rejentt-exec-cgroups";
const REGISTRY_LOCK_WAIT: Duration = Duration::from_millis(250);

/// Per-execution lease for native controls selected by the host. Only admission and
/// receipt changes use the registry lock; different live execution leases coexist.
/// A dropped owner leaves its receipt until positive native cleanup is established.
pub(super) struct ExecutionLease {
    registry: File,
    lease: HostLease,
    unit: String,
    lock_name: String,
    cleared: bool,
}

impl ExecutionLease {
    pub(super) fn acquire(run_id: Uuid) -> Result<Self, HostLeaseError> {
        Self::acquire_in(
            Path::new(&format!("/run/user/{}", effective_uid())),
            run_id,
            |unit| {
                bounded_host(host_command("/usr/bin/systemctl").args([
                    "--user",
                    "show",
                    unit,
                    "--all",
                    "--property=LoadState,ActiveState,ControlGroup",
                ]))
            },
        )
    }

    fn acquire_in(
        runtime: &Path,
        run_id: Uuid,
        query_state: impl Fn(&str) -> io::Result<String>,
    ) -> Result<Self, HostLeaseError> {
        let registry = open_execution_registry(runtime).map_err(HostLeaseError::Unavailable)?;
        let admission =
            RegistryAdmission::acquire(&registry).map_err(HostLeaseError::Unavailable)?;
        let root = directory_fd_path(&registry);
        recover_execution_leases(&root, &query_state)?;
        let lock_name = format!("{}.lock", run_id.simple());
        let receipt = root.join(format!("{}.receipt", run_id.simple()));
        let unit = execution_unit(run_id);
        let lock = open_execution_lock(&root.join(&lock_name), true)
            .map_err(HostLeaseError::Unavailable)?;
        if !try_exclusive_lock(&lock).map_err(HostLeaseError::Unavailable)? {
            return Err(HostLeaseError::Unavailable(io::Error::other(
                "execution lease is already active",
            )));
        }
        let mut lease = HostLease {
            _lock: lock,
            receipt,
        };
        // No caller may create the native unit before its durable authority record exists.
        lease
            .record(&format!("{unit}\n"))
            .map_err(HostLeaseError::CleanupUnconfirmed)?;
        drop(admission);
        Ok(Self {
            registry,
            lease,
            unit,
            lock_name,
            cleared: false,
        })
    }

    pub(super) fn unit(&self) -> &str {
        &self.unit
    }

    pub(super) fn record_group(&mut self, group: &Path) -> io::Result<()> {
        if self.cleared || !valid_execution_group(group, &self.unit) {
            return Err(io::Error::other("untrusted execution cgroup identity"));
        }
        let contents = format!("{}\n{}\n", self.unit, group.display());
        if contents.len() > 4096 {
            return Err(io::Error::other("execution cleanup receipt is too large"));
        }
        let _admission = RegistryAdmission::acquire(&self.registry)?;
        confirm_lock_identity(
            &directory_fd_path(&self.registry).join(&self.lock_name),
            &self.lease._lock,
        )?;
        self.lease.record(&contents)
    }

    /// A failed unit creation may leave no native unit at all. Erase the initial
    /// receipt only after the manager confirms an absent unit and no group identity.
    /// A recorded group always requires the ordinary whole-tree cleanup proof.
    pub(super) fn clear_if_confirmed_absent(&mut self) -> io::Result<()> {
        self.clear_if_confirmed_absent_with_query(|unit| {
            bounded_host(host_command("/usr/bin/systemctl").args([
                "--user",
                "show",
                unit,
                "--all",
                "--property=LoadState,ActiveState,ControlGroup",
            ]))
        })
    }

    fn clear_if_confirmed_absent_with_query(
        &mut self,
        query: impl Fn(&str) -> io::Result<String>,
    ) -> io::Result<()> {
        if self.cleared {
            return Ok(());
        }
        let _admission = RegistryAdmission::acquire(&self.registry)?;
        let receipt = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&self.lease.receipt)?;
        let metadata = receipt.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != effective_uid()
            || metadata.nlink() != 1
            || metadata.mode() & 0o077 != 0
            || metadata.len() > 4096
        {
            return Err(io::Error::other("untrusted execution cleanup receipt"));
        }
        let mut contents = String::new();
        receipt.take(4097).read_to_string(&mut contents)?;
        if contents != format!("{}\n", self.unit) {
            return Err(io::Error::other(
                "execution receipt requires whole-tree cleanup",
            ));
        }
        confirm_unit_absent(&query(&self.unit)?)?;
        clear_execution_record(&self.registry, &mut self.lease, &self.lock_name)?;
        self.cleared = true;
        Ok(())
    }

    pub(super) fn clear_after_cleanup(&mut self) -> io::Result<()> {
        if self.cleared {
            return Ok(());
        }
        let _admission = RegistryAdmission::acquire(&self.registry)?;
        clear_execution_record(&self.registry, &mut self.lease, &self.lock_name)?;
        self.cleared = true;
        Ok(())
    }
}

fn parse_execution_unit_state(output: &str) -> io::Result<(PreviousUnitState, &str)> {
    let mut state = String::new();
    let mut group = None;
    for line in output.lines() {
        if let Some(value) = line.strip_prefix("ControlGroup=") {
            if group.replace(value).is_some() {
                return Err(io::Error::other("ambiguous execution cgroup state"));
            }
        } else {
            state.push_str(line);
            state.push('\n');
        }
    }
    let group = group.ok_or_else(|| io::Error::other("execution cgroup state missing"))?;
    Ok((parse_previous_unit_state(&state)?, group))
}

fn confirm_unit_absent(output: &str) -> io::Result<()> {
    let (state, group) = parse_execution_unit_state(output)?;
    if !group.is_empty() || state != PreviousUnitState::NotLoaded {
        return Err(io::Error::other(
            "native execution unit absence unconfirmed",
        ));
    }
    Ok(())
}

fn clear_execution_record(
    registry: &File,
    lease: &mut HostLease,
    lock_name: &str,
) -> io::Result<()> {
    let root = directory_fd_path(registry);
    let lock_path = root.join(lock_name);
    confirm_lock_identity(&lock_path, &lease._lock)?;
    lease.clear_receipt()?;
    fs::remove_file(lock_path)?;
    registry.sync_all()?;
    Ok(())
}

fn execution_unit(run_id: Uuid) -> String {
    format!("rejentt-exec-{}.service", run_id.simple())
}

fn valid_execution_group(group: &Path, unit: &str) -> bool {
    group.starts_with("/sys/fs/cgroup")
        && group.file_name().and_then(|name| name.to_str()) == Some(unit)
        && !group
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
        && group
            .to_str()
            .is_some_and(|path| !path.contains(['\r', '\n']))
}

fn directory_fd_path(directory: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()))
}

fn open_execution_registry(runtime: &Path) -> io::Result<File> {
    let open_directory = |path: &Path| {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
    };
    let runtime = open_directory(runtime)?;
    let uid = effective_uid();
    let metadata = runtime.metadata()?;
    if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o022 != 0 {
        return Err(io::Error::other("untrusted runtime directory"));
    }
    let root = directory_fd_path(&runtime).join(EXECUTION_REGISTRY);
    match fs::DirBuilder::new().mode(0o700).create(&root) {
        Ok(()) => runtime.sync_all()?,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error),
    }
    let registry = open_directory(&root)?;
    let metadata = registry.metadata()?;
    if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::other("untrusted execution lease registry"));
    }
    Ok(registry)
}

struct RegistryAdmission<'a>(&'a File);

impl<'a> RegistryAdmission<'a> {
    fn acquire(registry: &'a File) -> io::Result<Self> {
        let started = Instant::now();
        while !try_exclusive_lock(registry)? {
            if started.elapsed() >= REGISTRY_LOCK_WAIT {
                return Err(io::Error::other("execution lease registry busy"));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(Self(registry))
    }
}

impl Drop for RegistryAdmission<'_> {
    fn drop(&mut self) {
        // SAFETY: the registry descriptor remains owned for this guard's lifetime.
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

fn try_exclusive_lock(file: &File) -> io::Result<bool> {
    // SAFETY: file owns a live descriptor throughout this operation.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::WouldBlock {
        Ok(false)
    } else {
        Err(error)
    }
}

fn open_execution_lock(path: &Path, create: bool) -> io::Result<File> {
    if !create && !fs::symlink_metadata(path)?.is_file() {
        return Err(io::Error::other(
            "execution lease lock is not a regular file",
        ));
    }
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(create)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = lock.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != effective_uid()
        || metadata.nlink() != 1
        || metadata.mode() & 0o077 != 0
        || metadata.len() != 0
    {
        return Err(io::Error::other("untrusted per-execution lease lock"));
    }
    Ok(lock)
}

fn confirm_lock_identity(path: &Path, lock: &File) -> io::Result<()> {
    let expected = lock.metadata()?;
    let current = fs::symlink_metadata(path)?;
    if current.dev() != expected.dev() || current.ino() != expected.ino() || current.nlink() != 1 {
        return Err(io::Error::other("execution lease lock identity changed"));
    }
    Ok(())
}

fn recover_execution_leases(
    root: &Path,
    query_state: &impl Fn(&str) -> io::Result<String>,
) -> Result<(), HostLeaseError> {
    let mut runs = BTreeMap::<Uuid, (bool, bool)>::new();
    let mut abandoned_temporary = Vec::new();
    let uncertain = HostLeaseError::CleanupUnconfirmed;
    for item in fs::read_dir(root).map_err(uncertain)? {
        let item = item.map_err(uncertain)?;
        let name = item.file_name();
        let name = name
            .to_str()
            .ok_or_else(|| uncertain(io::Error::other("invalid execution receipt name")))?;
        if let Some(id) = name.strip_prefix(".rejentt-cargo-") {
            // record_at publishes a complete receipt by rename. A temp left before that
            // operation never conveys launch authority. No writer can hold the admission lock now.
            if Uuid::parse_str(id).is_ok_and(|uuid| uuid.to_string() == id) {
                let metadata = fs::symlink_metadata(item.path()).map_err(uncertain)?;
                if metadata.is_file()
                    && metadata.uid() == effective_uid()
                    && metadata.nlink() == 1
                    && metadata.mode() & 0o077 == 0
                {
                    abandoned_temporary.push(item.path());
                    continue;
                }
            }
        }
        let (id, is_lock) = match (name.strip_suffix(".lock"), name.strip_suffix(".receipt")) {
            (Some(id), None) => (id, true),
            (None, Some(id)) => (id, false),
            _ => {
                return Err(uncertain(io::Error::other(
                    "untrusted execution lease entry",
                )))
            }
        };
        let id = Uuid::parse_str(id)
            .ok()
            .filter(|uuid| uuid.simple().to_string() == id)
            .ok_or_else(|| uncertain(io::Error::other("invalid execution lease identity")))?;
        let entry = runs.entry(id).or_default();
        if is_lock {
            entry.0 = true;
        } else {
            entry.1 = true;
        }
    }
    for (id, (has_lock, has_receipt)) in runs {
        if !has_lock {
            return Err(uncertain(io::Error::other(
                "execution receipt has no ownership lock",
            )));
        }
        let lock_path = root.join(format!("{}.lock", id.simple()));
        let receipt_path = root.join(format!("{}.receipt", id.simple()));
        if has_receipt {
            let metadata = fs::symlink_metadata(&receipt_path).map_err(uncertain)?;
            if !metadata.is_file()
                || metadata.uid() != effective_uid()
                || metadata.nlink() != 1
                || metadata.mode() & 0o077 != 0
                || !(1..=4096).contains(&metadata.len())
            {
                return Err(uncertain(io::Error::other(
                    "untrusted per-execution cleanup receipt",
                )));
            }
        }
        let lock = open_execution_lock(&lock_path, false).map_err(uncertain)?;
        if !try_exclusive_lock(&lock).map_err(uncertain)? {
            if !has_receipt {
                return Err(uncertain(io::Error::other(
                    "live execution lease has no durable receipt",
                )));
            }
            // This unit has a current owner. Never recover or clear a peer's record.
            continue;
        }
        let lease = HostLease {
            _lock: lock,
            receipt: receipt_path,
        };
        if has_receipt {
            lease.recover_previous_for_unit(query_state, Some(&execution_unit(id)))?;
        }
        // Lock-only means admission never completed, or cleanup removed its receipt.
        confirm_lock_identity(&lock_path, &lease._lock).map_err(uncertain)?;
        fs::remove_file(lock_path).map_err(uncertain)?;
    }
    for temporary in abandoned_temporary {
        fs::remove_file(temporary).map_err(uncertain)?;
    }
    File::open(root)
        .and_then(|directory| directory.sync_all())
        .map_err(uncertain)?;
    Ok(())
}

fn record_at(receipt: &Path, text: &str) -> io::Result<()> {
    let directory = receipt_parent(receipt)?;
    let temporary = directory.join(format!(".rejentt-cargo-{}", Uuid::new_v4()));
    let update = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temporary)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        fs::rename(&temporary, receipt)
    })();
    if update.is_err() {
        let _ = fs::remove_file(temporary);
    }
    update?;
    File::open(directory)?.sync_all()
}

fn acquire_lease_file(directory: &Path, uid: u32) -> Result<File, HostLeaseError> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(directory.join(CURRENT_LEASE_NAME))
        .map_err(HostLeaseError::Unavailable)?;
    let metadata = file.metadata().map_err(HostLeaseError::Unavailable)?;
    if !metadata.is_file()
        || metadata.uid() != uid
        || metadata.nlink() != 1
        || metadata.len() > 4096
    {
        return Err(HostLeaseError::Unavailable(io::Error::other(
            "untrusted execution lease",
        )));
    }
    // SAFETY: `file` owns a live descriptor for the duration of the call, and `flock`
    // takes only that descriptor and an integer operation.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(HostLeaseError::Unavailable(io::Error::other(
            "another offline profile is active",
        )));
    }
    Ok(file)
}

fn clear_receipt_at(receipt: &Path) -> io::Result<()> {
    let directory = receipt_parent(receipt)?;
    match fs::remove_file(receipt) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    File::open(directory)?.sync_all()
}

fn is_managed_unit_name(unit: &str) -> bool {
    unit.strip_prefix("rejentt-test-")
        .and_then(|name| name.strip_suffix(".service"))
        .is_some_and(|id| Uuid::parse_str(id).is_ok())
}

fn receipt_parent(receipt: &Path) -> io::Result<&Path> {
    receipt
        .parent()
        .ok_or_else(|| io::Error::other("invalid cleanup receipt path"))
}

fn parse_previous_unit_state(output: &str) -> io::Result<PreviousUnitState> {
    let mut load_state = None;
    let mut active_state = None;
    for line in output.lines() {
        let Some((key, value)) = line.split_once('=') else {
            return Err(io::Error::other("invalid previous systemd unit state"));
        };
        match key {
            "LoadState" if load_state.replace(value).is_none() => {}
            "ActiveState" if active_state.replace(value).is_none() => {}
            _ => return Err(io::Error::other("invalid previous systemd unit state")),
        }
    }

    match (load_state, active_state) {
        (Some("not-found"), Some("inactive")) => Ok(PreviousUnitState::NotLoaded),
        (Some("loaded"), Some("inactive" | "failed")) => Ok(PreviousUnitState::Stopped),
        _ => Err(io::Error::other("previous process cleanup is unconfirmed")),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ActiveLockError {
    Busy,
    Poisoned,
}

fn try_lock(lock: &Mutex<()>) -> Result<MutexGuard<'_, ()>, ActiveLockError> {
    match lock.try_lock() {
        Ok(guard) => Ok(guard),
        Err(TryLockError::WouldBlock) => Err(ActiveLockError::Busy),
        Err(TryLockError::Poisoned(_)) => Err(ActiveLockError::Poisoned),
    }
}

pub(super) fn try_active_lock() -> Result<MutexGuard<'static, ()>, ActiveLockError> {
    try_lock(&ACTIVE)
}

pub(super) fn is_cleanup_uncertain() -> bool {
    UNCERTAIN_CLEANUP.load(Ordering::SeqCst)
}

pub(super) fn mark_cleanup_uncertain() {
    UNCERTAIN_CLEANUP.store(true, Ordering::SeqCst);
}

pub(super) fn hold_for_recovery(result: &mut SandboxRunResult, diagnostic: impl Into<String>) {
    result.outcome = SandboxOutcome::OutcomeUnknown;
    result.cleanup_confirmed = false;
    result.recovery_hold = true;
    result.diagnostic = Some(diagnostic.into());
}

#[cfg(test)]
mod execution_lease_tests {
    use super::*;

    struct TempRuntime(PathBuf);
    impl TempRuntime {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("rejentt-exec-lease-{}", Uuid::new_v4()));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
        fn registry(&self) -> PathBuf {
            self.0.join(EXECUTION_REGISTRY)
        }
    }
    impl Drop for TempRuntime {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn not_loaded(_: &str) -> io::Result<String> {
        Ok("LoadState=not-found\nActiveState=inactive\nControlGroup=\n".into())
    }

    fn stopped(_: &str) -> io::Result<String> {
        Ok("LoadState=loaded\nActiveState=inactive\nControlGroup=\n".into())
    }

    // Inactive candidate protocol: use the actual per-run ExecutionLease
    // receipt and its registry lock. The manager answer is a simulated
    // fixture, not real systemd/cgroup cleanup evidence. Production never
    // writes or accepts this test tombstone.
    fn fixture_retain_absence_proof(
        lease: &mut ExecutionLease,
        run: Uuid,
        query: impl Fn(&str) -> io::Result<String>,
    ) -> io::Result<()> {
        if lease.cleared || lease.unit() != execution_unit(run) {
            return Err(io::Error::other("fixture run identity mismatch"));
        }
        let _admission = RegistryAdmission::acquire(&lease.registry)?;
        confirm_lock_identity(
            &directory_fd_path(&lease.registry).join(&lease.lock_name),
            &lease.lease._lock,
        )?;
        // Same exact initial receipt and absent-unit parser as the current
        // release path. A group-bound receipt would need whole-tree proof.
        let receipt = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&lease.lease.receipt)?;
        let metadata = receipt.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != effective_uid()
            || metadata.nlink() != 1
            || metadata.mode() & 0o077 != 0
            || metadata.len() > 4096
        {
            return Err(io::Error::other("untrusted fixture receipt"));
        }
        let mut contents = String::new();
        receipt.take(4097).read_to_string(&mut contents)?;
        if contents != format!("{}\n", lease.unit()) {
            return Err(io::Error::other("fixture requires initial receipt"));
        }
        confirm_unit_absent(&query(lease.unit())?)?;
        // Do not delete evidence before the owning marker can acknowledge
        // this exact run. No workspace lock is acquired while the native
        // registry lock is held (avoid admission/cleanup lock inversion).
        let proof = format!("{}\nfixture-confirmed-absent {run}\n", lease.unit());
        lease.lease.record(&proof)
    }

    #[test]
    fn candidate_existing_native_receipt_retains_exact_proof_across_owner_exit() {
        const MODE: &str = "REJENTT_TEST_NATIVE_RECEIPT_TOMBSTONE";
        const RUNTIME: &str = "REJENTT_TEST_NATIVE_RECEIPT_RUNTIME";
        const RUN: &str = "REJENTT_TEST_NATIVE_RECEIPT_RUN";
        if std::env::var_os(MODE).is_some() {
            let runtime = PathBuf::from(std::env::var_os(RUNTIME).unwrap());
            let run = Uuid::parse_str(&std::env::var(RUN).unwrap()).unwrap();
            let mut lease = ExecutionLease::acquire_in(&runtime, run, not_loaded).unwrap();
            assert!(fixture_retain_absence_proof(&mut lease, Uuid::new_v4(), not_loaded).is_err());
            // A stopped-but-loaded unit is not positive absence.
            assert!(fixture_retain_absence_proof(&mut lease, run, stopped).is_err());
            fixture_retain_absence_proof(&mut lease, run, not_loaded).unwrap();
            std::process::exit(41);
        }
        let runtime = TempRuntime::new();
        let run = Uuid::new_v4();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "linux::recovery::execution_lease_tests::candidate_existing_native_receipt_retains_exact_proof_across_owner_exit", "--nocapture"])
            .env(MODE, "1").env(RUNTIME, &runtime.0).env(RUN, run.to_string())
            .output().unwrap();
        assert_eq!(output.status.code(), Some(41), "{output:?}");
        let receipt = runtime.registry().join(format!("{}.receipt", run.simple()));
        let expected = format!("{}\nfixture-confirmed-absent {run}\n", execution_unit(run));
        assert_eq!(fs::read_to_string(&receipt).unwrap(), expected);
        // Existing production admission rejects an unknown receipt format;
        // it must not consume or automatically clear the fixture tombstone.
        assert!(matches!(
            ExecutionLease::acquire_in(&runtime.0, Uuid::new_v4(), not_loaded),
            Err(HostLeaseError::CleanupUnconfirmed(_))
        ));
        assert_eq!(fs::read_to_string(&receipt).unwrap(), expected);
    }

    #[test]
    fn live_execution_leases_are_independent_and_durably_recorded() {
        let runtime = TempRuntime::new();
        let first_id = Uuid::new_v4();
        let second_id = Uuid::new_v4();
        let mut first =
            ExecutionLease::acquire_in(&runtime.0, first_id, |_| panic!("no peers yet")).unwrap();
        let group = Path::new("/sys/fs/cgroup").join(first.unit());
        assert_eq!(
            fs::read_to_string(
                runtime
                    .registry()
                    .join(format!("{}.receipt", first_id.simple()))
            )
            .unwrap(),
            format!("{}\n", first.unit())
        );
        first.record_group(&group).unwrap();
        let mut second = ExecutionLease::acquire_in(&runtime.0, second_id, |_| {
            panic!("live peer must not be queried")
        })
        .unwrap();
        assert_eq!(fs::read_dir(runtime.registry()).unwrap().count(), 4);
        assert!(matches!(
            ExecutionLease::acquire_in(&runtime.0, first_id, |_| panic!(
                "live peer must not be queried"
            )),
            Err(HostLeaseError::Unavailable(_))
        ));
        second.clear_after_cleanup().unwrap();
        assert_eq!(fs::read_dir(runtime.registry()).unwrap().count(), 2);
        assert_eq!(
            fs::read_to_string(
                runtime
                    .registry()
                    .join(format!("{}.receipt", first_id.simple()))
            )
            .unwrap(),
            format!("{}\n{}\n", first.unit(), group.display())
        );
        first.clear_after_cleanup().unwrap();
        assert_eq!(fs::read_dir(runtime.registry()).unwrap().count(), 0);
        assert!(
            first.record_group(&group).is_err(),
            "cleared lease is not launch authority"
        );
    }

    #[test]
    fn concurrent_admission_holds_distinct_live_leases() {
        let runtime = TempRuntime::new();
        std::thread::scope(|scope| {
            let first = scope.spawn(|| {
                ExecutionLease::acquire_in(&runtime.0, Uuid::new_v4(), |_| {
                    panic!("active peer must not be queried")
                })
            });
            let second = scope.spawn(|| {
                ExecutionLease::acquire_in(&runtime.0, Uuid::new_v4(), |_| {
                    panic!("active peer must not be queried")
                })
            });
            let mut first = first.join().unwrap().unwrap();
            let mut second = second.join().unwrap().unwrap();
            assert_ne!(first.unit(), second.unit());
            assert_eq!(fs::read_dir(runtime.registry()).unwrap().count(), 4);
            first.clear_after_cleanup().unwrap();
            second.clear_after_cleanup().unwrap();
        });
    }

    #[test]
    fn stale_unknown_or_live_unit_blocks_new_execution_until_native_state_is_confirmed() {
        let runtime = TempRuntime::new();
        let id = Uuid::new_v4();
        let mut previous = ExecutionLease::acquire_in(&runtime.0, id, not_loaded).unwrap();
        let unit = previous.unit().to_owned();
        let group = Path::new("/sys/fs/cgroup").join(&unit);
        previous.record_group(&group).unwrap();
        drop(previous);
        let previous_receipt = runtime.registry().join(format!("{}.receipt", id.simple()));
        for outcome in [
            "LoadState=loaded\nActiveState=active\nControlGroup=\n",
            "LoadState=loaded\nActiveState=inactive\nControlGroup=/incorrect.service\n",
            "LoadState=not-found\nActiveState=inactive\n",
            "unexpected state",
        ] {
            assert!(matches!(
                ExecutionLease::acquire_in(&runtime.0, Uuid::new_v4(), |name| {
                    assert_eq!(name, unit);
                    Ok(outcome.into())
                }),
                Err(HostLeaseError::CleanupUnconfirmed(_))
            ));
            assert!(previous_receipt.is_file());
        }
        let mut next = ExecutionLease::acquire_in(&runtime.0, Uuid::new_v4(), |name| {
            assert_eq!(name, unit);
            stopped(name)
        })
        .unwrap();
        assert!(!previous_receipt.exists());
        next.clear_after_cleanup().unwrap();
    }

    #[test]
    fn unit_only_receipt_requires_evidence_the_unit_does_not_exist() {
        let runtime = TempRuntime::new();
        let previous = ExecutionLease::acquire_in(&runtime.0, Uuid::new_v4(), not_loaded).unwrap();
        drop(previous);
        assert!(matches!(
            ExecutionLease::acquire_in(&runtime.0, Uuid::new_v4(), stopped),
            Err(HostLeaseError::CleanupUnconfirmed(_))
        ));
        let mut next = ExecutionLease::acquire_in(&runtime.0, Uuid::new_v4(), not_loaded).unwrap();
        next.clear_after_cleanup().unwrap();
        assert_eq!(fs::read_dir(runtime.registry()).unwrap().count(), 0);
    }

    #[test]
    fn mismatched_receipt_unit_and_receipt_without_owner_fail_closed() {
        let runtime = TempRuntime::new();
        let mut prior = ExecutionLease::acquire_in(&runtime.0, Uuid::new_v4(), not_loaded).unwrap();
        assert!(prior
            .record_group(Path::new("/sys/fs/cgroup/not-this-unit.service"))
            .is_err());
        prior
            .lease
            .record(&format!("{}\n", execution_unit(Uuid::new_v4())))
            .unwrap();
        drop(prior);
        assert!(matches!(
            ExecutionLease::acquire_in(&runtime.0, Uuid::new_v4(), |_| panic!(
                "mismatched unit must not query manager"
            )),
            Err(HostLeaseError::CleanupUnconfirmed(_))
        ));
        let empty_runtime = TempRuntime::new();
        let registry = open_execution_registry(&empty_runtime.0).unwrap();
        let orphan = empty_runtime
            .registry()
            .join(format!("{}.receipt", Uuid::new_v4().simple()));
        record_at(&orphan, "orphan\n").unwrap();
        assert!(matches!(
            ExecutionLease::acquire_in(&empty_runtime.0, Uuid::new_v4(), |_| panic!(
                "unowned receipt must not query manager"
            )),
            Err(HostLeaseError::CleanupUnconfirmed(_))
        ));
        drop(registry);
    }

    #[test]
    fn creation_failure_clears_only_a_manager_confirmed_absent_unit() {
        let runtime = TempRuntime::new();
        let mut lease = ExecutionLease::acquire_in(&runtime.0, Uuid::new_v4(), not_loaded).unwrap();
        for output in [
            "LoadState=loaded\nActiveState=inactive\nControlGroup=\n",
            "LoadState=not-found\nActiveState=inactive\nControlGroup=/some/group\n",
            "LoadState=not-found\nActiveState=inactive\n",
            "LoadState=not-found\nActiveState=inactive\nControlGroup=\nControlGroup=\n",
            "LoadState=not-found\nActiveState=active\nControlGroup=\n",
        ] {
            assert!(lease
                .clear_if_confirmed_absent_with_query(|_| Ok(output.into()))
                .is_err());
            assert_eq!(fs::read_dir(runtime.registry()).unwrap().count(), 2);
        }
        let unit = lease.unit().to_owned();
        lease
            .clear_if_confirmed_absent_with_query(|name| {
                assert_eq!(name, unit);
                Ok("LoadState=not-found\nActiveState=inactive\nControlGroup=\n".into())
            })
            .unwrap();
        assert_eq!(fs::read_dir(runtime.registry()).unwrap().count(), 0);
        let mut lease = ExecutionLease::acquire_in(&runtime.0, Uuid::new_v4(), not_loaded).unwrap();
        lease
            .record_group(&Path::new("/sys/fs/cgroup").join(lease.unit()))
            .unwrap();
        assert!(lease
            .clear_if_confirmed_absent_with_query(|_| panic!(
                "known group requires normal cleanup proof"
            ))
            .is_err());
        assert_eq!(fs::read_dir(runtime.registry()).unwrap().count(), 2);
        lease.clear_after_cleanup().unwrap();
    }

    #[test]
    fn lock_only_abandoned_admission_is_not_a_launched_unit() {
        let runtime = TempRuntime::new();
        let _registry = open_execution_registry(&runtime.0).unwrap();
        let orphan = runtime
            .registry()
            .join(format!("{}.lock", Uuid::new_v4().simple()));
        let lock = open_execution_lock(&orphan, true).unwrap();
        assert!(try_exclusive_lock(&lock).unwrap());
        assert!(matches!(
            ExecutionLease::acquire_in(&runtime.0, Uuid::new_v4(), |_| panic!(
                "lock-only entry must not query manager"
            )),
            Err(HostLeaseError::CleanupUnconfirmed(_))
        ));
        drop(lock);
        let mut next = ExecutionLease::acquire_in(&runtime.0, Uuid::new_v4(), |_| {
            panic!("lock-only entry must not query manager")
        })
        .unwrap();
        assert!(!orphan.exists());
        next.clear_after_cleanup().unwrap();
    }
}

#[cfg(test)]
mod path_invariant_tests {
    use super::{receipt_parent, HostLease};
    use std::path::{Path, PathBuf};

    #[test]
    fn cleanup_receipt_requires_a_parent_directory() {
        assert!(receipt_parent(Path::new("rejentt.receipt")).is_ok());
        assert!(receipt_parent(Path::new("")).is_err());
    }

    #[test]
    fn clearing_rejects_a_receipt_without_a_parent_instead_of_panicking() {
        let mut lease = HostLease {
            _lock: std::fs::File::open("/dev/null").expect("open inert lock fixture"),
            receipt: PathBuf::new(),
        };

        assert!(lease.clear_receipt().is_err());
    }

    #[test]
    fn recording_rejects_empty_receipt_content() {
        let mut lease = HostLease {
            _lock: std::fs::File::open("/dev/null").expect("open inert lock fixture"),
            receipt: PathBuf::new(),
        };

        assert!(lease.record("").is_err());
    }
}

#[cfg(test)]
mod recovery_state_tests {
    use super::{
        acquire_lease_file, is_managed_unit_name, parse_previous_unit_state, try_lock,
        ActiveLockError, HostLeaseError, PreviousUnitState, CURRENT_LEASE_NAME,
        CURRENT_RECEIPT_NAME,
    };
    use std::fs;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    struct TempDirectory(PathBuf);

    impl TempDirectory {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("rejentt-lease-{}", uuid::Uuid::new_v4()));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn acquiring_lease_contends_with_an_existing_lock() {
        let directory = TempDirectory::new();
        let uid = unsafe { libc::geteuid() };
        let previous_lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(directory.path().join(CURRENT_LEASE_NAME))
            .unwrap();
        assert_eq!(previous_lock.metadata().unwrap().uid(), uid);
        // SAFETY: the descriptor remains owned by `previous_lock` while locked.
        assert_eq!(
            unsafe { libc::flock(previous_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );

        assert!(matches!(
            acquire_lease_file(directory.path(), uid),
            Err(HostLeaseError::Unavailable(_))
        ));
    }

    #[test]
    fn clean_first_lease_creates_only_the_canonical_lock() {
        let directory = TempDirectory::new();
        let uid = unsafe { libc::geteuid() };
        let lock = acquire_lease_file(directory.path(), uid).unwrap();
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
        assert_eq!(
            lock.metadata().unwrap().ino(),
            fs::metadata(directory.path().join("rejentt-offline-cargo.lock"))
                .unwrap()
                .ino()
        );
    }

    #[test]
    fn invalid_receipt_unit_blocks_recovery() {
        let directory = TempDirectory::new();
        let receipt = directory.path().join(CURRENT_RECEIPT_NAME);
        fs::write(&receipt, "untrusted-unit\n").unwrap();
        let metadata = fs::metadata(&receipt).unwrap();
        assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
        assert!(matches!(
            super::HostLease::acquire_in(directory.path(), |_| panic!(
                "invalid unit must not be queried"
            )),
            Err(HostLeaseError::CleanupUnconfirmed(_))
        ));
    }

    #[test]
    fn lease_keeps_one_recovery_record_until_confirmed_cleanup() {
        let directory = TempDirectory::new();
        let current = directory.path().join("rejentt-offline-cargo.receipt");
        let unit = format!("rejentt-test-{}.service", uuid::Uuid::new_v4().simple());
        let mut lease = super::HostLease::acquire_in(directory.path(), |_| unreachable!()).unwrap();
        for record in [
            format!("{unit}\n"),
            format!("{unit}\n/sys/fs/cgroup/{unit}\n"),
        ] {
            lease.record(&record).unwrap();
            assert_eq!(fs::read_to_string(&current).unwrap(), record);
            assert_eq!(fs::metadata(&current).unwrap().nlink(), 1);
            assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 2);
        }
        lease.clear_receipt().unwrap();
        assert!(!current.try_exists().unwrap());
    }

    #[test]
    fn previous_receipt_blocks_acquisition_until_the_unit_stops() {
        use std::time::{Duration, Instant};

        let directory = TempDirectory::new();
        let receipt = directory.path().join(CURRENT_RECEIPT_NAME);
        let unit = format!("rejentt-test-{}.service", uuid::Uuid::new_v4());
        let contents = format!("{unit}\n");
        fs::write(&receipt, &contents).unwrap();

        let queried = std::cell::Cell::new(false);
        let attempt = |state| {
            queried.set(false);
            super::HostLease::acquire_in(directory.path(), |name| {
                assert_eq!(name, unit);
                queried.set(true);
                Ok(format!("LoadState=loaded\nActiveState={state}\n"))
            })
        };
        let active = attempt("active");
        assert!(
            queried.get() && matches!(&active, Err(HostLeaseError::CleanupUnconfirmed(_))),
            "active recovery did not reach an expected denial: {:?}",
            active.as_ref().err()
        );
        assert_eq!(fs::read_to_string(&receipt).unwrap(), contents);

        // A parallel test can briefly retain an inherited descriptor before exec.
        // Retry only lock contention before the query, on the original receipt.
        // A lock that remains held still fails this test.
        let deadline = Instant::now() + Duration::from_millis(500);
        let lease = loop {
            match attempt("inactive") {
                Ok(lease) => break lease,
                Err(HostLeaseError::Unavailable(error))
                    if !queried.get()
                        && error.to_string() == "another offline profile is active"
                        && Instant::now() < deadline =>
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("inactive recovery did not release the lease: {error:?}"),
            }
        };
        assert!(
            queried.get(),
            "inactive recovery did not query the original unit"
        );
        assert_eq!(
            lease.receipt,
            directory.path().join(super::CURRENT_RECEIPT_NAME)
        );
        assert!(!receipt.try_exists().unwrap());
    }

    #[test]
    fn only_managed_unit_names_are_accepted() {
        let id = uuid::Uuid::new_v4();
        assert!(is_managed_unit_name(&format!("rejentt-test-{id}.service")));
        assert!(!is_managed_unit_name(&format!("other-test-{id}.service")));
        assert!(!is_managed_unit_name("rejentt-test-not-a-uuid.service"));
        assert!(!is_managed_unit_name("rejentt-test-000.service"));
    }

    #[test]
    fn previous_unit_state_distinguishes_not_loaded_from_unknown() {
        assert_eq!(
            parse_previous_unit_state("LoadState=not-found\nActiveState=inactive\n").unwrap(),
            PreviousUnitState::NotLoaded
        );
        assert_eq!(
            parse_previous_unit_state("LoadState=loaded\nActiveState=inactive\n").unwrap(),
            PreviousUnitState::Stopped
        );
        assert_eq!(
            parse_previous_unit_state("LoadState=loaded\nActiveState=failed\n").unwrap(),
            PreviousUnitState::Stopped
        );

        for unknown in [
            "LoadState=error\nActiveState=inactive\n",
            "LoadState=not-found\nActiveState=active\n",
            "LoadState=loaded\nActiveState=active\n",
            "LoadState=loaded\nActiveState=activating\n",
            "ActiveState=inactive\n",
            "LoadState=loaded\nActiveState=inactive\nExtra=value\n",
        ] {
            assert!(
                parse_previous_unit_state(unknown).is_err(),
                "unrecognized state must retain the recovery hold: {unknown:?}"
            );
        }
    }

    #[test]
    fn active_lock_reports_busy_and_poisoned_as_different_states() {
        let busy = Mutex::new(());
        let _guard = busy.lock().unwrap();
        assert!(matches!(try_lock(&busy), Err(ActiveLockError::Busy)));

        let poisoned = Mutex::new(());
        std::thread::scope(|scope| {
            let join = scope.spawn(|| {
                let _guard = poisoned.lock().unwrap();
                panic!("simulate a supervisor panic while holding the lock");
            });
            assert!(join.join().is_err());
        });
        assert!(matches!(
            try_lock(&poisoned),
            Err(ActiveLockError::Poisoned)
        ));
    }
}

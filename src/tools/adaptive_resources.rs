//! Deterministic Linux host-aware resource planning for the existing process Tool path.
//!
//! Workload classes come only from the host-selected process contract. This module cannot inspect
//! or promote model-supplied argv, and its reservations carry no spawn authority. Native cgroup
//! setup remains the enforcement boundary; unsupported setup fails closed in the existing Tools
//! path rather than dropping the derived limits.

use super::permission_policy::{
    ProcessResourceLimits, ProcessResourcePolicy, ProcessResourceSupport,
};
use std::sync::{Arc, Mutex, OnceLock};

const MAX_PARALLEL_EXECUTIONS: usize = 4;
const HOST_MEMORY_RESERVE_PERCENT: u64 = 50;
const FALLBACK_CPU_SLOTS: usize = 1;
const MIB: u64 = 1024 * 1024;

/// A coarse category selected from a trusted execution contract, not command contents.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ExecutionWorkload {
    GeneralCommand,
    BoundedGitStatus,
}

impl ExecutionWorkload {
    fn limits(self, cpu_slots: usize) -> ProcessResourceLimits {
        let cpu_slots = cpu_slots.clamp(1, MAX_PARALLEL_EXECUTIONS) as u64;
        match self {
            Self::GeneralCommand => ProcessResourceLimits {
                cpu_ms: Some(60_000u64.saturating_mul(cpu_slots)),
                memory_bytes: Some(1024 * MIB),
                process_count: Some((cpu_slots * 16).min(64)),
                ..ProcessResourceLimits::default()
            },
            Self::BoundedGitStatus => ProcessResourceLimits {
                cpu_ms: Some(20_000u64.saturating_mul(cpu_slots)),
                memory_bytes: Some(256 * MIB),
                process_count: Some((cpu_slots * 4).min(16)),
                ..ProcessResourceLimits::default()
            },
        }
    }

    fn minimum_memory_bytes(self) -> u64 {
        match self {
            Self::GeneralCommand => 64 * MIB,
            Self::BoundedGitStatus => 32 * MIB,
        }
    }
}

/// Read-only host capacity observed for one admission decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct HostResourceCapacity {
    pub(crate) cpu_slots: usize,
    pub(crate) memory_available_bytes: Option<u64>,
}

impl HostResourceCapacity {
    pub(crate) fn from_observed(
        cpu_slots: Option<usize>,
        memory_available_bytes: Option<u64>,
    ) -> Self {
        Self {
            cpu_slots: cpu_slots
                .filter(|slots| *slots > 0)
                .unwrap_or(FALLBACK_CPU_SLOTS),
            // Unknown capacity is distinct from a known zero. Admission fails closed for both.
            memory_available_bytes,
        }
    }

    pub(crate) fn discover() -> Self {
        let cpu_slots = std::thread::available_parallelism().ok().map(usize::from);
        #[cfg(target_os = "linux")]
        let memory_available_bytes = linux_memory_available_bytes();
        #[cfg(target_os = "linux")]
        let cpu_slots = linux_cpu_slots(cpu_slots);
        #[cfg(not(target_os = "linux"))]
        let memory_available_bytes = None;
        Self::from_observed(cpu_slots, memory_available_bytes)
    }
}

#[derive(Default)]
struct ReservationState {
    active: usize,
    memory_bytes: u64,
}

/// Existing process-session ownership shares one bounded resource reservation pool.
#[derive(Default)]
pub(crate) struct AdaptiveResourcePool {
    state: Mutex<ReservationState>,
}

/// Share adaptive reservations across all TaskSessions in the current Runtime process.
/// Reservations remain RAII guards owned by the existing process lifecycle; this pool grants no
/// permission and is not a second task or session registry.
pub(crate) fn runtime_pool() -> &'static Arc<AdaptiveResourcePool> {
    static RUNTIME_POOL: OnceLock<Arc<AdaptiveResourcePool>> = OnceLock::new();
    RUNTIME_POOL.get_or_init(|| Arc::new(AdaptiveResourcePool::default()))
}

/// An owned reservation that remains live for the process-session lifetime.
pub(crate) struct AdaptiveResourceReservation {
    pool: Arc<AdaptiveResourcePool>,
    limits: ProcessResourceLimits,
    memory_bytes: u64,
}

impl AdaptiveResourceReservation {
    pub(crate) fn limits(&self) -> ProcessResourceLimits {
        self.limits
    }
}

impl Drop for AdaptiveResourceReservation {
    fn drop(&mut self) {
        let Ok(mut state) = self.pool.state.lock() else {
            // A poisoned pool remains unavailable to later admissions. Do not recover with
            // counters that may no longer correspond to live process owners.
            return;
        };
        state.active = state.active.saturating_sub(1);
        state.memory_bytes = state.memory_bytes.saturating_sub(self.memory_bytes);
    }
}

impl AdaptiveResourcePool {
    pub(crate) fn reserve(
        self: &Arc<Self>,
        workload: ExecutionWorkload,
        user_policy: ProcessResourcePolicy,
        capacity: HostResourceCapacity,
        support: ProcessResourceSupport,
    ) -> Result<AdaptiveResourceReservation, &'static str> {
        let memory_available_bytes = capacity
            .memory_available_bytes
            .ok_or("adaptive resource admission requires known host memory capacity")?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| "adaptive resource reservation state is unavailable")?;
        let maximum_active = capacity.cpu_slots.clamp(1, MAX_PARALLEL_EXECUTIONS);
        if state.active >= maximum_active {
            return Err("adaptive resource admission is backpressured by active executions");
        }

        let user_ceiling = match user_policy {
            ProcessResourcePolicy::ReferenceDefaults => ProcessResourceLimits::default(),
            ProcessResourcePolicy::HostSelected(limits) => limits,
        };
        user_ceiling.validate()?;
        let workload_limits = workload.limits(capacity.cpu_slots);
        if (workload_limits.cpu_ms.is_some() && !support.cpu)
            || (workload_limits.memory_bytes.is_some() && !support.memory)
            || (workload_limits.process_count.is_some() && !support.processes)
        {
            return Err("selected execution backend cannot enforce the adaptive resource plan");
        }

        let aggregate_budget =
            memory_available_bytes.saturating_mul(HOST_MEMORY_RESERVE_PERCENT) / 100;
        let available_budget = aggregate_budget.saturating_sub(state.memory_bytes);
        let remaining_slots = (maximum_active - state.active) as u64;
        let per_execution_budget = available_budget / remaining_slots;
        let memory_bytes = workload_limits
            .memory_bytes
            .unwrap_or_default()
            .min(per_execution_budget);
        if memory_bytes < workload.minimum_memory_bytes() {
            return Err("adaptive resource admission is backpressured by available memory");
        }

        let workload_limits = ProcessResourceLimits {
            memory_bytes: Some(memory_bytes),
            ..workload_limits
        };
        let limits = workload_limits.intersect(user_ceiling);
        limits.validate()?;

        state.active += 1;
        state.memory_bytes = state
            .memory_bytes
            .saturating_add(limits.memory_bytes.unwrap_or(0));
        Ok(AdaptiveResourceReservation {
            pool: Arc::clone(self),
            limits,
            memory_bytes: limits.memory_bytes.unwrap_or(0),
        })
    }
}

#[cfg(target_os = "linux")]
fn cgroup_path_for_mount(
    membership: &std::path::Path,
    mount_root: &std::path::Path,
    mount_point: &std::path::Path,
) -> Option<std::path::PathBuf> {
    if !membership.is_absolute() || !mount_root.is_absolute() || !mount_point.is_absolute() {
        return None;
    }
    let relative = membership
        .strip_prefix(mount_root)
        .or_else(|_| membership.strip_prefix("/"))
        .ok()?;
    let path = mount_point.join(relative);
    path.starts_with(mount_point).then_some(path)
}

#[cfg(target_os = "linux")]
fn linux_cgroup_path() -> Option<(std::path::PathBuf, std::path::PathBuf)> {
    use std::path::{Component, Path, PathBuf};

    fn decode_mount_path(encoded: &str) -> Option<PathBuf> {
        let bytes = encoded.as_bytes();
        let mut decoded = Vec::with_capacity(bytes.len());
        let mut index = 0;
        while index < bytes.len() {
            if bytes[index] == b'\\' {
                let escape = bytes.get(index + 1..index + 4)?;
                if !escape.iter().all(|digit| (b'0'..=b'7').contains(digit)) {
                    return None;
                }
                let value = u16::from(escape[0] - b'0') * 64
                    + u16::from(escape[1] - b'0') * 8
                    + u16::from(escape[2] - b'0');
                decoded.push(u8::try_from(value).ok()?);
                index += 4;
            } else {
                decoded.push(bytes[index]);
                index += 1;
            }
        }
        let path = PathBuf::from(String::from_utf8(decoded).ok()?);
        path.is_absolute().then_some(path).filter(|path| {
            path.components()
                .all(|part| !matches!(part, Component::ParentDir))
        })
    }

    let membership = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let membership = membership
        .lines()
        .find_map(|line| line.strip_prefix("0::"))?;
    let membership = Path::new(membership);
    if !membership.is_absolute()
        || membership
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return None;
    }

    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    mountinfo.lines().find_map(|line| {
        let (before_mount, after_mount) = line.split_once(" - ")?;
        if after_mount.split_whitespace().next()? != "cgroup2" {
            return None;
        }
        let fields = before_mount.split_whitespace().collect::<Vec<_>>();
        let mount_root = decode_mount_path(fields.get(3)?)?;
        let mount_point = decode_mount_path(fields.get(4)?)?;
        let current = cgroup_path_for_mount(membership, &mount_root, &mount_point)?;
        if !current.is_dir() {
            return None;
        }
        let processes = std::fs::read_to_string(current.join("cgroup.procs")).ok()?;
        let current_pid = std::process::id().to_string();
        processes
            .split_whitespace()
            .any(|pid| pid == current_pid)
            .then_some((mount_point, current))
    })
}

#[cfg(target_os = "linux")]
fn root_controller_missing_is_unbounded(current: &std::path::Path, root: &std::path::Path) -> bool {
    current != root
}

#[cfg(target_os = "linux")]
fn constrain_cpu_slots(
    observed: Option<usize>,
    mut path: std::path::PathBuf,
    root: &std::path::Path,
    root_missing_is_unbounded: bool,
    mut cpu_max_at: impl FnMut(&std::path::Path) -> Option<Option<String>>,
) -> Option<usize> {
    let mut slots = observed
        .filter(|slots| *slots > 0)
        .unwrap_or(FALLBACK_CPU_SLOTS);
    if !path.starts_with(root) {
        return None;
    }
    loop {
        let value = match cpu_max_at(&path)? {
            Some(_) if path == root => {
                // A visible controller at the mount root may have a stricter
                // ancestor outside this mount or cgroup namespace.
                return None;
            }
            Some(value) => value,
            None if path == root && root_missing_is_unbounded => return Some(slots),
            None => return None,
        };
        let mut fields = value.split_whitespace();
        let quota = fields.next()?;
        let period = fields.next()?.parse::<u64>().ok()?;
        if fields.next().is_some() || period == 0 {
            return None;
        }
        if quota != "max" {
            let quota = quota.parse::<u64>().ok()?;
            if quota == 0 {
                return None;
            }
            let quota_slots = usize::try_from(quota.div_ceil(period)).unwrap_or(usize::MAX);
            slots = slots.min(quota_slots);
        }
        if path == root || !path.pop() {
            break;
        }
    }
    Some(slots)
}

#[cfg(target_os = "linux")]
fn linux_cpu_slots(observed: Option<usize>) -> Option<usize> {
    let (root, path) = linux_cgroup_path()?;
    let root_missing_is_unbounded = root_controller_missing_is_unbounded(&path, &root);
    constrain_cpu_slots(observed, path, &root, root_missing_is_unbounded, |path| {
        match std::fs::read_to_string(path.join("cpu.max")) {
            Ok(value) => Some(Some(value)),
            Err(error)
                if path == root
                    && root_missing_is_unbounded
                    && error.kind() == std::io::ErrorKind::NotFound =>
            {
                Some(None)
            }
            Err(_) => None,
        }
    })
}

#[cfg(target_os = "linux")]
fn constrain_available_by_cgroups(
    mut available: u64,
    mut path: std::path::PathBuf,
    root: &std::path::Path,
    mut remaining_at: impl FnMut(&std::path::Path) -> Option<Option<u64>>,
) -> Option<u64> {
    if !path.starts_with(root) {
        return None;
    }
    loop {
        if let Some(remaining) = remaining_at(&path)? {
            available = available.min(remaining);
        }
        if path == root {
            return Some(available);
        }
        if !path.pop() {
            return None;
        }
    }
}

#[cfg(target_os = "linux")]
fn memory_limit_remaining(
    maximum: &str,
    current: Option<u64>,
    is_mount_root: bool,
) -> Option<Option<u64>> {
    if is_mount_root {
        // A visible controller at the mount root may have a stricter ancestor
        // outside this mount or cgroup namespace.
        return None;
    }
    let maximum = maximum.trim();
    if maximum == "max" {
        return Some(None);
    }
    let maximum = maximum.parse::<u64>().ok()?;
    Some(Some(maximum.saturating_sub(current?)))
}

#[cfg(target_os = "linux")]
fn linux_memory_available_bytes() -> Option<u64> {
    use std::path::Path;

    fn read_mem_available() -> Option<u64> {
        let contents = std::fs::read_to_string("/proc/meminfo").ok()?;
        let value = contents.lines().find_map(|line| {
            let value = line
                .strip_prefix("MemAvailable:")?
                .split_whitespace()
                .next()?;
            value.parse::<u64>().ok()
        })?;
        value.checked_mul(1024)
    }

    fn available_under_cgroup(
        path: &Path,
        root: &Path,
        root_missing_is_unbounded: bool,
    ) -> Option<Option<u64>> {
        let maximum = match std::fs::read_to_string(path.join("memory.max")) {
            Ok(maximum) => maximum,
            Err(error)
                if path == root
                    && root_missing_is_unbounded
                    && error.kind() == std::io::ErrorKind::NotFound =>
            {
                return Some(None);
            }
            Err(_) => return None,
        };
        let is_mount_root = path == root;
        if maximum.trim() == "max" {
            return memory_limit_remaining(&maximum, None, is_mount_root);
        }
        let current = std::fs::read_to_string(path.join("memory.current"))
            .ok()?
            .trim()
            .parse::<u64>()
            .ok()?;
        memory_limit_remaining(&maximum, Some(current), is_mount_root)
    }

    let available = read_mem_available()?;
    // Host MemAvailable alone cannot establish the remaining capacity of a nested cgroup.
    // Missing membership, a mismatched mount, or unreadable controller files therefore makes
    // the resource plan unavailable instead of using a potentially optimistic host value.
    let (root, path) = linux_cgroup_path()?;
    let root_missing_is_unbounded = root_controller_missing_is_unbounded(&path, &root);
    constrain_available_by_cgroups(available, path, &root, |path| {
        available_under_cgroup(path, &root, root_missing_is_unbounded)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capacity(cpu_slots: usize, memory_mib: u64) -> HostResourceCapacity {
        HostResourceCapacity {
            cpu_slots,
            memory_available_bytes: Some(memory_mib * MIB),
        }
    }

    fn support() -> ProcessResourceSupport {
        ProcessResourceSupport {
            cpu: true,
            memory: true,
            processes: true,
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cgroup_membership_maps_under_a_delegated_mount_root() {
        use std::path::Path;

        assert_eq!(
            cgroup_path_for_mount(
                Path::new("/worker"),
                Path::new("/host/delegated"),
                Path::new("/sys/fs/cgroup"),
            ),
            Some(Path::new("/sys/fs/cgroup/worker").to_path_buf())
        );
        assert_eq!(
            cgroup_path_for_mount(
                Path::new("/host/delegated/worker"),
                Path::new("/host/delegated"),
                Path::new("/sys/fs/cgroup"),
            ),
            Some(Path::new("/sys/fs/cgroup/worker").to_path_buf())
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn missing_mount_root_controller_requires_a_visible_child_cgroup() {
        use std::path::Path;

        let root = Path::new("/fixture/cgroup");
        let child = root.join("task");
        assert!(root_controller_missing_is_unbounded(&child, root));
        assert!(!root_controller_missing_is_unbounded(root, root));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn slash_mount_root_with_cpu_controller_file_fails_closed_on_hidden_ancestors() {
        use std::{collections::BTreeMap, path::Path};

        let mount_point = Path::new("/fixture/mount");
        let root = mount_point.to_path_buf();
        let child = cgroup_path_for_mount(Path::new("/worker"), Path::new("/"), mount_point)
            .expect("namespace-relative cgroup path");
        let limits = BTreeMap::from([
            (root.clone(), Some("50000 100000".to_owned())),
            (child.clone(), Some("max 100000".to_owned())),
        ]);
        assert_eq!(
            constrain_cpu_slots(Some(8), child, &root, true, |path| {
                limits.get(path).cloned()
            }),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn missing_cpu_controller_file_is_accepted_only_at_the_hierarchy_root() {
        use std::{collections::BTreeMap, path::PathBuf};

        let root = PathBuf::from("/fixture/cgroup");
        let child = root.join("task");
        let limits = BTreeMap::from([
            (root.clone(), None),
            (child.clone(), Some("max 100000".to_owned())),
        ]);
        assert_eq!(
            constrain_cpu_slots(Some(8), child.clone(), &root, true, |path| {
                limits.get(path).cloned()
            }),
            Some(8)
        );
        assert_eq!(
            constrain_cpu_slots(Some(8), child, &root, true, |_| Some(None)),
            None
        );
        assert_eq!(
            constrain_cpu_slots(Some(8), root.clone(), &root, false, |_| Some(None)),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unbounded_namespace_root_controller_values_fail_closed() {
        use std::path::PathBuf;

        let root = PathBuf::from("/fixture/mount");
        let child = root.join("task");
        assert_eq!(memory_limit_remaining("max", None, true), None);
        assert_eq!(memory_limit_remaining("96", Some(10), true), None);
        assert_eq!(memory_limit_remaining("max", None, false), Some(None));
        assert_eq!(
            constrain_cpu_slots(Some(8), child, &root, true, |_| {
                Some(Some("max 100000".to_owned()))
            }),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn delegated_mount_root_with_controller_file_fails_closed() {
        use std::path::PathBuf;

        let root = PathBuf::from("/fixture/delegated");
        let child = root.join("task");
        let root_remaining = 128 * MIB;
        assert_eq!(
            memory_limit_remaining(&root_remaining.to_string(), Some(0), true),
            None
        );
        let constrained = constrain_available_by_cgroups(8 * 1024 * MIB, child, &root, |path| {
            if path == root {
                None
            } else {
                Some(None)
            }
        });
        assert_eq!(constrained, None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn normal_mount_root_is_unbounded_but_parent_limits_still_apply() {
        use std::{collections::BTreeMap, path::PathBuf};

        let root = PathBuf::from("/fixture/cgroup");
        let parent = root.join("slice");
        let child = parent.join("task");
        let parent_remaining = 128 * MIB;
        let observations = BTreeMap::from([
            (root.clone(), None),
            (parent.clone(), Some(parent_remaining)),
            (child.clone(), None),
        ]);
        let constrained = constrain_available_by_cgroups(8 * 1024 * MIB, child, &root, |path| {
            observations.get(path).copied()
        });
        assert_eq!(constrained, Some(parent_remaining));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn slash_mount_root_with_controller_files_fails_closed_on_hidden_ancestors() {
        use std::path::Path;

        let mount_point = Path::new("/fixture/mount");
        let root = mount_point.to_path_buf();
        let child = cgroup_path_for_mount(Path::new("/worker"), Path::new("/"), mount_point)
            .expect("namespace-relative cgroup path");
        let root_remaining = 96 * MIB;
        assert_eq!(
            memory_limit_remaining(&root_remaining.to_string(), Some(0), true),
            None
        );
        assert_eq!(
            constrain_available_by_cgroups(8 * 1024 * MIB, child, &root, |path| {
                if path == root {
                    None
                } else {
                    Some(None)
                }
            }),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cgroup_memory_discovery_fails_closed_when_an_ancestor_is_unreadable() {
        use std::{collections::BTreeMap, path::PathBuf};

        let root = PathBuf::from("/fixture/delegated");
        let child = root.join("task");
        let observations = BTreeMap::from([(child.clone(), None)]);
        assert_eq!(
            constrain_available_by_cgroups(8 * 1024 * MIB, child, &root, |path| {
                observations.get(path).copied()
            }),
            None
        );
    }

    #[test]
    fn workload_contract_and_host_capacity_change_the_derived_budget() {
        let pool = Arc::new(AdaptiveResourcePool::default());
        let small = pool
            .reserve(
                ExecutionWorkload::GeneralCommand,
                ProcessResourcePolicy::ReferenceDefaults,
                capacity(1, 1024),
                support(),
            )
            .unwrap();
        assert_eq!(small.limits().memory_bytes, Some(512 * MIB));
        assert_eq!(small.limits().cpu_ms, Some(60_000));
        assert_eq!(small.limits().process_count, Some(16));
        drop(small);

        let large_host = capacity(8, 8192);
        let general = pool
            .reserve(
                ExecutionWorkload::GeneralCommand,
                ProcessResourcePolicy::ReferenceDefaults,
                large_host,
                support(),
            )
            .unwrap();
        assert_eq!(general.limits().memory_bytes, Some(1024 * MIB));
        assert_eq!(general.limits().cpu_ms, Some(240_000));
        drop(general);

        let git = pool
            .reserve(
                ExecutionWorkload::BoundedGitStatus,
                ProcessResourcePolicy::ReferenceDefaults,
                large_host,
                support(),
            )
            .unwrap();
        assert_eq!(git.limits().memory_bytes, Some(256 * MIB));
        assert_eq!(git.limits().cpu_ms, Some(80_000));
        assert_eq!(git.limits().process_count, Some(16));
    }

    #[test]
    fn user_limits_only_tighten_the_workload_and_host_plan() {
        let pool = Arc::new(AdaptiveResourcePool::default());
        let ceiling = ProcessResourcePolicy::HostSelected(ProcessResourceLimits {
            cpu_ms: Some(10_000),
            memory_bytes: Some(16 * MIB),
            process_count: Some(3),
            ..ProcessResourceLimits::default()
        });
        let plan = pool
            .reserve(
                ExecutionWorkload::GeneralCommand,
                ceiling,
                capacity(4, 8192),
                support(),
            )
            .unwrap();
        assert_eq!(plan.limits().cpu_ms, Some(10_000));
        assert_eq!(plan.limits().memory_bytes, Some(16 * MIB));
        assert_eq!(plan.limits().process_count, Some(3));
    }

    #[test]
    fn concurrent_reservations_partition_host_memory_and_backpressure_then_release() {
        let pool = Arc::new(AdaptiveResourcePool::default());
        let host = capacity(2, 2048);
        let first = pool
            .reserve(
                ExecutionWorkload::GeneralCommand,
                ProcessResourcePolicy::ReferenceDefaults,
                host,
                support(),
            )
            .unwrap();
        let second = pool
            .reserve(
                ExecutionWorkload::GeneralCommand,
                ProcessResourcePolicy::ReferenceDefaults,
                host,
                support(),
            )
            .unwrap();
        assert_eq!(first.limits().memory_bytes, Some(512 * MIB));
        assert_eq!(second.limits().memory_bytes, Some(512 * MIB));
        assert!(pool
            .reserve(
                ExecutionWorkload::GeneralCommand,
                ProcessResourcePolicy::ReferenceDefaults,
                host,
                support(),
            )
            .is_err());
        drop(first);
        let after_release = pool
            .reserve(
                ExecutionWorkload::GeneralCommand,
                ProcessResourcePolicy::ReferenceDefaults,
                host,
                support(),
            )
            .unwrap();
        assert_eq!(after_release.limits().memory_bytes, Some(512 * MIB));
        drop((second, after_release));
    }

    #[test]
    fn changed_host_capacity_backpressures_new_work_without_expanding_old_reservations() {
        let pool = Arc::new(AdaptiveResourcePool::default());
        let existing = pool
            .reserve(
                ExecutionWorkload::GeneralCommand,
                ProcessResourcePolicy::ReferenceDefaults,
                capacity(4, 8192),
                support(),
            )
            .unwrap();
        let previous = existing.limits();
        assert!(pool
            .reserve(
                ExecutionWorkload::GeneralCommand,
                ProcessResourcePolicy::ReferenceDefaults,
                capacity(2, 1024),
                support(),
            )
            .is_err());
        assert_eq!(existing.limits(), previous);
        drop(existing);
        let after_pressure = pool
            .reserve(
                ExecutionWorkload::GeneralCommand,
                ProcessResourcePolicy::ReferenceDefaults,
                capacity(2, 1024),
                support(),
            )
            .unwrap();
        assert_eq!(after_pressure.limits().memory_bytes, Some(256 * MIB));
    }

    #[test]
    fn unknown_host_memory_fails_admission_closed() {
        assert_eq!(
            HostResourceCapacity::from_observed(None, None),
            HostResourceCapacity {
                cpu_slots: 1,
                memory_available_bytes: None,
            }
        );
        let pool = Arc::new(AdaptiveResourcePool::default());
        assert!(matches!(
            pool.reserve(
                ExecutionWorkload::GeneralCommand,
                ProcessResourcePolicy::ReferenceDefaults,
                HostResourceCapacity::from_observed(Some(1), None),
                support(),
            ),
            Err("adaptive resource admission requires known host memory capacity")
        ));
        assert!(pool
            .reserve(
                ExecutionWorkload::GeneralCommand,
                ProcessResourcePolicy::ReferenceDefaults,
                HostResourceCapacity::from_observed(Some(1), Some(0)),
                support(),
            )
            .is_err());
    }

    #[test]
    fn unsupported_mandatory_control_refuses_the_plan() {
        let pool = Arc::new(AdaptiveResourcePool::default());
        assert!(pool
            .reserve(
                ExecutionWorkload::GeneralCommand,
                ProcessResourcePolicy::ReferenceDefaults,
                capacity(4, 8192),
                ProcessResourceSupport {
                    cpu: false,
                    memory: true,
                    processes: true,
                },
            )
            .is_err());
    }

    #[test]
    fn runtime_pool_is_shared_across_task_session_owners() {
        let first = runtime_pool();
        let second = runtime_pool();
        assert!(Arc::ptr_eq(first, second));
    }
}

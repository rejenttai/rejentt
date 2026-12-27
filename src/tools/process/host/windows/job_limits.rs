//! Required host process resource limits for the existing non-breakaway Windows Job Object.
//! The caller establishes and verifies these limits before spawning the suspended child.
//! This does not establish filesystem or network isolation or change outer-sandbox authority.

use super::super::{command_resource_limits, HostProcessRequest};
use crate::tools::permission_policy::ProcessResourcePolicy;
use std::io;
use std::os::windows::io::AsRawHandle;
use std::time::Duration;
use windows_sys::Win32::System::JobObjects::{
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_BREAKAWAY_OK, JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK,
};

/// Job memory counts aggregate committed memory. Active processes includes the command itself.
/// A Job user-mode CPU time limit does not enforce the shared total CPU budget, so reject CPU
/// selections until the required semantics can be established.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::tools::process::host) struct JobLimits {
    committed_bytes: Option<usize>,
    active_processes: Option<u32>,
}

pub(in crate::tools::process::host) fn host_command_limits(
    request: &HostProcessRequest,
    resources: ProcessResourcePolicy,
    output_ceiling: usize,
) -> Result<(Option<Duration>, usize, JobLimits), &'static str> {
    let (resources, job_limits) = match resources {
        ProcessResourcePolicy::ReferenceDefaults => (resources, JobLimits::default()),
        ProcessResourcePolicy::HostSelected(mut limits) => {
            if limits.cpu_ms.is_some() {
                return Err("this Windows host execution backend cannot enforce the selected total CPU budget");
            }
            let committed_bytes = limits
                .memory_bytes
                .take()
                .map(|bytes| {
                    usize::try_from(bytes)
                        .ok()
                        .filter(|bytes| *bytes != 0)
                        .ok_or("invalid explicit Windows job memory limit")
                })
                .transpose()?;
            let active_processes = limits
                .process_count
                .take()
                .map(|count| {
                    u32::try_from(count)
                        .ok()
                        .filter(|count| *count != 0)
                        .ok_or("invalid explicit Windows job process-count limit")
                })
                .transpose()?;
            (
                ProcessResourcePolicy::HostSelected(limits),
                JobLimits {
                    committed_bytes,
                    active_processes,
                },
            )
        }
    };
    let (wall, output) = command_resource_limits(request, resources, output_ceiling)?;
    Ok((wall, output, job_limits))
}

fn query(job: &rejentt_pty::JobObject) -> io::Result<JOBOBJECT_EXTENDED_LIMIT_INFORMATION> {
    // SAFETY: this is a C-compatible Windows output structure. Both the zero-initialized
    // buffer and the borrowed, owned Job Object handle remain valid for the call.
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        QueryInformationJobObject(
            job.as_raw_handle().cast(),
            JobObjectExtendedLimitInformation,
            std::ptr::addr_of_mut!(limits).cast(),
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(limits)
}

impl JobLimits {
    pub(super) fn configure(self, job: &rejentt_pty::JobObject) -> io::Result<()> {
        if self == Self::default() {
            return Ok(());
        }
        let mut limits = query(job)?;
        // Keep all existing Job Object policy and the stricter of any preexisting limits.
        if let Some(bytes) = self.committed_bytes {
            if limits.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_JOB_MEMORY != 0 {
                limits.JobMemoryLimit = limits.JobMemoryLimit.min(bytes);
            } else {
                limits.JobMemoryLimit = bytes;
                limits.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
            }
        }
        if let Some(count) = self.active_processes {
            if limits.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_ACTIVE_PROCESS != 0 {
                limits.BasicLimitInformation.ActiveProcessLimit =
                    limits.BasicLimitInformation.ActiveProcessLimit.min(count);
            } else {
                limits.BasicLimitInformation.ActiveProcessLimit = count;
                limits.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            }
        }
        // SAFETY: the owned Job Object is live, the initialized input structure is valid,
        // and the host creates no child until this operation and its readback succeed.
        let ok = unsafe {
            SetInformationJobObject(
                job.as_raw_handle().cast(),
                JobObjectExtendedLimitInformation,
                std::ptr::addr_of!(limits).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let applied = query(job)?;
        let flags = applied.BasicLimitInformation.LimitFlags;
        if flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE == 0
            || flags & (JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK) != 0
            || self.committed_bytes.is_some_and(|bytes| {
                flags & JOB_OBJECT_LIMIT_JOB_MEMORY == 0
                    || applied.JobMemoryLimit == 0
                    || applied.JobMemoryLimit > bytes
            })
            || self.active_processes.is_some_and(|count| {
                flags & JOB_OBJECT_LIMIT_ACTIVE_PROCESS == 0
                    || applied.BasicLimitInformation.ActiveProcessLimit == 0
                    || applied.BasicLimitInformation.ActiveProcessLimit > count
            })
        {
            return Err(io::Error::other(
                "required Windows Job Object limits not verified",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::permission_policy::ProcessResourceLimits;

    #[test]
    fn job_limits_are_composed_with_shared_host_wall_and_output_bounds() {
        let request = HostProcessRequest::new(
            "cmd.exe".into(),
            vec!["/c".into(), "echo ok".into()],
            std::env::temp_dir().display().to_string(),
        )
        .unwrap()
        .with_timeout_ms(Some(100));
        let resources = ProcessResourcePolicy::HostSelected(ProcessResourceLimits {
            timeout_ms: Some(500),
            output_bytes: Some(20),
            memory_bytes: Some(512 * 1024 * 1024),
            process_count: Some(2),
            ..Default::default()
        });
        let (wall, output, job) = host_command_limits(&request, resources, 10).unwrap();
        assert_eq!(wall, Some(Duration::from_millis(100)));
        assert_eq!(output, 10);
        assert_eq!(job.committed_bytes, Some(512 * 1024 * 1024));
        assert_eq!(job.active_processes, Some(2));

        for limits in [
            ProcessResourceLimits {
                cpu_ms: Some(100),
                ..Default::default()
            },
            ProcessResourceLimits {
                memory_bytes: Some(0),
                ..Default::default()
            },
            ProcessResourceLimits {
                process_count: Some(0),
                ..Default::default()
            },
            ProcessResourceLimits {
                process_count: Some(u64::from(u32::MAX) + 1),
                ..Default::default()
            },
        ] {
            assert!(
                host_command_limits(&request, ProcessResourcePolicy::HostSelected(limits), 10)
                    .is_err()
            );
        }
    }

    #[test]
    fn job_limit_readback_preserves_non_breakaway_and_existing_tighter_values() {
        let job = rejentt_pty::JobObject::create_without_breakaway().unwrap();
        let initial = JobLimits {
            committed_bytes: Some(512 * 1024 * 1024),
            active_processes: Some(2),
        };
        initial.configure(&job).unwrap();
        JobLimits {
            committed_bytes: Some(1024 * 1024 * 1024),
            active_processes: Some(3),
        }
        .configure(&job)
        .unwrap();
        let limits = query(&job).unwrap();
        assert_eq!(limits.JobMemoryLimit, initial.committed_bytes.unwrap());
        assert_eq!(
            limits.BasicLimitInformation.ActiveProcessLimit,
            initial.active_processes.unwrap()
        );
        assert_ne!(
            limits.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            0
        );
        assert_eq!(
            limits.BasicLimitInformation.LimitFlags
                & (JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK),
            0
        );
    }
}

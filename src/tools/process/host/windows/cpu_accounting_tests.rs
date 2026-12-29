//! Test-only capability probe for aggregate total CPU on an existing Windows Job.
//! This does not activate a resource axis, start a new watchdog, or assert native
//! enforcement. The actual backend integration must preserve ownership/cleanup.
use std::io;
use std::os::windows::io::AsRawHandle;
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::System::JobObjects::{
    JobObjectBasicAccountingInformation, QueryInformationJobObject,
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetProcessTimes, CREATE_NO_WINDOW, CREATE_SUSPENDED,
};

const TICKS_PER_MS: u64 = 10_000;
const CHILD_CPU_MS: u64 = 75;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct CpuTicks {
    user: u64,
    kernel: u64,
}

impl CpuTicks {
    fn from_signed(user: i64, kernel: i64) -> io::Result<Self> {
        Ok(Self {
            user: u64::try_from(user)
                .map_err(|_| io::Error::other("negative Job user CPU accounting"))?,
            kernel: u64::try_from(kernel)
                .map_err(|_| io::Error::other("negative Job kernel CPU accounting"))?,
        })
    }
    fn total(self) -> io::Result<u64> {
        self.user
            .checked_add(self.kernel)
            .ok_or_else(|| io::Error::other("aggregate Job CPU accounting overflow"))
    }
    fn covers(self, previous: Self) -> bool {
        self.user >= previous.user && self.kernel >= previous.kernel
    }
}

fn budget_ticks(ms: u64) -> io::Result<u64> {
    ms.checked_mul(TICKS_PER_MS)
        .filter(|ticks| *ticks != 0)
        .ok_or_else(|| io::Error::other("invalid aggregate Job CPU budget"))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SampleStatus {
    Below,
    Reached,
    Unavailable,
}

fn observe(previous: &mut CpuTicks, selected: u64, next: io::Result<CpuTicks>) -> SampleStatus {
    let Ok(next) = next else {
        return SampleStatus::Unavailable;
    };
    if !next.covers(*previous) {
        return SampleStatus::Unavailable;
    }
    let Ok(total) = next.total() else {
        return SampleStatus::Unavailable;
    };
    *previous = next;
    if total >= selected {
        SampleStatus::Reached
    } else {
        SampleStatus::Below
    }
}

// Microsoft documents TotalUserTime and TotalKernelTime as aggregate
// accounting for active and terminated/reaped Job members, in 100 ns ticks.
// JOB_OBJECT_LIMIT_JOB_TIME alone is only user-mode time.
// https://learn.microsoft.com/windows/win32/api/winnt/ns-winnt-jobobject_basic_accounting_information
fn query_job(job: &rejentt_pty::JobObject) -> io::Result<(CpuTicks, u32, u32)> {
    // SAFETY: owned borrowed Job and initialized valid output structure.
    let mut info: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        QueryInformationJobObject(
            job.as_raw_handle().cast(),
            JobObjectBasicAccountingInformation,
            (&raw mut info).cast(),
            std::mem::size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((
        CpuTicks::from_signed(info.TotalUserTime, info.TotalKernelTime)?,
        info.TotalProcesses,
        info.ActiveProcesses,
    ))
}

#[test]
fn cpu_budget_probe_combines_both_counters_and_fails_closed_on_regression() {
    assert_eq!(budget_ticks(1).unwrap(), 10_000);
    assert!(budget_ticks(0).is_err());
    assert!(budget_ticks(u64::MAX).is_err());
    assert!(CpuTicks::from_signed(-1, 1).is_err());
    assert!(CpuTicks::from_signed(1, -1).is_err());
    assert!(CpuTicks {
        user: u64::MAX,
        kernel: 1
    }
    .total()
    .is_err());
    let mut previous = CpuTicks::default();
    let budget = budget_ticks(10).unwrap();
    assert_eq!(
        observe(&mut previous, budget, CpuTicks::from_signed(30_000, 40_000)),
        SampleStatus::Below
    );
    assert_eq!(
        observe(&mut previous, budget, CpuTicks::from_signed(50_000, 50_000)),
        SampleStatus::Reached
    );
    // Growth in kernel time cannot hide a reset of the user counter.
    assert_eq!(
        observe(
            &mut previous,
            budget,
            CpuTicks::from_signed(49_999, 100_000)
        ),
        SampleStatus::Unavailable
    );
    // Growth in user time cannot hide kernel reset either.
    assert_eq!(
        observe(
            &mut previous,
            budget,
            CpuTicks::from_signed(100_000, 49_999)
        ),
        SampleStatus::Unavailable
    );
    assert_eq!(
        observe(
            &mut previous,
            budget,
            Err(io::Error::other("missing native accounting"))
        ),
        SampleStatus::Unavailable
    );
    assert_eq!(
        previous,
        CpuTicks {
            user: 50_000,
            kernel: 50_000
        }
    );
}

fn filetime_ticks(value: FILETIME) -> u64 {
    (u64::from(value.dwHighDateTime) << 32) | u64::from(value.dwLowDateTime)
}

fn current_process_ticks() -> io::Result<u64> {
    let mut creation = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut exit = creation;
    let mut kernel = creation;
    let mut user = creation;
    // SAFETY: the current process pseudo-handle and four writable FILETIME outputs.
    let ok = unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    CpuTicks {
        user: filetime_ticks(user),
        kernel: filetime_ticks(kernel),
    }
    .total()
}

fn probe_name(payload: &str) -> String {
    let (_, path) = module_path!().split_once("::").expect("test module path");
    format!("{path}::{payload}")
}

fn payload_command(payload: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().expect("test executable"));
    command
        .args([
            "--ignored",
            "--exact",
            &probe_name(payload),
            "--nocapture",
            "--test-threads=1",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

#[test]
#[ignore = "bounded actual child payload for native Job accounting probe"]
fn windows_cpu_accounting_child_payload() {
    let initial = current_process_ticks().expect("initial child CPU accounting");
    let target = initial
        .checked_add(budget_ticks(CHILD_CPU_MS).unwrap())
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut sample = initial;
    let mut accumulator = 1_u64;
    while sample < target && Instant::now() < deadline {
        for n in 0..10_000_u64 {
            accumulator = std::hint::black_box(accumulator.wrapping_mul(31).wrapping_add(n));
        }
        sample = current_process_ticks().expect("live child CPU accounting");
    }
    std::hint::black_box(accumulator);
    assert!(
        sample >= target,
        "bounded child did not consume actual CPU budget"
    );
    println!("JOB_CPU_CHILD_COMPLETED actual_ticks={}", sample - initial);
}

#[test]
#[ignore = "bounded actual parent payload for native Job accounting probe"]
fn windows_cpu_accounting_parent_payload() {
    for _ in 0..2 {
        let output = payload_command("windows_cpu_accounting_child_payload")
            .output()
            .expect("start actual descendant");
        assert!(
            output.status.success(),
            "CPU child failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("JOB_CPU_CHILD_COMPLETED"));
        print!("{}", String::from_utf8_lossy(&output.stdout));
    }
    println!("JOB_CPU_PARENT_COMPLETED");
}

#[test]
fn real_windows_job_cpu_accounting_includes_reaped_descendants() {
    let job = rejentt_pty::JobObject::create_without_breakaway().expect("owned Job");
    let (baseline, initial_total, initial_active) =
        query_job(&job).expect("read initial Job CPU accounting");
    assert_eq!(baseline, CpuTicks::default());
    assert_eq!(initial_total, 0);
    assert_eq!(initial_active, 0);
    let mut command = payload_command("windows_cpu_accounting_parent_payload");
    command.creation_flags(CREATE_NO_WINDOW | CREATE_SUSPENDED);
    let mut child = command.spawn().expect("create suspended probe parent");
    let root = match job.assign_and_resume_process_strict(child.id()) {
        Ok(root) => root,
        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();
            panic!("required Job assignment before resume failed: {error}");
        }
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    while child.try_wait().unwrap().is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    if child.try_wait().unwrap().is_none() {
        let _ = job.terminate_and_wait(&root, Duration::from_secs(2));
        let _ = child.kill();
        let _ = child.wait();
        panic!("bounded native Job CPU probe failed to complete");
    }
    let output = child.wait_with_output().expect("reap actual Job parent");
    assert!(
        output.status.success(),
        "CPU parent failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        stdout.matches("JOB_CPU_CHILD_COMPLETED").count(),
        2,
        "{stdout}"
    );
    assert!(stdout.contains("JOB_CPU_PARENT_COMPLETED"), "{stdout}");
    let cleanup_deadline = Instant::now() + Duration::from_secs(2);
    let (sample, count, active) = loop {
        let observation =
            query_job(&job).expect("final aggregate Job accounting after descendants reaped");
        if observation.2 == 0 || Instant::now() >= cleanup_deadline {
            break observation;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    if active != 0 {
        let _ = job.terminate_and_wait(&root, Duration::from_secs(2));
        panic!("native Job did not confirm all descendants gone");
    }
    assert!(
        count >= 3,
        "expected parent and two actual descendants, got {count}"
    );
    assert!(sample.covers(baseline));
    assert!(
        sample.user > 0 && sample.kernel > 0,
        "actual Job probe needs both CPU modes: {sample:?}"
    );
    let total = sample.total().unwrap();
    assert!(
        total >= budget_ticks(CHILD_CPU_MS * 2).unwrap(),
        "aggregate accounting lost reaped child CPU: {sample:?}"
    );
    println!("native Job total CPU accounting: user_ticks={}, kernel_ticks={}, total_ticks={total}, total_members={count}, active={active}", sample.user, sample.kernel);
}

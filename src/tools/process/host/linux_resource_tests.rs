//! Strict opt-in qualification of host-selected limits on ordinary native commands.
//! These fixtures require a provisioned non-root Linux host and never skip a requested run.

use super::HostProcessRequest;
use crate::contracts::process_execution::{ProcessOutcome, ProcessResource, ProcessResult};
use crate::task_lifecycle::{TaskSession, TaskState, TurnState};
use crate::test_support::TempDir;
use crate::tools::permission_policy::{
    NetworkPolicy, ProcessResourceLimits, ProcessResourcePolicy, TaskExecutionPolicy,
};
use rejentt_sandbox::{SandboxBackend, SandboxControl, SandboxEvidenceStatus};
use std::ops::ControlFlow;
use std::time::{Duration, Instant};
use uuid::Uuid;
#[path = "linux_network_tests.rs"]
mod network_tests;

const MIB: u64 = 1024 * 1024;
const WALL_MS: u64 = 8_000;

fn require_native_host() {
    assert_eq!(
        std::env::var("REJENTT_REAL_SANDBOX").as_deref(),
        Ok("1"),
        "set REJENTT_REAL_SANDBOX=1 on a provisioned Linux host"
    );
    assert!(
        std::path::Path::new("/usr/bin/python3").is_file(),
        "Python fixture prerequisite missing"
    );
}

struct Fixture {
    workspace: TempDir,
    session: TaskSession,
    task: Uuid,
    turn: Uuid,
}

impl Fixture {
    fn new(limits: ProcessResourceLimits) -> Self {
        // Simulate independent trusted host constraint sources. The stricter
        // selection must survive the actual snapshot and native spawn.
        let outer = ProcessResourceLimits {
            timeout_ms: Some(WALL_MS),
            output_bytes: Some(8 * 1024),
            cpu_ms: limits.cpu_ms.map(|ms| ms * 2),
            memory_bytes: limits.memory_bytes.map(|bytes| bytes * 2),
            process_count: limits.process_count.map(|count| count * 2),
        };
        // These fixtures qualify resource controls, not the unrelated restricted-network
        // namespace. Keep the payload on the host network so the resource suite can run on a
        // host that has delegated cgroups but does not permit Bubblewrap loopback setup.
        let policy = TaskExecutionPolicy {
            network: NetworkPolicy::Enabled,
            ..TaskExecutionPolicy::default()
        };
        let policy = policy
            .with_resource_ceiling(outer)
            .unwrap()
            .with_resource_ceiling(limits)
            .unwrap();
        assert_eq!(
            policy.resources,
            ProcessResourcePolicy::HostSelected(ProcessResourceLimits {
                timeout_ms: Some(limits.timeout_ms.unwrap_or(WALL_MS).min(WALL_MS)),
                output_bytes: Some(limits.output_bytes.unwrap_or(8 * 1024).min(8 * 1024)),
                ..limits
            }),
        );
        Self::with_policy(policy)
    }

    fn with_policy(policy: TaskExecutionPolicy) -> Self {
        let workspace = TempDir::with_prefix("rejentt-native-generic-resource-");
        let mut session = TaskSession::new_in_workspace(workspace.path()).unwrap();
        let task = session.create_task("qualify native generic resources").id();
        let owner = session.get_task_mut(task).unwrap();
        owner.transition(TaskState::Running).unwrap();
        let turn = owner.create_turn().unwrap();
        owner.transition_turn(turn, TurnState::Running).unwrap();
        session.set_task_execution_policy(task, policy).unwrap();
        Self {
            workspace,
            session,
            task,
            turn,
        }
    }

    fn start(&self, executable: &str, args: &[&str], yield_ms: u64) -> ProcessResult {
        let request = HostProcessRequest::new_direct_argv(
            executable.to_owned(),
            args.iter().map(|arg| (*arg).to_owned()).collect(),
            Some(self.workspace.path().display().to_string()),
        )
        .unwrap()
        .with_timeout_ms(Some(WALL_MS * 2))
        .with_yield_time_ms(yield_ms);
        self.session
            .authorize_exec_command_once(
                self.task,
                self.turn,
                request.clone(),
                Duration::from_secs(60),
            )
            .expect("exact fixture grant");
        self.session
            .run_exec_command(self.task, self.turn, &request)
            .unwrap()
    }

    fn poll(&self, id: i32, input: &str, yield_ms: u64) -> ProcessResult {
        self.session
            .write_stdin(self.task, self.turn, id, input, yield_ms, None)
            .unwrap()
    }

    fn finish(&self, mut result: ProcessResult) -> ProcessResult {
        let deadline = Instant::now() + Duration::from_millis(WALL_MS + 4_000);
        let mut stdout = result.stdout.clone();
        while result.outcome == ProcessOutcome::Running && Instant::now() < deadline {
            result = self.poll(result.session_id.expect("active native session"), "", 500);
            stdout.push_str(&result.stdout);
        }
        assert_ne!(
            result.outcome,
            ProcessOutcome::Running,
            "fixture did not settle: {result:?}"
        );
        result.stdout = stdout;
        result
    }

    fn python(&self, source: &str) -> ProcessResult {
        self.finish(self.start("/usr/bin/python3", &["-I", "-c", source], WALL_MS))
    }
}

fn assert_native_cleanup(result: &ProcessResult, controls: &[SandboxControl]) {
    assert!(
        result.cleanup_confirmed && !result.recovery_hold,
        "native cleanup not confirmed: {result:?}"
    );
    assert!(
        result.session_id.is_none(),
        "terminal result retained session: {result:?}"
    );
    let evidence = result
        .sandbox_evidence
        .as_ref()
        .expect("missing native evidence");
    assert_eq!(evidence.backend(), Some(SandboxBackend::Bubblewrap));
    for control in controls
        .iter()
        .chain(std::iter::once(&SandboxControl::CgroupCleanup))
    {
        assert!(
            evidence
                .controls()
                .iter()
                .any(|record| record.control == *control
                    && record.status == SandboxEvidenceStatus::Applied),
            "missing applied {control:?}: {result:?}"
        );
    }
}

fn assert_no_automatic_hard_resource_controls(result: &ProcessResult) {
    assert!(
        result.cleanup_confirmed && !result.recovery_hold,
        "ordinary execution cleanup not confirmed: {result:?}"
    );
    assert!(
        result.session_id.is_none(),
        "session did not settle: {result:?}"
    );
    let evidence = result
        .sandbox_evidence
        .as_ref()
        .expect("ordinary execution must retain sandbox evidence");
    for control in [
        SandboxControl::CpuLimit,
        SandboxControl::MemoryLimit,
        SandboxControl::ProcessLimit,
        SandboxControl::CgroupCleanup,
    ] {
        assert!(
            !evidence
                .controls()
                .iter()
                .any(|record| record.control == control),
            "ordinary execution unexpectedly selected {control:?}: {result:?}"
        );
    }
}

#[test]
#[ignore = "strict native ordinary-resource behavior on a provisioned Linux host"]
fn real_linux_generic_exec_uses_host_resources_without_automatic_quotas() {
    require_native_host();
    let allocation_fixture = Fixture::new(ProcessResourceLimits::default());
    // Touch every page in more than the former 1-GiB default ceiling. This is
    // deliberately a real payload allocation, not an admission-plan check.
    let allocation = allocation_fixture.python(
        "import resource\nsize = 1056 * 1024 * 1024\ndata = bytearray(size)\nfor offset in range(0, size, 4096): data[offset] = 1\nprint('allocation-completed=' + str(len(data)), flush=True)\nprint('peak-rss-kib=' + str(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss), flush=True)",
    );
    assert_eq!(
        allocation.outcome,
        ProcessOutcome::Exited(0),
        "{allocation:?}"
    );
    assert!(
        allocation
            .stdout
            .contains("allocation-completed=1107296256"),
        "actual payload did not complete its above-ceiling allocation: {allocation:?}"
    );
    let peak_rss_kib = allocation
        .stdout
        .lines()
        .find_map(|line| line.strip_prefix("peak-rss-kib="))
        .expect("payload peak RSS measurement")
        .parse::<u64>()
        .expect("numeric payload peak RSS");
    assert!(
        peak_rss_kib > 1024 * 1024,
        "payload peak RSS did not exceed the former 1-GiB ceiling: {peak_rss_kib} KiB"
    );
    eprintln!(
        "ordinary large-workload measurement: peak_rss_kib={peak_rss_kib}, elapsed_ms={}",
        allocation.elapsed_ms
    );
    assert_no_automatic_hard_resource_controls(&allocation);

    // Measure end-to-end invocation overhead against a direct host spawn. The
    // result is evidence only; machine speed is not an arbitrary pass threshold.
    let mut direct_samples = Vec::new();
    for _ in 0..3 {
        let started = Instant::now();
        let status = std::process::Command::new("/bin/true")
            .status()
            .expect("run direct latency baseline");
        assert!(status.success());
        direct_samples.push(started.elapsed());
    }
    let mut sandboxed_samples = Vec::new();
    for _ in 0..3 {
        let fixture = Fixture::new(ProcessResourceLimits::default());
        let started = Instant::now();
        let result = fixture.start("/bin/true", &[], 250);
        assert_eq!(result.outcome, ProcessOutcome::Exited(0), "{result:?}");
        assert_no_automatic_hard_resource_controls(&result);
        sandboxed_samples.push(started.elapsed());
    }
    direct_samples.sort_unstable();
    sandboxed_samples.sort_unstable();
    eprintln!(
        "ordinary exec invocation latency median: direct={}us sandboxed={}us",
        direct_samples[1].as_micros(),
        sandboxed_samples[1].as_micros()
    );

    // Five real sessions exceed the old four-execution ceiling. Separate
    // TaskSessions share the process-level resource pool and remain live together.
    let fixtures = (0..5)
        .map(|_| Fixture::new(ProcessResourceLimits::default()))
        .collect::<Vec<_>>();
    let sessions = fixtures
        .iter()
        .map(|fixture| fixture.start("/bin/sleep", &["4"], 250))
        .collect::<Vec<_>>();
    assert_eq!(sessions.len(), 5);
    assert!(
        sessions.iter().all(|result| {
            result.outcome == ProcessOutcome::Running && result.session_id.is_some()
        }),
        "not all five processes remained concurrently live: {sessions:?}"
    );
    let ids = sessions
        .iter()
        .map(|result| result.session_id.expect("live session ID"))
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(ids.len(), 5, "concurrent process IDs must be distinct");
    for (fixture, result) in fixtures.iter().zip(sessions) {
        let completed = fixture.finish(result);
        assert_eq!(
            completed.outcome,
            ProcessOutcome::Exited(0),
            "{completed:?}"
        );
        assert_no_automatic_hard_resource_controls(&completed);
    }
}

#[test]
#[ignore = "strict native generic composed soft limits on a provisioned Linux host"]
fn real_linux_generic_exec_enforces_composed_soft_limits() {
    require_native_host();
    let output = Fixture::new(ProcessResourceLimits {
        output_bytes: Some(4),
        process_count: Some(8),
        ..Default::default()
    })
    .python("print('abcdefgh', end='', flush=True)");
    assert_eq!(output.outcome, ProcessOutcome::Exited(0), "{output:?}");
    assert_eq!(output.output_limit, 4, "{output:?}");
    assert_eq!(output.output_bytes, 4, "{output:?}");
    assert!(output.truncated, "{output:?}");
    assert_native_cleanup(&output, &[SandboxControl::ProcessLimit]);

    // Run the exact same payload twice. Its five-second workload fits
    // within the outer eight-second host ceiling, but not the composed
    // three-second ceiling. The model request is longer in both cases.
    // The positive control makes losing the tighter bound observable.
    let payload = [
        "-c",
        "printf 'started\n'; /bin/sleep 5; printf 'completed\n'",
    ];
    let outer = Fixture::new(ProcessResourceLimits {
        process_count: Some(8),
        ..Default::default()
    });
    let allowed = outer.finish(outer.start("/bin/sh", &payload, WALL_MS));
    assert_eq!(allowed.outcome, ProcessOutcome::Exited(0), "{allowed:?}");
    assert!(allowed.stdout.contains("started"), "{allowed:?}");
    assert!(allowed.stdout.contains("completed"), "{allowed:?}");
    assert_native_cleanup(&allowed, &[SandboxControl::ProcessLimit]);

    let tighter = Fixture::new(ProcessResourceLimits {
        timeout_ms: Some(3_000),
        process_count: Some(8),
        ..Default::default()
    });
    let timed_out = tighter.finish(tighter.start("/bin/sh", &payload, WALL_MS));
    assert_eq!(timed_out.outcome, ProcessOutcome::TimedOut, "{timed_out:?}");
    assert!(timed_out.stdout.contains("started"), "{timed_out:?}");
    assert!(!timed_out.stdout.contains("completed"), "{timed_out:?}");
    assert_native_cleanup(&timed_out, &[SandboxControl::ProcessLimit]);
}

#[test]
#[ignore = "strict native generic CPU qualification on a provisioned Linux host"]
fn real_linux_generic_exec_enforces_cpu_budget() {
    require_native_host();
    // A finite, modest numerical workload distributed over two child
    // processes. Each child's target is below the smaller cap, but the
    // combined CPU time exceeds it; this distinguishes aggregate accounting
    // from a per-process-only cap without creating concurrent CPU load.
    let source = r#"import subprocess
print('calculation-started', flush=True)
work = '''
import time
deadline = time.process_time() + 0.30
while time.process_time() < deadline:
    sum(range(1000))
print('calculation-part-completed', flush=True)
'''
for _ in range(2):
    subprocess.run(['/usr/bin/python3', '-I', '-c', work], check=True)
print('calculation-completed', flush=True)
"#;
    let allowed = Fixture::new(ProcessResourceLimits {
        cpu_ms: Some(1_500),
        ..Default::default()
    })
    .python(source);
    assert_eq!(allowed.outcome, ProcessOutcome::Exited(0), "{allowed:?}");
    assert!(
        allowed.stdout.contains("calculation-completed"),
        "{allowed:?}"
    );
    assert_native_cleanup(&allowed, &[SandboxControl::CpuLimit]);

    let bounded = Fixture::new(ProcessResourceLimits {
        cpu_ms: Some(450),
        ..Default::default()
    })
    .python(source);
    assert_eq!(
        bounded.outcome,
        ProcessOutcome::ResourceLimitExceeded {
            resource: ProcessResource::Cpu
        },
        "{bounded:?}"
    );
    assert!(
        bounded.stdout.contains("calculation-started"),
        "{bounded:?}"
    );
    assert!(
        !bounded.stdout.contains("calculation-completed"),
        "{bounded:?}"
    );
    assert_native_cleanup(&bounded, &[SandboxControl::CpuLimit]);
}

#[test]
#[ignore = "strict native generic process-count qualification on a provisioned Linux host"]
fn real_linux_generic_exec_enforces_process_count() {
    require_native_host();
    // At most six harmless pipe-backed children. Keeping their inputs open
    // proves simultaneous admission rather than sequential process reuse.
    let source = r#"import errno, subprocess
children = []
denied = False
try:
    for _ in range(6):
        try:
            children.append(subprocess.Popen(['/bin/cat'], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        except OSError as error:
            if error.errno != errno.EAGAIN:
                raise
            denied = True
            break
    print('children-admitted=' + str(len(children)), flush=True)
    if denied:
        print('child-admission-denied', flush=True)
finally:
    for child in children:
        child.communicate(timeout=2)
        if child.returncode != 0:
            raise RuntimeError('fixture child failed')
"#;
    let allowed = Fixture::new(ProcessResourceLimits {
        process_count: Some(16),
        ..Default::default()
    })
    .python(source);
    assert_eq!(allowed.outcome, ProcessOutcome::Exited(0), "{allowed:?}");
    assert!(
        allowed.stdout.contains("children-admitted=6"),
        "{allowed:?}"
    );
    assert!(
        !allowed.stdout.contains("child-admission-denied"),
        "{allowed:?}"
    );
    assert_native_cleanup(&allowed, &[SandboxControl::ProcessLimit]);

    let bounded = Fixture::new(ProcessResourceLimits {
        process_count: Some(6),
        ..Default::default()
    })
    .python(source);
    assert_eq!(bounded.outcome, ProcessOutcome::Exited(0), "{bounded:?}");
    assert!(
        bounded.stdout.contains("child-admission-denied"),
        "{bounded:?}"
    );
    let admitted = bounded
        .stdout
        .lines()
        .find_map(|line| line.strip_prefix("children-admitted="))
        .expect("child admission marker")
        .parse::<u32>()
        .unwrap();
    assert!(admitted < 6, "{bounded:?}");
    assert_native_cleanup(&bounded, &[SandboxControl::ProcessLimit]);
}

#[test]
#[ignore = "strict native generic memory qualification on a provisioned Linux host"]
fn real_linux_generic_exec_enforces_memory_budget() {
    require_native_host();
    // Touch every page of one 64-MiB allocation. Observe an actual allocation
    // denial or scoped kernel OOM event, not an arbitrary exit code.
    let source = r#"import subprocess
print('allocation-started', flush=True)
child = subprocess.run(['/usr/bin/python3', '-I', '-c', '''
try:
    data = bytearray(64 * 1024 * 1024)
    for offset in range(0, len(data), 4096):
        data[offset] = 1
    print('allocation-completed', flush=True)
except MemoryError:
    print('allocation-denied', flush=True)
'''])
print('allocation-child-exit=' + str(child.returncode), flush=True)
"#;
    let allowed = Fixture::new(ProcessResourceLimits {
        memory_bytes: Some(128 * MIB),
        ..Default::default()
    })
    .python(source);
    assert_eq!(allowed.outcome, ProcessOutcome::Exited(0), "{allowed:?}");
    assert!(
        allowed.stdout.contains("allocation-completed"),
        "{allowed:?}"
    );
    assert!(
        allowed.stdout.contains("allocation-child-exit=0"),
        "{allowed:?}"
    );
    assert_native_cleanup(&allowed, &[SandboxControl::MemoryLimit]);

    let bounded = Fixture::new(ProcessResourceLimits {
        memory_bytes: Some(48 * MIB),
        ..Default::default()
    })
    .python(source);
    assert!(bounded.stdout.contains("allocation-started"), "{bounded:?}");
    assert!(
        !bounded.stdout.contains("allocation-completed"),
        "{bounded:?}"
    );
    let handled = bounded.outcome == ProcessOutcome::Exited(0)
        && bounded.stdout.contains("allocation-denied");
    let oom_killed = bounded
        .memory_event_evidence
        .as_ref()
        .and_then(|evidence| evidence.oom_kill_delta)
        .is_some_and(|count| count > 0);
    assert!(
        handled || oom_killed,
        "no observed allocation denial or scoped OOM kill: {bounded:?}"
    );
    assert_native_cleanup(&bounded, &[SandboxControl::MemoryLimit]);
}

#[test]
#[ignore = "strict native generic resource/session qualification on a provisioned Linux host"]
fn real_linux_generic_resources_survive_resume_and_cancel_with_cleanup() {
    require_native_host();
    let limits = ProcessResourceLimits {
        cpu_ms: Some(1_500),
        memory_bytes: Some(128 * MIB),
        process_count: Some(16),
        ..Default::default()
    };
    let fixture = Fixture::new(limits);
    let controls = [
        SandboxControl::CpuLimit,
        SandboxControl::MemoryLimit,
        SandboxControl::ProcessLimit,
    ];
    let source =
        r#"printf 'waiting-for-input\n'; IFS= read -r line; printf 'received:%s\n' "$line""#;
    let wait_for_input = || {
        let assert_live = |snapshot: &ProcessResult| {
            assert_eq!(snapshot.outcome, ProcessOutcome::Running, "{snapshot:?}");
            assert!(!snapshot.cleanup_confirmed, "{snapshot:?}");
            let evidence = snapshot
                .sandbox_evidence
                .as_ref()
                .expect("native resource evidence");
            for control in controls {
                assert!(
                    evidence.controls().iter().any(|record| {
                        record.control == control && record.status == SandboxEvidenceStatus::Applied
                    }),
                    "missing live resource evidence {control:?}: {snapshot:?}"
                );
            }
            assert!(
                !evidence.controls().iter().any(|record| {
                    record.control == SandboxControl::CgroupCleanup
                        && record.status == SandboxEvidenceStatus::Applied
                }),
                "reported cleanup for a live process: {snapshot:?}"
            );
        };
        let mut result = fixture.start("/bin/sh", &["-c", source], 250);
        assert_live(&result);
        let mut stdout = result.stdout.clone();
        let deadline = Instant::now() + Duration::from_secs(4);
        while result.outcome == ProcessOutcome::Running
            && !stdout.contains("waiting-for-input")
            && Instant::now() < deadline
        {
            result = fixture.poll(result.session_id.expect("active session"), "", 250);
            stdout.push_str(&result.stdout);
        }
        assert_eq!(result.outcome, ProcessOutcome::Running, "{result:?}");
        assert!(stdout.contains("waiting-for-input"), "{result:?}");
        assert_live(&result);
        let id = result.session_id.expect("native session ID");
        let resumed = fixture.poll(id, "", 250);
        assert_live(&resumed);
        assert_eq!(resumed.session_id, Some(id));
        id
    };
    let id = wait_for_input();
    let completed = fixture.finish(fixture.poll(id, "ready\n", 1_000));
    assert_eq!(
        completed.outcome,
        ProcessOutcome::Exited(0),
        "{completed:?}"
    );
    assert!(completed.stdout.contains("received:ready"), "{completed:?}");
    assert_native_cleanup(&completed, &controls);

    let id = wait_for_input();
    let mut cancel = || ControlFlow::Break(());
    let cancelled = fixture
        .session
        .write_stdin_with_owner_wait(
            fixture.task,
            fixture.turn,
            id,
            "",
            2_000,
            None,
            Some(&mut cancel),
        )
        .unwrap();
    let cancelled = fixture.finish(cancelled);
    assert_eq!(
        cancelled.outcome,
        ProcessOutcome::Cancelled,
        "{cancelled:?}"
    );
    assert_native_cleanup(&cancelled, &controls);
    assert!(!cancelled.stdout.contains("received:"), "{cancelled:?}");
}

#[test]
#[ignore = "strict native qualification of automatically planned generic resource limits"]
fn real_linux_generic_exec_derives_and_applies_host_resource_limits() {
    require_native_host();
    let workspace = TempDir::with_prefix("rejentt-native-adaptive-resource-");
    let mut session = TaskSession::new_in_workspace(workspace.path()).unwrap();
    let task = session
        .create_task("qualify adaptive native resources")
        .id();
    let owner = session.get_task_mut(task).unwrap();
    owner.transition(TaskState::Running).unwrap();
    let turn = owner.create_turn().unwrap();
    owner.transition_turn(turn, TurnState::Running).unwrap();
    let policy = TaskExecutionPolicy {
        network: NetworkPolicy::Enabled,
        ..TaskExecutionPolicy::default()
    };
    session.set_task_execution_policy(task, policy).unwrap();
    let request = HostProcessRequest::new_direct_argv(
        "/usr/bin/python3".into(),
        vec![
            "-I".into(),
            "-c".into(),
            "print('adaptive-native-ready')".into(),
        ],
        Some(workspace.path().display().to_string()),
    )
    .unwrap()
    .with_timeout_ms(Some(WALL_MS))
    .with_yield_time_ms(WALL_MS);
    session
        .authorize_exec_command_once(task, turn, request.clone(), Duration::from_secs(30))
        .unwrap();
    let result = session.run_exec_command(task, turn, &request).unwrap();
    assert_eq!(result.outcome, ProcessOutcome::Exited(0), "{result:?}");
    assert!(
        result.stdout.contains("adaptive-native-ready"),
        "{result:?}"
    );
    assert_native_cleanup(
        &result,
        &[
            SandboxControl::CpuLimit,
            SandboxControl::MemoryLimit,
            SandboxControl::ProcessLimit,
        ],
    );
}

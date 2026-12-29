//! Inactive protocol qualification for extending the *existing* process-lifetime
//! record. No production parser/authority/cleanup release recognizes this
//! candidate format; even a fully recorded fixture still leaves restart held.
//!
//! This exercises exact admission and receipt acknowledgement ordering, not
//! native sandbox isolation or cross-platform restart recovery.

use super::*;
use crate::tools::process::{
    discard_process_output, ProcessSessionInsert, ProcessSessionOwner, ProcessSessionPoll,
    ProcessSessionRegistry,
};
use crate::{ProcessExecutionProfile, ProcessOutcome, ProcessResult};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::{atomic::AtomicBool, Arc};
use std::time::Duration;

const PREFIX: &str = "REJENTT_PROCESS_LIFETIME_V2_FIXTURE ";
const MAX_BYTES: usize = 512;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CandidateBackend {
    // Real process-group fixture, not aggregate native isolation proof.
    FixtureProcessGroup,
    // Reserved identity for a future Linux ExecutionLease integration. This
    // fixture cannot acknowledge its native cleanup.
    LinuxExecutionLease,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RunIdentity {
    chat: Uuid,
    owner: ProcessSessionOwner,
    run: Uuid,
    backend: CandidateBackend,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    ReservedBeforePreparation,
    BoundReceipt(crate::tools::FileIdentity),
    FixtureCleanupAcknowledged(crate::tools::FileIdentity),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CandidateRecord {
    identity: RunIdentity,
    phase: Phase,
}

fn held() -> io::Error {
    io::Error::other(ChatProcessCleanupPending)
}

impl CandidateRecord {
    fn encode(self) -> Vec<u8> {
        let k = self.identity;
        let backend = match k.backend {
            CandidateBackend::FixtureProcessGroup => "fixture-group",
            CandidateBackend::LinuxExecutionLease => "linux-execution-lease",
        };
        let phase = match self.phase {
            Phase::ReservedBeforePreparation => "reserved".to_owned(),
            Phase::BoundReceipt(i) => format!("bound {:016x} {:016x}", i.volume, i.file),
            Phase::FixtureCleanupAcknowledged(i) => {
                format!("fixture-ack {:016x} {:016x}", i.volume, i.file)
            }
        };
        format!(
            "{PREFIX}{} {} {} {} {} {backend} {phase}\n",
            k.chat, k.owner.task_id, k.owner.turn_id, k.owner.generation, k.run
        )
        .into_bytes()
    }

    fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() > MAX_BYTES {
            return Err(held());
        }
        fn uuid(s: &str) -> Option<Uuid> {
            let id = Uuid::parse_str(s).ok()?;
            (id.to_string() == s && !id.is_nil()).then_some(id)
        }
        fn number(s: &str) -> Option<u64> {
            let n = s.parse::<u64>().ok()?;
            (n.to_string() == s).then_some(n)
        }
        fn hex(s: &str) -> Option<u64> {
            let n = u64::from_str_radix(s, 16).ok()?;
            (format!("{n:016x}") == s).then_some(n)
        }
        let line = std::str::from_utf8(bytes)
            .map_err(|_| held())?
            .strip_prefix(PREFIX)
            .and_then(|s| s.strip_suffix('\n'))
            .ok_or_else(held)?;
        let fields: Vec<_> = line.split(' ').collect();
        let [chat, task, turn, generation, run, backend, tail @ ..] = fields.as_slice() else {
            return Err(held());
        };
        let backend = match *backend {
            "fixture-group" => CandidateBackend::FixtureProcessGroup,
            "linux-execution-lease" => CandidateBackend::LinuxExecutionLease,
            _ => return Err(held()),
        };
        let phase = match tail {
            ["reserved"] => Phase::ReservedBeforePreparation,
            [kind @ ("bound" | "fixture-ack"), volume, file] => {
                let id = crate::tools::FileIdentity {
                    volume: hex(volume).ok_or_else(held)?,
                    file: hex(file).ok_or_else(held)?,
                };
                if *kind == "bound" {
                    Phase::BoundReceipt(id)
                } else if backend == CandidateBackend::FixtureProcessGroup {
                    Phase::FixtureCleanupAcknowledged(id)
                } else {
                    return Err(held());
                }
            }
            _ => return Err(held()),
        };
        Ok(Self {
            identity: RunIdentity {
                chat: uuid(chat).ok_or_else(held)?,
                owner: ProcessSessionOwner {
                    task_id: uuid(task).ok_or_else(held)?,
                    turn_id: uuid(turn).ok_or_else(held)?,
                    generation: number(generation).ok_or_else(held)?,
                },
                run: uuid(run).ok_or_else(held)?,
                backend,
            },
            phase,
        })
    }
}

fn read_exact_private(path: &Path) -> io::Result<Vec<u8>> {
    let file = open_private_file(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(held());
    }
    ensure_private_permissions_with_source(path, &metadata, "fixture process lifetime")
        .map_err(io::Error::other)?;
    let mut bytes = Vec::new();
    file.take((MAX_BYTES + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_BYTES {
        return Err(held());
    }
    Ok(bytes)
}

// The same workspace lock and exact existing owner claim protect every
// transition. This is an extension of the per-owner process detail, not a
// new workspace lock, authority, launch API or second process store.
fn transition(
    chat: &ChatSession,
    identity: RunIdentity,
    expected: Option<Phase>,
    next: Phase,
) -> io::Result<()> {
    if chat.thread_id() != identity.chat || !chat.workspace_claimed.get() {
        return Err(held());
    }
    let marker = chat.workspace_lifetime_path()?;
    let _lock = workspace_lifetime_lock(&marker)?;
    if read_workspace_lifetime(&marker)?
        != (WorkspaceLifetimeRecord::Pending {
            owner: identity.chat,
            promotion: PromotionReference::None,
        })
    {
        return Err(held());
    }
    // Recheck the exact fixture receipt under the same owner lock before
    // acknowledging it. This is identity validation, not a native proof.
    if let Phase::BoundReceipt(expected) | Phase::FixtureCleanupAcknowledged(expected) = next {
        if exact_receipt_identity(chat, identity)? != expected {
            return Err(held());
        }
    }
    let path = chat.process_lifetime_path();
    let previous = read_exact_private(&path)?;
    let matches = if let Some(phase) = expected {
        CandidateRecord::decode(&previous)? == (CandidateRecord { identity, phase })
    } else {
        previous == PROCESS_LIFETIME_PENDING
    };
    if !matches {
        return Err(held());
    }
    persist_private_file(
        &path,
        &CandidateRecord {
            identity,
            phase: next,
        }
        .encode(),
        "fixture process lifetime",
    )
    .map_err(io::Error::other)
}

fn reserve_fixture(chat: &ChatSession, identity: RunIdentity) -> io::Result<()> {
    transition(chat, identity, None, Phase::ReservedBeforePreparation)
}

fn receipt_path(chat: &ChatSession, identity: RunIdentity) -> PathBuf {
    // Test-only stand-in at an operation-derived private location. No
    // assertion that this is an actual native execution/cgroup receipt.
    chat.path
        .with_extension(format!("fixture-{}.receipt", identity.run))
}

fn receipt_bytes(identity: RunIdentity) -> Vec<u8> {
    format!("REJENTT_TEST_RECEIPT {}\n", identity.run).into_bytes()
}

fn exact_receipt_identity(
    chat: &ChatSession,
    key: RunIdentity,
) -> io::Result<crate::tools::FileIdentity> {
    let path = receipt_path(chat, key);
    verify_private_state_outside_workspace(
        chat.workspace_root()?,
        path.parent().ok_or_else(held)?,
    )?;
    let file = open_private_file(&path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(held());
    }
    ensure_private_permissions_with_source(&path, &metadata, "fixture native receipt")
        .map_err(io::Error::other)?;
    let mut bytes = Vec::new();
    file.take((MAX_BYTES + 1) as u64).read_to_end(&mut bytes)?;
    if bytes != receipt_bytes(key) {
        return Err(held());
    }
    Ok(crate::tools::FileIdentity {
        volume: metadata.dev(),
        file: metadata.ino(),
    })
}

fn bind_fixture(chat: &ChatSession, key: RunIdentity) -> io::Result<crate::tools::FileIdentity> {
    let receipt = exact_receipt_identity(chat, key)?;
    transition(
        chat,
        key,
        Some(Phase::ReservedBeforePreparation),
        Phase::BoundReceipt(receipt),
    )?;
    Ok(receipt)
}

// A real fixture process must have settled for the exact owner and run.
// Neither a missing receipt, a PID, an external assertion nor an unknown
// result qualifies. Even this acknowledged fixture is NOT native proof.
fn acknowledge_fixture_cleanup(
    chat: &ChatSession,
    key: RunIdentity,
    receipt: crate::tools::FileIdentity,
    actual: &ProcessResult,
) -> io::Result<()> {
    if key.backend != CandidateBackend::FixtureProcessGroup
        || actual.run_id != key.run
        || actual.profile != ProcessExecutionProfile::DangerFullAccessExecCommandV1
        || actual.session_id.is_some()
        || actual.outcome != ProcessOutcome::Exited(0)
        || !actual.cleanup_confirmed
        || actual.recovery_hold
        || exact_receipt_identity(chat, key)? != receipt
    {
        return Err(held());
    }
    transition(
        chat,
        key,
        Some(Phase::BoundReceipt(receipt)),
        Phase::FixtureCleanupAcknowledged(receipt),
    )
}

fn run_real_fixture(key: RunIdentity) -> ProcessResult {
    let registry = ProcessSessionRegistry::default();
    // The actual child starts only AFTER the fixture admission write and
    // receipt binding. This is a real host process, not a sandbox claim.
    let child = Command::new("/bin/sh")
        .args(["-c", "printf recovered-fixture"])
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let group = -(child.id() as i32);
    let spawned = rejentt_pty::spawn_from_std_child_blocking(
        child,
        // SAFETY: only the private process group created by this fixture.
        Box::new(move || unsafe {
            libc::kill(group, libc::SIGKILL);
        }),
        false,
    )
    .unwrap();
    let id = registry
        .insert(
            spawned,
            ProcessSessionInsert {
                owner: key.owner,
                run_id: key.run,
                profile: ProcessExecutionProfile::DangerFullAccessExecCommandV1,
                output_limit: 1024,
                timeout: Some(Duration::from_secs(5)),
                cancelled: Arc::new(AtomicBool::new(false)),
                cleanup_probe: Arc::new(move || {
                    // SAFETY: zero signal queries only the fixture process group.
                    (unsafe { libc::kill(group, 0) == -1 })
                        && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
                }),
                finalizer: None,
                sandbox_evidence: None,
                guard: None,
            },
        )
        .unwrap();
    let result = registry
        .poll(
            ProcessSessionPoll {
                process_id: id,
                owner: key.owner,
                input: None,
                close_stdin: false,
                yield_time: Some(Duration::from_secs(3)),
                max_output_tokens: None,
                initial_exec: false,
                empty_poll: false,
            },
            &mut discard_process_output,
        )
        .unwrap();
    assert_eq!(result.stdout, "recovered-fixture");
    assert_eq!(result.run_id, key.run);
    assert!(
        result.cleanup_confirmed && !result.recovery_hold,
        "{result:?}"
    );
    result
}

#[test]
fn candidate_record_is_bounded_and_rejects_unqualified_cleanup() {
    let identity = RunIdentity {
        chat: Uuid::new_v4(),
        owner: ProcessSessionOwner {
            task_id: Uuid::new_v4(),
            turn_id: Uuid::new_v4(),
            generation: 7,
        },
        run: Uuid::new_v4(),
        backend: CandidateBackend::FixtureProcessGroup,
    };
    let fid = crate::tools::FileIdentity { volume: 1, file: 2 };
    for phase in [
        Phase::ReservedBeforePreparation,
        Phase::BoundReceipt(fid),
        Phase::FixtureCleanupAcknowledged(fid),
    ] {
        let record = CandidateRecord { identity, phase };
        assert_eq!(CandidateRecord::decode(&record.encode()).unwrap(), record);
        let mut trailing = record.encode();
        trailing.extend_from_slice(b"trailing");
        assert!(CandidateRecord::decode(&trailing).is_err());
    }
    let mut linux = identity;
    linux.backend = CandidateBackend::LinuxExecutionLease;
    let reserved = CandidateRecord {
        identity: linux,
        phase: Phase::ReservedBeforePreparation,
    };
    assert_eq!(
        CandidateRecord::decode(&reserved.encode()).unwrap(),
        reserved
    );
    // A non-native fixture acknowledgement cannot become a Linux cleanup proof.
    assert!(CandidateRecord::decode(
        &CandidateRecord {
            identity: linux,
            phase: Phase::FixtureCleanupAcknowledged(fid)
        }
        .encode()
    )
    .is_err());
    assert!(CandidateRecord::decode(&[b'a'; MAX_BYTES + 1]).is_err());
    assert!(CandidateRecord::decode(PROCESS_LIFETIME_PENDING).is_err());
}

#[test]
fn exact_run_fixture_record_survives_interruption_without_releasing_owner() {
    use crate::test_support::TempDir;
    const MODE: &str = "REJENTT_TEST_RUN_RECOVERY_MODE";
    const OWNER: &str = "REJENTT_TEST_RUN_RECOVERY_OWNER";
    const RUN: &str = "REJENTT_TEST_RUN_RECOVERY_RUN";
    const WORKSPACE: &str = "REJENTT_TEST_RUN_RECOVERY_WORKSPACE";
    const STATE: &str = "REJENTT_TEST_RUN_RECOVERY_STATE";
    if let Ok(mode) = std::env::var(MODE) {
        let workspace = PathBuf::from(std::env::var_os(WORKSPACE).unwrap());
        let directory = PathBuf::from(std::env::var_os(STATE).unwrap());
        let owner = Uuid::parse_str(&std::env::var(OWNER).unwrap()).unwrap();
        let run = Uuid::parse_str(&std::env::var(RUN).unwrap()).unwrap();
        let mut chat = ChatSession::resume_at(owner, &workspace, &directory).unwrap();
        let (task, turn) = chat
            .begin_submission("Native admission ordering fixture")
            .unwrap();
        let key = RunIdentity {
            chat: owner,
            owner: ProcessSessionOwner {
                task_id: task,
                turn_id: turn,
                generation: 1,
            },
            run,
            backend: CandidateBackend::FixtureProcessGroup,
        };
        reserve_fixture(&chat, key).unwrap();
        assert!(reserve_fixture(&chat, key).is_err());
        if mode == "reserved" {
            std::process::exit(41);
        }
        persist_private_file(
            &receipt_path(&chat, key),
            &receipt_bytes(key),
            "fixture native receipt",
        )
        .unwrap();
        let receipt = bind_fixture(&chat, key).unwrap();
        if mode == "bound" {
            std::process::exit(41);
        }
        let actual = run_real_fixture(key);
        let mut wrong = actual.clone();
        wrong.run_id = Uuid::new_v4();
        assert!(acknowledge_fixture_cleanup(&chat, key, receipt, &wrong).is_err());
        let mut wrong_owner = key;
        wrong_owner.owner.generation += 1;
        assert!(acknowledge_fixture_cleanup(&chat, wrong_owner, receipt, &actual).is_err());
        let mut wrong_backend = key;
        wrong_backend.backend = CandidateBackend::LinuxExecutionLease;
        assert!(acknowledge_fixture_cleanup(&chat, wrong_backend, receipt, &actual).is_err());
        let mut unknown = actual.clone();
        unknown.outcome = ProcessOutcome::OutcomeUnknown;
        unknown.cleanup_confirmed = false;
        unknown.recovery_hold = true;
        assert!(acknowledge_fixture_cleanup(&chat, key, receipt, &unknown).is_err());
        if mode == "replaced-receipt" {
            // An atomic replacement with the same bytes is not the same
            // pinned receipt. Hold the old inode open to prevent reuse.
            let _original = open_private_file(&receipt_path(&chat, key)).unwrap();
            persist_private_file(
                &receipt_path(&chat, key),
                &receipt_bytes(key),
                "fixture replacement receipt",
            )
            .unwrap();
            assert_ne!(exact_receipt_identity(&chat, key).unwrap(), receipt);
            assert!(acknowledge_fixture_cleanup(&chat, key, receipt, &actual).is_err());
            std::process::exit(41);
        }
        if mode == "lost-receipt" {
            // Simulate a receipt disappearance before acknowledgement.
            // It must not be interpreted as proof even though this child
            // happened to exit successfully in the old process.
            std::fs::remove_file(receipt_path(&chat, key)).unwrap();
            assert!(acknowledge_fixture_cleanup(&chat, key, receipt, &actual).is_err());
            std::process::exit(41);
        }
        acknowledge_fixture_cleanup(&chat, key, receipt, &actual).unwrap();
        assert!(acknowledge_fixture_cleanup(&chat, key, receipt, &actual).is_err());
        // Only after the ACK was durably written do we remove the fixture
        // receipt. A production integration must ensure identical ordering
        // against each *actual* backend receipt before any release.
        std::fs::remove_file(receipt_path(&chat, key)).unwrap();
        std::process::exit(41);
    }
    for mode in [
        "reserved",
        "bound",
        "lost-receipt",
        "replaced-receipt",
        "ack",
    ] {
        let workspace = TempDir::with_prefix("rejentt-run-recovery-workspace-");
        let state = TempDir::with_prefix("rejentt-run-recovery-state-");
        let directory = state.path().join("sessions");
        let chat = ChatSession::create_at(workspace.path(), &directory).unwrap();
        let owner = chat.thread_id();
        let path = chat.process_lifetime_path();
        let marker = chat.workspace_lifetime_path().unwrap();
        let run = Uuid::new_v4();
        drop(chat);
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "cli::chat_session::native_run_recovery_fixture::exact_run_fixture_record_survives_interruption_without_releasing_owner", "--nocapture"])
            .env(MODE, mode).env(OWNER, owner.to_string()).env(RUN, run.to_string())
            .env(WORKSPACE, workspace.path()).env(STATE, &directory).output().unwrap();
        assert_eq!(child.status.code(), Some(41), "{mode}: {child:?}");
        let raw = read_exact_private(&path).unwrap();
        let record = CandidateRecord::decode(&raw).unwrap();
        assert_eq!(record.identity.chat, owner);
        assert_eq!(record.identity.run, run);
        match mode {
            "reserved" => assert_eq!(record.phase, Phase::ReservedBeforePreparation),
            "bound" | "lost-receipt" | "replaced-receipt" => {
                assert!(matches!(record.phase, Phase::BoundReceipt(_)))
            }
            "ack" => assert!(matches!(record.phase, Phase::FixtureCleanupAcknowledged(_))),
            _ => unreachable!(),
        }
        // No existing production parser or restart path accepts this record
        // as cleanup authority, including the acknowledged fixture.
        assert!(process_lifetime_pending(&path).is_err());
        let mut restored = ChatSession::resume_at(owner, workspace.path(), &directory).unwrap();
        assert!(restored.background_cleanup_pending());
        assert!(restored.recover_after_host_failure().is_err());
        assert!(restored
            .begin_submission("No restored native grant")
            .is_err());
        let mut foreign = ChatSession::create_at(workspace.path(), &directory).unwrap();
        assert!(foreign.begin_submission("No foreign owner").is_err());
        assert_eq!(read_exact_private(&path).unwrap(), raw);
        assert_eq!(read_workspace_lifetime_owner(&marker).unwrap(), Some(owner));
    }
}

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
// Bound the inactive record by the existing registry capacity. Acknowledged
// fixture entries are retained rather than reused or silently evicted.
const MAX_RUNS: usize = 64;
const MAX_SET_BYTES: usize = MAX_BYTES * MAX_RUNS;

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
                    generation: number(generation).filter(|n| *n != 0).ok_or_else(held)?,
                },
                run: uuid(run).ok_or_else(held)?,
                backend,
            },
            phase,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct CandidateSet {
    runs: Vec<CandidateRecord>,
}

impl CandidateSet {
    fn decode(bytes: &[u8], owner: Uuid) -> io::Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_SET_BYTES {
            return Err(held());
        }
        let mut runs: Vec<CandidateRecord> = Vec::new();
        for line in bytes.split_inclusive(|b| *b == b'\n') {
            let record = CandidateRecord::decode(line)?;
            if record.identity.chat != owner
                || runs.len() == MAX_RUNS
                || runs.iter().any(|r| r.identity.run == record.identity.run)
            {
                return Err(held());
            }
            runs.push(record);
        }
        Ok(Self { runs })
    }

    fn encode(&self) -> Vec<u8> {
        self.runs
            .iter()
            .flat_map(|record| record.encode())
            .collect()
    }

    fn transition(
        &mut self,
        identity: RunIdentity,
        expected: Option<Phase>,
        next: Phase,
    ) -> io::Result<()> {
        let new_record = CandidateRecord {
            identity,
            phase: next,
        };
        // Validate even locally constructed identities, including nil UUID,
        // unknown backend/ack pair, and zero/noncanonical generation.
        if CandidateRecord::decode(&new_record.encode())? != new_record {
            return Err(held());
        }
        let under_capacity = self.runs.len() < MAX_RUNS;
        let existing = self
            .runs
            .iter_mut()
            .find(|r| r.identity.run == identity.run);
        match (existing, expected, next) {
            (None, None, Phase::ReservedBeforePreparation) if under_capacity => {
                self.runs.push(new_record);
            }
            (Some(record), Some(Phase::ReservedBeforePreparation), Phase::BoundReceipt(_))
                if *record
                    == (CandidateRecord {
                        identity,
                        phase: Phase::ReservedBeforePreparation,
                    }) =>
            {
                *record = new_record;
            }
            (
                Some(record),
                Some(Phase::BoundReceipt(old)),
                Phase::FixtureCleanupAcknowledged(new),
            ) if old == new
                && *record
                    == (CandidateRecord {
                        identity,
                        phase: Phase::BoundReceipt(old),
                    }) =>
            {
                *record = new_record;
            }
            _ => return Err(held()),
        }
        Ok(())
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
    file.take((MAX_SET_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_SET_BYTES {
        return Err(held());
    }
    Ok(bytes)
}

// Only called by the live, test-only admission adapter *while the existing
// workspace owner lock is held*. Unknown bytes are rejected by production.
pub(super) fn preserve_candidate_details(path: &Path, owner: Uuid) -> io::Result<bool> {
    let bytes = match read_exact_private(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if !bytes.starts_with(PREFIX.as_bytes()) {
        return Ok(false);
    }
    CandidateSet::decode(&bytes, owner)?;
    Ok(true)
}

// The same workspace lock and exact existing owner claim protect every
// transition. This extends the existing per-owner process detail, not a
// new workspace lock, authority, launch API or second process store.
#[derive(Clone)]
struct FixtureOwnerClaim {
    owner: Uuid,
    marker: PathBuf,
    detail: PathBuf,
}

impl FixtureOwnerClaim {
    fn capture(chat: &ChatSession) -> io::Result<Self> {
        if !chat.workspace_claimed.get() {
            return Err(held());
        }
        Ok(Self {
            owner: chat.thread_id(),
            marker: chat.workspace_lifetime_path()?,
            detail: chat.process_lifetime_path(),
        })
    }

    fn transition(
        &self,
        identity: RunIdentity,
        expected: Option<Phase>,
        next: Phase,
        verify: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        if self.owner != identity.chat {
            return Err(held());
        }
        let _lock = workspace_lifetime_lock(&self.marker)?;
        if read_workspace_lifetime(&self.marker)?
            != (WorkspaceLifetimeRecord::Pending {
                owner: identity.chat,
                promotion: PromotionReference::None,
            })
        {
            return Err(held());
        }
        // Recheck the exact fixture receipt under the owner lock. This is
        // identity validation only, not a native isolation proof.
        verify()?;
        let previous = read_exact_private(&self.detail)?;
        let mut records = if previous == PROCESS_LIFETIME_PENDING {
            CandidateSet { runs: Vec::new() }
        } else {
            CandidateSet::decode(&previous, self.owner)?
        };
        records.transition(identity, expected, next)?;
        let bytes = records.encode();
        // Re-parse the exact bytes we intend to persist. Never replace
        // malformed, duplicate, foreign-owner or over-capacity records.
        CandidateSet::decode(&bytes, self.owner)?;
        persist_private_file(&self.detail, &bytes, "fixture process lifetime")
            .map_err(io::Error::other)
    }
}

fn transition(
    chat: &ChatSession,
    identity: RunIdentity,
    expected: Option<Phase>,
    next: Phase,
) -> io::Result<()> {
    FixtureOwnerClaim::capture(chat)?.transition(identity, expected, next, || {
        if let Phase::BoundReceipt(expected) | Phase::FixtureCleanupAcknowledged(expected) = next {
            if exact_receipt_identity(chat, identity)? != expected {
                return Err(held());
            }
        }
        Ok(())
    })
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
    fixture_receipt_identity_at(&path, key)
}

fn fixture_receipt_identity_at(
    path: &Path,
    key: RunIdentity,
) -> io::Result<crate::tools::FileIdentity> {
    let file = open_private_file(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(held());
    }
    ensure_private_permissions_with_source(path, &metadata, "fixture native receipt")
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

#[test]
fn candidate_multi_run_set_denies_duplicates_foreign_corrupt_and_capacity() {
    let identity = RunIdentity {
        chat: Uuid::new_v4(),
        owner: ProcessSessionOwner {
            task_id: Uuid::new_v4(),
            turn_id: Uuid::new_v4(),
            generation: 1,
        },
        run: Uuid::new_v4(),
        backend: CandidateBackend::FixtureProcessGroup,
    };
    let mut records = CandidateSet { runs: Vec::new() };
    for n in 0..MAX_RUNS {
        let key = RunIdentity {
            run: Uuid::from_u128(n as u128 + 1),
            ..identity
        };
        records
            .transition(key, None, Phase::ReservedBeforePreparation)
            .unwrap();
    }
    let bytes = records.encode();
    assert_eq!(
        CandidateSet::decode(&bytes, identity.chat).unwrap(),
        records
    );
    assert!(records
        .transition(identity, None, Phase::ReservedBeforePreparation)
        .is_err());
    assert!(CandidateSet::decode(&bytes, Uuid::new_v4()).is_err());
    let mut duplicate = bytes.clone();
    duplicate.extend(records.runs[0].encode());
    assert!(CandidateSet::decode(&duplicate, identity.chat).is_err());
    // Duplicate IDs below capacity must also fail, even with changed owner.
    let mut one = records.runs[0].encode();
    let mut wrong = records.runs[0];
    wrong.identity.owner.generation += 1;
    one.extend(wrong.encode());
    assert!(CandidateSet::decode(&one, identity.chat).is_err());
    let unknown = String::from_utf8(records.runs[0].encode())
        .unwrap()
        .replace("fixture-group", "unknown-backend");
    assert!(CandidateSet::decode(unknown.as_bytes(), identity.chat).is_err());
    assert!(CandidateSet::decode(&[b'x'; MAX_SET_BYTES + 1], identity.chat).is_err());
    assert!(CandidateSet::decode(&bytes[..bytes.len() - 1], identity.chat).is_err());
    assert_eq!(records.encode(), bytes);
}

#[test]
fn actual_core_reservations_retain_two_runs_and_acknowledge_independently() {
    use crate::task_lifecycle::TurnOutcome;
    use crate::test_support::TempDir;
    use crate::tools::permission_policy::{ApprovalPolicy, TaskExecutionPolicy};

    let workspace = TempDir::with_prefix("rejentt-multi-run-workspace-");
    let state = TempDir::with_prefix("rejentt-multi-run-state-");
    let directory = state.path().join("sessions");
    let mut chat = ChatSession::create_at(workspace.path(), &directory).unwrap();
    let chat_id = chat.thread_id();
    let policy = TaskExecutionPolicy::danger_full_access(ApprovalPolicy::OnRequest);
    chat.prepare_background_policy(policy, true).unwrap();
    let launch = |chat: &mut ChatSession, task, turn, output: &str| {
        chat.session_mut()
            .set_task_execution_policy(task, policy)
            .unwrap();
        let claim = FixtureOwnerClaim::capture(chat).unwrap();
        verify_private_state_outside_workspace(
            chat.workspace_root().unwrap(),
            claim.detail.parent().unwrap(),
        )
        .unwrap();
        let request = crate::tools::process::HostProcessRequest::new_shell(
            format!("IFS= read -r line; printf {output}"),
            None,
            Some("/bin/sh".into()),
            Some(false),
        )
        .unwrap()
        .with_yield_time_ms(100);
        let mut captured = None;
        let result = chat
            .session()
            .run_full_access_with_reservation_fixture(task, turn, &request, &mut |owner, run| {
                let key = RunIdentity {
                    chat: claim.owner,
                    owner,
                    run,
                    backend: CandidateBackend::FixtureProcessGroup,
                };
                assert_eq!(owner.task_id, task);
                assert_eq!(owner.turn_id, turn);
                assert_ne!(owner.generation, 0);
                // Core has reserved identity before the child preparation.
                claim
                    .transition(key, None, Phase::ReservedBeforePreparation, || Ok(()))
                    .unwrap();
                let receipt_path = claim
                    .detail
                    .with_extension(format!("fixture-{}.receipt", key.run));
                persist_private_file(&receipt_path, &receipt_bytes(key), "fixture native receipt")
                    .unwrap();
                let receipt = fixture_receipt_identity_at(&receipt_path, key).unwrap();
                claim
                    .transition(
                        key,
                        Some(Phase::ReservedBeforePreparation),
                        Phase::BoundReceipt(receipt),
                        || {
                            if fixture_receipt_identity_at(&receipt_path, key)? != receipt {
                                return Err(held());
                            }
                            Ok(())
                        },
                    )
                    .unwrap();
                captured = Some((key, receipt));
            })
            .unwrap();
        let (key, receipt) = captured.expect("actual Core-owned reservation");
        assert_eq!(result.outcome, ProcessOutcome::Running, "{result:?}");
        assert_eq!(result.run_id, key.run);
        (key, receipt, result.session_id.expect("real child session"))
    };
    let finish = |chat: &mut ChatSession, task, turn| {
        chat.session_mut()
            .complete_turn(
                task,
                turn,
                TurnOutcome::Success {
                    result: "fixture reply".into(),
                },
            )
            .unwrap();
        chat.session_mut()
            .get_task_mut(task)
            .unwrap()
            .transition(TaskState::Succeeded)
            .unwrap();
    };

    let (task1, turn1) = chat
        .begin_submission("First live retained process")
        .unwrap();
    let (key1, receipt1, id1) = launch(&mut chat, task1, turn1, "first");
    assert!(chat
        .session()
        .retain_completed_turn_processes(task1, turn1)
        .unwrap());
    finish(&mut chat, task1, turn1);
    chat.save().unwrap();
    assert_eq!(chat.background_processes().unwrap().len(), 1);
    let first_record = CandidateRecord {
        identity: key1,
        phase: Phase::BoundReceipt(receipt1),
    };
    let path = chat.process_lifetime_path();
    let marker = chat.workspace_lifetime_path().unwrap();
    assert_eq!(
        CandidateSet::decode(&read_exact_private(&path).unwrap(), chat_id)
            .unwrap()
            .runs,
        vec![first_record]
    );

    let (task2, turn2) = chat.begin_submission("Second live process").unwrap();
    let (key2, receipt2, id2) = launch(&mut chat, task2, turn2, "second");
    assert_ne!(key1.run, key2.run);
    assert_ne!(id1, id2);
    let second_record = CandidateRecord {
        identity: key2,
        phase: Phase::BoundReceipt(receipt2),
    };
    assert_eq!(
        CandidateSet::decode(&read_exact_private(&path).unwrap(), chat_id)
            .unwrap()
            .runs,
        vec![first_record, second_record]
    );

    let foreign = &mut ChatSession::create_at(workspace.path(), &directory).unwrap();
    assert!(foreign
        .begin_submission("Cannot race current owner")
        .is_err());

    let actual2 = chat
        .session()
        .write_stdin(task2, turn2, id2, "finish\n", 3_000, None)
        .unwrap();
    assert_eq!(actual2.stdout, "second");
    assert!(acknowledge_fixture_cleanup(&chat, key1, receipt1, &actual2).is_err());
    assert!(acknowledge_fixture_cleanup(&chat, key2, receipt1, &actual2).is_err());
    acknowledge_fixture_cleanup(&chat, key2, receipt2, &actual2).unwrap();
    std::fs::remove_file(receipt_path(&chat, key2)).unwrap();
    let second_ack = CandidateRecord {
        identity: key2,
        phase: Phase::FixtureCleanupAcknowledged(receipt2),
    };
    assert_eq!(
        CandidateSet::decode(&read_exact_private(&path).unwrap(), chat_id)
            .unwrap()
            .runs,
        vec![first_record, second_ack]
    );
    assert!(chat
        .background_processes()
        .unwrap()
        .iter()
        .any(|entry| entry.run_id == key1.run && !entry.exited));

    chat.session()
        .authorize_background_interaction_once(task2, turn2, id1, "finish\n", 3_000, None)
        .unwrap();
    let actual1 = chat
        .session()
        .write_stdin(task2, turn2, id1, "finish\n", 3_000, None)
        .unwrap();
    assert_eq!(actual1.stdout, "first");
    acknowledge_fixture_cleanup(&chat, key1, receipt1, &actual1).unwrap();
    std::fs::remove_file(receipt_path(&chat, key1)).unwrap();
    let first_ack = CandidateRecord {
        identity: key1,
        phase: Phase::FixtureCleanupAcknowledged(receipt1),
    };
    let acknowledged = read_exact_private(&path).unwrap();
    assert_eq!(
        CandidateSet::decode(&acknowledged, chat_id).unwrap().runs,
        vec![first_ack, second_ack]
    );
    finish(&mut chat, task2, turn2);
    assert!(!chat.session().unresolved_retained_process_lifetime());
    // This is not production cleanup evidence, even though both real test
    // children were observed and settled. Ordinary save MUST preserve it.
    assert!(chat.save().is_err());
    assert_eq!(read_exact_private(&path).unwrap(), acknowledged);
    assert_eq!(
        read_workspace_lifetime_owner(&marker).unwrap(),
        Some(chat_id)
    );
    drop(chat);
    let mut restored = ChatSession::resume_at(chat_id, workspace.path(), &directory).unwrap();
    assert!(restored.background_cleanup_pending());
    assert!(restored
        .begin_submission("Cannot restore prior grant")
        .is_err());
    assert!(foreign
        .begin_submission("Cannot take unresolved ownership")
        .is_err());
}

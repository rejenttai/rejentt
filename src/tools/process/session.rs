//! Codex-shaped process-session state on top of the vendored PTY/pipe handle.
//!
//! Product authorization is bound to the task, turn, and permission generation
//! that started a process. The transport owns stdin and drains both output pipes
//! continuously, so yielded processes stay resumable without relying on a
//! frontend-owned process or sandbox.

use crate::contracts::process_execution::{ProcessExecutionProfile, ProcessOutcome, ProcessResult};
#[cfg(target_os = "linux")]
use crate::tools::adaptive_resources::{
    AdaptiveResourceReservation, ExecutionWorkload, HostResourceCapacity,
};
#[cfg(target_os = "linux")]
use crate::tools::permission_policy::{ProcessResourcePolicy, ProcessResourceSupport};
use crate::tools::process::ProcessSessionInsertError;
use rejentt_pty::{ProcessHandle, SpawnedProcess};
use rejentt_sandbox::{ProcessOutputDelivery, ProcessOutputObserver, ProcessOutputStream};
use std::collections::{HashMap, VecDeque};
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use uuid::Uuid;

const MAX_SESSIONS: usize = 64;
const PROTECTED_RECENT_SESSIONS: usize = 8;
const DEFAULT_YIELD_TIME: Duration = Duration::from_secs(10);
const DEFAULT_MAX_OUTPUT_TOKENS: usize = 10_000;
const MIN_YIELD_TIME: Duration = Duration::from_millis(250);
const MAX_YIELD_TIME: Duration = Duration::from_secs(30);
const MIN_EMPTY_POLL_TIME: Duration = Duration::from_secs(5);
const MAX_EMPTY_POLL_TIME: Duration = Duration::from_secs(300);
const WINDOWS_INITIAL_YIELD_FLOOR: Duration = Duration::from_secs(10);
const CLEANUP_WAIT: Duration = Duration::from_millis(500);
const SESSION_SETUP_CLEANUP_TIMEOUT: Duration = Duration::from_secs(2);
const POLL_INTERVAL: Duration = Duration::from_millis(10);

static NEXT_PROCESS_ID: AtomicI32 = AtomicI32::new(1_000);

const STDIN_BACKPRESSURE_DIAGNOSTIC: &str =
    "stdin input was not queued because the transport is backpressured; poll the session and retry";
const STDIN_CLOSED_DIAGNOSTIC: &str =
    "stdin input was not queued because the process stdin writer is closed";

fn queue_stdin_input(
    writer: Option<&tokio::sync::mpsc::Sender<Vec<u8>>>,
    input: Option<&[u8]>,
) -> (Option<bool>, Option<&'static str>) {
    let Some(input) = input.filter(|bytes| !bytes.is_empty()) else {
        return (None, None);
    };
    if let Err(reason) = crate::contracts::process_execution::validate_stdin_chunk(input) {
        return (Some(false), Some(reason));
    }
    let Some(writer) = writer else {
        return (Some(false), Some(STDIN_CLOSED_DIAGNOSTIC));
    };
    match writer.try_reserve() {
        Ok(permit) => {
            permit.send(input.to_vec());
            (Some(true), None)
        }
        Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
            (Some(false), Some(STDIN_BACKPRESSURE_DIAGNOSTIC))
        }
        Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
            (Some(false), Some(STDIN_CLOSED_DIAGNOSTIC))
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ProcessSessionOwner {
    pub task_id: Uuid,
    pub turn_id: Uuid,
    pub generation: u64,
}

pub(crate) type ProcessSessionCleanupProbe = Arc<dyn Fn() -> bool + Send + Sync>;
pub(crate) type ProcessSessionFinalizer = Arc<dyn Fn(&mut ProcessResult) + Send + Sync>;

pub(crate) struct ProcessSessionInsert {
    pub owner: ProcessSessionOwner,
    pub profile: ProcessExecutionProfile,
    pub run_id: Uuid,
    pub output_limit: usize,
    pub timeout: Option<Duration>,
    pub cancelled: Arc<std::sync::atomic::AtomicBool>,
    pub cleanup_probe: ProcessSessionCleanupProbe,
    pub finalizer: Option<ProcessSessionFinalizer>,
    pub sandbox_evidence: Option<rejentt_sandbox::SandboxIsolationEvidence>,
    pub guard: Option<Box<dyn Send>>,
}

pub(crate) struct ProcessSessionPoll<'a> {
    pub process_id: i32,
    pub owner: ProcessSessionOwner,
    pub input: Option<&'a [u8]>,
    pub close_stdin: bool,
    pub yield_time: Option<Duration>,
    pub max_output_tokens: Option<usize>,
    pub initial_exec: bool,
    pub empty_poll: bool,
}

#[derive(Default)]
pub(crate) struct ProcessSessionRegistry {
    sessions: Mutex<HashMap<i32, Arc<ManagedProcess>>>,
    // Reservation admission and conversion into a registered session are
    // serialized by the sessions mutex; dropping a reservation releases its slot.
    reserved: AtomicUsize,
    access_sequence: AtomicU64,
    #[cfg(test)]
    registration_failure: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    #[cfg(all(test, target_os = "linux"))]
    adaptive_resource_admission_failure: Mutex<Option<&'static str>>,
}

#[derive(Clone, Copy)]
struct SessionEvictionCandidate {
    process_id: i32,
    last_used_sequence: u64,
    exit_and_streams_closed: bool,
    startup_pending: bool,
    active_interaction: bool,
    recovery_held: bool,
    eviction_requested: bool,
}

fn select_session_eviction_candidate(
    candidates: impl IntoIterator<Item = SessionEvictionCandidate>,
) -> Option<i32> {
    let mut candidates = candidates.into_iter().collect::<Vec<_>>();
    let mut recent = candidates.clone();
    recent.sort_unstable_by(|left, right| {
        right
            .last_used_sequence
            .cmp(&left.last_used_sequence)
            .then_with(|| right.process_id.cmp(&left.process_id))
    });
    let protected = recent
        .iter()
        .take(PROTECTED_RECENT_SESSIONS)
        .map(|candidate| candidate.process_id)
        .collect::<Vec<_>>();
    candidates.retain(|candidate| {
        !candidate.active_interaction
            && !candidate.startup_pending
            && !candidate.recovery_held
            && !candidate.eviction_requested
            && !protected.contains(&candidate.process_id)
    });
    candidates.sort_unstable_by(|left, right| {
        (
            !left.exit_and_streams_closed,
            left.last_used_sequence,
            left.process_id,
        )
            .cmp(&(
                !right.exit_and_streams_closed,
                right.last_used_sequence,
                right.process_id,
            ))
    });
    candidates.first().map(|candidate| candidate.process_id)
}

/// A host-owned slot obtained immediately before the final spawn gate. It
/// carries no authority to spawn, and cannot outlive the registry or change owner.
pub(crate) struct ProcessSessionReservation<'a> {
    // Some native backends report readiness after the wrapper is registered.
    // Observe every snapshot, including later polls of a yielded session.
    result_observer: Option<ProcessSessionFinalizer>,
    startup_pending: bool,
    registry: &'a ProcessSessionRegistry,
    owner: ProcessSessionOwner,
    eviction_candidate: Option<Arc<ManagedProcess>>,
    eviction_committed: bool,
}

impl ProcessSessionReservation<'_> {
    #[cfg(any(target_os = "linux", windows, test))]
    pub(crate) fn observe_results(mut self, observer: ProcessSessionFinalizer) -> Self {
        self.result_observer = Some(observer);
        self
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn defer_startup(mut self) -> Self {
        self.startup_pending = true;
        self
    }

    pub(crate) fn insert(
        self,
        spawned: SpawnedProcess,
        request: ProcessSessionInsert,
    ) -> Result<i32, ProcessSessionInsertError> {
        let registry = self.registry;
        registry.insert_inner(spawned, request, None, Some(self))
    }
}

impl Drop for ProcessSessionReservation<'_> {
    fn drop(&mut self) {
        if !self.eviction_committed {
            if let Some(process) = &self.eviction_candidate {
                process.eviction_requested.store(false, Ordering::Release);
            }
        }
        self.registry.reserved.fetch_sub(1, Ordering::Relaxed);
    }
}

struct ProcessInteractionPin {
    process: Arc<ManagedProcess>,
}

impl ProcessInteractionPin {
    fn new(process: Arc<ManagedProcess>) -> Self {
        process.active_interactions.fetch_add(1, Ordering::AcqRel);
        Self { process }
    }
}

impl Drop for ProcessInteractionPin {
    fn drop(&mut self) {
        self.process
            .active_interactions
            .fetch_sub(1, Ordering::AcqRel);
    }
}

impl std::fmt::Debug for ProcessSessionRegistry {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProcessSessionRegistry")
            .field("active_sessions", &self.len())
            .finish()
    }
}

impl ProcessSessionRegistry {
    fn next_access_sequence(&self) -> u64 {
        self.access_sequence.fetch_add(1, Ordering::Relaxed)
    }

    fn pin_process(
        &self,
        process_id: i32,
        owner: ProcessSessionOwner,
    ) -> Result<Option<ProcessInteractionPin>, ()> {
        let sessions = self.sessions.lock().map_err(|_| ())?;
        let Some(process) = sessions.get(&process_id).cloned() else {
            return Ok(None);
        };
        if process.owner != owner {
            return Ok(None);
        }
        // A newly arriving interaction protects a selected victim until its
        // replacement has actually been registered. Admission and insertion
        // also take this mutex, so this clears only a not-yet-committed choice.
        if process.eviction_requested.load(Ordering::Acquire)
            && !process.eviction_committed.load(Ordering::Acquire)
        {
            process.eviction_requested.store(false, Ordering::Release);
        }
        process
            .last_used_sequence
            .store(self.next_access_sequence(), Ordering::Release);
        Ok(Some(ProcessInteractionPin::new(process)))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn reserve_adaptive_resources(
        &self,
        workload: ExecutionWorkload,
        user_policy: ProcessResourcePolicy,
        support: ProcessResourceSupport,
    ) -> Result<AdaptiveResourceReservation, &'static str> {
        #[cfg(test)]
        if let Ok(mut failure) = self.adaptive_resource_admission_failure.lock() {
            if let Some(message) = failure.take() {
                return Err(message);
            }
        }
        crate::tools::adaptive_resources::runtime_pool().reserve(
            workload,
            user_policy,
            HostResourceCapacity::discover(),
            support,
        )
    }

    #[cfg(test)]
    pub(crate) fn fail_next_worker_start(&self, before_failure: impl FnOnce() + Send + 'static) {
        *self.registration_failure.lock().unwrap() = Some(Box::new(before_failure));
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(crate) fn fail_next_adaptive_resource_admission(&self, message: &'static str) {
        *self.adaptive_resource_admission_failure.lock().unwrap() = Some(message);
    }

    fn spawn_worker(
        &self,
        name: String,
        run: impl FnOnce() + Send + 'static,
    ) -> std::io::Result<thread::JoinHandle<()>> {
        #[cfg(test)]
        if let Some(before_failure) = self.registration_failure.lock().unwrap().take() {
            before_failure();
            return Err(std::io::Error::other(
                "injected session worker start failure",
            ));
        }
        thread::Builder::new().name(name).spawn(run)
    }

    pub(crate) fn len(&self) -> usize {
        self.sessions
            .lock()
            .map(|sessions| sessions.len())
            .unwrap_or(0)
    }

    pub(crate) fn contains(&self, process_id: i32, owner: ProcessSessionOwner) -> bool {
        self.sessions
            .lock()
            .ok()
            .and_then(|sessions| sessions.get(&process_id).cloned())
            .is_some_and(|process| {
                process.owner == owner && !process.startup_pending.load(Ordering::Acquire)
            })
    }

    /// Keep 64 retained process sessions as a soft target. Completed work is
    /// selected before least-recently-used work, while the newest eight, active
    /// interactions, and recovery-held sessions remain protected. Eviction is
    /// committed only after the new session is registered. Its result stays
    /// registered until collection, and its cleanup guard stays alive until
    /// native cleanup is confirmed.
    pub(crate) fn try_reserve(
        &self,
        owner: ProcessSessionOwner,
    ) -> Option<ProcessSessionReservation<'_>> {
        let mut sessions = self.sessions.lock().ok()?;
        if sessions.values().any(|process| {
            process.state.lock().map_or(true, |state| {
                state.forced_outcome == Some(ProcessOutcome::OutcomeUnknown)
                    && !process.cleanup_confirmed.load(Ordering::Acquire)
            })
        }) {
            return None;
        }
        sessions.retain(|_, process| {
            !process.terminal_settled.load(Ordering::Acquire)
                || process.active_interactions.load(Ordering::Acquire) != 0
        });
        let eviction_candidate =
            if sessions.len() + self.reserved.load(Ordering::Relaxed) >= MAX_SESSIONS {
                let candidates = sessions
                    .iter()
                    .map(|(process_id, process)| {
                        let state = process.state.lock().ok();
                        SessionEvictionCandidate {
                            process_id: *process_id,
                            last_used_sequence: process.last_used_sequence.load(Ordering::Acquire),
                            exit_and_streams_closed: process.handle.has_exited()
                                && state
                                    .as_ref()
                                    .is_some_and(|state| state.streams_closed == 2),
                            startup_pending: process.startup_pending.load(Ordering::Acquire),
                            active_interaction: process.active_interactions.load(Ordering::Acquire)
                                != 0,
                            recovery_held: state.as_ref().is_none_or(|state| {
                                state.forced_outcome == Some(ProcessOutcome::OutcomeUnknown)
                                    && !process.cleanup_confirmed.load(Ordering::Acquire)
                            }),
                            eviction_requested: process.eviction_requested.load(Ordering::Acquire)
                                || process.eviction_committed.load(Ordering::Acquire),
                        }
                    })
                    .collect::<Vec<_>>();
                select_session_eviction_candidate(candidates).and_then(|process_id| {
                    sessions.get(&process_id).and_then(|process| {
                        process
                            .eviction_requested
                            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                            .ok()
                            .map(|_| Arc::clone(process))
                    })
                })
            } else {
                None
            };
        self.reserved.fetch_add(1, Ordering::Relaxed);
        Some(ProcessSessionReservation {
            result_observer: None,
            startup_pending: false,
            registry: self,
            owner,
            eviction_candidate,
            eviction_committed: false,
        })
    }

    #[cfg(test)]
    pub(crate) fn insert(
        &self,
        spawned: SpawnedProcess,
        request: ProcessSessionInsert,
    ) -> Result<i32, ProcessSessionInsertError> {
        self.insert_inner(spawned, request, None, None)
    }

    #[cfg(test)]
    fn insert_with_stdin_writer(
        &self,
        spawned: SpawnedProcess,
        request: ProcessSessionInsert,
        stdin_writer: tokio::sync::mpsc::Sender<Vec<u8>>,
    ) -> Result<i32, ProcessSessionInsertError> {
        self.insert_inner(spawned, request, Some(stdin_writer), None)
    }

    fn insert_inner(
        &self,
        spawned: SpawnedProcess,
        request: ProcessSessionInsert,
        stdin_writer_override: Option<tokio::sync::mpsc::Sender<Vec<u8>>>,
        mut reservation: Option<ProcessSessionReservation<'_>>,
    ) -> Result<i32, ProcessSessionInsertError> {
        let ProcessSessionInsert {
            owner,
            profile,
            run_id,
            output_limit,
            timeout,
            cancelled,
            cleanup_probe,
            finalizer,
            sandbox_evidence,
            guard,
        } = request;
        let handle = Arc::new(spawned.session);
        let stdin_writer = stdin_writer_override.unwrap_or_else(|| handle.writer_sender());
        let mut sessions = match self.sessions.lock() {
            Ok(sessions) => sessions,
            Err(_) => {
                return Err(terminate_unregistered_process(
                    Arc::clone(&handle),
                    cleanup_probe,
                    guard,
                ));
            }
        };
        // Keep a defensive check for violated ownership or capacity
        // invariants, including direct test insertion without a reservation.
        if reservation
            .as_ref()
            .is_some_and(|slot| !std::ptr::eq(slot.registry, self) || slot.owner != owner)
        {
            return Err(terminate_unregistered_process(
                Arc::clone(&handle),
                cleanup_probe,
                guard,
            ));
        }
        let process_id = loop {
            let candidate = NEXT_PROCESS_ID.fetch_add(1, Ordering::Relaxed);
            if candidate > 0 && !sessions.contains_key(&candidate) {
                break candidate;
            }
            if candidate <= 0 {
                NEXT_PROCESS_ID.store(1_000, Ordering::Relaxed);
            }
        };

        let process = Arc::new(ManagedProcess {
            startup_pending: AtomicBool::new(
                reservation
                    .as_ref()
                    .is_some_and(|slot| slot.startup_pending),
            ),
            retained_background: AtomicBool::new(false),
            last_used_sequence: AtomicU64::new(self.next_access_sequence()),
            active_interactions: AtomicUsize::new(0),
            eviction_requested: AtomicBool::new(false),
            eviction_committed: AtomicBool::new(false),
            terminal_settled: AtomicBool::new(false),
            process_id,
            owner,
            profile,
            run_id,
            output_limit,
            started: Instant::now(),
            deadline: timeout.and_then(|timeout| Instant::now().checked_add(timeout)),
            cancellation: cancelled,
            cleanup_probe,
            cleanup_confirmed: AtomicBool::new(false),
            finalizer,
            result_observer: reservation
                .as_ref()
                .and_then(|slot| slot.result_observer.clone()),
            sandbox_evidence: Mutex::new(sandbox_evidence),
            handle,
            stdin_writer: Mutex::new(Some(stdin_writer)),
            state: Mutex::new(SessionOutput::new(output_limit)),
            poll_lock: Mutex::new(()),
            _guard: Mutex::new(guard),
            changed: Condvar::new(),
        });
        let output = Arc::clone(&process);
        if self
            .spawn_worker(format!("rejentt-exec-{process_id}-stdout"), move || {
                collect_output(spawned.stdout_rx, ProcessOutputStream::Stdout, output)
            })
            .is_err()
        {
            return Err(terminate_managed_process(&process));
        }
        let output = Arc::clone(&process);
        if self
            .spawn_worker(format!("rejentt-exec-{process_id}-stderr"), move || {
                collect_output(spawned.stderr_rx, ProcessOutputStream::Stderr, output)
            })
            .is_err()
        {
            return Err(terminate_managed_process(&process));
        }

        let watched = Arc::clone(&process);
        if self
            .spawn_worker(format!("rejentt-exec-{process_id}-watch"), move || {
                watch_process(watched)
            })
            .is_err()
        {
            return Err(terminate_managed_process(&process));
        }
        sessions.insert(process_id, process);
        // Convert the reservation while admission is still locked. Capacity is
        // a soft target, so insertion always succeeds after a valid reservation.
        let eviction = reservation.as_mut().and_then(|slot| {
            let victim = slot.eviction_candidate.as_ref()?;
            let still_registered = sessions
                .get(&victim.process_id)
                .is_some_and(|current| Arc::ptr_eq(current, victim));
            if still_registered
                && victim.active_interactions.load(Ordering::Acquire) == 0
                && victim.eviction_requested.load(Ordering::Acquire)
            {
                victim.eviction_committed.store(true, Ordering::Release);
                slot.eviction_committed = true;
                Some(Arc::clone(victim))
            } else {
                victim.eviction_requested.store(false, Ordering::Release);
                slot.eviction_candidate = None;
                None
            }
        });
        // Keep the registry lock through revocation. A poll cannot pin the
        // committed victim in the interval before termination is requested.
        if let Some(victim) = eviction {
            victim.request_termination(ProcessOutcome::Cancelled);
        }
        drop(sessions);
        drop(reservation);
        Ok(process_id)
    }

    pub(crate) fn poll(
        &self,
        request: ProcessSessionPoll<'_>,
        observer: &mut dyn ProcessOutputObserver,
    ) -> Result<ProcessResult, ProcessOutcome> {
        self.poll_with_interaction_cancellation(request, observer, None)
    }

    pub(crate) fn poll_with_interaction_cancellation(
        &self,
        request: ProcessSessionPoll<'_>,
        observer: &mut dyn ProcessOutputObserver,
        interaction_cancelled: Option<&AtomicBool>,
    ) -> Result<ProcessResult, ProcessOutcome> {
        self.poll_with_owner_wait(request, observer, interaction_cancelled, None)
    }

    /// Service an optional host-owned interaction on the calling thread, even
    /// while the process produces no output. The callback must be bounded by its
    /// owner's cancellation and response deadline, and must not poll this same
    /// process recursively. It runs with only the per-session interaction lock,
    /// never the registry, stdin writer, or process-state lock.
    pub(crate) fn poll_with_owner_wait(
        &self,
        request: ProcessSessionPoll<'_>,
        observer: &mut dyn ProcessOutputObserver,
        interaction_cancelled: Option<&AtomicBool>,
        mut owner_wait: Option<&mut dyn FnMut() -> ControlFlow<()>>,
    ) -> Result<ProcessResult, ProcessOutcome> {
        let ProcessSessionPoll {
            process_id,
            owner,
            input,
            close_stdin,
            yield_time,
            max_output_tokens,
            initial_exec,
            empty_poll,
        } = request;
        let _interaction = self
            .pin_process(process_id, owner)
            .map_err(|_| ProcessOutcome::OutcomeUnknown)?
            .ok_or(ProcessOutcome::Denied)?;
        let process = Arc::clone(&_interaction.process);
        if process.startup_pending.load(Ordering::Acquire) {
            return Err(ProcessOutcome::Denied);
        }
        let _poll = process
            .poll_lock
            .lock()
            .map_err(|_| ProcessOutcome::OutcomeUnknown)?;
        // Pinned Codex rechecks the exact process entry after acquiring its
        // interaction lock. A preceding poll may have collected and removed
        // this terminal result. Do not let the retained Arc authorize input
        // or a second completion.
        if !self
            .sessions
            .lock()
            .map_err(|_| ProcessOutcome::OutcomeUnknown)?
            .get(&process_id)
            .is_some_and(|current| Arc::ptr_eq(current, &process))
        {
            return Err(ProcessOutcome::Denied);
        }

        let mut stdin_writer = process
            .stdin_writer
            .lock()
            .map_err(|_| ProcessOutcome::OutcomeUnknown)?;
        // Revocation preserves the old registry entry for settlement, not
        // permission to queue input. A timeout can request termination without
        // setting the task cancellation flag. Serialize that decision with a
        // nonblocking queue admission so a forced stop cannot accept new input.
        let state = process
            .state
            .lock()
            .map_err(|_| ProcessOutcome::OutcomeUnknown)?;
        let interaction_interrupted = process.cancellation.load(Ordering::SeqCst)
            || interaction_cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst))
            || state.forced_outcome.is_some()
            || state.retention_expired(Instant::now())
            || process.handle.has_exited();
        let (stdin_write_queued, stdin_write_rejection) = if interaction_interrupted {
            (input.filter(|bytes| !bytes.is_empty()).map(|_| false), None)
        } else {
            queue_stdin_input(stdin_writer.as_ref(), input)
        };
        // EOF follows an accepted write, never a rejected write that the caller can retry.
        if close_stdin && !interaction_interrupted && stdin_write_queued != Some(false) {
            process.handle.close_stdin();
            stdin_writer.take();
        }
        drop(state);
        drop(stdin_writer);

        let min_wait = if empty_poll {
            MIN_EMPTY_POLL_TIME
        } else {
            MIN_YIELD_TIME
        };
        let max_wait = if empty_poll {
            MAX_EMPTY_POLL_TIME
        } else {
            MAX_YIELD_TIME
        };
        let mut requested_wait = yield_time.unwrap_or(DEFAULT_YIELD_TIME);
        if cfg!(windows) && initial_exec {
            requested_wait = requested_wait.max(WINDOWS_INITIAL_YIELD_FLOOR);
        }
        let wait = requested_wait.clamp(min_wait, max_wait);
        let deadline = Instant::now() + wait;
        let mut output_delivery = ProcessOutputDelivery::new(process.run_id, Some(observer));
        let mut collected = StreamOutputBuffer::new(process.output_limit);
        loop {
            if interaction_cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst))
                && !process.handle.has_exited()
            {
                process.request_termination(ProcessOutcome::Cancelled);
            }
            let mut state = process
                .state
                .lock()
                .map_err(|_| ProcessOutcome::OutcomeUnknown)?;
            let pending = std::mem::replace(
                &mut state.pending,
                StreamOutputBuffer::new(process.output_limit),
            );
            // The per-session poll lock still serializes observer delivery, but
            // the collector and lifetime watchdog must not wait for a frontend
            // callback before draining pipes or requesting native termination.
            drop(state);
            let delivered = pending.deliver_to(|stream, bytes| {
                matches!(
                    output_delivery.deliver(stream, bytes),
                    Ok(ControlFlow::Continue(()))
                )
            });
            collected.push_buffer(pending);
            if !delivered {
                process.request_termination(ProcessOutcome::Cancelled);
            }

            let state = process
                .state
                .lock()
                .map_err(|_| ProcessOutcome::OutcomeUnknown)?;
            let completed = state.streams_closed == 2 && process.handle.has_exited();
            // A completed process may have produced more output while the
            // observer was blocked. Drain that final bounded buffer before
            // removing the session; a live session can keep it for its next poll.
            if completed
                && (state.pending.retained_bytes() != 0 || state.pending.omitted_bytes != 0)
            {
                drop(state);
                continue;
            }
            if completed || Instant::now() >= deadline {
                let mut result =
                    process.snapshot(&state, collected, output_delivery.observer_panicked());
                result.stdin_write_queued = stdin_write_queued;
                if let Some(rejection) = stdin_write_rejection {
                    result.diagnostic = Some(match result.diagnostic.take() {
                        Some(previous) => format!("{previous}; {rejection}"),
                        None => rejection.to_owned(),
                    });
                }
                drop(state);
                apply_output_token_budget(
                    &mut result,
                    max_output_tokens.unwrap_or(DEFAULT_MAX_OUTPUT_TOKENS),
                );
                if completed && result.cleanup_confirmed {
                    process.terminal_settled.store(true, Ordering::Release);
                    if let Ok(mut sessions) = self.sessions.lock() {
                        if sessions
                            .get(&process_id)
                            .is_some_and(|current| Arc::ptr_eq(current, &process))
                        {
                            sessions.remove(&process_id);
                        }
                    }
                    process.release_guard();
                } else if completed || result.outcome != ProcessOutcome::Running {
                    // Neither exited pipes nor a forced terminal outcome proves
                    // native containment cleanup. Keep the exact owned handle
                    // and workspace lease until the host can verify cleanup.
                    process.request_termination(ProcessOutcome::OutcomeUnknown);
                    result.outcome = ProcessOutcome::OutcomeUnknown;
                    result.session_id = None;
                    result.recovery_hold = true;
                    result.diagnostic = Some(
                        if completed {
                            "process exited but native cleanup could not be confirmed; session held for recovery"
                        } else {
                            "process termination requested but native cleanup could not be confirmed; session held for recovery"
                        }
                        .into(),
                    );
                }
                return Ok(result);
            }

            let can_service_owner = state.forced_outcome.is_none()
                && !process.handle.has_exited()
                && !process.cancellation.load(Ordering::SeqCst)
                && !interaction_cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst));
            let state = if can_service_owner && owner_wait.is_some() {
                drop(state);
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    // Only this exact poll owns the host callback.
                    owner_wait.as_mut().expect("checked owner wait hook")()
                }));
                match result {
                    Ok(ControlFlow::Continue(())) => {}
                    Ok(ControlFlow::Break(())) => {
                        owner_wait = None;
                        process.request_termination(ProcessOutcome::Cancelled);
                    }
                    Err(_) => {
                        owner_wait = None;
                        process.request_termination(ProcessOutcome::OutcomeUnknown);
                        if let Ok(mut state) = process.state.lock() {
                            state.diagnostic = Some("owner wait callback panicked".into());
                        }
                    }
                }
                if interaction_cancelled.is_some_and(|flag| flag.load(Ordering::SeqCst))
                    && !process.handle.has_exited()
                {
                    process.request_termination(ProcessOutcome::Cancelled);
                }
                process
                    .state
                    .lock()
                    .map_err(|_| ProcessOutcome::OutcomeUnknown)?
            } else {
                state
            };
            let remaining = deadline.saturating_duration_since(Instant::now());
            let timeout = remaining.min(POLL_INTERVAL);
            let waited = process.changed.wait_timeout(state, timeout);
            if waited.is_err() {
                return Err(ProcessOutcome::OutcomeUnknown);
            }
        }
    }

    /// A direct one-shot caller has no resumable session to return. Give
    /// the exact terminating process the existing bounded cleanup settlement
    /// before that caller drops its local registry. Preserve the already
    /// delivered result bytes; only verified cleanup can clear the hold.
    #[cfg(any(windows, test))]
    pub(crate) fn settle_unconfirmed_one_shot(
        &self,
        process_id: i32,
        owner: ProcessSessionOwner,
        mut result: ProcessResult,
    ) -> ProcessResult {
        if result.outcome == ProcessOutcome::Running || result.cleanup_confirmed {
            return result;
        }
        result.outcome = ProcessOutcome::OutcomeUnknown;
        result.recovery_hold = true;
        result.session_id = None;
        let Some(interaction) = self
            .pin_process(process_id, owner)
            .ok()
            .flatten()
            .filter(|interaction| interaction.process.run_id == result.run_id)
        else {
            return result;
        };
        let Ok(mut settled) = self.settle_selected(vec![interaction]) else {
            return result;
        };
        let Some((_, mut terminal)) = settled.pop() else {
            return result;
        };
        // An earlier unconfirmed terminal result must not become success.
        // The original forced timeout/cancellation may become known once
        // the same child and its native containment are proven settled.
        if matches!(terminal.outcome, ProcessOutcome::Exited(_)) {
            terminal.outcome = ProcessOutcome::OutcomeUnknown;
        }
        if terminal.output_bytes <= result.output_limit.saturating_sub(result.output_bytes) {
            terminal.stdout.insert_str(0, &result.stdout);
            terminal.stderr.insert_str(0, &result.stderr);
            if let Some(previous) = result.combined_output {
                terminal.combined_output =
                    Some(previous + terminal.combined_output.as_deref().unwrap_or_default());
            }
            terminal.output_bytes = terminal.output_bytes.saturating_add(result.output_bytes);
        } else {
            // The previous poll already retained/delivered these bytes. Do
            // not exceed its output ceiling to append a late cleanup chunk
            // or silently present the omitted suffix as complete.
            terminal.stdout = result.stdout;
            terminal.stderr = result.stderr;
            terminal.combined_output = result.combined_output;
            terminal.output_bytes = result.output_bytes;
            terminal.truncated = true;
        }
        terminal.truncated |= result.truncated;
        terminal.stdin_write_queued = result.stdin_write_queued;
        apply_output_token_budget(&mut terminal, DEFAULT_MAX_OUTPUT_TOKENS);
        terminal
    }

    /// Finish only the process handles owned by a closing task turn. The
    /// retained chat cannot transfer a previous task/turn's authorization to
    /// the next turn. Keep naturally exited results; terminate running handles
    /// and retain their bounded terminal evidence. A single deadline bounds
    /// the entire cleanup batch, and unconfirmed entries are never removed.
    pub(crate) fn settle_turn(
        &self,
        task_id: Uuid,
        turn_id: Uuid,
    ) -> Result<Vec<ProcessResult>, &'static str> {
        let processes: Vec<_> = {
            let sessions = self
                .sessions
                .lock()
                .map_err(|_| "process session registry unavailable")?;
            sessions
                .values()
                .filter(|process| {
                    process.owner.task_id == task_id && process.owner.turn_id == turn_id
                })
                .map(|process| {
                    process
                        .last_used_sequence
                        .store(self.next_access_sequence(), Ordering::Release);
                    ProcessInteractionPin::new(Arc::clone(process))
                })
                .collect()
        };
        self.settle_selected(processes)
            .map(|results| results.into_iter().map(|(_, result)| result).collect())
    }

    fn settle_selected(
        &self,
        processes: Vec<ProcessInteractionPin>,
    ) -> Result<Vec<(ProcessSessionOwner, ProcessResult)>, &'static str> {
        for interaction in &processes {
            let process = &interaction.process;
            // An exited leader can still own descendants holding the output
            // pipes. Preserve its observed exit while revoking the group until
            // cleanup is confirmed.
            process.request_termination(ProcessOutcome::Cancelled);
        }
        let deadline = Instant::now() + SESSION_SETUP_CLEANUP_TIMEOUT;
        let mut results = Vec::with_capacity(processes.len());
        for interaction in processes {
            let process = Arc::clone(&interaction.process);
            let _pin = interaction;
            // Host turn dispatch is synchronous. Still serialize against any
            // retained interaction rather than draining the same bytes twice.
            let _interaction = process
                .poll_lock
                .lock()
                .map_err(|_| "process interaction unavailable")?;
            let mut state = process
                .state
                .lock()
                .map_err(|_| "process output unavailable")?;
            loop {
                let exited = process.handle.has_exited();
                if exited && state.streams_closed == 2 && process.confirm_cleanup() {
                    break;
                }
                let wait = deadline
                    .saturating_duration_since(Instant::now())
                    .min(POLL_INTERVAL);
                if wait.is_zero() {
                    break;
                }
                state = process
                    .changed
                    .wait_timeout(state, wait)
                    .map_err(|_| "process cleanup wait unavailable")?
                    .0;
            }
            let pending = std::mem::replace(
                &mut state.pending,
                StreamOutputBuffer::new(process.output_limit),
            );
            let mut result = process.snapshot(&state, pending, false);
            drop(state);
            if result.cleanup_confirmed {
                process.terminal_settled.store(true, Ordering::Release);
                let mut sessions = self
                    .sessions
                    .lock()
                    .map_err(|_| "process session registry unavailable")?;
                if sessions
                    .get(&process.process_id)
                    .is_some_and(|current| Arc::ptr_eq(current, &process))
                {
                    sessions.remove(&process.process_id);
                }
            } else {
                // The previous owner cannot accept input after the turn
                // closes. Hold the live registry entry and its guard, and
                // report failure rather than claiming successful completion.
                process.request_termination(ProcessOutcome::OutcomeUnknown);
                result.outcome = ProcessOutcome::OutcomeUnknown;
                result.session_id = None;
                result.recovery_hold = true;
                result.diagnostic = Some("closing retained turn could not confirm process cleanup; session held for recovery".into());
            }
            apply_output_token_budget(&mut result, DEFAULT_MAX_OUTPUT_TOKENS);
            results.push((process.owner, result));
        }
        Ok(results)
    }

    // Retention is an explicit host decision; the immutable original owner and
    // actual execution profile are never replaced by a subsequent task.
    pub(crate) fn retain_turn(
        &self,
        owner: ProcessSessionOwner,
        profile: ProcessExecutionProfile,
        lifetime: Option<Duration>,
    ) -> Result<bool, &'static str> {
        let sessions = self
            .sessions
            .lock()
            .map_err(|_| "process registry unavailable")?;
        let matching: Vec<_> = sessions
            .values()
            .filter(|process| {
                process.owner.task_id == owner.task_id && process.owner.turn_id == owner.turn_id
            })
            .collect();
        if matching.iter().any(|process| {
            process.owner != owner
                || process.profile != profile
                || process.cancellation.load(Ordering::SeqCst)
                || !process.can_retain()
        }) {
            return Ok(false);
        }
        let now = Instant::now();
        for process in matching {
            let mut state = process
                .state
                .lock()
                .map_err(|_| "process state unavailable")?;
            // A repeated retention request cannot start a new lease.
            state.retained_at.get_or_insert(now);
            if let Some(lifetime) = lifetime {
                state.tighten_retention(lifetime, now);
            }
            process.retained_background.store(true, Ordering::Release);
        }
        Ok(true)
    }

    /// Shorten existing retention leases from their original admission instant.
    /// Never restart the lease when policy changes or a later turn resumes.
    pub(crate) fn tighten_background_lifetime(
        &self,
        lifetime: Duration,
    ) -> Result<(), &'static str> {
        let sessions = self
            .sessions
            .lock()
            .map_err(|_| "process registry unavailable")?;
        let now = Instant::now();
        for process in sessions
            .values()
            .filter(|p| p.retained_background.load(Ordering::Acquire))
        {
            let mut state = process
                .state
                .lock()
                .map_err(|_| "process state unavailable")?;
            state.tighten_retention(lifetime, now);
        }
        Ok(())
    }

    /// Native qualification only: observe watchdog expiry without any process
    /// I/O poll, then consume the real terminal result from the original registry.
    #[cfg(test)]
    pub(crate) fn verify_native_retention_expiry(
        &self,
        owner: ProcessSessionOwner,
        started: ProcessResult,
        backend: rejentt_sandbox::SandboxBackend,
    ) -> Result<(), String> {
        let id = started
            .session_id
            .ok_or_else(|| format!("native lease missing handle: {started:?}"))?;
        if started.outcome != ProcessOutcome::Running
            || started.sandbox_evidence.as_ref().and_then(|e| e.backend()) != Some(backend)
        {
            return Err(format!("native lease missing running backend: {started:?}"));
        }
        if !self.retain_turn(owner, started.profile, Some(Duration::from_millis(100)))? {
            return Err("native lease retention denied".into());
        }
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let entries = self.background_state()?;
            let entry = entries
                .iter()
                .find(|entry| entry.process_id == id && entry.owner == owner)
                .ok_or("native lease lost its original owner before settlement")?;
            if entry.cleanup_confirmed {
                break;
            }
            if Instant::now() >= deadline {
                return Err("idle native lease did not confirm cleanup".into());
            }
            std::thread::sleep(POLL_INTERVAL);
        }
        let results = self.settle_background(Some(id))?;
        if results.len() != 1 || results[0].0 != owner {
            return Err("native lease did not settle exactly once for its owner".into());
        }
        let result = &results[0].1;
        if result.outcome != ProcessOutcome::TimedOut
            || !result.cleanup_confirmed
            || result.recovery_hold
            || result.session_id.is_some()
            || result.sandbox_evidence.as_ref().and_then(|e| e.backend()) != Some(backend)
            || !self.background_state()?.is_empty()
        {
            return Err(format!("native lease expiry or cleanup failed: {result:?}"));
        }
        Ok(())
    }

    pub(crate) fn background_state(&self) -> Result<Vec<BackgroundProcessState>, &'static str> {
        let sessions = self
            .sessions
            .lock()
            .map_err(|_| "process registry unavailable")?;
        let mut entries: Vec<_> = sessions
            .values()
            .filter(|process| process.retained_background.load(Ordering::Acquire))
            .map(|process| BackgroundProcessState {
                process_id: process.process_id,
                run_id: process.run_id,
                owner: process.owner,
                profile: process.profile,
                exited: process.handle.has_exited(),
                cleanup_confirmed: process.cleanup_confirmed.load(Ordering::Acquire),
                interaction_allowed: process.can_retain(),
            })
            .collect();
        entries.sort_unstable_by_key(|entry| entry.process_id);
        Ok(entries)
    }

    pub(crate) fn settle_background(
        &self,
        process_id: Option<i32>,
    ) -> Result<Vec<(ProcessSessionOwner, ProcessResult)>, &'static str> {
        let processes = {
            let sessions = self
                .sessions
                .lock()
                .map_err(|_| "process registry unavailable")?;
            sessions
                .values()
                .filter(|process| {
                    process.retained_background.load(Ordering::Acquire)
                        && process_id.is_none_or(|id| id == process.process_id)
                })
                .map(|process| {
                    process
                        .last_used_sequence
                        .store(self.next_access_sequence(), Ordering::Release);
                    ProcessInteractionPin::new(Arc::clone(process))
                })
                .collect()
        };
        self.settle_selected(processes)
    }

    pub(crate) fn has_unsettled_nonbackground(&self) -> bool {
        self.sessions.lock().map_or(true, |sessions| {
            sessions.values().any(|process| {
                !process.retained_background.load(Ordering::Acquire) || !process.can_retain()
            })
        })
    }

    pub(crate) fn has_unsettled(&self) -> bool {
        self.sessions
            .lock()
            .map_or(true, |sessions| !sessions.is_empty())
    }

    /// Revocation is not settlement. Preserve the exact live handle, bounded
    /// output and cleanup guard until the retained owner collects evidence.
    pub(crate) fn cancel_task_preserving_results(&self, task_id: Uuid) -> Result<(), &'static str> {
        let processes: Vec<_> = self
            .sessions
            .lock()
            .map_err(|_| "process registry unavailable")?
            .values()
            .filter(|process| process.owner.task_id == task_id)
            .cloned()
            .collect();
        for process in processes {
            process.request_termination(ProcessOutcome::Cancelled);
        }
        Ok(())
    }

    pub(crate) fn terminate(
        &self,
        process_id: i32,
        owner: ProcessSessionOwner,
        outcome: ProcessOutcome,
    ) -> bool {
        let process = self
            .sessions
            .lock()
            .ok()
            .and_then(|sessions| sessions.get(&process_id).cloned());
        let Some(process) = process.filter(|process| process.owner == owner) else {
            return false;
        };
        process.request_termination(outcome);
        true
    }

    /// Publish only the exact still-authorized pending startup after host ACK.
    #[cfg(target_os = "linux")]
    pub(crate) fn confirm_startup(&self, id: i32, owner: ProcessSessionOwner) -> bool {
        let Ok(sessions) = self.sessions.lock() else {
            return false;
        };
        sessions.get(&id).is_some_and(|process| {
            process.owner == owner
                && !process.cancellation.load(Ordering::SeqCst)
                && process.state.lock().is_ok_and(|state| {
                    state.forced_outcome.is_none()
                        && process
                            .startup_pending
                            .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
                            .is_ok()
                })
        })
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn settle_startup_result(&self, id: i32, owner: ProcessSessionOwner) -> Option<ProcessResult> {
        let interaction = self.pin_process(id, owner).ok().flatten()?;
        self.settle_selected(vec![interaction])
            .ok()?
            .into_iter()
            .next()
            .map(|(_, result)| result)
    }

    /// No model-visible handle is returned for denied or unconfirmed native setup.
    #[cfg(target_os = "linux")]
    pub(crate) fn settle_failed_network_startup(
        &self,
        id: i32,
        owner: ProcessSessionOwner,
    ) -> Option<ProcessResult> {
        self.settle_startup_result(id, owner)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn settle_failed_startup(&self, id: i32, owner: ProcessSessionOwner) -> bool {
        self.settle_startup_result(id, owner)
            .is_some_and(|result| result.cleanup_confirmed)
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn set_sandbox_evidence(
        &self,
        process_id: i32,
        owner: ProcessSessionOwner,
        evidence: rejentt_sandbox::SandboxIsolationEvidence,
    ) -> bool {
        let process = self
            .sessions
            .lock()
            .ok()
            .and_then(|sessions| sessions.get(&process_id).cloned());
        let Some(process) = process.filter(|process| process.owner == owner) else {
            return false;
        };
        let updated = process
            .sandbox_evidence
            .lock()
            .map(|mut stored| *stored = Some(evidence))
            .is_ok();
        updated
    }
}

impl Drop for ProcessSessionRegistry {
    fn drop(&mut self) {
        let sessions = self
            .sessions
            .get_mut()
            .map(|sessions| std::mem::take(sessions).into_values().collect::<Vec<_>>())
            .unwrap_or_default();
        for process in sessions {
            process.request_termination(ProcessOutcome::Cancelled);
        }
    }
}

fn terminate_managed_process(process: &Arc<ManagedProcess>) -> ProcessSessionInsertError {
    process.request_termination(ProcessOutcome::OutcomeUnknown);
    let guard = process.take_guard();
    terminate_unregistered_process(
        Arc::clone(&process.handle),
        Arc::clone(&process.cleanup_probe),
        guard,
    )
}

fn terminate_unregistered_process(
    handle: Arc<ProcessHandle>,
    cleanup_probe: ProcessSessionCleanupProbe,
    guard: Option<Box<dyn Send>>,
) -> ProcessSessionInsertError {
    handle.request_terminate();
    let deadline = Instant::now() + SESSION_SETUP_CLEANUP_TIMEOUT;
    let cleanup_confirmed = loop {
        if handle.has_exited()
            && std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cleanup_probe()))
                .unwrap_or(false)
        {
            break true;
        }
        if Instant::now() >= deadline {
            break false;
        }
        thread::sleep(POLL_INTERVAL);
    };
    if !cleanup_confirmed {
        if let Some(guard) = guard {
            // Keep the workspace lease fail-closed if a child could not be proven gone.
            std::mem::forget(guard);
        }
    }
    ProcessSessionInsertError {
        // Registration receives an already-launched process. Even proven
        // teardown cannot undo workspace effects that preceded registration.
        outcome: ProcessOutcome::OutcomeUnknown,
        cleanup_confirmed,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct BackgroundProcessState {
    pub process_id: i32,
    pub run_id: Uuid,
    pub owner: ProcessSessionOwner,
    pub profile: ProcessExecutionProfile,
    pub exited: bool,
    pub cleanup_confirmed: bool,
    pub interaction_allowed: bool,
}

struct ManagedProcess {
    startup_pending: AtomicBool,
    retained_background: AtomicBool,
    last_used_sequence: AtomicU64,
    active_interactions: AtomicUsize,
    eviction_requested: AtomicBool,
    eviction_committed: AtomicBool,
    terminal_settled: AtomicBool,
    process_id: i32,
    owner: ProcessSessionOwner,
    profile: ProcessExecutionProfile,
    run_id: Uuid,
    output_limit: usize,
    started: Instant,
    deadline: Option<Instant>,
    cancellation: Arc<std::sync::atomic::AtomicBool>,
    cleanup_probe: ProcessSessionCleanupProbe,
    cleanup_confirmed: AtomicBool,
    finalizer: Option<ProcessSessionFinalizer>,
    result_observer: Option<ProcessSessionFinalizer>,
    sandbox_evidence: Mutex<Option<rejentt_sandbox::SandboxIsolationEvidence>>,
    handle: Arc<ProcessHandle>,
    stdin_writer: Mutex<Option<tokio::sync::mpsc::Sender<Vec<u8>>>>,
    state: Mutex<SessionOutput>,
    poll_lock: Mutex<()>,
    _guard: Mutex<Option<Box<dyn Send>>>,
    changed: Condvar,
}

impl std::fmt::Debug for ManagedProcess {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ManagedProcess")
            .field("process_id", &self.process_id)
            .field("owner", &self.owner)
            .field("profile", &self.profile)
            .finish_non_exhaustive()
    }
}

struct SessionOutput {
    pending: StreamOutputBuffer,
    streams_closed: usize,
    retained_at: Option<Instant>,
    retention_deadline: Option<Instant>,
    forced_outcome: Option<ProcessOutcome>,
    diagnostic: Option<String>,
}

#[derive(Clone, Debug)]
struct StreamOutputBuffer {
    limit: usize,
    head: Vec<TaggedOutputByte>,
    tail: VecDeque<TaggedOutputByte>,
    head_bytes: usize,
    tail_bytes: usize,
    omitted_bytes: usize,
}

#[derive(Clone, Copy, Debug)]
struct TaggedOutputByte {
    stream: ProcessOutputStream,
    byte: u8,
}

impl StreamOutputBuffer {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            head: Vec::new(),
            tail: VecDeque::new(),
            head_bytes: 0,
            tail_bytes: 0,
            omitted_bytes: 0,
        }
    }

    fn head_limit(&self) -> usize {
        self.limit / 2
    }

    fn tail_limit(&self) -> usize {
        self.limit.saturating_sub(self.head_limit())
    }

    fn retained_bytes(&self) -> usize {
        self.head_bytes.saturating_add(self.tail_bytes)
    }

    fn deliver_to(&self, mut deliver: impl FnMut(ProcessOutputStream, &[u8]) -> bool) -> bool {
        let mut current_stream = None;
        let mut current_bytes = Vec::new();
        for tagged in self.head.iter().chain(self.tail.iter()) {
            if current_stream.is_some_and(|stream| stream != tagged.stream)
                || current_bytes.len() == rejentt_sandbox::MAX_PROCESS_OUTPUT_CHUNK_BYTES
            {
                if !deliver(current_stream.expect("stream is present"), &current_bytes) {
                    return false;
                }
                current_bytes.clear();
            }
            current_stream = Some(tagged.stream);
            current_bytes.push(tagged.byte);
        }
        current_stream.is_none_or(|stream| deliver(stream, &current_bytes))
    }

    fn push_chunk(&mut self, stream: ProcessOutputStream, bytes: &[u8]) {
        let remaining_head = self.head_limit().saturating_sub(self.head_bytes);
        let head_len = remaining_head.min(bytes.len());
        self.push_bytes_to_head(stream, &bytes[..head_len]);
        self.push_bytes_to_tail(stream, &bytes[head_len..]);
    }

    fn push_buffer(&mut self, buffer: Self) {
        self.omitted_bytes = self.omitted_bytes.saturating_add(buffer.omitted_bytes);
        for tagged in buffer.head.iter().chain(buffer.tail.iter()) {
            self.push_tagged(*tagged);
        }
    }

    fn push_bytes_to_head(&mut self, stream: ProcessOutputStream, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        self.head.extend(
            bytes
                .iter()
                .copied()
                .map(|byte| TaggedOutputByte { stream, byte }),
        );
        self.head_bytes = self.head_bytes.saturating_add(bytes.len());
    }

    fn push_bytes_to_tail(&mut self, stream: ProcessOutputStream, mut bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let excess = bytes
            .len()
            .saturating_sub(self.tail_limit().saturating_sub(self.tail_bytes));
        self.omitted_bytes = self.omitted_bytes.saturating_add(excess);
        let mut discard = excess;
        while discard > 0 {
            let Some(_) = self.tail.pop_front() else {
                bytes = &bytes[discard.min(bytes.len())..];
                break;
            };
            self.tail_bytes = self.tail_bytes.saturating_sub(1);
            discard = discard.saturating_sub(1);
        }
        if self.tail.len() < self.tail_limit() && !bytes.is_empty() {
            self.tail.extend(
                bytes
                    .iter()
                    .copied()
                    .map(|byte| TaggedOutputByte { stream, byte }),
            );
            self.tail_bytes = self.tail_bytes.saturating_add(bytes.len());
        }
    }

    fn push_tagged(&mut self, tagged: TaggedOutputByte) {
        if self.head_bytes < self.head_limit() {
            self.head.push(tagged);
            self.head_bytes += 1;
        } else if self.tail_limit() == 0 {
            self.omitted_bytes = self.omitted_bytes.saturating_add(1);
        } else {
            if self.tail_bytes == self.tail_limit() {
                self.tail.pop_front();
                self.omitted_bytes = self.omitted_bytes.saturating_add(1);
            } else {
                self.tail_bytes += 1;
            }
            self.tail.push_back(tagged);
        }
    }

    fn stream_bytes(&self, stream: ProcessOutputStream) -> Vec<u8> {
        let mut bytes = Vec::new();
        for tagged in self.head.iter().chain(self.tail.iter()) {
            if tagged.stream == stream {
                bytes.push(tagged.byte);
            }
        }
        bytes
    }

    fn combined_with_omission_marker(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.retained_bytes().saturating_add(64));
        for tagged in &self.head {
            bytes.push(tagged.byte);
        }
        if self.omitted_bytes > 0 {
            bytes.push(b'\n');
            bytes.extend_from_slice(
                format!("... {} bytes omitted ...", self.omitted_bytes).as_bytes(),
            );
            bytes.push(b'\n');
        }
        for tagged in &self.tail {
            bytes.push(tagged.byte);
        }
        bytes
    }
}

impl SessionOutput {
    fn new(output_limit: usize) -> Self {
        Self {
            pending: StreamOutputBuffer::new(output_limit),
            streams_closed: 0,
            retained_at: None,
            retention_deadline: None,
            forced_outcome: None,
            diagnostic: None,
        }
    }

    fn tighten_retention(&mut self, lifetime: Duration, now: Instant) {
        // Overflow or missing admission evidence cannot create an unlimited lease.
        let deadline = self
            .retained_at
            .and_then(|start| start.checked_add(lifetime))
            .unwrap_or(now);
        self.retention_deadline = Some(
            self.retention_deadline
                .map_or(deadline, |old| old.min(deadline)),
        );
    }

    fn retention_expired(&self, now: Instant) -> bool {
        self.retention_deadline
            .is_some_and(|deadline| now >= deadline)
    }
}

// Match Codex's bounded head/tail history while preserving which stream each retained byte came
// from. Output beyond the budget is omitted from the middle, not from the stable prefix.
fn retain_process_output(state: &mut SessionOutput, stream: ProcessOutputStream, bytes: &[u8]) {
    state.pending.push_chunk(stream, bytes);
}

fn collect_output(
    mut receiver: tokio::sync::mpsc::Receiver<Vec<u8>>,
    stream: ProcessOutputStream,
    process: Arc<ManagedProcess>,
) {
    while let Some(bytes) = receiver.blocking_recv() {
        let mut state = match process.state.lock() {
            Ok(state) => state,
            Err(_) => {
                process.handle.request_terminate();
                return;
            }
        };
        retain_process_output(&mut state, stream, &bytes);
        process.changed.notify_all();
    }
    if let Ok(mut state) = process.state.lock() {
        state.streams_closed += 1;
        process.changed.notify_all();
    }
}

fn apply_output_token_budget(result: &mut ProcessResult, max_tokens: usize) {
    let max_bytes = max_tokens.saturating_mul(4);
    if let Some(output) = result.combined_output.as_mut() {
        let (truncated_output, truncated) = truncate_output_middle(output, max_bytes);
        *output = truncated_output;
        result.truncated |= truncated;
    }
}

fn truncate_output_middle(text: &str, max_bytes: usize) -> (String, bool) {
    if text.len() <= max_bytes {
        return (text.to_owned(), false);
    }
    let left_budget = max_bytes / 2;
    let right_budget = max_bytes - left_budget;
    let mut prefix_end = left_budget.min(text.len());
    while !text.is_char_boundary(prefix_end) {
        prefix_end -= 1;
    }
    let mut suffix_start = text.len().saturating_sub(right_budget);
    while !text.is_char_boundary(suffix_start) {
        suffix_start += 1;
    }
    suffix_start = suffix_start.max(prefix_end);
    let removed_tokens = text.len().saturating_sub(max_bytes).saturating_add(3) / 4;
    (
        format!(
            "{}…{removed_tokens} tokens truncated…{}",
            &text[..prefix_end],
            &text[suffix_start..]
        ),
        true,
    )
}

fn watch_process(process: Arc<ManagedProcess>) {
    let mut exited_at = None;
    loop {
        let now = Instant::now();
        if process.cancellation.load(Ordering::SeqCst) {
            process.request_termination(ProcessOutcome::Cancelled);
        }
        if process.deadline.is_some_and(|deadline| now >= deadline)
            || (process.retained_background.load(Ordering::Acquire)
                && process
                    .state
                    .lock()
                    .map_or(true, |state| state.retention_expired(now)))
        {
            process.request_termination(ProcessOutcome::TimedOut);
        }
        if process.handle.has_exited() {
            let exited_at = exited_at.get_or_insert(now);
            let streams_closed = process
                .state
                .lock()
                .is_ok_and(|state| state.streams_closed == 2);
            if streams_closed {
                if !process.confirm_cleanup() {
                    process.request_termination(ProcessOutcome::OutcomeUnknown);
                    process.changed.notify_all();
                    thread::sleep(POLL_INTERVAL);
                    continue;
                }
                process.changed.notify_all();
                return;
            }
            if now.saturating_duration_since(*exited_at) >= CLEANUP_WAIT {
                process.request_termination(ProcessOutcome::OutcomeUnknown);
                process.changed.notify_all();
                return;
            }
        }
        thread::sleep(POLL_INTERVAL);
    }
}

impl ManagedProcess {
    fn can_retain(&self) -> bool {
        if self.startup_pending.load(Ordering::Acquire) {
            return false;
        }
        self.state.lock().is_ok_and(|state| {
            if self.cleanup_confirmed.load(Ordering::Acquire) {
                return true;
            }
            // Exit/EOF can become visible before the native cleanup
            // watchdog records its proof. Never transfer that terminal
            // pending state as an ordinarily resumable background handle.
            !self.handle.has_exited()
                && state.forced_outcome.is_none()
                && !state.retention_expired(Instant::now())
        })
    }

    fn confirm_cleanup(&self) -> bool {
        if self.cleanup_confirmed.load(Ordering::Acquire) {
            return true;
        }
        if !self.handle.has_exited()
            || !std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| (self.cleanup_probe)()))
                .unwrap_or(false)
        {
            return false;
        }
        // Full native cleanup was proved above. Retire the terminator before
        // publishing completion, so final handle drop cannot signal a reused
        // group. If disarming fails, keep the existing recovery contract.
        if !self.handle.disarm_termination_after_confirmed_cleanup() {
            return false;
        }
        self.cleanup_confirmed.store(true, Ordering::Release);
        self.release_guard();
        true
    }

    fn take_guard(&self) -> Option<Box<dyn Send>> {
        self._guard
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }

    fn release_guard(&self) {
        if let Ok(mut guard) = self._guard.lock() {
            guard.take();
        }
    }

    fn request_termination(&self, outcome: ProcessOutcome) {
        let natural_exit_observed = || {
            self.handle.has_exited()
                && matches!(
                    outcome,
                    ProcessOutcome::Cancelled | ProcessOutcome::TimedOut
                )
        };
        if self.cleanup_confirmed.load(Ordering::Acquire) {
            return;
        }
        if let Ok(mut state) = self.state.lock() {
            // Cancellation/timeout arriving after an observed natural exit
            // cannot rewrite its status. But until full cleanup is proved,
            // the exact owned terminator must still revoke the route and
            // stop descendants that may hold the output pipes open.
            if self.cleanup_confirmed.load(Ordering::Acquire) {
                return;
            }
            if !natural_exit_observed() {
                state.forced_outcome.get_or_insert(outcome);
            }
            self.changed.notify_all();
        }
        if !self.cleanup_confirmed.load(Ordering::Acquire) {
            self.handle.request_terminate();
        }
    }

    fn snapshot(
        &self,
        state: &SessionOutput,
        output: StreamOutputBuffer,
        observer_panicked: bool,
    ) -> ProcessResult {
        let completed = state.streams_closed == 2 && self.handle.has_exited();
        let outcome = if observer_panicked {
            ProcessOutcome::OutcomeUnknown
        } else if let Some(outcome) = state.forced_outcome {
            outcome
        } else if completed {
            ProcessOutcome::Exited(self.handle.exit_code().unwrap_or(-1))
        } else {
            ProcessOutcome::Running
        };
        let stdout = output.stream_bytes(ProcessOutputStream::Stdout);
        let stderr = output.stream_bytes(ProcessOutputStream::Stderr);
        let combined_output =
            String::from_utf8_lossy(&output.combined_with_omission_marker()).into_owned();
        let output_truncated = output.omitted_bytes > 0;
        let mut result = if outcome == ProcessOutcome::Running {
            ProcessResult::running(
                self.process_id,
                self.profile,
                String::from_utf8_lossy(&stdout).into_owned(),
                String::from_utf8_lossy(&stderr).into_owned(),
                self.output_limit,
                self.started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64,
                output_truncated,
            )
        } else {
            let mut result = ProcessResult::empty_for_profile(outcome, self.profile);
            result.stdout = String::from_utf8_lossy(&stdout).into_owned();
            result.stderr = String::from_utf8_lossy(&stderr).into_owned();
            result.output_bytes = output.retained_bytes();
            result.output_limit = self.output_limit;
            result.elapsed_ms = self.started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
            result.truncated = output_truncated;
            result
        };
        result.combined_output = Some(combined_output);
        result.output_bytes = output.retained_bytes();
        result.truncated |= output_truncated;
        result.run_id = self.run_id;
        result.session_id = (outcome == ProcessOutcome::Running
            && !self.startup_pending.load(Ordering::Acquire))
        .then_some(self.process_id);
        result.cleanup_confirmed = completed && self.confirm_cleanup();
        result.sandbox_evidence = self
            .sandbox_evidence
            .lock()
            .ok()
            .and_then(|evidence| evidence.clone());
        result.diagnostic = state.diagnostic.clone();
        if let Some(observe) = &self.result_observer {
            observe(&mut result);
        }
        if completed {
            if let Some(finalizer) = &self.finalizer {
                finalizer(&mut result);
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::{
        apply_output_token_budget, queue_stdin_input, retain_process_output,
        select_session_eviction_candidate, truncate_output_middle, ManagedProcess,
        ProcessSessionInsert, ProcessSessionOwner, ProcessSessionPoll, ProcessSessionRegistry,
        SessionEvictionCandidate, SessionOutput, StreamOutputBuffer, MAX_SESSIONS,
        STDIN_BACKPRESSURE_DIAGNOSTIC, STDIN_CLOSED_DIAGNOSTIC,
    };
    use crate::contracts::process_execution::{ProcessExecutionProfile, ProcessOutcome};
    use rejentt_pty::spawn_from_std_child_blocking;
    use std::process::Stdio;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::Duration;
    use uuid::Uuid;

    #[cfg(target_os = "linux")]
    #[test]
    fn deferred_native_startup_blocks_stdin_and_retains_unconfirmed_cleanup() {
        use std::os::unix::process::CommandExt;
        for approve in [true, false] {
            let registry = ProcessSessionRegistry::default();
            let owner = ProcessSessionOwner {
                task_id: Uuid::new_v4(),
                turn_id: Uuid::new_v4(),
                generation: 1,
            };
            let mut command = std::process::Command::new("/bin/sh");
            command
                .args(["-c", "IFS= read -r input; printf 'received:%s' \"$input\""])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .process_group(0);
            let child = command.spawn().unwrap();
            let group = -(child.id() as i32);
            let spawned = spawn_from_std_child_blocking(
                child,
                // SAFETY: this fixture owns the child and its newly-created process group.
                Box::new(move || unsafe {
                    libc::kill(group, libc::SIGKILL);
                }),
                false,
            )
            .unwrap();
            let can_verify = Arc::new(AtomicBool::new(approve));
            let barrier = Arc::clone(&can_verify);
            let id = registry
                .try_reserve(owner)
                .unwrap()
                .defer_startup()
                .insert(
                    spawned,
                    ProcessSessionInsert {
                        owner,
                        profile: ProcessExecutionProfile::SandboxedExecCommandV1,
                        run_id: Uuid::new_v4(),
                        output_limit: 128,
                        timeout: None,
                        cancelled: Arc::new(AtomicBool::new(false)),
                        cleanup_probe: Arc::new(move || barrier.load(Ordering::Acquire)),
                        finalizer: None,
                        sandbox_evidence: None,
                        guard: None,
                    },
                )
                .unwrap();
            let poll = |input: &[u8]| {
                registry.poll(
                    ProcessSessionPoll {
                        process_id: id,
                        owner,
                        input: Some(input),
                        close_stdin: false,
                        yield_time: Some(Duration::from_secs(1)),
                        max_output_tokens: None,
                        initial_exec: false,
                        empty_poll: false,
                    },
                    &mut crate::tools::process::discard_process_output,
                )
            };
            assert!(!registry.contains(id, owner));
            assert!(matches!(poll(b"premature\n"), Err(ProcessOutcome::Denied)));
            if approve {
                assert!(registry.confirm_startup(id, owner));
                assert!(registry.contains(id, owner));
                let result = poll(b"approved\n").unwrap();
                assert_eq!(result.outcome, ProcessOutcome::Exited(0), "{result:?}");
                assert_eq!(result.stdout, "received:approved");
                assert!(result.cleanup_confirmed && !result.recovery_hold);
            } else {
                let result = registry.settle_failed_network_startup(id, owner).unwrap();
                assert!(
                    !result.cleanup_confirmed
                        && result.recovery_hold
                        && result.session_id.is_none(),
                    "{result:?}"
                );
                assert!(!registry.contains(id, owner));
                assert!(!registry.confirm_startup(id, owner));
                assert_eq!(registry.len(), 1);
                can_verify.store(true, Ordering::Release);
                let result = registry.settle_failed_network_startup(id, owner).unwrap();
                assert!(result.cleanup_confirmed && !result.recovery_hold);
                assert_eq!(registry.len(), 0);
            }
        }
    }

    #[test]
    fn retention_deadline_uses_original_admission_and_only_tightens() {
        let mut state = SessionOutput::new(64);
        let admitted = std::time::Instant::now();
        assert!(!state.retention_expired(admitted));
        state.retained_at = Some(admitted);
        state.tighten_retention(Duration::from_secs(10), admitted);
        let update = admitted + Duration::from_secs(5);
        assert!(!state.retention_expired(update));
        state.tighten_retention(Duration::from_secs(4), update);
        assert_eq!(
            state.retention_deadline,
            Some(admitted + Duration::from_secs(4))
        );
        assert!(state.retention_expired(update));
        state.tighten_retention(Duration::from_secs(40), update);
        assert_eq!(
            state.retention_deadline,
            Some(admitted + Duration::from_secs(4))
        );
        assert!(state.retention_expired(update));
    }

    #[test]
    fn concurrent_in_flight_reservations_can_exceed_the_soft_target() {
        let registry = ProcessSessionRegistry::default();
        let owner = ProcessSessionOwner {
            task_id: Uuid::new_v4(),
            turn_id: Uuid::new_v4(),
            generation: 1,
        };
        let ready = std::sync::Barrier::new(9);
        let release = std::sync::Barrier::new(9);
        let held = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    let slots: Vec<_> = (0..MAX_SESSIONS)
                        .filter_map(|_| registry.try_reserve(owner))
                        .collect();
                    held.fetch_add(slots.len(), Ordering::SeqCst);
                    ready.wait();
                    release.wait();
                    drop(slots);
                });
            }
            ready.wait();
            let total = held.load(Ordering::SeqCst);
            let extra_available = registry.try_reserve(owner).is_some();
            // Release workers before asserting, even if the invariant broke.
            release.wait();
            assert_eq!(total, MAX_SESSIONS * 8);
            assert!(extra_available);
        });
        let slots: Vec<_> = (0..MAX_SESSIONS)
            .map(|_| {
                registry
                    .try_reserve(owner)
                    .expect("soft target remains available")
            })
            .collect();
        assert!(registry.try_reserve(owner).is_some());
        drop(slots);
        assert!(registry.try_reserve(owner).is_some());
    }

    #[test]
    fn session_capacity_is_a_soft_target_when_every_slot_is_in_flight() {
        let registry = ProcessSessionRegistry::default();
        let owner = ProcessSessionOwner {
            task_id: Uuid::new_v4(),
            turn_id: Uuid::new_v4(),
            generation: 1,
        };
        let mut reservations = Vec::new();
        for _ in 0..=MAX_SESSIONS {
            reservations.push(
                registry
                    .try_reserve(owner)
                    .expect("in-flight work may temporarily exceed the soft session target"),
            );
        }
        assert_eq!(reservations.len(), MAX_SESSIONS + 1);
    }

    #[test]
    fn eviction_prefers_completed_sessions_then_the_oldest_unprotected_session() {
        let candidates = (1..=11).map(|process_id| SessionEvictionCandidate {
            process_id,
            last_used_sequence: process_id as u64,
            exit_and_streams_closed: process_id == 3,
            startup_pending: false,
            active_interaction: false,
            recovery_held: false,
            eviction_requested: false,
        });
        assert_eq!(select_session_eviction_candidate(candidates), Some(3));

        let candidates = (1..=11).map(|process_id| SessionEvictionCandidate {
            process_id,
            last_used_sequence: process_id as u64,
            exit_and_streams_closed: false,
            startup_pending: false,
            active_interaction: false,
            recovery_held: false,
            eviction_requested: false,
        });
        assert_eq!(select_session_eviction_candidate(candidates), Some(1));
    }

    #[test]
    fn eviction_preserves_active_interactions_and_recovery_held_sessions() {
        let candidates = (1..=10).map(|process_id| SessionEvictionCandidate {
            process_id,
            last_used_sequence: process_id as u64,
            exit_and_streams_closed: false,
            startup_pending: false,
            active_interaction: process_id == 1,
            recovery_held: process_id == 2,
            eviction_requested: false,
        });
        assert_eq!(select_session_eviction_candidate(candidates), None);
    }

    #[test]
    fn eviction_preserves_pending_native_startup() {
        let candidates = (1..=11).map(|process_id| SessionEvictionCandidate {
            process_id,
            last_used_sequence: process_id as u64,
            exit_and_streams_closed: false,
            startup_pending: process_id == 1,
            active_interaction: false,
            recovery_held: false,
            eviction_requested: false,
        });
        assert_eq!(select_session_eviction_candidate(candidates), Some(2));
    }

    #[cfg(unix)]
    #[test]
    fn interaction_cancels_pending_eviction_before_replacement_registration() {
        use std::os::unix::process::CommandExt;
        use std::time::Instant;

        let child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .expect("spawn tracked sleeping process");
        let process_id = child.id() as i32;
        let child_group = -(child.id() as i32);
        let spawned = spawn_from_std_child_blocking(
            child,
            Box::new(move || {
                // SAFETY: this fixture signals only the process group it created.
                unsafe { libc::kill(child_group, libc::SIGKILL) };
            }),
            false,
        )
        .expect("adapt tracked child");
        let handle = Arc::new(spawned.session);
        let owner = ProcessSessionOwner {
            task_id: Uuid::new_v4(),
            turn_id: Uuid::new_v4(),
            generation: 1,
        };
        let process = Arc::new(ManagedProcess {
            startup_pending: AtomicBool::new(false),
            retained_background: AtomicBool::new(false),
            last_used_sequence: AtomicU64::new(1),
            active_interactions: AtomicUsize::new(0),
            eviction_requested: AtomicBool::new(false),
            eviction_committed: AtomicBool::new(false),
            terminal_settled: AtomicBool::new(false),
            process_id,
            owner,
            profile: ProcessExecutionProfile::SandboxedExecCommandV1,
            run_id: Uuid::new_v4(),
            output_limit: 1024,
            started: Instant::now(),
            deadline: None,
            cancellation: Arc::new(AtomicBool::new(false)),
            cleanup_probe: Arc::new(|| true),
            cleanup_confirmed: AtomicBool::new(false),
            finalizer: None,
            result_observer: None,
            sandbox_evidence: Mutex::new(None),
            stdin_writer: Mutex::new(Some(handle.writer_sender())),
            handle: Arc::clone(&handle),
            state: Mutex::new(SessionOutput::new(1024)),
            poll_lock: Mutex::new(()),
            _guard: Mutex::new(None),
            changed: Condvar::new(),
        });
        drop(spawned.stdout_rx);
        drop(spawned.stderr_rx);

        let registry = ProcessSessionRegistry::default();
        registry
            .sessions
            .lock()
            .expect("lock session registry")
            .insert(process_id, Arc::clone(&process));
        process.eviction_requested.store(true, Ordering::Release);

        let interaction = registry
            .pin_process(process_id, owner)
            .expect("registry lock")
            .expect("owned process session");
        assert_eq!(process.active_interactions.load(Ordering::Acquire), 1);
        assert!(!process.eviction_requested.load(Ordering::Acquire));
        assert!(!process.eviction_committed.load(Ordering::Acquire));
        drop(interaction);

        handle.request_terminate();
        let deadline = Instant::now() + Duration::from_secs(2);
        while !handle.has_exited() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(handle.has_exited(), "fixture child cleanup was confirmed");
    }

    #[cfg(unix)]
    #[test]
    fn soft_target_eviction_terminates_lru_and_keeps_cleanup_until_settlement() {
        use std::os::unix::process::CommandExt;
        use std::time::Instant;

        fn spawn_sleeping_process() -> rejentt_pty::SpawnedProcess {
            let child = std::process::Command::new("/bin/sleep")
                .arg("30")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .process_group(0)
                .spawn()
                .expect("spawn fixture child");
            let group = -(child.id() as i32);
            spawn_from_std_child_blocking(
                child,
                Box::new(move || {
                    // SAFETY: this fixture signals only the process group it created.
                    unsafe { libc::kill(group, libc::SIGKILL) };
                }),
                false,
            )
            .expect("adapt fixture child")
        }

        let registry = ProcessSessionRegistry::default();
        let owner = ProcessSessionOwner {
            task_id: Uuid::new_v4(),
            turn_id: Uuid::new_v4(),
            generation: 1,
        };
        let old_id = registry
            .insert(
                spawn_sleeping_process(),
                ProcessSessionInsert {
                    owner,
                    profile: ProcessExecutionProfile::SandboxedExecCommandV1,
                    run_id: Uuid::new_v4(),
                    output_limit: 1024,
                    timeout: None,
                    cancelled: Arc::new(AtomicBool::new(false)),
                    cleanup_probe: Arc::new(|| true),
                    finalizer: None,
                    sandbox_evidence: None,
                    guard: None,
                },
            )
            .expect("register old live session");
        let old = registry
            .sessions
            .lock()
            .expect("lock session registry")
            .get(&old_id)
            .cloned()
            .expect("old process remains registered");
        {
            let mut sessions = registry.sessions.lock().expect("lock session registry");
            for alias in 0..MAX_SESSIONS - 1 {
                sessions.insert(10_000 + alias as i32, Arc::clone(&old));
            }
            assert_eq!(sessions.len(), MAX_SESSIONS);
        }

        let reservation = registry
            .try_reserve(owner)
            .expect("soft capacity admits replacement work");
        assert!(reservation.eviction_candidate.is_some());
        assert!(old.eviction_requested.load(Ordering::Acquire));
        let new_id = reservation
            .insert(
                spawn_sleeping_process(),
                ProcessSessionInsert {
                    owner,
                    profile: ProcessExecutionProfile::SandboxedExecCommandV1,
                    run_id: Uuid::new_v4(),
                    output_limit: 1024,
                    timeout: None,
                    cancelled: Arc::new(AtomicBool::new(false)),
                    cleanup_probe: Arc::new(|| true),
                    finalizer: None,
                    sandbox_evidence: None,
                    guard: None,
                },
            )
            .expect("register replacement before evicting old process");
        assert!(old.eviction_committed.load(Ordering::Acquire));
        assert!(
            registry.contains(old_id, owner),
            "old result stays owned until settled"
        );
        let old_deadline = Instant::now() + Duration::from_secs(2);
        while !old.handle.has_exited() && Instant::now() < old_deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(old.handle.has_exited(), "evicted process was terminated");

        let old_result = registry
            .poll(
                ProcessSessionPoll {
                    process_id: old_id,
                    owner,
                    input: None,
                    close_stdin: false,
                    yield_time: Some(Duration::from_secs(1)),
                    max_output_tokens: None,
                    initial_exec: false,
                    empty_poll: false,
                },
                &mut crate::tools::process::discard_process_output,
            )
            .expect("collect evicted process settlement");
        assert_eq!(
            old_result.outcome,
            ProcessOutcome::Cancelled,
            "{old_result:?}"
        );
        assert!(old_result.cleanup_confirmed, "{old_result:?}");
        assert!(!registry.contains(old_id, owner));

        registry
            .sessions
            .lock()
            .expect("lock session registry")
            .get(&new_id)
            .expect("replacement stays registered")
            .request_termination(ProcessOutcome::Cancelled);
        let new_result = registry
            .poll(
                ProcessSessionPoll {
                    process_id: new_id,
                    owner,
                    input: None,
                    close_stdin: false,
                    yield_time: Some(Duration::from_secs(1)),
                    max_output_tokens: None,
                    initial_exec: false,
                    empty_poll: false,
                },
                &mut crate::tools::process::discard_process_output,
            )
            .expect("settle replacement process");
        assert_eq!(
            new_result.outcome,
            ProcessOutcome::Cancelled,
            "{new_result:?}"
        );
        assert!(new_result.cleanup_confirmed, "{new_result:?}");
    }

    #[test]
    fn stdin_queue_enforces_the_byte_limit_without_truncating_or_occupying_a_slot() {
        let (writer, mut receiver) = tokio::sync::mpsc::channel(1);
        let accepted = "é".repeat(4_000);
        let oversized = format!("{accepted}x");
        assert_eq!(
            queue_stdin_input(Some(&writer), Some(oversized.as_bytes())),
            (Some(false), Some("chars must not exceed 8000 bytes"))
        );
        assert_eq!(
            queue_stdin_input(Some(&writer), Some(accepted.as_bytes())),
            (Some(true), None)
        );
        assert_eq!(receiver.try_recv().unwrap(), accepted.as_bytes());
    }

    #[test]
    fn stdin_queue_reports_accepted_backpressured_and_closed_writes() {
        let (writer, receiver) = tokio::sync::mpsc::channel(1);
        assert_eq!(
            queue_stdin_input(Some(&writer), Some(b"first")),
            (Some(true), None)
        );
        assert_eq!(
            queue_stdin_input(Some(&writer), Some(b"second")),
            (Some(false), Some(STDIN_BACKPRESSURE_DIAGNOSTIC))
        );
        assert_eq!(queue_stdin_input(Some(&writer), Some(b"")), (None, None));
        drop(receiver);
        assert_eq!(
            queue_stdin_input(Some(&writer), Some(b"after close")),
            (Some(false), Some(STDIN_CLOSED_DIAGNOSTIC))
        );
        assert_eq!(
            queue_stdin_input(None, Some(b"after close")),
            (Some(false), Some(STDIN_CLOSED_DIAGNOSTIC))
        );
    }

    #[test]
    fn output_token_budget_matches_codex_head_tail_policy_for_combined_stream() {
        let mut result = crate::ProcessResult::empty(ProcessOutcome::Exited(0));
        result.combined_output = Some("0123456789abcdefghij".into());

        apply_output_token_budget(&mut result, 2);

        assert_eq!(
            result.combined_output.as_deref(),
            Some("0123…3 tokens truncated…ghij")
        );
        assert!(result.truncated);
    }

    #[test]
    fn output_token_budget_preserves_utf8_boundaries() {
        let (output, truncated) = truncate_output_middle("a😀bc😀d", 8);

        assert!(truncated);
        assert_eq!(output, "a…1 tokens truncated…d");
    }

    #[test]
    fn session_output_limit_preserves_head_and_tail_without_terminating() {
        let mut state = SessionOutput::new(4);

        retain_process_output(
            &mut state,
            rejentt_sandbox::ProcessOutputStream::Stdout,
            b"abcdefgh",
        );

        assert!(state.forced_outcome.is_none());
        assert_eq!(state.pending.retained_bytes(), 4);
        assert_eq!(state.pending.omitted_bytes, 4);
        assert_eq!(
            String::from_utf8_lossy(&state.pending.combined_with_omission_marker()),
            "ab\n... 4 bytes omitted ...\ngh"
        );
    }

    #[test]
    fn bounded_combined_stream_preserves_order_and_stream_labels() {
        use rejentt_sandbox::ProcessOutputStream::{Stderr, Stdout};

        let mut output = StreamOutputBuffer::new(4);
        output.push_chunk(Stdout, b"ab");
        output.push_chunk(Stderr, b"cd");
        output.push_chunk(Stdout, b"ef");

        assert_eq!(output.stream_bytes(Stdout), b"abef");
        assert!(output.stream_bytes(Stderr).is_empty());
        assert_eq!(output.omitted_bytes, 2);
        assert_eq!(
            output.combined_with_omission_marker(),
            b"ab\n... 2 bytes omitted ...\nef"
        );
    }

    #[test]
    fn draining_and_resuming_output_keeps_the_same_head_tail_summary() {
        use rejentt_sandbox::ProcessOutputStream::Stdout;

        let mut collected = StreamOutputBuffer::new(4);
        let mut first_poll = StreamOutputBuffer::new(4);
        first_poll.push_chunk(Stdout, b"ab");
        collected.push_buffer(first_poll);
        let mut resumed_poll = StreamOutputBuffer::new(4);
        resumed_poll.push_chunk(Stdout, b"cdef");
        collected.push_buffer(resumed_poll);

        assert_eq!(
            collected.combined_with_omission_marker(),
            b"ab\n... 2 bytes omitted ...\nef"
        );
        assert_eq!(collected.retained_bytes(), 4);
    }

    #[test]
    fn small_chunks_do_not_hit_a_non_codex_chunk_count_ceiling() {
        let mut state = SessionOutput::new(usize::MAX);

        for _ in 0..=50_000 {
            retain_process_output(
                &mut state,
                rejentt_sandbox::ProcessOutputStream::Stdout,
                b"x",
            );
        }

        assert!(state.forced_outcome.is_none());
        assert_eq!(state.pending.omitted_bytes, 0);
        assert_eq!(state.pending.retained_bytes(), 50_001);
    }

    #[test]
    fn combined_output_budget_covers_stdout_and_stderr_together() {
        let mut output = StreamOutputBuffer::new(64);
        output.push_chunk(rejentt_sandbox::ProcessOutputStream::Stdout, b"stdout:");
        output.push_chunk(rejentt_sandbox::ProcessOutputStream::Stderr, b"stderr:");
        let mut result = crate::ProcessResult::empty(ProcessOutcome::Exited(0));
        result.stdout = "stdout:".into();
        result.stderr = "stderr:".into();
        result.combined_output =
            Some(String::from_utf8_lossy(&output.combined_with_omission_marker()).into_owned());

        apply_output_token_budget(&mut result, 2);

        assert_eq!(result.stdout, "stdout:");
        assert_eq!(result.stderr, "stderr:");
        assert_eq!(
            result.combined_output.as_deref(),
            Some("stdo…2 tokens truncated…err:")
        );
        assert!(result.truncated);
    }

    #[cfg(unix)]
    #[test]
    fn owner_wait_services_silent_child_and_cancellation_without_state_locks() {
        use std::ops::ControlFlow;
        use std::os::unix::process::CommandExt;
        use std::time::Instant;

        for cancel_in_callback in [false, true] {
            let child = std::process::Command::new("/bin/sleep")
                .arg("30")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .process_group(0)
                .spawn()
                .expect("spawn silent fixture");
            let group = -(child.id() as i32);
            let spawned = spawn_from_std_child_blocking(
                child,
                // SAFETY: this signal targets only the fixture's process group.
                Box::new(move || unsafe {
                    libc::kill(group, libc::SIGKILL);
                }),
                false,
            )
            .unwrap();
            let registry = ProcessSessionRegistry::default();
            let owner = ProcessSessionOwner {
                task_id: Uuid::new_v4(),
                turn_id: Uuid::new_v4(),
                generation: 1,
            };
            let cancelled = Arc::new(AtomicBool::new(false));
            let process_id = registry.insert(spawned, ProcessSessionInsert {
                owner,
                profile: ProcessExecutionProfile::SandboxedExecCommandV1,
                run_id: Uuid::new_v4(),
                output_limit: 1024,
                timeout: Some(Duration::from_secs(10)),
                cancelled: Arc::clone(&cancelled),
                // SAFETY: query only the fixture's process group.
                cleanup_probe: Arc::new(move || unsafe { libc::kill(group, 0) } == -1
                    && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)),
                finalizer: None,
                sandbox_evidence: None,
                guard: None,
            }).unwrap();
            let process = registry
                .sessions
                .lock()
                .unwrap()
                .get(&process_id)
                .unwrap()
                .clone();
            let request = |owner| ProcessSessionPoll {
                process_id,
                owner,
                input: None,
                close_stdin: false,
                yield_time: Some(Duration::from_secs(5)),
                max_output_tokens: None,
                initial_exec: true,
                empty_poll: false,
            };
            let mut unexpected_calls = 0;
            let mut unexpected = || {
                unexpected_calls += 1;
                ControlFlow::Break(())
            };
            assert_eq!(
                registry
                    .poll_with_owner_wait(
                        request(ProcessSessionOwner {
                            generation: 2,
                            ..owner
                        }),
                        &mut crate::tools::process::discard_process_output,
                        None,
                        Some(&mut unexpected)
                    )
                    .unwrap_err(),
                ProcessOutcome::Denied
            );
            assert_eq!(unexpected_calls, 0);

            let caller = std::thread::current().id();
            let mut calls = 0;
            let mut hook = || {
                calls += 1;
                assert_eq!(std::thread::current().id(), caller);
                // Bounded attempts detect a lock regression without hanging the
                // test. The watchdog may briefly hold the state independently.
                fn assert_unlocked<T>(lock: &Mutex<T>) {
                    let deadline = Instant::now() + Duration::from_secs(1);
                    loop {
                        if lock.try_lock().is_ok() {
                            return;
                        }
                        assert!(
                            Instant::now() < deadline,
                            "owner callback held a process-state lock"
                        );
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
                assert_unlocked(&registry.sessions);
                assert_unlocked(&process.stdin_writer);
                assert_unlocked(&process.state);
                if cancel_in_callback {
                    cancelled.store(true, Ordering::SeqCst);
                    let deadline = Instant::now() + Duration::from_secs(3);
                    while !process.handle.has_exited() && Instant::now() < deadline {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    assert!(
                        process.handle.has_exited(),
                        "watchdog must terminate while the owner callback waits"
                    );
                    ControlFlow::Continue(())
                } else {
                    ControlFlow::Break(())
                }
            };
            let result = registry
                .poll_with_owner_wait(
                    request(owner),
                    &mut crate::tools::process::discard_process_output,
                    None,
                    Some(&mut hook),
                )
                .expect("collect silent fixture");
            assert_eq!(calls, 1, "{result:?}");
            assert_eq!(result.outcome, ProcessOutcome::Cancelled, "{result:?}");
            assert!(
                result.stdout.is_empty() && result.stderr.is_empty(),
                "{result:?}"
            );
            assert!(result.cleanup_confirmed, "{result:?}");
            assert!(!registry.contains(process_id, owner));
        }
    }

    #[test]
    fn yielded_process_accepts_stdin_and_returns_completion() {
        let (program, args) = if cfg!(windows) {
            (
                std::env::var("COMSPEC").unwrap_or_else(|_| "cmd.exe".to_string()),
                vec![
                    "/Q".to_string(),
                    "/D".to_string(),
                    "/C".to_string(),
                    "more & echo done".to_string(),
                ],
            )
        } else {
            (
                "/bin/sh".to_string(),
                vec!["-c".to_string(), "cat; printf 'done\\n'".to_string()],
            )
        };
        let mut command = std::process::Command::new(program);
        command
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = command.spawn().expect("spawn test process");
        let spawned = spawn_from_std_child_blocking(child, Box::new(|| {}), /*tty*/ false)
            .expect("adapt child to session transport");
        let registry = ProcessSessionRegistry::default();
        let owner = ProcessSessionOwner {
            task_id: Uuid::from_u128(1),
            turn_id: Uuid::from_u128(2),
            generation: 3,
        };
        // Native backends may update their evidence between initial yield and
        // resume. The same receipt observer must run on both snapshots.
        let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = Arc::clone(&observed);
        let process_id = registry
            .try_reserve(owner)
            .expect("session slot")
            .observe_results(Arc::new(move |result| {
                recorded.lock().unwrap().push(result.outcome);
            }))
            .insert(
                spawned,
                ProcessSessionInsert {
                    owner,
                    profile: ProcessExecutionProfile::SandboxedExecCommandV1,
                    run_id: Uuid::from_u128(4),
                    output_limit: 1_024,
                    timeout: Some(Duration::from_secs(5)),
                    cancelled: Arc::new(AtomicBool::new(false)),
                    cleanup_probe: Arc::new(|| true),
                    finalizer: None,
                    sandbox_evidence: None,
                    guard: None,
                },
            )
            .expect("register session");

        let first = registry
            .poll(
                ProcessSessionPoll {
                    process_id,
                    owner,
                    input: None,
                    close_stdin: false,
                    yield_time: Some(Duration::from_millis(250)),
                    max_output_tokens: None,
                    initial_exec: true,
                    empty_poll: false,
                },
                &mut crate::tools::process::discard_process_output,
            )
            .expect("poll process");
        assert_eq!(first.outcome, ProcessOutcome::Running);
        assert_eq!(first.session_id, Some(process_id));

        let unrelated_owner = ProcessSessionOwner {
            task_id: Uuid::from_u128(9),
            turn_id: Uuid::from_u128(10),
            generation: 11,
        };
        assert_eq!(
            registry
                .poll(
                    ProcessSessionPoll {
                        process_id,
                        owner: unrelated_owner,
                        input: Some(b"must-not-be-written\\n"),
                        close_stdin: false,
                        yield_time: Some(Duration::from_millis(250)),
                        max_output_tokens: None,
                        initial_exec: false,
                        empty_poll: false,
                    },
                    &mut crate::tools::process::discard_process_output,
                )
                .expect_err("another task cannot interact with this session"),
            ProcessOutcome::Denied
        );

        let oversized = vec![b'x'; 8_001];
        let rejected = registry
            .poll(
                ProcessSessionPoll {
                    process_id,
                    owner,
                    input: Some(&oversized),
                    close_stdin: true,
                    yield_time: Some(Duration::from_millis(250)),
                    max_output_tokens: None,
                    initial_exec: false,
                    empty_poll: false,
                },
                &mut crate::tools::process::discard_process_output,
            )
            .expect("reject the whole input without sending EOF or ending the process");
        assert_eq!(rejected.outcome, ProcessOutcome::Running, "{rejected:?}");
        assert_eq!(rejected.stdin_write_queued, Some(false));
        assert!(!rejected.stdout.contains("xxxx"), "{rejected:?}");

        let second = registry
            .poll(
                ProcessSessionPoll {
                    process_id,
                    owner,
                    input: Some(b"resumed\n"),
                    close_stdin: true,
                    yield_time: Some(Duration::from_secs(2)),
                    max_output_tokens: None,
                    initial_exec: false,
                    empty_poll: false,
                },
                &mut crate::tools::process::discard_process_output,
            )
            .expect("write stdin and wait");
        assert_eq!(second.outcome, ProcessOutcome::Exited(0));
        assert_eq!(
            *observed.lock().unwrap(),
            [
                ProcessOutcome::Running,
                ProcessOutcome::Running,
                ProcessOutcome::Exited(0)
            ]
        );
        assert_eq!(second.stdin_write_queued, Some(true));
        assert!(second.cleanup_confirmed);
        assert!(second.stdout.contains("resumed"));
        assert!(second.stdout.contains("done"));
    }

    #[cfg(unix)]
    #[test]
    fn expired_retention_rejects_input_and_eof_before_watchdog_termination() {
        use std::os::unix::process::CommandExt;

        let marker_dir = tempfile::tempdir().expect("create stdin fixture directory");
        let marker = marker_dir.path().join("stdin-observed");
        let child = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                "if IFS= read -r line; then printf data > \"$REJENTT_TEST_MARKER\"; else printf eof > \"$REJENTT_TEST_MARKER\"; fi; sleep 30",
            ])
            .env("REJENTT_TEST_MARKER", &marker)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .expect("spawn live stdin fixture");
        let process_group = -(child.id() as i32);
        // SAFETY: this terminator targets only the process group created above.
        let spawned = spawn_from_std_child_blocking(
            child,
            Box::new(move || unsafe {
                libc::kill(process_group, libc::SIGKILL);
            }),
            false,
        )
        .expect("adapt live stdin fixture");

        let registry = ProcessSessionRegistry::default();
        let owner = ProcessSessionOwner {
            task_id: Uuid::new_v4(),
            turn_id: Uuid::new_v4(),
            generation: 1,
        };
        let profile = ProcessExecutionProfile::SandboxedExecCommandV1;
        let process_id = registry
            .insert(
                spawned,
                ProcessSessionInsert {
                    owner,
                    profile,
                    run_id: Uuid::new_v4(),
                    output_limit: 1_024,
                    timeout: None,
                    cancelled: Arc::new(AtomicBool::new(false)),
                    // SAFETY: only query the process group created for this fixture.
                    cleanup_probe: Arc::new(move || unsafe { libc::kill(process_group, 0) } == -1
                        && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)),
                    finalizer: None,
                    sandbox_evidence: None,
                    guard: None,
                },
            )
            .expect("register live stdin fixture");
        let process = registry
            .sessions
            .lock()
            .expect("lock process registry")
            .get(&process_id)
            .expect("registered process")
            .clone();
        // Set the deadline without arming the background watchdog. Clearing
        // its flag after arming it would race a watchdog tick that has already
        // read the flag but has not yet acquired the state lock.
        assert!(!process.retained_background.load(Ordering::Acquire));
        {
            let mut state = process.state.lock().expect("lock process state");
            assert!(state.forced_outcome.is_none());
            state.retention_deadline = Some(std::time::Instant::now() - Duration::from_millis(1));
        }
        assert!(!process.cancellation.load(Ordering::SeqCst));
        assert!(!process.handle.has_exited());

        let request = |input, close_stdin| ProcessSessionPoll {
            process_id,
            owner,
            input,
            close_stdin,
            yield_time: Some(Duration::from_millis(100)),
            max_output_tokens: None,
            initial_exec: false,
            empty_poll: false,
        };
        let rejected_input = registry
            .poll(
                request(Some(b"must-not-be-written\n"), true),
                &mut crate::tools::process::discard_process_output,
            )
            .expect("expired lease remains live while input is rejected");
        assert_eq!(rejected_input.outcome, ProcessOutcome::Running);
        assert_eq!(rejected_input.stdin_write_queued, Some(false));
        assert!(!process.handle.has_exited());
        assert!(
            process
                .stdin_writer
                .lock()
                .expect("lock stdin writer")
                .is_some(),
            "rejected input must not close stdin"
        );
        assert!(!marker.exists(), "expired input reached the child");

        let rejected_eof = registry
            .poll(
                request(None, true),
                &mut crate::tools::process::discard_process_output,
            )
            .expect("expired lease remains live while EOF is rejected");
        assert_eq!(rejected_eof.outcome, ProcessOutcome::Running);
        assert_eq!(rejected_eof.stdin_write_queued, None);
        assert!(!process.handle.has_exited());
        assert!(
            process
                .stdin_writer
                .lock()
                .expect("lock stdin writer after EOF-only request")
                .is_some(),
            "EOF-only request must leave stdin open"
        );
        assert!(!marker.exists(), "expired EOF reached the child");
        assert!(process
            .state
            .lock()
            .expect("lock process state after admission checks")
            .forced_outcome
            .is_none());
        assert!(!process.cancellation.load(Ordering::SeqCst));

        let settled = registry
            .settle_turn(owner.task_id, owner.turn_id)
            .expect("terminate fixture through its original owner");
        assert_eq!(settled.len(), 1);
        assert!(
            settled[0].cleanup_confirmed,
            "fixture cleanup must be confirmed"
        );
        assert!(!settled[0].recovery_hold);
    }

    #[cfg(unix)]
    #[test]
    fn retained_turn_settlement_holds_entry_when_cleanup_cannot_be_confirmed() {
        use std::os::unix::process::CommandExt;
        let child = std::process::Command::new("/bin/sh")
            .args(["-c", "printf 'retained-cleanup-evidence'"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .expect("spawn cleanup fixture");
        let process_group = -(child.id() as i32);
        // SAFETY: signal only the process group created for this test child.
        let spawned = spawn_from_std_child_blocking(
            child,
            Box::new(move || unsafe {
                libc::kill(process_group, libc::SIGKILL);
            }),
            false,
        )
        .unwrap();
        let registry = ProcessSessionRegistry::default();
        let owner = ProcessSessionOwner {
            task_id: Uuid::from_u128(41),
            turn_id: Uuid::from_u128(42),
            generation: 43,
        };
        let can_verify_cleanup = Arc::new(AtomicBool::new(false));
        let probe = Arc::clone(&can_verify_cleanup);
        let process_id = registry
            .insert(
                spawned,
                ProcessSessionInsert {
                    owner,
                    profile: ProcessExecutionProfile::SandboxedExecCommandV1,
                    run_id: Uuid::from_u128(44),
                    output_limit: 1_024,
                    timeout: None,
                    cancelled: Arc::new(AtomicBool::new(false)),
                    cleanup_probe: Arc::new(move || probe.load(Ordering::SeqCst)),
                    finalizer: None,
                    sandbox_evidence: None,
                    guard: None,
                },
            )
            .unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let results = registry.settle_turn(owner.task_id, owner.turn_id).unwrap();
        // Allow the actual watcher to finish regardless of assertion results.
        can_verify_cleanup.store(true, Ordering::SeqCst);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].outcome, ProcessOutcome::OutcomeUnknown);
        assert!(!results[0].cleanup_confirmed);
        assert!(results[0].recovery_hold);
        assert_eq!(results[0].stdout, "retained-cleanup-evidence");
        assert!(registry.has_unsettled());
        assert!(registry.contains(process_id, owner));
        // Explicit test recovery can collect the same owned entry; no new
        // process, hidden deletion or fabricated successful terminal result.
        let recovered = registry.settle_turn(owner.task_id, owner.turn_id).unwrap();
        assert_eq!(recovered.len(), 1);
        assert!(recovered[0].cleanup_confirmed);
        assert_eq!(recovered[0].outcome, ProcessOutcome::OutcomeUnknown);
        assert!(!registry.has_unsettled());
    }

    #[cfg(unix)]
    #[test]
    fn background_terminal_pending_cleanup_is_not_interaction_eligible() {
        use std::os::unix::process::CommandExt;
        let child = std::process::Command::new("/bin/sh")
            .args(["-c", "sleep 0.4; printf 'background-tail'"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .unwrap();
        let group = -(child.id() as i32);
        // SAFETY: signal only the group created for this fixture.
        let spawned = spawn_from_std_child_blocking(
            child,
            Box::new(move || unsafe {
                libc::kill(group, libc::SIGKILL);
            }),
            false,
        )
        .unwrap();
        let registry = ProcessSessionRegistry::default();
        let owner = ProcessSessionOwner {
            task_id: Uuid::from_u128(61),
            turn_id: Uuid::from_u128(62),
            generation: 63,
        };
        let cleanup_ready = Arc::new(AtomicBool::new(false));
        let probe = Arc::clone(&cleanup_ready);
        let profile = ProcessExecutionProfile::SandboxedExecCommandV1;
        let id = registry
            .insert(
                spawned,
                ProcessSessionInsert {
                    owner,
                    profile,
                    run_id: Uuid::from_u128(64),
                    output_limit: 1_024,
                    timeout: None,
                    cancelled: Arc::new(AtomicBool::new(false)),
                    cleanup_probe: Arc::new(move || probe.load(Ordering::SeqCst)),
                    finalizer: None,
                    sandbox_evidence: None,
                    guard: None,
                },
            )
            .unwrap();
        assert!(registry.retain_turn(owner, profile, None).unwrap());
        assert!(!registry.has_unsettled_nonbackground());
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        let entry = loop {
            let entry = registry.background_state().unwrap()[0];
            if entry.exited || std::time::Instant::now() >= deadline {
                break entry;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        let pending = registry.has_unsettled_nonbackground();
        // Release the actual watchdog even if an assertion subsequently fails.
        cleanup_ready.store(true, Ordering::SeqCst);
        assert_eq!(entry.process_id, id);
        assert!(entry.exited);
        assert!(!entry.cleanup_confirmed);
        assert!(!entry.interaction_allowed);
        assert!(pending);
        let settled = registry.settle_background(Some(id)).unwrap();
        assert_eq!(settled.len(), 1);
        assert_eq!(settled[0].0, owner);
        assert!(settled[0].1.cleanup_confirmed);
        assert_eq!(settled[0].1.stdout, "background-tail");
        assert!(!registry.has_unsettled_nonbackground());
        assert!(registry.background_state().unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn forced_stop_pending_exit_never_reports_terminal_without_recovery_hold() {
        use rejentt_sandbox::ProcessOutputStream;
        use std::os::unix::process::CommandExt;

        // Other parallel tests temporarily change the process-wide cwd.
        // A shell inheriting one of those directories may emit getcwd errors
        // after it is removed, which consume our intentionally tiny budget.
        let workspace = tempfile::tempdir().expect("create delayed-stop workspace");
        for (forced, one_shot, output_limit) in [
            (ProcessOutcome::TimedOut, false, 1_024),
            (ProcessOutcome::Cancelled, false, 1_024),
            (ProcessOutcome::TimedOut, true, 1_024),
            (ProcessOutcome::Cancelled, true, b"before-stop".len()),
        ] {
            // A real blocked child stands for a native process whose termination
            // acknowledgement is delayed. The transport's test terminator only
            // records the request; the fixture performs actual cleanup below.
            let child = std::process::Command::new("/bin/sh")
                .args(["-c", "printf 'before-stop'; IFS= read -r line"])
                .current_dir(workspace.path())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .process_group(0)
                .spawn()
                .expect("spawn delayed-stop fixture");
            let group = -(child.id() as i32);
            struct CleanupGuard(Option<i32>);
            impl Drop for CleanupGuard {
                fn drop(&mut self) {
                    if let Some(group) = self.0 {
                        // SAFETY: only the group owned by this fixture.
                        unsafe { libc::kill(group, libc::SIGKILL) };
                    }
                }
            }
            let mut cleanup = CleanupGuard(Some(group));
            let termination_requested = Arc::new(AtomicBool::new(false));
            let requested = Arc::clone(&termination_requested);
            let spawned = spawn_from_std_child_blocking(
                child,
                Box::new(move || requested.store(true, Ordering::Release)),
                false,
            )
            .expect("adapt delayed-stop fixture");
            struct LeaseGuard(Arc<AtomicBool>);
            impl Drop for LeaseGuard {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::Release);
                }
            }
            let released = Arc::new(AtomicBool::new(false));
            let registry = ProcessSessionRegistry::default();
            let owner = ProcessSessionOwner {
                task_id: Uuid::new_v4(),
                turn_id: Uuid::new_v4(),
                generation: 1,
            };
            let (writer, mut queued) = tokio::sync::mpsc::channel(1);
            let id = registry
                .insert_with_stdin_writer(
                    spawned,
                    ProcessSessionInsert {
                        owner,
                        profile: ProcessExecutionProfile::SandboxedExecCommandV1,
                        run_id: Uuid::new_v4(),
                        output_limit,
                        timeout: None,
                        cancelled: Arc::new(AtomicBool::new(false)),
                        cleanup_probe: Arc::new(|| true),
                        finalizer: None,
                        sandbox_evidence: None,
                        guard: Some(Box::new(LeaseGuard(Arc::clone(&released)))),
                    },
                    writer,
                )
                .expect("register delayed-stop fixture");
            let process = registry.sessions.lock().unwrap().get(&id).unwrap().clone();
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            loop {
                let state = process.state.lock().unwrap();
                let stdout = state.pending.stream_bytes(ProcessOutputStream::Stdout);
                let stderr = state.pending.stream_bytes(ProcessOutputStream::Stderr);
                assert!(stderr.is_empty(), "unexpected child stderr: {stderr:?}");
                if stdout.as_slice() == b"before-stop" {
                    break;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "child did not publish readiness: stdout={stdout:?}, stderr={stderr:?}"
                );
                drop(state);
                std::thread::sleep(Duration::from_millis(10));
            }
            assert!(registry.terminate(id, owner, forced));
            assert!(termination_requested.load(Ordering::Acquire));
            let pending = registry
                .poll(
                    ProcessSessionPoll {
                        process_id: id,
                        owner,
                        input: Some(b"must-not-queue"),
                        close_stdin: false,
                        yield_time: Some(Duration::from_millis(250)),
                        max_output_tokens: None,
                        initial_exec: false,
                        empty_poll: false,
                    },
                    &mut crate::tools::process::discard_process_output,
                )
                .unwrap();
            let retained = registry.contains(id, owner) && registry.has_unsettled();
            let input_rejected = queued.try_recv().is_err();
            let guard_retained = !released.load(Ordering::Acquire);
            let one_shot_pending = one_shot.then(|| {
                // The first bounded settlement cannot prove exit: it must
                // retain the same owner and guard, not convert to success.
                let held = registry.settle_unconfirmed_one_shot(id, owner, pending.clone());
                let retained = registry.contains(id, owner) && registry.has_unsettled();
                let guard_retained = !released.load(Ordering::Acquire);
                // Simulate a final collector chunk arriving after the poll.
                // No new input is sent to the real stopped child.
                process
                    .state
                    .lock()
                    .unwrap()
                    .pending
                    .push_chunk(rejentt_sandbox::ProcessOutputStream::Stdout, b"late");
                (held, retained, guard_retained)
            });

            // The exact child really exits and is reaped before assertions.
            // SAFETY: signal only the group created for this fixture.
            assert_eq!(unsafe { libc::kill(group, libc::SIGKILL) }, 0);
            let settled = if one_shot {
                registry.settle_unconfirmed_one_shot(
                    id,
                    owner,
                    one_shot_pending.as_ref().unwrap().0.clone(),
                )
            } else {
                let mut results = registry.settle_turn(owner.task_id, owner.turn_id).unwrap();
                assert_eq!(results.len(), 1);
                results.pop().unwrap()
            };
            assert!(settled.cleanup_confirmed);
            cleanup.0 = None;

            assert!(
                pending.outcome == ProcessOutcome::OutcomeUnknown
                    && !pending.cleanup_confirmed
                    && pending.recovery_hold
                    && pending.session_id.is_none()
                    && pending.stdin_write_queued == Some(false)
                    && input_rejected,
                "pending stop was not held safely: {pending:?}; queue rejected={input_rejected}"
            );
            assert!(!pending.cleanup_confirmed);
            assert!(pending.recovery_hold);
            assert_eq!(pending.session_id, None);
            assert_eq!(pending.stdin_write_queued, Some(false));
            assert!(input_rejected);
            assert!(retained);
            assert!(guard_retained);
            assert_eq!(pending.stdout, "before-stop");
            assert!(
                pending.stderr.is_empty(),
                "unexpected child stderr: {:?}",
                pending.stderr
            );
            assert_eq!(settled.outcome, forced);
            assert!(!settled.recovery_hold);
            if let Some((held, retained, guard_retained)) = one_shot_pending {
                assert_eq!(held.outcome, ProcessOutcome::OutcomeUnknown);
                assert!(!held.cleanup_confirmed);
                assert!(held.recovery_hold);
                assert_eq!(held.session_id, None);
                assert_eq!(held.stdout, "before-stop");
                assert!(retained && guard_retained);
                let expected = if output_limit == b"before-stop".len() {
                    assert!(settled.truncated);
                    "before-stop"
                } else {
                    "before-stoplate"
                };
                assert_eq!(settled.stdout, expected);
                assert_eq!(settled.combined_output.as_deref(), Some(expected));
                assert_eq!(settled.output_bytes, expected.len());
                assert!(settled.output_bytes <= output_limit);
            } else {
                assert!(
                    settled.stdout.is_empty(),
                    "delivered output must not replay"
                );
            }
            assert!(released.load(Ordering::Acquire));
            assert!(!registry.contains(id, owner));
            assert!(!registry.has_unsettled());
        }
    }

    #[cfg(unix)]
    #[test]
    fn terminal_poll_keeps_original_entry_until_native_cleanup_can_be_verified() {
        use std::os::unix::process::CommandExt;
        let child = std::process::Command::new("/bin/sh")
            .args(["-c", "printf 'poll-cleanup-evidence'"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .expect("spawn cleanup fixture");
        let process_group = -(child.id() as i32);
        // SAFETY: signal only the group created for this test child.
        let spawned = spawn_from_std_child_blocking(
            child,
            Box::new(move || unsafe {
                libc::kill(process_group, libc::SIGKILL);
            }),
            false,
        )
        .unwrap();
        let registry = ProcessSessionRegistry::default();
        let owner = ProcessSessionOwner {
            task_id: Uuid::from_u128(51),
            turn_id: Uuid::from_u128(52),
            generation: 53,
        };
        let can_verify_cleanup = Arc::new(AtomicBool::new(false));
        let probe = Arc::clone(&can_verify_cleanup);
        let process_id = registry
            .insert(
                spawned,
                ProcessSessionInsert {
                    owner,
                    profile: ProcessExecutionProfile::SandboxedExecCommandV1,
                    run_id: Uuid::from_u128(54),
                    output_limit: 1_024,
                    timeout: None,
                    cancelled: Arc::new(AtomicBool::new(false)),
                    cleanup_probe: Arc::new(move || probe.load(Ordering::SeqCst)),
                    finalizer: None,
                    sandbox_evidence: None,
                    guard: None,
                },
            )
            .unwrap();
        let result = registry
            .poll(
                ProcessSessionPoll {
                    process_id,
                    owner,
                    input: None,
                    close_stdin: false,
                    yield_time: Some(Duration::from_secs(2)),
                    max_output_tokens: None,
                    initial_exec: false,
                    empty_poll: false,
                },
                &mut crate::tools::process::discard_process_output,
            )
            .unwrap();
        // Allow the actual watcher to resolve even if a later assertion fails.
        can_verify_cleanup.store(true, Ordering::SeqCst);
        assert_eq!(result.outcome, ProcessOutcome::OutcomeUnknown);
        assert!(!result.cleanup_confirmed);
        assert!(result.recovery_hold);
        assert_eq!(result.session_id, None);
        assert_eq!(result.stdout, "poll-cleanup-evidence");
        assert!(registry.contains(process_id, owner));
        assert!(registry.has_unsettled());

        let recovered = registry.settle_turn(owner.task_id, owner.turn_id).unwrap();
        assert_eq!(recovered.len(), 1);
        assert!(recovered[0].cleanup_confirmed);
        assert_eq!(recovered[0].outcome, ProcessOutcome::OutcomeUnknown);
        // Already delivered bytes must not be replayed during cleanup.
        assert!(recovered[0].stdout.is_empty());
        assert!(!registry.has_unsettled());
    }

    #[cfg(unix)]
    #[test]
    fn stdin_backpressure_does_not_block_yield_or_cancellation() {
        use std::os::unix::process::CommandExt;

        let mut command = std::process::Command::new("/bin/sh");
        command
            .args(["-c", "sleep 30"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        let child = command.spawn().expect("spawn non-reading child");
        let process_group = -(child.id() as i32);
        let spawned = spawn_from_std_child_blocking(
            child,
            // SAFETY: this test signals only the process group created for its child.
            Box::new(move || unsafe {
                libc::kill(process_group, libc::SIGKILL);
            }),
            false,
        )
        .expect("adapt non-reading child");
        let registry = ProcessSessionRegistry::default();
        let owner = ProcessSessionOwner {
            task_id: Uuid::from_u128(30),
            turn_id: Uuid::from_u128(31),
            generation: 32,
        };
        let (stdin_writer, _stdin_receiver) = tokio::sync::mpsc::channel(1);
        stdin_writer
            .try_send(b"occupy the controlled stdin queue".to_vec())
            .expect("fill controlled stdin queue");
        let process_id = registry
            .insert_with_stdin_writer(
                spawned,
                ProcessSessionInsert {
                    owner,
                    profile: ProcessExecutionProfile::SandboxedExecCommandV1,
                    run_id: Uuid::from_u128(33),
                    output_limit: 1_024,
                    timeout: None,
                    cancelled: Arc::new(AtomicBool::new(false)),
                    cleanup_probe: Arc::new(|| true),
                    finalizer: None,
                    sandbox_evidence: None,
                    guard: None,
                },
                stdin_writer,
            )
            .expect("register backpressured session");

        for _ in 0..3 {
            let write_started = std::time::Instant::now();
            let result = registry
                .poll(
                    ProcessSessionPoll {
                        process_id,
                        owner,
                        input: Some(b"this input must remain retryable"),
                        close_stdin: false,
                        yield_time: Some(Duration::ZERO),
                        max_output_tokens: None,
                        initial_exec: false,
                        empty_poll: false,
                    },
                    &mut crate::tools::process::discard_process_output,
                )
                .expect("poll must remain responsive under stdin backpressure");
            assert!(write_started.elapsed() < Duration::from_secs(2));
            assert_eq!(result.outcome, ProcessOutcome::Running);
            assert_eq!(result.stdin_write_queued, Some(false));
            assert_eq!(result.session_id, Some(process_id));
            assert!(registry.contains(process_id, owner));
            assert!(result.diagnostic.as_deref().is_some_and(|diagnostic| {
                diagnostic.contains("backpressured; poll the session and retry")
            }));
        }

        assert!(registry.terminate(process_id, owner, ProcessOutcome::Cancelled));
        let cancelled = registry
            .poll(
                ProcessSessionPoll {
                    process_id,
                    owner,
                    input: None,
                    close_stdin: false,
                    yield_time: Some(Duration::from_secs(2)),
                    max_output_tokens: None,
                    initial_exec: false,
                    empty_poll: false,
                },
                &mut crate::tools::process::discard_process_output,
            )
            .expect("poll cancelled process");
        assert_eq!(cancelled.outcome, ProcessOutcome::Cancelled);
        assert!(cancelled.cleanup_confirmed);
    }

    #[cfg(unix)]
    #[test]
    fn yielded_process_keeps_running_past_output_retention_limit() {
        let mut command = std::process::Command::new("/bin/sh");
        command
            .args(["-c", "head -c 2048 /dev/zero"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = command.spawn().expect("spawn output fixture");
        let spawned = spawn_from_std_child_blocking(child, Box::new(|| {}), false)
            .expect("adapt output fixture");
        let registry = ProcessSessionRegistry::default();
        let owner = ProcessSessionOwner {
            task_id: Uuid::from_u128(20),
            turn_id: Uuid::from_u128(21),
            generation: 22,
        };
        let process_id = registry
            .insert(
                spawned,
                ProcessSessionInsert {
                    owner,
                    profile: ProcessExecutionProfile::SandboxedExecCommandV1,
                    run_id: Uuid::from_u128(23),
                    output_limit: 1_024,
                    timeout: Some(Duration::from_secs(5)),
                    cancelled: Arc::new(AtomicBool::new(false)),
                    cleanup_probe: Arc::new(|| true),
                    finalizer: None,
                    sandbox_evidence: None,
                    guard: None,
                },
            )
            .expect("register output fixture");

        let result = registry
            .poll(
                ProcessSessionPoll {
                    process_id,
                    owner,
                    input: None,
                    close_stdin: true,
                    yield_time: Some(Duration::from_secs(2)),
                    max_output_tokens: None,
                    initial_exec: true,
                    empty_poll: false,
                },
                &mut crate::tools::process::discard_process_output,
            )
            .expect("poll output fixture");

        assert_eq!(result.outcome, ProcessOutcome::Exited(0), "{result:?}");
        assert_eq!(result.output_bytes, 1_024, "{result:?}");
        assert!(result.truncated, "{result:?}");
        assert!(result.cleanup_confirmed, "{result:?}");
    }

    #[cfg(unix)]
    #[test]
    fn session_observer_cannot_block_timeout_or_lose_terminal_output() {
        use std::ops::ControlFlow;
        use std::os::unix::process::CommandExt;
        use std::sync::mpsc;
        use std::time::Instant;

        for (command, timeout, expected) in [
            (
                "printf first; IFS= read -r next; printf tail; IFS= read -r next",
                Some(Duration::from_secs(2)),
                ProcessOutcome::TimedOut,
            ),
            (
                "printf first; IFS= read -r next; printf tail; IFS= read -r next",
                None,
                ProcessOutcome::Cancelled,
            ),
            (
                "printf first; IFS= read -r next; printf tail",
                None,
                ProcessOutcome::Exited(0),
            ),
        ] {
            let child = std::process::Command::new("/bin/sh")
                .args(["-c", command])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .process_group(0)
                .spawn()
                .expect("spawn observer fixture");
            let process_group = -(child.id() as i32);
            let spawned = spawn_from_std_child_blocking(
                child,
                // SAFETY: signal only the process group created for this test child.
                Box::new(move || unsafe {
                    libc::kill(process_group, libc::SIGKILL);
                }),
                false,
            )
            .expect("adapt observer fixture");
            let registry = Arc::new(ProcessSessionRegistry::default());
            let owner = ProcessSessionOwner {
                task_id: Uuid::from_u128(210),
                turn_id: Uuid::from_u128(211),
                generation: 212,
            };
            let process_id = registry
                .insert(
                    spawned,
                    ProcessSessionInsert {
                        owner,
                        profile: ProcessExecutionProfile::SandboxedExecCommandV1,
                        run_id: Uuid::from_u128(213),
                        output_limit: 1_024,
                        timeout,
                        cancelled: Arc::new(AtomicBool::new(false)),
                        cleanup_probe: Arc::new(|| true),
                        finalizer: None,
                        sandbox_evidence: None,
                        guard: None,
                    },
                )
                .expect("register observer fixture");
            let process = registry
                .sessions
                .lock()
                .unwrap()
                .get(&process_id)
                .unwrap()
                .clone();
            let (observed_tx, observed_rx) = mpsc::channel();
            let (resume_tx, resume_rx) = mpsc::channel();
            let polling_registry = Arc::clone(&registry);
            let worker = std::thread::spawn(move || {
                let mut first = true;
                let mut observer = |_run_id, _sequence, _stream, _bytes: &[u8]| {
                    if first {
                        first = false;
                        observed_tx.send(()).unwrap();
                        resume_rx.recv_timeout(Duration::from_secs(10)).unwrap();
                    }
                    ControlFlow::Continue(())
                };
                polling_registry.poll(
                    ProcessSessionPoll {
                        process_id,
                        owner,
                        input: None,
                        close_stdin: false,
                        yield_time: Some(Duration::from_secs(10)),
                        max_output_tokens: None,
                        initial_exec: false,
                        empty_poll: false,
                    },
                    &mut observer,
                )
            });
            observed_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("first output reaches observer");
            // The callback remains blocked while the controlled child emits its
            // final bytes. The timeout case then waits for more input, while the
            // natural completion case exits immediately.
            process
                .stdin_writer
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .try_send(b"go\n".to_vec())
                .expect("send fixture input");
            if expected == ProcessOutcome::Cancelled {
                let tail_deadline = Instant::now() + Duration::from_secs(2);
                while Instant::now() < tail_deadline
                    && !process
                        .state
                        .try_lock()
                        .is_ok_and(|state| state.pending.retained_bytes() >= 4)
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                process.cancellation.store(true, Ordering::SeqCst);
            }
            let deadline = Instant::now() + Duration::from_secs(4);
            let mut collected_while_blocked = false;
            while Instant::now() < deadline {
                if process.handle.has_exited()
                    && process
                        .state
                        .try_lock()
                        .is_ok_and(|state| state.streams_closed == 2)
                {
                    collected_while_blocked = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            // Always release the fixture before asserting, including a regression
            // where the old state mutex prevented collectors or the watchdog.
            resume_tx.send(()).unwrap();
            let result = worker
                .join()
                .expect("join poll")
                .expect("collect process result");
            assert!(
                collected_while_blocked,
                "child and output collectors must finish while observer is blocked"
            );
            assert_eq!(result.outcome, expected, "{result:?}");
            assert_eq!(result.stdout, "firsttail", "{result:?}");
            assert!(result.cleanup_confirmed, "{result:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn queued_poll_cannot_collect_a_completed_session_twice() {
        use std::time::Instant;

        let child = std::process::Command::new("/bin/sh")
            .args(["-c", "printf retained"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn fixture");
        let spawned =
            spawn_from_std_child_blocking(child, Box::new(|| {}), false).expect("adapt fixture");
        let registry = Arc::new(ProcessSessionRegistry::default());
        let owner = ProcessSessionOwner {
            task_id: Uuid::from_u128(220),
            turn_id: Uuid::from_u128(221),
            generation: 222,
        };
        let process_id = registry
            .insert(
                spawned,
                ProcessSessionInsert {
                    owner,
                    profile: ProcessExecutionProfile::SandboxedExecCommandV1,
                    run_id: Uuid::from_u128(223),
                    output_limit: 1_024,
                    timeout: Some(Duration::from_secs(5)),
                    cancelled: Arc::new(AtomicBool::new(false)),
                    cleanup_probe: Arc::new(|| true),
                    finalizer: None,
                    sandbox_evidence: None,
                    guard: None,
                },
            )
            .expect("register fixture");
        let process = registry
            .sessions
            .lock()
            .unwrap()
            .get(&process_id)
            .unwrap()
            .clone();
        let deadline = Instant::now() + Duration::from_secs(5);
        // Wait for collectors and watchdog to drop their references, leaving only
        // the registry and this test. This gives a deterministic queued-poll barrier.
        while Arc::strong_count(&process) != 2 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(Arc::strong_count(&process), 2);
        assert!(process.cleanup_confirmed.load(Ordering::Acquire));
        let interaction = process.poll_lock.lock().unwrap();
        let mut workers = Vec::new();
        for _ in 0..2 {
            let registry = Arc::clone(&registry);
            workers.push(std::thread::spawn(move || {
                registry.poll(
                    ProcessSessionPoll {
                        process_id,
                        owner,
                        input: None,
                        close_stdin: false,
                        yield_time: Some(Duration::from_millis(250)),
                        max_output_tokens: None,
                        initial_exec: false,
                        empty_poll: false,
                    },
                    &mut crate::tools::process::discard_process_output,
                )
            }));
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while Arc::strong_count(&process) != 6 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let both_queued = Arc::strong_count(&process) == 6;
        drop(interaction);
        let results: Vec<_> = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect();
        assert!(
            both_queued,
            "both polls must have obtained the same session before waiting for its interaction lock"
        );
        assert_eq!(results.iter().filter(|result| matches!(result, Ok(result) if result.outcome == ProcessOutcome::Exited(0) && result.stdout == "retained" && result.cleanup_confirmed)).count(), 1, "{results:?}");
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, Err(ProcessOutcome::Denied)))
                .count(),
            1,
            "{results:?}"
        );
        assert!(!registry.contains(process_id, owner));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn closing_retained_descendant_after_leader_exit_preserves_terminal_result() {
        check_retained_descendant_after_leader_exit(true);
    }

    #[cfg(target_os = "linux")]
    fn check_retained_descendant_after_leader_exit(close_directly: bool) {
        use std::os::unix::process::CommandExt;
        use std::sync::atomic::{AtomicI32, AtomicUsize};
        use std::thread;
        use std::time::Instant;

        let child = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                "printf 'retained-descendant'; /bin/sleep 30 & exit 23",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .unwrap();
        let group = -(child.id() as i32);
        let calls = Arc::new(AtomicUsize::new(0));
        let signalled = Arc::new(AtomicI32::new(-1));
        let killer_calls = Arc::clone(&calls);
        let signal_result = Arc::clone(&signalled);
        let spawned = spawn_from_std_child_blocking(
            child,
            Box::new(move || {
                killer_calls.fetch_add(1, Ordering::SeqCst);
                // SAFETY: the process group was created for this exact
                // fixture; its still-live descendant holds both pipes open.
                signal_result.store(
                    unsafe { libc::kill(group, libc::SIGKILL) },
                    Ordering::SeqCst,
                );
            }),
            false,
        )
        .unwrap();
        let owner = ProcessSessionOwner {
            task_id: Uuid::new_v4(),
            turn_id: Uuid::new_v4(),
            generation: 1,
        };
        let handle = Arc::new(spawned.session);
        let probe = Arc::clone(&signalled);
        // Use the real process handle, collector and registry revocation.
        // Start the watchdog only after revocation to isolate this ordering
        // from its elapsed-time fallback and avoid scheduler-dependent races.
        // The controlled cleanup probe is not native sandbox proof.
        let process = Arc::new(super::ManagedProcess {
            startup_pending: AtomicBool::new(false),
            retained_background: AtomicBool::new(true),
            last_used_sequence: AtomicU64::new(1),
            active_interactions: AtomicUsize::new(0),
            eviction_requested: AtomicBool::new(false),
            eviction_committed: AtomicBool::new(false),
            terminal_settled: AtomicBool::new(false),
            process_id: 1000,
            owner,
            profile: ProcessExecutionProfile::SandboxedExecCommandV1,
            run_id: Uuid::new_v4(),
            output_limit: 1024,
            started: Instant::now(),
            deadline: None,
            cancellation: Arc::new(AtomicBool::new(false)),
            cleanup_probe: Arc::new(move || probe.load(Ordering::SeqCst) == 0),
            cleanup_confirmed: AtomicBool::new(false),
            finalizer: None,
            result_observer: None,
            sandbox_evidence: std::sync::Mutex::new(None),
            stdin_writer: std::sync::Mutex::new(Some(handle.writer_sender())),
            handle,
            state: std::sync::Mutex::new(SessionOutput::new(1024)),
            poll_lock: std::sync::Mutex::new(()),
            _guard: std::sync::Mutex::new(None),
            changed: std::sync::Condvar::new(),
        });
        let stdout = Arc::clone(&process);
        let stderr = Arc::clone(&process);
        let output_thread = thread::spawn(move || {
            super::collect_output(
                spawned.stdout_rx,
                rejentt_sandbox::ProcessOutputStream::Stdout,
                stdout,
            )
        });
        let error_thread = thread::spawn(move || {
            super::collect_output(
                spawned.stderr_rx,
                rejentt_sandbox::ProcessOutputStream::Stderr,
                stderr,
            )
        });
        let registry = ProcessSessionRegistry::default();
        registry
            .sessions
            .lock()
            .unwrap()
            .insert(process.process_id, Arc::clone(&process));
        let deadline = Instant::now() + Duration::from_secs(3);
        while !process.handle.has_exited() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(process.handle.exit_code(), Some(23));
        assert!(process.state.lock().unwrap().streams_closed < 2);
        assert!(!process.cleanup_confirmed.load(Ordering::Acquire));
        // Both owner revocation and an explicit close must issue the owned
        // group's signal before watchdog fallback, preserving the recorded
        // leader exit. Exercise the close's own settlement, not a preceding
        // cancellation that would mask a missed revocation.
        let direct_results = if close_directly {
            let results = registry
                .settle_background(Some(process.process_id))
                .unwrap();
            Some((results, registry.has_unsettled()))
        } else {
            registry
                .cancel_task_preserving_results(owner.task_id)
                .unwrap();
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(signalled.load(Ordering::SeqCst), 0);
            assert!(process.state.lock().unwrap().forced_outcome.is_none());
            None
        };
        output_thread.join().unwrap();
        error_thread.join().unwrap();
        super::watch_process(Arc::clone(&process));
        let (results, unsettled_after_close) = if let Some((results, unsettled)) = direct_results {
            // On the old path the first settlement reports unknown and
            // retains the entry. Drain it after the actual child is gone so
            // the negative regression cannot leave a live owner or guard.
            if registry.has_unsettled() {
                registry
                    .settle_background(Some(process.process_id))
                    .unwrap();
            }
            (results, unsettled)
        } else {
            let results = registry
                .settle_background(Some(process.process_id))
                .unwrap();
            (results, registry.has_unsettled())
        };
        assert_eq!(results.len(), 1);
        let result = &results[0].1;
        assert_eq!(result.outcome, ProcessOutcome::Exited(23), "{result:?}");
        assert_eq!(result.stdout, "retained-descendant");
        assert!(result.cleanup_confirmed && !result.recovery_hold);
        assert!(!unsettled_after_close);
        assert!(!registry.has_unsettled());
        drop(process);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[cfg(unix)]
    #[test]
    fn completed_session_result_is_retained_until_a_caller_collects_it() {
        fn spawn_process(command: &str) -> rejentt_pty::SpawnedProcess {
            let mut child = std::process::Command::new("/bin/sh");
            child
                .args(["-c", command])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            spawn_from_std_child_blocking(
                child.spawn().expect("spawn test process"),
                Box::new(|| {}),
                false,
            )
            .expect("adapt test child")
        }

        let registry = ProcessSessionRegistry::default();
        let owner = ProcessSessionOwner {
            task_id: Uuid::from_u128(201),
            turn_id: Uuid::from_u128(202),
            generation: 203,
        };
        let process_id = registry
            .insert(
                spawn_process("printf retained-result"),
                ProcessSessionInsert {
                    owner,
                    profile: ProcessExecutionProfile::SandboxedExecCommandV1,
                    run_id: Uuid::from_u128(204),
                    output_limit: 1_024,
                    timeout: Some(Duration::from_secs(5)),
                    cancelled: Arc::new(AtomicBool::new(false)),
                    cleanup_probe: Arc::new(|| true),
                    finalizer: None,
                    sandbox_evidence: None,
                    guard: None,
                },
            )
            .expect("register completed process");

        let process = registry
            .sessions
            .lock()
            .expect("lock session registry")
            .get(&process_id)
            .cloned()
            .expect("completed session remains registered");
        let cleanup_deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !process.cleanup_confirmed.load(Ordering::Acquire)
            && std::time::Instant::now() < cleanup_deadline
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            process.cleanup_confirmed.load(Ordering::Acquire),
            "the process watcher should confirm cleanup before the first poll"
        );

        {
            let mut sessions = registry.sessions.lock().expect("lock session registry");
            for alias in 0..MAX_SESSIONS - 1 {
                sessions.insert(10_000 + alias as i32, Arc::clone(&process));
            }
            assert_eq!(sessions.len(), MAX_SESSIONS);
        }

        let interaction = registry
            .pin_process(process_id, owner)
            .expect("registry lock")
            .expect("completed owner session");
        let reservation = registry
            .try_reserve(owner)
            .expect("an unread terminal result permits soft overflow");
        assert!(
            reservation.eviction_candidate.is_none(),
            "an active interaction must be protected even above the soft target"
        );
        let overflow = reservation.insert(
            spawn_process("exit 0"),
            ProcessSessionInsert {
                owner,
                profile: ProcessExecutionProfile::SandboxedExecCommandV1,
                run_id: Uuid::from_u128(205),
                output_limit: 1_024,
                timeout: None,
                cancelled: Arc::new(AtomicBool::new(false)),
                cleanup_probe: Arc::new(|| true),
                finalizer: None,
                sandbox_evidence: None,
                guard: None,
            },
        );
        drop(interaction);
        assert!(
            overflow.is_ok(),
            "soft capacity admits another process: {overflow:?}"
        );
        assert!(
            registry.contains(process_id, owner),
            "unread terminal output remains available after temporary overflow"
        );

        let result = registry
            .poll(
                ProcessSessionPoll {
                    process_id,
                    owner,
                    input: None,
                    close_stdin: false,
                    yield_time: Some(Duration::from_millis(250)),
                    max_output_tokens: None,
                    initial_exec: false,
                    empty_poll: false,
                },
                &mut crate::tools::process::discard_process_output,
            )
            .expect("collect the retained completed result");
        assert_eq!(result.outcome, ProcessOutcome::Exited(0), "{result:?}");
        assert_eq!(result.stdout, "retained-result", "{result:?}");
        assert!(result.cleanup_confirmed, "{result:?}");
    }
}

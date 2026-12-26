//! Managed starter: the bounded start hand-off for PAM and session launch.
//!
//! `Starting` is a real boundary. The starter holds the start gate across the
//! `Queued -> Starting` mark and the bounded external call (`pam_start` or
//! process spawn), then hands the blocking part (PAM authenticate / session
//! handshake) to a worker thread and returns to its loop. Authority-loss
//! entries take the same gate to seal, so if a seal wins the gate the start
//! makes zero calls; if the start wins, it has crossed the real start boundary
//! before the seal proceeds.

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use seatloom_core::{
    AuthDecision, AuthPermit, AuthStage, Authenticator, AuthorityBinding, BackendError,
    CommitError, CommitGate, CommitMode, CommitRefusal, Engine, GreeterChallenge, GreeterPurpose,
    LoginSession, PendingSession, SessionLaunch, SessionLauncher,
};

use crate::cleanup::{AuthResultOutcome, CleanupExecutor, SessionLease};
use crate::display_manager::{AcceptanceProbeResult, SubmissionConfig, SubmissionConfigSource};
use crate::effect::{JobRegistry, SeatBinding};
use crate::revocation::{AttemptHandle, Disposition, PamBinding, RevocationAuthority};

/// Runs one PAM segment under the shared segment gate: the freshness check and
/// the real PAM effect are one critical section against cancel/seal.
struct SegmentPermit<'a> {
    segments: &'a Arc<Mutex<()>>,
    engine: &'a Arc<Mutex<Engine>>,
    jobs: &'a Arc<Mutex<JobRegistry>>,
    job_id: u64,
}

impl AuthPermit for SegmentPermit<'_> {
    fn permit(&mut self, _stage: AuthStage, effect: &mut dyn FnMut() -> i32) -> Option<i32> {
        let _segment = self.segments.lock().expect("auth segment gate");
        {
            let engine = self.engine.lock().expect("engine lock");
            let jobs = self.jobs.lock().expect("job registry");
            if !jobs.auth_segment_allowed(self.job_id, &engine, Instant::now()) {
                return None;
            }
        }
        Some(effect())
    }
}
pub struct GateState {
    sealed: bool,
    generation: u64,
}

impl GateState {
    pub fn is_sealed(&self) -> bool {
        self.sealed
    }

    pub fn seal(&mut self, generation: u64) {
        self.sealed = true;
        self.generation = generation;
    }

    pub fn reopen(&mut self) {
        self.sealed = false;
    }
}

const EFFECT_FORCED: u8 = 0x01;
const EFFECT_LATCH: u8 = 0x02;

/// Terminal publication state shared by the authority-loss entry and every
/// real write port. `StartGate::run_commit` holds the real write-port gate
/// while it checks this word and performs the irreversible write, so a seal
/// that acquires the gate first refuses every later write while a seal that
/// finds the gate occupied records an unknown outcome instead of claiming the
/// port closed. A proven resume permits the temporary pause latch but still
/// refuses a permanent force seal before `StartGate::reopen` clears the latch.
#[derive(Debug, Default)]
pub struct EffectSealLatch {
    state: AtomicU8,
}

impl EffectSealLatch {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn seal(&self) {
        self.state.fetch_or(EFFECT_LATCH, Ordering::SeqCst);
    }

    pub fn force(&self) {
        self.state.fetch_or(EFFECT_FORCED, Ordering::SeqCst);
    }

    pub fn is_sealed(&self) -> bool {
        self.state.load(Ordering::SeqCst) & EFFECT_LATCH != 0
    }

    pub fn is_forced(&self) -> bool {
        self.state.load(Ordering::SeqCst) & EFFECT_FORCED != 0
    }

    pub fn reopen(&self) {
        loop {
            let state = self.state.load(Ordering::SeqCst);
            if state & EFFECT_FORCED != 0 {
                return;
            }
            let next = state & !EFFECT_LATCH;
            if next == state {
                return;
            }
            if self
                .state
                .compare_exchange_weak(state, next, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return;
            }
        }
    }

    pub fn allows(&self, mode: CommitMode) -> bool {
        let state = self.state.load(Ordering::SeqCst);
        match mode {
            CommitMode::Ordinary => state & (EFFECT_FORCED | EFFECT_LATCH) == 0,
            CommitMode::Resume => state & EFFECT_FORCED == 0,
        }
    }
}

/// Evidence from one non-waiting attempt to close the real write-port gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WritePortClose {
    /// The gate was free and was sealed under its lock: no writer can publish
    /// after this point and no writer was inside its irreversible write.
    Closed { at: Instant },
    /// The gate was occupied by a writer. The lock-free flags were published
    /// so later writers refuse, but the in-flight write outcome is unknown.
    Busy { at: Instant },
}

/// Shared between the commit owner (which seals under it) and the starter
/// (which starts under it). Holding this mutex is what makes `Queued ->
/// Starting` and a stop linearized.
pub struct StartGate {
    state: Mutex<GateState>,
    effect_latch: EffectSealLatch,
    effect_commit: Mutex<()>,
    write_port: Mutex<()>,
    #[cfg(debug_assertions)]
    before_seal_publish: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    #[cfg(debug_assertions)]
    after_publish_check: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    #[cfg(debug_assertions)]
    before_write_port: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    #[cfg(debug_assertions)]
    after_write_port_check: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    #[cfg(debug_assertions)]
    after_write_port_commit: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl StartGate {
    pub fn new() -> Self {
        StartGate {
            state: Mutex::new(GateState {
                sealed: false,
                generation: 0,
            }),
            effect_latch: EffectSealLatch::new(),
            effect_commit: Mutex::new(()),
            write_port: Mutex::new(()),
            #[cfg(debug_assertions)]
            before_seal_publish: Mutex::new(None),
            #[cfg(debug_assertions)]
            after_publish_check: Mutex::new(None),
            #[cfg(debug_assertions)]
            before_write_port: Mutex::new(None),
            #[cfg(debug_assertions)]
            after_write_port_check: Mutex::new(None),
            #[cfg(debug_assertions)]
            after_write_port_commit: Mutex::new(None),
        }
    }

    pub fn lock(&self) -> MutexGuard<'_, GateState> {
        self.state.lock().expect("start gate")
    }

    pub fn try_lock(
        &self,
    ) -> Result<MutexGuard<'_, GateState>, std::sync::TryLockError<MutexGuard<'_, GateState>>> {
        self.state.try_lock()
    }

    pub fn is_sealed(&self) -> bool {
        self.force_sealed() || self.state.lock().expect("start gate").is_sealed()
    }
    pub fn force_sealed(&self) -> bool {
        self.effect_latch.is_forced()
    }

    /// Publish the seal on the gate state while the caller holds its lock.
    pub fn mark_sealed(&self, guard: &mut MutexGuard<'_, GateState>, generation: u64) {
        guard.seal(generation);
    }

    /// Reopen while the caller holds the gate from before the resume commit,
    /// so no seal can interleave between the proven device and the reopened
    /// start path.
    pub fn reopen(&self, guard: &mut MutexGuard<'_, GateState>) {
        if !self.force_sealed() {
            guard.reopen();
            self.effect_latch.reopen();
        }
    }

    /// Lock-free force-seal gate checked by the starter and the resume path: a
    /// start that cannot be waited for must still observe that the Seat is no
    /// longer startable. It is never reopened.
    pub fn force_seal(&self) {
        let _commit = self.lock_effect_commit();
        let _write = self.write_port.lock().expect("write port gate");
        self.effect_latch.force();
    }

    /// Publish a terminal force-seal without waiting for an effect-commit
    /// gate. The force bit is in the same atomic word as the effect latch, so
    /// it immediately closes the publish gate for every commit that has not
    /// yet crossed its real write port.
    pub fn force_seal_without_wait(&self) {
        self.effect_latch.force();
    }

    /// Seal the latch read by the display-manager/starter commit points listed
    /// on `EffectSealLatch` and by the server's effect/route commit points.
    pub fn seal_effect_latch(&self) {
        let _commit = self.lock_effect_commit();
        #[cfg(debug_assertions)]
        if let Some(hook) = self
            .before_seal_publish
            .lock()
            .expect("seal publish hook")
            .clone()
        {
            hook();
        }
        let _write = self.write_port.lock().expect("write port gate");
        self.effect_latch.seal();
    }

    /// Publish the terminal latch without waiting for an effect-commit gate.
    /// When the gate is free the latch is linearized under it; when it is
    /// held by an in-flight commit the lock-free latch is still published
    /// immediately, so the fail-closed isolation verdict stays observable inside
    /// the shared deadline. Commits that read the latch after the store are
    /// refused; an in-flight commit that already read it before the store is a
    /// prior effect that is settled by the account ledger.
    pub fn seal_effect_latch_without_wait(&self) {
        match self.effect_commit.try_lock() {
            Ok(_commit) => {
                #[cfg(debug_assertions)]
                if let Some(hook) = self
                    .before_seal_publish
                    .lock()
                    .expect("seal publish hook")
                    .clone()
                {
                    hook();
                }
                let _write = self.write_port.try_lock().ok();
                self.effect_latch.seal();
            }
            Err(std::sync::TryLockError::Poisoned(_))
            | Err(std::sync::TryLockError::WouldBlock) => self.effect_latch.seal(),
        }
    }

    pub fn effect_latch_sealed(&self) -> bool {
        self.effect_latch.is_sealed()
    }

    pub fn publish_allowed(&self, mode: CommitMode) -> bool {
        self.effect_latch.allows(mode)
    }

    /// Fast pre-check used before acquiring destination locks. It never
    /// replaces the real write-port gate inside `run_commit`.
    pub fn precheck_publish(&self, mode: CommitMode) -> bool {
        let allowed = self.publish_allowed(mode);
        #[cfg(debug_assertions)]
        Self::run_hook(&self.after_publish_check);
        allowed
    }

    /// Close the real write-port gate without waiting. The seal flags are
    /// stored under the gate when it is free, proving no writer is inside its
    /// irreversible write; when the gate is occupied the flags are still
    /// published lock-free so later writers refuse, while the result records
    /// `Busy` so retirement reports an unknown write-port outcome.
    pub fn close_write_port_without_wait(&self) -> WritePortClose {
        let at = Instant::now();
        match self.write_port.try_lock() {
            Ok(_guard) => {
                self.effect_latch.force();
                self.effect_latch.seal();
                WritePortClose::Closed { at }
            }
            Err(_) => {
                self.effect_latch.force();
                self.effect_latch.seal();
                WritePortClose::Busy { at }
            }
        }
    }

    #[cfg(debug_assertions)]
    fn run_hook(slot: &Mutex<Option<Arc<dyn Fn() + Send + Sync>>>) {
        let hook = slot.lock().expect("write port hook").take();
        if let Some(hook) = hook {
            hook();
        }
    }

    /// Serialize a terminal seal with a server commit point. The commit point
    /// holds this guard while it checks the latch and routes, publishes or
    /// applies the effect, so the seal and the commit share one order.
    pub fn lock_effect_commit(&self) -> MutexGuard<'_, ()> {
        self.effect_commit.lock().expect("effect commit gate")
    }

    #[cfg(debug_assertions)]
    pub fn set_before_seal_publish(&self, hook: impl Fn() + Send + Sync + 'static) {
        *self.before_seal_publish.lock().expect("seal publish hook") = Some(Arc::new(hook));
    }

    #[cfg(debug_assertions)]
    pub fn set_after_publish_check(&self, hook: impl Fn() + Send + Sync + 'static) {
        *self
            .after_publish_check
            .lock()
            .expect("after publish check hook") = Some(Arc::new(hook));
    }

    #[cfg(debug_assertions)]
    pub fn set_before_write_port(&self, hook: impl Fn() + Send + Sync + 'static) {
        *self.before_write_port.lock().expect("write port hook") = Some(Arc::new(hook));
    }

    #[cfg(debug_assertions)]
    pub fn set_after_write_port_check(&self, hook: impl Fn() + Send + Sync + 'static) {
        *self.after_write_port_check.lock().expect("write port hook") = Some(Arc::new(hook));
    }

    #[cfg(debug_assertions)]
    pub fn set_after_write_port_commit(&self, hook: impl Fn() + Send + Sync + 'static) {
        *self
            .after_write_port_commit
            .lock()
            .expect("write port hook") = Some(Arc::new(hook));
    }

    pub fn sealed_generation(&self) -> Option<u64> {
        let state = self.state.lock().expect("start gate");
        state.sealed.then_some(state.generation)
    }
}

impl Default for StartGate {
    fn default() -> Self {
        Self::new()
    }
}

impl CommitGate for StartGate {
    fn run_commit(
        &self,
        mode: CommitMode,
        commit: &mut dyn FnMut() -> Result<(), BackendError>,
    ) -> Result<(), CommitError> {
        #[cfg(debug_assertions)]
        Self::run_hook(&self.before_write_port);
        let guard = self.write_port.lock().expect("write port gate");
        if !self.publish_allowed(mode) {
            return Err(CommitError::Refused(CommitRefusal::Sealed));
        }
        #[cfg(debug_assertions)]
        Self::run_hook(&self.after_write_port_check);
        let result = commit();
        drop(guard);
        #[cfg(debug_assertions)]
        Self::run_hook(&self.after_write_port_commit);
        result.map_err(CommitError::Backend)
    }
}

pub enum StartRequest {
    Auth {
        job_id: u64,
        handle: AttemptHandle,
        binding: StartBinding,
    },
    Session {
        job_id: u64,
        request: SessionLaunch,
    },
}

/// Accepted submission binding carried to the real PAM start boundary.
#[derive(Clone)]
pub struct StartBinding {
    pub config: SubmissionConfig,
    pub deadline: Instant,
    pub seat: SeatBinding,
    pub view_generation: u64,
    pub purpose: GreeterPurpose,
    pub form_challenge: GreeterChallenge,
    pub attempt_id: u64,
    pub account: String,
    /// Live human-login authority and fixed-entry probe evaluated inside the
    /// PAM handoff critical section after the final config readback.
    pub probe: Option<Arc<dyn Fn() -> AcceptanceProbeResult + Send + Sync>>,
    /// Attempt-bound C-71-B1 authority proof, re-checked before the secret is
    /// handed to the live execution instance.
    pub authority_binding: Option<AuthorityBinding>,
}

impl std::fmt::Debug for StartBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StartBinding")
            .field("config", &self.config)
            .field("deadline", &self.deadline)
            .field("seat", &self.seat)
            .field("view_generation", &self.view_generation)
            .field("purpose", &self.purpose)
            .field("form_challenge", &self.form_challenge)
            .field("attempt_id", &self.attempt_id)
            .field("account", &self.account)
            .field("probe", &self.probe.as_ref().map(|_| "<probe>"))
            .field("authority_binding", &self.authority_binding)
            .finish()
    }
}

pub enum StartEvent {
    AuthStarted {
        job_id: u64,
        handle: AttemptHandle,
    },
    AuthStartFailed {
        job_id: u64,
        handle: AttemptHandle,
    },
    AuthResult {
        job_id: u64,
        handle: AttemptHandle,
        outcome: AuthResultOutcome,
    },
    SessionStarted {
        job_id: u64,
    },
    SessionFailed {
        job_id: u64,
        error: String,
    },
    SessionReady {
        job_id: u64,
        session: Box<dyn LoginSession>,
    },
}

pub type Hook = Arc<dyn Fn() + Send + Sync>;

/// Deterministic interleaving points for the starter tests. Production leaves
/// every slot empty.
pub struct StarterHooks {
    pub before_start: Mutex<Option<Hook>>,
    pub after_start: Mutex<Option<Hook>>,
    #[cfg(test)]
    pub before_pam_entry: Mutex<Option<Hook>>,
}

impl StarterHooks {
    pub fn new() -> Self {
        StarterHooks {
            before_start: Mutex::new(None),
            after_start: Mutex::new(None),
            #[cfg(test)]
            before_pam_entry: Mutex::new(None),
        }
    }

    fn run_before_start(&self) {
        let hook = self.before_start.lock().expect("before_start hook").clone();
        if let Some(hook) = hook {
            hook();
        }
    }

    fn run_after_start(&self) {
        let hook = self.after_start.lock().expect("after_start hook").clone();
        if let Some(hook) = hook {
            hook();
        }
    }

    fn run_before_pam_entry(&self) {
        #[cfg(test)]
        {
            let hook = self
                .before_pam_entry
                .lock()
                .expect("before_pam_entry hook")
                .clone();
            if let Some(hook) = hook {
                hook();
            }
        }
    }
}

impl Default for StarterHooks {
    fn default() -> Self {
        Self::new()
    }
}

pub struct Starter {
    requests: Sender<StartRequest>,
    events: Receiver<StartEvent>,
}

impl Starter {
    pub fn send(&self, request: StartRequest) {
        let _ = self.requests.send(request);
    }

    pub fn try_send(&self, request: StartRequest) -> bool {
        self.requests.send(request).is_ok()
    }

    pub fn events(&self) -> &Receiver<StartEvent> {
        &self.events
    }
}

pub struct StarterDeps {
    pub gate: Arc<StartGate>,
    pub engine: Arc<Mutex<Engine>>,
    pub jobs: Arc<Mutex<JobRegistry>>,
    pub authority: Arc<RevocationAuthority>,
    pub auth: Option<Arc<dyn Authenticator>>,
    pub launcher: Option<Arc<dyn SessionLauncher>>,
    pub hooks: Arc<StarterHooks>,
    /// Shared with the commit owner so cancel/seal and a PAM segment's
    /// check+effect critical section are strictly ordered.
    pub segments: Arc<Mutex<()>>,
    /// Current protected submission configuration, shared with the display
    /// manager so the start boundary re-reads the same source at handoff.
    pub config_source: Arc<Mutex<Option<SubmissionConfigSource>>>,
    /// The single long-lived executor that closes accepted-attempt PAM
    /// sessions; shared with the display manager so the worker's result
    /// carries a cleanup resource the owner hands back to the same executor.
    pub cleanup: Arc<dyn CleanupExecutor>,
}

pub fn spawn(deps: StarterDeps) -> Starter {
    let (request_tx, request_rx) = std::sync::mpsc::channel();
    let (event_tx, event_rx) = std::sync::mpsc::channel();
    let _ = thread::Builder::new()
        .name("seatloom-display-start".to_string())
        .spawn(move || run(deps, request_rx, event_tx));
    Starter {
        requests: request_tx,
        events: event_rx,
    }
}

fn run(deps: StarterDeps, requests: Receiver<StartRequest>, events: Sender<StartEvent>) {
    while let Ok(request) = requests.recv() {
        match request {
            StartRequest::Auth {
                job_id,
                handle,
                binding,
            } => start_auth(&deps, job_id, handle, binding, &events),
            StartRequest::Session { job_id, request } => {
                start_session(&deps, job_id, request, &events)
            }
        }
    }
}

/// Acquire `mutex` only if it becomes free before `deadline`, using the
/// caller's monotonic clock so a commit and its lock waits observe one
/// deadline.
pub(crate) fn lock_until_clock<'a, T>(
    mutex: &'a Mutex<T>,
    deadline: Instant,
    now: impl Fn() -> Instant,
) -> Option<MutexGuard<'a, T>> {
    loop {
        if now() >= deadline {
            return None;
        }
        match mutex.try_lock() {
            Ok(guard) => {
                // The lock may become free just after the deadline; re-check so
                // a wait that overruns the deadline never returns a guard.
                if now() >= deadline {
                    drop(guard);
                    return None;
                }
                return Some(guard);
            }
            Err(std::sync::TryLockError::WouldBlock) => {
                if now() >= deadline {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(std::sync::TryLockError::Poisoned(_)) => return None,
        }
    }
}

fn start_auth(
    deps: &StarterDeps,
    job_id: u64,
    handle: AttemptHandle,
    binding: StartBinding,
    events: &Sender<StartEvent>,
) {
    let request_deps = AuthRequestDeps {
        gate: deps.gate.clone(),
        engine: deps.engine.clone(),
        jobs: deps.jobs.clone(),
        authority: deps.authority.clone(),
        auth: deps.auth.clone(),
        hooks: deps.hooks.clone(),
        segments: deps.segments.clone(),
        cleanup: deps.cleanup.clone(),
        config_source: deps.config_source.clone(),
        events: events.clone(),
    };
    let authority = deps.authority.clone();
    let spawned = thread::Builder::new()
        .name("seatloom-auth-request".to_string())
        .spawn(move || {
            run_auth_request(request_deps, job_id, handle, binding);
        });
    if spawned.is_err() {
        authority.worker_finished(handle);
        let _ = events.send(StartEvent::AuthStartFailed { job_id, handle });
    }
}

struct AuthRequestDeps {
    gate: Arc<StartGate>,
    engine: Arc<Mutex<Engine>>,
    jobs: Arc<Mutex<JobRegistry>>,
    authority: Arc<RevocationAuthority>,
    auth: Option<Arc<dyn Authenticator>>,
    hooks: Arc<StarterHooks>,
    segments: Arc<Mutex<()>>,
    cleanup: Arc<dyn CleanupExecutor>,
    config_source: Arc<Mutex<Option<SubmissionConfigSource>>>,
    events: Sender<StartEvent>,
}

impl AuthRequestDeps {
    fn fail(&self, job_id: u64, handle: AttemptHandle) {
        self.authority.worker_finished(handle);
        let _ = self
            .events
            .send(StartEvent::AuthStartFailed { job_id, handle });
    }
}

fn run_auth_request(
    deps: AuthRequestDeps,
    job_id: u64,
    handle: AttemptHandle,
    binding: StartBinding,
) {
    let now_clock = || deps.authority.now();
    deps.hooks.run_before_start();
    if deps.gate.force_sealed()
        || deps.gate.effect_latch_sealed()
        || deps.authority.now() >= binding.deadline
        || !deps.authority.is_open(handle)
    {
        deps.fail(job_id, handle);
        return;
    }
    // The protected configuration readback and entry probe may stall without
    // holding the start gate or the Engine. Every return is re-adjudicated
    // through the original attempt handle and deadline.
    let source = deps
        .config_source
        .lock()
        .expect("starter config source")
        .clone();
    let config_current = |binding: &StartBinding| match &source {
        Some(source) => source().as_ref() == Some(&binding.config),
        None => true,
    };
    if !config_current(&binding)
        || deps.authority.now() >= binding.deadline
        || !deps.authority.is_open(handle)
    {
        deps.fail(job_id, handle);
        return;
    }
    let probe_accepted = match &binding.probe {
        Some(probe) => matches!(probe(), AcceptanceProbeResult::Accepted),
        None => true,
    };
    if !probe_accepted
        || deps.authority.now() >= binding.deadline
        || !deps.authority.is_open(handle)
        || !deps.cleanup.is_healthy()
    {
        deps.fail(job_id, handle);
        return;
    }
    if let Some(authority_binding) = &binding.authority_binding {
        let live = deps
            .auth
            .as_ref()
            .is_some_and(|auth| auth.verify_authority(authority_binding));
        if !live || deps.authority.now() >= binding.deadline {
            deps.fail(job_id, handle);
            return;
        }
    }
    // The final readback happens after the probe so a configuration swap
    // while the probe ran still refuses the PAM entry.
    if !config_current(&binding)
        || deps.authority.now() >= binding.deadline
        || !deps.authority.is_open(handle)
    {
        deps.fail(job_id, handle);
        return;
    }
    let Some(gate) = lock_until_clock(&deps.gate.state, binding.deadline, now_clock) else {
        deps.fail(job_id, handle);
        return;
    };
    if gate.is_sealed()
        || deps.gate.force_sealed()
        || deps.gate.effect_latch_sealed()
        || deps.authority.now() >= binding.deadline
        || !deps.authority.is_open(handle)
    {
        drop(gate);
        deps.fail(job_id, handle);
        return;
    }
    let Some(engine) = lock_until_clock(&deps.engine, binding.deadline, now_clock) else {
        drop(gate);
        deps.fail(job_id, handle);
        return;
    };
    let Some(mut jobs) = lock_until_clock(&deps.jobs, binding.deadline, now_clock) else {
        drop(engine);
        drop(gate);
        deps.fail(job_id, handle);
        return;
    };
    let now = deps.authority.now();
    let queued = now < binding.deadline
        && deps.authority.is_open(handle)
        && jobs.begin_start(job_id, &engine, now)
        && jobs.auth_segment_allowed(job_id, &engine, now);
    drop(jobs);
    drop(engine);
    if !queued {
        drop(gate);
        deps.fail(job_id, handle);
        return;
    }
    let pam_binding = PamBinding {
        deadline: binding.deadline,
        seat: binding.seat,
        view_generation: binding.view_generation,
        purpose: binding.purpose,
        form_challenge: binding.form_challenge,
        attempt_id: binding.attempt_id,
        account: binding.account,
        config: binding.config,
        authority_binding: binding.authority_binding.clone(),
    };
    let Some(auth) = deps.auth.clone() else {
        drop(gate);
        deps.fail(job_id, handle);
        return;
    };
    let worker_engine = deps.engine.clone();
    let worker_jobs = deps.jobs.clone();
    let worker_authority = deps.authority.clone();
    let worker_gate = deps.gate.clone();
    let worker_segments = deps.segments.clone();
    let worker_cleanup = deps.cleanup.clone();
    let worker_hooks = deps.hooks.clone();
    let event_tx = deps.events.clone();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();
    let (go_tx, go_rx) = std::sync::mpsc::channel::<AuthWorkerStart>();
    let (started_tx, started_rx) = std::sync::mpsc::channel::<Result<(), String>>();
    let spawned = thread::Builder::new()
        .name("seatloom-auth-worker".to_string())
        .spawn(move || {
            // Establish the worker and its completion observation before the
            // submission gate is allowed to enter PAM.
            let (session_lease, worker_lease) = SessionLease::new();
            if ready_tx.send(()).is_err() {
                return;
            }
            let Ok(start) = go_rx.recv() else {
                return;
            };
            // Test barrier right before the real PAM entry gate so tests can
            // advance the monotonic clock across the deadline after `go_tx`.
            worker_hooks.run_before_pam_entry();
            // Compete atomically with the deadline context for the single
            // `Active -> Starting` PAM entry permission. A permission cannot be
            // reserved by queuing, a readback or an earlier check.
            if worker_authority.now() >= start.binding.deadline {
                worker_authority.worker_finished(start.handle);
                let _ = started_tx.send(Err("deadline passed before PAM entry".to_string()));
                return;
            }
            if worker_gate.force_sealed() || worker_gate.effect_latch_sealed() {
                worker_authority.revoke(start.handle, Disposition::Suppress);
                worker_authority.worker_finished(start.handle);
                let _ = started_tx.send(Err("seat is stopping".to_string()));
                return;
            }
            let Some(request) = worker_authority.claim_pam(start.handle, &start.binding) else {
                worker_authority.worker_finished(start.handle);
                let _ = started_tx.send(Err(
                    "attempt expired or revoked before PAM entry".to_string()
                ));
                return;
            };
            if worker_gate.force_sealed() || worker_gate.effect_latch_sealed() {
                worker_authority.revoke(start.handle, Disposition::Suppress);
                worker_authority.worker_finished(start.handle);
                let _ = started_tx.send(Err("seat is stopping".to_string()));
                return;
            }
            let pending = match start.auth.start(request) {
                Ok(pending) => {
                    if started_tx.send(Ok(())).is_err() {
                        worker_authority.worker_finished(start.handle);
                        return;
                    }
                    pending
                }
                Err(error) => {
                    worker_authority.worker_finished(start.handle);
                    let _ = started_tx.send(Err(error));
                    return;
                }
            };
            let mut permit = SegmentPermit {
                segments: &worker_segments,
                engine: &worker_engine,
                jobs: &worker_jobs,
                job_id,
            };
            let decision = pending.finish(&mut permit);
            match decision {
                AuthDecision::Success { identity, session } => {
                    let resource = worker_cleanup.adopt_session(session);
                    if let Some(resource) = resource {
                        let observer = session_lease.observer();
                        worker_authority.track_resource(Some(start.handle), false, observer);
                        if !worker_authority.result_current(start.handle, worker_authority.now()) {
                            // Late success: close in place on the worker that
                            // created it; the manager only learns the worker
                            // finished and never receives a usable lease.
                            drop(session_lease);
                            worker_authority.worker_finished(start.handle);
                            let _ = event_tx.send(StartEvent::AuthResult {
                                job_id,
                                handle: start.handle,
                                outcome: AuthResultOutcome::Unavailable(
                                    "attempt is no longer current".to_string(),
                                ),
                            });
                            worker_lease.close_after_release(resource);
                            return;
                        }
                        let outcome = AuthResultOutcome::Success {
                            identity,
                            lease: Some(session_lease),
                        };
                        worker_authority.worker_finished(start.handle);
                        let _ = event_tx.send(StartEvent::AuthResult {
                            job_id,
                            handle: start.handle,
                            outcome,
                        });
                        worker_lease.close_after_release(resource);
                    } else {
                        drop(session_lease);
                        worker_authority.worker_finished(start.handle);
                        let outcome = AuthResultOutcome::Success {
                            identity,
                            lease: None,
                        };
                        let _ = event_tx.send(StartEvent::AuthResult {
                            job_id,
                            handle: start.handle,
                            outcome,
                        });
                    }
                }
                AuthDecision::Denied => {
                    drop(session_lease);
                    worker_authority.worker_finished(start.handle);
                    let _ = event_tx.send(StartEvent::AuthResult {
                        job_id,
                        handle: start.handle,
                        outcome: AuthResultOutcome::Denied,
                    });
                }
                AuthDecision::Unavailable(reason) => {
                    drop(session_lease);
                    worker_authority.worker_finished(start.handle);
                    let _ = event_tx.send(StartEvent::AuthResult {
                        job_id,
                        handle: start.handle,
                        outcome: AuthResultOutcome::Unavailable(reason),
                    });
                }
            }
        });
    if spawned.is_err() || ready_rx.recv().is_err() {
        drop(gate);
        deps.fail(job_id, handle);
        return;
    }
    let start_ok = go_tx
        .send(AuthWorkerStart {
            auth,
            handle,
            binding: pam_binding,
        })
        .ok()
        .and_then(|_| started_rx.recv().ok());
    match start_ok {
        Some(Ok(())) => {
            deps.hooks.run_after_start();
            drop(gate);
            let _ = deps.events.send(StartEvent::AuthStarted { job_id, handle });
        }
        Some(Err(error)) => {
            drop(gate);
            eprintln!("seatloomd: authentication did not start: {error}");
            deps.fail(job_id, handle);
        }
        None => {
            drop(gate);
            deps.fail(job_id, handle);
        }
    }
}

struct AuthWorkerStart {
    auth: Arc<dyn Authenticator>,
    handle: AttemptHandle,
    binding: PamBinding,
}

fn start_session(
    deps: &StarterDeps,
    job_id: u64,
    request: SessionLaunch,
    events: &Sender<StartEvent>,
) {
    let gate = deps.gate.lock();
    if gate.is_sealed() || deps.gate.effect_latch_sealed() {
        drop(gate);
        let _ = events.send(StartEvent::SessionFailed {
            job_id,
            error: "seat is stopping".to_string(),
        });
        return;
    }
    let queued = {
        let engine = deps.engine.lock().expect("engine lock");
        let mut jobs = deps.jobs.lock().expect("job registry");
        jobs.begin_start(job_id, &engine, Instant::now())
    };
    if !queued {
        drop(gate);
        let _ = events.send(StartEvent::SessionFailed {
            job_id,
            error: "session job is stale".to_string(),
        });
        return;
    }
    deps.hooks.run_before_start();
    if gate.is_sealed() || deps.gate.force_sealed() || deps.gate.effect_latch_sealed() {
        drop(gate);
        let _ = events.send(StartEvent::SessionFailed {
            job_id,
            error: "seat is stopping".to_string(),
        });
        return;
    }
    let Some(launcher) = deps.launcher.clone() else {
        drop(gate);
        let _ = events.send(StartEvent::SessionFailed {
            job_id,
            error: "session launcher unavailable".to_string(),
        });
        return;
    };
    match launcher.spawn(&request) {
        Ok(pending) => {
            deps.hooks.run_after_start();
            drop(gate);
            let _ = events.send(StartEvent::SessionStarted { job_id });
            let event_tx = events.clone();
            let engine = deps.engine.clone();
            let jobs = deps.jobs.clone();
            let worker_gate = deps.gate.clone();
            let spawned = thread::Builder::new()
                .name("seatloom-session-worker".to_string())
                .spawn(move || {
                    let mut credential = |pid: u32, start_time: u64| {
                        let mut engine = engine.lock().expect("engine lock");
                        let jobs = jobs.lock().expect("job registry");
                        // The terminal gate is re-read while both the Engine
                        // and job registry locks are held, so a seal that set
                        // the latch while this closure waited for either lock
                        // can never issue a credential for the withdrawn job.
                        if worker_gate.force_sealed() || worker_gate.effect_latch_sealed() {
                            return Err("session authorization is no longer active".to_string());
                        }
                        match jobs.issue_credential(
                            job_id,
                            &mut engine,
                            Instant::now(),
                            pid,
                            start_time,
                        ) {
                            Some(Ok(credential)) => Ok(credential),
                            _ => Err("session authorization is no longer active".to_string()),
                        }
                    };
                    let pending = pending;
                    let result = finish_session(pending, &mut credential);
                    match result {
                        Ok(session) => {
                            let _ = event_tx.send(StartEvent::SessionReady { job_id, session });
                        }
                        Err(error) => {
                            let _ = event_tx.send(StartEvent::SessionFailed { job_id, error });
                        }
                    }
                });
            if spawned.is_err() {
                let _ = events.send(StartEvent::SessionFailed {
                    job_id,
                    error: "session worker unavailable".to_string(),
                });
            }
        }
        Err(error) => {
            drop(gate);
            let _ = events.send(StartEvent::SessionFailed {
                job_id,
                error: error.to_string(),
            });
        }
    }
}

fn finish_session(
    pending: Box<dyn PendingSession>,
    credential: &mut dyn FnMut(u32, u64) -> Result<Vec<u8>, String>,
) -> Result<Box<dyn LoginSession>, String> {
    pending.finish(credential).map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc::{Receiver, Sender};
    use std::time::Duration;

    use seatloom_core::{
        AuthRequest, Clock, CredentialSigner, EngineConfig, GreeterChallenge, GreeterPurpose,
        HeadlessBackend, ManualClock, OutputConfig, PendingAuthentication, SeatConfig, SeatState,
        Secret, StaticProcessVerifier,
    };

    use crate::effect::{EffectGens, PamJob};
    use crate::revocation::{AttemptSpec, RevocationAuthority};

    struct CountingAuth {
        starts: Arc<AtomicUsize>,
        entered: Arc<AtomicUsize>,
        gate: Mutex<Option<Receiver<()>>>,
        delivered: Mutex<Vec<String>>,
    }

    struct Pending {
        entered: Arc<AtomicUsize>,
        gate: Option<Receiver<()>>,
    }

    impl PendingAuthentication for Pending {
        fn finish(
            self: Box<Self>,
            _permit: &mut dyn seatloom_core::auth::AuthPermit,
        ) -> AuthDecision {
            if let Some(gate) = self.gate {
                self.entered.fetch_add(1, Ordering::SeqCst);
                let _ = gate.recv();
            }
            AuthDecision::Denied
        }
    }

    impl Authenticator for CountingAuth {
        fn start(&self, _request: AuthRequest) -> Result<Box<dyn PendingAuthentication>, String> {
            self.starts.fetch_add(1, Ordering::SeqCst);
            self.delivered
                .lock()
                .expect("delivered")
                .push(_request.account.clone());
            Ok(Box::new(Pending {
                entered: self.entered.clone(),
                gate: self.gate.lock().expect("gate").take(),
            }))
        }
    }

    fn engine_with_clock(clock: Arc<ManualClock>) -> Arc<Mutex<Engine>> {
        let verifier = Arc::new(StaticProcessVerifier::new());
        let engine = Engine::new(
            EngineConfig::new(SeatConfig {
                seat_id: 1,
                outputs: vec![OutputConfig::standard("primary", 640, 480)],
            }),
            clock.clone(),
            verifier,
            CredentialSigner::new([1; 32], 1),
            Box::new(HeadlessBackend::new(clock)),
        )
        .expect("engine");
        Arc::new(Mutex::new(engine))
    }

    fn engine() -> Arc<Mutex<Engine>> {
        engine_with_clock(Arc::new(ManualClock::new(1)))
    }

    fn manual_authority(clock: &Arc<ManualClock>, base: Instant) -> Arc<RevocationAuthority> {
        let clock = clock.clone();
        RevocationAuthority::with_clock(
            1,
            Arc::new(move || base + Duration::from_nanos(clock.mono_ns())),
        )
    }

    fn request() -> AuthRequest {
        AuthRequest {
            account: "alice".to_string(),
            secret: Secret::from_bytes(b"hunter2".to_vec()),
            seat_id: 1,
            seat_generation: 1,
            challenge_id: 1,
            challenge_generation: 1,
            purpose: seatloom_core::AuthPurpose::Login,
            pam_service: "seatloom".to_string(),
            view_generation: 1,
            attempt_id: 1,
            config_generation: "gen-1".to_string(),
        }
    }

    fn submission_config() -> crate::display_manager::SubmissionConfig {
        crate::display_manager::SubmissionConfig {
            generation: "gen-1".to_string(),
            login_accept_timeout: Duration::from_secs(30),
            pam_service: "seatloom".to_string(),
            fixed_entry: "/usr/bin/true".to_string(),
            user_session_entry: "/usr/bin/true".to_string(),
        }
    }

    fn binding(deadline: Instant) -> StartBinding {
        StartBinding {
            config: submission_config(),
            deadline,
            seat: SeatBinding {
                seat_id: 1,
                seat_generation: 1,
            },
            view_generation: 1,
            purpose: GreeterPurpose::Login,
            form_challenge: GreeterChallenge {
                id: 1,
                generation: 1,
            },
            attempt_id: 1,
            account: "alice".to_string(),
            probe: None,
            authority_binding: None,
        }
    }

    fn accepted_attempt(
        authority: &RevocationAuthority,
        timeout: Duration,
    ) -> (AttemptHandle, Instant) {
        accepted_attempt_at(
            authority,
            Instant::now(),
            timeout,
            GreeterChallenge {
                id: 1,
                generation: 1,
            },
        )
    }

    fn accepted_attempt_at(
        authority: &RevocationAuthority,
        submitted_at: Instant,
        timeout: Duration,
        form_challenge: GreeterChallenge,
    ) -> (AttemptHandle, Instant) {
        let form_handle = authority.open_test_form("alice");
        let Some(handle) = authority.begin_attempt(
            1,
            AttemptSpec {
                seat_generation: Some(1),
                view_generation: 1,
                purpose: GreeterPurpose::Login,
                form_challenge,
                form_attempt_id: 1,
                form_handle,
                submitted_at,
                initial_timeout: timeout,
                initial_config: submission_config(),
            },
        ) else {
            panic!("attempt must open against the fillable form");
        };
        assert!(authority.attach_seat_generation(handle, 1));
        let mut auth_request = request();
        auth_request.challenge_id = form_challenge.id;
        auth_request.challenge_generation = form_challenge.generation;
        assert!(authority.store_request(handle, auth_request));
        assert!(authority.mark_accepted(handle));
        (handle, authority.deadline(handle).expect("deadline"))
    }

    struct ManualPamFixture {
        clock: Arc<ManualClock>,
        engine: Arc<Mutex<Engine>>,
        authority: Arc<RevocationAuthority>,
        handle: AttemptHandle,
        job_id: u64,
        starter: Starter,
        auth: Arc<CountingAuth>,
        entered_rx: Receiver<()>,
        release_tx: Sender<()>,
        timeout: Duration,
    }

    fn manual_pam_fixture() -> ManualPamFixture {
        let clock = Arc::new(ManualClock::new(1));
        let base = Instant::now();
        let engine = engine_with_clock(clock.clone());
        let (challenge_id, challenge_generation) = {
            let mut engine = engine.lock().expect("engine");
            engine.display_manager_ready(true, true);
            engine.begin_authentication().expect("login challenge")
        };
        let gens = {
            let engine = engine.lock().expect("engine");
            let lifecycle = engine.system().lifecycle();
            EffectGens {
                state: engine.system().state(),
                pause_generation: lifecycle.pause_generation(),
                device_generation: lifecycle.device_generation(),
                layout_generation: lifecycle.layout_generation(),
            }
        };
        let authority = manual_authority(&clock, base);
        let submitted_at = base + Duration::from_nanos(clock.mono_ns());
        let timeout = Duration::from_secs(5);
        let (handle, deadline) = accepted_attempt_at(
            &authority,
            submitted_at,
            timeout,
            GreeterChallenge {
                id: challenge_id,
                generation: challenge_generation,
            },
        );
        let jobs = Arc::new(Mutex::new(JobRegistry::default()));
        let job_id = jobs.lock().expect("jobs").queue_auth(PamJob {
            id: 0,
            attempt_id: 1,
            purpose: GreeterPurpose::Login,
            challenge_id,
            challenge_generation,
            gens,
            deadline: submitted_at + Duration::from_secs(30),
        });
        let auth = Arc::new(CountingAuth {
            starts: Arc::new(AtomicUsize::new(0)),
            entered: Arc::new(AtomicUsize::new(0)),
            gate: Mutex::new(None),
            delivered: Mutex::new(Vec::new()),
        });
        let hooks = Arc::new(StarterHooks::new());
        let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
        let entered_tx = Mutex::new(entered_tx);
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = Mutex::new(Some(release_rx));
        *hooks.before_pam_entry.lock().expect("hook") = Some(Arc::new(move || {
            let _ = entered_tx.lock().expect("entered").send(());
            let receiver = release_rx.lock().expect("release").take();
            if let Some(rx) = receiver {
                let _ = rx.recv();
            }
        }));
        let starter = spawn(StarterDeps {
            gate: Arc::new(StartGate::new()),
            engine: engine.clone(),
            jobs: jobs.clone(),
            authority: authority.clone(),
            auth: Some(auth.clone()),
            launcher: None,
            hooks,
            segments: Arc::new(Mutex::new(())),
            config_source: Arc::new(Mutex::new(None)),
            cleanup: crate::cleanup::default_cleanup_executor(),
        });
        let mut binding = binding(deadline);
        binding.form_challenge = GreeterChallenge {
            id: challenge_id,
            generation: challenge_generation,
        };
        starter.send(StartRequest::Auth {
            job_id,
            handle,
            binding,
        });
        ManualPamFixture {
            clock,
            engine,
            authority,
            handle,
            job_id,
            starter,
            auth,
            entered_rx,
            release_tx,
            timeout,
        }
    }

    #[test]
    fn sealed_gate_refuses_a_queued_job_with_zero_auth_calls() {
        let gate = Arc::new(StartGate::new());
        gate.lock().seal(0);
        let auth = Arc::new(CountingAuth {
            starts: Arc::new(AtomicUsize::new(0)),
            entered: Arc::new(AtomicUsize::new(0)),
            gate: Mutex::new(None),
            delivered: Mutex::new(Vec::new()),
        });
        let jobs = Arc::new(Mutex::new(JobRegistry::default()));
        let authority = RevocationAuthority::for_seat(1);
        let (handle, deadline) = accepted_attempt(&authority, Duration::from_secs(30));
        let starter = spawn(StarterDeps {
            gate: gate.clone(),
            engine: engine(),
            jobs: jobs.clone(),
            authority: authority.clone(),
            auth: Some(auth.clone()),
            launcher: None,
            hooks: Arc::new(StarterHooks::new()),
            segments: Arc::new(Mutex::new(())),
            config_source: Arc::new(Mutex::new(None)),
            cleanup: crate::cleanup::default_cleanup_executor(),
        });
        let job_id = {
            let mut jobs = jobs.lock().expect("jobs");
            jobs.queue_auth(PamJob {
                id: 0,
                attempt_id: 1,
                purpose: GreeterPurpose::Login,
                challenge_id: 1,
                challenge_generation: 1,
                gens: EffectGens {
                    state: seatloom_core::SeatState::Authenticating,
                    pause_generation: 0,
                    device_generation: 1,
                    layout_generation: 1,
                },
                deadline: Instant::now() + Duration::from_secs(30),
            })
        };
        starter.send(StartRequest::Auth {
            job_id,
            handle,
            binding: binding(deadline),
        });
        match starter
            .events()
            .recv_timeout(Duration::from_secs(2))
            .expect("start rejection")
        {
            StartEvent::AuthStartFailed {
                job_id: rejected,
                handle: rejected_handle,
            } => {
                assert_eq!(rejected, job_id);
                assert_eq!(rejected_handle, handle);
            }
            _ => panic!("sealed gate must reject before any external call"),
        }
        assert_eq!(auth.starts.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn budget_lock_wait_past_the_original_deadline_never_starts_pam() {
        let gate = Arc::new(StartGate::new());
        let engine = engine();
        let (challenge_id, challenge_generation) = {
            let mut engine = engine.lock().expect("engine");
            engine.display_manager_ready(true, true);
            engine.begin_authentication().expect("login challenge")
        };
        let gens = {
            let engine = engine.lock().expect("engine");
            let lifecycle = engine.system().lifecycle();
            EffectGens {
                state: engine.system().state(),
                pause_generation: lifecycle.pause_generation(),
                device_generation: lifecycle.device_generation(),
                layout_generation: lifecycle.layout_generation(),
            }
        };
        let auth = Arc::new(CountingAuth {
            starts: Arc::new(AtomicUsize::new(0)),
            entered: Arc::new(AtomicUsize::new(0)),
            gate: Mutex::new(None),
            delivered: Mutex::new(Vec::new()),
        });
        let jobs = Arc::new(Mutex::new(JobRegistry::default()));
        let authority = RevocationAuthority::for_seat(1);
        let (handle, deadline) = accepted_attempt(&authority, Duration::from_millis(60));
        let jobs_guard = jobs.lock().expect("hold job registry");
        let mut guard = jobs_guard;
        let job_id = guard.queue_auth(PamJob {
            id: 0,
            attempt_id: 1,
            purpose: GreeterPurpose::Login,
            challenge_id,
            challenge_generation,
            gens,
            deadline: Instant::now() + Duration::from_secs(30),
        });
        let starter = spawn(StarterDeps {
            gate: gate.clone(),
            engine: engine.clone(),
            jobs: jobs.clone(),
            authority: authority.clone(),
            auth: Some(auth.clone()),
            launcher: None,
            hooks: Arc::new(StarterHooks::new()),
            segments: Arc::new(Mutex::new(())),
            config_source: Arc::new(Mutex::new(None)),
            cleanup: crate::cleanup::default_cleanup_executor(),
        });
        // The job's own deadline is far away, but the binding deadline is
        // here. Waiting for the job registry crosses the binding deadline;
        // the final monotonic re-read must refuse PAM.
        starter.send(StartRequest::Auth {
            job_id,
            handle,
            binding: binding(deadline),
        });
        thread::sleep(Duration::from_millis(120));
        drop(guard);
        match starter
            .events()
            .recv_timeout(Duration::from_secs(2))
            .expect("start rejection after lock wait")
        {
            StartEvent::AuthStartFailed {
                job_id: rejected, ..
            } => assert_eq!(rejected, job_id),
            _ => panic!("a lock wait past the deadline must not start PAM"),
        }
        assert_eq!(auth.starts.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn last_readback_that_crosses_the_deadline_never_starts_pam() {
        let gate = Arc::new(StartGate::new());
        let engine = engine();
        let (challenge_id, challenge_generation) = {
            let mut engine = engine.lock().expect("engine");
            engine.display_manager_ready(true, true);
            engine.begin_authentication().expect("login challenge")
        };
        let gens = {
            let engine = engine.lock().expect("engine");
            let lifecycle = engine.system().lifecycle();
            EffectGens {
                state: engine.system().state(),
                pause_generation: lifecycle.pause_generation(),
                device_generation: lifecycle.device_generation(),
                layout_generation: lifecycle.layout_generation(),
            }
        };
        let auth = Arc::new(CountingAuth {
            starts: Arc::new(AtomicUsize::new(0)),
            entered: Arc::new(AtomicUsize::new(0)),
            gate: Mutex::new(None),
            delivered: Mutex::new(Vec::new()),
        });
        let jobs = Arc::new(Mutex::new(JobRegistry::default()));
        let authority = RevocationAuthority::for_seat(1);
        let (handle, deadline) = accepted_attempt(&authority, Duration::from_millis(60));
        let job_id = jobs.lock().expect("jobs").queue_auth(PamJob {
            id: 0,
            attempt_id: 1,
            purpose: GreeterPurpose::Login,
            challenge_id,
            challenge_generation,
            gens,
            deadline: Instant::now() + Duration::from_secs(30),
        });
        let starter = spawn(StarterDeps {
            gate: gate.clone(),
            engine: engine.clone(),
            jobs: jobs.clone(),
            authority: authority.clone(),
            auth: Some(auth.clone()),
            launcher: None,
            hooks: Arc::new(StarterHooks::new()),
            segments: Arc::new(Mutex::new(())),
            config_source: Arc::new(Mutex::new(None)),
            cleanup: crate::cleanup::default_cleanup_executor(),
        });
        let mut binding = binding(deadline);
        // The final authority readback consumes the remaining window. The
        // monotonic clock must be re-read after it, not carried from before
        // the locks and probe.
        binding.probe = Some(Arc::new(|| {
            thread::sleep(Duration::from_millis(120));
            AcceptanceProbeResult::Accepted
        }));
        starter.send(StartRequest::Auth {
            job_id,
            handle,
            binding,
        });
        match starter
            .events()
            .recv_timeout(Duration::from_secs(2))
            .expect("start rejection after the probe")
        {
            StartEvent::AuthStartFailed {
                job_id: rejected, ..
            } => assert_eq!(rejected, job_id),
            _ => panic!("a readback crossing the deadline must not start PAM"),
        }
        assert_eq!(auth.starts.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn pam_entry_at_the_original_deadline_never_starts_pam() {
        let fixture = manual_pam_fixture();
        fixture
            .entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the worker must reach the PAM entry barrier");
        fixture.clock.advance(fixture.timeout.as_nanos() as u64);
        let _ = fixture.release_tx.send(());
        match fixture
            .starter
            .events()
            .recv_timeout(Duration::from_secs(2))
            .expect("start failure after the deadline")
        {
            StartEvent::AuthStartFailed { job_id, handle } => {
                assert_eq!(job_id, fixture.job_id);
                assert_eq!(handle, fixture.handle);
            }
            _ => panic!("a deadline reached before PAM entry must not start authentication"),
        }
        assert_eq!(
            fixture.auth.starts.load(Ordering::SeqCst),
            0,
            "PAM must not start when the original deadline elapsed before entry"
        );
        assert!(
            fixture.auth.delivered.lock().expect("delivered").is_empty(),
            "no account or secret may be delivered to PAM after the deadline"
        );
        {
            let engine = fixture.engine.lock().expect("engine");
            assert_eq!(engine.system().state(), SeatState::Authenticating);
            assert_eq!(engine.login_count(), 0);
        }
        assert!(!fixture.authority.is_live(fixture.handle));
        thread::sleep(Duration::from_millis(30));
        assert_eq!(fixture.auth.starts.load(Ordering::SeqCst), 0);
        assert!(fixture.auth.delivered.lock().expect("delivered").is_empty());
    }

    #[test]
    fn pam_entry_before_the_deadline_starts_pam_once() {
        let fixture = manual_pam_fixture();
        fixture
            .entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the worker must reach the PAM entry barrier");
        let remaining_ns = fixture.timeout.as_nanos() as u64;
        fixture.clock.advance(remaining_ns - 1_000_000);
        let _ = fixture.release_tx.send(());
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while fixture.auth.starts.load(Ordering::SeqCst) == 0 {
            assert!(
                Instant::now() < wait_deadline,
                "the boundary case did not enter PAM before the deadline"
            );
            thread::sleep(Duration::from_millis(1));
        }
        thread::sleep(Duration::from_millis(30));
        assert_eq!(
            fixture.auth.starts.load(Ordering::SeqCst),
            1,
            "the boundary case must start PAM exactly once"
        );
        assert_eq!(
            fixture.auth.delivered.lock().expect("delivered").as_slice(),
            ["alice"]
        );
        assert_eq!(fixture.engine.lock().expect("engine").login_count(), 0);
    }
}

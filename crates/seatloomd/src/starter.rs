//! Managed starter: the bounded start hand-off for PAM and session launch.
//!
//! `Starting` is a real boundary. The starter holds the start gate across the
//! `Queued -> Starting` mark and the bounded external call (`pam_start` or
//! process spawn), then hands the blocking part (PAM authenticate / session
//! handshake) to a worker thread and returns to its loop. A stop takes the
//! same gate to seal, so if the stop wins the gate the start makes zero calls;
//! if the start wins, it has crossed the real start boundary before the stop
//! proceeds. `SealAck` is sent by the starter thread itself once it holds the
//! gate again, never by a worker blocked in an external call.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::Instant;

use seatloom_core::{
    AuthDecision, AuthPermit, AuthRequest, AuthStage, Authenticator, Engine, LoginSession,
    PendingSession, SessionLaunch, SessionLauncher,
};

use crate::effect::JobRegistry;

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

/// Shared between the commit owner (which seals under it) and the starter
/// (which starts under it). Holding this mutex is what makes `Queued ->
/// Starting` and a stop linearized.
pub struct StartGate {
    state: Mutex<GateState>,
    forced: AtomicBool,
}

impl StartGate {
    pub fn new() -> Self {
        StartGate {
            state: Mutex::new(GateState {
                sealed: false,
                generation: 0,
            }),
            forced: AtomicBool::new(false),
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
        self.forced.load(Ordering::SeqCst) || self.state.lock().expect("start gate").is_sealed()
    }
    pub fn force_sealed(&self) -> bool {
        self.forced.load(Ordering::SeqCst)
    }

    /// Publish the seal on the gate state while the caller holds its lock.
    pub fn mark_sealed(&self, guard: &mut MutexGuard<'_, GateState>, generation: u64) {
        guard.seal(generation);
    }

    /// Reopen while the caller holds the gate from before the resume commit,
    /// so no seal can interleave between the proven device and the reopened
    /// start path.
    pub fn reopen(&self, guard: &mut MutexGuard<'_, GateState>) {
        if !self.forced.load(Ordering::SeqCst) {
            guard.reopen();
        }
    }

    /// Lock-free seal for the forced-isolation branch: a start that cannot be
    /// waited for must still observe that the Seat is no longer startable.
    pub fn force_seal(&self) {
        self.forced.store(true, Ordering::SeqCst);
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

pub enum StartRequest {
    Auth { job_id: u64, request: AuthRequest },
    Session { job_id: u64, request: SessionLaunch },
    Seal,
}

pub enum StartEvent {
    AuthStarted {
        job_id: u64,
    },
    AuthStartFailed {
        job_id: u64,
    },
    AuthResult {
        job_id: u64,
        decision: AuthDecision,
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
    SealAck,
}

pub type Hook = Arc<dyn Fn() + Send + Sync>;

/// Deterministic interleaving points for the starter tests. Production leaves
/// every slot empty.
pub struct StarterHooks {
    pub before_start: Mutex<Option<Hook>>,
    pub after_start: Mutex<Option<Hook>>,
}

impl StarterHooks {
    pub fn new() -> Self {
        StarterHooks {
            before_start: Mutex::new(None),
            after_start: Mutex::new(None),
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

    pub fn events(&self) -> &Receiver<StartEvent> {
        &self.events
    }
}

pub struct StarterDeps {
    pub gate: Arc<StartGate>,
    pub engine: Arc<Mutex<Engine>>,
    pub jobs: Arc<Mutex<JobRegistry>>,
    pub auth: Option<Arc<dyn Authenticator>>,
    pub launcher: Option<Arc<dyn SessionLauncher>>,
    pub hooks: Arc<StarterHooks>,
    /// Shared with the commit owner so cancel/seal and a PAM segment's
    /// check+effect critical section are strictly ordered.
    pub segments: Arc<Mutex<()>>,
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
            StartRequest::Seal => {
                // Take the gate before acknowledging: an in-flight bounded start
                // has returned, and every later start observes the sealed flag.
                let _gate = deps.gate.lock();
                let _ = events.send(StartEvent::SealAck);
            }
            StartRequest::Auth { job_id, request } => start_auth(&deps, job_id, request, &events),
            StartRequest::Session { job_id, request } => {
                start_session(&deps, job_id, request, &events)
            }
        }
    }
}

fn start_auth(deps: &StarterDeps, job_id: u64, request: AuthRequest, events: &Sender<StartEvent>) {
    let gate = deps.gate.lock();
    if gate.is_sealed() {
        drop(gate);
        let _ = events.send(StartEvent::AuthStartFailed { job_id });
        return;
    }
    let queued = {
        let engine = deps.engine.lock().expect("engine lock");
        let mut jobs = deps.jobs.lock().expect("job registry");
        jobs.begin_start(job_id, &engine, Instant::now())
    };
    if !queued {
        drop(gate);
        let _ = events.send(StartEvent::AuthStartFailed { job_id });
        return;
    }
    deps.hooks.run_before_start();
    // A forced seal during the hook sets only the atomic flag; re-check the
    // gate immediately before the real start call while still holding it.
    if gate.is_sealed() || deps.gate.force_sealed() {
        drop(gate);
        let _ = events.send(StartEvent::AuthStartFailed { job_id });
        return;
    }
    let Some(auth) = deps.auth.clone() else {
        drop(gate);
        let _ = events.send(StartEvent::AuthStartFailed { job_id });
        return;
    };
    match auth.start(request) {
        Ok(pending) => {
            deps.hooks.run_after_start();
            drop(gate);
            let _ = events.send(StartEvent::AuthStarted { job_id });
            let event_tx = events.clone();
            let worker_engine = deps.engine.clone();
            let worker_jobs = deps.jobs.clone();
            let worker_segments = deps.segments.clone();
            let spawned = thread::Builder::new()
                .name("seatloom-auth-worker".to_string())
                .spawn(move || {
                    let mut permit = SegmentPermit {
                        segments: &worker_segments,
                        engine: &worker_engine,
                        jobs: &worker_jobs,
                        job_id,
                    };
                    let decision = pending.finish(&mut permit);
                    let _ = event_tx.send(StartEvent::AuthResult { job_id, decision });
                });
            if spawned.is_err() {
                let _ = events.send(StartEvent::AuthResult {
                    job_id,
                    decision: AuthDecision::Unavailable("auth worker unavailable".to_string()),
                });
            }
        }
        Err(error) => {
            drop(gate);
            eprintln!("seatloomd: authentication did not start: {error}");
            let _ = events.send(StartEvent::AuthStartFailed { job_id });
        }
    }
}

fn start_session(
    deps: &StarterDeps,
    job_id: u64,
    request: SessionLaunch,
    events: &Sender<StartEvent>,
) {
    let gate = deps.gate.lock();
    if gate.is_sealed() {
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
    if gate.is_sealed() || deps.gate.force_sealed() {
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
            let spawned = thread::Builder::new()
                .name("seatloom-session-worker".to_string())
                .spawn(move || {
                    let mut credential = |pid: u32, start_time: u64| {
                        let mut engine = engine.lock().expect("engine lock");
                        let jobs = jobs.lock().expect("job registry");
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
    use std::sync::mpsc::{channel, Receiver};
    use std::time::Duration;

    use seatloom_core::{
        CredentialSigner, EngineConfig, GreeterPurpose, HeadlessBackend, ManualClock, OutputConfig,
        PendingAuthentication, SeatConfig, Secret, StaticProcessVerifier,
    };

    use crate::effect::{EffectGens, PamJob};

    struct CountingAuth {
        starts: Arc<AtomicUsize>,
        entered: Arc<AtomicUsize>,
        gate: Mutex<Option<Receiver<()>>>,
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
            Ok(Box::new(Pending {
                entered: self.entered.clone(),
                gate: self.gate.lock().expect("gate").take(),
            }))
        }
    }

    fn engine() -> Arc<Mutex<Engine>> {
        let verifier = Arc::new(StaticProcessVerifier::new());
        let clock = Arc::new(ManualClock::new(1));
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

    fn request() -> AuthRequest {
        AuthRequest {
            account: "alice".to_string(),
            secret: Secret::from_bytes(b"hunter2".to_vec()),
            seat_id: 1,
            seat_generation: 1,
            challenge_id: 1,
            challenge_generation: 1,
            purpose: seatloom_core::AuthPurpose::Login,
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
        });
        let jobs = Arc::new(Mutex::new(JobRegistry::default()));
        let starter = spawn(StarterDeps {
            gate: gate.clone(),
            engine: engine(),
            jobs: jobs.clone(),
            auth: Some(auth.clone()),
            launcher: None,
            hooks: Arc::new(StarterHooks::new()),
            segments: Arc::new(Mutex::new(())),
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
            request: request(),
        });
        match starter
            .events()
            .recv_timeout(Duration::from_secs(2))
            .expect("start rejection")
        {
            StartEvent::AuthStartFailed { job_id: rejected } => assert_eq!(rejected, job_id),
            _ => panic!("sealed gate must reject before any external call"),
        }
        assert_eq!(auth.starts.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn seal_ack_comes_from_the_starter_while_a_worker_blocks_in_finish() {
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
        let (release, blocked) = channel();
        let auth = Arc::new(CountingAuth {
            starts: Arc::new(AtomicUsize::new(0)),
            entered: Arc::new(AtomicUsize::new(0)),
            gate: Mutex::new(Some(blocked)),
        });
        let jobs = Arc::new(Mutex::new(JobRegistry::default()));
        let job_id = {
            let mut jobs = jobs.lock().expect("jobs");
            jobs.queue_auth(PamJob {
                id: 0,
                attempt_id: 1,
                purpose: GreeterPurpose::Login,
                challenge_id,
                challenge_generation,
                gens,
                deadline: Instant::now() + Duration::from_secs(30),
            })
        };
        let starter = spawn(StarterDeps {
            gate: gate.clone(),
            engine: engine.clone(),
            jobs: jobs.clone(),
            auth: Some(auth.clone()),
            launcher: None,
            hooks: Arc::new(StarterHooks::new()),
            segments: Arc::new(Mutex::new(())),
        });
        starter.send(StartRequest::Auth {
            job_id,
            request: request(),
        });
        // Wait until the worker is blocked inside the external call.
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while auth.entered.load(Ordering::SeqCst) == 0 && std::time::Instant::now() < deadline {
            let _ = starter.events().recv_timeout(Duration::from_millis(20));
        }
        assert!(auth.entered.load(Ordering::SeqCst) > 0);
        // The seal is acknowledged by the starter thread, not by the blocked
        // worker: the ack must arrive while the worker is still blocked.
        starter.send(StartRequest::Seal);
        let acked = starter
            .events()
            .recv_timeout(Duration::from_secs(1))
            .expect("seal ack");
        assert!(matches!(acked, StartEvent::SealAck));
        assert_eq!(auth.entered.load(Ordering::SeqCst), 1);
        drop(release);
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut saw_result = false;
        while std::time::Instant::now() < deadline {
            if let Ok(StartEvent::AuthResult { job_id: id, .. }) =
                starter.events().recv_timeout(Duration::from_millis(50))
            {
                if id == job_id {
                    saw_result = true;
                    break;
                }
            }
        }
        assert!(saw_result, "released worker must deliver its late result");
    }
}

//! Single commit owner for Seat effects.
//!
//! The display manager no longer exports "the check passed" booleans. Every
//! effect is a `commit_*` call that, under one Engine lock, validates the
//! original job, transition, challenge or login identity against the current
//! pause/device/layout generations and applies that effect in the same critical
//! section. A plan that no longer matches is `Deferred`: it changes no layer,
//! calls no backend and publishes nothing, so the caller keeps its dirty flag.
//! An `Uncertain` backend outcome isolates the Seat under the same lock, never
//! flips a success and never opens an entry. A `Rejected` transition is handed
//! back to the caller for its transition handling. Resources are handed out of
//! the lock exactly once, and only from an accepted commit.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::TryLockError;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use seatloom_core::credential::{PURPOSE_DESKTOP, ROLE_COMPOSITOR};
use seatloom_core::render::trusted_surface;
use seatloom_core::{
    AuthDecision, BackendError, DeviceResumeProof, Engine, GreeterChallenge, GreeterPhase,
    GreeterPurpose, GreeterSubmission, GreeterView, IssueRequest, LoginGrant, LoginSession,
    PamSession, ResumeTarget, RetireTarget, SeatState, TransitionProof, TrustedLayerKind,
    UserIdentity,
};

use crate::display_manager::{DisplayError, DisplayOutput};
use crate::starter::StartGate;

/// Generations a plan was bound to when the work was queued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EffectGens {
    pub state: SeatState,
    pub pause_generation: u64,
    pub device_generation: u32,
    pub layout_generation: u32,
}

impl EffectGens {
    /// A committed effect must still be the one the plan was made for. Resume
    /// publication runs while effects are still sealed (the sealed flag is the
    /// reason a resume is pending at all), so it explicitly allows that flag;
    /// every other commit refuses while sealed.
    pub fn matches(&self, engine: &Engine, allow_sealed: bool) -> bool {
        let lifecycle = engine.system().lifecycle();
        self.state == engine.system().state()
            && self.pause_generation == lifecycle.pause_generation()
            && self.device_generation == lifecycle.device_generation()
            && self.layout_generation == lifecycle.layout_generation()
            && (allow_sealed || !lifecycle.effects_sealed())
    }
}

#[derive(Debug)]
pub enum CommitOutcome<T> {
    Committed(T),
    Deferred,
    Rejected(String),
    Uncertain(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobPhase {
    Queued,
    Starting,
    Stale,
}

#[derive(Clone, Debug)]
pub struct PamJob {
    pub id: u64,
    pub attempt_id: u64,
    pub purpose: GreeterPurpose,
    pub challenge_id: u64,
    pub challenge_generation: u32,
    pub gens: EffectGens,
    pub deadline: Instant,
}

#[derive(Clone, Debug)]
pub struct SessionJob {
    pub id: u64,
    pub login_instance: u64,
    pub login_generation: u32,
    pub domain: u64,
    pub seat: u64,
    pub seat_generation: u32,
    pub uid: u32,
    pub account: String,
    pub gens: EffectGens,
    pub prep_started: Instant,
    pub deadline: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthKind {
    Login,
    Unlock,
}

#[derive(Clone, Debug)]
pub struct QueuedJob {
    pub kind: AuthKind,
    pub phase: JobPhase,
    pub auth: Option<PamJob>,
    pub session: Option<SessionJob>,
}

impl QueuedJob {
    pub fn gens(&self) -> EffectGens {
        match (&self.auth, &self.session) {
            (Some(job), _) => job.gens,
            (_, Some(job)) => job.gens,
            _ => unreachable!("queued job carries a binding"),
        }
    }

    pub fn deadline(&self) -> Instant {
        match (&self.auth, &self.session) {
            (Some(job), _) => job.deadline,
            (_, Some(job)) => job.deadline,
            _ => unreachable!("queued job carries a binding"),
        }
    }

    pub fn expected_state(&self) -> SeatState {
        if self.session.is_some() {
            return SeatState::Preparing;
        }
        match self.kind {
            AuthKind::Login => SeatState::Authenticating,
            AuthKind::Unlock => SeatState::Locked,
        }
    }

    pub fn is_session(&self) -> bool {
        self.session.is_some()
    }
}

/// Jobs started by the display manager and their binding generations. All
/// mutations happen while the Engine lock is held (`Engine` then `JobRegistry`),
/// so a stop and a `Queued -> Starting` transition are linearized by the pause
/// generation.
#[derive(Default)]
pub struct JobRegistry {
    next_id: u64,
    jobs: HashMap<u64, QueuedJob>,
}

impl JobRegistry {
    fn allocate(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }

    pub fn get(&self, id: u64) -> Option<&QueuedJob> {
        self.jobs.get(&id)
    }

    pub fn queue_auth(&mut self, job: PamJob) -> u64 {
        let id = self.allocate();
        let kind = if job.purpose == GreeterPurpose::Unlock {
            AuthKind::Unlock
        } else {
            AuthKind::Login
        };
        self.jobs.insert(
            id,
            QueuedJob {
                kind,
                phase: JobPhase::Queued,
                auth: Some(PamJob { id, ..job }),
                session: None,
            },
        );
        id
    }

    pub fn queue_session(&mut self, job: SessionJob) -> u64 {
        let id = self.allocate();
        self.jobs.insert(
            id,
            QueuedJob {
                kind: AuthKind::Login,
                phase: JobPhase::Queued,
                auth: None,
                session: Some(SessionJob { id, ..job }),
            },
        );
        id
    }

    /// Move one queued job across the real start boundary. Returns false when
    /// the job was already withdrawn, its binding or deadline no longer
    /// matches, or its original challenge is no longer current.
    pub fn begin_start(&mut self, id: u64, engine: &Engine, now: Instant) -> bool {
        let Some(job) = self.jobs.get_mut(&id) else {
            return false;
        };
        if job.phase != JobPhase::Queued {
            return false;
        }
        let current = job.gens().matches(engine, false)
            && job.gens().state == job.expected_state()
            && now < job.deadline()
            && job.auth.as_ref().is_none_or(|auth| {
                engine.system().trusted_challenge()
                    == Some((auth.challenge_id, auth.challenge_generation))
            });
        if !current {
            job.phase = JobPhase::Stale;
            return false;
        }
        job.phase = JobPhase::Starting;
        true
    }

    pub fn mark_stale(&mut self, id: u64) {
        if let Some(job) = self.jobs.get_mut(&id) {
            job.phase = JobPhase::Stale;
        }
    }

    pub fn finish(&mut self, id: u64) {
        self.jobs.remove(&id);
    }

    /// Withdraw every job that has not produced an effect yet. Started jobs
    /// stay listed so their late result can be matched and reclaimed, but
    /// their binding no longer matches the advanced pause generation.
    pub fn seal(&mut self) -> Vec<u64> {
        let mut stale = Vec::new();
        for (id, job) in self.jobs.iter_mut() {
            if matches!(job.phase, JobPhase::Queued | JobPhase::Starting) {
                job.phase = JobPhase::Stale;
                stale.push(*id);
            }
        }
        stale
    }

    fn current_job(&self, id: u64, engine: &Engine, now: Instant) -> Option<&QueuedJob> {
        let job = self.get(id)?;
        if job.phase != JobPhase::Starting || now >= job.deadline() {
            return None;
        }
        if !job.gens().matches(engine, false) || job.gens().state != job.expected_state() {
            return None;
        }
        Some(job)
    }

    fn challenge_current(job: &PamJob, engine: &Engine) -> bool {
        engine.system().trusted_challenge() == Some((job.challenge_id, job.challenge_generation))
    }

    pub fn current_auth(&self, id: u64, engine: &Engine, now: Instant) -> Option<&PamJob> {
        let job = self.current_job(id, engine, now)?;
        if job.kind != AuthKind::Login {
            return None;
        }
        let auth = job.auth.as_ref()?;
        Self::challenge_current(auth, engine).then_some(auth)
    }

    pub fn current_unlock(&self, id: u64, engine: &Engine, now: Instant) -> Option<&PamJob> {
        let job = self.current_job(id, engine, now)?;
        if job.kind != AuthKind::Unlock {
            return None;
        }
        let auth = job.auth.as_ref()?;
        Self::challenge_current(auth, engine).then_some(auth)
    }

    /// True while the original authentication attempt may enter its next
    /// side-effecting PAM segment. Cancel and seal mark the job stale under
    /// the same locks, so a withdrawn attempt observes false before calling.
    pub fn auth_segment_allowed(&self, id: u64, engine: &Engine, now: Instant) -> bool {
        let Some(job) = self.get(id) else {
            return false;
        };
        match job.kind {
            AuthKind::Login => self.current_auth(id, engine, now).is_some(),
            AuthKind::Unlock => self.current_unlock(id, engine, now).is_some(),
        }
    }

    pub fn current_session(&self, id: u64, engine: &Engine, now: Instant) -> Option<&SessionJob> {
        let job = self.get(id)?;
        if job.phase != JobPhase::Starting || job.kind != AuthKind::Login {
            return None;
        }
        let session = job.session.as_ref()?;
        let lifecycle = engine.system().lifecycle();
        let gens = session.gens;
        let state = engine.system().state();
        let authorized = engine.login_is_authorized(session.login_instance, session.domain);
        (now < session.deadline
            && gens.pause_generation == lifecycle.pause_generation()
            && gens.device_generation == lifecycle.device_generation()
            && gens.layout_generation == lifecycle.layout_generation()
            && !lifecycle.effects_sealed()
            && matches!(
                state,
                SeatState::Preparing
                    | SeatState::Desktop
                    | SeatState::Recovering
                    | SeatState::Locked
            )
            && authorized)
            .then_some(session)
    }
    /// Issue a session credential only for the exact job that crossed the
    /// start boundary. Called with the Engine lock held.
    pub fn issue_credential(
        &self,
        id: u64,
        engine: &mut Engine,
        now: Instant,
        process_pid: u32,
        process_start_time: u64,
    ) -> Option<Result<Vec<u8>, String>> {
        let job = self.current_session(id, engine, now)?.clone();
        Some(
            engine
                .issue_credential(IssueRequest {
                    login_instance: job.login_instance,
                    login_generation: job.login_generation,
                    process_pid,
                    process_start_time,
                    role: ROLE_COMPOSITOR,
                    purpose: PURPOSE_DESKTOP,
                    domain: job.domain,
                    seat: job.seat,
                })
                .map_err(|err| format!("credential issuance failed: {err:?}")),
        )
    }
}

/// Local ownership of the accepted login. Only the commit owner moves it, and
/// only under the Engine lock; the resources it hands out are cleaned after
/// the lock is released.
pub struct ActiveLogin {
    pub domain: u64,
    pub domain_revoked: bool,
    pub login_instance: u64,
    pub account: String,
    pub pam_session: Option<PamSession>,
    pub session: Box<dyn LoginSession>,
    pub started: Instant,
    pub deadline: Instant,
}

pub struct Retired {
    pub session: Option<Box<dyn LoginSession>>,
    pub pam_session: Option<PamSession>,
}

pub struct Presented {
    pub state: SeatState,
    pub challenge: Option<(u64, u32)>,
    pub retired: Option<Retired>,
}

pub struct AuthStart {
    pub job: PamJob,
    pub submission: GreeterSubmission,
}

pub enum AuthOutcome {
    Login {
        session_job: Box<SessionJob>,
        identity: UserIdentity,
        pam_session: Option<PamSession>,
    },
    Unlocked,
    Failed {
        unavailable: bool,
        pam_session: Option<PamSession>,
    },
    Stale {
        pam_session: Option<PamSession>,
    },
}

pub enum SessionReadyOutcome {
    Active,
    Returned {
        session: Box<dyn LoginSession>,
        pam_session: Option<PamSession>,
    },
}

/// The state/login/generation binding an observation was made against. A
/// commit that acts on a liveness or timeout observation refuses to do so
/// unless the same binding is still current.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActiveBinding {
    pub gens: EffectGens,
    pub login_instance: u64,
    pub domain: u64,
    pub authorized_login: Option<u64>,
    pub authorized_domain: Option<u64>,
}

impl ActiveBinding {
    fn matches(&self, engine: &Engine, active: Option<&ActiveLogin>) -> bool {
        let Some(active) = active else {
            return false;
        };
        let lifecycle = engine.system().lifecycle();
        self.gens == gens_locked(engine)
            && active.login_instance == self.login_instance
            && active.domain == self.domain
            && self.authorized_login == lifecycle.authorized_login()
            && self.authorized_domain == lifecycle.authorized_domain()
            && matches!(
                engine.system().state(),
                SeatState::Preparing | SeatState::Desktop | SeatState::Locked | SeatState::Retiring
            )
    }
}

#[derive(Debug)]
pub enum ActiveKind {
    NoActive,
    Running,
    Exited,
    Failed(String),
}

/// Non-blocking session liveness observation bound to the state, login and
/// generations it was read against.
pub struct ActiveWait {
    pub kind: ActiveKind,
    pub binding: Option<ActiveBinding>,
}

pub enum StopOutcome {
    Paused,
    Isolated,
}

pub struct SealOutcome {
    pub generation: u64,
    pub state: SeatState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorityKind {
    GpuReset,
    CompositorLost,
    ControlPlaneLost { safe_state_proven: bool },
}

pub struct SeatEffectCommitter {
    engine: Arc<Mutex<Engine>>,
    outputs: Vec<DisplayOutput>,
    jobs: Arc<Mutex<JobRegistry>>,
    gate: Arc<StartGate>,
    /// Serializes a PAM segment's freshness check and side effect with
    /// cancel/seal, without holding the Engine lock across PAM calls.
    segments: Arc<Mutex<()>>,
    active: Option<ActiveLogin>,
    operating_output: Option<u64>,
    next_login: u64,
    next_domain: u64,
    auth_timeout: Duration,
    preparation_timeout: Duration,
    time_offset: Duration,
    pre_pause_locked: bool,
}

/// Result of the backend stop worker. `disabled` is true only when the fresh
/// disable transition ran under the stop's enable epoch; a newer enable makes
/// it false instead of letting a stale disable land.
#[derive(Debug, Clone, Copy)]
pub struct PlatformStopResult {
    pub stop_failed: bool,
    pub disabled: bool,
}

/// Background backend stop for the display-manager disable path. The poll
/// loop keeps processing commands (including Resume) while the worker waits
/// for or runs backend stops, and finalizes within the single deadline.
pub struct PlatformStopJob {
    rx: Receiver<PlatformStopResult>,
    abandon: Arc<AtomicBool>,
    deadline: Instant,
    targets: Vec<(u64, u32)>,
}

impl PlatformStopJob {
    pub fn try_result(&self) -> Option<PlatformStopResult> {
        self.rx.try_recv().ok()
    }

    pub fn abandon(&self) {
        self.abandon.store(true, Ordering::SeqCst);
    }
}

impl SeatEffectCommitter {
    pub fn new(
        engine: Arc<Mutex<Engine>>,
        outputs: Vec<DisplayOutput>,
        jobs: Arc<Mutex<JobRegistry>>,
        gate: Arc<StartGate>,
        segments: Arc<Mutex<()>>,
    ) -> Self {
        SeatEffectCommitter {
            engine,
            outputs,
            jobs,
            gate,
            segments,
            active: None,
            operating_output: None,
            next_login: 1,
            next_domain: 1,
            auth_timeout: Duration::from_secs(30),
            preparation_timeout: Duration::from_secs(15),
            time_offset: Duration::ZERO,
            pre_pause_locked: false,
        }
    }

    pub fn set_timeouts(&mut self, auth_timeout: Duration, preparation_timeout: Duration) {
        self.auth_timeout = auth_timeout;
        self.preparation_timeout = preparation_timeout;
    }

    /// Single monotonic read of "now" so tests can move a deadline across its
    /// boundary without sleeping.
    pub fn now(&self) -> Instant {
        Instant::now() + self.time_offset
    }

    #[cfg(test)]
    pub fn advance_time(&mut self, delta: Duration) {
        self.time_offset += delta;
    }

    pub fn gate(&self) -> Arc<StartGate> {
        self.gate.clone()
    }

    pub fn segments(&self) -> Arc<Mutex<()>> {
        self.segments.clone()
    }
    pub fn active_deadline(&self) -> Option<Instant> {
        self.active.as_ref().map(|active| active.deadline)
    }

    pub fn engine(&self) -> Arc<Mutex<Engine>> {
        self.engine.clone()
    }

    pub fn jobs(&self) -> Arc<Mutex<JobRegistry>> {
        self.jobs.clone()
    }

    pub fn outputs(&self) -> &[DisplayOutput] {
        &self.outputs
    }

    pub fn operating_output(&self) -> Option<u64> {
        self.operating_output
    }

    pub fn set_operating_output(&mut self, output: Option<u64>) {
        self.operating_output = output;
    }

    pub fn active_session(&self) -> Option<u32> {
        self.active.as_ref().map(|active| active.session.pid())
    }

    pub fn active_account(&self) -> Option<String> {
        self.active.as_ref().map(|active| active.account.clone())
    }

    pub fn active_domain(&self) -> Option<u64> {
        self.active.as_ref().map(|active| active.domain)
    }

    pub fn active_started_at(&self) -> Option<Instant> {
        self.active.as_ref().map(|active| active.started)
    }

    #[cfg(test)]
    pub fn set_active_started(&mut self, started: Instant) {
        if let Some(active) = self.active.as_mut() {
            active.started = started;
        }
    }

    pub fn gens(&self) -> EffectGens {
        let engine = self.engine.lock().expect("engine lock");
        gens_locked(&engine)
    }

    pub fn state(&self) -> SeatState {
        self.engine.lock().expect("engine lock").system().state()
    }

    pub fn sealed(&self) -> bool {
        self.engine
            .lock()
            .expect("engine lock")
            .system()
            .lifecycle()
            .effects_sealed()
    }

    pub fn challenge(&self) -> Option<(u64, u32)> {
        self.engine
            .lock()
            .expect("engine lock")
            .system()
            .trusted_challenge()
    }

    pub fn display_manager_ready(&self, outputs_proven: bool, operating: bool) -> SeatState {
        let mut engine = self.engine.lock().expect("engine lock");
        engine
            .display_manager_ready(outputs_proven, operating)
            .state
    }

    pub fn is_output_quarantined(&self, output_id: u64) -> bool {
        self.engine
            .lock()
            .expect("engine lock")
            .is_output_quarantined(output_id)
    }

    pub fn has_active_producer(&self) -> bool {
        self.engine
            .lock()
            .expect("engine lock")
            .has_active_producer()
    }

    pub fn active_producer_for(&self, domain: u64) -> bool {
        self.engine
            .lock()
            .expect("engine lock")
            .active_producer_for(domain)
    }

    /// Present the startup safe surface and publish `checking -> greeter` (or
    /// keep `checking` when the login entry is unavailable). Layer edits,
    /// presentation and the readiness transition share one lock.
    pub fn present_initial(
        &mut self,
        view: &mut GreeterView,
        ready: bool,
        operating: bool,
    ) -> Result<SeatState, DisplayError> {
        let mut engine = self.engine.lock().expect("engine lock");
        ensure_base_layers(&mut engine, &self.outputs);
        if ready && operating {
            configure_greeter_layers(&mut engine, self.operating_output);
        }
        present_locked(&mut engine, &self.outputs, view)?;
        let state = engine.display_manager_ready(true, ready && operating).state;
        Ok(state)
    }

    /// Redraw the current trusted stack for view-only changes (typing, form
    /// focus). A stop that already advanced the pause generation defers the
    /// redraw: nothing is submitted and the caller keeps its dirty flag.
    pub fn commit_redraw(&mut self, view: &mut GreeterView) -> CommitOutcome<Presented> {
        let engine_arc = self.engine.clone();
        let mut engine = engine_arc.lock().expect("engine lock");
        if matches!(
            engine.system().state(),
            SeatState::Paused | SeatState::Quarantined
        ) || engine.system().lifecycle().effects_sealed()
        {
            return CommitOutcome::Deferred;
        }
        match present_with_retry(&mut engine, &self.outputs, view) {
            Ok(()) => CommitOutcome::Committed(Presented {
                state: engine.system().state(),
                challenge: engine.system().trusted_challenge(),
                retired: None,
            }),
            Err(DisplayError::Rejected(message)) | Err(DisplayError::Present(message)) => {
                CommitOutcome::Rejected(message)
            }
            Err(DisplayError::Uncertain(message)) => CommitOutcome::Uncertain(message),
        }
    }

    /// Lock from a desktop session. Presentation and the retirement transition
    /// share one lock; a rejected surface is retried once before the Seat is
    /// isolated.
    pub fn commit_lock(&mut self, view: &mut GreeterView) -> CommitOutcome<Presented> {
        let engine_arc = self.engine.clone();
        let mut engine = engine_arc.lock().expect("engine lock");
        let gens = gens_locked(&engine);
        if matches!(gens.state, SeatState::Paused | SeatState::Quarantined) {
            return CommitOutcome::Deferred;
        }
        if engine.system().lifecycle().effects_sealed() {
            return CommitOutcome::Deferred;
        }
        if gens.state == SeatState::Locked {
            view.set_purpose(GreeterPurpose::Unlock);
            view.set_ready();
            if let Some(account) = self.active_account() {
                view.set_unlock_identity(&account);
            }
            let challenge = engine.system().trusted_challenge();
            view.set_challenge(
                challenge.map(|(id, generation)| GreeterChallenge { id, generation }),
            );
            return CommitOutcome::Committed(Presented {
                state: SeatState::Locked,
                challenge,
                retired: None,
            });
        }
        if gens.state != SeatState::Desktop {
            return CommitOutcome::Deferred;
        }
        engine.system_mut().force_seal();
        view.set_purpose(GreeterPurpose::Unlock);
        view.set_ready();
        if let Some(account) = self.active_account() {
            view.set_unlock_identity(&account);
        }
        configure_locked_layers(&mut engine, self.operating_output);
        match present_with_retry(&mut engine, &self.outputs, view) {
            Ok(()) => {}
            Err(DisplayError::Rejected(message)) => {
                if engine.system().state() != SeatState::Paused {
                    engine.system_mut().quarantine();
                }
                return CommitOutcome::Rejected(message);
            }
            Err(DisplayError::Uncertain(message)) => {
                return CommitOutcome::Uncertain(message);
            }
            Err(DisplayError::Present(message)) => {
                return CommitOutcome::Rejected(message);
            }
        }
        let proven = coverage_proven(&engine, &self.outputs);
        let step = engine
            .system_mut()
            .lock(TransitionProof::complete(proven, proven));
        if step.state != SeatState::Locked {
            return CommitOutcome::Rejected("lock transition refused".to_string());
        }
        let challenge = engine.system().trusted_challenge();
        view.set_challenge(challenge.map(|(id, generation)| GreeterChallenge { id, generation }));
        CommitOutcome::Committed(Presented {
            state: step.state,
            challenge,
            retired: None,
        })
    }

    /// Withdraw the domain, show the Greeter and commit the logout (or the
    /// preparation/auth failure that is the current transition). Resources
    /// only leave the lock when the retirement was accepted.
    pub fn commit_logout(&mut self, view: &mut GreeterView) -> CommitOutcome<Presented> {
        self.commit_logout_observed(view, None)
    }

    /// Withdraw the domain, show the Greeter and commit the logout (or the
    /// preparation/auth failure that is the current transition). Resources
    /// only leave the lock when the retirement was accepted. `observed` binds
    /// a liveness-derived logout to the state, login and generations it was
    /// read against; a stale observation changes nothing.
    pub fn commit_logout_observed(
        &mut self,
        view: &mut GreeterView,
        observed: Option<&ActiveBinding>,
    ) -> CommitOutcome<Presented> {
        let engine_arc = self.engine.clone();
        let mut engine = engine_arc.lock().expect("engine lock");
        let gens = gens_locked(&engine);
        if matches!(gens.state, SeatState::Paused | SeatState::Quarantined) {
            return CommitOutcome::Deferred;
        }
        if engine.system().lifecycle().effects_sealed() {
            return CommitOutcome::Deferred;
        }
        if !matches!(
            gens.state,
            SeatState::Desktop
                | SeatState::Locked
                | SeatState::Preparing
                | SeatState::Authenticating
                | SeatState::Retiring
        ) {
            return CommitOutcome::Deferred;
        }
        if let Some(observed) = observed {
            if !observed.matches(&engine, self.active.as_ref()) {
                return CommitOutcome::Deferred;
            }
        }
        if gens.state == SeatState::Retiring {
            let outcome = retire_locked(&mut engine, &self.outputs, view, self.operating_output);
            return self.finish_retire(outcome);
        }
        revoke_domain_locked(&mut engine, &mut self.active);
        engine.system_mut().force_seal();
        view.set_purpose(GreeterPurpose::Login);
        view.set_ready();
        configure_greeter_layers(&mut engine, self.operating_output);
        match present_with_retry(&mut engine, &self.outputs, view) {
            Ok(()) => {}
            Err(DisplayError::Rejected(message)) => {
                if engine.system().state() != SeatState::Paused {
                    engine.system_mut().quarantine();
                }
                return CommitOutcome::Rejected(message);
            }
            Err(DisplayError::Uncertain(message)) => {
                return CommitOutcome::Uncertain(message);
            }
            Err(DisplayError::Present(message)) => {
                return CommitOutcome::Rejected(message);
            }
        }
        let proven = coverage_proven(&engine, &self.outputs);
        let step = match gens.state {
            SeatState::Desktop | SeatState::Locked => engine
                .system_mut()
                .logout(TransitionProof::complete(proven, proven)),
            SeatState::Preparing => engine.system_mut().preparation_timeout(false),
            SeatState::Authenticating => engine.system_mut().auth_failed(),
            _ => return CommitOutcome::Deferred,
        };
        if matches!(step.state, SeatState::Paused | SeatState::Quarantined) {
            return CommitOutcome::Deferred;
        }
        let challenge = engine.system().trusted_challenge();
        let retired = if proven && matches!(step.state, SeatState::Retiring | SeatState::Greeter) {
            self.take_retired()
        } else {
            None
        };
        drop(engine);
        CommitOutcome::Committed(Presented {
            state: step.state,
            challenge,
            retired,
        })
    }

    /// Complete a pending retirement once trusted coverage is proven. The
    /// layer stack, presentation and transition share one lock.
    pub fn commit_retire(&mut self, view: &mut GreeterView) -> CommitOutcome<Presented> {
        let engine_arc = self.engine.clone();
        let mut engine = engine_arc.lock().expect("engine lock");
        if engine.system().state() != SeatState::Retiring {
            return CommitOutcome::Deferred;
        }
        if engine.system().lifecycle().effects_sealed() {
            return CommitOutcome::Deferred;
        }
        let outcome = retire_locked(&mut engine, &self.outputs, view, self.operating_output);
        drop(engine);
        self.finish_retire(outcome)
    }

    fn finish_retire(&mut self, outcome: CommitOutcome<Presented>) -> CommitOutcome<Presented> {
        match outcome {
            CommitOutcome::Committed(presented) if presented.retired.is_none() => {
                CommitOutcome::Committed(Presented {
                    retired: self.take_retired(),
                    ..presented
                })
            }
            other => other,
        }
    }

    /// Recover the Seat for a proven device and re-decide the target from the
    /// current login/producer facts in the same commit. Presentation and
    /// publication share the lock, so a stop either wins first (Deferred) or
    /// waits for this single effect.
    pub fn commit_resume(
        &mut self,
        view: &mut GreeterView,
        proof: DeviceResumeProof,
    ) -> CommitOutcome<Presented> {
        // Same order as seal and start (gate, then Engine): the proof, the
        // publication and the reopened start path are one linearized commit.
        let gate = self.gate.clone();
        let mut gate_guard = gate.lock();
        let engine_arc = self.engine.clone();
        let mut proof = proof;
        let needs_enable = proof.device_reprobed && proof.new_device_generation == 0;
        let enable_result = if needs_enable {
            let (transition, backend) = {
                let mut engine = engine_arc.lock().expect("engine lock");
                if engine.system().state() != SeatState::Paused {
                    return CommitOutcome::Deferred;
                }
                (engine.begin_session_enable(), engine.backend_handle())
            };
            // Run the backend enable without the Engine lock: a stop worker
            // holding the backend mutex must not block the stop deadline.
            Some(transition.run(&backend))
        } else {
            None
        };
        let mut engine = engine_arc.lock().expect("engine lock");
        if engine.system().state() != SeatState::Paused {
            let epoch = engine.session_enable_epoch();
            let disable = engine.claim_session_disable(epoch);
            drop(engine);
            let backend = engine_arc.lock().expect("engine lock").backend_handle();
            if let Some(disable) = disable {
                let _ = disable.run(&backend);
            }
            return CommitOutcome::Deferred;
        }
        // A platform re-enable is the device proof: enabling the session must
        // succeed in this same commit before the generation advances.
        if let Some(result) = enable_result {
            if result.is_err() {
                engine.system_mut().quarantine();
                return CommitOutcome::Rejected("device could not be re-enabled".to_string());
            }
            proof.new_device_generation = engine.system().device_generation() + 1;
        }
        let active_valid = self.active.as_ref().is_some_and(|active| {
            !active.domain_revoked
                && engine.login_is_authorized(active.login_instance, active.domain)
        });
        let target = if !active_valid {
            ResumeTarget::Greeter
        } else if self.pre_pause_locked {
            ResumeTarget::Locked
        } else {
            ResumeTarget::Recovering
        };
        let generation = engine.system().device_generation();
        if proof.device_reprobed && proof.new_device_generation > generation {
            let step = engine.resume_prepare(proof, target);
            if step.state != SeatState::Paused || step.reason.is_some() {
                return CommitOutcome::Rejected("device resume proof was refused".to_string());
            }
        } else if let Some(pending) = engine.system().lifecycle().pending_resume_generation() {
            if pending != proof.new_device_generation
                || pending != engine.system().device_generation()
            {
                return CommitOutcome::Rejected("stale device resume ticket".to_string());
            }
            engine.system_mut().rebind_pending_resume(target);
        } else {
            let step = engine.resume_prepare(proof, target);
            if step.state != SeatState::Paused || step.reason.is_some() {
                return CommitOutcome::Rejected("device resume proof was refused".to_string());
            }
        }
        match target {
            ResumeTarget::Greeter => {
                view.set_purpose(GreeterPurpose::Login);
                view.set_ready();
                configure_greeter_layers(&mut engine, self.operating_output);
            }
            ResumeTarget::Locked => {
                view.set_purpose(GreeterPurpose::Unlock);
                view.set_ready();
                if let Some(account) = self.active_account() {
                    view.set_unlock_identity(&account);
                }
                configure_locked_layers(&mut engine, self.operating_output);
            }
            ResumeTarget::Recovering => {
                view.set_preparing();
                configure_greeter_layers(&mut engine, self.operating_output);
            }
        }
        match present_with_retry(&mut engine, &self.outputs, view) {
            Ok(()) => {}
            Err(DisplayError::Rejected(message)) | Err(DisplayError::Present(message)) => {
                view.set_unavailable();
                return CommitOutcome::Rejected(message);
            }
            Err(DisplayError::Uncertain(message)) => {
                view.set_unavailable();
                return CommitOutcome::Uncertain(message);
            }
        }
        let device_generation = engine.system().device_generation();
        let step = engine.resume_finish(target, device_generation);
        if step.state == SeatState::Paused || step.reason.is_some() {
            view.set_unavailable();
            return CommitOutcome::Rejected("resume publication was refused".to_string());
        }
        // A retained producer does not activate itself during resume; re-enter
        // the preparing path so its next contemporary frame can reach Desktop
        // and reopen input instead of stalling in `Recovering`.
        if target == ResumeTarget::Recovering {
            if let Some(domain) = self.active.as_ref().map(|active| active.domain) {
                if engine.active_producer_for(domain) {
                    engine.system_mut().producer_activated(true);
                }
            }
            // A device resume is a new proven generation: the retained session
            // gets a fresh preparation window to reach its first frame. A
            // handshake still cannot extend the original window.
            let now = self.now();
            let preparation_timeout = self.preparation_timeout;
            if let Some(active) = self.active.as_mut() {
                active.deadline = now + preparation_timeout;
            }
            let mono_now = engine.mono_now();
            if let Some(domain) = self.active.as_ref().map(|active| active.domain) {
                engine.set_authorization_deadline(
                    domain,
                    mono_now + preparation_timeout.as_nanos() as u64,
                );
            }
        }
        let challenge = engine.system().trusted_challenge();
        view.set_challenge(challenge.map(|(id, generation)| GreeterChallenge { id, generation }));
        // Re-decide from the current facts in the same commit: a retained
        // `active` whose login was withdrawn is not authorization, so the
        // resume goes to the Greeter and the stale session is handed out for
        // cleanup instead of being treated as live.
        let state = engine.system().state();
        let retired = if target == ResumeTarget::Greeter && self.active.is_some() {
            self.take_retired()
        } else {
            None
        };
        gate.reopen(&mut gate_guard);
        CommitOutcome::Committed(Presented {
            state,
            challenge,
            retired,
        })
    }

    /// Apply the canonical presentation for a state the engine reached from
    /// another entry (producer first frame, compositor loss, session exit).
    /// Layer edits, presentation and the challenge mirror share one lock.
    pub fn commit_state_presentation(
        &mut self,
        view: &mut GreeterView,
        target: SeatState,
    ) -> CommitOutcome<Presented> {
        let engine_arc = self.engine.clone();
        let mut engine = engine_arc.lock().expect("engine lock");
        if engine.system().state() != target {
            return CommitOutcome::Deferred;
        }
        if engine.system().lifecycle().effects_sealed() && !matches!(target, SeatState::Desktop) {
            return CommitOutcome::Deferred;
        }
        match target {
            SeatState::Desktop => {
                for kind in [
                    TrustedLayerKind::Greeter,
                    TrustedLayerKind::LockScreen,
                    TrustedLayerKind::BlockingMessage,
                    TrustedLayerKind::SafetyBase,
                ] {
                    engine.hide_trusted_kind(kind);
                }
                return CommitOutcome::Committed(Presented {
                    state: target,
                    challenge: None,
                    retired: None,
                });
            }
            SeatState::Greeter => {
                view.set_purpose(GreeterPurpose::Login);
                view.set_ready();
                configure_greeter_layers(&mut engine, self.operating_output);
            }
            SeatState::Locked => {
                view.set_purpose(GreeterPurpose::Unlock);
                view.set_ready();
                if let Some(account) = self.active_account() {
                    view.set_unlock_identity(&account);
                }
                configure_locked_layers(&mut engine, self.operating_output);
            }
            SeatState::Preparing => {
                view.set_preparing();
                configure_blocking_layers(&mut engine, self.operating_output);
            }
            SeatState::Recovering => {
                view.set_preparing();
                configure_greeter_layers(&mut engine, self.operating_output);
            }
            _ => return CommitOutcome::Deferred,
        }
        match present_with_retry(&mut engine, &self.outputs, view) {
            Ok(()) => {}
            Err(DisplayError::Rejected(message)) => {
                view.set_unavailable();
                return CommitOutcome::Rejected(message);
            }
            Err(DisplayError::Uncertain(message)) => {
                view.set_unavailable();
                return CommitOutcome::Uncertain(message);
            }
            Err(DisplayError::Present(message)) => {
                view.set_unavailable();
                return CommitOutcome::Rejected(message);
            }
        }
        let challenge = engine.system().trusted_challenge();
        view.set_challenge(challenge.map(|(id, generation)| GreeterChallenge { id, generation }));
        CommitOutcome::Committed(Presented {
            state: target,
            challenge,
            retired: None,
        })
    }

    /// Start one authentication attempt: the challenge/state transition, form
    /// submission and the queued job binding share one lock.
    pub fn commit_begin_auth(&mut self, view: &mut GreeterView) -> CommitOutcome<AuthStart> {
        if !view.can_submit() {
            return CommitOutcome::Rejected("form is not submittable".to_string());
        }
        let unlock = view.purpose() == GreeterPurpose::Unlock;
        let engine_arc = self.engine.clone();
        let mut engine = engine_arc.lock().expect("engine lock");
        if engine.system().lifecycle().effects_sealed() {
            return CommitOutcome::Deferred;
        }
        let challenge = if unlock {
            let Some(challenge) = view.challenge() else {
                return CommitOutcome::Rejected("no unlock challenge".to_string());
            };
            let current = engine.system().trusted_challenge();
            if engine.system().state() != SeatState::Locked
                || current != Some((challenge.id, challenge.generation))
            {
                view.cancel();
                return CommitOutcome::Rejected("unlock challenge is stale".to_string());
            }
            challenge
        } else {
            if engine.system().state() != SeatState::Greeter {
                return CommitOutcome::Deferred;
            }
            let Some((id, generation)) = engine.begin_authentication() else {
                view.set_unavailable();
                return CommitOutcome::Rejected("authentication did not start".to_string());
            };
            GreeterChallenge { id, generation }
        };
        let Some(submission) = view.submit(challenge) else {
            if !unlock {
                let _ = engine.authentication_failed();
            }
            return CommitOutcome::Rejected("form submission was refused".to_string());
        };
        let gens = gens_locked(&engine);
        let jobs_arc = self.jobs.clone();
        let mut jobs = jobs_arc.lock().expect("job registry");
        let id = jobs.queue_auth(PamJob {
            id: 0,
            attempt_id: submission.attempt_id,
            purpose: if unlock {
                GreeterPurpose::Unlock
            } else {
                GreeterPurpose::Login
            },
            challenge_id: challenge.id,
            challenge_generation: challenge.generation,
            gens,
            deadline: self.now() + self.auth_timeout,
        });
        let job = jobs.get(id).and_then(|job| job.auth.clone());
        drop(jobs);
        match job {
            Some(job) => CommitOutcome::Committed(AuthStart { job, submission }),
            None => CommitOutcome::Rejected("attempt could not be queued".to_string()),
        }
    }

    /// Commit the worker's authentication result for the exact starting job.
    pub fn commit_auth_result(
        &mut self,
        job_id: u64,
        decision: AuthDecision,
        view: &mut GreeterView,
    ) -> CommitOutcome<AuthOutcome> {
        let engine_arc = self.engine.clone();
        let mut engine = engine_arc.lock().expect("engine lock");
        let jobs_arc = self.jobs.clone();
        let mut jobs = jobs_arc.lock().expect("job registry");
        let unlock = jobs
            .get(job_id)
            .map(|job| job.kind == AuthKind::Unlock)
            .unwrap_or(false);
        let now = self.now();
        let job = if unlock {
            jobs.current_unlock(job_id, &engine, now).cloned()
        } else {
            jobs.current_auth(job_id, &engine, now).cloned()
        };
        let Some(job) = job else {
            jobs.mark_stale(job_id);
            jobs.finish(job_id);
            let pam_session = match decision {
                AuthDecision::Success { session, .. } => session,
                _ => None,
            };
            if view.phase() == GreeterPhase::Authenticating {
                view.cancel();
            }
            return CommitOutcome::Committed(AuthOutcome::Stale { pam_session });
        };
        let attempt_id = job.attempt_id;
        match decision {
            AuthDecision::Success {
                identity,
                session: pam_session,
            } => {
                if unlock {
                    let challenge_ok = view.challenge().is_some_and(|challenge| {
                        engine.system().trusted_challenge()
                            == Some((challenge.id, challenge.generation))
                    });
                    let account_ok = self
                        .active_account()
                        .map(|account| account == identity.name)
                        .unwrap_or(true);
                    if !challenge_ok || !account_ok {
                        jobs.finish(job_id);
                        let _ = engine.unlock_failed();
                        view.complete_denied(attempt_id);
                        return CommitOutcome::Committed(AuthOutcome::Failed {
                            unavailable: false,
                            pam_session,
                        });
                    }
                    let step = engine.system_mut().unlock_authenticated(true);
                    if step.state != SeatState::Preparing {
                        jobs.finish(job_id);
                        let _ = engine.unlock_failed();
                        view.complete_denied(attempt_id);
                        return CommitOutcome::Committed(AuthOutcome::Failed {
                            unavailable: false,
                            pam_session,
                        });
                    }
                    let domain = self.active_domain();
                    if domain.is_some_and(|domain| engine.active_producer_for(domain)) {
                        engine.system_mut().producer_activated(true);
                    }
                    let now = self.now();
                    if let Some(active) = self.active.as_mut() {
                        active.started = now;
                        active.deadline = now + self.preparation_timeout;
                    }
                    jobs.finish(job_id);
                    view.complete_success(attempt_id);
                    view.set_preparing();
                    return CommitOutcome::Committed(AuthOutcome::Unlocked);
                }
                let login_instance = self.next_login;
                let login_generation = 1u32;
                let domain = self.next_domain;
                let grant = LoginGrant {
                    login_instance,
                    login_generation,
                    domain,
                    seat: engine.seat_id(),
                    uid: identity.uid,
                    authorized_outputs: None,
                };
                if engine.authentication_succeeded(grant.clone()).is_err() {
                    jobs.finish(job_id);
                    view.complete_unavailable(attempt_id);
                    return CommitOutcome::Committed(AuthOutcome::Failed {
                        unavailable: true,
                        pam_session,
                    });
                }
                self.next_login += 1;
                self.next_domain += 1;
                let now = self.now();
                let deadline = now + self.preparation_timeout;
                let mono_now = engine.mono_now();
                engine.set_authorization_deadline(
                    domain,
                    mono_now + self.preparation_timeout.as_nanos() as u64,
                );
                let gens = gens_locked(&engine);
                let session_id = jobs.queue_session(SessionJob {
                    id: 0,
                    login_instance,
                    login_generation,
                    domain,
                    seat: grant.seat,
                    seat_generation: engine.system().lifecycle().seat_generation(),
                    uid: identity.uid,
                    account: identity.name.clone(),
                    gens,
                    prep_started: now,
                    deadline,
                });
                jobs.finish(job_id);
                let session_job = jobs
                    .get(session_id)
                    .and_then(|job| job.session.clone())
                    .expect("queued session job");
                view.complete_success(attempt_id);
                view.set_preparing();
                CommitOutcome::Committed(AuthOutcome::Login {
                    session_job: Box::new(session_job),
                    identity,
                    pam_session,
                })
            }
            AuthDecision::Denied => {
                if unlock {
                    let _ = engine.unlock_failed();
                    view.complete_denied(attempt_id);
                    view.set_purpose(GreeterPurpose::Unlock);
                } else {
                    let _ = engine.authentication_failed();
                    view.complete_denied(attempt_id);
                }
                let challenge = engine.system().trusted_challenge();
                view.set_challenge(
                    challenge.map(|(id, generation)| GreeterChallenge { id, generation }),
                );
                jobs.finish(job_id);
                CommitOutcome::Committed(AuthOutcome::Failed {
                    unavailable: false,
                    pam_session: None,
                })
            }
            AuthDecision::Unavailable(_) => {
                if unlock {
                    let _ = engine.unlock_failed();
                } else {
                    let _ = engine.authentication_unavailable();
                }
                view.complete_unavailable(attempt_id);
                let challenge = engine.system().trusted_challenge();
                view.set_challenge(
                    challenge.map(|(id, generation)| GreeterChallenge { id, generation }),
                );
                jobs.finish(job_id);
                CommitOutcome::Committed(AuthOutcome::Failed {
                    unavailable: true,
                    pam_session: None,
                })
            }
        }
    }

    /// The session worker asks for its one-time credential. Only the exact
    /// starting job can obtain it; a stale job returns nothing.
    pub fn commit_credential(
        &self,
        job_id: u64,
        process_pid: u32,
        process_start_time: u64,
    ) -> CommitOutcome<Vec<u8>> {
        let mut engine = self.engine.lock().expect("engine lock");
        let jobs = self.jobs.lock().expect("job registry");
        match jobs.issue_credential(
            job_id,
            &mut engine,
            self.now(),
            process_pid,
            process_start_time,
        ) {
            Some(Ok(credential)) => CommitOutcome::Committed(credential),
            Some(Err(_)) | None => CommitOutcome::Deferred,
        }
    }

    /// Accept the negotiated session only if the job still owns the Seat.
    /// Otherwise the original resources are returned for out-of-lock cleanup.
    pub fn commit_session_ready(
        &mut self,
        job_id: u64,
        session: Box<dyn LoginSession>,
        pam_session: Option<PamSession>,
        view: &mut GreeterView,
    ) -> CommitOutcome<SessionReadyOutcome> {
        let engine_arc = self.engine.clone();
        let mut engine = engine_arc.lock().expect("engine lock");
        let jobs_arc = self.jobs.clone();
        let mut jobs = jobs_arc.lock().expect("job registry");
        let now = self.now();
        let binding = jobs.get(job_id).and_then(|job| job.session.clone());
        let Some(job) = jobs.current_session(job_id, &engine, now).cloned() else {
            jobs.mark_stale(job_id);
            jobs.finish(job_id);
            if let Some(job) = binding {
                engine.reclaim_login(job.login_instance, job.domain);
            }
            drop(jobs);
            drop(engine);
            return CommitOutcome::Committed(SessionReadyOutcome::Returned {
                session,
                pam_session,
            });
        };
        self.active = Some(ActiveLogin {
            domain: job.domain,
            domain_revoked: false,
            login_instance: job.login_instance,
            account: job.account.clone(),
            pam_session,
            session,
            started: job.prep_started,
            deadline: job.deadline,
        });
        jobs.finish(job_id);
        if engine.system().state() == SeatState::Preparing {
            view.set_preparing();
        }
        CommitOutcome::Committed(SessionReadyOutcome::Active)
    }

    /// The session start or handshake failed for the exact starting job. Only
    /// that job's own login and domain are reclaimed; a newer login, route,
    /// authorization or resume ticket is never touched.
    pub fn commit_session_failed(&mut self, job_id: u64) -> CommitOutcome<()> {
        self.finish_session_job(job_id)
    }

    /// The preparation deadline expired before the session became active. The
    /// same ownership rules as a launch failure apply.
    pub fn commit_session_start_timeout(&mut self, job_id: u64) -> CommitOutcome<()> {
        self.finish_session_job(job_id)
    }

    fn finish_session_job(&mut self, job_id: u64) -> CommitOutcome<()> {
        let engine_arc = self.engine.clone();
        let mut engine = engine_arc.lock().expect("engine lock");
        let jobs_arc = self.jobs.clone();
        let mut jobs = jobs_arc.lock().expect("job registry");
        let binding = jobs.get(job_id).and_then(|job| job.session.clone());
        jobs.mark_stale(job_id);
        jobs.finish(job_id);
        if let Some(job) = binding {
            if engine.login_is_authorized(job.login_instance, job.domain) {
                engine.abandon_login(job.login_instance, job.domain);
            } else {
                engine.reclaim_login(job.login_instance, job.domain);
            }
        }
        CommitOutcome::Committed(())
    }

    /// An authentication attempt timed out. The job is withdrawn; a late
    /// worker result can only reclaim its own PAM session.
    pub fn commit_auth_timeout(
        &mut self,
        job_id: u64,
        unlock: bool,
        attempt_id: u64,
        view: &mut GreeterView,
    ) -> CommitOutcome<()> {
        let _gate = self.gate.lock();
        let _segments = self.segments.lock().expect("auth segment gate");
        let engine_arc = self.engine.clone();
        let mut engine = engine_arc.lock().expect("engine lock");
        let jobs_arc = self.jobs.clone();
        let mut jobs = jobs_arc.lock().expect("job registry");
        jobs.mark_stale(job_id);
        jobs.finish(job_id);
        view.complete_unavailable(attempt_id);
        if unlock {
            let _ = engine.unlock_failed();
            view.set_purpose(GreeterPurpose::Unlock);
        } else {
            let _ = engine.authentication_unavailable();
        }
        let challenge = engine.system().trusted_challenge();
        view.set_challenge(challenge.map(|(id, generation)| GreeterChallenge { id, generation }));
        CommitOutcome::Committed(())
    }

    /// The user cancelled the attempt before any result arrived. The job is
    /// withdrawn and the current transition is closed so the form can be
    /// operated again.
    pub fn commit_auth_cancel(
        &mut self,
        job_id: u64,
        unlock: bool,
        view: &mut GreeterView,
    ) -> CommitOutcome<()> {
        let _gate = self.gate.lock();
        let _segments = self.segments.lock().expect("auth segment gate");
        let engine_arc = self.engine.clone();
        let mut engine = engine_arc.lock().expect("engine lock");
        let jobs_arc = self.jobs.clone();
        let mut jobs = jobs_arc.lock().expect("job registry");
        jobs.mark_stale(job_id);
        jobs.finish(job_id);
        if unlock {
            if engine.system().state() == SeatState::Locked {
                let _ = engine.unlock_failed();
            }
        } else if engine.system().state() == SeatState::Authenticating {
            let _ = engine.authentication_failed();
        }
        let challenge = engine.system().trusted_challenge();
        view.set_challenge(challenge.map(|(id, generation)| GreeterChallenge { id, generation }));
        CommitOutcome::Committed(())
    }

    /// A liveness observation bound to the state, login and generations it
    /// was read against. The same binding is re-validated under the engine
    /// lock; a first frame or a seal that changed it defers this commit.
    pub fn commit_preparation_failed(
        &mut self,
        observed: &ActiveBinding,
        view: &mut GreeterView,
    ) -> CommitOutcome<()> {
        let engine_arc = self.engine.clone();
        let mut engine = engine_arc.lock().expect("engine lock");
        if !observed.matches(&engine, self.active.as_ref()) {
            return CommitOutcome::Deferred;
        }
        if engine.system().state() != SeatState::Preparing {
            return CommitOutcome::Deferred;
        }
        revoke_domain_locked(&mut engine, &mut self.active);
        let step = engine.system_mut().preparation_timeout(false);
        if step.state != SeatState::Greeter {
            return CommitOutcome::Deferred;
        }
        let retired = self.take_retired();
        drop(engine);
        if let Some(retired) = retired {
            clean_retired(retired);
        }
        view.complete_launch_failure();
        CommitOutcome::Committed(())
    }

    /// The single preparation deadline expired while the Seat is still
    /// preparing. Deadline and state are re-read under the same lock, so a
    /// first frame that already won the race defers this commit.
    pub fn commit_preparation_timeout(&mut self, view: &mut GreeterView) -> CommitOutcome<()> {
        let engine_arc = self.engine.clone();
        let mut engine = engine_arc.lock().expect("engine lock");
        if engine.system().state() != SeatState::Preparing {
            return CommitOutcome::Deferred;
        }
        let Some(deadline) = self.active_deadline() else {
            return CommitOutcome::Deferred;
        };
        if self.now() < deadline {
            return CommitOutcome::Deferred;
        }
        revoke_domain_locked(&mut engine, &mut self.active);
        let step = engine.system_mut().preparation_timeout(false);
        if step.state != SeatState::Greeter {
            return CommitOutcome::Deferred;
        }
        let retired = self.take_retired();
        drop(engine);
        if let Some(retired) = retired {
            clean_retired(retired);
        }
        view.complete_launch_failure();
        CommitOutcome::Committed(())
    }

    /// Seal every effect at the stop entry and withdraw queued jobs. The gate
    /// is acquired within the same deadline that bounds the platform stop: a
    /// bounded start that still holds it when the deadline expires sends the
    /// caller to the forced-isolation branch instead of waiting.
    pub fn seal_until(&mut self, deadline: Instant) -> Option<SealOutcome> {
        let gate = self.gate.clone();
        loop {
            match gate.try_lock() {
                Ok(mut guard) => {
                    let _segments = self.segments.lock().expect("auth segment gate");
                    let engine_arc = self.engine.clone();
                    let mut engine = engine_arc.lock().expect("engine lock");
                    self.pre_pause_locked = engine.system().state() == SeatState::Locked;
                    let generation = engine.seal_effects();
                    let jobs_arc = self.jobs.clone();
                    let mut jobs = jobs_arc.lock().expect("job registry");
                    jobs.seal();
                    gate.mark_sealed(&mut guard, generation);
                    let state = engine.system().state();
                    drop(jobs);
                    drop(engine);
                    return Some(SealOutcome { generation, state });
                }
                Err(TryLockError::WouldBlock) => {
                    if self.now() >= deadline {
                        return None;
                    }
                    thread::sleep(Duration::from_millis(1));
                }
                Err(TryLockError::Poisoned(_)) => return None,
            }
        }
    }

    /// Forced isolation for a stop that could not prove its normal path. The
    /// gate is sealed lock-free first, then the Seat is quarantined; this is
    /// the branch a platform receipt is allowed to follow.
    pub fn force_isolate(&mut self) {
        isolate_seat(&self.engine, &self.gate);
    }

    /// Start the platform stop on a worker so the display-manager poll loop
    /// can keep handling queued commands until the deadline. Backend stops
    /// and the disable run outside the Engine lock; the disable claims a FIFO
    /// transition under the stop's enable epoch so a newer enable is never
    /// overwritten by a late worker.
    pub fn begin_platform_stop(&mut self, deadline: Instant) -> PlatformStopJob {
        let (targets, backend, epoch) = {
            let engine = self.engine.lock().expect("engine lock");
            let targets = engine
                .output_ids()
                .into_iter()
                .filter_map(|output_id| {
                    engine
                        .output_generation(output_id)
                        .map(|generation| (output_id, generation))
                })
                .collect::<Vec<_>>();
            (
                targets,
                engine.backend_handle(),
                engine.session_enable_epoch(),
            )
        };
        let abandon = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let engine = self.engine.clone();
        let worker_targets = targets.clone();
        let worker_abandon = abandon.clone();
        let _ = thread::Builder::new()
            .name("seatloomd-dm-stop".to_string())
            .spawn(move || {
                let mut stop_failed = false;
                for (output_id, generation) in worker_targets {
                    if worker_abandon.load(Ordering::SeqCst) || Instant::now() >= deadline {
                        stop_failed = true;
                        break;
                    }
                    if backend
                        .lock()
                        .expect("backend lock")
                        .stop_scanout(output_id, generation)
                        .is_err()
                    {
                        stop_failed = true;
                    }
                }
                let disabled = if !stop_failed
                    && !worker_abandon.load(Ordering::SeqCst)
                    && Instant::now() < deadline
                {
                    let transition = {
                        let mut engine = engine.lock().expect("engine lock");
                        if worker_abandon.load(Ordering::SeqCst) {
                            None
                        } else {
                            engine.claim_session_disable(epoch)
                        }
                    };
                    match transition {
                        Some(transition) => transition.run(&backend).is_ok(),
                        None => false,
                    }
                } else {
                    false
                };
                let _ = tx.send(PlatformStopResult {
                    stop_failed,
                    disabled,
                });
            });
        PlatformStopJob {
            rx,
            abandon,
            deadline,
            targets,
        }
    }

    /// Finish the platform stop within its single deadline. `result` is the
    /// worker result when it completed before the deadline; `None` means the
    /// deadline won. The outcome is re-validated under the Engine lock before
    /// declaring `Paused`, and a failure/timeout quarantines the Seat.
    pub fn finish_platform_stop(
        &mut self,
        job: PlatformStopJob,
        result: Option<PlatformStopResult>,
    ) -> StopOutcome {
        let expired = result.is_none() || self.now() >= job.deadline;
        if result.is_none() {
            job.abandon();
        }
        let mut engine = self.engine.lock().expect("engine lock");
        if engine.system().state() == SeatState::Quarantined {
            return StopOutcome::Isolated;
        }
        let (stop_failed, disabled) = match result {
            Some(result) => (result.stop_failed, result.disabled),
            None => (true, false),
        };
        if expired || stop_failed || !disabled {
            quarantine_locked(&mut engine);
            return StopOutcome::Isolated;
        }
        let already_paused = engine.system().state() == SeatState::Paused;
        for (output_id, _) in &job.targets {
            engine.settle_scanout_stop(*output_id);
        }
        if already_paused {
            return StopOutcome::Paused;
        }
        let step = engine.system_mut().suspend();
        if step.state == SeatState::Paused {
            StopOutcome::Paused
        } else {
            quarantine_locked(&mut engine);
            StopOutcome::Isolated
        }
    }

    /// Authority-loss entries reach the same gate and seal: they advance the
    /// pause generation before the lifecycle transition, so no old job or
    /// start survives.
    pub fn commit_authority(&mut self, kind: AuthorityKind) -> CommitOutcome<()> {
        let gate = self.gate.clone();
        let mut guard = gate.lock();
        let engine_arc = self.engine.clone();
        let _segments = self.segments.lock().expect("auth segment gate");
        let mut engine = engine_arc.lock().expect("engine lock");
        let generation = match kind {
            AuthorityKind::GpuReset => {
                let generation = engine.seal_effects();
                engine.gpu_reset();
                generation
            }
            AuthorityKind::CompositorLost => {
                let generation = engine.seal_effects();
                let _ = engine.system_mut().compositor_disconnected();
                generation
            }
            AuthorityKind::ControlPlaneLost { safe_state_proven } => {
                let _ = engine.system_mut().control_plane_lost(safe_state_proven);
                engine.system().lifecycle().pause_generation()
            }
        };
        gate.mark_sealed(&mut guard, generation);
        CommitOutcome::Committed(())
    }

    pub fn commit_hotplug(&mut self, layout_generation: u32) -> CommitOutcome<()> {
        let mut engine = self.engine.lock().expect("engine lock");
        let step = engine.hotplug(layout_generation);
        if step.reason.is_some() {
            return CommitOutcome::Rejected("hotplug generation was stale".to_string());
        }
        CommitOutcome::Committed(())
    }

    /// True while a trusted layer of this kind is on any output.
    pub fn has_trusted_kind(&self, kind: TrustedLayerKind) -> bool {
        let engine = self.engine.lock().expect("engine lock");
        self.outputs.iter().any(|output| {
            engine
                .system()
                .trusted_layers(output.output_id)
                .iter()
                .any(|layer| layer.kind == kind)
        })
    }

    /// Remove the preparation blocking layer once the producer is attached.
    /// The removal is an effect and is committed under the same gate.
    pub fn commit_clear_blocking(&mut self) -> CommitOutcome<()> {
        let mut engine = self.engine.lock().expect("engine lock");
        if engine.system().state() != SeatState::Preparing
            || !engine.has_active_producer()
            || engine.system().lifecycle().effects_sealed()
        {
            return CommitOutcome::Deferred;
        }
        engine.hide_trusted_kind(TrustedLayerKind::BlockingMessage);
        CommitOutcome::Committed(())
    }

    /// Non-blocking session liveness observation, bound to the state, login
    /// and generations it was read against.
    pub fn poll_active_session(&mut self) -> ActiveWait {
        let engine = self.engine.lock().expect("engine lock");
        let Some((login_instance, domain)) = self
            .active
            .as_ref()
            .map(|active| (active.login_instance, active.domain))
        else {
            return ActiveWait {
                kind: ActiveKind::NoActive,
                binding: None,
            };
        };
        let lifecycle = engine.system().lifecycle();
        let binding = ActiveBinding {
            gens: gens_locked(&engine),
            login_instance,
            domain,
            authorized_login: lifecycle.authorized_login(),
            authorized_domain: lifecycle.authorized_domain(),
        };
        let kind = match self
            .active
            .as_mut()
            .expect("active login")
            .session
            .try_wait()
        {
            Ok(Some(_)) => ActiveKind::Exited,
            Ok(None) => ActiveKind::Running,
            Err(error) => ActiveKind::Failed(error.to_string()),
        };
        ActiveWait {
            kind,
            binding: Some(binding),
        }
    }

    /// Seal-time cleanup for a session job that never became the active login.
    /// It reclaims only that job's login and never touches a newer one.
    pub fn finish_pending_job(&mut self, job_id: u64) {
        let engine_arc = self.engine.clone();
        let mut engine = engine_arc.lock().expect("engine lock");
        let jobs_arc = self.jobs.clone();
        let mut jobs = jobs_arc.lock().expect("job registry");
        let binding = jobs.get(job_id).and_then(|job| job.session.clone());
        jobs.mark_stale(job_id);
        jobs.finish(job_id);
        if let Some(job) = binding {
            engine.reclaim_login(job.login_instance, job.domain);
        }
    }

    pub fn pause_generation(&self) -> u64 {
        self.engine
            .lock()
            .expect("engine lock")
            .system()
            .lifecycle()
            .pause_generation()
    }
    pub fn take_active(&mut self) -> Option<ActiveLogin> {
        self.active.take()
    }

    fn take_retired(&mut self) -> Option<Retired> {
        let active = self.active.take()?;
        Some(Retired {
            session: Some(active.session),
            pam_session: active.pam_session,
        })
    }
}

pub fn clean_retired(retired: Retired) {
    if let Some(mut session) = retired.session {
        session.terminate();
    }
    if let Some(mut pam_session) = retired.pam_session {
        pam_session.close();
    }
}

pub fn clean_resources(session: Option<Box<dyn LoginSession>>, pam_session: Option<PamSession>) {
    if let Some(mut session) = session {
        session.terminate();
    }
    if let Some(mut pam_session) = pam_session {
        pam_session.close();
    }
}

fn gens_locked(engine: &Engine) -> EffectGens {
    let lifecycle = engine.system().lifecycle();
    EffectGens {
        state: engine.system().state(),
        pause_generation: lifecycle.pause_generation(),
        device_generation: lifecycle.device_generation(),
        layout_generation: lifecycle.layout_generation(),
    }
}

fn revoke_domain_locked(engine: &mut Engine, active: &mut Option<ActiveLogin>) {
    let Some(login) = active.as_mut() else {
        return;
    };
    if login.domain_revoked {
        return;
    }
    let _ = engine.revoke_domain(login.domain, seatloom_protocol::Reason::Unavailable);
    login.domain_revoked = true;
}

fn coverage_proven(engine: &Engine, outputs: &[DisplayOutput]) -> bool {
    outputs.iter().all(|output| {
        engine
            .output_generation(output.output_id)
            .is_some_and(|generation| {
                engine
                    .system()
                    .trusted_coverage_proven(output.output_id, generation)
            })
    })
}

fn present_with_retry(
    engine: &mut Engine,
    outputs: &[DisplayOutput],
    view: &GreeterView,
) -> Result<(), DisplayError> {
    let mut attempts = 0;
    loop {
        match present_locked(engine, outputs, view) {
            Ok(()) => return Ok(()),
            Err(DisplayError::Rejected(_)) if attempts == 0 => {
                attempts += 1;
            }
            Err(err) => return Err(err),
        }
    }
}

fn present_locked(
    engine: &mut Engine,
    outputs: &[DisplayOutput],
    view: &GreeterView,
) -> Result<(), DisplayError> {
    for output in outputs {
        let layers = engine
            .system()
            .trusted_layers(output.output_id)
            .into_iter()
            .cloned()
            .collect::<Vec<_>>();
        if layers.is_empty() {
            continue;
        }
        let rendered = layers
            .iter()
            .map(|layer| {
                let pixels = match layer.kind {
                    TrustedLayerKind::Greeter
                    | TrustedLayerKind::LockScreen
                    | TrustedLayerKind::BlockingMessage => view.render(output.width, output.height),
                    _ => trusted_surface(
                        layer.layer_id,
                        layer.kind,
                        output.width,
                        output.height,
                        layer.covers_output,
                    ),
                };
                (layer.layer_id, pixels)
            })
            .collect::<Vec<_>>();
        match engine.present_system_frame(output.output_id, &rendered) {
            Ok(_) => {}
            Err(BackendError::Unsupported(message)) => {
                return Err(DisplayError::Rejected(message));
            }
            Err(BackendError::Protocol(message)) => {
                return Err(DisplayError::Uncertain(message));
            }
            Err(err) => return Err(DisplayError::Present(err.to_string())),
        }
        let Some(generation) = engine.output_generation(output.output_id) else {
            return Err(DisplayError::Present("unknown output".to_string()));
        };
        if !engine
            .system()
            .trusted_coverage_proven(output.output_id, generation)
        {
            return Err(DisplayError::Rejected(
                "trusted coverage was not proven".to_string(),
            ));
        }
    }
    Ok(())
}

fn ensure_base_on(engine: &mut Engine, output_id: u64) {
    if !engine
        .system()
        .trusted_layers(output_id)
        .iter()
        .any(|layer| layer.kind == TrustedLayerKind::SafetyBase)
    {
        let _ = engine.show_trusted_layer(output_id, TrustedLayerKind::SafetyBase, 1, true, true);
    }
}

fn ensure_base_layers(engine: &mut Engine, outputs: &[DisplayOutput]) {
    for output in outputs {
        ensure_base_on(engine, output.output_id);
    }
}

fn show_on(engine: &mut Engine, output_id: u64, kind: TrustedLayerKind) {
    ensure_base_on(engine, output_id);
    let _ = engine.show_trusted_layer(output_id, kind, 10, true, true);
}

fn configure_greeter_layers(engine: &mut Engine, operating_output: Option<u64>) {
    engine.hide_trusted_kind(TrustedLayerKind::LockScreen);
    engine.hide_trusted_kind(TrustedLayerKind::BlockingMessage);
    if let Some(output) = operating_output {
        show_on(engine, output, TrustedLayerKind::Greeter);
    }
}

fn configure_locked_layers(engine: &mut Engine, operating_output: Option<u64>) {
    engine.hide_trusted_kind(TrustedLayerKind::Greeter);
    engine.hide_trusted_kind(TrustedLayerKind::BlockingMessage);
    if let Some(output) = operating_output {
        show_on(engine, output, TrustedLayerKind::LockScreen);
    }
}

fn configure_blocking_layers(engine: &mut Engine, operating_output: Option<u64>) {
    engine.hide_trusted_kind(TrustedLayerKind::Greeter);
    engine.hide_trusted_kind(TrustedLayerKind::LockScreen);
    if let Some(output) = operating_output {
        show_on(engine, output, TrustedLayerKind::BlockingMessage);
    }
}

fn retire_locked(
    engine: &mut Engine,
    outputs: &[DisplayOutput],
    view: &mut GreeterView,
    operating_output: Option<u64>,
) -> CommitOutcome<Presented> {
    match engine.system().retire_target() {
        Some(RetireTarget::Locked) => {
            view.set_purpose(GreeterPurpose::Unlock);
            view.set_ready();
            configure_locked_layers(engine, operating_output);
        }
        Some(RetireTarget::Greeter) | None => {
            view.set_purpose(GreeterPurpose::Login);
            view.set_ready();
            configure_greeter_layers(engine, operating_output);
        }
        Some(RetireTarget::Paused) => return CommitOutcome::Deferred,
    }
    match present_with_retry(engine, outputs, view) {
        Ok(()) => {}
        Err(DisplayError::Rejected(message)) => {
            if engine.system().state() != SeatState::Paused {
                engine.system_mut().quarantine();
            }
            return CommitOutcome::Rejected(message);
        }
        Err(DisplayError::Uncertain(message)) => {
            return CommitOutcome::Uncertain(message);
        }
        Err(DisplayError::Present(message)) => {
            return CommitOutcome::Rejected(message);
        }
    }
    let proven = coverage_proven(engine, outputs);
    if !proven {
        return CommitOutcome::Deferred;
    }
    let step = engine
        .system_mut()
        .complete_retire(TransitionProof::complete(true, true));
    let challenge = engine.system().trusted_challenge();
    view.set_challenge(challenge.map(|(id, generation)| GreeterChallenge { id, generation }));
    CommitOutcome::Committed(Presented {
        state: step.state,
        challenge,
        retired: None,
    })
}

fn quarantine_locked(engine: &mut Engine) {
    engine.system_mut().quarantine();
    for output_id in engine.output_ids() {
        engine.quarantine_output(output_id, seatloom_core::QuarantineReason::StopScanUnproven);
    }
}

/// Lock-free gate seal plus Engine-locked quarantine: the verifiable isolation
/// branch used both by the DM when its stop deadline expires and by the
/// platform watchdog when the DM cannot answer in time.
pub fn isolate_seat(engine: &Arc<Mutex<Engine>>, gate: &StartGate) {
    gate.force_seal();
    let mut engine = engine.lock().expect("engine lock");
    quarantine_locked(&mut engine);
}

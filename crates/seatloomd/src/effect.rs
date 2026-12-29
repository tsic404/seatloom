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
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use seatloom_core::credential::{PURPOSE_DESKTOP, ROLE_COMPOSITOR};
use seatloom_core::render::trusted_surface;
use seatloom_core::{
    AccountCandidate, AuthRequest, BackendError, CommitMode, DeviceResumeProof, Engine,
    GreeterChallenge, GreeterPhase, GreeterPurpose, IssueRequest, LoginGrant, LoginSession,
    ResumeTarget, RetireTarget, SeatState, TransitionProof, TrustedLayerKind, UserIdentity,
};

use crate::cleanup::{AuthResultOutcome, SessionLease};
use crate::display_manager::{
    DisplayError, DisplayOutput, SubmissionConfig, SubmissionConfigSource,
};
use crate::revocation::{
    AttemptHandle, BeginAuthTransaction, FormView, ResumeTargetCandidate, RevocationAuthority,
};
use crate::starter::{GateState, StartGate};

/// Generations a plan was bound to when the work was queued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EffectGens {
    pub state: SeatState,
    pub pause_generation: u64,
    pub device_generation: u32,
    pub layout_generation: u32,
}

impl EffectGens {
    /// A committed effect must still be the one the plan was made for. When
    /// `allow_sealed` is false, a lifecycle seal refuses the commit.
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
    Busy,
    Deferred,
    Rejected(String),
    Uncertain(String),
}

/// Inputs the display manager contributes to the single form-publication
/// gate. The commit itself adds the Engine-locked facts (state, generation,
/// quarantine, seals and challenge ownership).
#[derive(Clone, Copy, Debug, Default)]
pub struct PublicationGate {
    /// Trusted input and presentation are proven and PAM cleanup is healthy.
    pub trusted: bool,
    /// No earlier cleanup obligation remains outstanding.
    pub settled: bool,
}

impl PublicationGate {
    pub fn allow(&self) -> bool {
        self.trusted && self.settled
    }
}

/// Outcome of committing an accepted submission at the PAM start boundary.
/// `Expired` is distinct from other refusals so the display manager can clear
/// the form and withdraw the attempt without waiting for the Engine lock.
pub enum BeginAuthOutcome {
    Started(AuthStart),
    Deferred,
    Expired,
    Stale,
    Rejected(String),
    Uncertain(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeatBinding {
    pub seat_id: u64,
    pub seat_generation: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubmitAuthBinding {
    pub deadline: Instant,
    pub seat: SeatBinding,
    pub purpose: GreeterPurpose,
    pub form_challenge: GreeterChallenge,
    pub attempt_id: u64,
    pub account: String,
    pub config: SubmissionConfig,
    pub handle: Option<AttemptHandle>,
    pub view_generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthResultBinding {
    pub deadline: Instant,
    pub seat: SeatBinding,
    pub job_id: u64,
    pub challenge_id: u64,
    pub challenge_generation: u32,
    pub attempt_id: u64,
    pub unlock: bool,
    pub handle: AttemptHandle,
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
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.jobs.is_empty()
    }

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
    pub cleanup: Option<SessionLease>,
    pub session: Box<dyn LoginSession>,
    pub started: Instant,
    pub deadline: Instant,
}

pub struct Retired {
    pub session: Option<Box<dyn LoginSession>>,
    pub cleanup: Option<SessionLease>,
}

pub struct Presented {
    pub state: SeatState,
    pub challenge: Option<(u64, u32)>,
    pub retired: Option<Retired>,
}

pub struct AuthStart {
    pub job: PamJob,
    pub request: Option<AuthRequest>,
}

pub enum AuthOutcome {
    Login {
        session_job: Box<SessionJob>,
        identity: UserIdentity,
        cleanup: Option<SessionLease>,
    },
    Unlocked {
        cleanup: Option<SessionLease>,
    },
    Failed {
        unavailable: bool,
        cleanup: Option<SessionLease>,
    },
    Expired {
        lease: Option<SessionLease>,
    },
    Stale {
        lease: Option<SessionLease>,
    },
}

pub enum SessionReadyOutcome {
    Active {
        retired: Option<Retired>,
    },
    Returned {
        session: Box<dyn LoginSession>,
        cleanup: Option<SessionLease>,
    },
    /// The session reached the daemon, but its launch role could not be
    /// bound. The Seat is not accepted: the session, login and domain are
    /// reclaimed before the Seat returns to the Greeter.
    BindingFailed {
        session: Box<dyn LoginSession>,
        cleanup: Option<SessionLease>,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorityKind {
    GpuReset,
    CompositorLost,
    ControlPlaneLost { safe_state_proven: bool },
}

/// Terminal result of one cooperative platform pause. `terminal_at` is the
/// monotonic instant at which the Paused state was published or isolation was
/// concluded, never the deadline that was passed in. A late or unproven
/// result is not stop-scan evidence even though the platform answer is still
/// attempted once within the original budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PauseReport {
    pub device_generation: u64,
    pub pause_generation: u64,
    pub proven: bool,
    pub terminal_at: Instant,
}

pub struct SeatEffectCommitter {
    engine: Arc<Mutex<Engine>>,
    outputs: Vec<DisplayOutput>,
    jobs: Arc<Mutex<JobRegistry>>,
    gate: Arc<StartGate>,
    authority: Arc<RevocationAuthority>,
    domain_hosts: Option<crate::domain::SharedDomainHosts>,
    render_plane: Option<Arc<Mutex<crate::render_plane::RenderPlane>>>,
    owner_token: Option<u64>,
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
    #[cfg(test)]
    before_begin_auth_commit: Option<CommitHook>,
    #[cfg(test)]
    before_auth_result_commit: Option<CommitHook>,
    #[cfg(test)]
    before_begin_auth_final_gate: Option<FinalGateHook>,
    #[cfg(test)]
    before_frame_rasterize: Option<RasterizeHook>,
    #[cfg(test)]
    before_backend_submit: Option<RasterizeHook>,
    #[cfg(test)]
    before_domain_revoke: Option<Arc<dyn Fn() + Send + Sync>>,
    #[cfg(test)]
    test_clock: Option<Arc<dyn Fn() -> Instant + Send + Sync>>,
    #[cfg(test)]
    session_ready_busy_once: bool,
}

#[cfg(test)]
type CommitHook = Arc<dyn Fn(&mut Duration) + Send + Sync>;
#[cfg(test)]
type FinalGateHook = Arc<dyn Fn(&mut FormView, &mut Engine) + Send + Sync>;
#[cfg(test)]
type RasterizeHook = Arc<dyn Fn() + Send + Sync>;

fn seat_matches(engine: &Engine, seat: SeatBinding) -> bool {
    engine.seat_id() == seat.seat_id
        && engine.system().lifecycle().seat_generation() == seat.seat_generation
}

fn set_greeter_challenge(view: &mut FormView, engine: &Engine, challenge: Option<(u64, u32)>) {
    view.set_greeter_challenge(
        engine.system().lifecycle().seat_generation(),
        challenge.map(|(id, generation)| GreeterChallenge { id, generation }),
    );
}

fn take_result_cleanup(outcome: &mut Option<AuthResultOutcome>) -> Option<SessionLease> {
    outcome.as_mut().and_then(AuthResultOutcome::take_cleanup)
}

impl SeatEffectCommitter {
    pub fn new(
        engine: Arc<Mutex<Engine>>,
        outputs: Vec<DisplayOutput>,
        jobs: Arc<Mutex<JobRegistry>>,
        gate: Arc<StartGate>,
        segments: Arc<Mutex<()>>,
        authority: Arc<RevocationAuthority>,
    ) -> Self {
        SeatEffectCommitter {
            engine,
            outputs,
            jobs,
            gate,
            segments,
            authority,
            domain_hosts: None,
            render_plane: None,
            owner_token: None,
            active: None,
            operating_output: None,
            next_login: 1,
            next_domain: 1,
            auth_timeout: Duration::from_secs(30),
            preparation_timeout: Duration::from_secs(15),
            time_offset: Duration::ZERO,
            pre_pause_locked: false,
            #[cfg(test)]
            before_begin_auth_commit: None,
            #[cfg(test)]
            before_auth_result_commit: None,
            #[cfg(test)]
            before_begin_auth_final_gate: None,
            #[cfg(test)]
            before_frame_rasterize: None,
            #[cfg(test)]
            before_backend_submit: None,
            #[cfg(test)]
            before_domain_revoke: None,
            #[cfg(test)]
            test_clock: None,
            #[cfg(test)]
            session_ready_busy_once: false,
        }
    }

    pub fn set_timeouts(&mut self, auth_timeout: Duration, preparation_timeout: Duration) {
        self.auth_timeout = auth_timeout;
        self.preparation_timeout = preparation_timeout;
    }

    /// Bind this committer to the display-manager owner claimed in the
    /// authority ledger so a resume can settle a pending recovery only for
    /// the current owner.
    pub fn set_owner_token(&mut self, owner_token: u64) {
        self.owner_token = Some(owner_token);
    }

    pub fn set_render_plane(&mut self, render_plane: Arc<Mutex<crate::render_plane::RenderPlane>>) {
        self.render_plane = Some(render_plane);
    }

    /// Attach the seat's managed-domain host ledger so a real login registers
    /// its Host scope and a logout retires the same scope.
    pub fn set_domain_hosts(&mut self, hosts: crate::domain::SharedDomainHosts) {
        self.domain_hosts = Some(hosts);
    }

    #[cfg(test)]
    pub fn force_next_session_ready_busy(&mut self) {
        self.session_ready_busy_once = true;
    }

    fn retire_session_job_host(&self, domain: u64, reason: &str) {
        if let Some(hosts) = self.domain_hosts.as_ref() {
            retire_domain_hosts(hosts, domain, reason);
        }
    }

    /// Single monotonic read of "now" so tests can move a deadline across its
    /// boundary without sleeping.
    pub fn now(&self) -> Instant {
        #[cfg(test)]
        if let Some(clock) = &self.test_clock {
            return clock();
        }
        Instant::now() + self.time_offset
    }

    #[cfg(test)]
    pub fn set_test_clock(&mut self, clock: impl Fn() -> Instant + Send + Sync + 'static) {
        let clock: Arc<dyn Fn() -> Instant + Send + Sync> = Arc::new(clock);
        self.test_clock = Some(clock.clone());
        self.authority.set_clock(clock);
    }

    #[cfg(test)]
    pub fn set_before_domain_revoke(&mut self, hook: impl Fn() + Send + Sync + 'static) {
        self.before_domain_revoke = Some(Arc::new(hook));
    }

    #[cfg(test)]
    pub fn advance_time(&mut self, delta: Duration) {
        self.time_offset += delta;
        self.authority.advance_clock(delta);
    }

    #[cfg(test)]
    pub fn set_before_begin_auth_commit(
        &mut self,
        hook: impl Fn(&mut Duration) + Send + Sync + 'static,
    ) {
        self.before_begin_auth_commit = Some(Arc::new(hook));
    }

    #[cfg(test)]
    pub fn clear_before_begin_auth_commit(&mut self) {
        self.before_begin_auth_commit = None;
    }

    #[cfg(test)]
    pub fn set_before_begin_auth_final_gate(
        &mut self,
        hook: impl Fn(&mut FormView, &mut Engine) + Send + Sync + 'static,
    ) {
        self.before_begin_auth_final_gate = Some(Arc::new(hook));
    }

    #[cfg(test)]
    pub fn clear_before_begin_auth_final_gate(&mut self) {
        self.before_begin_auth_final_gate = None;
    }

    #[cfg(test)]
    pub fn set_before_auth_result_commit(
        &mut self,
        hook: impl Fn(&mut Duration) + Send + Sync + 'static,
    ) {
        self.before_auth_result_commit = Some(Arc::new(hook));
    }

    #[cfg(test)]
    pub fn clear_before_auth_result_commit(&mut self) {
        self.before_auth_result_commit = None;
    }

    #[cfg(test)]
    pub fn set_before_frame_rasterize(&mut self, hook: impl Fn() + Send + Sync + 'static) {
        self.before_frame_rasterize = Some(Arc::new(hook));
    }

    #[cfg(test)]
    pub fn clear_before_frame_rasterize(&mut self) {
        self.before_frame_rasterize = None;
    }

    #[cfg(test)]
    pub fn set_before_backend_submit(&mut self, hook: impl Fn() + Send + Sync + 'static) {
        self.before_backend_submit = Some(Arc::new(hook));
    }

    #[cfg(test)]
    pub fn clear_before_backend_submit(&mut self) {
        self.before_backend_submit = None;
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

    /// Recheck the seat's shared ledger at the actual publication point, after
    /// the Engine lock is held and before any fillable frame is committed.
    fn publication_allows(&self, gate: PublicationGate) -> bool {
        self.publication_allows_except(gate, None)
    }

    fn publication_allows_except(
        &self,
        gate: PublicationGate,
        except: Option<AttemptHandle>,
    ) -> bool {
        gate.allow()
            && !self.authority.has_unsettled_work_except(except)
            && !self.authority.has_pending_close()
            && !self.authority.has_pending_recovery()
    }

    pub fn greeter_route(&self) -> (u32, Option<(u64, u32)>) {
        let engine = self.engine.lock().expect("engine lock");
        (
            engine.system().lifecycle().seat_generation(),
            engine.system().trusted_challenge(),
        )
    }

    pub fn try_greeter_route(&self) -> Option<(u32, Option<(u64, u32)>)> {
        let engine = self.engine.try_lock().ok()?;
        Some((
            engine.system().lifecycle().seat_generation(),
            engine.system().trusted_challenge(),
        ))
    }

    fn backend_available(engine: &Engine) -> bool {
        engine.backend_handle().try_lock().is_ok()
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

    /// Report the system's own presentation and input-gate read-back for
    /// every domain with an actual confirmed frame. In the managed deployment
    /// the daemon is the bound launch supervisor, so no other caller can move
    /// a launch to `presented` or `interactive`.
    pub fn drive_domain_launch_readback(&self) {
        let Some(hosts) = self.domain_hosts.as_ref() else {
            return;
        };
        crate::domain::drive_managed_launch_readback(hosts, &self.engine);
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

    pub fn try_state(&self) -> Option<SeatState> {
        self.engine
            .try_lock()
            .ok()
            .map(|engine| engine.system().state())
    }

    pub fn try_sealed(&self) -> Option<bool> {
        self.engine
            .try_lock()
            .ok()
            .map(|engine| engine.system().lifecycle().effects_sealed())
    }

    pub fn try_challenge(&self) -> Option<Option<(u64, u32)>> {
        self.engine
            .try_lock()
            .ok()
            .map(|engine| engine.system().trusted_challenge())
    }

    pub fn try_is_output_quarantined(&self, output_id: u64) -> Option<bool> {
        self.engine
            .try_lock()
            .ok()
            .map(|engine| engine.is_output_quarantined(output_id))
    }

    pub fn try_has_active_producer(&self) -> Option<bool> {
        self.engine
            .try_lock()
            .ok()
            .map(|engine| engine.has_active_producer())
    }

    fn engine_trusted_for_form(&self, engine: &Engine, allow_sealed: bool) -> bool {
        (allow_sealed || !engine.system().lifecycle().effects_sealed())
            && !self
                .outputs
                .iter()
                .any(|output| engine.is_output_quarantined(output.output_id))
    }

    /// Present the startup safe surface and publish `checking -> greeter` (or
    /// keep `checking` when the login entry is unavailable). Layer edits,
    /// presentation and the readiness transition share one lock.
    pub fn present_initial(
        &mut self,
        view: &mut FormView,
        ready: bool,
        operating: bool,
    ) -> Result<SeatState, DisplayError> {
        let mut engine = self.engine.lock().expect("engine lock");
        if self.gate.effect_latch_sealed() {
            return Err(DisplayError::Rejected("effects are sealed".to_string()));
        }
        if !Self::backend_available(&engine) {
            return Err(DisplayError::Present("backend busy".to_string()));
        }
        ensure_base_layers(&mut engine, &self.outputs);
        if ready && operating {
            configure_greeter_layers(&mut engine, self.operating_output);
        }
        #[cfg(test)]
        let rasterize_hook = self.before_frame_rasterize.clone();
        #[cfg(test)]
        let submit_hook = self.before_backend_submit.clone();
        present_locked(
            &mut engine,
            &self.gate,
            &self.outputs,
            view,
            PublishMode::Ordinary,
            #[cfg(test)]
            rasterize_hook.as_ref(),
            #[cfg(test)]
            submit_hook.as_ref(),
        )?;
        let state = engine.display_manager_ready(true, ready && operating).state;
        Ok(state)
    }

    /// Redraw the current trusted stack for view-only changes (typing, form
    /// focus). A stop that already advanced the pause generation defers the
    /// redraw: nothing is submitted and the caller keeps its dirty flag.
    pub fn commit_redraw(
        &mut self,
        view: &mut FormView,
        gate: PublicationGate,
    ) -> CommitOutcome<Presented> {
        let engine_arc = self.engine.clone();
        let mut engine = match engine_arc.try_lock() {
            Ok(engine) => engine,
            Err(std::sync::TryLockError::WouldBlock) => return CommitOutcome::Busy,
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return CommitOutcome::Rejected("engine lock poisoned".to_string())
            }
        };
        if matches!(
            engine.system().state(),
            SeatState::Paused | SeatState::Quarantined
        ) || engine.system().lifecycle().effects_sealed()
            || self.gate.effect_latch_sealed()
        {
            return CommitOutcome::Deferred;
        }
        if !self.publication_allows(gate)
            && matches!(
                view.phase(),
                GreeterPhase::Ready | GreeterPhase::Failed | GreeterPhase::Cancelled
            )
        {
            return CommitOutcome::Deferred;
        }
        if !Self::backend_available(&engine) {
            return CommitOutcome::Busy;
        }
        #[cfg(test)]
        let rasterize_hook = self.before_frame_rasterize.clone();
        #[cfg(test)]
        let submit_hook = self.before_backend_submit.clone();
        match present_with_retry(
            &mut engine,
            &self.gate,
            &self.outputs,
            view,
            PublishMode::Ordinary,
            #[cfg(test)]
            rasterize_hook.as_ref(),
            #[cfg(test)]
            submit_hook.as_ref(),
        ) {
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
    pub fn commit_lock(
        &mut self,
        view: &mut FormView,
        gate: PublicationGate,
    ) -> CommitOutcome<Presented> {
        let engine_arc = self.engine.clone();
        let mut engine = match engine_arc.try_lock() {
            Ok(engine) => engine,
            Err(std::sync::TryLockError::WouldBlock) => return CommitOutcome::Busy,
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return CommitOutcome::Rejected("engine lock poisoned".to_string())
            }
        };
        if !Self::backend_available(&engine) {
            return CommitOutcome::Busy;
        }
        let gens = gens_locked(&engine);
        if matches!(gens.state, SeatState::Paused | SeatState::Quarantined) {
            return CommitOutcome::Deferred;
        }
        if engine.system().lifecycle().effects_sealed() || self.gate.effect_latch_sealed() {
            return CommitOutcome::Deferred;
        }
        let mut allow_form = self.publication_allows(gate)
            && self.engine_trusted_for_form(&engine, true)
            && !self.gate.effect_latch_sealed();
        if gens.state == SeatState::Locked {
            view.set_purpose(GreeterPurpose::Unlock);
            let challenge = if allow_form && view.reopen(None) {
                view.set_ready();
                if let Some(account) = self.active_account() {
                    view.set_unlock_identity(&account);
                }
                let challenge = engine.system().trusted_challenge();
                view.set_challenge(
                    challenge.map(|(id, generation)| GreeterChallenge { id, generation }),
                );
                challenge
            } else {
                view.set_unavailable();
                view.set_challenge(None);
                None
            };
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
        allow_form = allow_form && view.reopen(None);
        if allow_form {
            view.set_purpose(GreeterPurpose::Unlock);
            view.set_ready();
            if let Some(account) = self.active_account() {
                view.set_unlock_identity(&account);
            }
        } else {
            view.set_unavailable();
            view.set_challenge(None);
        }
        configure_locked_layers(&mut engine, self.operating_output);
        #[cfg(test)]
        let rasterize_hook = self.before_frame_rasterize.clone();
        #[cfg(test)]
        let submit_hook = self.before_backend_submit.clone();
        match present_with_retry(
            &mut engine,
            &self.gate,
            &self.outputs,
            view,
            PublishMode::Ordinary,
            #[cfg(test)]
            rasterize_hook.as_ref(),
            #[cfg(test)]
            submit_hook.as_ref(),
        ) {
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
        let challenge = if allow_form {
            let challenge = engine.system().trusted_challenge();
            view.set_challenge(
                challenge.map(|(id, generation)| GreeterChallenge { id, generation }),
            );
            challenge
        } else {
            view.set_unavailable();
            view.set_challenge(None);
            None
        };
        CommitOutcome::Committed(Presented {
            state: step.state,
            challenge,
            retired: None,
        })
    }

    /// Withdraw the domain, show the Greeter and commit the logout (or the
    /// preparation/auth failure that is the current transition). Resources
    /// only leave the lock when the retirement was accepted.
    pub fn commit_logout(
        &mut self,
        view: &mut FormView,
        gate: PublicationGate,
    ) -> CommitOutcome<Presented> {
        self.commit_logout_observed(view, None, gate)
    }

    /// Withdraw the domain, show the Greeter and commit the logout (or the
    /// preparation/auth failure that is the current transition). Resources
    /// only leave the lock when the retirement was accepted. `observed` binds
    /// a liveness-derived logout to the state, login and generations it was
    /// read against; a stale observation changes nothing.
    pub fn commit_logout_observed(
        &mut self,
        view: &mut FormView,
        observed: Option<&ActiveBinding>,
        gate: PublicationGate,
    ) -> CommitOutcome<Presented> {
        let engine_arc = self.engine.clone();
        let mut engine = match engine_arc.try_lock() {
            Ok(engine) => engine,
            Err(std::sync::TryLockError::WouldBlock) => return CommitOutcome::Busy,
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return CommitOutcome::Rejected("engine lock poisoned".to_string())
            }
        };
        if !Self::backend_available(&engine) {
            return CommitOutcome::Busy;
        }
        let gens = gens_locked(&engine);
        if matches!(gens.state, SeatState::Paused | SeatState::Quarantined) {
            return CommitOutcome::Deferred;
        }
        if engine.system().lifecycle().effects_sealed() || self.gate.effect_latch_sealed() {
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
            let active_cleanup = self
                .active
                .as_ref()
                .is_some_and(|active| active.cleanup.is_some());
            let outcome = retire_locked(
                &mut engine,
                &self.gate,
                &self.outputs,
                view,
                self.operating_output,
                gate,
                active_cleanup,
            );
            return self.finish_retire(outcome);
        }
        #[cfg(test)]
        if let Some(hook) = &self.before_domain_revoke {
            hook();
        }
        revoke_domain_locked(
            &mut engine,
            &mut self.active,
            self.domain_hosts.as_ref(),
            self.render_plane.as_ref(),
        );
        engine.system_mut().force_seal();
        view.set_purpose(GreeterPurpose::Login);
        // The logout transition always passes through closed presentation
        // before a fillable Greeter is published through the single gate.
        view.set_unavailable();
        view.set_challenge(None);
        configure_greeter_layers(&mut engine, self.operating_output);
        #[cfg(test)]
        let rasterize_hook = self.before_frame_rasterize.clone();
        #[cfg(test)]
        let submit_hook = self.before_backend_submit.clone();
        match present_with_retry(
            &mut engine,
            &self.gate,
            &self.outputs,
            view,
            PublishMode::Ordinary,
            #[cfg(test)]
            rasterize_hook.as_ref(),
            #[cfg(test)]
            submit_hook.as_ref(),
        ) {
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
        let allow_form = self.publication_allows(gate)
            && self.engine_trusted_for_form(&engine, false)
            && !self.gate.effect_latch_sealed()
            && retired
                .as_ref()
                .is_none_or(|retired| retired.cleanup.is_none());
        let allow_form = allow_form && step.state == SeatState::Greeter && view.reopen(None);
        if allow_form {
            view.set_ready();
            set_greeter_challenge(view, &engine, challenge);
        } else {
            view.set_unavailable();
            view.set_challenge(None);
        }
        let challenge = if allow_form { challenge } else { None };
        drop(engine);
        CommitOutcome::Committed(Presented {
            state: step.state,
            challenge,
            retired,
        })
    }

    /// Complete a pending retirement once trusted coverage is proven. The
    /// layer stack, presentation and transition share one lock.
    pub fn commit_retire(
        &mut self,
        view: &mut FormView,
        gate: PublicationGate,
    ) -> CommitOutcome<Presented> {
        let engine_arc = self.engine.clone();
        let mut engine = match engine_arc.try_lock() {
            Ok(engine) => engine,
            Err(std::sync::TryLockError::WouldBlock) => return CommitOutcome::Busy,
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return CommitOutcome::Rejected("engine lock poisoned".to_string())
            }
        };
        if !Self::backend_available(&engine) {
            return CommitOutcome::Busy;
        }
        if engine.system().state() != SeatState::Retiring {
            return CommitOutcome::Deferred;
        }
        if engine.system().lifecycle().effects_sealed() || self.gate.effect_latch_sealed() {
            return CommitOutcome::Deferred;
        }
        let active_cleanup = self
            .active
            .as_ref()
            .is_some_and(|active| active.cleanup.is_some());
        let outcome = retire_locked(
            &mut engine,
            &self.gate,
            &self.outputs,
            view,
            self.operating_output,
            gate,
            active_cleanup,
        );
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
        view: &mut FormView,
        proof: DeviceResumeProof,
        publication: PublicationGate,
    ) -> CommitOutcome<Presented> {
        // A resume is the only committer entry that runs without checking the
        // effect latch, because it reopens the proven generation. The separate
        // force-seal gate is permanent and still refuses it.
        if self.gate.force_sealed() {
            return CommitOutcome::Deferred;
        }
        // Same order as seal and start (gate, then Engine): the proof, the
        // publication and the reopened start path are one linearized commit.
        let gate = self.gate.clone();
        let mut gate_guard = match gate.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::WouldBlock) => return CommitOutcome::Busy,
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return CommitOutcome::Rejected("start gate poisoned".to_string())
            }
        };
        if gate.force_sealed() {
            return CommitOutcome::Deferred;
        }
        let engine_arc = self.engine.clone();
        let mut proof = proof;
        let needs_enable = proof.device_reprobed && proof.new_device_generation == 0;
        let enable_result = if needs_enable {
            let (transition, backend) = {
                let mut engine = match engine_arc.try_lock() {
                    Ok(engine) => engine,
                    Err(std::sync::TryLockError::WouldBlock) => return CommitOutcome::Busy,
                    Err(std::sync::TryLockError::Poisoned(_)) => {
                        return CommitOutcome::Rejected("engine lock poisoned".to_string())
                    }
                };
                if engine.system().state() != SeatState::Paused {
                    return CommitOutcome::Deferred;
                }
                (engine.begin_session_enable(), engine.backend_handle())
            };
            // Run the backend enable without the Engine lock so a busy backend
            // does not block Engine-side commits.
            Some(transition.run(&backend))
        } else {
            None
        };
        let mut engine = match engine_arc.try_lock() {
            Ok(engine) => engine,
            Err(std::sync::TryLockError::WouldBlock) => return CommitOutcome::Busy,
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return CommitOutcome::Rejected("engine lock poisoned".to_string())
            }
        };
        if !Self::backend_available(&engine) {
            return CommitOutcome::Busy;
        }
        if engine.system().state() != SeatState::Paused {
            let epoch = engine.session_enable_epoch();
            let disable = engine.claim_session_disable(epoch);
            drop(engine);
            let backend = match engine_arc.try_lock() {
                Ok(engine) => engine.backend_handle(),
                Err(std::sync::TryLockError::WouldBlock) => return CommitOutcome::Busy,
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return CommitOutcome::Rejected("engine lock poisoned".to_string())
                }
            };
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
        let active_cleanup = self
            .active
            .as_ref()
            .is_some_and(|active| active.cleanup.is_some());
        let pending_recovery = self.authority.has_pending_recovery();
        let allow_form = !pending_recovery
            && match target {
                ResumeTarget::Greeter | ResumeTarget::Locked => {
                    self.publication_allows(publication)
                        && self.engine_trusted_for_form(&engine, true)
                        && !(target == ResumeTarget::Greeter && active_cleanup)
                }
                ResumeTarget::Recovering => false,
            };
        let allow_form = allow_form && view.reopen(None);
        match target {
            ResumeTarget::Greeter => {
                view.set_purpose(GreeterPurpose::Login);
                if allow_form {
                    view.set_ready();
                } else {
                    view.set_unavailable();
                    view.set_challenge(None);
                }
                configure_greeter_layers(&mut engine, self.operating_output);
            }
            ResumeTarget::Locked => {
                view.set_purpose(GreeterPurpose::Unlock);
                if allow_form {
                    view.set_ready();
                    if let Some(account) = self.active_account() {
                        view.set_unlock_identity(&account);
                    }
                } else {
                    view.set_unavailable();
                    view.set_challenge(None);
                }
                configure_locked_layers(&mut engine, self.operating_output);
            }
            ResumeTarget::Recovering => {
                view.set_preparing();
                configure_greeter_layers(&mut engine, self.operating_output);
            }
        }
        #[cfg(test)]
        let rasterize_hook = self.before_frame_rasterize.clone();
        #[cfg(test)]
        let submit_hook = self.before_backend_submit.clone();
        match present_with_retry(
            &mut engine,
            &self.gate,
            &self.outputs,
            view,
            PublishMode::Resume,
            #[cfg(test)]
            rasterize_hook.as_ref(),
            #[cfg(test)]
            submit_hook.as_ref(),
        ) {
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
        // A pending pre-challenge recovery intent keeps every ordinary
        // publication gate closed until the proven device resume settles it.
        // The safe surface above is proof A; the clean target frame below is
        // proof B. Neither may consume the ticket or install a form: only
        // after both presentations and the current binding hold does the
        // single ledger transaction finish the ticket, install the new form
        // and reopen the gate. Nothing fallible runs after that consumption.
        if pending_recovery && target == ResumeTarget::Greeter {
            if !publication.allow() || !self.engine_trusted_for_form(&engine, true) {
                let state = engine.system().state();
                let retired = self.take_retired();
                drop(engine);
                return CommitOutcome::Committed(Presented {
                    state,
                    challenge: None,
                    retired,
                });
            }
            let device_generation = engine.system().device_generation();
            let Some(owner_token) = self.owner_token else {
                view.set_unavailable();
                return CommitOutcome::Rejected("pending resume recovery has no owner".to_string());
            };
            let Some(output_id) = self.operating_output else {
                let state = engine.system().state();
                let retired = self.take_retired();
                drop(engine);
                return CommitOutcome::Committed(Presented {
                    state,
                    challenge: None,
                    retired,
                });
            };
            let Some(output_generation) = engine.output_generation(output_id) else {
                let state = engine.system().state();
                let retired = self.take_retired();
                drop(engine);
                return CommitOutcome::Committed(Presented {
                    state,
                    challenge: None,
                    retired,
                });
            };
            // Proof B: re-capture the clean target on every attempt so a
            // retried backend rejection never reuses an admitted candidate.
            let mut attempts = 0;
            let binding = loop {
                let Some(candidate) = self.authority.capture_resume_target(
                    owner_token,
                    device_generation,
                    output_id,
                    output_generation,
                ) else {
                    // The settlement facts are no longer ready. Keep the
                    // ticket and pending intent; the closed safe surface is
                    // the only presentation.
                    let state = engine.system().state();
                    let retired = self.take_retired();
                    drop(engine);
                    return CommitOutcome::Committed(Presented {
                        state,
                        challenge: None,
                        retired,
                    });
                };
                #[cfg(test)]
                let rasterize_hook = self.before_frame_rasterize.clone();
                #[cfg(test)]
                let submit_hook = self.before_backend_submit.clone();
                match present_resume_target(
                    &mut engine,
                    &self.gate,
                    &self.outputs,
                    &self.authority,
                    &candidate,
                    #[cfg(test)]
                    rasterize_hook.as_ref(),
                    #[cfg(test)]
                    submit_hook.as_ref(),
                ) {
                    Ok(()) => break candidate.binding(),
                    Err(DisplayError::Rejected(_)) if attempts == 0 => {
                        attempts += 1;
                        continue;
                    }
                    Err(DisplayError::Rejected(message)) | Err(DisplayError::Present(message)) => {
                        view.set_unavailable();
                        return CommitOutcome::Rejected(message);
                    }
                    Err(DisplayError::Uncertain(message)) => {
                        view.set_unavailable();
                        return CommitOutcome::Uncertain(message);
                    }
                }
            };
            // The Engine lock stayed held across both presentations, so the
            // ticket can only be refused by Engine-side state. Re-check it
            // before the single consuming ledger transaction.
            if engine.system().state() != SeatState::Paused
                || !engine.resume_is_pending(target, device_generation)
            {
                view.set_unavailable();
                return CommitOutcome::Rejected("resume ticket is no longer pending".to_string());
            }
            let Some(handle) = self.authority.settle_pending_resume(
                owner_token,
                &mut engine,
                target,
                device_generation,
                publication,
                &binding,
            ) else {
                view.set_unavailable();
                return CommitOutcome::Rejected("pending resume recovery was refused".to_string());
            };
            *view = FormView::new(self.authority.clone(), handle);
            let challenge = engine.system().trusted_challenge();
            let state = engine.system().state();
            let retired = if self.active.is_some() {
                self.take_retired()
            } else {
                None
            };
            gate.reopen(&mut gate_guard);
            return CommitOutcome::Committed(Presented {
                state,
                challenge,
                retired,
            });
        }
        // A fillable resume target is only published after the single form
        // gate accepts: the device proof stays pending and the closed frame
        // above is the only presentation until then.
        if matches!(target, ResumeTarget::Greeter | ResumeTarget::Locked) && !allow_form {
            let state = engine.system().state();
            let retired = if target == ResumeTarget::Greeter {
                self.take_retired()
            } else {
                None
            };
            drop(engine);
            return CommitOutcome::Committed(Presented {
                state,
                challenge: None,
                retired,
            });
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
        set_greeter_challenge(view, &engine, challenge);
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

    /// Read the accepted resume ticket's device generation without waiting
    /// for the Engine lock. The display manager retries the recorded proof
    /// once cleanup has settled.
    pub fn try_pending_resume_generation(&self) -> Option<Option<u32>> {
        let engine = self.engine.try_lock().ok()?;
        Some(engine.system().lifecycle().pending_resume_generation())
    }

    /// Apply the canonical presentation for a state the engine reached from
    /// another entry (producer first frame, compositor loss, session exit).
    /// Layer edits, presentation and the challenge mirror share one lock.
    pub fn commit_state_presentation(
        &mut self,
        view: &mut FormView,
        target: SeatState,
        publication: PublicationGate,
    ) -> CommitOutcome<Presented> {
        self.commit_state_presentation_with_projection(view, target, publication, None)
    }

    /// Same commit as [`commit_state_presentation`], applying a freshly
    /// queried account projection inside the Greeter form before it becomes
    /// ready. The projection is only written when the form reopen succeeded
    /// in this same commit, so an auto-selected account never appears on a
    /// form that is still unavailable.
    pub fn commit_state_presentation_with_projection(
        &mut self,
        view: &mut FormView,
        target: SeatState,
        publication: PublicationGate,
        projection: Option<(Vec<AccountCandidate>, bool, u64, bool)>,
    ) -> CommitOutcome<Presented> {
        let engine_arc = self.engine.clone();
        let mut engine = match engine_arc.try_lock() {
            Ok(engine) => engine,
            Err(std::sync::TryLockError::WouldBlock) => return CommitOutcome::Busy,
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return CommitOutcome::Rejected("engine lock poisoned".to_string())
            }
        };
        if !Self::backend_available(&engine) {
            return CommitOutcome::Busy;
        }
        if engine.system().state() != target {
            return CommitOutcome::Deferred;
        }
        if self.gate.effect_latch_sealed()
            || (engine.system().lifecycle().effects_sealed()
                && !matches!(target, SeatState::Desktop))
        {
            return CommitOutcome::Deferred;
        }
        let allow_form = self.publication_allows(publication)
            && !self.gate.effect_latch_sealed()
            && self.engine_trusted_for_form(&engine, false)
            && !(target == SeatState::Greeter
                && self
                    .active
                    .as_ref()
                    .is_some_and(|active| active.cleanup.is_some()));
        let allow_form = allow_form
            && (!matches!(target, SeatState::Greeter | SeatState::Locked) || view.reopen(None));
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
                if allow_form {
                    if let Some((candidates, single_account_eligible, generation, arm)) = projection
                    {
                        view.set_account_projection(
                            candidates,
                            single_account_eligible,
                            generation,
                        );
                        if arm {
                            view.arm_first_open_exception();
                        }
                    }
                    view.set_ready();
                } else {
                    view.set_unavailable();
                    view.set_challenge(None);
                }
                configure_greeter_layers(&mut engine, self.operating_output);
            }
            SeatState::Locked => {
                view.set_purpose(GreeterPurpose::Unlock);
                if allow_form {
                    view.set_ready();
                    if let Some(account) = self.active_account() {
                        view.set_unlock_identity(&account);
                    }
                } else {
                    view.set_unavailable();
                    view.set_challenge(None);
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
        #[cfg(test)]
        let rasterize_hook = self.before_frame_rasterize.clone();
        #[cfg(test)]
        let submit_hook = self.before_backend_submit.clone();
        match present_with_retry(
            &mut engine,
            &self.gate,
            &self.outputs,
            view,
            PublishMode::Ordinary,
            #[cfg(test)]
            rasterize_hook.as_ref(),
            #[cfg(test)]
            submit_hook.as_ref(),
        ) {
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
        let challenge = if allow_form {
            let challenge = engine.system().trusted_challenge();
            set_greeter_challenge(view, &engine, challenge);
            challenge
        } else {
            view.set_challenge(None);
            None
        };
        CommitOutcome::Committed(Presented {
            state: target,
            challenge,
            retired: None,
        })
    }

    /// Start one authentication attempt: the original form binding, challenge
    /// or state transition, form submission and the queued job share one
    /// Engine + job-registry critical section. Any view, challenge, Seat,
    /// configuration or authority change after the last readback is `Stale`
    /// and issues no new challenge, takes no secret and queues no PAM job.
    pub fn commit_begin_auth(
        &mut self,
        view: &mut FormView,
        binding: &SubmitAuthBinding,
        authority: Option<&RevocationAuthority>,
        config_source: Option<&SubmissionConfigSource>,
    ) -> BeginAuthOutcome {
        self.commit_begin_auth_mode(view, binding, authority, config_source, false, None)
    }

    /// The poll-driven entry must never wait on a held Engine or job lock:
    /// contention yields the round and retains the submission.
    pub fn commit_begin_auth_nonblocking(
        &mut self,
        view: &mut FormView,
        binding: &SubmitAuthBinding,
        authority: Option<&RevocationAuthority>,
        config_source: Option<&SubmissionConfigSource>,
        authority_live: Option<&dyn Fn() -> bool>,
    ) -> BeginAuthOutcome {
        self.commit_begin_auth_mode(
            view,
            binding,
            authority,
            config_source,
            true,
            authority_live,
        )
    }

    fn commit_begin_auth_mode(
        &mut self,
        view: &mut FormView,
        binding: &SubmitAuthBinding,
        authority: Option<&RevocationAuthority>,
        config_source: Option<&SubmissionConfigSource>,
        nonblocking: bool,
        authority_live: Option<&dyn Fn() -> bool>,
    ) -> BeginAuthOutcome {
        let _ = config_source;
        match (authority, binding.handle) {
            (Some(authority), Some(handle)) => self.commit_begin_auth_authority(
                view,
                binding,
                authority,
                handle,
                nonblocking,
                authority_live,
            ),
            // The authority-backed transaction is the only authorized
            // challenge/secret issuance path. Calls without both an authority
            // and an attempt handle are sealed and never issue a challenge,
            // consume a secret or queue PAM.
            _ => BeginAuthOutcome::Stale,
        }
    }

    /// Authority-backed commit path: acquire the non-authority Engine and
    /// JobRegistry guards outside the ledger (preserving `engine -> jobs ->
    /// ledger`), then run the single linearized transaction inside the
    /// authority. Challenge issuance, frozen-submission consumption and PAM
    /// job registration all happen in that same critical section.
    fn commit_begin_auth_authority(
        &mut self,
        #[cfg_attr(not(test), allow(unused_variables))] view: &mut FormView,
        binding: &SubmitAuthBinding,
        authority: &RevocationAuthority,
        handle: AttemptHandle,
        nonblocking: bool,
        authority_live: Option<&dyn Fn() -> bool>,
    ) -> BeginAuthOutcome {
        #[cfg(test)]
        if let Some(hook) = self.before_begin_auth_commit.clone() {
            let before = self.time_offset;
            hook(&mut self.time_offset);
            if self.time_offset > before {
                authority.advance_clock(self.time_offset - before);
            }
        }
        let deadline = binding.deadline;
        let engine_arc = self.engine.clone();
        let mut engine = if nonblocking {
            match engine_arc.try_lock() {
                Ok(guard) => guard,
                Err(std::sync::TryLockError::WouldBlock) => return BeginAuthOutcome::Deferred,
                Err(std::sync::TryLockError::Poisoned(_)) => return BeginAuthOutcome::Stale,
            }
        } else {
            match crate::starter::lock_until_clock(&engine_arc, deadline, || authority.now()) {
                Some(guard) => guard,
                None => {
                    authority.revoke_pre_challenge(handle, crate::revocation::Disposition::Expired);
                    return BeginAuthOutcome::Expired;
                }
            }
        };
        let jobs_arc = self.jobs.clone();
        let mut jobs = if nonblocking {
            match jobs_arc.try_lock() {
                Ok(guard) => guard,
                Err(std::sync::TryLockError::WouldBlock) => return BeginAuthOutcome::Deferred,
                Err(std::sync::TryLockError::Poisoned(_)) => return BeginAuthOutcome::Stale,
            }
        } else {
            match crate::starter::lock_until_clock(&jobs_arc, deadline, || authority.now()) {
                Some(guard) => guard,
                None => {
                    authority.revoke_pre_challenge(handle, crate::revocation::Disposition::Expired);
                    return BeginAuthOutcome::Expired;
                }
            }
        };
        #[cfg(test)]
        if let Some(hook) = self.before_begin_auth_final_gate.clone() {
            hook(view, &mut engine);
        }
        if self.gate.effect_latch_sealed() {
            authority.revoke_pre_challenge(handle, crate::revocation::Disposition::Stale);
            return BeginAuthOutcome::Stale;
        }
        if let Some(live) = authority_live {
            if !live() {
                authority.revoke_pre_challenge(handle, crate::revocation::Disposition::Rejected);
                return BeginAuthOutcome::Rejected(
                    "login authority proof is no longer live".to_string(),
                );
            }
        }
        let _ = self.auth_timeout;
        match authority.commit_begin_auth_transaction(&mut engine, &mut jobs, handle, binding) {
            BeginAuthTransaction::Started { job } => {
                BeginAuthOutcome::Started(AuthStart { job, request: None })
            }
            BeginAuthTransaction::Expired => BeginAuthOutcome::Expired,
            BeginAuthTransaction::Stale => BeginAuthOutcome::Stale,
        }
    }

    /// Finish a complete negative authentication result whose terminal
    /// disposition was already written to the shared ledger. The visible
    /// challenge and secret were withdrawn when the result arrived; this
    /// commit only needs the Engine and job locks to withdraw the matching
    /// Engine challenge and publish the generic empty failure form.
    pub fn commit_terminal_negative(
        &mut self,
        binding: &AuthResultBinding,
        unavailable: bool,
        view: &mut FormView,
        publication: PublicationGate,
        authority: &RevocationAuthority,
    ) -> CommitOutcome<()> {
        if !authority.negative_result_current(binding.handle, binding) {
            return CommitOutcome::Deferred;
        }
        let engine_arc = self.engine.clone();
        let mut engine = match engine_arc.try_lock() {
            Ok(engine) => engine,
            Err(std::sync::TryLockError::WouldBlock) => return CommitOutcome::Busy,
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return CommitOutcome::Rejected("engine lock poisoned".to_string())
            }
        };
        let jobs_arc = self.jobs.clone();
        let mut jobs = match jobs_arc.try_lock() {
            Ok(jobs) => jobs,
            Err(std::sync::TryLockError::WouldBlock) => return CommitOutcome::Busy,
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return CommitOutcome::Rejected("job registry lock poisoned".to_string())
            }
        };
        let expected_purpose = if binding.unlock {
            GreeterPurpose::Unlock
        } else {
            GreeterPurpose::Login
        };
        let exact_binding = seat_matches(&engine, binding.seat)
            && jobs.get(binding.job_id).is_some_and(|job| {
                let kind_ok = if binding.unlock {
                    job.kind == AuthKind::Unlock
                } else {
                    job.kind == AuthKind::Login
                };
                let auth_ok = job.auth.as_ref().is_some_and(|auth| {
                    auth.id == binding.job_id
                        && auth.attempt_id == binding.attempt_id
                        && auth.challenge_id == binding.challenge_id
                        && auth.challenge_generation == binding.challenge_generation
                        && auth.purpose == expected_purpose
                        && auth.deadline == binding.deadline
                });
                kind_ok && auth_ok
            });
        if exact_binding {
            let challenge_owned = seat_matches(&engine, binding.seat)
                && engine.system().trusted_challenge()
                    == Some((binding.challenge_id, binding.challenge_generation));
            if challenge_owned {
                if binding.unlock {
                    if engine.system().state() == SeatState::Locked {
                        let _ = engine.unlock_failed();
                    }
                } else if engine.system().state() == SeatState::Authenticating {
                    let _ = engine.authentication_failed();
                }
            }
        }
        if jobs.get(binding.job_id).is_some() {
            jobs.mark_stale(binding.job_id);
            jobs.finish(binding.job_id);
        }
        let allow_form = self.publication_allows_except(publication, Some(binding.handle))
            && !self.gate.effect_latch_sealed()
            && self.engine_trusted_for_form(&engine, false);
        let expected_state = if binding.unlock {
            SeatState::Locked
        } else {
            SeatState::Greeter
        };
        let state_ok = engine.system().state() == expected_state;
        let fresh = engine.system().trusted_challenge();
        let seat_generation = engine.system().lifecycle().seat_generation();
        drop(jobs);
        drop(engine);
        if allow_form && state_ok && fresh.is_some() && view.reopen(Some(binding.handle)) {
            if unavailable {
                view.show_login_unavailable();
                if binding.unlock {
                    view.set_purpose(GreeterPurpose::Unlock);
                }
            } else {
                if view.phase() == GreeterPhase::Authenticating
                    && view.attempt_id() == binding.attempt_id
                {
                    let _ = view.complete_denied(binding.attempt_id);
                } else if view.phase() != GreeterPhase::Failed {
                    view.set_unavailable();
                    view.set_challenge(None);
                    return CommitOutcome::Committed(());
                }
                if binding.unlock {
                    view.set_purpose(GreeterPurpose::Unlock);
                }
            }
            view.set_greeter_challenge(
                seat_generation,
                fresh.map(|(id, generation)| GreeterChallenge { id, generation }),
            );
        } else {
            view.set_unavailable();
            view.set_challenge(None);
        }
        CommitOutcome::Committed(())
    }

    /// Commit the worker's authentication result for the exact starting job.
    /// A lock or job-table wait never outlives the original deadline: when the
    /// commit cannot proceed before it, the result is either retained by the
    /// caller (`Deferred`) or closed as an explicit expiry.
    pub fn commit_auth_result(
        &mut self,
        binding: &AuthResultBinding,
        decision: &mut Option<AuthResultOutcome>,
        view: &mut FormView,
        publication: PublicationGate,
        authority: &RevocationAuthority,
    ) -> CommitOutcome<AuthOutcome> {
        #[cfg(test)]
        if let Some(hook) = self.before_auth_result_commit.clone() {
            hook(&mut self.time_offset);
        }
        if self.now() >= binding.deadline || !authority.result_current(binding.handle, self.now()) {
            return CommitOutcome::Committed(AuthOutcome::Expired {
                lease: take_result_cleanup(decision),
            });
        }
        let engine_arc = self.engine.clone();
        let mut engine = match engine_arc.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::WouldBlock) => {
                if self.now() >= binding.deadline
                    || !authority.result_current(binding.handle, self.now())
                {
                    return CommitOutcome::Committed(AuthOutcome::Expired {
                        lease: take_result_cleanup(decision),
                    });
                }
                return CommitOutcome::Deferred;
            }
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return CommitOutcome::Rejected("engine lock poisoned".to_string());
            }
        };
        let jobs_arc = self.jobs.clone();
        let mut jobs = match jobs_arc.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::WouldBlock) => {
                drop(engine);
                if self.now() >= binding.deadline
                    || !authority.result_current(binding.handle, self.now())
                {
                    return CommitOutcome::Committed(AuthOutcome::Expired {
                        lease: take_result_cleanup(decision),
                    });
                }
                return CommitOutcome::Deferred;
            }
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return CommitOutcome::Rejected("job registry lock poisoned".to_string());
            }
        };
        let now = self.now();
        if now >= binding.deadline || !authority.result_current(binding.handle, now) {
            jobs.mark_stale(binding.job_id);
            jobs.finish(binding.job_id);
            drop(jobs);
            drop(engine);
            return CommitOutcome::Committed(AuthOutcome::Expired {
                lease: take_result_cleanup(decision),
            });
        }
        if self.gate.effect_latch_sealed() {
            jobs.mark_stale(binding.job_id);
            jobs.finish(binding.job_id);
            drop(jobs);
            drop(engine);
            let lease = take_result_cleanup(decision);
            if view.phase() == GreeterPhase::Authenticating {
                view.cancel();
            }
            return CommitOutcome::Committed(AuthOutcome::Stale { lease });
        }
        let expected_purpose = if binding.unlock {
            GreeterPurpose::Unlock
        } else {
            GreeterPurpose::Login
        };
        let exact_binding = seat_matches(&engine, binding.seat)
            && view.phase() == GreeterPhase::Authenticating
            && view.attempt_id() == binding.attempt_id
            && view.challenge()
                == Some(GreeterChallenge {
                    id: binding.challenge_id,
                    generation: binding.challenge_generation,
                })
            && view.purpose() == expected_purpose
            && jobs.get(binding.job_id).is_some_and(|job| {
                let kind_ok = if binding.unlock {
                    job.kind == AuthKind::Unlock
                } else {
                    job.kind == AuthKind::Login
                };
                let auth_ok = job.auth.as_ref().is_some_and(|auth| {
                    auth.id == binding.job_id
                        && auth.attempt_id == binding.attempt_id
                        && auth.challenge_id == binding.challenge_id
                        && auth.challenge_generation == binding.challenge_generation
                        && auth.purpose == expected_purpose
                        && auth.deadline == binding.deadline
                });
                kind_ok && auth_ok
            });
        let job = if exact_binding {
            if binding.unlock {
                jobs.current_unlock(binding.job_id, &engine, now).cloned()
            } else {
                jobs.current_auth(binding.job_id, &engine, now).cloned()
            }
        } else {
            None
        };
        let Some(job) = job else {
            jobs.mark_stale(binding.job_id);
            jobs.finish(binding.job_id);
            drop(jobs);
            drop(engine);
            let lease = take_result_cleanup(decision);
            if view.phase() == GreeterPhase::Authenticating {
                view.cancel();
            }
            return CommitOutcome::Committed(AuthOutcome::Stale { lease });
        };
        let Some(decision) = decision.take() else {
            return CommitOutcome::Deferred;
        };
        // Re-check the original deadline and exact binding immediately before
        // the challenge/secret decision or accepted session can be published.
        if self.now() >= binding.deadline || !authority.result_current(binding.handle, self.now()) {
            jobs.mark_stale(binding.job_id);
            jobs.finish(binding.job_id);
            drop(jobs);
            drop(engine);
            return CommitOutcome::Committed(AuthOutcome::Expired {
                lease: decision.into_cleanup(),
            });
        }
        let unlock = binding.unlock;
        let attempt_id = job.attempt_id;
        let allow_form = self.publication_allows(publication)
            && !self.gate.effect_latch_sealed()
            && self.engine_trusted_for_form(&engine, false);
        match decision {
            AuthResultOutcome::Success { identity, lease } => {
                let cleanup = lease;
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
                        jobs.finish(binding.job_id);
                        let _ = engine.unlock_failed();
                        if allow_form && cleanup.is_none() && view.reopen(Some(binding.handle)) {
                            view.complete_denied(attempt_id);
                        } else {
                            view.set_unavailable();
                            view.set_challenge(None);
                        }
                        return CommitOutcome::Committed(AuthOutcome::Failed {
                            unavailable: false,
                            cleanup,
                        });
                    }
                    let step = engine.system_mut().unlock_authenticated(true);
                    if step.state != SeatState::Preparing {
                        jobs.finish(binding.job_id);
                        let _ = engine.unlock_failed();
                        if allow_form && cleanup.is_none() && view.reopen(Some(binding.handle)) {
                            view.complete_denied(attempt_id);
                        } else {
                            view.set_unavailable();
                            view.set_challenge(None);
                        }
                        return CommitOutcome::Committed(AuthOutcome::Failed {
                            unavailable: false,
                            cleanup,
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
                    jobs.finish(binding.job_id);
                    view.complete_success(attempt_id);
                    view.set_preparing();
                    return CommitOutcome::Committed(AuthOutcome::Unlocked { cleanup });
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
                    jobs.finish(binding.job_id);
                    if engine.system().state() == SeatState::Authenticating {
                        let _ = engine.authentication_failed();
                    }
                    if allow_form && cleanup.is_none() && view.reopen(Some(binding.handle)) {
                        view.complete_unavailable(attempt_id);
                        let challenge = engine.system().trusted_challenge();
                        set_greeter_challenge(view, &engine, challenge);
                    } else {
                        view.set_unavailable();
                        view.set_challenge(None);
                    }
                    return CommitOutcome::Committed(AuthOutcome::Failed {
                        unavailable: true,
                        cleanup,
                    });
                }
                if let Some(hosts) = &self.domain_hosts {
                    let scope = seatloom_domain_host::HostScope {
                        login_instance,
                        login_generation,
                        domain,
                        seat: grant.seat,
                        uid: identity.uid,
                    };
                    if let Err(error) = crate::domain::register_login(hosts, scope) {
                        let _ =
                            engine.revoke_domain(domain, seatloom_protocol::Reason::Unavailable);
                        jobs.finish(binding.job_id);
                        if allow_form && cleanup.is_none() && view.reopen(Some(binding.handle)) {
                            view.complete_unavailable(attempt_id);
                        } else {
                            view.set_unavailable();
                            view.set_challenge(None);
                        }
                        eprintln!("seatloomd: domain host registration failed: {error}");
                        return CommitOutcome::Committed(AuthOutcome::Failed {
                            unavailable: true,
                            cleanup,
                        });
                    }
                    hosts.start_supervised_host(scope);
                }
                if let Some(plane) = &self.render_plane {
                    plane
                        .lock()
                        .expect("render plane lock")
                        .login_domain(domain, grant.seat);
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
                jobs.finish(binding.job_id);
                let session_job = jobs
                    .get(session_id)
                    .and_then(|job| job.session.clone())
                    .expect("queued session job");
                view.complete_success(attempt_id);
                view.set_preparing();
                CommitOutcome::Committed(AuthOutcome::Login {
                    session_job: Box::new(session_job),
                    identity,
                    cleanup,
                })
            }
            AuthResultOutcome::Denied => {
                let reopened = if unlock {
                    let _ = engine.unlock_failed();
                    let reopened = allow_form && view.reopen(Some(binding.handle));
                    if reopened {
                        view.complete_denied(attempt_id);
                        view.set_purpose(GreeterPurpose::Unlock);
                    } else {
                        view.set_purpose(GreeterPurpose::Unlock);
                        view.set_unavailable();
                        view.set_challenge(None);
                    }
                    reopened
                } else {
                    let _ = engine.authentication_failed();
                    let reopened = allow_form && view.reopen(Some(binding.handle));
                    if reopened {
                        view.complete_denied(attempt_id);
                    } else {
                        view.set_unavailable();
                        view.set_challenge(None);
                    }
                    reopened
                };
                if reopened {
                    let challenge = engine.system().trusted_challenge();
                    set_greeter_challenge(view, &engine, challenge);
                }
                jobs.finish(binding.job_id);
                CommitOutcome::Committed(AuthOutcome::Failed {
                    unavailable: false,
                    cleanup: None,
                })
            }
            AuthResultOutcome::Unavailable(_) => {
                if unlock {
                    let _ = engine.unlock_failed();
                } else if engine.system().state() == SeatState::Authenticating {
                    let _ = engine.authentication_failed();
                }
                if allow_form && view.reopen(Some(binding.handle)) {
                    view.complete_unavailable(attempt_id);
                    let challenge = engine.system().trusted_challenge();
                    set_greeter_challenge(view, &engine, challenge);
                } else {
                    view.set_unavailable();
                    view.set_challenge(None);
                }
                jobs.finish(binding.job_id);
                CommitOutcome::Committed(AuthOutcome::Failed {
                    unavailable: true,
                    cleanup: None,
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
        if self.gate.effect_latch_sealed() || self.gate.force_sealed() {
            return CommitOutcome::Deferred;
        }
        let jobs = self.jobs.lock().expect("job registry");
        // A seal may set the lock-free latch while this call waited for the
        // job registry lock. Re-read the terminal gate with both locks held so
        // a credential can never be signed for a job the seal already
        // withdrew.
        if self.gate.effect_latch_sealed() || self.gate.force_sealed() {
            return CommitOutcome::Deferred;
        }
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
        session: &mut Option<Box<dyn LoginSession>>,
        cleanup: &mut Option<SessionLease>,
        view: &mut FormView,
    ) -> CommitOutcome<SessionReadyOutcome> {
        #[cfg(test)]
        if self.session_ready_busy_once {
            self.session_ready_busy_once = false;
            return CommitOutcome::Busy;
        }
        let engine_arc = self.engine.clone();
        let mut engine = match engine_arc.try_lock() {
            Ok(engine) => engine,
            Err(std::sync::TryLockError::WouldBlock) => return CommitOutcome::Busy,
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return CommitOutcome::Rejected("engine lock poisoned".to_string())
            }
        };
        if self.gate.effect_latch_sealed() {
            let jobs_arc = self.jobs.clone();
            let mut jobs = match jobs_arc.try_lock() {
                Ok(jobs) => jobs,
                Err(std::sync::TryLockError::WouldBlock) => return CommitOutcome::Busy,
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return CommitOutcome::Rejected("job registry lock poisoned".to_string())
                }
            };
            let binding = jobs.get(job_id).and_then(|job| job.session.clone());
            jobs.mark_stale(job_id);
            jobs.finish(job_id);
            if let Some(job) = binding {
                engine.reclaim_login(job.login_instance, job.domain);
                self.retire_session_job_host(job.domain, "session ready after seal");
            }
            drop(jobs);
            drop(engine);
            return CommitOutcome::Committed(SessionReadyOutcome::Returned {
                session: session.take().expect("session ready"),
                cleanup: cleanup.take(),
            });
        }
        let jobs_arc = self.jobs.clone();
        let mut jobs = match jobs_arc.try_lock() {
            Ok(jobs) => jobs,
            Err(std::sync::TryLockError::WouldBlock) => return CommitOutcome::Busy,
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return CommitOutcome::Rejected("job registry lock poisoned".to_string())
            }
        };
        let now = self.now();
        let binding = jobs.get(job_id).and_then(|job| job.session.clone());
        let Some(job) = jobs.current_session(job_id, &engine, now).cloned() else {
            jobs.mark_stale(job_id);
            jobs.finish(job_id);
            if let Some(job) = binding {
                engine.reclaim_login(job.login_instance, job.domain);
                self.retire_session_job_host(job.domain, "session ready stale");
            }
            drop(jobs);
            drop(engine);
            return CommitOutcome::Committed(SessionReadyOutcome::Returned {
                session: session.take().expect("session ready"),
                cleanup: cleanup.take(),
            });
        };
        let session = session.take().expect("session ready");
        let session_pid = session.pid();
        // A managed login is only usable once its session process is bound as
        // the launch session. Accepting it unbound would strand every
        // session-channel request, so a failed binding is fail closed and the
        // Seat returns to the Greeter instead of becoming Active.
        if let Some(hosts) = self.domain_hosts.as_ref() {
            if let Err(error) = crate::domain::bind_launcher_session(
                hosts,
                job.domain,
                job.login_instance,
                job.login_generation,
                job.uid,
                session_pid,
            ) {
                eprintln!("seatloomd: session role binding failed: {error}");
                jobs.mark_stale(job_id);
                jobs.finish(job_id);
                if engine.login_is_authorized(job.login_instance, job.domain) {
                    engine.abandon_login(job.login_instance, job.domain);
                } else {
                    engine.reclaim_login(job.login_instance, job.domain);
                }
                retire_domain_hosts(hosts, job.domain, "session role unbound");
                drop(jobs);
                drop(engine);
                return CommitOutcome::Committed(SessionReadyOutcome::BindingFailed {
                    session,
                    cleanup: cleanup.take(),
                });
            }
        }
        let mut previous = self.active.take();
        if previous.is_some() {
            revoke_domain_locked(
                &mut engine,
                &mut previous,
                self.domain_hosts.as_ref(),
                self.render_plane.as_ref(),
            );
        }
        let retired = previous.map(|active| Retired {
            session: Some(active.session),
            cleanup: active.cleanup,
        });
        self.active = Some(ActiveLogin {
            domain: job.domain,
            domain_revoked: false,
            login_instance: job.login_instance,
            account: job.account.clone(),
            cleanup: cleanup.take(),
            session,
            started: job.prep_started,
            deadline: job.deadline,
        });
        jobs.finish(job_id);
        if engine.system().state() == SeatState::Preparing {
            view.set_preparing();
        }
        drop(jobs);
        drop(engine);
        CommitOutcome::Committed(SessionReadyOutcome::Active { retired })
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
        let mut engine = match engine_arc.try_lock() {
            Ok(engine) => engine,
            Err(std::sync::TryLockError::WouldBlock) => return CommitOutcome::Busy,
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return CommitOutcome::Rejected("engine lock poisoned".to_string())
            }
        };
        if self.gate.effect_latch_sealed() {
            return CommitOutcome::Deferred;
        }
        let jobs_arc = self.jobs.clone();
        let mut jobs = match jobs_arc.try_lock() {
            Ok(jobs) => jobs,
            Err(std::sync::TryLockError::WouldBlock) => return CommitOutcome::Busy,
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return CommitOutcome::Rejected("job registry lock poisoned".to_string())
            }
        };
        let binding = jobs.get(job_id).and_then(|job| job.session.clone());
        jobs.mark_stale(job_id);
        jobs.finish(job_id);
        if let Some(job) = binding {
            if engine.login_is_authorized(job.login_instance, job.domain) {
                engine.abandon_login(job.login_instance, job.domain);
            } else {
                engine.reclaim_login(job.login_instance, job.domain);
            }
            self.retire_session_job_host(job.domain, "session launch ended");
        }
        CommitOutcome::Committed(())
    }

    /// A liveness observation bound to the state, login and generations it
    /// was read against. The same binding is re-validated under the engine
    /// lock; a first frame or a seal that changed it defers this commit.
    pub fn commit_preparation_failed(
        &mut self,
        observed: &ActiveBinding,
        view: &mut FormView,
        publication: PublicationGate,
    ) -> CommitOutcome<Option<Retired>> {
        let engine_arc = self.engine.clone();
        let mut engine = match engine_arc.try_lock() {
            Ok(engine) => engine,
            Err(std::sync::TryLockError::WouldBlock) => return CommitOutcome::Busy,
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return CommitOutcome::Rejected("engine lock poisoned".to_string())
            }
        };
        if self.gate.effect_latch_sealed() {
            return CommitOutcome::Deferred;
        }
        if !observed.matches(&engine, self.active.as_ref()) {
            return CommitOutcome::Deferred;
        }
        if engine.system().state() != SeatState::Preparing {
            return CommitOutcome::Deferred;
        }
        revoke_domain_locked(
            &mut engine,
            &mut self.active,
            self.domain_hosts.as_ref(),
            self.render_plane.as_ref(),
        );
        let step = engine.system_mut().preparation_timeout(false);
        if step.state != SeatState::Greeter {
            return CommitOutcome::Deferred;
        }
        let retired = self.take_retired();
        let allow_form = self.publication_allows(publication)
            && self.engine_trusted_for_form(&engine, false)
            && retired
                .as_ref()
                .is_none_or(|retired| retired.cleanup.is_none());
        let seat_generation = engine.system().lifecycle().seat_generation();
        let challenge = engine.system().trusted_challenge();
        drop(engine);
        if allow_form && view.reopen(None) {
            view.complete_launch_failure();
            view.set_greeter_challenge(
                seat_generation,
                challenge.map(|(id, generation)| GreeterChallenge { id, generation }),
            );
        } else {
            view.set_unavailable();
            view.set_challenge(None);
        }
        CommitOutcome::Committed(retired)
    }

    /// The single preparation deadline expired while the Seat is still
    /// preparing. Deadline and state are re-read under the same lock, so a
    /// first frame that already won the race defers this commit.
    pub fn commit_preparation_timeout(
        &mut self,
        view: &mut FormView,
        publication: PublicationGate,
    ) -> CommitOutcome<Option<Retired>> {
        let engine_arc = self.engine.clone();
        let mut engine = match engine_arc.try_lock() {
            Ok(engine) => engine,
            Err(std::sync::TryLockError::WouldBlock) => return CommitOutcome::Busy,
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return CommitOutcome::Rejected("engine lock poisoned".to_string())
            }
        };
        if self.gate.effect_latch_sealed() {
            return CommitOutcome::Deferred;
        }
        if engine.system().state() != SeatState::Preparing {
            return CommitOutcome::Deferred;
        }
        let Some(deadline) = self.active_deadline() else {
            return CommitOutcome::Deferred;
        };
        if self.now() < deadline {
            return CommitOutcome::Deferred;
        }
        revoke_domain_locked(
            &mut engine,
            &mut self.active,
            self.domain_hosts.as_ref(),
            self.render_plane.as_ref(),
        );
        let step = engine.system_mut().preparation_timeout(false);
        if step.state != SeatState::Greeter {
            return CommitOutcome::Deferred;
        }
        let retired = self.take_retired();
        let allow_form = self.publication_allows(publication)
            && self.engine_trusted_for_form(&engine, false)
            && retired
                .as_ref()
                .is_none_or(|retired| retired.cleanup.is_none());
        let seat_generation = engine.system().lifecycle().seat_generation();
        let challenge = engine.system().trusted_challenge();
        drop(engine);
        if allow_form && view.reopen(None) {
            view.complete_launch_failure();
            view.set_greeter_challenge(
                seat_generation,
                challenge.map(|(id, generation)| GreeterChallenge { id, generation }),
            );
        } else {
            view.set_unavailable();
            view.set_challenge(None);
        }
        CommitOutcome::Committed(retired)
    }

    /// Authority-loss entries reach the same gate and seal: the latch is set
    /// before the gate is taken, the pause generation advances before the
    /// lifecycle transition, and no old job or start survives.
    pub fn commit_authority(&mut self, kind: AuthorityKind) -> CommitOutcome<()> {
        self.commit_authority_mode(kind, false)
    }

    /// Poll-driven authority loss seals the latch immediately and yields the
    /// round if any lock is contended, so the command is retried next poll.
    pub fn try_commit_authority(&mut self, kind: AuthorityKind) -> CommitOutcome<()> {
        self.commit_authority_mode(kind, true)
    }

    fn commit_authority_mode(
        &mut self,
        kind: AuthorityKind,
        nonblocking: bool,
    ) -> CommitOutcome<()> {
        let gate = self.gate.clone();
        gate.seal_effect_latch();
        let mut guard = if nonblocking {
            match gate.try_lock() {
                Ok(guard) => guard,
                Err(std::sync::TryLockError::WouldBlock) => return CommitOutcome::Busy,
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return CommitOutcome::Rejected("start gate poisoned".to_string())
                }
            }
        } else {
            gate.lock()
        };
        let engine_arc = self.engine.clone();
        let _segments = if nonblocking {
            match self.segments.try_lock() {
                Ok(segments) => segments,
                Err(std::sync::TryLockError::WouldBlock) => return CommitOutcome::Busy,
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return CommitOutcome::Rejected("segment gate poisoned".to_string())
                }
            }
        } else {
            self.segments.lock().expect("auth segment gate")
        };
        let mut engine = if nonblocking {
            match engine_arc.try_lock() {
                Ok(engine) => engine,
                Err(std::sync::TryLockError::WouldBlock) => return CommitOutcome::Busy,
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return CommitOutcome::Rejected("engine lock poisoned".to_string())
                }
            }
        } else {
            engine_arc.lock().expect("engine lock")
        };
        let generation = match kind {
            AuthorityKind::GpuReset => {
                let generation = engine.seal_effects();
                engine.gpu_reset();
                if let Some(plane) = &self.render_plane {
                    plane.lock().expect("render plane lock").reset_gpus();
                }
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
        let jobs_arc = self.jobs.clone();
        let mut jobs = if nonblocking {
            match jobs_arc.try_lock() {
                Ok(jobs) => jobs,
                Err(std::sync::TryLockError::WouldBlock) => return CommitOutcome::Busy,
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return CommitOutcome::Rejected("job registry lock poisoned".to_string())
                }
            }
        } else {
            jobs_arc.lock().expect("job registry")
        };
        jobs.seal();
        drop(jobs);
        gate.mark_sealed(&mut guard, generation);
        CommitOutcome::Committed(())
    }

    /// Drive one cooperative platform pause to a terminal conclusion inside
    /// the signal's single absolute deadline. The lock-free terminal latch is
    /// sealed before any lock is attempted; the gate, segment, Engine and job
    /// locks are then acquired only while the deadline allows. With those
    /// locks held the current effects and jobs are sealed and the pause
    /// generation advanced. A proven scanout stop and session disable publish
    /// `Paused`; any lock, stop or disable that cannot finish before the
    /// deadline quarantines the Seat instead. `terminal_at` is measured when
    /// the conclusion is actually reached, never copied from the deadline.
    pub fn commit_cooperative_pause(&mut self, deadline: Instant) -> PauseReport {
        let gate = self.gate.clone();
        let segments = self.segments.clone();
        let engine_arc = self.engine.clone();
        let jobs_arc = self.jobs.clone();
        gate.seal_effect_latch();
        let Some(mut gate_guard) = lock_gate_before(&gate, deadline) else {
            return PauseReport {
                device_generation: 0,
                pause_generation: 0,
                proven: false,
                terminal_at: Instant::now(),
            };
        };
        let Some(_segments) = lock_before(&segments, deadline) else {
            return PauseReport {
                device_generation: 0,
                pause_generation: 0,
                proven: false,
                terminal_at: Instant::now(),
            };
        };
        let Some(mut engine) = lock_before(&engine_arc, deadline) else {
            return PauseReport {
                device_generation: 0,
                pause_generation: 0,
                proven: false,
                terminal_at: Instant::now(),
            };
        };
        let Some(mut jobs) = lock_before(&jobs_arc, deadline) else {
            return PauseReport {
                device_generation: 0,
                pause_generation: 0,
                proven: false,
                terminal_at: Instant::now(),
            };
        };
        let pre_pause_locked = engine.system().state() == SeatState::Locked;
        let state_before = engine.system().state();
        let pause_generation = engine.seal_effects();
        jobs.seal();
        gate.mark_sealed(&mut gate_guard, pause_generation);
        let targets: Vec<(u64, u32)> = engine
            .output_ids()
            .into_iter()
            .filter_map(|output_id| {
                engine
                    .output_generation(output_id)
                    .map(|output_generation| (output_id, output_generation))
            })
            .collect();
        let backend = engine.backend_handle();
        let epoch = engine.session_enable_epoch();
        drop(jobs);
        drop(engine);
        drop(_segments);
        drop(gate_guard);
        self.pre_pause_locked = pre_pause_locked;
        if state_before == SeatState::Paused {
            return PauseReport {
                device_generation: 0,
                pause_generation,
                proven: true,
                terminal_at: Instant::now(),
            };
        }

        let mut stop_failed = false;
        for (output_id, output_generation) in &targets {
            let Some(mut guard) = lock_before(&backend, deadline) else {
                stop_failed = true;
                break;
            };
            if guard.stop_scanout(*output_id, *output_generation).is_err() {
                stop_failed = true;
                break;
            }
        }
        let disabled = if !stop_failed && Instant::now() < deadline {
            let transition = match lock_before(&engine_arc, deadline) {
                Some(mut engine) => engine.claim_session_disable(epoch),
                None => None,
            };
            match transition {
                Some(transition) => transition.run(&backend).is_ok(),
                None => false,
            }
        } else {
            false
        };
        if stop_failed || !disabled || Instant::now() >= deadline {
            if let Some(mut engine) = lock_before(&engine_arc, deadline) {
                quarantine_pause_locked(&mut engine);
            }
            return PauseReport {
                device_generation: 0,
                pause_generation,
                proven: false,
                terminal_at: Instant::now(),
            };
        }
        let Some(mut engine) = lock_before(&engine_arc, deadline) else {
            return PauseReport {
                device_generation: 0,
                pause_generation,
                proven: false,
                terminal_at: Instant::now(),
            };
        };
        if engine.system().state() == SeatState::Quarantined {
            return PauseReport {
                device_generation: 0,
                pause_generation,
                proven: false,
                terminal_at: Instant::now(),
            };
        }
        for (output_id, _) in &targets {
            engine.settle_scanout_stop(*output_id);
        }
        if engine.system().state() == SeatState::Paused {
            return PauseReport {
                device_generation: 0,
                pause_generation,
                proven: true,
                terminal_at: Instant::now(),
            };
        }
        let step = engine.system_mut().suspend();
        if step.state == SeatState::Paused {
            PauseReport {
                device_generation: 0,
                pause_generation,
                proven: true,
                terminal_at: Instant::now(),
            }
        } else {
            quarantine_pause_locked(&mut engine);
            PauseReport {
                device_generation: 0,
                pause_generation,
                proven: false,
                terminal_at: Instant::now(),
            }
        }
    }

    pub fn commit_hotplug(&mut self, layout_generation: u32) -> CommitOutcome<()> {
        let mut engine = match self.engine.try_lock() {
            Ok(engine) => engine,
            Err(std::sync::TryLockError::WouldBlock) => return CommitOutcome::Busy,
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return CommitOutcome::Rejected("engine lock poisoned".to_string())
            }
        };
        if self.gate.effect_latch_sealed() {
            return CommitOutcome::Deferred;
        }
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

    pub fn try_has_trusted_kind(&self, kind: TrustedLayerKind) -> Option<bool> {
        let engine = self.engine.try_lock().ok()?;
        Some(self.outputs.iter().any(|output| {
            engine
                .system()
                .trusted_layers(output.output_id)
                .iter()
                .any(|layer| layer.kind == kind)
        }))
    }

    /// Remove the preparation blocking layer once the producer is attached.
    /// The removal is an effect and is committed under the same gate.
    pub fn commit_clear_blocking(&mut self) -> CommitOutcome<()> {
        let mut engine = match self.engine.try_lock() {
            Ok(engine) => engine,
            Err(std::sync::TryLockError::WouldBlock) => return CommitOutcome::Busy,
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return CommitOutcome::Rejected("engine lock poisoned".to_string())
            }
        };
        if self.gate.effect_latch_sealed()
            || engine.system().state() != SeatState::Preparing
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
    pub fn poll_active_session(&mut self) -> Option<ActiveWait> {
        let engine = self.engine.try_lock().ok()?;
        let Some((login_instance, domain)) = self
            .active
            .as_ref()
            .map(|active| (active.login_instance, active.domain))
        else {
            return Some(ActiveWait {
                kind: ActiveKind::NoActive,
                binding: None,
            });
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
        Some(ActiveWait {
            kind,
            binding: Some(binding),
        })
    }

    /// Cleanup for a session job that never became the active login when its
    /// Seat is stopped or withdrawn.
    /// It reclaims only that job's login and never touches a newer one.
    pub fn finish_pending_job(&mut self, job_id: u64) -> bool {
        let engine_arc = self.engine.clone();
        let Ok(mut engine) = engine_arc.try_lock() else {
            return false;
        };
        let jobs_arc = self.jobs.clone();
        let Ok(mut jobs) = jobs_arc.try_lock() else {
            return false;
        };
        let binding = jobs.get(job_id).and_then(|job| job.session.clone());
        jobs.mark_stale(job_id);
        jobs.finish(job_id);
        if let Some(job) = binding {
            engine.reclaim_login(job.login_instance, job.domain);
            self.retire_session_job_host(job.domain, "pending session abandoned");
        }
        true
    }

    /// Withdraw an authentication job without waiting for the Engine lock.
    /// Its original acceptance deadline already elapsed, so no later PAM
    /// segment can pass the job's own freshness check; removing the binding
    /// here only prevents the expired attempt from being matched. Returns
    /// `false` when the job registry was contended and the caller must let a
    /// later poll retry.
    pub fn withdraw_auth_job_without_waiting(&mut self, job_id: u64) -> bool {
        let Ok(mut jobs) = self.jobs.try_lock() else {
            return false;
        };
        if jobs.get(job_id).is_some_and(|job| job.session.is_none()) {
            jobs.mark_stale(job_id);
            jobs.finish(job_id);
        }
        true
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
            cleanup: active.cleanup,
        })
    }
}

pub(crate) fn gens_locked(engine: &Engine) -> EffectGens {
    let lifecycle = engine.system().lifecycle();
    EffectGens {
        state: engine.system().state(),
        pause_generation: lifecycle.pause_generation(),
        device_generation: lifecycle.device_generation(),
        layout_generation: lifecycle.layout_generation(),
    }
}

fn revoke_domain_locked(
    engine: &mut Engine,
    active: &mut Option<ActiveLogin>,
    domain_hosts: Option<&crate::domain::SharedDomainHosts>,
    render_plane: Option<&Arc<Mutex<crate::render_plane::RenderPlane>>>,
) {
    let Some(login) = active.as_mut() else {
        return;
    };
    if login.domain_revoked {
        return;
    }
    let _ = engine.revoke_domain(login.domain, seatloom_protocol::Reason::Unavailable);
    if let Some(plane) = render_plane {
        plane
            .lock()
            .expect("render plane lock")
            .revoke_domain(login.domain);
    }
    if let Some(hosts) = domain_hosts {
        retire_domain_hosts(hosts, login.domain, "revoked");
    }
    login.domain_revoked = true;
}

/// Retire the domain's host and session ledger after the engine has already
/// revoked the domain. The engine side must be committed first: the host lane
/// close and notification are only safe once no login can authorize the
/// domain again.
fn retire_domain_hosts(hosts: &crate::domain::SharedDomainHosts, domain: u64, reason: &str) {
    let loss = hosts
        .lock()
        .expect("domain host lock")
        .retire_domain_by_authority(domain, reason);
    if let Ok(Some(loss)) = loss {
        // Close the settled generation's private lane first: a constrained
        // service cannot signal a foreign-UID host, so the lane EOF is what
        // makes it close its protocol peers and unlink its paths.
        hosts.close_settled_lane(domain, loss.lost_generation);
    }
    hosts.notify_retired(domain);
}

fn lock_before<T>(mutex: &Mutex<T>, deadline: Instant) -> Option<std::sync::MutexGuard<'_, T>> {
    loop {
        match mutex.try_lock() {
            Ok(guard) => return Some(guard),
            Err(std::sync::TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(std::sync::TryLockError::Poisoned(_)) => return None,
        }
    }
}

fn lock_gate_before(
    gate: &StartGate,
    deadline: Instant,
) -> Option<std::sync::MutexGuard<'_, GateState>> {
    loop {
        match gate.try_lock() {
            Ok(guard) => return Some(guard),
            Err(std::sync::TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(std::sync::TryLockError::Poisoned(_)) => return None,
        }
    }
}

fn quarantine_pause_locked(engine: &mut Engine) {
    engine.system_mut().quarantine();
    for output_id in engine.output_ids() {
        engine.quarantine_output(output_id, seatloom_core::QuarantineReason::StopScanUnproven);
    }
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

#[derive(Clone, Copy)]
enum PublishMode {
    Ordinary,
    Resume,
}

impl PublishMode {
    fn commit_mode(self) -> CommitMode {
        match self {
            PublishMode::Ordinary => CommitMode::Ordinary,
            PublishMode::Resume => CommitMode::Resume,
        }
    }
}

fn present_with_retry(
    engine: &mut Engine,
    gate: &StartGate,
    outputs: &[DisplayOutput],
    view: &FormView,
    mode: PublishMode,
    #[cfg(test)] before_rasterize: Option<&RasterizeHook>,
    #[cfg(test)] before_backend_submit: Option<&RasterizeHook>,
) -> Result<(), DisplayError> {
    let mut attempts = 0;
    loop {
        match present_locked(
            engine,
            gate,
            outputs,
            view,
            mode,
            #[cfg(test)]
            before_rasterize,
            #[cfg(test)]
            before_backend_submit,
        ) {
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
    gate: &StartGate,
    outputs: &[DisplayOutput],
    view: &FormView,
    mode: PublishMode,
    #[cfg(test)] before_rasterize: Option<&RasterizeHook>,
    #[cfg(test)] before_backend_submit: Option<&RasterizeHook>,
) -> Result<(), DisplayError> {
    // Extract bounded drawing inputs under the short ledger lock, then release
    // the ledger lock before pixel allocation, rasterization and presentation.
    let extracted = view.extract();
    #[cfg(test)]
    if let Some(hook) = before_rasterize {
        hook();
    }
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
                    | TrustedLayerKind::BlockingMessage => {
                        extracted.render(output.width, output.height)
                    }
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
        // The real write-port gate is acquired by the backend only around
        // `drmModeAtomicCommit`; this early check avoids preparation after a
        // terminal seal has already won.
        if !gate.precheck_publish(mode.commit_mode()) {
            return Err(DisplayError::Rejected("effects are sealed".to_string()));
        }
        #[cfg(test)]
        if let Some(hook) = before_backend_submit {
            hook();
        }
        let output_id = output.output_id;
        let fillable = extracted.is_fillable();
        let binding = *extracted.binding();
        match engine.present_system_frame_admitted(
            output_id,
            &rendered,
            || {
                if !gate.publish_allowed(mode.commit_mode()) {
                    return Err(BackendError::Unsupported("effects are sealed".to_string()));
                }
                if !fillable || view.admit_frame(&binding, output_id) {
                    Ok(())
                } else {
                    Err(BackendError::Unsupported(
                        "system frame was rejected before commit".to_string(),
                    ))
                }
            },
            Some(gate),
            mode.commit_mode(),
        ) {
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

/// Present the clean Greeter target for a pending resume. Pixel allocation
/// and rasterization happen outside the ledger lock, and the final admission
/// runs inside the backend guard immediately before `submit_system` through
/// the dedicated pending-target check: unlike an ordinary closed frame it is
/// never exempt on `!fillable` alone.
fn present_resume_target(
    engine: &mut Engine,
    gate: &StartGate,
    outputs: &[DisplayOutput],
    authority: &RevocationAuthority,
    candidate: &ResumeTargetCandidate,
    #[cfg(test)] before_rasterize: Option<&RasterizeHook>,
    #[cfg(test)] before_backend_submit: Option<&RasterizeHook>,
) -> Result<(), DisplayError> {
    #[cfg(test)]
    if let Some(hook) = before_rasterize {
        hook();
    }
    let binding = candidate.binding();
    let output_id = candidate.output_id();
    let output_generation = candidate.output_generation();
    let Some(output) = outputs.iter().find(|output| output.output_id == output_id) else {
        return Err(DisplayError::Present("unknown output".to_string()));
    };
    let layers = engine
        .system()
        .trusted_layers(output.output_id)
        .into_iter()
        .cloned()
        .collect::<Vec<_>>();
    if layers.is_empty() {
        return Ok(());
    }
    let rendered = layers
        .iter()
        .map(|layer| {
            let pixels = match layer.kind {
                TrustedLayerKind::Greeter
                | TrustedLayerKind::LockScreen
                | TrustedLayerKind::BlockingMessage => {
                    candidate.render(output.width, output.height)
                }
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
    if !gate.precheck_publish(PublishMode::Resume.commit_mode()) {
        return Err(DisplayError::Rejected("effects are sealed".to_string()));
    }
    #[cfg(test)]
    if let Some(hook) = before_backend_submit {
        hook();
    }
    match engine.present_system_frame_admitted(
        output_id,
        &rendered,
        || {
            if !gate.publish_allowed(PublishMode::Resume.commit_mode()) {
                return Err(BackendError::Unsupported("effects are sealed".to_string()));
            }
            if authority.admit_resume_target(&binding, output_id) {
                Ok(())
            } else {
                Err(BackendError::Unsupported(
                    "resume target was rejected before commit".to_string(),
                ))
            }
        },
        Some(gate),
        PublishMode::Resume.commit_mode(),
    ) {
        Ok(_) => {}
        Err(BackendError::Unsupported(message)) => {
            return Err(DisplayError::Rejected(message));
        }
        Err(BackendError::Protocol(message)) => {
            return Err(DisplayError::Uncertain(message));
        }
        Err(err) => return Err(DisplayError::Present(err.to_string())),
    }
    if engine.output_generation(output_id) != Some(output_generation)
        || !engine
            .system()
            .trusted_coverage_proven(output_id, output_generation)
    {
        return Err(DisplayError::Rejected(
            "trusted coverage was not proven".to_string(),
        ));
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
    publish_gate: &StartGate,
    outputs: &[DisplayOutput],
    view: &mut FormView,
    operating_output: Option<u64>,
    gate: PublicationGate,
    active_cleanup: bool,
) -> CommitOutcome<Presented> {
    let mut allow_form = gate.allow()
        && !active_cleanup
        && !engine.system().lifecycle().effects_sealed()
        && !outputs
            .iter()
            .any(|output| engine.is_output_quarantined(output.output_id));
    match engine.system().retire_target() {
        Some(RetireTarget::Locked) => {
            allow_form = allow_form && view.reopen(None);
            if allow_form {
                view.set_purpose(GreeterPurpose::Unlock);
                view.set_ready();
            } else {
                view.set_unavailable();
                view.set_challenge(None);
            }
            configure_locked_layers(engine, operating_output);
        }
        Some(RetireTarget::Greeter) | None => {
            allow_form = allow_form && view.reopen(None);
            if allow_form {
                view.set_purpose(GreeterPurpose::Login);
                view.set_ready();
            } else {
                view.set_unavailable();
                view.set_challenge(None);
            }
            configure_greeter_layers(engine, operating_output);
        }
        Some(RetireTarget::Paused) => return CommitOutcome::Deferred,
    }
    match present_with_retry(
        engine,
        publish_gate,
        outputs,
        view,
        PublishMode::Ordinary,
        #[cfg(test)]
        None,
        #[cfg(test)]
        None,
    ) {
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
    let challenge = if allow_form {
        let challenge = engine.system().trusted_challenge();
        set_greeter_challenge(view, engine, challenge);
        challenge
    } else {
        view.set_unavailable();
        view.set_challenge(None);
        None
    };
    CommitOutcome::Committed(Presented {
        state: step.state,
        challenge,
        retired: None,
    })
}
